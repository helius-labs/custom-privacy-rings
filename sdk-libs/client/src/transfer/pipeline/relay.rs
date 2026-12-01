//! The wallet half of a relayed transfer, Ring RPC reads the Merkle paths and records and proves.

use solana_address::Address;
use solana_signature::Signature;
use spr_client::AsyncRpc;
use spr_indexer_api::{Hash, SerializablePubkey, SerializableSignature};
use spr_interface::instruction::instruction_data::OwnerTag;
use spr_keypair::{NullifierKey, PublicKey, SigningKey};
use spr_program::instruction::CreateAssociatedTokenAccount;
use spr_transaction::instructions::transact::SppProofOutputUtxo;
use zolana_ring_transaction::{
    published_outputs, AnonymousPlan, ClassifiedInput, RingDelivery, RingOutputRail,
};

use zolana_ring_policy::OwnerDebit;

use super::{
    approval_totals_of, charged_outflows_of, owner::deposit_funder, Anonymous, Delegated,
    EncryptedTransfer, Owner, OwnerExposure, OwnerKey, Planned, Rail, RingTransfer, Staged,
};
use crate::{
    relay_message::{
        ApprovalOpening, EncryptedTerms, ExpectedMessage, LegDirection, PublicLeg,
        RelayFunderTerms, RelayTransferTerms, SlotCommitment, SlotOpening, TokenAccountCreate,
    },
    rpc::{
        PrepareRelayRequest, ProofInputBytes, RelayCoOwner, RelayIntent, RelayProofInputs,
        RelayQuote, RelayRail, TokenAccountSetup,
    },
    PreparedRelay, RingError,
};

/// The hidden or in-proof owner's signature waits on [`Self::sign`], the charges read first.
#[must_use = "sign the relay"]
pub struct UnsignedRelay<'t> {
    signer: &'t SigningKey,
    message_hash: [u8; 32],
    intent: UnsignedIntent,
    ring: SerializablePubkey,
    quote: RelayQuote,
    co_signers: Vec<SerializablePubkey>,
    expected: EncryptedTerms,
}

enum UnsignedIntent {
    Anonymous(ProofInputBytes, Vec<TokenAccountSetup>),
    Confidential(ProofInputBytes, Vec<TokenAccountSetup>),
}

impl UnsignedRelay<'_> {
    pub fn charged_outflows(&self) -> &[OwnerDebit] {
        &self.expected.charged_outflows
    }

    pub fn sign(self) -> Result<PreparedRelay, RingError> {
        let owner_signature = SerializableSignature(Signature::from(
            self.signer.sign_message(&self.message_hash)?,
        ));
        let intent = match self.intent {
            UnsignedIntent::Anonymous(proof_inputs, token_account_setup) => {
                RelayIntent::Anonymous {
                    proof_inputs,
                    owner_signature,
                    token_account_setup,
                }
            }
            UnsignedIntent::Confidential(proof_inputs, token_account_setup) => {
                RelayIntent::Confidential {
                    proof_inputs,
                    owner_signature,
                    token_account_setup,
                }
            }
        };
        Ok(PreparedRelay::new(PrepareRelayRequest {
            ring: self.ring,
            quote: self.quote,
            intent,
            co_signers: self.co_signers,
        })
        .expecting(ExpectedMessage::Encrypted(self.expected)))
    }
}

impl RingTransfer<Anonymous<'_>> {
    /// The wallet reads no Merkle path and no record.
    pub async fn prepare_relay<C: AsyncRpc + ?Sized>(
        &self,
        client: &C,
        quote: RelayQuote,
    ) -> Result<UnsignedRelay<'_>, RingError> {
        WalletRelay {
            transfer: self,
            owner: &self.rail.owner,
            signer: self
                .rail
                .signer
                .key()
                .ok_or(RingError::MissingAnonymousSigner)?,
            exit_token_owner: self.rail.exit_token_owner,
            owner_exposed: self.rail.exposure == OwnerExposure::Accepted,
        }
        .prepare(client, quote)
        .await
    }
}

impl RingTransfer<Owner<'_>> {
    /// The wallet reads no Merkle path and no record.
    pub async fn prepare_relay<C: AsyncRpc + ?Sized>(
        &self,
        client: &C,
        quote: RelayQuote,
    ) -> Result<UnsignedRelay<'_>, RingError> {
        WalletRelay {
            transfer: self,
            owner: &self.rail,
            signer: self
                .rail
                .in_proof_owner
                .ok_or(RingError::MissingInProofOwnerSignature)?,
            exit_token_owner: None,
            owner_exposed: false,
        }
        .prepare(client, quote)
        .await
    }
}

struct WalletRelay<'t, R: Rail> {
    transfer: &'t RingTransfer<R>,
    owner: &'t Owner<'t>,
    signer: &'t SigningKey,
    exit_token_owner: Option<Address>,
    owner_exposed: bool,
}

impl<'t, R: Rail> WalletRelay<'t, R> {
    async fn prepare<C: AsyncRpc + ?Sized>(
        self,
        client: &C,
        quote: RelayQuote,
    ) -> Result<UnsignedRelay<'t>, RingError> {
        let payer = self.owner.transaction.payer();
        if payer != quote.fee_payer.0 {
            return Err(RingError::RelayPayerMismatch {
                payer,
                fee_payer: quote.fee_payer.0,
            });
        }
        let encrypted = self.transfer.encrypt_unread(client).await?;
        let staged = &encrypted.pipeline.staged;
        let inputs = &staged.proof_inputs;
        let nullifier_key = held_owner_key(staged, RingError::MissingAnonymousSigner)?;
        let funders = encrypted.deposit_funders(payer)?;
        let token_account_setup = self.owner.token_account_setup.clone();
        let setup = if staged.owner_signers.is_empty() && funders.is_empty() {
            Vec::new()
        } else {
            encrypted
                .relay_proof_inputs(RelayRail::Confidential, nullifier_key.clone())
                .token_account_setup(payer, &token_account_setup)?
        };
        let signed = encrypted.signer_frame(payer, &setup)?;
        let terms = encrypted.transfer_terms(&signed);
        let funders = encrypted.funder_terms(&signed, funders);
        let approval = encrypted
            .pipeline
            .approval_blinder
            .map(|blinder| {
                let totals = approval_totals_of(inputs, encrypted.policy.plan().stream.capacity)?;
                Ok::<_, RingError>(ApprovalOpening::from_totals(&totals, &blinder))
            })
            .transpose()?;
        let encode = |rail| {
            encrypted
                .relay_proof_inputs(rail, nullifier_key)
                .encode()
                .map(ProofInputBytes::new)
                .map_err(RingError::from)
        };
        let intent = match staged.rail.delivery() {
            RingDelivery::Anonymous(plan) => UnsignedIntent::Anonymous(
                encode(RelayRail::Anonymous {
                    plan: plan.clone(),
                    exit_token_owner: self.exit_token_owner,
                    owner_exposed: self.owner_exposed,
                })?,
                token_account_setup,
            ),
            RingDelivery::Delivered => {
                UnsignedIntent::Confidential(encode(RelayRail::Confidential)?, token_account_setup)
            }
        };
        Ok(UnsignedRelay {
            signer: self.signer,
            message_hash: inputs.message_hash()?,
            intent,
            ring: SerializablePubkey(self.transfer.ring.program_id()),
            quote,
            co_signers: self
                .transfer
                .co_signers
                .iter()
                .copied()
                .map(SerializablePubkey)
                .collect(),
            expected: EncryptedTerms {
                owners: terms,
                funders,
                approval,
                charged_outflows: charged_outflows_of(inputs)?,
            },
        })
    }
}

impl<R: Rail> RingTransfer<R> {
    /// A frame of only dummies, each funder reads every output and leg and signs the message Ring
    /// RPC returns.
    pub(crate) async fn deposit_relay<C: AsyncRpc + ?Sized>(
        &self,
        client: &C,
    ) -> Result<(RelayProofInputs, EncryptedTerms), RingError> {
        let encrypted = self.encrypt_unread(client).await?;
        let staged = &encrypted.pipeline.staged;
        let inputs = &staged.proof_inputs;
        let plan = anonymous_plan(&staged.rail);
        let nullifier_key = held_owner_key(staged, RingError::NullifierKeyMismatch)?;
        let funders = encrypted.deposit_funders(inputs.payer)?;
        let terms = EncryptedTerms {
            owners: Vec::new(),
            funders: encrypted.funder_terms(&encrypted.signer_frame(inputs.payer, &[])?, funders),
            approval: None,
            charged_outflows: charged_outflows_of(inputs)?,
        };
        Ok((
            encrypted.relay_proof_inputs(RelayRail::Deposit { plan }, nullifier_key),
            terms,
        ))
    }
}

impl RingTransfer<Delegated<'_>> {
    /// Reads accounts only, the relayed delegate rail proves the result.
    pub async fn relay_proof_inputs<C: AsyncRpc + ?Sized>(
        &self,
        client: &C,
    ) -> Result<RelayProofInputs, RingError> {
        let encrypted = self.encrypt_unread(client).await?;
        let plan = anonymous_plan(&encrypted.pipeline.staged.rail);
        Ok(encrypted.relay_proof_inputs(
            RelayRail::Delegate {
                delegate: self.rail.delegate,
                plan,
            },
            self.rail.source_key.clone(),
        ))
    }
}

fn anonymous_plan(rail: &RingOutputRail) -> Option<Box<AnonymousPlan>> {
    match rail.delivery() {
        RingDelivery::Anonymous(plan) => Some(plan.clone()),
        RingDelivery::Delivered => None,
    }
}

fn held_owner_key(staged: &Staged<'_>, missing: RingError) -> Result<NullifierKey, RingError> {
    staged
        .authority
        .owner
        .and_then(OwnerKey::held)
        .cloned()
        .ok_or(missing)
}

impl<P: Planned> EncryptedTransfer<'_, P> {
    /// Each staged leg with its settlement group, in frame order.
    fn public_legs(&self) -> Result<Vec<PublicLeg>, RingError> {
        let staged = &self.pipeline.staged;
        staged
            .proof_inputs
            .external_data
            .interface_transfers
            .iter()
            .zip(&staged.interface_transfer_accounts)
            .map(|(transfer, accounts)| {
                let transfer = transfer.interface_transfer();
                PublicLeg::from_settlement(
                    LegDirection::from(transfer),
                    transfer.amount(),
                    accounts,
                )
            })
            .collect()
    }

    fn encrypted_slots(&self) -> Result<Vec<EncryptedSlot>, RingError> {
        let inputs = &self.pipeline.staged.proof_inputs;
        published_outputs(&inputs.output_utxos)
            .iter()
            .zip(&inputs.external_data.outputs)
            .zip(0u32..)
            .map(|((output, published), slot)| {
                let exit = !output.is_dummy() && output.ring_program_id.is_none();
                let tag = match published.owner_tag {
                    OwnerTag::Inline(tag) if !exit => Some(Hash(tag)),
                    _ => None,
                };
                Ok(EncryptedSlot {
                    opening: slot_opening(output, slot, inputs.output_tree_id, tag.clone())?,
                    published: SlotCommitment {
                        hash: Hash(published.utxo_hash),
                        tag,
                    },
                })
            })
            .collect()
    }

    fn signer_frame(
        &self,
        fee_payer: Address,
        setup: &[CreateAssociatedTokenAccount],
    ) -> Result<SignerFrame, RingError> {
        Ok(SignerFrame {
            fee_payer,
            external_data_hash: Hash(self.pipeline.staged.proof_inputs.external_data.hash()?),
            slots: self.encrypted_slots()?,
            legs: self.public_legs()?,
            setup: token_account_creates(setup),
        })
    }

    /// One per key funding a deposit leg, a leg the fee payer or a signing owner funds is refused.
    fn deposit_funders(&self, fee_payer: Address) -> Result<Vec<Address>, RingError> {
        let staged = &self.pipeline.staged;
        let transfers = &staged.proof_inputs.external_data.interface_transfers;
        let mut funders: Vec<Address> = Vec::new();
        for (transfer, accounts) in transfers.iter().zip(&staged.interface_transfer_accounts) {
            let Some(funder) = deposit_funder(&transfer.interface_transfer(), accounts) else {
                continue;
            };
            if funder == fee_payer || staged.owner_signers.contains(&funder) {
                return Err(RingError::RelayFeePayerFundsDeposit);
            }
            if !funders.contains(&funder) {
                funders.push(funder);
            }
        }
        Ok(funders)
    }

    fn funder_terms(&self, frame: &SignerFrame, funders: Vec<Address>) -> Vec<RelayFunderTerms> {
        let ring = self.pipeline.ring.program_id();
        funders
            .into_iter()
            .map(|funder| RelayFunderTerms {
                ring: SerializablePubkey(ring),
                fee_payer: SerializablePubkey(frame.fee_payer),
                signer: SerializablePubkey(funder),
                external_data_hash: frame.external_data_hash.clone(),
                slots: frame
                    .slots
                    .iter()
                    .map(|slot| slot.published.clone())
                    .collect(),
                legs: frame.legs.clone(),
                setup: frame.setup.clone(),
            })
            .collect()
    }

    /// One per public owner, every published slot and its own notes.
    fn transfer_terms(&self, frame: &SignerFrame) -> Vec<RelayTransferTerms> {
        let staged = &self.pipeline.staged;
        let inputs = &staged.proof_inputs;
        let ring = self.pipeline.ring.program_id();
        staged
            .owner_signers
            .iter()
            .map(|signer| {
                let key = PublicKey::from_ed25519(signer.as_array());
                RelayTransferTerms {
                    ring: SerializablePubkey(ring),
                    fee_payer: SerializablePubkey(frame.fee_payer),
                    signer: SerializablePubkey(*signer),
                    external_data_hash: frame.external_data_hash.clone(),
                    slots: frame
                        .slots
                        .iter()
                        .map(|slot| slot.opening.clone())
                        .collect(),
                    nullifiers: inputs
                        .input_utxos
                        .iter()
                        .filter(|input| input.is_utxo() && input.utxo.owner == key)
                        .map(|input| Hash(input.nullifier()))
                        .collect(),
                    legs: frame.legs.clone(),
                    setup: frame.setup.clone(),
                }
            })
            .collect()
    }

    fn relay_proof_inputs(&self, rail: RelayRail, nullifier_key: NullifierKey) -> RelayProofInputs {
        let staged = &self.pipeline.staged;
        let inputs = &staged.proof_inputs;
        RelayProofInputs {
            rail,
            ring_program_id: self.pipeline.ring.program_id(),
            sender: staged.sender,
            nullifier_key,
            co_owners: staged
                .authority
                .co_owners
                .iter()
                .map(|held| RelayCoOwner {
                    owner: held.owner,
                    nullifier_key: held.key.clone(),
                })
                .collect(),
            tx_viewing_key: staged.rail.tx_viewing_key().clone(),
            inputs: inputs.input_utxos.clone(),
            outputs: inputs.output_utxos.clone(),
            external_data: inputs.external_data.clone(),
            interface_transfer_accounts: staged.interface_transfer_accounts.clone(),
            blinding_seed: inputs.blinding_seed,
            output_tree_id: inputs.output_tree_id,
            list_salts: staged.list_salts.clone(),
            wide_owners: self.policy.plan().key.wide,
            approval_blinder: self.pipeline.approval_blinder,
        }
    }
}

struct SignerFrame {
    fee_payer: Address,
    external_data_hash: Hash,
    slots: Vec<EncryptedSlot>,
    legs: Vec<PublicLeg>,
    setup: Vec<TokenAccountCreate>,
}

struct EncryptedSlot {
    opening: SlotOpening,
    published: SlotCommitment,
}

/// A dummy opens under the zero owner with its blinding alone.
fn slot_opening(
    output: &SppProofOutputUtxo,
    slot: u32,
    tree_id: u16,
    tag: Option<Hash>,
) -> Result<SlotOpening, RingError> {
    let blinding = Hash(output.blinding);
    let Some(owner) = output.owner_address else {
        return Ok(SlotOpening {
            slot,
            owner: SerializablePubkey(Address::default()),
            nullifier_pk: Hash([0; 32]),
            mint: SerializablePubkey(Address::default()),
            amount: 0,
            blinding,
            tree_id,
            data_hash: Hash([0; 32]),
            ring_data_hash: Hash([0; 32]),
            tag,
        });
    };
    Ok(SlotOpening {
        slot,
        owner: SerializablePubkey(Address::new_from_array(
            owner.signing_pubkey.confidential_view_tag()?,
        )),
        nullifier_pk: Hash(owner.nullifier_pubkey),
        mint: SerializablePubkey(output.asset.asset),
        amount: output.amount,
        blinding,
        tree_id,
        data_hash: Hash(output.data_hash.unwrap_or_default()),
        ring_data_hash: Hash(output.ring_data_hash.unwrap_or_default()),
        tag,
    })
}

fn token_account_creates(setup: &[CreateAssociatedTokenAccount]) -> Vec<TokenAccountCreate> {
    setup
        .iter()
        .map(|create| TokenAccountCreate {
            owner: SerializablePubkey(create.owner),
            mint: SerializablePubkey(create.mint),
            token_program: SerializablePubkey(create.token_program),
        })
        .collect()
}

#[cfg(test)]
#[path = "../../tests/transfer/pipeline/relay.rs"]
mod tests;
