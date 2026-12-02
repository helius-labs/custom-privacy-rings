//! A transfer the wallet sealed and Ring RPC proves, pays and sends.

use custom_ring_interface::{RingMode, RingRail};
use solana_address::Address;
use spr_client::{prover::transact::OwnerAuthorization, AsyncRpc};
use spr_interface::shape::Shape;
use zolana_ring_transaction::{ClassifiedInput, RingDelivery, RingOutputRail};

use super::{
    anonymous::{
        check_anonymous_inputs, public_co_owners, AnonymousExits, AnonymousSpend, HiddenOwner,
        OwnerExposure,
    },
    audit::PresealedAudit,
    delegate::DelegateSigner,
    delivered_rail,
    public_owners::check_zero_key_inputs,
    sealed, shape_keyed, validate_settlement_accounts, AuditRow, CoOwner, CoOwnerKey, OwnerKey,
    OwnerSource, Rail, RailKind, RingTransfer, Spend, Staged, TransferAuthority,
};
use crate::{
    rpc::{RelayProofInputs, RelayRail},
    CustomRing, CustomRingConfig, RingError,
};

pub struct Relayed<'a> {
    proof_inputs: &'a RelayProofInputs,
    fee_payer: Address,
    owner_signature: Option<[u8; 64]>,
}

pub struct RelayedTransferInput<'a> {
    pub ring: CustomRing,
    pub proof_inputs: &'a RelayProofInputs,
    /// The SPP payer.
    pub fee_payer: Address,
}

impl sealed::Sealed for Relayed<'_> {
    fn kind(&self) -> RailKind<'_> {
        RailKind::Relayed(self)
    }
}

impl Rail for Relayed<'_> {}

impl<'a> RingTransfer<Relayed<'a>> {
    pub fn relayed(input: RelayedTransferInput<'a>) -> Self {
        Self::from_rail(
            input.ring,
            Relayed {
                proof_inputs: input.proof_inputs,
                fee_payer: input.fee_payer,
                owner_signature: None,
            },
        )
    }

    /// The prepared owner signature over `SppProofInputs::message_hash`, the owner signs no transaction.
    #[must_use = "use the updated transfer"]
    pub fn with_owner_signature(mut self, signature: [u8; 64]) -> Self {
        self.rail.owner_signature = Some(signature);
        self
    }
}

impl Relayed<'_> {
    pub(super) fn approval_blinder(&self) -> Option<[u8; 32]> {
        self.proof_inputs.approval_blinder
    }

    pub(super) async fn stage<R: AsyncRpc + ?Sized>(
        &self,
        ring: CustomRing,
        client: &R,
        config: &CustomRingConfig,
    ) -> Result<Staged<'_>, RingError> {
        let relayed = self.proof_inputs;
        if relayed.ring_program_id != ring.program_id() {
            return Err(RingError::ForeignRing(relayed.ring_program_id));
        }
        if relayed.nullifier_key.pubkey()? != relayed.sender.nullifier_pubkey {
            return Err(RingError::NullifierKeyMismatch);
        }
        if *relayed.tx_viewing_key.pubkey().as_bytes() != relayed.external_data.tx_viewing_pk {
            return Err(RingError::RelayViewingKeyMismatch);
        }
        let mut proof_inputs = relayed.spp_proof_inputs(self.fee_payer);
        let auditor_message = proof_inputs
            .external_data
            .messages
            .pop()
            .ok_or(RingError::RelayAuditorMessage)?;
        validate_settlement_accounts(
            &proof_inputs.external_data.interface_transfers,
            &relayed.interface_transfer_accounts,
        )?;
        // The fee payer signs whatever the relay sends, a leg naming it would fund the wallet's note
        // from the relay.
        if relayed
            .deposit_funders()
            .any(|funder| funder == self.fee_payer)
        {
            return Err(RingError::RelayFeePayerFundsDeposit);
        }
        let sender = relayed.sender;
        let rail = |delivery| {
            RingOutputRail::encrypted(
                relayed.tx_viewing_key.clone(),
                proof_inputs.external_data.salt,
                config.auditor_pubkey,
                delivery,
            )
        };
        let n_outputs = proof_inputs.output_utxos.len();
        let (rail, owner_signers, spend) = match &relayed.rail {
            RelayRail::Anonymous {
                plan,
                exit_token_owner,
                owner_exposed,
            } => {
                if config.mode != RingMode::Anonymous {
                    return Err(RingError::NotAnonymousRing);
                }
                let signature = self
                    .owner_signature
                    .ok_or(RingError::MissingAnonymousSigner)?;
                // Outside the owner's signature.
                let exposure = OwnerExposure::from_exposed(*owner_exposed);
                let guarded = exposure.guard(HiddenOwner::from_public_key(&sender.signing_pubkey)?);
                if let Some(owner) = guarded {
                    owner.check_signers([self.fee_payer])?;
                    owner.check_signers(relayed.deposit_funders())?;
                }
                check_anonymous_inputs(&proof_inputs, &sender, exposure)?;
                let exits = AnonymousExits {
                    transfers: &proof_inputs.external_data.interface_transfers,
                    hidden_owner: guarded.map(|owner| owner.0),
                    named_owner: *exit_token_owner,
                };
                let exits = exits.owners(client).await?;
                let spend = AnonymousSpend {
                    token_owner: exits.token_owner,
                    signer: OwnerSource::Ready(OwnerAuthorization::Prepared {
                        owner: sender.signing_pubkey,
                        signature,
                    }),
                };
                (
                    rail(RingDelivery::Anonymous(plan.clone())),
                    public_co_owners(&proof_inputs, &sender)?,
                    Spend::Anonymous(Box::new(spend)),
                )
            }
            RelayRail::Confidential => {
                if config.mode == RingMode::Anonymous {
                    return Err(RingError::MissingAnonymousSigner);
                }
                check_zero_key_inputs(&proof_inputs.input_utxos, &sender.signing_pubkey)?;
                if !shape_keyed(
                    RingRail::Confidential,
                    Shape::new(proof_inputs.input_utxos.len(), n_outputs),
                ) {
                    return Err(RingError::ShapeUnkeyed {
                        rail: RingRail::Confidential,
                    });
                }
                let delivery = delivered_rail(n_outputs, RingRail::Confidential)?;
                let signature = self
                    .owner_signature
                    .ok_or(RingError::MissingInProofOwnerSignature)?;
                (
                    rail(delivery),
                    public_co_owners(&proof_inputs, &sender)?,
                    Spend::InProofOwner(OwnerAuthorization::Prepared {
                        owner: sender.signing_pubkey,
                        signature,
                    }),
                )
            }
            RelayRail::Deposit { plan } => {
                // No owner signs a deposit, a real input here would spend unauthorized.
                if !proof_inputs
                    .input_utxos
                    .iter()
                    .all(|input| input.is_dummy())
                {
                    return Err(RingError::DepositSpendsNote);
                }
                match (config.mode, plan) {
                    (RingMode::Anonymous, Some(plan)) => (
                        rail(RingDelivery::Anonymous(plan.clone())),
                        Vec::new(),
                        Spend::PublicOwners,
                    ),
                    (RingMode::Confidential, None) => {
                        let delivery = delivered_rail(n_outputs, RingRail::Confidential)?;
                        (rail(delivery), Vec::new(), Spend::Owner(None))
                    }
                    (RingMode::Anonymous, None) => return Err(RingError::AnonymousDepositUntagged),
                    (RingMode::Confidential, Some(_)) => return Err(RingError::NotAnonymousRing),
                }
            }
            RelayRail::Delegate { delegate, plan } => {
                let ring_rail = RingRail::delegate(config.mode);
                let anonymous_plan = match (config.mode, plan) {
                    (RingMode::Anonymous, Some(plan)) => Some(plan),
                    (RingMode::Confidential, None) => None,
                    (RingMode::Anonymous, None) => {
                        return Err(RingError::AnonymousDelegateUntagged);
                    }
                    (RingMode::Confidential, Some(_)) => return Err(RingError::NotAnonymousRing),
                };
                let mint = DelegateSigner {
                    config,
                    delegate: *delegate,
                    spent: proof_inputs
                        .input_utxos
                        .iter()
                        .filter(|input| input.is_utxo())
                        .map(|input| input.utxo.asset.asset),
                }
                .mint(client)
                .await?;
                if !Shape::new(proof_inputs.input_utxos.len(), n_outputs).is_ring_authority() {
                    return Err(RingError::ShapeUnkeyed { rail: ring_rail });
                }
                let delivery = match anonymous_plan {
                    Some(plan) => RingDelivery::Anonymous(plan.clone()),
                    None => delivered_rail(n_outputs, ring_rail)?,
                };
                (
                    rail(delivery),
                    Vec::new(),
                    Spend::Delegate {
                        delegate: *delegate,
                        mint,
                        rail: ring_rail,
                    },
                )
            }
        };
        Ok(Staged {
            proof_inputs,
            rail,
            sender,
            authority: TransferAuthority {
                owner: Some(OwnerKey::Held(&relayed.nullifier_key)),
                co_owners: relayed
                    .co_owners
                    .iter()
                    .map(|co_owner| {
                        CoOwnerKey::from_co_owner(&CoOwner {
                            owner: co_owner.owner,
                            nullifier_key: &co_owner.nullifier_key,
                        })
                    })
                    .collect::<Result<_, RingError>>()?,
            },
            owner_signers,
            interface_transfer_accounts: relayed.interface_transfer_accounts.clone(),
            spend,
            presealed: Some(PresealedAudit {
                message: auditor_message,
                row: AuditRow::from_wide(relayed.wide_owners),
            }),
            list_salts: relayed.list_salts.clone(),
        })
    }
}
