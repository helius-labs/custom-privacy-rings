use std::sync::Arc;

use async_trait::async_trait;
use custom_ring_interface::InstructionTag;
use solana_address::Address;
use solana_instruction::Instruction;
use spr_client::{AsyncRpc, ComputeBudgetConfig};
use spr_keypair::{NullifierKey, ShieldedAddress, ViewingKey};
use spr_transaction::{AssetRegistry, WalletUtxo};
use zolana_ring_client::{
    compute_unit_limit,
    rpc::{RelayMergeInputs, RelayProofInputs, RelayRail},
    written_tree_fees, AllowedNullifiers, CustomRing, DelegateMove, DelegatePayment,
    DelegateSource, DelegateWithdrawal, ListSaltResolver, RelayedTransferInput, RingClient,
    RingIndexerBackend, RingTransfer,
};

use crate::{
    error::RingRelayError,
    escrow_merge::OwnerMergeProof,
    managed_merge::OwnerMerge,
    relay::{RelayError, RelayPayload},
};

pub struct RelayProofRequest<'a> {
    pub ring: Address,
    pub parties: RelayParties,
    pub payload: &'a RelayPayload,
    /// Verified over `SppProofInputs::message_hash`, the anonymous and confidential proofs take it.
    pub owner_signature: Option<[u8; 64]>,
    pub(crate) salt_resolver: Option<Arc<dyn ListSaltResolver>>,
}

/// Source UTXOs decrypt under the enrolled key while the source signs nothing.
#[must_use]
pub struct EncryptedDelegate<'a> {
    pub(crate) ring: Address,
    pub(crate) delegate: Address,
    pub(crate) sources: &'a [EncryptedSource],
    /// Nullifiers permitted from `sources` before proving.
    pub(crate) allowed: &'a AllowedNullifiers,
    pub(crate) tx_viewing_key: ViewingKey,
    pub(crate) payments: Vec<DelegatePayment>,
    pub(crate) exits: Vec<DelegatePayment>,
    pub(crate) withdrawals: Vec<DelegateWithdrawal>,
    pub(crate) assets: &'a AssetRegistry,
}

pub(crate) struct EncryptedSource {
    pub address: ShieldedAddress,
    pub nullifier_key: NullifierKey,
    pub utxos: Vec<WalletUtxo>,
}

/// Read from the relay, never from the request.
#[derive(Clone)]
pub struct RelayParties {
    pub fee_payer: Address,
    /// In run order, read while a demanded class stays uncovered.
    pub co_signers: Vec<Address>,
}

pub struct ProvenRelay {
    pub instruction: Instruction,
    pub budget: ComputeBudgetConfig,
    pub co_signers: Vec<Address>,
    /// The owners, the delegate or the funders, each signs the returned message.
    pub signers: Vec<Address>,
    /// SPP takes it from the fee payer only when the message lands.
    pub tree_fees: u64,
}

#[async_trait]
pub trait RelayProver: Send + Sync {
    async fn prove(&self, request: RelayProofRequest<'_>) -> Result<ProvenRelay, RingRelayError>;

    async fn encrypt_delegate(
        &self,
        delegate: EncryptedDelegate<'_>,
        parties: RelayParties,
    ) -> Result<RelayProofInputs, RingRelayError>;
}

#[cfg(any(test, feature = "test-fixtures"))]
pub mod fixture {
    use async_trait::async_trait;
    use zolana_ring_client::rpc::RelayProofInputs;

    use super::{EncryptedDelegate, ProvenRelay, RelayParties, RelayProofRequest, RelayProver};
    use crate::error::RingRelayError;

    pub struct UnusedProver;

    #[async_trait]
    impl RelayProver for UnusedProver {
        async fn prove(
            &self,
            _request: RelayProofRequest<'_>,
        ) -> Result<ProvenRelay, RingRelayError> {
            unreachable!("unused prover")
        }

        async fn encrypt_delegate(
            &self,
            _delegate: EncryptedDelegate<'_>,
            _parties: RelayParties,
        ) -> Result<RelayProofInputs, RingRelayError> {
            unreachable!("unused prover")
        }
    }
}

pub(crate) struct SdkRelayProver<R, I> {
    client: Arc<RingClient<R, I>>,
}

impl<R, I> SdkRelayProver<R, I> {
    pub(crate) fn new(client: Arc<RingClient<R, I>>) -> Self {
        Self { client }
    }
}

#[async_trait]
impl<R: AsyncRpc + 'static, I: RingIndexerBackend + 'static> RelayProver for SdkRelayProver<R, I> {
    async fn prove(&self, request: RelayProofRequest<'_>) -> Result<ProvenRelay, RingRelayError> {
        match request.payload {
            RelayPayload::Transfer(proof_inputs) | RelayPayload::Deposit(proof_inputs) => {
                self.transfer(&request, proof_inputs).await
            }
            RelayPayload::Merge(merge) => self.merge(&request, merge).await,
        }
    }

    async fn encrypt_delegate(
        &self,
        delegate: EncryptedDelegate<'_>,
        parties: RelayParties,
    ) -> Result<RelayProofInputs, RingRelayError> {
        for withdrawal in &delegate.withdrawals {
            if let Some(program) = withdrawal.token_program {
                let is_token_program = [
                    spr_interface::SPL_TOKEN_PROGRAM_ID,
                    spr_interface::SPL_TOKEN_2022_PROGRAM_ID,
                ]
                .contains(program.as_array());
                if !is_token_program {
                    return Err(
                        crate::authority_transfer::AuthorityTransferError::WithdrawalMint.into(),
                    );
                }
                let mint = self.client.spr().get_account(withdrawal.asset).await?;
                if mint.is_none_or(|mint| mint.owner != program) {
                    return Err(
                        crate::authority_transfer::AuthorityTransferError::WithdrawalMint.into(),
                    );
                }
            }
        }
        let transfer = DelegateMove {
            ring: CustomRing::new(delegate.ring),
            delegate: delegate.delegate,
            payer: parties.fee_payer,
            sources: delegate
                .sources
                .iter()
                .map(|source| DelegateSource {
                    address: source.address,
                    nullifier_key: &source.nullifier_key,
                    utxos: &source.utxos,
                })
                .collect(),
            payments: delegate.payments,
            exits: delegate.exits,
            withdrawals: delegate.withdrawals,
            assets: delegate.assets,
            tx_viewing_key: delegate.tx_viewing_key,
        }
        .select(&self.client)
        .await
        .map_err(RelayError::proof)?;
        transfer
            .relay_proof_inputs(self.client.spr())
            .await
            .map_err(RelayError::proof)
    }
}

impl<R: AsyncRpc + 'static, I: RingIndexerBackend + 'static> SdkRelayProver<R, I> {
    async fn transfer(
        &self,
        request: &RelayProofRequest<'_>,
        proof_inputs: &RelayProofInputs,
    ) -> Result<ProvenRelay, RingRelayError> {
        let mut transfer = RingTransfer::relayed(RelayedTransferInput {
            ring: CustomRing::new(request.ring),
            proof_inputs,
            fee_payer: request.parties.fee_payer,
        });
        if let Some(signature) = request.owner_signature {
            transfer = transfer.with_owner_signature(signature);
        }
        for co_signer in &request.parties.co_signers {
            transfer = transfer.with_co_signer(*co_signer);
        }
        if let Some(resolver) = &request.salt_resolver {
            transfer = transfer.with_list_salt_resolver(Arc::clone(resolver));
        }
        let proven = transfer
            .prove(&self.client)
            .await
            .map_err(RelayError::proof)?;
        let (tag, delegate) = match proof_inputs.rail {
            RelayRail::Delegate { delegate, .. } => {
                (InstructionTag::AuthorityTransfer, Some(delegate))
            }
            _ => (InstructionTag::Transfer, None),
        };
        let tree_fees = written_tree_fees(self.client.spr(), proven.written_trees())
            .await
            .map_err(RelayError::proof)?;
        Ok(ProvenRelay {
            instruction: proven.instruction().map_err(RelayError::proof)?,
            budget: ComputeBudgetConfig::new(compute_unit_limit(tag)),
            co_signers: proven.co_signers.clone(),
            signers: proven
                .owner_signers()
                .iter()
                .copied()
                .chain(delegate)
                .chain(proven.deposit_funders())
                .collect(),
            tree_fees,
        })
    }

    async fn merge(
        &self,
        request: &RelayProofRequest<'_>,
        merge: &RelayMergeInputs,
    ) -> Result<ProvenRelay, RingRelayError> {
        let owner = merge
            .sender
            .signing_pubkey
            .as_ed25519()
            .map_err(|error| RelayError::proof(error.into()))?;
        let proven = OwnerMergeProof {
            client: &self.client,
            payer: request.parties.fee_payer,
        }
        .prove(OwnerMerge {
            ring: merge.ring_program_id,
            owner: Address::new_from_array(owner),
            nullifier_key: &merge.nullifier_key,
            inputs: merge.inputs.clone(),
        })
        .await
        .map_err(|error| RelayError::proof(*error))?;
        let tree_fees = written_tree_fees(self.client.spr(), proven.written_trees())
            .await
            .map_err(RelayError::proof)?;
        Ok(ProvenRelay {
            instruction: proven
                .instruction(request.parties.fee_payer)
                .map_err(RelayError::proof)?,
            budget: ComputeBudgetConfig::new(compute_unit_limit(InstructionTag::Merge)),
            co_signers: Vec::new(),
            signers: Vec::new(),
            tree_fees,
        })
    }
}
