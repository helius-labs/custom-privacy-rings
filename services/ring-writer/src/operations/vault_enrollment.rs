use std::collections::HashMap;

use solana_address::Address;
use solana_hash::Hash;
use solana_message::VersionedMessage;
use solana_signature::Signature;
use spr_indexer_api::SerializableSignature;
use zolana_ring_client::{
    rpc::{SignedVaultEnrollment, VaultEnrollmentBlock, VaultEnrollmentRequest},
    VaultEnrollmentMessage,
};

use super::{
    ring_tracking, EnrollmentApplier, EnrollmentBudget, EnrollmentRefusal, InFlight, RingState,
    RingTracking, WriterError,
};
use ring_service_core::landing::{Attempt, Simulation};
use zolana_operator_custody::{presigned_transaction, CollectedSignature};

#[derive(Default)]
pub(super) struct VaultAttempts {
    blocks: HashMap<Hash, u64>,
    submissions: HashMap<Signature, Attempt>,
}

impl VaultAttempts {
    fn expire(&mut self, height: u64) {
        self.blocks.retain(|_, expiry| *expiry >= height);
        self.submissions
            .retain(|_, attempt| attempt.last_valid_block_height >= height);
    }
}

impl EnrollmentApplier {
    #[must_use]
    pub fn with_vault_programs(mut self, programs: impl IntoIterator<Item = Address>) -> Self {
        self.vault_programs.extend(programs);
        self
    }

    async fn vault_tracking(
        &self,
        request: &VaultEnrollmentRequest,
    ) -> Result<RingTracking, WriterError> {
        let ring = request.ring.0;
        if !self.vault_programs.contains(&request.program.0) || !self.is_served(ring) {
            return Err(EnrollmentRefusal::NotServed.into());
        }
        ring_tracking(self.chain.as_ref(), ring)
            .await?
            .filter(|tracking| tracking.writer == self.payer())
            .ok_or_else(|| EnrollmentRefusal::RingMissing.into())
    }

    fn compile_vault_message(
        &self,
        request: &VaultEnrollmentRequest,
        registry: Address,
        block: &VaultEnrollmentBlock,
    ) -> Result<VersionedMessage, EnrollmentRefusal> {
        VaultEnrollmentMessage {
            request,
            writer: self.payer(),
            registry,
        }
        .compile(block)
        .map_err(|_| EnrollmentRefusal::InvalidWrite)
    }

    pub async fn prepare_vault(
        &self,
        request: VaultEnrollmentRequest,
    ) -> Result<VaultEnrollmentBlock, WriterError> {
        let tracking = self.vault_tracking(&request).await?;
        let ring = request.ring.0;
        if !self.budget.holds(ring, EnrollmentBudget::vault_fee()) {
            return Err(EnrollmentRefusal::Budget.into());
        }
        let latest = self.chain.submit().latest_blockhash().await?;
        let block = VaultEnrollmentBlock {
            blockhash: spr_indexer_api::Hash(latest.blockhash.to_bytes()),
            last_valid_block_height: latest.last_valid_block_height,
        };
        self.compile_vault_message(&request, tracking.registry, &block)?;
        let height = self.chain.submit().block_height().await?;
        let state = self.ring_state(ring);
        let mut state = state.lock().await;
        state.vault.expire(height);
        state
            .vault
            .blocks
            .insert(latest.blockhash, latest.last_valid_block_height);
        Ok(block)
    }

    pub async fn submit_vault(
        &self,
        signed: SignedVaultEnrollment,
    ) -> Result<SerializableSignature, WriterError> {
        let request = &signed.enrollment;
        let tracking = self.vault_tracking(request).await?;
        let ring = request.ring.0;
        let message = self.compile_vault_message(request, tracking.registry, &signed.block)?;
        let bytes = message.serialize();
        let signature = signed.signature.0;
        if !signature.verify(request.manager.0.as_ref(), &bytes) {
            return Err(EnrollmentRefusal::InvalidWrite.into());
        }
        let state = self.ring_state(ring);
        let mut state = state.lock().await;
        let height = self.chain.submit().block_height().await?;
        let RingState {
            vault, in_flight, ..
        } = &mut *state;
        vault.expire(height);
        let expiry = signed.block.last_valid_block_height;
        if vault
            .blocks
            .get(&Hash::new_from_array(signed.block.blockhash.0))
            != Some(&expiry)
        {
            return Err(EnrollmentRefusal::InvalidWrite.into());
        }
        let transaction = |writer_signature| {
            presigned_transaction(
                &message,
                &[
                    CollectedSignature {
                        signer: self.payer(),
                        signature: writer_signature,
                    },
                    CollectedSignature {
                        signer: request.manager.0,
                        signature,
                    },
                ],
            )
        };
        if let Some(prior) = vault.submissions.get(&signature).copied() {
            drop(state);
            if self
                .chain
                .submit()
                .outcome(prior.signature)
                .await?
                .is_none()
            {
                self.chain
                    .submit()
                    .send(&transaction(prior.signature)?)
                    .await?;
            }
            return Ok(prior.signature.into());
        }
        if in_flight.is_some() {
            return Err(EnrollmentRefusal::InFlight.into());
        }
        let fee = self
            .budget
            .reserve(ring, EnrollmentBudget::vault_fee())
            .ok_or(EnrollmentRefusal::Budget)?;
        if !matches!(
            self.chain.submit().simulate(&message).await?,
            Simulation::Passed { .. }
        ) {
            return Err(EnrollmentRefusal::InvalidWrite.into());
        }
        let writer_signature = self.payer.sign(&bytes).await?;
        let transaction = transaction(writer_signature)?;
        let attempt = Attempt {
            signature: writer_signature,
            last_valid_block_height: expiry,
        };
        vault.submissions.insert(signature, attempt);
        *in_flight = Some(InFlight {
            attempt,
            writes: Vec::new(),
        });
        fee.commit();
        drop(state);
        self.chain.submit().send(&transaction).await?;
        Ok(writer_signature.into())
    }
}
