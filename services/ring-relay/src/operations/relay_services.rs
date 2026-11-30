use std::sync::Arc;

use zolana_operator_custody::SigningIdentity;

use ring_service_core::database::Store;

use ring_writer::storage_chain::LiveStorageChain;

use crate::{relay::RelayParts, relay_prover::SdkRelayProver};

/// The relay and the managed merge prove and pay through one client and fee payer.
#[must_use]
pub struct RelayServicesInit<'a> {
    pub fee_payer: SigningIdentity,
    pub store: Store,
    pub chain: &'a LiveStorageChain,
}

impl RelayServicesInit<'_> {
    pub fn build(self) -> RelayParts {
        RelayParts {
            store: self.store,
            prover: Arc::new(SdkRelayProver::new(self.chain.client().clone())),
            fee_payer: self.fee_payer,
            chain: self.chain.submission_chain(),
        }
    }
}
