#[path = "origin.rs"]
mod fixture;

use spr_transaction::ShieldedTransaction;
use zolana_ring_client::{AuditError, RingOrigin};

pub struct WalletChain {
    rows: Vec<ShieldedTransaction>,
    pub finalized: u64,
}

impl WalletChain {
    pub fn new(rows: Vec<ShieldedTransaction>) -> Self {
        Self {
            rows,
            finalized: u64::MAX,
        }
    }
}

impl zolana_ring_client::FinalizedTransactionOrigin for WalletChain {
    async fn finalized_slot(&self) -> Result<u64, AuditError> {
        Ok(self.finalized)
    }

    async fn finalized_event(
        &self,
        location: zolana_ring_client::RingEventLocation,
    ) -> Result<RingOrigin, AuditError> {
        let zolana_ring_client::RingEventLocation {
            signature,
            event_index,
            ring,
            ..
        } = location;
        let mut transaction = self
            .rows
            .iter()
            .filter(|row| row.tx_signature == signature)
            .peekable();
        if transaction.peek().is_none() {
            return Err(AuditError::Unavailable {
                signature,
                message: "history unavailable".into(),
            });
        }
        let row = transaction
            .find(|row| row.event_index == Some(event_index) && row.ring_program_id == Some(ring))
            .ok_or(AuditError::ConfirmedEventMismatch)?;
        Ok(RingOrigin {
            ring_invoked: true,
            event: fixture::event(row).with_slot(row.slot),
            signers: Vec::new(),
            pool_accounts: Vec::new(),
            withdrawals: Vec::new(),
            merge_disclosure: None,
            transact: None,
        })
    }
}
