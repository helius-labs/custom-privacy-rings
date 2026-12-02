//! Hands the ring's enrollment writer a rotated viewing key for the owner's leaf, the key senders read once its batch lands.
//!
//! The key goes out only as the current key of both the stored keys and the viewing history.

use solana_address::Address;
use spr_client::AsyncRpc;
use spr_transaction::ShieldedKeys;
use zolana_ring_keys::RotatingRingKeys;

use crate::{
    client::{RingClient, RingIndexerBackend},
    enrollment::{EnrollmentRead, OwnerEnrollment},
    CustomRing, RingError, ViewingHistory,
};

#[cfg(test)]
#[path = "../tests/enrollment/publish_viewing_rotation.rs"]
mod tests;

#[must_use]
pub struct RotateViewingKey<'a> {
    pub ring: CustomRing,
    pub owner: Address,
    pub keys: &'a RotatingRingKeys,
    pub history: &'a ViewingHistory,
}

impl RotateViewingKey<'_> {
    /// The rotation the owner signs for the writer, `None` when the leaf already holds the key.
    pub async fn prepare<R: AsyncRpc, I: RingIndexerBackend>(
        self,
        client: &RingClient<R, I>,
    ) -> Result<Option<OwnerEnrollment>, RingError> {
        // 1. No sync reads a key the history lacks, publishing one strands every later payment.
        let address = self.keys.address()?;
        if self.history.current().viewing_pubkey() != address.viewing_pubkey {
            return Err(RingError::ViewingHistoryNotCurrent);
        }
        crate::scan::wallet_scan::held_history_entries(self.keys, self.history)?;
        // 2. A leaf key the wallet never held is another copy's, publishing over it strands its payments.
        let owner = self.owner;
        let tracking_registry = self
            .ring
            .require_config(client.spr())
            .await?
            .account()
            .tracking;
        let enrolled = EnrollmentRead {
            tracking_registry,
            owner,
        }
        .read(client.spr())
        .await?
        .ok_or(RingError::RotationUnenrolled { owner })?;
        if enrolled.ix.nullifier_pk != address.nullifier_pubkey {
            return Err(RingError::AlreadyEnrolled { owner });
        }
        let prior = &enrolled.ix.viewing_u;
        if !self
            .keys
            .viewing_public_keys()
            .iter()
            .any(|key| key.u() == *prior)
            && !custom_ring_interface::is_nonzero_low_order_viewing_u(prior)
        {
            return Err(RingError::ViewingKeyNotHeld { owner });
        }
        let viewing_u = address.viewing_pubkey.u();
        Ok(
            (enrolled.ix.viewing_u != viewing_u).then(|| OwnerEnrollment {
                ring: self.ring,
                tracking_registry,
                owner,
                change: enrolled.rotation(viewing_u),
            }),
        )
    }
}
