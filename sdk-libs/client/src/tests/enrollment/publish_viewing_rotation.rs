use custom_ring_interface::RingMode;
use solana_signer::Signer;
use spr_keypair::{ShieldedKeypair, ViewingKey, X25519Keypair};

use super::*;
use crate::{
    enrollment::OwnedChange,
    tests::support::{keypair, ring, Chain, RingSettings, ServedLeaf, TRACKING},
    ViewingRotation,
};

fn rotation<'a>(
    identity: &'a ShieldedKeypair,
    keys: &'a RotatingRingKeys,
    history: &'a ViewingHistory,
) -> RotateViewingKey<'a> {
    RotateViewingKey {
        ring: ring(),
        owner: identity.pubkey(),
        keys,
        history,
    }
}

fn chain(leaves: &[ServedLeaf]) -> RingClient<Chain, Chain> {
    Chain::ring(RingSettings::new(RingMode::Confidential))
        .with_tracking_leaves(leaves)
        .client()
}

#[tokio::test]
async fn a_rotation_names_the_new_key_and_a_current_leaf_needs_none() {
    let identity = keypair(3);
    let address = identity.shielded_address().unwrap();
    let leaf = ServedLeaf {
        seq: 2,
        ..ServedLeaf::of(&address, [0x06; 32])
    };
    let client = chain(&[leaf]);
    let start = ViewingRotation {
        keys: RotatingRingKeys::new(&identity).unwrap(),
        history: ViewingHistory::new(identity.viewing_pubkey(), 0),
    };
    let ahead = start.keys.clone().rotate(ViewingKey::new()).unwrap();
    assert!(matches!(
        rotation(&identity, &ahead, &start.history)
            .prepare(&client)
            .await,
        Err(RingError::ViewingHistoryNotCurrent)
    ));
    let current = rotation(&identity, &start.keys, &start.history)
        .prepare(&client)
        .await
        .unwrap();
    assert_eq!(current, None);
    let rotated = start.rotate(ViewingKey::new(), 1).unwrap();
    let new = rotated.keys.address().unwrap().viewing_pubkey;
    let prepared = rotation(&identity, &rotated.keys, &rotated.history)
        .prepare(&client)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        prepared.change,
        OwnedChange::Rotate {
            viewing_u: new.u(),
            prior_viewing_u: leaf.viewing_u,
            prior_seq: 2u64.to_le_bytes(),
        }
    );
    assert_eq!(prepared.tracking_registry, TRACKING);
    let intent = prepared.submit_intent_instruction(identity.pubkey());
    assert_eq!(
        custom_ring_interface::storage_instruction::SubmitEnrollmentIntentRequest::parse_instruction(
            &intent.data
        ),
        Ok(prepared.request())
    );
    assert_eq!(prepared.notify_request().ring.0, ring().program_id());
    assert_eq!(prepared.notify_request().owner.0, identity.pubkey());
}

#[tokio::test]
async fn a_rotation_refuses_an_unenrolled_owner_and_a_leaf_key_the_wallet_never_held() {
    let identity = keypair(3);
    let address = identity.shielded_address().unwrap();
    let start = ViewingRotation {
        keys: RotatingRingKeys::new(&identity).unwrap(),
        history: ViewingHistory::new(identity.viewing_pubkey(), 0),
    };
    let prepare = |leaves: Vec<ServedLeaf>| {
        let client = chain(&leaves);
        let (start, identity) = (&start, &identity);
        async move {
            rotation(identity, &start.keys, &start.history)
                .prepare(&client)
                .await
        }
    };
    assert!(matches!(
        prepare(Vec::new()).await,
        Err(RingError::RotationUnenrolled { .. })
    ));
    let foreign = ServedLeaf {
        viewing_u: X25519Keypair::new().pubkey().u(),
        ..ServedLeaf::of(&address, [0x06; 32])
    };
    assert!(matches!(
        prepare(vec![foreign]).await,
        Err(RingError::ViewingKeyNotHeld { .. })
    ));
}

#[tokio::test]
async fn an_owner_repairs_a_nonzero_low_order_viewing_key() {
    let identity = keypair(3);
    let address = identity.shielded_address().unwrap();
    let keys = RotatingRingKeys::new(&identity).unwrap();
    let history = ViewingHistory::new(identity.viewing_pubkey(), 0);
    let mut prior = [0; 32];
    prior[0] = 1;
    let historical = ServedLeaf {
        viewing_u: prior,
        seq: 3,
        ..ServedLeaf::of(&address, [0x06; 32])
    };
    let repair = rotation(&identity, &keys, &history)
        .prepare(&chain(&[historical]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        repair.change,
        OwnedChange::Rotate {
            viewing_u: address.viewing_pubkey.u(),
            prior_viewing_u: prior,
            prior_seq: 3u64.to_le_bytes(),
        }
    );
}

#[tokio::test]
async fn a_rotation_refuses_a_history_missing_a_held_viewing_key() {
    let identity = keypair(3);
    let address = identity.shielded_address().unwrap();
    let v2 = ViewingKey::new();
    let keys = RotatingRingKeys::new(&identity)
        .unwrap()
        .rotate(v2.clone())
        .unwrap();
    let partial_history = ViewingHistory::new(v2.pubkey(), 1);
    let client = chain(&[ServedLeaf::of(&address, [0x06; 32])]);
    assert!(matches!(
        rotation(&identity, &keys, &partial_history)
            .prepare(&client)
            .await,
        Err(RingError::Anonymous(
            crate::AnonymousError::HeldKeyNotInHistory
        ))
    ));
    assert!(matches!(
        ViewingRotation {
            keys,
            history: partial_history,
        }
        .rotate(ViewingKey::new(), 2),
        Err(crate::AnonymousError::HeldKeyNotInHistory)
    ));
}
