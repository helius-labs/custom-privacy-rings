use custom_ring_interface::RingMode;
use solana_signer::Signer;
use spr_keypair::{ShieldedKeypair, X25519Keypair};

use super::*;
use crate::{
    tests::support::{
        keypair, owner_record, ring, Chain, Registry, RingSettings, ServedLeaf, TRACKING,
    },
    MemberRecords,
};

#[tokio::test]
async fn member_records_come_back_in_member_order() {
    let registered = keypair(1);
    let stranger = keypair(2);
    let client = Chain::ring(RingSettings {
        has_policy: true,
        ..RingSettings::new(RingMode::Confidential)
    })
    .with_registry(
        Registry::new(&[(&registered, 1)]),
        &crate::tests::pipeline_rules(),
    )
    .client();
    let reads = MemberRecords {
        ring: ring(),
        members: &[owner_record(&stranger), owner_record(&registered)],
    }
    .read(client.spr())
    .await
    .unwrap();
    assert!(reads[0].record().is_none());
    assert_eq!(reads[1].record().unwrap().lists, 1);
}

const SALT: [u8; 32] = [8; 32];

fn held(owner: &ShieldedKeypair) -> ServedLeaf {
    ServedLeaf::sealed(owner.pubkey(), &owner.nullifier_key, &SALT)
}

async fn read(chain: Chain, owner: Address) -> Option<EnrolledLeaf> {
    EnrollmentRead {
        tracking_registry: TRACKING,
        owner,
    }
    .read(chain.client().spr())
    .await
    .unwrap()
}

#[tokio::test]
async fn an_enrollment_reads_the_leaf_and_nothing_without_one() {
    let owner = keypair(70);
    let leaf = held(&owner);
    let chain = || Chain::ring(RingSettings::new(RingMode::Confidential));
    assert_eq!(read(chain(), owner.pubkey()).await, None);
    let applied = chain().with_tracking_leaves(&[leaf]);
    assert_eq!(
        read(applied, owner.pubkey()).await,
        Some(EnrolledLeaf {
            ix: leaf.enroll(),
            seq: 0
        })
    );
}

fn enroll(owner: &ShieldedKeypair, viewing_u: [u8; 32]) -> Enroll<'_> {
    Enroll {
        ring: ring(),
        owner: owner.pubkey(),
        nullifier_key: &owner.nullifier_key,
        viewing_pubkey: spr_keypair::X25519Pubkey::from_u(viewing_u).unwrap(),
        list_salt: SALT,
    }
}

/// A leaf fixed the key, tag and seal, only the viewing key moves.
#[tokio::test]
async fn an_enrolled_owner_proves_a_rotation_and_another_key_is_refused() {
    let owner = keypair(72);
    let leaf = held(&owner);
    let client = Chain::ring(RingSettings::new(RingMode::Confidential))
        .with_tracking_leaves(&[leaf])
        .client();
    let viewing_u = X25519Keypair::new().pubkey().u();
    let rotation = enroll(&owner, viewing_u).prove(&client).await.unwrap();
    assert_eq!(
        rotation.change,
        OwnedChange::Rotate {
            viewing_u,
            prior_viewing_u: leaf.viewing_u,
            prior_seq: [0; 8],
        }
    );
    assert_eq!(rotation.tracking_registry, TRACKING);
    let stranger = keypair(73);
    let other_key = ServedLeaf::sealed(owner.pubkey(), &stranger.nullifier_key, &SALT);
    let client = Chain::ring(RingSettings::new(RingMode::Confidential))
        .with_tracking_leaves(&[other_key])
        .client();
    assert!(matches!(
        enroll(&owner, viewing_u).prove(&client).await,
        Err(RingError::AlreadyEnrolled { owner: refused }) if refused == owner.pubkey()
    ));
}

#[test]
fn enrollment_intent_and_cancel_instructions_bind_pda_and_accounts() {
    use custom_ring_interface::storage_instruction::{
        tag as storage_tag, SubmitEnrollmentIntentRequest,
    };
    use custom_ring_interface::STORAGE_PROGRAM_ID;
    use solana_sdk_ids::system_program;

    let owner = keypair(74);
    let payer = Address::new_unique();
    let viewing_u = X25519Keypair::new().pubkey().u();
    let enrollment = OwnerEnrollment {
        ring: ring(),
        tracking_registry: TRACKING,
        owner: owner.pubkey(),
        change: OwnedChange::Rotate {
            viewing_u,
            prior_viewing_u: [9; 32],
            prior_seq: [0; 8],
        },
    };
    let intent_pda = enrollment.intent_pda();
    assert_eq!(
        intent_pda,
        EnrollmentIntent::find_address(&TRACKING, &owner.pubkey()).0
    );
    let submit = enrollment.submit_intent_instruction(payer);
    assert_eq!(submit.program_id, STORAGE_PROGRAM_ID);
    assert_eq!(
        submit.accounts,
        [
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(owner.pubkey(), true),
            AccountMeta::new_readonly(TRACKING, false),
            AccountMeta::new(intent_pda, false),
            AccountMeta::new_readonly(system_program::ID, false),
        ]
    );
    assert_eq!(
        SubmitEnrollmentIntentRequest::parse_instruction(&submit.data).unwrap(),
        enrollment.request()
    );
    assert_eq!(
        enrollment.notify_request(),
        SubmitEnrollmentRequest {
            ring: ring().program_id().into(),
            owner: owner.pubkey().into(),
        }
    );
    let cancel = CancelEnrollmentIntent {
        owner: owner.pubkey(),
        payer,
        tracking_registry: TRACKING,
    }
    .instruction();
    assert_eq!(cancel.program_id, STORAGE_PROGRAM_ID);
    assert_eq!(cancel.data, [storage_tag::CANCEL_ENROLLMENT_INTENT]);
    assert_eq!(
        cancel.accounts,
        [
            AccountMeta::new_readonly(owner.pubkey(), true),
            AccountMeta::new(payer, false),
            AccountMeta::new_readonly(TRACKING, false),
            AccountMeta::new(intent_pda, false),
        ]
    );
}
