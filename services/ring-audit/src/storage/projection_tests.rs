use spr_keypair::NullifierKey;

use super::*;
use ring_service_core::database::Store;

use crate::{
    projection_lease::{LeaseClaim, PROJECTION_LEASE_TTL},
    projection_reads::{EnrollmentKey, ProjectionReads},
    spend_machine::{InputRead, Observation},
    utxos::{AuditStore, PageWork},
};

const RING: Address = Address::new_from_array([8; 32]);
const NOW: u64 = 1_000;

/// A file every replica of one test opens, so reads and writes take separate connections.
fn shared_file(name: &str) -> String {
    let directory = std::env::temp_dir().join(format!("projection-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("directory");
    format!(
        "sqlite://{}?mode=rwc",
        directory.join("ring.sqlite").display()
    )
}

fn cipher() -> ProjectionCipher {
    ProjectionCipher::derive(&X25519Keypair::from_bytes(&[0x41; 32]), RING).expect("cipher")
}

async fn claim(store: &Store, now: u64) -> Option<ProjectionLease> {
    LeaseClaim {
        db: store.connection(),
        ring: RING,
        holder: store.lease_holder(),
        now,
    }
    .claim()
    .await
    .expect("claim")
}

/// A page through `slot`, spending `nullifier` when one is named.
async fn page(slot: u64, nullifier: Option<[u8; 32]>) -> PageDelta {
    let book =
        AuditStore::on_internal_database(RING, &X25519Keypair::from_bytes(&[0x41; 32])).await;
    let opener = |_: &HeldEnrollment| -> Option<NullifierKey> { None };
    let mut work = PageWork::new(&book, &opener);
    if let Some(nullifier) = nullifier {
        work.observe(Observation {
            nullifier,
            frame: CreatedIn {
                slot,
                tx_signature: Signature::from([0x51; 64]),
                event_index: 0,
            },
            position: 0,
            read: InputRead::Spend,
            hit: None,
        });
    }
    work.checkpoint(
        HistoryPosition::after_slot(slot),
        Some(Context {
            slot,
            block_time: 0,
        }),
    );
    work.finish().await.expect("page")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_spend_committed_between_two_reads_shows_in_neither() {
    let store = Store::open(&shared_file("snapshot"), 2)
        .await
        .expect("store");
    let cipher = cipher();
    let writer = ProjectionWriter {
        db: store.connection(),
        ring: RING,
        cipher: &cipher,
        lease: claim(&store, NOW).await.expect("held"),
        clock: Clock::Fixed(NOW),
    };
    writer
        .commit_page(&page(5, None).await)
        .await
        .expect("first page");
    let tables = LoadSpends {
        db: store.connection(),
        ring: RING,
    };
    let spent = [[0x33; 32]];
    let rows = |db| ProjectionReads {
        db,
        ring: RING,
        cipher: &cipher,
    };

    let snapshot = read_snapshot(store.connection()).await.expect("snapshot");
    let first = tables.read(&snapshot).await.expect("first read");
    writer
        .commit_page(&page(9, Some([0x33; 32])).await)
        .await
        .expect("a spend between the reads");
    let second = tables.read(&snapshot).await.expect("second read");
    let unseen = rows(&snapshot).rows(&spent).await.expect("rows");
    snapshot.commit().await.expect("end");

    assert_eq!(
        second, first,
        "the spend and its checkpoint stay out together"
    );
    assert!(unseen.is_empty());
    let later = tables.load().await.expect("later load");
    let seen = ProjectionReads {
        db: store.connection(),
        ring: RING,
        cipher: &cipher,
    }
    .rows(&spent)
    .await
    .expect("rows");
    assert_eq!(seen.len(), 1);
    assert_eq!(later.spends.checkpoint.through.slot, 9);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_replica_is_refused_and_a_taken_lease_fences_the_first() {
    let url = shared_file("lease");
    let first = Store::open(&url, 2).await.expect("first replica");
    let second = Store::open(&url, 2).await.expect("second replica");
    let cipher = cipher();
    let held = claim(&first, NOW).await.expect("the first replica holds");
    assert_eq!(claim(&second, NOW + 1).await, None, "a live lease refuses");

    let expired = NOW + PROJECTION_LEASE_TTL;
    let taken = claim(&second, expired).await.expect("taken after expiry");
    assert_ne!(taken, held);
    // The stale writer's clock still reads its lease as live, the moved token refuses it.
    let stale = ProjectionWriter {
        db: first.connection(),
        ring: RING,
        cipher: &cipher,
        lease: held,
        clock: Clock::Fixed(NOW + 1),
    };
    assert!(stale
        .commit_page(&page(5, Some([0x33; 32])).await)
        .await
        .is_err());
    ProjectionWriter {
        db: second.connection(),
        ring: RING,
        cipher: &cipher,
        lease: taken,
        clock: Clock::Fixed(expired),
    }
    .commit_page(&page(7, None).await)
    .await
    .expect("the holder commits");

    let loaded = LoadSpends {
        db: first.connection(),
        ring: RING,
    }
    .load()
    .await
    .expect("load");
    let rows = ProjectionReads {
        db: first.connection(),
        ring: RING,
        cipher: &cipher,
    }
    .rows(&[[0x33; 32]])
    .await
    .expect("rows");
    assert!(rows.is_empty(), "the fenced page wrote nothing");
    assert_eq!(loaded.spends.checkpoint.through.slot, 7);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restarted_replica_writes_at_once_and_fences_its_old_instance() {
    let url = shared_file("restart");
    let before = Store::open(&url, 2)
        .await
        .expect("before the restart")
        .with_replica("replica-a");
    let cipher = cipher();
    let held = claim(&before, NOW).await.expect("held before the restart");

    let after = Store::open(&url, 2)
        .await
        .expect("after the restart")
        .with_replica("replica-a");
    let taken = claim(&after, NOW + 1)
        .await
        .expect("no wait for the expiry");
    assert_ne!(taken, held);
    ProjectionWriter {
        db: after.connection(),
        ring: RING,
        cipher: &cipher,
        lease: taken,
        clock: Clock::Fixed(NOW + 1),
    }
    .commit_page(&page(7, None).await)
    .await
    .expect("the restarted instance commits");
    let stale = ProjectionWriter {
        db: before.connection(),
        ring: RING,
        cipher: &cipher,
        lease: held,
        clock: Clock::Fixed(NOW + 2),
    };
    assert!(stale
        .commit_page(&page(9, Some([0x33; 32])).await)
        .await
        .is_err());
}

/// A stored spend link of nullifier `[0x22; 32]` to UTXO `[0x33; 32]`.
const ENCRYPTED_LINK: [u8; 60] = [
    97, 189, 242, 144, 204, 18, 82, 194, 127, 195, 235, 184, 42, 240, 165, 53, 226, 183, 197, 160,
    227, 50, 59, 222, 100, 88, 22, 19, 187, 40, 33, 110, 121, 155, 143, 18, 108, 25, 53, 27, 40,
    158, 5, 216, 167, 154, 209, 128, 133, 95, 205, 252, 121, 5, 101, 43, 254, 72, 191, 224,
];

#[test]
fn an_encrypted_row_decrypts_only_under_its_ring_and_row_key() {
    let refused = "Custom Error: utxo row does not decrypt under the auditor key";
    let nullifier = [0x22; 32];
    let other_ring = ProjectionCipher::derive(
        &X25519Keypair::from_bytes(&[0x41; 32]),
        Address::new_from_array([9; 32]),
    )
    .expect("cipher");

    assert_eq!(
        cipher()
            .decrypt(&nullifier, &ENCRYPTED_LINK)
            .expect("decrypts"),
        [0x33; 32]
    );
    for refusal in [
        cipher().decrypt(&[0x23; 32], &ENCRYPTED_LINK),
        other_ring.decrypt(&nullifier, &ENCRYPTED_LINK),
        cipher().decrypt(&nullifier, &ENCRYPTED_LINK[..11]),
    ] {
        assert_eq!(refusal.expect_err("refused").to_string(), refused);
    }
}

#[test]
fn every_encrypted_utxo_has_one_length() {
    for flags in 0..32_u8 {
        let set = |bit: u8| flags >> bit & 1 == 1;
        let utxo = StoredUtxo {
            utxo: KnownUtxo {
                owner_key: [1; 32],
                owner: if set(0) {
                    UtxoOwner::Keyed {
                        nullifier_pk: [2; 32],
                    }
                } else {
                    UtxoOwner::Unresolved
                },
                asset: [3; 32],
                mint: set(1).then_some(Address::new_from_array([4; 32])),
                amount: 5,
                blinding: [6; 32],
                data_hash: set(2).then_some([7; 32]),
                ring_data_hash: set(2).then_some([8; 32]),
                tree_id: 9,
            },
            created_in: CreatedIn {
                slot: 10,
                tx_signature: Signature::from([11; 64]),
                event_index: 12,
            },
            slot_index: 13,
            leaf_index: 14,
            ring_utxo: set(3),
            nullifier: set(4).then_some([15; 32]),
        };
        let body = utxo_body(&utxo);

        assert_eq!(utxo_from_body(&body).expect("decodes"), utxo);
        assert!(utxo_from_body(&body[1..]).is_err());
        assert_eq!(
            cipher()
                .encrypt(&[0x33; 32], &body)
                .expect("encrypted")
                .len(),
            12 + 357 + 16
        );
    }
}

#[tokio::test]
async fn tagged_reads_bind_rows_to_their_queried_chunk() {
    let store = Store::in_memory().await.expect("store");
    let cipher = cipher();
    let keys: Vec<[u8; 32]> = (0..=sql::KEYS_PER_STATEMENT)
        .map(|index| {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&(index as u64).to_le_bytes());
            key
        })
        .collect();
    let first_chunk_key = keys[0];
    let second_chunk_key = *keys.last().expect("second chunk key");

    let commitment = [0x61; 32];
    let utxo = StoredUtxo {
        utxo: KnownUtxo {
            owner_key: [1; 32],
            owner: UtxoOwner::Keyed {
                nullifier_pk: [2; 32],
            },
            asset: [3; 32],
            mint: None,
            amount: 5,
            blinding: [6; 32],
            data_hash: None,
            ring_data_hash: None,
            tree_id: 9,
        },
        created_in: CreatedIn {
            slot: 10,
            tx_signature: Signature::from([11; 64]),
            event_index: 0,
        },
        slot_index: 0,
        leaf_index: 1,
        ring_utxo: true,
        nullifier: Some(second_chunk_key),
    };
    let swapped_nullifier_tag = cipher
        .tags
        .nullifier_tag(&first_chunk_key)
        .expect("nullifier tag");
    sql::Query::new(
        "INSERT INTO finalized_notes(ring,commitment,sealed,nullifier_tag,revision) \
         VALUES($1,$2,$3,$4,$5)",
        vec![
            sql::bytes(RING.as_ref()),
            sql::bytes(&commitment),
            cipher
                .encrypt(&commitment, &utxo_body(&utxo))
                .expect("utxo ciphertext")
                .into(),
            sql::bytes(&swapped_nullifier_tag),
            1_i64.into(),
        ],
    )
    .execute(store.connection())
    .await
    .expect("insert tampered utxo");

    let enrollment = HeldEnrollment {
        owner_key: [0x21; 32],
        owner_hash: [0x22; 32],
        member: [0x23; 32],
        nullifier_pk: [0x24; 32],
        list_tag: [0x25; 32],
        eph_u: [0x26; 32],
        ciphertext: [0x27; REGISTER_KEY_CIPHERTEXT_LEN],
        list_key: second_chunk_key,
    };
    let swapped_list_key_tag = cipher
        .tags
        .list_key_tag(&first_chunk_key)
        .expect("list key tag");
    sql::Query::new(
        "INSERT INTO held_enrollments(ring,member,sealed,owner_hash_tag,list_key_tag,revision) \
         VALUES($1,$2,$3,$4,$5,$6)",
        vec![
            sql::bytes(RING.as_ref()),
            sql::bytes(&enrollment.member),
            cipher
                .encrypt(&enrollment.member, &enrollment_body(&enrollment))
                .expect("enrollment ciphertext")
                .into(),
            sql::bytes(
                &cipher
                    .tags
                    .owner_hash_tag(&enrollment.owner_hash)
                    .expect("owner hash tag"),
            ),
            sql::bytes(&swapped_list_key_tag),
            1_i64.into(),
        ],
    )
    .execute(store.connection())
    .await
    .expect("insert tampered enrollment");

    let reads = ProjectionReads {
        db: store.connection(),
        ring: RING,
        cipher: &cipher,
    };
    let utxo_err = reads
        .utxos_by_nullifier(&keys)
        .await
        .expect_err("cross chunk nullifier tag swap refused");
    assert!(
        utxo_err
            .to_string()
            .contains("utxo row names another nullifier"),
        "{utxo_err}"
    );
    let enrollment_err = reads
        .enrollments(EnrollmentKey::ListKey, &keys)
        .await
        .expect_err("cross chunk list key tag swap refused");
    assert!(
        enrollment_err
            .to_string()
            .contains("enrollment row names another key"),
        "{enrollment_err}"
    );
}
