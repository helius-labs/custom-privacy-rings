use custom_ring_interface::{
    AuditKey, AuditStreamLayout, DEFAULT_INPUT_BITS_LEN, ENTRY_RECORD_LEN, ENVELOPE_HEAD_LEN,
};
use spr_hasher::primitives::BN254_SCALAR_MODULUS_BE;
use zolana_ring_keys::AuditEvidence;
use zolana_ring_keys::EntryRecord;

use super::*;

const SALT: [u8; 16] = [7; 16];

fn field(byte: u8) -> [u8; 32] {
    let mut field = [byte; 32];
    field[0] = 0;
    field
}

fn plain_layout() -> AuditStreamLayout {
    AuditStreamLayout {
        key: AuditKey {
            class: 2,
            entry: false,
        },
        inputs: 1,
        outputs: 2,
        capacity: 2,
        vouched: false,
        records: Default::default(),
    }
}

fn entry_layout() -> AuditStreamLayout {
    AuditStreamLayout {
        key: AuditKey {
            class: 8,
            entry: true,
        },
        inputs: 2,
        outputs: 2,
        capacity: 2,
        vouched: false,
        records: Default::default(),
    }
}

/// Two valid recipient keys, one per published slot.
fn recipient_keys() -> Vec<[u8; 32]> {
    vec![
        ViewingKey::new().pubkey().u(),
        ViewingKey::new().pubkey().u(),
    ]
}

fn entry_evidence() -> AuditEvidence {
    AuditEvidence::Entry {
        default_note_bits: 0b01,
        inputs: vec![
            EntryRecord {
                owner_key: [0xa1; 32],
                nullifier_pk: field(0x5a),
                amount: 5000,
                mint: [0x60; 32],
                input_commitment: field(0x61),
            },
            EntryRecord::default(),
        ],
    }
}

fn decrypt_stream_header(
    encrypted: &EncryptedAuditStream,
    auditor: &X25519Keypair,
    layout: AuditStreamLayout,
) -> Result<DecryptedAudit, AuditError> {
    AuditStreamCiphertext {
        eph_u: encrypted.eph_u,
        salt: &SALT,
        ciphertext: &encrypted.envelope,
    }
    .decrypt(auditor, layout)
}

/// Seals raw bytes as the envelope plaintext, no clamping runs on the way in.
fn raw_envelope(
    plaintext: &[u8],
    ephemeral: &X25519Keypair,
    auditor: &X25519Keypair,
) -> EncryptedAuditStream {
    let mut envelope = plaintext.to_vec();
    salted_stream(
        &encryption_secret(ephemeral, &auditor.pubkey()).unwrap(),
        &SALT,
        AUDIT_STREAM_LABEL,
    )
    .unwrap()
    .apply_at(STREAM_FIRST_COUNTER, &mut envelope);
    EncryptedAuditStream {
        eph_u: ephemeral.pubkey().u(),
        envelope,
        keys: Vec::new(),
    }
}

#[test]
fn the_envelope_opens_to_the_sealed_key_and_a_resend_seals_another_stream() {
    let auditor = X25519Keypair::new();
    let tx_viewing_key = ViewingKey::new();
    let keys = recipient_keys();
    let encrypt = |salt: &[u8; 16]| {
        AuditStreamEncryptor {
            layout: plain_layout(),
            tx_viewing_key: &tx_viewing_key,
            salt,
            real_inputs: 1,
            evidence: AuditEvidence::None,
            recipient_keys: keys.clone(),
            voucher: None,
        }
        .encrypt(&auditor.pubkey())
        .unwrap()
    };
    let first = encrypt(&SALT);
    assert_eq!(first.eph_u, tx_viewing_key.pubkey().u());
    assert_ne!(first.envelope, encrypt(&[8; 16]).envelope);
    let decrypted = decrypt_stream_header(&first, &auditor, plain_layout()).unwrap();
    assert_eq!(decrypted.tx_viewing_key.pubkey(), tx_viewing_key.pubkey());
    assert_eq!(decrypted.real_inputs, 1);
    assert_eq!(decrypted.evidence, AuditEvidence::None);
}

#[test]
fn an_unclamped_envelope_secret_is_refused() {
    let auditor = X25519Keypair::new();
    let canonical = ViewingKey::new();
    let ephemeral = X25519Keypair::from_bytes(&canonical.secret_bytes());
    let mut unclamped = *canonical.secret_bytes();
    unclamped[0] |= 0b111;
    let encrypted = raw_envelope(&[&unclamped[..], &[1]].concat(), &ephemeral, &auditor);
    assert!(matches!(
        decrypt_stream_header(&encrypted, &auditor, plain_layout()),
        Err(AuditError::NonCanonicalViewingKey)
    ));
    let encrypted = raw_envelope(
        &[&canonical.secret_bytes()[..], &[1]].concat(),
        &ephemeral,
        &auditor,
    );
    assert_eq!(
        decrypt_stream_header(&encrypted, &auditor, plain_layout())
            .unwrap()
            .tx_viewing_key
            .pubkey(),
        canonical.pubkey()
    );
}

#[test]
fn an_envelope_whose_sealed_key_disagrees_with_eph_u_is_refused() {
    let auditor = X25519Keypair::new();
    let sealed = ViewingKey::new();
    let other_ephemeral = X25519Keypair::new();
    let encrypted = raw_envelope(
        &[&sealed.secret_bytes()[..], &[1]].concat(),
        &other_ephemeral,
        &auditor,
    );
    assert!(matches!(
        decrypt_stream_header(&encrypted, &auditor, plain_layout()),
        Err(AuditError::TxViewingKeyMismatch)
    ));
    let stream_res = AuditStreamCiphertext {
        eph_u: other_ephemeral.pubkey().u(),
        salt: &SALT,
        ciphertext: &encrypted.envelope,
    }
    .decrypt_stream(&sealed, &auditor.pubkey(), plain_layout());
    assert!(matches!(stream_res, Err(AuditError::TxViewingKeyMismatch)));
}

/// Each key sits at its own counter, read at another it opens to other bytes.
#[test]
fn a_recipient_key_opens_only_at_the_counter_of_its_slot() {
    let auditor = X25519Keypair::new();
    let tx_viewing_key = ViewingKey::new();
    let keys = recipient_keys();
    let encrypted = AuditStreamEncryptor {
        layout: plain_layout(),
        tx_viewing_key: &tx_viewing_key,
        salt: &SALT,
        real_inputs: 1,
        evidence: AuditEvidence::None,
        recipient_keys: keys.clone(),
        voucher: None,
    }
    .encrypt(&auditor.pubkey())
    .unwrap();
    let decrypted = decrypt_stream_header(&encrypted, &auditor, plain_layout()).unwrap();
    let read: Vec<[u8; 32]> = decrypted
        .recipient_keys(&encrypted.keys)
        .unwrap()
        .iter()
        .map(X25519Pubkey::u)
        .collect();
    assert_eq!(read, keys);
    let swapped = [&encrypted.keys[32..], &encrypted.keys[..32]].concat();
    assert!(!matches!(
        decrypted.recipient_keys(&swapped),
        Ok(moved) if moved.iter().map(X25519Pubkey::u).collect::<Vec<_>>() == keys
    ));
}

#[test]
fn the_entry_evidence_and_the_keys_round_their_own_regions() {
    let auditor = X25519Keypair::new();
    let tx_viewing_key = ViewingKey::new();
    let keys = recipient_keys();
    let encrypted = AuditStreamEncryptor {
        layout: entry_layout(),
        tx_viewing_key: &tx_viewing_key,
        salt: &SALT,
        real_inputs: 1,
        evidence: entry_evidence(),
        recipient_keys: keys.clone(),
        voucher: None,
    }
    .encrypt(&auditor.pubkey())
    .unwrap();
    let decrypted = decrypt_stream_header(&encrypted, &auditor, entry_layout()).unwrap();
    assert_eq!(decrypted.evidence, entry_evidence());
    assert_eq!(
        decrypted
            .recipient_keys(&encrypted.keys)
            .unwrap()
            .iter()
            .map(X25519Pubkey::u)
            .collect::<Vec<_>>(),
        keys
    );
}

#[test]
fn the_voucher_key_opens_past_the_last_slot_and_only_on_a_vouched_layout() {
    let auditor = X25519Keypair::new();
    let tx_viewing_key = ViewingKey::new();
    let keys = recipient_keys();
    let vouched = AuditStreamLayout {
        vouched: true,
        ..plain_layout()
    };
    let voucher = [0xc9; 32];
    let encrypt = |layout, voucher| {
        AuditStreamEncryptor {
            layout,
            tx_viewing_key: &tx_viewing_key,
            salt: &SALT,
            real_inputs: 1,
            evidence: AuditEvidence::None,
            recipient_keys: keys.clone(),
            voucher,
        }
        .encrypt(&auditor.pubkey())
    };
    let encrypted = encrypt(vouched, Some(voucher)).unwrap();
    let plain = encrypt(plain_layout(), None).unwrap();
    assert_eq!(encrypted.keys[..64], plain.keys);
    assert_eq!(encrypted.keys.len(), plain.keys.len() + 32);
    let decrypted = decrypt_stream_header(&encrypted, &auditor, vouched).unwrap();
    assert_eq!(decrypted.voucher(&encrypted.keys).unwrap(), Some(voucher));
    assert_eq!(
        decrypted
            .recipient_keys(&encrypted.keys)
            .unwrap()
            .iter()
            .map(X25519Pubkey::u)
            .collect::<Vec<_>>(),
        keys
    );
    let unvouched = decrypt_stream_header(&plain, &auditor, plain_layout()).unwrap();
    assert_eq!(unvouched.voucher(&plain.keys).unwrap(), None);
    assert!(matches!(
        unvouched.voucher(&encrypted.keys),
        Err(AuditError::DisclosureLayout)
    ));
    for (layout, voucher) in [(vouched, None), (plain_layout(), Some(voucher))] {
        assert!(matches!(
            encrypt(layout, voucher),
            Err(AuditError::DisclosureLayout)
        ));
    }
}

#[test]
fn a_seal_off_its_layout_is_refused() {
    let auditor = X25519Keypair::new().pubkey();
    let tx_viewing_key = ViewingKey::new();
    let encrypt = |layout, evidence, recipient_keys| {
        AuditStreamEncryptor {
            layout,
            tx_viewing_key: &tx_viewing_key,
            salt: &SALT,
            real_inputs: 1,
            evidence,
            recipient_keys,
            voucher: None,
        }
        .encrypt(&auditor)
    };
    let one = vec![recipient_keys()[0]];
    let cases = [
        (plain_layout(), AuditEvidence::None, one),
        (plain_layout(), entry_evidence(), recipient_keys()),
        (entry_layout(), AuditEvidence::None, recipient_keys()),
    ];
    for (layout, evidence, keys) in cases {
        assert!(matches!(
            encrypt(layout, evidence, keys),
            Err(AuditError::DisclosureLayout)
        ));
    }
}

/// The proof binds canonical evidence, bytes it cannot have bound stop the audit.
#[test]
fn evidence_outside_the_field_is_refused() {
    let auditor = X25519Keypair::new();
    let tx_key = ViewingKey::new();
    let ephemeral = X25519Keypair::from_bytes(&tx_key.secret_bytes());
    let secret = *tx_key.secret_bytes();
    let plaintext = |evidence: AuditEvidence| {
        zolana_ring_keys::AuditCiphertext {
            tx_viewing_secret: secret,
            real_inputs: 1,
            evidence,
        }
        .encode()
    };
    type Spoil = fn(&mut EntryRecord);
    let spoiled: [Spoil; 2] = [
        |input| input.nullifier_pk = BN254_SCALAR_MODULUS_BE,
        |input| input.input_commitment = BN254_SCALAR_MODULUS_BE,
    ];
    for spoil in spoiled {
        let mut entry = entry_evidence();
        let AuditEvidence::Entry { inputs, .. } = &mut entry else {
            unreachable!("the entry evidence");
        };
        spoil(&mut inputs[0]);
        let encrypted = raw_envelope(&plaintext(entry), &ephemeral, &auditor);
        assert!(matches!(
            decrypt_stream_header(&encrypted, &auditor, entry_layout()),
            Err(AuditError::DisclosureField)
        ));
    }
    let encrypted = raw_envelope(&plaintext(entry_evidence()), &ephemeral, &auditor);
    assert!(decrypt_stream_header(&encrypted, &auditor, entry_layout()).is_ok());
}

#[test]
fn an_entry_record_of_another_length_is_refused() {
    const FULL_OPENING_LEN: usize = 200;
    let auditor = X25519Keypair::new();
    let tx_key = ViewingKey::new();
    let ephemeral = X25519Keypair::from_bytes(&tx_key.secret_bytes());
    let plaintext = zolana_ring_keys::AuditCiphertext {
        tx_viewing_secret: *tx_key.secret_bytes(),
        real_inputs: 1,
        evidence: entry_evidence(),
    }
    .encode();
    let records_at = ENVELOPE_HEAD_LEN + DEFAULT_INPUT_BITS_LEN;
    assert_eq!(plaintext.len(), records_at + 2 * ENTRY_RECORD_LEN);
    let widened: Vec<u8> = plaintext[records_at..]
        .chunks(ENTRY_RECORD_LEN)
        .flat_map(|record| [record, &[0; FULL_OPENING_LEN - ENTRY_RECORD_LEN]].concat())
        .collect();
    let widened = [&plaintext[..records_at], &widened].concat();
    let short = &plaintext[..plaintext.len() - 1];
    for malformed in [widened.as_slice(), short] {
        let encrypted = raw_envelope(malformed, &ephemeral, &auditor);
        assert!(matches!(
            decrypt_stream_header(&encrypted, &auditor, entry_layout()),
            Err(AuditError::DisclosureField)
        ));
    }
    let encrypted = raw_envelope(&plaintext, &ephemeral, &auditor);
    assert_eq!(
        decrypt_stream_header(&encrypted, &auditor, entry_layout())
            .unwrap()
            .evidence,
        entry_evidence()
    );
}
