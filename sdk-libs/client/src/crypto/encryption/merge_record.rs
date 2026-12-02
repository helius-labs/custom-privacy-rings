//! Tag 57 record, mirrored by Go `prover/circuits/merge.go`.
//!
//! The record seals to the merged owner's viewing key `V` from a fresh ephemeral key, as a transfer
//! record seals to its slot's key. An envelope seals that ephemeral secret and `V` to the auditor,
//! who then derives the record's secret the owner derives.

use custom_ring_interface::{MERGE_ENVELOPE_LEN, MERGE_RECORD_LEN, STREAM_FIRST_COUNTER};
use spr_keypair::{X25519Keypair, X25519Pubkey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use zolana_ring_keys::DeliveredSlot;
use zolana_ring_keys::MergeEnvelope;
use zolana_ring_keys::MergeRecord;
use zolana_ring_keys::SlotSecret;
use zolana_ring_keys::MERGE_OUTPUT_LABEL;
use zolana_ring_keys::MERGE_RECORD_LABEL;
use zolana_ring_keys::{symmetric_apply_audit, RingStream};

use super::{decryption_secret, encryption_secret, Result};
use crate::AuditError;

pub struct MergeRecordEncryptor {
    pub record: MergeRecord,
    /// The merged owner's viewing key `V`.
    pub recipient: X25519Pubkey,
    pub first_nullifier: [u8; 32],
}

impl Drop for MergeRecordEncryptor {
    fn drop(&mut self) {
        self.record.seed.zeroize();
        self.record.record.blinding.zeroize();
    }
}

impl ZeroizeOnDrop for MergeRecordEncryptor {}

/// The ephemeral secret is the merge proof's witness.
pub struct EncryptedMergeOpening {
    pub eph_pk: X25519Pubkey,
    pub envelope: [u8; MERGE_ENVELOPE_LEN],
    pub record: [u8; MERGE_RECORD_LEN],
    pub ephemeral_sk: Zeroizing<[u8; 32]>,
}

impl MergeRecordEncryptor {
    /// A reused ephemeral key repeats both streams under another record.
    pub fn encrypt(self, auditor_pk: &X25519Pubkey) -> Result<EncryptedMergeOpening> {
        self.encrypt_with(X25519Keypair::new(), auditor_pk)
    }

    pub(crate) fn encrypt_with(
        self,
        ephemeral: X25519Keypair,
        auditor_pk: &X25519Pubkey,
    ) -> Result<EncryptedMergeOpening> {
        let mut envelope = Zeroizing::new(
            MergeEnvelope {
                eph_sk: *ephemeral.secret_bytes(),
                recipient_u: self.recipient.u(),
            }
            .encode(),
        );
        RingStream::new(
            &*encryption_secret(&ephemeral, auditor_pk)?,
            MERGE_RECORD_LABEL,
        )?
        .apply_at(STREAM_FIRST_COUNTER, &mut *envelope);
        let secret = record_secret(&ephemeral, &self.recipient, &self.first_nullifier)?;
        let mut record = Zeroizing::new(self.record.encode());
        symmetric_apply_audit(secret.as_bytes(), MERGE_OUTPUT_LABEL, &mut *record)?;
        Ok(EncryptedMergeOpening {
            eph_pk: ephemeral.pubkey(),
            envelope: *envelope,
            record: *record,
            ephemeral_sk: ephemeral.secret_bytes(),
        })
    }
}

/// The auditor's read, unauthenticated, the caller rebuilds the output from the record.
pub(crate) fn decrypt_merge_record(
    auditor: &X25519Keypair,
    encrypted: &EncryptedMergeCiphertexts<'_>,
) -> Result<MergeRecord> {
    let mut envelope = Zeroizing::new(*encrypted.envelope);
    RingStream::new(
        &*decryption_secret(auditor, encrypted.eph_pk)?,
        MERGE_RECORD_LABEL,
    )?
    .apply_at(STREAM_FIRST_COUNTER, &mut *envelope);
    let mut decrypted =
        MergeEnvelope::decode(&*envelope).map_err(|_| AuditError::DisclosureField)?;
    let ephemeral = X25519Keypair::from_bytes(&decrypted.eph_sk);
    decrypted.eph_sk.zeroize();
    // The proof derives the published key from the sealed secret, another secret is no seal of it.
    if ephemeral.pubkey() != *encrypted.eph_pk {
        return Err(AuditError::DisclosureField);
    }
    let recipient = X25519Pubkey::from_u(decrypted.recipient_u)?;
    let secret = record_secret(&ephemeral, &recipient, encrypted.first_nullifier)?;
    decrypt_record(&secret, encrypted.record)
}

#[derive(Clone, Copy)]
pub(crate) struct EncryptedMergeCiphertexts<'a> {
    pub eph_pk: &'a X25519Pubkey,
    pub envelope: &'a [u8; MERGE_ENVELOPE_LEN],
    pub record: &'a [u8; MERGE_RECORD_LEN],
    pub first_nullifier: &'a [u8; 32],
}

/// `DeliveredSlot` with the ephemeral key as the transaction key, a zero salt and index zero.
/// `n0` and a fresh ephemeral stand in for the omitted salt and index.
fn record_secret(
    ephemeral: &X25519Keypair,
    recipient: &X25519Pubkey,
    first_nullifier: &[u8; 32],
) -> Result<SlotSecret> {
    Ok(DeliveredSlot {
        agreement: &*ephemeral.ecdh(recipient)?,
        tx_viewing_pk: ephemeral.pubkey().as_bytes(),
        recipient_viewing_pk: recipient.as_bytes(),
        salt: &[0; 16],
        output_index: 0,
        first_nullifier,
    }
    .secret()?)
}

fn decrypt_record(secret: &SlotSecret, ciphertext: &[u8; MERGE_RECORD_LEN]) -> Result<MergeRecord> {
    let mut plaintext = Zeroizing::new(*ciphertext);
    symmetric_apply_audit(secret.as_bytes(), MERGE_OUTPUT_LABEL, &mut *plaintext)?;
    MergeRecord::decode(&*plaintext).map_err(|_| AuditError::DisclosureField)
}

#[cfg(test)]
mod tests {
    use serde_json::Value;
    use zolana_ring_transaction::MergeSeed;

    use super::*;

    const VECTOR: &str = include_str!("../../../../../test-vectors/merge/merge.json");

    fn hex_bytes(value: &Value) -> Vec<u8> {
        hex::decode(value.as_str().unwrap().trim_start_matches("0x")).unwrap()
    }

    fn array<const N: usize>(value: &Value) -> [u8; N] {
        hex_bytes(value).try_into().unwrap()
    }

    fn first_nullifier(case: &Value) -> [u8; 32] {
        array(&case["request"]["firstNullifier"])
    }

    #[test]
    fn both_modes_open_and_seal_to_the_go_vector() {
        let vector: Value = serde_json::from_str(VECTOR).unwrap();
        let auditor = X25519Keypair::from_bytes(&array(&vector["auditor_sk"]));
        let eph_pk = X25519Pubkey::from_bytes(array(&vector["eph_pk"])).unwrap();
        for case in vector["cases"].as_array().unwrap() {
            let envelope = array(&case["envelope_ciphertext"]);
            let record = array(&case["ciphertext"]);
            let first_nullifier = first_nullifier(case);
            let decrypted = decrypt_merge_record(
                &auditor,
                &EncryptedMergeCiphertexts {
                    eph_pk: &eph_pk,
                    envelope: &envelope,
                    record: &record,
                    first_nullifier: &first_nullifier,
                },
            )
            .unwrap();
            assert_eq!(decrypted.encode().to_vec(), hex_bytes(&case["record"]));
            let ephemeral = X25519Keypair::from_bytes(&array(&case["request"]["ephSk"]));
            let recipient = X25519Pubkey::from_u(array(&case["request"]["recipientKey"])).unwrap();
            let encrypted = MergeRecordEncryptor {
                record: decrypted.clone(),
                recipient,
                first_nullifier,
            }
            .encrypt_with(ephemeral, &auditor.pubkey())
            .unwrap();
            assert_eq!((encrypted.envelope, encrypted.record), (envelope, record));
            assert_eq!(encrypted.eph_pk, eph_pk);
            let blinding = MergeSeed::from_bytes(decrypted.seed)
                .unwrap()
                .output_blinding(&first_nullifier)
                .unwrap();
            assert_eq!(blinding, array::<32>(&case["output_blinding"]));
        }
    }

    #[test]
    fn another_key_or_a_changed_byte_reads_no_vector_record() {
        let vector: Value = serde_json::from_str(VECTOR).unwrap();
        let auditor = X25519Keypair::from_bytes(&array(&vector["auditor_sk"]));
        let eph_pk = X25519Pubkey::from_bytes(array(&vector["eph_pk"])).unwrap();
        let case = &vector["cases"][0];
        let envelope: [u8; MERGE_ENVELOPE_LEN] = array(&case["envelope_ciphertext"]);
        let mut ciphertext: [u8; MERGE_RECORD_LEN] = array(&case["ciphertext"]);
        let first_nullifier = first_nullifier(case);
        let record = hex_bytes(&case["record"]);
        let read = |auditor: &X25519Keypair, ciphertext: &[u8; MERGE_RECORD_LEN]| {
            decrypt_merge_record(
                auditor,
                &EncryptedMergeCiphertexts {
                    eph_pk: &eph_pk,
                    envelope: &envelope,
                    record: ciphertext,
                    first_nullifier: &first_nullifier,
                },
            )
            .map(|decrypted| decrypted.encode().to_vec())
        };
        assert!(read(&X25519Keypair::new(), &ciphertext).unwrap_or_default() != record);
        ciphertext[100] ^= 1;
        assert!(read(&auditor, &ciphertext).unwrap_or_default() != record);
    }

    #[test]
    fn merge_record_encryptor_implements_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<MergeRecordEncryptor>();
    }
}
