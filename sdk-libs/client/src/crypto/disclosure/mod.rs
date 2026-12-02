//! The auditor stream of a ring transfer, mirrored by Go `prover/circuits/audit`.
//!
//! The stream seals the transaction viewing secret, `R`, any entry records, and every published
//! slot's recipient key. Each record sits in its slot's body under the slot's delivered secret, an
//! auditor holding the viewing secret and the key derives that secret and opens it.

use custom_ring_interface::{AuditStreamLayout, SealedKeys, StreamRegion, STREAM_FIRST_COUNTER};
use spr_hasher::primitives::is_canonical_bn254_scalar_be;
use spr_keypair::{ViewingKey, X25519Keypair, X25519Pubkey};
use zeroize::{Zeroize, Zeroizing};
use zolana_ring_keys::decode_recipient_keys;
use zolana_ring_keys::encode_recipient_keys;
use zolana_ring_keys::AuditCiphertext;
use zolana_ring_keys::AuditEvidence;
use zolana_ring_keys::CiphertextLayout;
use zolana_ring_keys::RingStream;
use zolana_ring_keys::AUDIT_STREAM_LABEL;

use crate::{
    encryption::{decryption_secret, encryption_secret, salted_stream},
    AuditError,
};

/// Everything one transfer seals to its auditor under its own viewing key.
pub struct AuditStreamEncryptor<'a> {
    pub layout: AuditStreamLayout,
    pub tx_viewing_key: &'a ViewingKey,
    pub salt: &'a [u8; 16],
    /// `R`, the spent notes.
    pub real_inputs: u8,
    pub evidence: AuditEvidence,
    /// `V_i` of every published slot.
    pub recipient_keys: Vec<[u8; 32]>,
    /// The voucher's Ed25519 key, set exactly on a vouched layout.
    pub voucher: Option<[u8; 32]>,
}

pub struct EncryptedAuditStream {
    /// The transfer's own viewing key.
    pub eph_u: [u8; 32],
    pub envelope: Vec<u8>,
    /// `32 m` bytes, key `i` at its own counter, then the voucher's sealed key on a vouched stream.
    pub keys: Vec<u8>,
}

impl AuditStreamEncryptor<'_> {
    /// The salt separates a resend, the viewing key repeats under one first nullifier.
    pub fn encrypt(self, auditor_pk: &X25519Pubkey) -> Result<EncryptedAuditStream, AuditError> {
        let Self {
            layout,
            tx_viewing_key,
            salt,
            real_inputs,
            evidence,
            recipient_keys,
            voucher,
        } = self;
        let layout = layout.checked().map_err(|_| AuditError::DisclosureLayout)?;
        if recipient_keys.len() != layout.outputs || voucher.is_some() != layout.vouched {
            return Err(AuditError::DisclosureLayout);
        }
        let key = X25519Keypair::from_bytes(&tx_viewing_key.secret_bytes());
        let stream = salted_stream(
            &*encryption_secret(&key, auditor_pk)?,
            salt,
            AUDIT_STREAM_LABEL,
        )?;
        let mut plaintext = AuditCiphertext {
            tx_viewing_secret: *tx_viewing_key.secret_bytes(),
            real_inputs,
            evidence,
        };
        let mut envelope = plaintext.encode();
        plaintext.tx_viewing_secret.zeroize();
        // The opener's checks hold on the seal, a seal off its layout never leaves the wallet.
        let checked = AuditCiphertext::decode(&envelope, layout).map(|mut opened| {
            opened.tx_viewing_secret.zeroize();
        });
        if checked.is_err() || envelope.len() != layout.envelope().len {
            envelope.zeroize();
            return Err(AuditError::DisclosureLayout);
        }
        stream.apply_at(STREAM_FIRST_COUNTER, &mut envelope);
        let mut keys = encode_recipient_keys(&recipient_keys);
        for (slot, key) in keys.as_chunks_mut::<32>().0.iter_mut().enumerate() {
            stream.apply_at(layout.recipient_key(slot).start_counter, key);
        }
        if let Some(mut voucher) = voucher {
            stream.apply_at(layout.voucher().start_counter, &mut voucher);
            keys.extend_from_slice(&voucher);
        }
        Ok(EncryptedAuditStream {
            eph_u: tx_viewing_key.pubkey().u(),
            envelope: core::mem::take(&mut *envelope),
            keys,
        })
    }
}

/// The published envelope, its plaintext reads the rest of the stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AuditStreamCiphertext<'a> {
    pub eph_u: [u8; 32],
    pub salt: &'a [u8; 16],
    pub ciphertext: &'a [u8],
}

pub(crate) struct DecryptedAudit {
    pub tx_viewing_key: ViewingKey,
    /// `R`, the spent notes.
    pub real_inputs: u8,
    pub evidence: AuditEvidence,
    layout: AuditStreamLayout,
    stream: RingStream,
}

impl AuditStreamCiphertext<'_> {
    /// The circuit seals the clamped encoding, an unclamped alias of the same key is refused.
    pub(crate) fn decrypt(
        &self,
        auditor: &X25519Keypair,
        layout: AuditStreamLayout,
    ) -> Result<DecryptedAudit, AuditError> {
        let secret = decryption_secret(auditor, &X25519Pubkey::from_u(self.eph_u)?)?;
        let stream = salted_stream(&secret, self.salt, AUDIT_STREAM_LABEL)?;
        self.decode(stream, layout)
    }

    /// The transaction key reads the stream it seals, the wrong `auditor_pk` decrypts noise.
    pub(crate) fn decrypt_stream(
        &self,
        tx_viewing_key: &ViewingKey,
        auditor_pk: &X25519Pubkey,
        layout: AuditStreamLayout,
    ) -> Result<DecryptedAudit, AuditError> {
        if tx_viewing_key.pubkey().u() != self.eph_u {
            return Err(AuditError::TxViewingKeyMismatch);
        }
        let key = X25519Keypair::from_bytes(&tx_viewing_key.secret_bytes());
        let stream = salted_stream(
            &*encryption_secret(&key, auditor_pk)?,
            self.salt,
            AUDIT_STREAM_LABEL,
        )?;
        self.decode(stream, layout)
    }

    fn decode(
        &self,
        stream: RingStream,
        layout: AuditStreamLayout,
    ) -> Result<DecryptedAudit, AuditError> {
        let mut plaintext = Zeroizing::new(self.ciphertext.to_vec());
        stream.apply_at(STREAM_FIRST_COUNTER, &mut plaintext);
        let mut envelope =
            AuditCiphertext::decode(&plaintext, layout).map_err(|_| AuditError::DisclosureField)?;
        let tx_viewing_key = ViewingKey::from_canonical_bytes(&envelope.tx_viewing_secret)
            .map_err(|_| AuditError::NonCanonicalViewingKey);
        envelope.tx_viewing_secret.zeroize();
        let tx_viewing_key = tx_viewing_key?;
        if tx_viewing_key.pubkey().u() != self.eph_u {
            return Err(AuditError::TxViewingKeyMismatch);
        }
        check_evidence(&envelope.evidence)?;
        Ok(DecryptedAudit {
            tx_viewing_key,
            real_inputs: envelope.real_inputs,
            evidence: core::mem::replace(&mut envelope.evidence, AuditEvidence::None),
            layout,
            stream,
        })
    }
}

impl DecryptedAudit {
    /// `ciphertext` is the message's key region, key `i` names slot `i`'s recipient.
    pub(crate) fn recipient_keys(
        &self,
        ciphertext: &[u8],
    ) -> Result<Vec<X25519Pubkey>, AuditError> {
        let mut plaintext = Zeroizing::new(self.split_keys(ciphertext)?.slots.to_vec());
        for (slot, key) in plaintext.as_chunks_mut::<32>().0.iter_mut().enumerate() {
            self.decrypt_region(self.layout.recipient_key(slot), key)?;
        }
        decode_recipient_keys(&plaintext, self.layout)
            .map_err(|_| AuditError::DisclosureField)?
            .into_iter()
            .map(|key| X25519Pubkey::from_u(key).map_err(|_| AuditError::DisclosureField))
            .collect()
    }

    /// The Ed25519 key the proof verified the vouch under, `None` off a vouched frame.
    pub(crate) fn voucher(&self, ciphertext: &[u8]) -> Result<Option<[u8; 32]>, AuditError> {
        self.split_keys(ciphertext)?
            .voucher
            .copied()
            .map(|mut key| {
                self.decrypt_region(self.layout.voucher(), &mut key)?;
                Ok(key)
            })
            .transpose()
    }

    fn split_keys<'a>(&self, ciphertext: &'a [u8]) -> Result<SealedKeys<'a>, AuditError> {
        self.layout
            .split_keys(ciphertext)
            .ok_or(AuditError::DisclosureLayout)
    }

    fn decrypt_region(&self, region: StreamRegion, bytes: &mut [u8]) -> Result<(), AuditError> {
        if bytes.len() != region.len {
            return Err(AuditError::DisclosureLayout);
        }
        self.stream.apply_at(region.start_counter, bytes);
        Ok(())
    }
}

/// Refuses an opening the proof cannot have bound.
fn check_evidence(evidence: &AuditEvidence) -> Result<(), AuditError> {
    match evidence {
        AuditEvidence::None => Ok(()),
        AuditEvidence::Entry { inputs, .. } => inputs.iter().try_for_each(|input| {
            canonical(input.nullifier_pk)?;
            canonical(input.input_commitment).map(drop)
        }),
    }
}

pub(crate) fn canonical(field: [u8; 32]) -> Result<[u8; 32], AuditError> {
    is_canonical_bn254_scalar_be(&field)
        .then_some(field)
        .ok_or(AuditError::DisclosureField)
}

#[cfg(test)]
mod tests;
