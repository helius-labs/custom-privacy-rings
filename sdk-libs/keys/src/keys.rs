use core::ops::Range;
use std::borrow::Cow;

use crate::DeliveredSlot;
use crate::SlotSecret;
use custom_ring_interface::stream::slot_tag;
use spr_interface::ZERO_NULLIFIER_PUBKEY;
use spr_keypair::{
    constants::BLINDING_LEN,
    shielded::{ShieldedAddress, ShieldedKeypair},
    viewing_key::{Salt, ViewTag},
    KeypairError, NullifierKey, ViewingKey, X25519Pubkey,
};
use spr_transaction::{
    DecryptRequest, DeriveRequest, LocalShieldedKeys, ShieldedKeys, TransactionError,
    TransactionKeyRequest,
};
use zeroize::Zeroizing;

use crate::RingKeyError;

pub fn checked_viewing_key(key: X25519Pubkey) -> Result<X25519Pubkey, KeypairError> {
    custom_ring_interface::is_contributory_viewing_u(&key.u())
        .then_some(key)
        .ok_or(KeypairError::NonContributoryKey)
}

pub fn zero_nullifier_key() -> NullifierKey {
    NullifierKey::from_secret([0u8; BLINDING_LEN])
}

pub fn resolve_nullifier_key<'a>(
    nullifier_pubkey: Option<&[u8; 32]>,
    enrolled: Option<&'a NullifierKey>,
) -> Option<Cow<'a, NullifierKey>> {
    match nullifier_pubkey {
        Some(pubkey) if *pubkey == ZERO_NULLIFIER_PUBKEY => Some(Cow::Owned(zero_nullifier_key())),
        Some(pubkey) => enrolled
            .filter(|key| key.pubkey().ok().as_ref() == Some(pubkey))
            .map(Cow::Borrowed),
        None => enrolled.map(Cow::Borrowed),
    }
}

/// The public context of one delivered ring output slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingDeliveryRequest {
    pub viewing_pubkey: X25519Pubkey,
    pub tx_viewing_pk: X25519Pubkey,
    pub salt: Salt,
    pub output_index: u32,
    pub first_nullifier: [u8; 32],
}

/// The spec's tags a wallet derives by index, `zolana/docs/spec.md` View Tags.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ViewTagStream {
    /// On the first slot of a frame sealed to the wallet's own key.
    Sender,
    Request,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewTagRequest {
    pub viewing_pubkey: X25519Pubkey,
    pub stream: ViewTagStream,
    pub indices: Range<u64>,
}

/// The ring derivations of a key holder, no viewing key or agreement output leaves it.
pub trait RingKeys {
    /// One CRDS slot secret per request, one agreement per run of one key and transaction.
    fn ring_delivery_secrets(
        &self,
        requests: &[RingDeliveryRequest],
    ) -> Result<Vec<Zeroizing<[u8; 32]>>, RingKeyError>;

    /// Per request one tag per index, at the width a ring slot publishes.
    fn view_tags(&self, requests: &[ViewTagRequest]) -> Result<Vec<Vec<ViewTag>>, RingKeyError>;
}

/// One identity under its current and every retired viewing key, a note sealed to any of them opens here.
#[must_use]
#[derive(Clone)]
pub struct RotatingRingKeys {
    local: LocalShieldedKeys,
    /// The current key first.
    viewing: Vec<ViewingKey>,
    /// The identity key, `list_tag` is final so a rotation keeps the salt.
    list_root: ViewingKey,
    address: ShieldedAddress,
    nullifier: NullifierKey,
}

impl RotatingRingKeys {
    pub fn new(identity: &ShieldedKeypair) -> Result<Self, RingKeyError> {
        Self::holding(
            identity.shielded_address()?,
            vec![identity.viewing_key.clone()],
            identity.viewing_key.clone(),
            identity.nullifier_key.clone(),
        )
    }

    /// The wallet's stored keys, a note sealed to any of them opens here.
    pub fn with_retired(self, retired: Vec<ViewingKey>) -> Result<Self, RingKeyError> {
        let mut viewing = self.viewing;
        viewing.extend(retired);
        Self::holding(self.address, viewing, self.list_root, self.nullifier)
    }

    /// `next` becomes current and the earlier keys stay held.
    pub fn rotate(self, next: ViewingKey) -> Result<Self, RingKeyError> {
        let address = ShieldedAddress {
            viewing_pubkey: next.pubkey(),
            ..self.address
        };
        let mut viewing = vec![next];
        viewing.extend(self.viewing);
        Self::holding(address, viewing, self.list_root, self.nullifier)
    }

    fn holding(
        address: ShieldedAddress,
        viewing: Vec<ViewingKey>,
        list_root: ViewingKey,
        nullifier: NullifierKey,
    ) -> Result<Self, RingKeyError> {
        let local = LocalShieldedKeys::new(address, viewing.clone(), nullifier.clone())
            .map_err(|_| RingKeyError::UnknownViewingKey)?;
        Ok(Self {
            local,
            viewing,
            list_root,
            address,
            nullifier,
        })
    }

    /// A rotation keeps it, a wallet's stored state stays keyed by it.
    pub fn identity_viewing_pubkey(&self) -> X25519Pubkey {
        self.list_root.pubkey()
    }

    pub(crate) const fn list_root(&self) -> &ViewingKey {
        &self.list_root
    }
}

impl ShieldedKeys for RotatingRingKeys {
    fn address(&self) -> Result<ShieldedAddress, TransactionError> {
        Ok(self.address)
    }

    fn viewing_public_keys(&self) -> Vec<X25519Pubkey> {
        self.local.viewing_public_keys()
    }

    fn decrypt(&self, requests: &[DecryptRequest<'_>]) -> Result<Vec<Vec<u8>>, TransactionError> {
        self.local.decrypt(requests)
    }

    fn derive(&self, requests: &[DeriveRequest]) -> Result<Vec<[u8; 32]>, TransactionError> {
        self.local.derive(requests)
    }

    fn transaction_keys(
        &self,
        requests: &[TransactionKeyRequest],
    ) -> Result<Vec<ViewingKey>, TransactionError> {
        self.local.transaction_keys(requests)
    }
}

/// Finds the secret a request names, every derivation below stays inside the holder.
pub(crate) trait HeldKeys {
    fn held(&self, pubkey: &X25519Pubkey) -> Result<&ViewingKey, RingKeyError>;
}

impl HeldKeys for ShieldedKeypair {
    fn held(&self, pubkey: &X25519Pubkey) -> Result<&ViewingKey, RingKeyError> {
        (self.viewing_key.pubkey() == *pubkey)
            .then_some(&self.viewing_key)
            .ok_or(RingKeyError::UnknownViewingKey)
    }
}

impl HeldKeys for RotatingRingKeys {
    fn held(&self, pubkey: &X25519Pubkey) -> Result<&ViewingKey, RingKeyError> {
        self.viewing
            .iter()
            .find(|key| key.pubkey() == *pubkey)
            .ok_or(RingKeyError::UnknownViewingKey)
    }
}

impl RingKeys for ShieldedKeypair {
    fn ring_delivery_secrets(
        &self,
        requests: &[RingDeliveryRequest],
    ) -> Result<Vec<Zeroizing<[u8; 32]>>, RingKeyError> {
        delivery_secrets(self, requests)
    }

    fn view_tags(&self, requests: &[ViewTagRequest]) -> Result<Vec<Vec<ViewTag>>, RingKeyError> {
        view_tags(self, requests)
    }
}

impl RingKeys for RotatingRingKeys {
    fn ring_delivery_secrets(
        &self,
        requests: &[RingDeliveryRequest],
    ) -> Result<Vec<Zeroizing<[u8; 32]>>, RingKeyError> {
        delivery_secrets(self, requests)
    }

    fn view_tags(&self, requests: &[ViewTagRequest]) -> Result<Vec<Vec<ViewTag>>, RingKeyError> {
        view_tags(self, requests)
    }
}

fn delivery_secrets<H: HeldKeys>(
    holder: &H,
    requests: &[RingDeliveryRequest],
) -> Result<Vec<Zeroizing<[u8; 32]>>, RingKeyError> {
    let mut agreements = Agreements::new(holder);
    requests
        .iter()
        .map(|request| {
            let agreement = agreements.resolve(&request.viewing_pubkey, &request.tx_viewing_pk)?;
            Ok(Zeroizing::new(
                *slot_secret(
                    agreement,
                    &request.tx_viewing_pk,
                    &request.viewing_pubkey,
                    &request.salt,
                    request.output_index,
                    &request.first_nullifier,
                )?
                .as_bytes(),
            ))
        })
        .collect()
}

fn view_tags<H: HeldKeys>(
    holder: &H,
    requests: &[ViewTagRequest],
) -> Result<Vec<Vec<ViewTag>>, RingKeyError> {
    requests
        .iter()
        .map(|request| {
            let key = holder.held(&request.viewing_pubkey)?;
            let indices = request.indices.clone();
            let tags: Result<Vec<ViewTag>, KeypairError> = match request.stream {
                ViewTagStream::Sender => indices
                    .map(|index| key.get_sender_view_tag(index))
                    .collect(),
                ViewTagStream::Request => indices
                    .map(|index| key.get_recipient_request_view_tag(index))
                    .collect(),
            };
            Ok(tags?.into_iter().map(slot_tag).collect())
        })
        .collect()
}

/// Holds the latest agreement, a run of one key and transaction computes it once.
struct Agreements<'a, H> {
    holder: &'a H,
    latest: Option<(X25519Pubkey, X25519Pubkey, Zeroizing<[u8; 32]>)>,
    #[cfg(test)]
    computed: usize,
}

impl<'a, H: HeldKeys> Agreements<'a, H> {
    fn new(holder: &'a H) -> Self {
        Self {
            holder,
            latest: None,
            #[cfg(test)]
            computed: 0,
        }
    }

    fn resolve(
        &mut self,
        viewing_pubkey: &X25519Pubkey,
        tx_viewing_pk: &X25519Pubkey,
    ) -> Result<&[u8; 32], RingKeyError> {
        let current = matches!(
            &self.latest,
            Some((key, tx, _)) if key == viewing_pubkey && tx == tx_viewing_pk
        );
        if !current {
            let agreement = Zeroizing::new(self.holder.held(viewing_pubkey)?.ecdh(tx_viewing_pk)?);
            self.latest = Some((*viewing_pubkey, *tx_viewing_pk, agreement));
            #[cfg(test)]
            {
                self.computed += 1;
            }
        }
        match &self.latest {
            Some((_, _, agreement)) => Ok(agreement),
            None => Err(RingKeyError::UnknownViewingKey),
        }
    }
}

fn slot_secret(
    agreement: &[u8; 32],
    tx_viewing_pk: &X25519Pubkey,
    viewing_pubkey: &X25519Pubkey,
    salt: &Salt,
    output_index: u32,
    first_nullifier: &[u8; 32],
) -> Result<SlotSecret, RingKeyError> {
    Ok(DeliveredSlot {
        agreement,
        tx_viewing_pk: tx_viewing_pk.as_bytes(),
        recipient_viewing_pk: viewing_pubkey.as_bytes(),
        salt,
        output_index,
        first_nullifier,
    }
    .secret()?)
}

#[cfg(test)]
mod tests {
    use spr_keypair::SigningKey;

    use super::*;

    fn keypair() -> ShieldedKeypair {
        ShieldedKeypair::from_keypair(SigningKey::from_ed25519_bytes(&[3; 32])).unwrap()
    }

    fn tags(
        holder: &impl RingKeys,
        viewing_pubkey: X25519Pubkey,
        stream: ViewTagStream,
    ) -> Result<Vec<ViewTag>, RingKeyError> {
        let mut answers = holder.view_tags(&[ViewTagRequest {
            viewing_pubkey,
            stream,
            indices: 3..5,
        }])?;
        Ok(answers.remove(0))
    }

    #[test]
    fn each_stream_answers_the_spec_tag_at_the_ring_width() {
        let holder = keypair();
        let key = &holder.viewing_key;
        let published = |tag: Result<ViewTag, KeypairError>| slot_tag(tag.unwrap());
        let expected = [
            (
                ViewTagStream::Sender,
                [3, 4].map(|index| published(key.get_sender_view_tag(index))),
            ),
            (
                ViewTagStream::Request,
                [3, 4].map(|index| published(key.get_recipient_request_view_tag(index))),
            ),
        ];
        for (stream, expected) in expected {
            let answered = tags(&holder, key.pubkey(), stream).unwrap();
            assert_eq!(answered, expected, "{stream:?}");
            assert!(answered.iter().all(|tag| tag[..24] == [0; 24]));
        }
    }

    #[test]
    fn a_tag_request_under_a_key_the_holder_lacks_is_refused() {
        let holder = keypair();
        let other = ViewingKey::new().pubkey();
        assert_eq!(
            tags(&holder, other, ViewTagStream::Sender).err(),
            Some(RingKeyError::UnknownViewingKey)
        );
    }

    #[test]
    fn one_agreement_serves_every_slot_of_one_transaction_and_key() {
        let holder = keypair();
        let viewing_pubkey = holder.viewing_key.pubkey();
        let (first, second) = (ViewingKey::new().pubkey(), ViewingKey::new().pubkey());
        let mut agreements = Agreements::new(&holder);
        for tx in [first, first, first, second, second] {
            agreements.resolve(&viewing_pubkey, &tx).unwrap();
        }
        assert_eq!(agreements.computed, 2);
    }

    #[test]
    fn zero_and_enrolled_nullifier_key_resolution() {
        let zero = zero_nullifier_key();
        assert_eq!(zero.pubkey().unwrap(), ZERO_NULLIFIER_PUBKEY);

        let enrolled = NullifierKey::from_secret([7u8; BLINDING_LEN]);
        let enrolled_pk = enrolled.pubkey().unwrap();
        let other_pk = NullifierKey::from_secret([9u8; BLINDING_LEN])
            .pubkey()
            .unwrap();
        let utxo_hash = [1u8; 32];
        let blinding = [2u8; 32];

        for supplied in [None, Some(&enrolled)] {
            let resolved = resolve_nullifier_key(Some(&ZERO_NULLIFIER_PUBKEY), supplied).unwrap();
            assert_eq!(
                resolved.nullifier(&utxo_hash, &blinding).unwrap(),
                zero.nullifier(&utxo_hash, &blinding).unwrap()
            );
        }

        let matched = resolve_nullifier_key(Some(&enrolled_pk), Some(&enrolled)).unwrap();
        assert_eq!(
            matched.nullifier(&utxo_hash, &blinding).unwrap(),
            enrolled.nullifier(&utxo_hash, &blinding).unwrap()
        );
        assert!(resolve_nullifier_key(Some(&other_pk), Some(&enrolled)).is_none());
        assert!(resolve_nullifier_key(Some(&enrolled_pk), None).is_none());

        let fallback = resolve_nullifier_key(None, Some(&enrolled)).unwrap();
        assert_eq!(
            fallback.nullifier(&utxo_hash, &blinding).unwrap(),
            enrolled.nullifier(&utxo_hash, &blinding).unwrap()
        );
        assert!(resolve_nullifier_key(None, None).is_none());
    }

    #[test]
    fn a_rotated_holder_answers_under_each_key_and_refuses_another() {
        let identity = keypair();
        let old = identity.viewing_key.pubkey();
        let rotated = RotatingRingKeys::new(&identity)
            .unwrap()
            .rotate(ViewingKey::new())
            .unwrap();
        let current = rotated.address().unwrap().viewing_pubkey;
        assert_ne!(current, old);
        assert_eq!(rotated.viewing_public_keys(), [current, old]);
        let under = |key| tags(&rotated, key, ViewTagStream::Sender);
        assert_ne!(under(old).unwrap(), under(current).unwrap());
        assert_eq!(
            under(ViewingKey::new().pubkey()).err(),
            Some(RingKeyError::UnknownViewingKey)
        );
    }
}
