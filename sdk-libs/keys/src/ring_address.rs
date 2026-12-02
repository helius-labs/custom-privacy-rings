//! An anonymous ring member's address and its `zolana:` payment request form.

use std::{fmt, str::FromStr};

use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use sha2::{Digest, Sha256};
use solana_address::Address;
use spr_hasher::primitives::is_canonical_bn254_scalar_be;
use spr_interface::ZERO_NULLIFIER_PUBKEY;
use spr_keypair::{
    shielded::{ShieldedAddress, SHIELDED_ADDRESS_LEN},
    viewing_key::ViewTag,
};
use spr_transaction::ShieldedKeys;
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::RingKeyError;

const RING_ADDRESS_CHECKSUM_DOMAIN: &[u8] = b"zolana/ring-addr";

pub const RING_PAYMENT_SCHEME: &str = "zolana:";

const CHECKSUM_LEN: usize = 4;

const LIST_SALT_LEN: usize = 32;

/// `recipient ‖ ring_program_id`.
const BODY_LEN: usize = SHIELDED_ADDRESS_LEN + 32;

const RING_ADDRESS_PAYLOAD_LEN: usize = BODY_LEN + CHECKSUM_LEN;

/// RFC 3986 unreserved characters stay literal, everything else is percent-encoded.
const LABEL_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

#[derive(Clone, PartialEq, Eq)]
pub struct RingAddress {
    pub recipient: ShieldedAddress,
    pub ring_program_id: Address,
}

crate::redacted_debug!(RingAddress {
    shown: [ring_program_id],
    hidden: [recipient],
});

impl RingAddress {
    /// The holder's current viewing key, a rotated holder names its newest.
    pub fn enrolled<H: ShieldedKeys + ?Sized>(
        holder: &H,
        ring_program_id: Address,
    ) -> Result<Self, RingKeyError> {
        Ok(Self {
            recipient: holder.address()?,
            ring_program_id,
        })
    }

    /// `recipient ‖ ring_program_id ‖ checksum`.
    fn to_bytes(&self) -> [u8; RING_ADDRESS_PAYLOAD_LEN] {
        let mut bytes = [0u8; RING_ADDRESS_PAYLOAD_LEN];
        let (body, tail) = bytes.split_at_mut(BODY_LEN);
        let (recipient, program) = body.split_at_mut(SHIELDED_ADDRESS_LEN);
        recipient.copy_from_slice(&self.recipient.to_bytes());
        program.copy_from_slice(self.ring_program_id.as_array());
        tail.copy_from_slice(&checksum(body));
        bytes
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, RingKeyError> {
        let bytes: &[u8; RING_ADDRESS_PAYLOAD_LEN] = bytes
            .try_into()
            .map_err(|_| RingKeyError::InvalidRingAddressLength)?;
        let (body, checksum_bytes) = bytes.split_at(BODY_LEN);
        if *checksum_bytes != checksum(body) {
            return Err(RingKeyError::InvalidRingAddressChecksum);
        }
        let (recipient, program) = body
            .split_first_chunk::<SHIELDED_ADDRESS_LEN>()
            .ok_or(RingKeyError::InvalidRingAddressLength)?;
        let program: &[u8; 32] = program
            .try_into()
            .map_err(|_| RingKeyError::InvalidRingAddressLength)?;
        let recipient = ShieldedAddress::from_bytes(recipient)?;
        crate::checked_viewing_key(recipient.viewing_pubkey)?;
        Ok(Self {
            recipient,
            ring_program_id: Address::new_from_array(*program),
        })
    }

    pub fn to_base58(&self) -> String {
        bs58::encode(self.to_bytes()).into_string()
    }

    pub fn from_base58(text: &str) -> Result<Self, RingKeyError> {
        let mut bytes = [0u8; RING_ADDRESS_PAYLOAD_LEN];
        let len = bs58::decode(text)
            .onto(&mut bytes)
            .map_err(|error| match error {
                bs58::decode::Error::BufferTooSmall => RingKeyError::InvalidRingAddressLength,
                _ => RingKeyError::InvalidRingAddressBase58,
            })?;
        Self::from_bytes(&bytes[..len])
    }
}

/// The first 4 bytes of `SHA256(domain ‖ body)`.
fn checksum(body: &[u8]) -> [u8; CHECKSUM_LEN] {
    let digest = Sha256::new()
        .chain_update(RING_ADDRESS_CHECKSUM_DOMAIN)
        .chain_update(body)
        .finalize();
    core::array::from_fn(|i| digest[i])
}

/// `zolana:<address>?amount=&mint=&label=&tag=&list_salt=`, query parameters are unauthenticated.
#[derive(Clone, Eq)]
pub struct RingPaymentRequest {
    address: RingAddress,
    pub amount: Option<u64>,
    pub mint: Option<Address>,
    pub label: Option<String>,
    /// The recipient's request view tag, whoever reads it finds the payment.
    pub tag: Option<ViewTag>,
    list_salt: Option<Zeroizing<[u8; 32]>>,
}

crate::redacted_debug!(RingPaymentRequest {
    shown: [address, amount, mint, label],
    hidden: [tag, list_salt],
});

impl PartialEq for RingPaymentRequest {
    fn eq(&self, other: &Self) -> bool {
        self.address == other.address
            && self.amount == other.amount
            && self.mint == other.mint
            && self.label == other.label
            && self.tag == other.tag
            && match (self.list_salt(), other.list_salt()) {
                (Some(left), Some(right)) => left.ct_eq(right).into(),
                (None, None) => true,
                _ => false,
            }
    }
}

impl ZeroizeOnDrop for RingPaymentRequest {}

impl RingPaymentRequest {
    pub fn new(address: RingAddress) -> Self {
        Self {
            address,
            amount: None,
            mint: None,
            label: None,
            tag: None,
            list_salt: None,
        }
    }

    pub const fn address(&self) -> &RingAddress {
        &self.address
    }

    pub fn list_salt(&self) -> Option<&[u8; 32]> {
        self.list_salt.as_deref()
    }

    pub fn with_list_salt(mut self, list_salt: [u8; 32]) -> Result<Self, RingKeyError> {
        let salt = Zeroizing::new(list_salt);
        Self::check_list_salt(&self.address.recipient, &salt)?;
        self.list_salt = Some(salt);
        Ok(self)
    }

    pub fn check_list_salt(
        recipient: &ShieldedAddress,
        list_salt: &[u8; 32],
    ) -> Result<(), RingKeyError> {
        (recipient.nullifier_pubkey != ZERO_NULLIFIER_PUBKEY
            && bool::from(!list_salt.ct_eq(&[0; LIST_SALT_LEN]))
            && is_canonical_bn254_scalar_be(list_salt))
        .then_some(())
        .ok_or(RingKeyError::InvalidRingAddressListSalt)
    }
}

impl fmt::Display for RingPaymentRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(RING_PAYMENT_SCHEME)?;
        formatter.write_str(&self.address.to_base58())?;
        let mut separator = '?';
        let mut write = |key: &str, value: fmt::Arguments<'_>| -> fmt::Result {
            write!(formatter, "{separator}{key}={value}")?;
            separator = '&';
            Ok(())
        };
        if let Some(amount) = self.amount {
            write("amount", format_args!("{amount}"))?;
        }
        if let Some(mint) = &self.mint {
            write("mint", format_args!("{mint}"))?;
        }
        if let Some(label) = &self.label {
            write(
                "label",
                format_args!("{}", utf8_percent_encode(label, LABEL_ENCODE_SET)),
            )?;
        }
        if let Some(tag) = &self.tag {
            write("tag", format_args!("{}", bs58::encode(tag).into_string()))?;
        }
        if let Some(list_salt) = self.list_salt() {
            let encoded = Zeroizing::new(bs58::encode(list_salt).into_string());
            write("list_salt", format_args!("{}", *encoded))?;
        }
        Ok(())
    }
}

impl FromStr for RingPaymentRequest {
    type Err = RingKeyError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let rest = text
            .trim()
            .strip_prefix(RING_PAYMENT_SCHEME)
            .ok_or(RingKeyError::InvalidRingAddressScheme)?;
        let (address, query) = match rest.split_once('?') {
            Some((address, query)) => (address, Some(query)),
            None => (rest, None),
        };
        let address = RingAddress::from_base58(address)?;
        let (mut amount, mut mint, mut label, mut tag) = (None, None, None, None);
        let mut list_salt: Option<Zeroizing<[u8; LIST_SALT_LEN]>> = None;
        for part in query.into_iter().flat_map(|query| query.split('&')) {
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            match key {
                "amount" => replace_once(&mut amount, parse_amount(value)?)?,
                "mint" => replace_once(&mut mint, parse_mint(value)?)?,
                "label" => replace_once(&mut label, parse_label(value)?)?,
                "tag" => replace_once(&mut tag, parse_tag(value)?)?,
                "list_salt" => replace_once(&mut list_salt, parse_list_salt(value)?)?,
                _ => return Err(RingKeyError::UnknownRingPaymentKey),
            }
        }
        if let Some(salt) = &list_salt {
            Self::check_list_salt(&address.recipient, salt)?;
        }
        Ok(Self {
            address,
            amount,
            mint,
            label,
            tag,
            list_salt,
        })
    }
}

fn replace_once<T>(slot: &mut Option<T>, value: T) -> Result<(), RingKeyError> {
    if slot.replace(value).is_some() {
        return Err(RingKeyError::DuplicateRingPaymentKey);
    }
    Ok(())
}

fn parse_amount(value: &str) -> Result<u64, RingKeyError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(RingKeyError::InvalidRingPaymentAmount);
    }
    value
        .parse()
        .map_err(|_| RingKeyError::InvalidRingPaymentAmount)
}

fn parse_mint(value: &str) -> Result<Address, RingKeyError> {
    value
        .parse()
        .map_err(|_| RingKeyError::InvalidRingPaymentMint)
}

fn parse_tag(value: &str) -> Result<ViewTag, RingKeyError> {
    let mut tag = [0u8; 32];
    match bs58::decode(value).onto(&mut tag) {
        Ok(32) => Ok(tag),
        _ => Err(RingKeyError::InvalidRingPaymentTag),
    }
}

fn parse_list_salt(value: &str) -> Result<Zeroizing<[u8; LIST_SALT_LEN]>, RingKeyError> {
    let mut salt = Zeroizing::new([0u8; LIST_SALT_LEN]);
    match bs58::decode(value).onto(&mut *salt) {
        Ok(LIST_SALT_LEN) => Ok(salt),
        _ => Err(RingKeyError::InvalidRingAddressListSalt),
    }
}

/// `percent_decode_str` keeps a bare `%`, every escape must be two hex digits.
fn parse_label(value: &str) -> Result<String, RingKeyError> {
    let escapes_complete = value.split('%').skip(1).all(|after| {
        after.len() >= 2 && after.bytes().take(2).all(|byte| byte.is_ascii_hexdigit())
    });
    if !escapes_complete {
        return Err(RingKeyError::InvalidRingPaymentLabel);
    }
    percent_decode_str(value)
        .decode_utf8()
        .map(|label| label.into_owned())
        .map_err(|_| RingKeyError::InvalidRingPaymentLabel)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_escapes_everything_outside_the_unreserved_set() {
        let encoded = utf8_percent_encode("a b&c=d/é-._~!*'()", LABEL_ENCODE_SET).to_string();
        assert_eq!(encoded, "a%20b%26c%3Dd%2F%C3%A9-._~%21%2A%27%28%29");
        assert_eq!(parse_label(&encoded).unwrap(), "a b&c=d/é-._~!*'()");
    }

    #[test]
    fn label_rejects_incomplete_or_non_utf8_escapes() {
        for value in ["%", "%2", "%zz", "a%2", "%80"] {
            assert_eq!(
                parse_label(value).unwrap_err(),
                RingKeyError::InvalidRingPaymentLabel
            );
        }
    }

    #[test]
    fn amount_rejects_signs_blanks_and_overflow() {
        for value in ["", "+1", "-1", " 1", "1.0", "18446744073709551616"] {
            assert_eq!(
                parse_amount(value).unwrap_err(),
                RingKeyError::InvalidRingPaymentAmount
            );
        }
        assert_eq!(parse_amount("18446744073709551615").unwrap(), u64::MAX);
    }

    #[test]
    fn payment_request_clears_its_list_salt_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<RingPaymentRequest>();
    }
}
