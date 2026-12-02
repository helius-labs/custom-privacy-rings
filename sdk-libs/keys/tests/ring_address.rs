//! `test-vectors/wallet/ring_address.json` pins the `zolana:` payment request form for every
//! implementation, the ignored `print_ring_address_vectors` regenerates it.

use custom_ring_interface::stream::slot_tag;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use solana_address::Address;
use spr_interface::ZERO_NULLIFIER_PUBKEY;
use spr_keypair::{ShieldedAddress, ShieldedKeypair, SigningKey, ViewingKey};
use zolana_ring_keys::{RingAddress, RingKeyError, RingPaymentRequest};

const RING_ADDRESS_CHECKSUM_DOMAIN: &[u8] = b"zolana/ring-addr";

const VECTORS_JSON: &str = include_str!("../../../test-vectors/wallet/ring_address.json");

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct RingAddressVectors {
    valid: Vec<ValidCase>,
    rejected: Vec<RejectedCase>,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct ValidCase {
    name: String,
    uri: String,
    recipient: String,
    ring_program_id: String,
    list_salt: Option<String>,
    amount: Option<String>,
    mint: Option<String>,
    label: Option<String>,
    tag: Option<String>,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct RejectedCase {
    name: String,
    uri: String,
    error: String,
}

const RING: Address = Address::new_from_array([0x11; 32]);

const LIST_SALT: [u8; 32] = [0x07; 32];

fn viewing_key() -> ViewingKey {
    ViewingKey::from_bytes(&[0x21; 32])
}

/// The wallet's signing and nullifier keys beside its viewing key.
fn fixture_address() -> RingAddress {
    let wallet = ShieldedKeypair::from_keypair(SigningKey::from_ed25519_bytes(&[7u8; 32]))
        .unwrap()
        .shielded_address()
        .unwrap();
    RingAddress {
        recipient: ShieldedAddress {
            viewing_pubkey: viewing_key().pubkey(),
            ..wallet
        },
        ring_program_id: RING,
    }
}

fn fixture_request() -> RingPaymentRequest {
    RingPaymentRequest::new(fixture_address())
}

fn valid_case(name: &str, request: &RingPaymentRequest) -> ValidCase {
    ValidCase {
        name: name.into(),
        uri: request.to_string(),
        recipient: hex::encode(request.address.recipient.to_bytes()),
        ring_program_id: request.address.ring_program_id.to_string(),
        list_salt: request.list_salt.map(hex::encode),
        amount: request.amount.map(|amount| amount.to_string()),
        mint: request.mint.map(|mint| mint.to_string()),
        label: request.label.clone(),
        tag: request.tag.map(hex::encode),
    }
}

/// `payload` with its checksum recomputed over the bytes before it.
fn with_checksum(mut payload: Vec<u8>) -> Vec<u8> {
    let body_len = payload.len() - 4;
    let digest = Sha256::new()
        .chain_update(RING_ADDRESS_CHECKSUM_DOMAIN)
        .chain_update(&payload[..body_len])
        .finalize();
    payload[body_len..].copy_from_slice(&digest[..4]);
    payload
}

/// A key error names the keypair variant, the name every implementation shares.
fn variant_name(error: RingKeyError) -> String {
    let debug = match error {
        RingKeyError::Keypair(error) => format!("{error:?}"),
        error => format!("{error:?}"),
    };
    debug.split('(').next().unwrap_or(&debug).to_string()
}

fn compute() -> RingAddressVectors {
    let bare = fixture_request();
    let full = RingPaymentRequest {
        address: bare.address.clone(),
        amount: Some(1_500_000),
        mint: Some(Address::new_from_array([0x33; 32])),
        label: Some("Coffee & cake ☕ 100%".into()),
        tag: None,
        list_salt: None,
    };
    let labelled = RingPaymentRequest {
        address: bare.address.clone(),
        amount: None,
        mint: None,
        label: Some("rent".into()),
        tag: None,
        list_salt: None,
    };
    let tagged = RingPaymentRequest {
        address: bare.address.clone(),
        amount: None,
        mint: None,
        label: None,
        tag: Some(slot_tag([0x5a; 32])),
        list_salt: None,
    };
    let salted = bare.clone().with_list_salt(LIST_SALT);
    let valid = vec![
        valid_case("bare", &bare),
        valid_case("amount_mint_label", &full),
        valid_case("label_only", &labelled),
        valid_case("request_tag", &tagged),
        valid_case("request_list_salt", &salted),
    ];

    let address = &bare.address;
    let base58 = address.to_base58();
    let payload = bs58::decode(&base58).into_vec().unwrap();
    let tag = hex::encode([0u8; 32]);
    let uri = |payload: &[u8]| format!("zolana:{}", bs58::encode(payload).into_string());
    let mut bad_checksum = payload.clone();
    *bad_checksum.last_mut().unwrap() ^= 1;
    let mut bad_viewing_key = payload.clone();
    bad_viewing_key[34 + 32] = 5;
    let salt_b58 = bs58::encode(LIST_SALT).into_string();
    let rejected = vec![
        ("missing_scheme", base58.clone()),
        ("non_base58", format!("zolana:0{}", &base58[1..])),
        ("short_payload", uri(&payload[..payload.len() - 1])),
        ("long_payload", uri(&[payload.as_slice(), &[0]].concat())),
        ("bad_checksum", uri(&bad_checksum)),
        ("bad_viewing_key", uri(&with_checksum(bad_viewing_key))),
        (
            "zero_list_salt",
            format!("{bare}?list_salt={}", bs58::encode([0u8; 32]).into_string()),
        ),
        (
            "non_canonical_list_salt",
            format!(
                "{bare}?list_salt={}",
                bs58::encode([0xff; 32]).into_string()
            ),
        ),
        (
            "short_list_salt",
            format!(
                "{bare}?list_salt={}",
                bs58::encode([0x07; 31]).into_string()
            ),
        ),
        (
            "duplicate_list_salt",
            format!("{bare}?list_salt={salt_b58}&list_salt={salt_b58}"),
        ),
        ("hex_tag", format!("zolana:{base58}?tag={tag}")),
        (
            "short_tag",
            format!("{bare}?tag={}", bs58::encode([0x5a; 31]).into_string()),
        ),
        (
            "deposit_tag_key",
            format!("zolana:{base58}?deposit_tag={tag}"),
        ),
        ("unknown_query_key", format!("{bare}?memo=hi")),
        ("duplicate_query_key", format!("{bare}?amount=1&amount=2")),
        ("fractional_amount", format!("{bare}?amount=1.5")),
        ("signed_amount", format!("{bare}?amount=+1")),
        ("bad_mint", format!("{bare}?mint=notAnAddress")),
        ("bad_label_escape", format!("{bare}?label=%zz")),
    ]
    .into_iter()
    .map(|(name, uri)| RejectedCase {
        name: name.into(),
        error: variant_name(uri.parse::<RingPaymentRequest>().unwrap_err()),
        uri,
    })
    .collect();
    RingAddressVectors { valid, rejected }
}

#[test]
fn shared_vectors_match() {
    let committed: RingAddressVectors = serde_json::from_str(VECTORS_JSON).unwrap();
    assert_eq!(committed, compute());
    for case in &committed.valid {
        let request: RingPaymentRequest = case.uri.parse().unwrap();
        assert_eq!(request.to_string(), case.uri, "{}", case.name);
        assert_eq!(
            hex::encode(request.address.recipient.to_bytes()),
            case.recipient
        );
        assert_eq!(
            request.address.ring_program_id.to_string(),
            case.ring_program_id
        );
        assert_eq!(request.list_salt.map(hex::encode), case.list_salt);
        assert_eq!(
            request.address,
            RingAddress::from_base58(&request.address.to_base58()).unwrap()
        );
    }
    let expected_errors = [
        ("missing_scheme", "InvalidRingAddressScheme"),
        ("non_base58", "InvalidRingAddressBase58"),
        ("short_payload", "InvalidRingAddressLength"),
        ("long_payload", "InvalidRingAddressLength"),
        ("bad_checksum", "InvalidRingAddressChecksum"),
        ("bad_viewing_key", "InvalidPublicKey"),
        ("zero_list_salt", "InvalidRingAddressListSalt"),
        ("non_canonical_list_salt", "InvalidRingAddressListSalt"),
        ("short_list_salt", "InvalidRingAddressListSalt"),
        ("duplicate_list_salt", "DuplicateRingPaymentKey"),
        ("hex_tag", "InvalidRingPaymentTag"),
        ("short_tag", "InvalidRingPaymentTag"),
        ("deposit_tag_key", "UnknownRingPaymentKey"),
        ("unknown_query_key", "UnknownRingPaymentKey"),
        ("duplicate_query_key", "DuplicateRingPaymentKey"),
        ("fractional_amount", "InvalidRingPaymentAmount"),
        ("signed_amount", "InvalidRingPaymentAmount"),
        ("bad_mint", "InvalidRingPaymentMint"),
        ("bad_label_escape", "InvalidRingPaymentLabel"),
    ];
    assert_eq!(committed.rejected.len(), expected_errors.len());
    for (case, (name, error)) in committed.rejected.iter().zip(expected_errors) {
        assert_eq!((case.name.as_str(), case.error.as_str()), (name, error));
    }
}

#[test]
fn a_zero_key_address_accepts_no_list_salt_on_payment_requests() {
    let mut recipient = fixture_address().recipient;
    recipient.nullifier_pubkey = ZERO_NULLIFIER_PUBKEY;
    let zero_key = RingAddress {
        recipient,
        ring_program_id: RING,
    };
    assert_eq!(
        RingAddress::from_base58(&zero_key.to_base58()).unwrap(),
        zero_key
    );
    let salted = RingPaymentRequest::new(zero_key).with_list_salt(LIST_SALT);
    assert_eq!(
        salted
            .to_string()
            .parse::<RingPaymentRequest>()
            .unwrap_err(),
        RingKeyError::InvalidRingAddressListSalt
    );
}

#[test]
fn request_round_trips_every_field() {
    let request = RingPaymentRequest {
        address: fixture_address(),
        amount: Some(u64::MAX),
        mint: Some(Address::new_from_array([0x44; 32])),
        label: Some("a=b&c?d/é".into()),
        tag: Some(slot_tag([0x5a; 32])),
        list_salt: Some(LIST_SALT),
    };
    assert_eq!(
        request.to_string().parse::<RingPaymentRequest>().unwrap(),
        request
    );
}

#[test]
fn a_request_prints_none_of_its_recipient_keys() {
    let request = fixture_request();
    let address = &request.address;
    for printed in [format!("{address:?}"), format!("{request:?}")] {
        for key in [
            format!("{:?}", address.recipient.viewing_pubkey),
            format!("{:?}", address.recipient.signing_pubkey),
        ] {
            assert!(!printed.contains(&key), "{printed}");
        }
    }
}

#[test]
#[ignore = "regenerates test-vectors/wallet/ring_address.json; run with --nocapture and commit the output"]
fn print_ring_address_vectors() {
    println!("{}", serde_json::to_string_pretty(&compute()).unwrap());
}
