//! Account layouts, instruction data, errors and statements of the custom ring
//! program, shared by the program, the SDKs and the services.
//!
//! # Reading guide
//!
//! For a reader who knows SPP and has not seen a ring. SPP verifies one proof and settles notes. A ring
//! adds a second proof over the same transaction. The ring program rebuilds that proof's statement from
//! its accounts and the frame, then forwards SPP's own data under the ring PDA's signature. Paths sit
//! under `program-libs/interface/src/` unless they say otherwise.
//!
//! 1. `docs/spec.md`, `docs/design.md`. Protocol specification, design decisions, and limitations.
//! 2. `accounts/state.rs`. The ring account, its pinned table, and the registries a frame may read.
//! 3. `accounts/member_registry.rs`, `accounts/storage.rs`, `accounts/tracking.rs`, `proof/auditor_key.rs`. The policy and tracking trees, the root history, zero grace, the floor and the auditor key check.
//! 4. `instructions/transact.rs`. The frame, each section named against SPP's `TransactIxData`.
//! 5. `proof/statement.rs`, `proof/domain.rs`. The statement in element order, with its Go twins.
//! 6. `proof/audit_stream.rs`, `proof/disclosure.rs`, `codec/output.rs`, `codec/stream.rs`. What the auditor and a recipient read of each slot, one proven record per slot.
//! 7. `proof/key_catalog.rs`, `proof/ring_keys.rs`, `proof/verification.rs`. The transfer shapes and the key serving each frame.
//! 8. `instructions/merge.rs`, `instructions/withdrawals.rs`, `instructions/anonymous_exit.rs`, `instructions/cosign.rs`. The other paths.
//!
//! Beside the crate, `program-libs/policy/src/rule_table/mod.rs` holds the rule table,
//! `program-libs/member-registry/src/lib.rs` the trees, `programs/storage/src/lib.rs` the program
//! that keeps their roots, `programs/custom-ring/src/instructions/transfer/processor.rs` the transfer's
//! entry point and `prover/circuits/transfer/transfer.go` its circuit.

#[path = "instructions/anonymous_exit.rs"]
mod anonymous_exit;
#[path = "proof/audit_stream.rs"]
mod audit_stream;
#[path = "proof/auditor_key.rs"]
mod auditor_key;
#[path = "codec/bytes.rs"]
pub mod bytes;
#[path = "instructions/cosign.rs"]
pub mod cosign;
#[path = "proof/disclosure.rs"]
mod disclosure;
#[path = "proof/domain.rs"]
pub mod domain;
#[path = "accounts/enrollment_intent.rs"]
mod enrollment_intent;
mod error;
#[path = "instructions/instruction.rs"]
mod instruction;
#[path = "proof/key_catalog.rs"]
pub mod key_catalog;
#[path = "accounts/member_registry.rs"]
mod member_registry;
#[path = "instructions/merge.rs"]
mod merge;
#[path = "codec/output.rs"]
mod output;
#[path = "accounts/owner_grant.rs"]
mod owner_grant;
#[path = "proof/ring_keys.rs"]
mod ring_keys;
#[path = "codec/spp.rs"]
mod spp;
#[path = "accounts/state.rs"]
mod state;
#[path = "proof/statement.rs"]
mod statement;
#[path = "accounts/storage.rs"]
pub mod storage;
#[path = "instructions/storage.rs"]
pub mod storage_instruction;
#[path = "codec/stream.rs"]
pub mod stream;
#[path = "accounts/tracking.rs"]
pub mod tracking;
#[path = "instructions/transact.rs"]
mod transact;
#[path = "instructions/transfer_approval.rs"]
mod transfer_approval;
#[path = "instructions/transfer_cpi.rs"]
pub mod transfer_cpi;
#[path = "instructions/transfer_layout.rs"]
mod transfer_layout;
#[cfg(feature = "verifying-keys")]
#[path = "proof/verification.rs"]
mod verification;
#[cfg(feature = "verifying-keys")]
mod verifying_keys;
#[path = "instructions/withdrawals.rs"]
mod withdrawals;

pub use anonymous_exit::{
    anonymous_party_identities, SettlementAccount, TokenAccountControl, TokenAccountState,
    ANONYMOUS_PARTIES,
};
pub use audit_stream::{
    AuditKey, AuditStreamLayout, RecordForm, RecordKind, StreamRegion, DEFAULT_INPUT_BITS_LEN,
    ENTRY_RECORD_LEN, ENVELOPE_HEAD_LEN, ENVELOPE_KEY_LEN, EXIT_RECORD_LEN, MERGE_ENVELOPE_LEN,
    MERGE_RECORD_LEN, MIN_REPLY_LEN, RECIPIENT_PAYLOAD_LENGTH_LEN, RING_RECORD_LEN,
    SEALED_KEY_BLOCKS, SEALED_KEY_LEN, STREAM_BLOCK_LEN, STREAM_FIRST_COUNTER, TRANSFER_RECORD_LEN,
};
pub use auditor_key::{is_auditor_key, is_contributory_viewing_u, is_nonzero_low_order_viewing_u};
pub use disclosure::{AuditLayout, SealedKeys, TRANSFER_OUTPUT_CAPACITIES};
pub use enrollment_intent::{EnrollmentIntent, NewEnrollmentIntent};
pub use error::CustomRingError;
pub use instruction::{
    list_and_mint_entry, mint_policy_write, tag, ApplyRecordsIxData, CustomRingProof,
    InitializeIxData, InstructionTag, PlainGroth16Proof, PolicyTableIxData, RecordWriteData,
    RingKind, SetCoSignerRecordIxData, SetPausedIxData, SourceSpec, UpdateAuthorityIxData,
    UpdatePolicyIxData, WriteRecordsIxData,
};
pub use member_registry::{
    chain_link, check_member, write_chain, RecordWrite, APPLY_BATCH, FIELD_MAX, GRACE_SLOTS,
    MEMBER_REGISTRY_EMPTY_ROOT, QUAD_ARITY, QUAD_CAPACITY, QUAD_HEIGHT,
};
pub use merge::{CustomRingMergeIxDataRef, MergePublicInput, MERGE_B_OFFSET};
pub use output::{OutputPayload, CONFIDENTIAL_DATA_FREE_BODY_LEN, RING_BODY_SCHEME_TAG};
pub use owner_grant::OwnerGrant;
pub use ring_keys::PROVING_KEY_SHA256S;
pub use spp::{
    amount_field, funder_account_position, settlement_mints, signed_amount, PublicLeg,
    PublicSlotError, PublicSlots, MAX_SPP_CPI_ACCOUNTS, RING_MERGE_PAYER_INDEX,
    RING_MERGE_RING_CONFIG_INDEX, RING_TRANSACT_ACCOUNT_PREFIX_LEN,
    RING_TRANSACT_RING_CONFIG_INDEX, SOL_ASSET_ADDRESS, TRANSACT_PAYER_INDEX,
};
pub use state::{
    source_map_of, CoSignScope, CoSigner, CoSignerCounts, LiveRoots, NewRing, PolicyUpdate,
    RingAccount, RingMode, RingPolicy, RingRole, RingRoles, RootRead, SourceSlot, CO_SIGNER,
    N_SOURCE_SLOTS, RING_POLICY, ROOT_HISTORY,
};
pub use statement::{
    ciphertext_digest, record_chain, ApplyEnrollmentsStatement, ApplyRecordsStatement, AuditHead,
    ConfidentialSender, PrivateWrites, RegisterKeyStatement, SignerSet, TransferFamily,
    TransferRoots, TransferStatement, AUDIT_HEAD_ELEMENTS,
};
pub use transact::{
    extension_flag, input_flag, output_flag, shape_flag, transact_flag, AnonymousProofData,
    AppMessage, FrameExtensions, FrameHeader, InProofOwner, InputTrees, MintDelegate, NamedRoots,
    ParsedTransact, RailAuthorization, Replies, RingOutput, RingRail, RingTransactData, SlotBody,
    TransactFlags, TransferBinding, MAX_APPLICATION_MESSAGES, MAX_SPP_MESSAGES,
};
pub use transfer_approval::TransferApproval;
pub use transfer_layout::{SettlementLeg, TransferLayout, TransferPrefix};
#[cfg(feature = "verifying-keys")]
pub use verification::{RegisterKeyCheck, RingProof};
#[cfg(feature = "verifying-keys")]
pub use verifying_keys::verifying_key;
pub use withdrawals::{
    policy_withdrawal_hash, policy_withdrawals, spl_withdrawal_count, PolicyWithdrawal,
};

pub const STORAGE_PROGRAM_ID: solana_address::Address =
    solana_address::Address::from_str_const("rnGSTosTQ9gToNQP44THEZph8xtBtuGa5FEwzhKrWjL");

/// One-byte `0x04` scheme tag followed by a canonical X25519 u-coordinate.
pub const TAGGED_X25519_KEY_LEN: usize = 33;
pub const VIEWING_PUBKEY_TAG: u8 = 4;
/// AES-256-CTR ciphertext of `nullifier_secret || list_salt`, 32 bytes each with a zero lead.
pub const REGISTER_KEY_CIPHERTEXT_LEN: usize = 64;

pub fn tagged_x25519(u: &[u8; 32]) -> [u8; TAGGED_X25519_KEY_LEN] {
    let mut key = [VIEWING_PUBKEY_TAG; TAGGED_X25519_KEY_LEN];
    key[1..].copy_from_slice(u);
    key
}

/// `0x04 || tx_u || envelope_ct || keys_ct || exit_record_ct...`, published under the auditor's view tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditorMessage<'a> {
    pub eph_pk: &'a [u8; TAGGED_X25519_KEY_LEN],
    pub envelope: &'a [u8],
    /// One sealed key per published slot, then the voucher's on a vouched frame.
    pub recipient_keys: &'a [u8],
    /// One record per exit in slot order, every other record opens its slot's body.
    pub exit_records: &'a [u8],
    pub exit_record_len: usize,
}

impl<'a> AuditorMessage<'a> {
    /// `ciphertexts` is the envelope, the keys and the exit records in slot order.
    pub fn data<'c>(
        eph_u: &[u8; 32],
        ciphertexts: impl Iterator<Item = &'c [u8]> + Clone,
    ) -> Vec<u8> {
        let len = ciphertexts.clone().map(<[u8]>::len).sum::<usize>();
        let mut data = Vec::with_capacity(TAGGED_X25519_KEY_LEN + len);
        data.extend_from_slice(&tagged_x25519(eph_u));
        ciphertexts.for_each(|ciphertext| data.extend_from_slice(ciphertext));
        data
    }
}

pub const READER_KEY_P256: u8 = 0x00;
pub const READER_KEY_ED25519: u8 = 0x01;
pub type ReaderKeyBytes = [u8; 34];
