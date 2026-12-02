//! The indexer matches tags without knowing rings, the confirmed call stack names the ring.

use core::future::Future;

use solana_address::Address;
use solana_signature::Signature;
#[cfg(any(test, feature = "solana-rpc"))]
use spr_event::tag;
use spr_event::GeneralEvent;
#[cfg(any(test, feature = "solana-rpc"))]
use spr_event_parser::{reconstruct_general_event, InstructionGroup, ParsedInstruction};
#[cfg(any(test, feature = "solana-rpc"))]
use spr_interface::{
    instruction::{settlement_accounts, InterfaceTransfer, TransactIxDataRef},
    SHIELDED_POOL_CPI_AUTHORITY, SHIELDED_POOL_PROGRAM_ID, SOL_INTERFACE,
};
use spr_transaction::ShieldedTransaction;
#[cfg(any(test, feature = "solana-rpc"))]
use spr_transaction::SOL_MINT;

use crate::{AuditError, RowDisposition};
#[cfg(any(test, feature = "solana-rpc"))]
use custom_ring_interface::{
    shape_flag, tag as ring_tag, transact_flag, CustomRingMergeIxDataRef, NamedRoots,
};
use custom_ring_interface::{
    AuditStreamLayout, CustomRingError, InstructionTag, ParsedTransact, RailAuthorization,
    RingMode, RingRail, RingTransactData, TransferLayout,
};

/// What a confirmed transaction says about its ring, its signers and the value it settled out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingOrigin {
    pub ring_invoked: bool,
    /// Contents reconstructed from the exact confirmed SPP instruction and its self-CPI event.
    pub event: ConfirmedEvent,
    /// Fee payer first, every real input owner signs.
    pub signers: Vec<Address>,
    pub withdrawals: Vec<RingWithdrawal>,
    /// The anonymous merge disclosure whose proof the direct ring caller verified.
    pub merge_disclosure: Option<ConfirmedMergeDisclosure>,
    /// `tag || data` of the ring instruction that forwarded a transfer.
    pub transact: Option<Vec<u8>>,
    /// Accounts of the SPP instruction behind `event`.
    pub pool_accounts: Vec<Address>,
}

/// Bound to the forwarded SPP body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmedMergeDisclosure {
    pub eph_pk: [u8; custom_ring_interface::TAGGED_X25519_KEY_LEN],
    pub envelope: [u8; custom_ring_interface::MERGE_ENVELOPE_LEN],
    pub record: [u8; custom_ring_interface::MERGE_RECORD_LEN],
}

/// The confirmed instruction selects the recovery path, never indexer metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmedEventKind {
    Transfer,
    Merge,
}

/// Canonical event contents from a trusted confirmed transaction provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmedEvent {
    kind: ConfirmedEventKind,
    event: GeneralEvent,
    /// Set when the origin came from a full confirmed RPC response.
    slot: Option<u64>,
}

impl ConfirmedEvent {
    /// `event` and `kind` come from the confirmed instruction, never from an indexer response.
    pub fn new(kind: ConfirmedEventKind, event: GeneralEvent) -> Self {
        Self {
            kind,
            event,
            slot: None,
        }
    }

    pub fn kind(&self) -> ConfirmedEventKind {
        self.kind
    }

    /// Bind the slot reported by the trusted confirmed transaction provider.
    pub fn with_slot(mut self, slot: u64) -> Self {
        self.slot = Some(slot);
        self
    }

    /// Authenticate every field used for audit and recovery before interpreting ciphertexts.
    fn bind(&self, transaction: &mut ShieldedTransaction) -> Result<(), AuditError> {
        let event = &self.event;
        let viewing_key = transaction
            .tx_viewing_pk
            .as_ref()
            .map(|key| *key.as_bytes())
            .unwrap_or([0; 33]);
        if self.slot.is_some_and(|slot| transaction.slot != slot)
            || transaction.proofless
            || viewing_key != event.tx_viewing_pk
            || transaction.salt.unwrap_or_default() != event.salt
            || transaction.messages != event.messages
            || !transaction
                .nullifiers
                .iter()
                .eq(event.inputs.iter().map(|input| &input.nullifier))
            || transaction.output_slots.len() != event.outputs.len()
            || transaction
                .output_slots
                .iter()
                .zip(&event.outputs)
                .enumerate()
                .any(|(index, (indexed, confirmed))| {
                    indexed.view_tag != confirmed.view_tag
                        || indexed.output_context.hash != confirmed.utxo_hash
                        || indexed.payload != confirmed.data
                        || spr_interface::pda::tree(indexed.output_context.tree_id).to_bytes()
                            != event.output_tree
                        || event.first_output_leaf_index.checked_add(index as u64)
                            != Some(indexed.output_context.leaf_index)
                })
        {
            return Err(AuditError::ConfirmedEventMismatch);
        }
        // Photon may omit an all-zero salt, the confirmed transfer binds it.
        if self.kind == ConfirmedEventKind::Transfer {
            transaction.salt = Some(event.salt);
        }
        Ok(())
    }
}

impl RingOrigin {
    pub fn requires_audit(&self) -> bool {
        self.ring_invoked && self.event.kind == ConfirmedEventKind::Transfer
    }

    pub fn audit_frame(&self, mode: RingMode) -> Result<AuditStreamLayout, AuditError> {
        let frame = self
            .transact
            .as_deref()
            .ok_or(AuditError::MissingRingTransact)?;
        audit_frame_of(frame, mode)
    }

    /// The owner signers a confidential transfer binds, an owner of a data output among them may spend no input.
    pub fn spenders(&self, mode: RingMode) -> Result<Vec<Address>, AuditError> {
        let frame = self
            .transact
            .as_deref()
            .ok_or(AuditError::MissingRingTransact)?;
        let parsed = parse_frame(mode, frame)?;
        let data = parsed.data();
        let run = match data.authorization {
            RailAuthorization::ConfidentialInProof(owner) => {
                return Ok(vec![Address::new_from_array(owner.owner)])
            }
            RailAuthorization::ConfidentialSigner => {
                let accounts = &self.pool_accounts;
                TransferLayout::pool(data, 0..accounts.len())
                    .ok()
                    .and_then(|layout| accounts.get(layout.owners))
                    .ok_or(AuditError::SettlementAccounts)?
            }
            RailAuthorization::AnonymousHidden(_)
            | RailAuthorization::AnonymousPublic
            | RailAuthorization::Delegate
            | RailAuthorization::AnonymousDelegate => return Ok(Vec::new()),
        };
        Ok(run.iter().fold(Vec::new(), |mut spenders, owner| {
            if !spenders.contains(owner) {
                spenders.push(*owner);
            }
            spenders
        }))
    }

    pub fn bind_transaction(
        &self,
        transaction: &mut ShieldedTransaction,
        ring: Address,
    ) -> Result<(), AuditError> {
        if !self.ring_invoked || transaction.ring_program_id != Some(ring) {
            return Err(AuditError::ConfirmedEventMismatch);
        }
        self.event.bind(transaction)
    }
}

/// One public settlement leg out of the ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingWithdrawal {
    /// The policy-screened owner from confirmed metadata, absent for audit-only frames.
    pub screened_owner: Option<Address>,
    /// A token account for an SPL leg, a wallet for a SOL leg.
    pub recipient: Address,
    pub asset: Address,
    pub amount: u64,
}

/// An implementation authenticates the signature and rebuilds the event from confirmed chain data.
pub trait TransactionOrigin: Sync {
    fn origin(
        &self,
        signature: Signature,
        event_index: u16,
        ring: Address,
    ) -> impl Future<Output = Result<RingOrigin, AuditError>> + Send;
}

#[derive(Clone, Copy)]
pub struct RingEventLocation {
    pub signature: Signature,
    pub slot: u64,
    pub event_index: u16,
    pub ring: Address,
}

pub trait FinalizedTransactionOrigin: Sync {
    fn finalized_slot(&self) -> impl Future<Output = Result<u64, AuditError>> + Send;

    fn finalized_event(
        &self,
        location: RingEventLocation,
    ) -> impl Future<Output = Result<RingOrigin, AuditError>> + Send;
}

pub(crate) async fn verify_finalized_event(
    source: &(impl FinalizedTransactionOrigin + ?Sized),
    row: &mut ShieldedTransaction,
) -> Result<Option<ConfirmedEventKind>, AuditError> {
    let (Some(ring), Some(index)) = (row.ring_program_id, row.event_index) else {
        return Ok(None);
    };
    let origin = match source
        .finalized_event(RingEventLocation {
            signature: row.tx_signature,
            slot: row.slot,
            event_index: index,
            ring,
        })
        .await
    {
        Ok(origin) => origin,
        Err(error) if error.disposition() == RowDisposition::Invalid => return Ok(None),
        Err(error) => return Err(error),
    };
    if origin.event.slot != Some(row.slot) || origin.bind_transaction(row, ring).is_err() {
        return Ok(None);
    }
    Ok(Some(origin.event.kind()))
}

/// The trusted event at `event_index` must come from a pool instruction `ring` called directly.
#[cfg(any(test, feature = "solana-rpc"))]
fn ring_event_origin_in(
    groups: &[InstructionGroup],
    event_index: u16,
    ring: Address,
) -> Result<RingOrigin, AuditError> {
    let ring_instructions = ring_instructions_in(groups, ring)?;
    let (source, emitted) = trusted_event_sources(groups)
        .nth(usize::from(event_index))
        .ok_or(AuditError::InvalidEventIndex(event_index))?;
    let ring_invoked = ring_instructions
        .iter()
        .any(|instruction| core::ptr::eq(*instruction, source));
    let kind = match source.data[0] {
        tag::MERGE_TRANSACT | tag::RING_MERGE_TRANSACT => ConfirmedEventKind::Merge,
        _ => ConfirmedEventKind::Transfer,
    };
    let event = reconstruct_general_event(source, &emitted.data)
        .map_err(|error| AuditError::InvalidConfirmedEvent(format!("{error:?}")))?;
    let transact = confirmed_transact(groups, source, ring);
    let mut withdrawals = if ring_invoked {
        ring_withdrawals_of(&[source])?
    } else {
        Vec::new()
    };
    if let Some(frame) = &transact {
        bind_withdrawal_owners(source, frame, &mut withdrawals)?;
    }
    Ok(RingOrigin {
        ring_invoked,
        event: ConfirmedEvent::new(kind, event),
        signers: Vec::new(),
        withdrawals,
        merge_disclosure: confirmed_merge_disclosure(groups, source, ring),
        transact,
        pool_accounts: source.accounts.clone(),
    })
}

/// Read checked owner snapshots from the confirmed direct caller, without RPC account reads.
#[cfg(any(test, feature = "solana-rpc"))]
fn bind_withdrawal_owners(
    source: &ParsedInstruction,
    frame: &[u8],
    withdrawals: &mut [RingWithdrawal],
) -> Result<(), AuditError> {
    if withdrawals.is_empty() {
        return Ok(());
    }
    let (spp, _) = TransactIxDataRef::parse_with_external_data_prefix(&source.data[1..])
        .map_err(|e| AuditError::InvalidTransactData(e.to_string()))?;
    let parsed = parse_frame(forwarded_mode(&spp, frame), frame)?;
    let data = parsed.data();
    if !matches!(data.named_roots, NamedRoots::Policy { .. }) {
        return Ok(());
    }
    if data.interface_transfers != spp.interface_transfers {
        return Err(AuditError::ConfirmedEventMismatch);
    }
    let mut owners = data.spl_withdrawal_owners.iter();
    for withdrawal in withdrawals {
        withdrawal.screened_owner = Some(if withdrawal.asset == SOL_MINT {
            withdrawal.recipient
        } else {
            Address::new_from_array(*owners.next().ok_or(AuditError::SettlementAccounts)?)
        });
    }
    if owners.next().is_some() {
        return Err(AuditError::SettlementAccounts);
    }
    Ok(())
}

#[cfg(any(test, feature = "solana-rpc"))]
fn confirmed_transact(
    groups: &[InstructionGroup],
    source: &ParsedInstruction,
    ring: Address,
) -> Option<Vec<u8>> {
    if !matches!(
        source.data.first(),
        Some(&(tag::RING_TRANSACT | tag::RING_AUTHORITY_TRANSACT))
    ) {
        return None;
    }
    let caller = direct_caller(groups, source)?;
    (caller.program_id == ring
        && matches!(
            caller.data.first(),
            Some(&(ring_tag::TRANSFER | ring_tag::AUTHORITY_TRANSFER))
        ))
    .then(|| caller.data.clone())
}

fn audit_frame_of(frame: &[u8], mode: RingMode) -> Result<AuditStreamLayout, AuditError> {
    parse_frame(mode, frame).map(|parsed| parsed.audit_stream())
}

fn parse_frame(mode: RingMode, frame: &[u8]) -> Result<ParsedTransact<'_>, AuditError> {
    let invalid = |error: CustomRingError| AuditError::InvalidTransactData(error.to_string());
    let (&tag, data) = frame.split_first().ok_or(AuditError::MissingRingTransact)?;
    let rail = InstructionTag::try_from(tag)
        .and_then(|tag| RingRail::of(tag, mode))
        .map_err(invalid)?;
    RingTransactData::parse(data, rail).map_err(invalid)
}

/// Frame flags override the SPP circuit when both modes share one SPP rail.
#[cfg(any(test, feature = "solana-rpc"))]
fn forwarded_mode(spp: &TransactIxDataRef<'_>, frame: &[u8]) -> RingMode {
    let flags = frame.get(1 + transact_flag::BYTE).copied().unwrap_or(0);
    let shape = frame.get(1 + shape_flag::BYTE).copied().unwrap_or(0);
    let in_proof = flags & transact_flag::OWNER_IN_PROOF != 0;
    let anonymous_frame = flags & transact_flag::REPLY_METADATA != 0
        || shape & (shape_flag::PUBLIC_OWNERS | shape_flag::DEFAULT_OWNER_TAG) != 0;
    if !in_proof && (spp.circuit.is_anonymous() || anonymous_frame) {
        RingMode::Anonymous
    } else {
        RingMode::Confidential
    }
}

/// A disclosure counts only when the ring forwarded the exact SPP body it proved against.
#[cfg(any(test, feature = "solana-rpc"))]
fn confirmed_merge_disclosure(
    groups: &[InstructionGroup],
    source: &ParsedInstruction,
    ring: Address,
) -> Option<ConfirmedMergeDisclosure> {
    let caller = direct_caller(groups, source)?;
    if caller.program_id != ring {
        return None;
    }
    let (&caller_tag, request) = caller.data.split_first()?;
    if (*source.data.first()?, caller_tag) != (tag::RING_MERGE_TRANSACT, ring_tag::MERGE) {
        return None;
    }
    let request = CustomRingMergeIxDataRef::from_bytes(request).ok()?;
    let forwarded = request.forwarded(&request.spp_merge_body().ok()?);
    (forwarded == source.data).then_some(ConfirmedMergeDisclosure {
        eph_pk: *request.eph_pk,
        envelope: *request.envelope,
        record: *request.record,
    })
}

/// `Err` holds the orphan stack height.
#[cfg(any(test, feature = "solana-rpc"))]
fn walk_cpi_parents<'a, T>(
    outer: &'a T,
    inner: &'a [T],
    stack_height: impl Fn(&T) -> u32,
    mut visit: impl FnMut(&'a T, &'a T),
) -> Result<(), u32> {
    let mut callers = vec![outer];
    for instruction in inner {
        let height = stack_height(instruction);
        let parent_depth = usize::try_from(height)
            .ok()
            .and_then(|depth| depth.checked_sub(2))
            .filter(|depth| *depth < callers.len())
            .ok_or(height)?;
        visit(callers[parent_depth], instruction);
        callers.truncate(parent_depth + 1);
        callers.push(instruction);
    }
    Ok(())
}

pub fn cpi_parent<'a, T>(
    outer: &'a T,
    inner: &'a [T],
    index: usize,
    stack_height: impl Fn(&T) -> u32,
) -> Option<&'a T> {
    let child_height = stack_height(inner.get(index)?);
    let expected_parent = child_height.checked_sub(1)?;
    let parent = inner
        .get(..index)?
        .iter()
        .rev()
        .find(|instruction| stack_height(instruction) < child_height)
        .unwrap_or(outer);
    (stack_height(parent) == expected_parent).then_some(parent)
}

#[cfg(any(test, feature = "solana-rpc"))]
fn direct_caller<'a>(
    groups: &'a [InstructionGroup],
    source: &ParsedInstruction,
) -> Option<&'a ParsedInstruction> {
    groups.iter().find_map(|group| {
        let index = group
            .inner
            .iter()
            .position(|inner| core::ptr::eq(inner, source))?;
        cpi_parent(&group.outer, &group.inner, index, |instruction| {
            instruction.stack_height
        })
    })
}

/// `ring_transact` needs the ring's `ring_auth` signer, so only the ring's direct callees count.
#[cfg(any(test, feature = "solana-rpc"))]
fn ring_instructions_in(
    groups: &[InstructionGroup],
    ring: Address,
) -> Result<Vec<&ParsedInstruction>, AuditError> {
    let pool = Address::new_from_array(SHIELDED_POOL_PROGRAM_ID);
    let mut found = Vec::new();
    for group in groups {
        walk_cpi_parents(
            &group.outer,
            &group.inner,
            |instruction| instruction.stack_height,
            |parent, inner| {
                if inner.program_id == pool && parent.program_id == ring {
                    found.push(inner);
                }
            },
        )
        .map_err(AuditError::InvalidStackHeight)?;
    }
    Ok(found)
}

#[cfg(any(test, feature = "solana-rpc"))]
fn trusted_event_sources(
    groups: &[InstructionGroup],
) -> impl Iterator<Item = (&ParsedInstruction, &ParsedInstruction)> {
    let pool = Address::new_from_array(SHIELDED_POOL_PROGRAM_ID);
    groups.iter().flat_map(move |group| {
        group
            .inner
            .iter()
            .enumerate()
            .filter_map(move |(index, instruction)| {
                if instruction.program_id != pool
                    || instruction.data.first() != Some(&tag::EMIT_EVENT)
                {
                    return None;
                }
                let parent = cpi_parent(&group.outer, &group.inner, index, |ix| ix.stack_height)?;
                (parent.program_id == pool
                    && parent.data.first().is_some_and(|tag| {
                        matches!(
                            *tag,
                            tag::DEPOSIT
                                | tag::RING_DEPOSIT
                                | tag::TRANSACT
                                | tag::RING_TRANSACT
                                | tag::RING_AUTHORITY_TRANSACT
                                | tag::MERGE_TRANSACT
                                | tag::RING_MERGE_TRANSACT
                        )
                    }))
                .then_some((parent, instruction))
            })
    })
}

/// An SPL leg reports its group's mint and credits a token account.
#[cfg(any(test, feature = "solana-rpc"))]
fn ring_withdrawals_of(
    instructions: &[&ParsedInstruction],
) -> Result<Vec<RingWithdrawal>, AuditError> {
    let sol_interface = Address::new_from_array(SOL_INTERFACE);
    let cpi_authority = Address::new_from_array(SHIELDED_POOL_CPI_AUTHORITY);
    let mut withdrawals = Vec::new();
    for instruction in instructions {
        let Some((&(tag::RING_TRANSACT | tag::RING_AUTHORITY_TRANSACT), payload)) =
            instruction.data.split_first()
        else {
            continue;
        };
        let (data, _) = TransactIxDataRef::parse_with_external_data_prefix(payload)
            .map_err(|error| AuditError::InvalidTransactData(error.to_string()))?;
        let mut settlement = settlement_accounts(
            &data.interface_transfers,
            data.circuit,
            &instruction.accounts,
        )
        .ok_or(AuditError::SettlementAccounts)?;
        for &transfer in &data.interface_transfers {
            let (group, rest) = settlement.split_at(transfer.settlement_account_count());
            settlement = rest;
            let (authority, withdrawal) = match transfer {
                InterfaceTransfer::SolWithdrawal { amount } => (
                    sol_interface,
                    RingWithdrawal {
                        screened_owner: None,
                        recipient: group[1],
                        asset: SOL_MINT,
                        amount,
                    },
                ),
                InterfaceTransfer::SplWithdrawal { amount, .. } => (
                    cpi_authority,
                    RingWithdrawal {
                        screened_owner: None,
                        recipient: group[3],
                        asset: group[1],
                        amount,
                    },
                ),
                InterfaceTransfer::SolDeposit { .. } | InterfaceTransfer::SplDeposit { .. } => {
                    continue
                }
            };
            if group[0] != authority {
                return Err(AuditError::SettlementAccounts);
            }
            withdrawals.push(withdrawal);
        }
    }
    Ok(withdrawals)
}

#[cfg(all(test, feature = "solana-rpc"))]
use rpc::{confirmed_origin, confirmed_origin_for};
#[cfg(feature = "solana-rpc")]
pub use rpc::{ConfirmedRingOrigins, FinalizedRpcOrigin, ORIGIN_TRANSACTION_CONFIG};

#[cfg(feature = "solana-rpc")]
mod rpc {
    use std::{
        collections::{BTreeMap, HashMap, HashSet, VecDeque},
        fmt::Display,
        hash::Hash,
    };

    use solana_address::Address;
    use solana_commitment_config::CommitmentConfig;
    use solana_rpc_client::nonblocking::rpc_client::RpcClient;
    use solana_rpc_client_api::{
        client_error::{Error as RpcClientError, ErrorKind},
        config::{RpcBlockConfig, RpcTransactionConfig},
        custom_error::{
            JSON_RPC_SERVER_ERROR_LONG_TERM_STORAGE_SLOT_SKIPPED,
            JSON_RPC_SERVER_ERROR_SLOT_SKIPPED,
        },
        request::{RpcError, RpcRequest},
    };
    use solana_signature::Signature;
    use solana_transaction::versioned::TransactionVersion;
    use solana_transaction_status_client_types::{
        EncodedConfirmedTransactionWithStatusMeta, EncodedTransaction, TransactionDetails,
        UiConfirmedBlock, UiLoadedAddresses, UiMessage, UiTransactionEncoding,
    };
    use spr_client::{AsyncSolanaRpc, Blocking, ConfirmedInstructionGroups, SolanaRpc};
    use zolana_ring_indexer::redact::redacted;

    use super::{ring_event_origin_in, trusted_event_sources, RingOrigin, TransactionOrigin};
    use crate::AuditError;

    pub struct ConfirmedRingOrigins {
        pub signature: Signature,
        pub transaction: EncodedConfirmedTransactionWithStatusMeta,
        pub ring: Address,
    }

    impl ConfirmedRingOrigins {
        pub fn read(self) -> Result<BTreeMap<u16, RingOrigin>, AuditError> {
            validate_signature(self.signature, &self.transaction)?;
            self.read_signed()
        }

        fn read_signed(self) -> Result<BTreeMap<u16, RingOrigin>, AuditError> {
            require_version_one(&self.transaction)?;
            let signers = signers_of(&self.transaction);
            let slot = self.transaction.slot;
            let groups = ConfirmedInstructionGroups::try_from(self.transaction)?;
            let mut origins = BTreeMap::new();
            for (index, _) in trusted_event_sources(&groups.groups).enumerate() {
                let index = u16::try_from(index).map_err(|_| {
                    AuditError::InvalidConfirmedEvent("event index exceeds its range".into())
                })?;
                let mut origin = ring_event_origin_in(&groups.groups, index, self.ring)?;
                origin.signers.clone_from(&signers);
                origin.event = origin.event.with_slot(slot);
                origins.insert(index, origin);
            }
            Ok(origins)
        }
    }

    /// A v1 transaction read back at a maximum version of 0 is an error, not the transaction.
    pub const ORIGIN_TRANSACTION_CONFIG: RpcTransactionConfig = RpcTransactionConfig {
        encoding: Some(UiTransactionEncoding::Json),
        commitment: Some(CommitmentConfig::confirmed()),
        max_supported_transaction_version: Some(1),
    };

    const FINALIZED_TRANSACTION_CONFIG: RpcTransactionConfig = RpcTransactionConfig {
        commitment: Some(CommitmentConfig::finalized()),
        ..ORIGIN_TRANSACTION_CONFIG
    };

    /// The origin of the event at `event_index` with the transaction's required signers.
    pub(super) fn confirmed_origin(
        transaction: EncodedConfirmedTransactionWithStatusMeta,
        event_index: u16,
        ring: Address,
    ) -> Result<RingOrigin, AuditError> {
        require_version_one(&transaction)?;
        let signers = signers_of(&transaction);
        let slot = transaction.slot;
        let groups = ConfirmedInstructionGroups::try_from(transaction)?;
        let mut origin = RingOrigin {
            signers,
            ..ring_event_origin_in(&groups.groups, event_index, ring)?
        };
        origin.event = origin.event.with_slot(slot);
        Ok(origin)
    }

    pub(super) fn confirmed_origin_for(
        signature: Signature,
        transaction: EncodedConfirmedTransactionWithStatusMeta,
        event_index: u16,
        ring: Address,
    ) -> Result<RingOrigin, AuditError> {
        validate_signature(signature, &transaction)?;
        confirmed_origin(transaction, event_index, ring)
    }

    /// Version 1 names every account in its message, a table or loaded address moves an index.
    fn require_version_one(
        transaction: &EncodedConfirmedTransactionWithStatusMeta,
    ) -> Result<(), AuditError> {
        let refused = |reason: &str| Err(AuditError::InvalidConfirmedEvent(reason.into()));
        if transaction
            .transaction
            .version
            .as_ref()
            .ok_or(AuditError::MissingTransactionVersion)?
            != &TransactionVersion::Number(1)
        {
            return refused("the transaction is not version 1");
        }
        let EncodedTransaction::Json(encoded) = &transaction.transaction.transaction else {
            return refused("the transaction is not JSON encoded");
        };
        let lookups = match &encoded.message {
            UiMessage::Raw(message) => message.address_table_lookups.as_deref(),
            UiMessage::Parsed(message) => message.address_table_lookups.as_deref(),
        };
        if lookups.is_some_and(|lookups| !lookups.is_empty()) {
            return refused("the transaction names an address lookup table");
        }
        let loaded =
            transaction.transaction.meta.as_ref().and_then(|meta| {
                Option::<&UiLoadedAddresses>::from(meta.loaded_addresses.as_ref())
            });
        if loaded.is_some_and(|loaded| !loaded.writable.is_empty() || !loaded.readonly.is_empty()) {
            return refused("the transaction loads addresses");
        }
        Ok(())
    }

    fn validate_signature(
        signature: Signature,
        transaction: &EncodedConfirmedTransactionWithStatusMeta,
    ) -> Result<(), AuditError> {
        if matches!(&transaction.transaction.transaction,
            EncodedTransaction::Json(ui)
                if ui.signatures.first().is_some_and(|value| value == &signature.to_string()))
        {
            Ok(())
        } else {
            Err(unavailable(
                signature,
                "confirmed transaction signature does not match the request",
            ))
        }
    }

    /// The first `num_required_signatures` keys, an unknown encoding names no signer.
    fn signers_of(transaction: &EncodedConfirmedTransactionWithStatusMeta) -> Vec<Address> {
        let EncodedTransaction::Json(ui) = &transaction.transaction.transaction else {
            return Vec::new();
        };
        let (keys, required) = match &ui.message {
            UiMessage::Raw(raw) => (
                raw.account_keys.clone(),
                usize::from(raw.header.num_required_signatures),
            ),
            UiMessage::Parsed(parsed) => (
                parsed
                    .account_keys
                    .iter()
                    .map(|key| key.pubkey.clone())
                    .collect(),
                parsed.account_keys.iter().filter(|key| key.signer).count(),
            ),
        };
        keys.into_iter()
            .take(required)
            .filter_map(|key| key.parse().ok())
            .collect()
    }

    fn unavailable(signature: Signature, error: impl Display) -> AuditError {
        AuditError::Unavailable {
            signature,
            message: redacted(&error),
        }
    }

    const ORIGIN_CACHE_CAPACITY: usize = 256;
    const BLOCK_CACHE_CAPACITY: usize = 64;

    struct BoundedCache<K, V> {
        entries: HashMap<K, V>,
        order: VecDeque<K>,
        capacity: usize,
    }

    impl<K: Copy + Eq + Hash, V> BoundedCache<K, V> {
        fn new(capacity: usize) -> Self {
            Self {
                entries: HashMap::new(),
                order: VecDeque::new(),
                capacity,
            }
        }

        fn get(&self, key: &K) -> Option<&V> {
            self.entries.get(key)
        }

        fn insert(&mut self, key: K, value: V) {
            if self.capacity == 0 {
                return;
            }
            if let Some(existing) = self.entries.get_mut(&key) {
                *existing = value;
                return;
            }
            if self.entries.len() >= self.capacity {
                if let Some(oldest) = self.order.pop_front() {
                    self.entries.remove(&oldest);
                }
            }
            self.entries.insert(key, value);
            self.order.push_back(key);
        }
    }

    enum OriginClient<'a> {
        Async(&'a RpcClient),
        Blocking(&'a Blocking<SolanaRpc>),
    }

    impl OriginClient<'_> {
        async fn send<T: serde::de::DeserializeOwned + Send + 'static>(
            &self,
            request: RpcRequest,
            params: serde_json::Value,
        ) -> solana_rpc_client_api::client_error::Result<T> {
            match self {
                Self::Async(client) => client.send(request, params).await,
                Self::Blocking(rpc) => {
                    let rpc = (*rpc).clone();
                    tokio::task::spawn_blocking(move || rpc.inner().client().send(request, params))
                        .await
                        .map_err(std::io::Error::other)?
                }
            }
        }
    }

    pub struct FinalizedRpcOrigin<'a> {
        client: OriginClient<'a>,
        cached: tokio::sync::Mutex<BoundedCache<(Signature, Address), BTreeMap<u16, RingOrigin>>>,
        blocks: tokio::sync::Mutex<BoundedCache<u64, HashSet<Signature>>>,
    }

    impl<'a> FinalizedRpcOrigin<'a> {
        pub fn new(client: &'a RpcClient) -> Self {
            Self::with_client(OriginClient::Async(client))
        }

        pub fn from_blocking(client: &'a Blocking<SolanaRpc>) -> Self {
            Self::with_client(OriginClient::Blocking(client))
        }

        fn with_client(client: OriginClient<'a>) -> Self {
            Self {
                client,
                cached: tokio::sync::Mutex::new(BoundedCache::new(ORIGIN_CACHE_CAPACITY)),
                blocks: tokio::sync::Mutex::new(BoundedCache::new(BLOCK_CACHE_CAPACITY)),
            }
        }

        async fn transaction(
            &self,
            signature: Signature,
        ) -> Result<Option<EncodedConfirmedTransactionWithStatusMeta>, AuditError> {
            self.client
                .send(
                    RpcRequest::GetTransaction,
                    serde_json::json!([signature.to_string(), FINALIZED_TRANSACTION_CONFIG]),
                )
                .await
                .map_err(|error| unavailable(signature, error))
        }

        async fn missing_transaction(&self, location: super::RingEventLocation) -> AuditError {
            let signature = location.signature;
            let blocks = self.blocks.lock().await;
            let missing = |signatures: &HashSet<Signature>| {
                if signatures.contains(&signature) {
                    unavailable(signature, "finalized transaction body unavailable")
                } else {
                    AuditError::ConfirmedEventMismatch
                }
            };
            if let Some(signatures) = blocks.get(&location.slot) {
                return missing(signatures);
            }
            drop(blocks);
            let signatures = match self.block_signatures(location.slot).await {
                Ok(signatures) => signatures,
                Err(message) => return unavailable(signature, message),
            };
            let result = missing(&signatures);
            self.blocks.lock().await.insert(location.slot, signatures);
            result
        }

        /// Empty for a slot the finalized chain skipped.
        async fn block_signatures(&self, slot: u64) -> Result<HashSet<Signature>, String> {
            let block = match self.block(slot, TransactionDetails::Signatures).await {
                Ok(block) => block,
                Err(refusal) if is_block_not_found(&refusal) => {
                    return match self.skipped(slot).await {
                        Ok(true) => Ok(HashSet::new()),
                        Ok(false) => Err(refusal.to_string()),
                        Err(error) => Err(error.to_string()),
                    };
                }
                Err(error) => return Err(error.to_string()),
            };
            block
                .signatures
                .ok_or("finalized block signatures unavailable")?
                .into_iter()
                .map(|entry| entry.parse().map_err(|error| format!("{error}")))
                .collect()
        }

        /// The next finalized block links to a parent below `slot`, a ledger gap shows no such link.
        async fn skipped(&self, slot: u64) -> Result<bool, RpcClientError> {
            let next: Vec<u64> = self
                .client
                .send(
                    RpcRequest::GetBlocksWithLimit,
                    serde_json::json!([slot, 1, CommitmentConfig::finalized()]),
                )
                .await?;
            let Some(next) = next.into_iter().next().filter(|next| *next > slot) else {
                return Ok(false);
            };
            let block = self.block(next, TransactionDetails::None).await?;
            Ok(block.parent_slot < slot)
        }

        async fn block(
            &self,
            slot: u64,
            transaction_details: TransactionDetails,
        ) -> Result<UiConfirmedBlock, RpcClientError> {
            let config = RpcBlockConfig {
                transaction_details: Some(transaction_details),
                commitment: Some(CommitmentConfig::finalized()),
                rewards: Some(false),
                max_supported_transaction_version: Some(1),
                ..Default::default()
            };
            self.client
                .send(RpcRequest::GetBlock, serde_json::json!([slot, config]))
                .await
        }
    }

    /// Agave answers both codes for a skipped slot and for a slot its ledger lacks.
    fn is_block_not_found(error: &RpcClientError) -> bool {
        matches!(
            error.kind(),
            ErrorKind::RpcError(RpcError::RpcResponseError {
                code: JSON_RPC_SERVER_ERROR_SLOT_SKIPPED
                    | JSON_RPC_SERVER_ERROR_LONG_TERM_STORAGE_SLOT_SKIPPED,
                ..
            })
        )
    }

    impl super::FinalizedTransactionOrigin for FinalizedRpcOrigin<'_> {
        async fn finalized_slot(&self) -> Result<u64, AuditError> {
            self.client
                .send(
                    RpcRequest::GetSlot,
                    serde_json::json!([CommitmentConfig::finalized()]),
                )
                .await
                .map_err(|error| AuditError::Client(spr_client::ClientError::Rpc(redacted(&error))))
        }

        async fn finalized_event(
            &self,
            location: super::RingEventLocation,
        ) -> Result<RingOrigin, AuditError> {
            let super::RingEventLocation {
                signature,
                event_index,
                ring,
                ..
            } = location;
            if let Some(events) = self.cached.lock().await.get(&(signature, ring)) {
                return events
                    .get(&event_index)
                    .filter(|origin| origin.event.slot == Some(location.slot))
                    .cloned()
                    .ok_or(AuditError::ConfirmedEventMismatch);
            }
            let Some(transaction) = self.transaction(signature).await? else {
                return Err(self.missing_transaction(location).await);
            };
            validate_signature(signature, &transaction)?;
            if transaction.slot != location.slot
                || transaction
                    .transaction
                    .version
                    .as_ref()
                    .is_some_and(|version| *version != TransactionVersion::Number(1))
                || transaction
                    .transaction
                    .meta
                    .as_ref()
                    .is_some_and(|meta| meta.err.is_some())
            {
                return Err(AuditError::ConfirmedEventMismatch);
            }
            let events = ConfirmedRingOrigins {
                signature,
                transaction,
                ring,
            }
            .read_signed()?;
            let event = events
                .get(&event_index)
                .cloned()
                .ok_or(AuditError::ConfirmedEventMismatch)?;
            self.cached.lock().await.insert((signature, ring), events);
            Ok(event)
        }
    }

    impl TransactionOrigin for FinalizedRpcOrigin<'_> {
        async fn origin(
            &self,
            signature: Signature,
            event_index: u16,
            ring: Address,
        ) -> Result<RingOrigin, AuditError> {
            if let Some(events) = self.cached.lock().await.get(&(signature, ring)) {
                return events
                    .get(&event_index)
                    .cloned()
                    .ok_or(AuditError::InvalidEventIndex(event_index));
            }
            let transaction = self
                .transaction(signature)
                .await?
                .ok_or_else(|| unavailable(signature, "finalized transaction body unavailable"))?;
            confirmed_origin_for(signature, transaction, event_index, ring)
        }
    }

    impl TransactionOrigin for AsyncSolanaRpc {
        async fn origin(
            &self,
            signature: Signature,
            event_index: u16,
            ring: Address,
        ) -> Result<RingOrigin, AuditError> {
            let transaction = self
                .client()
                .get_transaction_with_config(&signature, ORIGIN_TRANSACTION_CONFIG)
                .await
                .map_err(|error| unavailable(signature, error))?;
            confirmed_origin_for(signature, transaction, event_index, ring)
        }
    }

    /// The read runs on Tokio's blocking pool, as every other `Blocking` call does.
    impl TransactionOrigin for Blocking<SolanaRpc> {
        async fn origin(
            &self,
            signature: Signature,
            event_index: u16,
            ring: Address,
        ) -> Result<RingOrigin, AuditError> {
            let rpc = self.clone();
            let transaction = tokio::task::spawn_blocking(move || {
                rpc.inner()
                    .client()
                    .get_transaction_with_config(&signature, ORIGIN_TRANSACTION_CONFIG)
            })
            .await
            .map_err(|error| unavailable(signature, error))?
            .map_err(|error| unavailable(signature, error))?;
            confirmed_origin_for(signature, transaction, event_index, ring)
        }
    }
}

#[cfg(test)]
mod tests;
