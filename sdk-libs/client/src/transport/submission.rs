//! Sends a ring operation and proves it again when the chain moved under its proof.

use core::future::Future;
use std::time::Duration;
use tokio::time::Instant;

use custom_ring_interface::{
    storage::{Revision, StorageRegistry},
    tracking::TrackingRegistry,
    CustomRingError, InstructionTag, RingPolicy,
};
use solana_address::Address;
use solana_commitment_config::CommitmentLevel;
use solana_instruction::Instruction;
use solana_instruction_error::InstructionError;
use solana_message::{Hash, VersionedMessage};
use solana_signature::Signature;
use solana_signer::{Signer, SignerError};
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_error::TransactionError;
use solana_transaction_status_client_types::{TransactionConfirmationStatus, TransactionStatus};
use spr_client::{
    compile_message, sign_transaction, AsyncRpc, ClientError, ComputeBudgetConfig,
    RpcSendTransactionConfig,
};
use zolana_ring_policy::OwnerDebit;

use crate::{
    address_ceiling::{FitSigners, TransactionFit},
    client::{RingClient, RingIndexerBackend},
    compute_unit_limit,
    heap::boxed,
    AnonymousTransfer, CustomRing, CustomRingTransfer, DelegateTransfer, PreparedRingDeposit,
    ProvenRingTransfer, PublicOwnerTransfer, RingError, RingMergeOperation, SignatureHistory,
};

#[cfg(test)]
#[path = "../tests/transport/submission.rs"]
mod tests;

/// The header the transaction sends, the size check and the send read one budget.
pub(crate) fn send_budget(tag: InstructionTag, priority_fee: Option<u64>) -> ComputeBudgetConfig {
    let budget = ComputeBudgetConfig::new(compute_unit_limit(tag));
    match priority_fee {
        Some(lamports) => budget.with_priority_fee(lamports),
        None => budget,
    }
}

pub(crate) fn check_transaction_size(
    payer: &Address,
    instruction: &Instruction,
    budget: ComputeBudgetConfig,
) -> Result<(), RingError> {
    TransactionFit::check(instruction, FitSigners::new(*payer), budget)
        .map(drop)
        .map_err(RingError::from)
}

const MAX_ATTEMPTS: u8 = 3;
pub(crate) const PENDING_POLL: Duration = Duration::from_millis(500);
const MAX_PREFETCHED_BLOCKHASH_AGE: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum SubmissionStatus {
    Settled(SettledSubmission),
    Pending { signature: Signature },
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum SettledSubmission {
    Confirmed {
        signature: Signature,
        slot: u64,
    },
    Failed {
        signature: Signature,
        error: TransactionError,
    },
}

pub enum RingOperation<'a> {
    Transfer(Box<CustomRingTransfer<'a>>),
    Anonymous(Box<AnonymousTransfer<'a>>),
    PublicOwners(Box<PublicOwnerTransfer<'a>>),
    Delegate(Box<DelegateTransfer<'a>>),
    Merge(Box<RingMergeOperation>),
    Deposit(Box<PreparedRingDeposit>),
    /// A built instruction, sent as is, its budget from its tag.
    Instruction(Instruction),
}

macro_rules! operations {
    ($($variant:ident($ty:ty) => $wrap:expr,)*) => {$(
        impl<'a> From<$ty> for RingOperation<'a> {
            fn from(value: $ty) -> Self {
                Self::$variant($wrap(value))
            }
        }
    )*};
}

operations! {
    Transfer(CustomRingTransfer<'a>) => Box::new,
    Anonymous(AnonymousTransfer<'a>) => Box::new,
    PublicOwners(PublicOwnerTransfer<'a>) => Box::new,
    Delegate(DelegateTransfer<'a>) => Box::new,
    Merge(RingMergeOperation) => Box::new,
    Deposit(PreparedRingDeposit) => Box::new,
    Instruction(Instruction) => core::convert::identity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BoundRoot {
    /// The registry the program reads the root from.
    pub registry: Address,
    pub revision: Revision,
    pub root: [u8; 32],
    pub tree: RootTree,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RootTree {
    Storage,
    Tracking,
}

impl BoundRoot {
    /// The newest root of the ring's records registry.
    pub(crate) async fn own(
        policy: &RingPolicy,
        rpc: &(impl AsyncRpc + ?Sized),
    ) -> Result<Self, RingError> {
        Self::from_storage_registry(policy.records, rpc).await
    }

    /// The newest root of the curator registry, `None` without a curator source.
    pub(crate) async fn curator(
        policy: &RingPolicy,
        rpc: &(impl AsyncRpc + ?Sized),
    ) -> Result<Option<Self>, RingError> {
        match policy.curator() {
            Some(curator) => Ok(Some(Self::from_storage_registry(curator, rpc).await?)),
            None => Ok(None),
        }
    }

    pub(crate) async fn newest(
        ring: CustomRing,
        rpc: &(impl AsyncRpc + ?Sized),
    ) -> Result<Self, RingError> {
        Self::own(&*ring.require_policy(rpc).await?, rpc).await
    }

    pub(crate) async fn from_storage_registry(
        registry: Address,
        rpc: &(impl AsyncRpc + ?Sized),
    ) -> Result<Self, RingError> {
        let newest = live_registry(registry, rpc).await?.newest();
        Ok(Self {
            registry,
            revision: newest.revision,
            root: newest.hash,
            tree: RootTree::Storage,
        })
    }

    /// The newest root of the ring's pinned tracking registry.
    pub(crate) async fn tracking(
        policy: &RingPolicy,
        rpc: &(impl AsyncRpc + ?Sized),
    ) -> Result<Self, RingError> {
        let newest = live_tracking(policy.tracking, rpc).await?.newest();
        Ok(Self {
            registry: policy.tracking,
            revision: newest.revision,
            root: newest.hash,
            tree: RootTree::Tracking,
        })
    }

    /// `true` once the registry no longer serves the root at its revision.
    async fn replaced(self, client: &(impl AsyncRpc + ?Sized)) -> Result<bool, RingError> {
        let served = match self.tree {
            RootTree::Storage => {
                let registry = live_registry(self.registry, client).await?;
                registry.root(self.revision, client.get_slot().await?)
            }
            RootTree::Tracking => {
                let registry = live_tracking(self.registry, client).await?;
                registry.root(self.revision, client.get_slot().await?)
            }
        };
        Ok(served != Ok(self.root))
    }
}

/// `NotStorageRegistry` unless `registry` is an initialized storage registry.
pub async fn live_registry(
    registry: Address,
    rpc: &(impl AsyncRpc + ?Sized),
) -> Result<StorageRegistry, RingError> {
    rpc.get_account(registry)
        .await?
        .and_then(|account| StorageRegistry::decode(&account.owner, &account.data))
        .ok_or(RingError::NotStorageRegistry { registry })
}

async fn live_tracking(
    registry: Address,
    rpc: &(impl AsyncRpc + ?Sized),
) -> Result<TrackingRegistry, RingError> {
    rpc.get_account(registry)
        .await?
        .and_then(|account| TrackingRegistry::decode(&account.owner, &account.data))
        .ok_or(RingError::NotStorageRegistry { registry })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BoundPolicy {
    pub ring: CustomRing,
    pub hash: [u8; 32],
}

/// Ring refusals a fresh proof fixes, rows parsed verbatim by the TS parity test.
const REPROOF: [(CustomRingError, Reproof); 4] = [
    (CustomRingError::RootNotServed, Reproof::Fixes),
    (CustomRingError::TrackingRootBelowFloor, Reproof::Fixes),
    (CustomRingError::UnboundRegistry, Reproof::Fixes),
    (CustomRingError::ProofVerificationFailed, Reproof::IfMoved),
];

enum Reproof {
    /// The program refused a root or registry the chain since replaced or raised.
    Fixes,
    /// Counts only once a value the proof binds moved on chain.
    IfMoved,
}

/// Every value a proof binds that the chain can move before it lands.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct BoundState {
    pub roots: Vec<BoundRoot>,
    pub policy: Option<BoundPolicy>,
}

impl BoundState {
    /// A failed verification counts only once a bound value moved.
    async fn reproof_fixes(
        &self,
        error: &TransactionError,
        client: &(impl AsyncRpc + ?Sized),
    ) -> Result<bool, RingError> {
        let Some(code) = ring_error(error) else {
            return Ok(matches!(error, TransactionError::BlockhashNotFound));
        };
        match REPROOF
            .iter()
            .find(|(stale, _)| code == *stale as u32)
            .map(|(_, reproof)| reproof)
        {
            Some(Reproof::Fixes) => Ok(true),
            Some(Reproof::IfMoved) => self.moved(client).await,
            None => Ok(false),
        }
    }

    async fn moved(&self, client: &(impl AsyncRpc + ?Sized)) -> Result<bool, RingError> {
        for root in &self.roots {
            if root.replaced(client).await? {
                return Ok(true);
            }
        }
        if let Some(policy) = self.policy {
            if policy.ring.require_policy(client).await?.policy_hash != policy.hash {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

struct Proved {
    instruction: Instruction,
    budget: ComputeBudgetConfig,
    bound: BoundState,
    charged_outflows: Vec<OwnerDebit>,
}

/// One transaction the submission owes, held from before its broadcast until its signature resolves.
struct Attempt {
    payer: Address,
    proved: Proved,
    sent: Option<Sent>,
}

struct Sent {
    transaction: VersionedTransaction,
    last_valid_block_height: u64,
    /// Preflight refused it, a later lookup would read an unknown signature and lose the error.
    refused: Option<TransactionError>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Unknown,
    Confirmed {
        slot: u64,
    },
    Failed(TransactionError),
    /// A fresh proof fixes the failure.
    Stale(TransactionError),
}

pub trait SubmissionSigners: Sync {
    fn payer(&self) -> Address;
    fn additional(&self) -> impl Iterator<Item = Address>;
    /// One signature per required signer, in the message's account order.
    fn sign(
        &self,
        message: &VersionedMessage,
    ) -> impl std::future::Future<Output = Result<Vec<Signature>, RingError>> + Send;
}

pub struct LocalSigners<'a> {
    pub payer: &'a (dyn Signer + Sync),
    pub signers: &'a [&'a (dyn Signer + Sync)],
}

impl LocalSigners<'_> {
    pub fn all(&self) -> impl Iterator<Item = &(dyn Signer + Sync)> {
        core::iter::once(self.payer).chain(self.signers.iter().copied())
    }
}

impl SubmissionSigners for LocalSigners<'_> {
    fn payer(&self) -> Address {
        self.payer.pubkey()
    }

    fn additional(&self) -> impl Iterator<Item = Address> {
        self.signers.iter().map(|signer| signer.pubkey())
    }

    async fn sign(&self, message: &VersionedMessage) -> Result<Vec<Signature>, RingError> {
        let signers: Vec<_> = self.all().map(|signer| signer as &dyn Signer).collect();
        Ok(sign_transaction(message.clone(), &signers)?.signatures)
    }
}

#[derive(Clone, Copy)]
struct PrefetchedBlockhash {
    blockhash: Hash,
    last_valid_block_height: u64,
    fetched_at: Instant,
}

impl PrefetchedBlockhash {
    fn is_fresh(self) -> bool {
        self.fetched_at.elapsed() <= MAX_PREFETCHED_BLOCKHASH_AGE
    }
}

struct ProvedWithBlockhash<T> {
    value: T,
    blockhash: Option<PrefetchedBlockhash>,
}

struct PreparedAttempt {
    attempt: Attempt,
    prefetched_blockhash: Option<PrefetchedBlockhash>,
}

async fn prove_with_blockhash<R: AsyncRpc + ?Sized, T>(
    rpc: &R,
    proving: impl Future<Output = Result<T, RingError>>,
) -> Result<ProvedWithBlockhash<T>, RingError> {
    let fetched_at = Instant::now();
    let prefetch = rpc.get_latest_blockhash();
    tokio::pin!(proving, prefetch);
    let (value, prefetched) = tokio::select! {
        biased;
        blockhash = &mut prefetch => (proving.await?, blockhash.ok()),
        proved = &mut proving => (proved?, None),
    };
    let blockhash = prefetched
        .filter(|_| fetched_at.elapsed() <= MAX_PREFETCHED_BLOCKHASH_AGE)
        .map(|(blockhash, last_valid_block_height)| PrefetchedBlockhash {
            blockhash,
            last_valid_block_height,
            fetched_at,
        });
    Ok(ProvedWithBlockhash { value, blockhash })
}

struct UnsignedAttempt<'a> {
    payer: Address,
    proved: &'a Proved,
    prefetched: Option<PrefetchedBlockhash>,
}

impl UnsignedAttempt<'_> {
    async fn sign<R: AsyncRpc + ?Sized>(
        self,
        rpc: &R,
        signers: &impl SubmissionSigners,
    ) -> Result<Sent, RingError> {
        let (blockhash, last_valid_block_height) =
            match self.prefetched.filter(|blockhash| blockhash.is_fresh()) {
                Some(prefetched) => (prefetched.blockhash, prefetched.last_valid_block_height),
                None => rpc.get_latest_blockhash().await?,
            };
        let message = compile_message(
            &self.payer,
            core::slice::from_ref(&self.proved.instruction),
            blockhash,
            self.proved.budget,
        )?;
        let signatures = signers.sign(&message).await?;
        let transaction = VersionedTransaction {
            signatures,
            message,
        };
        // An unverified signature would broadcast and hold the inputs until expiry.
        if transaction.sanitize().is_err()
            || !transaction
                .verify_with_results()
                .into_iter()
                .all(|verified| verified)
        {
            return Err(RingError::SubmissionSignatures);
        }
        Ok(Sent {
            transaction,
            last_valid_block_height,
            refused: None,
        })
    }
}

#[must_use]
pub struct RingSubmission<'a> {
    operation: RingOperation<'a>,
    priority_fee: Option<u64>,
    pending: Option<Attempt>,
    prefetched_blockhash: Option<PrefetchedBlockhash>,
    attempts: u8,
    terminal: Option<SubmissionStatus>,
}

impl<'a> RingSubmission<'a> {
    pub fn new(operation: impl Into<RingOperation<'a>>) -> Self {
        Self {
            operation: operation.into(),
            priority_fee: None,
            pending: None,
            prefetched_blockhash: None,
            attempts: 0,
            terminal: None,
        }
    }

    /// Lamports the v1 header carries, refused before proving past the size ceiling.
    pub fn with_priority_fee(mut self, lamports: u64) -> Self {
        self.priority_fee = Some(lamports);
        self.operation = self.operation.with_priority_fee(lamports);
        self
    }

    pub fn pending_transaction(&self) -> Option<&VersionedTransaction> {
        let sent = self.pending.as_ref()?.sent.as_ref()?;
        Some(&sent.transaction)
    }

    pub fn attempts(&self) -> u8 {
        self.attempts
    }

    /// The notes of the deposit's latest attempt, the ones a confirmation settled, in output order.
    pub fn deposit_utxos(&self) -> Option<&[spr_transaction::Utxo]> {
        match &self.operation {
            RingOperation::Deposit(deposit) => Some(deposit.utxos()),
            _ => None,
        }
    }

    /// Holds the attempt unsigned, `send` signs only after its charges were read here.
    pub async fn prove<R: AsyncRpc, I: RingIndexerBackend>(
        &mut self,
        client: &RingClient<R, I>,
        payer: &(dyn Signer + Sync),
        signers: &[&(dyn Signer + Sync)],
    ) -> Result<&[OwnerDebit], RingError> {
        self.prove_with(client, &LocalSigners { payer, signers })
            .await
    }

    pub async fn prove_with<R: AsyncRpc, I: RingIndexerBackend>(
        &mut self,
        client: &RingClient<R, I>,
        signers: &impl SubmissionSigners,
    ) -> Result<&[OwnerDebit], RingError> {
        if self.pending.is_none() && self.terminal.is_none() {
            let prepared = boxed(|| self.prepare(client, signers)).await?;
            self.pending = Some(prepared.attempt);
            self.prefetched_blockhash = prepared.prefetched_blockhash;
        }
        Ok(self.charges())
    }

    /// Empty before `prove` and once the submission settles.
    pub fn charges(&self) -> &[OwnerDebit] {
        self.pending
            .as_ref()
            .map_or(&[], |attempt| &attempt.proved.charged_outflows)
    }

    /// Inputs stay reserved while the sent signature is unresolved.
    pub async fn send<R: AsyncRpc + SignatureHistory, I: RingIndexerBackend>(
        &mut self,
        client: &RingClient<R, I>,
        payer: &(dyn Signer + Sync),
        signers: &[&(dyn Signer + Sync)],
    ) -> Result<SubmissionStatus, RingError> {
        self.send_with(client, &LocalSigners { payer, signers })
            .await
    }

    pub async fn send_with<R: AsyncRpc + SignatureHistory, I: RingIndexerBackend>(
        &mut self,
        client: &RingClient<R, I>,
        signers: &impl SubmissionSigners,
    ) -> Result<SubmissionStatus, RingError> {
        if let Some(terminal) = &self.terminal {
            return Ok(terminal.clone());
        }
        loop {
            // 1. A held attempt reconciles ahead of any new proof or broadcast. Its transaction
            // can land until its blockhash expires, and a nullifier stops no double landing of a
            // deposit, so a new proof waits for a final status. Every RPC error below returns with
            // the attempt still held, and the next call resumes here.
            // A reproof keeps the operation's amounts, so its charges are the ones `prove` showed.
            let attempt = match self.pending.take() {
                Some(attempt) => attempt,
                None if self.attempts == 0 => return Err(RingError::SubmissionUnproved),
                None => {
                    let prepared = boxed(|| self.prepare(client, signers)).await?;
                    self.prefetched_blockhash = prepared.prefetched_blockhash;
                    prepared.attempt
                }
            };
            let attempt = self.pending.insert(attempt);
            // 2. The signature enters the held state ahead of the bytes, a broadcast whose future
            // is dropped or whose answer is lost stays reconcilable. Only a preflight refusal says
            // the bytes did not land, any other send error leaves the outcome to the lookup.
            let sent = match &mut attempt.sent {
                Some(sent) => sent,
                unsent => {
                    let built = UnsignedAttempt {
                        payer: attempt.payer,
                        proved: &attempt.proved,
                        prefetched: self.prefetched_blockhash.take(),
                    }
                    .sign(client.spr(), signers)
                    .await?;
                    let sent = unsent.insert(built);
                    let config = RpcSendTransactionConfig {
                        preflight_commitment: Some(CommitmentLevel::Confirmed),
                        ..RpcSendTransactionConfig::default()
                    };
                    sent.refused = client
                        .spr()
                        .send_transaction_with_config(&sent.transaction, config)
                        .await
                        .err()
                        .and_then(transaction_error);
                    sent
                }
            };
            let signature = sent.transaction.signatures[0];
            let last_valid_block_height = sent.last_valid_block_height;
            // 3. An unknown status returns as pending below, with nothing released.
            let observed = match sent.refused.clone() {
                Some(error) => Outcome::Failed(error),
                None => outcome(client.spr(), signature, last_valid_block_height).await?,
            };
            // 4. Failed or expired is final, the transaction can no longer land.
            let observed = match observed {
                Outcome::Failed(error) => {
                    if attempt
                        .proved
                        .bound
                        .reproof_fixes(&error, client.spr())
                        .await?
                    {
                        Outcome::Stale(error)
                    } else {
                        Outcome::Failed(error)
                    }
                }
                observed => observed,
            };
            if let Some(status) = self.settle(signature, observed) {
                return Ok(status);
            }
        }
    }

    pub async fn send_until_settled<R: AsyncRpc + SignatureHistory, I: RingIndexerBackend>(
        &mut self,
        client: &RingClient<R, I>,
        payer: &(dyn Signer + Sync),
        signers: &[&(dyn Signer + Sync)],
    ) -> Result<SettledSubmission, RingError> {
        self.send_until_settled_with(client, &LocalSigners { payer, signers })
            .await
    }

    pub async fn send_until_settled_with<R: AsyncRpc + SignatureHistory, I: RingIndexerBackend>(
        &mut self,
        client: &RingClient<R, I>,
        signers: &impl SubmissionSigners,
    ) -> Result<SettledSubmission, RingError> {
        loop {
            match boxed(|| self.send_with(client, signers)).await? {
                SubmissionStatus::Settled(settled) => return Ok(settled),
                SubmissionStatus::Pending { .. } => tokio::time::sleep(PENDING_POLL).await,
            }
        }
    }

    /// An error after the broadcast carries the sent signature.
    pub(crate) async fn land<R: AsyncRpc + SignatureHistory, I: RingIndexerBackend>(
        &mut self,
        client: &RingClient<R, I>,
        payer: &(dyn Signer + Sync),
        signers: &[&(dyn Signer + Sync)],
    ) -> Result<Signature, RingError> {
        self.prove(client, payer, signers).await?;
        let settled = boxed(|| self.send_until_settled(client, payer, signers))
            .await
            .map_err(|error| match self.pending_transaction() {
                Some(sent) => RingError::Unsettled {
                    signature: sent.signatures[0],
                    error: Box::new(error),
                },
                None => error,
            })?;
        match settled {
            SettledSubmission::Confirmed { signature, .. } => Ok(signature),
            SettledSubmission::Failed { signature, error } => {
                Err(RingError::Rejected { signature, error })
            }
        }
    }

    /// The proven attempt alone, a reproof resends its instruction.
    pub(crate) fn detached(self) -> Result<RingSubmission<'static>, RingError> {
        let attempt = self.pending.ok_or(RingError::SubmissionUnproved)?;
        Ok(RingSubmission {
            operation: RingOperation::Instruction(attempt.proved.instruction.clone()),
            priority_fee: self.priority_fee,
            pending: Some(attempt),
            prefetched_blockhash: self.prefetched_blockhash,
            attempts: self.attempts,
            terminal: self.terminal,
        })
    }

    /// Proves the next attempt, nothing held and every earlier signature final.
    async fn prepare<R: AsyncRpc, I: RingIndexerBackend>(
        &mut self,
        client: &RingClient<R, I>,
        signers: &impl SubmissionSigners,
    ) -> Result<PreparedAttempt, RingError> {
        self.operation.refresh_for_retry()?;
        let payer = signers.payer();
        let public: Vec<_> = core::iter::once(payer)
            .chain(signers.additional())
            .collect();
        self.operation
            .check_public_signers(client.spr(), &public)
            .await?;
        let ProvedWithBlockhash {
            value: proved,
            blockhash: prefetched_blockhash,
        } = prove_with_blockhash(
            client.spr(),
            boxed(|| self.operation.prove(client, payer, self.priority_fee)),
        )
        .await?;
        if proved
            .instruction
            .accounts
            .iter()
            .any(|account| account.is_signer && !public.contains(&account.pubkey))
        {
            return Err(SignerError::NotEnoughSigners.into());
        }
        check_transaction_size(&payer, &proved.instruction, proved.budget)?;
        self.attempts += 1;
        Ok(PreparedAttempt {
            attempt: Attempt {
                payer,
                proved,
                sent: None,
            },
            prefetched_blockhash,
        })
    }

    /// `None` continues the loop and releases a stale failure below the attempt limit to a new proof.
    fn settle(&mut self, signature: Signature, outcome: Outcome) -> Option<SubmissionStatus> {
        let settled = match outcome {
            Outcome::Unknown => return Some(SubmissionStatus::Pending { signature }),
            Outcome::Confirmed { slot } => SettledSubmission::Confirmed { signature, slot },
            Outcome::Failed(error) => SettledSubmission::Failed { signature, error },
            Outcome::Stale(error) => {
                if self.attempts < MAX_ATTEMPTS {
                    self.pending = None;
                    self.prefetched_blockhash = None;
                    return None;
                }
                SettledSubmission::Failed { signature, error }
            }
        };
        self.pending = None;
        self.prefetched_blockhash = None;
        let terminal = SubmissionStatus::Settled(settled);
        self.terminal = Some(terminal.clone());
        Some(terminal)
    }
}

impl RingOperation<'_> {
    /// A proof that failed spends its frame as one that landed does.
    fn refresh_for_retry(&mut self) -> Result<(), RingError> {
        if let Self::Deposit(deposit) = self {
            if deposit.frame_spent() {
                **deposit = deposit.fresh_attempt()?;
            }
        }
        Ok(())
    }

    async fn check_public_signers(
        &self,
        client: &(impl AsyncRpc + ?Sized),
        signers: &[Address],
    ) -> Result<(), RingError> {
        let signers = signers.iter().copied();
        match self {
            Self::Anonymous(transfer) => transfer.check_public_signers(signers),
            Self::Merge(operation) => {
                let config = operation.prepared.ring().require_config(client).await?;
                operation.prepared.check_public_signers(signers, &config)
            }
            Self::Deposit(deposit) => deposit.check_public_signers(signers),
            Self::Transfer(_)
            | Self::PublicOwners(_)
            | Self::Delegate(_)
            | Self::Instruction(_) => Ok(()),
        }
    }

    fn with_priority_fee(self, lamports: u64) -> Self {
        match self {
            Self::Transfer(transfer) => {
                Self::Transfer(Box::new(transfer.with_priority_fee(lamports)))
            }
            Self::Anonymous(transfer) => {
                Self::Anonymous(Box::new(transfer.with_priority_fee(lamports)))
            }
            Self::PublicOwners(transfer) => {
                Self::PublicOwners(Box::new(transfer.with_priority_fee(lamports)))
            }
            Self::Delegate(transfer) => {
                Self::Delegate(Box::new(transfer.with_priority_fee(lamports)))
            }
            Self::Merge(operation) => Self::Merge(Box::new(RingMergeOperation {
                prepared: operation.prepared.with_priority_fee(lamports),
                input: operation.input,
            })),
            Self::Deposit(deposit) => Self::Deposit(Box::new(deposit.with_priority_fee(lamports))),
            Self::Instruction(instruction) => Self::Instruction(instruction),
        }
    }

    async fn prove<R: AsyncRpc, I: RingIndexerBackend>(
        &self,
        client: &RingClient<R, I>,
        payer: Address,
        priority_fee: Option<u64>,
    ) -> Result<Proved, RingError> {
        let proved = |instruction, tag, bound| Proved {
            instruction,
            budget: send_budget(tag, priority_fee),
            bound,
            charged_outflows: Vec::new(),
        };
        let transfer = |proven: ProvenRingTransfer, tag| -> Result<Proved, RingError> {
            let unpaid = proved(proven.instruction()?, tag, proven.bound());
            Ok(Proved {
                charged_outflows: proven.charged_outflows,
                ..unpaid
            })
        };
        Ok(match self {
            Self::Transfer(operation) => transfer(
                boxed(|| operation.prove(client)).await?,
                InstructionTag::Transfer,
            )?,
            Self::Anonymous(operation) => transfer(
                boxed(|| operation.prove(client)).await?,
                InstructionTag::Transfer,
            )?,
            Self::PublicOwners(operation) => transfer(
                boxed(|| operation.prove(client)).await?,
                InstructionTag::Transfer,
            )?,
            Self::Delegate(operation) => transfer(
                boxed(|| operation.prove(client)).await?,
                InstructionTag::AuthorityTransfer,
            )?,
            Self::Merge(operation) => {
                let proven = boxed(|| {
                    operation
                        .prepared
                        .clone()
                        .prove(operation.input.clone(), payer, client)
                })
                .await?;
                proved(
                    proven.instruction(payer)?,
                    InstructionTag::Merge,
                    BoundState {
                        roots: vec![proven.bound_root()],
                        ..BoundState::default()
                    },
                )
            }
            Self::Deposit(deposit) => transfer(
                boxed(|| deposit.prove_transfer(client)).await?,
                InstructionTag::Transfer,
            )?,
            Self::Instruction(instruction) => {
                let tag = instruction
                    .data
                    .first()
                    .and_then(|tag| InstructionTag::try_from(*tag).ok())
                    .ok_or(CustomRingError::InvalidInstructionData)?;
                proved(instruction.clone(), tag, BoundState::default())
            }
        })
    }
}

/// Past expiry only the ledger's absent answer releases the attempt and a failed lookup surfaces.
pub(crate) async fn outcome(
    client: &(impl AsyncRpc + SignatureHistory + ?Sized),
    signature: Signature,
    last_valid_block_height: u64,
) -> Result<Outcome, RingError> {
    if let Ok(Some(outcome)) = observe(client, signature).await {
        return Ok(outcome);
    }
    if client.get_block_height().await? <= last_valid_block_height {
        return Ok(Outcome::Unknown);
    }
    // A signature that landed between the lookups or left the status cache reads absent above. A
    // release on that answer rebuilds the operation and debits a deposit's funder a second time.
    let statuses = client
        .signature_statuses_with_history(vec![signature])
        .await?;
    Ok(decode_status(statuses).unwrap_or(Outcome::Failed(TransactionError::BlockhashNotFound)))
}

/// `None` for a signature the cluster does not know.
async fn observe(
    client: &(impl AsyncRpc + ?Sized),
    signature: Signature,
) -> Result<Option<Outcome>, RingError> {
    let statuses = client.get_signature_statuses(vec![signature]).await?;
    Ok(decode_status(statuses))
}

/// `AlreadyProcessed` stays in doubt, a resent request reads it after the bytes landed.
pub(crate) fn transaction_error(error: ClientError) -> Option<TransactionError> {
    match error {
        ClientError::SolanaRpcTransaction { source, .. } => source
            .get_transaction_error()
            .filter(|error| *error != TransactionError::AlreadyProcessed),
        _ => None,
    }
}

fn decode_status(statuses: Vec<Option<TransactionStatus>>) -> Option<Outcome> {
    let Ok([status]) = <[_; 1]>::try_from(statuses) else {
        return Some(Outcome::Unknown);
    };
    let status = status?;
    if !matches!(
        status.confirmation_status,
        Some(TransactionConfirmationStatus::Confirmed | TransactionConfirmationStatus::Finalized)
    ) {
        return Some(Outcome::Unknown);
    }
    Some(match status.err {
        None => Outcome::Confirmed { slot: status.slot },
        Some(error) => Outcome::Failed(error),
    })
}

/// The attempt compiles a one-instruction message.
fn ring_error(error: &TransactionError) -> Option<u32> {
    match error {
        TransactionError::InstructionError(0, InstructionError::Custom(code)) => Some(*code),
        _ => None,
    }
}
