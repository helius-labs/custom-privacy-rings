use std::{future::Future, sync::Arc, time::Duration};

use async_trait::async_trait;
use jsonrpsee::types::ErrorObjectOwned;
use log::warn;
use sea_orm::{
    sqlx::error::{Error as SqlxError, ErrorKind},
    DatabaseConnection, DbErr, RuntimeErr, TransactionTrait,
};
use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_instruction::Instruction;
use solana_message::VersionedMessage;
use spl_token_2022_interface::{
    extension::{BaseStateWithExtensions, ExtensionType, StateWithExtensions},
    state::{Account, Mint},
};
use spr_client::compile_message;
use spr_instruction::instruction::CreateAssociatedTokenAccount;
use spr_interface::{SPL_TOKEN_2022_PROGRAM_ID, SPL_TOKEN_ACCOUNT_LEN, SPL_TOKEN_PROGRAM_ID};
use spr_keypair::{PublicKey, ShieldedAddress, ViewingKey};
use thiserror::Error;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;
use zolana_operator_custody::SigningIdentity;
use zolana_ring_client::{
    rpc::{
        CoSignTransactionRequest, CoSignTransactionResponse, GetRelayQuoteRequest,
        GetRelayStatusRequest, PrepareRelayRequest, ReadTarget, RelayId, RelayIntent,
        RelayMergeInputs, RelayProofInputs, RelayProofInputsError, RelayQuote, RelayRail,
        RelayRequestAttestation, RelayStatus, RelayStep, ServiceTarget, SubmitRelayRequest,
        TokenAccountSetupError,
    },
    AuditRow, FitError, FitSigners, ListSaltResolver, RingError, TransactionFit,
    WithdrawalTokenAccount,
};
use zolana_ring_transaction::ClassifiedInput;

use ring_service_core::{
    database::Store,
    landing::{signature_fees, Attempt, ChainOutcome, ChainSubmit, Landing, LatestBlockhash},
    upstream::TransactionSource,
};
use zolana_operator_custody::{presigned_transaction, CollectedSignature};
use zolana_ring_indexer::redact::redacted;

use crate::{
    authority_transfer::AuthorityTransferError,
    error::{RingAuditError, RingRelayError, ServiceError},
    managed_merge::OwnerMerge,
    merge_inputs::{HoldInputs, MergeInputs},
    relay_prover::{EncryptedDelegate, ProvenRelay, RelayParties, RelayProofRequest, RelayProver},
    relay_reservations::{
        Admission, Admit, AttemptEnd, Bind, Claim, ClaimCleanup, Fund, FundOutcome, Lease,
        RelayBudget, RelayReservations, Release, Reservation, SpendCheck, LEASE_SLOTS,
    },
    relays::{
        Committed, FinalizingRelay, PendingCoSign, PendingSignatureRelay, PendingStatus,
        RelayEvent, RelayRecord, RelayRevision, RelayRow, RelayState, RelayStore, SignerAdmission,
        Transition, TransitionError, PENDING_PAGE_LEN,
    },
};
use ring_audit::shared::Shared;
use ring_cosigner::{
    cosign::{
        CoSignDecision, CoSignError, CoSignFlows, CoSignPolicy, CoSignRefusal, CoSignRequest,
        CoSignSettlement, RefusingCoSigner, RequestDigest, Sender,
    },
    cosigner::DirectCoSign,
};

pub(crate) const QUOTE_SLOTS: u64 = LEASE_SLOTS;
pub const RELAY_TRACK_INTERVAL: Duration = Duration::from_secs(2);
const MAX_CONCURRENT_PROOFS: usize = 4;
const EXPIRED: &str = "the relay message expired before it landed";

const MANAGED_MERGE_DOMAIN: &[u8] = b"zolana/ring-rpc-managed-merge";
/// One blockhash lifetime for the wallet to sign the stored message.
pub const ABANDONED_AFTER_SLOTS: u64 = QUOTE_SLOTS;
const SWEEP_PAGE: u64 = 16;
const MAX_PENDING_PAGES: usize = 256;
const ATTEMPT_KEY_DOMAIN: &[u8] = b"zolana/ring-rpc-attempt";
const DELEGATE_KEY_DOMAIN: &[u8] = b"zolana/ring-rpc-attempt-delegate";
const MERGE_KEY_DOMAIN: &[u8] = b"zolana/ring-rpc-attempt-merge";
const SIGNER_KEY_DOMAIN: &[u8] = b"zolana/ring-rpc-signer";

#[derive(Debug, Error)]
pub enum RelayError {
    #[error("the ring is not relayed here")]
    RingNotServed,
    #[error("the quote names another fee payer")]
    QuoteFeePayer,
    #[error("the quote expired")]
    QuoteExpired,
    #[error("the quote outlasts the relay window")]
    QuoteWindow,
    #[error("the proof inputs are invalid because {0}")]
    ProofInputs(#[from] RelayProofInputsError),
    #[error("the proof inputs name another ring")]
    RingMismatch,
    #[error("the proof inputs name another rail")]
    RailMismatch,
    #[error("the owner signature does not sign the proof inputs")]
    OwnerSignature,
    #[error("the transfer is refused because {0}")]
    Proof(String),
    #[error("the co-signer refused the transfer")]
    CoSignRefused,
    #[error("the relay is unknown")]
    UnknownRelay,
    #[error("the relay message awaits no signature from the signer")]
    UnexpectedSigner,
    #[error("the signature does not sign the relay message")]
    SignerSignature,
    #[error(transparent)]
    TokenAccountSetup(#[from] TokenAccountSetupError),
    #[error("the depositor is the relay fee payer")]
    DepositorIsFeePayer,
    #[error("the relay budget has no room for the request")]
    Budget,
    #[error("the signer holds its whole share of the relay budget")]
    SignerBudget,
    #[error("the request does not carry the ring delegate's signature")]
    DelegateSignature,
    #[error("the relay spent the allowance the request holds")]
    Allowance,
    #[error("an earlier relay of the request can still land")]
    LiveAttempt,
    #[error("the request does not carry the depositor's signature")]
    DepositorSignature,
    #[error("the relay budget is unset, the operator pays for no transaction")]
    BudgetUnset,
    /// One code per row, a client reads the row from the code alone.
    #[error("the sealed auditor stream does not open under the key the records select, seal under the {row:?} row and sign again")]
    Reseal { row: AuditRow },
    #[error("the message does not fit one v1 transaction because {reason}")]
    Oversized { reason: String },
}

pub enum RelayPayload {
    Transfer(RelayProofInputs),
    /// A transfer frame of only dummies on the deposit rail.
    Deposit(RelayProofInputs),
    Merge(RelayMergeInputs),
}

/// Admits a ring only while its config names an auditor key the service holds.
#[async_trait]
pub trait ServedRings: Send + Sync {
    async fn check(&self, ring: Address) -> Result<(), RingRelayError>;

    async fn delegate(&self, ring: Address) -> Result<Option<Address>, RingRelayError>;

    async fn list_salt(
        &self,
        _ring: Address,
        _member: [u8; 32],
    ) -> Result<Option<Zeroizing<[u8; 32]>>, RingRelayError> {
        Ok(None)
    }
}

struct RingListSaltResolver {
    rings: Arc<dyn ServedRings>,
    ring: Address,
}

#[async_trait]
impl ListSaltResolver for RingListSaltResolver {
    async fn list_salt(&self, member: [u8; 32]) -> Result<Option<Zeroizing<[u8; 32]>>, RingError> {
        self.rings
            .list_salt(self.ring, member)
            .await
            .map_err(|error| match error {
                RingRelayError::Service(ServiceError::Upstream(error)) => RingError::Client(error),
                RingRelayError::Service(ServiceError::Refused(refused)) => {
                    RingError::Indexer(refused)
                }
                other => RingError::Client(spr_client::ClientError::Rpc(other.to_string())),
            })
    }
}

struct NoRings;

#[must_use]
pub struct RelayParts {
    pub store: Store,
    pub prover: Arc<dyn RelayProver>,
    /// The SPP payer every relayed message names.
    pub fee_payer: SigningIdentity,
    pub chain: Arc<dyn ChainSubmit>,
}

/// One stored record per `relayId`.
pub struct Relay {
    service: ServiceTarget,
    store: Store,
    prover: Arc<dyn RelayProver>,
    fee_payer: SigningIdentity,
    chain: Arc<dyn ChainSubmit>,
    rings: Arc<dyn ServedRings>,
    co_signer: Arc<dyn CoSignPolicy>,
    proofs: Semaphore,
    budget: RelayBudget,
}

#[must_use]
struct PrepareCheck<'a> {
    target: ReadTarget,
    request: &'a PrepareRelayRequest,
    payload: &'a RelayPayload,
    fee_payer: Address,
    slot: u64,
}

struct Checked {
    owner_signature: Option<[u8; 64]>,
    signer: Address,
    setup: Vec<CreateAssociatedTokenAccount>,
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReservationAfterWrite {
    Keep,
    Free(RequestDigest),
}

enum WriteError {
    /// The commit was never sent.
    Uncommitted(DbErr),
    /// The write may have committed unless the store refused it.
    Committing(DbErr),
}

enum UnstoredWrite<'a> {
    /// Another record holds the relay id.
    Existing,
    Failed(&'a WriteError),
}

#[must_use]
struct FailedWrite<'a> {
    write: UnstoredWrite<'a>,
    request_digest: Option<RequestDigest>,
    stored: Result<Option<&'a RelayRecord>, &'a DbErr>,
}

#[must_use]
enum Applied {
    /// The caller wrote the next revision.
    Written(RelayRow),
    /// Another writer moved the relay first, the row is the stored one.
    Overtaken(RelayRow),
    Unchanged(RelayRow),
}

/// One table maps each variant to its code and lists the codes.
macro_rules! relay_codes {
    ($($name:ident: $refusal:pat => $code:expr,)+) => {
        pub const fn code(&self) -> i32 {
            match self {
                $($refusal => $code,)+
            }
        }

        #[cfg(any(test, feature = "test-fixtures"))]
        pub fn codes() -> Vec<ring_service_core::error::RefusalCode> {
            vec![$(ring_service_core::error::RefusalCode {
                code: $code,
                name: concat!("RelayError::", stringify!($name)),
            }),+]
        }
    };
}

impl RelayError {
    relay_codes! {
        RingNotServed: Self::RingNotServed => -32100,
        QuoteFeePayer: Self::QuoteFeePayer => -32101,
        QuoteExpired: Self::QuoteExpired => -32102,
        QuoteWindow: Self::QuoteWindow => -32103,
        ProofInputs: Self::ProofInputs(_) => -32104,
        RingMismatch: Self::RingMismatch => -32105,
        RailMismatch: Self::RailMismatch => -32106,
        OwnerSignature: Self::OwnerSignature => -32107,
        Proof: Self::Proof(_) => -32108,
        CoSignRefused: Self::CoSignRefused => -32109,
        UnknownRelay: Self::UnknownRelay => -32110,
        UnexpectedSigner: Self::UnexpectedSigner => -32111,
        SignerSignature: Self::SignerSignature => -32112,
        TokenAccountSetup: Self::TokenAccountSetup(_) => -32200,
        DepositorIsFeePayer: Self::DepositorIsFeePayer => -32201,
        Budget: Self::Budget => -32203,
        SignerBudget: Self::SignerBudget => -32204,
        DelegateSignature: Self::DelegateSignature => -32206,
        Allowance: Self::Allowance => -32207,
        LiveAttempt: Self::LiveAttempt => -32208,
        DepositorSignature: Self::DepositorSignature => -32209,
        BudgetUnset: Self::BudgetUnset => -32210,
        ResealNarrow: Self::Reseal { row: AuditRow::Narrow } => -32211,
        ResealWide: Self::Reseal { row: AuditRow::Wide } => -32212,
        Oversized: Self::Oversized { .. } => -32216,
    }

    /// A refused transfer is the caller's, an unreachable chain or prover is the service's.
    pub(crate) fn proof(error: RingError) -> RingRelayError {
        match error {
            RingError::Client(error) => RingRelayError::Service(ServiceError::Upstream(error)),
            RingError::Indexer(refused) => RingRelayError::Service(ServiceError::Refused(refused)),
            RingError::ResealRequired { row } => Self::Reseal { row }.into(),
            oversized @ (RingError::TransferTooWide { .. }
            | RingError::TransactionTooLarge { .. }
            | RingError::TooManyAddresses { .. }) => Self::Oversized {
                reason: oversized.to_string(),
            }
            .into(),
            refused => Self::Proof(refused.to_string()).into(),
        }
    }
}

impl From<&RelayError> for ErrorObjectOwned {
    fn from(error: &RelayError) -> Self {
        Self::owned(error.code(), error.to_string(), None::<()>)
    }
}

/// The rings the audit state holds a key for.
pub struct SharedRings<S>(pub Arc<Shared<S>>);

#[async_trait]
impl<S: TransactionSource + 'static> ServedRings for SharedRings<S> {
    async fn check(&self, ring: Address) -> Result<(), RingRelayError> {
        let served = match self.0.service(Some(ring)) {
            Ok(service) => service.served_config().await?.is_some(),
            Err(RingAuditError::RingNotServed) => false,
            Err(error) => return Err(error.into()),
        };
        served
            .then_some(())
            .ok_or_else(|| RelayError::RingNotServed.into())
    }

    async fn list_salt(
        &self,
        ring: Address,
        member: [u8; 32],
    ) -> Result<Option<Zeroizing<[u8; 32]>>, RingRelayError> {
        Ok(self
            .0
            .service(Some(ring))?
            .enrolled_list_salt_by_member(&member)
            .await?)
    }

    async fn delegate(&self, ring: Address) -> Result<Option<Address>, RingRelayError> {
        Ok(self
            .0
            .source
            .ring_config(ring)
            .await?
            .and_then(|config| config.delegate()))
    }
}

#[async_trait]
impl ServedRings for NoRings {
    async fn delegate(&self, _ring: Address) -> Result<Option<Address>, RingRelayError> {
        Ok(None)
    }

    async fn check(&self, _ring: Address) -> Result<(), RingRelayError> {
        Err(RelayError::RingNotServed.into())
    }
}

impl Relay {
    /// A deposit or merge request signs `service` into its attestation.
    pub fn new(parts: RelayParts, service: ServiceTarget) -> Self {
        Self {
            service,
            store: parts.store,
            prover: parts.prover,
            fee_payer: parts.fee_payer,
            chain: parts.chain,
            rings: Arc::new(NoRings),
            co_signer: Arc::new(RefusingCoSigner),
            proofs: Semaphore::new(MAX_CONCURRENT_PROOFS),
            budget: RelayBudget::default(),
        }
    }

    /// Without it the relay sends nothing.
    #[must_use = "use the updated relay"]
    pub const fn with_budget(mut self, budget: RelayBudget) -> Self {
        self.budget = budget;
        self
    }

    #[must_use = "use the updated relay"]
    pub fn with_co_signer(mut self, co_signer: Arc<dyn CoSignPolicy>) -> Self {
        self.co_signer = co_signer;
        self
    }

    /// Without it the relay refuses every ring.
    #[must_use = "use the updated relay"]
    pub fn with_rings(mut self, rings: Arc<dyn ServedRings>) -> Self {
        self.rings = rings;
        self
    }

    pub fn fee_payer(&self) -> Address {
        self.fee_payer.address()
    }

    fn salt_resolver(&self, ring: Address) -> Arc<dyn ListSaltResolver> {
        Arc::new(RingListSaltResolver {
            rings: Arc::clone(&self.rings),
            ring,
        })
    }

    fn parties(&self, named: &[spr_indexer_api::SerializablePubkey]) -> RelayParties {
        RelayParties {
            fee_payer: self.fee_payer(),
            co_signers: match named {
                [] => self.co_signer.signer().into_iter().collect(),
                named => named.iter().map(|signer| signer.0).collect(),
            },
        }
    }

    pub async fn quote(
        &self,
        request: &GetRelayQuoteRequest,
    ) -> Result<RelayQuote, RingRelayError> {
        self.rings.check(request.ring.0).await?;
        Ok(RelayQuote {
            fee_payer: self.fee_payer().into(),
            valid_until_slot: self.chain.slot().await? + QUOTE_SLOTS,
        })
    }

    /// A repeated request returns the stored relay, it proves nothing again.
    pub async fn prepare(
        &self,
        request: &PrepareRelayRequest,
    ) -> Result<RelayStep, RingRelayError> {
        let relay_id = request
            .relay_id()
            .map_err(|_| RingRelayError::Service(ServiceError::StateUnavailable))?;
        if let Some(step) = self.stored(&relay_id).await? {
            return Ok(step);
        }
        let ring = request.ring.0;
        self.rings.check(ring).await?;
        let payload = RelayPayload::decode(&request.intent).map_err(RelayError::from)?;
        if let RelayPayload::Transfer(RelayProofInputs {
            rail: RelayRail::Delegate { delegate, .. },
            ..
        }) = &payload
        {
            if self.rings.delegate(ring).await? != Some(*delegate) {
                return Err(RelayError::DelegateSignature.into());
            }
        }
        let parties = self.parties(&request.co_signers);
        let Checked {
            owner_signature,
            signer,
            setup,
        } = PrepareCheck {
            target: self.service.ring(ring),
            request,
            payload: &payload,
            fee_payer: parties.fee_payer,
            slot: self.chain.slot().await?,
        }
        .check()?;
        // 1. Only a verified signature reaches the store, a stranger leaves no row and no lease.
        let claim = self
            .admit(Admit {
                key: attempt_key(request)?,
                relay_id: &relay_id,
                signer,
                slot: self.chain.slot().await?,
            })
            .await?;
        let lease = claim.lease;
        let staged = async {
            let proven = {
                let _proof = self
                    .proofs
                    .try_acquire()
                    .map_err(|_| RingRelayError::RelayProverBusy)?;
                self.prover
                    .prove(RelayProofRequest {
                        ring,
                        parties: parties.clone(),
                        payload: &payload,
                        owner_signature,
                        salt_resolver: Some(self.salt_resolver(ring)),
                    })
                    .await?
            };
            self.stage(ProvenStep {
                relay_id,
                payload,
                setup,
                proven,
                parties,
                lease,
            })
            .await
        };
        self.under_lease(lease, staged).await
    }

    /// One caller holds the lease, a concurrent duplicate proves and pays for nothing, and an
    /// unset budget refuses ahead of any lease or proof.
    async fn admit(&self, admit: Admit<'_>) -> Result<Claim, RingRelayError> {
        self.require_budget()?;
        let Admit {
            key,
            relay_id,
            signer,
            slot,
        } = admit;
        for _ in 0..2 {
            let admission = self
                .reservations()
                .admit(Admit {
                    key,
                    relay_id,
                    signer,
                    slot,
                })
                .await?;
            match admission {
                Admission::Claimed(claim) => return Ok(*claim),
                Admission::Busy => return Err(RingRelayError::RelayProverBusy),
                // A bound message may still land, the retry refuses until settlement or proven expiry
                // frees the key.
                Admission::Bound(held) => self.settle_earlier_attempt(&held).await?,
            }
        }
        Err(RingRelayError::RelayProverBusy)
    }

    /// Ok only once the message cannot land and its row is settled or left to the sweep.
    async fn settle_earlier_attempt(&self, held: &Reservation) -> Result<(), RingRelayError> {
        let row = self.row(&held.relay_id).await?;
        let RelayRow { record, .. } = self.advance(&held.relay_id, row).await?;
        match record.state {
            RelayState::AwaitingSignature(_) | RelayState::Sent(_) => {
                Err(RelayError::LiveAttempt.into())
            }
            RelayState::Confirmed { .. } => self.release_landed(held, &record.message).await,
            RelayState::Failed { .. } => self.release(held).await,
        }
    }

    /// A failure yields at once, a lost yield only delays a retry until the lease lapses.
    async fn under_lease<T>(
        &self,
        lease: Lease,
        work: impl Future<Output = Result<T, RingRelayError>>,
    ) -> Result<T, RingRelayError> {
        let result = work.await;
        if result.is_err() {
            if let Err(error) = self.reservations().yield_lease(&lease).await {
                warn!("relay lease did not yield {}", redacted(&error));
            }
        }
        result
    }

    /// A held reservation resumes the same request, its nonce already passed.
    pub(crate) async fn holds(&self, relay_id: &RelayId) -> Result<bool, RingRelayError> {
        Ok(self.reservations().by_relay(relay_id).await?.is_some())
    }

    fn require_budget(&self) -> Result<(), RelayError> {
        self.budget
            .is_set()
            .then_some(())
            .ok_or(RelayError::BudgetUnset)
    }

    async fn fund(&self, fund: Fund) -> Result<Reservation, RingRelayError> {
        self.require_budget()?;
        match self.reservations().fund(fund).await? {
            FundOutcome::Held(held) => Ok(*held),
            FundOutcome::OverTotal => Err(RelayError::Budget.into()),
            FundOutcome::OverSigner => Err(RelayError::SignerBudget.into()),
            FundOutcome::LeaseLost => Err(RingRelayError::RelayProverBusy),
        }
    }

    fn reservations(&self) -> RelayReservations<'_, DatabaseConnection> {
        RelayReservations::new(self.store.connection())
    }

    pub(crate) async fn stored(
        &self,
        relay_id: &RelayId,
    ) -> Result<Option<RelayStep>, RingRelayError> {
        Ok(self
            .relays()
            .get(relay_id)
            .await?
            .map(|row| step(relay_id.clone(), &row.record)))
    }

    /// The source signs nothing, the delegate signs the returned message.
    pub(crate) async fn prepare_delegated(
        &self,
        relay_id: RelayId,
        delegate_input: EncryptedDelegate<'_>,
    ) -> Result<RelayStep, RingRelayError> {
        let ring = delegate_input.ring;
        let delegate = delegate_input.delegate;
        let allowed = delegate_input.allowed;
        self.rings.check(ring).await?;
        let parties = self.parties(&[]);
        let claim = self
            .admit(Admit {
                key: domain_hash(DELEGATE_KEY_DOMAIN, &relay_id.0 .0),
                relay_id: &relay_id,
                signer: delegate,
                slot: self.chain.slot().await?,
            })
            .await?;
        let lease = claim.lease;
        let staged = async {
            let (payload, proven) = {
                let _proof = self
                    .proofs
                    .try_acquire()
                    .map_err(|_| RingRelayError::RelayProverBusy)?;
                let encrypted = self
                    .prover
                    .encrypt_delegate(delegate_input, parties.clone())
                    .await?;
                // Encrypted UTXOs must match resolved inputs before proving.
                let utxos = encrypted.inputs.iter().filter(|input| input.is_utxo());
                allowed.check_spends(
                    u8::try_from(utxos.clone().count())
                        .map_err(|_| AuthorityTransferError::UnrequestedInput)?,
                    utxos.map(|input| &input.nullifier),
                )?;
                let payload = RelayPayload::Transfer(encrypted);
                let proven = self
                    .prover
                    .prove(RelayProofRequest {
                        ring,
                        parties: parties.clone(),
                        payload: &payload,
                        owner_signature: None,
                        salt_resolver: Some(self.salt_resolver(ring)),
                    })
                    .await?;
                (payload, proven)
            };
            self.stage(ProvenStep {
                relay_id,
                payload,
                setup: Vec::new(),
                proven,
                parties,
                lease,
            })
            .await
        };
        self.under_lease(lease, staged).await
    }

    /// A relay awaiting no signer is co-signed before the record lands.
    async fn stage(&self, proven: ProvenStep) -> Result<RelayStep, RingRelayError> {
        let ProvenStep {
            relay_id,
            payload,
            setup,
            proven,
            parties,
            lease,
        } = proven;
        // 1. A message past one transaction with its setup refuses ahead of any charge.
        let MissingSetup {
            mut instructions,
            rent: setup_rent,
        } = self.missing_setup(&setup).await?;
        let fee_payer = self.fee_payer();
        TransactionFit::check(
            &proven.instruction,
            FitSigners::new(fee_payer).with_setup(&instructions),
            proven.budget,
        )
        .map(drop)
        .map_err(refused_fit)?;
        let LatestBlockhash {
            blockhash,
            last_valid_block_height,
        } = self.chain.latest_blockhash().await?;
        let slot = self.chain.slot().await?;
        let tree_fees = proven.tree_fees;
        instructions.push(proven.instruction.clone());
        let message = compile_message(&fee_payer, &instructions, blockhash, proven.budget)?;
        let pending = CoSignStep {
            payload: &payload,
            proven,
            named: &parties.co_signers,
        }
        .plan(self.co_signer.as_ref())?;
        // The decoded secrets zeroize before the hold, store and send awaits.
        drop(payload);
        // 2. Every lamport the message can cost is held before the send, landed rent stays charged.
        let landing_rent = setup_rent.saturating_add(tree_fees);
        self.hold(lease, &message, landing_rent).await?;
        let record = RelayRecord {
            state: self.initial_state(&message, pending).await?,
            message,
            last_valid_block_height,
        };
        // 3. The record and the row's binding commit before any send, the sweep and a retry read the live
        // message from here on.
        let stored = self
            .store_attempt(StagedAttempt {
                lease,
                relay_id: &relay_id,
                record: &record,
                landing_rent,
                slot,
                hold: None,
            })
            .await;
        let write = match &stored {
            Ok(AttemptWrite::Stored) => None,
            Ok(AttemptWrite::Existing | AttemptWrite::Refused(_)) => Some(UnstoredWrite::Existing),
            Err(error) => Some(UnstoredWrite::Failed(error)),
        };
        // A kept reservation resumes on a retry, the sweep releases it otherwise.
        if let Some(write) = write {
            let read = self
                .reconcile_failed_write(&relay_id, write, record.request_digest())
                .await?;
            if let AttemptWrite::Refused(refused) = stored? {
                return Err(refused);
            }
            return Ok(step(
                relay_id,
                &read?
                    .ok_or(RingRelayError::Service(ServiceError::StateUnavailable))?
                    .record,
            ));
        }
        // 4. A crash past the commit leaves `Sent` for the tracker, the same signature resends.
        let row = self.dispatch_initial(&relay_id, record).await?;
        Ok(step(relay_id, &row.record))
    }

    /// The record, a merge's held inputs and the row's binding commit together, a lost lease
    /// stores no message.
    async fn store_attempt(&self, staged: StagedAttempt<'_>) -> Result<AttemptWrite, WriteError> {
        let StagedAttempt {
            lease,
            relay_id,
            record,
            landing_rent,
            slot,
            hold,
        } = staged;
        let transaction = self
            .store
            .connection()
            .begin()
            .await
            .map_err(WriteError::Uncommitted)?;
        let staged = async {
            if !RelayStore::new(&transaction)
                .insert(relay_id, record)
                .await?
            {
                return Ok(AttemptWrite::Existing);
            }
            if let Some(hold) = hold {
                MergeInputs { conn: &transaction }.hold(hold).await?;
            }
            let bound = RelayReservations::new(&transaction)
                .bind(Bind {
                    lease,
                    relay_id,
                    fee: message_fee(&record.message),
                    landing_rent,
                    slot,
                })
                .await?;
            Ok(match bound {
                SpendCheck::Accepted => AttemptWrite::Stored,
                SpendCheck::OverAllowance => AttemptWrite::Refused(RelayError::Allowance.into()),
                SpendCheck::LeaseLost => AttemptWrite::Refused(RingRelayError::RelayProverBusy),
            })
        }
        .await
        .map_err(WriteError::Uncommitted)?;
        match staged {
            AttemptWrite::Stored => transaction.commit().await.map_err(WriteError::Committing)?,
            _ => transaction
                .rollback()
                .await
                .map_err(WriteError::Uncommitted)?,
        }
        Ok(staged)
    }

    /// The one charge of every message the fee payer signs, an unset budget holds nothing and
    /// the store binds no message to a row without it.
    async fn hold(
        &self,
        lease: Lease,
        message: &VersionedMessage,
        landing_rent: u64,
    ) -> Result<(), RingRelayError> {
        // Only a version 1 header names the whole fee.
        let VersionedMessage::V1(_) = message else {
            return Err(RingRelayError::Service(ServiceError::StateUnavailable));
        };
        let fee = message_fee(message);
        self.fund(Fund {
            lease,
            lamports: landing_rent.saturating_add(fee),
            fee_allowance: fee,
            landing_rent,
            budget: self.budget,
        })
        .await
        .map(drop)
    }

    /// Reserve full rent until submission because the destination can close.
    async fn missing_setup(
        &self,
        setup: &[CreateAssociatedTokenAccount],
    ) -> Result<MissingSetup, RingRelayError> {
        let mut instructions = Vec::new();
        let mut rent = 0u64;
        for create in setup {
            let address = create.address();
            let invalid = || {
                RelayError::TokenAccountSetup(TokenAccountSetupError::InvalidAccount { address })
            };
            let account = self.chain.get_account(address).await?;
            if let Some(stored) = WithdrawalTokenAccount::read(account.as_ref(), &create.mint)
                .map_err(|_| invalid())?
            {
                if stored.token_program != create.token_program
                    || stored.control.owner() != create.owner.as_array()
                {
                    return Err(invalid().into());
                }
                continue;
            }
            instructions.push(create.instruction());
            let mint = self
                .chain
                .get_account(create.mint)
                .await?
                .ok_or_else(invalid)?;
            if mint.owner != create.token_program {
                return Err(invalid().into());
            }
            let data_len = match create.token_program.to_bytes() {
                SPL_TOKEN_PROGRAM_ID => SPL_TOKEN_ACCOUNT_LEN,
                SPL_TOKEN_2022_PROGRAM_ID => token_2022_account_len(&mint.data)?,
                _ => return Err(invalid().into()),
            };
            rent = rent.saturating_add(self.chain.rent_exempt_lamports(data_len).await?);
        }
        Ok(MissingSetup { instructions, rent })
    }

    /// Ends a row whose attempt can no longer land, a selection a retry or another closer overtook
    /// changes nothing.
    async fn release(&self, held: &Reservation) -> Result<(), RingRelayError> {
        let slot = self.chain.slot().await?;
        let Some(claim) = self
            .reservations()
            .claim_cleanup(ClaimCleanup {
                held,
                slot,
                abandoned_before: slot.saturating_sub(ABANDONED_AFTER_SLOTS),
            })
            .await?
        else {
            return Ok(());
        };
        let Claim { lease, held } = claim;
        // The charge returns, every fee the chain took stays in the total.
        let released = async {
            Ok(self
                .reservations()
                .release(Release {
                    key: &lease.key,
                    relay_id: &held.relay_id,
                    end: AttemptEnd::Unlanded,
                })
                .await?)
        };
        self.under_lease(lease, released).await
    }

    /// Only the message fee and the landing rent stay spent.
    async fn release_landed(
        &self,
        held: &Reservation,
        message: &VersionedMessage,
    ) -> Result<(), RingRelayError> {
        let lamports = held.landing_rent.saturating_add(message_fee(message));
        Ok(self
            .reservations()
            .release(Release {
                key: &held.key,
                relay_id: &held.relay_id,
                end: AttemptEnd::Landed { lamports },
            })
            .await?)
    }

    /// Past the window nothing of a live relay is left, a wallet that never signed let the blockhash lapse.
    pub async fn sweep_abandoned(&self) -> Result<(), RingRelayError> {
        let slot = self.chain.slot().await?;
        let before = slot.saturating_sub(ABANDONED_AFTER_SLOTS);
        let abandoned = self
            .reservations()
            .abandoned(before, slot, SWEEP_PAGE)
            .await?;
        for held in abandoned {
            if let Err(error) = self.sweep_row(&held).await {
                warn!("relay reservation did not sweep {}", redacted(&error));
            }
        }
        Ok(())
    }

    async fn sweep_row(&self, held: &Reservation) -> Result<(), RingRelayError> {
        // 1. The relay advances first, a release acts only on the stored final state.
        let record = match self.relays().get(&held.relay_id).await? {
            None => None,
            Some(row) => Some(self.advance(&held.relay_id, row).await?.record),
        };
        // 2. A release waits on a final state, and the cleanup claim already excludes another closer.
        match record {
            Some(RelayRecord {
                state: RelayState::Confirmed { .. },
                message,
                ..
            }) => self.release_landed(held, &message).await,
            None
            | Some(RelayRecord {
                state: RelayState::Failed { .. },
                ..
            }) => self.release(held).await,
            Some(_) => Ok(()),
        }
    }

    /// A merge demands no co-signer, its inputs stay held until the relay fails or the ring
    /// history spends them.
    pub(crate) async fn send_merge(
        &self,
        merge: OwnerMerge<'_>,
    ) -> Result<RelayId, RingRelayError> {
        self.require_budget()?;
        let OwnerMerge {
            ring,
            owner,
            nullifier_key,
            inputs,
        } = merge;
        let nullifiers: Vec<[u8; 32]> = inputs.iter().map(|input| input.nullifier).collect();
        // The merge output seals to a fresh viewing key, the proof reads the sender's other two.
        let sender = ShieldedAddress {
            signing_pubkey: PublicKey::from_ed25519(owner.as_array()),
            nullifier_pubkey: nullifier_key.pubkey()?,
            viewing_pubkey: ViewingKey::new().pubkey(),
        };
        let payload = RelayPayload::Merge(RelayMergeInputs {
            ring_program_id: ring,
            sender,
            nullifier_key: nullifier_key.clone(),
            inputs,
        });
        let proven = {
            let _proof = self
                .proofs
                .try_acquire()
                .map_err(|_| RingRelayError::RelayProverBusy)?;
            self.prover
                .prove(RelayProofRequest {
                    ring,
                    parties: self.parties(&[]),
                    payload: &payload,
                    owner_signature: None,
                    salt_resolver: None,
                })
                .await?
        };
        // The decoded secret zeroizes before the store and send awaits.
        drop(payload);
        let LatestBlockhash {
            blockhash,
            last_valid_block_height,
        } = self.chain.latest_blockhash().await?;
        let message = compile_message(
            &self.fee_payer(),
            &[proven.instruction],
            blockhash,
            proven.budget,
        )?;
        let relay_id = RelayId(domain_hash(MANAGED_MERGE_DOMAIN, &message.serialize()).into());
        if self.relays().get(&relay_id).await?.is_some() {
            return Ok(relay_id);
        }
        let slot = self.chain.slot().await?;
        let claim = self
            .admit(Admit {
                key: domain_hash(MERGE_KEY_DOMAIN, &relay_id.0 .0),
                relay_id: &relay_id,
                signer: owner,
                slot,
            })
            .await?;
        let lease = claim.lease;
        let staged = async {
            let landing_rent = proven.tree_fees;
            self.hold(lease, &message, landing_rent).await?;
            // A merge awaits no wallet signer and demands no co-signer.
            let finalizing = FinalizingRelay {
                co_signature: None,
                fee_payer: self.fee_payer_signature(&message).await?,
            };
            let unsigned = PendingSignatureRelay {
                signatures: Vec::new(),
                awaiting: Vec::new(),
                co_sign: None,
            };
            let record = RelayRecord {
                state: RelayState::from_pending(unsigned, Some(finalizing))?,
                message,
                last_valid_block_height,
            };
            let staged_merge = StagedAttempt {
                lease,
                relay_id: &relay_id,
                record: &record,
                landing_rent,
                slot,
                hold: Some(HoldInputs {
                    ring: &ring,
                    relay_id: &relay_id,
                    nullifiers: &nullifiers,
                }),
            };
            match self.store_attempt(staged_merge).await {
                Ok(AttemptWrite::Stored) => {}
                Ok(AttemptWrite::Existing) => return Ok(relay_id),
                Ok(AttemptWrite::Refused(refused)) => return Err(refused),
                Err(error) => {
                    let _ = self
                        .reconcile_failed_write(
                            &relay_id,
                            UnstoredWrite::Failed(&error),
                            record.request_digest(),
                        )
                        .await?;
                    return Err(error.into());
                }
            }
            self.dispatch_initial(&relay_id, record).await?;
            Ok(relay_id)
        };
        self.under_lease(lease, staged).await
    }

    pub(crate) fn merge_inputs(&self) -> MergeInputs<'_, DatabaseConnection> {
        MergeInputs {
            conn: self.store.connection(),
        }
    }

    /// Each submission applies to the newest revision, only the writer of `Sent` makes the first send.
    pub async fn submit(
        &self,
        request: &SubmitRelayRequest,
    ) -> Result<RelayStatus, RingRelayError> {
        let relay_id = &request.relay_id;
        let signature = CollectedSignature {
            signer: request.signer.0,
            signature: request.signature.0,
        };
        let mut row = self.row(relay_id).await?;
        let serialized = row.record.message.serialize();
        if let RelayState::AwaitingSignature(pending) = &row.record.state {
            let _ = pending.check_signer(signature.signer)?;
        } else if !is_external_signer(
            &row.record.message,
            signature.signer,
            self.fee_payer(),
            self.co_signer.signer(),
        ) {
            return Err(RelayError::UnexpectedSigner.into());
        }
        if !signature
            .signature
            .verify(signature.signer.as_ref(), &serialized)
        {
            return Err(RelayError::SignerSignature.into());
        }
        // 1. Each round reads one revision, a relay moves once per signer and once to its end.
        while let RelayState::AwaitingSignature(pending) = &row.record.state {
            let last = match pending.check_signer(signature.signer)? {
                SignerAdmission::Collected => break,
                SignerAdmission::Awaited { last } => last,
            };
            // 2. The last signature finalizes the relay, the co-signer reserves its allowance before the write.
            let finalizing = if last {
                Some(
                    self.finalize_signatures(&row.record.message, pending.co_sign.as_ref())
                        .await?,
                )
            } else {
                None
            };
            let event = RelayEvent::Signed {
                signature,
                finalizing: finalizing.map(Box::new),
            };
            row = match self.transition(relay_id, row, event).await? {
                Applied::Written(written) => {
                    row = self.first_send(relay_id, written).await?;
                    break;
                }
                Applied::Overtaken(newer) => newer,
                Applied::Unchanged(same) => {
                    row = same;
                    break;
                }
            };
        }
        // 3. A stored failure frees the allowance an overtaken round decided again.
        let row = self.advance_and_release(relay_id, row).await?;
        Ok(relay_status(&row.record.state))
    }

    pub async fn status(
        &self,
        request: &GetRelayStatusRequest,
    ) -> Result<RelayStatus, RingRelayError> {
        let row = self.row(&request.relay_id).await?;
        let row = self.advance_and_release(&request.relay_id, row).await?;
        Ok(relay_status(&row.record.state))
    }

    async fn dispatch_initial(
        &self,
        relay_id: &RelayId,
        record: RelayRecord,
    ) -> Result<RelayRow, RingRelayError> {
        let row = RelayRow {
            revision: RelayRevision::FIRST,
            record,
        };
        let row = self.first_send(relay_id, row).await?;
        self.release_failed(relay_id, &row.record.state).await?;
        Ok(row)
    }

    async fn advance_and_release(
        &self,
        relay_id: &RelayId,
        row: RelayRow,
    ) -> Result<RelayRow, RingRelayError> {
        let row = self.advance(relay_id, row).await?;
        self.release_failed(relay_id, &row.record.state).await?;
        Ok(row)
    }

    /// A failed release stays for the next sweep.
    async fn release_failed(
        &self,
        relay_id: &RelayId,
        state: &RelayState,
    ) -> Result<(), RingRelayError> {
        if matches!(state, RelayState::Failed { .. }) {
            if let Some(held) = self.reservations().by_relay(relay_id).await? {
                if let Err(error) = self.release(&held).await {
                    warn!("relay reservation did not release {}", redacted(&error));
                }
            }
        }
        Ok(())
    }

    /// A restart resumes every relay it left pending.
    pub async fn run(self: Arc<Self>, interval: Duration) {
        loop {
            if let Err(error) = self.track().await {
                warn!("relay tracking failed {}", redacted(&error));
            }
            if let Err(error) = self.sweep_abandoned().await {
                warn!("relay sweep failed {}", redacted(&error));
            }
            if let Err(error) = self.sweep_wallet_sends().await {
                warn!("co-sign sweep failed {}", redacted(&error));
            }
            tokio::time::sleep(interval).await;
        }
    }

    /// Settles the co-signatures of transactions the wallets sent themselves.
    pub async fn sweep_wallet_sends(&self) -> Result<(), RingRelayError> {
        Ok(self
            .co_signer
            .sweep(self.chain.finalized_tip().await?)
            .await?)
    }

    /// One pass over the pending relays.
    pub async fn track(&self) -> Result<(), RingRelayError> {
        for status in [PendingStatus::Sent, PendingStatus::AwaitingSignature] {
            let mut after = None;
            for _ in 0..MAX_PENDING_PAGES {
                let page = self.relays().pending_page(status, after.as_ref()).await?;
                let full = page.len() == PENDING_PAGE_LEN;
                after = page.last().cloned();
                for relay_id in page {
                    let tracked = async {
                        let row = self.row(&relay_id).await?;
                        let row = self.advance(&relay_id, row).await?;
                        self.resend(&row.record).await?;
                        self.release_failed(&relay_id, &row.record.state).await
                    }
                    .await;
                    if let Err(error) = tracked {
                        warn!("relay {} did not advance {}", relay_id.0, redacted(&error));
                    }
                }
                if !full {
                    break;
                }
            }
        }
        Ok(())
    }

    fn relays(&self) -> RelayStore<'_, DatabaseConnection> {
        RelayStore::new(self.store.connection())
    }

    async fn row(&self, relay_id: &RelayId) -> Result<RelayRow, RingRelayError> {
        self.relays()
            .get(relay_id)
            .await?
            .ok_or_else(|| RelayError::UnknownRelay.into())
    }

    /// A relay awaiting no wallet signer finalizes before storage.
    async fn initial_state(
        &self,
        message: &VersionedMessage,
        pending: PendingSignatureRelay,
    ) -> Result<RelayState, RingRelayError> {
        let finalizing = if pending.awaiting.is_empty() {
            Some(
                self.finalize_signatures(message, pending.co_sign.as_ref())
                    .await?,
            )
        } else {
            None
        };
        Ok(RelayState::from_pending(pending, finalizing)?)
    }

    /// The fee payer signs first, its failure leaves the co-signer allowance unspent, every later send repeats both signatures.
    async fn finalize_signatures(
        &self,
        message: &VersionedMessage,
        co_sign: Option<&PendingCoSign>,
    ) -> Result<FinalizingRelay, RingRelayError> {
        let fee_payer = self.fee_payer_signature(message).await?;
        let co_signature = match co_sign {
            Some(pending) => Some(self.co_sign(message, pending).await?),
            None => None,
        };
        Ok(FinalizingRelay {
            co_signature,
            fee_payer,
        })
    }

    /// The co-signature of a transaction the wallet proved and sends itself.
    pub async fn co_sign_transaction(
        &self,
        request: &CoSignTransactionRequest,
    ) -> Result<CoSignTransactionResponse, RingRelayError> {
        self.rings.check(request.ring.0).await?;
        Ok(DirectCoSign {
            chain: self.chain.as_ref(),
            policy: self.co_signer.as_ref(),
        }
        .sign(request)
        .await?)
    }

    /// A refusal stores nothing, a repeat of a held decision reserves nothing more.
    async fn co_sign(
        &self,
        message: &VersionedMessage,
        pending: &PendingCoSign,
    ) -> Result<CollectedSignature, RingRelayError> {
        let request = CoSignRequest {
            ring: pending.ring,
            message: message.clone(),
            flows: pending.flows.clone(),
            approved_transfer: None,
            sender: Sender::Relay,
        };
        match self.co_signer.decide(&request).await? {
            CoSignDecision::Signed(signature) => Ok(CollectedSignature {
                signer: pending.signer,
                signature,
            }),
            CoSignDecision::Refused(
                CoSignRefusal::Disabled | CoSignRefusal::OverLimit | CoSignRefusal::NotApproved,
            ) => Err(RelayError::CoSignRefused.into()),
            CoSignDecision::Refused(
                listed @ (CoSignRefusal::Frozen
                | CoSignRefusal::Blocked
                | CoSignRefusal::NotAllowed),
            ) => Err(CoSignError::from(listed).into()),
        }
    }

    async fn fee_payer_signature(
        &self,
        message: &VersionedMessage,
    ) -> Result<CollectedSignature, RingRelayError> {
        Ok(CollectedSignature {
            signer: self.fee_payer(),
            signature: self.fee_payer.sign(&message.serialize()).await?,
        })
    }

    async fn first_send(
        &self,
        relay_id: &RelayId,
        row: RelayRow,
    ) -> Result<RelayRow, RingRelayError> {
        match self.resend(&row.record).await {
            Ok(()) => Ok(row),
            Err(RingRelayError::Service(ServiceError::SendRefused { .. })) => {
                self.advance(relay_id, row).await
            }
            Err(error) => Err(error),
        }
    }

    /// A refusal leaves the relay open, an earlier send can still land.
    async fn resend(&self, record: &RelayRecord) -> Result<(), RingRelayError> {
        match &record.state {
            RelayState::Sent(sent) => {
                let transaction = presigned_transaction(&record.message, &sent.signatures)?;
                Ok(self.chain.send(&transaction).await?)
            }
            _ => Ok(()),
        }
    }

    /// The chain decides the next event of a sent relay, the block height alone expires an unsigned one.
    async fn advance(&self, relay_id: &RelayId, row: RelayRow) -> Result<RelayRow, RingRelayError> {
        let last_valid_block_height = row.record.last_valid_block_height;
        let event = match &row.record.state {
            RelayState::AwaitingSignature(_)
                if self.chain.block_height().await? > last_valid_block_height =>
            {
                RelayEvent::Dropped {
                    reason: EXPIRED.to_owned(),
                }
            }
            RelayState::Sent(sent) => {
                let attempt = Attempt {
                    signature: sent.signature,
                    last_valid_block_height,
                };
                match attempt.landing(self.chain.as_ref()).await? {
                    Landing::Pending => return Ok(row),
                    Landing::Landed(outcome) => landed(outcome),
                    Landing::Expired => RelayEvent::Dropped {
                        reason: EXPIRED.to_owned(),
                    },
                }
            }
            // A failed settlement retries here, freeing twice frees nothing more.
            RelayState::Failed { .. } => {
                self.settle(row.record.request_digest(), CoSignSettlement::Failed)
                    .await?;
                return Ok(row);
            }
            RelayState::AwaitingSignature(_) | RelayState::Confirmed { .. } => return Ok(row),
        };
        Ok(self.transition(relay_id, row, event).await?.row())
    }

    /// Commits over the revision `row` was read at, only the winning writer settles what the new state
    /// ends.
    async fn transition(
        &self,
        relay_id: &RelayId,
        row: RelayRow,
        event: RelayEvent,
    ) -> Result<Applied, RingRelayError> {
        // 1. A failure the chain charged commits its fee with the failure, a crash cannot count it twice.
        let landed_fee =
            matches!(event, RelayEvent::Reverted { .. }).then(|| message_fee(&row.record.message));
        let next = match row.record.state.apply(event)? {
            Transition::Unchanged => return Ok(Applied::Unchanged(row)),
            Transition::Next(next) => next,
        };
        // An admitted co-sign whose signature failed holds its reservation up to the expiry.
        let unsigned = match &row.record.state {
            RelayState::AwaitingSignature(PendingSignatureRelay {
                co_sign: Some(pending),
                ..
            }) => Some(RequestDigest::compute(&pending.signer, &row.record.message)),
            _ => None,
        };
        let closes = matches!(row.record.state, RelayState::AwaitingSignature(_));
        let record = RelayRecord {
            state: next,
            ..row.record
        };
        // 2. A lost closing write frees its co-sign unless the stored relay holds the same message.
        let reserved = closes.then(|| record.request_digest()).flatten();
        // 3. Confirmed usage settles before the write, a crash between them settles again from `Sent`.
        if let RelayState::Confirmed { .. } = &record.state {
            self.settle(record.request_digest(), CoSignSettlement::Confirmed)
                .await?;
        }
        let written = self
            .commit(CommitRelay {
                relay_id,
                expected: row.revision,
                record: &record,
                landed_fee,
            })
            .await;
        let revision = match written {
            Ok(Committed::Written(revision)) => revision,
            Ok(Committed::Stale) => {
                let stored = self
                    .reconcile_failed_write(relay_id, UnstoredWrite::Existing, reserved)
                    .await?;
                let newer = stored?.ok_or(RelayError::UnknownRelay)?;
                return Ok(Applied::Overtaken(newer));
            }
            Err(error) => {
                let _ = self
                    .reconcile_failed_write(relay_id, UnstoredWrite::Failed(&error), reserved)
                    .await?;
                return Err(error.into());
            }
        };
        // 4. The landed message keeps its fee and setup rent, a failed one frees its allowance.
        match &record.state {
            RelayState::Confirmed { .. } => {
                if let Some(held) = self.reservations().by_relay(relay_id).await? {
                    self.release_landed(&held, &record.message).await?;
                }
            }
            RelayState::Failed { .. } => {
                self.settle(
                    record.request_digest().or(unsigned),
                    CoSignSettlement::Failed,
                )
                .await?;
            }
            RelayState::AwaitingSignature(_) | RelayState::Sent(_) => {}
        }
        Ok(Applied::Written(RelayRow { revision, record }))
    }

    /// A stale revision writes nothing, and a charged failure takes its fee only with the winning write.
    async fn commit(&self, commit: CommitRelay<'_>) -> Result<Committed, WriteError> {
        let CommitRelay {
            relay_id,
            expected,
            record,
            landed_fee,
        } = commit;
        let Some(fee) = landed_fee else {
            return self
                .relays()
                .commit(relay_id, expected, record)
                .await
                .map_err(WriteError::Committing);
        };
        let transaction = self
            .store
            .connection()
            .begin()
            .await
            .map_err(WriteError::Uncommitted)?;
        let staged = async {
            let committed = RelayStore::new(&transaction)
                .commit(relay_id, expected, record)
                .await?;
            if let Committed::Written(_) = committed {
                RelayReservations::new(&transaction)
                    .charge_landed(relay_id, fee)
                    .await?;
            }
            Ok::<_, DbErr>(committed)
        }
        .await
        .map_err(WriteError::Uncommitted)?;
        match staged {
            Committed::Written(_) => transaction.commit().await.map_err(WriteError::Committing)?,
            Committed::Stale => transaction
                .rollback()
                .await
                .map_err(WriteError::Uncommitted)?,
        }
        Ok(staged)
    }

    async fn reconcile_failed_write(
        &self,
        relay_id: &RelayId,
        write: UnstoredWrite<'_>,
        request_digest: Option<RequestDigest>,
    ) -> Result<Result<Option<RelayRow>, DbErr>, RingRelayError> {
        let read = self.relays().get(relay_id).await;
        let failed = FailedWrite {
            write,
            request_digest,
            stored: stored_record(&read),
        };
        if let ReservationAfterWrite::Free(digest) = failed.reservation() {
            self.co_signer
                .settle(CoSignSettlement::Failed(digest))
                .await?;
        }
        Ok(read)
    }

    async fn settle(
        &self,
        request_digest: Option<RequestDigest>,
        settlement: fn(RequestDigest) -> CoSignSettlement,
    ) -> Result<(), RingRelayError> {
        match request_digest {
            Some(digest) => Ok(self.co_signer.settle(settlement(digest)).await?),
            None => Ok(()),
        }
    }
}

struct ProvenStep {
    relay_id: RelayId,
    payload: RelayPayload,
    setup: Vec<CreateAssociatedTokenAccount>,
    proven: ProvenRelay,
    parties: RelayParties,
    lease: Lease,
}

struct StagedAttempt<'a> {
    lease: Lease,
    relay_id: &'a RelayId,
    record: &'a RelayRecord,
    landing_rent: u64,
    slot: u64,
    hold: Option<HoldInputs<'a>>,
}

enum AttemptWrite {
    Stored,
    /// Another record holds the relay id.
    Existing,
    Refused(RingRelayError),
}

struct MissingSetup {
    instructions: Vec<Instruction>,
    rent: u64,
}

struct CoSignStep<'a> {
    payload: &'a RelayPayload,
    proven: ProvenRelay,
    /// The prover names none outside it.
    named: &'a [Address],
}

#[must_use]
struct CommitRelay<'a> {
    relay_id: &'a RelayId,
    expected: RelayRevision,
    record: &'a RelayRecord,
    /// The fee of a message that landed and failed.
    landed_fee: Option<u64>,
}

impl CoSignStep<'_> {
    /// The service signs its own place in the run, each other approver signs the message.
    fn plan(self, co_signer: &dyn CoSignPolicy) -> Result<PendingSignatureRelay, RingRelayError> {
        let Self {
            payload,
            proven,
            named,
        } = self;
        if !proven
            .co_signers
            .iter()
            .all(|signer| named.contains(signer))
        {
            return Err(RelayError::CoSignRefused.into());
        }
        let own = co_signer
            .signer()
            .filter(|signer| proven.co_signers.contains(signer));
        let co_sign = own.map(|signer| PendingCoSign {
            signer,
            ring: payload.ring_program_id(),
            flows: payload.flows(),
        });
        let others = proven
            .co_signers
            .into_iter()
            .filter(|signer| Some(*signer) != own);
        Ok(PendingSignatureRelay {
            signatures: Vec::new(),
            awaiting: proven.signers.into_iter().chain(others).collect(),
            co_sign,
        })
    }
}

impl FailedWrite<'_> {
    /// An unknown commit outcome or an unreadable store keeps the reservation, a stored relay can still land.
    fn reservation(self) -> ReservationAfterWrite {
        let Some(request_digest) = self.request_digest else {
            return ReservationAfterWrite::Keep;
        };
        if let UnstoredWrite::Failed(WriteError::Committing(error)) = self.write {
            if !refused(error) {
                return ReservationAfterWrite::Keep;
            }
        }
        match self.stored {
            Ok(Some(record)) if record.request_digest() == Some(request_digest) => {
                ReservationAfterWrite::Keep
            }
            Ok(_) => ReservationAfterWrite::Free(request_digest),
            Err(_) => ReservationAfterWrite::Keep,
        }
    }
}

impl Applied {
    fn row(self) -> RelayRow {
        match self {
            Self::Written(row) | Self::Overtaken(row) | Self::Unchanged(row) => row,
        }
    }
}

impl From<TransitionError> for RingRelayError {
    fn from(error: TransitionError) -> Self {
        match error {
            TransitionError::UnexpectedSigner => RelayError::UnexpectedSigner.into(),
            TransitionError::Finalizing | TransitionError::Unsent => {
                ServiceError::StateUnavailable.into()
            }
        }
    }
}

impl From<WriteError> for RingRelayError {
    fn from(error: WriteError) -> Self {
        match error {
            WriteError::Uncommitted(error) | WriteError::Committing(error) => error.into(),
        }
    }
}

impl PrepareCheck<'_> {
    fn check(self) -> Result<Checked, RingRelayError> {
        let Self {
            target,
            request,
            payload,
            fee_payer,
            slot,
        } = self;
        let quote = &request.quote;
        if quote.fee_payer.0 != fee_payer {
            return Err(RelayError::QuoteFeePayer.into());
        }
        if quote.valid_until_slot < slot {
            return Err(RelayError::QuoteExpired.into());
        }
        if quote.valid_until_slot > slot.saturating_add(QUOTE_SLOTS) {
            return Err(RelayError::QuoteWindow.into());
        }
        if payload.ring_program_id() != request.ring.0 {
            return Err(RelayError::RingMismatch.into());
        }
        let proof_inputs = match payload {
            RelayPayload::Transfer(proof_inputs) => proof_inputs,
            RelayPayload::Deposit(deposit) => {
                if !matches!(deposit.rail, RelayRail::Deposit { .. }) {
                    return Err(RelayError::RailMismatch.into());
                }
                // One funder signs every leg, its request attestation spends the relay's proving.
                let mut funders = deposit.deposit_funders();
                let depositor = funders.next().ok_or(RelayError::DepositorSignature)?;
                if funders.any(|funder| funder != depositor) {
                    return Err(RelayError::DepositorSignature.into());
                }
                if depositor == fee_payer {
                    return Err(RelayError::DepositorIsFeePayer.into());
                }
                let RelayIntent::Deposit {
                    proof_inputs,
                    depositor_signature,
                } = &request.intent
                else {
                    return Err(RelayError::DepositorSignature.into());
                };
                let attestation =
                    RelayRequestAttestation::deposit(target, depositor, deposit, proof_inputs);
                if !depositor_signature
                    .0
                    .verify(depositor.as_ref(), &attestation.message())
                {
                    return Err(RelayError::DepositorSignature.into());
                }
                return Ok(Checked {
                    owner_signature: None,
                    signer: depositor,
                    setup: Vec::new(),
                });
            }
            RelayPayload::Merge(merge) => {
                let RelayIntent::Merge {
                    proof_inputs,
                    owner_signature,
                } = &request.intent
                else {
                    return Err(RelayError::OwnerSignature.into());
                };
                let owner = merge
                    .sender
                    .signing_pubkey
                    .as_ed25519()
                    .map(Address::new_from_array)
                    .map_err(|_| RelayError::OwnerSignature)?;
                let attestation = RelayRequestAttestation::merge(target, owner, proof_inputs);
                if !merge
                    .sender
                    .signing_pubkey
                    .verify_message(&attestation.message(), &<[u8; 64]>::from(owner_signature.0))
                {
                    return Err(RelayError::OwnerSignature.into());
                }
                return Ok(Checked {
                    owner_signature: None,
                    signer: owner,
                    setup: Vec::new(),
                });
            }
        };
        if proof_inputs.rail.operation() != request.intent.operation() {
            return Err(RelayError::RailMismatch.into());
        }
        let setup = proof_inputs
            .token_account_setup(fee_payer, request.intent.token_account_setup())
            .map_err(RelayError::from)?;
        let signature = match &request.intent {
            RelayIntent::Anonymous {
                owner_signature, ..
            }
            | RelayIntent::Confidential {
                owner_signature, ..
            } => Some(<[u8; 64]>::from(owner_signature.0)),
            RelayIntent::Delegate { .. } => None,
            RelayIntent::Deposit { .. } | RelayIntent::Merge { .. } => {
                return Err(RelayError::RailMismatch.into())
            }
        };
        let digest = proof_inputs
            .spp_proof_inputs(fee_payer)
            .message_hash()
            .map_err(RelayProofInputsError::from)
            .map_err(RelayError::from)?;
        let Some(signature) = signature else {
            let (
                RelayRail::Delegate { delegate, .. },
                RelayIntent::Delegate {
                    delegate_signature, ..
                },
            ) = (&proof_inputs.rail, &request.intent)
            else {
                return Err(RelayError::DelegateSignature.into());
            };
            if !delegate_signature.0.verify(delegate.as_ref(), &digest) {
                return Err(RelayError::DelegateSignature.into());
            }
            return Ok(Checked {
                owner_signature: None,
                signer: *delegate,
                setup,
            });
        };
        if !proof_inputs
            .sender
            .signing_pubkey
            .verify_message(&digest, &signature)
        {
            return Err(RelayError::OwnerSignature.into());
        }
        Ok(Checked {
            owner_signature: Some(signature),
            signer: signer_address(&proof_inputs.sender.signing_pubkey),
            setup,
        })
    }
}

impl RelayPayload {
    fn decode(intent: &RelayIntent) -> Result<Self, RelayProofInputsError> {
        let bytes = intent.proof_inputs().as_bytes();
        Ok(match intent {
            RelayIntent::Deposit { .. } => Self::Deposit(RelayProofInputs::decode(bytes)?),
            RelayIntent::Merge { .. } => Self::Merge(RelayMergeInputs::decode(bytes)?),
            RelayIntent::Anonymous { .. }
            | RelayIntent::Confidential { .. }
            | RelayIntent::Delegate { .. } => Self::Transfer(RelayProofInputs::decode(bytes)?),
        })
    }

    pub(crate) fn ring_program_id(&self) -> Address {
        match self {
            Self::Transfer(inputs) => inputs.ring_program_id,
            Self::Deposit(inputs) => inputs.ring_program_id,
            Self::Merge(inputs) => inputs.ring_program_id,
        }
    }

    fn flows(&self) -> CoSignFlows {
        match self {
            Self::Transfer(_) | Self::Deposit(_) => CoSignFlows::Frame,
            Self::Merge(_) => CoSignFlows::Published(Vec::new()),
        }
    }
}

/// The base fee of each signature and the flat priority fee of the header.
fn message_fee(message: &VersionedMessage) -> u64 {
    let priority_fee = match message {
        VersionedMessage::V1(message) => message.config.priority_fee.unwrap_or_default(),
        VersionedMessage::Legacy(_) | VersionedMessage::V0(_) => 0,
    };
    signature_fees(usize::from(message.header().num_required_signatures))
        .saturating_add(priority_fee)
}

/// The size the associated token program allocates for a mint, its required extensions included.
fn token_2022_account_len(mint: &[u8]) -> Result<usize, RingRelayError> {
    let mint = StateWithExtensions::<Mint>::unpack(mint)
        .map_err(|_| RingRelayError::Service(ServiceError::StateUnavailable))?;
    let mint_extensions = mint
        .get_extension_types()
        .map_err(|_| RingRelayError::Service(ServiceError::StateUnavailable))?;
    let mut extensions = ExtensionType::get_required_init_account_extensions(&mint_extensions);
    extensions.push(ExtensionType::ImmutableOwner);
    ExtensionType::try_calculate_account_len::<Account>(&extensions)
        .map_err(|_| RingRelayError::Service(ServiceError::StateUnavailable))
}

fn domain_hash(domain: &[u8], data: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(domain)
        .chain_update(data)
        .finalize()
        .into()
}

/// Every part of the request but the quote, a fresh quote still finds the row its old message holds.
fn attempt_key(request: &PrepareRelayRequest) -> Result<[u8; 32], RingRelayError> {
    let unquoted = serde_json::to_vec(&(&request.ring, &request.intent, &request.co_signers))
        .map(Zeroizing::new)
        .map_err(|_| RingRelayError::Service(ServiceError::StateUnavailable))?;
    Ok(domain_hash(ATTEMPT_KEY_DOMAIN, &unquoted))
}

fn signer_address(pubkey: &spr_keypair::PublicKey) -> Address {
    match pubkey.confidential_view_tag() {
        Ok(bytes) => Address::new_from_array(bytes),
        Err(_) => Address::new_from_array(domain_hash(SIGNER_KEY_DOMAIN, pubkey.as_bytes())),
    }
}

fn refused_fit(error: FitError) -> RingRelayError {
    RelayError::proof(error.into())
}

/// A constraint violation or a failed pool acquire proves the store never committed the write.
fn refused(error: &DbErr) -> bool {
    match error {
        DbErr::ConnectionAcquire(_) => true,
        DbErr::Exec(RuntimeErr::SqlxError(SqlxError::Database(error)))
        | DbErr::Query(RuntimeErr::SqlxError(SqlxError::Database(error))) => matches!(
            error.kind(),
            ErrorKind::UniqueViolation
                | ErrorKind::ForeignKeyViolation
                | ErrorKind::NotNullViolation
                | ErrorKind::CheckViolation
        ),
        _ => false,
    }
}

fn landed(outcome: ChainOutcome) -> RelayEvent {
    match outcome {
        ChainOutcome::Confirmed { slot } => RelayEvent::Landed { slot },
        ChainOutcome::Failed { reason } => RelayEvent::Reverted { reason },
    }
}

fn stored_record(read: &Result<Option<RelayRow>, DbErr>) -> Result<Option<&RelayRecord>, &DbErr> {
    read.as_ref().map(|row| row.as_ref().map(|row| &row.record))
}

fn step(relay_id: RelayId, record: &RelayRecord) -> RelayStep {
    match record.state {
        RelayState::AwaitingSignature(_) => RelayStep::SignMessage {
            relay_id,
            message: record.message.serialize().into(),
        },
        _ => RelayStep::Submitted { relay_id },
    }
}

fn is_external_signer(
    message: &VersionedMessage,
    signer: Address,
    fee_payer: Address,
    co_signer: Option<Address>,
) -> bool {
    if signer == fee_payer || co_signer == Some(signer) {
        return false;
    }
    let required = usize::from(message.header().num_required_signatures);
    message
        .static_account_keys()
        .get(..required)
        .is_some_and(|keys| keys.contains(&signer))
}

fn relay_status(state: &RelayState) -> RelayStatus {
    match state {
        RelayState::AwaitingSignature(_) => RelayStatus::AwaitingSignature,
        RelayState::Sent(sent) => RelayStatus::Sent {
            signature: sent.signature.into(),
        },
        RelayState::Confirmed {
            signature, slot, ..
        } => RelayStatus::Confirmed {
            signature: (*signature).into(),
            slot: *slot,
        },
        RelayState::Failed { reason, .. } => RelayStatus::Failed {
            reason: reason.clone(),
        },
    }
}

#[cfg(test)]
mod tests {
    use solana_instruction::AccountMeta;
    use spr_client::ComputeBudgetConfig;

    use super::*;

    #[test]
    fn a_reseal_refusal_names_its_row_in_its_code() {
        let code = |row| match RelayError::proof(RingError::ResealRequired { row }) {
            RingRelayError::Relay(refused) => ErrorObjectOwned::from(&refused).code(),
            other => panic!("a relay refusal, not {other}"),
        };
        assert_eq!(code(AuditRow::Narrow), -32211);
        assert_eq!(code(AuditRow::Wide), -32212);
        let other = RelayError::proof(RingError::RelayAuditorMessage);
        assert!(matches!(other, RingRelayError::Relay(RelayError::Proof(_))));
    }

    #[test]
    fn an_in_doubt_commit_keeps_the_reservation_with_no_stored_relay() {
        let lost = WriteError::Committing(DbErr::Query(RuntimeErr::SqlxError(SqlxError::Io(
            std::io::ErrorKind::ConnectionReset.into(),
        ))));

        let reservation = FailedWrite {
            write: UnstoredWrite::Failed(&lost),
            request_digest: Some(RequestDigest::compute(
                &Address::default(),
                &VersionedMessage::default(),
            )),
            stored: Ok(None),
        }
        .reservation();

        assert_eq!(reservation, ReservationAfterWrite::Keep);
    }

    /// A co-owner can repeat and still signs once, the header's priority fee is paid whole.
    #[test]
    fn the_message_fee_counts_each_signer_once_and_the_priority_fee() {
        let fee_payer = Address::new_from_array([1; 32]);
        let owner = Address::new_from_array([2; 32]);
        let instruction = Instruction {
            program_id: Address::new_from_array([3; 32]),
            accounts: vec![
                AccountMeta::new(fee_payer, true),
                AccountMeta::new_readonly(owner, true),
                AccountMeta::new_readonly(owner, true),
                AccountMeta::new_readonly(Address::new_from_array([4; 32]), false),
            ],
            data: vec![custom_ring_interface::tag::TRANSFER],
        };
        let compiled = |budget| {
            compile_message(
                &fee_payer,
                core::slice::from_ref(&instruction),
                Default::default(),
                budget,
            )
            .expect("compiled")
        };
        let budget = ComputeBudgetConfig::new(200_000);
        assert_eq!(message_fee(&compiled(budget)), signature_fees(2));
        assert_eq!(
            message_fee(&compiled(budget.with_priority_fee(7_000))),
            signature_fees(2) + 7_000
        );
    }

    #[test]
    fn an_oversized_frame_refuses_under_its_own_code() {
        let oversized = RelayError::proof(RingError::TransactionTooLarge {
            bytes: 4_097,
            limit: 4_096,
        });
        let RingRelayError::Relay(refused) = oversized else {
            panic!("a relay refusal");
        };
        assert_eq!(ErrorObjectOwned::from(&refused).code(), -32216);
    }

    #[tokio::test]
    async fn co_sign_transaction_refuses_unserved_ring() {
        let store = Store::in_memory().await.expect("store");
        let relay = Relay::new(
            RelayParts {
                store,
                prover: Arc::new(crate::relay_prover::fixture::UnusedProver),
                fee_payer: Arc::new(solana_keypair::Keypair::new_from_array([1; 32])),
                chain: Arc::new(ring_service_core::landing::fixture::UnusedChain),
            },
            ServiceTarget {
                cluster: [2; 32],
                service: Address::new_from_array([3; 32]),
            },
        );
        let refused = relay
            .co_sign_transaction(&CoSignTransactionRequest {
                ring: Address::new_from_array([9; 32]).into(),
                transaction: Vec::new().into(),
                approved_transfer: None,
            })
            .await;
        assert!(
            matches!(
                refused,
                Err(RingRelayError::Relay(RelayError::RingNotServed))
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn signer_address_maps_every_public_key_encoding_deterministically() {
        let ed = [0x11; 32];
        let pda = Address::new_from_array([0x22; 32]);
        let ed_key = spr_keypair::PublicKey::from_ed25519(&ed);
        let pda_key = spr_keypair::PublicKey::from_pda(&pda);
        let zero_key = spr_keypair::PublicKey::zeroed();
        assert_eq!(signer_address(&ed_key), Address::new_from_array(ed));
        assert_eq!(signer_address(&pda_key), pda);
        let hashed = signer_address(&zero_key);
        assert_eq!(hashed, signer_address(&zero_key));
        assert_ne!(hashed, Address::default());
        assert_ne!(hashed, Address::new_from_array(ed));
    }

    #[tokio::test]
    async fn track_never_starves_high_hash_sent_or_awaiting_relays_behind_256_low_hashes() {
        use solana_signer::Signer;
        use spr_client::ComputeBudgetConfig;

        struct ConfirmingChain {
            block_height: std::sync::atomic::AtomicU64,
        }

        #[async_trait]
        impl ChainSubmit for ConfirmingChain {
            async fn slot(&self) -> Result<u64, ServiceError> {
                Ok(10)
            }
            async fn latest_blockhash(&self) -> Result<LatestBlockhash, ServiceError> {
                unreachable!("unused")
            }
            async fn block_height(&self) -> Result<u64, ServiceError> {
                Ok(self.block_height.load(std::sync::atomic::Ordering::Relaxed))
            }
            async fn rent_exempt_lamports(&self, _data_len: usize) -> Result<u64, ServiceError> {
                Ok(0)
            }
            async fn send(
                &self,
                _transaction: &solana_transaction::versioned::VersionedTransaction,
            ) -> Result<(), ServiceError> {
                Ok(())
            }
            async fn outcome(
                &self,
                _signature: solana_signature::Signature,
            ) -> Result<Option<ChainOutcome>, ServiceError> {
                Ok(Some(ChainOutcome::Confirmed { slot: 42 }))
            }
            async fn simulate(
                &self,
                _message: &VersionedMessage,
            ) -> Result<ring_service_core::landing::Simulation, ServiceError> {
                unreachable!("unused")
            }
        }

        let store = Store::in_memory().await.expect("store");
        let fee_payer = Arc::new(solana_keypair::Keypair::new_from_array([7; 32]));
        let chain = Arc::new(ConfirmingChain {
            block_height: std::sync::atomic::AtomicU64::new(50),
        });
        let relay = Relay::new(
            RelayParts {
                store: store.clone(),
                prover: Arc::new(crate::relay_prover::fixture::UnusedProver),
                fee_payer: fee_payer.clone(),
                chain: chain.clone(),
            },
            ServiceTarget {
                cluster: [2; 32],
                service: Address::new_from_array([3; 32]),
            },
        );
        let relays = RelayStore::new(store.connection());
        let awaited_signer = Address::new_from_array([9; 32]);
        let message = compile_message(
            &fee_payer.pubkey(),
            &[],
            solana_hash::Hash::default(),
            ComputeBudgetConfig::new(1),
        )
        .expect("message");
        for index in 0..(PENDING_PAGE_LEN + 10) {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(index as u64).to_be_bytes());
            let record = RelayRecord {
                message: message.clone(),
                last_valid_block_height: 100,
                state: RelayState::AwaitingSignature(PendingSignatureRelay {
                    signatures: Vec::new(),
                    awaiting: vec![awaited_signer],
                    co_sign: None,
                }),
            };
            assert!(relays
                .insert(&RelayId(id.into()), &record)
                .await
                .expect("insert"));
        }
        let high_awaiting = RelayId([0xfe; 32].into());
        assert!(relays
            .insert(
                &high_awaiting,
                &RelayRecord {
                    message: message.clone(),
                    last_valid_block_height: 100,
                    state: RelayState::AwaitingSignature(PendingSignatureRelay {
                        signatures: Vec::new(),
                        awaiting: vec![awaited_signer],
                        co_sign: None,
                    }),
                },
            )
            .await
            .expect("high awaiting"));

        let high_sent = RelayId([0xff; 32].into());
        let signature = fee_payer.sign_message(&message.serialize());
        let sent_state = RelayState::from_pending(
            PendingSignatureRelay {
                signatures: Vec::new(),
                awaiting: Vec::new(),
                co_sign: None,
            },
            Some(FinalizingRelay {
                co_signature: None,
                fee_payer: CollectedSignature {
                    signer: fee_payer.pubkey(),
                    signature,
                },
            }),
        )
        .expect("sent state");
        assert!(relays
            .insert(
                &high_sent,
                &RelayRecord {
                    message,
                    last_valid_block_height: 100,
                    state: sent_state,
                },
            )
            .await
            .expect("high sent"));

        relay.track().await.expect("track");
        let tracked_sent = relays.get(&high_sent).await.expect("read").expect("row");
        assert!(
            matches!(
                tracked_sent.record.state,
                RelayState::Confirmed { slot: 42, .. }
            ),
            "{:?}",
            tracked_sent.record.state
        );

        chain
            .block_height
            .store(101, std::sync::atomic::Ordering::Relaxed);
        relay.track().await.expect("expire track");
        let tracked_awaiting = relays
            .get(&high_awaiting)
            .await
            .expect("read")
            .expect("row");
        assert!(
            matches!(tracked_awaiting.record.state, RelayState::Failed { .. }),
            "{:?}",
            tracked_awaiting.record.state
        );
    }

    #[tokio::test]
    async fn stage_slot_error_leaves_no_held_cosign_usage_row() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use sea_orm::{ConnectionTrait, Statement};
        use solana_signer::Signer;
        use zolana_ring_client::rpc::{RelayProofInputs, RelayRail};

        struct SlotFailingChain {
            fail_slot: AtomicBool,
        }

        #[async_trait]
        impl ChainSubmit for SlotFailingChain {
            async fn slot(&self) -> Result<u64, ServiceError> {
                if self.fail_slot.load(Ordering::Relaxed) {
                    return Err(ServiceError::StateUnavailable);
                }
                Ok(100)
            }
            async fn latest_blockhash(&self) -> Result<LatestBlockhash, ServiceError> {
                Ok(LatestBlockhash {
                    blockhash: solana_hash::Hash::new_from_array([5; 32]),
                    last_valid_block_height: 200,
                })
            }
            async fn block_height(&self) -> Result<u64, ServiceError> {
                Ok(100)
            }
            async fn rent_exempt_lamports(&self, _data_len: usize) -> Result<u64, ServiceError> {
                Ok(0)
            }
            async fn send(
                &self,
                _transaction: &solana_transaction::versioned::VersionedTransaction,
            ) -> Result<(), ServiceError> {
                Ok(())
            }
            async fn outcome(
                &self,
                _signature: solana_signature::Signature,
            ) -> Result<Option<ChainOutcome>, ServiceError> {
                Ok(None)
            }
            async fn simulate(
                &self,
                _message: &VersionedMessage,
            ) -> Result<ring_service_core::landing::Simulation, ServiceError> {
                unreachable!("unused")
            }
        }

        struct RecordingHeldCoSigner {
            signer: solana_keypair::Keypair,
            store: Store,
            decisions: AtomicUsize,
        }

        #[async_trait]
        impl CoSignPolicy for RecordingHeldCoSigner {
            fn signer(&self) -> Option<Address> {
                Some(self.signer.pubkey())
            }

            async fn decide(
                &self,
                request: &CoSignRequest,
            ) -> Result<CoSignDecision, ring_cosigner::RingCosignerError> {
                self.decisions.fetch_add(1, Ordering::Relaxed);
                self.store
                    .connection()
                    .execute(Statement::from_sql_and_values(
                        self.store.connection().get_database_backend(),
                        "INSERT INTO cosign_usage(signature,asset,ring,owner,slot,outflow_hi,outflow_lo,deposited_hi,deposited_lo,withdrawn_hi,withdrawn_lo,exiting_hi,exiting_lo,state) VALUES($1,$2,$3,$4,$5,0,1,0,0,0,0,0,0,'held')",
                        vec![
                            vec![0xccu8; 32].into(),
                            vec![0u8; 32].into(),
                            request.ring.to_bytes().to_vec().into(),
                            vec![1u8; 32].into(),
                            100i64.into(),
                        ],
                    ))
                    .await
                    .expect("insert held row");
                Ok(CoSignDecision::Signed(
                    self.signer.sign_message(&request.message.serialize()),
                ))
            }

            async fn settle(
                &self,
                _settlement: CoSignSettlement,
            ) -> Result<(), ring_cosigner::RingCosignerError> {
                Ok(())
            }

            async fn sweep(
                &self,
                _tip: ring_service_core::landing::FinalizedTip,
            ) -> Result<(), ring_cosigner::RingCosignerError> {
                Ok(())
            }
        }

        let store = Store::in_memory().await.expect("store");
        let fee_payer = Arc::new(solana_keypair::Keypair::new_from_array([7; 32]));
        let co_signer_key = solana_keypair::Keypair::new_from_array([8; 32]);
        let co_signer = Arc::new(RecordingHeldCoSigner {
            signer: co_signer_key,
            store: store.clone(),
            decisions: AtomicUsize::new(0),
        });
        let chain = Arc::new(SlotFailingChain {
            fail_slot: AtomicBool::new(false),
        });
        let relay = Relay::new(
            RelayParts {
                store: store.clone(),
                prover: Arc::new(crate::relay_prover::fixture::UnusedProver),
                fee_payer: fee_payer.clone(),
                chain: chain.clone(),
            },
            ServiceTarget {
                cluster: [2; 32],
                service: Address::new_from_array([3; 32]),
            },
        )
        .with_co_signer(co_signer.clone())
        .with_budget(RelayBudget {
            total_lamports: 1_000_000,
            signer_lamports: 1_000_000,
        });

        let ring = Address::new_from_array([9; 32]);
        let relay_id = RelayId([0xaa; 32].into());
        let co_signer_address = co_signer.signer.pubkey();
        let stage_once = |relay_id: RelayId, key: [u8; 32]| {
            let relay = &relay;
            let fee_payer_pubkey = fee_payer.pubkey();
            async move {
                use bytemuck::Zeroable;
                use custom_ring_interface::{
                    cosign::ApprovalMask, storage::Revision, stream::slot_tag, CustomRingProof,
                    FrameExtensions, InputTrees, NamedRoots, PlainGroth16Proof, RailAuthorization,
                    RingOutput, RingTransactData, SlotBody, RING_RECORD_LEN,
                };
                use spr_interface::instruction::TreeContext;
                use zolana_ring_client::FrameEncode;

                let claim = relay
                    .admit(Admit {
                        key,
                        relay_id: &relay_id,
                        signer: Address::new_from_array([4; 32]),
                        slot: 100,
                    })
                    .await
                    .expect("admit");
                let proof = CustomRingProof::zeroed();
                let spp_proof = PlainGroth16Proof::zeroed();
                let field = [7; 32];
                let nullifiers = [[1; 32], [2; 32]];
                let salt = [3; 16];
                let record = [4; RING_RECORD_LEN];
                let keys = [5; 64];
                let output = RingOutput {
                    hash: &field,
                    owner_tag: slot_tag(field),
                    body: SlotBody::Recipient(&record),
                    record: &record,
                };
                let mut frame = RingTransactData {
                    authorization: RailAuthorization::ConfidentialSigner,
                    n_in: 2,
                    n_out: 2,
                    proof: &proof,
                    tracking_revision: Revision::from(1),
                    named_roots: NamedRoots::TrackingOnly,
                    spl_withdrawal_owners: &[],
                    approval: ApprovalMask::default(),
                    no_spend: false,
                    expiry_unix_ts: 1_800_000_000,
                    tx_viewing_u: &field,
                    salt: &salt,
                    extensions: FrameExtensions::default(),
                    interface_transfers: Vec::new(),
                    has_data: false,
                    entry: false,
                    wide_owners: false,
                    outputs: vec![output, output],
                    replies: None,
                    envelope: &[],
                    recipient_keys: &keys,
                    vouched: false,
                    private_tx_hash: &field,
                    spp_proof: &spp_proof,
                    nullifiers: &nullifiers,
                    input_trees: InputTrees::One(TreeContext {
                        utxo_tree_root_index: 1,
                        nullifier_tree_root_index: 2,
                    }),
                    ring_data: false,
                };
                let envelope = vec![8; frame.audit_stream().expect("stream").envelope().len];
                frame.envelope = &envelope;
                let mut data = vec![custom_ring_interface::tag::TRANSFER];
                data.extend(frame.encode().expect("encode"));

                let nullifier_key = spr_keypair::NullifierKey::from_secret([1; 31]);
                let tx_viewing_key = ViewingKey::new();
                let payload = RelayPayload::Transfer(RelayProofInputs {
                    rail: RelayRail::Confidential,
                    ring_program_id: ring,
                    sender: ShieldedAddress {
                        signing_pubkey: PublicKey::from_ed25519(&[4; 32]),
                        nullifier_pubkey: nullifier_key.pubkey().expect("nullifier pk"),
                        viewing_pubkey: ViewingKey::new().pubkey(),
                    },
                    nullifier_key,
                    co_owners: Vec::new(),
                    approval_blinder: None,
                    external_data: spr_transaction::instructions::transact::ExternalData::new(
                        *tx_viewing_key.pubkey().as_bytes(),
                        [0; 16],
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                    ),
                    tx_viewing_key,
                    inputs: Vec::new(),
                    outputs: Vec::new(),
                    interface_transfer_accounts: Vec::new(),
                    blinding_seed: [1; 32],
                    output_tree_id: 0,
                    list_salts: Vec::new(),
                    wide_owners: false,
                });
                let proven = ProvenRelay {
                    instruction: Instruction {
                        program_id: ring,
                        accounts: vec![
                            AccountMeta::new(fee_payer_pubkey, true),
                            AccountMeta::new_readonly(co_signer_address, true),
                        ],
                        data,
                    },
                    budget: ComputeBudgetConfig::new(200_000),
                    co_signers: vec![co_signer_address],
                    signers: Vec::new(),
                    tree_fees: 0,
                };
                let parties = RelayParties {
                    fee_payer: fee_payer_pubkey,
                    co_signers: vec![co_signer_address],
                };
                relay
                    .stage(ProvenStep {
                        relay_id,
                        payload,
                        setup: Vec::new(),
                        proven,
                        parties,
                        lease: claim.lease,
                    })
                    .await
            }
        };

        chain.fail_slot.store(true, Ordering::Relaxed);
        let result = stage_once(relay_id, [0xbb; 32]).await;
        assert!(
            matches!(
                result,
                Err(RingRelayError::Service(ServiceError::StateUnavailable))
            ),
            "{result:?}"
        );
        assert_eq!(co_signer.decisions.load(Ordering::Relaxed), 0);
        let held = || async {
            store
                .connection()
                .query_one(Statement::from_string(
                    store.connection().get_database_backend(),
                    "SELECT COUNT(*) AS count FROM cosign_usage WHERE state='held'".to_owned(),
                ))
                .await
                .expect("query")
                .expect("row")
                .try_get::<i64>("", "count")
                .expect("count")
        };
        assert_eq!(held().await, 0);

        chain.fail_slot.store(false, Ordering::Relaxed);
        let submitted = stage_once(RelayId([0xac; 32].into()), [0xbc; 32])
            .await
            .expect("healthy slot stages and co-signs");
        assert!(matches!(submitted, RelayStep::Submitted { .. }));
        assert_eq!(co_signer.decisions.load(Ordering::Relaxed), 1);
        assert_eq!(held().await, 1);
    }

    #[tokio::test]
    async fn submit_relay_refuses_unverified_or_foreign_signers_on_sent_and_collected_relays() {
        use solana_signer::Signer;

        let store = Store::in_memory().await.expect("store");
        let fee_payer = Arc::new(solana_keypair::Keypair::new_from_array([7; 32]));
        let depositor = solana_keypair::Keypair::new_from_array([8; 32]);
        let second_signer = solana_keypair::Keypair::new_from_array([9; 32]);
        let victim = solana_keypair::Keypair::new_from_array([10; 32]);
        let relay = Relay::new(
            RelayParts {
                store: store.clone(),
                prover: Arc::new(crate::relay_prover::fixture::UnusedProver),
                fee_payer: fee_payer.clone(),
                chain: Arc::new(ring_service_core::landing::fixture::UnusedChain),
            },
            ServiceTarget {
                cluster: [2; 32],
                service: Address::new_from_array([3; 32]),
            },
        );
        let relays = RelayStore::new(store.connection());
        let instruction = Instruction {
            program_id: Address::new_from_array([11; 32]),
            accounts: vec![
                AccountMeta::new(fee_payer.pubkey(), true),
                AccountMeta::new_readonly(depositor.pubkey(), true),
                AccountMeta::new_readonly(second_signer.pubkey(), true),
            ],
            data: vec![custom_ring_interface::tag::TRANSFER],
        };
        let message = compile_message(
            &fee_payer.pubkey(),
            std::slice::from_ref(&instruction),
            solana_hash::Hash::default(),
            ComputeBudgetConfig::new(1),
        )
        .expect("message");
        let serialized = message.serialize();
        let depositor_sig = depositor.sign_message(&serialized);

        let confirmed_id = RelayId([0x11; 32].into());
        assert!(relays
            .insert(
                &confirmed_id,
                &RelayRecord {
                    message: message.clone(),
                    last_valid_block_height: 100,
                    state: RelayState::Confirmed {
                        signature: fee_payer.sign_message(&serialized),
                        slot: 42,
                        co_signature: None,
                    },
                },
            )
            .await
            .expect("insert confirmed"));

        let foreign = relay
            .submit(&SubmitRelayRequest {
                relay_id: confirmed_id.clone(),
                signer: victim.pubkey().into(),
                signature: solana_signature::Signature::default().into(),
            })
            .await;
        assert!(
            matches!(
                foreign,
                Err(RingRelayError::Relay(RelayError::UnexpectedSigner))
            ),
            "{foreign:?}"
        );

        let forged = relay
            .submit(&SubmitRelayRequest {
                relay_id: confirmed_id.clone(),
                signer: depositor.pubkey().into(),
                signature: solana_signature::Signature::default().into(),
            })
            .await;
        assert!(
            matches!(
                forged,
                Err(RingRelayError::Relay(RelayError::SignerSignature))
            ),
            "{forged:?}"
        );

        let valid_retry = relay
            .submit(&SubmitRelayRequest {
                relay_id: confirmed_id,
                signer: depositor.pubkey().into(),
                signature: depositor_sig.into(),
            })
            .await;
        assert!(matches!(valid_retry, Ok(RelayStatus::Confirmed { .. })));

        let partial_id = RelayId([0x22; 32].into());
        assert!(relays
            .insert(
                &partial_id,
                &RelayRecord {
                    message,
                    last_valid_block_height: 100,
                    state: RelayState::AwaitingSignature(PendingSignatureRelay {
                        signatures: vec![CollectedSignature {
                            signer: depositor.pubkey(),
                            signature: depositor_sig,
                        }],
                        awaiting: vec![second_signer.pubkey()],
                        co_sign: None,
                    }),
                },
            )
            .await
            .expect("insert partial"));

        let forged_collected = relay
            .submit(&SubmitRelayRequest {
                relay_id: partial_id,
                signer: depositor.pubkey().into(),
                signature: solana_signature::Signature::default().into(),
            })
            .await;
        assert!(
            matches!(
                forged_collected,
                Err(RingRelayError::Relay(RelayError::SignerSignature))
            ),
            "{forged_collected:?}"
        );
    }

    #[tokio::test]
    async fn send_merge_gates_proving_on_budget_and_proof_permits() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingMergeProver {
            calls: AtomicUsize,
        }

        #[async_trait]
        impl RelayProver for CountingMergeProver {
            async fn prove(
                &self,
                request: RelayProofRequest<'_>,
            ) -> Result<ProvenRelay, RingRelayError> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                Ok(ProvenRelay {
                    instruction: Instruction {
                        program_id: request.ring,
                        accounts: vec![AccountMeta::new(request.parties.fee_payer, true)],
                        data: vec![1],
                    },
                    budget: ComputeBudgetConfig::new(200_000),
                    co_signers: Vec::new(),
                    signers: Vec::new(),
                    tree_fees: 0,
                })
            }

            async fn encrypt_delegate(
                &self,
                _delegate: EncryptedDelegate<'_>,
                _parties: RelayParties,
            ) -> Result<RelayProofInputs, RingRelayError> {
                unreachable!("unused")
            }
        }

        struct MergeChain;

        #[async_trait]
        impl ChainSubmit for MergeChain {
            async fn slot(&self) -> Result<u64, ServiceError> {
                Ok(10)
            }
            async fn latest_blockhash(&self) -> Result<LatestBlockhash, ServiceError> {
                Ok(LatestBlockhash {
                    blockhash: solana_hash::Hash::new_from_array([5; 32]),
                    last_valid_block_height: 200,
                })
            }
            async fn block_height(&self) -> Result<u64, ServiceError> {
                Ok(10)
            }
            async fn rent_exempt_lamports(&self, _data_len: usize) -> Result<u64, ServiceError> {
                Ok(0)
            }
            async fn send(
                &self,
                _transaction: &solana_transaction::versioned::VersionedTransaction,
            ) -> Result<(), ServiceError> {
                Ok(())
            }
            async fn outcome(
                &self,
                _signature: solana_signature::Signature,
            ) -> Result<Option<ChainOutcome>, ServiceError> {
                Ok(None)
            }
            async fn simulate(
                &self,
                _message: &VersionedMessage,
            ) -> Result<ring_service_core::landing::Simulation, ServiceError> {
                unreachable!("unused")
            }
        }

        let store = Store::in_memory().await.expect("store");
        let prover = Arc::new(CountingMergeProver {
            calls: AtomicUsize::new(0),
        });
        let relay = Relay::new(
            RelayParts {
                store,
                prover: prover.clone(),
                fee_payer: Arc::new(solana_keypair::Keypair::new_from_array([7; 32])),
                chain: Arc::new(MergeChain),
            },
            ServiceTarget {
                cluster: [2; 32],
                service: Address::new_from_array([3; 32]),
            },
        );
        let nullifier_key = spr_keypair::NullifierKey::from_secret([1; 31]);
        let merge = || OwnerMerge {
            ring: Address::new_from_array([9; 32]),
            owner: Address::new_from_array([4; 32]),
            nullifier_key: &nullifier_key,
            inputs: Vec::new(),
        };

        assert!(matches!(
            relay.send_merge(merge()).await,
            Err(RingRelayError::Relay(RelayError::BudgetUnset))
        ));
        assert_eq!(prover.calls.load(Ordering::Relaxed), 0);

        let relay = relay.with_budget(RelayBudget {
            total_lamports: 1_000_000,
            signer_lamports: 1_000_000,
        });
        let held = relay
            .proofs
            .try_acquire_many(MAX_CONCURRENT_PROOFS as u32)
            .expect("all permits");
        assert!(matches!(
            relay.send_merge(merge()).await,
            Err(RingRelayError::RelayProverBusy)
        ));
        assert_eq!(prover.calls.load(Ordering::Relaxed), 0);

        drop(held);
        relay.send_merge(merge()).await.expect("merge succeeds");
        assert_eq!(prover.calls.load(Ordering::Relaxed), 1);
        assert_eq!(relay.proofs.available_permits(), MAX_CONCURRENT_PROOFS);
    }
}
