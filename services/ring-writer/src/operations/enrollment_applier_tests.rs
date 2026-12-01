use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    Mutex,
};

use async_trait::async_trait;
use bytemuck::Zeroable;
use custom_ring_interface::{
    storage::{Revision, StorageRegistry},
    storage_instruction::{EnrollIxData, SubmitEnrollmentIntentRequest},
    tracking::viewing_hash,
    ApplyRecordsIxData, CustomRingProof, EnrollmentIntent, NewEnrollmentIntent, RingPolicy,
    RingRoles, RING_POLICY, STORAGE_PROGRAM_ID,
};
use solana_account::Account;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_message::VersionedMessage;
use solana_signature::Signature;
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use spr_keypair::X25519Keypair;
use zolana_operator_custody::CustodyError;
use zolana_ring_client::{EncryptedNullifierKey, EnrollmentIntentHost, TrackingLeaf};
use zolana_ring_indexer::rpc::{
    GetStorageApplyProofInputsRequest, GetStorageApplyProofInputsResponse,
    GetStorageMemberOpeningsRequest, GetStorageMemberOpeningsResponse,
};
use zolana_ring_member_registry::{ApplyProofInputs, TrackingRecord};

use ring_service_core::{
    landing::{ChainSubmit, LatestBlockhash, Simulation},
    upstream::RingConfiguration,
    ServiceError,
};

use super::*;

const RING: Address = Address::new_from_array([1; 32]);
const REGISTRY: Address = Address::new_from_array([2; 32]);
const UNINITIALIZED_RING: Address = Address::new_from_array([11; 32]);
const SLOT: u64 = 1_000;
/// Block heights a blockhash stays valid past the height it was read at.
const BLOCKHASH_WINDOW: u64 = 100;

#[derive(Default)]
struct StubChain {
    slot: std::sync::atomic::AtomicU64,
    accounts: Mutex<HashMap<Address, Account>>,
    proofs: AtomicUsize,
    /// Each proof's registry and write count.
    proved: Mutex<Vec<(Address, usize)>>,
    sent: Mutex<Vec<VersionedTransaction>>,
    outcome: Mutex<Option<ChainOutcome>>,
    during_proof: Mutex<Option<DuringProof>>,
    /// Owner to the viewing hash its leaf holds.
    leaves: Mutex<HashMap<[u8; 32], [u8; 32]>>,
    height: AtomicU64,
    blockhash_unavailable: AtomicBool,
    /// The next send reports a failure and records nothing.
    send_fails: AtomicBool,
    outcome_fails: AtomicBool,
    prove_fails: AtomicBool,
}

type DuringProof = Box<dyn Fn(&StubChain) + Send + Sync>;

fn stored(owner: Address, data: &[u8]) -> Account {
    Account {
        lamports: 1,
        data: data.to_vec(),
        owner,
        executable: false,
        rent_epoch: 0,
    }
}

impl StubChain {
    fn new() -> Arc<Self> {
        let chain = Self::default();
        chain.slot.store(SLOT, Ordering::Relaxed);
        chain.policy(
            RING,
            RingRoles {
                enrollment_writer: payer().pubkey(),
                ..RingRoles::zeroed()
            },
        );
        chain.tracking(|_| {});
        Arc::new(chain)
    }

    /// The ring's policy over the shared tracking registry.
    fn policy(&self, ring: Address, roles: RingRoles) {
        let mut policy = RingPolicy::zeroed();
        policy.discriminator = RING_POLICY;
        policy.bump = Address::find_program_address(&[RingPolicy::SEED], &ring).1;
        policy.tracking = REGISTRY;
        policy.roles = roles;
        self.accounts.lock().unwrap().insert(
            CustomRing::new(ring).policy_pda(),
            stored(ring, bytemuck::bytes_of(&policy)),
        );
    }

    fn tracking(&self, write: impl FnOnce(&mut TrackingRegistry)) {
        let mut accounts = self.accounts.lock().unwrap();
        let account = accounts.entry(REGISTRY).or_insert_with(|| {
            let mut registry = TrackingRegistry::zeroed();
            registry.discriminator = TrackingRegistry::DISCRIMINATOR;
            registry.next_index = 1u64.to_le_bytes();
            stored(STORAGE_PROGRAM_ID, bytemuck::bytes_of(&registry))
        });
        write(bytemuck::from_bytes_mut(&mut account.data));
    }

    /// Each owner holds a leaf at the viewing hash its rotation replaces.
    fn enrolled(&self, seeds: impl IntoIterator<Item = u8>) {
        let mut leaves = self.leaves.lock().unwrap();
        for seed in seeds {
            leaves.insert(owner(seed).pubkey().to_bytes(), prior_viewing_hash(seed));
        }
    }

    fn rotate_intent(&self, seed: u8) -> SubmitEnrollmentRequest {
        self.rotate_intent_in(RING, seed)
    }

    fn rotate_intent_in(&self, ring: Address, seed: u8) -> SubmitEnrollmentRequest {
        let owner_key = owner(seed).pubkey();
        let viewing_u = X25519Keypair::from_bytes(&[seed; 32]).pubkey().u();
        let prior_viewing_u = [seed; 32];
        let prior_seq = [0; 8];
        let mut intent = EnrollmentIntent::zeroed();
        NewEnrollmentIntent {
            owner: owner_key,
            payer: owner_key,
            request: SubmitEnrollmentIntentRequest::Rotate {
                viewing_u: &viewing_u,
                prior_viewing_u: &prior_viewing_u,
                prior_seq: &prior_seq,
            },
        }
        .write_into(&mut intent);
        let (pda, _) = EnrollmentIntent::find_address(&REGISTRY, &owner_key);
        self.accounts
            .lock()
            .unwrap()
            .insert(pda, stored(STORAGE_PROGRAM_ID, bytemuck::bytes_of(&intent)));
        SubmitEnrollmentRequest {
            ring: ring.into(),
            owner: owner_key.into(),
        }
    }

    fn enroll_intent(&self, seed: u8) -> SubmitEnrollmentRequest {
        let owner_key = owner(seed).pubkey();
        let viewing_u = X25519Keypair::from_bytes(&[seed; 32]).pubkey().u();
        let ix = EnrollIxData {
            nullifier_pk: [seed.max(1); 32],
            list_tag: [seed.wrapping_add(1).max(1); 32],
            viewing_u,
            eph_u: [seed.wrapping_add(2).max(1); 32],
            ciphertext: [seed; 64],
        };
        let proof = CustomRingProof::zeroed();
        let mut intent = EnrollmentIntent::zeroed();
        NewEnrollmentIntent {
            owner: owner_key,
            payer: owner_key,
            request: SubmitEnrollmentIntentRequest::Enroll {
                ix: &ix,
                proof: &proof,
            },
        }
        .write_into(&mut intent);
        let (pda, _) = EnrollmentIntent::find_address(&REGISTRY, &owner_key);
        self.accounts
            .lock()
            .unwrap()
            .insert(pda, stored(STORAGE_PROGRAM_ID, bytemuck::bytes_of(&intent)));
        SubmitEnrollmentRequest {
            ring: RING.into(),
            owner: owner_key.into(),
        }
    }

    fn cancel_intent(&self, seed: u8) {
        let owner_key = owner(seed).pubkey();
        let (pda, _) = EnrollmentIntent::find_address(&REGISTRY, &owner_key);
        self.accounts.lock().unwrap().remove(&pda);
    }

    fn proved(&self) -> Vec<(Address, usize)> {
        self.proved.lock().unwrap().clone()
    }

    fn landed(&self, outcome: ChainOutcome) {
        *self.outcome.lock().unwrap() = Some(outcome);
    }
}

#[async_trait]
impl ChainSubmit for StubChain {
    async fn account_data(
        &self,
        _address: solana_address::Address,
    ) -> Result<Option<Vec<u8>>, ServiceError> {
        Ok(None)
    }

    async fn rent_exempt_lamports(&self, _data_len: usize) -> Result<u64, ServiceError> {
        Ok(0)
    }

    async fn slot(&self) -> Result<u64, ServiceError> {
        Ok(self.slot.load(Ordering::Relaxed))
    }

    async fn latest_blockhash(&self) -> Result<LatestBlockhash, ServiceError> {
        if self.blockhash_unavailable.load(Ordering::Relaxed) {
            return Err(ServiceError::StateUnavailable);
        }
        Ok(LatestBlockhash {
            blockhash: solana_hash::Hash::new_from_array([7; 32]),
            last_valid_block_height: self.height.load(Ordering::Relaxed) + BLOCKHASH_WINDOW,
        })
    }

    async fn block_height(&self) -> Result<u64, ServiceError> {
        Ok(self.height.load(Ordering::Relaxed))
    }

    async fn send(&self, transaction: &VersionedTransaction) -> Result<(), ServiceError> {
        if self.send_fails.swap(false, Ordering::Relaxed) {
            return Err(ServiceError::StateUnavailable);
        }
        self.sent.lock().unwrap().push(transaction.clone());
        Ok(())
    }

    async fn outcome(&self, _signature: Signature) -> Result<Option<ChainOutcome>, ServiceError> {
        if self.outcome_fails.swap(false, Ordering::Relaxed) {
            return Err(ServiceError::StateUnavailable);
        }
        Ok(self.outcome.lock().unwrap().take())
    }

    async fn simulate(&self, _message: &VersionedMessage) -> Result<Simulation, ServiceError> {
        Ok(Simulation::Passed { calls: Vec::new() })
    }
}

#[async_trait]
impl StorageChain for StubChain {
    fn submit(&self) -> &dyn ChainSubmit {
        self
    }

    async fn account(&self, address: Address) -> Result<Option<Account>, WriterError> {
        Ok(self.accounts.lock().unwrap().get(&address).cloned())
    }

    async fn ring_config(&self, _ring: Address) -> Result<Option<RingConfiguration>, WriterError> {
        unreachable!("an applier reads no ring role")
    }

    async fn member_openings(
        &self,
        _request: GetStorageMemberOpeningsRequest,
    ) -> Result<GetStorageMemberOpeningsResponse, ServiceError> {
        unreachable!("an applier reads no policy leaf")
    }

    async fn apply_inputs(
        &self,
        _request: GetStorageApplyProofInputsRequest,
    ) -> Result<GetStorageApplyProofInputsResponse, WriterError> {
        unreachable!("an applier writes no policy leaf")
    }

    async fn prove_apply(
        &self,
        _inputs: &ApplyProofInputs,
        _registry: &StorageRegistry,
    ) -> Result<ApplyRecordsIxData, WriterError> {
        unreachable!("an applier writes no policy leaf")
    }

    async fn prove_enrollments(
        &self,
        batch: EnrollBatch<'_>,
    ) -> Result<ProvenEnrollBatch, WriterError> {
        self.proofs.fetch_add(1, Ordering::Relaxed);
        if self.prove_fails.load(Ordering::Relaxed) {
            return Err(ServiceError::StateUnavailable.into());
        }
        self.proved
            .lock()
            .unwrap()
            .push((batch.tracking_registry, batch.intents.len()));
        let revision = self
            .accounts
            .lock()
            .unwrap()
            .get(&batch.tracking_registry)
            .and_then(|account| TrackingRegistry::decode(&account.owner, &account.data))
            .expect("registry")
            .newest()
            .revision;
        if let Some(act) = self.during_proof.lock().unwrap().take() {
            act(self);
        }
        Ok(ProvenEnrollBatch {
            instruction: Instruction {
                program_id: RING,
                accounts: Vec::new(),
                data: Vec::new(),
            },
            revision,
        })
    }

    async fn tracking_leaves(
        &self,
        registry: Address,
        owners: &[[u8; 32]],
    ) -> Result<HashMap<[u8; 32], TrackingLeaf>, WriterError> {
        assert_eq!(registry, REGISTRY);
        let leaves = self.leaves.lock().unwrap();
        Ok(owners
            .iter()
            .filter_map(|owner| {
                let viewing_hash = *leaves.get(owner)?;
                let leaf = TrackingLeaf {
                    record: TrackingRecord {
                        viewing_hash,
                        ..TrackingRecord::default()
                    },
                    owner: Address::new_from_array(*owner),
                    viewing_u: [0; 32],
                    seq: 0,
                    seal: EncryptedNullifierKey {
                        eph_pk: X25519Keypair::from_bytes(&[1; 32]).pubkey(),
                        ciphertext: [0; 64],
                    },
                };
                Some((*owner, leaf))
            })
            .collect())
    }
}

async fn parts(chain: &Arc<StubChain>) -> EnrollmentApplierParts {
    EnrollmentApplierParts {
        chain: chain.clone(),
        payer: Arc::new(payer()),
        rings: vec![RING, UNINITIALIZED_RING],
        budget_lamports: u64::MAX,
        ring_budget_lamports: u64::MAX,
        max_rings: 2,
        store: Store::in_memory().await.expect("store"),
    }
}

async fn applier(chain: &Arc<StubChain>) -> EnrollmentApplier {
    parts(chain).await.applier().await.expect("applier")
}

async fn budgeted(chain: &Arc<StubChain>, budget_lamports: u64) -> EnrollmentApplier {
    EnrollmentApplierParts {
        budget_lamports,
        ring_budget_lamports: budget_lamports,
        ..parts(chain).await
    }
    .applier()
    .await
    .expect("applier")
}

fn payer() -> Keypair {
    Keypair::new_from_array([9; 32])
}

fn owner(seed: u8) -> Keypair {
    Keypair::new_from_array([seed; 32])
}

fn submit_request(ring: Address, seed: u8) -> SubmitEnrollmentRequest {
    SubmitEnrollmentRequest {
        ring: ring.into(),
        owner: owner(seed).pubkey().into(),
    }
}

/// The viewing hash the owner's leaf holds before the rotation, a field element as every leaf hash is.
fn prior_viewing_hash(seed: u8) -> [u8; 32] {
    viewing_hash(&[seed; 32], 0).expect("viewing hash")
}

fn refusal<T: std::fmt::Debug>(result: Result<T, WriterError>) -> EnrollmentRefusal {
    match result {
        Err(WriterError::Enrollment(refusal)) => refusal,
        other => panic!("an enrollment refusal, not {other:?}"),
    }
}

/// Settles the sent batch as failed, its writes requeue for the next pass.
fn refused(chain: &StubChain) {
    chain.landed(ChainOutcome::Failed {
        reason: String::new(),
    });
}

#[tokio::test]
async fn a_write_the_program_would_refuse_is_never_held() {
    let chain = StubChain::new();
    let applier = applier(&chain).await;
    assert_eq!(
        refusal(
            applier
                .submit(submit_request(Address::new_from_array([12; 32]), 3))
                .await
        ),
        EnrollmentRefusal::NotServed
    );
    assert_eq!(
        refusal(applier.submit(submit_request(UNINITIALIZED_RING, 3)).await),
        EnrollmentRefusal::RingMissing
    );
    assert_eq!(
        refusal(applier.submit(submit_request(RING, 3)).await),
        EnrollmentRefusal::InvalidIntent
    );
    let owner_key = owner(3).pubkey();
    let (pda, _) = EnrollmentIntent::find_address(&REGISTRY, &owner_key);
    chain
        .accounts
        .lock()
        .unwrap()
        .insert(pda, stored(STORAGE_PROGRAM_ID, &[0; 10]));
    assert_eq!(
        refusal(applier.submit(submit_request(RING, 3)).await),
        EnrollmentRefusal::InvalidIntent
    );
    let _ = chain.rotate_intent(3);
    chain
        .accounts
        .lock()
        .unwrap()
        .get_mut(&pda)
        .expect("intent")
        .owner = RING;
    assert_eq!(
        refusal(applier.submit(submit_request(RING, 3)).await),
        EnrollmentRefusal::InvalidIntent
    );
    let mut wrong_owner = EnrollmentIntent::zeroed();
    let viewing_u = X25519Keypair::from_bytes(&[3; 32]).pubkey().u();
    NewEnrollmentIntent {
        owner: owner(4).pubkey(),
        payer: owner(4).pubkey(),
        request: SubmitEnrollmentIntentRequest::Rotate {
            viewing_u: &viewing_u,
            prior_viewing_u: &[3; 32],
            prior_seq: &[0; 8],
        },
    }
    .write_into(&mut wrong_owner);
    chain.accounts.lock().unwrap().insert(
        pda,
        stored(STORAGE_PROGRAM_ID, bytemuck::bytes_of(&wrong_owner)),
    );
    assert_eq!(
        refusal(applier.submit(submit_request(RING, 3)).await),
        EnrollmentRefusal::InvalidIntent
    );
    applier.flush().await;
    assert!(chain.proved().is_empty());
}

#[tokio::test]
async fn a_pass_drops_a_cancelled_intent_before_proving() {
    let chain = StubChain::new();
    chain.enrolled([3, 4]);
    let applier = applier(&chain).await;
    applier.submit(chain.rotate_intent(3)).await.expect("held");
    applier.submit(chain.rotate_intent(4)).await.expect("held");
    chain.cancel_intent(3);
    applier.flush().await;
    assert_eq!(chain.proved(), [(REGISTRY, 1)]);
}

struct UnavailablePayer;

#[async_trait]
impl OperatorSigner for UnavailablePayer {
    fn address(&self) -> Address {
        payer().pubkey()
    }

    async fn sign(&self, _: &[u8]) -> Result<Signature, CustodyError> {
        Err(CustodyError::Service(
            std::io::Error::from(std::io::ErrorKind::TimedOut).into(),
        ))
    }
}

#[derive(Clone, Copy)]
enum UnsentBatch {
    SignerUnavailable,
    BlockhashUnavailable,
}

#[tokio::test]
async fn a_batch_that_fails_ahead_of_its_send_keeps_its_writes_attempts_and_budget() {
    for fault in [
        UnsentBatch::SignerUnavailable,
        UnsentBatch::BlockhashUnavailable,
    ] {
        let chain = StubChain::new();
        chain.enrolled([3]);
        let mut applier = budgeted(&chain, signature_fees(1)).await;
        let signer = applier.payer.clone();
        match fault {
            UnsentBatch::SignerUnavailable => applier.payer = Arc::new(UnavailablePayer),
            UnsentBatch::BlockhashUnavailable => {
                chain.blockhash_unavailable.store(true, Ordering::Relaxed)
            }
        }
        applier.submit(chain.rotate_intent(3)).await.expect("held");
        for _ in 0..MAX_ENROLLMENT_ATTEMPTS {
            applier.flush().await;
        }
        assert!(chain.sent.lock().unwrap().is_empty());
        {
            let state = applier.ring_state(RING);
            let state = state.lock().await;
            assert!(state.in_flight.is_none());
            assert_eq!(state.queued.front().expect("restored").attempts, 0);
        }
        assert_eq!(applier.budget.spent().total, 0);

        applier.payer = signer;
        chain.blockhash_unavailable.store(false, Ordering::Relaxed);
        applier.flush().await;
        assert_eq!(chain.sent.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn a_batch_whose_send_failed_stays_in_flight_and_its_landing_ends_it() {
    let chain = StubChain::new();
    chain.enrolled([3, 4]);
    let applier = applier(&chain).await;
    applier.submit(chain.rotate_intent(3)).await.expect("held");
    chain.send_fails.store(true, Ordering::Relaxed);

    applier.flush().await;
    applier.flush().await;
    assert_eq!(chain.proofs.load(Ordering::Relaxed), 1);

    chain.landed(ChainOutcome::Confirmed { slot: SLOT });
    applier.submit(chain.rotate_intent(4)).await.expect("held");
    applier.flush().await;
    assert_eq!(chain.proved(), [(REGISTRY, 1), (REGISTRY, 1)]);
}

#[tokio::test]
async fn a_batch_whose_send_failed_requeues_at_expiry_with_one_attempt() {
    let chain = StubChain::new();
    chain.enrolled([3]);
    let applier = budgeted(&chain, 2 * signature_fees(1)).await;
    applier.submit(chain.rotate_intent(3)).await.expect("held");
    chain.send_fails.store(true, Ordering::Relaxed);
    applier.flush().await;
    assert!(chain.sent.lock().unwrap().is_empty());

    chain.height.store(BLOCKHASH_WINDOW + 1, Ordering::Relaxed);
    applier.flush().await;

    assert_eq!(chain.sent.lock().unwrap().len(), 1);
    let state = applier.ring_state(RING);
    let state = state.lock().await;
    let resent = state
        .in_flight
        .as_ref()
        .expect("the requeued write is sent again");
    assert_eq!(resent.writes[0].attempts, 1);
    assert_eq!(applier.budget.spent().total, 2 * signature_fees(1));
}

#[tokio::test]
async fn the_budget_pays_batch_fees_and_a_spent_one_refuses_the_next_write() {
    let chain = StubChain::new();
    chain.enrolled([3, 4]);
    assert_eq!(
        refusal(
            budgeted(&chain, 0)
                .await
                .submit(chain.rotate_intent(3))
                .await
        ),
        EnrollmentRefusal::Budget
    );
    let applier = budgeted(&chain, signature_fees(1)).await;
    applier.submit(chain.rotate_intent(3)).await.expect("held");
    applier.flush().await;
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
    assert_eq!(
        refusal(applier.submit(chain.rotate_intent(4)).await),
        EnrollmentRefusal::Budget
    );
}

#[tokio::test]
async fn a_spent_budget_holds_remaining_intents_without_counting_attempts() {
    let chain = StubChain::new();
    let count = ENROLLMENT_BATCH as u8 + 1;
    chain.enrolled(0..count);
    let applier = budgeted(&chain, signature_fees(1)).await;
    for seed in 0..count {
        applier
            .submit(chain.rotate_intent(seed))
            .await
            .expect("held");
    }

    applier.flush().await;
    assert_eq!(chain.proved(), [(REGISTRY, ENROLLMENT_BATCH)]);
    assert_eq!(chain.sent.lock().unwrap().len(), 1);

    chain.landed(ChainOutcome::Confirmed { slot: SLOT });
    for _ in 0..MAX_ENROLLMENT_ATTEMPTS {
        applier.flush().await;
    }
    assert_eq!(chain.proofs.load(Ordering::Relaxed), 1);
    let state = applier.ring_state(RING);
    let state = state.lock().await;
    let [unpaid] = state.queued.iter().collect::<Vec<_>>()[..] else {
        panic!("the write past the budget stays held");
    };
    assert_eq!(
        unpaid.owner,
        owner(ENROLLMENT_BATCH as u8).pubkey().to_bytes()
    );
    assert_eq!(unpaid.attempts, 0);
}

#[tokio::test]
async fn a_full_ring_refuses_and_a_resubmission_is_held_once() {
    let chain = StubChain::new();
    chain.enrolled(0..=MAX_QUEUED_ENROLLMENTS as u8);
    let applier = applier(&chain).await;
    applier.submit(chain.rotate_intent(0)).await.expect("held");
    applier
        .submit(chain.rotate_intent(0))
        .await
        .expect("held once");
    for seed in 1..MAX_QUEUED_ENROLLMENTS as u8 {
        applier
            .submit(chain.rotate_intent(seed))
            .await
            .expect("held");
    }
    assert_eq!(
        refusal(
            applier
                .submit(chain.rotate_intent(MAX_QUEUED_ENROLLMENTS as u8))
                .await
        ),
        EnrollmentRefusal::Full
    );
}

#[tokio::test]
async fn a_pass_proves_one_batch_under_the_payer_alone_and_waits_for_its_landing() {
    let chain = StubChain::new();
    let applier = applier(&chain).await;
    chain.enrolled(0..ENROLLMENT_BATCH as u8 + 2);
    for seed in 0..ENROLLMENT_BATCH as u8 + 2 {
        applier
            .submit(chain.rotate_intent(seed))
            .await
            .expect("held");
    }

    applier.flush().await;
    assert_eq!(chain.proved(), [(REGISTRY, ENROLLMENT_BATCH)]);
    let sent = chain.sent.lock().unwrap().clone();
    let [transaction] = sent.as_slice() else {
        panic!("one batch, {sent:?}");
    };
    assert_eq!(transaction.signatures.len(), 1);
    assert_eq!(
        transaction.message.static_account_keys()[0],
        applier.payer()
    );

    applier.flush().await;
    assert_eq!(chain.proofs.load(Ordering::Relaxed), 1);

    chain.landed(ChainOutcome::Confirmed { slot: SLOT });
    applier.flush().await;
    assert_eq!(chain.proved()[1], (REGISTRY, 2));
}

#[tokio::test]
async fn a_failed_batch_requeues_its_writes_until_their_attempts_run_out() {
    let chain = StubChain::new();
    chain.enrolled([3]);
    let applier = applier(&chain).await;
    applier.submit(chain.rotate_intent(3)).await.expect("held");
    applier.flush().await;
    for attempt in 1..MAX_ENROLLMENT_ATTEMPTS {
        refused(&chain);
        applier.flush().await;
        assert_eq!(
            chain.proofs.load(Ordering::Relaxed),
            usize::from(attempt) + 1
        );
    }
    refused(&chain);
    applier.flush().await;
    assert_eq!(
        chain.proofs.load(Ordering::Relaxed),
        usize::from(MAX_ENROLLMENT_ATTEMPTS)
    );
}

#[tokio::test]
async fn a_pass_waits_out_the_grace_of_the_oldest_root() {
    let chain = StubChain::new();
    chain.tracking(|registry| {
        registry.roots[TRACKING_ROOT_HISTORY - 1].expires_at = (SLOT + 1).to_le_bytes()
    });
    chain.enrolled([3]);
    let applier = applier(&chain).await;
    applier.submit(chain.rotate_intent(3)).await.expect("held");
    applier.flush().await;
    assert!(chain.proved().is_empty());
}

#[tokio::test]
async fn a_root_moved_during_the_proof_sends_nothing() {
    let chain = StubChain::new();
    *chain.during_proof.lock().unwrap() = Some(Box::new(|chain: &StubChain| {
        chain.tracking(|registry| registry.roots[0].revision = Revision::from(1))
    }));
    chain.enrolled([3]);
    let applier = budgeted(&chain, signature_fees(1)).await;
    applier.submit(chain.rotate_intent(3)).await.expect("held");

    applier.flush().await;
    assert!(chain.sent.lock().unwrap().is_empty());
    assert_eq!(applier.budget.spent().total, 0);

    applier.flush().await;
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
}

/// A Rotate of an absent owner or from another viewing hash would fail the whole batch.
#[tokio::test]
async fn a_pass_drops_a_rotation_the_running_leaves_refuse() {
    let chain = StubChain::new();
    chain.enrolled([3, 4, 5]);
    let applier = applier(&chain).await;
    for seed in [3, 4, 5] {
        applier
            .submit(chain.rotate_intent(seed))
            .await
            .expect("held");
    }
    {
        let mut leaves = chain.leaves.lock().unwrap();
        leaves.insert(owner(4).pubkey().to_bytes(), [0x44; 32]);
        leaves.remove(&owner(5).pubkey().to_bytes());
    }
    applier.flush().await;
    assert_eq!(chain.proved(), [(REGISTRY, 1)]);
}

#[path = "enrollment_registration_tests.rs"]
mod enrollment_registration_tests;

#[tokio::test]
async fn landing_error_keeps_in_flight_batch_for_retry() {
    let chain = StubChain::new();
    chain.enrolled([1]);
    let service = applier(&chain).await;
    service
        .submit(chain.rotate_intent(1))
        .await
        .expect("queued");
    service.flush().await;
    assert_eq!(chain.sent.lock().unwrap().len(), 1);

    chain.outcome_fails.store(true, Ordering::Relaxed);
    service.flush().await;
    assert_eq!(chain.sent.lock().unwrap().len(), 1);

    chain.landed(ChainOutcome::Failed {
        reason: "reverted".to_owned(),
    });
    service.flush().await;
    assert_eq!(chain.sent.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn an_inapplicable_rotate_or_enroll_intent_is_refused_before_entering_the_queue() {
    let chain = StubChain::new();
    chain.enrolled([10]);
    chain
        .leaves
        .lock()
        .unwrap()
        .insert(owner(11).pubkey().to_bytes(), [0x44; 32]);
    let applier = applier(&chain).await;

    for seed in 100u8..100 + MAX_QUEUED_ENROLLMENTS as u8 {
        assert_eq!(
            refusal(applier.submit(chain.rotate_intent(seed)).await),
            EnrollmentRefusal::InvalidIntent
        );
    }
    assert_eq!(
        refusal(applier.submit(chain.rotate_intent(11)).await),
        EnrollmentRefusal::InvalidIntent
    );
    assert_eq!(
        refusal(applier.submit(chain.enroll_intent(10)).await),
        EnrollmentRefusal::InvalidIntent
    );
    assert!(applier.ring_state(RING).lock().await.queued.is_empty());

    applier
        .submit(chain.enroll_intent(12))
        .await
        .expect("unenrolled enroll");
    applier
        .submit(chain.rotate_intent(10))
        .await
        .expect("enrolled rotate");
    assert_eq!(applier.ring_state(RING).lock().await.queued.len(), 2);
}

#[tokio::test]
async fn pre_send_prove_and_revision_failures_keep_attempts_unchanged() {
    let chain = StubChain::new();
    chain.enrolled([3]);
    let applier = budgeted(&chain, signature_fees(1)).await;
    applier.submit(chain.rotate_intent(3)).await.expect("held");

    chain.prove_fails.store(true, Ordering::Relaxed);
    for _ in 0..MAX_ENROLLMENT_ATTEMPTS {
        applier.flush().await;
    }
    chain.prove_fails.store(false, Ordering::Relaxed);
    {
        let state = applier.ring_state(RING);
        let state = state.lock().await;
        assert_eq!(state.queued.front().expect("restored").attempts, 0);
    }
    assert_eq!(applier.budget.spent().total, 0);

    for revision in 1..=u64::from(MAX_ENROLLMENT_ATTEMPTS) {
        *chain.during_proof.lock().unwrap() = Some(Box::new(move |chain: &StubChain| {
            chain.tracking(|registry| registry.roots[0].revision = Revision::from(revision));
        }));
        applier.flush().await;
    }
    assert!(chain.sent.lock().unwrap().is_empty());
    assert_eq!(applier.budget.spent().total, 0);
    {
        let state = applier.ring_state(RING);
        let state = state.lock().await;
        assert_eq!(state.queued.front().expect("restored").attempts, 0);
    }

    applier.flush().await;
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn an_intent_cancelled_during_proving_drops_before_send_without_charging_honest_writes() {
    let chain = StubChain::new();
    chain.enrolled([3, 4]);
    let applier = budgeted(&chain, signature_fees(1)).await;
    applier.submit(chain.rotate_intent(3)).await.expect("held");
    applier.submit(chain.rotate_intent(4)).await.expect("held");
    *chain.during_proof.lock().unwrap() = Some(Box::new(|chain: &StubChain| {
        chain.cancel_intent(3);
    }));

    applier.flush().await;
    assert!(chain.sent.lock().unwrap().is_empty());
    assert_eq!(applier.budget.spent().total, 0);
    {
        let state = applier.ring_state(RING);
        let state = state.lock().await;
        assert_eq!(state.queued.len(), 1);
        let remaining = state.queued.front().expect("honest write");
        assert_eq!(remaining.owner, owner(4).pubkey().to_bytes());
        assert_eq!(remaining.attempts, 0);
    }

    applier.flush().await;
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
    assert_eq!(chain.proved(), [(REGISTRY, 2), (REGISTRY, 1)]);
}

#[tokio::test]
async fn a_rotated_enrollment_writer_on_a_named_ring_is_refused_on_submit_and_flush() {
    let chain = StubChain::new();
    chain.enrolled([3, 4]);
    let applier = budgeted(&chain, signature_fees(1)).await;
    applier.submit(chain.rotate_intent(3)).await.expect("held");

    chain.policy(
        RING,
        RingRoles {
            enrollment_writer: owner(99).pubkey(),
            ..RingRoles::zeroed()
        },
    );
    assert_eq!(
        refusal(applier.submit(chain.rotate_intent(4)).await),
        EnrollmentRefusal::RingMissing
    );
    applier.flush().await;
    assert!(chain.proved().is_empty());
    assert!(chain.sent.lock().unwrap().is_empty());
    assert_eq!(applier.budget.spent().total, 0);

    chain.policy(
        RING,
        RingRoles {
            enrollment_writer: payer().pubkey(),
            ..RingRoles::zeroed()
        },
    );
    *chain.during_proof.lock().unwrap() = Some(Box::new(|chain: &StubChain| {
        chain.policy(
            RING,
            RingRoles {
                enrollment_writer: owner(99).pubkey(),
                ..RingRoles::zeroed()
            },
        );
    }));
    applier.flush().await;
    assert_eq!(chain.proved(), [(REGISTRY, 1)]);
    assert!(chain.sent.lock().unwrap().is_empty());
    assert_eq!(applier.budget.spent().total, 0);
}
