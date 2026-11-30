use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};

use async_trait::async_trait;
use solana_address::Address;
use solana_keypair::Keypair;
use solana_message::{Message, VersionedMessage};
use solana_signature::Signature;
use solana_signer::Signer;
use zolana_operator_custody::{CustodyError, OperatorSigner};
use zolana_ring_policy::Member;

use super::*;
use crate::cosign::{CoSignFlows, CoSignRefusal, Sender};
use crate::cosigner::lists::{List, ListEntry, Subject};
use crate::transfer_debits::FrameSource;
use ring_service_core::{database::Store, ServiceError};

const RING: Address = Address::new_from_array([9; 32]);
const MINT: Address = Address::new_from_array([7; 32]);

fn request() -> CoSignRequest {
    CoSignRequest {
        ring: RING,
        message: VersionedMessage::Legacy(Message::default()),
        flows: CoSignFlows::Frame,
        approved_transfer: None,
        sender: Sender::Relay,
    }
}

fn owner(seed: u8) -> Member {
    Member::owner_tag(&[seed; 32]).expect("owner tag")
}

/// A rule the service does not know, as an operator adds one.
struct Recorded {
    decision: ApprovalDecision,
    settled: Arc<Mutex<Vec<CoSignSettlement>>>,
}

#[async_trait]
impl CoSignRule for Recorded {
    async fn check_allowed(
        &self,
        _operation: &Operation<'_>,
    ) -> Result<ApprovalDecision, RingCosignerError> {
        Ok(self.decision)
    }

    async fn settle(&self, settlement: CoSignSettlement) -> Result<(), RingCosignerError> {
        self.settled.lock().expect("settled").push(settlement);
        Ok(())
    }
}

fn recorded(decision: ApprovalDecision) -> (Recorded, Arc<Mutex<Vec<CoSignSettlement>>>) {
    let settled = Arc::new(Mutex::new(Vec::new()));
    let rule = Recorded {
        decision,
        settled: settled.clone(),
    };
    (rule, settled)
}

struct Counting {
    signer: Keypair,
    calls: AtomicUsize,
    fails: bool,
}

impl Counting {
    fn new(fails: bool) -> Arc<Self> {
        Arc::new(Self {
            signer: Keypair::new_from_array([5; 32]),
            calls: AtomicUsize::new(0),
            fails,
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

#[async_trait]
impl OperatorSigner for Counting {
    fn address(&self) -> Address {
        self.signer.pubkey()
    }

    async fn sign(&self, message: &[u8]) -> Result<Signature, CustodyError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.fails {
            return Err(CustodyError::Signature);
        }
        Ok(self.signer.sign_message(message))
    }
}

struct Named(Parties);

impl PartySource for Named {
    async fn parties(&self, _frame: &FrameSource<'_>) -> Result<FrameParties, RingCosignerError> {
        Ok(FrameParties::Transfer(self.0.clone()))
    }
}

struct DelegateFrame;

impl PartySource for DelegateFrame {
    async fn parties(&self, _frame: &FrameSource<'_>) -> Result<FrameParties, RingCosignerError> {
        Ok(FrameParties::Delegate)
    }
}

fn payment() -> Parties {
    Parties {
        senders: vec![owner(1)],
        recipients: vec![owner(2)],
        destinations: Vec::new(),
        assets: vec![MINT],
    }
}

async fn lists(entries: &[(Address, ListEntry)]) -> StoredLists {
    let store = Store::in_memory().await.expect("store");
    let lists = StoredLists(Arc::new(store));
    for (ring, entry) in entries {
        lists.set(*ring, *entry).await.expect("set");
    }
    lists
}

fn entry(list: List, subject: Subject) -> ListEntry {
    ListEntry { list, subject }
}

#[tokio::test]
async fn an_admitted_message_carries_the_signers_signature() {
    let signer = Keypair::new_from_array([5; 32]);
    let key = signer.pubkey();
    let (rule, _) = recorded(ApprovalDecision::Allowed);
    let co_signer = CoSigner::new(Arc::new(signer), rule);
    let request = request();
    let CoSignDecision::Signed(signature) = co_signer.decide(&request).await.expect("decision")
    else {
        panic!("refused");
    };
    assert!(signature.verify(key.as_array(), &request.message.serialize()));
}

#[tokio::test]
async fn a_later_refusal_releases_the_earlier_rule_and_signs_nothing() {
    let (reserving, released) = recorded(ApprovalDecision::Allowed);
    let (refusing, _) = recorded(ApprovalDecision::Refused(CoSignRefusal::Frozen));
    let signer = Counting::new(false);
    let request = request();
    let decision = CoSigner::new(signer.clone(), reserving.then(refusing))
        .decide(&request)
        .await
        .expect("decision");
    assert_eq!(decision, CoSignDecision::Refused(CoSignRefusal::Frozen));
    assert_eq!(
        *released.lock().expect("released"),
        vec![CoSignSettlement::Failed(RequestDigest::compute(
            &signer.address(),
            &request.message
        ))]
    );
    assert_eq!(signer.calls(), 0);
}

#[tokio::test]
async fn only_an_admitted_message_reaches_the_signer() {
    let request = request();
    for (expected, calls) in [
        (ApprovalDecision::Refused(CoSignRefusal::OverLimit), 0),
        (ApprovalDecision::Allowed, 1),
    ] {
        let signer = Counting::new(false);
        let (rule, _) = recorded(expected);
        let decision = CoSigner::new(signer.clone(), rule)
            .decide(&request)
            .await
            .expect("decision");
        assert_eq!(
            matches!(decision, CoSignDecision::Signed(_)),
            expected == ApprovalDecision::Allowed
        );
        assert_eq!(signer.calls(), calls);
    }
}

#[tokio::test]
async fn a_failed_signature_keeps_the_reservation_for_the_repeat() {
    let (reserving, settled) = recorded(ApprovalDecision::Allowed);
    let signer = Counting::new(true);
    let failed = CoSigner::new(signer.clone(), reserving)
        .decide(&request())
        .await;
    assert!(matches!(
        failed,
        Err(RingCosignerError::Service(ServiceError::Custody(
            CustodyError::Signature
        )))
    ));
    assert_eq!(signer.calls(), 1);
    assert!(settled.lock().expect("settled").is_empty());
}

#[tokio::test]
async fn an_earlier_refusal_stops_the_chain() {
    let (refusing, _) = recorded(ApprovalDecision::Refused(CoSignRefusal::Frozen));
    let (later, settled) = recorded(ApprovalDecision::Refused(CoSignRefusal::OverLimit));
    let decision = CoSigner::new(Arc::new(Keypair::new()), refusing.then(later))
        .decide(&request())
        .await
        .expect("decision");
    assert_eq!(decision, CoSignDecision::Refused(CoSignRefusal::Frozen));
    assert!(settled.lock().expect("settled").is_empty());
}

#[tokio::test]
async fn a_settlement_reaches_every_rule() {
    let (first, first_settled) = recorded(ApprovalDecision::Allowed);
    let (last, last_settled) = recorded(ApprovalDecision::Allowed);
    let signer = Keypair::new();
    let digest = RequestDigest::compute(&signer.pubkey(), &request().message);
    let co_signer = CoSigner::new(Arc::new(signer), first.then(last));
    assert!(matches!(
        co_signer.decide(&request()).await.expect("decision"),
        CoSignDecision::Signed(_)
    ));
    let confirmed = CoSignSettlement::Confirmed(digest);
    co_signer.settle(confirmed).await.expect("settle");
    for settled in [first_settled, last_settled] {
        assert_eq!(*settled.lock().expect("settled"), vec![confirmed]);
    }
}

async fn listed(entries: &[(Address, ListEntry)]) -> CoSignDecision {
    let rule = ListRule::new(Named(payment()), lists(entries).await);
    CoSigner::new(Arc::new(Keypair::new()), rule)
        .decide(&request())
        .await
        .expect("decision")
}

#[tokio::test]
async fn stored_lists_sign_or_refuse_by_list() {
    let sender = Subject::owner(owner(1));
    let recipient = Subject::owner(owner(2));
    assert!(matches!(listed(&[]).await, CoSignDecision::Signed(_)));
    for (list, subject, refusal) in [
        (List::Freeze, sender, CoSignRefusal::Frozen),
        (List::Block, recipient, CoSignRefusal::Blocked),
        (List::Block, Subject::asset(MINT), CoSignRefusal::Blocked),
        (List::Allow, sender, CoSignRefusal::NotAllowed),
    ] {
        assert_eq!(
            listed(&[(RING, entry(list, subject))]).await,
            CoSignDecision::Refused(refusal)
        );
    }
    // A frozen recipient still receives, an allow list that names both owners admits.
    let admitted: [&[(Address, ListEntry)]; 2] = [
        &[(RING, entry(List::Freeze, recipient))],
        &[
            (RING, entry(List::Allow, sender)),
            (RING, entry(List::Allow, recipient)),
        ],
    ];
    for entries in admitted {
        assert!(matches!(listed(entries).await, CoSignDecision::Signed(_)));
    }
}

#[tokio::test]
async fn another_rings_entry_and_a_removed_entry_refuse_nothing() {
    let other = Address::new_from_array([8; 32]);
    let block = entry(List::Block, Subject::owner(owner(1)));
    assert!(matches!(
        listed(&[(other, block)]).await,
        CoSignDecision::Signed(_)
    ));
    let lists = lists(&[(RING, block)]).await;
    assert_eq!(
        lists.entries(RING, None, 10).await.expect("entries"),
        [block]
    );
    lists.remove(RING, block).await.expect("remove");
    assert!(lists
        .entries(RING, None, 10)
        .await
        .expect("entries")
        .is_empty());
}

#[tokio::test]
async fn a_delegate_frame_passes_the_lists() {
    let block = entry(List::Block, Subject::owner(owner(1)));
    let rule = ListRule::new(DelegateFrame, lists(&[(RING, block)]).await);
    let decision = CoSigner::new(Arc::new(Keypair::new()), rule)
        .decide(&request())
        .await
        .expect("decision");
    assert!(matches!(decision, CoSignDecision::Signed(_)));
}

#[tokio::test]
async fn the_entries_page_in_order_after_a_cursor() {
    let stored = [
        entry(List::Block, Subject::asset(MINT)),
        entry(List::Freeze, Subject::asset(MINT)),
        entry(List::Block, Subject::owner(owner(1))),
    ];
    let lists = lists(&stored.map(|entry| (RING, entry))).await;
    let all = lists.entries(RING, None, 10).await.expect("entries");
    assert_eq!(all.len(), stored.len());

    let first = lists.entries(RING, None, 2).await.expect("first page");
    let rest = lists
        .entries(RING, first.last().copied(), 2)
        .await
        .expect("second page");
    assert_eq!([first, rest].concat(), all);
}

#[test]
fn a_request_digest_binds_its_signer_and_its_message() {
    let [first, second] = [5, 6].map(|seed| Keypair::new_from_array([seed; 32]).pubkey());
    let message = request().message;
    let later = VersionedMessage::Legacy(Message {
        recent_blockhash: solana_hash::Hash::new_from_array([1; 32]),
        ..Message::default()
    });
    assert_eq!(
        RequestDigest::compute(&first, &message),
        RequestDigest::compute(&first, &message)
    );
    assert_ne!(
        RequestDigest::compute(&first, &message),
        RequestDigest::compute(&second, &message)
    );
    assert_ne!(
        RequestDigest::compute(&first, &message),
        RequestDigest::compute(&first, &later)
    );
}
