//! The relay co-signs within its asset's window caps, sends once a second approver signed, and refuses an outflow beyond them, a proof naming a co-signer the run left out, or a ring whose auditor key it does not hold, and keeps a reservation while a stored relay holds it.

use custom_ring_interface::{RingRail, RingTransactData, TransferApproval};
use jsonrpsee::RpcModule;
use ring_cosigner::cosign::CoSignError;
use ring_relay::relay::{RelayError, RelayParts, RelayPayload};
use ring_relay::relay_prover::{
    EncryptedDelegate, ProvenRelay, RelayParties, RelayProofRequest, RelayProver,
};
use ring_relay::RingRelayError;
use ring_service_core::landing::ChainOutcome;
use sea_orm::{ConnectionTrait, Statement};
use solana_instruction::{AccountMeta, Instruction};
use solana_signer::null_signer::NullSigner;
use solana_transaction::versioned::VersionedTransaction;
use spr_client::{compile_message, ComputeBudgetConfig};
use spr_keypair::{ShieldedKeypair, SigningKey};
use spr_transaction::instructions::transact::SettlementTransfer;
use zolana_operator_custody::{CustodyError, OperatorSigner};
use zolana_ring_client::{
    rpc::{
        ApprovedTransfer, CoSignList, CoSignListEdit, CoSignListEntry, CoSignSubjectKind,
        CoSignTransactionRequest, CoSignTransactionResponse, EditCoSignList, EditCoSignListRequest,
        GetCoSignListsRequest, GetCoSignListsResponse, GetRelayQuoteRequest, GetRelayStatusRequest,
        PrepareRelayRequest, ReadCoSignLists, RelayId, RelayProofInputs, RelayQuote, RelayRail,
        RelayStatus, RelayStep, SubmitRelayRequest, CO_SIGN_TRANSACTION, EDIT_CO_SIGN_LIST,
        GET_CO_SIGN_LISTS, GET_RELAY_QUOTE, GET_RELAY_STATUS, PREPARE_RELAY, SUBMIT_RELAY,
    },
    ApprovalEncode, CustomRing, FrameEncode,
};
use zolana_ring_policy::{AssetLimits, MintPolicy};

use super::transfer::{Frame as TransferFrame, Publish, Rail};

use super::relay_fixture::{
    anonymous_rail, deposit_request, owner, proof_inputs, signed_request, signers_verify,
    RecordingChain, RecordingProver, LAST_VALID_BLOCK_HEIGHT, SLOT,
};
use super::*;

const SENDER_CAP: u64 = 1_000;
const DEPOSIT_CAP: u64 = 1_000;

/// The frame a limited co-signer opens, one published note spent into the transfer's first output.
struct FramedProver {
    inner: RecordingProver,
    auditor: X25519Pubkey,
    /// The published nullifier of the note the frames spend.
    nullifier: [u8; 32],
}

/// The sender's note the ring opened, a limit reads it through the auditor store.
fn sender_fields(amount: u64) -> UtxoFields {
    let sender = owner().shielded_address().expect("sender");
    UtxoFields {
        owner_key: sender.signing_pubkey.as_ed25519().expect("ed25519"),
        nullifier_pk: sender.nullifier_pubkey,
        asset_address: SOL_MINT,
        amount,
        ..UtxoFields::default()
    }
}

impl FramedProver {
    /// The ring account and its tracking registry, `[record, signer]` per co-signer, then SPP's transact list.
    fn accounts(
        ring: Address,
        fee_payer: Address,
        named: &[Address],
        settlement: &[AccountMeta],
    ) -> Vec<AccountMeta> {
        let prefix = [CustomRing::new(ring).policy_pda(), Address::default()]
            .map(|account| AccountMeta::new_readonly(account, false));
        let pairs = named
            .iter()
            .flat_map(|signer| CustomRing::new(ring).co_signer_metas(*signer));
        prefix
            .into_iter()
            .chain(pairs)
            .chain([
                AccountMeta::new(fee_payer, true),
                AccountMeta::new(spr_interface::pda::tree(TREE_ID), false),
                AccountMeta::new_readonly(spr_interface::PROGRAM_ID_PUBKEY, false),
                AccountMeta::new_readonly(Address::default(), false),
                AccountMeta::new_readonly(spr_interface::pda::ring_auth(&ring).0, false),
                AccountMeta::new(spr_interface::pda::tree(TREE_ID), false),
                AccountMeta::new(Address::new_from_array([0x61; 32]), false),
            ])
            .chain(settlement.iter().cloned())
            .collect()
    }

    /// The first output's owner and amount, the rest of the note returns to the sender.
    fn frame(&self, inputs: &RelayProofInputs) -> Vec<u8> {
        let paid_out = &inputs.outputs[0];
        let fields = UtxoFields {
            owner_key: paid_out
                .owner_address
                .expect("output owner")
                .signing_pubkey
                .as_ed25519()
                .expect("ed25519"),
            nullifier_pk: paid_out
                .owner_address
                .expect("output owner")
                .nullifier_pubkey,
            asset_address: SOL_MINT,
            amount: paid_out.amount,
            ..UtxoFields::default()
        };
        let payment = match paid_out.ring_program_id {
            Some(_) => paid(fields, x25519_u(0x50)),
            None => Output::Exit(fields),
        };
        let change = match SENDER_CAP.saturating_sub(paid_out.amount) {
            0 => Output::Dummy,
            amount => paid(sender_fields(amount), x25519_u(0x52)),
        };
        let outputs = [payment, change];
        let transfer = spending(inputs.blinding_seed[0], &[self.nullifier]);
        let mut disclosure = transfer.disclosure(Rail::Delivered, &outputs);
        disclosure.real_inputs = 1;
        let tx = transfer.publish(Publish {
            slots: transfer
                .slots(&outputs)
                .into_iter()
                .map(|slot| slot.output)
                .collect(),
            disclosure: &disclosure,
            auditor: &self.auditor,
        });
        transfer.frame(TransferFrame {
            tx: &tx,
            disclosure: &disclosure,
            rail: Rail::Delivered,
        })
    }

    fn deposit_frame(&self, inputs: &RelayProofInputs) -> (Vec<u8>, Vec<AccountMeta>) {
        let credited = &inputs.outputs[0];
        let fields = UtxoFields {
            owner_key: credited
                .owner_address
                .expect("output owner")
                .signing_pubkey
                .as_ed25519()
                .expect("ed25519"),
            nullifier_pk: credited
                .owner_address
                .expect("output owner")
                .nullifier_pubkey,
            asset_address: SOL_MINT,
            amount: credited.amount,
            ..UtxoFields::default()
        };
        let outputs = [paid(fields, x25519_u(0x50)), Output::Dummy];
        let transfer = spending(inputs.blinding_seed[0], &[inputs.inputs[0].nullifier]);
        let mut disclosure = transfer.disclosure(Rail::Delivered, &outputs);
        disclosure.real_inputs = 0;
        let tx = transfer.publish(Publish {
            slots: transfer
                .slots(&outputs)
                .into_iter()
                .map(|slot| slot.output)
                .collect(),
            disclosure: &disclosure,
            auditor: &self.auditor,
        });
        let raw = transfer.frame(TransferFrame {
            tx: &tx,
            disclosure: &disclosure,
            rail: Rail::Delivered,
        });
        let parsed = RingTransactData::parse(&raw[1..], RingRail::Confidential).expect("frame");
        let mut frame = parsed.into_data();
        frame.interface_transfers = inputs
            .external_data
            .interface_transfers
            .iter()
            .copied()
            .map(SettlementTransfer::interface_transfer)
            .collect();
        let mut data = vec![raw[0]];
        data.extend(frame.encode().expect("encode deposit frame"));
        let settlement = inputs
            .external_data
            .interface_transfers
            .iter()
            .flat_map(|leg| match leg {
                SettlementTransfer::Sol {
                    user_sol_account, ..
                } => vec![
                    AccountMeta::new(spr_interface::pda::sol_interface(), false),
                    AccountMeta::new(*user_sol_account, true),
                ],
                SettlementTransfer::Spl { .. } => unreachable!("sol deposit fixture"),
            })
            .collect();
        (data, settlement)
    }
}

#[async_trait::async_trait]
impl RelayProver for FramedProver {
    async fn prove(&self, request: RelayProofRequest<'_>) -> Result<ProvenRelay, RingRelayError> {
        let (ring, fee_payer) = (request.ring, request.parties.fee_payer);
        let framed = match &request.payload {
            RelayPayload::Transfer(inputs) => Some((self.frame(inputs), Vec::new())),
            RelayPayload::Deposit(inputs) => Some(self.deposit_frame(inputs)),
            RelayPayload::Merge(_) => None,
        };
        let mut proven = self.inner.prove(request).await?;
        if let Some((data, settlement)) = framed {
            proven.instruction.data = data;
            proven.instruction.accounts =
                Self::accounts(ring, fee_payer, &proven.co_signers, &settlement);
        }
        Ok(proven)
    }

    async fn encrypt_delegate(
        &self,
        delegate: EncryptedDelegate<'_>,
        parties: RelayParties,
    ) -> Result<RelayProofInputs, RingRelayError> {
        self.inner.encrypt_delegate(delegate, parties).await
    }
}

pub(super) struct FaultySigner {
    keypair: Keypair,
    unavailable: AtomicBool,
    calls: AtomicUsize,
}

impl FaultySigner {
    pub(super) fn new(keypair: Keypair) -> Arc<Self> {
        Arc::new(Self {
            keypair,
            unavailable: AtomicBool::new(false),
            calls: AtomicUsize::new(0),
        })
    }

    fn fail(&self, unavailable: bool) {
        self.unavailable.store(unavailable, Ordering::Relaxed);
    }

    pub(super) fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

#[async_trait::async_trait]
impl OperatorSigner for FaultySigner {
    fn address(&self) -> Address {
        self.keypair.pubkey()
    }

    async fn sign(&self, message: &[u8]) -> Result<Signature, CustodyError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.unavailable.load(Ordering::Relaxed) {
            return Err(CustodyError::Signature);
        }
        Ok(self.keypair.sign_message(message))
    }
}

struct CappedRelay {
    hub: Arc<Hub<StaticSource>>,
    module: RpcModule<Arc<Hub<StaticSource>>>,
    store: Store,
    chain: Arc<RecordingChain>,
    co_signer: Address,
    co_signer_key: Arc<FaultySigner>,
    tree_reads: Arc<AtomicUsize>,
    fee_payer_key: Arc<FaultySigner>,
    quote: RelayQuote,
    rail: fn() -> RelayRail,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SenderNote {
    Ingested,
    /// The service has not read the note the transfer spends.
    Lagging,
}

impl CappedRelay {
    async fn new(rail: fn() -> RelayRail) -> Self {
        Self::naming(rail, None, sender_capped()).await
    }

    /// `named` replaces the hub's co-signer in the proof.
    async fn naming(rail: fn() -> RelayRail, named: Option<Address>, limits: AssetLimits) -> Self {
        Self::built(rail, named, limits, SenderNote::Ingested).await
    }

    async fn built(
        rail: fn() -> RelayRail,
        named: Option<Address>,
        limits: AssetLimits,
        note: SenderNote,
    ) -> Self {
        let fixture = Fixture::new();
        // The note a capped transfer spends, the co-signer reads its owner from the store.
        let sender = owner();
        let (note_row, nullifier) = KeyedNote {
            fixture: &fixture,
            seed: 0x40,
            note: sender_fields(SENDER_CAP),
            key: &sender.nullifier_key,
        }
        .delivered();
        let mut source = fixture.source().with_transactions(vec![note_row]);
        source.tracking.enroll(
            &sender_fields(SENDER_CAP).owner_key,
            &sender.nullifier_key,
            &fixture.auditor.pubkey(),
        );
        // The history ends at the note, the default cursor names its own page.
        source.next_cursor = None;
        source.records.write_mint_policy(
            Member::asset(&SOL_MINT).expect("asset member"),
            MintPolicy {
                limits,
                ..MintPolicy::EMPTY
            },
        );
        let co_signer = co_signer_key().pubkey();
        source.co_signers.extend([
            (
                co_signer,
                CoSignScope::TRANSFERS | CoSignScope::WITHDRAWALS | CoSignScope::DEPOSITS,
            ),
            (second_approver().pubkey(), CoSignScope::APPROVE_OUTFLOW),
        ]);
        let chain = Arc::new(RecordingChain::default());
        let store = Store::in_memory().await.expect("store");
        let co_signer_key = FaultySigner::new(co_signer_key());
        let fee_payer_key = FaultySigner::new(Keypair::new_from_array([31; 32]));
        let tree_reads = source.tree_reads.clone();
        let hub = Hub::builder(source, identity(GENESIS))
            .with_origins(origins())
            .with_store(ServiceStore::Durable(store.clone()))
            .with_co_signer(co_signer_key.clone())
            .with_co_signer_approval(CoSignerApproval::new([
                ApproveClass::Transfers,
                ApproveClass::Withdrawals,
                ApproveClass::Deposits,
            ]))
            .with_relay_budget(ring_relay::relay_reservations::RelayBudget {
                total_lamports: 100_000_000,
                signer_lamports: 100_000_000,
            })
            .with_relay(RelayParts {
                store: store.clone(),
                prover: Arc::new(FramedProver {
                    inner: RecordingProver {
                        co_signers: named.map(|named| vec![named]),
                        ..RecordingProver::default()
                    },
                    auditor: fixture.auditor.pubkey(),
                    nullifier,
                }),
                fee_payer: fee_payer_key.clone(),
                chain: chain.clone(),
            })
            .local(RING, fixture.auditor.clone())
            .await
            .expect("hub");
        if note == SenderNote::Ingested {
            hub.service(None)
                .expect("service")
                .backfill_utxos()
                .await
                .expect("the note opens");
        }
        let hub = Arc::new(hub);
        let module = rpc_module(hub.clone()).expect("module");
        let quote = module
            .call(
                GET_RELAY_QUOTE,
                as_object(GetRelayQuoteRequest {
                    ring: RING.into(),
                    operation: rail().operation(),
                }),
            )
            .await
            .expect("quote");
        Self {
            hub,
            module,
            store,
            chain,
            co_signer,
            co_signer_key,
            tree_reads,
            fee_payer_key,
            quote,
            rail,
        }
    }

    async fn fault(&self, fault: StoreFault) {
        self.store
            .connection()
            .execute_unprepared(&fault.trigger())
            .await
            .expect("store fault");
    }

    async fn heal(&self) {
        self.store
            .connection()
            .execute_unprepared(&format!("DROP TRIGGER {FAULT_TRIGGER}"))
            .await
            .expect("store healed");
    }

    /// The transfer of `seed` spends the whole SENDER_CAP.
    fn spending_cap(&self, seed: u8) -> PrepareRelayRequest {
        let mut inputs = proof_inputs(RING, (self.rail)());
        inputs.outputs[0].ring_program_id = None;
        inputs.outputs[0].amount = SENDER_CAP;
        inputs.blinding_seed = [seed; 32];
        signed_request(self.quote.clone(), &inputs)
    }

    /// `outflow` fits SENDER_CAP once and passes it twice.
    async fn assert_second_refused(&self, outflow: impl Fn(&mut RelayProofInputs)) {
        let prepare = |seed| {
            let mut inputs = proof_inputs(RING, (self.rail)());
            outflow(&mut inputs);
            inputs.blinding_seed = [seed; 32];
            self.module.call::<_, RelayStep>(
                PREPARE_RELAY,
                as_object(signed_request(self.quote.clone(), &inputs)),
            )
        };

        let within = prepare(1).await.expect("within the cap");
        let beyond = prepare(2).await;

        assert!(matches!(within, RelayStep::Submitted { .. }));
        let [sent] = self.chain.sent().try_into().expect("one sent transaction");
        assert_eq!(sent.message.static_account_keys()[1], self.co_signer);
        assert!(signers_verify(&sent));
        assert_eq!(refusal(beyond), RelayError::CoSignRefused.code());
    }

    async fn status(&self, relay_id: RelayId) -> RelayStatus {
        self.module
            .call(
                GET_RELAY_STATUS,
                as_object(GetRelayStatusRequest { relay_id }),
            )
            .await
            .expect("status")
    }

    /// A full cap fits only while no reservation holds the window.
    async fn second_cap_fits(&self) {
        let step = self
            .module
            .call::<_, RelayStep>(PREPARE_RELAY, as_object(self.spending_cap(2)))
            .await
            .expect("the freed window holds a full cap");
        assert!(matches!(step, RelayStep::Submitted { .. }), "{step:?}");
    }

    /// Prepares and signs, the caller submits.
    async fn deposit(&self, depositor: &Keypair, amount: u64) -> SubmitRelayRequest {
        let step: RelayStep = self
            .module
            .call(
                PREPARE_RELAY,
                as_object(deposit_request(
                    target(RING),
                    self.quote.clone(),
                    depositor,
                    amount,
                )),
            )
            .await
            .expect("prepared deposit");
        let RelayStep::SignMessage { relay_id, message } = step else {
            panic!("the depositor signs its funding, got {step:?}");
        };
        SubmitRelayRequest {
            relay_id,
            signer: depositor.pubkey().into(),
            signature: depositor.sign_message(&message.0).into(),
        }
    }
}

const FAULT_TRIGGER: &str = "relay_store_fault";

enum StoreFault {
    /// A NOT NULL refusal proves the update never committed.
    UpdateRefused,
    /// The attempt's transaction rolls the insert back.
    InsertFailed,
    /// `RAISE(FAIL)` keeps the updated row and still returns an error.
    UpdateReplyLost,
    ReservationReleaseRefused,
}

impl StoreFault {
    fn trigger(self) -> String {
        let (event, raise) = match self {
            Self::UpdateRefused => (
                "BEFORE UPDATE ON relay_relays",
                "INSERT INTO relay_relays(status) VALUES(NULL)",
            ),
            Self::InsertFailed => (
                "AFTER INSERT ON relay_relays",
                "SELECT RAISE(FAIL, 'the insert failed')",
            ),
            Self::UpdateReplyLost => (
                "AFTER UPDATE ON relay_relays",
                "SELECT RAISE(FAIL, 'the update reply was lost')",
            ),
            Self::ReservationReleaseRefused => (
                "BEFORE UPDATE OF state ON cosign_usage WHEN NEW.state='released'",
                "SELECT RAISE(ABORT, 'reservation release refused')",
            ),
        };
        format!("CREATE TRIGGER {FAULT_TRIGGER} {event} BEGIN {raise}; END")
    }
}

fn sender_capped() -> AssetLimits {
    AssetLimits {
        sender_cap: SENDER_CAP,
        sender_window_slots: 100,
        ..AssetLimits::EMPTY
    }
}

fn deposit_capped() -> AssetLimits {
    AssetLimits {
        deposit_cap: DEPOSIT_CAP,
        deposit_window_slots: 100,
        ..AssetLimits::EMPTY
    }
}

#[tokio::test]
async fn a_relayed_transfer_over_the_sender_window_cap_is_refused() {
    let recipient = ShieldedKeypair::from_keypair(SigningKey::from_ed25519_bytes(&[47; 32]))
        .expect("recipient")
        .shielded_address()
        .expect("recipient address");
    assert_ne!(recipient, owner().shielded_address().expect("sender"));
    CappedRelay::new(anonymous_rail)
        .await
        .assert_second_refused(|inputs| inputs.outputs[0].owner_address = Some(recipient))
        .await;
}

#[tokio::test]
async fn a_relayed_exit_to_the_sender_over_the_sender_window_cap_is_refused() {
    CappedRelay::new(|| RelayRail::Confidential)
        .await
        // An exit leaves the ring even to the sender, the sender cap counts it.
        .assert_second_refused(|inputs| inputs.outputs[0].ring_program_id = None)
        .await;
}

fn second_approver() -> Keypair {
    Keypair::new_from_array([0x62; 32])
}

#[tokio::test]
async fn two_approvers_carry_their_pairs_and_the_relay_sends_once_both_signed() {
    let relay = CappedRelay::new(|| RelayRail::Confidential).await;
    let second = second_approver();
    let mut inputs = proof_inputs(RING, RelayRail::Confidential);
    inputs.outputs[0].ring_program_id = None;
    let mut request = signed_request(relay.quote.clone(), &inputs);
    request.co_signers = vec![second.pubkey().into(), relay.co_signer.into()];
    let step: RelayStep = relay
        .module
        .call(PREPARE_RELAY, as_object(request))
        .await
        .expect("prepared");
    let RelayStep::SignMessage { relay_id, message } = step else {
        panic!("the second approver signs, got {step:?}");
    };
    assert!(relay.chain.sent().is_empty());

    let _: RelayStatus = relay
        .module
        .call(
            SUBMIT_RELAY,
            as_object(SubmitRelayRequest {
                relay_id,
                signer: second.pubkey().into(),
                signature: second.sign_message(&message.0).into(),
            }),
        )
        .await
        .expect("both signed");

    let [sent] = relay.chain.sent().try_into().expect("one sent transaction");
    assert!(signers_verify(&sent));
    let keys = sent.message.static_account_keys();
    let ring = CustomRing::new(RING);
    for signer in [second.pubkey(), relay.co_signer] {
        assert!(keys.contains(&signer));
        assert!(keys.contains(&ring.co_signer_pda(&signer)));
    }
    assert_eq!(
        usize::from(sent.message.header().num_required_signatures),
        3
    );
}

#[tokio::test]
async fn a_proof_naming_another_co_signer_is_refused_unsent() {
    let relay = CappedRelay::naming(
        anonymous_rail,
        Some(Address::new_from_array([0x99; 32])),
        sender_capped(),
    )
    .await;

    let refused = relay
        .module
        .call::<_, RelayStep>(
            PREPARE_RELAY,
            as_object(signed_request(
                relay.quote.clone(),
                &proof_inputs(RING, anonymous_rail()),
            )),
        )
        .await;

    assert_eq!(refusal(refused), RelayError::CoSignRefused.code());
    assert!(relay.chain.sent().is_empty());
}

#[tokio::test]
async fn a_transfer_that_landed_before_a_lost_send_reply_keeps_its_reservation() {
    let relay = CappedRelay::new(|| RelayRail::Confidential).await;
    let landed = relay.spending_cap(1);
    let relay_id = landed.relay_id().expect("relay id");
    relay.chain.reply_lost.store(true, Ordering::Relaxed);
    let interrupted = relay
        .module
        .call::<_, RelayStep>(PREPARE_RELAY, as_object(&landed))
        .await;
    assert!(interrupted.is_err());

    relay
        .chain
        .height
        .store(LAST_VALID_BLOCK_HEIGHT + 1, Ordering::Relaxed);
    let status: RelayStatus = relay
        .module
        .call(
            GET_RELAY_STATUS,
            as_object(GetRelayStatusRequest { relay_id }),
        )
        .await
        .expect("status");

    let [sent] = relay.chain.sent().try_into().expect("one sent transaction");
    assert_eq!(
        status,
        RelayStatus::Confirmed {
            signature: sent.signatures[0].into(),
            slot: SLOT + 1,
        }
    );
    // A freed reservation would let a second full cap through.
    let beyond = relay
        .module
        .call::<_, RelayStep>(PREPARE_RELAY, as_object(relay.spending_cap(2)))
        .await;
    assert_eq!(refusal(beyond), RelayError::CoSignRefused.code());
}

#[tokio::test]
async fn a_failed_insert_stores_nothing_and_frees_its_reservation() {
    let relay = CappedRelay::new(|| RelayRail::Confidential).await;
    let failed = relay.spending_cap(1);
    let relay_id = failed.relay_id().expect("relay id");
    relay.fault(StoreFault::InsertFailed).await;
    let interrupted = relay
        .module
        .call::<_, RelayStep>(PREPARE_RELAY, as_object(&failed))
        .await;
    assert!(interrupted.is_err());
    relay.heal().await;

    assert!(relay.chain.sent().is_empty());
    let unknown = relay
        .module
        .call::<_, RelayStatus>(
            GET_RELAY_STATUS,
            as_object(GetRelayStatusRequest { relay_id }),
        )
        .await;
    assert_eq!(refusal(unknown), RelayError::UnknownRelay.code());
    relay.second_cap_fits().await;
}

#[tokio::test]
async fn a_stored_relay_whose_update_reply_was_lost_keeps_its_reservation() {
    let relay = CappedRelay::naming(anonymous_rail, None, deposit_capped()).await;
    let (first, second) = (
        Keypair::new_from_array([51; 32]),
        Keypair::new_from_array([52; 32]),
    );
    let first_signed = relay.deposit(&first, 700).await;
    let second_signed = relay.deposit(&second, 700).await;
    let relay_id = first_signed.relay_id.clone();
    relay.fault(StoreFault::UpdateReplyLost).await;
    let interrupted = relay
        .module
        .call::<_, RelayStatus>(SUBMIT_RELAY, as_object(first_signed))
        .await;
    assert!(interrupted.is_err());
    relay.heal().await;

    // A whole pass, a tracker cut inside a store write would close the in-memory store.
    relay
        .hub
        .relay()
        .expect("relay")
        .track()
        .await
        .expect("a tracking pass");
    assert!(
        !relay.chain.sent().is_empty(),
        "the tracker resends the stored relay"
    );

    let status = relay.status(relay_id).await;
    assert!(
        matches!(status, RelayStatus::Confirmed { .. }),
        "{status:?}"
    );
    // A freed reservation would let the second deposit past the cap.
    let beyond = relay
        .module
        .call::<_, RelayStatus>(SUBMIT_RELAY, as_object(second_signed))
        .await;
    assert_eq!(refusal(beyond), RelayError::CoSignRefused.code());
}

#[tokio::test]
async fn a_refused_send_keeps_its_reservation_through_a_resend() {
    let relay = CappedRelay::new(|| RelayRail::Confidential).await;
    let refused = relay.spending_cap(1);
    let relay_id = refused.relay_id().expect("relay id");
    relay.chain.refuse_next.store(true, Ordering::Relaxed);
    relay
        .module
        .call::<_, RelayStep>(PREPARE_RELAY, as_object(&refused))
        .await
        .expect("pending relay");
    let pending = relay.status(relay_id.clone()).await;
    assert!(matches!(pending, RelayStatus::Sent { .. }), "{pending:?}");
    let beyond = relay
        .module
        .call::<_, RelayStep>(PREPARE_RELAY, as_object(relay.spending_cap(2)))
        .await;
    assert_eq!(refusal(beyond), RelayError::CoSignRefused.code());

    // The record still reads `Sent`, the tracker resends it and the resend lands.
    relay
        .hub
        .relay()
        .expect("relay")
        .track()
        .await
        .expect("a tracking pass");
    assert!(
        !relay.chain.sent().is_empty(),
        "the tracker resends the stored relay"
    );
    let status: RelayStatus = relay
        .module
        .call(
            GET_RELAY_STATUS,
            as_object(GetRelayStatusRequest { relay_id }),
        )
        .await
        .expect("status");
    assert!(
        matches!(status, RelayStatus::Confirmed { .. }),
        "{status:?}"
    );
    // The landed debit still counts, a freed reservation would let a second full cap through.
    let beyond = relay
        .module
        .call::<_, RelayStep>(PREPARE_RELAY, as_object(relay.spending_cap(2)))
        .await;
    assert_eq!(refusal(beyond), RelayError::CoSignRefused.code());
}

#[tokio::test]
async fn a_refused_send_frees_its_reservation_only_after_finalized_expiry() {
    let relay = CappedRelay::new(|| RelayRail::Confidential).await;
    relay.chain.refuse_next.store(true, Ordering::Relaxed);
    let refused = relay.spending_cap(1);
    let relay_id = refused.relay_id().expect("relay id");
    relay
        .module
        .call::<_, RelayStep>(PREPARE_RELAY, as_object(&refused))
        .await
        .expect("pending relay");
    let pending = relay.status(relay_id.clone()).await;
    assert!(matches!(pending, RelayStatus::Sent { .. }), "{pending:?}");
    let beyond = relay
        .module
        .call::<_, RelayStep>(PREPARE_RELAY, as_object(relay.spending_cap(2)))
        .await;
    assert_eq!(refusal(beyond), RelayError::CoSignRefused.code());
    relay
        .chain
        .height
        .store(LAST_VALID_BLOCK_HEIGHT + 1, Ordering::Relaxed);
    let status = relay.status(relay_id).await;
    assert!(matches!(status, RelayStatus::Failed { .. }), "{status:?}");
    relay.chain.height.store(400, Ordering::Relaxed);
    relay.second_cap_fits().await;
}

#[tokio::test]
async fn an_on_chain_failure_reads_failed_and_frees_its_reservation() {
    let relay = CappedRelay::new(|| RelayRail::Confidential).await;
    *relay.chain.outcome.lock().expect("outcome") = Some(Some(ChainOutcome::Failed {
        reason: "custom program error".to_owned(),
    }));
    let failed = relay.spending_cap(1);
    let relay_id = failed.relay_id().expect("relay id");
    relay
        .module
        .call::<_, RelayStep>(PREPARE_RELAY, as_object(&failed))
        .await
        .expect("sent");
    let status = relay.status(relay_id).await;
    assert_eq!(
        status,
        RelayStatus::Failed {
            reason: "custom program error".to_owned(),
        }
    );
    *relay.chain.outcome.lock().expect("outcome") = None;
    relay.second_cap_fits().await;
}

#[tokio::test]
async fn blockhash_expiry_reads_failed_and_frees_its_reservation() {
    let relay = CappedRelay::new(|| RelayRail::Confidential).await;
    *relay.chain.outcome.lock().expect("outcome") = Some(None);
    let unlanded = relay.spending_cap(1);
    let relay_id = unlanded.relay_id().expect("relay id");
    relay
        .module
        .call::<_, RelayStep>(PREPARE_RELAY, as_object(&unlanded))
        .await
        .expect("sent");
    // A pending transaction under a live blockhash keeps its reservation.
    let pending = relay.status(relay_id.clone()).await;
    assert!(matches!(pending, RelayStatus::Sent { .. }), "{pending:?}");
    relay
        .chain
        .height
        .store(LAST_VALID_BLOCK_HEIGHT + 1, Ordering::Relaxed);
    let expired = relay.status(relay_id).await;
    assert!(matches!(expired, RelayStatus::Failed { .. }), "{expired:?}");

    relay.chain.height.store(400, Ordering::Relaxed);
    *relay.chain.outcome.lock().expect("outcome") = None;
    relay.second_cap_fits().await;
}

#[tokio::test]
async fn a_submit_whose_store_update_failed_frees_its_reservation() {
    let relay = CappedRelay::naming(anonymous_rail, None, deposit_capped()).await;
    let (first, second) = (
        Keypair::new_from_array([51; 32]),
        Keypair::new_from_array([52; 32]),
    );
    let first_signed = relay.deposit(&first, 700).await;
    let second_signed = relay.deposit(&second, 700).await;
    relay.fault(StoreFault::UpdateRefused).await;
    let refused = relay
        .module
        .call::<_, RelayStatus>(SUBMIT_RELAY, as_object(first_signed))
        .await;
    assert!(refused.is_err());
    relay.heal().await;

    let landed: RelayStatus = relay
        .module
        .call(SUBMIT_RELAY, as_object(second_signed))
        .await
        .expect("the unstored relay holds no allowance");

    assert!(
        matches!(landed, RelayStatus::Confirmed { .. }),
        "{landed:?}"
    );
}

#[tokio::test]
async fn an_unsigned_relay_holds_no_allowance_and_the_signed_one_past_the_cap_is_refused() {
    let relay = CappedRelay::naming(anonymous_rail, None, deposit_capped()).await;
    let (first, second) = (
        Keypair::new_from_array([51; 32]),
        Keypair::new_from_array([52; 32]),
    );

    let first_signed = relay.deposit(&first, 700).await;
    let second_signed = relay.deposit(&second, 700).await;

    assert!(relay.chain.sent().is_empty());
    let landed: RelayStatus = relay
        .module
        .call(SUBMIT_RELAY, as_object(first_signed))
        .await
        .expect("the first signed deposit fits the cap");
    assert!(
        matches!(landed, RelayStatus::Confirmed { .. }),
        "{landed:?}"
    );
    let beyond = relay
        .module
        .call::<_, RelayStatus>(SUBMIT_RELAY, as_object(second_signed))
        .await;
    assert_eq!(refusal(beyond), RelayError::CoSignRefused.code());
    let [sent] = relay.chain.sent().try_into().expect("one sent transaction");
    assert_eq!(sent.message.static_account_keys()[1], first.pubkey());
    assert!(signers_verify(&sent));
}

impl CappedRelay {
    async fn submit(
        &self,
        signed: &SubmitRelayRequest,
    ) -> Result<RelayStatus, jsonrpsee::MethodsError> {
        self.module.call(SUBMIT_RELAY, as_object(signed)).await
    }
}

fn depositor(seed: u8) -> Keypair {
    Keypair::new_from_array([seed; 32])
}

const INTERNAL_ERROR: i32 = -32603;

#[tokio::test]
async fn a_failed_co_signature_holds_its_reservation_until_the_relay_expires() {
    let relay = CappedRelay::naming(anonymous_rail, None, deposit_capped()).await;
    let unsigned = relay.deposit(&depositor(51), 700).await;
    let beyond = relay.deposit(&depositor(52), 700).await;
    relay.co_signer_key.fail(true);
    assert_eq!(refusal(relay.submit(&unsigned).await), INTERNAL_ERROR);
    relay.co_signer_key.fail(false);
    assert_eq!(
        refusal(relay.submit(&beyond).await),
        RelayError::CoSignRefused.code()
    );
    assert_eq!(relay.co_signer_key.calls(), 1);

    relay
        .chain
        .height
        .store(LAST_VALID_BLOCK_HEIGHT + 1, Ordering::Relaxed);
    let expired = relay.status(unsigned.relay_id.clone()).await;
    assert!(matches!(expired, RelayStatus::Failed { .. }), "{expired:?}");

    relay.chain.height.store(400, Ordering::Relaxed);
    let freed = relay.deposit(&depositor(53), 700).await;
    let landed = relay
        .submit(&freed)
        .await
        .expect("the expired relay freed the cap");
    assert!(
        matches!(landed, RelayStatus::Confirmed { .. }),
        "{landed:?}"
    );
}

#[tokio::test]
async fn a_retry_after_a_failed_co_signature_closes_under_its_first_reservation() {
    let relay = CappedRelay::naming(anonymous_rail, None, deposit_capped()).await;
    let retried = relay.deposit(&depositor(51), 700).await;
    relay.co_signer_key.fail(true);
    assert_eq!(refusal(relay.submit(&retried).await), INTERNAL_ERROR);
    assert!(relay.chain.sent().is_empty());
    relay.co_signer_key.fail(false);

    let landed = relay
        .submit(&retried)
        .await
        .expect("a second reservation would pass the cap");
    assert!(
        matches!(landed, RelayStatus::Confirmed { .. }),
        "{landed:?}"
    );
    assert_eq!(relay.co_signer_key.calls(), 2);
    let [sent] = relay.chain.sent().try_into().expect("one sent transaction");
    assert!(signers_verify(&sent));

    let rest = relay.deposit(&depositor(52), DEPOSIT_CAP - 700).await;
    let landed = relay
        .submit(&rest)
        .await
        .expect("one reservation leaves the rest of the cap");
    assert!(
        matches!(landed, RelayStatus::Confirmed { .. }),
        "{landed:?}"
    );
}

#[tokio::test]
async fn a_failed_fee_payer_signature_reaches_no_co_signer_and_reserves_nothing() {
    let relay = CappedRelay::naming(anonymous_rail, None, deposit_capped()).await;
    let unpaid = relay.deposit(&depositor(51), 700).await;
    let paid = relay.deposit(&depositor(52), 700).await;
    relay.fee_payer_key.fail(true);
    assert_eq!(refusal(relay.submit(&unpaid).await), INTERNAL_ERROR);
    assert_eq!(relay.co_signer_key.calls(), 0);
    relay.fee_payer_key.fail(false);

    let landed = relay
        .submit(&paid)
        .await
        .expect("the unpaid relay holds no allowance");
    assert!(
        matches!(landed, RelayStatus::Confirmed { .. }),
        "{landed:?}"
    );
}

#[tokio::test]
async fn a_derived_relay_refuses_a_ring_whose_auditor_key_it_does_not_hold() {
    let fixture = Fixture::new();
    let prover = Arc::new(RecordingProver::default());
    let chain = Arc::new(RecordingChain::default());
    let store = Store::in_memory().await.expect("store");
    let hub = Hub::builder(fixture.source(), identity(GENESIS))
        .with_origins(origins())
        .with_store(ServiceStore::Durable(store.clone()))
        .with_relay(RelayParts {
            store,
            prover: prover.clone(),
            fee_payer: Arc::new(Keypair::new_from_array([31; 32])),
            chain: chain.clone(),
        })
        .derived(RootSecret::from_bytes([7; 32]).expect("root"))
        .await
        .expect("hub");
    let module = rpc_module(Arc::new(hub)).expect("module");
    let quote_request = as_object(GetRelayQuoteRequest {
        ring: RING.into(),
        operation: anonymous_rail().operation(),
    });
    let quote = RelayQuote {
        fee_payer: Keypair::new_from_array([31; 32]).pubkey().into(),
        valid_until_slot: super::relay_fixture::SLOT,
    };

    let quoted = module
        .call::<_, RelayQuote>(GET_RELAY_QUOTE, quote_request)
        .await;
    let prepared = module
        .call::<_, RelayStep>(
            PREPARE_RELAY,
            as_object(signed_request(quote, &proof_inputs(RING, anonymous_rail()))),
        )
        .await;

    assert_eq!(refusal(quoted), RelayError::RingNotServed.code());
    assert_eq!(refusal(prepared), RelayError::RingNotServed.code());
    assert!(prover.requests.lock().expect("requests").is_empty());
    assert!(chain.sent().is_empty());
}

#[tokio::test]
async fn a_failed_reservation_release_is_retried_by_status() {
    let relay = CappedRelay::new(|| RelayRail::Confidential).await;
    let failed = relay.spending_cap(1);
    let relay_id = failed.relay_id().expect("relay id");
    relay
        .module
        .call::<_, RelayStep>(PREPARE_RELAY, as_object(&failed))
        .await
        .expect("sent relay");
    *relay.chain.outcome.lock().expect("outcome") = Some(Some(ChainOutcome::Failed {
        reason: "custom program error".to_owned(),
    }));
    relay.fault(StoreFault::ReservationReleaseRefused).await;
    let interrupted = relay
        .module
        .call::<_, RelayStatus>(
            GET_RELAY_STATUS,
            as_object(GetRelayStatusRequest {
                relay_id: relay_id.clone(),
            }),
        )
        .await;
    assert!(interrupted.is_err());

    let connection = relay.store.connection();
    let stored = connection
        .query_one(Statement::from_string(
            connection.get_database_backend(),
            "SELECT status FROM relay_relays",
        ))
        .await
        .expect("relay query")
        .expect("stored relay");
    assert_eq!(
        stored.try_get::<String>("", "status").expect("status"),
        "failed"
    );
    assert_eq!(relay.chain.sent().len(), 1);
    let beyond = relay
        .module
        .call::<_, RelayStep>(PREPARE_RELAY, as_object(relay.spending_cap(2)))
        .await;
    assert_eq!(refusal(beyond), RelayError::CoSignRefused.code());

    relay.heal().await;
    let status = relay.status(relay_id.clone()).await;
    assert!(matches!(status, RelayStatus::Failed { .. }), "{status:?}");
    assert_eq!(relay.status(relay_id).await, status);
    *relay.chain.outcome.lock().expect("outcome") = None;
    relay.second_cap_fits().await;
}

fn recipient() -> spr_keypair::ShieldedAddress {
    ShieldedKeypair::from_keypair(SigningKey::from_ed25519_bytes(&[47; 32]))
        .expect("recipient")
        .shielded_address()
        .expect("recipient address")
}

fn wallet(address: &spr_keypair::ShieldedAddress) -> Address {
    Address::new_from_array(address.signing_pubkey.as_ed25519().expect("ed25519"))
}

impl CappedRelay {
    async fn edit_list(
        &self,
        signer: &Keypair,
        action: EditCoSignList,
    ) -> Result<CoSignListEntry, jsonrpsee::MethodsError> {
        let target = ReadTarget {
            cluster: GENESIS,
            service: self.hub.service_pubkey(),
            ring: RING,
        };
        let request = EditCoSignListRequest::edit(target, signer.pubkey(), action)
            .sign(signer)
            .expect("signed edit");
        self.module
            .call(EDIT_CO_SIGN_LIST, as_object(request))
            .await
    }

    /// A transfer of `seed` to `recipient()` inside the cap.
    async fn pays(&self, seed: u8) -> Result<RelayStep, jsonrpsee::MethodsError> {
        let mut inputs = proof_inputs(RING, (self.rail)());
        inputs.outputs[0].owner_address = Some(recipient());
        inputs.outputs[0].amount = 1;
        inputs.blinding_seed = [seed; 32];
        self.module
            .call(
                PREPARE_RELAY,
                as_object(signed_request(self.quote.clone(), &inputs)),
            )
            .await
    }
}

fn listing(list: CoSignList, kind: CoSignSubjectKind, address: Address) -> EditCoSignList {
    EditCoSignList {
        edit: CoSignListEdit::Set,
        list,
        kind,
        address,
    }
}

#[tokio::test]
async fn a_frozen_sender_is_refused_on_both_rails_until_the_freeze_is_removed() {
    let sender = wallet(&owner().shielded_address().expect("sender"));
    for rail in [anonymous_rail, || RelayRail::Confidential] {
        let relay = CappedRelay::new(rail).await;
        let freeze = listing(CoSignList::Freeze, CoSignSubjectKind::Owner, sender);
        relay
            .edit_list(&authority(), freeze)
            .await
            .expect("the policy authority freezes");

        assert_eq!(refusal(relay.pays(1).await), CoSignError::Frozen.code());
        assert!(relay.chain.sent().is_empty());

        let lifted = EditCoSignList {
            edit: CoSignListEdit::Remove,
            ..freeze
        };
        relay.edit_list(&authority(), lifted).await.expect("lifted");
        let step = relay.pays(2).await.expect("the sender pays again");
        assert!(matches!(step, RelayStep::Submitted { .. }), "{step:?}");
    }
}

#[tokio::test]
async fn a_frozen_recipient_receives_and_a_blocked_one_does_not() {
    let relay = CappedRelay::new(|| RelayRail::Confidential).await;
    let paid = wallet(&recipient());
    let list = |list| listing(list, CoSignSubjectKind::Owner, paid);
    relay
        .edit_list(&authority(), list(CoSignList::Freeze))
        .await
        .expect("frozen");
    let step = relay.pays(1).await.expect("a frozen owner receives");
    assert!(matches!(step, RelayStep::Submitted { .. }), "{step:?}");

    relay
        .edit_list(&authority(), list(CoSignList::Block))
        .await
        .expect("blocked");
    assert_eq!(refusal(relay.pays(2).await), CoSignError::Blocked.code());
}

#[tokio::test]
async fn an_allow_list_and_a_blocked_asset_bind_the_transfer() {
    let relay = CappedRelay::new(|| RelayRail::Confidential).await;
    let sender = wallet(&owner().shielded_address().expect("sender"));
    let allow = |address| listing(CoSignList::Allow, CoSignSubjectKind::Owner, address);
    relay
        .edit_list(&authority(), allow(sender))
        .await
        .expect("allowed sender");
    assert_eq!(refusal(relay.pays(1).await), CoSignError::NotAllowed.code());
    relay
        .edit_list(&authority(), allow(wallet(&recipient())))
        .await
        .expect("allowed recipient");
    let step = relay.pays(2).await.expect("both owners are allowed");
    assert!(matches!(step, RelayStep::Submitted { .. }), "{step:?}");

    let asset = listing(CoSignList::Block, CoSignSubjectKind::Asset, SOL_MINT);
    relay
        .edit_list(&authority(), asset)
        .await
        .expect("blocked asset");
    assert_eq!(refusal(relay.pays(3).await), CoSignError::Blocked.code());
}

#[tokio::test]
async fn a_relayed_deposit_enforces_owner_block_and_allow_lists() {
    let deposit_recipient = wallet(&owner().shielded_address().expect("recipient"));

    let blocked_relay = CappedRelay::naming(anonymous_rail, None, deposit_capped()).await;
    blocked_relay
        .edit_list(
            &authority(),
            listing(
                CoSignList::Block,
                CoSignSubjectKind::Owner,
                deposit_recipient,
            ),
        )
        .await
        .expect("blocked owner");
    let blocked_deposit = blocked_relay.deposit(&depositor(61), 100).await;
    assert_eq!(
        refusal(blocked_relay.submit(&blocked_deposit).await),
        CoSignError::Blocked.code()
    );
    assert!(blocked_relay.chain.sent().is_empty());

    let allow_relay = CappedRelay::naming(anonymous_rail, None, deposit_capped()).await;
    allow_relay
        .edit_list(
            &authority(),
            listing(
                CoSignList::Allow,
                CoSignSubjectKind::Owner,
                wallet(&recipient()),
            ),
        )
        .await
        .expect("allow other owner");
    let unlisted_deposit = allow_relay.deposit(&depositor(62), 100).await;
    assert_eq!(
        refusal(allow_relay.submit(&unlisted_deposit).await),
        CoSignError::NotAllowed.code()
    );
    assert!(allow_relay.chain.sent().is_empty());

    allow_relay
        .edit_list(
            &authority(),
            listing(
                CoSignList::Allow,
                CoSignSubjectKind::Owner,
                deposit_recipient,
            ),
        )
        .await
        .expect("allow deposit recipient");
    let allowed_deposit = allow_relay.deposit(&depositor(63), 100).await;
    let landed = allow_relay
        .submit(&allowed_deposit)
        .await
        .expect("allowed recipient");
    assert!(
        matches!(landed, RelayStatus::Confirmed { .. }),
        "{landed:?}"
    );
}

#[tokio::test]
async fn only_the_policy_authority_edits_and_reads_the_lists() {
    let relay = CappedRelay::new(|| RelayRail::Confidential).await;
    let block = listing(CoSignList::Block, CoSignSubjectKind::Asset, SOL_MINT);
    assert!(relay.edit_list(&Keypair::new(), block).await.is_err());

    let entry = relay.edit_list(&authority(), block).await.expect("blocked");
    let target = ReadTarget {
        cluster: GENESIS,
        service: relay.hub.service_pubkey(),
        ring: RING,
    };
    let read = |signer: &Keypair| {
        let request =
            GetCoSignListsRequest::read(target, signer.pubkey(), ReadCoSignLists::default())
                .sign(signer)
                .expect("signed read");
        relay
            .module
            .call::<_, GetCoSignListsResponse>(GET_CO_SIGN_LISTS, as_object(request))
    };
    assert!(read(&Keypair::new()).await.is_err());
    let lists = read(&authority()).await.expect("lists");
    assert_eq!(lists.entries, [entry]);
    assert_eq!(lists.next_cursor, None);
}

#[tokio::test]
async fn a_direct_request_is_simulated_then_signed_under_the_same_rules() {
    let relay = CappedRelay::new(|| RelayRail::Confidential).await;
    let step = relay.pays(1).await.expect("relayed");
    assert!(matches!(step, RelayStep::Submitted { .. }), "{step:?}");
    let [sent] = relay.chain.sent().try_into().expect("one sent transaction");
    let direct = || {
        relay.module.call::<_, CoSignTransactionResponse>(
            CO_SIGN_TRANSACTION,
            as_object(CoSignTransactionRequest {
                ring: RING.into(),
                transaction: wincode::serialize(&sent).expect("encoded").into(),
                approved_transfer: None,
            }),
        )
    };

    // The same message holds its reservation, the answer is the signature the relay sent.
    let reads = relay.tree_reads.load(Ordering::Relaxed);
    let signed = direct().await.expect("co-signed");
    assert_eq!(relay.tree_reads.load(Ordering::Relaxed), reads + 1);
    assert_eq!(signed.signer.0, relay.co_signer);
    assert_eq!(signed.signature.0, sent.signatures[1]);

    *relay.chain.simulation_refusal.lock().expect("refusal") = Some("proof".to_owned());
    assert_eq!(
        refusal(direct().await),
        jsonrpsee::types::ErrorObjectOwned::from(ServiceError::SendRefused {
            reason: String::new()
        })
        .code()
    );
    assert_eq!(relay.tree_reads.load(Ordering::Relaxed), reads + 1);
    *relay.chain.simulation_refusal.lock().expect("refusal") = None;

    let sender = wallet(&owner().shielded_address().expect("sender"));
    let freeze = listing(CoSignList::Freeze, CoSignSubjectKind::Owner, sender);
    relay.edit_list(&authority(), freeze).await.expect("frozen");
    let signatures = relay.co_signer_key.calls();
    assert_eq!(refusal(direct().await), CoSignError::Frozen.code());
    assert_eq!(relay.tree_reads.load(Ordering::Relaxed), reads + 2);
    assert_eq!(relay.co_signer_key.calls(), signatures);
}

/// A sent ring transfer as a program calls it, the co-signer approving from the top level.
struct ProgramCall {
    message: solana_message::VersionedMessage,
    transfer: ApprovedTransfer,
}

impl ProgramCall {
    const CALLER: Address = Address::new_from_array([0x71; 32]);

    fn of(sent: &solana_message::VersionedMessage, co_signer: Address) -> Self {
        let keys = sent.static_account_keys();
        let ring = sent
            .instructions()
            .iter()
            .find(|instruction| keys[usize::from(instruction.program_id_index)] == RING)
            .expect("ring transfer");
        let accounts: Vec<Address> = ring
            .accounts
            .iter()
            .map(|index| match keys[usize::from(*index)] {
                signer if signer == co_signer => solana_sdk_ids::sysvar::instructions::ID,
                account => account,
            })
            .collect();
        let digest = TransferApproval::digest(&RING, &ring.data, &accounts).expect("digest");
        let ring_accounts = CustomRing::new(RING);
        let approval = Instruction {
            program_id: RING,
            accounts: vec![
                AccountMeta::new_readonly(ring_accounts.policy_pda(), false),
                AccountMeta::new_readonly(ring_accounts.co_signer_pda(&co_signer), false),
                AccountMeta::new_readonly(co_signer, true),
            ],
            data: TransferApproval {
                position: 0,
                digest,
            }
            .encode()
            .to_vec(),
        };
        let caller = Instruction {
            program_id: Self::CALLER,
            accounts: accounts
                .iter()
                .chain([&RING])
                .map(|account| AccountMeta::new_readonly(*account, false))
                .collect(),
            data: Vec::new(),
        };
        Self {
            message: compile_message(
                &keys[0],
                &[caller, approval],
                solana_hash::Hash::default(),
                ComputeBudgetConfig::new(1),
            )
            .expect("message"),
            transfer: ApprovedTransfer {
                data: ring.data.clone().into(),
                accounts: accounts.into_iter().map(Into::into).collect(),
            },
        }
    }

    /// The caller makes the approved call in every later simulation.
    fn runs_on(&self, relay: &CappedRelay) {
        *relay.chain.simulated_calls.lock().expect("calls") =
            vec![ring_service_core::landing::InnerCall {
                position: 0,
                program: RING,
                accounts: self.transfer.accounts.iter().map(|key| key.0).collect(),
                data: self.transfer.data.0.clone(),
            }];
    }

    async fn co_sign(
        &self,
        relay: &CappedRelay,
        transfer: Option<ApprovedTransfer>,
    ) -> Result<CoSignTransactionResponse, jsonrpsee::MethodsError> {
        let fee_payer: &dyn Signer = &relay.fee_payer_key.keypair;
        let signed = VersionedTransaction::try_new(
            self.message.clone(),
            &[fee_payer, &NullSigner::new(&relay.co_signer)],
        )
        .expect("signed by the fee payer");
        relay
            .module
            .call(
                CO_SIGN_TRANSACTION,
                as_object(CoSignTransactionRequest {
                    ring: RING.into(),
                    transaction: wincode::serialize(&signed).expect("encoded").into(),
                    approved_transfer: transfer,
                }),
            )
            .await
    }
}

impl CappedRelay {
    /// `(outflow, state)` of each reservation in the order it was made.
    async fn reservations(&self) -> Vec<(i64, String)> {
        let connection = self.store.connection();
        connection
            .query_all(Statement::from_string(
                connection.get_database_backend(),
                "SELECT outflow_lo, state FROM cosign_usage ORDER BY rowid",
            ))
            .await
            .expect("rows")
            .iter()
            .map(|row| {
                (
                    row.try_get("", "outflow_lo").expect("outflow"),
                    row.try_get("", "state").expect("state"),
                )
            })
            .collect()
    }

    /// The transaction of a relayed transfer that spends the whole SENDER_CAP.
    async fn sends_cap(&self) -> solana_message::VersionedMessage {
        let step: RelayStep = self
            .module
            .call(PREPARE_RELAY, as_object(self.spending_cap(1)))
            .await
            .expect("relayed");
        assert!(matches!(step, RelayStep::Submitted { .. }), "{step:?}");
        let [sent] = self.chain.sent().try_into().expect("one sent transaction");
        sent.message
    }
}

#[tokio::test]
async fn a_program_call_is_co_signed_under_its_approval_and_the_same_limits() {
    let relay = CappedRelay::new(|| RelayRail::Confidential).await;
    let step = relay.pays(1).await.expect("relayed");
    assert!(matches!(step, RelayStep::Submitted { .. }), "{step:?}");
    let [sent] = relay.chain.sent().try_into().expect("one sent transaction");
    let call = ProgramCall::of(&sent.message, relay.co_signer);

    assert_eq!(
        refusal(call.co_sign(&relay, None).await),
        CoSignError::MessageScope.code()
    );
    let mut other = call.transfer.clone();
    other.data.0.push(0);
    assert_eq!(
        refusal(call.co_sign(&relay, Some(other)).await),
        CoSignError::MessageScope.code()
    );
    call.runs_on(&relay);

    let signed = call
        .co_sign(&relay, Some(call.transfer.clone()))
        .await
        .expect("co-signed");
    assert_eq!(signed.signer.0, relay.co_signer);
    assert!(signed
        .signature
        .0
        .verify(relay.co_signer.as_ref(), &call.message.serialize()));
    // The call reserves the debit its direct form reserved.
    let [direct, called] = relay.reservations().await.try_into().expect("two rows");
    assert_eq!(called.0, direct.0);

    let capped = CappedRelay::new(|| RelayRail::Confidential).await;
    let call = ProgramCall::of(&capped.sends_cap().await, capped.co_signer);
    call.runs_on(&capped);
    assert_eq!(
        refusal(call.co_sign(&capped, Some(call.transfer.clone())).await),
        CoSignError::OverLimit.code()
    );
}

#[tokio::test]
async fn an_approved_call_holds_the_window_only_when_its_program_makes_it() {
    let proving = CappedRelay::new(|| RelayRail::Confidential).await;
    let call = ProgramCall::of(&proving.sends_cap().await, proving.co_signer);

    let relay = CappedRelay::new(|| RelayRail::Confidential).await;
    assert_eq!(
        refusal(call.co_sign(&relay, Some(call.transfer.clone())).await),
        CoSignError::ApprovedCallNotOnce.code()
    );
    assert!(relay.reservations().await.is_empty());

    call.runs_on(&relay);
    relay.chain.stale_blockhash.store(true, Ordering::Relaxed);
    assert_eq!(
        refusal(call.co_sign(&relay, Some(call.transfer.clone())).await),
        CoSignError::StaleBlockhash.code()
    );
    assert!(relay.reservations().await.is_empty());
    relay.chain.stale_blockhash.store(false, Ordering::Relaxed);

    call.co_sign(&relay, Some(call.transfer.clone()))
        .await
        .expect("co-signed");
    assert!(relay.chain.sent().is_empty());
    let cap = i64::try_from(SENDER_CAP).expect("cap");
    assert_eq!(relay.reservations().await, [(cap, "held".to_owned())]);
}

/// The wallet never sends, the sweep frees the cap once no block can land the message.
#[tokio::test]
async fn a_direct_reservation_the_wallet_never_lands_is_released_after_its_blockhash() {
    let proving = CappedRelay::new(|| RelayRail::Confidential).await;
    let call = ProgramCall::of(&proving.sends_cap().await, proving.co_signer);
    let relay = CappedRelay::new(|| RelayRail::Confidential).await;
    call.runs_on(&relay);
    call.co_sign(&relay, Some(call.transfer.clone()))
        .await
        .expect("co-signed");
    let sweeper = relay.hub.relay().expect("relay");
    let cap = i64::try_from(SENDER_CAP).expect("cap");

    // 1. At the last valid height the reservation stays whatever the history covers.
    relay.chain.slot.store(0, Ordering::Relaxed);
    relay
        .chain
        .height
        .store(LAST_VALID_BLOCK_HEIGHT, Ordering::Relaxed);
    for _ in 0..2 {
        sweeper.sweep_wallet_sends().await.expect("sweep");
    }
    assert_eq!(relay.reservations().await, [(cap, "held".to_owned())]);

    // 2. One block later a first pass reads the expiry slot and the next releases.
    relay
        .chain
        .height
        .store(LAST_VALID_BLOCK_HEIGHT + 1, Ordering::Relaxed);
    sweeper.sweep_wallet_sends().await.expect("sweep");
    assert_eq!(relay.reservations().await, [(cap, "held".to_owned())]);
    sweeper.sweep_wallet_sends().await.expect("sweep");
    assert_eq!(relay.reservations().await, [(cap, "released".to_owned())]);
}

#[tokio::test]
async fn the_lists_decide_before_the_service_ingests_the_spent_note() {
    let confidential: fn() -> RelayRail = || RelayRail::Confidential;
    let relay = CappedRelay::built(confidential, None, sender_capped(), SenderNote::Lagging).await;
    assert_eq!(
        refusal(relay.pays(1).await),
        CoSignError::LimitsUnavailable.code()
    );

    let block = listing(
        CoSignList::Block,
        CoSignSubjectKind::Owner,
        wallet(&recipient()),
    );
    relay.edit_list(&authority(), block).await.expect("blocked");
    assert_eq!(refusal(relay.pays(2).await), CoSignError::Blocked.code());
}

async fn edit(
    module: &jsonrpsee::RpcModule<Arc<Hub<StaticSource>>>,
    request: &EditCoSignListRequest,
) -> Result<CoSignListEntry, jsonrpsee::MethodsError> {
    module.call(EDIT_CO_SIGN_LIST, as_object(request)).await
}

#[tokio::test]
async fn co_sign_lists_refuse_foreign_uninitialized_and_foreign_auditor_rings() {
    let relay = CappedRelay::new(|| RelayRail::Confidential).await;
    let action = listing(CoSignList::Block, CoSignSubjectKind::Asset, SOL_MINT);
    let foreign_target = ReadTarget {
        cluster: GENESIS,
        service: relay.hub.service_pubkey(),
        ring: OTHER_RING,
    };
    let foreign_edit = EditCoSignListRequest::edit(foreign_target, deployer().pubkey(), action)
        .sign(&deployer())
        .expect("signed edit");
    let refused = |answer: Result<CoSignListEntry, jsonrpsee::MethodsError>, error| {
        matches!(answer, Err(jsonrpsee::MethodsError::JsonRpc(object))
            if object == jsonrpsee::types::ErrorObjectOwned::from(RingRelayError::from(error)))
    };
    assert!(refused(
        edit(&relay.module, &foreign_edit).await,
        RingAuditError::RingNotServed
    ));

    let fixture = Fixture::new();
    let mut source = fixture.source();
    source.configs.remove(&OTHER_RING);
    source
        .upgrade_authorities
        .insert(OTHER_RING, deployer().pubkey());
    source
        .configs
        .get_mut(&RING)
        .expect("config")
        .auditor_pubkey = X25519Keypair::new().pubkey();
    let store = Store::in_memory().await.expect("store");
    let hub = Hub::builder(source, identity(GENESIS))
        .with_store(ServiceStore::Durable(store))
        .derived(RootSecret::from_bytes([7; 32]).expect("root"))
        .await
        .expect("hub");
    let service = hub.service_pubkey();
    let module = rpc_module(Arc::new(hub)).expect("module");

    let uninitialized_edit = EditCoSignListRequest::edit(
        ReadTarget {
            cluster: GENESIS,
            service,
            ring: OTHER_RING,
        },
        deployer().pubkey(),
        action,
    )
    .sign(&deployer())
    .expect("signed edit");
    assert!(refused(
        edit(&module, &uninitialized_edit).await,
        RingAuditError::Service(Unauthorized::NoConfig.into())
    ));

    let foreign_auditor_edit = EditCoSignListRequest::edit(
        ReadTarget {
            cluster: GENESIS,
            service,
            ring: RING,
        },
        authority().pubkey(),
        action,
    )
    .sign(&authority())
    .expect("signed edit");
    assert!(refused(
        edit(&module, &foreign_auditor_edit).await,
        RingAuditError::Service(Unauthorized::AuditorKeyMismatch.into())
    ));
}
