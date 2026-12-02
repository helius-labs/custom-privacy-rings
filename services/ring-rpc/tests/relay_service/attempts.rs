//! One signed request, one row, every message of it charged until settlement or proven expiry.

use ring_service_core::landing::ChainOutcome;

use super::*;

fn fresh(quote: &RelayQuote) -> RelayQuote {
    RelayQuote {
        valid_until_slot: quote.valid_until_slot - 1,
        ..quote.clone()
    }
}

fn paid_failure() -> Option<Option<ChainOutcome>> {
    Some(Some(ChainOutcome::Failed {
        reason: "the transaction failed".to_owned(),
    }))
}

fn past_window(fixture: &Fixture) {
    fixture
        .chain
        .slot
        .fetch_add(ABANDONED_AFTER_SLOTS + 1, Ordering::Relaxed);
}

fn past_blockhash(fixture: &Fixture) {
    fixture
        .chain
        .height
        .store(LAST_VALID_BLOCK_HEIGHT + 1, Ordering::Relaxed);
}

fn pending_answer(fixture: &Fixture, answer: Option<Option<ChainOutcome>>) {
    *fixture.chain.outcome.lock().expect("outcome") = answer;
}

#[tokio::test]
async fn a_fresh_quote_while_the_old_message_can_land_refuses_and_the_old_stays_charged() {
    let fixture = Fixture::with_budget(FUNDED_LAMPORTS).await;
    let quote = fixture.quote(RelayOperation::Confidential).await;
    pending_answer(&fixture, Some(None));
    let step = fixture
        .prepare(&funded_transfer(&fixture, quote.clone(), 15))
        .await
        .expect("the first relay");

    let retried = fixture
        .prepare(&funded_transfer(&fixture, fresh(&quote), 15))
        .await;

    assert!(
        refused_with(&retried, RelayError::LiveAttempt),
        "{retried:?}"
    );
    assert_eq!(fixture.outstanding().await, FUNDED_LAMPORTS as i64);

    pending_answer(&fixture, None);
    let status = fixture.status(step).await;
    assert!(
        matches!(status, RelayStatus::Confirmed { .. }),
        "{status:?}"
    );

    // The landed rent and fees stay in the total, no second message exists to expire and refund them.
    past_blockhash(&fixture);
    past_window(&fixture);
    fixture.relay.sweep_abandoned().await.expect("sweep");
    assert_eq!(fixture.outstanding().await, 0);
    assert_eq!(fixture.committed().await, FUNDED_LAMPORTS as i64);
}

#[tokio::test]
async fn a_fresh_quote_while_a_sent_message_can_land_refuses_and_sends_nothing() {
    let fixture = Fixture::new().await;
    let quote = fixture.quote(RelayOperation::Anonymous).await;
    let inputs = proof_inputs(RING, anonymous_rail());
    pending_answer(&fixture, Some(None));
    let step = fixture
        .prepare(&signed_request(quote.clone(), &inputs))
        .await
        .expect("the first relay");
    assert!(matches!(step, RelayStep::Submitted { .. }), "{step:?}");

    let retried = fixture
        .prepare(&signed_request(fresh(&quote), &inputs))
        .await;

    assert!(
        refused_with(&retried, RelayError::LiveAttempt),
        "{retried:?}"
    );
    assert_eq!(fixture.sent().len(), 1);
    assert_eq!(fixture.prover.requests.lock().expect("requests").len(), 1);
}

#[tokio::test]
async fn a_fresh_quote_past_proven_expiry_replaces_the_attempt_and_charges_once() {
    let fixture = Fixture::with_budget(FUNDED_LAMPORTS).await;
    let quote = fixture.quote(RelayOperation::Confidential).await;
    pending_answer(&fixture, Some(None));
    let first = fixture
        .prepare(&funded_transfer(&fixture, quote.clone(), 15))
        .await
        .expect("the first relay");
    past_blockhash(&fixture);

    let second = fixture
        .prepare(&funded_transfer(&fixture, fresh(&quote), 15))
        .await
        .expect("the old message can no longer land");

    let (RelayStep::Submitted { relay_id: old }, RelayStep::Submitted { relay_id: new }) =
        (first, second)
    else {
        panic!("the owner signed each request");
    };
    assert_ne!(old, new);
    assert_eq!(fixture.outstanding().await, FUNDED_LAMPORTS as i64);
    assert_eq!(fixture.committed().await, FUNDED_LAMPORTS as i64);
}

#[tokio::test]
async fn concurrent_duplicates_send_once() {
    let fixture = Fixture::new().await;
    let quote = fixture.quote(RelayOperation::Anonymous).await;
    let request = signed_request(quote, &proof_inputs(RING, anonymous_rail()));

    let (first, second) = tokio::join!(fixture.prepare(&request), fixture.prepare(&request));

    assert!(first.is_ok() || second.is_ok(), "{first:?} {second:?}");
    assert_eq!(fixture.sent().len(), 1);
}

/// The failure and its fee commit once, a repeated status read charges nothing more.
#[tokio::test]
async fn a_failed_settlement_charges_its_fee_once_and_frees_the_key() {
    let fixture = Fixture::with_budget(FUNDED_LAMPORTS).await;
    let quote = fixture.quote(RelayOperation::Confidential).await;
    pending_answer(&fixture, paid_failure());
    let step = fixture
        .prepare(&funded_transfer(&fixture, quote, 15))
        .await
        .expect("the relay");
    let RelayStep::Submitted { relay_id } = step else {
        panic!("the owner signed, got {step:?}");
    };
    for _ in 0..2 {
        let status: RelayStatus = fixture
            .call(
                GET_RELAY_STATUS,
                GetRelayStatusRequest {
                    relay_id: relay_id.clone(),
                },
            )
            .await;
        assert!(matches!(status, RelayStatus::Failed { .. }), "{status:?}");
    }
    assert_eq!(fixture.outstanding().await, 0);
    assert_eq!(fixture.committed().await, 5_000);
}

/// A sent relay the chain never answers keeps its charge under its persisted signature until expiry.
#[tokio::test]
async fn a_sent_relay_that_never_lands_is_reconciled_at_expiry_and_charges_nothing() {
    let fixture = Fixture::with_budget(FUNDED_LAMPORTS).await;
    let quote = fixture.quote(RelayOperation::Confidential).await;
    pending_answer(&fixture, Some(None));
    let step = fixture
        .prepare(&funded_transfer(&fixture, quote.clone(), 15))
        .await
        .expect("the relay");

    let retried = fixture
        .prepare(&funded_transfer(&fixture, fresh(&quote), 15))
        .await;
    assert!(
        refused_with(&retried, RelayError::LiveAttempt),
        "{retried:?}"
    );
    assert_eq!(fixture.outstanding().await, FUNDED_LAMPORTS as i64);

    past_blockhash(&fixture);
    let status = fixture.status(step).await;

    assert!(matches!(status, RelayStatus::Failed { .. }), "{status:?}");
    assert_eq!(fixture.row_count().await, 0);
    assert_eq!(fixture.committed().await, 0);
    assert_eq!(fixture.sent().len(), 1);
}

struct ToggleCoSigner {
    keypair: Keypair,
    refuse: std::sync::atomic::AtomicBool,
}

impl ToggleCoSigner {
    fn new(refuse: bool) -> Arc<Self> {
        Arc::new(Self {
            keypair: Keypair::new_from_array([0x64; 32]),
            refuse: std::sync::atomic::AtomicBool::new(refuse),
        })
    }
}

#[async_trait]
impl ring_cosigner::cosign::CoSignPolicy for ToggleCoSigner {
    fn signer(&self) -> Option<Address> {
        Some(self.keypair.pubkey())
    }

    async fn decide(
        &self,
        request: &ring_cosigner::cosign::CoSignRequest,
    ) -> Result<ring_cosigner::cosign::CoSignDecision, ring_cosigner::RingCosignerError> {
        if self.refuse.load(Ordering::Relaxed) {
            return Ok(ring_cosigner::cosign::CoSignDecision::Refused(
                ring_cosigner::cosign::CoSignRefusal::OverLimit,
            ));
        }
        Ok(ring_cosigner::cosign::CoSignDecision::Signed(
            self.keypair.sign_message(&request.message.serialize()),
        ))
    }

    async fn settle(
        &self,
        _settlement: ring_cosigner::cosign::CoSignSettlement,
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

async fn scope_committed(store: &Store, scope: &[u8]) -> i64 {
    let connection = store.connection();
    connection
        .query_one(Statement::from_sql_and_values(
            connection.get_database_backend(),
            "SELECT CAST(COALESCE(SUM(committed), 0) AS BIGINT) AS total FROM relay_reserved \
             WHERE scope=$1",
            vec![scope.to_vec().into()],
        ))
        .await
        .expect("sum")
        .expect("row")
        .try_get("", "total")
        .expect("total")
}

fn existing_ata() -> (Address, Account) {
    let token_program = Address::new_from_array(SPL_TOKEN_PROGRAM_ID);
    let address = spr_interface::pda::associated_token_address_with_program(
        &TOKEN_OWNER,
        &TOKEN_MINT,
        &token_program,
    );
    let account_data = PodAccount {
        mint: TOKEN_MINT.to_bytes().into(),
        owner: TOKEN_OWNER.to_bytes().into(),
        state: SPL_TOKEN_ACCOUNT_INITIALIZED,
        ..PodAccount::default()
    };
    let account = Account {
        lamports: 1,
        owner: token_program,
        data: bytemuck::bytes_of(&account_data).to_vec(),
        ..Account::default()
    };
    (address, account)
}

#[tokio::test]
async fn retry_after_ata_close_tops_up_budget_and_settles_full_landing_rent() {
    let co_signed_fee = 10_000u64;
    let without_ata = TREE_FEES + co_signed_fee;
    let with_ata = RENT_LAMPORTS + without_ata;
    let signer_scope = owner_wallet().pubkey().to_bytes();

    let fixture = Fixture::with_budget(with_ata).await;
    let co_signer = ToggleCoSigner::new(true);
    let relay = Relay::new(
        RelayParts {
            store: fixture.store.clone(),
            prover: fixture.prover.clone(),
            fee_payer: Arc::new(Keypair::new_from_array([31; 32])),
            chain: fixture.chain.clone(),
        },
        *SERVICE,
    )
    .with_rings(Arc::new(OneRing(RING)))
    .with_co_signer(co_signer.clone())
    .with_budget(RelayBudget {
        total_lamports: with_ata,
        signer_lamports: with_ata,
    });

    let (ata, account) = existing_ata();
    fixture
        .chain
        .accounts
        .lock()
        .expect("accounts")
        .insert(ata, account);
    let quote = fixture.quote(RelayOperation::Confidential).await;
    let request = funded_transfer(&fixture, quote, 15);
    fixture.pending(true);

    let first = relay.prepare(&request).await;
    assert!(
        matches!(first, Err(RingRelayError::Relay(RelayError::CoSignRefused))),
        "{first:?}"
    );
    assert!(fixture.sent().is_empty());
    assert_eq!(fixture.committed().await, without_ata as i64);
    assert_eq!(
        scope_committed(&fixture.store, &signer_scope).await,
        without_ata as i64
    );

    fixture
        .chain
        .accounts
        .lock()
        .expect("accounts")
        .remove(&ata);
    co_signer.refuse.store(false, Ordering::Relaxed);

    let step = relay
        .prepare(&request)
        .await
        .expect("retry within budget tops up and binds");
    let RelayStep::Submitted { relay_id } = step else {
        panic!("expected submitted relay, got {step:?}");
    };
    assert_eq!(fixture.sent().len(), 1);
    assert_eq!(fixture.sent()[0].message.instructions().len(), 2);
    assert_eq!(fixture.committed().await, with_ata as i64);
    assert_eq!(
        scope_committed(&fixture.store, &signer_scope).await,
        with_ata as i64
    );

    fixture.pending(false);
    let status = relay
        .status(&GetRelayStatusRequest { relay_id })
        .await
        .expect("status");
    assert!(
        matches!(status, RelayStatus::Confirmed { .. }),
        "{status:?}"
    );
    assert_eq!(fixture.row_count().await, 0);
    assert_eq!(fixture.committed().await, with_ata as i64);
    assert_eq!(scope_committed(&fixture.store, &signer_scope).await, 0);
}

#[tokio::test]
async fn retry_after_ata_close_over_budget_refuses_without_binding_or_corrupting_counters() {
    let co_signed_fee = 10_000u64;
    let without_ata = TREE_FEES + co_signed_fee;
    let with_ata = RENT_LAMPORTS + without_ata;
    let signer_scope = owner_wallet().pubkey().to_bytes();

    for (budget, expected) in [
        (
            RelayBudget {
                total_lamports: with_ata,
                signer_lamports: with_ata - 1,
            },
            RelayError::SignerBudget.code(),
        ),
        (
            RelayBudget {
                total_lamports: with_ata - 1,
                signer_lamports: with_ata,
            },
            RelayError::Budget.code(),
        ),
    ] {
        let fixture = Fixture::with_budgets(budget).await;
        let co_signer = ToggleCoSigner::new(true);
        let relay = Relay::new(
            RelayParts {
                store: fixture.store.clone(),
                prover: fixture.prover.clone(),
                fee_payer: Arc::new(Keypair::new_from_array([31; 32])),
                chain: fixture.chain.clone(),
            },
            *SERVICE,
        )
        .with_rings(Arc::new(OneRing(RING)))
        .with_co_signer(co_signer.clone())
        .with_budget(budget);

        let (ata, account) = existing_ata();
        fixture
            .chain
            .accounts
            .lock()
            .expect("accounts")
            .insert(ata, account);
        let quote = fixture.quote(RelayOperation::Confidential).await;
        let request = funded_transfer(&fixture, quote, 15);

        assert!(matches!(
            relay.prepare(&request).await,
            Err(RingRelayError::Relay(RelayError::CoSignRefused))
        ));

        fixture
            .chain
            .accounts
            .lock()
            .expect("accounts")
            .remove(&ata);
        co_signer.refuse.store(false, Ordering::Relaxed);

        let refused = relay.prepare(&request).await;
        match refused {
            Err(RingRelayError::Relay(error)) => assert_eq!(error.code(), expected),
            other => panic!("expected budget refusal, got {other:?}"),
        }
        assert!(fixture.sent().is_empty());
        assert_eq!(fixture.committed().await, without_ata as i64);
        assert_eq!(
            scope_committed(&fixture.store, &signer_scope).await,
            without_ata as i64
        );

        past_window(&fixture);
        relay.sweep_abandoned().await.expect("sweep");
        assert_eq!(fixture.row_count().await, 0);
        assert_eq!(fixture.committed().await, 0);
        assert_eq!(scope_committed(&fixture.store, &signer_scope).await, 0);
    }
}
