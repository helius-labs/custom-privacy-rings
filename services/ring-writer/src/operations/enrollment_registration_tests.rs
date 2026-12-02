use super::*;
use ring_service_core::{
    authorize::Unauthorized,
    database::{fixture::StoreDirectory, Store, STORE_CONNECTIONS},
    ServiceError,
};

const REGISTERED: Address = Address::new_from_array([13; 32]);
const ELSEWHERE: Address = Address::new_from_array([14; 32]);

fn policy_key() -> Keypair {
    Keypair::new_from_array([10; 32])
}

fn ring_naming(chain: &StubChain, ring: Address, writer: Address) {
    chain.policy(
        ring,
        RingRoles {
            policy: policy_key().pubkey(),
            enrollment_writer: writer,
            ..RingRoles::zeroed()
        },
    );
}

/// `REGISTERED` names the payer as its writer, `RING` stays the named ring.
fn registered_chain() -> Arc<StubChain> {
    let chain = StubChain::new();
    ring_naming(&chain, REGISTERED, payer().pubkey());
    chain
}

async fn register(applier: &EnrollmentApplier, ring: Address) -> Result<(), WriterError> {
    applier.register(ring, policy_key().pubkey()).await
}

async fn stored(chain: &Arc<StubChain>, url: &str, payer: Keypair) -> EnrollmentApplier {
    EnrollmentApplierParts {
        payer: Arc::new(payer),
        registrations: Some(EnrollmentRegistrations {
            store: Store::open(url, STORE_CONNECTIONS).await.expect("store"),
            max_rings: 1,
        }),
        ..parts(chain).await
    }
    .applier()
}

#[tokio::test]
async fn the_policy_role_registers_a_ring_that_names_the_writer() {
    let chain = registered_chain();
    chain.enrolled([3]);
    let applier = applier(&chain).await;
    assert_eq!(
        refusal(applier.submit(chain.rotate_intent_in(REGISTERED, 3)).await),
        EnrollmentRefusal::NotServed
    );
    register(&applier, REGISTERED).await.expect("registered");
    register(&applier, REGISTERED)
        .await
        .expect("registered once");
    applier
        .submit(chain.rotate_intent_in(REGISTERED, 3))
        .await
        .expect("held");
    applier.flush().await;
    assert_eq!(chain.proved(), [(REGISTRY, 1)]);
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_full_ring_set_refuses_the_next_registration() {
    let chain = registered_chain();
    ring_naming(&chain, ELSEWHERE, payer().pubkey());
    let mut parts = parts(&chain).await;
    parts.registrations.as_mut().unwrap().max_rings = 1;
    let applier = parts.applier();
    register(&applier, REGISTERED).await.expect("registered");
    assert_eq!(
        refusal(register(&applier, ELSEWHERE).await),
        EnrollmentRefusal::RingsFull
    );
    register(&applier, REGISTERED)
        .await
        .expect("a registered ring registers again");
}

#[tokio::test]
async fn a_signer_other_than_the_policy_role_is_refused() {
    let chain = registered_chain();
    let applier = applier(&chain).await;
    let refused = applier.register(REGISTERED, payer().pubkey()).await;
    assert!(
        matches!(
            refused,
            Err(WriterError::Service(ServiceError::Unauthorized(
                Unauthorized::NotPolicyAuthority
            )))
        ),
        "{refused:?}"
    );
    assert_eq!(
        refusal(applier.submit(chain.rotate_intent_in(REGISTERED, 3)).await),
        EnrollmentRefusal::NotServed
    );
}

#[tokio::test]
async fn a_ring_without_its_policy_is_refused() {
    let chain = registered_chain();
    let applier = applier(&chain).await;
    assert_eq!(
        refusal(register(&applier, ELSEWHERE).await),
        EnrollmentRefusal::RingMissing
    );
}

#[tokio::test]
async fn a_ring_that_names_another_writer_is_refused() {
    let chain = registered_chain();
    ring_naming(&chain, ELSEWHERE, owner(1).pubkey());
    let applier = applier(&chain).await;
    assert_eq!(
        refusal(register(&applier, ELSEWHERE).await),
        EnrollmentRefusal::RingMissing
    );
    assert_eq!(
        refusal(applier.submit(chain.rotate_intent_in(ELSEWHERE, 3)).await),
        EnrollmentRefusal::NotServed
    );
}

#[tokio::test]
async fn one_ring_spends_only_its_share_of_the_budget() {
    let chain = registered_chain();
    chain.enrolled([3, 4]);
    let applier = EnrollmentApplierParts {
        ring_budget_lamports: signature_fees(1),
        ..parts(&chain).await
    }
    .applier();
    register(&applier, REGISTERED).await.expect("registered");
    applier
        .submit(chain.rotate_intent_in(REGISTERED, 3))
        .await
        .expect("held");
    applier.flush().await;
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
    assert_eq!(
        refusal(applier.submit(chain.rotate_intent_in(REGISTERED, 4)).await),
        EnrollmentRefusal::Budget
    );
    applier
        .submit(chain.rotate_intent(4))
        .await
        .expect("another ring's share");
}

#[tokio::test]
async fn a_registered_ring_survives_a_new_applier_over_the_same_store() {
    let chain = registered_chain();
    chain.enrolled([3]);
    let directory = StoreDirectory::new("enrollment-restart");
    let url = directory.url();
    let first = stored(&chain, &url, payer()).await;
    register(&first, REGISTERED).await.expect("registered");
    drop(first);
    let reopened = stored(&chain, &url, payer()).await;
    reopened
        .submit(chain.rotate_intent_in(REGISTERED, 3))
        .await
        .expect("held after a restart");
    let other_writer = stored(&chain, &url, owner(1)).await;
    assert_eq!(
        refusal(
            other_writer
                .submit(chain.rotate_intent_in(REGISTERED, 3))
                .await
        ),
        EnrollmentRefusal::NotServed
    );
}

#[tokio::test]
async fn a_batch_pass_drops_a_registered_ring_whose_policy_names_another_writer() {
    let chain = registered_chain();
    chain.enrolled([3]);
    let directory = StoreDirectory::new("enrollment-moved");
    let url = directory.url();
    let applier = stored(&chain, &url, payer()).await;
    register(&applier, REGISTERED).await.expect("registered");
    applier
        .submit(chain.rotate_intent_in(REGISTERED, 3))
        .await
        .expect("held");
    ring_naming(&chain, REGISTERED, owner(1).pubkey());
    applier.flush().await;
    assert!(chain.proved().is_empty());
    assert_eq!(
        refusal(applier.submit(chain.rotate_intent_in(REGISTERED, 3)).await),
        EnrollmentRefusal::NotServed
    );
    let reopened = stored(&chain, &url, payer()).await;
    assert_eq!(
        refusal(reopened.submit(chain.rotate_intent_in(REGISTERED, 3)).await),
        EnrollmentRefusal::NotServed
    );
}

#[tokio::test]
async fn a_static_applier_serves_only_named_rings() {
    let chain = registered_chain();
    ring_naming(&chain, RING, payer().pubkey());
    chain.enrolled([3]);
    let applier = EnrollmentApplierParts {
        registrations: None,
        ..parts(&chain).await
    }
    .applier();
    assert_eq!(
        refusal(register(&applier, REGISTERED).await),
        EnrollmentRefusal::NotServed
    );
    assert_eq!(
        refusal(applier.submit(chain.rotate_intent_in(REGISTERED, 3)).await),
        EnrollmentRefusal::NotServed
    );
    register(&applier, RING).await.expect("named ring");
    applier.submit(chain.rotate_intent(3)).await.expect("held");
}

async fn registrations_across_replicas(url: &str) {
    use ring_service_core::sql;
    use sea_orm::TransactionTrait;
    let chain = StubChain::new();
    chain.enrolled([3]);
    let seed = rand::random();
    let writer = || Keypair::new_from_array(seed);
    for ring in [REGISTERED, ELSEWHERE] {
        ring_naming(&chain, ring, writer().pubkey());
    }
    let first = stored(&chain, url, writer()).await;
    let second = stored(&chain, url, writer()).await;
    let reg = first.registration(REGISTERED).unwrap();
    let block = reg.db.begin().await.unwrap();
    sql::Query::new(
        "INSERT INTO enrollment_rings (writer, ring) VALUES ($1, $2)",
        vec![
            sql::bytes(reg.writer.as_ref()),
            sql::bytes(REGISTERED.as_ref()),
        ],
    )
    .execute(&block)
    .await
    .unwrap();
    {
        let first_attempt = async {
            tokio::select! {
                result = register(&first, REGISTERED) => result,
                result = register(&first, REGISTERED) => result,
            }
        };
        assert!(
            tokio::time::timeout(Duration::from_millis(50), first_attempt)
                .await
                .is_err()
        );
        assert_eq!(
            refusal(second.submit(chain.rotate_intent_in(REGISTERED, 3)).await),
            EnrollmentRefusal::NotServed
        );
    }
    block.rollback().await.unwrap();

    let attempts = tokio::join!(register(&first, REGISTERED), register(&second, ELSEWHERE));
    let winner = match attempts {
        (Ok(()), denied) => {
            assert_eq!(refusal(denied), EnrollmentRefusal::RingsFull);
            REGISTERED
        }
        (denied, Ok(())) => {
            assert_eq!(refusal(denied), EnrollmentRefusal::RingsFull);
            ELSEWHERE
        }
        other => panic!("expected one registration, got {other:?}"),
    };
    let (a, b) = tokio::join!(register(&first, winner), register(&second, winner));
    a.expect("first duplicate");
    b.expect("second duplicate");
    let restarted = stored(&chain, url, writer()).await;
    restarted
        .submit(chain.rotate_intent_in(winner, 3))
        .await
        .expect("durable registration");
    first.unregister(winner).await.unwrap();

    let db = first.registration(winner).unwrap().db.clone();
    db.close().await.unwrap();
    assert!(register(&first, winner).await.is_err());
    assert_eq!(
        refusal(restarted.submit(chain.rotate_intent_in(winner, 3)).await),
        EnrollmentRefusal::NotServed
    );
    register(&second, winner)
        .await
        .expect("retry on a healthy replica");
}

#[tokio::test]
async fn sqlite_registration_capacity_and_visibility_across_replicas() {
    let directory = StoreDirectory::new("enrollment-capacity");
    registrations_across_replicas(&directory.url()).await;
}

#[tokio::test]
#[ignore = "requires RING_RPC_TEST_POSTGRES_URL"]
async fn postgres_registration_capacity_and_visibility_across_replicas() {
    registrations_across_replicas(
        &std::env::var("RING_RPC_TEST_POSTGRES_URL").expect("postgres url"),
    )
    .await;
}
