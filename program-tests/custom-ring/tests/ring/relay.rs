//! Each relay operation lands through a served Ring RPC that pays the fee and proves with the suite's prover.

use anyhow::bail;
use custom_ring_test_validator::{
    policy::{DEPOSIT, TRANSFER_AMOUNT},
    ring_rpc::RelayedRingRpc,
};
use zolana_ring_client::{
    rpc::{
        AuthorityPayment, AuthorityTransfer, AuthorityTransferAttestation,
        AuthorityTransferRequest, MergeSettings, MergeSettingsAttestation, MergeSettingsRequest,
        RelayId, RelayOperation,
    },
    AllowedNullifiers, FunderApproval, MergeRelay, RelaySent, RequestedAuthorityTransfer,
    ResolvedSource, TrackingEnrollment,
};

use super::*;
use std::time::Instant;
use zolana_ring_keys::ListSaltHolder;
use zolana_ring_rpc::ClientRates;

#[test]
fn a_relayed_anonymous_payment_reaches_its_recipient() -> Result<()> {
    let relayed = RelayedRing::register(Tier::AnonymousAuditOnly)?;
    let env = &relayed.env;
    let ring_rpc = relayed.serve()?;
    let (sender, recipient) = (&env.sender.keypair, &env.recipient.keypair);
    let ring_program = relayed.ring.program_id();
    EnrollOwners {
        ring: relayed.ring,
        owners: &[sender, recipient],
        env,
    }
    .send()?;
    relayed.notes(sender, 2).deposit_hidden_from(&env.payer)?;
    let mut sender_wallet = RingWallet::new(sender, env.ring_assets()?);
    sender_wallet.sync(env)?;
    let transfer = AnonymousPayment {
        ring: relayed.ring,
        sender,
        payer: ring_rpc.fee_payer,
        inputs: sender_wallet.unspent().cloned().collect(),
        to: ring_address(recipient, ring_program)?,
        amount: TRANSFER_AMOUNT,
    }
    .transfer()?;
    let quote = ring_rpc.quote(env, RelayOperation::Anonymous)?;

    let prepared = env
        .run(transfer.prepare_relay(env.client.as_async(), quote))?
        .sign()?;
    let relay_id = env.run(prepared.send(&ring_rpc.relay))?.submitted()?;

    ring_rpc.confirmed(env, &relay_id)?;
    let mut recipient_wallet = RingWallet::new(recipient, env.ring_assets()?);
    recipient_wallet.sync(env)?;
    sender_wallet.sync(env)?;
    assert_eq!(
        sorted_notes(recipient_wallet.unspent()),
        [(SOL_MINT, TRANSFER_AMOUNT, Some(ring_program))]
    );
    assert_eq!(
        sorted_notes(sender_wallet.unspent()),
        [(SOL_MINT, 2 * DEPOSIT - TRANSFER_AMOUNT, Some(ring_program))]
    );
    Ok(())
}

#[test]
fn a_relayed_salted_payment_resolves_recipient_list_salt_and_self_proved_uses_request_salt(
) -> Result<()> {
    const PRIVATE_OUTPUT_BLOCK: RuleTable = RuleTable::builder()
        .rule(Rule::forbid(Subject::OutputOwner, ListId::PrivateBlock))
        .build();

    let relayed = RelayedRing::register(Tier::anonymous_policy(&PRIVATE_OUTPUT_BLOCK))?;
    let env = &relayed.env;
    let ring_rpc = relayed.serve()?;
    let (sender, recipient) = (&env.sender.keypair, &env.recipient.keypair);
    let ring_program = relayed.ring.program_id();
    relayed.notes(sender, 2).deposit_hidden_from(&env.payer)?;
    let mut sender_wallet = RingWallet::new(sender, env.ring_assets()?);
    sender_wallet.sync(env)?;

    let static_address = ring_address(recipient, ring_program)?;
    assert_eq!(
        RingAddress::from_base58(&static_address.to_base58())?,
        static_address
    );

    let refill = Duration::from_secs(60) / ClientRates::default().signed_writes.per_minute.get();
    let mut sent: Option<Instant> = None;
    let relay_id = wait_for("the relay to resolve enrolled list salts", || {
        if sent.is_some_and(|at| at.elapsed() < refill) {
            return Ok(Probe::NotYet);
        }
        sent = Some(Instant::now());
        let transfer = AnonymousPayment {
            ring: relayed.ring,
            sender,
            payer: ring_rpc.fee_payer,
            inputs: sender_wallet.unspent().cloned().collect(),
            to: static_address.clone(),
            amount: TRANSFER_AMOUNT,
        }
        .transfer()?;
        let quote = ring_rpc.quote(env, RelayOperation::Anonymous)?;
        let prepared = env
            .run(transfer.prepare_relay(env.client.as_async(), quote))?
            .sign()?;
        Ok(match env.run(prepared.send(&ring_rpc.relay)) {
            Ok(outcome) => Probe::Ready(outcome.submitted()?),
            Err(error) => Probe::Retry(error.into()),
        })
    })?;
    ring_rpc.confirmed(env, &relay_id)?;

    let mut recipient_wallet = RingWallet::new(recipient, env.ring_assets()?);
    recipient_wallet.sync(env)?;
    sender_wallet.sync(env)?;
    assert_eq!(
        sorted_notes(recipient_wallet.unspent()),
        [(SOL_MINT, TRANSFER_AMOUNT, Some(ring_program))]
    );

    let sender_member = Member::from_bytes(
        sender
            .shielded_address()?
            .signing_pubkey
            .owner_proof_input_hash()?,
    )?;
    let recipient_hash = recipient
        .shielded_address()?
        .signing_pubkey
        .owner_proof_input_hash()?;
    let recipient_member = Member::from_bytes(recipient_hash)?;

    let unreachable = env.client_with(|| {
        AsyncProverClient::new("http://127.0.0.1:1".to_owned())
            .with_proof_data_source(ProofDataSource::Client)
    });
    let missing_salt = AnonymousPayment {
        ring: relayed.ring,
        sender,
        payer: env.payer.pubkey(),
        inputs: sender_wallet.unspent().cloned().collect(),
        to: static_address.clone(),
        amount: TRANSFER_AMOUNT,
    }
    .transfer()?
    .with_list_salt(sender_member, *sender.list_salt(&ring_program)?);
    match unreachable.block_on(missing_salt.prove(unreachable.ring_client())) {
        Err(RingError::ListSaltUnknown { member }) => assert_eq!(member, recipient_hash),
        Err(other) => bail!("expected ListSaltUnknown, got {other}"),
        Ok(_) => bail!("expected ListSaltUnknown, transfer was proven"),
    }

    let request = RingPaymentRequest::new(static_address)
        .with_list_salt(*recipient.list_salt(&ring_program)?)?;
    let parsed: RingPaymentRequest = request.to_string().parse()?;
    assert_eq!(parsed.list_salt().copied(), request.list_salt().copied());
    let recipient_salt = parsed
        .list_salt()
        .copied()
        .context("payment request list_salt")?;

    let self_proved = AnonymousPayment {
        ring: relayed.ring,
        sender,
        payer: env.payer.pubkey(),
        inputs: sender_wallet.unspent().cloned().collect(),
        to: parsed.address().clone(),
        amount: TRANSFER_AMOUNT,
    }
    .transfer()?
    .with_list_salt(sender_member, *sender.list_salt(&ring_program)?)
    .with_list_salt(recipient_member, recipient_salt);
    let proven = env.run(self_proved.prove(env.client.ring_client()))?;
    let signature = land(env, proven.instruction()?, &env.payer, &[])?;
    wait_for_indexed_transaction(
        env.client.indexer(),
        auditor_view_tag(&relayed.auditor.pubkey()),
        signature,
    );
    recipient_wallet.sync(env)?;
    assert_eq!(
        sorted_notes(recipient_wallet.unspent()),
        [
            (SOL_MINT, TRANSFER_AMOUNT, Some(ring_program)),
            (SOL_MINT, TRANSFER_AMOUNT, Some(ring_program)),
        ]
    );
    Ok(())
}

#[test]
fn a_relayed_confidential_transfer_signed_in_the_proof_reaches_its_recipient() -> Result<()> {
    let relayed = RelayedRing::register(Tier::policy(&EMPTY))?;
    let env = &relayed.env;
    let ring_rpc = relayed.serve()?;
    let sender = &env.sender.keypair;
    let recipient = env.recipient.keypair.shielded_address()?;
    let ring_program = relayed.ring.program_id();
    let mut transaction = relayed.deposit_spend(sender, ring_rpc.fee_payer)?;
    transaction.transfer_sol(&recipient, TRANSFER_AMOUNT)?;
    let transfer = CustomRingTransfer::new(CustomRingTransferInput {
        ring: relayed.ring,
        sender,
        nullifier_key: Some(&sender.nullifier_key),
        transaction,
    })
    .with_in_proof_owner(&sender.signing_key);
    let quote = ring_rpc.quote(env, RelayOperation::Confidential)?;

    let prepared = env
        .run(transfer.prepare_relay(env.client.as_async(), quote))?
        .sign()?;
    let relay_id = env.run(prepared.send(&ring_rpc.relay))?.submitted()?;

    let signature = ring_rpc.confirmed(env, &relay_id)?;
    let auditor_tag = auditor_view_tag(&relayed.auditor.pubkey());
    let indexed = wait_for_indexed_transaction(env.client.indexer(), auditor_tag, signature);
    let mut recipient_wallet = Wallet::new(recipient, env.assets.clone())?;
    WalletSync {
        wallet: &mut recipient_wallet,
        keys: &env.recipient.keypair,
        assets: &env.ring_assets()?,
        transactions: std::slice::from_ref(&indexed),
    }
    .sync()?;
    assert_eq!(
        sorted_unspent_notes(&recipient_wallet),
        [(SOL_MINT, TRANSFER_AMOUNT, Some(ring_program))]
    );
    Ok(())
}

#[test]
fn a_relayed_deposit_lands_the_note_the_auditor_recovers() -> Result<()> {
    let relayed = RelayedRing::register(Tier::AuditOnly)?;
    let env = &relayed.env;
    let ring_rpc = relayed.serve()?;
    let depositor = &env.sender.keypair;
    let deposit = RingDeposit {
        ring: relayed.ring,
        payer: depositor,
        recipient: DepositRecipient::Confidential(depositor.shielded_address()?),
        tree: env.tree,
        asset: DepositAsset::Sol,
        amount: DEPOSIT,
        cosigner: None,
        list_salt: None,
        tags: None,
    };
    let quote = ring_rpc.quote(env, RelayOperation::Deposit)?;

    let prepared =
        env.run(deposit.prepare_relay(env.client.as_async(), ring_rpc.service(), quote))?;
    let RelaySent::SignMessage(pending) = env.run(prepared.send(&ring_rpc.relay))? else {
        bail!("the depositor signs its funding");
    };
    let relay_id = pending.relay_id().clone();
    // The sealing wallet signs nothing, the depositor signs the legs it funds.
    let terms = pending
        .funder_terms(depositor.pubkey())
        .ok_or_else(|| anyhow!("the depositor funds the deposit"))?
        .clone();
    let config = env.run(relayed.ring.require_config(env.client.as_async()))?;
    let funder = FunderApproval {
        relay_id: relay_id.clone(),
        message: pending.message().to_vec(),
        terms,
        config: &config,
    }
    .pending();
    env.run(funder.sign(&ring_rpc.relay, depositor))?;

    let signature = ring_rpc.confirmed(env, &relay_id)?;
    assert_eq!(relayed.recovered(depositor, signature)?, [DEPOSIT]);
    Ok(())
}

#[test]
#[ignore = "zolana pins no ring merge keys"]
fn a_relayed_user_merge_lands_one_note_of_the_merged_value() -> Result<()> {
    let relayed = RelayedRing::register(Tier::AuditOnly)?;
    let env = &relayed.env;
    let ring_rpc = relayed.serve()?;
    let owner = &env.sender.keypair;
    let inputs = relayed
        .notes(owner, 2)
        .deposit()?
        .into_iter()
        .map(|utxo| indexed_note(utxo, owner, env, env.tree))
        .collect::<Result<Vec<_>>>()?;
    let quote = ring_rpc.quote(env, RelayOperation::Merge)?;

    let prepared = MergeRelay {
        ring: relayed.ring,
        service: ring_rpc.service(),
        sender: owner.shielded_address()?,
        owner,
        nullifier_key: owner.nullifier_key.clone(),
        inputs,
    }
    .prepare(quote)?;
    let relay_id = env.run(prepared.send(&ring_rpc.relay))?.submitted()?;

    let signature = ring_rpc.confirmed(env, &relay_id)?;
    assert_eq!(relayed.recovered(owner, signature)?, [2 * DEPOSIT]);
    Ok(())
}

#[test]
fn a_relayed_authority_transfer_moves_the_enrolled_members_note() -> Result<()> {
    const MOVED: u64 = TRANSFER_AMOUNT / 2;

    let relayed = RelayedRing::register(Tier::policy(&EMPTY))?;
    let env = &relayed.env;
    let member = &env.sender.keypair;
    let member_address = member.shielded_address()?;
    let delegate = env.funded_keypair()?;
    relayed.appoint(&delegate)?;
    env.set_authority_rail(relayed.ring, AuthorityRail::Open)?;
    let deposited = relayed.notes(member, 1).deposit()?;
    let ring_rpc = relayed.serve()?;
    // The delegate admits exactly the member's notes it opened under the tracking row's sealed key.
    let notes = deposited
        .into_iter()
        .map(|utxo| indexed_note(utxo, member, env, env.tree))
        .collect::<Result<Vec<_>>>()?;
    let tracking_registry = policy_registry(relayed.ring, env)?.tracking;
    let client = env.client.as_async();
    let source = env.run(async {
        ResolvedSource::resolve(
            member_address,
            &TrackingEnrollment {
                rpc: client,
                tracking_registry,
                auditor: &relayed.auditor,
            },
        )
        .await
        .map_err(RingError::from)
    })?;
    let mut allowed = AllowedNullifiers::default();
    allowed.admit(&source, &notes)?;
    let transfer = AuthorityTransfer {
        exits: Vec::new(),
        withdrawals: Vec::new(),
        sources: vec![member_address.into()],
        payments: vec![AuthorityPayment {
            recipient: member_address.into(),
            mint: SOL_MINT.into(),
            amount: MOVED,
            tag: None,
        }],
    };

    let config = env.run(relayed.ring.require_config(env.client.as_async()))?;
    let quote = ring_rpc.quote(env, RelayOperation::Delegate)?;

    // The service opens the member's deposit under its enrolled key at its next backfill. Each
    // prepare spends the delegate's write bucket, a poll past its refill reads only the refusal.
    let refill = Duration::from_secs(60) / ClientRates::default().signed_writes.per_minute.get();
    let mut sent: Option<Instant> = None;
    let pending = wait_for("the service to open the enrolled note", || {
        if sent.is_some_and(|at| at.elapsed() < refill) {
            return Ok(Probe::NotYet);
        }
        sent = Some(Instant::now());
        let request = AuthorityTransferRequest::new(AuthorityTransferAttestation {
            target: ring_rpc.target,
            delegate: delegate.pubkey(),
            transfer: transfer.clone(),
        })
        .sign(&delegate, &spr_keypair::ViewingKey::new())?;
        let prepared = RequestedAuthorityTransfer {
            request,
            quote: &quote,
            config: &config,
            requester: zolana_ring_client::DelegateRequester::Ring(allowed.clone()),
            output_tree_id: env.tree_id(env.tree)?,
        }
        .prepare()?;
        Ok(match env.run(prepared.send(&ring_rpc.relay)) {
            Ok(RelaySent::SignMessage(pending)) => Probe::Ready(pending),
            Ok(RelaySent::Submitted(_)) => bail!("the delegate signs the move"),
            Err(error) => Probe::Retry(error.into()),
        })
    })?;
    let relay_id = pending.relay_id().clone();
    env.run(pending.sign(&ring_rpc.relay, &delegate))?;

    let signature = ring_rpc.confirmed(env, &relay_id)?;
    assert_eq!(
        relayed.recovered(member, signature)?,
        [MOVED, DEPOSIT - MOVED],
        "the move pays one note and returns the change"
    );
    Ok(())
}

#[test]
#[ignore = "zolana pins no ring merge keys"]
fn a_managed_merge_pass_settles_the_wallet_toward_its_target() -> Result<()> {
    let relayed = RelayedRing::register(Tier::policy(&EMPTY))?;
    let env = &relayed.env;
    let member = &env.sender.keypair;
    relayed.appoint(&env.funded_keypair()?)?;
    relayed.notes(member, 2).deposit()?;
    let ring_rpc = relayed.serve()?;
    let request = MergeSettingsRequest::new(MergeSettingsAttestation {
        target: ring_rpc.target,
        owner: member.pubkey(),
        settings: MergeSettings {
            mint: SOL_MINT.into(),
            target_note_count: 1,
            min_average_amount: 0,
        },
    })
    .sign(member)?;
    env.run(ring_rpc.relay.set_merge_settings(request))?;

    // A pass merges nothing until the backfill opens the deposits under the enrolled key.
    let sent = wait_for("a managed merge", || {
        let sent = ring_rpc.managed_merge_pass()?;
        Ok(if sent.is_empty() {
            Probe::NotYet
        } else {
            Probe::Ready(sent)
        })
    })?;

    let [relay_id] = <[RelayId; 1]>::try_from(sent).map_err(|_| anyhow!("one merge"))?;
    let signature = ring_rpc.confirmed(env, &relay_id)?;
    assert_eq!(relayed.recovered(member, signature)?, [2 * DEPOSIT]);
    Ok(())
}

struct RelayedRing {
    env: TestEnv,
    ring: CustomRing,
    auditor: X25519Keypair,
}

impl RelayedRing {
    fn register(tier: Tier) -> Result<Self> {
        let env = setup()?;
        let ring = CustomRing::new(custom_ring_program_id()?);
        let auditor = X25519Keypair::new();
        RegisterRing {
            ring,
            payer: &env.payer,
            auditor_pubkey: auditor.pubkey(),
            tier,
        }
        .send(&env.client)?;
        enroll_actors(&env, ring)?;
        Ok(Self { env, ring, auditor })
    }

    fn serve(&self) -> Result<RelayedRingRpc> {
        RingRpcSpec {
            env: &self.env,
            ring: self.ring.program_id(),
            auditor: self.auditor.clone(),
        }
        .serve_relayed()
    }

    fn notes<'a>(&'a self, owner: &'a ShieldedKeypair, count: usize) -> RingNotes<'a> {
        RingNotes {
            ring: self.ring,
            owner,
            amount: DEPOSIT,
            asset: DepositAsset::Sol,
            count,
            env: &self.env,
        }
    }

    fn deposit_spend(
        &self,
        owner: &ShieldedKeypair,
        payer: Address,
    ) -> Result<ConfidentialTransaction> {
        let env = &self.env;
        let [deposited] = <[Utxo; 1]>::try_from(self.notes(owner, 1).deposit()?)
            .map_err(|_| anyhow!("one deposited note"))?;
        Ok(ConfidentialTransaction::new_with_ring(
            vec![indexed_note(deposited, owner, env, env.tree)?],
            payer,
            self.ring.program_id(),
        )?
        .with_output_tree_id(env.tree_id(env.tree)?)?)
    }

    fn appoint(&self, delegate: &Keypair) -> Result<()> {
        EnrolledDelegate {
            ring: self.ring,
            delegate,
            members: &[&self.env.sender.keypair],
        }
        .set(&self.env)
    }

    fn recovered(&self, owner: &ShieldedKeypair, signature: Signature) -> Result<Vec<u64>> {
        let env = &self.env;
        custom_ring_cli::wait_for_indexed_transaction(&env.client, signature)?;
        let client = env.client.as_async();
        let address = owner.shielded_address()?;
        let recovery =
            RingRecovery::new(self.ring.program_id(), &self.auditor).for_member(SourceMember {
                address: &address,
                nullifier_key: &owner.nullifier_key,
            });
        let RecoveryStep::Complete(recovered) = env.client.block_on(recovery.run(
            client.indexer(),
            client.rpc(),
            &env.ring_assets()?,
        ))?
        else {
            bail!("the recovery paused at the page cap");
        };
        ensure!(recovered.unopened.is_empty(), "every note opens");
        let mut amounts: Vec<u64> = recovered
            .utxos
            .iter()
            .map(|held| held.utxo.amount)
            .collect();
        amounts.sort_unstable();
        Ok(amounts)
    }
}
