use super::*;

#[test]
fn an_outflow_limit_ring_bounds_each_transfer() -> Result<()> {
    const UNDER_THRESHOLD: u64 = 250_000_000;
    const OVER_THRESHOLD: u64 = 350_000_000;
    const OVER_CAP: u64 = 700_000_000;
    const DEPOSITS: [u64; 3] = [300_000_000, 400_000_000, 800_000_000];
    const _: () = assert!(UNDER_THRESHOLD <= LIMIT_COSIGN_ABOVE);
    const _: () = assert!(OVER_THRESHOLD > LIMIT_COSIGN_ABOVE && OVER_THRESHOLD <= LIMIT_CAP);
    const _: () = assert!(OVER_CAP > LIMIT_CAP);

    let env = setup()?;
    let rpc = env.client.rpc();
    let indexer = env.client.indexer();
    let ring_program = custom_ring_program_id()?;
    let ring = CustomRing::new(ring_program);
    let auditor = X25519Keypair::new();
    let auditor_pk = auditor.pubkey();
    let auditor_tag = auditor_view_tag(&auditor_pk);
    RegisterRing {
        ring,
        payer: &env.payer,
        auditor_pubkey: auditor_pk,
        tier: Tier::policy(&EMPTY),
    }
    .send(&env.client)?;
    enroll_actors(&env, ring)?;
    StorageRecords::mint_policy(
        ring,
        Member::asset(&Address::new_from_array(
            custom_ring_interface::SOL_ASSET_ADDRESS,
        ))?,
        zolana_ring_policy::MintPolicy {
            cap: LIMIT_CAP,
            cosign_above: LIMIT_COSIGN_ABOVE,
            ..Default::default()
        },
        &env,
    )
    .send()?;
    let sender = &env.sender.keypair;
    let sender_address = sender.shielded_address()?;
    let recipient = env.recipient.keypair.shielded_address()?;

    let mut utxos = Vec::with_capacity(DEPOSITS.len());
    for amount in DEPOSITS {
        let deposit = RingDeposit {
            ring,
            payer: sender,
            recipient: DepositRecipient::Confidential(sender_address),
            tree: env.tree,
            asset: DepositAsset::Sol,
            amount,
            cosigner: None,
            list_salt: None,
            tags: None,
        };
        let RingDepositReceipt { utxo, .. } = env.run(deposit.send(env.client.ring_client()))?;
        utxos.push(utxo);
    }
    let tree_id = env.tree_id(env.tree)?;
    let prepare = |input: Utxo, amount: u64| -> Result<ConfidentialTransaction> {
        let input = indexed_note(input, sender, &env, env.tree)?;
        let mut transfer =
            ConfidentialTransaction::new_with_ring(vec![input], sender.pubkey(), ring_program)?
                .with_output_tree_id(tree_id)?;
        transfer.transfer_sol(&recipient, amount)?;
        Ok(transfer)
    };
    let cosigner = Keypair::new();
    let prove = |transaction: ConfidentialTransaction| {
        let transfer = CustomRingTransfer::new(CustomRingTransferInput {
            ring,
            sender,
            nullifier_key: Some(&sender.nullifier_key),
            transaction,
        })
        .with_co_signer(cosigner.pubkey());
        env.run(transfer.prove(env.client.ring_client()))
    };

    // A send below the threshold lands with no approval.
    let proven = prove(prepare(utxos[0].clone(), UNDER_THRESHOLD)?)?;
    let instruction = proven.instruction()?;
    assert!(
        frame(&instruction, RingRail::Confidential)?
            .approval
            .is_empty(),
        "an under-threshold send asks nobody"
    );
    let signature = land(&env, instruction, sender, &[])?;
    wait_for_indexed_transaction(indexer, auditor_tag, signature);

    // Above the threshold the chain refuses the send until the co-signer signs.
    let cosign_admin = RingRoleKeys::of(&env.payer).cosign_admin;
    SendAs {
        rpc,
        payer: &env.payer,
        holder: &cosign_admin,
    }
    .send(&[zolana_ring_client::SetCoSigner {
        ring,
        payer: env.payer.pubkey(),
        authority: cosign_admin.pubkey(),
        signer: cosigner.pubkey(),
        scope: CoSignScope::APPROVE_OUTFLOW,
    }
    .instruction()?])?;
    let proven = prove(prepare(utxos[1].clone(), OVER_THRESHOLD)?)?;
    let instruction = proven.instruction()?;
    assert!(
        !frame(&instruction, RingRail::Confidential)?
            .approval
            .is_empty(),
        "an over-threshold send asks the co-signer"
    );
    assert_eq!(proven.co_signers, vec![cosigner.pubkey()]);
    let rejection =
        send_expecting_rejection(rpc, sender, without_signer(instruction, cosigner.pubkey()))?;
    Rejection::custom(CustomRingError::MissingCoSigner as u32)
        .at(0)
        .assert_client(&rejection);
    let signed = prove(prepare(utxos[1].clone(), OVER_THRESHOLD)?)?;
    let signature = land(&env, signed.instruction()?, sender, &[&cosigner])?;
    wait_for_indexed_transaction(indexer, auditor_tag, signature);

    // A single send above the cap is refused before any proof.
    match prove(prepare(utxos[2].clone(), OVER_CAP)?) {
        Err(RingError::OutflowCapExceeded {
            cap,
            charged_outflow,
            ..
        }) => {
            assert_eq!(cap, LIMIT_CAP);
            assert_eq!(charged_outflow, u128::from(OVER_CAP));
        }
        Err(other) => return Err(anyhow!("expected the cap refusal, got {other}")),
        Ok(_) => return Err(anyhow!("the capped send was proven")),
    }
    Ok(())
}

#[test]
fn a_relayer_pays_a_confidential_policy_transfer_its_owner_signs_in_the_proof() -> Result<()> {
    let env = setup()?;
    let ring_program = custom_ring_program_id()?;
    let ring = CustomRing::new(ring_program);
    let auditor = X25519Keypair::new();
    let auditor_tag = auditor_view_tag(&auditor.pubkey());
    RegisterRing {
        ring,
        payer: &env.payer,
        auditor_pubkey: auditor.pubkey(),
        tier: Tier::policy(&EMPTY),
    }
    .send(&env.client)?;
    enroll_actors(&env, ring)?;
    let sender = &env.sender.keypair;
    let deposit = RingDeposit {
        ring,
        payer: sender,
        recipient: DepositRecipient::Confidential(sender.shielded_address()?),
        tree: env.tree,
        asset: DepositAsset::Sol,
        amount: DEFAULT_DEPOSIT,
        cosigner: None,
        list_salt: None,
        tags: None,
    };
    let RingDepositReceipt { utxo, .. } = env.run(deposit.send(env.client.ring_client()))?;
    let relayer = &env.payer;
    let mut transaction = ConfidentialTransaction::new_with_ring(
        vec![indexed_note(utxo, sender, &env, env.tree)?],
        relayer.pubkey(),
        ring_program,
    )?
    .with_output_tree_id(env.tree_id(env.tree)?)?;
    transaction.transfer_sol(
        &env.recipient.keypair.shielded_address()?,
        DEFAULT_DEPOSIT / 2,
    )?;
    let transfer = CustomRingTransfer::new(CustomRingTransferInput {
        ring,
        sender,
        nullifier_key: Some(&sender.nullifier_key),
        transaction,
    })
    .with_in_proof_owner(&sender.signing_key);

    let proven = env.run(transfer.prove(env.client.ring_client()))?;

    assert!(
        proven.owner_signers().is_empty(),
        "the owner signs only in the proof"
    );
    let instruction = proven.instruction()?;
    assert_anonymous_spp_rail(&instruction, &sender.signing_key.pubkey().as_ed25519()?)?;
    let signature = land(&env, instruction, relayer, &[])?;
    wait_for_indexed_transaction(env.client.indexer(), auditor_tag, signature);
    Ok(())
}

#[test]
fn the_key_enrollment_lifecycle_ends_in_a_delegate_move() -> Result<()> {
    const SEND: u64 = DEFAULT_DEPOSIT / 4;

    let env = setup()?;
    let rpc = env.client.rpc();
    let indexer = env.client.indexer();
    let ring_program = custom_ring_program_id()?;
    let ring = CustomRing::new(ring_program);
    let auditor = X25519Keypair::new();
    let auditor_pk = auditor.pubkey();
    let auditor_tag = auditor_view_tag(&auditor_pk);
    RegisterRing {
        ring,
        payer: &env.payer,
        auditor_pubkey: auditor_pk,
        tier: Tier::policy(&EMPTY),
    }
    .send(&env.client)?;
    let member = &env.sender.keypair;
    // A keyed note needs its owner's tracking row.
    EnrollOwners {
        ring,
        owners: &[member],
        env: &env,
    }
    .send()?;
    let member_address = member.shielded_address()?;
    let deposit = |recipient: ShieldedAddress| RingDeposit {
        ring,
        payer: member,
        recipient: DepositRecipient::Confidential(recipient),
        tree: env.tree,
        asset: DepositAsset::Sol,
        amount: DEFAULT_DEPOSIT,
        cosigner: None,
        list_salt: None,
        tags: None,
    };
    let RingDepositReceipt { signature, utxo } =
        env.run(deposit(member_address).send(env.client.ring_client()))?;
    let input = indexed_note(utxo, member, &env, env.tree)?;
    // Recover the direct deposit before any transfer can disclose its
    // opening.
    assert_transaction_compute_units(
        rpc,
        &signature,
        "audited ring deposit",
        u64::from(compute_unit_limit(InstructionTag::Transfer)),
    )?;
    let recovery = RingRecovery::new(ring_program, &auditor).for_member(SourceMember {
        address: &member_address,
        nullifier_key: &member.nullifier_key,
    });
    let client = env.client.as_async();
    let RecoveryStep::Complete(deposited) =
        env.client
            .block_on(recovery.run(client.indexer(), client.rpc(), &env.ring_assets()?))?
    else {
        bail!("the recovery paused at the page cap");
    };
    assert!(deposited.unopened.is_empty());
    assert_eq!(deposited.utxos.len(), 1);
    assert_eq!(deposited.utxos[0].utxo, input.utxo);
    assert_eq!(deposited.utxos[0].utxo.amount, DEFAULT_DEPOSIT);

    let tree_id = env.tree_id(env.tree)?;
    let mut transfer =
        ConfidentialTransaction::new_with_ring(vec![input], member.pubkey(), ring_program)?
            .with_output_tree_id(tree_id)?;
    transfer.transfer_sol(&member_address, SEND)?;
    OwnerTransfer {
        ring,
        sender: member,
        prepared: transfer,
        interface_transfer_accounts: Vec::new(),
        auditor_tag,
        cosigner: None,
    }
    .send(&env)?;

    let nullifier_key = owner_leaf(&env, ring, member.pubkey())?
        .context("the member's leaf")?
        .nullifier_key(&auditor)?;
    assert_eq!(nullifier_key.pubkey()?, member_address.nullifier_pubkey);
    let tracking: custom_ring_interface::tracking::TrackingRegistry =
        fetch_state(env.client.rpc(), &policy_registry(ring, &env)?.tracking)?;
    assert_eq!(
        tracking.next_index(),
        2,
        "one enrolled member plus sentinel"
    );

    let delegate = Keypair::new();
    DelegateAppointment {
        ring,
        delegate: &delegate,
    }
    .send(&env)?;
    env.set_authority_rail(ring, AuthorityRail::Open)?;
    let recovery = RingRecovery::new(ring_program, &auditor).for_member(SourceMember {
        address: &member_address,
        nullifier_key: &nullifier_key,
    });
    let client = env.client.as_async();
    let RecoveryStep::Complete(recovered) =
        env.client
            .block_on(recovery.run(client.indexer(), client.rpc(), &env.ring_assets()?))?
    else {
        bail!("the recovery paused at the page cap");
    };
    assert!(recovered.unopened.is_empty(), "every audited note opens");
    let mut amounts: Vec<u64> = recovered
        .utxos
        .iter()
        .map(|held| held.utxo.amount)
        .collect();
    amounts.sort_unstable();
    assert_eq!(amounts, [SEND, DEFAULT_DEPOSIT - SEND]);
    let (moved, change): (Vec<_>, Vec<_>) = recovered
        .utxos
        .into_iter()
        .partition(|held| held.utxo.amount == SEND);
    let moved = moved.into_iter().next().context("the sent note")?;
    let change = change.into_iter().next().context("the change note")?;
    let pay = |to: &ShieldedAddress| -> Result<ConfidentialTransaction> {
        let mut transfer = ConfidentialTransaction::new_with_ring(
            vec![change.clone()],
            member.pubkey(),
            ring_program,
        )?
        .with_output_tree_id(tree_id)?;
        transfer.transfer_sol(to, 1)?;
        Ok(transfer)
    };

    // Any nonzero key passes the key checks and stops at the prover, the literal zero key is refused before it.
    let unreachable = env.client_with(|| {
        AsyncProverClient::new("http://127.0.0.1:1".to_owned())
            .with_proof_data_source(ProofDataSource::Client)
    });
    let refused = |to: &ShieldedAddress| -> Result<RingError> {
        let transfer = CustomRingTransfer::new(CustomRingTransferInput {
            ring,
            sender: member,
            nullifier_key: Some(&member.nullifier_key),
            transaction: pay(to)?,
        });
        unreachable
            .block_on(transfer.prove(unreachable.ring_client()))
            .err()
            .context("a refused output key")
    };
    let recipient_slot = usize::try_from(RECIPIENT_SLOT)?;
    let unregistered = env.recipient.keypair.shielded_address()?;
    match refused(&unregistered)? {
        RingError::Client(_) => {}
        other => bail!("expected the unreachable prover, got {other}"),
    }
    match refused(&ShieldedAddress {
        nullifier_pubkey: [0; 32],
        ..unregistered
    })? {
        RingError::RecipientLiteralZeroKey { slot_index } => {
            assert_eq!(slot_index, recipient_slot)
        }
        other => bail!("expected RecipientLiteralZeroKey, got {other}"),
    }
    // An enrolled owner holds a key, the zero key never pays it.
    match refused(&ShieldedAddress {
        nullifier_pubkey: ZERO_NULLIFIER_PUBKEY,
        ..member_address
    })? {
        RingError::EnrolledRecipientAtZeroKey { slot_index } => {
            assert_eq!(slot_index, recipient_slot)
        }
        other => bail!("expected EnrolledRecipientAtZeroKey, got {other}"),
    }
    let mismatched = ShieldedAddress {
        nullifier_pubkey: unregistered.nullifier_pubkey,
        ..member_address
    };
    assert_ne!(mismatched.nullifier_pubkey, ZERO_NULLIFIER_PUBKEY);
    assert_ne!(mismatched.nullifier_pubkey, member_address.nullifier_pubkey);
    match refused(&mismatched)? {
        RingError::Client(_) => {}
        other => bail!("expected the unreachable prover, got {other}"),
    }
    let RingDepositReceipt { signature, .. } =
        env.run(deposit(member_address).send(env.client.ring_client()))?;
    assert_transaction_compute_units(
        rpc,
        &signature,
        "enrolled audited deposit",
        u64::from(compute_unit_limit(InstructionTag::Transfer)),
    )?;

    // The delegate moves the enrolled member's note back to the member.
    let moved_nullifier = moved.nullifier;
    let proven = DelegateTransfer::new(DelegateTransferInput {
        ring,
        delegate: delegate.pubkey(),
        payer: env.payer.pubkey(),
        source: member_address,
        source_nullifier_key: &nullifier_key,
        inputs: vec![moved],
        outputs: vec![DelegateOutput {
            recipient: member_address,
            asset: SOL_MINT,
            amount: SEND,
            tag: Some(member_address.viewing_pubkey.u()),
        }],
    })
    .with_assets(&env.assets);
    let proven = env.run(proven.prove(env.client.ring_client()))?;
    let signature = land(&env, proven.instruction()?, &env.payer, &[&delegate])?;
    let indexed = wait_for_indexed_transaction(indexer, auditor_tag, signature);
    assert!(
        indexed.nullifiers.contains(&moved_nullifier),
        "the delegate spent the note"
    );
    let mut member_wallet = Wallet::new(member_address, env.assets.clone())?;
    WalletSync {
        wallet: &mut member_wallet,
        keys: member,
        assets: &env.ring_assets()?,
        transactions: std::slice::from_ref(&indexed),
    }
    .sync()?;
    assert_eq!(
        sorted_unspent_notes(&member_wallet),
        vec![(SOL_MINT, SEND, Some(ring_program))],
        "the delegate moved the registered member's note"
    );
    Ok(())
}

#[test]
fn delisted_asset_escape_applies_only_without_delegate() -> Result<()> {
    const ALLOWED_ASSETS: RuleTable = RuleTable::builder()
        .rule(Rule::require(Subject::Asset, ListId::Allow))
        .build();
    const NOTE_AMOUNT: u64 = 1_000_000_000;
    const DESTINATION_FUNDING: u64 = 1_000_000;

    let env = setup()?;
    let rpc = env.client.rpc();
    let indexer = env.client.indexer();
    let ring_program = custom_ring_program_id()?;
    let ring = CustomRing::new(ring_program);
    let auditor = X25519Keypair::new();
    let auditor_tag = auditor_view_tag(&auditor.pubkey());
    RegisterRing {
        ring,
        payer: &env.payer,
        auditor_pubkey: auditor.pubkey(),
        tier: Tier::policy(&ALLOWED_ASSETS),
    }
    .send(&env.client)?;
    enroll_actors(&env, ring)?;

    let sol_asset = Member::asset(&SOL_MINT)?;
    RegistryWrite {
        ring,
        list_id: ListId::Allow,
        member: sol_asset,
        present: true,
        env: &env,
    }
    .send()?;

    let sender = &env.sender.keypair;
    let recipient_address = env.recipient.keypair.shielded_address()?;
    let ring_notes = RingNotes {
        ring,
        owner: sender,
        amount: NOTE_AMOUNT,
        asset: DepositAsset::Sol,
        count: 3,
        env: &env,
    }
    .deposit()?;
    let mut notes = Vec::with_capacity(ring_notes.len());
    for utxo in ring_notes {
        notes.push(indexed_note(utxo, sender, &env, env.tree)?);
    }
    let default_note = DefaultRingDeposit {
        depositor: sender,
        tree: env.tree,
        asset: DepositAsset::Sol,
        amount: NOTE_AMOUNT,
    }
    .send(rpc, indexer, &env.assets)?
    .input_utxo(&env)?;
    wait_for_merkle_proof(indexer, env.tree, default_note.utxo_hash);

    let destination = Keypair::new().pubkey();
    env.fund(destination, DESTINATION_FUNDING)?;
    let dest_before = lamports(rpc, destination)?;

    RegistryWrite {
        ring,
        list_id: ListId::Allow,
        member: sol_asset,
        present: false,
        env: &env,
    }
    .send()?;

    let tree_id = env.tree_id(env.tree)?;
    let unreachable = env.client_with(|| {
        AsyncProverClient::new("http://127.0.0.1:1".to_owned())
            .with_proof_data_source(ProofDataSource::Client)
    });
    let expect_refusal = |transaction: ConfidentialTransaction,
                          settlements: Vec<TransactInterfaceTransferAccounts>|
     -> Result<()> {
        let transfer = CustomRingTransfer::new(CustomRingTransferInput {
            ring,
            sender,
            nullifier_key: Some(&sender.nullifier_key),
            transaction,
        })
        .with_interface_transfer_accounts(settlements);
        match unreachable.block_on(transfer.prove(unreachable.ring_client())) {
            Err(RingError::PolicyRuleUnsatisfied(_)) => Ok(()),
            Err(other) => bail!("expected PolicyRuleUnsatisfied, got {other}"),
            Ok(_) => bail!("expected PolicyRuleUnsatisfied, transfer was proven"),
        }
    };
    let build_full_exit = |note: WalletUtxo| -> Result<ConfidentialTransaction> {
        let mut tx =
            ConfidentialTransaction::new_with_ring(vec![note], sender.pubkey(), ring_program)?
                .with_output_tree_id(tree_id)?;
        tx.transfer_with_ring(&recipient_address, Mint::SOL, NOTE_AMOUNT, None)?;
        Ok(tx)
    };
    let build_full_withdrawal = |note: WalletUtxo| -> Result<(
        ConfidentialTransaction,
        Vec<TransactInterfaceTransferAccounts>,
    )> {
        let mut tx =
            ConfidentialTransaction::new_with_ring(vec![note], env.payer.pubkey(), ring_program)?
                .with_output_tree_id(tree_id)?;
        let settlement = tx.withdraw_to(SOL_MINT, NOTE_AMOUNT, destination, None)?;
        Ok((tx, vec![settlement]))
    };

    let mut ring_output = ConfidentialTransaction::new_with_ring(
        vec![notes[0].clone()],
        sender.pubkey(),
        ring_program,
    )?
    .with_output_tree_id(tree_id)?;
    ring_output.transfer_sol(&recipient_address, NOTE_AMOUNT / 2)?;
    expect_refusal(ring_output, Vec::new())?;

    let mut partial_withdrawal = ConfidentialTransaction::new_with_ring(
        vec![notes[0].clone()],
        sender.pubkey(),
        ring_program,
    )?
    .with_output_tree_id(tree_id)?;
    let partial_settlement =
        partial_withdrawal.withdraw_to(SOL_MINT, NOTE_AMOUNT / 2, destination, None)?;
    expect_refusal(partial_withdrawal, vec![partial_settlement])?;

    expect_refusal(build_full_exit(default_note)?, Vec::new())?;

    let exit_tx = build_full_exit(notes[0].clone())?;
    let exit_proven = env.run(
        CustomRingTransfer::new(CustomRingTransferInput {
            ring,
            sender,
            nullifier_key: Some(&sender.nullifier_key),
            transaction: exit_tx,
        })
        .prove(env.client.ring_client()),
    )?;
    let exit_sig = land(&env, exit_proven.instruction()?, sender, &[])?;
    wait_for_indexed_transaction(indexer, auditor_tag, exit_sig);

    let (withdraw_tx, withdraw_settlements) = build_full_withdrawal(notes[1].clone())?;
    let withdraw_proven = env.run(
        CustomRingTransfer::new(CustomRingTransferInput {
            ring,
            sender,
            nullifier_key: Some(&sender.nullifier_key),
            transaction: withdraw_tx,
        })
        .with_interface_transfer_accounts(withdraw_settlements)
        .prove(env.client.ring_client()),
    )?;
    let withdraw_sig = land(&env, withdraw_proven.instruction()?, &env.payer, &[sender])?;
    wait_for_indexed_transaction(indexer, auditor_tag, withdraw_sig);
    assert_eq!(lamports(rpc, destination)?, dest_before + NOTE_AMOUNT);

    let delegate = Keypair::new();
    DelegateAppointment {
        ring,
        delegate: &delegate,
    }
    .send(&env)?;
    assert_eq!(
        policy_registry(ring, &env)?.delegate(),
        Some(&delegate.pubkey())
    );

    let (blocked_withdraw, blocked_settlements) = build_full_withdrawal(notes[2].clone())?;
    expect_refusal(blocked_withdraw, blocked_settlements)?;
    expect_refusal(build_full_exit(notes[2].clone())?, Vec::new())?;

    let unauthorized = send_expecting_rejection(
        rpc,
        &env.payer,
        zolana_ring_client::RevokeDelegate {
            ring,
            authority: env.payer.pubkey(),
        }
        .instruction(),
    )?;
    Rejection::custom(CustomRingError::UnauthorizedAuthority as u32)
        .at(0)
        .assert_client(&unauthorized);

    let admin = RingRoleKeys::of(&env.payer).admin;
    SendAs {
        rpc,
        payer: &env.payer,
        holder: &admin,
    }
    .send(&[zolana_ring_client::RevokeDelegate {
        ring,
        authority: admin.pubkey(),
    }
    .instruction()])?;
    assert_eq!(policy_registry(ring, &env)?.delegate(), None);

    let disabled = RejectedTransact {
        payer: &env.payer,
        signers: &[&admin],
        instruction: zolana_ring_client::RevokeDelegate {
            ring,
            authority: admin.pubkey(),
        }
        .instruction(),
    }
    .send(rpc)?;
    Rejection::custom(CustomRingError::DelegateDisabled as u32)
        .at(0)
        .assert_client(&disabled);

    let (restored_tx, restored_settlements) = build_full_withdrawal(notes[2].clone())?;
    let restored_proven = env.run(
        CustomRingTransfer::new(CustomRingTransferInput {
            ring,
            sender,
            nullifier_key: Some(&sender.nullifier_key),
            transaction: restored_tx,
        })
        .with_interface_transfer_accounts(restored_settlements)
        .prove(env.client.ring_client()),
    )?;
    let restored_sig = land(&env, restored_proven.instruction()?, &env.payer, &[sender])?;
    wait_for_indexed_transaction(indexer, auditor_tag, restored_sig);
    assert_eq!(lamports(rpc, destination)?, dest_before + 2 * NOTE_AMOUNT);
    Ok(())
}

#[test]
fn private_allow_addition_preserves_root_history_while_denies_and_revokes_wipe_it() -> Result<()> {
    let env = setup()?;
    let ring = CustomRing::new(custom_ring_program_id()?);
    RegisterRing {
        ring,
        payer: &env.payer,
        auditor_pubkey: X25519Keypair::new().pubkey(),
        tier: Tier::policy(&EMPTY),
    }
    .send(&env.client)?;
    enroll_actors(&env, ring)?;
    let records_address = policy_registry(ring, &env)?.records;
    let read_records = || -> Result<custom_ring_interface::storage::StorageRegistry> {
        Ok(fetch_state(env.client.rpc(), &records_address)?)
    };
    let rev0_root = read_records()?.newest().hash;
    let sender = &env.sender.keypair;
    let recipient = &env.recipient.keypair;

    custom_ring_test_validator::policy::PrivateListWrites {
        ring,
        list_id: ListId::PrivateAllow,
        owners: &[sender],
        present: true,
        env: &env,
    }
    .send()?;
    let state = read_records()?;
    assert_eq!(state.newest().revision.value(), 1);
    assert_eq!(state.roots[1].hash, rev0_root);
    assert_eq!(state.roots[1].revision.value(), 0);
    assert_ne!(state.roots[1].expires_at(), 0);

    custom_ring_test_validator::policy::PrivateListWrites {
        ring,
        list_id: ListId::PrivateAllow,
        owners: &[sender],
        present: false,
        env: &env,
    }
    .send()?;
    let state = read_records()?;
    assert_eq!(state.newest().revision.value(), 2);
    assert_eq!(state.roots[1].hash, [0; 32]);

    custom_ring_test_validator::policy::PrivateListWrites {
        ring,
        list_id: ListId::PrivateAllow,
        owners: &[sender],
        present: true,
        env: &env,
    }
    .send()?;
    let state = read_records()?;
    assert_eq!(state.newest().revision.value(), 3);
    assert_ne!(state.roots[1].hash, [0; 32]);
    assert_eq!(state.roots[1].revision.value(), 2);

    custom_ring_test_validator::policy::PrivateListWrites {
        ring,
        list_id: ListId::PrivateBlock,
        owners: &[recipient],
        present: true,
        env: &env,
    }
    .send()?;
    let state = read_records()?;
    assert_eq!(state.newest().revision.value(), 4);
    assert_eq!(state.roots[1].hash, [0; 32]);

    custom_ring_test_validator::policy::PrivateListWrites {
        ring,
        list_id: ListId::PrivateAllow,
        owners: &[recipient],
        present: true,
        env: &env,
    }
    .send()?;
    let state = read_records()?;
    assert_eq!(state.newest().revision.value(), 5);
    assert_ne!(state.roots[1].hash, [0; 32]);
    assert_eq!(state.roots[1].revision.value(), 4);

    custom_ring_test_validator::policy::PrivateListWrites {
        ring,
        list_id: ListId::PrivateFrozen,
        owners: &[recipient],
        present: true,
        env: &env,
    }
    .send()?;
    let state = read_records()?;
    assert_eq!(state.newest().revision.value(), 6);
    assert_eq!(state.roots[1].hash, [0; 32]);
    Ok(())
}
