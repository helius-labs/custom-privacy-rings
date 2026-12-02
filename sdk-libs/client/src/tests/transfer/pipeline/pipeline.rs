//! A child of `pipeline`, every rail stages and assembles through its private items.

use custom_ring_interface::{CustomRingError, RingMode, RingRail, RingTransactData};
use solana_address::Address;
use spl_token_2022_interface::pod::{PodAccount, PodCOption};
use spr_client::ClientError;
use spr_hasher::primitives::is_canonical_bn254_scalar_be;
use spr_interface::{
    instruction::instruction_data::transact::OwnerTag, pda, SPL_TOKEN_ACCOUNT_INITIALIZED,
    SPL_TOKEN_PROGRAM_ID, ZERO_NULLIFIER_PUBKEY,
};
use spr_keypair::{PublicKey, ShieldedAddress, ShieldedKeypair};
use spr_program::instruction::{TransactSolTransferAccounts, TransactSplWithdrawalAccounts};
use spr_transaction::{
    instructions::transact::ConfidentialTransaction, AssetRegistry, Mint, WalletUtxo,
};
use zolana_ring_keys::bootstrap_slot_tag;
use zolana_ring_keys::ring_body_output;
use zolana_ring_keys::RingAddress;
use zolana_ring_transaction::{decrypt_recipient_output, RingDelivery};

use super::*;
use crate::{
    client::RingClient,
    tests::support::{
        account, empty, fresh_wallet_tags, pinned_request, ring, ring_utxo, zero_key, Chain,
        RingSettings, TREE_ID,
    },
    AnonymousExitRefusal, ApprovalEncode,
};

fn anonymous() -> RingSettings {
    RingSettings::new(RingMode::Anonymous)
}

/// An audit-only anonymous ring whose records enroll every owner, delivery reads them on every rail.
fn enrolled(owners: &[&ShieldedKeypair]) -> Chain {
    let owners: Vec<(&ShieldedKeypair, u64)> = owners.iter().map(|owner| (*owner, 0)).collect();
    Chain::ring(anonymous()).with_records(crate::tests::support::Registry::new(&owners))
}

fn ring_transaction(utxos: Vec<WalletUtxo>) -> ConfidentialTransaction {
    paid_ring_transaction(utxos, crate::tests::support::payer())
}

fn paid_ring_transaction(utxos: Vec<WalletUtxo>, payer: Address) -> ConfidentialTransaction {
    ConfidentialTransaction::new_with_ring(utxos, payer, ring().program_id()).unwrap()
}

fn owner_transfer(
    sender: &ShieldedKeypair,
    transaction: ConfidentialTransaction,
) -> CustomRingTransfer<'_> {
    CustomRingTransfer::new(CustomRingTransferInput {
        ring: ring(),
        sender,
        nullifier_key: Some(&sender.nullifier_key),
        transaction,
    })
}

fn ring_address(owner: &ShieldedKeypair) -> RingAddress {
    RingAddress {
        recipient: owner.shielded_address().unwrap(),
        ring_program_id: ring().program_id(),
    }
}

fn own_reply(sender: &ShieldedKeypair) -> zolana_ring_transaction::SenderMemo {
    let address = sender.shielded_address().unwrap();
    zolana_ring_transaction::SenderMemo {
        viewing_key: address.viewing_pubkey,
        owner_key: address.signing_pubkey.as_ed25519().unwrap(),
        nullifier_pk: address.nullifier_pubkey,
        data: spr_transaction::Data::default(),
    }
}

fn payment(to: &RingAddress, amount: u64) -> AnonymousPayment {
    AnonymousPayment {
        to: to.clone(),
        asset: Mint::SOL,
        amount,
        reply: None,
        data: crate::UtxoData::default(),
        request_tag: None,
    }
}

async fn stage_anonymous<'a>(
    transfer: &'a AnonymousTransfer<'a>,
    chain: &Chain,
) -> Result<Staged<'a>, RingError> {
    let config = ring().require_config(chain).await?;
    transfer.rail.stage(chain, &config).await
}

async fn exit_owner(
    transfer: AnonymousTransfer<'_>,
    named: Option<Address>,
    chain: Chain,
) -> Result<(), RingError> {
    let transfer = match named {
        Some(owner) => transfer.with_exit_token_owner(owner),
        None => transfer,
    };
    match stage_anonymous(&transfer, &chain).await?.spend {
        Spend::Anonymous(_) => Ok(()),
        Spend::Owner(_) | Spend::InProofOwner(_) | Spend::PublicOwners | Spend::Delegate { .. } => {
            unreachable!("an anonymous ring stages its rail")
        }
    }
}

fn token_state(mint: Address, owner: Address) -> PodAccount {
    PodAccount {
        mint: mint.to_bytes().into(),
        owner: owner.to_bytes().into(),
        state: SPL_TOKEN_ACCOUNT_INITIALIZED,
        ..PodAccount::default()
    }
}

fn token_account(state: PodAccount) -> solana_account::Account {
    account(Address::new_from_array(SPL_TOKEN_PROGRAM_ID), &state)
}

#[tokio::test]
async fn an_anonymous_spl_exit_names_neither_the_hidden_owner_nor_a_second_key() {
    for program in [
        SPL_TOKEN_PROGRAM_ID,
        spr_interface::SPL_TOKEN_2022_PROGRAM_ID,
    ] {
        check_spl_exit(Address::new_from_array(program)).await;
    }
}

async fn check_spl_exit(token_program: Address) {
    let sender = &crate::tests::support::keypair(1);
    let hidden = Address::new_from_array(sender.signing_pubkey().as_ed25519().unwrap());
    let mint = Address::new_from_array([0x31; 32]);
    let stranger = Address::new_from_array([0x32; 32]);
    let other = Address::new_from_array([0x35; 32]);
    let stored = |state| account(token_program, &state);
    let destination = pda::associated_token_address_with_program(&stranger, &mint, &token_program);
    let associated = pda::associated_token_address_with_program(&hidden, &mint, &token_program);
    let chain = || Chain::ring(anonymous());
    let stage = |to: Address, named: Option<Address>, chain: Chain| {
        let mut transaction = ring_transaction(vec![ring_utxo(sender, Mint::new(mint, 2), 10, 0)]);
        transaction.withdraw(mint, 4, to).unwrap();
        let transfer = owner_transfer(sender, transaction)
            .with_interface_transfer_accounts(vec![
                TransactInterfaceTransferAccounts::SplWithdrawal(TransactSplWithdrawalAccounts {
                    mint,
                    spl_interface: pda::spl_interface(&mint),
                    user_token_account: to,
                    token_program,
                }),
            ])
            .with_anonymous_signer(&sender.signing_key);
        exit_owner(transfer, named, chain)
    };
    for (to, owner) in [
        (destination, hidden),
        (hidden, stranger),
        (associated, stranger),
    ] {
        let refused = stage(to, None, chain().with(to, stored(token_state(mint, owner)))).await;
        assert!(
            matches!(refused, Err(RingError::AnonymousExitLinksOwner(exit)) if exit == to),
            "{to} owned by {owner}"
        );
    }
    let key = PodCOption::some(stranger.to_bytes().into());
    for state in [
        PodAccount {
            delegate: key,
            ..token_state(mint, stranger)
        },
        PodAccount {
            close_authority: key,
            ..token_state(mint, stranger)
        },
    ] {
        assert!(matches!(
            stage(destination, None, chain().with(destination, stored(state))).await,
            Err(RingError::AnonymousExit(AnonymousExitRefusal::TokenAccountShared(exit))) if exit == destination
        ));
    }
    let foreign_mint = chain().with(destination, stored(token_state(stranger, stranger)));
    assert!(matches!(
        stage(destination, None, foreign_mint).await,
        Err(RingError::AnonymousExitTokenAccountInvalid(exit)) if exit == destination
    ));
    let keypair_address = Address::new_from_array([0x33; 32]);
    assert!(keypair_address.is_on_curve());
    let on_curve = chain().with(keypair_address, stored(token_state(mint, stranger)));
    assert!(matches!(
        stage(keypair_address, None, on_curve).await,
        Err(RingError::AnonymousExit(AnonymousExitRefusal::TokenAccountOnCurve(exit))) if exit == keypair_address
    ));
    let existing = || chain().with(destination, stored(token_state(mint, stranger)));
    for named in [None, Some(stranger)] {
        stage(destination, named, existing()).await.unwrap();
    }
    assert!(matches!(
        stage(destination, Some(other), existing()).await,
        Err(RingError::AnonymousExitNamedOwnerMismatch { token_account, named, owner })
            if token_account == destination && named == other && owner == stranger
    ));
    // The transaction creates the associated token account before SPP reads it.
    let minted = || chain().with(mint, empty(token_program));
    stage(destination, Some(stranger), minted()).await.unwrap();
    let prefunded = || minted().with(destination, empty(solana_sdk_ids::system_program::ID));
    stage(destination, Some(stranger), prefunded())
        .await
        .unwrap();
    for (named, chain) in [
        (None, prefunded()),
        (Some(other), prefunded()),
        (None, minted()),
        (Some(other), minted()),
        (Some(stranger), chain()),
    ] {
        assert!(matches!(
            stage(destination, named, chain).await,
            Err(RingError::AnonymousExitTokenAccountInvalid(exit)) if exit == destination
        ));
    }
    assert!(matches!(
        stage(associated, Some(hidden), minted()).await,
        Err(RingError::AnonymousExitLinksOwner(exit)) if exit == associated
    ));
}

/// Exits pay several destinations, the hidden owner at any of them is refused unless waived.
#[tokio::test]
async fn anonymous_exits_pay_several_destinations_and_each_answers_to_the_safeguard() {
    let sender = &crate::tests::support::keypair(1);
    let hidden = Address::new_from_array(sender.signing_pubkey().as_ed25519().unwrap());
    let mint = Address::new_from_array([0x31; 32]);
    let stranger = Address::new_from_array([0x32; 32]);
    let wallet = Address::new_from_array([0x34; 32]);
    let token_program = Address::new_from_array(SPL_TOKEN_PROGRAM_ID);
    let destination = pda::associated_token_address_with_program(&stranger, &mint, &token_program);
    let exits = |sol: Address| {
        let mut transaction = ring_transaction(vec![
            ring_utxo(sender, Mint::new(mint, 2), 10, 0),
            ring_utxo(sender, Mint::SOL, 10, 1),
        ]);
        transaction.withdraw(mint, 4, destination).unwrap();
        transaction.withdraw_sol(4, sol).unwrap();
        owner_transfer(sender, transaction)
            .with_interface_transfer_accounts(vec![
                TransactInterfaceTransferAccounts::SplWithdrawal(TransactSplWithdrawalAccounts {
                    mint,
                    spl_interface: pda::spl_interface(&mint),
                    user_token_account: destination,
                    token_program,
                }),
                TransactInterfaceTransferAccounts::Sol(TransactSolTransferAccounts {
                    recipient: sol,
                }),
            ])
            .with_anonymous_signer(&sender.signing_key)
    };
    let chain =
        Chain::ring(anonymous()).with(destination, token_account(token_state(mint, stranger)));
    stage_anonymous(&exits(wallet), &chain).await.unwrap();
    assert!(matches!(
        stage_anonymous(&exits(hidden), &chain).await,
        Err(RingError::AnonymousExitLinksOwner(exit)) if exit == hidden
    ));
    let accepted = exits(hidden).with_owner_exposure(OwnerExposure::Accepted);
    stage_anonymous(&accepted, &chain).await.unwrap();
}

/// SPP binds a SOL exit's recipient alone, a program owner, data or the hidden owner there is
/// refused before proving.
#[tokio::test]
async fn an_anonymous_sol_exit_leaves_to_a_wallet_other_than_the_hidden_owner() {
    let sender = &crate::tests::support::keypair(1);
    let hidden = Address::new_from_array(sender.signing_pubkey().as_ed25519().unwrap());
    let stage = |to: Address, named: Option<Address>, chain: Chain| {
        let mut transaction = ring_transaction(vec![ring_utxo(sender, Mint::SOL, 10, 0)]);
        transaction.withdraw_sol(4, to).unwrap();
        let transfer = owner_transfer(sender, transaction)
            .with_interface_transfer_accounts(vec![TransactInterfaceTransferAccounts::Sol(
                TransactSolTransferAccounts { recipient: to },
            )])
            .with_anonymous_signer(&sender.signing_key);
        exit_owner(transfer, named, chain)
    };
    assert!(matches!(
        stage(hidden, None, Chain::ring(anonymous())).await,
        Err(RingError::AnonymousExitLinksOwner(exit)) if exit == hidden
    ));
    let wallet = Address::new_from_array([0x34; 32]);
    let mut nonce = empty(Address::default());
    nonce.data = vec![0; 80];
    for held in [empty(Address::new_from_array(SPL_TOKEN_PROGRAM_ID)), nonce] {
        assert!(matches!(
            stage(wallet, None, Chain::ring(anonymous()).with(wallet, held)).await,
            Err(RingError::AnonymousExit(AnonymousExitRefusal::AccountHasData(exit))) if exit == wallet
        ));
    }
    for chain in [
        Chain::ring(anonymous()),
        Chain::ring(anonymous()).with(wallet, empty(Address::default())),
    ] {
        stage(wallet, None, chain).await.unwrap();
    }
    assert!(matches!(
        stage(wallet, Some(wallet), Chain::ring(anonymous())).await,
        Err(RingError::AnonymousExitTokenOwnerWithoutSplExit)
    ));
}

#[test]
fn a_payment_to_another_rings_address_is_refused() {
    let sender = &crate::tests::support::keypair(1);
    let foreign = RingAddress {
        ring_program_id: Address::new_from_array([43; 32]),
        ..ring_address(&crate::tests::support::keypair(2))
    };
    let transaction = ring_transaction(vec![ring_utxo(sender, Mint::SOL, 10, 0)]);
    assert!(matches!(
        owner_transfer(sender, transaction)
            .with_anonymous_signer(&sender.signing_key)
            .with_payment(payment(&foreign, 3)),
        Err(RingError::ForeignRingAddress { address, ring: paid })
            if address == foreign.ring_program_id && paid == ring().program_id()
    ));
}

/// The published owner tag and recipient body of every slot, `None` on an exit.
fn published<'s>(staged: &'s Staged<'_>) -> Vec<([u8; 32], Option<&'s [u8]>)> {
    staged
        .proof_inputs
        .external_data
        .outputs
        .iter()
        .map(|output| {
            let OwnerTag::Inline(tag) = output.owner_tag else {
                panic!("an anonymous slot is tagged inline, {:?}", output.owner_tag);
            };
            let body = output
                .data
                .as_deref()
                .and_then(|data| ring_body_output(data).map(|(body, _)| body));
            (tag, body)
        })
        .collect()
}

fn slot_secret(
    staged: &Staged<'_>,
    reader: &ShieldedKeypair,
    slot: usize,
) -> zolana_ring_keys::SlotSecret {
    let external = &staged.proof_inputs.external_data;
    let tx_viewing_pk = spr_keypair::X25519Pubkey::from_bytes(external.tx_viewing_pk).unwrap();
    zolana_ring_keys::DeliveredSlot {
        agreement: &reader.viewing_key.ecdh(&tx_viewing_pk).unwrap(),
        tx_viewing_pk: tx_viewing_pk.as_bytes(),
        recipient_viewing_pk: reader.viewing_pubkey().as_bytes(),
        salt: &external.salt,
        output_index: slot as u32,
        first_nullifier: &staged.proof_inputs.input_utxos[0].nullifier(),
    }
    .secret()
    .unwrap()
}

fn payment_at(
    staged: &Staged<'_>,
    reader: &ShieldedKeypair,
    position: usize,
) -> zolana_ring_transaction::DecryptedRecipientOutput {
    let body = published(staged)[position].1.expect("a recipient body");
    let form = zolana_ring_transaction::BodyForm::from_outputs(&staged.proof_inputs.output_utxos)
        .unwrap()
        .records;
    decrypt_recipient_output(body, &slot_secret(staged, reader, position), form).unwrap()
}

/// One change slot leads under the sender tag, a payment takes its request tag or its recipient's bootstrap tag, each slot opens under its party's key.
#[tokio::test]
async fn an_anonymous_transfer_publishes_each_slot_under_its_tag() {
    use crate::tests::support::keypair;
    use custom_ring_interface::stream::slot_tag;
    let sender = &keypair(1);
    let bootstrap = keypair(2);
    let requester = keypair(3);
    let usdc = Mint::new(Address::new_from_array([0x31; 32]), 2);
    let requested = [0x5a; 32];
    let tags = fresh_wallet_tags(sender);
    let transfer = |tags: Option<crate::TransferTags>| {
        let transaction = ring_transaction(vec![
            ring_utxo(sender, usdc, 10, 0),
            ring_utxo(sender, Mint::SOL, 10, 1),
        ]);
        let transfer =
            owner_transfer(sender, transaction).with_anonymous_signer(&sender.signing_key);
        let transfer = match tags {
            Some(tags) => transfer.with_tags(tags),
            None => transfer,
        };
        transfer
            .with_payment(AnonymousPayment {
                asset: usdc,
                ..payment(&ring_address(&bootstrap), 3)
            })
            .unwrap()
            .with_payment(AnonymousPayment {
                request_tag: Some(requested),
                ..payment(&ring_address(&requester), 2)
            })
            .unwrap()
            .with_shape(spr_client::Shape::IN2_OUT8)
            .unwrap()
    };
    let chain = Chain::ring(anonymous());
    let (unselected, selected) = (transfer(None), transfer(Some(tags.clone())));
    let unselected = stage_anonymous(&unselected, &chain).await.unwrap();
    let staged = stage_anonymous(&selected, &chain).await.unwrap();
    let outputs = &staged.proof_inputs.output_utxos;
    let sender_address = sender.shielded_address().unwrap();
    assert_eq!(
        outputs[..2]
            .iter()
            .map(|output| (output.owner_address, output.asset, output.amount))
            .collect::<Vec<_>>(),
        [
            (Some(sender_address), usdc, 7),
            (Some(sender_address), Mint::SOL, 8)
        ]
    );
    let slots = published(&staged);
    assert_eq!(slots[0].0, tags.sender(), "change publishes the sender tag");
    assert_ne!(slots[1].0, tags.sender(), "one slot alone carries it");
    assert_eq!(
        slots[2].0,
        bootstrap_slot_tag(bootstrap.viewing_pubkey().u())
    );
    assert_eq!(slots[3].0, slot_tag(requested));
    let without = published(&unselected);
    assert_ne!(
        without[0].0,
        tags.sender(),
        "the sender tag needs a selection"
    );
    assert_eq!(
        [without[2].0, without[3].0],
        [slots[2].0, slots[3].0],
        "a payment's tag needs none"
    );
    assert!(slots.iter().all(|(_, body)| body.is_some()));
    for (tag, _) in &slots {
        assert!(is_canonical_bn254_scalar_be(tag), "a tag is a field value");
    }
    let opened = |reader, position| {
        let record = payment_at(&staged, reader, position).record;
        (record.mint, record.amount)
    };
    assert_eq!(opened(sender, 0), (usdc.asset.to_bytes(), 7));
    assert_eq!(opened(sender, 1), (Mint::SOL.asset.to_bytes(), 8));
    assert_eq!(opened(&bootstrap, 2), (usdc.asset.to_bytes(), 3));
    assert_eq!(opened(&requester, 3), (Mint::SOL.asset.to_bytes(), 2));
}

#[tokio::test]
async fn a_transfer_returning_nothing_leads_with_a_zero_sol_change() {
    use crate::tests::support::keypair;
    let sender = &keypair(1);
    let paid = ring_address(&keypair(2));
    let transfer = owner_transfer(
        sender,
        ring_transaction(vec![ring_utxo(sender, Mint::SOL, 10, 0)]),
    )
    .with_anonymous_signer(&sender.signing_key)
    .with_payment(payment(&paid, 10))
    .unwrap();
    let staged = stage_anonymous(&transfer, &Chain::ring(anonymous()))
        .await
        .unwrap();
    let leading = &staged.proof_inputs.output_utxos[0];
    assert_eq!(
        (leading.owner_address, leading.asset, leading.amount),
        (Some(sender.shielded_address().unwrap()), Mint::SOL, 0)
    );
    assert_eq!(payment_at(&staged, sender, 0).record.amount, 0);
    assert_eq!(payment_at(&staged, &keypair(2), 1).record.amount, 10);
}

/// SPP publishes the hidden owner's key beside a default-ring spend, the preview sizes it.
#[tokio::test]
async fn a_default_ring_spend_previews_the_hidden_owners_published_key() {
    let sender = &crate::tests::support::keypair(1);
    let paid = ring_address(&crate::tests::support::keypair(2));
    let entry = crate::tests::support::wallet(
        spr_transaction::Utxo {
            owner: sender.signing_pubkey(),
            asset: Mint::SOL,
            amount: 10,
            blinding: spr_keypair::random_blinding(),
            ring_program_id: None,
            data: spr_transaction::Data::default(),
        },
        &sender.nullifier_key,
        TREE_ID,
        0,
    );
    let transfer = owner_transfer(sender, ring_transaction(vec![entry]))
        .with_anonymous_signer(&sender.signing_key)
        .with_tags(fresh_wallet_tags(sender))
        .with_payment(payment(&paid, 4))
        .unwrap();
    let unwitnessed = transfer
        .frame(&enrolled(&[sender, &crate::tests::support::keypair(2)]).client())
        .await
        .unwrap();
    let instruction = unwitnessed.instruction().unwrap();
    let parsed = RingTransactData::parse(&instruction.data[1..], RingRail::Anonymous).unwrap();
    let RailAuthorization::AnonymousHidden(hidden) = parsed.data().authorization else {
        panic!("a hidden owner's frame");
    };
    assert_eq!(
        hidden.default_owner_tag,
        Some(sender.signing_pubkey().as_ed25519().unwrap())
    );
}

struct MoveSender<'a> {
    sender: &'a ShieldedKeypair,
    payer: Address,
}

impl<'a> MoveSender<'a> {
    fn anonymous_move(
        &self,
        utxos: &'a [WalletUtxo],
        payments: Vec<RingPayment>,
    ) -> AnonymousMove<'a> {
        AnonymousMove {
            ring: ring(),
            sender: self.sender,
            nullifier_key: &self.sender.nullifier_key,
            signer: &self.sender.signing_key,
            payer: self.payer,
            utxos,
            asset: Mint::SOL,
            payments,
            entry: EntrySpend::Allow,
            co_signer: None,
            tags: None,
        }
    }
}

fn default_ring_utxo(owner: &ShieldedKeypair, amount: u64, leaf: u64) -> WalletUtxo {
    crate::tests::support::wallet(
        spr_transaction::Utxo {
            owner: owner.signing_pubkey(),
            asset: Mint::SOL,
            amount,
            blinding: spr_keypair::random_blinding(),
            ring_program_id: None,
            data: spr_transaction::Data::default(),
        },
        &owner.nullifier_key,
        TREE_ID,
        leaf,
    )
}

#[tokio::test]
async fn an_entry_without_the_sender_tag_is_refused() {
    use crate::tests::support::{keypair, payer};
    let sender = &keypair(1);
    let payee = keypair(2);
    let paid = ring_address(&payee);
    let utxos = [default_ring_utxo(sender, 10, 0)];
    let entry = || {
        owner_transfer(sender, ring_transaction(utxos.to_vec()))
            .with_anonymous_signer(&sender.signing_key)
            .with_payment(payment(&paid, 4))
            .unwrap()
    };
    let chain = enrolled(&[sender, &payee]);
    let untagged = entry();
    assert!(matches!(
        stage_anonymous(&untagged, &chain).await,
        Err(RingError::SenderTagRequired)
    ));
    let tags = fresh_wallet_tags(sender);
    let tagged = entry().with_tags(tags.clone());
    let staged = stage_anonymous(&tagged, &chain).await.unwrap();
    let slots = published(&staged);
    assert_eq!(slots[0].0, tags.sender());
    assert_eq!(slots[1].0, bootstrap_slot_tag(payee.viewing_pubkey().u()));

    let owner = MoveSender {
        sender,
        payer: payer(),
    };
    let selection = owner
        .anonymous_move(&utxos, vec![RingPayment::new(paid.clone(), 4)])
        .select(&chain.client())
        .await;
    assert!(matches!(selection, Err(RingError::SenderTagRequired)));
}

/// Tags of another key leave the entry's change under a random tag the sender's sync never lists.
#[tokio::test]
async fn an_entry_tagged_under_another_key_is_refused() {
    use crate::tests::support::keypair;
    let (sender, payee) = (keypair(1), keypair(2));
    let transfer = owner_transfer(
        &sender,
        ring_transaction(vec![default_ring_utxo(&sender, 10, 0)]),
    )
    .with_anonymous_signer(&sender.signing_key)
    .with_tags(fresh_wallet_tags(&payee))
    .with_payment(payment(&ring_address(&payee), 4))
    .unwrap();
    let staged = stage_anonymous(&transfer, &enrolled(&[&sender, &payee]))
        .await
        .map(drop);
    assert!(
        matches!(staged, Err(RingError::SenderTagRequired)),
        "{staged:?}"
    );
}

#[tokio::test]
async fn an_entry_beside_a_co_owners_ring_note_needs_the_sender_tag() {
    use crate::tests::support::keypair;
    let (sender, payee, co_owner) = (keypair(1), keypair(2), keypair(3));
    let chain = enrolled(&[&sender, &payee, &co_owner]);
    let mixed = || {
        owner_transfer(
            &sender,
            ring_transaction(vec![
                default_ring_utxo(&sender, 10, 0),
                ring_utxo(&co_owner, Mint::SOL, 10, 1),
            ]),
        )
        .with_anonymous_signer(&sender.signing_key)
        .with_co_owner(CoOwner {
            owner: co_owner
                .shielded_address()
                .unwrap()
                .solana_address()
                .unwrap(),
            nullifier_key: &co_owner.nullifier_key,
        })
        .with_payment(payment(&ring_address(&payee), 4))
        .unwrap()
    };
    let untagged = stage_anonymous(&mixed(), &chain).await.map(drop);
    assert!(
        matches!(untagged, Err(RingError::SenderTagRequired)),
        "{untagged:?}"
    );
    stage_anonymous(&mixed().with_tags(fresh_wallet_tags(&sender)), &chain)
        .await
        .unwrap();
}

#[tokio::test]
async fn an_own_data_note_beside_change_publishes_the_sender_tag_once() {
    use crate::tests::support::keypair;
    let sender = &keypair(1);
    let tags = fresh_wallet_tags(sender);
    let own = AnonymousPayment {
        data: crate::UtxoData {
            ring_data_hash: None,
            application: Some(crate::ApplicationData {
                hash: [4; 32],
                bytes: b"app".to_vec(),
            }),
        },
        ..payment(&ring_address(sender), 4)
    };
    let transfer = owner_transfer(
        sender,
        ring_transaction(vec![ring_utxo(sender, Mint::SOL, 10, 0)]),
    )
    .with_anonymous_signer(&sender.signing_key)
    .with_tags(tags.clone())
    .with_payment(own)
    .unwrap();
    let staged = stage_anonymous(&transfer, &Chain::ring(anonymous()))
        .await
        .unwrap();
    let address = sender.shielded_address().unwrap();
    let own: Vec<bool> = staged
        .proof_inputs
        .output_utxos
        .iter()
        .zip(published(&staged))
        .filter(|(output, _)| output.owner_address == Some(address))
        .map(|(_, (tag, _))| tag == tags.sender())
        .collect();
    assert_eq!(own.len(), 2);
    assert_eq!(own.iter().filter(|tagged| **tagged).count(), 1);
}

#[tokio::test]
async fn an_anonymous_move_stops_at_the_widest_inline_class() {
    use crate::tests::support::{keypair, payer};
    let sender = keypair(1);
    let paid = ring_address(&keypair(2));
    let client = enrolled(&[&sender, &keypair(2)]).client();
    let utxos: Vec<WalletUtxo> = (0..60)
        .map(|leaf| ring_utxo(&sender, Mint::SOL, 1, leaf))
        .collect();
    let owner = MoveSender {
        sender: &sender,
        payer: payer(),
    };
    let pay = |amount| owner.anonymous_move(&utxos, vec![RingPayment::new(paid.clone(), amount)]);
    assert!(pay(32).select(&client).await.is_ok());
    assert!(matches!(
        pay(33).select(&client).await,
        Err(RingError::Transaction(
            spr_transaction::TransactionError::SpendNeedsMerge {
                amount: 33,
                max_inputs: 32,
            }
        ))
    ));
}

/// Five payments and the change pad to 8 outputs, six inputs take the next SPP shape there.
#[tokio::test]
async fn an_anonymous_move_of_eight_outputs_takes_more_than_five_inputs() {
    use crate::tests::support::{keypair, payer};
    let sender = keypair(1);
    let recipients: Vec<ShieldedKeypair> = (10..15).map(keypair).collect();
    let enrolled_owners: Vec<&ShieldedKeypair> =
        core::iter::once(&sender).chain(&recipients).collect();
    let client = enrolled(&enrolled_owners).client();
    let utxos: Vec<WalletUtxo> = (0..8)
        .map(|leaf| ring_utxo(&sender, Mint::SOL, 1, leaf))
        .collect();
    let owner = MoveSender {
        sender: &sender,
        payer: payer(),
    };
    let pay = |first: u64| {
        owner.anonymous_move(
            &utxos,
            recipients
                .iter()
                .zip(core::iter::once(first).chain(core::iter::repeat(1)))
                .map(|(recipient, amount)| RingPayment::new(ring_address(recipient), amount))
                .collect(),
        )
    };
    let fits = pay(1).select(&client).await.unwrap();
    assert_eq!(
        fits.assemble(&client)
            .await
            .unwrap()
            .frame
            .proof_inputs
            .check_shape()
            .unwrap(),
        spr_client::Shape::IN5_OUT8
    );
    let wider = pay(2).select(&client).await.unwrap();
    let shape = wider
        .assemble(&client)
        .await
        .unwrap()
        .frame
        .proof_inputs
        .check_shape()
        .unwrap();
    assert_eq!(shape.n_outputs(), 8);
    assert!(shape.n_inputs() > 5);
}

/// An entry spend publishes the hidden owner's key, ring UTXOs fund the move first.
#[tokio::test]
async fn an_anonymous_move_spends_ring_utxos_before_an_entry() {
    use crate::tests::support::{keypair, payer};
    let sender = keypair(1);
    let paid = ring_address(&keypair(2));
    let chain = enrolled(&[&sender, &keypair(2)]).client();
    let client = &chain;
    let mut utxos = vec![default_ring_utxo(&sender, 50, 10)];
    utxos.extend((0..4).map(|leaf| ring_utxo(&sender, Mint::SOL, 5, leaf)));
    let owner = MoveSender {
        sender: &sender,
        payer: payer(),
    };
    let tags = crate::tests::support::fresh_wallet_tags(&sender);
    let spend = |amount| {
        let anonymous_move = AnonymousMove {
            tags: Some(&tags),
            ..owner.anonymous_move(&utxos, vec![RingPayment::new(paid.clone(), amount)])
        };
        async move {
            let transfer = anonymous_move.select(client).await.unwrap();
            transfer.assemble(client).await.unwrap()
        }
    };
    let ring_only = spend(20).await;
    assert!(!ring_only.frame.parts.entry);
    assert_eq!(
        ring_only
            .frame
            .proof_inputs
            .input_utxos
            .iter()
            .filter(|input| !input.is_dummy())
            .count(),
        4
    );
    assert!(spend(30).await.frame.parts.entry);
    let refused = AnonymousMove {
        entry: EntrySpend::Refuse,
        ..owner.anonymous_move(&utxos, vec![RingPayment::new(paid.clone(), 30)])
    };
    assert!(matches!(
        refused.select(client).await,
        Err(RingError::Unfunded { amount: 30, .. })
    ));
}

#[tokio::test]
async fn an_anonymous_entry_selects_largest_first() {
    use crate::tests::support::{keypair, payer};
    let sender = keypair(1);
    let paid = ring_address(&keypair(2));
    let client = enrolled(&[&sender, &keypair(2)]).client();
    let utxos = vec![
        default_ring_utxo(&sender, 40, 10),
        default_ring_utxo(&sender, 15, 11),
        default_ring_utxo(&sender, 10, 12),
    ];
    let owner = MoveSender {
        sender: &sender,
        payer: payer(),
    };
    let tags = crate::tests::support::fresh_wallet_tags(&sender);
    let spent = |amount| {
        let anonymous_move = AnonymousMove {
            tags: Some(&tags),
            ..owner.anonymous_move(&utxos, vec![RingPayment::new(paid.clone(), amount)])
        };
        let client = &client;
        async move {
            let assembled = anonymous_move
                .select(client)
                .await
                .unwrap()
                .assemble(client)
                .await
                .unwrap();
            let mut amounts: Vec<u64> = assembled
                .frame
                .proof_inputs
                .input_utxos
                .iter()
                .filter(|input| !input.is_dummy())
                .map(|input| input.utxo.amount)
                .collect();
            amounts.sort_unstable();
            amounts
        }
    };
    assert_eq!(spent(25).await, vec![40]);
    assert_eq!(spent(30).await, vec![40]);
}

#[tokio::test]
async fn an_anonymous_entry_reports_capacity_without_ring_funding() {
    use crate::tests::support::{keypair, payer};
    let sender = keypair(1);
    let paid = ring_address(&keypair(2));
    let client = enrolled(&[&sender, &keypair(2)]).client();
    let utxos: Vec<_> = (0..8)
        .map(|leaf| default_ring_utxo(&sender, 1, leaf))
        .collect();
    let owner = MoveSender {
        sender: &sender,
        payer: payer(),
    };
    // A reply moves the widest entry past the ceiling.
    let reply = measured_reply(&sender, custom_ring_interface::MIN_REPLY_LEN);
    let payments = core::iter::once(RingPayment::new(paid.clone(), 1).with_reply(reply))
        .chain((1..7).map(|_| RingPayment::new(paid.clone(), 1)))
        .collect();
    let tags = crate::tests::support::fresh_wallet_tags(&sender);
    let result = AnonymousMove {
        tags: Some(&tags),
        ..owner.anonymous_move(&utxos, payments)
    }
    .select(&client)
    .await;
    assert!(
        matches!(&result, Err(RingError::TransferTooWide { .. })),
        "{:?}",
        result.err()
    );
}

#[tokio::test]
async fn an_anonymous_move_selects_largest_first_across_trees() {
    use crate::tests::support::{keypair, payer, wallet};
    let sender = keypair(1);
    let paid = ring_address(&keypair(2));
    let client = enrolled(&[&sender, &keypair(2)])
        .with_tree(1)
        .with_tree(2)
        .client();
    let on_tree = |tree: u16, amount: u64, leaf: u64| {
        wallet(
            ring_utxo(&sender, Mint::SOL, amount, leaf).utxo,
            &sender.nullifier_key,
            tree,
            leaf,
        )
    };
    let owner = MoveSender {
        sender: &sender,
        payer: payer(),
    };
    let split = vec![on_tree(1, 6, 0), on_tree(2, 6, 1)];
    let one_suffices = vec![on_tree(1, 6, 0), on_tree(2, 6, 1), on_tree(2, 4, 2)];
    for (utxos, expected) in [(&split, [1, 2]), (&one_suffices, [1, 2])] {
        let assembled = owner
            .anonymous_move(utxos, vec![RingPayment::new(paid.clone(), 10)])
            .select(&client)
            .await
            .unwrap()
            .assemble(&client)
            .await
            .unwrap();
        let mut trees: Vec<u16> = assembled
            .frame
            .proof_inputs
            .input_utxos
            .iter()
            .filter(|input| !input.is_dummy())
            .map(|input| input.tree_id)
            .collect();
        trees.sort_unstable();
        assert_eq!(trees, expected);
    }
}

/// Only a mix of ring and default-ring UTXOs funds the move, the prover refuses one.
#[tokio::test]
async fn an_anonymous_move_never_mixes_ring_and_default_ring_utxos() {
    use crate::tests::support::{keypair, payer};
    let sender = keypair(1);
    let paid = ring_address(&keypair(2));
    let mut utxos = vec![default_ring_utxo(&sender, 25, 10)];
    utxos.extend((0..4).map(|leaf| ring_utxo(&sender, Mint::SOL, 5, leaf)));
    let owner = MoveSender {
        sender: &sender,
        payer: payer(),
    };
    let selection = owner
        .anonymous_move(&utxos, vec![RingPayment::new(paid.clone(), 30)])
        .select(&Chain::ring(anonymous()).client())
        .await;
    assert!(matches!(
        selection,
        Err(RingError::Unfunded { amount: 30, .. })
    ));
}

/// Nine inputs exceed the entry class, the mix is refused before the width.
#[tokio::test]
async fn an_anonymous_spend_of_ring_and_default_ring_utxos_is_refused_before_proving() {
    let sender = crate::tests::support::keypair(1);
    let paid = ring_address(&crate::tests::support::keypair(2));
    let mut utxos = vec![default_ring_utxo(&sender, 5, 10)];
    utxos.extend((0..8).map(|leaf| ring_utxo(&sender, Mint::SOL, 1, leaf)));
    let transaction = ring_transaction(utxos);
    let transfer = owner_transfer(&sender, transaction)
        .with_anonymous_signer(&sender.signing_key)
        .with_payment(payment(&paid, 4))
        .unwrap();
    assert!(matches!(
        stage_anonymous(&transfer, &Chain::ring(anonymous())).await,
        Err(RingError::EntryRingInput { index: 1 })
    ));
}

/// SPP's builder leads with the address, the hidden rail reads the first note.
#[tokio::test]
async fn an_anonymous_transfer_led_by_an_address_stages_reads_a_cache_and_writes_none() {
    let sender = &crate::tests::support::keypair(1);
    let paid = ring_address(&crate::tests::support::keypair(2));
    let chain = Chain::ring(anonymous());
    for note in [
        ring_utxo(sender, Mint::SOL, 10, 0),
        default_ring_utxo(sender, 10, 0),
    ] {
        let address =
            SppProofInputUtxo::new_address(sender.signing_pubkey(), [7; 32], TREE_ID).unwrap();
        let transaction = ConfidentialTransaction::new_with_addresses(
            vec![note],
            vec![address],
            crate::tests::support::payer(),
        )
        .unwrap();
        let transfer = owner_transfer(sender, transaction)
            .with_anonymous_signer(&sender.signing_key)
            .with_tags(fresh_wallet_tags(sender))
            .with_payment(payment(&paid, 10))
            .unwrap();
        assert!(stage_anonymous(&transfer, &chain).await.is_ok());
    }

    let note = ring_utxo(sender, Mint::SOL, 10, 0);
    let cache = Address::new_from_array([0x77; 32]);
    let read = |nullifier: [u8; 32]| {
        owner_transfer(sender, ring_transaction(vec![note.clone()]))
            .with_anonymous_signer(&sender.signing_key)
            .with_payment(payment(&paid, 10))
            .unwrap()
            .with_read_cache(ReadCache {
                cache,
                notes: vec![CachedUtxo { nullifier, slot: 3 }],
            })
    };
    let transfer = read(note.nullifier);
    let staged = stage_anonymous(&transfer, &chain).await.unwrap();
    assert_eq!(staged.proof_inputs.input_utxos[0].cache_slot, Some(3));
    assert_eq!(staged.proof_inputs.cache_accounts.read, Some(cache));
    assert_eq!(
        cache_access(&staged.proof_inputs).unwrap().read_bitmap,
        1 << 3
    );
    let unknown = read([9; 32]);
    assert!(matches!(
        stage_anonymous(&unknown, &chain).await,
        Err(RingError::CachedInputUnknown)
    ));
    let mut writing = staged.proof_inputs.clone();
    writing.output_utxos[0] = writing.output_utxos[0].clone().with_cache_slot(0).unwrap();
    assert!(matches!(
        anonymous::check_anonymous_inputs(
            &writing,
            &sender.shielded_address().unwrap(),
            OwnerExposure::Refused
        ),
        Err(RingError::InvalidAnonymousSlot)
    ));
}

/// The fee payer is a public signer, the hidden owner may not pay its move.
#[tokio::test]
async fn an_anonymous_move_its_owner_would_pay_is_refused_before_proving() {
    use crate::tests::support::keypair;
    let sender = keypair(1);
    let paid = ring_address(&keypair(2));
    let utxos = [ring_utxo(&sender, Mint::SOL, 5, 0)];
    let owner = MoveSender {
        sender: &sender,
        payer: HiddenOwner::from_public_key(&sender.signing_pubkey())
            .unwrap()
            .0,
    };
    let selection = owner
        .anonymous_move(&utxos, vec![RingPayment::new(paid.clone(), 5)])
        .select(&Chain::ring(anonymous()).client())
        .await;
    assert!(matches!(
        selection,
        Err(RingError::AnonymousPublicSignerLinksOwner)
    ));
}

/// The transaction payer differs from the hidden owner, the submission's signers do not.
#[tokio::test]
async fn an_anonymous_transfer_its_owner_would_sign_in_public_is_refused_before_proving() {
    use solana_signer::Signer;
    let sender = &crate::tests::support::keypair(1);
    let payer = crate::tests::support::keypair(9);
    let paid = ring_address(&crate::tests::support::keypair(2));
    let client = Chain::ring(anonymous()).client();
    let unsigned: &[&(dyn Signer + Sync)] = &[];
    for (fee_payer, signers) in [
        (sender, unsigned),
        (&payer, &[sender as &(dyn Signer + Sync)]),
    ] {
        let transfer = owner_transfer(
            sender,
            ring_transaction(vec![ring_utxo(sender, Mint::SOL, 10, 0)]),
        )
        .with_anonymous_signer(&sender.signing_key)
        .with_payment(payment(&paid, 4))
        .unwrap();
        let refused = crate::RingSubmission::new(transfer)
            .prove(&client, fee_payer, signers)
            .await
            .map(<[_]>::len);
        assert!(matches!(
            refused,
            Err(RingError::AnonymousPublicSignerLinksOwner)
        ));
    }
}

#[tokio::test]
async fn only_the_configured_delegate_moves_utxos() {
    let member = &crate::tests::support::keypair(1);
    let stranger = &crate::tests::support::keypair(3);
    let delegate = Address::new_from_array([0x44; 32]);
    let escrowed = RingSettings {
        has_policy: true,
        delegate: Some(delegate),
        ..RingSettings::new(RingMode::Confidential)
    };
    let stage = |settings: RingSettings, signer: Address, key: &ShieldedKeypair, inputs| {
        stage_delegate(DelegateCase {
            settings,
            delegate: signer,
            member,
            key: key.nullifier_key.clone(),
            inputs,
            mint: None,
        })
    };
    let utxos = |count: u64| -> Vec<WalletUtxo> {
        (0..count)
            .map(|leaf| ring_utxo(member, Mint::SOL, 1, leaf))
            .collect()
    };
    assert!(stage(escrowed, delegate, member, utxos(2)).await.is_ok());
    assert!(matches!(
        stage(
            RingSettings {
                delegate: None,
                ..escrowed
            },
            delegate,
            member,
            utxos(2)
        )
        .await,
        Err(RingError::MissingDelegate)
    ));
    assert!(matches!(
        stage(
            escrowed,
            Address::new_from_array([0x45; 32]),
            member,
            utxos(2)
        )
        .await,
        Err(RingError::Program(CustomRingError::UnauthorizedDelegate))
    ));
    // The delegate needs no policy.
    assert!(stage(
        RingSettings {
            has_policy: false,
            ..escrowed
        },
        delegate,
        member,
        utxos(2)
    )
    .await
    .is_ok());
    assert!(matches!(
        stage(escrowed, delegate, stranger, utxos(2)).await,
        Err(RingError::NullifierKeyMismatch)
    ));
    let mut mixed = utxos(1);
    mixed.push(ring_utxo(stranger, Mint::SOL, 1, 1));
    assert!(matches!(
        stage(escrowed, delegate, member, mixed).await,
        Err(RingError::MixedOwners { index: 1 })
    ));
    assert!(matches!(
        stage(escrowed, delegate, member, utxos(41)).await,
        Err(RingError::ShapeUnkeyed {
            rail: RingRail::Delegate
        })
    ));
}

#[test]
fn an_unkeyed_shape_names_its_rail_in_words() {
    assert_eq!(
        RingError::ShapeUnkeyed {
            rail: RingRail::Delegate
        }
        .to_string(),
        "the catalog has no delegate key for the transfer"
    );
}

#[tokio::test]
async fn a_delegate_move_pads_to_any_ring_authority_shape_it_is_given() {
    use spr_client::Shape;
    let member = &crate::tests::support::keypair(1);
    let delegate = Address::new_from_array([0x44; 32]);
    let source = member.shielded_address().unwrap();
    let assets = AssetRegistry::default();
    let transfer = || {
        DelegateTransfer::new(DelegateTransferInput {
            ring: ring(),
            delegate,
            payer: crate::tests::support::payer(),
            source,
            source_nullifier_key: &member.nullifier_key,
            inputs: vec![ring_utxo(member, Mint::SOL, 3, 0)],
            outputs: vec![DelegateOutput {
                recipient: source,
                asset: Mint::SOL.asset,
                amount: 2,
                tag: None,
            }],
        })
        .with_assets(&assets)
    };
    assert!(matches!(
        transfer().with_shape(Shape::IN48_OUT2),
        Err(RingError::ShapeUnkeyed {
            rail: RingRail::Delegate
        })
    ));
    let chain = Chain::ring(RingSettings {
        has_policy: true,
        delegate: Some(delegate),
        ..RingSettings::new(RingMode::Confidential)
    });
    let config = ring().require_config(&chain).await.unwrap();
    let automatic = transfer();
    let staged = automatic.rail.stage(ring(), &chain, &config).await.unwrap();
    assert_eq!(staged.proof_inputs.check_shape().unwrap(), Shape::IN2_OUT2);
    assert!(matches!(staged.rail.delivery(), RingDelivery::Delivered));
    let shaped = transfer().with_shape(Shape::IN4_OUT4).unwrap();
    let staged = shaped.rail.stage(ring(), &chain, &config).await.unwrap();
    assert_eq!(staged.proof_inputs.check_shape().unwrap(), Shape::IN4_OUT4);
    assert!(matches!(staged.rail.delivery(), RingDelivery::Delivered));
}

struct MoveFixture<'a> {
    member: &'a ShieldedKeypair,
    recipient: spr_keypair::ShieldedAddress,
    delegate: Address,
    assets: &'a AssetRegistry,
}

struct MoveCase<'a> {
    utxos: &'a [WalletUtxo],
    payer: Address,
    amounts: &'a [u64],
}

impl<'a> MoveFixture<'a> {
    fn delegate_move(&self, case: MoveCase<'a>) -> DelegateMove<'a> {
        DelegateMove {
            exits: Vec::new(),
            withdrawals: Vec::new(),
            ring: ring(),
            delegate: self.delegate,
            payer: case.payer,
            sources: vec![crate::DelegateSource {
                address: self.member.shielded_address().unwrap(),
                nullifier_key: &self.member.nullifier_key,
                utxos: case.utxos,
            }],
            payments: case
                .amounts
                .iter()
                .map(|amount| DelegatePayment {
                    recipient: self.recipient,
                    mint: Mint::SOL.asset,
                    amount: *amount,
                    tag: None,
                })
                .collect(),
            assets: self.assets,
            tx_viewing_key: spr_keypair::ViewingKey::new(),
        }
    }
}

/// The selected move's shape and the tree its inputs sit on.
async fn selected(
    transfer: DelegateTransfer<'_>,
    client: &RingClient<Chain, Chain>,
) -> (spr_client::Shape, u16) {
    let assembled = transfer.assemble(client).await.unwrap();
    (
        assembled.frame.proof_inputs.check_shape().unwrap(),
        assembled.frame.proof_inputs.input_utxos[0].tree_id,
    )
}

/// A delegate move on a policy ring with one member paying another.
fn move_chain(members: [&ShieldedKeypair; 2], delegate: Address) -> Chain {
    use crate::tests::support::Registry;
    Chain::ring(RingSettings {
        has_policy: true,
        delegate: Some(delegate),
        ..RingSettings::new(RingMode::Confidential)
    })
    .with_tree(1)
    .with_registry(
        Registry::new(&members.map(|member| (member, 1))),
        &crate::tests::pipeline_rules(),
    )
}

/// Four UTXOs fill the widest delegate shape, one large UTXO takes the narrowest whoever pays.
#[tokio::test]
async fn a_delegate_move_takes_the_fewest_utxos() {
    use crate::tests::support::{keypair, payer, wallet};
    let member = keypair(1);
    let recipient = keypair(2);
    let delegate = Address::new_from_array([0x44; 32]);
    let client = move_chain([&member, &recipient], delegate).client();
    let assets = AssetRegistry::default();
    let fixture = MoveFixture {
        member: &member,
        recipient: recipient.shielded_address().unwrap(),
        delegate,
        assets: &assets,
    };
    let mut utxos: Vec<WalletUtxo> = (0..8)
        .map(|leaf| ring_utxo(&member, Mint::SOL, 1, leaf))
        .collect();
    let lean = fixture.delegate_move(MoveCase {
        utxos: &utxos,
        payer: delegate,
        amounts: &[4],
    });
    assert_eq!(
        selected(lean.select(&client).await.unwrap(), &client).await,
        (spr_client::Shape::IN4_OUT4, TREE_ID)
    );
    let short = fixture.delegate_move(MoveCase {
        utxos: &utxos,
        payer: delegate,
        amounts: &[5],
    });
    assert!(matches!(
        short.select(&client).await,
        Err(RingError::Transaction(
            spr_transaction::TransactionError::SpendNeedsMerge {
                amount: 5,
                max_inputs: 4,
            }
        ))
    ));
    let large = ring_utxo(&member, Mint::SOL, 50, 8);
    utxos.push(wallet(large.utxo, &member.nullifier_key, 1, 8));
    for payer in [delegate, payer()] {
        let wide = fixture.delegate_move(MoveCase {
            utxos: &utxos,
            payer,
            amounts: &[4],
        });
        assert_eq!(
            selected(wide.select(&client).await.unwrap(), &client).await,
            (spr_client::Shape::IN2_OUT2, 1)
        );
    }
}

#[tokio::test]
async fn a_delegate_move_refuses_a_tag_its_frame_does_not_publish() {
    use crate::tests::support::{keypair, payer};
    let member = keypair(1);
    let recipient = keypair(2);
    let delegate = Address::new_from_array([0x44; 32]);
    let client = move_chain([&member, &recipient], delegate).client();
    let assets = AssetRegistry::default();
    let fixture = MoveFixture {
        member: &member,
        recipient: recipient.shielded_address().unwrap(),
        delegate,
        assets: &assets,
    };
    let utxos = [ring_utxo(&member, Mint::SOL, 10, 0)];
    let moving = || {
        fixture.delegate_move(MoveCase {
            utxos: &utxos,
            payer: payer(),
            amounts: &[4],
        })
    };
    let mut payment = moving();
    payment.payments[0].tag = Some([0x5a; 32]);
    let mut exit = moving();
    exit.exits = core::mem::take(&mut exit.payments);
    exit.exits[0].tag = Some([0x5a; 32]);
    for tagged in [payment, exit] {
        assert!(matches!(
            tagged.select(&client).await,
            Err(RingError::RequestedTagUnpublished)
        ));
    }
    let viewing_u = recipient.viewing_pubkey().u();
    for bootstrap in [viewing_u, bootstrap_slot_tag(viewing_u)] {
        let mut stated = moving();
        stated.payments[0].tag = Some(bootstrap);
        assert!(stated.select(&client).await.is_ok());
    }
}

/// Every tree funds the move, the assembly reads the first tree's inputs alone.
#[tokio::test]
async fn a_selection_over_three_candidates_reads_only_the_chosen_inputs() {
    use crate::tests::support::{keypair, wallet};
    let member = keypair(1);
    let recipient = keypair(2);
    let delegate = Address::new_from_array([0x44; 32]);
    let chain = move_chain([&member, &recipient], delegate)
        .with_tree(2)
        .with_tree(3);
    let client = chain.clone().witness_client();
    let assets = AssetRegistry::default();
    let fixture = MoveFixture {
        member: &member,
        recipient: recipient.shielded_address().unwrap(),
        delegate,
        assets: &assets,
    };
    let utxos: Vec<WalletUtxo> = [1u16, 2, 3]
        .into_iter()
        .flat_map(|tree| (0..4).map(move |leaf| (tree, leaf)))
        .map(|(tree, leaf)| WalletUtxo {
            latest_tree_id: Some(3),
            ..wallet(
                ring_utxo(&member, Mint::SOL, 1, leaf).utxo,
                &member.nullifier_key,
                tree,
                leaf,
            )
        })
        .collect();
    let chosen = fixture
        .delegate_move(MoveCase {
            utxos: &utxos,
            payer: delegate,
            amounts: &[4],
        })
        .select(&client)
        .await
        .unwrap();
    assert!(chain.witness_requests.lock().unwrap().is_empty());
    assert!(matches!(
        chosen.assemble(&client).await,
        Err(RingError::Client(ClientError::NoInputs))
    ));
    let mut chosen_inputs: Vec<[u8; 32]> = utxos
        .iter()
        .filter(|utxo| utxo.tree_id == 1)
        .map(|utxo| utxo.utxo_hash)
        .collect();
    chosen_inputs.sort_unstable();
    let requests = chain.witness_requests.lock().unwrap().clone();
    let [requested] = requests.as_slice() else {
        panic!("one witness read, {requests:?}");
    };
    let mut requested = requested.clone();
    requested.sort_unstable();
    assert_eq!(requested, chosen_inputs);
}

/// Four payments fill the widest delegate output count, an exact funding needs no change slot.
#[tokio::test]
async fn a_delegate_move_takes_a_change_slot_only_for_change() {
    use crate::tests::support::keypair;
    let member = keypair(1);
    let recipient = keypair(2);
    let delegate = Address::new_from_array([0x44; 32]);
    let client = move_chain([&member, &recipient], delegate).client();
    let assets = AssetRegistry::default();
    let exact = [ring_utxo(&member, Mint::SOL, 4, 0)];
    let over = [ring_utxo(&member, Mint::SOL, 5, 0)];
    let fixture = MoveFixture {
        member: &member,
        recipient: recipient.shielded_address().unwrap(),
        delegate,
        assets: &assets,
    };
    let four = |utxos| {
        fixture.delegate_move(MoveCase {
            utxos,
            payer: delegate,
            amounts: &[1; 4],
        })
    };
    assert_eq!(
        selected(four(&exact).select(&client).await.unwrap(), &client).await,
        (spr_client::Shape::IN4_OUT4, TREE_ID)
    );
    assert!(matches!(
        four(&over).select(&client).await,
        Err(RingError::ShapeUnkeyed {
            rail: RingRail::Delegate
        })
    ));
}

struct DelegateCase<'a> {
    settings: RingSettings,
    delegate: Address,
    member: &'a ShieldedKeypair,
    key: spr_keypair::NullifierKey,
    inputs: Vec<WalletUtxo>,
    /// The account the chain holds at the mint of the first input.
    mint: Option<solana_account::Account>,
}

/// The mint a staged permanent delegate signs for.
async fn stage_delegate(case: DelegateCase<'_>) -> Result<Option<DelegateMint>, RingError> {
    let spent = case.inputs[0].utxo.asset;
    let mut assets = AssetRegistry::default();
    if spent != Mint::SOL {
        assets.insert(spent.asset_id, spent.asset)?;
    }
    let source = case.member.shielded_address()?;
    let transfer = DelegateTransfer::new(DelegateTransferInput {
        ring: ring(),
        delegate: case.delegate,
        payer: crate::tests::support::payer(),
        source,
        source_nullifier_key: &case.key,
        inputs: case.inputs,
        outputs: vec![DelegateOutput {
            recipient: source,
            asset: spent.asset,
            amount: 2,
            tag: None,
        }],
    })
    .with_assets(&assets);
    let mut chain = Chain::ring(case.settings);
    if let Some(mint) = case.mint {
        chain = chain.with(spent.asset, mint);
    }
    let config = ring().require_config(&chain).await?;
    match transfer.rail.stage(ring(), &chain, &config).await?.spend {
        Spend::Delegate { mint, .. } => Ok(mint),
        _ => unreachable!("a delegate transfer stages its rail"),
    }
}

#[tokio::test]
async fn a_permanent_delegate_moves_only_the_mint_it_holds() {
    let member = &crate::tests::support::keypair(1);
    let issuer = Address::new_from_array([0x46; 32]);
    let mint = Mint::new(Address::new_from_array([0x47; 32]), 2);
    let account = crate::tests::support::permanent_delegate_mint(issuer);
    let stage_on = |settings, delegate, inputs| {
        stage_delegate(DelegateCase {
            settings,
            delegate,
            member,
            key: member.nullifier_key.clone(),
            inputs,
            mint: Some(account.clone()),
        })
    };
    let undelegated = RingSettings::new(RingMode::Confidential);
    let stage = |delegate, inputs| stage_on(undelegated, delegate, inputs);
    let held = |count: u64| -> Vec<WalletUtxo> {
        (0..count)
            .map(|leaf| ring_utxo(member, mint, 1, leaf))
            .collect()
    };
    assert_eq!(
        stage(issuer, held(2)).await.unwrap(),
        Some(DelegateMint {
            address: mint.asset,
            asset: spr_hasher::primitives::hash_bytes(mint.asset.as_array()).unwrap(),
        })
    );
    let mut mixed = held(2);
    mixed.push(ring_utxo(member, Mint::SOL, 1, 2));
    for refused in [
        stage(issuer, mixed).await,
        stage(Address::new_from_array([0x48; 32]), held(2)).await,
    ] {
        assert!(matches!(refused, Err(RingError::MissingDelegate)));
    }
    let delegated = RingSettings {
        delegate: Some(Address::new_from_array([0x44; 32])),
        ..undelegated
    };
    assert!(stage_on(delegated, issuer, held(2))
        .await
        .unwrap()
        .is_some());
    assert!(matches!(
        stage_on(delegated, Address::new_from_array([0x48; 32]), held(2)).await,
        Err(RingError::Program(CustomRingError::UnauthorizedDelegate))
    ));
}

/// Every string a request draws, hashes or derives keeps only its length.
fn request_layout(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::String(text) => serde_json::Value::String(format!("str{}", text.len())),
        serde_json::Value::Array(items) => items.iter().map(request_layout).collect(),
        serde_json::Value::Object(fields) => fields
            .iter()
            .map(|(key, field)| (key.clone(), request_layout(field)))
            .collect(),
        other => other.clone(),
    }
}

fn nonzero(value: &serde_json::Value) -> bool {
    value
        .as_str()
        .unwrap()
        .trim_start_matches("0x")
        .bytes()
        .any(|digit| digit != b'0')
}

/// Each output slot as the anonymous audit circuit reads it, change the slots `sender_key` owns.
fn slot_kinds(request: &serde_json::Value, sender_key: &[u8; 32]) -> Vec<&'static str> {
    let sender_key = format!("0x{}", hex::encode(sender_key));
    request["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|slot| {
            let opening = &slot["output"];
            match (
                nonzero(&opening["ownerPkHash"]),
                nonzero(&opening["ringProgramId"]),
            ) {
                (false, _) => "padding",
                (true, false) => "exit",
                (true, true) if slot["ownerKey"] == sender_key.as_str() => "change",
                (true, true) => "payment",
            }
        })
        .collect()
}

/// A rebuilt transfer never reuses a key and nonce with another plaintext.
#[tokio::test]
async fn two_builds_of_one_transfer_draw_a_fresh_salt_and_seal_another_stream() {
    let sender = &crate::tests::support::keypair(1);
    let transaction = ring_transaction(vec![ring_utxo(sender, Mint::SOL, 10, 0)]);
    let build = || async {
        owner_transfer(sender, transaction.clone())
            .with_anonymous_signer(&sender.signing_key)
            .with_shape(spr_client::Shape::IN1_OUT4)
            .unwrap()
            .assemble(&enrolled(&[sender]).client())
            .await
            .unwrap()
    };
    let (first, second) = (build().await, build().await);
    assert_ne!(first.frame.parts.salt, second.frame.parts.salt);
    assert_ne!(first.frame.parts.envelope, second.frame.parts.envelope);
}

/// `UPDATE_PROVER_JSON=1` rewrites the pinned request.
#[tokio::test]
async fn the_anonymous_audit_request_of_an_exit_a_payment_and_change_keeps_its_pinned_layout() {
    let sender = &crate::tests::support::keypair(1);
    let paid = ring_address(&crate::tests::support::keypair(2));
    let exit = crate::tests::support::keypair(3)
        .shielded_address()
        .unwrap();
    let mut transaction = ring_transaction(vec![ring_utxo(sender, Mint::SOL, 10, 0)]);
    transaction
        .transfer_with_ring(&exit, Mint::SOL, 3, None)
        .unwrap();
    let transfer = owner_transfer(sender, transaction)
        .with_anonymous_signer(&sender.signing_key)
        .with_payment(payment(&paid, 4))
        .unwrap()
        .with_shape(spr_client::Shape::IN1_OUT4)
        .unwrap();
    let assembled = transfer
        .assemble(&enrolled(&[sender, &crate::tests::support::keypair(2)]).client())
        .await
        .unwrap();
    let request = assembled.request().unwrap();
    assert_eq!(
        request.circuit,
        custom_ring_interface::key_catalog::RingCircuit::Transfer {
            outputs: 4,
            inputs: 24,
            withdrawals: 4,
            owners: 4,
            entry: false,
            wide: false,
        }
    );
    let built = serde_json::to_value(
        crate::prover::RequestBody::new(request.circuit, &request.body).unwrap(),
    )
    .unwrap();
    let sender_key = sender.signing_pubkey().as_ed25519().unwrap();
    assert_eq!(
        slot_kinds(&built, &sender_key),
        ["change", "exit", "payment", "padding"]
    );
    assert_eq!(built["inputCount"], 1);
    assert_eq!(built["inputs"].as_array().unwrap().len(), 24);
    let pinned = pinned_request(
        "tests/fixtures/custom-ring-transfer-anonymous-exit.json",
        &built,
    );
    assert_eq!(request_layout(&built), request_layout(&pinned));
    assert_eq!(
        slot_kinds(&pinned, &sender_key),
        slot_kinds(&built, &sender_key)
    );
}

/// SPP hides the in-proof owner, the ring proof holds both spent notes to the sender it publishes.
#[tokio::test]
async fn the_in_proof_owner_request_publishes_the_sender_of_every_spent_note() {
    let sender = &crate::tests::support::keypair(1);
    let recipient = crate::tests::support::keypair(2)
        .shielded_address()
        .unwrap();
    let mut transaction = ring_transaction(vec![
        ring_utxo(sender, Mint::SOL, 10, 0),
        ring_utxo(sender, Mint::SOL, 5, 1),
    ]);
    transaction
        .transfer_with_ring(&recipient, Mint::SOL, 4, Some(ring().program_id()))
        .unwrap();
    let assembled = owner_transfer(sender, transaction)
        .with_in_proof_owner(&sender.signing_key)
        .assemble(&Chain::ring(RingSettings::new(RingMode::Confidential)).client())
        .await
        .unwrap();
    let request = assembled.request().unwrap();
    assert_eq!(
        request.circuit,
        custom_ring_interface::key_catalog::RingCircuit::Transfer {
            outputs: 2,
            inputs: 24,
            withdrawals: 4,
            owners: 4,
            entry: false,
            wide: false,
        }
    );
    let built = serde_json::to_value(
        crate::prover::RequestBody::new(request.circuit, &request.body).unwrap(),
    )
    .unwrap();
    let sender_pk_hash = sender.signing_pubkey().owner_proof_input_hash().unwrap();
    // The audit-only ring screens nothing, the in-proof owner still names the sender.
    assert_eq!(
        built["sender"],
        format!("0x{}", hex::encode(sender_pk_hash))
    );
    assert_eq!(built["inProof"], true);
    assert_eq!(built["policyHash"], format!("0x{}", "00".repeat(32)));
    let inputs = built["inputs"].as_array().unwrap();
    assert_eq!(inputs.len(), 24);
    assert_eq!(
        inputs
            .iter()
            .filter(|input| nonzero(&input["ownerPkHash"]))
            .count(),
        2
    );
    let pinned = pinned_request(
        "tests/fixtures/custom-ring-transfer-confidential-in-proof.json",
        &built,
    );
    assert_eq!(request_layout(&built), request_layout(&pinned));
}

/// The program refuses dual control the owner would satisfy itself.
#[tokio::test]
async fn an_approval_its_owner_would_co_sign_is_refused_before_proving() {
    use crate::tests::support::{keypair, Registry};
    use zolana_ring_policy::{ListId, MintPolicy, Rule, RuleTable, Subject};
    let sender = keypair(1);
    let recipient = keypair(2);
    let owner = Address::new_from_array(sender.signing_pubkey().confidential_view_tag().unwrap());
    let rules = RuleTable::builder()
        .rule(Rule::require(Subject::Sender, ListId::Allow))
        .rule(Rule::require(Subject::OutputOwner, ListId::Allow))
        .build();
    let settings = RingSettings {
        has_policy: true,
        co_signer: Some((owner, custom_ring_interface::CoSignScope::APPROVE_OUTFLOW)),
        ..RingSettings::new(RingMode::Confidential)
    };
    let client = Chain::ring(settings)
        .with_registry(
            Registry::new(&[(&sender, 1), (&recipient, 1)]).with_mint(
                Mint::SOL.asset,
                MintPolicy {
                    cosign_above: 1,
                    ..Default::default()
                },
            ),
            &rules,
        )
        .client();
    let mut transaction = ring_transaction(vec![ring_utxo(&sender, Mint::SOL, 10, 0)]);
    transaction
        .transfer_with_ring(
            &recipient.shielded_address().unwrap(),
            Mint::SOL,
            3,
            Some(ring().program_id()),
        )
        .unwrap();
    assert!(matches!(
        owner_transfer(&sender, transaction)
            .with_co_signer(owner)
            .assemble(&client)
            .await,
        Err(RingError::Program(CustomRingError::CoSignerIsOwner))
    ));
}

/// The transfer scope demands the co-signer on every transfer, an owner signer cannot be it.
#[tokio::test]
async fn a_scope_co_signer_among_the_owner_signers_is_refused_before_proving() {
    use crate::tests::support::keypair;
    let sender = keypair(1);
    let recipient = keypair(2);
    let owner = Address::new_from_array(sender.signing_pubkey().confidential_view_tag().unwrap());
    let client = Chain::ring(RingSettings {
        co_signer: Some((owner, custom_ring_interface::CoSignScope::TRANSFERS)),
        ..RingSettings::new(RingMode::Confidential)
    })
    .client();
    let mut transaction = ring_transaction(vec![ring_utxo(&sender, Mint::SOL, 10, 0)]);
    transaction
        .transfer_with_ring(
            &recipient.shielded_address().unwrap(),
            Mint::SOL,
            3,
            Some(ring().program_id()),
        )
        .unwrap();
    assert!(matches!(
        owner_transfer(&sender, transaction)
            .with_co_signer(owner)
            .assemble(&client)
            .await,
        Err(RingError::Program(CustomRingError::CoSignerIsOwner))
    ));
}

/// The hidden owner signs for every spent note, a note of another owner fails both proofs.
#[tokio::test]
async fn an_anonymous_transfer_of_another_owners_utxo_is_refused_before_proving() {
    let sender = &crate::tests::support::keypair(1);
    let other = &crate::tests::support::keypair(3);
    let paid = ring_address(&crate::tests::support::keypair(2));
    let transaction = ring_transaction(vec![
        ring_utxo(sender, Mint::SOL, 10, 0),
        ring_utxo(other, Mint::SOL, 10, 1),
    ]);
    let transfer = owner_transfer(sender, transaction)
        .with_anonymous_signer(&sender.signing_key)
        .with_payment(payment(&paid, 4))
        .unwrap();
    let other_owner = other.shielded_address().unwrap().solana_address().unwrap();
    assert!(matches!(
        stage_anonymous(&transfer, &Chain::ring(anonymous())).await,
        Err(RingError::MissingCoOwnerKey { owner }) if owner == other_owner
    ));
    let co_owned = owner_transfer(
        sender,
        ring_transaction(vec![
            ring_utxo(sender, Mint::SOL, 10, 0),
            ring_utxo(other, Mint::SOL, 10, 1),
        ]),
    )
    .with_anonymous_signer(&sender.signing_key)
    .with_co_owner(CoOwner {
        owner: other_owner,
        nullifier_key: &other.nullifier_key,
    })
    .with_payment(payment(&paid, 4))
    .unwrap();
    let staged = stage_anonymous(&co_owned, &Chain::ring(anonymous()))
        .await
        .unwrap();
    assert_eq!(staged.owner_signers, [other_owner]);
}

/// A frame of only public owners belongs to the confidential family.
#[tokio::test]
async fn an_anonymous_frame_of_only_public_owners_is_refused() {
    use crate::tests::support::keypair;
    let (sender, other) = (keypair(1), keypair(2));
    let paid = ring_address(&keypair(3));
    let transaction = ring_transaction(vec![ring_utxo(&other, Mint::SOL, 10, 0)]);
    let transfer = owner_transfer(&sender, transaction)
        .with_anonymous_signer(&sender.signing_key)
        .with_payment(payment(&paid, 4))
        .unwrap();
    assert!(matches!(
        stage_anonymous(&transfer, &Chain::ring(anonymous())).await,
        Err(RingError::HiddenOwnerMissing)
    ));
}

/// The frame carries `m` and leaves each omitted slot off the wire.
#[tokio::test]
async fn compact_padding_publishes_the_prefix_under_the_keys_capacity() {
    use crate::tests::support::keypair;
    let (sender, recipient) = (keypair(1), keypair(2));
    let transaction = ConfidentialTransaction::new_compact_with_ring(
        vec![ring_utxo(&sender, Mint::SOL, 10, 0)],
        crate::tests::support::payer(),
        ring().program_id(),
    )
    .unwrap();
    let transfer = owner_transfer(&sender, transaction)
        .with_anonymous_signer(&sender.signing_key)
        .with_payment(payment(&ring_address(&recipient), 4))
        .unwrap()
        .with_shape(spr_client::Shape::IN1_OUT4)
        .unwrap();
    let unwitnessed = transfer
        .frame(&enrolled(&[&sender, &recipient]).client())
        .await
        .unwrap();
    let instruction = unwitnessed.instruction().unwrap();
    let parsed = RingTransactData::parse(&instruction.data[1..], RingRail::Anonymous).unwrap();
    assert_eq!(parsed.data().outputs.len(), 2);
    assert_eq!(parsed.data().n_out, 4);
}

/// Every reply of a frame sits in the bound region, the default path attaches none.
#[tokio::test]
async fn a_reply_joins_the_frame_only_through_with_reply() {
    use crate::tests::support::keypair;
    let (sender, recipient) = (keypair(1), keypair(2));
    let frame_of = |reply: Option<zolana_ring_transaction::SenderMemo>| {
        let paid = ring_address(&recipient);
        let sender = &sender;
        let recipient = &recipient;
        async move {
            let paying = payment(&paid, 4);
            let transfer = owner_transfer(
                sender,
                ring_transaction(vec![ring_utxo(sender, Mint::SOL, 10, 0)]),
            )
            .with_anonymous_signer(&sender.signing_key)
            .with_payment(match reply {
                Some(reply) => paying.with_reply(reply),
                None => paying,
            })
            .unwrap();
            let unwitnessed = transfer
                .frame(&enrolled(&[sender, recipient]).client())
                .await
                .unwrap();
            unwitnessed.instruction().unwrap().data
        }
    };
    let parse = |data: &[u8]| {
        RingTransactData::parse(&data[1..], RingRail::Anonymous)
            .unwrap()
            .data()
            .replies
            .map(|replies| replies.byte_len())
    };
    assert_eq!(parse(&frame_of(None).await), None);
    let replied = frame_of(Some(own_reply(&sender))).await;
    assert_eq!(
        parse(&replied),
        Some(custom_ring_interface::MIN_REPLY_LEN as u16)
    );
}

/// A policy transfer spends one owner's notes, the program takes exactly one owner signer.
#[tokio::test]
async fn the_owner_count_selects_the_key_and_opens_ascending_rows() {
    use crate::tests::support::{keypair, Registry};
    let sender = keypair(1);
    let other = keypair(2);
    let many: Vec<ShieldedKeypair> = (0..5).map(|seed| keypair(20 + seed)).collect();
    let members: Vec<(&ShieldedKeypair, u64)> = [&sender, &other]
        .into_iter()
        .chain(&many)
        .map(|owner| (owner, 1))
        .collect();
    let client = Chain::ring(RingSettings {
        has_policy: true,
        ..RingSettings::new(RingMode::Confidential)
    })
    .with_registry(Registry::new(&members), &crate::tests::pipeline_rules())
    .client();
    let transaction = ring_transaction(vec![
        ring_utxo(&sender, Mint::SOL, 10, 0),
        ring_utxo(&other, Mint::SOL, 10, 1),
    ]);
    let two_owners = owner_transfer(&sender, transaction);
    let Ok(framed) = two_owners.frame(&client).await else {
        panic!("two owners stay within the narrow key's rows");
    };
    assert_eq!(framed.frame.accounts.owner_signers.len(), 2);
    assert!(!framed.frame.parts.wide_owners);
    let utxos = many
        .iter()
        .enumerate()
        .map(|(leaf, owner)| ring_utxo(owner, Mint::SOL, 1, leaf as u64))
        .collect();
    let wide = many[1..].iter().fold(
        owner_transfer(&many[0], ring_transaction(utxos)),
        |transfer, owner| {
            transfer.with_co_owner(CoOwner {
                owner: owner.shielded_address().unwrap().solana_address().unwrap(),
                nullifier_key: &owner.nullifier_key,
            })
        },
    );
    let Ok(framed) = wide.frame(&client).await else {
        panic!("five owners select the key with full rows");
    };
    assert!(framed.frame.parts.wide_owners);
    assert_eq!(
        framed
            .frame
            .policy
            .rows
            .iter()
            .filter(|row| **row != [0; 32])
            .count(),
        5
    );
    let assembled = match wide.assemble(&client).await {
        Ok(assembled) => assembled,
        Err(error) => panic!("{error:?}"),
    };
    let request = assembled.request().unwrap();
    let built = serde_json::to_value(
        crate::prover::RequestBody::new(request.circuit, &request.body).unwrap(),
    )
    .unwrap();
    let pinned = pinned_request(
        "tests/fixtures/custom-ring-transfer-wide-owners.json",
        &built,
    );
    assert_eq!(request_layout(&built), request_layout(&pinned));
}

/// The Go golden test solves the fixture on the wide key, a tail sealed past another capacity fails there.
#[tokio::test]
async fn a_wide_spend_with_a_data_tail_seals_on_the_wide_key() {
    use crate::tests::support::{keypair, Registry};
    let many: Vec<ShieldedKeypair> = (0..5).map(|seed| keypair(20 + seed)).collect();
    let members: Vec<(&ShieldedKeypair, u64)> = many.iter().map(|owner| (owner, 1)).collect();
    let client = Chain::ring(RingSettings {
        has_policy: true,
        ..RingSettings::new(RingMode::Confidential)
    })
    .with_registry(Registry::new(&members), &crate::tests::pipeline_rules())
    .client();
    let utxos = many
        .iter()
        .enumerate()
        .map(|(leaf, owner)| ring_utxo(owner, Mint::SOL, 1, leaf as u64))
        .collect();
    let mut transaction = ring_transaction(utxos);
    transaction
        .add_output_utxo(spr_transaction::SppProofOutputUtxo {
            owner_address: Some(many[1].shielded_address().unwrap()),
            asset: Mint::SOL,
            amount: 1,
            ring_program_id: Some(ring().program_id()),
            ring_data_hash: Some([3; 32]),
            ..Default::default()
        })
        .unwrap();
    let wide = many[1..]
        .iter()
        .fold(owner_transfer(&many[0], transaction), |transfer, owner| {
            transfer.with_co_owner(CoOwner {
                owner: owner.shielded_address().unwrap().solana_address().unwrap(),
                nullifier_key: &owner.nullifier_key,
            })
        });
    let assembled = match wide.assemble(&client).await {
        Ok(assembled) => assembled,
        Err(error) => panic!("{error:?}"),
    };
    let request = assembled.request().unwrap();
    let RingCircuit::Transfer { outputs, wide, .. } = request.circuit else {
        panic!("a transfer key");
    };
    assert!(wide);
    assert_eq!(outputs, 8);
    let built = serde_json::to_value(
        crate::prover::RequestBody::new(request.circuit, &request.body).unwrap(),
    )
    .unwrap();
    let pinned = pinned_request("tests/fixtures/custom-ring-transfer-wide-data.json", &built);
    assert_eq!(request_layout(&built), request_layout(&pinned));
}

/// The refusal of a recipient off the allow list names its rule and output.
#[tokio::test]
async fn a_recipient_the_rules_refuse_fails_before_proving() {
    use crate::tests::support::{keypair, Registry};
    use zolana_ring_policy::{RuleRefusal, TransferSubject};
    let sender = keypair(1);
    let recipient = keypair(2);
    let settings = RingSettings {
        has_policy: true,
        ..RingSettings::new(RingMode::Confidential)
    };
    let client = Chain::ring(settings)
        .with_registry(
            Registry::new(&[(&sender, 1), (&recipient, 0)]),
            &crate::tests::pipeline_rules(),
        )
        .client();
    let mut transaction = ring_transaction(vec![ring_utxo(&sender, Mint::SOL, 10, 0)]);
    transaction
        .transfer_with_ring(
            &recipient.shielded_address().unwrap(),
            Mint::SOL,
            3,
            Some(ring().program_id()),
        )
        .unwrap();
    assert!(matches!(
        owner_transfer(&sender, transaction).assemble(&client).await,
        Err(RingError::PolicyRuleUnsatisfied(RuleRefusal::Lists {
            rule: 1,
            subject: TransferSubject::Owner(1),
        }))
    ));
}

/// The circuit verifies one signature over the vouch digest on every proof, a listed voucher admits an unlisted recipient.
#[tokio::test]
async fn the_request_carries_a_signature_over_the_vouch_digest_vouched_or_not() {
    use crate::tests::support::{keypair, owner_record, Registry};
    use crate::vouch::VouchMessage;
    use zolana_ring_policy::RuleRefusal;

    use crate::pipeline::VouchSigner;
    /// A wallet returning a signature over other bytes.
    struct Unsigned(PublicKey);
    impl VouchSigner for Unsigned {
        fn public_key(&self) -> PublicKey {
            self.0
        }

        fn sign_vouch(&self, _digest: &[u8; 32]) -> Result<[u8; 64], RingError> {
            Ok([0; 64])
        }
    }
    let (sender, recipient, voucher) = (keypair(1), keypair(2), keypair(3));
    let client = |recipient_lists: u64, voucher_lists: u64| {
        Chain::ring(RingSettings {
            has_policy: true,
            ..RingSettings::new(RingMode::Confidential)
        })
        .with_registry(
            Registry::new(&[
                (&sender, 1),
                (&recipient, recipient_lists),
                (&voucher, voucher_lists),
            ]),
            &crate::tests::pipeline_rules(),
        )
        .client()
    };
    let transfer = || {
        let mut transaction = ring_transaction(vec![ring_utxo(&sender, Mint::SOL, 10, 0)]);
        transaction
            .transfer_with_ring(
                &recipient.shielded_address().unwrap(),
                Mint::SOL,
                3,
                Some(ring().program_id()),
            )
            .unwrap();
        owner_transfer(&sender, transaction)
    };
    fn bytes<const N: usize>(value: &serde_json::Value) -> [u8; N] {
        hex::decode(value.as_str().unwrap().trim_start_matches("0x"))
            .unwrap()
            .try_into()
            .unwrap()
    }
    let hex_of = |bytes: &[u8]| format!("0x{}", hex::encode(bytes));
    // The built request with its signature checked over the digest of its own hashes.
    let signed = |assembled: &Assembled| {
        let request = assembled.request().unwrap();
        let built = serde_json::to_value(
            crate::prover::RequestBody::new(request.circuit, &request.body).unwrap(),
        )
        .unwrap();
        let digest = VouchMessage {
            ring_id: &bytes(&built["ringId"]),
            private_tx_hash: &bytes(&built["privateTxHash"]),
            withdrawal_hash: &bytes(&built["withdrawalHash"]),
        }
        .digest()
        .unwrap();
        let signer = PublicKey::from_ed25519(&bytes(&built["voucher"]["publicKey"]));
        assert!(signer.verify_message(&digest, &bytes(&built["voucher"]["signature"])));
        built
    };
    let vouching: &dyn VouchSigner = &voucher.signing_key;
    let voucher_key = voucher.signing_pubkey().as_ed25519().unwrap();

    let assembled = transfer()
        .with_voucher(vouching)
        .assemble(&client(0, 1))
        .await
        .unwrap();
    let built = signed(&assembled);
    assert_eq!(built["voucher"]["publicKey"], hex_of(&voucher_key));
    assert_eq!(built["layout"], 1);
    let own = built["voucherEntry"]["own"].as_u64().unwrap() as usize;
    assert_eq!(
        built["ownSubjects"][own]["member"],
        hex_of(owner_record(&voucher).as_bytes())
    );
    pinned_request("tests/fixtures/custom-ring-transfer-vouched.json", &built);
    let parts = assembled.parts();
    assert!(parts.vouched);
    assert_eq!(parts.recipient_keys.len(), 32 * (parts.outputs.len() + 1));

    let assembled = transfer().assemble(&client(1, 1)).await.unwrap();
    let built = signed(&assembled);
    assert_ne!(built["voucher"]["publicKey"], hex_of(&voucher_key));
    assert_eq!(built["layout"], 0);
    assert_eq!(
        built["voucherEntry"],
        serde_json::to_value(crate::request::OwnerEntry::default()).unwrap()
    );
    let parts = assembled.parts();
    assert!(!parts.vouched);
    assert_eq!(parts.recipient_keys.len(), 32 * parts.outputs.len());

    assert!(matches!(
        transfer()
            .with_voucher(vouching)
            .assemble(&client(0, 0))
            .await,
        Err(RingError::PolicyRuleUnsatisfied(
            RuleRefusal::VoucherUnlisted
        ))
    ));
    assert!(matches!(
        transfer()
            .with_voucher(&Unsigned(voucher.signing_pubkey()))
            .assemble(&client(0, 1))
            .await,
        Err(RingError::VoucherSignatureMismatch)
    ));
    assert!(matches!(
        transfer()
            .with_voucher(vouching)
            .encrypt_unread(client(0, 1).spr())
            .await,
        Err(RingError::VouchedRelay)
    ));
    let unscreened = Chain::ring(RingSettings::new(RingMode::Confidential)).client();
    assert!(matches!(
        transfer()
            .with_voucher(vouching)
            .assemble(&unscreened)
            .await,
        Err(RingError::VoucherUnscreened)
    ));
}

/// The records follow the ring account, a curator registry only where a source names one.
#[tokio::test]
async fn a_policy_transfer_names_a_curator_registry_only_under_a_curator_source() {
    use crate::tests::support::{keypair, Registry, RECORDS};
    use custom_ring_interface::SourceSlot;
    use solana_instruction::AccountMeta;
    use zolana_ring_policy::ListId;
    let sender = keypair(1);
    let recipient = keypair(2);
    let client = Chain::ring(RingSettings {
        has_policy: true,
        ..RingSettings::new(RingMode::Confidential)
    })
    .with_registry(
        Registry::new(&[(&sender, 1), (&recipient, 1)]),
        &crate::tests::pipeline_rules(),
    )
    .client();
    let mut transaction = ring_transaction(vec![ring_utxo(&sender, Mint::SOL, 10, 0)]);
    transaction
        .transfer_with_ring(
            &recipient.shielded_address().unwrap(),
            Mint::SOL,
            3,
            Some(ring().program_id()),
        )
        .unwrap();
    let transfer = owner_transfer(&sender, transaction);
    let unwitnessed = transfer.frame(&client).await.unwrap();
    let registry = |address| AccountMeta::new_readonly(address, false);
    let accounts = unwitnessed.instruction().unwrap().accounts;
    assert_eq!(accounts[1], registry(RECORDS));
    assert_ne!(accounts[2].pubkey, RECORDS);
    let curator = Address::new_from_array([0x5c; 32]);
    let mut curated = *unwitnessed.config.account();
    curated.sources[ListId::Allow.slot()] = SourceSlot {
        list_id: ListId::Allow as u8,
        registry: curator,
    };
    let frame = &unwitnessed.frame;
    let accounts = frame
        .accounts
        .instruction(frame.ring, &curated, &frame.parts)
        .unwrap()
        .accounts;
    assert_eq!(accounts[1..3], [registry(RECORDS), registry(curator)]);
    assert_eq!(
        accounts[3..],
        unwitnessed.instruction().unwrap().accounts[2..]
    );
}

/// `UPDATE_PROVER_JSON=1` rewrites the shared pooled request Go solves and TS rebuilds.
#[tokio::test]
async fn the_member_policy_request_opens_each_subject_once_in_padded_pools() {
    use crate::tests::support::{keypair, Registry};
    let sender = keypair(1);
    let recipient = keypair(2);
    let settings = RingSettings {
        has_policy: true,
        ..RingSettings::new(RingMode::Confidential)
    };
    let client = Chain::ring(settings)
        .with_registry(
            Registry::new(&[(&sender, 1), (&recipient, 1)]),
            &crate::tests::pipeline_rules(),
        )
        .client();
    let mut transaction = ring_transaction(vec![ring_utxo(&sender, Mint::SOL, 10, 0)]);
    transaction
        .transfer_with_ring(
            &recipient.shielded_address().unwrap(),
            Mint::SOL,
            3,
            Some(ring().program_id()),
        )
        .unwrap();
    let assembled = owner_transfer(&sender, transaction)
        .assemble(&client)
        .await
        .unwrap();
    let request = assembled.request().unwrap();
    let built = serde_json::to_value(
        crate::prover::RequestBody::new(request.circuit, &request.body).unwrap(),
    )
    .unwrap();
    let subjects = |pool: &str| -> Vec<String> {
        built[pool]
            .as_array()
            .unwrap()
            .iter()
            .map(|subject| subject["member"].as_str().unwrap().to_owned())
            .collect()
    };
    let own = subjects("ownSubjects");
    // The sender, the recipient and the asset, cycled to the pool width.
    assert_eq!(
        own[..3]
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        3
    );
    assert!(own
        .iter()
        .enumerate()
        .all(|(index, member)| *member == own[index % 3]));
    assert_eq!(built["ownRecords"].as_array().unwrap().len(), own.len());
    let name = built["circuitType"].as_str().unwrap();
    let pinned = pinned_request(&format!("tests/fixtures/{name}.json"), &built);
    assert_eq!(request_layout(&built), request_layout(&pinned));
}

#[tokio::test]
async fn the_ceiling_frame_passes_and_a_longer_reply_is_refused_before_proving() {
    let at_ceiling = ceiling_entry(CEILING_REPLY_LEN).fit().await;
    assert_eq!(
        at_ceiling.bytes,
        solana_message::v1::MAX_TRANSACTION_SIZE - 1
    );
    assert!(at_ceiling.addresses.is_some());
    let past = ceiling_entry(CEILING_REPLY_LEN + 1).fit().await;
    assert_eq!(past.bytes, solana_message::v1::MAX_TRANSACTION_SIZE + 1);
    assert!(past.addresses.is_none(), "TransferTooWide");
}

/// A payment a recipient cannot open is refused before proving, a rotated row names the current key.
#[tokio::test]
async fn a_payment_names_the_viewing_key_of_its_owners_authorization() {
    use crate::tests::support::{keypair, payer};
    let sender = keypair(1);
    let recipient = keypair(2);
    let client = enrolled(&[&sender, &recipient]).client();
    let utxos = vec![ring_utxo(&sender, Mint::SOL, 10, 0)];
    let owner = MoveSender {
        sender: &sender,
        payer: payer(),
    };
    let current = ring_address(&recipient);
    let pay = |to| owner.anonymous_move(&utxos, vec![RingPayment::new(to, 5)]);
    let paid = pay(current.clone()).select(&client).await.unwrap();
    assert!(paid.assemble(&client).await.is_ok());

    let stale = RingAddress {
        recipient: spr_keypair::ShieldedAddress {
            viewing_pubkey: spr_keypair::ViewingKey::new().pubkey(),
            ..current.recipient
        },
        ..current
    };
    assert!(matches!(
        pay(stale).select(&client).await,
        Err(RingError::RecipientViewingKeyStale { .. })
    ));
}

/// Each reply byte lands in both bodies of the 1x2 entry.
fn ceiling_entry(reply_len: usize) -> Measure {
    Measure {
        reply_len: Some(reply_len),
        ..Measure::pinned(Measured::AnonymousEntry, spr_client::Shape::new(1, 2))
    }
}

/// The widest reply [`ceiling_entry`] carries under the transaction ceiling.
const CEILING_REPLY_LEN: usize = 1277;

include!("size_pins.rs");

impl Measured {
    /// A delegate moves only on a policy ring.
    fn policy(self) -> bool {
        !matches!(
            self,
            Self::Confidential | Self::InProofOwner | Self::Anonymous | Self::AnonymousEntry
        )
    }

    fn anonymous(self) -> bool {
        matches!(
            self,
            Self::Anonymous
                | Self::AnonymousPolicy
                | Self::AnonymousEntry
                | Self::AnonymousEntryPolicy
        )
    }

    fn entry(self) -> bool {
        matches!(self, Self::AnonymousEntry | Self::AnonymousEntryPolicy)
    }

    fn ring_rail(self) -> RingRail {
        match self {
            Self::Confidential
            | Self::ConfidentialPolicy
            | Self::ConfidentialEscrow
            | Self::InProofOwner
            | Self::InProofOwnerPolicy
            | Self::InProofOwnerEscrow => RingRail::Confidential,
            Self::Anonymous
            | Self::AnonymousPolicy
            | Self::AnonymousEntry
            | Self::AnonymousEntryPolicy => RingRail::Anonymous,
            Self::Delegate => RingRail::Delegate,
        }
    }

    fn keyed(self, shape: spr_client::Shape) -> bool {
        if self.entry() {
            super::anonymous::AnonymousKey::Entry.supports_shape(shape)
        } else {
            shape_keyed(self.ring_rail(), shape)
        }
    }

    fn sweep_payer(self) -> Payer {
        match self {
            Self::Confidential | Self::ConfidentialPolicy | Self::ConfidentialEscrow => {
                Payer::Owner
            }
            Self::Delegate => Payer::Delegate,
            Self::InProofOwner
            | Self::InProofOwnerPolicy
            | Self::InProofOwnerEscrow
            | Self::Anonymous
            | Self::AnonymousPolicy
            | Self::AnonymousEntry
            | Self::AnonymousEntryPolicy => Payer::Outsider,
        }
    }

    fn mode(self) -> RingMode {
        match self {
            Self::Anonymous
            | Self::AnonymousPolicy
            | Self::AnonymousEntry
            | Self::AnonymousEntryPolicy => RingMode::Anonymous,
            Self::ConfidentialEscrow | Self::InProofOwnerEscrow | Self::Delegate => {
                RingMode::Confidential
            }
            Self::Confidential
            | Self::ConfidentialPolicy
            | Self::InProofOwner
            | Self::InProofOwnerPolicy => RingMode::Confidential,
        }
    }
}

const MEASURED_DELEGATE: Address = Address::new_from_array([0x44; 32]);

#[derive(Clone, Copy, Debug)]
enum Payer {
    Outsider,
    Owner,
    Delegate,
}

impl Payer {
    fn address(self, owner: &ShieldedKeypair) -> Address {
        match self {
            Self::Outsider => crate::tests::support::payer(),
            Self::Owner => owner.shielded_address().unwrap().solana_address().unwrap(),
            Self::Delegate => MEASURED_DELEGATE,
        }
    }
}

const MEASURED_SPL: Mint = Mint {
    asset: Address::new_from_array([0x47; 32]),
    asset_id: 7,
};

const MEASURED_CURATOR: Address = Address::new_from_array([0x5c; 32]);

const MEASURED_CO_SIGNER: (Address, custom_ring_interface::CoSignScope) = (
    Address::new_from_array([0x46; 32]),
    custom_ring_interface::CoSignScope::TRANSFERS,
);

/// The transfer filling `shape`, every output but the change paying another member.
#[derive(Clone, Copy)]
struct Measure {
    rail: Measured,
    shape: spr_client::Shape,
    payer: Payer,
    co_signer: Option<(Address, custom_ring_interface::CoSignScope)>,
    /// SOL withdrawal legs.
    legs: usize,
    /// Published slots below the shape's `N`, the rest compact padding.
    published: Option<usize>,
    /// Leading change outputs, zero to two.
    change_slots: usize,
    reply_len: Option<usize>,
    /// Public owners of the last inputs.
    co_owners: usize,
    /// A curator source beside the ring's own records.
    curator: bool,
    /// The legs settle in SPL under one mint.
    spl_legs: bool,
    /// Notes below the shape's `n_in`, the rest compact padding.
    spent_inputs: Option<usize>,
    /// The last note spends from another input tree.
    second_tree: bool,
}

/// `addresses` stays `None` past the byte ceiling.
#[derive(Clone, Copy, Debug)]
struct Fit {
    bytes: usize,
    addresses: Option<usize>,
}

impl Measure {
    /// The frame the validator sweep compares against `SIZE_PINS`.
    fn pinned(rail: Measured, shape: spr_client::Shape) -> Self {
        Self {
            rail,
            shape,
            payer: rail.sweep_payer(),
            co_signer: None,
            legs: 0,
            published: None,
            change_slots: 1,
            reply_len: None,
            co_owners: 0,
            curator: false,
            spl_legs: false,
            spent_inputs: None,
            second_tree: false,
        }
    }

    fn relayed(rail: Measured, shape: spr_client::Shape) -> Self {
        Self {
            payer: Payer::Outsider,
            ..Self::pinned(rail, shape)
        }
    }

    async fn bytes(self) -> usize {
        self.fit().await.bytes
    }

    async fn fit(self) -> Fit {
        use crate::tests::support::{keypair, Registry};
        let Self {
            rail,
            shape,
            payer,
            co_signer,
            legs,
            published,
            change_slots,
            reply_len,
            co_owners,
            curator,
            spl_legs,
            spent_inputs,
            second_tree,
        } = self;
        let spent_notes = spent_inputs.unwrap_or(shape.n_inputs()) as u64;
        let policy = rail.policy();
        let sender = keypair(1);
        let payer = payer.address(&sender);
        let m = published.unwrap_or(shape.n_outputs());
        let recipients: Vec<ShieldedKeypair> = (0..m - change_slots)
            .map(|index| keypair(10 + index as u8))
            .collect();
        let co_owner_keys: Vec<ShieldedKeypair> = (0..co_owners)
            .map(|index| keypair(60 + index as u8))
            .collect();
        let mut utxos: Vec<WalletUtxo> = (0..spent_notes)
            .map(|leaf| {
                let from_end = spent_notes - leaf;
                if rail.entry() || from_end > co_owners as u64 {
                    return None;
                }
                Some(ring_utxo(
                    &co_owner_keys[(from_end - 1) as usize],
                    Mint::SOL,
                    100,
                    leaf,
                ))
            })
            .zip(0..spent_notes)
            .map(|(co_owned, leaf)| match co_owned {
                Some(utxo) => utxo,
                None if (change_slots == 2 || spl_legs) && leaf == 0 => {
                    ring_utxo(&sender, MEASURED_SPL, 100, leaf)
                }
                None if rail.entry() => crate::tests::support::wallet(
                    spr_transaction::Utxo {
                        owner: sender.signing_pubkey(),
                        asset: Mint::SOL,
                        amount: 100,
                        blinding: spr_keypair::random_blinding(),
                        ring_program_id: None,
                        data: spr_transaction::Data::default(),
                    },
                    &sender.nullifier_key,
                    TREE_ID,
                    leaf,
                ),
                None => ring_utxo(&sender, Mint::SOL, 100, leaf),
            })
            .collect();
        if second_tree {
            let last = utxos.last_mut().unwrap();
            *last = crate::tests::support::wallet(
                last.utxo.clone(),
                &sender.nullifier_key,
                TREE_ID + 1,
                last.leaf_index,
            );
        }
        // An anonymous exit pays one destination.
        let leg_owners: Vec<ShieldedKeypair> = if rail.anonymous() {
            (0..legs.min(1)).map(|_| keypair(40)).collect()
        } else {
            (0..legs).map(|index| keypair(40 + index as u8)).collect()
        };
        let destinations: Vec<Address> = (0..legs)
            .map(|index| {
                let owner = &leg_owners[index.min(leg_owners.len() - 1)];
                owner.shielded_address().unwrap().solana_address().unwrap()
            })
            .collect();
        let with_legs = |transaction: &mut ConfidentialTransaction| {
            destinations
                .iter()
                .map(|recipient| {
                    if spl_legs {
                        return measured_spl_leg(transaction, *recipient);
                    }
                    transaction.withdraw_sol(1, *recipient).unwrap();
                    TransactInterfaceTransferAccounts::Sol(TransactSolTransferAccounts {
                        recipient: *recipient,
                    })
                })
                .collect::<Vec<_>>()
        };
        let settings = RingSettings {
            has_policy: policy,
            co_signer,
            delegate: (rail == Measured::Delegate).then_some(MEASURED_DELEGATE),
            ..RingSettings::new(rail.mode())
        };
        let owners: Vec<(&ShieldedKeypair, u64)> = core::iter::once(&sender)
            .chain(&recipients)
            .chain(&co_owner_keys)
            // The allow rule needs each destination enrolled.
            .chain(&leg_owners)
            .map(|owner| (owner, 1))
            .collect();
        let mut registry = Registry::new(&owners);
        if spl_legs {
            registry = registry.with_mint(MEASURED_SPL.asset, Default::default());
        }
        // Escrow and delivery name a registry the size of any other, never the system program's key.
        let chain = if policy {
            Chain::ring(settings).with_registry(registry, &crate::tests::pipeline_rules())
        } else {
            Chain::ring(settings).with_records(registry)
        };
        let chain = if curator {
            chain.with_curator(
                MEASURED_CURATOR,
                &zolana_ring_policy::RuleTable::builder()
                    .rule(zolana_ring_policy::Rule::require(
                        zolana_ring_policy::Subject::Sender,
                        zolana_ring_policy::ListId::Allow,
                    ))
                    .rule(zolana_ring_policy::Rule::require(
                        zolana_ring_policy::Subject::OutputOwner,
                        zolana_ring_policy::ListId::Allow,
                    ))
                    .rule(zolana_ring_policy::Rule::forbid(
                        zolana_ring_policy::Subject::OutputOwner,
                        zolana_ring_policy::ListId::Block,
                    ))
                    .build(),
            )
        } else {
            chain
        };
        let chain = if second_tree {
            chain.with_tree(TREE_ID + 1)
        } else {
            chain
        };
        let chain = if spl_legs {
            destinations.iter().fold(chain, |chain, recipient| {
                chain.with(
                    pda::associated_token_address_with_program(
                        recipient,
                        &MEASURED_SPL.asset,
                        &Address::new_from_array(SPL_TOKEN_PROGRAM_ID),
                    ),
                    token_account(token_state(MEASURED_SPL.asset, *recipient)),
                )
            })
        } else {
            chain
        };
        let client = chain.client();
        let assets = AssetRegistry::default();
        let size = FrameSize {
            client: &client,
            rail,
            shape,
            payer,
            co_signer: co_signer.map(|(signer, _)| signer),
        };
        let compact = published.is_some() || spent_inputs.is_some();
        let spent = |utxos: Vec<WalletUtxo>| {
            if compact {
                ConfidentialTransaction::new_compact_with_ring(utxos, payer, ring().program_id())
                    .unwrap()
            } else {
                paid_ring_transaction(utxos, payer)
            }
        };
        // Nothing returns to the sender on a frame of no change slot.
        let paid_amount = |index: usize| match (change_slots, index) {
            (0, 0) => {
                let spent = spent_notes * 100;
                spent - (recipients.len() as u64 - 1) - legs as u64
            }
            _ => 1,
        };
        let confidential = |utxos: Vec<WalletUtxo>| {
            let mut transaction = spent(utxos);
            for (index, recipient) in recipients.iter().enumerate() {
                transaction
                    .transfer_with_ring(
                        &recipient.shielded_address().unwrap(),
                        Mint::SOL,
                        paid_amount(index),
                        Some(ring().program_id()),
                    )
                    .unwrap();
            }
            let accounts = with_legs(&mut transaction);
            let mut transfer =
                owner_transfer(&sender, transaction).with_interface_transfer_accounts(accounts);
            if compact {
                transfer = transfer.with_shape(shape).unwrap();
            }
            for owner in &co_owner_keys {
                transfer = transfer.with_co_owner(CoOwner {
                    owner: owner.shielded_address().unwrap().solana_address().unwrap(),
                    nullifier_key: &owner.nullifier_key,
                });
            }
            transfer
        };
        match rail {
            Measured::Confidential
            | Measured::ConfidentialPolicy
            | Measured::ConfidentialEscrow => size.of(confidential(utxos)).await,
            Measured::InProofOwner
            | Measured::InProofOwnerPolicy
            | Measured::InProofOwnerEscrow => {
                size.of(confidential(utxos).with_in_proof_owner(&sender.signing_key))
                    .await
            }
            Measured::Anonymous
            | Measured::AnonymousPolicy
            | Measured::AnonymousEntry
            | Measured::AnonymousEntryPolicy => {
                let mut transaction = spent(utxos);
                let accounts = with_legs(&mut transaction);
                let mut transfer = owner_transfer(&sender, transaction)
                    .with_interface_transfer_accounts(accounts)
                    .with_anonymous_signer(&sender.signing_key)
                    .with_tags(fresh_wallet_tags(&sender));
                for owner in &co_owner_keys {
                    transfer = transfer.with_co_owner(CoOwner {
                        owner: owner.shielded_address().unwrap().solana_address().unwrap(),
                        nullifier_key: &owner.nullifier_key,
                    });
                }
                for (index, recipient) in recipients.iter().enumerate() {
                    let paying = payment(&ring_address(recipient), paid_amount(index));
                    transfer = transfer
                        .with_payment(match (index, reply_len) {
                            (0, Some(reply_len)) => {
                                paying.with_reply(measured_reply(&sender, reply_len))
                            }
                            _ => paying,
                        })
                        .unwrap();
                }
                size.of(transfer.with_shape(shape).unwrap()).await
            }
            Measured::Delegate => {
                assert_eq!(legs, 0, "the authority rail carries no public leg");
                let transfer = DelegateTransfer::new(DelegateTransferInput {
                    ring: ring(),
                    delegate: MEASURED_DELEGATE,
                    payer,
                    source: sender.shielded_address().unwrap(),
                    source_nullifier_key: &sender.nullifier_key,
                    inputs: utxos,
                    outputs: recipients
                        .iter()
                        .map(|recipient| DelegateOutput {
                            recipient: recipient.shielded_address().unwrap(),
                            asset: Mint::SOL.asset,
                            amount: 1,
                            tag: Some(recipient.viewing_pubkey().u()),
                        })
                        .collect(),
                })
                .with_assets(&assets);
                size.of(transfer).await
            }
        }
    }
}

#[derive(Clone, Copy)]
struct FrameSize<'c> {
    client: &'c RingClient<Chain, Chain>,
    rail: Measured,
    shape: spr_client::Shape,
    payer: Address,
    co_signer: Option<Address>,
}

impl FrameSize<'_> {
    /// A refusal past the v1 ceiling carries the bytes of the framed transfer.
    async fn of<R: Rail>(self, transfer: RingTransfer<R>) -> Fit {
        let transfer = match self.co_signer {
            Some(signer) => transfer.with_co_signer(signer),
            None => transfer,
        };
        match transfer.frame(self.client).await {
            Ok(unwitnessed) => {
                assert_eq!(
                    unwitnessed.frame.proof_inputs.check_shape().unwrap(),
                    self.shape
                );
                let budget = spr_client::ComputeBudgetConfig::new(0);
                let instruction = unwitnessed.instruction().unwrap();
                let size = spr_client::transaction_size(
                    &self.payer,
                    core::slice::from_ref(&instruction),
                    budget,
                )
                .unwrap();
                Fit {
                    bytes: size.bytes,
                    addresses: Some(size.addresses),
                }
            }
            Err(RingError::TransferTooWide { bytes, .. }) => Fit {
                bytes,
                addresses: None,
            },
            Err(error) => panic!("{:?} {:?}: {error}", self.rail, self.shape),
        }
    }
}

/// A memo pads the reply to `reply_len`, the head, the wincode and the record frame count.
fn measured_reply(
    sender: &ShieldedKeypair,
    reply_len: usize,
) -> zolana_ring_transaction::SenderMemo {
    let memo = reply_len.saturating_sub(custom_ring_interface::MIN_REPLY_LEN + 3);
    zolana_ring_transaction::SenderMemo {
        data: match memo {
            0 => spr_transaction::Data::default(),
            memo => {
                spr_transaction::Data::new(vec![spr_transaction::DataRecord::Memo(vec![0; memo])])
            }
        },
        ..own_reply(sender)
    }
}

/// An associated token account the policy read finds owned by `recipient`.
fn measured_spl_leg(
    transaction: &mut ConfidentialTransaction,
    recipient: Address,
) -> TransactInterfaceTransferAccounts {
    transaction
        .withdraw_to(
            MEASURED_SPL.asset,
            1,
            recipient,
            Some(Address::new_from_array(SPL_TOKEN_PROGRAM_ID)),
        )
        .unwrap()
}

/// One JSON line per keyed measurement when `RING_FIT_REPORT` names the file.
#[tokio::test]
#[ignore = "writes the file RING_FIT_REPORT names"]
async fn ring_fit_report_measures_every_keyed_shape_with_withdrawal_legs() {
    let path = std::env::var("RING_FIT_REPORT").expect("RING_FIT_REPORT names the report file");
    let mut lines = Vec::new();
    for shape in spr_client::SPP_SUPPORTED_SHAPES {
        for rail in Measured::COLUMNS
            .into_iter()
            .filter(|rail| rail.keyed(shape))
        {
            for payer in [rail.sweep_payer(), Payer::Outsider] {
                for co_signer in [None, Some(MEASURED_CO_SIGNER)] {
                    for legs in [0usize, 1, 2, 3, 4, 6, 8, 12, 16, 20, 24, 28, 32] {
                        if legs > 0 && rail == Measured::Delegate {
                            break;
                        }
                        let served = super::transfer_key(
                            custom_ring_interface::key_catalog::TransferSpend {
                                rail: rail.ring_rail(),
                                inputs: shape.n_inputs(),
                                outputs: shape.n_outputs(),
                                spends_default_ring: rail.entry(),
                                legs,
                                owners: 0,
                                pools: custom_ring_interface::key_catalog::RecordPools::default(),
                                wide: false,
                            },
                        );
                        if served.is_none() {
                            break;
                        }
                        let fit = Measure {
                            payer,
                            co_signer,
                            legs,
                            ..Measure::pinned(rail, shape)
                        }
                        .fit()
                        .await;
                        let addresses = fit
                            .addresses
                            .map_or_else(|| "null".to_owned(), |addresses| addresses.to_string());
                        lines.push(format!(
                            r#"{{"rail":"{rail:?}","payer":"{payer:?}","co_signer":{},"n_in":{},"n_out":{},"legs":{legs},"bytes":{},"addresses":{addresses}}}"#,
                            co_signer.is_some(),
                            shape.n_inputs(),
                            shape.n_outputs(),
                            fit.bytes
                        ));
                        if fit.bytes > solana_message::v1::MAX_TRANSACTION_SIZE {
                            break;
                        }
                    }
                }
            }
        }
    }
    std::fs::write(path, lines.join("\n") + "\n").unwrap();
}

/// The program cannot depend on the SDK's ciphertexts, the SDK pins the sizes.
mod every_transfer_shape_takes_its_pinned_transaction_size {
    use super::*;

    /// A test per column for nextest to run in parallel.
    macro_rules! column_tests {
        ($($test:ident: $column:ident),+ $(,)?) => {
            const TESTED: [Measured; Measured::COLUMNS.len()] = [$(Measured::$column),+];
            $(
                #[tokio::test]
                async fn $test() {
                    assert_pinned_column(Measured::$column).await;
                }
            )+
        };
    }

    async fn assert_pinned_column(rail: Measured) {
        let column = Measured::COLUMNS
            .iter()
            .position(|column| *column == rail)
            .expect("a column");
        let pinned: Vec<_> = SIZE_PINS.iter().map(|pin| pin.bytes[column]).collect();
        assert_eq!(
            measured_column(rail).await,
            pinned,
            "{rail:?}, `table` prints SIZE_PINS"
        );
    }

    async fn measured_column(rail: Measured) -> Vec<Option<usize>> {
        let mut bytes = Vec::new();
        for shape in spr_client::SPP_SUPPORTED_SHAPES {
            bytes.push(if rail.keyed(shape) {
                Some(Measure::pinned(rail, shape).bytes().await)
            } else {
                None
            });
        }
        bytes
    }

    column_tests! {
        confidential: Confidential,
        confidential_policy: ConfidentialPolicy,
        confidential_escrow: ConfidentialEscrow,
        in_proof_owner: InProofOwner,
        in_proof_owner_policy: InProofOwnerPolicy,
        in_proof_owner_escrow: InProofOwnerEscrow,
        anonymous: Anonymous,
        anonymous_policy: AnonymousPolicy,
        anonymous_entry: AnonymousEntry,
        anonymous_entry_policy: AnonymousEntryPolicy,
        delegate: Delegate,
    }

    #[test]
    fn every_row_is_a_supported_shape_and_every_column_has_its_test() {
        let rows: Vec<_> = SIZE_PINS.iter().map(|pin| (pin.n_in, pin.n_out)).collect();
        let shapes: Vec<_> = spr_client::SPP_SUPPORTED_SHAPES
            .iter()
            .map(|shape| (shape.n_inputs(), shape.n_outputs()))
            .collect();
        assert_eq!(rows, shapes);
        assert_eq!(TESTED, Measured::COLUMNS);
    }

    #[tokio::test]
    #[ignore = "prints SIZE_PINS, run with --nocapture and paste the output"]
    async fn table() {
        let mut columns = Vec::new();
        for rail in Measured::COLUMNS {
            columns.push(measured_column(rail).await);
        }
        for (row, shape) in spr_client::SPP_SUPPORTED_SHAPES.iter().enumerate() {
            let bytes: Vec<_> = columns.iter().map(|column| column[row]).collect();
            println!(
                "    SizePin {{ n_in: {}, n_out: {}, bytes: {bytes:?} }},",
                shape.n_inputs(),
                shape.n_outputs()
            );
        }
    }
}

/// Each confidential input class fits one transaction on both rails without a policy.
#[tokio::test]
async fn every_confidential_class_fits_the_signer_and_in_proof_rails_owner_paid_or_relayed() {
    let narrow = custom_ring_interface::key_catalog::TRANSFER_SHAPES
        .into_iter()
        .filter(|shape| !shape.entry && !shape.wide);
    for family in narrow {
        let shape = spr_client::Shape::new(usize::from(family.inputs), usize::from(family.outputs));
        for rail in [Measured::Confidential, Measured::InProofOwner] {
            for payer in [rail.sweep_payer(), Payer::Outsider] {
                let fit = Measure {
                    payer,
                    ..Measure::pinned(rail, shape)
                }
                .fit()
                .await;
                assert!(fit.addresses.is_some(), "{rail:?} {payer:?} {shape:?}");
            }
        }
    }
}

/// A class stops at its catalog row, a wider spend merges first.
#[test]
fn a_shape_past_a_confidential_class_is_unkeyed() {
    use crate::shape_keyed;
    use custom_ring_interface::key_catalog::{RecordPools, TransferSpend};
    use spr_client::Shape;
    assert!(shape_keyed(RingRail::Confidential, Shape::IN32_OUT2));
    assert!(shape_keyed(RingRail::Confidential, Shape::IN16_OUT8));
    assert!(!shape_keyed(RingRail::Confidential, Shape::new(4, 16)));
    for (inputs, outputs) in [(33, 2), (25, 4), (25, 8), (1, 16)] {
        let spend = TransferSpend {
            rail: RingRail::Confidential,
            inputs,
            outputs,
            spends_default_ring: false,
            legs: 0,
            owners: 0,
            pools: RecordPools::default(),
            wide: false,
        };
        assert_eq!(super::transfer_key(spend), None, "{inputs}x{outputs}");
    }
}

/// The limits the byte model names, each frame measured below and at its ceiling.
#[tokio::test]
async fn every_frame_limit_of_the_byte_model_holds() {
    use spr_client::Shape;
    let ceiling = solana_message::v1::MAX_TRANSACTION_SIZE;
    let pin = |measure: Measure| async move { measure.bytes().await };

    // An entry at its widest reply.
    assert_eq!(pin(ceiling_entry(CEILING_REPLY_LEN)).await, ceiling - 1);

    // Plain policy at 24x4 with an outsider payer.
    let signer_policy = Measure {
        payer: Payer::Outsider,
        ..Measure::pinned(Measured::ConfidentialPolicy, Shape::new(24, 4))
    };
    let in_proof_policy = Measure {
        payer: Payer::Outsider,
        ..Measure::pinned(Measured::InProofOwnerPolicy, Shape::new(24, 4))
    };
    assert_eq!(pin(signer_policy).await, 3245);
    assert_eq!(pin(in_proof_policy).await, 3244);

    // An outsider payer adds its signature and key.
    let owner_paid = Measure::pinned(Measured::Confidential, Shape::IN16_OUT8);
    assert_eq!(
        pin(Measure {
            payer: Payer::Outsider,
            ..owner_paid
        })
        .await
            - pin(owner_paid).await,
        96
    );

    // The extras keep their slopes.
    let base = Measure::pinned(Measured::ConfidentialPolicy, Shape::new(2, 2));
    let base_bytes = pin(base).await;
    assert_eq!(
        pin(Measure {
            curator: true,
            ..base
        })
        .await,
        base_bytes + 41,
        "a curator registry"
    );
    // Three published slots leave room for the SPL change in a four output frame.
    let wider = Measure {
        published: Some(3),
        ..Measure::pinned(Measured::ConfidentialPolicy, Shape::new(2, 4))
    };
    let spl = pin(Measure {
        legs: 1,
        spl_legs: true,
        ..wider
    })
    .await;
    assert!(spl > pin(wider).await, "an SPL leg under a policy");
}

/// Each boundary the model prices, on the side a frame fits and the side it is refused.
#[tokio::test]
async fn every_frame_boundary_takes_its_modelled_bytes() {
    use spr_client::Shape;
    let relayed = Measure::relayed;
    let key_escrow_co_signed = Measure {
        co_signer: Some(MEASURED_CO_SIGNER),
        ..relayed(Measured::ConfidentialEscrow, Shape::new(24, 4))
    };
    let loaded_commitment = Measure {
        co_signer: Some(MEASURED_CO_SIGNER),
        legs: 4,
        ..relayed(Measured::Anonymous, Shape::new(24, 2))
    };
    let with_reply = |rail, inputs| Measure {
        reply_len: Some(custom_ring_interface::MIN_REPLY_LEN),
        ..relayed(rail, Shape::new(inputs, 8))
    };
    let compact_fifteen = Measure {
        spent_inputs: Some(15),
        ..relayed(Measured::ConfidentialPolicy, Shape::new(16, 8))
    };
    for (measure, bytes) in [
        (with_reply(Measured::AnonymousEntry, 5), 4183),
        (with_reply(Measured::Anonymous, 12), 3918),
        (
            relayed(Measured::ConfidentialPolicy, Shape::new(16, 8)),
            3433,
        ),
        (
            relayed(Measured::InProofOwnerPolicy, Shape::new(16, 8)),
            3432,
        ),
        (compact_fifteen, 3368),
        (key_escrow_co_signed, 3375),
        (loaded_commitment, 3096),
    ] {
        assert_eq!(
            measure.bytes().await,
            bytes,
            "{:?} {:?}",
            measure.rail,
            measure.shape
        );
    }
}

/// A co-signer and each SOL leg add the same bytes at any width.
#[tokio::test]
async fn co_signers_and_sol_legs_keep_their_slopes() {
    use spr_client::Shape;
    for rail in [
        Measured::Confidential,
        Measured::InProofOwnerPolicy,
        Measured::Anonymous,
        Measured::AnonymousEntry,
    ] {
        let base = Measure::pinned(rail, Shape::new(2, 2));
        let with_legs = |legs| Measure { legs, ..base };
        let later_leg = if rail.anonymous() { 11 } else { 43 };
        let plain = base.bytes().await;
        assert_eq!(
            Measure {
                co_signer: Some(MEASURED_CO_SIGNER),
                ..base
            }
            .bytes()
            .await,
            plain + 130,
            "{rail:?}"
        );
        assert_eq!(with_legs(1).bytes().await, plain + 75, "{rail:?}");
        assert_eq!(
            with_legs(4).bytes().await,
            plain + 75 + 3 * later_leg,
            "{rail:?}"
        );
    }
}

/// An SPL leg names more accounts than a SOL leg, and a policy adds its token owner.
#[tokio::test]
async fn spl_legs_take_their_accounts_and_the_policy_owner_field() {
    use spr_client::Shape;
    for (rail, first, later) in [
        (Measured::Confidential, 207, 79),
        (Measured::ConfidentialPolicy, 207, 79),
        (Measured::ConfidentialEscrow, 207, 79),
        (Measured::Anonymous, 207, 47),
        (Measured::AnonymousPolicy, 207, 47),
    ] {
        let at = |legs| Measure {
            legs,
            spl_legs: legs > 0,
            change_slots: 2,
            ..Measure::pinned(rail, Shape::new(2, 4))
        };
        let plain = at(0).bytes().await;
        assert_eq!(at(1).bytes().await, plain + first, "{rail:?}");
        assert_eq!(at(2).bytes().await, plain + first + later, "{rail:?}");
    }
}

/// A second input tree adds its account, its root indices and one bitmap bit per input.
#[tokio::test]
async fn a_second_input_tree_takes_its_account_context_and_bitmap() {
    use spr_client::Shape;
    for (measure, bytes) in [
        (
            Measure::pinned(Measured::Confidential, Shape::new(2, 2)),
            1365 + 38,
        ),
        (
            Measure::pinned(Measured::Anonymous, Shape::new(2, 2)),
            1428 + 38,
        ),
        (
            Measure::pinned(Measured::ConfidentialPolicy, Shape::new(16, 8)),
            3337 + 39,
        ),
        (
            Measure::relayed(Measured::ConfidentialPolicy, Shape::new(24, 4)),
            3245 + 40,
        ),
        (
            Measure::relayed(Measured::InProofOwnerPolicy, Shape::new(24, 4)),
            3244 + 40,
        ),
    ] {
        let second_tree = Measure {
            second_tree: true,
            ..measure
        };
        assert_eq!(
            second_tree.bytes().await,
            bytes,
            "{:?} {:?}",
            measure.rail,
            measure.shape
        );
    }
}

/// Compact padding removes a body and a slot per omitted output.
#[tokio::test]
async fn omitted_slots_save_their_bytes_on_each_family() {
    use spr_client::Shape;
    for (rail, saved) in [
        (Measured::Confidential, 177),
        (Measured::ConfidentialPolicy, 177),
        (Measured::Anonymous, 177),
    ] {
        let at = |published| Measure {
            published: Some(published),
            ..Measure::pinned(rail, Shape::IN1_OUT4)
        };
        assert_eq!(at(3).bytes().await - at(2).bytes().await, saved, "{rail:?}");
    }
}

/// A change slot carries a body like any slot, a reply costs its length per body.
#[tokio::test]
async fn change_slots_cost_nothing_and_replies_move_each_body() {
    use spr_client::Shape;
    let base = Measure::pinned(Measured::Anonymous, Shape::new(2, 4));
    let at = |change_slots| Measure {
        change_slots,
        ..base
    };
    assert_eq!(at(0).bytes().await, at(2).bytes().await);
    let replied = Measure {
        reply_len: Some(custom_ring_interface::MIN_REPLY_LEN),
        ..base
    };
    assert_eq!(
        replied.bytes().await - base.bytes().await,
        2 + 4 * custom_ring_interface::MIN_REPLY_LEN,
        "the length and one reply per body"
    );
    let co_owned = Measure {
        co_owners: 1,
        ..base
    };
    assert_eq!(co_owned.bytes().await - base.bytes().await, 32 + 65);
}

#[tokio::test]
async fn a_confidential_policy_shape_past_one_transaction_is_refused_before_proving() {
    use crate::tests::support::{keypair, payer, Registry};
    let sender = keypair(1);
    let shape = spr_client::Shape::IN16_OUT8;
    let recipients: Vec<ShieldedKeypair> = (0..shape.n_outputs() - 1)
        .map(|index| keypair(10 + index as u8))
        .collect();
    // Withdrawal legs push the widest eight output class past one transaction.
    let leg_owners: Vec<ShieldedKeypair> = (0..12).map(|index| keypair(40 + index)).collect();
    let owners: Vec<(&ShieldedKeypair, u64)> = core::iter::once(&sender)
        .chain(&recipients)
        .chain(&leg_owners)
        .map(|owner| (owner, 1))
        .collect();
    let client = Chain::ring(RingSettings {
        has_policy: true,
        co_signer: Some(MEASURED_CO_SIGNER),
        ..RingSettings::new(RingMode::Confidential)
    })
    .with_registry(Registry::new(&owners), &crate::tests::pipeline_rules())
    .client();
    let utxos = (0..shape.n_inputs() as u64)
        .map(|leaf| ring_utxo(&sender, Mint::SOL, 100, leaf))
        .collect();
    let mut transaction = paid_ring_transaction(utxos, payer());
    for recipient in &recipients {
        transaction
            .transfer_with_ring(
                &recipient.shielded_address().unwrap(),
                Mint::SOL,
                1,
                Some(ring().program_id()),
            )
            .unwrap();
    }
    let accounts = leg_owners
        .iter()
        .map(|owner| {
            let recipient = owner.shielded_address().unwrap().solana_address().unwrap();
            transaction.withdraw_sol(1, recipient).unwrap();
            TransactInterfaceTransferAccounts::Sol(TransactSolTransferAccounts { recipient })
        })
        .collect();
    let transfer = owner_transfer(&sender, transaction)
        .with_interface_transfer_accounts(accounts)
        .with_in_proof_owner(&sender.signing_key)
        .with_co_signer(MEASURED_CO_SIGNER.0);
    let refused = transfer.measure(&client).await;
    assert!(
        matches!(
            refused,
            Err(RingError::TransferTooWide { inputs, outputs, bytes, limit })
                if (inputs, outputs) == (shape.n_inputs(), shape.n_outputs()) && bytes > limit
        ),
        "{refused:?}"
    );
}

/// A funder stands apart from the owner run, the hidden owner alone may not fund a leg.
#[tokio::test]
async fn an_anonymous_deposit_leg_takes_a_separate_funder_but_never_the_hidden_owner() {
    let sender = &crate::tests::support::keypair(1);
    let paid = ring_address(&crate::tests::support::keypair(2));
    let stage = |funder: Address, request_tag| {
        let mut transaction = ring_transaction(vec![ring_utxo(sender, Mint::SOL, 10, 0)]);
        transaction.deposit_sol(5, funder).unwrap();
        owner_transfer(sender, transaction)
            .with_interface_transfer_accounts(vec![TransactInterfaceTransferAccounts::Sol(
                TransactSolTransferAccounts { recipient: funder },
            )])
            .with_anonymous_signer(&sender.signing_key)
            .with_payment(AnonymousPayment {
                request_tag,
                ..payment(&paid, 4)
            })
            .unwrap()
    };
    let chain = Chain::ring(anonymous());
    assert!(stage_anonymous(
        &stage(crate::tests::support::payer(), Some([9; 32])),
        &chain
    )
    .await
    .is_ok());
    for tag in [None, Some(paid.recipient.viewing_pubkey.u())] {
        assert!(matches!(
            stage_anonymous(&stage(crate::tests::support::payer(), tag), &chain).await,
            Err(RingError::DepositBootstrapTag)
        ));
    }
    let separate = stage(Address::new_from_array([0x66; 32]), Some([9; 32]));
    let staged = stage_anonymous(&separate, &chain).await.unwrap();
    assert!(staged.owner_signers.is_empty());
    let hidden = sender.shielded_address().unwrap().solana_address().unwrap();
    assert!(matches!(
        stage_anonymous(&stage(hidden, Some([9; 32])), &chain).await,
        Err(RingError::AnonymousPublicSignerLinksOwner)
    ));
}

/// The waiver admits each unproven hidden owner party the default refuses, a hidden co-signer stays
/// refused.
#[tokio::test]
async fn an_accepted_exposure_admits_each_party_the_default_refuses_but_no_hidden_co_signer() {
    use crate::tests::support::keypair;
    let sender = &keypair(1);
    let paid = ring_address(&keypair(2));
    let hidden = sender.shielded_address().unwrap().solana_address().unwrap();
    let chain = enrolled(&[sender, &keypair(2)]);
    async fn exposed(
        transfer: AnonymousTransfer<'_>,
        exposure: OwnerExposure,
        chain: &Chain,
    ) -> Result<(), RingError> {
        let transfer = transfer.with_owner_exposure(exposure);
        stage_anonymous(&transfer, chain).await.map(|_| ())
    }
    let zero_key_spend = || {
        owner_transfer(
            sender,
            ring_transaction(vec![zero_key(ring_utxo(sender, Mint::SOL, 10, 0))]),
        )
        .with_anonymous_signer(&sender.signing_key)
    };
    let hidden_payer = || {
        owner_transfer(
            sender,
            paid_ring_transaction(vec![ring_utxo(sender, Mint::SOL, 10, 0)], hidden),
        )
        .with_anonymous_signer(&sender.signing_key)
    };
    let hidden_funder = || {
        let mut transaction = ring_transaction(vec![ring_utxo(sender, Mint::SOL, 10, 0)]);
        transaction.deposit_sol(5, hidden).unwrap();
        owner_transfer(sender, transaction)
            .with_interface_transfer_accounts(vec![TransactInterfaceTransferAccounts::Sol(
                TransactSolTransferAccounts { recipient: hidden },
            )])
            .with_anonymous_signer(&sender.signing_key)
            .with_payment(AnonymousPayment {
                request_tag: Some([9; 32]),
                ..payment(&paid, 4)
            })
            .unwrap()
    };
    let hidden_exit = || {
        let mut transaction = ring_transaction(vec![ring_utxo(sender, Mint::SOL, 10, 0)]);
        transaction.withdraw_sol(4, hidden).unwrap();
        owner_transfer(sender, transaction)
            .with_interface_transfer_accounts(vec![TransactInterfaceTransferAccounts::Sol(
                TransactSolTransferAccounts { recipient: hidden },
            )])
            .with_anonymous_signer(&sender.signing_key)
    };
    assert!(matches!(
        exposed(zero_key_spend(), OwnerExposure::Refused, &chain).await,
        Err(RingError::ZeroKeyInputUnnamed { index: 0 })
    ));
    assert!(matches!(
        exposed(hidden_payer(), OwnerExposure::Refused, &chain).await,
        Err(RingError::AnonymousPublicSignerLinksOwner)
    ));
    assert!(matches!(
        exposed(hidden_funder(), OwnerExposure::Refused, &chain).await,
        Err(RingError::AnonymousPublicSignerLinksOwner)
    ));
    assert!(matches!(
        exposed(hidden_exit(), OwnerExposure::Refused, &chain).await,
        Err(RingError::AnonymousExitLinksOwner(exit)) if exit == hidden
    ));
    for transfer in [
        zero_key_spend(),
        hidden_payer(),
        hidden_funder(),
        hidden_exit(),
    ] {
        exposed(transfer, OwnerExposure::Accepted, &chain)
            .await
            .unwrap();
    }

    let client = Chain::ring(RingSettings {
        co_signer: Some((hidden, custom_ring_interface::CoSignScope::TRANSFERS)),
        ..anonymous()
    })
    .client();
    let co_signed = owner_transfer(
        sender,
        ring_transaction(vec![ring_utxo(sender, Mint::SOL, 10, 0)]),
    )
    .with_co_signer(hidden)
    .with_anonymous_signer(&sender.signing_key)
    .with_payment(payment(&paid, 4))
    .unwrap()
    .with_owner_exposure(OwnerExposure::Accepted);
    assert!(matches!(
        co_signed.assemble(&client).await,
        Err(RingError::Program(CustomRingError::CoSignerIsOwner))
    ));
}

#[test]
fn a_payment_total_past_a_u64_is_refused() {
    assert!(matches!(
        super::selection::payment_total([u64::MAX, 1]),
        Err(RingError::PaymentOverflow)
    ));
}

#[tokio::test]
async fn automatic_selection_skips_a_zero_key_note_and_names_the_exposure() {
    use crate::tests::support::{keypair, payer};
    let sender = keypair(1);
    let paid = ring_address(&keypair(2));
    let client = enrolled(&[&sender, &keypair(2)]).client();
    let utxos = vec![
        ring_utxo(&sender, Mint::SOL, 10, 0),
        zero_key(ring_utxo(&sender, Mint::SOL, 90, 1)),
    ];
    let owner = MoveSender {
        sender: &sender,
        payer: payer(),
    };
    let pay = |amount| owner.anonymous_move(&utxos, vec![RingPayment::new(paid.clone(), amount)]);
    let selected = pay(10).select(&client).await.unwrap();
    assert!(selected
        .rail
        .owner
        .transaction
        .inputs()
        .iter()
        .all(|input| input.nullifier_pubkey != ZERO_NULLIFIER_PUBKEY));
    assert!(matches!(
        pay(50).select(&client).await,
        Err(RingError::UnfundedPastExposure {
            amount: 50,
            exposed_if_spent: 90,
            ..
        })
    ));
    let merged =
        crate::select_merge_where(&utxos, Mint::SOL.asset, 8, &Default::default(), |_| true);
    assert!(matches!(
        merged,
        Err(spr_transaction::TransactionError::NothingToMerge { .. })
    ));
}

/// The hidden rail and the signer rail refuse the wallet's zero-key note unless it was named.
#[tokio::test]
async fn only_a_named_public_spend_takes_the_wallets_zero_key_note() {
    use crate::tests::support::keypair;
    let sender = keypair(1);
    let note = zero_key(ring_utxo(&sender, Mint::SOL, 10, 0));
    let chain = enrolled(&[&sender]);
    let hidden = owner_transfer(&sender, ring_transaction(vec![note.clone()]))
        .with_anonymous_signer(&sender.signing_key);
    assert!(matches!(
        stage_anonymous(&hidden, &chain).await,
        Err(RingError::ZeroKeyInputUnnamed { index: 0 })
    ));

    let config = ring().require_config(&chain).await.unwrap();
    let wallet = sender.shielded_address().unwrap().solana_address().unwrap();
    let public = owner_transfer(&sender, ring_transaction(vec![note.clone()])).spend_public(wallet);
    let staged = public.rail.stage(&config, None).await.unwrap();
    assert!(matches!(staged.spend, Spend::PublicOwners));
    assert_eq!(staged.owner_signers, [wallet]);

    let other = Address::new_from_array([9; 32]);
    let misnamed =
        owner_transfer(&sender, ring_transaction(vec![note.clone()])).spend_public(other);
    assert!(matches!(
        misnamed.rail.stage(&config, None).await,
        Err(RingError::PublicSpendWalletMismatch { named, .. }) if named == other
    ));

    let confidential = Chain::ring(RingSettings::new(RingMode::Confidential));
    let config = ring().require_config(&confidential).await.unwrap();
    let signer = owner_transfer(&sender, ring_transaction(vec![note.clone()]));
    assert!(matches!(
        signer
            .rail
            .stage(ring(), &confidential, &config, None)
            .await,
        Err(RingError::ZeroKeyInputUnnamed { index: 0 })
    ));
    let named = owner_transfer(&sender, ring_transaction(vec![note])).spend_public(wallet);
    assert!(matches!(
        named.rail.stage(&config, None).await.unwrap().spend,
        Spend::Owner(_)
    ));
}

/// A public co-owner may bring a zero-key note beside the hidden sender's own keyed note.
#[tokio::test]
async fn a_public_co_owners_zero_key_note_stands_beside_a_hidden_sender() {
    use crate::tests::support::keypair;
    let sender = keypair(1);
    let co_owner = keypair(3);
    let chain = enrolled(&[&sender, &co_owner]);
    let notes = vec![
        ring_utxo(&sender, Mint::SOL, 10, 0),
        zero_key(ring_utxo(&co_owner, Mint::SOL, 10, 1)),
    ];
    let owner = co_owner
        .shielded_address()
        .unwrap()
        .solana_address()
        .unwrap();
    let transfer = owner_transfer(&sender, ring_transaction(notes))
        .with_anonymous_signer(&sender.signing_key)
        .with_co_owner(CoOwner {
            owner,
            nullifier_key: &co_owner.nullifier_key,
        });
    let staged = stage_anonymous(&transfer, &chain).await.unwrap();
    assert_eq!(staged.owner_signers, [owner]);
}

/// The hidden owner's secret must not complete a zero-key input, its nullifier would mismatch.
#[test]
fn each_input_takes_the_secret_its_own_nullifier_names() {
    use crate::tests::support::keypair;
    use num_bigint::BigUint;
    let owner = keypair(1);
    let keyed = ring_utxo(&owner, Mint::SOL, 10, 0);
    let zero = zero_key(ring_utxo(&owner, Mint::SOL, 10, 1));
    let input_of = |note: &WalletUtxo| TransferInput {
        utxo: spr_transaction::utxo::ProofInputUtxo::try_from(
            &spr_transaction::utxo::SppProofInputUtxo::from(note.clone()),
        )
        .unwrap(),
        is_dummy: BigUint::default(),
        state_path_elements: Vec::new(),
        state_path_index: BigUint::default(),
        nullifier_low_value: BigUint::default(),
        nullifier_next_value: BigUint::default(),
        nullifier_low_path_elements: Vec::new(),
        nullifier_low_path_index: BigUint::default(),
        tree_slot: BigUint::default(),
        nullifier: BigUint::from_bytes_be(&note.nullifier),
        owner_pk_hash: BigUint::from_bytes_be(
            &owner.signing_pubkey().owner_proof_input_hash().unwrap(),
        ),
        nullifier_secret: None,
    };
    let mut inputs = [input_of(&keyed), input_of(&zero)];
    TransferAuthority {
        owner: Some(OwnerKey::Held(&owner.nullifier_key)),
        co_owners: Vec::new(),
    }
    .complete_inputs(&mut inputs)
    .unwrap();
    assert_eq!(
        inputs[0].nullifier_secret,
        Some(BigUint::from_bytes_be(&*owner.nullifier_key.secret()))
    );
    assert_eq!(inputs[1].nullifier_secret, Some(BigUint::default()));
}

#[test]
fn a_transaction_past_the_account_bound_is_refused_before_proving() {
    let capacity = |rows, authorization| OwnerCapacity {
        rows,
        authorization,
        n_inputs: 24,
        co_signers: 2,
        legs: 4,
    };
    // 64 addresses less 4 for SPP, 6 for the ring, 24 nullifier PDAs, 2 co-signers with their records and 4 legs.
    assert!(check_owner_capacity(&capacity(22, RowAuthorization::Run)).is_ok());
    assert!(matches!(
        check_owner_capacity(&capacity(23, RowAuthorization::Run)),
        Err(RingError::TooManyOwnerSigners {
            owners: 23,
            limit: 22
        })
    ));
    // An in-proof row signs inside SPP's proof and takes no run address.
    assert!(check_owner_capacity(&capacity(23, RowAuthorization::InProof)).is_ok());
    assert!(matches!(
        check_owner_capacity(&capacity(24, RowAuthorization::InProof)),
        Err(RingError::TooManyOwnerSigners {
            owners: 24,
            limit: 23
        })
    ));
}

#[tokio::test]
async fn a_keyed_input_spends_under_its_owners_enrolled_key_and_a_zero_key_waives_it() {
    use crate::tests::support::keypair;
    let sender = keypair(1);
    let address = sender.shielded_address().unwrap();
    let rekeyed = spr_keypair::ShieldedAddress {
        nullifier_pubkey: keypair(2).shielded_address().unwrap().nullifier_pubkey,
        ..address
    };
    let keyed = || ring_transaction(vec![ring_utxo(&sender, Mint::SOL, 10, 0)]);
    let on_chain = |rows: &[spr_keypair::ShieldedAddress]| {
        Chain::ring(RingSettings::new(RingMode::Confidential))
            .with_tracking(rows)
            .client()
    };
    let enrolled = on_chain(&[address]);
    assert!(owner_transfer(&sender, keyed())
        .frame(&enrolled)
        .await
        .is_ok());
    let another_key = on_chain(&[rekeyed]);
    assert!(matches!(
        owner_transfer(&sender, keyed())
            .frame(&another_key)
            .await
            .err(),
        Some(RingError::InputKeyNotEnrolled { index: 0 })
    ));
}

/// Any nonzero key pays, the zero key pays an unregistered owner alone, the literal zero pays no one.
#[tokio::test]
async fn an_output_takes_any_nonzero_key_and_the_zero_key_only_for_an_absent_owner() {
    use crate::tests::support::keypair;
    let (sender, payee) = (keypair(1), keypair(2));
    let (from, to) = (
        sender.shielded_address().unwrap(),
        payee.shielded_address().unwrap(),
    );
    let paying = |recipient: &spr_keypair::ShieldedAddress| {
        let mut transaction = ring_transaction(vec![ring_utxo(&sender, Mint::SOL, 10, 0)]);
        transaction
            .transfer_with_ring(recipient, Mint::SOL, 3, Some(ring().program_id()))
            .unwrap();
        owner_transfer(&sender, transaction)
    };
    let client = |rows: &[spr_keypair::ShieldedAddress]| {
        Chain::ring(RingSettings::new(RingMode::Confidential))
            .with_tracking(rows)
            .client()
    };
    let zero = spr_keypair::ShieldedAddress {
        nullifier_pubkey: ZERO_NULLIFIER_PUBKEY,
        ..to
    };
    let enrolled = client(&[from, to]);
    let rekeyed = spr_keypair::ShieldedAddress {
        nullifier_pubkey: from.nullifier_pubkey,
        ..to
    };
    assert!(paying(&to).frame(&enrolled).await.is_ok());
    assert!(paying(&zero).frame(&client(&[from])).await.is_ok());
    assert!(paying(&to).frame(&client(&[from])).await.is_ok());
    assert!(paying(&rekeyed).frame(&enrolled).await.is_ok());
    assert!(matches!(
        paying(&zero).frame(&enrolled).await.err(),
        Some(RingError::EnrolledRecipientAtZeroKey { .. })
    ));
    let literal = spr_keypair::ShieldedAddress {
        nullifier_pubkey: [0; 32],
        ..to
    };
    for chain in [client(&[from]), enrolled] {
        assert!(matches!(
            paying(&literal).frame(&chain).await.err(),
            Some(RingError::RecipientLiteralZeroKey { .. })
        ));
    }
}

#[tokio::test]
async fn a_zero_key_payment_to_an_enrolled_owner_fails_after_viewing_key_resolution() {
    use crate::{
        tests::support::{keypair, Registry},
        SaltedOwnerCheck,
    };
    use custom_ring_interface::domain;
    use zolana_ring_policy::{ListId, Rule, RuleTable, Subject};
    let (sender, payee) = (keypair(1), keypair(2));
    let (from, current) = (
        sender.shielded_address().unwrap(),
        payee.shielded_address().unwrap(),
    );
    let old = RingAddress {
        recipient: spr_keypair::ShieldedAddress {
            nullifier_pubkey: ZERO_NULLIFIER_PUBKEY,
            viewing_pubkey: spr_keypair::ViewingKey::new().pubkey(),
            ..current
        },
        ring_program_id: ring().program_id(),
    };
    let paying = |recipient: &spr_keypair::ShieldedAddress| {
        let mut transaction = ring_transaction(vec![ring_utxo(&sender, Mint::SOL, 10, 0)]);
        transaction
            .transfer_with_ring(recipient, Mint::SOL, 3, Some(ring().program_id()))
            .unwrap();
        owner_transfer(&sender, transaction)
    };
    let chain =
        Chain::ring(RingSettings::new(RingMode::Confidential)).with_tracking(&[from, current]);
    let resolved = SaltedOwnerCheck {
        ring: ring(),
        address: &old,
    }
    .resolve(None, &chain)
    .await
    .unwrap();
    assert_eq!(resolved.nullifier_pk, ZERO_NULLIFIER_PUBKEY);
    assert_eq!(resolved.viewing_pubkey, current.viewing_pubkey);
    let refreshed = spr_keypair::ShieldedAddress {
        viewing_pubkey: resolved.viewing_pubkey,
        ..old.recipient
    };
    let client = chain.client();
    assert!(matches!(
        paying(&refreshed).frame(&client).await.err(),
        Some(RingError::EnrolledRecipientAtZeroKey { .. })
    ));
    assert!(matches!(
        paying(&old.recipient).frame(&client).await.err(),
        Some(RingError::EnrolledRecipientAtZeroKey { .. })
    ));

    let rules = RuleTable::builder()
        .rule(Rule::forbid(Subject::OutputOwner, ListId::PrivateBlock))
        .build();
    // Both owners' salts reach the output key check, the enrolled payee at the zero key refuses there.
    let salt = [7; 32];
    let salted = Chain::ring(RingSettings::new(RingMode::Confidential))
        .with_registry(Registry::new(&[(&sender, 0)]), &rules)
        .with_tracking_tag(&[from, current], domain::list_tag(&salt).unwrap())
        .client();
    let member_of = |address: &spr_keypair::ShieldedAddress| {
        Member::from_bytes(address.signing_pubkey.owner_proof_input_hash().unwrap()).unwrap()
    };
    let refused = paying(&refreshed)
        .with_list_salt(member_of(&from), salt)
        .with_list_salt(member_of(&current), salt)
        .frame(&salted)
        .await
        .err();
    assert!(
        matches!(refused, Some(RingError::EnrolledRecipientAtZeroKey { .. })),
        "{refused:?}"
    );
}

/// A record of one class covers nothing.
#[tokio::test]
async fn a_second_co_signer_covers_what_the_first_record_leaves() {
    use crate::co_signer::CoSignerChoice;
    use custom_ring_interface::{
        cosign::{ApprovalMask, CoSignOperation},
        CoSignScope,
    };
    let signer = Address::new_from_array([61; 32]);
    let chain = |scope| {
        Chain::ring(RingSettings {
            co_signer: Some((signer, scope)),
            ..RingSettings::new(RingMode::Confidential)
        })
    };
    let demand = CoSignOperation {
        spends_note: false,
        public_legs: CoSignScope::NONE,
        approval: ApprovalMask::new(3).unwrap(),
    }
    .demand();
    let resolve = |chain: Chain| async move {
        let config = ring().require_config(&chain).await.unwrap();
        CoSignerChoice {
            ring: ring(),
            config: &config,
            demand,
            supplied: vec![signer],
        }
        .resolve(&chain)
        .await
    };
    assert_eq!(
        resolve(chain(CoSignScope::APPROVALS)).await.unwrap(),
        vec![signer]
    );
    assert!(matches!(
        resolve(chain(CoSignScope::APPROVE_OUTFLOW)).await,
        Err(RingError::Program(CustomRingError::MissingCoSigner))
    ));
}

#[tokio::test]
async fn the_frame_carries_the_proven_mask_and_its_co_signers() {
    use crate::tests::support::{keypair, Registry};
    use custom_ring_interface::{cosign::ApprovalMask, CoSignScope};
    use spr_program::instruction::TransactSolTransferAccounts;
    use zolana_ring_policy::MintPolicy;
    let sender = keypair(1);
    let approver = Address::new_from_array([77; 32]);
    let withdrawing = |amount: u64| {
        let mut transaction = ring_transaction(vec![ring_utxo(&sender, Mint::SOL, 200, 0)]);
        let recipient = keypair(40)
            .shielded_address()
            .unwrap()
            .solana_address()
            .unwrap();
        transaction.withdraw_sol(amount, recipient).unwrap();
        owner_transfer(&sender, transaction).with_interface_transfer_accounts(vec![
            TransactInterfaceTransferAccounts::Sol(TransactSolTransferAccounts { recipient }),
        ])
    };
    let thresholds = || {
        Registry::new(&[]).with_mint(
            Mint::SOL.asset,
            MintPolicy {
                withdrawal_threshold: 100,
                ..MintPolicy::EMPTY
            },
        )
    };
    let unconfigured = Chain::ring(RingSettings::new(RingMode::Confidential))
        .with_records(thresholds())
        .client();
    let at_threshold = withdrawing(100);
    let below = at_threshold.frame(&unconfigured).await.ok().unwrap().frame;
    assert!(below.parts.approval.is_empty());
    assert!(below.parts.named_roots.own().is_some());
    assert!(matches!(
        withdrawing(101).frame(&unconfigured).await.err(),
        Some(RingError::Program(CustomRingError::MissingCoSigner))
    ));
    let configured = Chain::ring(RingSettings {
        co_signer: Some((approver, CoSignScope::APPROVE_WITHDRAWAL)),
        ..RingSettings::new(RingMode::Confidential)
    })
    .with_records(thresholds())
    .client();
    let past_threshold = withdrawing(101).with_co_signer(approver);
    let above = past_threshold.frame(&configured).await.ok().unwrap().frame;
    assert_eq!(above.parts.approval, ApprovalMask::WITHDRAWAL);
    assert_eq!(above.accounts.co_signers, vec![approver]);
}

fn delegate_transfer<'a>(
    member: &ShieldedKeypair,
    key: &'a NullifierKey,
    assets: &'a AssetRegistry,
) -> DelegateTransfer<'a> {
    DelegateTransfer::new(DelegateTransferInput {
        ring: ring(),
        delegate: Address::new_from_array([0x44; 32]),
        payer: crate::tests::support::payer(),
        source: member.shielded_address().unwrap(),
        source_nullifier_key: key,
        inputs: vec![ring_utxo(member, Mint::SOL, 10, 0)],
        outputs: Vec::new(),
    })
    .with_assets(assets)
}

#[tokio::test]
async fn a_delegate_exit_and_withdrawal_read_no_policy() {
    use crate::tests::support::keypair;
    let member = keypair(1);
    let key = member.nullifier_key.clone();
    let assets = AssetRegistry::default();
    let settings = RingSettings {
        delegate: Some(Address::new_from_array([0x44; 32])),
        ..RingSettings::new(RingMode::Confidential)
    };
    let client = Chain::ring(settings).client();
    let moved = delegate_transfer(&member, &key, &assets)
        .with_exit(DelegateOutput {
            recipient: keypair(2).shielded_address().unwrap(),
            asset: Mint::SOL.asset,
            amount: 3,
            tag: None,
        })
        .with_withdrawal(DelegateWithdrawal {
            asset: Mint::SOL.asset,
            amount: 2,
            recipient: Address::new_from_array([0x47; 32]),
            token_program: None,
        });
    let exit = moved.frame(&client).await.ok().unwrap();
    let frame = &exit.frame;
    assert_eq!(frame.parts.authorization, RailAuthorization::Delegate);
    assert_eq!(frame.parts.named_roots, NamedRoots::TrackingOnly);
    assert!(frame.parts.approval.is_empty());
    assert!(matches!(
        frame.parts.data().unwrap().circuit(),
        spr_interface::instruction::CircuitId::RingAuthority(..)
    ));
    assert_eq!(frame.parts.interface_transfers.len(), 1);
}

#[tokio::test]
async fn a_delegate_frame_on_an_anonymous_ring_stays_anonymous() {
    use crate::tests::support::keypair;
    let member = keypair(1);
    let key = member.nullifier_key.clone();
    let assets = AssetRegistry::default();
    let settings = RingSettings {
        delegate: Some(Address::new_from_array([0x44; 32])),
        ..RingSettings::new(RingMode::Anonymous)
    };
    let moved = DelegateTransfer::new(DelegateTransferInput {
        ring: ring(),
        delegate: Address::new_from_array([0x44; 32]),
        payer: crate::tests::support::payer(),
        source: member.shielded_address().unwrap(),
        source_nullifier_key: &key,
        inputs: vec![ring_utxo(&member, Mint::SOL, 10, 0)],
        outputs: vec![DelegateOutput {
            recipient: keypair(2).shielded_address().unwrap(),
            asset: Mint::SOL.asset,
            amount: 3,
            tag: Some(keypair(2).viewing_pubkey().u()),
        }],
    })
    .with_assets(&assets);
    let framed = moved
        .frame(&Chain::ring(settings).client())
        .await
        .ok()
        .unwrap();
    let parts = &framed.frame.parts;
    assert_eq!(parts.authorization, RailAuthorization::AnonymousDelegate);
}

/// The anonymous frame names no hidden sender, the wallet signs on SPP's confidential rail.
#[tokio::test]
async fn a_public_spend_on_an_anonymous_ring_publishes_its_owners_alone() {
    use crate::tests::support::keypair;
    let sender = keypair(1);
    let wallet = sender.shielded_address().unwrap().solana_address().unwrap();
    let paid = ring_address(&keypair(2));
    let transfer = || {
        owner_transfer(
            &sender,
            ring_transaction(vec![zero_key(ring_utxo(&sender, Mint::SOL, 10, 0))]),
        )
        .spend_public(wallet)
        .with_payment(payment(&paid, 4))
        .unwrap()
    };
    let enrolled = Chain::ring(anonymous()).client();
    let public = transfer();
    let framed = public.frame(&enrolled).await.ok().unwrap();
    let parts = &framed.frame.parts;
    assert_eq!(parts.authorization, RailAuthorization::AnonymousPublic);
    assert_eq!(framed.frame.accounts.owner_signers, [wallet]);
    assert!(matches!(
        parts.data().unwrap().circuit(),
        spr_interface::instruction::CircuitId::ConfidentialRingEddsa(..)
    ));
    let unenrolled = Chain::ring(anonymous())
        .with_tracking(&[keypair(2).shielded_address().unwrap()])
        .client();
    assert!(transfer().frame(&unenrolled).await.is_ok());
    assert!(transfer()
        .with_zero_key_change()
        .frame(&unenrolled)
        .await
        .is_ok());
}

/// `kind` follows the slot's domain and ring id, the proof holds a dummy to zero.
#[test]
fn a_record_names_its_kind_owner_and_raw_mint() {
    use crate::tests::support::{keypair, program};
    use custom_ring_interface::RecordKind;
    use zolana_ring_keys::OutputRecord;
    use zolana_ring_keys::RecordKey;
    use zolana_ring_transaction::RingOutputRail;
    let owner = keypair(1).shielded_address().unwrap();
    let exit = SppProofOutputUtxo::new(Mint::SOL, 3, owner).unwrap();
    let record = RingOutputRail::output_record(&exit).unwrap();
    assert_eq!(record.kind, RecordKind::Exit);
    assert_eq!(record.amount, 3);
    assert_eq!(record.mint, Mint::SOL.asset.to_bytes());
    assert_eq!(record.key, RecordKey::Carried(owner.nullifier_pubkey));
    let ring_slot = exit.clone().with_ring_program_id(program());
    assert_eq!(
        RingOutputRail::output_record(&ring_slot).unwrap().kind,
        RecordKind::Ring
    );
    let dummy = SppProofOutputUtxo {
        owner_address: None,
        ..exit
    };
    assert_eq!(
        RingOutputRail::output_record(&dummy).unwrap(),
        OutputRecord::default()
    );
}

#[tokio::test]
async fn a_salted_list_holds_an_enrolled_sender_to_its_list_tag() {
    use crate::tests::support::{keypair, Registry};
    use zolana_ring_policy::{ListId, Rule, RuleTable, Subject};
    let sender = keypair(1);
    let address = sender.shielded_address().unwrap();
    let rules = RuleTable::builder()
        .rule(Rule::forbid(Subject::Sender, ListId::PrivateBlock))
        .build();
    let client = Chain::ring(RingSettings::new(RingMode::Confidential))
        .with_registry(Registry::new(&[(&sender, 0)]), &rules)
        .with_tracking(&[address])
        .client();
    let transaction = ring_transaction(vec![ring_utxo(&sender, Mint::SOL, 10, 0)]);
    let member =
        Member::from_bytes(address.signing_pubkey.owner_proof_input_hash().unwrap()).unwrap();
    assert!(matches!(
        owner_transfer(&sender, transaction.clone())
            .frame(&client)
            .await
            .err(),
        Some(RingError::ListSaltUnknown { .. })
    ));
    assert!(matches!(
        owner_transfer(&sender, transaction)
            .with_list_salt(member, [9; 32])
            .frame(&client).await.err(),
        Some(RingError::ListSaltMismatch { member })
            if member == address.signing_pubkey.owner_proof_input_hash().unwrap()
    ));
}

/// A wrong salt would write an entry no proof reads, only the row's own salt passes.
#[tokio::test]
async fn a_salted_owner_passes_under_its_rows_tag_alone() {
    use crate::ResolveError;
    use crate::{tests::support::keypair, SaltedOwnerCheck};
    use custom_ring_interface::domain;
    let owner = keypair(1);
    let salt = [7; 32];
    let address = ring_address(&owner);
    let enrolled = [address.recipient];
    let chain = Chain::ring(RingSettings::new(RingMode::Confidential))
        .with_tracking_tag(&enrolled, domain::list_tag(&salt).unwrap());
    let client = &chain;
    let read = |address, list_salt| async move {
        SaltedOwnerCheck {
            ring: ring(),
            address,
        }
        .run_with_salt(list_salt, client)
        .await
    };
    assert!(read(&address, salt).await.is_ok());

    assert!(matches!(
        read(&address, [8; 32]).await,
        Err(RingError::Resolve(ResolveError::ListTagMismatch))
    ));

    let unenrolled = ring_address(&keypair(2));
    assert!(matches!(
        read(&unenrolled, salt).await,
        Err(RingError::SaltedOwnerUnregistered { member })
            if member == unenrolled.recipient.signing_pubkey.owner_proof_input_hash().unwrap()
    ));
}

/// SPP holds a data hash to a signing owner, a ring data hash to nobody.
#[tokio::test]
async fn a_hidden_sender_pays_a_note_carrying_data() {
    use crate::{tests::support::keypair, ApplicationData, UtxoData};

    let sender = keypair(1);
    let reader = keypair(2);
    let recipient = ring_address(&reader);
    let chain = enrolled(&[&sender, &reader]);
    let pay = |data: UtxoData| {
        owner_transfer(
            &sender,
            ring_transaction(vec![ring_utxo(&sender, Mint::SOL, 10, 0)]),
        )
        .with_anonymous_signer(&sender.signing_key)
        .with_payment(payment(&recipient, 4).with_data(data))
        .unwrap()
    };

    let hashed = pay(UtxoData {
        ring_data_hash: Some([3; 32]),
        application: None,
    });
    let staged = stage_anonymous(&hashed, &chain).await.unwrap();
    assert!(staged.owner_signers.is_empty());
    let paid = |staged: &Staged<'_>| {
        staged
            .proof_inputs
            .output_utxos
            .iter()
            .find(|output| output.owner_address == Some(recipient.recipient))
            .cloned()
            .unwrap()
    };
    assert_eq!(paid(&staged).ring_data_hash, Some([3; 32]));

    let signed = pay(UtxoData {
        ring_data_hash: None,
        application: Some(ApplicationData {
            hash: [4; 32],
            bytes: b"app".to_vec(),
        }),
    });
    let staged = stage_anonymous(&signed, &chain).await.unwrap();
    assert_eq!(paid(&staged).data_hash, Some([4; 32]));
    let position = staged
        .proof_inputs
        .output_utxos
        .iter()
        .position(|output| output.owner_address == Some(recipient.recipient))
        .unwrap();
    assert_eq!(
        match payment_at(&staged, &reader, position).payload {
            zolana_ring_transaction::AppDataRead::Opened(payload) => payload.data,
            other => panic!("an opened payload, got {other:?}"),
        },
        b"app"
    );
    let assembled = signed
        .assemble(&enrolled(&[&sender, &reader]).client())
        .await
        .unwrap();
    let frame = &assembled.frame;
    let instruction = frame
        .accounts
        .instruction(frame.ring, &assembled.config, &frame.parts)
        .unwrap();
    let parsed = RingTransactData::parse(&instruction.data[1..], RingRail::Anonymous).unwrap();
    assert!(parsed.data().has_data);
    let owner = recipient
        .recipient
        .signing_pubkey
        .confidential_view_tag()
        .unwrap();
    assert_eq!(staged.owner_signers, [Address::new_from_array(owner)]);

    let unbound = pay(UtxoData {
        ring_data_hash: None,
        application: Some(ApplicationData {
            hash: [0; 32],
            bytes: b"app".to_vec(),
        }),
    });
    assert!(stage_anonymous(&unbound, &chain).await.is_err());
}

/// A program's keys, its address names the PDA and every derivation stays with the holder.
struct ProgramOwner {
    address: ShieldedAddress,
    keys: ShieldedKeypair,
}

impl ProgramOwner {
    fn of(pda: Address, keys: ShieldedKeypair) -> Self {
        Self {
            address: ShieldedAddress {
                signing_pubkey: PublicKey::from_pda(&pda),
                ..keys.shielded_address().unwrap()
            },
            keys,
        }
    }

    /// A keyed note of the PDA, its commitment hashes the 32 key bytes.
    fn note(&self, leaf: u64) -> WalletUtxo {
        let mut note = ring_utxo(&self.keys, Mint::SOL, 10, leaf);
        note.utxo.owner = self.address.signing_pubkey;
        note.utxo_hash = note
            .utxo
            .hash(&note.nullifier_pubkey, &[0; 32], &[0; 32], note.tree_id)
            .unwrap();
        note.nullifier = self
            .keys
            .nullifier_key
            .nullifier(&note.utxo_hash, &note.utxo.blinding)
            .unwrap();
        note
    }
}

impl spr_transaction::ShieldedKeys for ProgramOwner {
    fn address(&self) -> Result<ShieldedAddress, TransactionError> {
        Ok(self.address)
    }

    fn viewing_public_keys(&self) -> Vec<spr_keypair::X25519Pubkey> {
        self.keys.viewing_public_keys()
    }

    fn decrypt(
        &self,
        requests: &[spr_transaction::DecryptRequest<'_>],
    ) -> Result<Vec<Vec<u8>>, TransactionError> {
        self.keys.decrypt(requests)
    }

    fn derive(
        &self,
        requests: &[spr_transaction::DeriveRequest],
    ) -> Result<Vec<[u8; 32]>, TransactionError> {
        self.keys.derive(requests)
    }

    fn transaction_keys(
        &self,
        requests: &[spr_transaction::TransactionKeyRequest],
    ) -> Result<Vec<spr_keypair::ViewingKey>, TransactionError> {
        self.keys.transaction_keys(requests)
    }
}

impl zolana_ring_keys::RingKeys for ProgramOwner {
    fn ring_delivery_secrets(
        &self,
        requests: &[zolana_ring_keys::RingDeliveryRequest],
    ) -> Result<Vec<zeroize::Zeroizing<[u8; 32]>>, zolana_ring_keys::RingKeyError> {
        self.keys.ring_delivery_secrets(requests)
    }

    fn view_tags(
        &self,
        requests: &[zolana_ring_keys::ViewTagRequest],
    ) -> Result<Vec<Vec<spr_keypair::viewing_key::ViewTag>>, zolana_ring_keys::RingKeyError> {
        self.keys.view_tags(requests)
    }
}

fn pda(byte: u8) -> Address {
    Address::find_program_address(&[&[byte]], &ring().program_id()).0
}

#[tokio::test]
async fn a_program_owner_spends_public_under_either_key_class_on_both_modes() {
    use crate::tests::support::{keypair, zero_key};
    for mode in [RingMode::Confidential, RingMode::Anonymous] {
        let owner = ProgramOwner::of(pda(0x51), keypair(1));
        let keyed = owner.note(0);
        for note in [keyed.clone(), zero_key(keyed)] {
            let chain = Chain::ring(RingSettings::new(mode));
            let config = ring().require_config(&chain).await.unwrap();
            let public = |wallet: Address| {
                CustomRingTransfer::new(CustomRingTransferInput {
                    ring: ring(),
                    sender: &owner,
                    nullifier_key: Some(&owner.keys.nullifier_key),
                    transaction: ring_transaction(vec![note.clone()]),
                })
                .spend_public(wallet)
            };
            let transfer = public(pda(0x51));
            let staged = transfer.rail.stage(&config, None).await.unwrap();
            // The frame admits its public owners flag on the anonymous rail alone.
            let spends_public = match mode {
                RingMode::Anonymous => matches!(staged.spend, Spend::PublicOwners),
                RingMode::Confidential => matches!(staged.spend, Spend::Owner(_)),
            };
            assert!(spends_public, "{mode:?}");
            assert_eq!(staged.owner_signers, [pda(0x51)], "{mode:?}");
            let misnamed = public(pda(0x52));
            assert!(matches!(
                misnamed.rail.stage(&config, None).await,
                Err(RingError::PublicSpendWalletMismatch { named, .. }) if named == pda(0x52)
            ));
        }
    }
}

/// A primary owner beside a PDA co-source, both orders, two PDAs, and a note of no named owner.
#[tokio::test]
async fn a_delegate_moves_wallet_and_pda_notes_and_refuses_an_unnamed_owner() {
    use crate::tests::support::keypair;
    let delegate = Address::new_from_array([0x44; 32]);
    let assets = AssetRegistry::default();
    let wallet = keypair(1);
    let first = ProgramOwner::of(pda(0x51), keypair(2));
    let second = ProgramOwner::of(pda(0x52), keypair(3));
    let wallet_address = wallet.shielded_address().unwrap();
    let wallet_owner = wallet_address.solana_address().unwrap();
    for mode in [RingMode::Confidential, RingMode::Anonymous] {
        let chain = Chain::ring(RingSettings {
            has_policy: true,
            delegate: Some(delegate),
            ..RingSettings::new(mode)
        });
        let config = ring().require_config(&chain).await.unwrap();
        let moving = |source: ShieldedAddress,
                      key: &'_ spr_keypair::NullifierKey,
                      inputs: Vec<WalletUtxo>| {
            DelegateTransfer::new(DelegateTransferInput {
                ring: ring(),
                delegate,
                payer: crate::tests::support::payer(),
                source,
                source_nullifier_key: key,
                inputs,
                outputs: vec![DelegateOutput {
                    recipient: source,
                    asset: Mint::SOL.asset,
                    amount: 2,
                    tag: None,
                }],
            })
            .with_assets(&assets)
        };
        let wallet_note = ring_utxo(&wallet, Mint::SOL, 10, 0);
        let wallet_lead = moving(
            wallet_address,
            &wallet.nullifier_key,
            vec![wallet_note.clone(), first.note(1)],
        )
        .with_co_source(CoOwner {
            owner: pda(0x51),
            nullifier_key: &first.keys.nullifier_key,
        });
        let pda_lead = moving(
            first.address,
            &first.keys.nullifier_key,
            vec![first.note(1), wallet_note.clone()],
        )
        .with_co_source(CoOwner {
            owner: wallet_owner,
            nullifier_key: &wallet.nullifier_key,
        });
        let two_pdas = moving(
            first.address,
            &first.keys.nullifier_key,
            vec![first.note(1), second.note(2)],
        )
        .with_co_source(CoOwner {
            owner: pda(0x52),
            nullifier_key: &second.keys.nullifier_key,
        });
        for transfer in [&wallet_lead, &pda_lead, &two_pdas] {
            let staged = transfer.rail.stage(ring(), &chain, &config).await.unwrap();
            assert!(staged.owner_signers.is_empty(), "{mode:?}");
            assert_eq!(staged.authority.co_owners.len(), 1, "{mode:?}");
        }
        let unnamed = moving(
            first.address,
            &first.keys.nullifier_key,
            vec![first.note(1), second.note(2)],
        );
        assert!(matches!(
            unnamed.rail.stage(ring(), &chain, &config).await,
            Err(RingError::MixedOwners { index: 1 })
        ));
    }
}

/// A zero-key balance funds a delegate move, a wallet's own selection still skips it.
#[tokio::test]
async fn a_delegate_move_selects_a_zero_key_balance_alone() {
    use crate::tests::support::{keypair, zero_key};
    let member = keypair(1);
    let notes = vec![zero_key(ring_utxo(&member, Mint::SOL, 10, 0))];
    let assets = AssetRegistry::default();
    let delegate = Address::new_from_array([0x44; 32]);
    let client = Chain::ring(RingSettings {
        has_policy: true,
        delegate: Some(delegate),
        ..RingSettings::new(RingMode::Confidential)
    })
    .client();
    let address = member.shielded_address().unwrap();
    let transfer = DelegateMove {
        exits: Vec::new(),
        withdrawals: Vec::new(),
        ring: ring(),
        delegate,
        payer: crate::tests::support::payer(),
        sources: vec![crate::DelegateSource {
            address,
            nullifier_key: &member.nullifier_key,
            utxos: &notes,
        }],
        payments: vec![DelegatePayment {
            recipient: address,
            mint: Mint::SOL.asset,
            amount: 4,
            tag: None,
        }],
        assets: &assets,
        tx_viewing_key: spr_keypair::ViewingKey::new(),
    }
    .select(&client)
    .await
    .unwrap();
    let config = ring().require_config(client.spr()).await.unwrap();
    let staged = transfer
        .rail
        .stage(ring(), client.spr(), &config)
        .await
        .unwrap();
    assert_eq!(
        staged.proof_inputs.input_utxos[0].nullifier(),
        notes[0].nullifier
    );
    assert!(matches!(
        crate::select_spend_where(&notes, Mint::SOL.asset, 4, 8, |_| true),
        Err(TransactionError::NoSpendableBalance { .. })
    ));
}

/// A public-funded transfer has no sender row, its payment still meets the rules before proving.
#[tokio::test]
async fn a_recipient_the_rules_refuse_fails_before_proving_with_no_sender_row() {
    use crate::tests::support::{keypair, payer, Registry};
    use zolana_ring_policy::{RuleRefusal, TransferSubject};
    let funder = keypair(1);
    let recipient = keypair(2);
    let paying = |recipient: &ShieldedKeypair| {
        let address =
            SppProofInputUtxo::new_address(funder.signing_pubkey(), [7; 32], TREE_ID).unwrap();
        let mut transaction =
            ConfidentialTransaction::new_with_addresses(Vec::new(), vec![address], payer())
                .unwrap();
        transaction.deposit_sol(5, payer()).unwrap();
        transaction
            .transfer_with_ring(
                &recipient.shielded_address().unwrap(),
                Mint::SOL,
                5,
                Some(ring().program_id()),
            )
            .unwrap();
        owner_transfer(&funder, transaction).with_interface_transfer_accounts(vec![
            TransactInterfaceTransferAccounts::Sol(TransactSolTransferAccounts {
                recipient: payer(),
            }),
        ])
    };
    let settings = RingSettings {
        has_policy: true,
        ..RingSettings::new(RingMode::Confidential)
    };
    let listed = Chain::ring(settings)
        .with_registry(
            Registry::new(&[(&funder, 1), (&recipient, 1)]),
            &crate::tests::pipeline_rules(),
        )
        .client();
    assert!(!matches!(
        paying(&recipient).assemble(&listed).await,
        Err(RingError::PolicyRuleUnsatisfied(_))
    ));
    let delisted = Chain::ring(settings)
        .with_registry(
            Registry::new(&[(&funder, 1), (&recipient, 0)]),
            &crate::tests::pipeline_rules(),
        )
        .client();
    assert!(matches!(
        paying(&recipient).assemble(&delisted).await,
        Err(RingError::PolicyRuleUnsatisfied(RuleRefusal::Lists {
            rule: 1,
            subject: TransferSubject::Owner(_),
        }))
    ));
}

/// Each live input owns the slot its index names, past every payment and padded to the key.
#[tokio::test]
async fn a_policy_transfer_places_each_input_asset_past_every_payment() {
    use crate::tests::support::{keypair, Registry};
    let sender = keypair(1);
    let recipient = keypair(2);
    let settings = RingSettings {
        has_policy: true,
        ..RingSettings::new(RingMode::Confidential)
    };
    let client = Chain::ring(settings)
        .with_registry(
            Registry::new(&[(&sender, 1), (&recipient, 1)]),
            &crate::tests::pipeline_rules(),
        )
        .client();
    let mut transaction = ring_transaction(vec![ring_utxo(&sender, Mint::SOL, 10, 0)]);
    transaction
        .transfer_with_ring(
            &recipient.shielded_address().unwrap(),
            Mint::SOL,
            3,
            Some(ring().program_id()),
        )
        .unwrap();
    let assembled = owner_transfer(&sender, transaction)
        .assemble(&client)
        .await
        .unwrap();
    let frame = &assembled.frame;
    let RingCircuit::Transfer {
        outputs,
        inputs,
        withdrawals,
        ..
    } = frame.policy.circuit()
    else {
        panic!("a transfer key");
    };
    let zero = [[0; 32]; N_PUBLIC_SLOTS];
    let params = frame
        .policy
        .params(&super::policy::PolicyProving {
            ring_id: [0; 32],
            public_assets: &zero,
            public_amounts: &zero,
            public_gross: &zero,
        })
        .unwrap();
    let payments = usize::from(outputs) + usize::from(withdrawals);
    assert_eq!(params.asset_entries.len(), payments + usize::from(inputs));
    // The funding note's asset is the payment's, the two share one subject row.
    assert_eq!(params.asset_entries[payments], params.asset_entries[0]);
}

#[tokio::test]
async fn distinct_zero_value_input_assets_fit_each_input_capacity() {
    use crate::tests::support::{keypair, Registry};
    let sender = keypair(1);
    let recipient = keypair(2);
    let settings = RingSettings {
        has_policy: true,
        ..RingSettings::new(RingMode::Confidential)
    };
    let client = Chain::ring(settings)
        .with_registry(
            Registry::new(&[(&sender, 1), (&recipient, 1)]),
            &crate::tests::pipeline_rules(),
        )
        .client();
    let key_of = |unmatched: u8| {
        let mut notes = vec![ring_utxo(&sender, Mint::SOL, 10, 0)];
        notes.extend((1..=unmatched).map(|mint| {
            let asset = Mint::new(Address::new_from_array([mint; 32]), 100 + u64::from(mint));
            ring_utxo(&sender, asset, 0, u64::from(mint))
        }));
        let mut transaction = ring_transaction(notes);
        transaction
            .transfer_with_ring(
                &recipient.shielded_address().unwrap(),
                Mint::SOL,
                3,
                Some(ring().program_id()),
            )
            .unwrap();
        owner_transfer(&sender, transaction)
    };
    for (unmatched, expected_wide) in [(23, false), (31, false)] {
        let assembled = key_of(unmatched).assemble(&client).await.unwrap();
        let RingCircuit::Transfer {
            inputs,
            outputs,
            withdrawals,
            wide,
            ..
        } = assembled.frame.policy.circuit()
        else {
            panic!("expected transfer key");
        };
        assert_eq!(inputs, unmatched + 1);
        assert_eq!(wide, expected_wide);
        let zero = [[0; 32]; N_PUBLIC_SLOTS];
        let params = assembled
            .frame
            .policy
            .params(&super::policy::PolicyProving {
                ring_id: [0; 32],
                public_assets: &zero,
                public_amounts: &zero,
                public_gross: &zero,
            })
            .unwrap();
        let payments = usize::from(outputs) + usize::from(withdrawals);
        let assets: std::collections::BTreeSet<_> = params.asset_entries[payments..]
            .iter()
            .map(|entry| entry.own)
            .collect();
        assert_eq!(assets.len(), usize::from(inputs));
    }
}

/// A delisted note no payment moves refuses before proving, the guarded rule leaves it alone.
#[tokio::test]
async fn a_zero_value_input_of_a_delisted_asset_fails_before_proving() {
    use crate::tests::support::{keypair, Registry};
    use zolana_ring_policy::{ListId, Rule, RuleRefusal, RuleTable, Subject, TransferSubject};
    let sender = keypair(1);
    let recipient = keypair(2);
    let settings = RingSettings {
        has_policy: true,
        ..RingSettings::new(RingMode::Confidential)
    };
    let table = RuleTable::builder()
        .rule(Rule::require(Subject::Asset, ListId::Allow))
        .build();
    let client = Chain::ring(settings)
        .with_registry(Registry::new(&[(&sender, 1), (&recipient, 1)]), &table)
        .client();
    let mut transaction = ring_transaction(vec![ring_utxo(&sender, Mint::SOL, 0, 0)]);
    transaction
        .transfer_with_ring(
            &recipient.shielded_address().unwrap(),
            Mint::SOL,
            0,
            Some(ring().program_id()),
        )
        .unwrap();
    let refused = owner_transfer(&sender, transaction).assemble(&client).await;
    assert!(matches!(
        refused,
        Err(RingError::PolicyRuleUnsatisfied(RuleRefusal::Lists {
            subject: TransferSubject::Asset(_) | TransferSubject::InputAsset(_),
            ..
        }))
    ));
}

#[tokio::test]
async fn delegate_selection_shares_the_input_budget_across_assets() {
    use crate::tests::support::{keypair, wallet};
    let member = keypair(1);
    let recipient = keypair(2);
    let delegate = Address::new_from_array([0x44; 32]);
    let chain = move_chain([&member, &recipient], delegate)
        .with_tree(2)
        .with_tree(3);
    let client = chain.client();
    let asset = Mint::new(Address::new_from_array([0x55; 32]), 2);
    let mut assets = AssetRegistry::default();
    assets.insert(asset.asset_id, asset.asset).unwrap();
    let width = selection::widest(2, |shape| shape_keyed(RingRail::Delegate, shape)).unwrap();
    let amount = width as u64 * 40;
    let mut utxos = Vec::new();
    for mint in [Mint::SOL, asset] {
        for leaf in 0..width as u64 {
            utxos.push(wallet(
                ring_utxo(&member, mint, 40, leaf).utxo,
                &member.nullifier_key,
                1,
                leaf,
            ));
        }
    }
    for (tree, mint) in [(2, Mint::SOL), (3, asset)] {
        utxos.push(wallet(
            ring_utxo(&member, mint, amount, 100).utxo,
            &member.nullifier_key,
            tree,
            100,
        ));
    }
    let transfer = DelegateMove {
        exits: Vec::new(),
        withdrawals: Vec::new(),
        ring: ring(),
        delegate,
        payer: delegate,
        sources: vec![crate::DelegateSource {
            address: member.shielded_address().unwrap(),
            nullifier_key: &member.nullifier_key,
            utxos: &utxos,
        }],
        payments: [Mint::SOL, asset]
            .map(|mint| DelegatePayment {
                recipient: recipient.shielded_address().unwrap(),
                mint: mint.asset,
                amount,
                tag: None,
            })
            .to_vec(),
        assets: &assets,
        tx_viewing_key: spr_keypair::ViewingKey::new(),
    }
    .select(&client)
    .await
    .unwrap();
    let (shape, tree) = selected(transfer, &client).await;
    assert_eq!(shape.n_inputs(), 2);
    assert_eq!(tree, 2);
}

/// The real trees a proof spends from, ascending.
fn spent_trees(frame: &Frame) -> Vec<u16> {
    let mut trees: Vec<u16> = frame
        .proof_inputs
        .input_utxos
        .iter()
        .filter(|input| !input.is_dummy())
        .map(|input| input.tree_id)
        .collect();
    trees.sort_unstable();
    trees
}

/// One member's notes, `(tree, amount)` each, moved by the delegate as `amounts` payments.
async fn delegate_spent_trees(
    held: &[(u16, u64)],
    amounts: &[u64],
) -> Result<(spr_client::Shape, Vec<u16>), RingError> {
    use crate::tests::support::{keypair, wallet};
    let member = keypair(1);
    let recipient = keypair(2);
    let delegate = Address::new_from_array([0x44; 32]);
    let chain = held.iter().map(|(tree, _)| *tree).fold(
        move_chain([&member, &recipient], delegate),
        Chain::with_tree,
    );
    let client = chain.client();
    let utxos: Vec<WalletUtxo> = held
        .iter()
        .zip(0..)
        .map(|((tree, amount), leaf)| {
            wallet(
                ring_utxo(&member, Mint::SOL, *amount, leaf).utxo,
                &member.nullifier_key,
                *tree,
                leaf,
            )
        })
        .collect();
    let assembled = DelegateMove {
        exits: Vec::new(),
        withdrawals: Vec::new(),
        ring: ring(),
        delegate,
        payer: delegate,
        sources: vec![crate::DelegateSource {
            address: member.shielded_address().unwrap(),
            nullifier_key: &member.nullifier_key,
            utxos: &utxos,
        }],
        payments: amounts
            .iter()
            .map(|amount| DelegatePayment {
                recipient: recipient.shielded_address().unwrap(),
                mint: Mint::SOL.asset,
                amount: *amount,
                tag: None,
            })
            .collect(),
        assets: &AssetRegistry::default(),
        tx_viewing_key: spr_keypair::ViewingKey::new(),
    }
    .select(&client)
    .await?
    .assemble(&client)
    .await?;
    Ok((
        assembled.frame.proof_inputs.check_shape().unwrap(),
        spent_trees(&assembled.frame),
    ))
}

#[tokio::test]
async fn a_delegate_move_takes_large_notes_from_a_fragmented_wallet() {
    let small = (1..=8).flat_map(|tree| [(tree, 20), (tree, 20), (tree, 20), (tree, 5)]);
    let held: Vec<(u16, u64)> = small.chain([(9, 60), (10, 60)]).collect();
    let (_, trees) = delegate_spent_trees(&held, &[120]).await.unwrap();
    assert_eq!(trees, [9, 10]);
}

#[tokio::test]
async fn a_delegate_move_refuses_greedy_change_without_searching_alternatives() {
    let result = delegate_spent_trees(&[(1, 101), (2, 50), (3, 50)], &[25, 25, 25, 25]).await;
    assert!(matches!(result, Err(RingError::ShapeUnkeyed { .. })));
}

/// The sender change slot narrows two payments to the 4-output keys before selection.
#[tokio::test]
async fn an_anonymous_move_counts_the_sender_change_before_selection() {
    use crate::tests::support::{keypair, payer, wallet};
    let sender = keypair(1);
    let paid = ring_address(&keypair(2));
    let client = enrolled(&[&sender, &keypair(2)])
        .with_tree(1)
        .with_tree(2)
        .client();
    let utxos: Vec<WalletUtxo> = std::iter::repeat_n((1, 1), 25)
        .chain([(2, 5)])
        .zip(0..)
        .map(|((tree, amount), leaf)| {
            wallet(
                ring_utxo(&sender, Mint::SOL, amount, leaf).utxo,
                &sender.nullifier_key,
                tree,
                leaf,
            )
        })
        .collect();
    let owner = MoveSender {
        sender: &sender,
        payer: payer(),
    };
    let payments = vec![
        RingPayment::new(paid.clone(), 12),
        RingPayment::new(paid, 13),
    ];
    let one_tree = owner
        .anonymous_move(&utxos[..25], payments.clone())
        .select(&client)
        .await;
    assert!(matches!(
        one_tree,
        Err(RingError::Transaction(
            spr_transaction::TransactionError::SpendNeedsMerge { max_inputs: 24, .. }
        ))
    ));
    let assembled = owner
        .anonymous_move(&utxos, payments)
        .select(&client)
        .await
        .unwrap()
        .assemble(&client)
        .await
        .unwrap();
    let trees = spent_trees(&assembled.frame);
    assert_eq!(trees.len(), 21);
    assert_eq!(trees.first(), Some(&1));
    assert_eq!(trees.last(), Some(&2));
}

#[tokio::test]
async fn anonymous_payout_keeps_all_output_slots_within_inline_limits() {
    for change_slots in [0, 1] {
        let fit = Measure {
            co_signer: Some(MEASURED_CO_SIGNER),
            curator: true,
            change_slots,
            ..Measure::relayed(Measured::AnonymousPolicy, spr_client::Shape::new(1, 8))
        }
        .fit()
        .await;
        assert!(fit.bytes <= solana_message::v1::MAX_TRANSACTION_SIZE);
        assert!(fit
            .addresses
            .is_some_and(|count| count <= usize::from(solana_message::v1::MAX_ADDRESSES)));
    }
}

fn program_transfer<'a>(
    owner: &'a ProgramOwner,
    note: &WalletUtxo,
    paid: &RingAddress,
) -> PublicOwnerTransfer<'a> {
    CustomRingTransfer::new(CustomRingTransferInput {
        ring: ring(),
        sender: owner,
        nullifier_key: Some(&owner.keys.nullifier_key),
        transaction: ring_transaction(vec![note.clone()]),
    })
    .spend_public(pda(0x51))
    .with_payment(payment(paid, 4))
    .unwrap()
}

#[tokio::test]
async fn a_committed_transfer_stages_its_program_plan_on_both_public_rails() {
    use crate::tests::support::keypair;
    let owner = ProgramOwner::of(pda(0x51), keypair(1));
    let paid = ring_address(&keypair(2));
    let note = zero_key(owner.note(0));
    let transfer = || program_transfer(&owner, &note, &paid);
    for mode in [RingMode::Confidential, RingMode::Anonymous] {
        let chain = Chain::ring(RingSettings::new(mode));
        let config = ring().require_config(&chain).await.unwrap();
        let plan = transfer().program_plan(&config).unwrap();
        let amounts: Vec<u64> = plan.outputs.iter().map(|output| output.amount).collect();
        assert_eq!(amounts[..2], [6, 4], "{mode:?}");
        assert_eq!(plan.outputs[0].owner_address, Some(owner.address));

        let committed = transfer().with_program(plan.commitment());
        let prepared = committed.prepare(&chain).await.ok().unwrap();
        let staged = &prepared.pipeline.staged;
        assert_eq!(staged.rail.salt(), plan.salt, "{mode:?}");
        assert_eq!(
            *staged.rail.blinding_seed().unwrap(),
            plan.blinding_seed,
            "{mode:?}"
        );
        assert_eq!(staged.proof_inputs.blinding_seed, plan.blinding_seed);
        assert_eq!(staged.proof_inputs.output_utxos, plan.outputs, "{mode:?}");
        assert_eq!(staged.proof_inputs.check_shape().unwrap(), plan.shape);
        assert_eq!(
            staged
                .proof_inputs
                .padding_independent_private_tx_hash()
                .unwrap(),
            plan.private_tx_hash,
            "{mode:?}"
        );

        let assembled = committed
            .assemble(&chain.clone().client())
            .await
            .ok()
            .unwrap();
        assert_eq!(assembled.frame.parts.private_tx_hash, plan.private_tx_hash);

        let other = transfer().with_program(ProgramCommitment {
            private_tx_hash: [1; 32],
            ..plan.commitment()
        });
        assert!(
            matches!(
                other.prepare(&chain).await,
                Err(RingError::ProgramCommitmentMismatch { committed, staged })
                    if committed == [1; 32] && staged == plan.private_tx_hash
            ),
            "{mode:?}"
        );
    }
}

#[tokio::test]
async fn a_program_state_update_with_nonzero_ring_data_hash_stages_and_assembles() {
    use crate::tests::support::keypair;
    use custom_ring_interface::RecordForm;

    let owner = ProgramOwner::of(pda(0x51), keypair(1));
    let paid = ring_address(&keypair(2));
    let ring_data_hash = {
        let mut bytes = [0u8; 32];
        bytes[31] = 73;
        bytes
    };
    let data_hash = {
        let mut bytes = [0u8; 32];
        bytes[31] = 19;
        bytes
    };
    let token = zero_key(owner.note(0));
    let mut state = zero_key(owner.note(1));
    let prev_data_hash = {
        let mut bytes = [0u8; 32];
        bytes[31] = 18;
        bytes
    };
    state.utxo.amount = 0;
    state.data_hash = Some(prev_data_hash);
    state.ring_data_hash = Some(ring_data_hash);
    state.utxo_hash = state
        .utxo
        .hash(
            &state.nullifier_pubkey,
            &prev_data_hash,
            &ring_data_hash,
            state.tree_id,
        )
        .unwrap();
    state.nullifier = zolana_ring_keys::zero_nullifier_key()
        .nullifier(&state.utxo_hash, &state.utxo.blinding)
        .unwrap();

    let transfer = |output_ring_data: Option<[u8; 32]>| {
        let mut tx = ring_transaction(vec![token.clone(), state.clone()]);
        tx.add_output_utxo(SppProofOutputUtxo {
            owner_address: Some(owner.address),
            asset: Mint::SOL,
            amount: 6,
            ring_program_id: Some(ring().program_id()),
            ..Default::default()
        })
        .unwrap();
        CustomRingTransfer::new(CustomRingTransferInput {
            ring: ring(),
            sender: &owner,
            nullifier_key: Some(&owner.keys.nullifier_key),
            transaction: tx,
        })
        .spend_public(pda(0x51))
        .with_payment(AnonymousPayment {
            to: RingAddress {
                recipient: owner.address,
                ring_program_id: ring().program_id(),
            },
            asset: Mint::SOL,
            amount: 0,
            reply: None,
            data: UtxoData {
                ring_data_hash: output_ring_data,
                application: Some(ApplicationData {
                    hash: data_hash,
                    bytes: vec![1, 0, 0, 0, 0, 0, 0, 0],
                }),
            },
            request_tag: None,
        })
        .unwrap()
        .with_payment(payment(&paid, 4))
        .unwrap()
    };

    for mode in [RingMode::Confidential, RingMode::Anonymous] {
        let chain = Chain::ring(RingSettings::new(mode));
        let config = ring().require_config(&chain).await.unwrap();
        let plan = transfer(Some(ring_data_hash))
            .program_plan(&config)
            .unwrap();
        assert_eq!(
            plan.outputs[1].ring_data_hash,
            Some(ring_data_hash),
            "{mode:?}"
        );
        assert_eq!(plan.outputs[1].data_hash, Some(data_hash), "{mode:?}");

        let dropped = transfer(None).with_program(plan.commitment());
        assert!(
            matches!(
                dropped.prepare(&chain).await,
                Err(RingError::ProgramCommitmentMismatch { .. })
            ),
            "{mode:?}"
        );

        let assembled = transfer(Some(ring_data_hash))
            .with_program(plan.commitment())
            .assemble(&chain.clone().client())
            .await
            .ok()
            .unwrap();
        assert!(assembled.frame.parts.has_data, "{mode:?}");
        assert!(assembled.frame.parts.ring_data, "{mode:?}");
        assert_eq!(
            assembled.frame.parts.data().unwrap().audit_layout().records,
            RecordForm {
                data: true,
                ring_data: true,
            },
            "{mode:?}"
        );
        let request = assembled.request().unwrap();
        assert_eq!(
            request.body.inputs[1].ring_data_hash, ring_data_hash,
            "{mode:?}"
        );
        assert_eq!(
            request.body.outputs[1].output.ring_data_hash, ring_data_hash,
            "{mode:?}"
        );
        assert_eq!(
            request.body.outputs[1].output.data_hash, data_hash,
            "{mode:?}"
        );
    }
}

#[tokio::test]
async fn a_program_commitment_is_refused_where_an_owner_signs_inside_a_proof() {
    use crate::tests::support::keypair;
    let sender = keypair(1);
    let note = ring_utxo(&sender, Mint::SOL, 10, 0);
    let transfer = || owner_transfer(&sender, ring_transaction(vec![note.clone()]));
    let confidential = Chain::ring(RingSettings::new(RingMode::Confidential));
    let config = ring().require_config(&confidential).await.unwrap();
    let plan = transfer().program_plan(&config).unwrap();
    let signer = transfer().with_program(plan.commitment());
    assert!(signer.prepare(&confidential).await.is_ok());
    let in_proof = || transfer().with_in_proof_owner(&sender.signing_key);
    assert!(matches!(
        in_proof().program_plan(&config),
        Err(RingError::ProgramRailUnsupported)
    ));
    assert!(matches!(
        in_proof()
            .with_program(plan.commitment())
            .prepare(&confidential)
            .await,
        Err(RingError::ProgramRailUnsupported)
    ));

    let anonymous = enrolled(&[&sender]);
    let config = ring().require_config(&anonymous).await.unwrap();
    let hidden = || transfer().with_anonymous_signer(&sender.signing_key);
    assert!(matches!(
        hidden().program_plan(&config),
        Err(RingError::ProgramRailUnsupported)
    ));
    assert!(matches!(
        hidden()
            .with_program(plan.commitment())
            .prepare(&anonymous)
            .await,
        Err(RingError::ProgramRailUnsupported)
    ));
}

#[tokio::test]
async fn a_program_transfer_takes_each_co_signer_by_an_approval_of_the_built_call() {
    use crate::tests::support::{keypair, Registry};
    use custom_ring_interface::{CoSignScope, TransferApproval};
    use solana_instruction::AccountMeta;
    use solana_sdk_ids::sysvar;
    use spr_program::instruction::TransactSolTransferAccounts;
    use zolana_ring_policy::MintPolicy;
    let sender = keypair(1);
    let approver = Address::new_from_array([77; 32]);
    let recipient = keypair(40)
        .shielded_address()
        .unwrap()
        .solana_address()
        .unwrap();
    let withdrawing = || {
        let mut transaction = ring_transaction(vec![ring_utxo(&sender, Mint::SOL, 200, 0)]);
        transaction.withdraw_sol(101, recipient).unwrap();
        owner_transfer(&sender, transaction)
            .with_interface_transfer_accounts(vec![TransactInterfaceTransferAccounts::Sol(
                TransactSolTransferAccounts { recipient },
            )])
            .with_co_signer(approver)
    };
    let chain = Chain::ring(RingSettings {
        co_signer: Some((approver, CoSignScope::APPROVE_WITHDRAWAL)),
        ..RingSettings::new(RingMode::Confidential)
    })
    .with_records(Registry::new(&[]).with_mint(
        Mint::SOL.asset,
        MintPolicy {
            withdrawal_threshold: 100,
            ..MintPolicy::EMPTY
        },
    ));
    let config = ring().require_config(&chain).await.unwrap();
    let transfer = withdrawing();
    let plan = transfer.program_plan(&config).unwrap();
    assert_ne!(plan.transaction_hash, plan.private_tx_hash);
    let other_transfers = transfer.with_program(ProgramCommitment {
        transaction_hash: [1; 32],
        ..plan.commitment()
    });
    let refused = other_transfers.prepare(&chain).await.err();
    assert!(
        matches!(
            refused,
            Some(RingError::ProgramTransactionHashMismatch { committed, staged })
                if committed == [1; 32] && staged == plan.transaction_hash
        ),
        "{refused:?}"
    );

    let client = chain.client();
    let record = ring().co_signer_pda(&approver);
    let pair = |transfer: &Instruction| {
        let record = transfer
            .accounts
            .iter()
            .position(|account| account.pubkey == record)
            .unwrap();
        transfer.accounts[record + 1].clone()
    };
    let committed = other_transfers.with_program(plan.commitment());
    let framed = committed.frame(&client).await.ok().unwrap();
    let transfer = framed.instruction().unwrap();
    assert_eq!(
        pair(&transfer),
        AccountMeta::new_readonly(sysvar::instructions::ID, false)
    );
    assert!(transfer
        .accounts
        .iter()
        .all(|account| account.pubkey != approver));
    let approvals = framed
        .frame
        .accounts
        .transfer_approvals(&transfer, 3)
        .unwrap();
    let digest = TransferApproval::digest(
        &transfer.program_id,
        &transfer.data,
        transfer.accounts.iter().map(|account| &account.pubkey),
    )
    .unwrap();
    assert_eq!(
        approvals,
        [Instruction {
            program_id: ring().program_id(),
            accounts: vec![
                AccountMeta::new_readonly(ring().policy_pda(), false),
                AccountMeta::new_readonly(record, false),
                AccountMeta::new_readonly(approver, true),
            ],
            data: TransferApproval {
                position: 3,
                digest
            }
            .encode()
            .to_vec(),
        }]
    );

    let direct = withdrawing();
    let framed = direct.frame(&client).await.ok().unwrap();
    let transfer = framed.instruction().unwrap();
    assert_eq!(pair(&transfer), AccountMeta::new_readonly(approver, true));
    assert!(matches!(
        framed.frame.accounts.transfer_approvals(&transfer, 3),
        Err(RingError::ApprovalOutsideProgram)
    ));
}

#[tokio::test]
async fn a_program_transfer_leaves_its_owner_for_the_calling_program_to_sign() {
    use crate::tests::support::keypair;
    let owner = ProgramOwner::of(pda(0x51), keypair(1));
    let paid = ring_address(&keypair(2));
    let note = zero_key(owner.note(0));
    let chain = Chain::ring(RingSettings::new(RingMode::Confidential));
    let config = ring().require_config(&chain).await.unwrap();
    let client = chain.client();
    let owner_signs = |transfer: &Instruction| {
        let named = transfer
            .accounts
            .iter()
            .find(|account| account.pubkey == pda(0x51));
        named.unwrap().is_signer
    };

    let direct = program_transfer(&owner, &note, &paid);
    let plan = direct.program_plan(&config).unwrap();
    let framed = direct.frame(&client).await.ok().unwrap();
    let transfer = framed.instruction().unwrap();
    assert!(owner_signs(&transfer));
    assert!(matches!(
        framed.frame.accounts.approved_transfer(&transfer),
        Err(RingError::ApprovalOutsideProgram)
    ));

    let called = program_transfer(&owner, &note, &paid).with_program(plan.commitment());
    let framed = called.frame(&client).await.ok().unwrap();
    let transfer = framed.instruction().unwrap();
    assert!(!owner_signs(&transfer));
    let payer = framed.frame.accounts.payer;
    assert!(transfer
        .accounts
        .iter()
        .any(|account| account.pubkey == payer && account.is_signer));
    let approved = framed.frame.accounts.approved_transfer(&transfer).unwrap();
    assert_eq!(approved.data.0, transfer.data);
    assert!(approved
        .accounts
        .iter()
        .map(|account| &account.0)
        .eq(transfer.accounts.iter().map(|account| &account.pubkey)));
}

#[tokio::test]
async fn a_program_transfer_keeps_the_signature_of_a_wallet_co_owner() {
    use crate::tests::support::{keypair, zero_key};
    let owner = ProgramOwner::of(pda(0x51), keypair(1));
    let wallet = keypair(3);
    let wallet_address = wallet.shielded_address().unwrap().solana_address().unwrap();
    let paid = ring_address(&keypair(2));
    let notes = [
        zero_key(owner.note(0)),
        zero_key(ring_utxo(&wallet, Mint::SOL, 10, 1)),
    ];
    let chain = Chain::ring(RingSettings::new(RingMode::Confidential));
    let config = ring().require_config(&chain).await.unwrap();
    let transfer = || {
        CustomRingTransfer::new(CustomRingTransferInput {
            ring: ring(),
            sender: &owner,
            nullifier_key: Some(&owner.keys.nullifier_key),
            transaction: ring_transaction(notes.to_vec()),
        })
        .spend_public(pda(0x51))
        .with_payment(payment(&paid, 4))
        .unwrap()
    };
    let plan = transfer().program_plan(&config).unwrap();
    let called = transfer().with_program(plan.commitment());
    let framed = called.frame(&chain.client()).await.ok().unwrap();
    assert_eq!(
        framed.frame.accounts.owner_signers,
        [pda(0x51), wallet_address]
    );
    let call = framed.instruction().unwrap();
    let signs = |owner: Address| {
        call.accounts
            .iter()
            .filter(|account| account.pubkey == owner)
            .map(|account| account.is_signer)
            .collect::<Vec<_>>()
    };
    assert_eq!(signs(pda(0x51)), [false]);
    assert_eq!(signs(wallet_address), [true]);
}

/// One declared output of a pinned transfer, in declared order.
#[derive(Clone, Copy)]
enum Declared {
    /// Through `with_payment`, to the keypair of the seed.
    Payment(u8),
    /// A dataless ring output to the sender's own address.
    Own,
    /// Through `with_payment`, to the sender's own address under application data.
    State,
    /// A default ring output to the keypair of the seed.
    Exit(u8),
}

struct PinnedTransfer {
    name: &'static str,
    mode: RingMode,
    pda_owner: bool,
    compact: bool,
    /// Mint and amount per note.
    notes: Vec<(Mint, u64)>,
    declared: Vec<(Declared, Mint, u64)>,
}

/// `UPDATE_PROVER_JSON=1` rewrites the plans, TS `ring-transfer-plans.test.ts` seals the same notes to them.
#[tokio::test]
async fn every_pinned_transfer_seals_to_the_plan_both_sdks_share() {
    use crate::tests::support::{keypair, wallet};
    use Declared::{Exit, Own, Payment, State};
    const SALT: [u8; 16] = [0x5a; 16];
    const SOL: Mint = Mint::SOL;
    const STATE: &[u8] = b"state";
    const STATE_HASH: [u8; 32] = [0x11; 32];
    let spl = Mint {
        asset: Address::new_from_array([9; 32]),
        asset_id: 2,
    };
    let holder = keypair(1);
    let program = ProgramOwner::of(pda(0x51), keypair(1));
    let case =
        |name, mode, notes: &[(Mint, u64)], declared: &[(Declared, Mint, u64)]| PinnedTransfer {
            name,
            mode,
            pda_owner: false,
            compact: false,
            notes: notes.to_vec(),
            declared: declared.to_vec(),
        };
    let (confidential, anonymous) = (RingMode::Confidential, RingMode::Anonymous);
    let pinned = [
        PinnedTransfer {
            pda_owner: true,
            ..case(
                "confidential, PDA owner, partial spend",
                confidential,
                &[(SOL, 10)],
                &[(Payment(2), SOL, 4)],
            )
        },
        PinnedTransfer {
            pda_owner: true,
            ..case(
                "anonymous, PDA owner, full spend of an SPL note",
                anonymous,
                &[(spl, 10)],
                &[(Payment(2), spl, 10)],
            )
        },
        PinnedTransfer {
            pda_owner: true,
            ..case(
                "confidential, PDA owner, full spend with a declared zero output",
                confidential,
                &[(SOL, 10)],
                &[(Own, SOL, 0), (Payment(2), SOL, 10)],
            )
        },
        PinnedTransfer {
            pda_owner: true,
            ..case(
                "confidential, PDA owner, a declared change ahead of a state payment",
                confidential,
                &[(SOL, 10)],
                &[(Own, SOL, 6), (State, SOL, 0), (Payment(2), SOL, 4)],
            )
        },
        PinnedTransfer {
            pda_owner: true,
            ..case(
                "anonymous, PDA owner, a declared change ahead of a state payment",
                anonymous,
                &[(SOL, 10)],
                &[(Own, SOL, 6), (State, SOL, 0), (Payment(2), SOL, 4)],
            )
        },
        PinnedTransfer {
            pda_owner: true,
            ..case(
                "confidential, PDA owner, a declared change, every unit paid and a spare slot",
                confidential,
                &[(SOL, 10)],
                &[(Own, SOL, 4), (Payment(2), SOL, 5), (Payment(3), SOL, 1)],
            )
        },
        PinnedTransfer {
            pda_owner: true,
            ..case(
                "anonymous, PDA owner, a declared change, every unit paid and a spare slot",
                anonymous,
                &[(SOL, 10)],
                &[(Own, SOL, 4), (Payment(2), SOL, 5), (Payment(3), SOL, 1)],
            )
        },
        case(
            "anonymous, a state output of the sender and no change",
            anonymous,
            &[(SOL, 10)],
            &[(State, SOL, 0), (Payment(2), SOL, 6), (Payment(3), SOL, 4)],
        ),
        case(
            "confidential, partial spend",
            confidential,
            &[(SOL, 10)],
            &[(Payment(2), SOL, 4)],
        ),
        case(
            "confidential, SOL spent ahead of a partial SPL spend",
            confidential,
            &[(SOL, 5), (spl, 10)],
            &[(Payment(2), spl, 4)],
        ),
        case(
            "confidential, full spend",
            confidential,
            &[(SOL, 10)],
            &[(Payment(2), SOL, 10)],
        ),
        case(
            "confidential, an own output in the asset of the change",
            confidential,
            &[(SOL, 10)],
            &[(Own, SOL, 3)],
        ),
        case(
            "confidential, two payments",
            confidential,
            &[(SOL, 10)],
            &[(Payment(2), SOL, 4), (Payment(3), SOL, 1)],
        ),
        case(
            "confidential, an exit ahead of a payment",
            confidential,
            &[(SOL, 10)],
            &[(Exit(2), SOL, 2), (Payment(3), SOL, 4)],
        ),
        case(
            "confidential, a payment ahead of an own output",
            confidential,
            &[(SOL, 10)],
            &[(Payment(2), SOL, 5), (Own, SOL, 2)],
        ),
        case(
            "confidential, an own output ahead of a payment",
            confidential,
            &[(SOL, 10)],
            &[(Own, SOL, 2), (Payment(2), SOL, 5)],
        ),
        case(
            "anonymous, a payment ahead of an own output",
            anonymous,
            &[(SOL, 10)],
            &[(Payment(2), SOL, 5), (Own, SOL, 2)],
        ),
        case(
            "anonymous, an own output ahead of a payment",
            anonymous,
            &[(SOL, 10)],
            &[(Own, SOL, 2), (Payment(2), SOL, 5)],
        ),
        case(
            "anonymous, partial spend",
            anonymous,
            &[(SOL, 10)],
            &[(Payment(2), SOL, 4)],
        ),
        case(
            "anonymous, full spend of an SPL note",
            anonymous,
            &[(spl, 10)],
            &[(Payment(2), spl, 10)],
        ),
        PinnedTransfer {
            compact: true,
            ..case(
                "anonymous, compact full spend",
                anonymous,
                &[(SOL, 10)],
                &[(Payment(2), SOL, 10)],
            )
        },
        case(
            "anonymous, the full amount to an own output",
            anonymous,
            &[(SOL, 10)],
            &[(Own, SOL, 10)],
        ),
    ];
    let slots = |outputs: &[SppProofOutputUtxo], blinded: bool| -> Vec<serde_json::Value> {
        outputs
            .iter()
            .map(|output| {
                let mut slot = serde_json::json!({
                    "owner": output.owner_address.map(|owner| hex::encode(owner.to_bytes())),
                });
                if output.owner_address.is_some() {
                    slot["mint"] = hex::encode(output.asset.asset).into();
                    slot["amount"] = output.amount.into();
                    slot["ring"] = output.ring_program_id.is_some().into();
                    slot["dataHash"] = output.data_hash.map(hex::encode).into();
                }
                if blinded {
                    slot["blinding"] = hex::encode(output.blinding).into();
                }
                slot
            })
            .collect()
    };
    let mut cases = Vec::new();
    for pinned in &pinned {
        let chain = Chain::ring(RingSettings::new(pinned.mode));
        let config = ring().require_config(&chain).await.unwrap();
        let (sender, address): (&dyn RingSender, ShieldedAddress) = if pinned.pda_owner {
            (&program, program.address)
        } else {
            (&holder, holder.shielded_address().unwrap())
        };
        let notes: Vec<WalletUtxo> = pinned
            .notes
            .iter()
            .zip(0u8..)
            .map(|((asset, amount), leaf)| {
                let utxo = spr_transaction::Utxo {
                    owner: address.signing_pubkey,
                    asset: *asset,
                    amount: *amount,
                    blinding: [leaf + 3; 32],
                    ring_program_id: Some(ring().program_id()),
                    data: Default::default(),
                };
                wallet(utxo, &holder.nullifier_key, TREE_ID, leaf.into())
            })
            .collect();
        let transfer = || {
            let payer = crate::tests::support::payer();
            let program = ring().program_id();
            let transaction = if pinned.compact {
                ConfidentialTransaction::new_compact_with_ring(notes.clone(), payer, program)
            } else {
                ConfidentialTransaction::new_with_ring(notes.clone(), payer, program)
            }
            .unwrap();
            let start = CustomRingTransfer::new(CustomRingTransferInput {
                ring: ring(),
                sender,
                nullifier_key: Some(&holder.nullifier_key),
                transaction,
            })
            .spend_public(address.solana_address().unwrap());
            pinned
                .declared
                .iter()
                .fold(start, |mut transfer, (declared, asset, amount)| {
                    let paid = |seed: u8| keypair(seed).shielded_address().unwrap();
                    let transaction = &mut transfer.rail.owner.transaction;
                    match *declared {
                        Payment(seed) => {
                            return transfer
                                .with_payment(AnonymousPayment {
                                    asset: *asset,
                                    ..payment(&ring_address(&keypair(seed)), *amount)
                                })
                                .unwrap()
                        }
                        State => {
                            let own = RingAddress {
                                recipient: address,
                                ..ring_address(&holder)
                            };
                            return transfer
                                .with_payment(AnonymousPayment {
                                    asset: *asset,
                                    data: crate::UtxoData {
                                        ring_data_hash: None,
                                        application: Some(crate::ApplicationData {
                                            hash: STATE_HASH,
                                            bytes: STATE.to_vec(),
                                        }),
                                    },
                                    ..payment(&own, *amount)
                                })
                                .unwrap();
                        }
                        Own => {
                            transaction.transfer_with_ring(&address, *asset, *amount, Some(program))
                        }
                        Exit(seed) => {
                            transaction.transfer_with_ring(&paid(seed), *asset, *amount, None)
                        }
                    }
                    .unwrap();
                    transfer
                })
        };
        let plan = ProgramPlan::from_proof_inputs(
            &transfer()
                .rail
                .encrypt_outputs(&config, Some(SALT))
                .unwrap()
                .proof_inputs,
        )
        .unwrap();
        let direct = transfer()
            .rail
            .encrypt_outputs(&config, None)
            .unwrap()
            .proof_inputs;
        cases.push(serde_json::json!({
            "name": pinned.name,
            "mode": match pinned.mode {
                RingMode::Anonymous => "anonymous",
                _ => "confidential",
            },
            "pdaOwner": pinned.pda_owner,
            "compact": pinned.compact,
            "inputs": notes.iter().map(|note| serde_json::json!({
                "mint": hex::encode(note.utxo.asset.asset),
                "amount": note.utxo.amount,
                "blinding": hex::encode(note.utxo.blinding),
            })).collect::<Vec<_>>(),
            "declared": pinned.declared.iter().map(|(declared, asset, amount)| {
                let (kind, seed) = match declared {
                    Payment(seed) => ("payment", Some(seed)),
                    Own => ("own", None),
                    State => ("state", None),
                    Exit(seed) => ("exit", Some(seed)),
                };
                serde_json::json!({
                    "kind": kind,
                    "seed": seed,
                    "mint": hex::encode(asset.asset),
                    "amount": amount,
                })
            }).collect::<Vec<_>>(),
            "outputs": slots(&plan.outputs, true),
            // Under a fresh salt and no program commitment.
            "directOutputs": slots(&direct.output_utxos, false),
            "blindingSeed": hex::encode(plan.blinding_seed),
            "firstNullifier": hex::encode(plan.first_nullifier),
            "privateTxHash": hex::encode(plan.private_tx_hash),
            "transactionHash": hex::encode(plan.transaction_hash),
        }));
    }
    let built = serde_json::json!({
        "ring": hex::encode(ring().program_id()),
        "payer": hex::encode(crate::tests::support::payer()),
        "pda": hex::encode(pda(0x51)),
        "ownerSeed": 1,
        "treeId": TREE_ID,
        "salt": hex::encode(SALT),
        "state": hex::encode(STATE),
        "stateHash": hex::encode(STATE_HASH),
        "cases": cases,
    });
    let pinned = pinned_request("../../test-vectors/proof/ring-transfer-plans.json", &built);
    assert_eq!(pinned, built);
}

#[tokio::test]
async fn salted_public_rails_require_known_or_resolved_recipient_salts() {
    use std::sync::Arc;

    use crate::{
        tests::support::{keypair, Registry},
        ListSaltResolver,
    };
    use custom_ring_interface::domain;
    use zolana_ring_policy::{ListId, Rule, RuleTable, Subject};

    struct StaticSaltResolver {
        member: [u8; 32],
        salt: [u8; 32],
    }

    #[async_trait::async_trait]
    impl ListSaltResolver for StaticSaltResolver {
        async fn list_salt(
            &self,
            member: [u8; 32],
        ) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>, RingError> {
            Ok((member == self.member).then(|| zeroize::Zeroizing::new(self.salt)))
        }
    }

    let sender = keypair(1);
    let recipient = keypair(2);
    let wallet = sender.shielded_address().unwrap();
    let paid = ring_address(&recipient);
    let salt = [7; 32];
    let member = |address: &ShieldedAddress| {
        Member::from_bytes(address.signing_pubkey.owner_proof_input_hash().unwrap()).unwrap()
    };
    let rules = RuleTable::builder()
        .rule(Rule::forbid(Subject::OutputOwner, ListId::PrivateBlock))
        .build();
    for mode in [RingMode::Confidential, RingMode::Anonymous] {
        let chain = Chain::ring(RingSettings::new(mode))
            .with_registry(Registry::new(&[(&sender, 0), (&recipient, 0)]), &rules)
            .with_tracking_tag(&[wallet, paid.recipient], domain::list_tag(&salt).unwrap());
        let config = ring().require_config(&chain).await.unwrap();
        let client = chain.clone().client();
        let note = ring_utxo(&sender, Mint::SOL, 10, 0);
        let base = || {
            owner_transfer(&sender, ring_transaction(vec![note.clone()]))
                .spend_public(wallet.solana_address().unwrap())
                .with_payment(payment(&paid, 4))
                .unwrap()
                .with_list_salt(member(&wallet), salt)
        };
        assert!(
            matches!(
                base().assemble(&client).await.err(),
                Some(RingError::ListSaltUnknown { member: missing })
                    if missing == *member(&paid.recipient).as_bytes()
            ),
            "{mode:?}"
        );
        let resolved = base().with_list_salt_resolver(Arc::new(StaticSaltResolver {
            member: *member(&paid.recipient).as_bytes(),
            salt,
        }));
        assert!(
            resolved.assemble(&client).await.is_ok(),
            "{mode:?} resolver"
        );

        let explicit = || base().with_list_salt(member(&paid.recipient), salt);
        assert!(explicit().assemble(&client).await.is_ok(), "{mode:?}");
        let plan = explicit().program_plan(&config).unwrap();
        let called = explicit().with_program(plan.commitment());
        assert!(called.assemble(&client).await.is_ok(), "{mode:?} program");

        let disagreeing = explicit().with_list_salt(member(&paid.recipient), [9; 32]);
        assert!(
            matches!(
                disagreeing.assemble(&client).await.err(),
                Some(RingError::ListSaltMismatch { member: refused })
                    if refused == *member(&paid.recipient).as_bytes()
            ),
            "{mode:?}"
        );
    }
}

#[tokio::test]
async fn anonymous_delisted_asset_escapes_without_delegate_via_withdrawal_and_exit() {
    use crate::tests::support::{keypair, Registry};
    use spr_program::instruction::{
        TransactInterfaceTransferAccounts, TransactSolTransferAccounts,
    };
    use zolana_ring_policy::{ListId, Rule, RuleRefusal, RuleTable, Subject, TransferSubject};

    let sender = keypair(1);
    let outside = keypair(2);
    let destination = Address::new_from_array([0x77; 32]);
    let allowed_spl = Mint::new(Address::new_from_array([0x33; 32]), 2);
    let delisted_spl = Mint::new(Address::new_from_array([0x44; 32]), 3);
    let rules = RuleTable::builder()
        .rule(Rule::require(Subject::Asset, ListId::Allow))
        .build();
    let registry =
        || Registry::new(&[(&sender, 1), (&outside, 1)]).with_asset_lists(allowed_spl.asset, 1);

    let without_delegate = Chain::ring(RingSettings {
        has_policy: true,
        delegate: None,
        ..RingSettings::new(RingMode::Anonymous)
    })
    .with_tracking(&[sender.shielded_address().unwrap()])
    .with_registry(registry(), &rules);
    let with_delegate = Chain::ring(RingSettings {
        has_policy: true,
        delegate: Some(Address::new_from_array([0x55; 32])),
        ..RingSettings::new(RingMode::Anonymous)
    })
    .with_tracking(&[sender.shielded_address().unwrap()])
    .with_registry(registry(), &rules);

    let withdrawal = || {
        let mut tx = ring_transaction(vec![ring_utxo(&sender, Mint::SOL, 10, 0)]);
        tx.withdraw_sol(10, destination).unwrap();
        owner_transfer(&sender, tx)
            .with_interface_transfer_accounts(vec![TransactInterfaceTransferAccounts::Sol(
                TransactSolTransferAccounts {
                    recipient: destination,
                },
            )])
            .with_anonymous_signer(&sender.signing_key)
    };
    let escaped = withdrawal()
        .assemble(&without_delegate.clone().client())
        .await
        .unwrap();
    assert!(escaped
        .proof_inputs()
        .output_utxos
        .iter()
        .all(|output| output.is_dummy()));
    assert!(matches!(
        withdrawal().assemble(&with_delegate.clone().client()).await,
        Err(RingError::PolicyRuleUnsatisfied(RuleRefusal::Lists {
            subject: TransferSubject::Asset(_) | TransferSubject::InputAsset(_),
            ..
        }))
    ));

    let wallet_exit = || {
        let mut tx = ring_transaction(vec![ring_utxo(&sender, delisted_spl, 10, 1)]);
        tx.transfer_with_ring(&outside.shielded_address().unwrap(), delisted_spl, 10, None)
            .unwrap();
        owner_transfer(&sender, tx).with_anonymous_signer(&sender.signing_key)
    };
    let escaped = wallet_exit()
        .assemble(&without_delegate.clone().client())
        .await
        .unwrap();
    let live: Vec<_> = escaped
        .proof_inputs()
        .output_utxos
        .iter()
        .filter(|output| !output.is_dummy())
        .collect();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].ring_program_id, None);
    assert!(matches!(
        wallet_exit()
            .assemble(&with_delegate.clone().client())
            .await,
        Err(RingError::PolicyRuleUnsatisfied(RuleRefusal::Lists {
            subject: TransferSubject::Asset(_) | TransferSubject::InputAsset(_),
            ..
        }))
    ));

    let config = ring().require_config(&without_delegate).await.unwrap();
    let program_note = ring_utxo(&sender, delisted_spl, 10, 2);
    let program_exit = || {
        let mut tx = ring_transaction(vec![program_note.clone()]);
        tx.transfer_with_ring(&outside.shielded_address().unwrap(), delisted_spl, 10, None)
            .unwrap();
        owner_transfer(&sender, tx)
            .spend_public(sender.shielded_address().unwrap().solana_address().unwrap())
    };
    let plan = program_exit().program_plan(&config).unwrap();
    let escaped = program_exit()
        .with_program(plan.commitment())
        .assemble(&without_delegate.clone().client())
        .await
        .unwrap();
    let live: Vec<_> = escaped
        .proof_inputs()
        .output_utxos
        .iter()
        .filter(|output| !output.is_dummy())
        .collect();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].ring_program_id, None);
    let delegated_config = ring().require_config(&with_delegate).await.unwrap();
    let delegated_plan = program_exit().program_plan(&delegated_config).unwrap();
    assert!(matches!(
        program_exit()
            .with_program(delegated_plan.commitment())
            .assemble(&with_delegate.client())
            .await,
        Err(RingError::PolicyRuleUnsatisfied(RuleRefusal::Lists {
            subject: TransferSubject::Asset(_) | TransferSubject::InputAsset(_),
            ..
        }))
    ));

    let sender_payer = sender.shielded_address().unwrap().solana_address().unwrap();
    let confidential_without_delegate = Chain::ring(RingSettings {
        has_policy: true,
        delegate: None,
        ..RingSettings::new(RingMode::Confidential)
    })
    .with_tracking(&[sender.shielded_address().unwrap()])
    .with_registry(registry(), &rules);
    let self_paid_tx = || {
        let mut tx = ConfidentialTransaction::new_with_ring(
            vec![ring_utxo(&sender, Mint::SOL, 10, 3)],
            sender_payer,
            ring().program_id(),
        )
        .unwrap()
        .with_output_tree_id(TREE_ID)
        .unwrap();
        tx.withdraw_sol(10, destination).unwrap();
        owner_transfer(&sender, tx).with_interface_transfer_accounts(vec![
            TransactInterfaceTransferAccounts::Sol(TransactSolTransferAccounts {
                recipient: destination,
            }),
        ])
    };
    let self_paid_anonymous = self_paid_tx()
        .spend_public(sender_payer)
        .assemble(&without_delegate.client())
        .await
        .unwrap();
    assert!(self_paid_anonymous
        .proof_inputs()
        .output_utxos
        .iter()
        .all(|output| output.is_dummy()));
    let self_paid_confidential = self_paid_tx()
        .assemble(&confidential_without_delegate.client())
        .await
        .unwrap();
    assert!(self_paid_confidential
        .proof_inputs()
        .output_utxos
        .iter()
        .all(|output| output.is_dummy()));
}
