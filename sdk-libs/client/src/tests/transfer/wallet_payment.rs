use std::{collections::HashSet, sync::Mutex};

use custom_ring_interface::{stream::slot_tag, RailAuthorization, RingMode};
use spr_client::{RingPayment, RingPaymentWallet};
use spr_keypair::{random_blinding, ShieldedAddress, ShieldedKeypair};
use spr_transaction::{
    Data, Mint, RingPaymentRefusal, SpendableDecryptionResult, TransactionError, Utxo,
};

use super::*;
use crate::{
    pipeline::Assembled,
    tests::support::{
        fresh_wallet_tags, keypair, payer, ring, wallet, Chain, Registry, RingSettings, TREE_ID,
    },
    ViewingHistory,
};

/// Stops at assembly and raises the ring's payment by `overpay` past core's terms.
struct Assembling<'a> {
    port: Port<'a>,
    overpay: u64,
}

enum Port<'a> {
    Anonymous(AnonymousRingTransfers<'a, Chain, Chain>),
    Owner(OwnerRingTransfers<'a, Chain, Chain>),
}

impl RingTransfers for Assembling<'_> {
    type Error = RingError;
    type Prepared = Assembled;

    fn ring_program_id(&self) -> Address {
        ring().program_id()
    }

    async fn prepare(&self, mut request: RingTransferRequest<'_>) -> Result<Assembled, RingError> {
        request.payment.amount += self.overpay;
        match &self.port {
            Port::Anonymous(port) => port.transfer(&request)?.assemble(port.proving.client).await,
            Port::Owner(port) => port.transfer(&request)?.assemble(port.0.client).await,
        }
    }
}

fn funded_assets(owner: &ShieldedKeypair, assets: &[Mint]) -> SpendableDecryptionResult {
    SpendableDecryptionResult {
        balances: assets
            .iter()
            .enumerate()
            .map(|(leaf, &asset)| {
                let note = Utxo {
                    owner: owner.signing_pubkey(),
                    asset,
                    amount: 100,
                    blinding: random_blinding(),
                    ring_program_id: None,
                    data: Data::default(),
                };
                wallet(note, &owner.nullifier_key, TREE_ID, leaf as u64)
            })
            .collect(),
        ..Default::default()
    }
}

fn funded(owner: &ShieldedKeypair) -> SpendableDecryptionResult {
    funded_assets(owner, &[Mint::SOL])
}

fn payment(recipient: ShieldedAddress) -> RingPayment {
    RingPayment {
        payer: payer(),
        recipient,
        asset: Mint::SOL,
        amount: 30,
    }
}

/// Assembly verifies core's signature against the ring's final proof inputs.
#[tokio::test]
async fn the_anonymous_rail_proves_a_wallet_payment_only_under_cores_signature() {
    let (owner, paid, fee_payer) = (keypair(1), keypair(2), keypair(9));
    let client = Chain::ring(RingSettings::new(RingMode::Anonymous))
        .with_records(Registry::new(&[(&owner, 0), (&paid, 0)]))
        .client();
    let spendable = funded(&owner);
    let excluded = HashSet::new();
    let to = RingAddress {
        recipient: paid.shielded_address().unwrap(),
        ring_program_id: ring().program_id(),
    };
    let payee = RingPaymentRequest::new(to.clone());
    let tags = fresh_wallet_tags(&owner);
    let pay = |overpay| {
        let assembling = Assembling {
            port: Port::Anonymous(
                AnonymousRingTransfers::single_use(
                    RingProving {
                        client: &client,
                        ring: ring(),
                        payer: &fee_payer,
                        signers: &[],
                    },
                    tags.clone(),
                )
                .with_payees(core::slice::from_ref(&payee)),
            ),
            overpay,
        };
        let wallet = RingPaymentWallet {
            spendable: &spendable,
            keys: &owner,
            authority: &owner,
            owner: Some(&owner.signing_key),
            excluded: &excluded,
        };
        async move { payment(to.recipient).prepare(&assembling, wallet).await }
    };

    let assembled = pay(0).await.unwrap();
    assert!(matches!(
        assembled.parts().authorization,
        RailAuthorization::AnonymousHidden(_)
    ));
    assert!(assembled.proof_inputs().output_utxos.iter().any(|output| {
        output.owner_address == Some(to.recipient)
            && output.amount == 30
            && output.ring_program_id == Some(ring().program_id())
    }));
    assert!(matches!(
        pay(1).await,
        Err(RingError::Transaction(
            TransactionError::RingPaymentRefused(RingPaymentRefusal::RecipientAmount)
        ))
    ));
}

#[tokio::test]
async fn the_owner_rail_without_an_owner_refuses_a_payment_core_did_not_approve() {
    let (owner, fee_payer) = (keypair(1), keypair(9));
    let client = Chain::ring(RingSettings::new(RingMode::Confidential)).client();
    let spendable = funded(&owner);
    let excluded = HashSet::new();
    let recipient = keypair(2).shielded_address().unwrap();
    let pay = |overpay| {
        let assembling = Assembling {
            port: Port::Owner(OwnerRingTransfers(RingProving {
                client: &client,
                ring: ring(),
                payer: &fee_payer,
                signers: &[],
            })),
            overpay,
        };
        let wallet = RingPaymentWallet {
            spendable: &spendable,
            keys: &owner,
            authority: &owner,
            owner: None,
            excluded: &excluded,
        };
        async move { payment(recipient).prepare(&assembling, wallet).await }
    };

    let assembled = pay(0).await.unwrap();
    assert!(!matches!(
        assembled.parts().authorization,
        RailAuthorization::ConfidentialInProof(_)
    ));
    assert!(matches!(
        pay(1).await,
        Err(RingError::Transaction(
            TransactionError::RingPaymentRefused(RingPaymentRefusal::RecipientAmount)
        ))
    ));
}

#[tokio::test]
async fn the_owner_rail_refuses_an_in_proof_owner_before_any_proof() {
    let (owner, fee_payer) = (keypair(1), keypair(9));
    let client = Chain::ring(RingSettings::new(RingMode::Confidential)).client();
    let assembling = Assembling {
        port: Port::Owner(OwnerRingTransfers(RingProving {
            client: &client,
            ring: ring(),
            payer: &fee_payer,
            signers: &[],
        })),
        overpay: 0,
    };
    let wallet = RingPaymentWallet {
        spendable: &funded(&owner),
        keys: &owner,
        authority: &owner,
        owner: Some(&owner.signing_key),
        excluded: &HashSet::new(),
    };

    let refused = payment(keypair(2).shielded_address().unwrap())
        .prepare(&assembling, wallet)
        .await;
    assert!(matches!(
        refused,
        Err(RingError::InProofDefaultRingInput { index: 0 })
    ));
}

fn slot_tag_for(assembled: &Assembled, recipient: ShieldedAddress) -> [u8; 32] {
    let slot = assembled
        .proof_inputs()
        .output_utxos
        .iter()
        .position(|output| output.owner_address == Some(recipient))
        .expect("output slot");
    assembled.parts().outputs[slot].owner_tag
}

#[tokio::test]
async fn each_invoice_binds_its_own_request_tag_and_fresh_sender_change_tag() {
    let (owner, paid, fee_payer) = (keypair(1), keypair(2), keypair(9));
    let spl = Mint::new(Address::new_from_array([0x44; 32]), 2);
    let client = Chain::ring(RingSettings::new(RingMode::Anonymous))
        .with_records(Registry::new(&[(&owner, 0), (&paid, 0)]))
        .client();
    let owner_address = owner.shielded_address().unwrap();
    let to = RingAddress {
        recipient: paid.shielded_address().unwrap(),
        ring_program_id: ring().program_id(),
    };
    let (tag_a, tag_b, tag_spl) = ([0x1a; 32], [0x2b; 32], [0x3c; 32]);
    let mut invoice_a = RingPaymentRequest::new(to.clone());
    invoice_a.mint = Some(Mint::SOL.asset);
    invoice_a.amount = Some(30);
    invoice_a.tag = Some(tag_a);
    let mut invoice_b = RingPaymentRequest::new(to.clone());
    invoice_b.mint = Some(Mint::SOL.asset);
    invoice_b.amount = Some(50);
    invoice_b.tag = Some(tag_b);
    let mut invoice_spl = RingPaymentRequest::new(to.clone());
    invoice_spl.mint = Some(spl.asset);
    invoice_spl.amount = Some(30);
    invoice_spl.tag = Some(tag_spl);
    let payees = [invoice_a, invoice_b, invoice_spl];

    let history = Mutex::new(ViewingHistory::new(owner.viewing_pubkey(), 0));
    let next_tags = || {
        let mut guard = history.lock().unwrap();
        let advanced = guard.select(&owner)?;
        let tags = advanced.tag().clone();
        *guard = advanced.history().clone();
        Ok(tags)
    };
    let assembling = Assembling {
        port: Port::Anonymous(
            AnonymousRingTransfers::new(
                RingProving {
                    client: &client,
                    ring: ring(),
                    payer: &fee_payer,
                    signers: &[],
                },
                &next_tags,
            )
            .with_payees(&payees),
        ),
        overpay: 0,
    };
    let spendable = funded_assets(&owner, &[Mint::SOL, spl]);
    let excluded = HashSet::new();
    let make_wallet = || RingPaymentWallet {
        spendable: &spendable,
        keys: &owner,
        authority: &owner,
        owner: Some(&owner.signing_key),
        excluded: &excluded,
    };

    let first = RingPayment {
        payer: payer(),
        recipient: to.recipient,
        asset: Mint::SOL,
        amount: 30,
    }
    .prepare(&assembling, make_wallet())
    .await
    .unwrap();
    let second = RingPayment {
        payer: payer(),
        recipient: to.recipient,
        asset: Mint::SOL,
        amount: 50,
    }
    .prepare(&assembling, make_wallet())
    .await
    .unwrap();
    let third = RingPayment {
        payer: payer(),
        recipient: to.recipient,
        asset: spl,
        amount: 30,
    }
    .prepare(&assembling, make_wallet())
    .await
    .unwrap();

    assert_eq!(slot_tag_for(&first, to.recipient), slot_tag(tag_a));
    assert_eq!(slot_tag_for(&second, to.recipient), slot_tag(tag_b));
    assert_eq!(slot_tag_for(&third, to.recipient), slot_tag(tag_spl));

    let change_0 = slot_tag_for(&first, owner_address);
    let change_1 = slot_tag_for(&second, owner_address);
    let change_2 = slot_tag_for(&third, owner_address);
    assert_eq!(change_0, slot_tag(owner.get_sender_view_tag(0).unwrap()));
    assert_eq!(change_1, slot_tag(owner.get_sender_view_tag(1).unwrap()));
    assert_eq!(change_2, slot_tag(owner.get_sender_view_tag(2).unwrap()));
    assert_ne!(change_0, change_1);
    assert_ne!(change_1, change_2);

    let wrong_amount = RingPayment {
        payer: payer(),
        recipient: to.recipient,
        asset: Mint::SOL,
        amount: 40,
    }
    .prepare(&assembling, make_wallet())
    .await;
    assert!(matches!(
        wrong_amount,
        Err(RingError::PaymentRequestMismatch)
    ));

    let other_mint = Mint::new(Address::new_from_array([0x55; 32]), 3);
    let other_spendable = funded_assets(&owner, &[other_mint]);
    let wrong_mint = RingPayment {
        payer: payer(),
        recipient: to.recipient,
        asset: other_mint,
        amount: 30,
    }
    .prepare(
        &assembling,
        RingPaymentWallet {
            spendable: &other_spendable,
            ..make_wallet()
        },
    )
    .await;
    assert!(matches!(wrong_mint, Err(RingError::PaymentRequestMismatch)));
    assert_eq!(history.lock().unwrap().current().tx_count(), 3);
}

#[tokio::test]
async fn ambiguous_invoices_and_reused_sender_tags_are_refused() {
    let (owner, paid, fee_payer) = (keypair(1), keypair(2), keypair(9));
    let client = Chain::ring(RingSettings::new(RingMode::Anonymous))
        .with_records(Registry::new(&[(&owner, 0), (&paid, 0)]))
        .client();
    let spendable = funded(&owner);
    let excluded = HashSet::new();
    let to = RingAddress {
        recipient: paid.shielded_address().unwrap(),
        ring_program_id: ring().program_id(),
    };
    let make_wallet = || RingPaymentWallet {
        spendable: &spendable,
        keys: &owner,
        authority: &owner,
        owner: Some(&owner.signing_key),
        excluded: &excluded,
    };

    let mut dup_a = RingPaymentRequest::new(to.clone());
    dup_a.mint = Some(Mint::SOL.asset);
    dup_a.amount = Some(30);
    dup_a.tag = Some([0x11; 32]);
    let mut dup_b = RingPaymentRequest::new(to.clone());
    dup_b.mint = Some(Mint::SOL.asset);
    dup_b.amount = Some(30);
    dup_b.tag = Some([0x22; 32]);
    let duplicates = [dup_a.clone(), dup_b];
    let tags = fresh_wallet_tags(&owner);
    let ambiguous = Assembling {
        port: Port::Anonymous(
            AnonymousRingTransfers::single_use(
                RingProving {
                    client: &client,
                    ring: ring(),
                    payer: &fee_payer,
                    signers: &[],
                },
                tags.clone(),
            )
            .with_payees(&duplicates),
        ),
        overpay: 0,
    };
    assert!(matches!(
        payment(to.recipient)
            .prepare(&ambiguous, make_wallet())
            .await,
        Err(RingError::AmbiguousPaymentRequest)
    ));

    let mut open = RingPaymentRequest::new(to.clone());
    open.tag = Some([0x33; 32]);
    let overlapping = [dup_a, open];
    let ambiguous_open = Assembling {
        port: Port::Anonymous(
            AnonymousRingTransfers::single_use(
                RingProving {
                    client: &client,
                    ring: ring(),
                    payer: &fee_payer,
                    signers: &[],
                },
                tags.clone(),
            )
            .with_payees(&overlapping),
        ),
        overpay: 0,
    };
    assert!(matches!(
        payment(to.recipient)
            .prepare(&ambiguous_open, make_wallet())
            .await,
        Err(RingError::AmbiguousPaymentRequest)
    ));

    let single = Assembling {
        port: Port::Anonymous(AnonymousRingTransfers::single_use(
            RingProving {
                client: &client,
                ring: ring(),
                payer: &fee_payer,
                signers: &[],
            },
            tags.clone(),
        )),
        overpay: 0,
    };
    assert!(payment(to.recipient)
        .prepare(&single, make_wallet())
        .await
        .is_ok());
    assert!(matches!(
        payment(to.recipient).prepare(&single, make_wallet()).await,
        Err(RingError::SenderTagReused)
    ));

    let static_allocator = || Ok(tags.clone());
    let static_adapter = Assembling {
        port: Port::Anonymous(AnonymousRingTransfers::new(
            RingProving {
                client: &client,
                ring: ring(),
                payer: &fee_payer,
                signers: &[],
            },
            &static_allocator,
        )),
        overpay: 0,
    };
    assert!(payment(to.recipient)
        .prepare(&static_adapter, make_wallet())
        .await
        .is_ok());
    assert!(matches!(
        payment(to.recipient)
            .prepare(&static_adapter, make_wallet())
            .await,
        Err(RingError::SenderTagReused)
    ));
}
