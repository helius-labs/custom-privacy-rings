//! `audit`, the ring's transactions opened with the auditor key, read from the indexer.

use std::{
    collections::{hash_map::Entry, BTreeSet, HashMap},
    fmt,
};

use anyhow::{bail, ensure, Context as _, Result};
use custom_ring_interface::RingMode;
use solana_address::Address;
use spr_keypair::{NullifierKey, X25519Keypair};
use zolana_ring_client::{
    AuditedTransaction, AuditedUtxo, OutputOpening, RegisteredKeys, RingScan,
};
use zolana_ring_keys::resolve_nullifier_key;

use crate::{
    controls::ring_auditor_key,
    line,
    ui::{self, icon},
    AuditArgs, Context,
};

pub(crate) struct DecryptedSlot<'a> {
    pub slot: u32,
    pub kind: &'a str,
    pub owner: Address,
    pub asset: String,
    pub amount: u64,
}

pub(crate) fn run(ctx: &Context, args: AuditArgs) -> Result<()> {
    let config = ctx.ring_config()?;
    let auditor = ring_auditor_key(ctx)?;
    let tracking = ctx.block(ctx.ring.require_policy(ctx.chain()))?.tracking;
    let mut scan = RingScan::new(ctx.ring.program_id(), auditor.pubkey())
        .with_mode(config.mode)
        .with_tracking_registry(tracking);
    if let Some(cursor) = &args.cursor {
        scan = scan.with_cursor(
            cursor
                .parse()
                .context("the cursor is not a history cursor")?,
        );
    }
    let chain = ctx.chain();
    let page = ctx.block(scan.audit(&auditor, chain.indexer(), chain.rpc()))?;
    let senders = match config.mode {
        RingMode::Anonymous => HiddenSenders::read(ctx, &auditor, config.mode, &tracking)?,
        RingMode::Confidential => HiddenSenders::default(),
    };
    for transaction in &page.transactions {
        print(transaction, &senders);
    }
    line("transactions", page.transactions.len());
    if let Some(cursor) = page.next_cursor {
        line("next cursor", cursor);
    }
    Ok(())
}

/// Unverified ciphertexts name no sender, the nullifier match binds the key to the UTXO.
#[derive(Default)]
struct HiddenSenders(HashMap<[u8; 32], Address>);

impl HiddenSenders {
    fn read(
        ctx: &Context,
        auditor: &X25519Keypair,
        mode: RingMode,
        tracking: &Address,
    ) -> Result<Self> {
        let mut keys = HashMap::new();
        let mut spent = HashMap::new();
        for (hash, utxo) in created_utxos(ctx, auditor, mode, tracking)? {
            let owner = Address::new_from_array(utxo.owner_key);
            let enrolled = match keys.entry(owner) {
                Entry::Occupied(held) => held.into_mut(),
                Entry::Vacant(vacant) => {
                    vacant.insert(enrolled_key(ctx, auditor, tracking, &owner)?)
                }
            };
            if let Some(key) =
                resolve_nullifier_key(utxo.owner.nullifier_pk().as_ref(), enrolled.as_ref())
            {
                spent.insert(key.nullifier(&hash, &utxo.blinding)?, owner);
            }
        }
        Ok(Self(spent))
    }

    fn for_transaction(&self, transaction: &AuditedTransaction) -> BTreeSet<Address> {
        transaction
            .nullifiers
            .iter()
            .filter_map(|nullifier| self.0.get(nullifier).copied())
            .collect()
    }
}

const MAX_AUDIT_PAGES: usize = 4096;

struct PageBatch<T, C> {
    items: Vec<T>,
    next_cursor: Option<C>,
}

fn collect_pages<T, C: PartialEq + Copy>(
    max_pages: usize,
    mut fetch: impl FnMut(Option<C>) -> Result<PageBatch<T, C>>,
) -> Result<Vec<T>> {
    let mut items = Vec::new();
    let mut cursor = None;
    for _ in 0..max_pages {
        let page = fetch(cursor)?;
        items.extend(page.items);
        let Some(next) = page.next_cursor else {
            return Ok(items);
        };
        ensure!(
            cursor != Some(next),
            "the indexer repeated its audit history cursor"
        );
        cursor = Some(next);
    }
    bail!("the indexer returned more than {max_pages} audit history pages")
}

fn created_utxos(
    ctx: &Context,
    auditor: &X25519Keypair,
    mode: RingMode,
    tracking: &Address,
) -> Result<Vec<([u8; 32], AuditedUtxo)>> {
    let chain = ctx.chain();
    collect_pages(MAX_AUDIT_PAGES, |cursor| {
        let mut scan = RingScan::new(ctx.ring.program_id(), auditor.pubkey())
            .with_mode(mode)
            .with_tracking_registry(*tracking);
        if let Some(cursor) = cursor {
            scan = scan.with_cursor(cursor);
        }
        let page = ctx.block(scan.audit(auditor, chain.indexer(), chain.rpc()))?;
        let items = page
            .transactions
            .iter()
            .flat_map(|transaction| {
                transaction
                    .outputs
                    .iter()
                    .filter_map(|output| Some((output.context.hash, *output.opening.utxo()?)))
            })
            .collect();
        Ok(PageBatch {
            items,
            next_cursor: page.next_cursor,
        })
    })
}

/// `None` for an owner holding no leaf under the registry's newest root.
fn enrolled_key(
    ctx: &Context,
    auditor: &X25519Keypair,
    tracking: &Address,
    owner: &Address,
) -> Result<Option<NullifierKey>> {
    let chain = ctx.zolana.as_async();
    let owner = owner.to_bytes();
    let mut leaves = ctx.block(async {
        let leaves = RegisteredKeys {
            registry: *tracking,
            owners: &[owner],
        }
        .leaves(chain, chain)
        .await?;
        anyhow::Ok(leaves)
    })?;
    Ok(leaves
        .remove(&owner)
        .map(|leaf| leaf.nullifier_key(auditor))
        .transpose()?)
}

impl fmt::Display for DecryptedSlot<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let DecryptedSlot {
            slot,
            kind,
            owner,
            asset,
            amount,
        } = self;
        write!(
            f,
            "  slot {slot}  {kind} to {owner}  asset {asset}  amount {amount}"
        )
    }
}

fn print(transaction: &AuditedTransaction, senders: &HiddenSenders) {
    let heading = format!("{} at slot {}", transaction.tx_signature, transaction.slot);
    ui::heading(icon::AUDITOR, &heading);
    for sender in senders.for_transaction(transaction) {
        println!("  hidden sender {sender}");
    }
    println!("  nullifiers {}", transaction.nullifiers.len());
    for output in &transaction.outputs {
        let (kind, utxo) = match &output.opening {
            OutputOpening::Ring { utxo, .. } => ("ring", utxo),
            OutputOpening::Exit(utxo) => ("exit", utxo),
            OutputOpening::Dummy => {
                println!("  slot {}  dummy", output.slot_index);
                continue;
            }
        };
        let decrypted = DecryptedSlot {
            slot: output.slot_index,
            kind,
            owner: Address::new_from_array(utxo.owner_key),
            asset: utxo
                .mint
                .map_or_else(|| hex::encode(utxo.asset), |mint| mint.to_string()),
            amount: utxo.amount,
        };
        println!("{decrypted}");
    }
    for error in &transaction.payload_errors {
        println!("  slot {} payload {:?}", error.slot_index, error.kind);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn created_utxos_pagination_caps_pages_and_refuses_repeated_cursor() {
        let mut calls = 0usize;
        let ok = collect_pages(3, |cursor: Option<u32>| {
            calls += 1;
            let next = cursor.unwrap_or(0) + 1;
            Ok(PageBatch {
                items: vec![next],
                next_cursor: (next < 3).then_some(next),
            })
        })
        .expect("bounded pages");
        assert_eq!(ok, vec![1, 2, 3]);
        assert_eq!(calls, 3);

        let mut endless_calls = 0usize;
        let overflow = collect_pages(4, |cursor: Option<u32>| {
            endless_calls += 1;
            let next = cursor.unwrap_or(0) + 1;
            Ok(PageBatch {
                items: vec![next],
                next_cursor: Some(next),
            })
        })
        .expect_err("endless pagination refused")
        .to_string();
        assert_eq!(endless_calls, 4);
        assert!(overflow.contains("more than 4"), "{overflow}");

        let mut stuck_calls = 0usize;
        let stuck = collect_pages(10, |_cursor: Option<u32>| {
            stuck_calls += 1;
            Ok(PageBatch {
                items: vec![1u32],
                next_cursor: Some(7),
            })
        })
        .expect_err("repeated cursor refused")
        .to_string();
        assert_eq!(stuck_calls, 2);
        assert!(stuck.contains("repeated"), "{stuck}");
    }
}
