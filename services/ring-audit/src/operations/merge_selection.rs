use std::{
    collections::{BTreeMap, HashMap, HashSet},
    num::NonZeroU32,
};

use solana_address::Address;
use spr_transaction::WalletUtxo;
use zolana_ring_client::{rpc::MergeSettings, select_merge_where, MERGE_DEFAULT_INPUT_COUNT};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MergeTarget {
    pub(crate) utxo_count: NonZeroU32,
    pub(crate) min_average_amount: u64,
}

impl MergeTarget {
    /// `None` for a zero target, a later request revokes with it.
    pub fn from_settings(settings: &MergeSettings) -> Option<Self> {
        Some(Self {
            utxo_count: NonZeroU32::new(settings.target_note_count)?,
            min_average_amount: settings.min_average_amount,
        })
    }
}

#[derive(Default)]
struct MergeSummary {
    asset: Option<Address>,
    utxo_count: usize,
    total: u128,
    trees: BTreeMap<u16, usize>,
}

struct MergeSelection {
    asset: Address,
    tree: u16,
    width: usize,
    utxos: Vec<WalletUtxo>,
}

pub(crate) struct MergeTotals<'a> {
    targets: &'a HashMap<Address, MergeTarget>,
    assets: HashMap<Address, MergeSummary>,
}

pub(crate) struct MergeSelections {
    assets: HashMap<Address, MergeSelection>,
}

impl MergeSummary {
    fn record(&mut self, utxo: &WalletUtxo) {
        let asset = *self.asset.get_or_insert(utxo.utxo.asset.asset);
        self.utxo_count += 1;
        self.total += u128::from(utxo.utxo.amount);
        if utxo.utxo.asset.asset == asset
            && utxo.utxo.amount > 0
            && utxo.nullifier_pubkey != spr_interface::ZERO_NULLIFIER_PUBKEY
        {
            *self.trees.entry(utxo.tree_id()).or_default() += 1;
        }
    }

    fn select(self, target: MergeTarget) -> Option<MergeSelection> {
        let by_average = match target.min_average_amount {
            0 => self.utxo_count,
            least => usize::try_from(self.total / u128::from(least))
                .unwrap_or(usize::MAX)
                .max(1),
        };
        let keep = by_average.min(usize::try_from(target.utxo_count.get()).unwrap_or(usize::MAX));
        let width = self.utxo_count.checked_sub(keep)?.checked_add(1)?;
        let (tree, count) = self
            .trees
            .into_iter()
            .rev()
            .max_by_key(|(_, count)| *count)?;
        if width < 2 || count < 2 {
            return None;
        }
        Some(MergeSelection {
            asset: self.asset?,
            tree,
            width: width.min(MERGE_DEFAULT_INPUT_COUNT),
            utxos: Vec::new(),
        })
    }
}

impl MergeSelection {
    fn record(&mut self, utxo: WalletUtxo) {
        if utxo.utxo.asset.asset != self.asset
            || utxo.tree_id() != self.tree
            || utxo.utxo.amount == 0
            || utxo.nullifier_pubkey == spr_interface::ZERO_NULLIFIER_PUBKEY
        {
            return;
        }
        let index = self
            .utxos
            .partition_point(|kept| kept.utxo.amount <= utxo.utxo.amount);
        if index < self.width {
            if self.utxos.len() == self.width {
                self.utxos.pop();
            }
            self.utxos.insert(index, utxo);
        }
    }

    fn finish(self) -> Option<Vec<WalletUtxo>> {
        select_merge_where(&self.utxos, self.asset, self.width, &HashSet::new(), |_| {
            true
        })
        .ok()
    }
}

impl<'a> MergeTotals<'a> {
    pub(crate) fn new(targets: &'a HashMap<Address, MergeTarget>) -> Self {
        Self {
            targets,
            assets: HashMap::new(),
        }
    }

    pub(crate) fn record(&mut self, utxo: WalletUtxo) {
        if self.targets.contains_key(&utxo.utxo.asset.asset) {
            self.assets
                .entry(utxo.utxo.asset.asset)
                .or_default()
                .record(&utxo);
        }
    }

    pub(crate) fn select(self) -> MergeSelections {
        MergeSelections {
            assets: self
                .assets
                .into_iter()
                .filter_map(|(asset, summary)| {
                    Some((asset, summary.select(*self.targets.get(&asset)?)?))
                })
                .collect(),
        }
    }
}

impl MergeSelections {
    pub(crate) fn is_empty(&self) -> bool {
        self.assets.is_empty()
    }

    pub(crate) fn record(&mut self, utxo: WalletUtxo) {
        if let Some(selection) = self.assets.get_mut(&utxo.utxo.asset.asset) {
            selection.record(utxo);
        }
    }

    pub(crate) fn finish(self) -> HashMap<Address, Vec<WalletUtxo>> {
        self.assets
            .into_iter()
            .filter_map(|(asset, selection)| Some((asset, selection.finish()?)))
            .collect()
    }
}

#[cfg(test)]
mod selection_tests {
    use super::*;
    use solana_signature::Signature;
    use spr_keypair::PublicKey;
    use spr_transaction::{Data, Mint, Utxo};

    fn utxo(tree: u16, amount: u64) -> WalletUtxo {
        WalletUtxo {
            utxo: Utxo {
                owner: PublicKey::from_ed25519(&[1; 32]),
                asset: Mint::SOL,
                amount,
                blinding: [0; 32],
                ring_program_id: Some(Address::new_from_array([8; 32])),
                data: Data::default(),
            },
            nullifier_pubkey: [1; 32],
            utxo_hash: [0; 32],
            nullifier: [0; 32],
            tx_viewing_key: None,
            data_hash: None,
            ring_data_hash: None,
            tree_id: tree,
            leaf_index: 0,
            latest_tree_id: None,
            slot: 0,
            tx_signature: Signature::default(),
            slot_index: 0,
        }
    }

    fn plan(target: MergeTarget, utxos: &[WalletUtxo]) -> Option<Vec<WalletUtxo>> {
        let targets = [(Mint::SOL.asset, target)].into();
        let mut totals = MergeTotals::new(&targets);
        utxos.iter().cloned().for_each(|item| totals.record(item));
        let mut selected = totals.select();
        utxos.iter().cloned().for_each(|item| selected.record(item));
        selected.finish().remove(&Mint::SOL.asset)
    }

    #[test]
    fn singleton_trees_keep_no_candidate_utxos() {
        let target = MergeTarget {
            utxo_count: NonZeroU32::new(1).expect("target"),
            min_average_amount: 0,
        };
        let targets = [(Mint::SOL.asset, target)].into();
        let mut totals = MergeTotals::new(&targets);
        for tree in 0..1_000 {
            totals.record(utxo(tree, 1));
        }
        for amount in 2..=100 {
            totals.record(utxo(700, amount));
        }
        assert_eq!(totals.assets[&Mint::SOL.asset].trees.len(), 1_000);
        let mut selected = totals.select();
        assert_eq!(selected.assets[&Mint::SOL.asset].tree, 700);
        assert!(selected.assets[&Mint::SOL.asset].utxos.is_empty());
        for tree in 0..1_000 {
            selected.record(utxo(tree, 1));
        }
        for amount in (2..=100).rev() {
            selected.record(utxo(700, amount));
            assert!(selected.assets[&Mint::SOL.asset].utxos.len() <= MERGE_DEFAULT_INPUT_COUNT);
        }
        let plan = selected.finish().remove(&Mint::SOL.asset).expect("plan");
        assert_eq!(plan.len(), MERGE_DEFAULT_INPUT_COUNT);
        assert!(plan.iter().all(|item| item.tree_id() == 700));
        assert_eq!(
            plan.iter().map(|item| item.utxo.amount).collect::<Vec<_>>(),
            (1..=MERGE_DEFAULT_INPUT_COUNT as u64).collect::<Vec<_>>()
        );
    }

    #[test]
    fn targets_use_all_amounts_and_counts_before_selection() {
        let utxos = vec![utxo(2, 10), utxo(1, 10), utxo(2, 20), utxo(1, 20)];
        let unchanged = MergeTarget {
            utxo_count: NonZeroU32::new(4).expect("target"),
            min_average_amount: 0,
        };
        assert!(plan(unchanged, &utxos).is_none());
        let average = MergeTarget {
            min_average_amount: 30,
            ..unchanged
        };
        let selected = plan(average, &utxos).expect("average target");
        assert_eq!(selected.len(), 2);
        assert!(selected.iter().all(|item| item.tree_id() == 1));
        let count = MergeTarget {
            utxo_count: NonZeroU32::new(3).expect("target"),
            ..unchanged
        };
        assert_eq!(plan(count, &utxos).expect("count target").len(), 2);
    }
}
