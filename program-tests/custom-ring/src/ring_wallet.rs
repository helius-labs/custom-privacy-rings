//! A ring wallet kept in memory, synced by exact tag as the cli syncs its stored one.

use anyhow::Result;
use spr_client::{Blocking, IndexerRpcConfig, Rpc, SprIndexer};
use spr_keypair::ShieldedKeypair;
use spr_transaction::{SpendableDecryptionResult, WalletUtxo};
use zolana_ring_client::{
    AnonymousError, AnonymousWallet, FinalizedRpcOrigin, FinalizedTransactionOrigin,
    RingWalletSources, RingWalletSync, RingWalletSynced, TransferTags, ViewingHistory,
};
use zolana_ring_transaction::RingAssets;

use crate::shared::TestEnv;

pub struct RingWallet<'a> {
    keys: &'a ShieldedKeypair,
    assets: RingAssets,
    wallet: AnonymousWallet,
    spendable: SpendableDecryptionResult,
}

/// A wallet sync reads finalized slots alone, held once they reach the slot current at the wait.
pub struct FinalizedChain<'a> {
    env: &'a TestEnv,
    origin: FinalizedRpcOrigin<'a>,
    pub config: IndexerRpcConfig,
}

impl<'a> FinalizedChain<'a> {
    pub fn wait(env: &'a TestEnv) -> Result<Self> {
        let slot = env.client.rpc().get_slot()?;
        let origin = FinalizedRpcOrigin::from_blocking(env.client.as_async().rpc());
        crate::policy::wait_for_slot(slot, || {
            env.client
                .block_on(async { anyhow::Ok(origin.finalized_slot().await?) })
        })?;
        Ok(Self {
            env,
            origin,
            config: IndexerRpcConfig::at_slot(slot),
        })
    }

    pub fn sources(&self) -> RingWalletSources<'_, Blocking<SprIndexer>, FinalizedRpcOrigin<'a>> {
        RingWalletSources {
            indexer: self.env.client.as_async().indexer(),
            origin: &self.origin,
        }
    }
}

impl<'a> RingWallet<'a> {
    /// A wallet that never paid or was paid, its history from the keypair's viewing key.
    pub fn new(keys: &'a ShieldedKeypair, assets: RingAssets) -> Self {
        Self {
            keys,
            assets,
            wallet: AnonymousWallet::new(ViewingHistory::new(keys.viewing_pubkey(), 0)),
            spendable: SpendableDecryptionResult::default(),
        }
    }

    pub fn history(&self) -> &ViewingHistory {
        self.wallet.history()
    }

    pub fn sync(&mut self, env: &TestEnv) -> Result<()> {
        let chain = FinalizedChain::wait(env)?;
        let scanned = RingWalletSync::new(self.keys, &self.assets)
            .with_indexer_config(chain.config)
            .scan(chain.sources(), env.client.runtime())?;
        let synced = env
            .client
            .block_on(async { anyhow::Ok(scanned.sync(&mut self.wallet).await?) })?;
        match synced {
            RingWalletSynced::Notes(notes) => {
                self.spendable = notes.spendable;
                Ok(())
            }
            RingWalletSynced::Paused => Err(AnonymousError::SyncIncomplete.into()),
        }
    }

    pub fn unspent(&self) -> impl Iterator<Item = &WalletUtxo> {
        self.spendable.utxos()
    }

    pub fn is_spent(&self, utxo: &WalletUtxo) -> bool {
        !self.unspent().any(|held| held.utxo_hash == utxo.utxo_hash)
    }
}

pub fn fresh_wallet_tags(sender: &ShieldedKeypair) -> Result<TransferTags> {
    Ok(ViewingHistory::new(sender.viewing_pubkey(), 0)
        .select(sender)?
        .tag()
        .clone())
}
