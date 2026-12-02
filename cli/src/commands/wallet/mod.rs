//! A member's viewing history, notes and scan positions between runs, and the scans that read them.
//!
//! Every ring mode keeps one ledger per identity and syncs it by the same tag read.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use anyhow::{ensure, Context as _, Result};
use solana_address::Address;
use spr_client::{BlockingIndexer, BlockingRpc, IndexerRpcConfig};
use spr_keypair::X25519Pubkey;
use spr_transaction::SpendableDecryptionResult;
use zeroize::Zeroizing;
use zolana_ring_client::{
    AnonymousError, AnonymousWallet, AuditError, FinalizedTransactionOrigin, RecoveryStatus,
    RingEventLocation, RingOrigin, RingWalletNotes, RingWalletSources, RingWalletSync,
    RingWalletSynced, TransferTags, ViewingHistory,
};
use zolana_ring_keys::RotatingRingKeys;
use zolana_ring_transaction::RingAssets;
use zolana_secret_file::{
    open_private_lock, read_private, replace, Access, SecretFileError, Visibility,
};

use crate::{Context, Zolana};

/// Under the `keys/` that `new` writes into `.gitignore`.
pub(crate) const ANONYMOUS_RING_DIR: &str = "keys/anonymous-ring";
const MAX_WALLET_STORE_BYTES: u64 = 8 * 1024 * 1024;

/// One wallet's notes, spends and scan progress in one document, shared by every ring it holds notes in.
pub(crate) struct AnonymousWalletStore {
    path: PathBuf,
    viewing_pubkey: X25519Pubkey,
}

#[must_use]
pub(crate) struct StoreLocation<'a> {
    pub dir: &'a Path,
    pub viewing_pubkey: X25519Pubkey,
}

#[must_use]
pub(crate) struct WalletScan<'a> {
    pub keys: &'a RotatingRingKeys,
    pub assets: &'a RingAssets,
}

#[must_use]
struct ScanAt<'a> {
    sync: RingWalletSync<'a, RotatingRingKeys>,
    store: &'a AnonymousWalletStore,
    /// The ring a recovery scan reads the history of.
    watch: Option<Address>,
}

/// Held while a store file changes.
#[must_use]
struct StoreLock {
    _file: fs::File,
}

struct PinnedOrigin<'a, O: ?Sized> {
    origin: &'a O,
    slot: u64,
}

impl StoreLocation<'_> {
    pub(crate) fn open(self) -> AnonymousWalletStore {
        let viewing_pubkey = self.viewing_pubkey;
        AnonymousWalletStore {
            path: self
                .dir
                .join(format!("{}.json", hex::encode(viewing_pubkey.as_bytes()))),
            viewing_pubkey,
        }
    }
}

impl AnonymousWalletStore {
    /// A wallet that never stored one starts at its current key.
    pub(crate) fn load(&self) -> Result<AnonymousWallet> {
        let text = match read_private(&self.path, Access::OwnerOnly, MAX_WALLET_STORE_BYTES) {
            Ok(text) => text,
            Err(SecretFileError::Read { source, .. })
                if source.kind() == io::ErrorKind::NotFound =>
            {
                return Ok(AnonymousWallet::new(ViewingHistory::new(
                    self.viewing_pubkey,
                    unix_now()?,
                )))
            }
            Err(error) => {
                return Err(error).with_context(|| format!("cannot read {}", self.path.display()))
            }
        };
        let wallet = AnonymousWallet::from_json(&text)
            .with_context(|| format!("cannot parse {}", self.path.display()))?;
        ensure!(
            wallet.history().entry(&self.viewing_pubkey).is_some(),
            "{} holds no entry of the wallet's viewing key",
            self.path.display()
        );
        Ok(wallet)
    }

    /// Applies `change` under the store's lock, its one replace stores everything it changed.
    pub(crate) fn update<T>(
        &self,
        change: impl FnOnce(&mut AnonymousWallet) -> Result<T>,
    ) -> Result<T> {
        let lock = self.lock()?;
        let stored = self.load()?;
        let mut wallet = stored.clone();
        let outcome = change(&mut wallet)?;
        if wallet != stored || !self.path.exists() {
            let json = Zeroizing::new(wallet.to_json()?);
            lock.replace(&self.path, json.as_bytes())?;
        }
        Ok(outcome)
    }

    /// The wallet's sender tag for one transfer, the same write moves the stored counter past it.
    pub(crate) fn select(&self, keys: &RotatingRingKeys) -> Result<TransferTags> {
        self.update(|wallet| {
            // A history in recovery takes no counter, refused ahead of the transfer.
            ensure!(
                matches!(wallet.recovery_status(), RecoveryStatus::Complete),
                "the wallet is in a recovery scan, finish it before a send"
            );
            let selected = wallet.history().select(keys)?;
            Ok(wallet.commit_tag(selected)?)
        })
    }

    fn lock(&self) -> Result<StoreLock> {
        let path = self.path.with_extension("lock");
        let lock =
            open_private_lock(&path).with_context(|| format!("cannot open {}", path.display()))?;
        lock.lock()
            .with_context(|| format!("cannot lock {}", path.display()))?;
        Ok(StoreLock { _file: lock })
    }
}

impl WalletScan<'_> {
    pub(crate) fn fetch(self, ctx: &Context) -> Result<SpendableDecryptionResult> {
        Ok(self.fetch_utxos(ctx)?.spendable)
    }

    pub(crate) fn fetch_utxos(self, ctx: &Context) -> Result<RingWalletNotes> {
        self.scan(ctx, None)
    }

    /// Decrypts every body of the ring history under each held key.
    pub(crate) fn recover_utxos(self, ctx: &Context) -> Result<RingWalletNotes> {
        self.scan(ctx, Some(ctx.ring.program_id()))
    }

    fn scan(self, ctx: &Context, watch: Option<Address>) -> Result<RingWalletNotes> {
        let store = ctx.anonymous_wallet_store(self.keys.identity_viewing_pubkey());
        let rpc = ctx.rpc();
        let chain_assets = || crate::assets::ring_assets(rpc);
        let sync = RingWalletSync::new(self.keys, self.assets).with_chain_assets(&chain_assets);
        ScanAt {
            sync: match watch {
                Some(_) => sync.with_recovery_scan(),
                None => sync,
            },
            store: &store,
            watch,
        }
        .fetch(
            &ctx.zolana,
            &zolana_ring_client::FinalizedRpcOrigin::from_blocking(ctx.zolana.as_async().rpc()),
        )
    }
}

impl ScanAt<'_> {
    /// Each sync resumes from the stored positions, one replace stores what the reads covered.
    fn fetch<R: BlockingRpc, I: BlockingIndexer>(
        self,
        zolana: &Zolana<R, I>,
        origin: &impl FinalizedTransactionOrigin,
    ) -> Result<RingWalletNotes> {
        // One finalized slot read pins both the finality bound and the indexer floor.
        let finalized = zolana.block_on(async { anyhow::Ok(origin.finalized_slot().await?) })?;
        let pinned = PinnedOrigin {
            origin,
            slot: finalized,
        };
        let sources = RingWalletSources {
            indexer: zolana.as_async().indexer(),
            origin: &pinned,
        };
        let scanned = self
            .sync
            .with_indexer_config(IndexerRpcConfig::at_slot(finalized))
            .scan(sources, zolana.runtime())?;
        let synced = self.store.update(|wallet| {
            if let Some(ring) = self.watch {
                let watched = wallet.history().clone().with_ring(ring, None);
                wallet.update_history(wallet.history().advance_to(watched))?;
            }
            zolana.block_on(async { Ok(scanned.sync(wallet).await?) })
        })?;
        match synced {
            RingWalletSynced::Notes(utxos) => Ok(utxos),
            RingWalletSynced::Paused => Err(AnonymousError::SyncIncomplete.into()),
        }
    }
}

impl<O: FinalizedTransactionOrigin + ?Sized> FinalizedTransactionOrigin for PinnedOrigin<'_, O> {
    async fn finalized_slot(&self) -> Result<u64, AuditError> {
        Ok(self.slot)
    }

    async fn finalized_event(&self, location: RingEventLocation) -> Result<RingOrigin, AuditError> {
        self.origin.finalized_event(location).await
    }
}

impl StoreLock {
    /// Owner-only, a crash leaves the previous contents whole.
    fn replace(&self, path: &Path, contents: impl AsRef<[u8]>) -> Result<()> {
        replace(path, contents.as_ref(), Visibility::Secret)
            .with_context(|| format!("cannot write {}", path.display()))
    }
}

impl Context {
    pub(crate) fn anonymous_wallet_store(
        &self,
        viewing_pubkey: X25519Pubkey,
    ) -> AnonymousWalletStore {
        StoreLocation {
            dir: &self.path(Path::new(ANONYMOUS_RING_DIR)),
            viewing_pubkey,
        }
        .open()
    }
}

pub(crate) fn unix_now() -> Result<i64> {
    Ok(i64::try_from(zolana_ring_client::rpc::unix_now()?)?)
}

#[cfg(test)]
pub(crate) mod fixtures {
    use solana_address::Address;
    use spr_keypair::SigningKey;

    use spr_keypair::ShieldedKeypair;

    use super::*;

    pub(crate) const RING: Address = Address::new_from_array([4; 32]);

    pub(crate) fn keypair(seed: u8) -> ShieldedKeypair {
        ShieldedKeypair::from_keypair(SigningKey::from_ed25519_bytes(&[seed; 32])).unwrap()
    }

    /// A keypair with a store no other test shares.
    pub(crate) struct Member {
        pub(crate) keys: ShieldedKeypair,
        pub(crate) store: AnonymousWalletStore,
        dir: PathBuf,
    }

    impl Member {
        pub(crate) fn new(seed: u8, test: &str) -> Self {
            let keys = keypair(seed);
            let dir =
                std::env::temp_dir().join(format!("ring-wallet-{test}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let store = StoreLocation {
                dir: &dir,
                viewing_pubkey: keys.viewing_pubkey(),
            }
            .open();
            Self { keys, store, dir }
        }

        pub(crate) fn state_file(&self) -> PathBuf {
            self.store.path.clone()
        }
    }

    impl Drop for Member {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use spr_keypair::viewing_key::ViewTag;
    use zolana_ring_client::AnonymousError;

    use super::{
        fixtures::{keypair, Member},
        *,
    };

    #[test]
    fn a_new_store_starts_a_history_at_the_wallets_viewing_key() {
        let member = Member::new(1, "fresh");
        let fresh = member.store.load().unwrap();
        let history = fresh.history();
        assert_eq!(history.entries().len(), 1);
        assert_eq!(
            history.current().viewing_pubkey(),
            member.keys.viewing_pubkey()
        );
        assert_eq!(history.current().tx_count(), 0);
        assert!(!member.state_file().exists(), "a load writes nothing");
    }

    #[test]
    fn a_foreign_or_malformed_store_is_refused() {
        let member = Member::new(1, "foreign");
        let path = member.state_file();
        let other = ViewingHistory::new(keypair(2).viewing_pubkey(), 1);
        replace(
            &path,
            AnonymousWallet::new(other).to_json().unwrap().as_bytes(),
            Visibility::Secret,
        )
        .unwrap();
        assert!(member.store.load().is_err(), "another viewing key");
        replace(&path, br#"{"ring":"x"}"#, Visibility::Secret).unwrap();
        let refused = member.store.load().unwrap_err();
        assert!(matches!(
            refused.downcast_ref::<AnonymousError>(),
            Some(AnonymousError::WalletDocument(_))
        ));
    }

    #[test]
    fn concurrent_selections_take_distinct_sender_indices() {
        let member = Member::new(1, "select");
        let (store, member_keys) = (&member.store, &member.keys);
        let selected: BTreeSet<ViewTag> = std::thread::scope(|scope| {
            let sends: Vec<_> = (0..16)
                .map(|_| {
                    scope.spawn(move || {
                        let keys = RotatingRingKeys::new(member_keys).unwrap();
                        store.select(&keys).unwrap().sender()
                    })
                })
                .collect();
            sends.into_iter().map(|send| send.join().unwrap()).collect()
        });
        assert_eq!(selected.len(), 16);
        let stored = store.load().unwrap();
        assert_eq!(stored.history().current().tx_count(), 16);
    }

    #[test]
    fn concurrent_updates_keep_every_counter_step() {
        let member = Member::new(1, "concurrent");
        let (store, keys) = (&member.store, &member.keys);
        std::thread::scope(|scope| {
            for _ in 0..16 {
                scope.spawn(move || {
                    store
                        .update(|wallet| {
                            let request = wallet.history().request_tag(keys)?;
                            Ok(wallet.commit_tag(request)?)
                        })
                        .unwrap()
                });
            }
        });
        let stored = store.load().unwrap();
        assert_eq!(stored.history().current().request_count(), 16);
    }

    #[test]
    fn a_part_left_by_a_crashed_run_does_not_block_the_next_write() {
        let member = Member::new(1, "crashed-part");
        let path = member.state_file();
        let part = path.with_added_extension("part");
        let lock = member.store.lock().unwrap();
        fs::write(&part, b"torn").unwrap();
        lock.replace(&path, b"whole").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"whole");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(file_mode & 0o777, 0o600);
            let dir_mode = fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(dir_mode & 0o777, 0o700);
            let lock_mode = fs::metadata(path.with_extension("lock"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(lock_mode & 0o777, 0o600);
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlink_and_shared_mode_wallet_stores_are_refused() {
        use std::os::unix::fs::PermissionsExt;

        let member = Member::new(1, "hostile-store");
        let path = member.state_file();
        let wallet = AnonymousWallet::new(ViewingHistory::new(member.keys.viewing_pubkey(), 1));
        let json = wallet.to_json().unwrap();
        replace(&path, json.as_bytes(), Visibility::Secret).unwrap();
        assert!(member.store.load().is_ok());

        for bad_mode in [0o644, 0o640, 0o604] {
            fs::set_permissions(&path, fs::Permissions::from_mode(bad_mode)).unwrap();
            let refused = member.store.load().unwrap_err();
            assert!(
                matches!(
                    refused.downcast_ref::<SecretFileError>(),
                    Some(SecretFileError::Shared { .. })
                ),
                "mode {bad_mode:o}: {refused:#}"
            );
        }

        let target = path.parent().unwrap().join("real-wallet.json");
        replace(&target, json.as_bytes(), Visibility::Secret).unwrap();
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let symlink_err = member.store.load().unwrap_err();
        assert!(
            matches!(
                symlink_err.downcast_ref::<SecretFileError>(),
                Some(SecretFileError::Read { .. })
            ),
            "symlink: {symlink_err:#}"
        );

        fs::remove_file(&target).unwrap();
        assert!(member.store.load().is_err(), "dangling symlink");

        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        let dir_err = member.store.load().unwrap_err();
        assert!(matches!(
            dir_err.downcast_ref::<SecretFileError>(),
            Some(SecretFileError::NotRegular { .. })
        ));

        let lock_path = path.with_extension("lock");
        std::os::unix::fs::symlink(&path, &lock_path).unwrap();
        assert!(member.store.lock().is_err(), "symlink lock");
    }
}

#[cfg(test)]
mod scan_tests;
