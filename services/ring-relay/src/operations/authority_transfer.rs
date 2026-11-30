use std::{collections::HashSet, future::Future, sync::Arc};

use async_trait::async_trait;
use custom_ring_interface::{InstructionTag, RingRail, RingTransactData};
use jsonrpsee::types::ErrorObjectOwned;
use solana_address::Address;
use solana_message::VersionedMessage;
use spr_indexer_api::{Base64String, Hash, SerializableSignature};
use spr_keypair::{NullifierKey, PublicKey, ShieldedAddress};
use spr_transaction::{Mint, WalletUtxo};
use thiserror::Error;
use zolana_ring_client::{
    rpc::{
        Attestation, AuthorityTransferAttestation, DelegateNotesAttestation,
        DelegateSnapshotReleaseAttestation, GetDelegateNotesRequest, GetDelegateNotesResponse,
        GetListSaltRequest, GetListSaltResponse, ListSaltAttestation, MintInputOpening,
        PrepareAuthorityTransferRequest, RelayStep,
    },
    sole_mint, AllowedNullifiers, DelegateFunding, DelegatePayment, DelegateSourceError,
    DelegateWithdrawal, ResolvedSource, SourceEnrollment,
};

use ring_service_core::{
    authorize::{PendingNonce, WalletCheck},
    upstream::{RingConfiguration, TransactionSource},
};
use zolana_ring_indexer::redact::redacted;

use ring_writer::record_update::RecordUpdateRefusal;

use crate::{
    error::{RingAuditError, RingRelayError, ServiceError},
    relay::Relay,
    relay_prover::{EncryptedDelegate, EncryptedSource},
};
use ring_audit::shared::Shared;
pub use ring_audit::{
    audit::{AuditService, WALLET_UTXO_PAGE_LIMIT},
    tracking::TrackingRefusal,
    utxos::{SpendableUtxos, WalletCursor, WalletStatusQuery},
    wallet_snapshots::WalletSnapshotRelease,
};

ring_service_core::listed_refusals! {
    #[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
    #[repr(i32)]
    pub enum AuthorityTransferError {
        #[error("the signer is not the ring delegate")]
        NotDelegate = -32220,
        #[error("the ring seals its keys to another auditor")]
        ForeignAuditor = -32221,
        #[error("the source wallet has no enrolled nullifier key")]
        SourceUnescrowed = -32222,
        #[error("the source address names another nullifier key")]
        SourceKey = -32223,
        #[error("the service runs no relay")]
        RelayUnavailable = -32224,
        #[error("the transaction key is not a clamped X25519 secret")]
        TxViewingKey = -32225,
        #[error("the signer writes no salted list of the ring")]
        NotListWriter = -32226,
        #[error("a stored note of the source belongs to another owner or key")]
        SourceNote = -32227,
        #[error("the sealed move spends a note no requested source holds")]
        UnrequestedInput = -32228,
        #[error("the withdrawal mint uses another token program")]
        WithdrawalMint = -32229,
    }
}

impl AuthorityTransferError {
    pub(crate) const fn code(self) -> i32 {
        self as i32
    }
}

impl From<AuthorityTransferError> for ErrorObjectOwned {
    fn from(error: AuthorityTransferError) -> Self {
        Self::owned(error.code(), error.to_string(), None::<()>)
    }
}

impl From<DelegateSourceError> for RingRelayError {
    fn from(error: DelegateSourceError) -> Self {
        match error {
            DelegateSourceError::Unenrolled => AuthorityTransferError::SourceUnescrowed.into(),
            DelegateSourceError::KeyMismatch => AuthorityTransferError::SourceKey.into(),
            DelegateSourceError::ForeignNote { .. }
            | DelegateSourceError::UnboundOpening { .. } => {
                AuthorityTransferError::SourceNote.into()
            }
            DelegateSourceError::SourcesMismatch | DelegateSourceError::UnrequestedInput { .. } => {
                AuthorityTransferError::UnrequestedInput.into()
            }
            DelegateSourceError::SealMismatch => TrackingRefusal::Sealed.into(),
            DelegateSourceError::Seal(error) => error.into(),
            DelegateSourceError::Tracking(error) => {
                zolana_ring_client::AuditError::from(error).into()
            }
            DelegateSourceError::Keypair(error) => error.into(),
            DelegateSourceError::Transaction(error) => error.into(),
            DelegateSourceError::Client(error) => error.into(),
        }
    }
}

struct DelegateSourceScan {
    address: ShieldedAddress,
    owner_key: [u8; 32],
    resolved: ResolvedSource,
}

struct ScannedEnrollment<'a, S> {
    service: &'a AuditService<S>,
}

#[async_trait]
impl<S: TransactionSource> SourceEnrollment for ScannedEnrollment<'_, S> {
    type Error = RingRelayError;

    async fn escrowed_key(
        &self,
        source: &ShieldedAddress,
    ) -> Result<Option<NullifierKey>, RingRelayError> {
        let owner_key = source
            .solana_address()
            .map_err(|_| AuthorityTransferError::SourceUnescrowed)?
            .to_bytes();
        Ok(self.service.escrowed_key(&owner_key).await?)
    }
}

/// The chain names the delegate, only its signature reads a victim's secret and openings.
pub async fn delegate_notes<S: TransactionSource>(
    shared: &Arc<Shared<S>>,
    request: &GetDelegateNotesRequest,
) -> Result<GetDelegateNotesResponse, RingRelayError> {
    let (ring, delegate, owner) = (request.ring.0, request.delegate.0, request.owner.0);
    let cursor = request
        .cursor
        .as_ref()
        .map(|cursor| WalletCursor::decode(&cursor.0))
        .transpose()?;
    let service = shared.service(Some(ring))?;
    authorize_delegate_read(
        shared,
        request,
        &DelegateNotesAttestation {
            target: service.read_target(),
            delegate,
            owner,
            cursor: request.cursor.clone(),
        },
    )
    .await?;
    // One scan answers the secret, it opens to the key the owner's tracking row binds and
    // stays out of the store.
    let enrolled = service.scanned_enrollment(&owner.to_bytes()).await?;
    let nullifier_secret = enrolled
        .held()
        .map(|held| held.secrets(service.auditor_keypair()))
        .transpose()?
        .map(|secrets| spr_hasher::primitives::right_align(&secrets.nullifier_key.secret()).into());
    Ok(GetDelegateNotesResponse {
        nullifier_secret,
        status: shared
            .store(ring)
            .wallet_status(WalletStatusQuery {
                principal: *PublicKey::from_ed25519(delegate.as_array()).as_bytes(),
                now: shared.clock.now()?,
                enrollment: shared.source.tracking_enrollment(ring, owner).await?,
                wallet: owner,
                ring,
                after: cursor,
                limit: WALLET_UTXO_PAGE_LIMIT,
            })
            .await?,
    })
}

pub async fn release_delegate_snapshot<S: TransactionSource>(
    shared: &Arc<Shared<S>>,
    request: &GetDelegateNotesRequest,
) -> Result<bool, RingRelayError> {
    let encoded = request
        .cursor
        .as_ref()
        .ok_or(RingAuditError::InvalidCursor)?;
    let cursor = WalletCursor::decode(&encoded.0)?;
    let service = shared.service(Some(request.ring.0))?;
    authorize_delegate_read(
        shared,
        request,
        &DelegateSnapshotReleaseAttestation {
            target: service.read_target(),
            delegate: request.delegate.0,
            owner: request.owner.0,
            cursor: encoded.clone(),
        },
    )
    .await?;
    shared
        .store(request.ring.0)
        .release_wallet_snapshot(WalletSnapshotRelease {
            ring: request.ring.0,
            wallet: request.owner.0,
            principal: *PublicKey::from_ed25519(request.delegate.0.as_array()).as_bytes(),
            cursor,
            now: shared.clock.now()?,
        })
        .await?;
    Ok(true)
}

#[must_use]
pub(crate) struct WalletAuthorization<'a, A> {
    pub ring: Address,
    pub wallet: Address,
    pub signature: &'a SerializableSignature,
    pub timestamp: u64,
    pub nonce: &'a Base64String,
    pub attestation: &'a A,
}

impl<A: Attestation> WalletAuthorization<'_, A> {
    pub(crate) fn verify_nonce<S: TransactionSource>(
        self,
        shared: &Shared<S>,
    ) -> Result<PendingNonce, RingRelayError> {
        let now = shared.clock.now()?;
        let nonce = WalletCheck {
            wallet: self.wallet,
            signature: self.signature,
            timestamp: self.timestamp,
            nonce: self.nonce,
            attestation: self.attestation,
            now,
        }
        .decide()?;
        Ok(PendingNonce {
            ring: self.ring,
            nonce,
            timestamp: self.timestamp,
        })
    }

    pub(crate) async fn authorize_once<S: TransactionSource, T>(
        self,
        shared: &Shared<S>,
        check: impl Future<Output = Result<T, RingRelayError>>,
    ) -> Result<T, RingRelayError> {
        let pending = self.verify_nonce(shared)?;
        shared.replay.authorize_once(pending, check).await
    }
}

fn require_served_auditor<S: TransactionSource>(
    config: &RingConfiguration,
    service: &AuditService<S>,
) -> Result<(), RingRelayError> {
    if config.auditor_pubkey != service.auditor_pubkey() {
        return Err(AuthorityTransferError::ForeignAuditor.into());
    }
    Ok(())
}

async fn authorize_delegate_read<S: TransactionSource>(
    shared: &Arc<Shared<S>>,
    request: &GetDelegateNotesRequest,
    attestation: &impl Attestation,
) -> Result<(), RingRelayError> {
    let (ring, delegate) = (request.ring.0, request.delegate.0);
    WalletAuthorization {
        ring,
        wallet: delegate,
        signature: &request.signature,
        timestamp: request.timestamp,
        nonce: &request.nonce,
        attestation,
    }
    .authorize_once(shared, async {
        let config = shared
            .source
            .ring_config(ring)
            .await?
            .filter(|config| config.delegate() == Some(delegate))
            .ok_or(AuthorityTransferError::NotDelegate)?;
        require_served_auditor(&config, &shared.service(Some(ring))?)
    })
    .await
}

/// An owner dodging a block need not hand over an address.
pub async fn list_salt<S: TransactionSource>(
    shared: &Arc<Shared<S>>,
    request: &GetListSaltRequest,
) -> Result<GetListSaltResponse, RingRelayError> {
    let (ring, writer, owner) = (request.ring.0, request.writer.0, request.owner.0);
    let service = shared.service(Some(ring))?;
    // 1. Named key signed the read and holds a writer role under the served auditor key.
    let config = WalletAuthorization {
        ring,
        wallet: writer,
        signature: &request.signature,
        timestamp: request.timestamp,
        nonce: &request.nonce,
        attestation: &ListSaltAttestation {
            target: service.read_target(),
            writer,
            owner,
        },
    }
    .authorize_once(shared, async {
        let config = shared
            .source
            .ring_config(ring)
            .await?
            .ok_or(AuthorityTransferError::NotListWriter)?;
        let writes = config.roles().policy == writer
            || shared
                .source
                .salted_list_writers(ring)
                .await?
                .contains(&writer);
        if !writes {
            return Err(AuthorityTransferError::NotListWriter.into());
        }
        require_served_auditor(&config, &service)?;
        Ok(config)
    })
    .await?;
    let list_salt = service.enrolled_list_salt(&owner.to_bytes()).await?;
    let ring_salt = match (list_salt.is_some(), *config.ring_list_tag() == [0; 32]) {
        (true, true) => None,
        _ => {
            let salt = service.ring_salt()?;
            RecordUpdateRefusal::unless_committed(&salt, config.ring_list_tag())?;
            Some(Hash(*salt))
        }
    };
    Ok(GetListSaltResponse {
        list_salt: list_salt.map(Hash),
        ring_salt,
    })
}

/// A repeated request returns the stored relay step.
pub async fn prepare_authority_transfer<S: TransactionSource>(
    shared: &Arc<Shared<S>>,
    relay: Option<&Arc<Relay>>,
    request: &PrepareAuthorityTransferRequest,
) -> Result<RelayStep, RingRelayError> {
    let relay = relay.ok_or(AuthorityTransferError::RelayUnavailable)?;
    let (ring, delegate) = (request.ring.0, request.delegate.0);
    let transfer = &request.transfer;
    let service = shared.service(Some(ring))?;
    // 1. The named key signed the transfer for the service and ring.
    let pending = WalletAuthorization {
        ring,
        wallet: delegate,
        signature: &request.signature,
        timestamp: request.timestamp,
        nonce: &request.nonce,
        attestation: &AuthorityTransferAttestation {
            target: service.read_target(),
            delegate,
            transfer: transfer.clone(),
        },
    }
    .verify_nonce(shared)?;
    let tx_viewing_key = request
        .tx_viewing_key
        .key()
        .map_err(|_| AuthorityTransferError::TxViewingKey)?;
    let relay_id = request
        .relay_id()
        .map_err(|_| RingRelayError::Service(ServiceError::StateUnavailable))?;
    let stored = relay.stored(&relay_id).await?;
    // 2. The config names the key its delegate and the auditor key held here, any other key is
    //    the live permanent delegate of the one mint every leg names.
    let authorize = async {
        let config = shared
            .source
            .ring_config(ring)
            .await?
            .ok_or(AuthorityTransferError::NotDelegate)?;
        let mint = if config.delegate() == Some(delegate) {
            None
        } else {
            let mint = sole_mint(transfer.mints()).ok_or(AuthorityTransferError::NotDelegate)?;
            if !shared.source.is_mint_delegate(mint, delegate).await? {
                return Err(AuthorityTransferError::NotDelegate.into());
            }
            Some(mint)
        };
        require_served_auditor(&config, &service)?;
        transfer
            .check_ring_outputs()
            .map_err(crate::relay::RelayError::proof)?;
        Ok::<_, RingRelayError>(mint.map(|mint| MintSourceRecords {
            request,
            mint,
            mode: config.mode,
        }))
    };
    // A held relay retries under the nonce its first request spent.
    let mint_records = if stored.is_some() || relay.holds(&relay_id).await? {
        authorize.await?
    } else {
        shared.replay.authorize_once(pending, authorize).await?
    };
    let disclose = async |step| match &mint_records {
        Some(records) => records.for_step(step, shared.store(ring).as_ref()).await,
        None => Ok(step),
    };
    if let Some(step) = stored {
        return disclose(step).await;
    }
    // 3. The backfill reads only rings a read opened, so a first request projects the history
    //    its notes come from.
    if let Err(error) = service.backfill_utxos().await {
        log::warn!(
            "UTXO backfill of ring {ring} failed because {}",
            redacted(&error)
        );
    }
    // 4. Each source key is the public zero key or its escrowed key, its own notes alone fill
    //    the allowed set the sealed inputs answer to.
    let assets = shared.due_assets().await;
    let mut mints: Vec<Mint> = Vec::new();
    for address in transfer.mints() {
        let mint = assets.registry().mint(&address)?;
        if !mints.contains(&mint) {
            mints.push(mint);
        }
    }
    let payments: Vec<DelegatePayment> =
        transfer.payments.iter().cloned().map(Into::into).collect();
    let exits: Vec<DelegatePayment> = transfer.exits.iter().cloned().map(Into::into).collect();
    let withdrawals: Vec<DelegateWithdrawal> = transfer
        .withdrawals
        .iter()
        .copied()
        .map(Into::into)
        .collect();
    let mut candidates = DelegateFunding {
        payments: &payments,
        exits: &exits,
        withdrawals: &withdrawals,
    }
    .candidates()
    .map_err(crate::relay::RelayError::proof)?;
    let unheld = HashSet::new();
    let enrollment = ScannedEnrollment { service: &service };
    let mut resolved_sources = Vec::with_capacity(transfer.sources.len());
    for source in &transfer.sources {
        let address = source.0;
        let owner_key = address
            .solana_address()
            .map_err(|_| AuthorityTransferError::SourceUnescrowed)?
            .to_bytes();
        // A repeated source scans once, a note observed twice would fund the move twice.
        if resolved_sources.iter().any(|held: &DelegateSourceScan| {
            held.owner_key == owner_key && held.address.nullifier_pubkey == address.nullifier_pubkey
        }) {
            continue;
        }
        let resolved = ResolvedSource::resolve(address, &enrollment).await?;
        shared
            .store(ring)
            .visit_spendable_utxos(
                SpendableUtxos {
                    ring,
                    owner_key,
                    nullifier_key: resolved.nullifier_key(),
                    mints: &mints,
                    held: &unheld,
                },
                |utxo| candidates.observe(&utxo),
            )
            .await?;
        resolved_sources.push(DelegateSourceScan {
            address,
            owner_key,
            resolved,
        });
    }
    let mut selected = candidates
        .select()
        .map_err(crate::relay::RelayError::proof)?;
    let mut allowed = AllowedNullifiers::default();
    let mut sources = Vec::with_capacity(resolved_sources.len());
    for source in resolved_sources {
        let owner = PublicKey::from_ed25519(&source.owner_key);
        let utxos: Vec<WalletUtxo> = selected
            .extract_if(.., |utxo| {
                utxo.utxo.owner == owner && utxo.nullifier_pubkey == source.address.nullifier_pubkey
            })
            .collect();
        allowed.admit(&source.resolved, &utxos)?;
        sources.push(EncryptedSource {
            address: source.address,
            nullifier_key: source.resolved.into_nullifier_key(),
            utxos,
        });
    }
    if !selected.is_empty() {
        return Err(AuthorityTransferError::SourceNote.into());
    }
    let step = relay
        .prepare_delegated(
            relay_id,
            EncryptedDelegate {
                ring,
                delegate,
                sources: &sources,
                allowed: &allowed,
                tx_viewing_key,
                payments,
                exits,
                withdrawals,
                assets: assets.registry(),
            },
        )
        .await?;
    disclose(step).await
}

#[must_use]
struct MintSourceRecords<'a> {
    request: &'a PrepareAuthorityTransferRequest,
    mint: Address,
    mode: custom_ring_interface::RingMode,
}

impl MintSourceRecords<'_> {
    async fn for_step(
        &self,
        step: RelayStep,
        store: &ring_audit::utxos::AuditStore,
    ) -> Result<RelayStep, RingRelayError> {
        let RelayStep::SignMessage { relay_id, message } = step else {
            return Ok(step);
        };
        let refused = AuthorityTransferError::UnrequestedInput;
        let decoded: VersionedMessage =
            wincode::deserialize_exact(&message.0).map_err(|_| refused)?;
        let instruction = decoded
            .instructions()
            .iter()
            .find(|instruction| {
                decoded
                    .static_account_keys()
                    .get(usize::from(instruction.program_id_index))
                    == Some(&self.request.ring.0)
            })
            .ok_or(refused)?;
        let (tag, bytes) = instruction.data.split_first().ok_or(refused)?;
        if *tag != InstructionTag::AuthorityTransfer as u8 {
            return Err(refused.into());
        }
        let rail =
            RingRail::of(InstructionTag::AuthorityTransfer, self.mode).map_err(|_| refused)?;
        let parsed = RingTransactData::parse(bytes, rail).map_err(|_| refused)?;
        let nullifiers = parsed.data().nullifiers;
        let utxos = store.utxos_by_nullifiers(nullifiers).await?;
        let input_openings = nullifiers
            .iter()
            .filter_map(|nullifier| utxos.get(nullifier))
            .map(|(_, stored)| self.opening(&stored.utxo))
            .collect::<Result<Vec<_>, _>>()?;
        if input_openings.is_empty() {
            return Err(refused.into());
        }
        Ok(RelayStep::SignMintTransfer {
            relay_id,
            message,
            input_openings,
        })
    }

    fn opening(
        &self,
        utxo: &zolana_ring_client::KnownUtxo,
    ) -> Result<MintInputOpening, AuthorityTransferError> {
        let refused = AuthorityTransferError::SourceNote;
        let zolana_ring_client::UtxoOwner::Keyed { nullifier_pk } = utxo.owner else {
            return Err(refused);
        };
        let source_index = self
            .request
            .transfer
            .sources
            .iter()
            .position(|source| {
                source.0.nullifier_pubkey == nullifier_pk
                    && source
                        .0
                        .solana_address()
                        .is_ok_and(|owner| owner.to_bytes() == utxo.owner_key)
            })
            .ok_or(refused)?;
        if utxo.mint != Some(self.mint) || utxo.data_hash != Some([0; 32]) {
            return Err(refused);
        }
        let ring_data_hash = utxo.ring_data_hash.ok_or(refused)?;
        Ok(MintInputOpening {
            source_index: u16::try_from(source_index).map_err(|_| refused)?,
            tree_id: utxo.tree_id,
            amount: utxo.amount,
            blinding: Hash(utxo.blinding),
            ring_data_hash: (ring_data_hash != [0; 32]).then_some(Hash(ring_data_hash)),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use solana_address::Address;
    use solana_instruction::{AccountMeta, Instruction};
    use solana_keypair::Keypair;
    use solana_message::VersionedMessage;
    use solana_signer::Signer;
    use spr_client::ComputeBudgetConfig;
    use spr_keypair::{NullifierKey, PublicKey, ShieldedAddress, ViewingKey, X25519Keypair};
    use spr_transaction::{instructions::transact::ExternalData, utxo::SppProofInputUtxo};
    use zolana_ring_client::rpc::{
        unix_now, AuthorityPayment, AuthorityTransfer, AuthorityTransferAttestation,
        AuthorityTransferRequest, ReadTarget, RelayProofInputs, RelayRail, SignedRequest,
    };
    use zolana_ring_client::{DelegatePayment, DelegateWithdrawal};

    use super::*;
    use ring_service_core::database::Store;

    use crate::{
        managed_merge::tests::{
            fee_payer, list_writer, mint_delegate, Fixture, ScriptedChain, GENESIS, LIST_SALT,
            MINT, RING,
        },
        relay::{RelayParts, RelayPayload},
        relay_prover::{
            EncryptedDelegate, ProvenRelay, RelayParties, RelayProofRequest, RelayProver,
        },
        relay_reservations::RelayReservations,
    };

    #[derive(Default)]
    struct EncryptingProver {
        encrypted: Mutex<Vec<EncryptedTransfer>>,
        proven: Mutex<Vec<(Address, [u8; 31])>>,
        frame: Mutex<Option<Vec<u8>>>,
        /// An input the encryptor adds at a position among the sources' UTXOs.
        inserted: Mutex<Option<(usize, SppProofInputUtxo)>>,
    }

    struct EncryptedTransfer {
        delegate: Address,
        /// One per source, in the request's order.
        secrets: Vec<[u8; 31]>,
        nullifiers: Vec<[u8; 32]>,
        payments: Vec<DelegatePayment>,
        exits: Vec<DelegatePayment>,
        withdrawals: Vec<DelegateWithdrawal>,
    }

    fn mint_frame(inputs: &RelayProofInputs) -> Vec<u8> {
        use zolana_ring_client::FrameEncode;
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../test-vectors/proof/ring-transact-expansion.json"
        ))
        .unwrap();
        let encoded = vectors["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == "delegate_move")
            .unwrap()["compact"]
            .as_str()
            .unwrap();
        let bytes: Vec<_> = (0..encoded.len())
            .step_by(2)
            .map(|start| u8::from_str_radix(&encoded[start..start + 2], 16).unwrap())
            .collect();
        let mut frame = RingTransactData::parse(&bytes, RingRail::Delegate)
            .unwrap()
            .into_data();
        let mut nullifiers = frame.nullifiers.to_vec();
        for (slot, input) in nullifiers.iter_mut().zip(&inputs.inputs) {
            *slot = input.nullifier();
        }
        frame.nullifiers = &nullifiers;
        let mut tagged = vec![InstructionTag::AuthorityTransfer as u8];
        tagged.extend(frame.encode().unwrap());
        tagged
    }

    #[async_trait]
    impl RelayProver for EncryptingProver {
        async fn prove(
            &self,
            request: RelayProofRequest<'_>,
        ) -> Result<ProvenRelay, RingRelayError> {
            let RelayPayload::Transfer(proof_inputs) = request.payload else {
                panic!("an authority transfer proves a transfer");
            };
            let RelayRail::Delegate { delegate, .. } = proof_inputs.rail else {
                panic!("an authority transfer proves on the delegate rail");
            };
            self.proven
                .lock()
                .expect("proven")
                .push((delegate, *proof_inputs.nullifier_key.secret()));
            Ok(ProvenRelay {
                instruction: Instruction {
                    program_id: request.ring,
                    accounts: vec![
                        AccountMeta::new(request.parties.fee_payer, true),
                        AccountMeta::new_readonly(delegate, true),
                    ],
                    data: self
                        .frame
                        .lock()
                        .expect("frame")
                        .clone()
                        .unwrap_or_else(|| {
                            if delegate == mint_delegate().pubkey() {
                                mint_frame(proof_inputs)
                            } else {
                                vec![21]
                            }
                        }),
                },
                budget: ComputeBudgetConfig::new(400_000),
                co_signers: Vec::new(),
                signers: vec![delegate],
                tree_fees: 0,
            })
        }

        async fn encrypt_delegate(
            &self,
            delegate: EncryptedDelegate<'_>,
            _parties: RelayParties,
        ) -> Result<RelayProofInputs, RingRelayError> {
            self.encrypted
                .lock()
                .expect("encrypted")
                .push(EncryptedTransfer {
                    delegate: delegate.delegate,
                    payments: delegate.payments.clone(),
                    exits: delegate.exits.clone(),
                    withdrawals: delegate.withdrawals.clone(),
                    secrets: delegate
                        .sources
                        .iter()
                        .map(|source| *source.nullifier_key.secret())
                        .collect(),
                    nullifiers: delegate
                        .sources
                        .iter()
                        .flat_map(|source| source.utxos.iter().map(|utxo| utxo.nullifier))
                        .collect(),
                });
            let mut inputs: Vec<SppProofInputUtxo> = delegate
                .sources
                .iter()
                .flat_map(|source| source.utxos.iter().map(SppProofInputUtxo::from))
                .collect();
            if let Some((position, input)) = self.inserted.lock().expect("inserted").take() {
                inputs.insert(position, input);
            }
            let tx_viewing_key = delegate.tx_viewing_key;
            Ok(RelayProofInputs {
                rail: RelayRail::Delegate {
                    delegate: delegate.delegate,
                    plan: None,
                },
                ring_program_id: delegate.ring,
                sender: delegate.sources[0].address,
                nullifier_key: delegate.sources[0].nullifier_key.clone(),
                co_owners: Vec::new(),
                approval_blinder: None,
                external_data: ExternalData::new(
                    *tx_viewing_key.pubkey().as_bytes(),
                    [0; 16],
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                ),
                tx_viewing_key,
                inputs,
                outputs: Vec::new(),
                interface_transfer_accounts: Vec::new(),
                blinding_seed: [0; 32],
                output_tree_id: 1,
                list_salts: Vec::new(),
                wide_owners: false,
            })
        }
    }

    async fn served(delegate: Address) -> (Fixture, Arc<EncryptingProver>) {
        let prover = Arc::new(EncryptingProver::default());
        let relay = RelayParts {
            store: Store::in_memory().await.expect("store"),
            prover: prover.clone(),
            fee_payer: Arc::new(fee_payer()),
            chain: Arc::new(ScriptedChain::default()),
        };
        (Fixture::serving(Some(delegate), Some(relay)).await, prover)
    }

    fn address(signing: &Keypair, nullifier_key: &NullifierKey) -> ShieldedAddress {
        ShieldedAddress {
            signing_pubkey: PublicKey::from_ed25519(signing.pubkey().as_array()),
            nullifier_pubkey: nullifier_key.pubkey().expect("nullifier pk"),
            viewing_pubkey: X25519Keypair::new().pubkey(),
        }
    }

    fn request(
        fixture: &Fixture,
        signer: &Keypair,
        source: ShieldedAddress,
    ) -> PrepareAuthorityTransferRequest {
        request_from(fixture, signer, &[source])
    }

    fn request_from(
        fixture: &Fixture,
        signer: &Keypair,
        sources: &[ShieldedAddress],
    ) -> PrepareAuthorityTransferRequest {
        let recipient = address(
            &Keypair::new_from_array([13; 32]),
            &NullifierKey::from_secret([13; 31]),
        );
        let request: AuthorityTransferRequest = SignedRequest::new(AuthorityTransferAttestation {
            target: ReadTarget {
                cluster: GENESIS,
                service: fixture.shared.service,
                ring: RING,
            },
            delegate: signer.pubkey(),
            transfer: AuthorityTransfer {
                exits: Vec::new(),
                withdrawals: Vec::new(),
                sources: sources.iter().map(|source| (*source).into()).collect(),
                payments: vec![AuthorityPayment {
                    recipient: recipient.into(),
                    mint: MINT.into(),
                    amount: 15,
                    tag: None,
                }],
            },
        });
        request
            .at(unix_now().expect("clock"))
            .sign(signer, &ViewingKey::new())
            .expect("signed request")
    }

    #[tokio::test]
    async fn hosted_public_legs_are_signed_and_forwarded() {
        let delegate = Keypair::new_from_array([21; 32]);
        let (fixture, prover) = served(delegate.pubkey()).await;
        let wallet = Keypair::new_from_array([11; 32]);
        let escrowed = fixture.escrow_utxos(&wallet, 2).await;
        let mut transfer = request(&fixture, &delegate, address(&wallet, &escrowed)).transfer;
        transfer.payments[0].amount = 3;
        let bootstrap = transfer.payments[0].recipient.0.viewing_pubkey.u();
        transfer.payments[0].tag = Some(Hash(bootstrap));
        transfer.withdrawals = vec![zolana_ring_client::rpc::AuthorityWithdrawal {
            recipient: wallet.pubkey().into(),
            mint: MINT.into(),
            amount: 2,
            token_program: Some(
                Address::new_from_array(spr_interface::SPL_TOKEN_PROGRAM_ID).into(),
            ),
        }];
        let sign = |transfer| {
            SignedRequest::new(AuthorityTransferAttestation {
                target: ReadTarget {
                    cluster: GENESIS,
                    service: fixture.shared.service,
                    ring: RING,
                },
                delegate: delegate.pubkey(),
                transfer,
            })
            .at(unix_now().unwrap())
            .sign(&delegate, &ViewingKey::new())
            .unwrap()
        };
        let mut with_exit = transfer.clone();
        with_exit.exits = with_exit.payments.clone();
        let rejected =
            prepare_authority_transfer(&fixture.shared, fixture.relay.as_ref(), &sign(with_exit))
                .await
                .expect_err("authority outputs must stay on the ring");
        assert_eq!(ErrorObjectOwned::from(rejected).code(), -32108);
        let signed = sign(transfer.clone());
        let mut changed = signed.clone();
        changed.transfer.withdrawals[0].amount += 1;
        assert!(
            prepare_authority_transfer(&fixture.shared, fixture.relay.as_ref(), &changed)
                .await
                .is_err()
        );
        let mut changed = signed.clone();
        changed.transfer.exits = std::mem::take(&mut changed.transfer.payments);
        assert!(
            prepare_authority_transfer(&fixture.shared, fixture.relay.as_ref(), &changed)
                .await
                .is_err()
        );
        assert!(prover.encrypted.lock().unwrap().is_empty());
        prepare_authority_transfer(&fixture.shared, fixture.relay.as_ref(), &signed)
            .await
            .unwrap();
        let sealed = prover.encrypted.lock().unwrap();
        assert_eq!(
            sealed[0].payments,
            transfer
                .payments
                .into_iter()
                .map(Into::into)
                .collect::<Vec<DelegatePayment>>()
        );
        assert!(sealed[0].exits.is_empty());
        assert_eq!(
            sealed[0].withdrawals,
            transfer
                .withdrawals
                .into_iter()
                .map(Into::into)
                .collect::<Vec<DelegateWithdrawal>>()
        );
    }

    #[tokio::test]
    async fn hosted_selection_retains_only_the_funded_openings() {
        let delegate = Keypair::new_from_array([21; 32]);
        let (fixture, prover) = served(delegate.pubkey()).await;
        let wallet = Keypair::new_from_array([11; 32]);
        let key = fixture.escrow_utxos(&wallet, 100).await;
        prepare_authority_transfer(
            &fixture.shared,
            fixture.relay.as_ref(),
            &request(&fixture, &delegate, address(&wallet, &key)),
        )
        .await
        .unwrap();
        let sealed = prover.encrypted.lock().unwrap();
        assert_eq!(sealed[0].nullifiers.len(), 2);
    }

    #[tokio::test]
    async fn a_delegate_request_spends_the_source_notes_under_the_escrowed_key() {
        let delegate = Keypair::new_from_array([21; 32]);
        let (fixture, prover) = served(delegate.pubkey()).await;
        let wallet = Keypair::new_from_array([11; 32]);
        let escrowed = fixture.escrow_utxos(&wallet, 2).await;

        let step = prepare_authority_transfer(
            &fixture.shared,
            fixture.relay.as_ref(),
            &request(&fixture, &delegate, address(&wallet, &escrowed)),
        )
        .await
        .expect("prepared transfer");

        let RelayStep::SignMessage { message, .. } = step else {
            panic!("the delegate signs the authority transfer, got {step:?}");
        };
        let message: VersionedMessage = wincode::deserialize(&message.0).expect("message");
        assert!(message.static_account_keys().contains(&delegate.pubkey()));
        let [sealed] = std::mem::take(&mut *prover.encrypted.lock().expect("sealed"))
            .try_into()
            .unwrap_or_else(|_| panic!("one seal"));
        assert_eq!(
            (sealed.delegate, sealed.secrets),
            (delegate.pubkey(), vec![*escrowed.secret()])
        );
        assert_eq!(sealed.nullifiers.len(), 2);
        assert_eq!(
            *prover.proven.lock().expect("proven"),
            [(delegate.pubkey(), *escrowed.secret())]
        );
    }

    /// The delegate's own wallet and another member's stand alike, each under its escrowed key.
    #[tokio::test]
    async fn a_delegate_request_names_its_own_and_another_members_notes() {
        let delegate = Keypair::new_from_array([21; 32]);
        let (fixture, prover) = served(delegate.pubkey()).await;
        let wallet = Keypair::new_from_array([11; 32]);
        let keys = fixture
            .escrow_wallets(&[(&delegate, 1), (&wallet, 2)])
            .await;
        let (own, other) = (&keys[0], &keys[1]);
        let sources = [address(&delegate, own), address(&wallet, other)];

        prepare_authority_transfer(
            &fixture.shared,
            fixture.relay.as_ref(),
            &request_from(&fixture, &delegate, &sources),
        )
        .await
        .expect("prepared transfer");

        let [sealed] = std::mem::take(&mut *prover.encrypted.lock().expect("sealed"))
            .try_into()
            .unwrap_or_else(|_| panic!("one seal"));
        assert_eq!(sealed.secrets, [*own.secret(), *other.secret()]);
        assert_eq!(sealed.nullifiers.len(), 2);

        let unescrowed = Keypair::new_from_array([12; 32]);
        let missing = address(&unescrowed, &NullifierKey::from_secret([12; 31]));
        assert!(prepare_authority_transfer(
            &fixture.shared,
            fixture.relay.as_ref(),
            &request_from(&fixture, &delegate, &[missing])
        )
        .await
        .is_err());
    }

    /// A stranger's request leaves no row, the delegate's binds one under its own key.
    #[tokio::test]
    async fn a_delegate_frame_reserves_under_the_delegate_alone() {
        let delegate = Keypair::new_from_array([21; 32]);
        let prover = Arc::new(EncryptingProver::default());
        let chain = Arc::new(ScriptedChain::default());
        *chain.outcome.lock().expect("outcome") =
            Some(ring_service_core::landing::ChainOutcome::Confirmed { slot: 1 });
        let store = Store::in_memory().await.expect("store");
        let relay = RelayParts {
            store: store.clone(),
            prover: prover.clone(),
            fee_payer: Arc::new(fee_payer()),
            chain: chain.clone(),
        };
        let fixture = Fixture::serving(Some(delegate.pubkey()), Some(relay)).await;
        let wallet = Keypair::new_from_array([11; 32]);
        let escrowed = fixture.escrow_utxos(&wallet, 2).await;
        let reservations = RelayReservations::new(store.connection());

        let stranger = Keypair::new_from_array([22; 32]);
        let foreign = request(&fixture, &stranger, address(&wallet, &escrowed));
        assert!(
            prepare_authority_transfer(&fixture.shared, fixture.relay.as_ref(), &foreign)
                .await
                .is_err()
        );
        let foreign_id = foreign.relay_id().expect("relay id");
        assert!(reservations
            .by_relay(&foreign_id)
            .await
            .expect("read")
            .is_none());

        let signed = request(&fixture, &delegate, address(&wallet, &escrowed));
        let relay_id = signed.relay_id().expect("relay id");
        let step = prepare_authority_transfer(&fixture.shared, fixture.relay.as_ref(), &signed)
            .await
            .expect("the delegate's request");
        assert!(matches!(step, RelayStep::SignMessage { .. }), "{step:?}");
        let held = reservations
            .by_relay(&relay_id)
            .await
            .expect("read")
            .expect("reservation");
        assert_eq!(held.signer, delegate.pubkey());
        assert_eq!(prover.proven.lock().expect("proven").len(), 1);
    }

    fn notes_request(
        fixture: &Fixture,
        signer: &Keypair,
        owner: Address,
    ) -> GetDelegateNotesRequest {
        SignedRequest::new(DelegateNotesAttestation {
            target: ReadTarget {
                cluster: GENESIS,
                service: fixture.shared.service,
                ring: RING,
            },
            delegate: signer.pubkey(),
            owner,
            cursor: None,
        })
        .at(unix_now().expect("clock"))
        .sign(signer)
        .expect("signed request")
    }

    #[tokio::test]
    async fn the_delegate_reads_the_secret_and_openings_and_another_key_nothing() {
        let delegate = Keypair::new_from_array([21; 32]);
        let (fixture, _prover) = served(delegate.pubkey()).await;
        let wallet = Keypair::new_from_array([11; 32]);
        let escrowed = fixture.escrow_utxos(&wallet, 2).await;
        let read = delegate_notes(
            &fixture.shared,
            &notes_request(&fixture, &delegate, wallet.pubkey()),
        )
        .await
        .expect("delegate read");
        assert_eq!(
            read.nullifier_secret.as_ref().expect("secret").0[1..],
            *escrowed.secret()
        );
        let impostor = Keypair::new_from_array([22; 32]);
        let refused = delegate_notes(
            &fixture.shared,
            &notes_request(&fixture, &impostor, wallet.pubkey()),
        )
        .await
        .expect_err("only the configured delegate reads");
        assert_eq!(ErrorObjectOwned::from(refused).code(), -32220);
    }

    #[tokio::test]
    async fn a_mint_delegate_moves_its_mint_alone_and_reads_no_secret() {
        let (fixture, prover) = served(Keypair::new_from_array([21; 32]).pubkey()).await;
        let issuer = mint_delegate();
        let wallet = Keypair::new_from_array([11; 32]);
        let source = address(&wallet, &fixture.escrow_utxos(&wallet, 2).await);
        let refused =
            |error: RingRelayError| assert_eq!(ErrorObjectOwned::from(error).code(), -32220);
        let own = request(&fixture, &issuer, source);
        let signed = |edit: fn(&mut AuthorityTransfer)| {
            let mut transfer = own.transfer.clone();
            edit(&mut transfer);
            SignedRequest::new(AuthorityTransferAttestation {
                target: ReadTarget {
                    cluster: GENESIS,
                    service: fixture.shared.service,
                    ring: RING,
                },
                delegate: issuer.pubkey(),
                transfer,
            })
            .at(unix_now().unwrap())
            .sign(&issuer, &ViewingKey::new())
            .unwrap()
        };
        for request in [
            signed(|transfer| {
                transfer.exits = vec![AuthorityPayment {
                    mint: Address::new_from_array([7; 32]).into(),
                    ..transfer.payments[0].clone()
                }]
            }),
            signed(|transfer| {
                transfer.withdrawals = vec![zolana_ring_client::rpc::AuthorityWithdrawal {
                    recipient: Address::new_from_array([9; 32]).into(),
                    mint: Address::new_from_array([7; 32]).into(),
                    amount: 1,
                    token_program: None,
                }]
            }),
            signed(|transfer| transfer.payments[0].mint = spr_transaction::SOL_MINT.into()),
            request(&fixture, &Keypair::new_from_array([22; 32]), source),
        ] {
            refused(
                prepare_authority_transfer(&fixture.shared, fixture.relay.as_ref(), &request)
                    .await
                    .expect_err("one mint under its permanent delegate"),
            );
        }
        refused(
            delegate_notes(
                &fixture.shared,
                &notes_request(&fixture, &issuer, wallet.pubkey()),
            )
            .await
            .expect_err("a secret links every mint of the owner"),
        );
        assert!(prover.encrypted.lock().unwrap().is_empty());
        let step = prepare_authority_transfer(&fixture.shared, fixture.relay.as_ref(), &own)
            .await
            .unwrap();
        let RelayStep::SignMintTransfer { input_openings, .. } = &step else {
            panic!("mint openings")
        };
        assert_eq!(input_openings.len(), 2);
        assert!(input_openings
            .iter()
            .all(|opening| opening.source_index == 0));
        assert_eq!(
            prepare_authority_transfer(&fixture.shared, fixture.relay.as_ref(), &own)
                .await
                .unwrap(),
            step
        );
        *fixture.shared.source.mint_delegate.lock().unwrap() = None;
        refused(
            prepare_authority_transfer(&fixture.shared, fixture.relay.as_ref(), &own)
                .await
                .expect_err("revoked mint delegate"),
        );
        assert_eq!(
            prover.encrypted.lock().unwrap()[0].delegate,
            issuer.pubkey()
        );
    }

    fn salt_request(fixture: &Fixture, signer: &Keypair, owner: Address) -> GetListSaltRequest {
        SignedRequest::new(ListSaltAttestation {
            target: ReadTarget {
                cluster: GENESIS,
                service: fixture.shared.service,
                ring: RING,
            },
            writer: signer.pubkey(),
            owner,
        })
        .at(unix_now().expect("clock"))
        .sign(signer)
        .expect("signed request")
    }

    #[tokio::test]
    async fn a_list_writer_reads_the_enrolled_salt_or_the_ring_salt_and_another_key_nothing() {
        let (fixture, _prover) = served(Keypair::new_from_array([21; 32]).pubkey()).await;
        let wallet = Keypair::new_from_array([11; 32]);
        fixture.enroll(&wallet, &NullifierKey::from_secret([11; 31]));
        let writer = list_writer();
        let read = list_salt(
            &fixture.shared,
            &salt_request(&fixture, &writer, wallet.pubkey()),
        )
        .await
        .expect("the writer reads");
        assert_eq!(read.list_salt.as_ref().expect("salt").0, LIST_SALT);
        assert_eq!(read.ring_salt, None);
        let impostor = Keypair::new_from_array([22; 32]);
        let refused = list_salt(
            &fixture.shared,
            &salt_request(&fixture, &impostor, wallet.pubkey()),
        )
        .await
        .expect_err("only a writer reads");
        assert_eq!(ErrorObjectOwned::from(refused).code(), -32226);
        let unenrolled = Keypair::new_from_array([12; 32]);
        let uncommitted = list_salt(
            &fixture.shared,
            &salt_request(&fixture, &writer, unenrolled.pubkey()),
        )
        .await
        .expect_err("a ring with no ring list tag serves no ring salt");
        assert_eq!(ErrorObjectOwned::from(uncommitted).code(), -32279);
        let ring_salt = fixture
            .shared
            .service(Some(RING))
            .expect("service")
            .ring_salt()
            .expect("ring salt");
        let source = &fixture.shared.source;
        *source.ring_list_tag.lock().unwrap() =
            custom_ring_interface::domain::list_tag(&[9; 32]).expect("tag");
        list_salt(
            &fixture.shared,
            &salt_request(&fixture, &writer, unenrolled.pubkey()),
        )
        .await
        .expect_err("a tag of another salt serves no ring salt");
        *source.ring_list_tag.lock().unwrap() =
            custom_ring_interface::domain::list_tag(&ring_salt).expect("tag");
        let none = list_salt(
            &fixture.shared,
            &salt_request(&fixture, &writer, unenrolled.pubkey()),
        )
        .await
        .expect("an owner with no enrollment reads the committed ring salt");
        assert_eq!(
            (&none.list_salt, &none.ring_salt),
            (&None, &Some(Hash(*ring_salt)))
        );
        let both = list_salt(
            &fixture.shared,
            &salt_request(&fixture, &writer, wallet.pubkey()),
        )
        .await
        .expect("an enrolled owner on a ring with a committed tag reads both salts");
        assert_eq!(
            (&both.list_salt, &both.ring_salt),
            (&Some(Hash(LIST_SALT)), &Some(Hash(*ring_salt)))
        );
    }

    async fn spent(fixture: &Fixture) -> i64 {
        ring_service_core::replay::spent_nonces(fixture.shared.database.store())
            .await
            .expect("rows")
    }

    fn replayed<T: std::fmt::Debug>(answer: Result<T, RingRelayError>) -> bool {
        matches!(
            answer,
            Err(RingRelayError::Service(ServiceError::Unauthorized(
                ring_service_core::authorize::Unauthorized::Replay
            )))
        )
    }

    #[tokio::test]
    async fn a_delegate_read_refused_spends_no_nonce_and_a_repeat_reads_replay() {
        let delegate = Keypair::new_from_array([21; 32]);
        let (fixture, _prover) = served(delegate.pubkey()).await;
        let wallet = Keypair::new_from_array([11; 32]);
        fixture.escrow_utxos(&wallet, 2).await;
        let impostor = Keypair::new_from_array([22; 32]);
        let refused = notes_request(&fixture, &impostor, wallet.pubkey());
        assert!(delegate_notes(&fixture.shared, &refused).await.is_err());
        assert_eq!(spent(&fixture).await, 0);
        let request = notes_request(&fixture, &delegate, wallet.pubkey());
        delegate_notes(&fixture.shared, &request)
            .await
            .expect("delegate read");
        assert!(replayed(delegate_notes(&fixture.shared, &request).await));
    }

    #[tokio::test]
    async fn a_list_salt_read_refused_spends_no_nonce_and_a_repeat_reads_replay() {
        let (fixture, _prover) = served(Keypair::new_from_array([21; 32]).pubkey()).await;
        let wallet = Keypair::new_from_array([11; 32]);
        fixture.enroll(&wallet, &NullifierKey::from_secret([11; 31]));
        let impostor = Keypair::new_from_array([22; 32]);
        let refused = salt_request(&fixture, &impostor, wallet.pubkey());
        assert!(list_salt(&fixture.shared, &refused).await.is_err());
        assert_eq!(spent(&fixture).await, 0);
        let request = salt_request(&fixture, &list_writer(), wallet.pubkey());
        list_salt(&fixture.shared, &request)
            .await
            .expect("writer read");
        assert!(replayed(list_salt(&fixture.shared, &request).await));
    }

    #[tokio::test]
    async fn an_authority_transfer_refused_spends_no_nonce() {
        let delegate = Keypair::new_from_array([21; 32]);
        let (fixture, _prover) = served(delegate.pubkey()).await;
        let wallet = Keypair::new_from_array([11; 32]);
        let escrowed = fixture.escrow_utxos(&wallet, 2).await;
        let stranger = Keypair::new_from_array([22; 32]);
        let refused = request(&fixture, &stranger, address(&wallet, &escrowed));
        assert!(
            prepare_authority_transfer(&fixture.shared, fixture.relay.as_ref(), &refused)
                .await
                .is_err()
        );
        assert_eq!(spent(&fixture).await, 0);
    }

    #[tokio::test]
    async fn a_list_key_names_its_enrolled_owner_and_another_key_none() {
        let (fixture, _prover) = served(Keypair::new_from_array([21; 32]).pubkey()).await;
        let wallet = Keypair::new_from_array([11; 32]);
        fixture.enroll(&wallet, &NullifierKey::from_secret([11; 31]));
        let service = fixture.shared.service(Some(RING)).expect("service");
        let member =
            zolana_ring_policy::Member::owner_tag(wallet.pubkey().as_array()).expect("member");
        let list_key = |salt| {
            *zolana_ring_policy::Member::salted(&member, salt)
                .expect("list key")
                .as_bytes()
        };
        assert_eq!(
            zolana_ring_policy::Member::salted(&member, &[0; 32]),
            Err(zolana_ring_policy::MemberError::ZeroSalt)
        );

        let owner = service
            .salted_owner(&list_key(&LIST_SALT))
            .await
            .expect("complete scan")
            .expect("enrolled owner");
        let public = zolana_ring_policy::Member::public(&member).expect("public key");
        let other = service
            .salted_owner(public.as_bytes())
            .await
            .expect("complete scan");

        assert_eq!((owner.owner, owner.list_salt), (wallet.pubkey(), LIST_SALT));
        assert!(other.is_none());
    }

    /// The sealed outputs never reach the check, another member's note fails before any proof.
    #[tokio::test]
    async fn a_sealed_note_no_requested_source_holds_is_refused() {
        let delegate = Keypair::new_from_array([21; 32]);
        let (fixture, prover) = served(delegate.pubkey()).await;
        let wallet = Keypair::new_from_array([11; 32]);
        let escrowed = fixture.escrow_utxos(&wallet, 2).await;
        let mut victim = SppProofInputUtxo::dummy(0).expect("dummy");
        victim.utxo.owner = PublicKey::from_ed25519(&[12; 32]);
        victim.nullifier = [12; 32];
        *prover.inserted.lock().expect("inserted") = Some((1, victim));

        let refused = prepare_authority_transfer(
            &fixture.shared,
            fixture.relay.as_ref(),
            &request(&fixture, &delegate, address(&wallet, &escrowed)),
        )
        .await
        .expect_err("a note of an unrequested owner is refused");

        assert_eq!(ErrorObjectOwned::from(refused).code(), -32228);
        assert!(prover.proven.lock().expect("proven").is_empty());
    }

    /// SPP authorizes an address on its own, it passes between the source's notes.
    #[tokio::test]
    async fn an_address_between_the_requested_notes_passes() {
        let delegate = Keypair::new_from_array([21; 32]);
        let (fixture, prover) = served(delegate.pubkey()).await;
        let wallet = Keypair::new_from_array([11; 32]);
        let escrowed = fixture.escrow_utxos(&wallet, 2).await;
        let address_input =
            SppProofInputUtxo::new_address(PublicKey::from_ed25519(&[4; 32]), [5; 32], 0)
                .expect("address input");
        *prover.inserted.lock().expect("inserted") = Some((1, address_input));

        let step = prepare_authority_transfer(
            &fixture.shared,
            fixture.relay.as_ref(),
            &request(&fixture, &delegate, address(&wallet, &escrowed)),
        )
        .await
        .expect("prepared transfer");

        assert!(matches!(step, RelayStep::SignMessage { .. }), "{step:?}");
        assert_eq!(prover.proven.lock().expect("proven").len(), 1);
    }

    #[tokio::test]
    async fn a_request_signed_by_another_key_is_refused() {
        let delegate = Keypair::new_from_array([21; 32]);
        let (fixture, prover) = served(delegate.pubkey()).await;
        let wallet = Keypair::new_from_array([11; 32]);
        let escrowed = fixture.escrow_utxos(&wallet, 2).await;
        let impostor = Keypair::new_from_array([22; 32]);

        let refused = prepare_authority_transfer(
            &fixture.shared,
            fixture.relay.as_ref(),
            &request(&fixture, &impostor, address(&wallet, &escrowed)),
        )
        .await
        .expect_err("a key other than the delegate is refused");

        assert_eq!(ErrorObjectOwned::from(refused).code(), -32220);
        assert!(prover.encrypted.lock().expect("sealed").is_empty());
    }
}
