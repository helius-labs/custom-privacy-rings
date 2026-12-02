//! Stored relays, every change passes `RelayState::apply` and lands only over the revision its writer
//! read.

use jsonrpsee::core::JsonRawValue;
use sea_orm::{ConnectionTrait, DbErr, QueryResult, Value};
use serde::de::value::{MapAccessDeserializer, MapDeserializer};
use serde::{Deserialize, Serialize, Serializer};
use serde_with::{serde_as, DisplayFromStr};
use solana_address::Address;
use solana_message::VersionedMessage;
use solana_signature::Signature;
use spr_indexer_api::{Base64String, Hash, SerializablePubkey};
use thiserror::Error;
use zolana_ring_client::rpc::{CoSignTransactionResponse, RelayId};
use zolana_ring_policy::Member;

use ring_cosigner::cosign::{AssetFlow, CoSignFlows, OwnerFlow, RequestDigest};
use ring_service_core::sql;
use zolana_operator_custody::CollectedSignature;

/// Holds no proof input.
#[derive(Clone)]
pub(crate) struct RelayRecord {
    pub message: VersionedMessage,
    pub last_valid_block_height: u64,
    pub state: RelayState,
}

#[derive(Clone)]
pub(crate) struct RelayRow {
    pub revision: RelayRevision,
    pub record: RelayRecord,
}

/// Raised by every committed write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct RelayRevision(u64);

#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged, rename_all_fields = "camelCase")]
pub(crate) enum RelayState {
    AwaitingSignature(PendingSignatureRelay),
    /// Stored before its first send, a restart resends the same transaction.
    Sent(SentAttempt),
    Confirmed {
        #[serde_as(as = "DisplayFromStr")]
        signature: Signature,
        slot: u64,
        #[serde_as(as = "Option<DisplayFromStr>")]
        co_signature: Option<Signature>,
    },
    Failed {
        reason: String,
        #[serde_as(as = "Option<DisplayFromStr>")]
        co_signature: Option<Signature>,
    },
}

/// A stored one awaits at least one wallet signer, it holds a co-sign allowance only after a failed co-signature.
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PendingSignatureRelay {
    #[serde_as(as = "Vec<SignatureEntry>")]
    pub signatures: Vec<CollectedSignature>,
    #[serde_as(as = "Vec<DisplayFromStr>")]
    pub awaiting: Vec<Address>,
    /// Decided once no wallet signer is awaited.
    pub co_sign: Option<PendingCoSign>,
}

#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SentAttempt {
    /// The fee payer's, the transaction's identity on chain.
    #[serde_as(as = "DisplayFromStr")]
    pub signature: Signature,
    #[serde_as(as = "Vec<SignatureEntry>")]
    pub signatures: Vec<CollectedSignature>,
    /// Settled with the co-signer when the relay ends.
    #[serde_as(as = "Option<DisplayFromStr>")]
    pub co_signature: Option<Signature>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingCoSign {
    pub signer: Address,
    pub ring: Address,
    pub flows: CoSignFlows,
}

/// Made only once every wallet signer signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FinalizingRelay {
    pub co_signature: Option<CollectedSignature>,
    pub fee_payer: CollectedSignature,
}

pub(crate) enum RelayEvent {
    /// The last awaited one carries the finalizing signatures.
    Signed {
        signature: CollectedSignature,
        finalizing: Option<Box<FinalizingRelay>>,
    },
    Landed {
        slot: u64,
    },
    /// Landed and failed, the chain kept its fee.
    Reverted {
        reason: String,
    },
    /// Expired unlanded, the chain took nothing.
    Dropped {
        reason: String,
    },
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignerAdmission {
    /// The signer signed already, the same submission changes nothing.
    Collected,
    /// `last` once no other wallet signer is awaited, the signature then finalizes the relay.
    Awaited { last: bool },
}

#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Transition {
    Next(RelayState),
    /// The state already holds the event.
    Unchanged,
}

#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub(crate) enum TransitionError {
    #[error("the relay awaits no signature from the signer")]
    UnexpectedSigner,
    #[error("the finalizing signatures do not match the awaited signers")]
    Finalizing,
    #[error("the relay was never sent")]
    Unsent,
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Committed {
    Written(RelayRevision),
    /// Another writer moved the relay past the expected revision.
    Stale,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayPhase {
    Pending,
    Confirmed,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingStatus {
    Sent,
    AwaitingSignature,
}

pub(crate) struct RelayStore<'a, C> {
    db: &'a C,
}

const PENDING: [&str; 2] = ["awaitingSignature", "sent"];
pub(crate) const PENDING_PAGE_LEN: usize = 256;
const CONFIRMED: &str = "confirmed";
const FAILED: &str = "failed";

impl PendingStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Sent => PENDING[1],
            Self::AwaitingSignature => PENDING[0],
        }
    }
}

impl RelayRevision {
    pub(crate) const FIRST: Self = Self(0);

    fn next(self) -> Result<Self, DbErr> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or_else(|| corrupt("revision"))
    }
}

impl RelayRecord {
    /// `None` until the co-signer signed, bound to the required signer the co-signature verifies under.
    pub(crate) fn request_digest(&self) -> Option<RequestDigest> {
        let co_signature = self.state.co_signature()?;
        let bytes = self.message.serialize();
        let required = usize::from(self.message.header().num_required_signatures);
        self.message
            .static_account_keys()
            .iter()
            .take(required)
            .find(|signer| co_signature.verify(signer.as_ref(), &bytes))
            .map(|signer| RequestDigest::compute(signer, &self.message))
    }
}

impl RelayState {
    /// A relay awaiting no wallet signer goes to `Sent`, only with the finalizing signatures.
    pub(crate) fn from_pending(
        pending: PendingSignatureRelay,
        finalizing: Option<FinalizingRelay>,
    ) -> Result<Self, TransitionError> {
        match (pending.awaiting.is_empty(), finalizing) {
            (true, Some(finalizing)) => Ok(Self::Sent(pending.finalize(finalizing))),
            (false, None) => Ok(Self::AwaitingSignature(pending)),
            _ => Err(TransitionError::Finalizing),
        }
    }

    /// A terminal state holds every later event.
    pub(crate) fn apply(&self, event: RelayEvent) -> Result<Transition, TransitionError> {
        let next = match (self, event) {
            (Self::Confirmed { .. } | Self::Failed { .. }, _) => return Ok(Transition::Unchanged),
            (
                Self::AwaitingSignature(pending),
                RelayEvent::Signed {
                    signature,
                    finalizing,
                },
            ) => {
                if pending.check_signer(signature.signer)? == SignerAdmission::Collected {
                    return Ok(Transition::Unchanged);
                }
                let mut signed = pending.clone();
                signed
                    .awaiting
                    .retain(|awaited| *awaited != signature.signer);
                signed.signatures.push(signature);
                Self::from_pending(signed, finalizing.map(|finalizing| *finalizing))?
            }
            (Self::Sent(_), RelayEvent::Signed { .. }) => return Ok(Transition::Unchanged),
            (Self::Sent(sent), RelayEvent::Landed { slot }) => Self::Confirmed {
                signature: sent.signature,
                slot,
                co_signature: sent.co_signature,
            },
            (
                Self::Sent(sent),
                RelayEvent::Reverted { reason } | RelayEvent::Dropped { reason },
            ) => Self::Failed {
                reason,
                co_signature: sent.co_signature,
            },
            // An expired message carries no co-signature, `transition` frees an unsigned admission.
            (Self::AwaitingSignature(_), RelayEvent::Dropped { reason }) => Self::Failed {
                reason,
                co_signature: None,
            },
            (
                Self::AwaitingSignature(_),
                RelayEvent::Landed { .. } | RelayEvent::Reverted { .. },
            ) => return Err(TransitionError::Unsent),
        };
        Ok(Transition::Next(next))
    }

    pub(crate) fn co_signature(&self) -> Option<Signature> {
        match self {
            Self::AwaitingSignature(_) => None,
            Self::Sent(SentAttempt { co_signature, .. })
            | Self::Confirmed { co_signature, .. }
            | Self::Failed { co_signature, .. } => *co_signature,
        }
    }

    fn status(&self) -> &'static str {
        match self {
            Self::AwaitingSignature(_) => PENDING[0],
            Self::Sent(_) => PENDING[1],
            Self::Confirmed { .. } => CONFIRMED,
            Self::Failed { .. } => FAILED,
        }
    }
}

impl PendingSignatureRelay {
    pub(crate) fn check_signer(&self, signer: Address) -> Result<SignerAdmission, TransitionError> {
        if self
            .signatures
            .iter()
            .any(|collected| collected.signer == signer)
        {
            return Ok(SignerAdmission::Collected);
        }
        if !self.awaiting.contains(&signer) {
            return Err(TransitionError::UnexpectedSigner);
        }
        Ok(SignerAdmission::Awaited {
            last: self.awaiting.len() == 1,
        })
    }

    fn finalize(self, finalizing: FinalizingRelay) -> SentAttempt {
        let FinalizingRelay {
            co_signature,
            fee_payer,
        } = finalizing;
        SentAttempt {
            signature: fee_payer.signature,
            signatures: self
                .signatures
                .into_iter()
                .chain(co_signature)
                .chain([fee_payer])
                .collect(),
            co_signature: co_signature.map(|collected| collected.signature),
        }
    }
}

impl RelayPhase {
    pub(crate) fn from_status(status: &str) -> Result<Self, DbErr> {
        match status {
            CONFIRMED => Ok(Self::Confirmed),
            FAILED => Ok(Self::Failed),
            pending if PENDING.contains(&pending) => Ok(Self::Pending),
            _ => Err(corrupt("status")),
        }
    }
}

impl<'a, C: ConnectionTrait> RelayStore<'a, C> {
    pub(crate) fn new(db: &'a C) -> Self {
        Self { db }
    }

    pub(crate) async fn get(&self, id: &RelayId) -> Result<Option<RelayRow>, DbErr> {
        let select = "SELECT status, state, revision FROM relay_relays WHERE relay_id=$1";
        sql::Query::new(select, vec![sql::bytes(&id.0 .0)])
            .one(self.db)
            .await?
            .map(|row| relay_row(&row))
            .transpose()
    }

    /// `false` when the relay is stored already, the first record stays.
    pub(crate) async fn insert(&self, id: &RelayId, record: &RelayRecord) -> Result<bool, DbErr> {
        let insert =
            "INSERT INTO relay_relays(relay_id,status,state,revision) VALUES($1,$2,$3,$4) \
             ON CONFLICT(relay_id) DO NOTHING";
        let values = vec![
            sql::bytes(&id.0 .0),
            record.state.status().into(),
            state(record)?,
            sql::integer(RelayRevision::FIRST.0)?,
        ];
        Ok(sql::Query::new(insert, values).execute(self.db).await? == 1)
    }

    /// A stale `expected` writes nothing, the caller then acts on the stored relay.
    pub(crate) async fn commit(
        &self,
        id: &RelayId,
        expected: RelayRevision,
        record: &RelayRecord,
    ) -> Result<Committed, DbErr> {
        let next = expected.next()?;
        let update = "UPDATE relay_relays SET status=$2, state=$3, revision=$4 \
                      WHERE relay_id=$1 AND revision=$5";
        let values = vec![
            sql::bytes(&id.0 .0),
            record.state.status().into(),
            state(record)?,
            sql::integer(next.0)?,
            sql::integer(expected.0)?,
        ];
        Ok(
            match sql::Query::new(update, values).execute(self.db).await? {
                1 => Committed::Written(next),
                _ => Committed::Stale,
            },
        )
    }

    pub(crate) async fn pending_page(
        &self,
        status: PendingStatus,
        after: Option<&RelayId>,
    ) -> Result<Vec<RelayId>, DbErr> {
        let (select, values) = match after {
            None => (
                "SELECT relay_id FROM relay_relays WHERE status=$1 \
                 ORDER BY relay_id ASC LIMIT $2",
                vec![Value::from(status.as_str()), sql::count(PENDING_PAGE_LEN)?],
            ),
            Some(after) => (
                "SELECT relay_id FROM relay_relays WHERE status=$1 AND relay_id>$2 \
                 ORDER BY relay_id ASC LIMIT $3",
                vec![
                    Value::from(status.as_str()),
                    sql::bytes(&after.0 .0),
                    sql::count(PENDING_PAGE_LEN)?,
                ],
            ),
        };
        sql::Query::new(select, values)
            .all(self.db)
            .await?
            .iter()
            .map(|row| sql::read_bytes::<32>(row, "relay_id").map(|id| RelayId(id.into())))
            .collect()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredRelay<S> {
    message: Base64String,
    last_valid_block_height: u64,
    /// The fields of the phase the `status` column names.
    state: S,
}

#[serde_as]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
enum StoredState {
    AwaitingSignature {
        #[serde_as(as = "Vec<SignatureEntry>")]
        signatures: Vec<CollectedSignature>,
        #[serde_as(as = "Vec<DisplayFromStr>")]
        awaiting: Vec<Address>,
        co_sign: Option<StoredCoSign>,
    },
    Sent(SentAttempt),
    Confirmed {
        #[serde_as(as = "DisplayFromStr")]
        signature: Signature,
        slot: u64,
        #[serde_as(as = "Option<DisplayFromStr>")]
        co_signature: Option<Signature>,
    },
    Failed {
        reason: String,
        #[serde_as(as = "Option<DisplayFromStr>")]
        co_signature: Option<Signature>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredCoSign {
    signer: SerializablePubkey,
    ring: SerializablePubkey,
    /// `None` reads the debits from the signed frame.
    flows: Option<Vec<StoredFlow>>,
}

#[derive(Serialize, Deserialize)]
struct StoredFlow {
    owner: Hash,
    #[serde(flatten, with = "StoredAssetFlow")]
    flow: AssetFlow,
}

#[serde_as]
#[derive(Serialize, Deserialize)]
#[serde(remote = "AssetFlow", rename_all = "camelCase")]
struct StoredAssetFlow {
    #[serde_as(as = "DisplayFromStr")]
    asset: Address,
    #[serde_as(as = "DisplayFromStr")]
    debit: u128,
    #[serde_as(as = "DisplayFromStr")]
    charged_outflow: u128,
    #[serde_as(as = "DisplayFromStr")]
    exiting: u128,
    #[serde_as(as = "DisplayFromStr")]
    deposited: u128,
    #[serde_as(as = "DisplayFromStr")]
    withdrawn: u128,
}

serde_with::serde_conv!(
    SignatureEntry,
    CollectedSignature,
    |entry: &CollectedSignature| CoSignTransactionResponse {
        signer: entry.signer.into(),
        signature: entry.signature.into(),
    },
    |entry: CoSignTransactionResponse| Ok::<_, std::convert::Infallible>(CollectedSignature {
        signer: entry.signer.0,
        signature: entry.signature.0,
    })
);

fn state(record: &RelayRecord) -> Result<Value, DbErr> {
    serde_json::to_string(&StoredRelay {
        message: record.message.serialize().into(),
        last_valid_block_height: record.last_valid_block_height,
        state: &record.state,
    })
    .map(Value::from)
    .map_err(|_| corrupt("state"))
}

impl Serialize for PendingCoSign {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let flows = match &self.flows {
            CoSignFlows::Frame => None,
            CoSignFlows::Published(flows) => Some(
                flows
                    .iter()
                    .map(|row| StoredFlow {
                        owner: Hash(*row.owner.as_bytes()),
                        flow: row.flow,
                    })
                    .collect(),
            ),
        };
        StoredCoSign {
            signer: self.signer.into(),
            ring: self.ring.into(),
            flows,
        }
        .serialize(serializer)
    }
}

fn relay_row(row: &QueryResult) -> Result<RelayRow, DbErr> {
    let status: String = row.try_get("", "status")?;
    let state: String = row.try_get("", "state")?;
    let stored: StoredRelay<&JsonRawValue> =
        serde_json::from_str(&state).map_err(|_| corrupt("state"))?;
    let phase = MapDeserializer::new(std::iter::once((status.as_str(), stored.state)));
    let phase = StoredState::deserialize(MapAccessDeserializer::new(phase))
        .map_err(|_| corrupt("state"))?;
    Ok(RelayRow {
        revision: RelayRevision(sql::read_integer(row, "revision")?),
        record: RelayRecord {
            message: wincode::deserialize(&stored.message.0).map_err(|_| corrupt("message"))?,
            last_valid_block_height: stored.last_valid_block_height,
            state: relay_state(phase)?,
        },
    })
}

fn relay_state(stored: StoredState) -> Result<RelayState, DbErr> {
    Ok(match stored {
        // A relay awaiting nobody is sent before it is stored.
        StoredState::AwaitingSignature { awaiting, .. } if awaiting.is_empty() => {
            return Err(corrupt("state"))
        }
        StoredState::AwaitingSignature {
            signatures,
            awaiting,
            co_sign,
        } => RelayState::AwaitingSignature(PendingSignatureRelay {
            signatures,
            awaiting,
            co_sign: co_sign.map(pending_co_sign).transpose()?,
        }),
        StoredState::Sent(sent) => RelayState::Sent(sent),
        StoredState::Confirmed {
            signature,
            slot,
            co_signature,
        } => RelayState::Confirmed {
            signature,
            slot,
            co_signature,
        },
        StoredState::Failed {
            reason,
            co_signature,
        } => RelayState::Failed {
            reason,
            co_signature,
        },
    })
}

fn pending_co_sign(stored: StoredCoSign) -> Result<PendingCoSign, DbErr> {
    Ok(PendingCoSign {
        signer: stored.signer.0,
        ring: stored.ring.0,
        flows: match stored.flows {
            None => CoSignFlows::Frame,
            Some(flows) => CoSignFlows::Published(
                flows
                    .into_iter()
                    .map(|flow| {
                        Ok(OwnerFlow {
                            owner: Member::from_bytes(flow.owner.0)
                                .map_err(|_| corrupt("co_sign"))?,
                            flow: flow.flow,
                        })
                    })
                    .collect::<Result<_, DbErr>>()?,
            ),
        },
    })
}

fn corrupt(column: &str) -> DbErr {
    DbErr::Custom(format!("relay_relays {column} is corrupt"))
}

#[cfg(test)]
mod tests {
    use solana_instruction::{AccountMeta, Instruction};
    use solana_keypair::Keypair;
    use solana_signer::Signer;
    use spr_client::{compile_message, ComputeBudgetConfig};

    use super::*;
    use ring_service_core::database::Store;

    const SIGNER: Address = Address::new_from_array([2; 32]);
    const FEE_PAYER: Address = Address::new_from_array([3; 32]);

    fn collected(signer: Address, byte: u8) -> CollectedSignature {
        CollectedSignature {
            signer,
            signature: Signature::from([byte; 64]),
        }
    }

    fn finalizing() -> FinalizingRelay {
        FinalizingRelay {
            co_signature: None,
            fee_payer: collected(FEE_PAYER, 9),
        }
    }

    fn awaiting(signers: &[Address]) -> RelayState {
        RelayState::AwaitingSignature(PendingSignatureRelay {
            signatures: Vec::new(),
            awaiting: signers.to_vec(),
            co_sign: None,
        })
    }

    fn signed(signer: Address, finalizing: Option<FinalizingRelay>) -> RelayEvent {
        RelayEvent::Signed {
            signature: collected(signer, 1),
            finalizing: finalizing.map(Box::new),
        }
    }

    #[test]
    fn the_last_awaited_signature_sends_only_with_the_closing_signatures() {
        let state = awaiting(&[SIGNER]);

        let sent = state.apply(signed(SIGNER, Some(finalizing())));
        let unclosed = state.apply(signed(SIGNER, None));
        let stranger = state.apply(signed(FEE_PAYER, Some(finalizing())));

        let Ok(Transition::Next(RelayState::Sent(sent))) = sent else {
            panic!("the last signature sends the relay, got {sent:?}");
        };
        assert_eq!(sent.signature, finalizing().fee_payer.signature);
        assert_eq!(
            sent.signatures,
            [collected(SIGNER, 1), finalizing().fee_payer]
        );
        assert_eq!(unclosed, Err(TransitionError::Finalizing));
        assert_eq!(stranger, Err(TransitionError::UnexpectedSigner));
    }

    #[test]
    fn a_repeated_signature_and_any_event_after_the_end_change_nothing() {
        let other = Address::new_from_array([4; 32]);
        let RelayState::AwaitingSignature(mut half) = awaiting(&[other]) else {
            unreachable!();
        };
        half.signatures.push(collected(SIGNER, 1));
        let ended = RelayState::Failed {
            reason: "expired".to_owned(),
            co_signature: None,
        };

        assert_eq!(
            RelayState::AwaitingSignature(half).apply(signed(SIGNER, None)),
            Ok(Transition::Unchanged)
        );
        assert_eq!(
            ended.apply(RelayEvent::Landed { slot: 1 }),
            Ok(Transition::Unchanged)
        );
        assert_eq!(
            awaiting(&[SIGNER]).apply(RelayEvent::Landed { slot: 1 }),
            Err(TransitionError::Unsent)
        );
    }

    #[tokio::test]
    async fn a_commit_over_a_stale_revision_writes_nothing() {
        let store = Store::in_memory().await.expect("store");
        let relays = RelayStore::new(store.connection());
        let id = RelayId([5; 32].into());
        let budget = ComputeBudgetConfig::new(1);
        let message =
            compile_message(&FEE_PAYER, &[], Default::default(), budget).expect("message");
        let record = |state| RelayRecord {
            message: message.clone(),
            last_valid_block_height: 1,
            state,
        };
        assert!(relays
            .insert(&id, &record(awaiting(&[SIGNER])))
            .await
            .expect("insert"));
        let expired = RelayState::Failed {
            reason: "expired".to_owned(),
            co_signature: None,
        };

        let first = relays
            .commit(&id, RelayRevision::FIRST, &record(expired.clone()))
            .await
            .expect("first");
        let stale = relays
            .commit(&id, RelayRevision::FIRST, &record(awaiting(&[SIGNER])))
            .await
            .expect("stale");

        assert_eq!(first, Committed::Written(RelayRevision(1)));
        assert_eq!(stale, Committed::Stale);
        let stored = relays.get(&id).await.expect("read").expect("row");
        assert_eq!(stored.revision, RelayRevision(1));
        assert_eq!(stored.record.state, expired);
    }

    #[test]
    fn a_ticket_names_the_required_signer_the_co_signature_verifies_under() {
        let [wallet, co_signer, stranger, unsigned] =
            [11, 12, 13, 14].map(|seed| Keypair::new_from_array([seed; 32]));
        let instruction = Instruction {
            program_id: Address::new_from_array([3; 32]),
            accounts: vec![
                AccountMeta::new_readonly(wallet.pubkey(), true),
                AccountMeta::new_readonly(co_signer.pubkey(), true),
                AccountMeta::new_readonly(unsigned.pubkey(), false),
            ],
            data: Vec::new(),
        };
        let message = compile_message(
            &FEE_PAYER,
            &[instruction],
            Default::default(),
            ComputeBudgetConfig::new(1),
        )
        .expect("message");
        let record = |state| RelayRecord {
            message: message.clone(),
            last_valid_block_height: 1,
            state,
        };
        let sent = |signer: Option<&Keypair>| {
            let co_signature = signer.map(|signer| signer.sign_message(&message.serialize()));
            record(RelayState::Sent(SentAttempt {
                signature: Signature::from([9; 64]),
                signatures: Vec::new(),
                co_signature,
            }))
        };
        let co_signed = Some(RequestDigest::compute(&co_signer.pubkey(), &message));

        assert_eq!(record(awaiting(&[wallet.pubkey()])).request_digest(), None);
        assert_eq!(sent(None).request_digest(), None);
        assert_eq!(sent(Some(&co_signer)).request_digest(), co_signed);
        assert_eq!(
            sent(Some(&wallet)).request_digest(),
            Some(RequestDigest::compute(&wallet.pubkey(), &message))
        );
        assert_eq!(sent(Some(&stranger)).request_digest(), None);
        assert_eq!(sent(Some(&unsigned)).request_digest(), None);
        let failed = record(RelayState::Failed {
            reason: "expired".to_owned(),
            co_signature: Some(co_signer.sign_message(&message.serialize())),
        });
        assert_eq!(failed.request_digest(), co_signed);
    }

    /// Deposit legs sum past `u64::MAX`, the stored amounts read back exact.
    #[tokio::test]
    async fn a_deposit_relay_with_co_sign_amounts_past_u64_round_trips() {
        let store = Store::in_memory().await.expect("store");
        let relays = RelayStore::new(store.connection());
        let id = RelayId([6; 32].into());
        let message = compile_message(
            &FEE_PAYER,
            &[],
            Default::default(),
            ComputeBudgetConfig::new(1),
        )
        .expect("message");
        let past_u64 = u128::from(u64::MAX) + 2;
        let state = RelayState::AwaitingSignature(PendingSignatureRelay {
            signatures: Vec::new(),
            awaiting: vec![SIGNER],
            co_sign: Some(PendingCoSign {
                signer: SIGNER,
                ring: FEE_PAYER,
                flows: CoSignFlows::Published(vec![OwnerFlow {
                    owner: Member::from_bytes([7; 32]).expect("member"),
                    flow: AssetFlow {
                        asset: FEE_PAYER,
                        debit: u128::MAX,
                        charged_outflow: u128::MAX,
                        exiting: 0,
                        deposited: past_u64,
                        withdrawn: 0,
                    },
                }]),
            }),
        });
        let record = RelayRecord {
            message,
            last_valid_block_height: 1,
            state: state.clone(),
        };

        assert!(relays.insert(&id, &record).await.expect("insert"));

        let stored = relays.get(&id).await.expect("read").expect("row");
        assert_eq!(stored.record.state, state);
    }

    fn co_signed(owner: Member) -> RelayState {
        RelayState::AwaitingSignature(PendingSignatureRelay {
            signatures: Vec::new(),
            awaiting: vec![SIGNER],
            co_sign: Some(PendingCoSign {
                signer: SIGNER,
                ring: FEE_PAYER,
                flows: CoSignFlows::Published(vec![OwnerFlow {
                    owner,
                    flow: AssetFlow {
                        asset: FEE_PAYER,
                        debit: 1,
                        charged_outflow: 1,
                        exiting: 0,
                        deposited: 0,
                        withdrawn: 0,
                    },
                }]),
            }),
        })
    }

    #[tokio::test]
    async fn a_stored_relay_awaiting_nobody_or_naming_a_zero_owner_reads_as_corrupt() {
        let store = Store::in_memory().await.expect("store");
        let relays = RelayStore::new(store.connection());
        let message = compile_message(
            &FEE_PAYER,
            &[],
            Default::default(),
            ComputeBudgetConfig::new(1),
        )
        .expect("message");
        let record = |state| RelayRecord {
            message: message.clone(),
            last_valid_block_height: 1,
            state,
        };
        let [nobody, zero_owner] = [RelayId([7; 32].into()), RelayId([8; 32].into())];
        assert!(relays
            .insert(&nobody, &record(awaiting(&[])))
            .await
            .expect("insert"));
        let owner = Member::from_bytes([7; 32]).expect("member");
        assert!(relays
            .insert(&zero_owner, &record(co_signed(owner)))
            .await
            .expect("insert"));
        let db = store.connection();
        let stored: String = sql::Query::new(
            "SELECT state FROM relay_relays WHERE relay_id=$1",
            vec![sql::bytes(&zero_owner.0 .0)],
        )
        .one(db)
        .await
        .expect("select")
        .expect("row")
        .try_get("", "state")
        .expect("state");
        let encoded = |owner| serde_json::to_string(&Hash(owner)).expect("hash");
        let zeroed = stored.replace(&encoded([7; 32]), &encoded([0; 32]));
        assert_ne!(zeroed, stored);
        sql::Query::new(
            "UPDATE relay_relays SET state=$2 WHERE relay_id=$1",
            vec![sql::bytes(&zero_owner.0 .0), zeroed.into()],
        )
        .execute(db)
        .await
        .expect("update");

        for (id, column) in [(nobody, "state"), (zero_owner, "co_sign")] {
            let refusal = relays.get(&id).await.err().expect("refused");
            assert_eq!(
                refusal.to_string(),
                format!("Custom Error: relay_relays {column} is corrupt")
            );
        }
    }

    #[tokio::test]
    async fn stored_phase_payloads_require_their_status_and_keep_their_format() {
        use serde_json::json;

        let store = Store::in_memory().await.expect("store");
        let db = store.connection();
        let relays = RelayStore::new(db);
        let message = compile_message(
            &FEE_PAYER,
            &[],
            Default::default(),
            ComputeBudgetConfig::new(1),
        )
        .expect("message");
        let bytes = Base64String::from(message.serialize());
        let wallet = collected(SIGNER, 3);
        let payer = collected(FEE_PAYER, 5);
        let co_signature = Signature::from([7; 64]).to_string();
        let entry = |s: CollectedSignature| {
            json!({
                "signer": s.signer.to_string(),
                "signature": s.signature.to_string(),
            })
        };
        let pending = |flows: serde_json::Value| {
            json!({
                "signatures": [entry(wallet)], "awaiting": [FEE_PAYER.to_string()],
                "coSign": {"signer": SIGNER.to_string(), "ring": FEE_PAYER.to_string(), "flows": flows},
            })
        };
        let owner = Hash([4; 32]);
        let published = json!([{
            "owner": owner, "asset": FEE_PAYER.to_string(), "debit": u128::MAX.to_string(),
            "chargedOutflow": "11", "exiting": "12", "deposited": "13", "withdrawn": "14",
        }]);
        let sent = json!({
            "signature": payer.signature.to_string(), "signatures": [entry(wallet), entry(payer)],
            "coSignature": co_signature,
        });
        let confirmed = json!({"signature": payer.signature.to_string(), "slot": u64::MAX, "coSignature": co_signature});
        let failed = json!({"reason": "expired", "coSignature": null});
        for (i, (status, phase)) in [
            ("awaitingSignature", pending(json!(null))),
            ("awaitingSignature", pending(json!([]))),
            ("awaitingSignature", pending(published)),
            ("sent", sent),
            ("confirmed", confirmed),
            ("failed", failed),
        ]
        .into_iter()
        .enumerate()
        {
            let id = RelayId([i as u8; 32].into());
            let original = json!({"message": bytes, "lastValidBlockHeight": 91, "state": phase});
            sql::Query::new(
                "INSERT INTO relay_relays(relay_id,status,state,revision) VALUES($1,$2,$3,0)",
                vec![
                    sql::bytes(&id.0 .0),
                    status.into(),
                    original.to_string().into(),
                ],
            )
            .execute(db)
            .await
            .expect("insert stored row");
            let row = relays.get(&id).await.expect("decode").expect("row");
            assert_eq!(row.record.state.status(), status);
            if let RelayState::Sent(attempt) = &row.record.state {
                assert_eq!(attempt.signature, payer.signature);
                assert_eq!(attempt.signatures, [wallet, payer]);
            }
            let Value::String(Some(encoded)) = state(&row.record).expect("encode") else {
                panic!("expected a text column")
            };
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&encoded).expect("json"),
                original
            );
            let wrong_status = if status == "sent" {
                "confirmed"
            } else {
                "sent"
            };
            sql::Query::new(
                "UPDATE relay_relays SET status=$2 WHERE relay_id=$1",
                vec![sql::bytes(&id.0 .0), wrong_status.into()],
            )
            .execute(db)
            .await
            .expect("change status");
            let refusal = relays.get(&id).await.err().expect("refused");
            assert_eq!(
                refusal.to_string(),
                "Custom Error: relay_relays state is corrupt"
            );
        }
    }

    #[tokio::test]
    async fn pending_query_is_bounded() {
        let store = Store::in_memory().await.expect("store");
        let relays = RelayStore::new(store.connection());
        let message = compile_message(
            &FEE_PAYER,
            &[],
            Default::default(),
            ComputeBudgetConfig::new(1),
        )
        .expect("message");
        let total = PENDING_PAGE_LEN + 5;
        for index in 0..total {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
            let id = RelayId(bytes.into());
            let record = RelayRecord {
                message: message.clone(),
                last_valid_block_height: 1,
                state: awaiting(&[SIGNER]),
            };
            assert!(relays.insert(&id, &record).await.expect("insert"));
        }
        let pending = relays
            .pending_page(PendingStatus::AwaitingSignature, None)
            .await
            .expect("pending");
        assert_eq!(pending.len(), PENDING_PAGE_LEN);
        let rest = relays
            .pending_page(PendingStatus::AwaitingSignature, pending.last())
            .await
            .expect("rest");
        assert_eq!(rest.len(), 5);
    }
}
