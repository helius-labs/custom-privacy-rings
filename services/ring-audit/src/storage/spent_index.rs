//! A ring's durable projection, what its auditor opened and the frames it could not read.
//!
//! The lease holder writes it, each commit fenced by the lease. Every replica reads it from one
//! snapshot, so a load never pairs a newer checkpoint with an older spend.

use custom_ring_interface::REGISTER_KEY_CIPHERTEXT_LEN;
use sea_orm::{
    AccessMode, ConnectionTrait, DatabaseBackend, DatabaseConnection, DatabaseTransaction, DbErr,
    IsolationLevel, QueryResult, TransactionTrait, Value,
};
use sha2::Sha256;
use solana_address::Address;
use solana_signature::Signature;
use spr_indexer_api::{Context, PaginationToken};
use spr_keypair::X25519Keypair;
use zolana_ring_client::{history::HistoryPosition, KnownUtxo, UtxoOwner};

use crate::{
    frame_repairs::RepairAttempt,
    owner_notes::{IndexTags, OwnerUtxoWrites},
    projection_lease::ProjectionLease,
    row_cipher::RowCipher,
    spend_machine::{SpendRow, SpendState},
    tracking::{HeldEnrollment, TrackingCursor},
    utxos::{CreatedIn, LateOwner, PageDelta, StoredUtxo, MAX_LATE_OWNERS},
};
use ring_service_core::{clock::Clock, sql};

const PROJECTION_CIPHER_INFO: &[u8] = b"zolana/ring-rpc-note-seal";
const UTXO_BODY_LEN: usize =
    32 + 1 + 32 + 32 + 1 + 32 + 8 + 32 + 1 + 32 + 32 + 2 + 1 + 8 + 64 + 2 + 4 + 8 + 1 + 32;

/// A stolen database decrypts no row.
pub(crate) struct ProjectionCipher {
    cipher: RowCipher,
    ring: Address,
    pub(crate) tags: IndexTags,
}

/// The durable resume point, the history slot moves only at a terminal page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Checkpoint {
    pub position: HistoryPosition,
    pub through: Context,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct LoadedProjection {
    pub spends: LoadedSpends,
    pub tracking_cursor: TrackingCursor,
    /// The snapshot's revision, every row the load read was written at or below it.
    pub revision: i64,
}

/// No note or spend row, the bounded mirror fills from lookups.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct LoadedSpends {
    pub checkpoint: Checkpoint,
    pub first_unread: Option<CreatedIn>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct CommittedPage {
    pub revision: i64,
    pub first_unread: Option<CreatedIn>,
}

pub(crate) async fn first_unread(
    connection: &impl ConnectionTrait,
    ring: Address,
) -> Result<Option<CreatedIn>, DbErr> {
    sql::Query::new(
        "SELECT slot,tx_signature,event_index FROM spend_unread_frames WHERE ring=$1 \
         ORDER BY slot,tx_signature,event_index LIMIT 1",
        vec![sql::bytes(ring.as_ref())],
    )
    .one(connection)
    .await?
    .as_ref()
    .map(read_frame)
    .transpose()
}

impl ProjectionCipher {
    pub(crate) fn derive(auditor: &X25519Keypair, ring: Address) -> Result<Self, DbErr> {
        let mut key = zeroize::Zeroizing::new([0u8; 32]);
        hkdf::Hkdf::<Sha256>::new(None, auditor.secret_bytes().as_slice())
            .expand(PROJECTION_CIPHER_INFO, key.as_mut_slice())
            .map_err(|_| DbErr::Custom("projection cipher key is unusable".into()))?;
        Ok(Self {
            cipher: RowCipher::new(&key),
            ring,
            tags: IndexTags::derive(auditor, ring),
        })
    }

    pub(crate) fn encrypt(&self, row_key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, DbErr> {
        self.cipher
            .encrypt(&self.aad(row_key), plaintext)
            .map_err(|_| DbErr::Custom("utxo row failed to encrypt".into()))
    }

    pub(crate) fn decrypt(&self, row_key: &[u8; 32], ciphertext: &[u8]) -> Result<Vec<u8>, DbErr> {
        self.cipher
            .decrypt(&self.aad(row_key), ciphertext)
            .map_err(|_| DbErr::Custom("utxo row does not decrypt under the auditor key".into()))
    }

    /// A row moved to another ring or key fails to decrypt.
    fn aad(&self, row_key: &[u8; 32]) -> Vec<u8> {
        [self.ring.as_ref(), row_key.as_slice()].concat()
    }
}

fn take_chunk<const N: usize>(rest: &mut &[u8], error: &'static str) -> Result<[u8; N], DbErr> {
    let (head, tail) = rest
        .split_first_chunk::<N>()
        .ok_or_else(|| DbErr::Custom(error.into()))?;
    *rest = tail;
    Ok(*head)
}

pub(crate) fn utxo_body(stored: &StoredUtxo) -> Vec<u8> {
    let utxo = &stored.utxo;
    // The data fields hold the record's proven hashes under either owner kind.
    let (owner_kind, nullifier_pk) = match utxo.owner {
        UtxoOwner::Keyed { nullifier_pk } => (0, nullifier_pk),
        UtxoOwner::Unresolved => (1, [0; 32]),
    };
    let data = utxo.data_hash.zip(utxo.ring_data_hash);
    let mint = utxo.mint.map_or([0; 32], |mint| mint.to_bytes());
    let nullifier = stored.nullifier.unwrap_or_default();
    let (data_hash, ring_data_hash) = data.unwrap_or_default();
    [
        utxo.owner_key.as_slice(),
        &[owner_kind],
        &nullifier_pk,
        &utxo.asset,
        &[u8::from(utxo.mint.is_some())],
        &mint,
        &utxo.amount.to_be_bytes(),
        &utxo.blinding,
        &[u8::from(data.is_some())],
        &data_hash,
        &ring_data_hash,
        &utxo.tree_id.to_be_bytes(),
        &[u8::from(stored.ring_utxo)],
        &stored.created_in.slot.to_be_bytes(),
        stored.created_in.tx_signature.as_ref(),
        &stored.created_in.event_index.to_be_bytes(),
        &stored.slot_index.to_be_bytes(),
        &stored.leaf_index.to_be_bytes(),
        &[u8::from(stored.nullifier.is_some())],
        &nullifier,
    ]
    .concat()
}

pub(crate) fn utxo_from_body(body: &[u8]) -> Result<StoredUtxo, DbErr> {
    const MALFORMED: &str = "utxo body has another layout";
    if body.len() != UTXO_BODY_LEN {
        return Err(DbErr::Custom(MALFORMED.into()));
    }
    let mut rest = body;
    let owner_key = take_chunk::<32>(&mut rest, MALFORMED)?;
    let owner_kind = take_chunk::<1>(&mut rest, MALFORMED)?[0];
    let owner_field = take_chunk::<32>(&mut rest, MALFORMED)?;
    let asset = take_chunk::<32>(&mut rest, MALFORMED)?;
    let has_mint = take_chunk::<1>(&mut rest, MALFORMED)?[0] == 1;
    let mint_bytes = take_chunk::<32>(&mut rest, MALFORMED)?;
    let amount = u64::from_be_bytes(take_chunk::<8>(&mut rest, MALFORMED)?);
    let blinding = take_chunk::<32>(&mut rest, MALFORMED)?;
    let has_data = take_chunk::<1>(&mut rest, MALFORMED)?[0] == 1;
    let data_hash = take_chunk::<32>(&mut rest, MALFORMED)?;
    let ring_data_hash = take_chunk::<32>(&mut rest, MALFORMED)?;
    let owner = match owner_kind {
        0 => UtxoOwner::Keyed {
            nullifier_pk: owner_field,
        },
        1 if owner_field == [0; 32] => UtxoOwner::Unresolved,
        _ => return Err(DbErr::Custom(MALFORMED.into())),
    };
    let tree_id = u16::from_be_bytes(take_chunk::<2>(&mut rest, MALFORMED)?);
    let ring_utxo = take_chunk::<1>(&mut rest, MALFORMED)?[0] == 1;
    let slot = u64::from_be_bytes(take_chunk::<8>(&mut rest, MALFORMED)?);
    let tx_signature = Signature::from(take_chunk::<64>(&mut rest, MALFORMED)?);
    let event_index = u16::from_be_bytes(take_chunk::<2>(&mut rest, MALFORMED)?);
    let slot_index = u32::from_be_bytes(take_chunk::<4>(&mut rest, MALFORMED)?);
    let leaf_index = u64::from_be_bytes(take_chunk::<8>(&mut rest, MALFORMED)?);
    let has_nullifier = take_chunk::<1>(&mut rest, MALFORMED)?[0] == 1;
    let nullifier = take_chunk::<32>(&mut rest, MALFORMED)?;
    Ok(StoredUtxo {
        utxo: KnownUtxo {
            owner_key,
            owner,
            asset,
            mint: has_mint.then(|| Address::new_from_array(mint_bytes)),
            amount,
            blinding,
            data_hash: has_data.then_some(data_hash),
            ring_data_hash: has_data.then_some(ring_data_hash),
            tree_id,
        },
        created_in: CreatedIn {
            slot,
            tx_signature,
            event_index,
        },
        slot_index,
        leaf_index,
        ring_utxo,
        nullifier: has_nullifier.then_some(nullifier),
    })
}

pub(crate) fn state_name(state: SpendState) -> &'static str {
    match state {
        SpendState::Observed => "observed",
        SpendState::Padding => "padding",
        SpendState::Resolved { .. } => "resolved",
        SpendState::Unclassified => "unclassified",
    }
}

fn parse_spend_state(name: &str, link: Option<[u8; 32]>) -> Result<SpendState, DbErr> {
    match (name, link) {
        ("observed", None) => Ok(SpendState::Observed),
        ("padding", None) => Ok(SpendState::Padding),
        ("resolved", Some(utxo)) => Ok(SpendState::Resolved { utxo }),
        ("unclassified", None) => Ok(SpendState::Unclassified),
        _ => Err(DbErr::Custom(format!("unknown spend state {name}"))),
    }
}

fn state_link(state: SpendState) -> Option<[u8; 32]> {
    match state {
        SpendState::Resolved { utxo } => Some(utxo),
        SpendState::Unclassified | SpendState::Observed | SpendState::Padding => None,
    }
}

fn frame_values(ring: &Address, frame: &CreatedIn) -> Result<Vec<Value>, DbErr> {
    Ok(vec![
        sql::bytes(ring.as_ref()),
        sql::integer(frame.slot)?,
        sql::bytes(frame.tx_signature.as_ref()),
        i32::from(frame.event_index).into(),
    ])
}

pub(crate) fn read_frame(row: &QueryResult) -> Result<CreatedIn, DbErr> {
    Ok(CreatedIn {
        slot: sql::read_integer(row, "slot")?,
        tx_signature: Signature::from(sql::read_bytes::<64>(row, "tx_signature")?),
        event_index: u16::try_from(row.try_get::<i32>("", "event_index")?)
            .map_err(|_| DbErr::Custom("spend event index out of range".into()))?,
    })
}

pub(crate) fn read_repair_attempt(row: &QueryResult) -> Result<RepairAttempt, DbErr> {
    Ok(RepairAttempt {
        attempts: u32::try_from(sql::read_integer(row, "attempts")?)
            .map_err(|_| DbErr::Custom("repair attempts out of range".into()))?,
        retry_after: sql::read_integer(row, "retry_after")?,
    })
}

fn position_values(position: &HistoryPosition) -> Result<[Value; 2], DbErr> {
    Ok([
        position
            .checkpoint()
            .map(sql::integer)
            .transpose()?
            .unwrap_or(Value::BigInt(None)),
        Value::String(position.token().map(|token| Box::new(token.to_string()))),
    ])
}

/// A token resumes inside a slot, `after_slot` alone resumes past a terminal page.
fn read_position(row: &QueryResult) -> Result<HistoryPosition, DbErr> {
    Ok(match row.try_get::<Option<String>>("", "token")? {
        Some(token) => HistoryPosition::resume(
            token
                .parse::<PaginationToken>()
                .map_err(|_| DbErr::Custom("checkpoint token does not parse".into()))?,
        ),
        None => sql::read_optional_integer(row, "after_slot")?
            .map_or_else(HistoryPosition::default, HistoryPosition::after_slot),
    })
}

/// The one layout of a sealed enrollment, the seal last.
fn enrollment_body(held: &HeldEnrollment) -> Vec<u8> {
    [
        held.owner_key.as_slice(),
        &held.owner_hash,
        &held.member,
        &held.nullifier_pk,
        &held.list_tag,
        &held.eph_u,
        &held.list_key,
        &held.ciphertext,
    ]
    .concat()
}

fn enrollment_from_body(body: &[u8]) -> Result<HeldEnrollment, DbErr> {
    const MALFORMED: &str = "enrollment body has another layout";
    let mut rest = body;
    let owner_key = take_chunk::<32>(&mut rest, MALFORMED)?;
    let owner_hash = take_chunk::<32>(&mut rest, MALFORMED)?;
    let member = take_chunk::<32>(&mut rest, MALFORMED)?;
    let nullifier_pk = take_chunk::<32>(&mut rest, MALFORMED)?;
    let list_tag = take_chunk::<32>(&mut rest, MALFORMED)?;
    let eph_u = take_chunk::<32>(&mut rest, MALFORMED)?;
    let list_key = take_chunk::<32>(&mut rest, MALFORMED)?;
    let ciphertext: [u8; REGISTER_KEY_CIPHERTEXT_LEN] = rest
        .try_into()
        .map_err(|_| DbErr::Custom(MALFORMED.into()))?;
    Ok(HeldEnrollment {
        owner_key,
        owner_hash,
        member,
        nullifier_pk,
        list_tag,
        eph_u,
        ciphertext,
        list_key,
    })
}

/// The lease holder's writes, each transaction fenced by the lease before its first row.
pub(crate) struct ProjectionWriter<'a> {
    pub db: &'a DatabaseConnection,
    pub ring: Address,
    pub cipher: &'a ProjectionCipher,
    pub lease: ProjectionLease,
    pub clock: Clock,
}

impl ProjectionWriter<'_> {
    /// The revision row lock orders the writer's transactions, so a follower that read revision
    /// `r` holds every row written at or below it.
    async fn begin(&self) -> Result<(DatabaseTransaction, i64), DbErr> {
        let now = self
            .clock
            .now()
            .map_err(|_| DbErr::Custom("the clock is unreadable".into()))?;
        let transaction = self.db.begin().await?;
        self.lease.fence(&transaction, now).await?;
        sql::Query::new(
            "INSERT INTO projection_revisions(ring,revision) VALUES($1,1) ON CONFLICT(ring) \
             DO UPDATE SET revision=projection_revisions.revision+1",
            vec![self.ring_value()],
        )
        .execute(&transaction)
        .await?;
        let revision = read_revision(&transaction, &self.ring).await?;
        Ok((transaction, revision))
    }

    fn ring_value(&self) -> Value {
        sql::bytes(self.ring.as_ref())
    }

    pub(crate) async fn commit_page(&self, delta: &PageDelta) -> Result<CommittedPage, DbErr> {
        let Self { ring, cipher, .. } = self;
        let (transaction, revision) = self.begin().await?;
        for (commitment, utxo) in delta.utxos() {
            let ciphertext = cipher.encrypt(commitment, &utxo_body(utxo))?;
            let nullifier_tag = utxo
                .nullifier
                .map(|nullifier| cipher.tags.nullifier_tag(&nullifier))
                .transpose()?;
            sql::Query::new(
                "INSERT INTO finalized_notes(ring,commitment,sealed,nullifier_tag,revision) \
                 VALUES($1,$2,$3,$4,$5) ON CONFLICT(ring,commitment) DO UPDATE SET \
                 sealed=excluded.sealed,nullifier_tag=excluded.nullifier_tag, \
                 revision=excluded.revision",
                vec![
                    self.ring_value(),
                    sql::bytes(commitment),
                    ciphertext.into(),
                    Value::Bytes(nullifier_tag.map(|tag| Box::new(tag.to_vec()))),
                    revision.into(),
                ],
            )
            .execute(&transaction)
            .await?;
        }
        for row in delta.rows() {
            let link = state_link(row.state)
                .map(|utxo| cipher.encrypt(&row.nullifier, &utxo))
                .transpose()?;
            let mut values = vec![self.ring_value(), sql::bytes(&row.nullifier)];
            values.extend([
                sql::integer(row.frame.slot)?,
                sql::bytes(row.frame.tx_signature.as_ref()),
                i32::from(row.frame.event_index).into(),
                i32::from(row.position).into(),
                state_name(row.state).into(),
                Value::Bytes(link.map(Box::new)),
                revision.into(),
            ]);
            sql::Query::new(
                "INSERT INTO finalized_spent_nullifiers(ring,nullifier,slot,tx_signature, \
                 event_index,position,state,sealed_note,revision) \
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(ring,nullifier) DO UPDATE SET \
                 state=excluded.state,sealed_note=excluded.sealed_note, \
                 revision=excluded.revision",
                values,
            )
            .execute(&transaction)
            .await?;
        }
        for fault in delta.faults() {
            let mut values = frame_values(ring, &fault.frame)?;
            values.push(sql::bytes(&fault.nullifier));
            sql::Query::new(
                "INSERT INTO spend_integrity_faults(ring,slot,tx_signature,event_index, \
                 nullifier) VALUES($1,$2,$3,$4,$5) \
                 ON CONFLICT(ring,nullifier,tx_signature,event_index) DO NOTHING",
                values,
            )
            .execute(&transaction)
            .await?;
        }
        for frame in delta.read_frames() {
            sql::Query::new(
                "DELETE FROM spend_unread_frames WHERE ring=$1 AND tx_signature=$2 \
                 AND event_index=$3",
                vec![
                    self.ring_value(),
                    sql::bytes(frame.tx_signature.as_ref()),
                    i32::from(frame.event_index).into(),
                ],
            )
            .execute(&transaction)
            .await?;
        }
        // A frame unread again keeps its attempt count, the repair schedule owns it.
        for frame in delta.unread_frames() {
            sql::Query::new(
                "INSERT INTO spend_unread_frames(ring,slot,tx_signature,event_index) \
                 VALUES($1,$2,$3,$4) ON CONFLICT(ring,tx_signature,event_index) DO NOTHING",
                frame_values(ring, frame)?,
            )
            .execute(&transaction)
            .await?;
        }
        OwnerUtxoWrites {
            ring: *ring,
            cipher,
            delta,
        }
        .write(&transaction)
        .await?;
        if let Some(checkpoint) = delta.checkpoint() {
            let [after_slot, token] = position_values(&checkpoint.position)?;
            sql::Query::new(
                "INSERT INTO spend_checkpoints(ring,after_slot,token,through_slot,block_time) \
                 VALUES($1,$2,$3,$4,$5) ON CONFLICT(ring) DO UPDATE SET \
                 after_slot=excluded.after_slot,token=excluded.token, \
                 through_slot=excluded.through_slot,block_time=excluded.block_time",
                vec![
                    self.ring_value(),
                    after_slot,
                    token,
                    sql::integer(checkpoint.through.slot)?,
                    checkpoint.through.block_time.into(),
                ],
            )
            .execute(&transaction)
            .await?;
        }
        let first_unread = first_unread(&transaction, *ring).await?;
        transaction.commit().await?;
        Ok(CommittedPage {
            revision,
            first_unread,
        })
    }

    /// A page's enrollments and the tracking cursor past it commit together.
    pub(crate) async fn commit_enrollments(
        &self,
        enrollments: &[HeldEnrollment],
        cursor: TrackingCursor,
    ) -> Result<(), DbErr> {
        let (transaction, revision) = self.begin().await?;
        for enrollment in enrollments {
            let member = enrollment.member();
            let ciphertext = self.cipher.encrypt(&member, &enrollment_body(enrollment))?;
            let inserted = sql::Query::new(
                "INSERT INTO held_enrollments(ring,member,sealed,owner_hash_tag,list_key_tag, \
                 revision) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(ring,member) DO NOTHING",
                vec![
                    self.ring_value(),
                    sql::bytes(&member),
                    ciphertext.into(),
                    sql::bytes(&self.cipher.tags.owner_hash_tag(&enrollment.owner_hash)?),
                    sql::bytes(&self.cipher.tags.list_key_tag(&enrollment.list_key)?),
                    revision.into(),
                ],
            )
            .execute(&transaction)
            .await?;
            if inserted != 0 {
                sql::Query::new(
                    "INSERT INTO pending_derivations(ring,member) VALUES($1,$2) \
                     ON CONFLICT(ring,member) DO NOTHING",
                    vec![self.ring_value(), sql::bytes(&member)],
                )
                .execute(&transaction)
                .await?;
            }
        }
        sql::Query::new(
            "INSERT INTO tracking_cursors(ring,next_leaf) VALUES($1,$2) \
             ON CONFLICT(ring) DO UPDATE SET next_leaf=excluded.next_leaf",
            vec![self.ring_value(), sql::integer(cursor.next_leaf())?],
        )
        .execute(&transaction)
        .await?;
        transaction.commit().await
    }

    pub(crate) async fn pending_owners(&self) -> Result<Vec<LateOwner>, DbErr> {
        sql::Query::new(
            "SELECT e.member,e.sealed,p.after_tag FROM held_enrollments e JOIN \
             pending_derivations p ON e.ring=p.ring AND e.member=p.member WHERE e.ring=$1 \
             ORDER BY e.member LIMIT $2",
            vec![self.ring_value(), sql::count(MAX_LATE_OWNERS)?],
        )
        .all(self.db)
        .await?
        .iter()
        .map(|row| {
            let resume = row
                .try_get::<Option<Vec<u8>>>("", "after_tag")?
                .map(<[u8; 32]>::try_from)
                .transpose()
                .map_err(|_| DbErr::Custom("resume tag has another length".into()))?;
            Ok(LateOwner {
                owner: read_enrollment(row, self.cipher)?.owner_key,
                resume,
            })
        })
        .collect()
    }

    pub(crate) async fn record_attempts(
        &self,
        attempts: &[(CreatedIn, RepairAttempt)],
    ) -> Result<(), DbErr> {
        let (transaction, _) = self.begin().await?;
        for (frame, attempt) in attempts {
            sql::Query::new(
                "UPDATE spend_unread_frames SET attempts=$1,retry_after=$2 WHERE ring=$3 \
                 AND tx_signature=$4 AND event_index=$5",
                vec![
                    i64::from(attempt.attempts).into(),
                    sql::integer(attempt.retry_after)?,
                    self.ring_value(),
                    sql::bytes(frame.tx_signature.as_ref()),
                    i32::from(frame.event_index).into(),
                ],
            )
            .execute(&transaction)
            .await?;
        }
        transaction.commit().await
    }
}

/// Reads one ring's resume state from one snapshot, a commit between two reads shows in neither.
#[must_use]
pub(crate) struct LoadSpends<'a> {
    pub db: &'a DatabaseConnection,
    pub ring: Address,
}

impl LoadSpends<'_> {
    pub(crate) async fn load(self) -> Result<LoadedProjection, DbErr> {
        let snapshot = read_snapshot(self.db).await?;
        let loaded = self.read(&snapshot).await?;
        snapshot.commit().await?;
        Ok(loaded)
    }

    async fn read(&self, snapshot: &DatabaseTransaction) -> Result<LoadedProjection, DbErr> {
        let ring = &self.ring;
        let query = |select: &str| sql::Query::new(select, vec![sql::bytes(ring.as_ref())]);
        let mut loaded = LoadedProjection {
            revision: read_revision(snapshot, ring).await?,
            ..LoadedProjection::default()
        };
        loaded.spends.first_unread = first_unread(snapshot, *ring).await?;
        if let Some(row) = query(
            "SELECT after_slot,token,through_slot,block_time FROM spend_checkpoints \
             WHERE ring=$1",
        )
        .one(snapshot)
        .await?
        {
            loaded.spends.checkpoint = Checkpoint {
                position: read_position(&row)?,
                through: Context {
                    slot: sql::read_integer(&row, "through_slot")?,
                    block_time: row.try_get("", "block_time")?,
                },
            };
        }
        if let Some(row) = query("SELECT next_leaf FROM tracking_cursors WHERE ring=$1")
            .one(snapshot)
            .await?
        {
            loaded.tracking_cursor = TrackingCursor::stored(sql::read_integer(&row, "next_leaf")?)
                .ok_or_else(|| DbErr::Custom("tracking cursor names the sentinel".into()))?;
        }
        Ok(loaded)
    }
}

pub(crate) const UTXO_COLUMNS: &str = "commitment,sealed";
pub(crate) const ENROLLMENT_COLUMNS: &str = "member,sealed";

/// One enrollment row selected with `ENROLLMENT_COLUMNS`, its body bound to its member.
pub(crate) fn read_enrollment(
    row: &QueryResult,
    cipher: &ProjectionCipher,
) -> Result<HeldEnrollment, DbErr> {
    let member: [u8; 32] = sql::read_bytes(row, "member")?;
    let body = cipher.decrypt(&member, &row.try_get::<Vec<u8>>("", "sealed")?)?;
    let enrollment = enrollment_from_body(&body)?;
    if enrollment.member() != member {
        return Err(DbErr::Custom("enrollment row names another member".into()));
    }
    Ok(enrollment)
}
pub(crate) const ROW_COLUMNS: &str =
    "nullifier,slot,tx_signature,event_index,position,state,sealed_note";

/// One UTXO row selected with `UTXO_COLUMNS`.
pub(crate) fn read_utxo(
    row: &QueryResult,
    cipher: &ProjectionCipher,
) -> Result<([u8; 32], StoredUtxo), DbErr> {
    let commitment: [u8; 32] = sql::read_bytes(row, "commitment")?;
    let body = cipher.decrypt(&commitment, &row.try_get::<Vec<u8>>("", "sealed")?)?;
    Ok((commitment, utxo_from_body(&body)?))
}

/// One spend row selected with `ROW_COLUMNS`, its resolved UTXO link decrypted under the cipher.
pub(crate) fn read_spend_row(
    row: &QueryResult,
    cipher: &ProjectionCipher,
) -> Result<SpendRow, DbErr> {
    let nullifier: [u8; 32] = sql::read_bytes(row, "nullifier")?;
    let link = row
        .try_get::<Option<Vec<u8>>>("", "sealed_note")?
        .map(|ciphertext| {
            let decrypted = cipher.decrypt(&nullifier, &ciphertext)?;
            <[u8; 32]>::try_from(decrypted)
                .map_err(|_| DbErr::Custom("spend link has another length".into()))
        })
        .transpose()?;
    Ok(SpendRow {
        nullifier,
        frame: read_frame(row)?,
        position: u16::try_from(row.try_get::<i32>("", "position")?)
            .map_err(|_| DbErr::Custom("spend position out of range".into()))?,
        state: parse_spend_state(&row.try_get::<String>("", "state")?, link)?,
    })
}

/// Zero before the ring's first commit.
pub(crate) async fn read_revision(db: &impl ConnectionTrait, ring: &Address) -> Result<i64, DbErr> {
    let row = sql::Query::new(
        "SELECT revision FROM projection_revisions WHERE ring=$1",
        vec![sql::bytes(ring.as_ref())],
    )
    .one(db)
    .await?;
    row.map_or(Ok(0), |row| row.try_get("", "revision"))
}

/// Postgres pins one snapshot for the transaction, a SQLite read transaction pins it at its
/// first read.
pub(crate) async fn read_snapshot(db: &DatabaseConnection) -> Result<DatabaseTransaction, DbErr> {
    match db.get_database_backend() {
        DatabaseBackend::Postgres => {
            db.begin_with_config(
                Some(IsolationLevel::RepeatableRead),
                Some(AccessMode::ReadOnly),
            )
            .await
        }
        DatabaseBackend::Sqlite | DatabaseBackend::MySql => db.begin().await,
    }
}

#[cfg(test)]
#[path = "projection_tests.rs"]
mod projection_tests;
