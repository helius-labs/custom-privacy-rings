//! Point reads of a ring's projection, where every miss of the bounded mirror lands.
//!
//! Each read sees committed rows only. The mirror never caches what these return, so a read racing
//! a commit cannot leave a stale entry behind.

use std::borrow::Cow;

use sea_orm::{ConnectionTrait, DatabaseConnection, DbErr, QueryResult, Value};
use solana_address::Address;

use crate::{
    frame_repairs::{RepairAttempt, MAX_REPAIRED_FRAMES},
    spend_machine::SpendRow,
    spent_index::{
        read_enrollment, read_frame, read_repair_attempt, read_spend_row, read_utxo,
        ProjectionCipher, ENROLLMENT_COLUMNS, ROW_COLUMNS, UTXO_COLUMNS,
    },
    tracking::HeldEnrollment,
    utxos::{CreatedIn, StoredUtxo},
};
use ring_service_core::sql;

/// The key an enrollment lookup names, each read through its own column.
#[derive(Clone, Copy, Debug)]
pub(crate) enum EnrollmentKey {
    Member,
    /// Tagged on disk, the column names no list key.
    ListKey,
}

#[must_use]
pub(crate) struct ProjectionReads<'a, C = DatabaseConnection> {
    pub db: &'a C,
    pub ring: Address,
    pub cipher: &'a ProjectionCipher,
}

impl<'a, C> ProjectionReads<'a, C> {
    /// The same ring's reads on `db`, a snapshot then answers every read.
    pub(crate) fn at<'b, T>(&self, db: &'b T) -> ProjectionReads<'b, T>
    where
        'a: 'b,
    {
        ProjectionReads {
            db,
            ring: self.ring,
            cipher: self.cipher,
        }
    }
}

impl<C: ConnectionTrait> ProjectionReads<'_, C> {
    pub(crate) async fn due_repairs(
        &self,
        now: u64,
    ) -> Result<Vec<(CreatedIn, RepairAttempt)>, DbErr> {
        self.ring_query(
            "SELECT slot,tx_signature,event_index,attempts,retry_after FROM spend_unread_frames \
             WHERE ring=$1 AND retry_after<=$2 ORDER BY retry_after,slot,tx_signature,event_index \
             LIMIT $3",
            vec![sql::integer(now)?, sql::count(MAX_REPAIRED_FRAMES)?],
        )
        .all(self.db)
        .await?
        .iter()
        .map(|row| Ok((read_frame(row)?, read_repair_attempt(row)?)))
        .collect()
    }

    pub(crate) async fn utxos(
        &self,
        commitments: &[[u8; 32]],
    ) -> Result<Vec<([u8; 32], StoredUtxo)>, DbErr> {
        let select = format!("SELECT {UTXO_COLUMNS} FROM finalized_notes");
        self.query_keyed_chunks(
            &select,
            "commitment",
            commitments,
            |chunk| Ok(Cow::Borrowed(chunk)),
            |_, row| read_utxo(row, self.cipher),
        )
        .await
    }

    /// A row found by tag counts only when its encrypted body names the asked nullifier.
    pub(crate) async fn utxos_by_nullifier(
        &self,
        nullifiers: &[[u8; 32]],
    ) -> Result<Vec<([u8; 32], StoredUtxo)>, DbErr> {
        let select = format!("SELECT {UTXO_COLUMNS} FROM finalized_notes");
        self.query_keyed_chunks(
            &select,
            "nullifier_tag",
            nullifiers,
            |chunk| {
                chunk
                    .iter()
                    .map(|nullifier| self.cipher.tags.nullifier_tag(nullifier))
                    .collect::<Result<Vec<_>, _>>()
                    .map(Cow::Owned)
            },
            |chunk, row| {
                let (commitment, utxo) = read_utxo(row, self.cipher)?;
                if !utxo
                    .nullifier
                    .is_some_and(|nullifier| chunk.contains(&nullifier))
                {
                    return Err(DbErr::Custom("utxo row names another nullifier".into()));
                }
                Ok((commitment, utxo))
            },
        )
        .await
    }

    pub(crate) async fn rows(&self, nullifiers: &[[u8; 32]]) -> Result<Vec<SpendRow>, DbErr> {
        let select = format!("SELECT {ROW_COLUMNS} FROM finalized_spent_nullifiers");
        self.query_keyed_chunks(
            &select,
            "nullifier",
            nullifiers,
            |chunk| Ok(Cow::Borrowed(chunk)),
            |_, row| read_spend_row(row, self.cipher),
        )
        .await
    }

    /// A row found by a tag counts only when its encrypted body names the asked key.
    pub(crate) async fn enrollments(
        &self,
        key: EnrollmentKey,
        values: &[[u8; 32]],
    ) -> Result<Vec<HeldEnrollment>, DbErr> {
        let tags = &self.cipher.tags;
        let column = match key {
            EnrollmentKey::Member => "member",
            EnrollmentKey::ListKey => "list_key_tag",
        };
        let select = format!("SELECT {ENROLLMENT_COLUMNS} FROM held_enrollments");
        self.query_keyed_chunks(
            &select,
            column,
            values,
            |chunk| match key {
                EnrollmentKey::Member => Ok(Cow::Borrowed(chunk)),
                EnrollmentKey::ListKey => chunk
                    .iter()
                    .map(|value| tags.list_key_tag(value))
                    .collect::<Result<Vec<_>, _>>()
                    .map(Cow::Owned),
            },
            |chunk, row| {
                let enrollment = read_enrollment(row, self.cipher)?;
                if !chunk.contains(&key.extract(&enrollment)) {
                    return Err(DbErr::Custom("enrollment row names another key".into()));
                }
                Ok(enrollment)
            },
        )
        .await
    }

    async fn query_keyed_chunks<'k, T>(
        &self,
        select: &str,
        column: &str,
        keys: &'k [[u8; 32]],
        map_keys: impl Fn(&'k [[u8; 32]]) -> Result<Cow<'k, [[u8; 32]]>, DbErr>,
        decode: impl Fn(&'k [[u8; 32]], &QueryResult) -> Result<T, DbErr>,
    ) -> Result<Vec<T>, DbErr> {
        let mut results = Vec::new();
        for chunk in keys.chunks(sql::KEYS_PER_STATEMENT) {
            let stored = map_keys(chunk)?;
            let rows = self
                .ring_query(
                    &format!(
                        "{select} WHERE ring=$1 AND {column} IN ({})",
                        sql::placeholders(2, stored.len())
                    ),
                    stored.iter().map(|key| sql::bytes(key)).collect(),
                )
                .all(self.db)
                .await?;
            for row in &rows {
                results.push(decode(chunk, row)?);
            }
        }
        Ok(results)
    }

    pub(crate) fn ring_query(&self, query: &str, values: Vec<Value>) -> sql::Query {
        let mut bound = vec![sql::bytes(self.ring.as_ref())];
        bound.extend(values);
        sql::Query::new(query, bound)
    }
}

#[cfg(test)]
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct StoredRows {
    pub utxos: std::collections::BTreeMap<[u8; 32], StoredUtxo>,
    pub rows: std::collections::BTreeMap<[u8; 32], SpendRow>,
    pub unread: std::collections::BTreeMap<CreatedIn, RepairAttempt>,
    pub faults: std::collections::BTreeSet<([u8; 32], CreatedIn)>,
}

#[cfg(test)]
impl<C: ConnectionTrait> ProjectionReads<'_, C> {
    pub(crate) async fn everything(&self) -> Result<StoredRows, DbErr> {
        use crate::spent_index::read_repair_attempt;
        let all = |select: String| self.ring_query(&select, Vec::new()).all(self.db);
        let mut stored = StoredRows::default();
        for row in all(format!(
            "SELECT {UTXO_COLUMNS} FROM finalized_notes WHERE ring=$1"
        ))
        .await?
        {
            let (commitment, utxo) = read_utxo(&row, self.cipher)?;
            stored.utxos.insert(commitment, utxo);
        }
        for row in all(format!(
            "SELECT {ROW_COLUMNS} FROM finalized_spent_nullifiers WHERE ring=$1"
        ))
        .await?
        {
            let row = read_spend_row(&row, self.cipher)?;
            stored.rows.insert(row.nullifier, row);
        }
        for row in all("SELECT slot,tx_signature,event_index,attempts,retry_after FROM spend_unread_frames WHERE ring=$1".into()).await? {
            stored.unread.insert(read_frame(&row)?, read_repair_attempt(&row)?);
        }
        for row in all("SELECT nullifier,slot,tx_signature,event_index FROM spend_integrity_faults WHERE ring=$1".into()).await? {
            stored.faults.insert((sql::read_bytes(&row, "nullifier")?, read_frame(&row)?));
        }
        Ok(stored)
    }
}

impl EnrollmentKey {
    pub(crate) const fn extract(self, enrollment: &HeldEnrollment) -> [u8; 32] {
        match self {
            Self::Member => enrollment.member,
            Self::ListKey => enrollment.list_key,
        }
    }
}
