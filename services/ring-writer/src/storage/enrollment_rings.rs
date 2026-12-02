use sea_orm::{
    ConnectionTrait, DatabaseBackend, DatabaseConnection, DbErr, IsolationLevel, TransactionTrait,
};
use solana_address::Address;

use crate::{enrollment_applier::EnrollmentRefusal, error::WriterError};
use ring_service_core::sql;

pub(crate) struct EnrollmentRingStore<'a> {
    pub db: &'a DatabaseConnection,
    pub writer: Address,
    pub ring: Address,
    pub max_rings: usize,
}

impl EnrollmentRingStore<'_> {
    pub(crate) async fn insert(&self) -> Result<(), WriterError> {
        let tx = if self.db.get_database_backend() == DatabaseBackend::Postgres {
            let tx = self
                .db
                .begin_with_config(Some(IsolationLevel::ReadCommitted), None)
                .await?;
            sql::Query::new(
                "SELECT pg_advisory_xact_lock(hashtext('enrollment_rings'), hashtext(encode($1, 'hex')))",
                vec![sql::bytes(self.writer.as_ref())],
            ).execute(&tx).await?;
            tx
        } else {
            self.db.begin().await?
        };
        let inserted = sql::Query::new(
            "INSERT INTO enrollment_rings (writer, ring) SELECT $1, $2 \
             WHERE (SELECT COUNT(*) FROM enrollment_rings WHERE writer=$1) < $3 \
             ON CONFLICT(writer, ring) DO NOTHING",
            vec![
                sql::bytes(self.writer.as_ref()),
                sql::bytes(self.ring.as_ref()),
                sql::count(self.max_rings)?,
            ],
        )
        .execute(&tx)
        .await?;
        if inserted == 0 && !self.exists(&tx).await? {
            return Err(EnrollmentRefusal::RingsFull.into());
        }
        tx.commit().await?;
        Ok(())
    }

    pub(crate) async fn contains(&self) -> Result<bool, DbErr> {
        self.exists(self.db).await
    }

    async fn exists(&self, db: &impl ConnectionTrait) -> Result<bool, DbErr> {
        Ok(sql::Query::new(
            "SELECT 1 FROM enrollment_rings WHERE writer=$1 AND ring=$2",
            vec![
                sql::bytes(self.writer.as_ref()),
                sql::bytes(self.ring.as_ref()),
            ],
        )
        .one(db)
        .await?
        .is_some())
    }

    pub(crate) async fn remove(&self) -> Result<(), DbErr> {
        sql::Query::new(
            "DELETE FROM enrollment_rings WHERE writer=$1 AND ring=$2",
            vec![
                sql::bytes(self.writer.as_ref()),
                sql::bytes(self.ring.as_ref()),
            ],
        )
        .execute(self.db)
        .await?;
        Ok(())
    }
}
