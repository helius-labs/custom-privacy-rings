//! The statement builder and the column codecs every storage module shares.

use sea_orm::{ConnectionTrait, DbErr, QueryResult, Statement, Value};
use solana_address::Address;

/// Keys bound into one statement, under every backend's parameter ceiling.
pub const KEYS_PER_STATEMENT: usize = 256;

/// Built for the backend of the connection that runs it.
#[must_use]
pub struct Query {
    sql: String,
    values: Vec<Value>,
}

impl Query {
    pub fn new(sql: impl Into<String>, values: Vec<Value>) -> Self {
        Self {
            sql: sql.into(),
            values,
        }
    }

    pub async fn execute(self, conn: &impl ConnectionTrait) -> Result<u64, DbErr> {
        Ok(conn.execute(self.statement(conn)).await?.rows_affected())
    }

    pub async fn one(self, conn: &impl ConnectionTrait) -> Result<Option<QueryResult>, DbErr> {
        conn.query_one(self.statement(conn)).await
    }

    pub async fn all(self, conn: &impl ConnectionTrait) -> Result<Vec<QueryResult>, DbErr> {
        conn.query_all(self.statement(conn)).await
    }

    pub fn statement(self, conn: &impl ConnectionTrait) -> Statement {
        statement(conn, self.sql, self.values)
    }
}

#[must_use]
pub struct Chunks<'a, T> {
    items: &'a [T],
    size: usize,
}

impl<'a, T> Chunks<'a, T> {
    pub const fn new(items: &'a [T]) -> Self {
        Self {
            items,
            size: KEYS_PER_STATEMENT,
        }
    }

    pub const fn with_size(mut self, size: usize) -> Self {
        self.size = if size == 0 { 1 } else { size };
        self
    }

    pub async fn query_all<C, F>(self, conn: &C, mut build: F) -> Result<Vec<QueryResult>, DbErr>
    where
        C: ConnectionTrait,
        F: FnMut(&'a [T]) -> Result<Query, DbErr>,
    {
        let mut rows = Vec::new();
        for chunk in self.items.chunks(self.size) {
            rows.extend(build(chunk)?.all(conn).await?);
        }
        Ok(rows)
    }

    pub async fn execute_all<C, F>(self, conn: &C, mut build: F) -> Result<u64, DbErr>
    where
        C: ConnectionTrait,
        F: FnMut(&'a [T]) -> Result<Query, DbErr>,
    {
        let mut affected = 0u64;
        for chunk in self.items.chunks(self.size) {
            affected = affected.saturating_add(build(chunk)?.execute(conn).await?);
        }
        Ok(affected)
    }
}

pub fn statement<C: ConnectionTrait>(
    conn: &C,
    sql: impl Into<String>,
    values: Vec<Value>,
) -> Statement {
    Statement::from_sql_and_values(conn.get_database_backend(), sql, values)
}

pub fn bytes(value: &[u8]) -> Value {
    value.to_vec().into()
}

/// A BIGINT column holds no value past `i64::MAX`.
pub fn integer(value: u64) -> Result<Value, DbErr> {
    i64::try_from(value)
        .map(Value::from)
        .map_err(|_| DbErr::Custom("value exceeds the store integer range".to_owned()))
}

pub fn count(value: usize) -> Result<Value, DbErr> {
    integer(u64::try_from(value).unwrap_or(u64::MAX))
}

/// `$first` onward, NULL for none, an empty list then matches no row.
pub fn placeholders(first: usize, count: usize) -> String {
    match count {
        0 => "NULL".to_owned(),
        _ => (first..first + count)
            .map(|index| format!("${index}"))
            .collect::<Vec<_>>()
            .join(","),
    }
}

pub fn read_bytes<const N: usize>(row: &QueryResult, column: &str) -> Result<[u8; N], DbErr> {
    <[u8; N]>::try_from(row.try_get::<Vec<u8>>("", column)?)
        .map_err(|_| DbErr::Custom(format!("column {column} has another length")))
}

pub fn read_integer(row: &QueryResult, column: &str) -> Result<u64, DbErr> {
    u64::try_from(row.try_get::<i64>("", column)?)
        .map_err(|_| DbErr::Custom(format!("column {column} is negative")))
}

pub fn read_optional_integer(row: &QueryResult, column: &str) -> Result<Option<u64>, DbErr> {
    row.try_get::<Option<i64>>("", column)?
        .map(u64::try_from)
        .transpose()
        .map_err(|_| DbErr::Custom(format!("column {column} is negative")))
}

pub fn read_address(row: &QueryResult, column: &str) -> Result<Address, DbErr> {
    read_bytes(row, column).map(Address::new_from_array)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::Store;

    #[tokio::test]
    async fn chunks_execute_and_query_across_boundaries() {
        let store = Store::in_memory().await.expect("store");
        let ring = [7u8; 32];
        let nonces: Vec<[u8; 32]> = (1u8..=5).map(|byte| [byte; 32]).collect();

        let empty_exec = Chunks::<[u8; 32]>::new(&[])
            .execute_all(store.connection(), |_| {
                unreachable!("empty slice builds no statement")
            })
            .await
            .expect("empty exec");
        assert_eq!(empty_exec, 0);

        let empty_query = Chunks::<[u8; 32]>::new(&[])
            .query_all(store.connection(), |_| {
                unreachable!("empty slice builds no statement")
            })
            .await
            .expect("empty query");
        assert!(empty_query.is_empty());

        let mut insert_sizes = Vec::new();
        let inserted = Chunks::new(&nonces)
            .with_size(2)
            .execute_all(store.connection(), |chunk| {
                insert_sizes.push(chunk.len());
                let mut values = Vec::with_capacity(chunk.len() * 3);
                let mut tuples = Vec::with_capacity(chunk.len());
                for nonce in chunk {
                    let first = values.len() + 1;
                    tuples.push(format!("({})", placeholders(first, 3)));
                    values.push(bytes(&ring));
                    values.push(bytes(nonce));
                    values.push(integer(100)?);
                }
                Ok(Query::new(
                    format!(
                        "INSERT INTO replay_nonces(ring,nonce,signed_at) VALUES {}",
                        tuples.join(",")
                    ),
                    values,
                ))
            })
            .await
            .expect("insert");
        assert_eq!(inserted, 5);
        assert_eq!(insert_sizes, vec![2, 2, 1]);

        let mut select_sizes = Vec::new();
        let rows = Chunks::new(&nonces)
            .with_size(2)
            .query_all(store.connection(), |chunk| {
                select_sizes.push(chunk.len());
                let mut values = Vec::with_capacity(1 + chunk.len());
                values.push(bytes(&ring));
                values.extend(chunk.iter().map(|nonce| bytes(nonce)));
                Ok(Query::new(
                    format!(
                        "SELECT nonce FROM replay_nonces WHERE ring=$1 AND nonce IN ({})",
                        placeholders(2, chunk.len())
                    ),
                    values,
                ))
            })
            .await
            .expect("select");
        assert_eq!(rows.len(), 5);
        assert_eq!(select_sizes, vec![2, 2, 1]);

        let clamped = Chunks::new(&nonces[..2])
            .with_size(0)
            .query_all(store.connection(), |chunk| {
                assert_eq!(chunk.len(), 1);
                Ok(Query::new(
                    "SELECT nonce FROM replay_nonces WHERE ring=$1 AND nonce=$2",
                    vec![bytes(&ring), bytes(&chunk[0])],
                ))
            })
            .await
            .expect("clamped");
        assert_eq!(clamped.len(), 2);
    }
}
