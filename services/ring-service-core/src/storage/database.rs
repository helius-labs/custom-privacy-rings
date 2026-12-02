use std::time::Duration;

use sea_orm::{
    sea_query::{Expr, Query},
    sqlx::{
        sqlite::{SqliteConnectOptions, SqlitePoolOptions},
        ConnectOptions as _,
    },
    ConnectOptions, ConnectionTrait, Database, DatabaseBackend, DatabaseConnection, DbErr,
    IsolationLevel, RuntimeErr, SqlxSqliteConnector, TransactionTrait,
};
use sea_orm_migration::MigratorTrait;

use sha2::{Digest, Sha256};

use crate::{error::ServiceError, migration::Migrator};

pub const SQLITE_DEFAULT_CONNECTIONS: u32 = 4;
pub const POSTGRES_DEFAULT_CONNECTIONS: u32 = 10;
/// One flush at a time, the rest serve submits and status reads.
#[cfg(any(test, feature = "test-fixtures"))]
pub const STORE_CONNECTIONS: u32 = SQLITE_DEFAULT_CONNECTIONS;
const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(30);
const POOL_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

pub fn default_max_connections(url: &str) -> u32 {
    match url.split_once("://").map(|(scheme, _)| scheme) {
        Some(scheme)
            if scheme.eq_ignore_ascii_case("postgres")
                || scheme.eq_ignore_ascii_case("postgresql") =>
        {
            POSTGRES_DEFAULT_CONNECTIONS
        }
        _ => SQLITE_DEFAULT_CONNECTIONS,
    }
}

/// `replica` survives a restart, `instance` is drawn per open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseHolder {
    pub replica: [u8; 32],
    pub instance: [u8; 16],
}

/// Migrated when opened, clones share one pool.
#[derive(Clone)]
pub struct Store {
    db: DatabaseConnection,
    holder: LeaseHolder,
}

#[derive(Clone)]
pub enum ServiceStore {
    /// `--store-url`, the one store that turns on the parts it gates.
    Durable(Store),
    /// Lost at exit, it turns on nothing.
    Internal(Store),
}

impl Store {
    /// `url` is a `postgres://` or `sqlite://` URL.
    pub async fn open(url: &str, max_connections: u32) -> Result<Self, ServiceError> {
        Ok(Self::new(
            open_database::<Migrator>(url, max_connections).await?,
        ))
    }

    pub async fn in_memory() -> Result<Self, ServiceError> {
        let options = "sqlite::memory:"
            .parse::<SqliteConnectOptions>()
            .map_err(|error| DbErr::Conn(RuntimeErr::SqlxError(error)))?
            .disable_statement_logging();
        // One connection for the process life, each connection to the URL opens another empty database.
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .acquire_timeout(POOL_ACQUIRE_TIMEOUT)
            .connect_with(options)
            .await
            .map_err(|error| DbErr::Conn(RuntimeErr::SqlxError(error)))?;
        let db = SqlxSqliteConnector::from_sqlx_sqlite_pool(pool);
        migrate::<Migrator>(&db).await?;
        Ok(Self::new(db))
    }

    fn new(db: DatabaseConnection) -> Self {
        Self {
            db,
            holder: LeaseHolder {
                replica: rand::random(),
                instance: rand::random(),
            },
        }
    }

    /// A stable name lets a restart take its own lease at once, an unnamed store waits out its expiry.
    #[must_use]
    pub fn with_replica(mut self, name: &str) -> Self {
        self.holder.replica = Sha256::digest(name.as_bytes()).into();
        self
    }

    pub fn connection(&self) -> &DatabaseConnection {
        &self.db
    }

    pub const fn lease_holder(&self) -> LeaseHolder {
        self.holder
    }
}

impl ServiceStore {
    pub async fn internal() -> Result<Self, ServiceError> {
        Store::in_memory().await.map(Self::Internal)
    }

    pub const fn store(&self) -> &Store {
        match self {
            Self::Durable(store) | Self::Internal(store) => store,
        }
    }

    pub const fn durable(&self) -> Option<&Store> {
        match self {
            Self::Durable(store) => Some(store),
            Self::Internal(_) => None,
        }
    }
}

pub async fn open_database<M: MigratorTrait>(
    url: &str,
    max_connections: u32,
) -> Result<DatabaseConnection, DbErr> {
    let mut options = ConnectOptions::new(url);
    options
        .max_connections(max_connections)
        .acquire_timeout(POOL_ACQUIRE_TIMEOUT)
        .sqlx_logging(false)
        .map_sqlx_sqlite_opts(|options| options.busy_timeout(SQLITE_BUSY_TIMEOUT));
    let db = Database::connect(options).await?;
    if db.get_database_backend() == DatabaseBackend::Sqlite {
        enable_wal(&db).await?;
    }
    migrate::<M>(&db).await?;
    Ok(db)
}

async fn enable_wal(db: &DatabaseConnection) -> Result<(), DbErr> {
    let deadline = tokio::time::Instant::now() + SQLITE_BUSY_TIMEOUT;
    loop {
        let mode = sea_orm::sqlx::query_scalar::<_, String>("PRAGMA journal_mode=WAL")
            .fetch_one(db.get_sqlite_connection_pool())
            .await;
        match mode {
            Ok(mode) if mode == "wal" => return Ok(()),
            Ok(_) => {
                return Err(DbErr::Custom(
                    "the service requires a persistent SQLite WAL".into(),
                ))
            }
            Err(sea_orm::SqlxError::Database(error))
                if error.code().as_deref() == Some("5")
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(error) => return Err(DbErr::Conn(RuntimeErr::SqlxError(error))),
        }
    }
}

async fn migrate<M: MigratorTrait>(db: &DatabaseConnection) -> Result<(), DbErr> {
    let transaction = if db.get_database_backend() == DatabaseBackend::Postgres {
        let transaction = db
            .begin_with_config(Some(IsolationLevel::ReadCommitted), None)
            .await?;
        transaction.execute_unprepared(
            "SELECT pg_advisory_xact_lock(hashtext(current_schema()), hashtext('seaql_migrations'))",
        ).await?;
        transaction
    } else {
        M::install(db).await?;
        let transaction = db.begin().await?;
        let mut reserve_writer = Query::delete();
        reserve_writer
            .from_table(M::migration_table_name())
            .and_where(Expr::val(false).into());
        transaction
            .execute(db.get_database_backend().build(&reserve_writer))
            .await?;
        transaction
    };
    M::up(&transaction, None).await?;
    transaction.commit().await
}

fn query_sets_memory_mode(query: &str) -> bool {
    let has_memory = |raw: &str| {
        reqwest::Url::parse(&format!("http://x/?{raw}")).is_ok_and(|parsed| {
            parsed.query_pairs().any(|(k, v)| {
                (k.eq_ignore_ascii_case("mode") && v.eq_ignore_ascii_case("memory"))
                    || (k.eq_ignore_ascii_case("vfs") && v.eq_ignore_ascii_case("memdb"))
            })
        })
    };
    has_memory(query) || (query.contains('#') && has_memory(&query.replace('#', "%23")))
}

pub fn is_memory_url(url: &str) -> bool {
    let mut rest = url;
    let mut stripped = false;
    loop {
        if let Some(after) = rest
            .get(..9)
            .filter(|scheme| scheme.eq_ignore_ascii_case("sqlite://"))
            .map(|_| &rest[9..])
        {
            rest = after;
            stripped = true;
        } else if let Some(after) = rest
            .get(..7)
            .filter(|scheme| scheme.eq_ignore_ascii_case("sqlite:"))
            .map(|_| &rest[7..])
        {
            rest = after;
            stripped = true;
        } else {
            break;
        }
    }
    if !stripped {
        return false;
    }
    let (file, query) = rest.split_once('?').unwrap_or((rest, ""));
    if query_sets_memory_mode(query) {
        return true;
    }
    let decoded_memory = format!("sqlite:{file}")
        .parse::<SqliteConnectOptions>()
        .is_ok_and(|options| {
            let filename = options.get_filename().to_string_lossy();
            filename.is_empty()
                || filename.eq_ignore_ascii_case(":memory:")
                || filename
                    .get(..5)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("file:"))
        });
    matches!(file, "" | ":memory:")
        || file
            .get(..5)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("file:"))
        || decoded_memory
}

#[cfg(any(test, feature = "test-fixtures"))]
pub mod fixture {
    use std::path::PathBuf;

    /// One directory per store, a removal takes the WAL files with the database.
    pub struct StoreDirectory(PathBuf);

    impl StoreDirectory {
        /// `name` is unique among the stores of one test process.
        pub fn new(name: &str) -> Self {
            let directory =
                std::env::temp_dir().join(format!("ring-store-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&directory);
            std::fs::create_dir_all(&directory).expect("store directory");
            Self(directory)
        }

        pub fn url(&self) -> String {
            format!(
                "sqlite://{}?mode=rwc",
                self.0.join("store.sqlite").display()
            )
        }
    }

    impl Drop for StoreDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_internal_store_keeps_one_database_across_acquisitions() {
        let store = Store::in_memory().await.expect("store");
        let writer = store.clone();
        tokio::spawn(async move {
            sql::Query::new(
                "INSERT INTO replay_nonces(ring,nonce,signed_at) VALUES($1,$2,$3)",
                vec![sql::bytes(&[1; 32]), sql::bytes(&[2; 32]), 3_i64.into()],
            )
            .execute(writer.connection())
            .await
            .expect("insert");
        })
        .await
        .expect("writer task");

        let count = tokio::spawn(async move {
            sql::Query::new("SELECT COUNT(*) AS rows FROM replay_nonces", Vec::new())
                .one(store.connection())
                .await
                .expect("select")
                .expect("row")
                .try_get::<i64>("", "rows")
                .expect("count")
        })
        .await
        .expect("reader task");
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn a_durable_store_refuses_temporary_sqlite_databases() {
        for url in [
            "sqlite::memory:",
            "sqlite://file::memory:",
            "sqlite://%3Amemory%3A",
            "sqlite://named?mode=mem%6fry&cache=private",
            "SQLITE::memory:",
            "sqlite://named?MODE=MEMORY",
            "sqlite://",
        ] {
            assert!(Store::open(url, 1).await.is_err(), "{url}");
        }
        for url in [
            "sqlite://%3Amemory%3A",
            "sqlite::mem%6Fry:?mode=rwc",
            "SQLITE::memory:",
            "SQLITE://%3Amemory%3A",
            "Sqlite://named?MODE=MEMORY",
            "sqlite://file:memdb?mode=memory",
            "SQLITE://a:b?MODE=MEMORY",
            "sqlite://sqlite://:memory:",
            "sqlite:sqlite::memory:",
            "sqlite://file:%3Amemory%3A",
            "sqlite://file:db%3Fmode=memory",
            "sqlite://file:db%3Fmode=mem%256fry",
            "sqlite://file:db%3Fmode=memory#frag",
            "sqlite://file::memory:#frag",
            "sqlite://file:///:memory:",
            "sqlite://file:?cache=shared",
            "sqlite://%66ile:db%3Fmode=memory",
            "sqlite://named?%6dode=mem%6fry",
            "sqlite://named?vfs=memdb",
            "sqlite://named?VFS=MEMDB",
            "sqlite://named?vfs=x#&mode=memory",
            "sqlite://named?#&mode=memory",
        ] {
            assert!(is_memory_url(url), "{url}");
        }
        let directory = fixture::StoreDirectory::new("mode=memory");
        assert!(!is_memory_url(&directory.url()));
        Store::open(&directory.url(), 1).await.expect("disk store");
    }

    async fn open_replicas(url: &str) -> Vec<Result<(), ServiceError>> {
        let mut replicas = tokio::task::JoinSet::new();
        for _ in 0..4 {
            let url = url.to_owned();
            replicas.spawn(async move { Store::open(&url, 1).await.map(drop) });
        }
        replicas.join_all().await
    }

    #[tokio::test]
    async fn sqlite_replicas_migrate_the_same_file() {
        let directory = fixture::StoreDirectory::new("concurrent-migrations");
        let url = directory.url();
        for result in open_replicas(&url).await {
            result.expect("first open");
        }
        let store = Store::open(&url, 1).await.expect("store");
        Migrator::down(store.connection(), Some(1))
            .await
            .expect("pending migration");
        let writer = store.connection().begin().await.expect("writer");
        Migrator::up(&writer, None).await.expect("upgrade");
        let readers = open_replicas(&url);
        tokio::pin!(readers);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut readers)
                .await
                .is_err()
        );
        writer.commit().await.expect("commit");
        for result in readers.await {
            result.expect("upgraded replica");
        }
    }

    #[tokio::test]
    #[ignore = "needs RING_RPC_TEST_POSTGRES_URL"]
    async fn postgres_replicas_migrate_one_fresh_schema() {
        let url = std::env::var("RING_RPC_TEST_POSTGRES_URL").expect("postgres url");
        let admin = Database::connect(&url).await.expect("connection");
        let schema = format!("replica_migration_{:x}", rand::random::<u64>());
        admin
            .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
            .await
            .expect("schema");
        let mut url = reqwest::Url::parse(&url).expect("url");
        url.query_pairs_mut().append_pair(
            "options",
            &format!(r"-csearch_path={schema} -cdefault_transaction_isolation=repeatable\ read"),
        );
        let results = open_replicas(url.as_str()).await;
        admin
            .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .expect("cleanup");
        for result in results {
            result.expect("replica");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_fresh_file_migrates_through_a_pool_and_reopens() {
        for attempt in 0..32 {
            let directory = fixture::StoreDirectory::new(&format!("fresh-{attempt}"));
            Store::open(&directory.url(), STORE_CONNECTIONS)
                .await
                .expect("fresh");
            Store::open(&directory.url(), STORE_CONNECTIONS)
                .await
                .expect("restart");
        }
    }

    #[test]
    fn default_max_connections_matches_backend_scheme() {
        assert_eq!(
            default_max_connections("postgres://user:pass@localhost/ring"),
            POSTGRES_DEFAULT_CONNECTIONS
        );
        assert_eq!(
            default_max_connections("postgresql://localhost/ring"),
            POSTGRES_DEFAULT_CONNECTIONS
        );
        assert_eq!(
            default_max_connections("POSTGRES://localhost/ring"),
            POSTGRES_DEFAULT_CONNECTIONS
        );
        assert_eq!(
            default_max_connections("sqlite://ring.sqlite"),
            SQLITE_DEFAULT_CONNECTIONS
        );
    }
}
