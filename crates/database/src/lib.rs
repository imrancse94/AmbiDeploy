//! SQLite persistence for the control plane.
//!
//! Only the core service opens the database. The proxy and worker never do:
//! they receive validated data over authenticated IPC.

use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Pool, Sqlite};

pub mod backups;
mod members;
pub mod models;
pub mod repo;
mod tokens;
mod two_factor;
pub use members::ProjectMember;
mod users;
pub use tokens::ApiTokenInfo;
pub mod notifications;
mod servers;
pub use notifications::NotificationChannel;
pub use servers::RemoteServer;

pub use models::*;

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("database error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

impl DbError {
    /// Map SQLite UNIQUE/FK violations to a domain-level conflict.
    pub fn from_write(e: sqlx::Error, what: &str) -> Self {
        if let sqlx::Error::Database(db) = &e
            && (db.is_unique_violation()
                || db.is_foreign_key_violation()
                || db.is_check_violation())
        {
            return Self::Conflict(format!("{what}: {}", db.message()));
        }
        Self::Sqlx(e)
    }
}

pub type Result<T> = std::result::Result<T, DbError>;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

#[derive(Clone, Debug)]
pub struct Db {
    pub pool: Pool<Sqlite>,
}

impl Db {
    /// Open (creating if needed) the database file with WAL, foreign keys, a
    /// busy timeout and a small bounded pool, then run pending migrations.
    pub async fn open(path: &Path) -> Result<Self> {
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5))
            .statement_cache_capacity(128);
        Self::connect(opts, 4).await
    }

    /// Private in-memory database (tests).
    pub async fn open_in_memory() -> Result<Self> {
        let opts = SqliteConnectOptions::from_str("sqlite::memory:")?.foreign_keys(true);
        // A single connection so every query sees the same in-memory db.
        Self::connect(opts, 1).await
    }

    async fn connect(opts: SqliteConnectOptions, max: u32) -> Result<Self> {
        let pool = SqlitePoolOptions::new()
            .max_connections(max)
            .min_connections(1)
            .acquire_timeout(Duration::from_secs(10))
            .connect_with(opts)
            .await?;
        MIGRATOR.run(&pool).await?;
        Ok(Self { pool })
    }

    /// Consistent online snapshot using `VACUUM INTO` (safe while running).
    pub async fn backup_to(&self, dest: &Path) -> Result<()> {
        let dest = dest.to_string_lossy().to_string();
        sqlx::query("VACUUM INTO ?")
            .bind(dest)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}
