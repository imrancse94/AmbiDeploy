//! Remote servers and their agents.

use serde::Serialize;
use sqlx::FromRow;

use crate::{Db, DbError, Result, new_id, now};

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct RemoteServer {
    pub id: String,
    pub name: String,
    pub last_seen_at: Option<i64>,
    pub created_at: i64,
    /// JSON reported by the agent.
    pub info: Option<String>,
    #[serde(skip)]
    pub cert_fingerprint: Option<String>,
}

const COLUMNS: &str = "id, name, last_seen_at, created_at, info, cert_fingerprint";

impl Db {
    pub async fn add_remote_server(
        &self,
        name: &str,
        token_hash: &str,
        ttl_secs: i64,
    ) -> Result<String> {
        let id = new_id();
        let t = now();
        sqlx::query(
            "INSERT INTO servers (id, name, kind, created_at, join_token_hash, join_expires_at)
             VALUES (?, ?, 'remote', ?, ?, ?)",
        )
        .bind(&id)
        .bind(name)
        .bind(t)
        .bind(token_hash)
        .bind(t + ttl_secs)
        .execute(&self.pool)
        .await
        .map_err(|e| DbError::from_write(e, "server"))?;
        Ok(id)
    }

    pub async fn list_remote_servers(&self) -> Result<Vec<RemoteServer>> {
        Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM servers WHERE kind = 'remote' ORDER BY name"
        )))
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn delete_remote_server(&self, id: &str) -> Result<bool> {
        Ok(
            sqlx::query("DELETE FROM servers WHERE id = ? AND kind = 'remote'")
                .bind(id)
                .execute(&self.pool)
                .await?
                .rows_affected()
                == 1,
        )
    }

    /// The server waiting for this unexpired join token.
    pub async fn server_for_join_token(&self, token_hash: &str) -> Result<Option<String>> {
        Ok(sqlx::query_scalar(
            "SELECT id FROM servers WHERE join_token_hash = ? AND join_expires_at > ?",
        )
        .bind(token_hash)
        .bind(now())
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Use up the join token. False if someone else already did.
    pub async fn enroll_server(&self, token_hash: &str, fingerprint: &str) -> Result<bool> {
        Ok(sqlx::query(
            "UPDATE servers SET cert_fingerprint = ?, join_token_hash = NULL,
             join_expires_at = NULL, last_seen_at = NULL
             WHERE join_token_hash = ? AND join_expires_at > ?",
        )
        .bind(fingerprint)
        .bind(token_hash)
        .bind(now())
        .execute(&self.pool)
        .await?
        .rows_affected()
            == 1)
    }

    /// The server a client certificate belongs to. First use of a renewed
    /// certificate retires the previous one.
    pub async fn server_for_certificate(&self, fingerprint: &str) -> Result<Option<String>> {
        sqlx::query(
            "UPDATE servers SET cert_fingerprint = next_fingerprint, next_fingerprint = NULL
             WHERE next_fingerprint = ?",
        )
        .bind(fingerprint)
        .execute(&self.pool)
        .await?;
        Ok(
            sqlx::query_scalar("SELECT id FROM servers WHERE cert_fingerprint = ?")
                .bind(fingerprint)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    pub async fn set_next_certificate(&self, id: &str, fingerprint: &str) -> Result<()> {
        sqlx::query("UPDATE servers SET next_fingerprint = ? WHERE id = ?")
            .bind(fingerprint)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn record_heartbeat(&self, id: &str, info: &str) -> Result<()> {
        sqlx::query("UPDATE servers SET last_seen_at = ?, info = ? WHERE id = ?")
            .bind(now())
            .bind(info)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}
