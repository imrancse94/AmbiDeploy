//! API token listing and revocation.

use serde::Serialize;
use sqlx::FromRow;

use crate::{Db, Result};

/// A token's metadata; the token itself is never stored.
#[derive(Debug, Clone, FromRow, Serialize)]
pub struct ApiTokenInfo {
    pub id: String,
    pub user_id: String,
    pub username: String,
    pub name: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub last_used_at: Option<i64>,
}

impl Db {
    /// Tokens of one user, or of everyone when `user_id` is `None`.
    pub async fn list_api_tokens(&self, user_id: Option<&str>) -> Result<Vec<ApiTokenInfo>> {
        Ok(sqlx::query_as(
            "SELECT t.id, t.user_id, u.username, t.name, t.created_at, t.expires_at, t.last_used_at
             FROM api_tokens t JOIN users u ON u.id = t.user_id
             WHERE ?1 IS NULL OR t.user_id = ?1
             ORDER BY t.created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Delete a token; with `owner`, only if it belongs to that user.
    pub async fn delete_api_token(&self, id: &str, owner: Option<&str>) -> Result<bool> {
        Ok(
            sqlx::query("DELETE FROM api_tokens WHERE id = ?1 AND (?2 IS NULL OR user_id = ?2)")
                .bind(id)
                .bind(owner)
                .execute(&self.pool)
                .await?
                .rows_affected()
                == 1,
        )
    }
}
