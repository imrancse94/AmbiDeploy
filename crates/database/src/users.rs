//! Account administration.

use crate::{Db, Result, now};

impl Db {
    /// Change the role or disabled flag. Disabling ends the user's sessions.
    pub async fn update_user(&self, id: &str, role: &str, disabled: bool) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE users SET role = ?, disabled = ?, updated_at = ? WHERE id = ?")
            .bind(role)
            .bind(disabled)
            .bind(now())
            .bind(id)
            .execute(&mut *tx)
            .await?;
        if disabled {
            sqlx::query("DELETE FROM sessions WHERE user_id = ?")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Set a password hash and end every session except `keep_session`.
    /// `revoke_tokens` also deletes the user's API tokens.
    pub async fn set_password(
        &self,
        id: &str,
        password_hash: &str,
        keep_session: &str,
        revoke_tokens: bool,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?")
            .bind(password_hash)
            .bind(now())
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM sessions WHERE user_id = ? AND id_hash != ?")
            .bind(id)
            .bind(keep_session)
            .execute(&mut *tx)
            .await?;
        if revoke_tokens {
            sqlx::query("DELETE FROM api_tokens WHERE user_id = ?")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}
