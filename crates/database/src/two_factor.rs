//! Two-factor authentication state.

use crate::{Db, Result, now};

impl Db {
    /// Start (or restart) enrollment. Does nothing if 2FA is already on.
    pub async fn set_totp_pending(&self, user_id: &str, secret_enc: Option<&str>) -> Result<()> {
        sqlx::query(
            "UPDATE users SET totp_pending_enc = ?, updated_at = ?
             WHERE id = ? AND totp_secret_enc IS NULL",
        )
        .bind(secret_enc)
        .bind(now())
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn totp_pending(&self, user_id: &str) -> Result<Option<String>> {
        Ok(sqlx::query_scalar::<_, Option<String>>(
            "SELECT totp_pending_enc FROM users WHERE id = ?",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?
        .flatten())
    }

    /// Turn 2FA on with the pending secret, store the recovery codes and end
    /// every other session. False if the pending secret changed meanwhile.
    pub async fn enable_totp(
        &self,
        user_id: &str,
        pending_enc: &str,
        step: i64,
        code_hashes: &[String],
        keep_session: &str,
    ) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        let n = sqlx::query(
            "UPDATE users SET totp_secret_enc = totp_pending_enc, totp_pending_enc = NULL,
             totp_last_step = ?, updated_at = ?
             WHERE id = ? AND totp_pending_enc = ? AND totp_secret_enc IS NULL",
        )
        .bind(step)
        .bind(now())
        .bind(user_id)
        .bind(pending_enc)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n != 1 {
            return Ok(false);
        }
        sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        for h in code_hashes {
            sqlx::query("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)")
                .bind(user_id)
                .bind(h)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("DELETE FROM sessions WHERE user_id = ? AND id_hash != ?")
            .bind(user_id)
            .bind(keep_session)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Record a used TOTP step. False if it (or a later one) was used before.
    pub async fn consume_totp_step(&self, user_id: &str, step: i64) -> Result<bool> {
        Ok(sqlx::query(
            "UPDATE users SET totp_last_step = ?
             WHERE id = ? AND (totp_last_step IS NULL OR totp_last_step < ?)",
        )
        .bind(step)
        .bind(user_id)
        .bind(step)
        .execute(&self.pool)
        .await?
        .rows_affected()
            == 1)
    }

    /// Use up a recovery code. False if it does not exist.
    pub async fn consume_recovery_code(&self, user_id: &str, code_hash: &str) -> Result<bool> {
        Ok(
            sqlx::query("DELETE FROM recovery_codes WHERE user_id = ? AND code_hash = ?")
                .bind(user_id)
                .bind(code_hash)
                .execute(&self.pool)
                .await?
                .rows_affected()
                == 1,
        )
    }

    pub async fn count_recovery_codes(&self, user_id: &str) -> Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?")
                .bind(user_id)
                .fetch_one(&self.pool)
                .await?,
        )
    }

    pub async fn replace_recovery_codes(
        &self,
        user_id: &str,
        code_hashes: &[String],
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        for h in code_hashes {
            sqlx::query("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)")
                .bind(user_id)
                .bind(h)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Turn 2FA off and drop its secrets and recovery codes.
    pub async fn disable_totp(&self, user_id: &str) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "UPDATE users SET totp_secret_enc = NULL, totp_pending_enc = NULL,
             totp_last_step = NULL, updated_at = ? WHERE id = ?",
        )
        .bind(now())
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}
