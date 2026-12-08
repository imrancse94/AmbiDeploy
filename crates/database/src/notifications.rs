//! Notification channels, the delivery outbox and the events fed into it.

use serde::Serialize;
use sqlx::FromRow;

use crate::{Db, DbError, Result, new_id, now};

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct NotificationChannel {
    pub id: String,
    pub name: String,
    pub kind: String,
    #[serde(skip)]
    pub config_enc: String,
    pub events: String,
    pub created_at: i64,
    /// Error of the most recent delivery that did not go through.
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, FromRow)]
pub struct Delivery {
    pub id: i64,
    pub channel_id: String,
    pub event: String,
    pub message: String,
    pub attempts: i64,
}

/// Something worth telling about.
#[derive(Debug, Clone, FromRow)]
pub struct Event {
    pub event: String,
    pub key: String,
    pub at: i64,
    pub subject: String,
    pub detail: Option<String>,
}

const CHANNELS: &str = "SELECT c.*, (SELECT d.last_error FROM notification_deliveries d
    WHERE d.channel_id = c.id ORDER BY d.id DESC LIMIT 1) AS last_error
    FROM notification_channels c";

impl Db {
    pub async fn insert_notification_channel(
        &self,
        id: Option<&str>,
        name: &str,
        kind: &str,
        config_enc: &str,
        events: &str,
    ) -> Result<String> {
        let id = id.map(str::to_string).unwrap_or_else(new_id);
        sqlx::query(
            "INSERT INTO notification_channels (id, name, kind, config_enc, events, created_at)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(name)
        .bind(kind)
        .bind(config_enc)
        .bind(events)
        .bind(now())
        .execute(&self.pool)
        .await
        .map_err(|e| DbError::from_write(e, "notification channel"))?;
        Ok(id)
    }

    pub async fn list_notification_channels(&self) -> Result<Vec<NotificationChannel>> {
        Ok(
            sqlx::query_as(sqlx::AssertSqlSafe(format!("{CHANNELS} ORDER BY c.name")))
                .fetch_all(&self.pool)
                .await?,
        )
    }

    pub async fn get_notification_channel(&self, id: &str) -> Result<Option<NotificationChannel>> {
        Ok(
            sqlx::query_as(sqlx::AssertSqlSafe(format!("{CHANNELS} WHERE c.id = ?")))
                .bind(id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    pub async fn delete_notification_channel(&self, id: &str) -> Result<bool> {
        Ok(
            sqlx::query("DELETE FROM notification_channels WHERE id = ?")
                .bind(id)
                .execute(&self.pool)
                .await?
                .rows_affected()
                == 1,
        )
    }

    /// Queue a message unless this channel already has this event.
    pub async fn queue_delivery(
        &self,
        channel_id: &str,
        key: &str,
        event: &str,
        message: &str,
    ) -> Result<()> {
        sqlx::query(
            "INSERT OR IGNORE INTO notification_deliveries
             (channel_id, dedupe_key, event, message, created_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(channel_id)
        .bind(key)
        .bind(event)
        .bind(message)
        .bind(now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn due_deliveries(&self, limit: i64) -> Result<Vec<Delivery>> {
        Ok(sqlx::query_as(
            "SELECT id, channel_id, event, message, attempts FROM notification_deliveries
             WHERE status = 'pending' AND next_attempt_at <= ? ORDER BY id LIMIT ?",
        )
        .bind(now())
        .bind(limit)
        .fetch_all(&self.pool)
        .await?)
    }

    /// `retry_at` keeps a failed delivery pending until then.
    pub async fn finish_delivery(
        &self,
        id: i64,
        error: Option<&str>,
        retry_at: Option<i64>,
    ) -> Result<()> {
        let status = match (error, retry_at) {
            (None, _) => "sent",
            (Some(_), Some(_)) => "pending",
            (Some(_), None) => "failed",
        };
        sqlx::query(
            "UPDATE notification_deliveries SET status = ?, attempts = attempts + 1,
             next_attempt_at = ?, last_error = ? WHERE id = ?",
        )
        .bind(status)
        .bind(retry_at.unwrap_or(0))
        .bind(error)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn purge_deliveries(&self, older_than: i64) -> Result<()> {
        sqlx::query(
            "DELETE FROM notification_deliveries WHERE status != 'pending' AND created_at < ?",
        )
        .bind(older_than)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Finished deployments, failed backups and failed certificate orders
    /// since `since`, plus certificates that expire within 14 days and have
    /// no newer replacement.
    pub async fn notification_events(&self, since: i64) -> Result<Vec<Event>> {
        Ok(sqlx::query_as(
            "SELECT CASE d.status WHEN 'SUCCESS' THEN 'deployment_succeeded'
                    ELSE 'deployment_failed' END AS event,
                    'deploy:' || d.id AS key, d.finished_at AS at, a.name AS subject,
                    d.error AS detail
             FROM deployments d JOIN applications a ON a.id = d.app_id
             WHERE d.status IN ('SUCCESS','FAILED','ROLLED_BACK') AND d.finished_at >= ?1
             UNION ALL
             SELECT 'backup_failed', 'backup:' || id, COALESCE(finished_at, created_at),
                    source_name, message
             FROM backups
             WHERE (status = 'failed' OR remote_status = 'failed')
               AND COALESCE(finished_at, created_at) >= ?1
             UNION ALL
             SELECT 'certificate_failed', 'cert-failed:' || name || ':' || (updated_at / 86400),
                    updated_at, name, last_error
             FROM acme_orders WHERE status = 'failed' AND updated_at >= ?1
             UNION ALL
             SELECT 'certificate_expiring',
                    'cert-expiry:' || c.id || ':' ||
                      CASE WHEN c.not_after - ?2 <= 86400 THEN 1
                           WHEN c.not_after - ?2 <= 604800 THEN 7 ELSE 14 END,
                    ?2, c.names, NULL
             FROM certificates c
             WHERE c.not_after - ?2 <= 1209600 AND c.not_after > ?2 - 86400
               AND NOT EXISTS (SELECT 1 FROM certificates n
                               WHERE n.names = c.names AND n.not_after > c.not_after)",
        )
        .bind(since)
        .bind(now())
        .fetch_all(&self.pool)
        .await?)
    }
}
