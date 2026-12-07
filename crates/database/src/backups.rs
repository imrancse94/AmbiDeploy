//! Managed databases, backup destinations and backups.

use crate::{Backup, BackupDestination, Db, DbError, ManagedDatabase, Result, new_id, now};

/// A database row to insert. Passwords arrive already encrypted.
#[derive(Debug, Clone)]
pub struct NewDatabase {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub engine: String,
    pub version: String,
    pub db_name: String,
    pub username: String,
    pub password_enc: String,
    pub root_password_enc: String,
    pub public_port: Option<i64>,
    pub cpu_limit_millis: Option<i64>,
    pub memory_limit_mb: Option<i64>,
}

/// Settings that can change after creation.
#[derive(Debug, Clone)]
pub struct DatabaseSettings {
    pub version: String,
    pub public_port: Option<i64>,
    pub cpu_limit_millis: Option<i64>,
    pub memory_limit_mb: Option<i64>,
    pub backup_interval_hours: Option<i64>,
    pub backup_retention: i64,
    pub backup_destination_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewDestination {
    pub id: String,
    pub name: String,
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    pub access_key: String,
    pub secret_enc: String,
    pub path_style: bool,
}

impl Db {
    // ------------------------------------------------------------ databases

    pub async fn insert_database(&self, d: &NewDatabase) -> Result<ManagedDatabase> {
        let t = now();
        sqlx::query(
            "INSERT INTO databases (id, project_id, name, engine, version, db_name, username,
                password_enc, root_password_enc, status, public_port, cpu_limit_millis,
                memory_limit_mb, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'creating', ?, ?, ?, ?, ?)",
        )
        .bind(&d.id)
        .bind(&d.project_id)
        .bind(&d.name)
        .bind(&d.engine)
        .bind(&d.version)
        .bind(&d.db_name)
        .bind(&d.username)
        .bind(&d.password_enc)
        .bind(&d.root_password_enc)
        .bind(d.public_port)
        .bind(d.cpu_limit_millis)
        .bind(d.memory_limit_mb)
        .bind(t)
        .bind(t)
        .execute(&self.pool)
        .await
        .map_err(|e| DbError::from_write(e, "database"))?;
        self.get_database(&d.id).await?.ok_or(DbError::NotFound)
    }

    pub async fn get_database(&self, id: &str) -> Result<Option<ManagedDatabase>> {
        Ok(sqlx::query_as("SELECT * FROM databases WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub async fn list_databases(&self, project_id: Option<&str>) -> Result<Vec<ManagedDatabase>> {
        Ok(match project_id {
            Some(p) => {
                sqlx::query_as("SELECT * FROM databases WHERE project_id = ? ORDER BY name")
                    .bind(p)
                    .fetch_all(&self.pool)
                    .await?
            }
            None => {
                sqlx::query_as("SELECT * FROM databases ORDER BY name")
                    .fetch_all(&self.pool)
                    .await?
            }
        })
    }

    pub async fn update_database_settings(&self, id: &str, s: &DatabaseSettings) -> Result<()> {
        let n = sqlx::query(
            "UPDATE databases SET version = ?, public_port = ?, cpu_limit_millis = ?,
                memory_limit_mb = ?, backup_interval_hours = ?, backup_retention = ?,
                backup_destination_id = ?, updated_at = ?
             WHERE id = ?",
        )
        .bind(&s.version)
        .bind(s.public_port)
        .bind(s.cpu_limit_millis)
        .bind(s.memory_limit_mb)
        .bind(s.backup_interval_hours)
        .bind(s.backup_retention)
        .bind(&s.backup_destination_id)
        .bind(now())
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(|e| DbError::from_write(e, "database"))?
        .rows_affected();
        if n == 0 {
            return Err(DbError::NotFound);
        }
        Ok(())
    }

    pub async fn set_database_status(
        &self,
        id: &str,
        status: &str,
        message: Option<&str>,
        container_id: Option<&str>,
        image_id: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE databases SET status = ?, status_message = ?,
                container_id = COALESCE(?, container_id), image_id = COALESCE(?, image_id),
                updated_at = ?
             WHERE id = ?",
        )
        .bind(status)
        .bind(message)
        .bind(container_id)
        .bind(image_id)
        .bind(now())
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn delete_database(&self, id: &str) -> Result<()> {
        let n = sqlx::query("DELETE FROM databases WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(DbError::NotFound);
        }
        Ok(())
    }

    /// Databases whose scheduled backup is due at `at`: the interval has
    /// passed since the last successful or running backup (any trigger).
    pub async fn databases_due_for_backup(&self, at: i64) -> Result<Vec<ManagedDatabase>> {
        Ok(sqlx::query_as(
            "SELECT d.* FROM databases d
             WHERE d.backup_interval_hours IS NOT NULL AND d.status = 'running'
               AND COALESCE((SELECT MAX(b.created_at) FROM backups b
                             WHERE b.kind = 'database' AND b.source_id = d.id
                               AND b.status IN ('success','running')
                               AND b.trigger != 'pre_restore'), 0)
                   <= ? - d.backup_interval_hours * 3600",
        )
        .bind(at)
        .fetch_all(&self.pool)
        .await?)
    }

    // --------------------------------------------------------- destinations

    pub async fn insert_backup_destination(&self, d: &NewDestination) -> Result<BackupDestination> {
        sqlx::query(
            "INSERT INTO backup_destinations (id, name, kind, endpoint, region, bucket, prefix,
                access_key, secret_enc, path_style, created_at)
             VALUES (?, ?, 's3', ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&d.id)
        .bind(&d.name)
        .bind(&d.endpoint)
        .bind(&d.region)
        .bind(&d.bucket)
        .bind(&d.prefix)
        .bind(&d.access_key)
        .bind(&d.secret_enc)
        .bind(d.path_style)
        .bind(now())
        .execute(&self.pool)
        .await
        .map_err(|e| DbError::from_write(e, "backup destination"))?;
        self.get_backup_destination(&d.id)
            .await?
            .ok_or(DbError::NotFound)
    }

    pub async fn get_backup_destination(&self, id: &str) -> Result<Option<BackupDestination>> {
        Ok(
            sqlx::query_as("SELECT * FROM backup_destinations WHERE id = ?")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    pub async fn list_backup_destinations(&self) -> Result<Vec<BackupDestination>> {
        Ok(
            sqlx::query_as("SELECT * FROM backup_destinations ORDER BY name")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    pub async fn delete_backup_destination(&self, id: &str) -> Result<()> {
        let n = sqlx::query("DELETE FROM backup_destinations WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(DbError::NotFound);
        }
        Ok(())
    }

    // -------------------------------------------------------------- backups

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_backup(
        &self,
        kind: &str,
        source_id: Option<&str>,
        source_name: &str,
        engine: Option<&str>,
        trigger: &str,
        destination_id: Option<&str>,
        created_by: Option<&str>,
    ) -> Result<Backup> {
        let id = new_id();
        sqlx::query(
            "INSERT INTO backups (id, kind, source_id, source_name, engine, trigger, status,
                destination_id, created_by, created_at)
             VALUES (?, ?, ?, ?, ?, ?, 'running', ?, ?, ?)",
        )
        .bind(&id)
        .bind(kind)
        .bind(source_id)
        .bind(source_name)
        .bind(engine)
        .bind(trigger)
        .bind(destination_id)
        .bind(created_by)
        .bind(now())
        .execute(&self.pool)
        .await
        .map_err(|e| DbError::from_write(e, "backup"))?;
        self.get_backup(&id).await?.ok_or(DbError::NotFound)
    }

    pub async fn get_backup(&self, id: &str) -> Result<Option<Backup>> {
        Ok(sqlx::query_as("SELECT * FROM backups WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?)
    }

    /// Newest first. `kind`/`source_id` filter when given.
    pub async fn list_backups(
        &self,
        kind: Option<&str>,
        source_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<Backup>> {
        Ok(sqlx::query_as(
            "SELECT * FROM backups
             WHERE (?1 IS NULL OR kind = ?1) AND (?2 IS NULL OR source_id = ?2)
             ORDER BY created_at DESC, rowid DESC LIMIT ?3",
        )
        .bind(kind)
        .bind(source_id)
        .bind(limit.clamp(1, 1000))
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn finish_backup(
        &self,
        id: &str,
        file_name: &str,
        size_bytes: i64,
        sha256: &str,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE backups SET status = 'success', file_name = ?, size_bytes = ?, sha256 = ?,
                message = NULL, finished_at = ?
             WHERE id = ?",
        )
        .bind(file_name)
        .bind(size_bytes)
        .bind(sha256)
        .bind(now())
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn fail_backup(&self, id: &str, message: &str) -> Result<()> {
        sqlx::query(
            "UPDATE backups SET status = 'failed', message = ?, finished_at = ? WHERE id = ?",
        )
        .bind(message)
        .bind(now())
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn set_backup_remote(
        &self,
        id: &str,
        remote_key: Option<&str>,
        remote_status: &str,
        message: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE backups SET remote_key = COALESCE(?, remote_key), remote_status = ?,
                message = COALESCE(?, message)
             WHERE id = ?",
        )
        .bind(remote_key)
        .bind(remote_status)
        .bind(message)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn delete_backup_row(&self, id: &str) -> Result<()> {
        sqlx::query("DELETE FROM backups WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Successful backups of a source beyond the newest `keep`, oldest
    /// last. Pre-restore safety copies count like any other backup.
    pub async fn backups_beyond_retention(
        &self,
        kind: &str,
        source_id: Option<&str>,
        keep: i64,
    ) -> Result<Vec<Backup>> {
        Ok(sqlx::query_as(
            "SELECT * FROM backups
             WHERE kind = ?1 AND source_id IS ?2 AND status = 'success'
             ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?3",
        )
        .bind(kind)
        .bind(source_id)
        .bind(keep.max(1))
        .fetch_all(&self.pool)
        .await?)
    }

    /// Backups left `running` by a crash are marked failed at startup.
    pub async fn fail_interrupted_backups(&self) -> Result<u64> {
        Ok(sqlx::query(
            "UPDATE backups SET status = 'failed', message = 'interrupted by a restart',
                finished_at = ?
             WHERE status = 'running'",
        )
        .bind(now())
        .execute(&self.pool)
        .await?
        .rows_affected())
    }

    /// Databases left `creating` by a crash.
    pub async fn databases_in_status(&self, status: &str) -> Result<Vec<ManagedDatabase>> {
        Ok(
            sqlx::query_as("SELECT * FROM databases WHERE status = ? ORDER BY created_at")
                .bind(status)
                .fetch_all(&self.pool)
                .await?,
        )
    }

    /// Consistent snapshot of the whole SQLite database into `dest` (a new
    /// file), safe while the control plane keeps writing (WAL).
    pub async fn snapshot_to(&self, dest: &std::path::Path) -> Result<()> {
        let path = dest
            .to_str()
            .ok_or_else(|| DbError::Conflict("snapshot path is not UTF-8".into()))?;
        sqlx::query("VACUUM INTO ?")
            .bind(path)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn db() -> (Db, tempdir::Dir) {
        let dir = tempdir::Dir::new();
        let db = Db::open(&dir.0.join("t.db")).await.unwrap();
        (db, dir)
    }

    mod tempdir {
        pub struct Dir(pub std::path::PathBuf);
        impl Dir {
            pub fn new() -> Self {
                let p = std::env::temp_dir().join(format!("ambi-dbtest-{}", crate::new_id()));
                std::fs::create_dir_all(&p).unwrap();
                Self(p)
            }
        }
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    #[tokio::test]
    async fn databases_backups_retention_and_schedule() {
        let (db, dir) = db().await;
        let p = db.create_project("proj", "").await.unwrap();
        let mut nd = NewDatabase {
            id: new_id(),
            project_id: p.id.clone(),
            name: "main".into(),
            engine: "postgres".into(),
            version: "17".into(),
            db_name: "app".into(),
            username: "app".into(),
            password_enc: "x".into(),
            root_password_enc: "y".into(),
            public_port: Some(15432),
            cpu_limit_millis: None,
            memory_limit_mb: Some(256),
        };
        let d = db.insert_database(&nd).await.unwrap();
        assert_eq!(d.status, "creating");
        // unique name per project and unique public port
        nd.id = new_id();
        assert!(matches!(
            db.insert_database(&nd).await,
            Err(DbError::Conflict(_))
        ));
        nd.name = "other".into();
        assert!(matches!(
            db.insert_database(&nd).await,
            Err(DbError::Conflict(_))
        ));
        // projects with databases cannot be deleted
        assert!(db.delete_project(&p.id).await.is_err());

        db.set_database_status(&d.id, "running", None, Some("c1"), Some("sha256:i"))
            .await
            .unwrap();
        let t = now();
        assert!(db.databases_due_for_backup(t).await.unwrap().is_empty());
        db.update_database_settings(
            &d.id,
            &DatabaseSettings {
                version: "17".into(),
                public_port: None,
                cpu_limit_millis: None,
                memory_limit_mb: None,
                backup_interval_hours: Some(24),
                backup_retention: 2,
                backup_destination_id: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(db.databases_due_for_backup(t).await.unwrap().len(), 1);

        let mut ids = Vec::new();
        for i in 0..4 {
            let b = db
                .insert_backup(
                    "database",
                    Some(&d.id),
                    "main",
                    Some("postgres"),
                    "scheduled",
                    None,
                    None,
                )
                .await
                .unwrap();
            db.finish_backup(&b.id, &format!("f{i}"), 10, "h")
                .await
                .unwrap();
            ids.push(b.id);
        }
        assert!(db.databases_due_for_backup(t).await.unwrap().is_empty());
        assert!(
            !db.databases_due_for_backup(t + 25 * 3600)
                .await
                .unwrap()
                .is_empty()
        );
        let old = db
            .backups_beyond_retention("database", Some(&d.id), 2)
            .await
            .unwrap();
        let old_ids: Vec<_> = old.iter().map(|b| b.id.clone()).collect();
        assert_eq!(old_ids, vec![ids[1].clone(), ids[0].clone()]);

        let r = db
            .insert_backup(
                "control_plane",
                None,
                "control plane",
                None,
                "manual",
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(db.fail_interrupted_backups().await.unwrap(), 1);
        assert_eq!(
            db.get_backup(&r.id).await.unwrap().unwrap().status,
            "failed"
        );
        assert_eq!(
            db.list_backups(Some("database"), None, 50)
                .await
                .unwrap()
                .len(),
            4
        );

        let snap = dir.0.join("snap.db");
        db.snapshot_to(&snap).await.unwrap();
        let copy = Db::open(&snap).await.unwrap();
        assert_eq!(copy.list_databases(None).await.unwrap().len(), 1);

        db.delete_database(&d.id).await.unwrap();
        // backups of deleted databases stay listed
        assert_eq!(
            db.list_backups(None, Some(&d.id), 50).await.unwrap().len(),
            4
        );
    }
}
