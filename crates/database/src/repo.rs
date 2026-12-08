//! Repository functions. All queries use bound parameters (prepared
//! statements); no SQL is ever assembled from user input.

use ambideploy_core::model::DeploymentStatus;
use ambideploy_core::routing::{LbPolicy, RouteConfig, RouteSnapshot, UpstreamConfig};

use crate::{
    AcmeOrder, AppVolume, Application, AuditLog, CertificateRow, Db, DbError, Deployment,
    DeploymentContainer, DeploymentJob, DeploymentLog, Domain, EnvVarRow, GitCredential, Project,
    Registry, Result, Session, User, new_id, now,
};

// ---------------------------------------------------------------- settings

impl Db {
    pub async fn get_setting(&self, key: &str) -> Result<Option<String>> {
        Ok(
            sqlx::query_scalar("SELECT value FROM settings WHERE key = ?")
                .bind(key)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    pub async fn delete_setting(&self, key: &str) -> Result<()> {
        sqlx::query("DELETE FROM settings WHERE key = ?")
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        )
        .bind(key)
        .bind(value)
        .bind(now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

// ---------------------------------------------------------------- users & auth

impl Db {
    pub async fn count_users(&self) -> Result<i64> {
        Ok(sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&self.pool)
            .await?)
    }

    pub async fn create_user(
        &self,
        username: &str,
        password_hash: &str,
        role: &str,
    ) -> Result<User> {
        let id = new_id();
        let t = now();
        sqlx::query(
            "INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(username)
        .bind(password_hash)
        .bind(role)
        .bind(t)
        .bind(t)
        .execute(&self.pool)
        .await
        .map_err(|e| DbError::from_write(e, "user"))?;
        self.get_user(&id).await?.ok_or(DbError::NotFound)
    }

    /// Create the very first owner account, only if no user exists, and
    /// consume the setup token in the same transaction.
    pub async fn create_initial_owner(
        &self,
        setup_token_hash: &str,
        username: &str,
        password_hash: &str,
    ) -> Result<User> {
        let mut tx = self.pool.begin().await?;
        let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&mut *tx)
            .await?;
        if users > 0 {
            return Err(DbError::Conflict("setup already completed".into()));
        }
        let t = now();
        let consumed = sqlx::query(
            "UPDATE setup_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?",
        )
        .bind(t)
        .bind(setup_token_hash)
        .bind(t)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if consumed != 1 {
            return Err(DbError::Conflict(
                "setup token is invalid or expired".into(),
            ));
        }
        let id = new_id();
        sqlx::query(
            "INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES (?, ?, ?, 'owner', ?, ?)",
        )
        .bind(&id)
        .bind(username)
        .bind(password_hash)
        .bind(t)
        .bind(t)
        .execute(&mut *tx)
        .await
        .map_err(|e| DbError::from_write(e, "user"))?;
        tx.commit().await?;
        self.get_user(&id).await?.ok_or(DbError::NotFound)
    }

    pub async fn get_user(&self, id: &str) -> Result<Option<User>> {
        Ok(sqlx::query_as("SELECT * FROM users WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub async fn get_user_by_username(&self, username: &str) -> Result<Option<User>> {
        Ok(sqlx::query_as("SELECT * FROM users WHERE username = ?")
            .bind(username)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub async fn list_users(&self) -> Result<Vec<User>> {
        Ok(sqlx::query_as("SELECT * FROM users ORDER BY created_at")
            .fetch_all(&self.pool)
            .await?)
    }

    /// Replace any previous setup tokens with a new one.
    pub async fn create_setup_token(&self, token_hash: &str, ttl_secs: i64) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM setup_tokens")
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO setup_tokens (token_hash, expires_at) VALUES (?, ?)")
            .bind(token_hash)
            .bind(now() + ttl_secs)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn setup_token_valid(&self, token_hash: &str) -> Result<bool> {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM setup_tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?",
        )
        .bind(token_hash)
        .bind(now())
        .fetch_one(&self.pool)
        .await?;
        Ok(n == 1)
    }

    pub async fn create_session(
        &self,
        id_hash: &str,
        user_id: &str,
        csrf: &str,
        ttl_secs: i64,
        ip: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<()> {
        let t = now();
        sqlx::query(
            "INSERT INTO sessions (id_hash, user_id, csrf_token, created_at, expires_at, last_seen_at, ip, user_agent)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id_hash)
        .bind(user_id)
        .bind(csrf)
        .bind(t)
        .bind(t + ttl_secs)
        .bind(t)
        .bind(ip)
        .bind(user_agent.map(|u| u.chars().take(256).collect::<String>()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Valid (non-expired) session plus its enabled user.
    pub async fn get_session(&self, id_hash: &str) -> Result<Option<(Session, User)>> {
        let s: Option<Session> = sqlx::query_as(
            "SELECT id_hash, user_id, csrf_token, created_at, expires_at, last_seen_at
             FROM sessions WHERE id_hash = ? AND expires_at > ?",
        )
        .bind(id_hash)
        .bind(now())
        .fetch_optional(&self.pool)
        .await?;
        let Some(s) = s else { return Ok(None) };
        match self.get_user(&s.user_id).await? {
            Some(u) if !u.disabled => {
                // Throttle last_seen writes to once a minute.
                if now() - s.last_seen_at > 60 {
                    sqlx::query("UPDATE sessions SET last_seen_at = ? WHERE id_hash = ?")
                        .bind(now())
                        .bind(id_hash)
                        .execute(&self.pool)
                        .await?;
                }
                Ok(Some((s, u)))
            }
            _ => Ok(None),
        }
    }

    pub async fn delete_session(&self, id_hash: &str) -> Result<()> {
        sqlx::query("DELETE FROM sessions WHERE id_hash = ?")
            .bind(id_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn purge_expired(&self) -> Result<()> {
        let t = now();
        sqlx::query("DELETE FROM sessions WHERE expires_at <= ?")
            .bind(t)
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM login_attempts WHERE at < ?")
            .bind(t - 3600)
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM setup_tokens WHERE expires_at <= ? AND used_at IS NULL")
            .bind(t)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn record_login_failure(&self, key: &str) -> Result<()> {
        sqlx::query("INSERT INTO login_attempts (key, at) VALUES (?, ?)")
            .bind(key)
            .bind(now())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn recent_login_failures(&self, key: &str, window_secs: i64) -> Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT COUNT(*) FROM login_attempts WHERE key = ? AND at > ?")
                .bind(key)
                .bind(now() - window_secs)
                .fetch_one(&self.pool)
                .await?,
        )
    }

    pub async fn clear_login_failures(&self, key: &str) -> Result<()> {
        sqlx::query("DELETE FROM login_attempts WHERE key = ?")
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn create_api_token(
        &self,
        user_id: &str,
        name: &str,
        token_hash: &str,
        expires_at: Option<i64>,
    ) -> Result<String> {
        let id = new_id();
        sqlx::query(
            "INSERT INTO api_tokens (id, user_id, name, token_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(user_id)
        .bind(name)
        .bind(token_hash)
        .bind(now())
        .bind(expires_at)
        .execute(&self.pool)
        .await?;
        Ok(id)
    }

    pub async fn user_for_api_token(&self, token_hash: &str) -> Result<Option<User>> {
        let uid: Option<String> = sqlx::query_scalar(
            "SELECT user_id FROM api_tokens WHERE token_hash = ? AND (expires_at IS NULL OR expires_at > ?)",
        )
        .bind(token_hash)
        .bind(now())
        .fetch_optional(&self.pool)
        .await?;
        let Some(uid) = uid else { return Ok(None) };
        sqlx::query("UPDATE api_tokens SET last_used_at = ? WHERE token_hash = ?")
            .bind(now())
            .bind(token_hash)
            .execute(&self.pool)
            .await?;
        Ok(self.get_user(&uid).await?.filter(|u| !u.disabled))
    }
}

// ---------------------------------------------------------------- projects & apps

#[derive(Debug, Clone)]
pub struct NewApplication {
    pub project_id: String,
    /// Remote server to run on; `None` is this server. Set at creation only.
    pub server_id: Option<String>,
    pub name: String,
    /// `image`, `git`, `dockerfile` or `compose`.
    pub source_type: String,
    pub image: Option<String>,
    pub registry_id: Option<String>,
    pub git_url: Option<String>,
    pub git_branch: Option<String>,
    pub git_credential_id: Option<String>,
    pub build_context: String,
    pub dockerfile_path: String,
    pub dockerfile_inline: Option<String>,
    /// JSON object.
    pub build_args: String,
    pub compose_inline: Option<String>,
    pub compose_file: String,
    pub compose_service: Option<String>,
    pub auto_deploy: bool,
    pub internal_port: i64,
    pub replicas: i64,
    pub cpu_limit_millis: Option<i64>,
    pub memory_limit_mb: Option<i64>,
    pub health_check_path: Option<String>,
    pub restart_policy: String,
}

impl NewApplication {
    /// An image application with defaults for everything else.
    pub fn image(project_id: &str, name: &str, image: &str, port: i64) -> Self {
        Self {
            project_id: project_id.into(),
            server_id: None,
            name: name.into(),
            source_type: "image".into(),
            image: Some(image.into()),
            registry_id: None,
            git_url: None,
            git_branch: None,
            git_credential_id: None,
            build_context: ".".into(),
            dockerfile_path: "Dockerfile".into(),
            dockerfile_inline: None,
            build_args: "{}".into(),
            compose_inline: None,
            compose_file: "compose.yml".into(),
            compose_service: None,
            auto_deploy: true,
            internal_port: port,
            replicas: 1,
            cpu_limit_millis: None,
            memory_limit_mb: None,
            health_check_path: None,
            restart_policy: "unless-stopped".into(),
        }
    }
}

impl Db {
    pub async fn create_project(&self, name: &str, description: &str) -> Result<Project> {
        let id = new_id();
        sqlx::query("INSERT INTO projects (id, name, description, created_at) VALUES (?, ?, ?, ?)")
            .bind(&id)
            .bind(name)
            .bind(description)
            .bind(now())
            .execute(&self.pool)
            .await
            .map_err(|e| DbError::from_write(e, "project"))?;
        self.get_project(&id).await?.ok_or(DbError::NotFound)
    }

    pub async fn get_project(&self, id: &str) -> Result<Option<Project>> {
        Ok(sqlx::query_as("SELECT * FROM projects WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub async fn list_projects(&self) -> Result<Vec<Project>> {
        Ok(sqlx::query_as("SELECT * FROM projects ORDER BY name")
            .fetch_all(&self.pool)
            .await?)
    }

    pub async fn delete_project(&self, id: &str) -> Result<()> {
        let apps: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM applications WHERE project_id = ?")
                .bind(id)
                .fetch_one(&self.pool)
                .await?;
        if apps > 0 {
            return Err(DbError::Conflict("project still has applications".into()));
        }
        let dbs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM databases WHERE project_id = ?")
            .bind(id)
            .fetch_one(&self.pool)
            .await?;
        if dbs > 0 {
            return Err(DbError::Conflict("project still has databases".into()));
        }
        let n = sqlx::query("DELETE FROM projects WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            Err(DbError::NotFound)
        } else {
            Ok(())
        }
    }

    pub async fn create_application(&self, a: &NewApplication) -> Result<Application> {
        let id = new_id();
        let t = now();
        sqlx::query(
            "INSERT INTO applications (id, project_id, name, source_type, image, registry_id, internal_port, replicas,
                cpu_limit_millis, memory_limit_mb, health_check_path, restart_policy, created_at, updated_at,
                git_url, git_branch, git_credential_id, build_context, dockerfile_path, dockerfile_inline, build_args,
                compose_inline, compose_file, compose_service, auto_deploy, server_id)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&a.project_id)
        .bind(&a.name)
        .bind(&a.source_type)
        .bind(&a.image)
        .bind(&a.registry_id)
        .bind(a.internal_port)
        .bind(a.replicas)
        .bind(a.cpu_limit_millis)
        .bind(a.memory_limit_mb)
        .bind(&a.health_check_path)
        .bind(&a.restart_policy)
        .bind(t)
        .bind(t)
        .bind(&a.git_url)
        .bind(&a.git_branch)
        .bind(&a.git_credential_id)
        .bind(&a.build_context)
        .bind(&a.dockerfile_path)
        .bind(&a.dockerfile_inline)
        .bind(&a.build_args)
        .bind(&a.compose_inline)
        .bind(&a.compose_file)
        .bind(&a.compose_service)
        .bind(a.auto_deploy)
        .bind(&a.server_id)
        .execute(&self.pool)
        .await
        .map_err(|e| DbError::from_write(e, "application"))?;
        self.get_application(&id).await?.ok_or(DbError::NotFound)
    }

    pub async fn update_application(&self, id: &str, a: &NewApplication) -> Result<Application> {
        let n = sqlx::query(
            "UPDATE applications SET image = ?, registry_id = ?, internal_port = ?, replicas = ?, cpu_limit_millis = ?,
                memory_limit_mb = ?, health_check_path = ?, restart_policy = ?, updated_at = ?,
                git_url = ?, git_branch = ?, git_credential_id = ?, build_context = ?, dockerfile_path = ?,
                dockerfile_inline = ?, build_args = ?, compose_inline = ?, compose_file = ?, compose_service = ?,
                auto_deploy = ?
             WHERE id = ?",
        )
        .bind(&a.image)
        .bind(&a.registry_id)
        .bind(a.internal_port)
        .bind(a.replicas)
        .bind(a.cpu_limit_millis)
        .bind(a.memory_limit_mb)
        .bind(&a.health_check_path)
        .bind(&a.restart_policy)
        .bind(now())
        .bind(&a.git_url)
        .bind(&a.git_branch)
        .bind(&a.git_credential_id)
        .bind(&a.build_context)
        .bind(&a.dockerfile_path)
        .bind(&a.dockerfile_inline)
        .bind(&a.build_args)
        .bind(&a.compose_inline)
        .bind(&a.compose_file)
        .bind(&a.compose_service)
        .bind(a.auto_deploy)
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(|e| DbError::from_write(e, "application"))?
        .rows_affected();
        if n == 0 {
            return Err(DbError::NotFound);
        }
        self.get_application(id).await?.ok_or(DbError::NotFound)
    }

    pub async fn get_application(&self, id: &str) -> Result<Option<Application>> {
        Ok(sqlx::query_as("SELECT * FROM applications WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub async fn list_applications(&self, project_id: Option<&str>) -> Result<Vec<Application>> {
        Ok(match project_id {
            Some(p) => {
                sqlx::query_as("SELECT * FROM applications WHERE project_id = ? ORDER BY name")
                    .bind(p)
                    .fetch_all(&self.pool)
                    .await?
            }
            None => {
                sqlx::query_as("SELECT * FROM applications ORDER BY name")
                    .fetch_all(&self.pool)
                    .await?
            }
        })
    }

    pub async fn delete_application(&self, id: &str) -> Result<()> {
        let n = sqlx::query("DELETE FROM applications WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            Err(DbError::NotFound)
        } else {
            Ok(())
        }
    }

    pub async fn set_current_deployment(
        &self,
        app_id: &str,
        deployment_id: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE applications SET current_deployment_id = ?, updated_at = ? WHERE id = ?",
        )
        .bind(deployment_id)
        .bind(now())
        .bind(app_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // ---- env vars (values already encrypted by caller)

    pub async fn set_env_var(
        &self,
        app_id: &str,
        key: &str,
        value_enc: &str,
        is_secret: bool,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO env_vars (app_id, key, value_enc, is_secret, updated_at) VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(app_id, key) DO UPDATE SET value_enc = excluded.value_enc, is_secret = excluded.is_secret,
                updated_at = excluded.updated_at",
        )
        .bind(app_id)
        .bind(key)
        .bind(value_enc)
        .bind(is_secret)
        .bind(now())
        .execute(&self.pool)
        .await
        .map_err(|e| DbError::from_write(e, "env var"))?;
        Ok(())
    }

    pub async fn delete_env_var(&self, app_id: &str, key: &str) -> Result<()> {
        sqlx::query("DELETE FROM env_vars WHERE app_id = ? AND key = ?")
            .bind(app_id)
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn list_env_vars(&self, app_id: &str) -> Result<Vec<EnvVarRow>> {
        Ok(
            sqlx::query_as("SELECT * FROM env_vars WHERE app_id = ? ORDER BY key")
                .bind(app_id)
                .fetch_all(&self.pool)
                .await?,
        )
    }
}

// ---------------------------------------------------------------- deployments & jobs

impl Db {
    /// Create a QUEUED deployment and its job atomically. Returns the
    /// existing active deployment instead if one is already queued/running
    /// for the app (idempotent "deploy" button).
    pub async fn enqueue_deployment(
        &self,
        app_id: &str,
        image: &str,
        trigger: &str,
        rollback_of: Option<&str>,
        created_by: Option<&str>,
    ) -> Result<Deployment> {
        self.enqueue_deployment_at(app_id, image, trigger, rollback_of, created_by, None, None)
            .await
    }

    /// Like `enqueue_deployment`, recording the Git ref and commit to build
    /// (`commit_sha` pins a webhook deployment to the pushed commit).
    #[allow(clippy::too_many_arguments)]
    pub async fn enqueue_deployment_at(
        &self,
        app_id: &str,
        image: &str,
        trigger: &str,
        rollback_of: Option<&str>,
        created_by: Option<&str>,
        source_ref: Option<&str>,
        commit_sha: Option<&str>,
    ) -> Result<Deployment> {
        let mut tx = self.pool.begin().await?;
        let t = now();
        let id = new_id();
        sqlx::query(
            "INSERT INTO deployments (id, app_id, status, image, trigger, rollback_of, created_by, created_at,
                source_ref, commit_sha)
             VALUES (?, ?, 'QUEUED', ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(app_id)
        .bind(image)
        .bind(trigger)
        .bind(rollback_of)
        .bind(created_by)
        .bind(t)
        .bind(source_ref)
        .bind(commit_sha)
        .execute(&mut *tx)
        .await
        .map_err(|e| DbError::from_write(e, "deployment"))?;
        sqlx::query(
            "INSERT INTO deployment_jobs (id, deployment_id, app_id, state, run_after) VALUES (?, ?, ?, 'pending', ?)",
        )
        .bind(new_id())
        .bind(&id)
        .bind(app_id)
        .bind(t)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        self.get_deployment(&id).await?.ok_or(DbError::NotFound)
    }

    pub async fn get_deployment(&self, id: &str) -> Result<Option<Deployment>> {
        Ok(sqlx::query_as("SELECT * FROM deployments WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub async fn list_deployments(
        &self,
        app_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<Deployment>> {
        Ok(match app_id {
            Some(a) => {
                sqlx::query_as("SELECT * FROM deployments WHERE app_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?")
                    .bind(a)
                    .bind(limit)
                    .fetch_all(&self.pool)
                    .await?
            }
            None => {
                sqlx::query_as("SELECT * FROM deployments ORDER BY created_at DESC, rowid DESC LIMIT ?")
                    .bind(limit)
                    .fetch_all(&self.pool)
                    .await?
            }
        })
    }

    /// Transition a deployment, enforcing the state machine. Returns an
    /// error (and changes nothing) for an invalid transition.
    pub async fn transition_deployment(
        &self,
        id: &str,
        next: DeploymentStatus,
        error: Option<&str>,
    ) -> Result<()> {
        let current: String = sqlx::query_scalar("SELECT status FROM deployments WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(DbError::NotFound)?;
        let cur = DeploymentStatus::parse(&current)
            .ok_or_else(|| DbError::Conflict(format!("unknown stored status {current}")))?;
        if cur == next {
            return Ok(());
        }
        if !cur.can_transition_to(next) {
            return Err(DbError::Conflict(format!(
                "invalid transition {cur} -> {next}"
            )));
        }
        let t = now();
        let n = sqlx::query(
            "UPDATE deployments SET status = ?, error = COALESCE(?, error),
                started_at = COALESCE(started_at, CASE WHEN ? != 'QUEUED' THEN ? END),
                finished_at = CASE WHEN ? THEN ? ELSE finished_at END
             WHERE id = ? AND status = ?",
        )
        .bind(next.as_str())
        .bind(error)
        .bind(next.as_str())
        .bind(t)
        .bind(next.is_terminal())
        .bind(t)
        .bind(id)
        .bind(&current)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(DbError::Conflict("deployment changed concurrently".into()));
        }
        Ok(())
    }

    pub async fn set_deployment_commit(&self, id: &str, sha: &str) -> Result<()> {
        sqlx::query("UPDATE deployments SET commit_sha = ? WHERE id = ?")
            .bind(sha)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Image references of an app's most recent successful deployments
    /// (newest first): the images kept for rollbacks.
    pub async fn recent_success_images(&self, app_id: &str, limit: i64) -> Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT COALESCE(image_digest, image) FROM deployments
             WHERE app_id = ? AND status = 'SUCCESS' ORDER BY created_at DESC, rowid DESC LIMIT ?",
        )
        .bind(app_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn set_deployment_digest(&self, id: &str, digest: &str) -> Result<()> {
        sqlx::query("UPDATE deployments SET image_digest = ? WHERE id = ?")
            .bind(digest)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn append_deployment_log(&self, deployment_id: &str, line: &str) -> Result<i64> {
        let line: String = line.chars().take(4096).collect();
        let id =
            sqlx::query("INSERT INTO deployment_logs (deployment_id, at, line) VALUES (?, ?, ?)")
                .bind(deployment_id)
                .bind(now())
                .bind(line)
                .execute(&self.pool)
                .await?
                .last_insert_rowid();
        Ok(id)
    }

    pub async fn deployment_logs_after(
        &self,
        deployment_id: &str,
        after_id: i64,
        limit: i64,
    ) -> Result<Vec<DeploymentLog>> {
        Ok(sqlx::query_as(
            "SELECT * FROM deployment_logs WHERE deployment_id = ? AND id > ? ORDER BY id LIMIT ?",
        )
        .bind(deployment_id)
        .bind(after_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Atomically claim the next runnable job. A job is not claimable while
    /// another job for the same application is running (per-app lock).
    pub async fn claim_next_job(&self) -> Result<Option<DeploymentJob>> {
        let t = now();
        Ok(sqlx::query_as(
            "UPDATE deployment_jobs SET state = 'running', locked_at = ?, attempts = attempts + 1
             WHERE id = (
                SELECT j.id FROM deployment_jobs j
                WHERE j.state = 'pending' AND j.run_after <= ?
                  AND NOT EXISTS (SELECT 1 FROM deployment_jobs r WHERE r.app_id = j.app_id AND r.state = 'running')
                ORDER BY j.run_after, j.rowid LIMIT 1)
             RETURNING id, deployment_id, app_id, state, attempts, run_after, locked_at, cancel_requested",
        )
        .bind(t)
        .bind(t)
        .fetch_optional(&self.pool)
        .await?)
    }

    pub async fn finish_job(&self, job_id: &str) -> Result<()> {
        sqlx::query("UPDATE deployment_jobs SET state = 'done', locked_at = NULL WHERE id = ?")
            .bind(job_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Put a job back in the queue after `delay_secs` (exponential backoff is
    /// computed by the caller from `attempts`).
    pub async fn retry_job(&self, job_id: &str, delay_secs: i64) -> Result<()> {
        sqlx::query("UPDATE deployment_jobs SET state = 'pending', locked_at = NULL, run_after = ? WHERE id = ?")
            .bind(now() + delay_secs)
            .bind(job_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn request_cancel(&self, deployment_id: &str) -> Result<bool> {
        let n = sqlx::query(
            "UPDATE deployment_jobs SET cancel_requested = 1 WHERE deployment_id = ? AND state != 'done'",
        )
        .bind(deployment_id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n == 1)
    }

    pub async fn cancel_requested(&self, deployment_id: &str) -> Result<bool> {
        Ok(sqlx::query_scalar::<_, bool>(
            "SELECT cancel_requested FROM deployment_jobs WHERE deployment_id = ?",
        )
        .bind(deployment_id)
        .fetch_optional(&self.pool)
        .await?
        .unwrap_or(false))
    }

    /// Jobs that were `running` when the process died. Returned so the engine
    /// can fail them and clean up their containers.
    pub async fn take_interrupted_jobs(&self) -> Result<Vec<DeploymentJob>> {
        let jobs: Vec<DeploymentJob> =
            sqlx::query_as("SELECT * FROM deployment_jobs WHERE state = 'running'")
                .fetch_all(&self.pool)
                .await?;
        Ok(jobs)
    }

    // ---- containers

    pub async fn upsert_container(&self, c: &DeploymentContainer) -> Result<()> {
        sqlx::query(
            "INSERT INTO deployment_containers (deployment_id, container_id, container_name, replica, upstream_host, upstream_port, state)
             VALUES (?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(deployment_id, replica) DO UPDATE SET container_id = excluded.container_id,
                container_name = excluded.container_name, upstream_host = excluded.upstream_host,
                upstream_port = excluded.upstream_port, state = excluded.state",
        )
        .bind(&c.deployment_id)
        .bind(&c.container_id)
        .bind(&c.container_name)
        .bind(c.replica)
        .bind(&c.upstream_host)
        .bind(c.upstream_port)
        .bind(&c.state)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_containers(&self, deployment_id: &str) -> Result<Vec<DeploymentContainer>> {
        Ok(sqlx::query_as(
            "SELECT * FROM deployment_containers WHERE deployment_id = ? ORDER BY replica",
        )
        .bind(deployment_id)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn set_containers_state(&self, deployment_id: &str, state: &str) -> Result<()> {
        sqlx::query("UPDATE deployment_containers SET state = ? WHERE deployment_id = ?")
            .bind(state)
            .bind(deployment_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Containers of an app that belong to deployments other than `keep` and
    /// are not yet removed: candidates for cleanup.
    pub async fn stale_containers(
        &self,
        app_id: &str,
        keep: &str,
    ) -> Result<Vec<DeploymentContainer>> {
        Ok(sqlx::query_as(
            "SELECT c.* FROM deployment_containers c JOIN deployments d ON d.id = c.deployment_id
             WHERE d.app_id = ? AND c.deployment_id != ? AND c.state != 'removed'",
        )
        .bind(app_id)
        .bind(keep)
        .fetch_all(&self.pool)
        .await?)
    }
}

// ---------------------------------------------------------------- domains & routes

#[derive(Debug, Clone)]
pub struct DomainSettings {
    pub websocket_enabled: bool,
    pub maintenance: bool,
    pub priority: i64,
    pub max_body_bytes: Option<i64>,
    pub policy: ambideploy_core::routing::RoutePolicy,
}

#[derive(Debug, Clone)]
pub struct NewDomain {
    pub app_id: String,
    pub domain: String,
    pub path_prefix: String,
    pub ssl_enabled: bool,
    pub redirect_https: bool,
    pub websocket_enabled: bool,
}

impl Db {
    pub async fn add_domain(&self, d: &NewDomain) -> Result<Domain> {
        let id = new_id();
        sqlx::query(
            "INSERT INTO domains (id, app_id, domain, path_prefix, ssl_enabled, redirect_https, websocket_enabled, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&d.app_id)
        .bind(&d.domain)
        .bind(&d.path_prefix)
        .bind(d.ssl_enabled)
        .bind(d.redirect_https)
        .bind(d.websocket_enabled)
        .bind(now())
        .execute(&self.pool)
        .await
        .map_err(|e| DbError::from_write(e, "domain"))?;
        Ok(sqlx::query_as("SELECT * FROM domains WHERE id = ?")
            .bind(&id)
            .fetch_one(&self.pool)
            .await?)
    }

    pub async fn list_domains(&self, app_id: Option<&str>) -> Result<Vec<Domain>> {
        Ok(match app_id {
            Some(a) => {
                sqlx::query_as(
                    "SELECT * FROM domains WHERE app_id = ? ORDER BY domain, path_prefix",
                )
                .bind(a)
                .fetch_all(&self.pool)
                .await?
            }
            None => {
                sqlx::query_as("SELECT * FROM domains ORDER BY domain, path_prefix")
                    .fetch_all(&self.pool)
                    .await?
            }
        })
    }

    pub async fn get_domain(&self, id: &str) -> Result<Option<Domain>> {
        Ok(sqlx::query_as("SELECT * FROM domains WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub async fn delete_domain(&self, id: &str) -> Result<()> {
        let n = sqlx::query("DELETE FROM domains WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            Err(DbError::NotFound)
        } else {
            Ok(())
        }
    }

    /// Derive the desired route set from domains and the running containers
    /// of each application's current deployment, for one server's proxy
    /// (`None` is this server).
    pub async fn desired_routes(&self, server: Option<&str>) -> Result<Vec<RouteConfig>> {
        let domains = self.list_domains(None).await?;
        let mut routes = Vec::with_capacity(domains.len());
        for d in domains {
            let Some(app) = self.get_application(&d.app_id).await? else {
                continue;
            };
            // A container address means something only on its own server.
            if app.server_id.as_deref() != server {
                continue;
            }
            let mut upstreams = Vec::new();
            if let Some(dep) = &app.current_deployment_id {
                for c in self.list_containers(dep).await? {
                    if c.state == "running"
                        && let (Some(h), Some(p)) = (c.upstream_host, c.upstream_port)
                    {
                        upstreams.push(UpstreamConfig {
                            host: h,
                            port: p as u16,
                            weight: 100,
                        });
                    }
                }
            }
            routes.push(RouteConfig {
                id: d.id,
                domain: d.domain,
                path_prefix: d.path_prefix,
                application_id: Some(app.id),
                upstreams,
                lb_policy: LbPolicy::RoundRobin,
                ssl_enabled: d.ssl_enabled,
                redirect_https: d.redirect_https,
                websocket_enabled: d.websocket_enabled,
                health_check_path: app.health_check_path,
                priority: d.priority as i32,
                enabled: d.enabled,
                maintenance: d.maintenance,
                max_body_bytes: d.max_body_bytes.map(|b| b as u64),
                rate_limit: d.policy.rate_limit,
                ip_allow: d.policy.ip_allow,
                ip_deny: d.policy.ip_deny,
                request_headers: d.policy.request_headers,
                response_headers: d.policy.response_headers,
            });
        }
        Ok(routes)
    }

    pub async fn latest_route_snapshot(&self) -> Result<Option<RouteSnapshot>> {
        let row: Option<String> =
            sqlx::query_scalar("SELECT snapshot FROM route_versions ORDER BY version DESC LIMIT 1")
                .fetch_optional(&self.pool)
                .await?;
        row.map(|s| serde_json::from_str(&s).map_err(DbError::from))
            .transpose()
    }

    /// Persist `routes` as a new version if they differ from the latest.
    /// Keeps the last 50 versions. Returns the active snapshot.
    pub async fn store_route_snapshot(&self, routes: Vec<RouteConfig>) -> Result<RouteSnapshot> {
        let mut tx = self.pool.begin().await?;
        let latest: Option<(i64, String)> = sqlx::query_as(
            "SELECT version, snapshot FROM route_versions ORDER BY version DESC LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((_, s)) = &latest {
            let prev: RouteSnapshot = serde_json::from_str(s)?;
            if prev.routes == routes {
                return Ok(prev);
            }
        }
        let version = latest.map(|(v, _)| v + 1).unwrap_or(1);
        let snap = RouteSnapshot {
            version: version as u64,
            routes,
        };
        sqlx::query("INSERT INTO route_versions (version, snapshot, created_at) VALUES (?, ?, ?)")
            .bind(version)
            .bind(serde_json::to_string(&snap)?)
            .bind(now())
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM route_versions WHERE version <= ?")
            .bind(version - 50)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(snap)
    }
}

// ---------------------------------------------------------------- certificates

/// A certificate to store; `key_enc` is already encrypted by the caller,
/// which needs `id` for the encryption's associated data.
#[derive(Debug, Clone)]
pub struct NewCertificate {
    pub id: String,
    pub names: Vec<String>,
    pub source: &'static str,
    pub issuer: String,
    pub cert_pem: String,
    pub key_enc: String,
    pub not_before: i64,
    pub not_after: i64,
}

impl Db {
    async fn insert_certificate_tx(
        tx: &mut sqlx::SqliteConnection,
        c: &NewCertificate,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO certificates (id, names, source, issuer, cert_pem, key_enc, not_before, not_after, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&c.id)
        .bind(serde_json::to_string(&c.names)?)
        .bind(c.source)
        .bind(&c.issuer)
        .bind(&c.cert_pem)
        .bind(&c.key_enc)
        .bind(c.not_before)
        .bind(c.not_after)
        .bind(now())
        .execute(tx)
        .await
        .map_err(|e| DbError::from_write(e, "certificate"))?;
        Ok(())
    }

    pub async fn insert_certificate(&self, c: &NewCertificate) -> Result<CertificateRow> {
        {
            let mut conn = self.pool.acquire().await?;
            Self::insert_certificate_tx(&mut conn, c).await?;
        }
        self.get_certificate(&c.id).await?.ok_or(DbError::NotFound)
    }

    pub async fn list_certificates(&self) -> Result<Vec<CertificateRow>> {
        Ok(
            sqlx::query_as("SELECT * FROM certificates ORDER BY not_after, id")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    pub async fn get_certificate(&self, id: &str) -> Result<Option<CertificateRow>> {
        Ok(sqlx::query_as("SELECT * FROM certificates WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub async fn delete_certificate(&self, id: &str) -> Result<()> {
        let n = sqlx::query("DELETE FROM certificates WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            Err(DbError::NotFound)
        } else {
            Ok(())
        }
    }

    /// Distinct hostnames (exact or `*.` wildcard) of enabled domains with
    /// HTTPS turned on: the names that need a certificate.
    pub async fn tls_names(&self) -> Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT DISTINCT domain FROM domains WHERE ssl_enabled = 1 AND enabled = 1 ORDER BY domain",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn set_domain_tls(
        &self,
        id: &str,
        ssl_enabled: bool,
        redirect_https: bool,
    ) -> Result<()> {
        let n = sqlx::query("UPDATE domains SET ssl_enabled = ?, redirect_https = ? WHERE id = ?")
            .bind(ssl_enabled)
            .bind(redirect_https)
            .bind(id)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            Err(DbError::NotFound)
        } else {
            Ok(())
        }
    }

    /// Update a domain's routing settings (everything except name, path and
    /// TLS, which have their own operations).
    pub async fn update_domain_settings(&self, id: &str, s: &DomainSettings) -> Result<()> {
        let policy = serde_json::to_string(&s.policy)?;
        let n = sqlx::query(
            "UPDATE domains SET websocket_enabled = ?, maintenance = ?, priority = ?,
                 max_body_bytes = ?, policy = ? WHERE id = ?",
        )
        .bind(s.websocket_enabled)
        .bind(s.maintenance)
        .bind(s.priority)
        .bind(s.max_body_bytes)
        .bind(policy)
        .bind(id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if n == 0 {
            Err(DbError::NotFound)
        } else {
            Ok(())
        }
    }

    // ---- ACME accounts

    pub async fn get_acme_account(&self, directory: &str) -> Result<Option<String>> {
        Ok(
            sqlx::query_scalar("SELECT credentials_enc FROM acme_accounts WHERE directory = ?")
                .bind(directory)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    pub async fn put_acme_account(
        &self,
        directory: &str,
        credentials_enc: &str,
        email: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO acme_accounts (directory, credentials_enc, email, created_at) VALUES (?, ?, ?, ?)
             ON CONFLICT(directory) DO UPDATE SET credentials_enc = excluded.credentials_enc, email = excluded.email",
        )
        .bind(directory)
        .bind(credentials_enc)
        .bind(email)
        .bind(now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn delete_acme_accounts(&self) -> Result<()> {
        sqlx::query("DELETE FROM acme_accounts")
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // ---- ACME order state

    pub async fn list_acme_orders(&self) -> Result<Vec<AcmeOrder>> {
        Ok(sqlx::query_as("SELECT * FROM acme_orders ORDER BY name")
            .fetch_all(&self.pool)
            .await?)
    }

    pub async fn get_acme_order(&self, name: &str) -> Result<Option<AcmeOrder>> {
        Ok(sqlx::query_as("SELECT * FROM acme_orders WHERE name = ?")
            .bind(name)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub async fn mark_acme_issuing(&self, name: &str, challenge: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO acme_orders (name, status, challenge, updated_at) VALUES (?, 'issuing', ?, ?)
             ON CONFLICT(name) DO UPDATE SET status = 'issuing', challenge = excluded.challenge, updated_at = excluded.updated_at",
        )
        .bind(name)
        .bind(challenge)
        .bind(now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Record a failed attempt; `retry_at` is when to try again.
    pub async fn mark_acme_failed(&self, name: &str, error: &str, retry_at: i64) -> Result<()> {
        sqlx::query(
            "INSERT INTO acme_orders (name, status, failures, last_error, next_attempt_at, updated_at)
             VALUES (?, 'failed', 1, ?, ?, ?)
             ON CONFLICT(name) DO UPDATE SET status = 'failed', failures = failures + 1,
                last_error = excluded.last_error, next_attempt_at = excluded.next_attempt_at,
                updated_at = excluded.updated_at",
        )
        .bind(name)
        .bind(error)
        .bind(retry_at)
        .bind(now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Store a newly issued certificate for `name` and retire the ACME
    /// certificate it replaces, atomically.
    pub async fn store_acme_certificate(&self, name: &str, c: &NewCertificate) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let previous: Option<String> = sqlx::query_scalar(
            "SELECT certificate_id FROM acme_orders WHERE name = ? AND certificate_id IS NOT NULL",
        )
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?;
        Self::insert_certificate_tx(&mut tx, c).await?;
        sqlx::query(
            "INSERT INTO acme_orders (name, status, certificate_id, failures, last_error, next_attempt_at, updated_at)
             VALUES (?, 'valid', ?, 0, NULL, 0, ?)
             ON CONFLICT(name) DO UPDATE SET status = 'valid', certificate_id = excluded.certificate_id,
                failures = 0, last_error = NULL, next_attempt_at = 0, updated_at = excluded.updated_at",
        )
        .bind(name)
        .bind(&c.id)
        .bind(now())
        .execute(&mut *tx)
        .await?;
        if let Some(old) = previous
            && old != c.id
        {
            sqlx::query("DELETE FROM certificates WHERE id = ? AND source = 'acme'")
                .bind(old)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Allow an immediate retry (manual renew).
    pub async fn reset_acme_backoff(&self, name: Option<&str>) -> Result<()> {
        match name {
            Some(n) => {
                sqlx::query("UPDATE acme_orders SET next_attempt_at = 0 WHERE name = ?")
                    .bind(n)
                    .execute(&self.pool)
                    .await?
            }
            None => {
                sqlx::query("UPDATE acme_orders SET next_attempt_at = 0")
                    .execute(&self.pool)
                    .await?
            }
        };
        Ok(())
    }

    /// Forget order state (and retire the ACME certificates) for names that
    /// no longer need HTTPS.
    pub async fn prune_acme(&self, keep: &[String]) -> Result<u64> {
        let mut removed = 0;
        for o in self.list_acme_orders().await? {
            if keep.contains(&o.name) {
                continue;
            }
            let mut tx = self.pool.begin().await?;
            sqlx::query("DELETE FROM acme_orders WHERE name = ?")
                .bind(&o.name)
                .execute(&mut *tx)
                .await?;
            if let Some(id) = &o.certificate_id {
                sqlx::query("DELETE FROM certificates WHERE id = ? AND source = 'acme'")
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
            removed += 1;
        }
        Ok(removed)
    }
}

// ---------------------------------------------------------------- audit

impl Db {
    pub async fn audit(
        &self,
        user_id: Option<&str>,
        action: &str,
        target: Option<&str>,
        ip: Option<&str>,
        detail: Option<&str>,
    ) -> Result<()> {
        sqlx::query("INSERT INTO audit_logs (at, user_id, action, target, ip, detail) VALUES (?, ?, ?, ?, ?, ?)")
            .bind(now())
            .bind(user_id)
            .bind(action)
            .bind(target)
            .bind(ip)
            .bind(detail)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn list_audit(&self, limit: i64) -> Result<Vec<AuditLog>> {
        Ok(
            sqlx::query_as("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?")
                .bind(limit)
                .fetch_all(&self.pool)
                .await?,
        )
    }
}

// ---------------------------------------------------------------- sources

impl Db {
    /// Store a Git credential; `secret_enc` is encrypted by the caller with
    /// AAD `git-credential:<id>`, so the id is chosen by the caller too.
    pub async fn insert_git_credential(
        &self,
        id: &str,
        name: &str,
        kind: &str,
        username: &str,
        secret_enc: &str,
        known_hosts: &str,
    ) -> Result<GitCredential> {
        sqlx::query(
            "INSERT INTO git_credentials (id, name, kind, username, secret_enc, known_hosts, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(name)
        .bind(kind)
        .bind(username)
        .bind(secret_enc)
        .bind(known_hosts)
        .bind(now())
        .execute(&self.pool)
        .await
        .map_err(|e| DbError::from_write(e, "git credential"))?;
        self.get_git_credential(id).await?.ok_or(DbError::NotFound)
    }

    pub async fn get_git_credential(&self, id: &str) -> Result<Option<GitCredential>> {
        Ok(sqlx::query_as("SELECT * FROM git_credentials WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub async fn list_git_credentials(&self) -> Result<Vec<GitCredential>> {
        Ok(
            sqlx::query_as("SELECT * FROM git_credentials ORDER BY name")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    pub async fn delete_git_credential(&self, id: &str) -> Result<()> {
        let n = sqlx::query("DELETE FROM git_credentials WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            Err(DbError::NotFound)
        } else {
            Ok(())
        }
    }

    /// Store registry credentials; the password is encrypted by the caller
    /// with AAD `registry:<id>`.
    pub async fn insert_registry(
        &self,
        id: &str,
        name: &str,
        server: &str,
        username: &str,
        password_enc: &str,
    ) -> Result<Registry> {
        sqlx::query(
            "INSERT INTO registries (id, name, server, username, password_enc, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(name)
        .bind(server)
        .bind(username)
        .bind(password_enc)
        .bind(now())
        .execute(&self.pool)
        .await
        .map_err(|e| DbError::from_write(e, "registry"))?;
        self.get_registry(id).await?.ok_or(DbError::NotFound)
    }

    pub async fn get_registry(&self, id: &str) -> Result<Option<Registry>> {
        Ok(sqlx::query_as("SELECT * FROM registries WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub async fn list_registries(&self) -> Result<Vec<Registry>> {
        Ok(sqlx::query_as("SELECT * FROM registries ORDER BY name")
            .fetch_all(&self.pool)
            .await?)
    }

    pub async fn delete_registry(&self, id: &str) -> Result<()> {
        let n = sqlx::query("DELETE FROM registries WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            Err(DbError::NotFound)
        } else {
            Ok(())
        }
    }

    pub async fn add_volume(
        &self,
        app_id: &str,
        name: &str,
        mount_path: &str,
    ) -> Result<AppVolume> {
        sqlx::query(
            "INSERT INTO app_volumes (app_id, name, mount_path, created_at) VALUES (?, ?, ?, ?)",
        )
        .bind(app_id)
        .bind(name)
        .bind(mount_path)
        .bind(now())
        .execute(&self.pool)
        .await
        .map_err(|e| DbError::from_write(e, "volume"))?;
        Ok(AppVolume {
            app_id: app_id.into(),
            name: name.into(),
            mount_path: mount_path.into(),
            created_at: now(),
        })
    }

    pub async fn list_volumes(&self, app_id: &str) -> Result<Vec<AppVolume>> {
        Ok(
            sqlx::query_as("SELECT * FROM app_volumes WHERE app_id = ? ORDER BY name")
                .bind(app_id)
                .fetch_all(&self.pool)
                .await?,
        )
    }

    pub async fn delete_volume(&self, app_id: &str, name: &str) -> Result<()> {
        let n = sqlx::query("DELETE FROM app_volumes WHERE app_id = ? AND name = ?")
            .bind(app_id)
            .bind(name)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            Err(DbError::NotFound)
        } else {
            Ok(())
        }
    }

    pub async fn set_webhook_secret(&self, app_id: &str, secret_enc: Option<&str>) -> Result<()> {
        sqlx::query("UPDATE applications SET webhook_secret_enc = ?, updated_at = ? WHERE id = ?")
            .bind(secret_enc)
            .bind(now())
            .bind(app_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Record a webhook delivery. Returns false if it was already seen
    /// (a replay). Deliveries older than 7 days are forgotten.
    pub async fn record_webhook_delivery(&self, id: &str, app_id: &str) -> Result<bool> {
        let t = now();
        sqlx::query("DELETE FROM webhook_deliveries WHERE received_at < ?")
            .bind(t - 7 * 86400)
            .execute(&self.pool)
            .await?;
        let n = sqlx::query(
            "INSERT INTO webhook_deliveries (id, app_id, received_at) VALUES (?, ?, ?) ON CONFLICT(id) DO NOTHING",
        )
        .bind(id)
        .bind(app_id)
        .bind(t)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ambideploy_core::model::DeploymentStatus as S;

    async fn db_with_app() -> (Db, Application) {
        let db = Db::open_in_memory().await.unwrap();
        let p = db.create_project("demo", "").await.unwrap();
        let app = db
            .create_application(&NewApplication {
                memory_limit_mb: Some(128),
                health_check_path: Some("/".into()),
                ..NewApplication::image(&p.id, "web", "nginx:1.27", 80)
            })
            .await
            .unwrap();
        (db, app)
    }

    #[tokio::test]
    async fn migrations_apply_and_initial_owner_requires_token() {
        let db = Db::open_in_memory().await.unwrap();
        assert_eq!(db.count_users().await.unwrap(), 0);
        assert!(db.create_initial_owner("nope", "admin", "h").await.is_err());
        db.create_setup_token("tokhash", 600).await.unwrap();
        assert!(db.setup_token_valid("tokhash").await.unwrap());
        let u = db
            .create_initial_owner("tokhash", "admin", "h")
            .await
            .unwrap();
        assert_eq!(u.role, "owner");
        // token single-use and setup only once
        assert!(!db.setup_token_valid("tokhash").await.unwrap());
        db.create_setup_token("tok2", 600).await.unwrap();
        assert!(matches!(
            db.create_initial_owner("tok2", "x", "h").await,
            Err(DbError::Conflict(_))
        ));
    }

    #[tokio::test]
    async fn expired_setup_token_rejected() {
        let db = Db::open_in_memory().await.unwrap();
        db.create_setup_token("t", -1).await.unwrap();
        assert!(db.create_initial_owner("t", "admin", "h").await.is_err());
    }

    #[tokio::test]
    async fn sessions_expire() {
        let db = Db::open_in_memory().await.unwrap();
        let u = db.create_user("bob", "h", "admin").await.unwrap();
        db.create_session("s1", &u.id, "csrf", 60, None, None)
            .await
            .unwrap();
        db.create_session("s2", &u.id, "csrf", -1, None, None)
            .await
            .unwrap();
        assert!(db.get_session("s1").await.unwrap().is_some());
        assert!(db.get_session("s2").await.unwrap().is_none());
        db.delete_session("s1").await.unwrap();
        assert!(db.get_session("s1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn job_queue_per_app_lock_and_state_machine() {
        let (db, app) = db_with_app().await;
        let d1 = db
            .enqueue_deployment(&app.id, "nginx:1", "manual", None, None)
            .await
            .unwrap();
        let d2 = db
            .enqueue_deployment(&app.id, "nginx:2", "manual", None, None)
            .await
            .unwrap();
        let j1 = db.claim_next_job().await.unwrap().unwrap();
        assert_eq!(j1.deployment_id, d1.id);
        // same app: second job blocked while first is running
        assert!(db.claim_next_job().await.unwrap().is_none());
        db.transition_deployment(&d1.id, S::Pulling, None)
            .await
            .unwrap();
        assert!(
            db.transition_deployment(&d1.id, S::Queued, None)
                .await
                .is_err()
        );
        db.transition_deployment(&d1.id, S::Success, None)
            .await
            .unwrap();
        let d = db.get_deployment(&d1.id).await.unwrap().unwrap();
        assert!(d.finished_at.is_some() && d.started_at.is_some());
        db.finish_job(&j1.id).await.unwrap();
        let j2 = db.claim_next_job().await.unwrap().unwrap();
        assert_eq!(j2.deployment_id, d2.id);
        db.retry_job(&j2.id, 3600).await.unwrap();
        assert!(
            db.claim_next_job().await.unwrap().is_none(),
            "backoff respected"
        );
    }

    #[tokio::test]
    async fn routes_from_domains_and_containers() {
        let (db, app) = db_with_app().await;
        db.add_domain(&NewDomain {
            app_id: app.id.clone(),
            domain: "web.example.com".into(),
            path_prefix: "/".into(),
            ssl_enabled: false,
            redirect_https: false,
            websocket_enabled: true,
        })
        .await
        .unwrap();
        // duplicate domain detected by UNIQUE constraint
        let dup = db
            .add_domain(&NewDomain {
                app_id: app.id.clone(),
                domain: "web.example.com".into(),
                path_prefix: "/".into(),
                ssl_enabled: false,
                redirect_https: false,
                websocket_enabled: true,
            })
            .await;
        assert!(matches!(dup, Err(DbError::Conflict(_))));

        let r = db.desired_routes(None).await.unwrap();
        assert_eq!(r.len(), 1);
        assert!(r[0].upstreams.is_empty());

        let dep = db
            .enqueue_deployment(&app.id, "nginx", "manual", None, None)
            .await
            .unwrap();
        db.upsert_container(&DeploymentContainer {
            deployment_id: dep.id.clone(),
            container_id: "c1".into(),
            container_name: "n".into(),
            replica: 0,
            upstream_host: Some("172.20.0.5".into()),
            upstream_port: Some(80),
            state: "running".into(),
        })
        .await
        .unwrap();
        db.set_current_deployment(&app.id, Some(&dep.id))
            .await
            .unwrap();
        let r = db.desired_routes(None).await.unwrap();
        assert_eq!(r[0].upstreams[0].host, "172.20.0.5");

        let s1 = db.store_route_snapshot(r.clone()).await.unwrap();
        let s2 = db.store_route_snapshot(r).await.unwrap();
        assert_eq!(s1.version, 1);
        assert_eq!(s2.version, 1, "unchanged routes do not bump version");
        db.set_containers_state(&dep.id, "draining").await.unwrap();
        let s3 = db
            .store_route_snapshot(db.desired_routes(None).await.unwrap())
            .await
            .unwrap();
        assert_eq!(s3.version, 2);
        assert!(s3.routes[0].upstreams.is_empty());
        assert_eq!(
            db.latest_route_snapshot().await.unwrap().unwrap().version,
            2
        );
    }

    #[tokio::test]
    async fn file_db_wal_and_backup() {
        let dir = std::env::temp_dir().join(format!("ambi-db-{}", new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(&dir.join("a.db")).await.unwrap();
        let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(mode, "wal");
        let fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(fk, 1);
        db.create_project("p", "").await.unwrap();
        db.backup_to(&dir.join("b.db")).await.unwrap();
        let restored = Db::open(&dir.join("b.db")).await.unwrap();
        assert_eq!(restored.list_projects().await.unwrap().len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn cert(id: &str, name: &str, not_after: i64) -> NewCertificate {
        NewCertificate {
            id: id.into(),
            names: vec![name.into()],
            source: "acme",
            issuer: "CN=test".into(),
            cert_pem: "PEM".into(),
            key_enc: "enc".into(),
            not_before: 0,
            not_after,
        }
    }

    #[tokio::test]
    async fn acme_renewal_replaces_previous_certificate_and_prunes() {
        let db = Db::open_in_memory().await.unwrap();
        db.mark_acme_failed("a.example.com", "boom", 100)
            .await
            .unwrap();
        db.mark_acme_failed("a.example.com", "boom again", 200)
            .await
            .unwrap();
        let o = db.get_acme_order("a.example.com").await.unwrap().unwrap();
        assert_eq!(
            (o.status.as_str(), o.failures, o.next_attempt_at),
            ("failed", 2, 200)
        );

        db.store_acme_certificate("a.example.com", &cert("c1", "a.example.com", 1000))
            .await
            .unwrap();
        let o = db.get_acme_order("a.example.com").await.unwrap().unwrap();
        assert_eq!(
            (o.status.as_str(), o.failures, o.certificate_id.as_deref()),
            ("valid", 0, Some("c1"))
        );

        // Renewal swaps the certificate atomically and retires the old one.
        db.store_acme_certificate("a.example.com", &cert("c2", "a.example.com", 2000))
            .await
            .unwrap();
        let ids: Vec<String> = db
            .list_certificates()
            .await
            .unwrap()
            .into_iter()
            .map(|c| c.id)
            .collect();
        assert_eq!(ids, vec!["c2"]);

        // A custom certificate is never pruned with ACME state.
        let mut custom = cert("u1", "a.example.com", 3000);
        custom.source = "custom";
        db.insert_certificate(&custom).await.unwrap();
        assert_eq!(db.prune_acme(&[]).await.unwrap(), 1);
        assert!(db.get_acme_order("a.example.com").await.unwrap().is_none());
        let ids: Vec<String> = db
            .list_certificates()
            .await
            .unwrap()
            .into_iter()
            .map(|c| c.id)
            .collect();
        assert_eq!(ids, vec!["u1"]);
    }
}
