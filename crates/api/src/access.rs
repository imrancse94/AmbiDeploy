//! Project-level authorization.
//!
//! Owners and administrators reach everything. Developers and viewers reach
//! only the projects they are members of; writing needs the developer role
//! both on the account and on the project. Anything outside a user's
//! projects answers "not found", so its existence is not revealed.

use std::collections::HashSet;

use ambideploy_database::{
    Application, Backup, Deployment, Domain, ManagedDatabase, Project, ProjectMember,
};

use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::state::AppState;

type Result<T> = std::result::Result<T, ApiError>;

impl AuthUser {
    pub fn can_see(&self, project_id: &str) -> bool {
        self.is_admin() || self.projects.contains_key(project_id)
    }

    pub fn can_write_on(&self, project_id: &str) -> bool {
        self.is_admin()
            || (self.user.role == "developer"
                && self.projects.get(project_id).is_some_and(|r| r != "viewer"))
    }

    /// Whether any project is writable (for showing forms).
    pub fn can_write_somewhere(&self) -> bool {
        self.is_admin() || self.projects.keys().any(|p| self.can_write_on(p))
    }

    pub fn require_see(&self, project_id: &str) -> Result<()> {
        if self.can_see(project_id) {
            Ok(())
        } else {
            Err(ApiError::NotFound)
        }
    }

    pub fn require_write_on(&self, project_id: &str) -> Result<()> {
        self.require_see(project_id)?;
        if self.can_write_on(project_id) {
            Ok(())
        } else {
            Err(ApiError::Forbidden)
        }
    }
}

pub async fn app(st: &AppState, u: &AuthUser, id: &str) -> Result<Application> {
    let a = st.db.get_application(id).await?.ok_or(ApiError::NotFound)?;
    u.require_see(&a.project_id)?;
    Ok(a)
}

pub async fn app_write(st: &AppState, u: &AuthUser, id: &str) -> Result<Application> {
    let a = app(st, u, id).await?;
    u.require_write_on(&a.project_id)?;
    Ok(a)
}

pub async fn deployment(
    st: &AppState,
    u: &AuthUser,
    id: &str,
) -> Result<(Deployment, Application)> {
    let d = st.db.get_deployment(id).await?.ok_or(ApiError::NotFound)?;
    let a = app(st, u, &d.app_id).await?;
    Ok((d, a))
}

pub async fn domain(st: &AppState, u: &AuthUser, id: &str) -> Result<(Domain, Application)> {
    let d = st.db.get_domain(id).await?.ok_or(ApiError::NotFound)?;
    let a = app(st, u, &d.app_id).await?;
    Ok((d, a))
}

pub async fn database(st: &AppState, u: &AuthUser, id: &str) -> Result<ManagedDatabase> {
    let d = st.db.get_database(id).await?.ok_or(ApiError::NotFound)?;
    u.require_see(&d.project_id)?;
    Ok(d)
}

/// Control-plane backups, and backups of deleted databases, are for
/// administrators.
pub async fn backup(st: &AppState, u: &AuthUser, id: &str) -> Result<Backup> {
    let b = st.db.get_backup(id).await?.ok_or(ApiError::NotFound)?;
    if !u.is_admin() {
        match (&b.source_id, b.kind.as_str()) {
            (Some(src), "database") => {
                database(st, u, src).await?;
            }
            _ => return Err(ApiError::NotFound),
        }
    }
    Ok(b)
}

pub async fn projects(st: &AppState, u: &AuthUser) -> Result<Vec<Project>> {
    let mut all = st.db.list_projects().await?;
    all.retain(|p| u.can_see(&p.id));
    Ok(all)
}

pub async fn apps(
    st: &AppState,
    u: &AuthUser,
    project_id: Option<&str>,
) -> Result<Vec<Application>> {
    let mut all = st.db.list_applications(project_id).await?;
    all.retain(|a| u.can_see(&a.project_id));
    Ok(all)
}

async fn app_ids(st: &AppState, u: &AuthUser) -> Result<HashSet<String>> {
    Ok(apps(st, u, None).await?.into_iter().map(|a| a.id).collect())
}

pub async fn domains(st: &AppState, u: &AuthUser, app_id: Option<&str>) -> Result<Vec<Domain>> {
    let mut all = st.db.list_domains(app_id).await?;
    if !u.is_admin() {
        let mine = app_ids(st, u).await?;
        all.retain(|d| mine.contains(&d.app_id));
    }
    Ok(all)
}

/// Newest deployments of one application, or of every visible one.
pub async fn deployments(
    st: &AppState,
    u: &AuthUser,
    app_id: Option<&str>,
    limit: i64,
) -> Result<Vec<Deployment>> {
    if let Some(id) = app_id {
        app(st, u, id).await?;
    } else if !u.is_admin() {
        let mut out = Vec::new();
        for id in app_ids(st, u).await? {
            out.extend(st.db.list_deployments(Some(&id), limit).await?);
        }
        out.sort_by_key(|x| std::cmp::Reverse(x.created_at));
        out.truncate(usize::try_from(limit).unwrap_or(0));
        return Ok(out);
    }
    Ok(st.db.list_deployments(app_id, limit).await?)
}

/// Backups the user may see.
pub async fn backups(
    st: &AppState,
    u: &AuthUser,
    kind: Option<&str>,
    source_id: Option<&str>,
    limit: i64,
) -> Result<Vec<Backup>> {
    if u.is_admin() {
        return Ok(st.db.list_backups(kind, source_id, limit).await?);
    }
    if kind.is_some_and(|k| k != "database") {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for d in st.db.list_databases(None).await? {
        if u.can_see(&d.project_id) && source_id.is_none_or(|s| s == d.id) {
            out.extend(
                st.db
                    .list_backups(Some("database"), Some(&d.id), limit)
                    .await?,
            );
        }
    }
    out.sort_by_key(|x| std::cmp::Reverse(x.created_at));
    out.truncate(usize::try_from(limit.max(0)).unwrap_or(0));
    Ok(out)
}

/// Worker containers belonging to visible applications.
pub async fn visible_apps_filter(st: &AppState, u: &AuthUser) -> Result<Option<HashSet<String>>> {
    Ok(if u.is_admin() {
        None
    } else {
        Some(app_ids(st, u).await?)
    })
}

/// Members must not claim traffic that another project's host names serve:
/// a path route or an exact name inside a wildcard would divert it.
pub async fn check_domain_claim(st: &AppState, u: &AuthUser, host: &str) -> Result<()> {
    if u.is_admin() {
        return Ok(());
    }
    if host.starts_with("*.") {
        return Err(ApiError::BadRequest(
            "only administrators can add wildcard domains".into(),
        ));
    }
    for d in st.db.list_domains(None).await? {
        let overlaps = d.domain == host
            || d.domain
                .strip_prefix('*')
                .is_some_and(|suffix| host.ends_with(suffix));
        if !overlaps {
            continue;
        }
        let owner = st.db.get_application(&d.app_id).await?;
        if !owner.is_some_and(|a| u.can_write_on(&a.project_id)) {
            return Err(ApiError::Conflict(format!(
                "{host} is used outside your projects; ask an administrator"
            )));
        }
    }
    Ok(())
}

/// Verifying a backup needs write access to its database's project.
pub async fn require_backup_write(st: &AppState, u: &AuthUser, b: &Backup) -> Result<()> {
    match &b.source_id {
        Some(src) if b.kind == "database" => {
            let d = database(st, u, src).await;
            match d {
                Ok(d) => u.require_write_on(&d.project_id),
                Err(_) => u.require_admin(),
            }
        }
        _ => u.require_admin(),
    }
}

// ------------------------------------------------------------------ members

/// Changing who can reach a project needs a signed-in administrator.
fn require_session_admin(u: &AuthUser) -> Result<()> {
    u.require_admin()?;
    if u.via_token {
        return Err(ApiError::Forbidden);
    }
    Ok(())
}

async fn audit(st: &AppState, u: &AuthUser, action: &str, target: &str) {
    let _ = st
        .db
        .audit(
            Some(&u.user.id),
            action,
            Some(target),
            u.ip_string().as_deref(),
            None,
        )
        .await;
}

pub async fn members(st: &AppState, u: &AuthUser, project_id: &str) -> Result<Vec<ProjectMember>> {
    u.require_admin()?;
    st.db
        .get_project(project_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(st.db.project_members(project_id).await?)
}

pub async fn set_member(
    st: &AppState,
    u: &AuthUser,
    project_id: &str,
    user_id: &str,
    role: &str,
) -> Result<()> {
    require_session_admin(u)?;
    if !matches!(role, "developer" | "viewer") {
        return Err(ApiError::BadRequest(
            "project role must be developer or viewer".into(),
        ));
    }
    st.db
        .get_project(project_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let t = st.db.get_user(user_id).await?.ok_or(ApiError::NotFound)?;
    if matches!(t.role.as_str(), "owner" | "admin") {
        return Err(ApiError::BadRequest(
            "administrators already reach every project".into(),
        ));
    }
    st.db.set_project_member(project_id, user_id, role).await?;
    audit(
        st,
        u,
        "project.member_set",
        &format!("{project_id}:{}", t.username),
    )
    .await;
    Ok(())
}

pub async fn remove_member(
    st: &AppState,
    u: &AuthUser,
    project_id: &str,
    user_id: &str,
) -> Result<()> {
    require_session_admin(u)?;
    if !st.db.remove_project_member(project_id, user_id).await? {
        return Err(ApiError::NotFound);
    }
    audit(
        st,
        u,
        "project.member_remove",
        &format!("{project_id}:{user_id}"),
    )
    .await;
    Ok(())
}
