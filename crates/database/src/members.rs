//! Project membership.

use serde::Serialize;
use sqlx::FromRow;

use crate::{Db, Result};

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct ProjectMember {
    pub user_id: String,
    pub username: String,
    pub role: String,
}

impl Db {
    /// `(project id, role)` of every project the user belongs to.
    pub async fn memberships(&self, user_id: &str) -> Result<Vec<(String, String)>> {
        Ok(
            sqlx::query_as("SELECT project_id, role FROM project_members WHERE user_id = ?")
                .bind(user_id)
                .fetch_all(&self.pool)
                .await?,
        )
    }

    pub async fn project_members(&self, project_id: &str) -> Result<Vec<ProjectMember>> {
        Ok(sqlx::query_as(
            "SELECT m.user_id, u.username, m.role FROM project_members m
             JOIN users u ON u.id = m.user_id WHERE m.project_id = ? ORDER BY u.username",
        )
        .bind(project_id)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn set_project_member(
        &self,
        project_id: &str,
        user_id: &str,
        role: &str,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO project_members (project_id, user_id, role) VALUES (?, ?, ?)
             ON CONFLICT(project_id, user_id) DO UPDATE SET role = excluded.role",
        )
        .bind(project_id)
        .bind(user_id)
        .bind(role)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn remove_project_member(&self, project_id: &str, user_id: &str) -> Result<bool> {
        Ok(
            sqlx::query("DELETE FROM project_members WHERE project_id = ? AND user_id = ?")
                .bind(project_id)
                .bind(user_id)
                .execute(&self.pool)
                .await?
                .rows_affected()
                == 1,
        )
    }
}
