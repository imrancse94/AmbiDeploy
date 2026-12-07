//! Managed database engines: images, data directories, credentials,
//! health checks and the backup/restore commands run inside the container.
//!
//! Everything here is fixed per engine. Users choose an engine, a version
//! tag and limits; they never supply commands, images or mount points, so a
//! database request cannot be turned into an arbitrary container.

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DbEngine {
    Postgres,
    Mysql,
    Mariadb,
    Redis,
    Valkey,
    Mongodb,
}

pub const ALL_ENGINES: [DbEngine; 6] = [
    DbEngine::Postgres,
    DbEngine::Mysql,
    DbEngine::Mariadb,
    DbEngine::Redis,
    DbEngine::Valkey,
    DbEngine::Mongodb,
];

/// Label carried by database containers and volumes (value: database id).
pub const DATABASE_LABEL: &str = "io.ambideploy.database";

/// File the Redis/Valkey entrypoint picks up on start to restore a backup.
pub const KV_RESTORE_FILE: &str = "ambideploy-restore.rdb";

impl DbEngine {
    pub fn parse(s: &str) -> Result<Self, CoreError> {
        Ok(match s {
            "postgres" | "postgresql" => Self::Postgres,
            "mysql" => Self::Mysql,
            "mariadb" => Self::Mariadb,
            "redis" => Self::Redis,
            "valkey" => Self::Valkey,
            "mongodb" | "mongo" => Self::Mongodb,
            _ => {
                return Err(CoreError::InvalidName(format!(
                    "unknown database engine '{s}'"
                )));
            }
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
            Self::Mariadb => "mariadb",
            Self::Redis => "redis",
            Self::Valkey => "valkey",
            Self::Mongodb => "mongodb",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Postgres => "PostgreSQL",
            Self::Mysql => "MySQL",
            Self::Mariadb => "MariaDB",
            Self::Redis => "Redis",
            Self::Valkey => "Valkey",
            Self::Mongodb => "MongoDB",
        }
    }

    /// Official image repository on Docker Hub.
    pub fn image_repo(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
            Self::Mariadb => "mariadb",
            Self::Redis => "redis",
            Self::Valkey => "valkey/valkey",
            Self::Mongodb => "mongo",
        }
    }

    /// Suggested versions, newest first. Other tags of the official image
    /// are accepted if they pass `validate_version`.
    pub fn versions(self) -> &'static [&'static str] {
        match self {
            Self::Postgres => &["17", "16", "15", "14", "18"],
            Self::Mysql => &["8.4", "8.0"],
            Self::Mariadb => &["11.8", "11.4", "10.11"],
            Self::Redis => &["8.2", "7.4", "7.2"],
            Self::Valkey => &["8.1", "8.0", "7.2"],
            Self::Mongodb => &["8.0", "7.0"],
        }
    }

    pub fn default_version(self) -> &'static str {
        self.versions()[0]
    }

    pub fn port(self) -> u16 {
        match self {
            Self::Postgres => 5432,
            Self::Mysql | Self::Mariadb => 3306,
            Self::Redis | Self::Valkey => 6379,
            Self::Mongodb => 27017,
        }
    }

    /// Whether the engine has named databases and users.
    pub fn has_users(self) -> bool {
        !matches!(self, Self::Redis | Self::Valkey)
    }

    /// Where the image keeps its data (the volume mount point).
    pub fn data_dir(self, version: &str) -> &'static str {
        match self {
            // PostgreSQL 18 images moved PGDATA below /var/lib/postgresql
            // into a version-specific directory.
            Self::Postgres if major(version) >= 18 => "/var/lib/postgresql",
            Self::Postgres => "/var/lib/postgresql/data",
            Self::Mysql | Self::Mariadb => "/var/lib/mysql",
            Self::Redis | Self::Valkey => "/data",
            Self::Mongodb => "/data/db",
        }
    }

    /// Whether dumps should be gzip-compressed by the control plane (text
    /// dumps); the other formats are already compressed.
    pub fn compress_dump(self) -> bool {
        matches!(self, Self::Mysql | Self::Mariadb)
    }

    pub fn dump_extension(self) -> &'static str {
        match self {
            Self::Postgres => "pgdump",
            Self::Mysql | Self::Mariadb => "sql.gz",
            Self::Redis | Self::Valkey => "rdb",
            Self::Mongodb => "archive.gz",
        }
    }

    fn server_bin(self) -> &'static str {
        match self {
            Self::Valkey => "valkey-server",
            _ => "redis-server",
        }
    }

    fn cli_bin(self) -> &'static str {
        match self {
            Self::Valkey => "valkey-cli",
            _ => "redis-cli",
        }
    }
}

fn major(version: &str) -> u32 {
    version
        .split(['.', '-'])
        .next()
        .and_then(|m| m.parse().ok())
        .unwrap_or(0)
}

/// An image tag: digits first, then letters, digits, '.', '-' (for example
/// `17`, `8.4`, `16-alpine`, `11.4.5-noble`).
pub fn validate_version(v: &str) -> Result<(), CoreError> {
    let ok = !v.is_empty()
        && v.len() <= 32
        && v.as_bytes()[0].is_ascii_digit()
        && v.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(CoreError::InvalidName(
            "version must be an image tag such as 17 or 8.4".into(),
        ))
    }
}

/// `validate_version` plus engine minimums the restore logic relies on.
pub fn validate_engine_version(engine: DbEngine, v: &str) -> Result<(), CoreError> {
    validate_version(v)?;
    let min = match engine {
        DbEngine::Postgres => 13,
        DbEngine::Mysql => 8,
        DbEngine::Mariadb => 10,
        DbEngine::Redis | DbEngine::Valkey => 7,
        DbEngine::Mongodb => 6,
    };
    if major(v) < min {
        return Err(CoreError::InvalidName(format!(
            "{} {v} is not supported; use version {min} or newer",
            engine.label()
        )));
    }
    Ok(())
}

/// Database and user names: start with a letter; letters, digits, '_'.
pub fn validate_identifier(v: &str, what: &str) -> Result<(), CoreError> {
    let ok = !v.is_empty()
        && v.len() <= 63
        && v.as_bytes()[0].is_ascii_alphabetic()
        && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(CoreError::InvalidName(format!(
            "{what} must start with a letter and contain only letters, digits and '_'"
        )))
    }
}

/// Generated passwords use only these characters, so they never need
/// escaping in URLs, shells or client configuration files.
pub fn validate_password(v: &str) -> Result<(), CoreError> {
    if (16..=128).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric()) {
        Ok(())
    } else {
        Err(CoreError::InvalidEnv(
            "database passwords must be 16-128 letters and digits".into(),
        ))
    }
}

/// Credentials of one database. `root_password` is used by MySQL/MariaDB
/// (root) and MongoDB (admin user = `username`).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DbCredentials {
    pub database: String,
    pub username: String,
    pub password: String,
    pub root_password: String,
}

impl std::fmt::Debug for DbCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbCredentials")
            .field("database", &self.database)
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

impl DbCredentials {
    pub fn validate(&self, engine: DbEngine) -> Result<(), CoreError> {
        validate_identifier(&self.database, "database name")?;
        validate_identifier(&self.username, "user name")?;
        validate_password(&self.password)?;
        validate_password(&self.root_password)?;
        if matches!(engine, DbEngine::Mysql | DbEngine::Mariadb)
            && self.username.eq_ignore_ascii_case("root")
        {
            return Err(CoreError::InvalidName(
                "choose a user name other than root".into(),
            ));
        }
        Ok(())
    }
}

/// How the worker creates the container for one engine.
pub struct ContainerSpec {
    pub image: String,
    pub env: Vec<(String, String)>,
    pub entrypoint: Option<Vec<String>>,
    pub cmd: Option<Vec<String>>,
    /// `CMD-SHELL` health check.
    pub health: String,
    pub data_dir: &'static str,
}

pub fn container_spec(engine: DbEngine, version: &str, c: &DbCredentials) -> ContainerSpec {
    let image = format!("{}:{version}", engine.image_repo());
    let s = |k: &str, v: &str| (k.to_string(), v.to_string());
    let data_dir = engine.data_dir(version);
    match engine {
        DbEngine::Postgres => ContainerSpec {
            image,
            env: vec![
                s("POSTGRES_USER", &c.username),
                s("POSTGRES_PASSWORD", &c.password),
                s("POSTGRES_DB", &c.database),
            ],
            entrypoint: None,
            cmd: None,
            // Only the real server (after init scripts) listens on TCP.
            health: r#"pg_isready -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB""#.into(),
            data_dir,
        },
        DbEngine::Mysql => ContainerSpec {
            image,
            env: vec![
                s("MYSQL_ROOT_PASSWORD", &c.root_password),
                s("MYSQL_USER", &c.username),
                s("MYSQL_PASSWORD", &c.password),
                s("MYSQL_DATABASE", &c.database),
            ],
            entrypoint: None,
            cmd: None,
            // The init-time server runs with networking disabled, so a TCP
            // ping only succeeds once initialisation has finished.
            health: r#"mysqladmin ping -h 127.0.0.1 -uroot -p"$MYSQL_ROOT_PASSWORD" --silent"#
                .into(),
            data_dir,
        },
        DbEngine::Mariadb => ContainerSpec {
            image,
            env: vec![
                s("MARIADB_ROOT_PASSWORD", &c.root_password),
                s("MARIADB_USER", &c.username),
                s("MARIADB_PASSWORD", &c.password),
                s("MARIADB_DATABASE", &c.database),
            ],
            entrypoint: None,
            cmd: None,
            health: "healthcheck.sh --connect --innodb_initialized".into(),
            data_dir,
        },
        DbEngine::Redis | DbEngine::Valkey => {
            // A pending restore file replaces the dataset before the server
            // starts; the image entrypoint then fixes ownership and drops
            // root as usual.
            // Redis 7+ and Valkey keep a multi-part AOF whose base file may
            // be in RDB format, so the dump becomes the new AOF base.
            let script = format!(
                "if [ -f /data/{KV_RESTORE_FILE} ]; then rm -rf /data/appendonlydir /data/appendonly.aof /data/dump.rdb; mkdir /data/appendonlydir; mv /data/{KV_RESTORE_FILE} /data/appendonlydir/appendonly.aof.1.base.rdb; printf 'file appendonly.aof.1.base.rdb seq 1 type b\\n' > /data/appendonlydir/appendonly.aof.manifest; fi; exec docker-entrypoint.sh {} --appendonly yes --appenddirname appendonlydir --appendfilename appendonly.aof --requirepass \"$KV_PASSWORD\"",
                engine.server_bin()
            );
            ContainerSpec {
                image,
                env: vec![
                    s("KV_PASSWORD", &c.password),
                    // Read by redis-cli/valkey-cli instead of `-a`.
                    s("REDISCLI_AUTH", &c.password),
                    s("VALKEYCLI_AUTH", &c.password),
                ],
                entrypoint: Some(vec!["sh".into(), "-c".into(), script]),
                cmd: Some(vec![]),
                health: format!("{} -h 127.0.0.1 ping | grep -q PONG", engine.cli_bin()),
                data_dir,
            }
        }
        DbEngine::Mongodb => ContainerSpec {
            image,
            env: vec![
                s("MONGO_INITDB_ROOT_USERNAME", &c.username),
                s("MONGO_INITDB_ROOT_PASSWORD", &c.root_password),
                s("MONGO_INITDB_DATABASE", &c.database),
            ],
            entrypoint: None,
            cmd: None,
            health: r#"mongosh --quiet --host 127.0.0.1 -u "$MONGO_INITDB_ROOT_USERNAME" -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin --eval "db.adminCommand('ping').ok" | grep -q 1"#.into(),
            data_dir,
        },
    }
}

/// Command run inside the container that writes a consistent dump to
/// stdout. Credentials come from the container's environment, never from
/// the command line built here.
pub fn dump_command(engine: DbEngine) -> Vec<String> {
    let sh = |s: &str| vec!["sh".to_string(), "-c".to_string(), s.to_string()];
    match engine {
        DbEngine::Postgres => sh(
            r#"export PGPASSWORD="$POSTGRES_PASSWORD"; exec pg_dump -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc --no-owner"#,
        ),
        DbEngine::Mysql => sh(
            r#"export MYSQL_PWD="$MYSQL_ROOT_PASSWORD"; exec mysqldump -h 127.0.0.1 -uroot --single-transaction --routines --triggers --events --databases "$MYSQL_DATABASE""#,
        ),
        DbEngine::Mariadb => sh(
            r#"export MYSQL_PWD="$MARIADB_ROOT_PASSWORD"; exec mariadb-dump -h 127.0.0.1 -uroot --single-transaction --routines --triggers --events --databases "$MARIADB_DATABASE""#,
        ),
        DbEngine::Redis | DbEngine::Valkey => sh(&format!(
            "set -e; f=$(mktemp); {} -h 127.0.0.1 --rdb \"$f\" 1>&2; cat \"$f\"; rm -f \"$f\"",
            engine.cli_bin()
        )),
        DbEngine::Mongodb => sh(
            r#"exec mongodump --host 127.0.0.1 -u "$MONGO_INITDB_ROOT_USERNAME" -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin --archive --gzip"#,
        ),
    }
}

/// Command that reads a dump from stdin and restores it, replacing the
/// objects it contains. `None` for engines restored by file replacement
/// (Redis, Valkey: see `KV_RESTORE_FILE`).
pub fn restore_command(engine: DbEngine) -> Option<Vec<String>> {
    let sh = |s: &str| Some(vec!["sh".to_string(), "-c".to_string(), s.to_string()]);
    match engine {
        DbEngine::Postgres => sh(
            r#"export PGPASSWORD="$POSTGRES_PASSWORD"; exec pg_restore -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists --no-owner --exit-on-error"#,
        ),
        DbEngine::Mysql => {
            sh(r#"export MYSQL_PWD="$MYSQL_ROOT_PASSWORD"; exec mysql -h 127.0.0.1 -uroot"#)
        }
        DbEngine::Mariadb => {
            sh(r#"export MYSQL_PWD="$MARIADB_ROOT_PASSWORD"; exec mariadb -h 127.0.0.1 -uroot"#)
        }
        DbEngine::Redis | DbEngine::Valkey => None,
        DbEngine::Mongodb => sh(
            r#"exec mongorestore --host 127.0.0.1 -u "$MONGO_INITDB_ROOT_USERNAME" -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin --archive --gzip --drop"#,
        ),
    }
}

/// Connection URL for clients on the project network (`host` is the
/// database's network alias) or, for external access, the server address.
pub fn connection_url(engine: DbEngine, host: &str, port: u16, c: &DbCredentials) -> String {
    match engine {
        DbEngine::Postgres => format!(
            "postgres://{}:{}@{host}:{port}/{}",
            c.username, c.password, c.database
        ),
        DbEngine::Mysql | DbEngine::Mariadb => format!(
            "mysql://{}:{}@{host}:{port}/{}",
            c.username, c.password, c.database
        ),
        DbEngine::Redis | DbEngine::Valkey => {
            format!("redis://default:{}@{host}:{port}/0", c.password)
        }
        DbEngine::Mongodb => format!(
            "mongodb://{}:{}@{host}:{port}/{}?authSource=admin",
            c.username, c.root_password, c.database
        ),
    }
}

/// Container name for a database id.
pub fn container_name(database_id: &str) -> String {
    format!("ambi-db-{}", short_id(database_id))
}

/// Data volume name for a database id (accepted by `validate_volume_ref`).
pub fn volume_name(database_id: &str) -> String {
    crate::source::app_volume_name(database_id, "data")
}

fn short_id(id: &str) -> String {
    id.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(12)
        .collect::<String>()
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn creds() -> DbCredentials {
        DbCredentials {
            database: "app".into(),
            username: "app".into(),
            password: "a".repeat(24),
            root_password: "b".repeat(24),
        }
    }

    #[test]
    fn engines_parse_and_versions_validate() {
        for e in ALL_ENGINES {
            assert_eq!(DbEngine::parse(e.as_str()).unwrap(), e);
            for v in e.versions() {
                validate_version(v).unwrap();
            }
        }
        assert!(DbEngine::parse("oracle").is_err());
        for bad in ["", "latest", "17;rm", "../17", "17 ", "17@sha256:x", "V17"] {
            assert!(validate_version(bad).is_err(), "{bad}");
        }
        validate_version("16-alpine").unwrap();
        assert!(validate_engine_version(DbEngine::Redis, "6.2").is_err());
        validate_engine_version(DbEngine::Redis, "7.4-alpine").unwrap();
    }

    #[test]
    fn identifiers_and_passwords() {
        validate_identifier("app_db1", "x").unwrap();
        for bad in ["", "1db", "db-name", "db;drop", "a b", &"a".repeat(64)] {
            assert!(validate_identifier(bad, "x").is_err(), "{bad}");
        }
        assert!(validate_password("short").is_err());
        assert!(validate_password(&format!("{}'", "a".repeat(20))).is_err());
        let mut c = creds();
        c.validate(DbEngine::Mysql).unwrap();
        c.username = "ROOT".into();
        assert!(c.validate(DbEngine::Mysql).is_err());
        c.validate(DbEngine::Postgres).unwrap();
    }

    #[test]
    fn specs_keep_secrets_out_of_commands() {
        let c = creds();
        for e in ALL_ENGINES {
            let spec = container_spec(e, e.default_version(), &c);
            assert!(spec.image.starts_with(e.image_repo()));
            let mut cmds = vec![spec.health.clone()];
            cmds.extend(spec.entrypoint.clone().unwrap_or_default());
            cmds.extend(dump_command(e));
            cmds.extend(restore_command(e).unwrap_or_default());
            for s in cmds {
                assert!(
                    !s.contains(&c.password) && !s.contains(&c.root_password),
                    "{s}"
                );
            }
            assert!(
                spec.env
                    .iter()
                    .any(|(_, v)| v == &c.password || v == &c.root_password)
            );
        }
        assert_eq!(
            DbEngine::Postgres.data_dir("17"),
            "/var/lib/postgresql/data"
        );
        assert_eq!(DbEngine::Postgres.data_dir("18"), "/var/lib/postgresql");
        assert_eq!(
            DbEngine::Postgres.data_dir("18-alpine"),
            "/var/lib/postgresql"
        );
    }

    #[test]
    fn names_and_urls() {
        let id = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
        assert_eq!(container_name(id), "ambi-db-0f1e2d3c4b5a");
        crate::worker_api::validate_volume_ref(&volume_name(id)).unwrap();
        let u = connection_url(DbEngine::Postgres, "db", 5432, &creds());
        assert!(u.starts_with("postgres://app:") && u.ends_with("@db:5432/app"));
        let u = connection_url(DbEngine::Redis, "cache", 6379, &creds());
        assert!(u.starts_with("redis://default:"));
    }
}
