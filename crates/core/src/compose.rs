//! Docker Compose support: validation of user-supplied Compose files and the
//! rewrite that places every service on the project's private network.
//!
//! Compose files come from users and repositories, so they are treated as
//! untrusted. Only a known-safe subset of keys is accepted. Anything that
//! reaches the host (privileged mode, host namespaces, bind mounts, devices,
//! capabilities, published ports) is refused with an explanation instead of
//! being silently dropped.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use crate::error::CoreError;
use crate::model::{APP_LABEL, OWNER_LABEL};

pub const MAX_COMPOSE_BYTES: usize = 256 * 1024;
pub const MAX_SERVICES: usize = 32;
pub const PROJECT_LABEL: &str = "io.ambideploy.project";

fn bad(msg: impl Into<String>) -> CoreError {
    CoreError::InvalidSource(msg.into())
}

/// Compose service names: lowercase letters, digits, `-` and `_`.
pub fn validate_service_name(s: &str) -> Result<(), CoreError> {
    let ok = !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && s.as_bytes()[0].is_ascii_alphanumeric();
    if ok {
        Ok(())
    } else {
        Err(bad(format!(
            "service name '{s}' must use lowercase letters, digits, '-' and '_'"
        )))
    }
}

/// Keys a service may use.
const SERVICE_KEYS: &[&str] = &[
    "image",
    "build",
    "command",
    "entrypoint",
    "environment",
    "env_file",
    "expose",
    "volumes",
    "depends_on",
    "healthcheck",
    "restart",
    "labels",
    "working_dir",
    "user",
    "deploy",
    "stop_grace_period",
    "stop_signal",
    "tmpfs",
    "init",
    "read_only",
    "shm_size",
    "hostname",
    "extra_hosts",
    "ulimits",
    "mem_limit",
    "cpus",
    "tty",
    "stdin_open",
    "platform",
    "pull_policy",
    "profiles",
    "networks",
];

/// Keys refused with a specific reason.
fn forbidden_reason(key: &str) -> Option<&'static str> {
    Some(match key {
        "ports" => {
            "publishes ports on the host; remove it and add a domain to the application instead (use 'expose' for internal ports)"
        }
        "privileged" | "cap_add" | "devices" | "security_opt" | "device_cgroup_rules" => {
            "grants host privileges"
        }
        "network_mode" | "pid" | "ipc" | "uts" | "userns_mode" | "cgroup" | "cgroup_parent" => {
            "shares a host namespace"
        }
        "links" | "external_links" => {
            "AmbiDeploy connects every service to the project network itself; services reach each other by service name"
        }
        "container_name" => "fixed container names collide between deployments",
        "volumes_from" => "shares volumes with other containers",
        "sysctls" | "oom_kill_disable" | "oom_score_adj" | "isolation" | "runtime" => {
            "changes host-level settings"
        }
        "logging" => "AmbiDeploy sets bounded logging for every container",
        "secrets" | "configs" => {
            "file-based secrets and configs read host files; use environment variables"
        }
        _ => return None,
    })
}

const TOP_KEYS: &[&str] = &["services", "volumes", "networks", "name", "version"];

/// The validated shape of a Compose file.
#[derive(Debug, Clone)]
pub struct ComposeSpec {
    pub doc: Value,
    pub services: Vec<String>,
    /// Whether any service builds from the repository.
    pub builds: bool,
}

/// Parse YAML (or JSON) into a JSON value.
pub fn parse(text: &str) -> Result<Value, CoreError> {
    if text.len() > MAX_COMPOSE_BYTES {
        return Err(bad("Compose file is larger than 256 KiB"));
    }
    let v: Value = serde_saphyr::from_str(text)
        .map_err(|e| bad(format!("Compose file is not valid YAML: {e}")))?;
    if !v.is_object() {
        return Err(bad("Compose file must be a mapping"));
    }
    Ok(v)
}

/// Parse and validate. `from_repo` allows `build` and `env_file`, whose
/// paths must stay inside the repository.
pub fn validate_compose(text: &str, from_repo: bool) -> Result<ComposeSpec, CoreError> {
    let doc = parse(text)?;
    validate_doc(doc, from_repo)
}

pub fn validate_doc(doc: Value, from_repo: bool) -> Result<ComposeSpec, CoreError> {
    let top = doc
        .as_object()
        .ok_or_else(|| bad("Compose file must be a mapping"))?;
    for k in top.keys() {
        if !TOP_KEYS.contains(&k.as_str()) && !k.starts_with("x-") {
            let why = match k.as_str() {
                "secrets" | "configs" => {
                    "file-based secrets and configs read host files; use environment variables"
                }
                _ => "is not supported",
            };
            return Err(bad(format!("top-level '{k}': {why}")));
        }
    }
    let services = top
        .get("services")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("Compose file has no services"))?;
    if services.is_empty() || services.len() > MAX_SERVICES {
        return Err(bad(format!(
            "Compose file must have 1-{MAX_SERVICES} services"
        )));
    }
    let volumes: Vec<String> = top
        .get("volumes")
        .and_then(Value::as_object)
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    if let Some(vols) = top.get("volumes").and_then(Value::as_object) {
        for (name, def) in vols {
            validate_service_name(name)
                .map_err(|_| bad(format!("volume name '{name}' is invalid")))?;
            if let Some(d) = def.as_object() {
                for k in d.keys() {
                    if !matches!(k.as_str(), "labels" | "name") {
                        return Err(bad(format!(
                            "volume '{name}': '{k}' is not supported (only local named volumes)"
                        )));
                    }
                }
                if d.contains_key("name") {
                    return Err(bad(format!(
                        "volume '{name}': a fixed 'name' could refer to a volume outside this application"
                    )));
                }
            } else if !def.is_null() {
                return Err(bad(format!("volume '{name}' must be a mapping")));
            }
        }
    }
    let networks = validate_networks(top.get("networks"))?;
    let mut builds = false;
    let mut names = Vec::new();
    for (name, svc) in services {
        validate_service_name(name)?;
        let svc = svc
            .as_object()
            .ok_or_else(|| bad(format!("service '{name}' must be a mapping")))?;
        for k in svc.keys() {
            if let Some(why) = forbidden_reason(k) {
                return Err(bad(format!("service '{name}': '{k}' {why}")));
            }
            if !SERVICE_KEYS.contains(&k.as_str()) && !k.starts_with("x-") {
                return Err(bad(format!("service '{name}': '{k}' is not supported")));
            }
        }
        match (svc.get("image"), svc.get("build")) {
            (None, None) => return Err(bad(format!("service '{name}' needs an image or a build"))),
            (Some(i), _) => {
                let i = i
                    .as_str()
                    .ok_or_else(|| bad(format!("service '{name}': image must be a string")))?;
                crate::model::validate_image_ref(i)?;
            }
            _ => {}
        }
        if let Some(b) = svc.get("build") {
            if !from_repo {
                return Err(bad(format!(
                    "service '{name}': 'build' needs a Git repository (inline Compose files can only use images)"
                )));
            }
            validate_build(name, b)?;
            builds = true;
        }
        if let Some(e) = svc.get("env_file") {
            if !from_repo {
                return Err(bad(format!(
                    "service '{name}': 'env_file' needs a Git repository"
                )));
            }
            let files: Vec<&Value> = match e {
                Value::Array(a) => a.iter().collect(),
                other => vec![other],
            };
            for f in files {
                let p = f
                    .as_str()
                    .or_else(|| f.get("path").and_then(Value::as_str))
                    .ok_or_else(|| bad(format!("service '{name}': invalid env_file")))?;
                crate::source::validate_repo_path(p.trim_start_matches("./"))?;
            }
        }
        if let Some(n) = svc.get("networks") {
            service_aliases(name, n, &networks)?;
        }
        if let Some(v) = svc.get("volumes") {
            let list = v
                .as_array()
                .ok_or_else(|| bad(format!("service '{name}': volumes must be a list")))?;
            for m in list {
                validate_mount(name, m, &volumes)?;
            }
        }
        if let Some(d) = svc.get("deploy").and_then(Value::as_object) {
            for k in d.keys() {
                if !matches!(k.as_str(), "resources" | "restart_policy") {
                    return Err(bad(format!(
                        "service '{name}': deploy.{k} is not supported (one copy per service)"
                    )));
                }
            }
        }
        if let Some(Value::Array(tmp)) = svc.get("tmpfs") {
            for t in tmp {
                let p = t.as_str().unwrap_or("");
                crate::source::validate_mount_path(p.split(':').next().unwrap_or(""))?;
            }
        }
        names.push(name.clone());
    }
    Ok(ComposeSpec {
        doc,
        services: names,
        builds,
    })
}

/// Top-level networks. Every service ends up on the one private project
/// network, so only plain local networks are accepted; they are dropped by
/// the rewrite. Anything that could join or create a network outside the
/// application is refused. Returns the declared names.
fn validate_networks(n: Option<&Value>) -> Result<Vec<String>, CoreError> {
    let Some(n) = n else {
        return Ok(Vec::new());
    };
    let n = n
        .as_object()
        .ok_or_else(|| bad("top-level 'networks' must be a mapping"))?;
    for (name, def) in n {
        validate_service_name(name)
            .map_err(|_| bad(format!("network name '{name}' is invalid")))?;
        let Some(d) = def.as_object() else {
            if def.is_null() {
                continue;
            }
            return Err(bad(format!("network '{name}' must be a mapping")));
        };
        for (k, v) in d {
            match k.as_str() {
                "labels" | "internal" => {}
                "driver" if v.as_str() == Some("bridge") => {}
                "driver" => {
                    return Err(bad(format!(
                        "network '{name}': only the 'bridge' driver is supported"
                    )));
                }
                "external" | "name" => {
                    return Err(bad(format!(
                        "network '{name}': '{k}' would join a network outside this application"
                    )));
                }
                _ => {
                    return Err(bad(format!(
                        "network '{name}': '{k}' is not supported (AmbiDeploy creates the project network)"
                    )));
                }
            }
        }
    }
    Ok(n.keys().cloned().collect())
}

/// A service's `networks`: a list or mapping of declared networks. Returns
/// the aliases it asks for, which the rewrite keeps on the project network.
fn service_aliases(
    service: &str,
    n: &Value,
    declared: &[String],
) -> Result<Vec<String>, CoreError> {
    let check = |net: &str| {
        if net == "default" || declared.iter().any(|d| d == net) {
            Ok(())
        } else {
            Err(bad(format!(
                "service '{service}': network '{net}' is not declared under top-level 'networks'"
            )))
        }
    };
    let mut aliases = Vec::new();
    match n {
        Value::Array(list) => {
            for net in list {
                check(net.as_str().ok_or_else(|| {
                    bad(format!(
                        "service '{service}': network names must be strings"
                    ))
                })?)?;
            }
        }
        Value::Object(map) => {
            for (net, opts) in map {
                check(net)?;
                let Some(o) = opts.as_object() else {
                    if opts.is_null() {
                        continue;
                    }
                    return Err(bad(format!(
                        "service '{service}': network '{net}' options must be a mapping"
                    )));
                };
                for (k, v) in o {
                    if k != "aliases" {
                        return Err(bad(format!(
                            "service '{service}': network option '{k}' is not supported (only 'aliases')"
                        )));
                    }
                    let list = v.as_array().ok_or_else(|| {
                        bad(format!("service '{service}': aliases must be a list"))
                    })?;
                    for a in list {
                        let a = a.as_str().unwrap_or("");
                        if !valid_alias(a) {
                            return Err(bad(format!(
                                "service '{service}': alias '{a}' must be a host name"
                            )));
                        }
                        if !aliases.iter().any(|x| x == a) {
                            aliases.push(a.to_string());
                        }
                    }
                }
            }
        }
        _ => {
            return Err(bad(format!(
                "service '{service}': networks must be a list or a mapping"
            )));
        }
    }
    Ok(aliases)
}

fn valid_alias(a: &str) -> bool {
    !a.is_empty()
        && a.len() <= 253
        && a.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
        && a.as_bytes()[0].is_ascii_alphanumeric()
}

fn validate_build(name: &str, b: &Value) -> Result<(), CoreError> {
    let ctx_ok = |c: &str| {
        let c = c.trim_start_matches("./");
        let c = if c.is_empty() { "." } else { c };
        crate::source::validate_repo_path(c.trim_end_matches('/')).map_err(|_| {
            bad(format!(
                "service '{name}': build context must be a path inside the repository"
            ))
        })
    };
    match b {
        Value::String(c) => ctx_ok(c),
        Value::Object(m) => {
            for k in m.keys() {
                if !matches!(
                    k.as_str(),
                    "context" | "dockerfile" | "args" | "target" | "labels"
                ) {
                    return Err(bad(format!("service '{name}': build.{k} is not supported")));
                }
            }
            if let Some(c) = m.get("context") {
                ctx_ok(
                    c.as_str()
                        .ok_or_else(|| bad("build.context must be a string"))?,
                )?;
            }
            if let Some(d) = m.get("dockerfile") {
                let d = d
                    .as_str()
                    .ok_or_else(|| bad("build.dockerfile must be a string"))?;
                crate::source::validate_repo_path(d.trim_start_matches("./"))?;
            }
            Ok(())
        }
        _ => Err(bad(format!("service '{name}': invalid build"))),
    }
}

/// Only named volumes declared at the top level may be mounted.
fn validate_mount(name: &str, m: &Value, declared: &[String]) -> Result<(), CoreError> {
    let (source, target) = match m {
        Value::String(s) => {
            let mut parts = s.split(':');
            let a = parts.next().unwrap_or("");
            match parts.next() {
                Some(t) => {
                    if let Some(mode) = parts.next()
                        && !matches!(mode, "ro" | "rw")
                    {
                        return Err(bad(format!(
                            "service '{name}': volume mode '{mode}' is not supported"
                        )));
                    }
                    (Some(a.to_string()), t.to_string())
                }
                // Anonymous volume: just a container path.
                None => (None, a.to_string()),
            }
        }
        Value::Object(o) => {
            let typ = o.get("type").and_then(Value::as_str).unwrap_or("volume");
            if typ == "tmpfs" {
                let t = o.get("target").and_then(Value::as_str).unwrap_or("");
                crate::source::validate_mount_path(t)?;
                return Ok(());
            }
            if typ != "volume" {
                return Err(bad(format!(
                    "service '{name}': '{typ}' mounts reach the host; use named volumes"
                )));
            }
            for k in o.keys() {
                if !matches!(
                    k.as_str(),
                    "type" | "source" | "target" | "read_only" | "volume"
                ) {
                    return Err(bad(format!(
                        "service '{name}': volume option '{k}' is not supported"
                    )));
                }
            }
            (
                o.get("source").and_then(Value::as_str).map(str::to_string),
                o.get("target")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            )
        }
        _ => return Err(bad(format!("service '{name}': invalid volume entry"))),
    };
    if let Some(src) = &source
        && !declared.contains(src)
    {
        return Err(bad(format!(
            "service '{name}': '{src}' is a host path or an undeclared volume; declare a named volume under top-level 'volumes'"
        )));
    }
    crate::source::validate_mount_path(&target)
}

/// Context for the rewrite.
#[derive(Debug, Clone)]
pub struct ComposeTarget<'a> {
    pub project_name: &'a str,
    pub network: &'a str,
    pub app_id: &'a str,
    pub project_id: &'a str,
    /// Application environment variables, added to every service (a
    /// service's own value wins).
    pub env: &'a [(String, String)],
}

/// Compose project name for an application.
pub fn compose_project_name(app_id: &str) -> String {
    let short: String = app_id.chars().filter(|c| *c != '-').take(12).collect();
    format!("ambi-c-{short}")
}

/// Rewrite a validated document: set the project name, put every service
/// on the (external) project network, add ownership labels, hardening and
/// bounded logs, and merge the application's environment.
pub fn rewrite(spec: &ComposeSpec, t: &ComposeTarget<'_>) -> Value {
    let mut doc = spec.doc.clone();
    let top = doc.as_object_mut().expect("validated mapping");
    top.remove("version");
    let declared_networks: Vec<String> = top
        .remove("networks")
        .and_then(|n| n.as_object().map(|m| m.keys().cloned().collect()))
        .unwrap_or_default();
    top.retain(|k, _| !k.starts_with("x-"));
    top.insert("name".into(), json!(t.project_name));
    top.insert(
        "networks".into(),
        json!({ "default": { "name": t.network, "external": true } }),
    );
    let labels = json!({
        OWNER_LABEL: "true",
        APP_LABEL: t.app_id,
        PROJECT_LABEL: t.project_id,
    });
    if let Some(Value::Object(vols)) = top.get_mut("volumes") {
        for (_, def) in vols.iter_mut() {
            let mut m = def.as_object().cloned().unwrap_or_default();
            merge_labels(&mut m, &labels);
            *def = Value::Object(m);
        }
    }
    if let Some(Value::Object(services)) = top.get_mut("services") {
        for (name, svc) in services.iter_mut() {
            let s = svc.as_object_mut().expect("validated mapping");
            s.retain(|k, _| !k.starts_with("x-"));
            // Every service joins only the project network, keeping its aliases.
            if let Some(n) = s.remove("networks") {
                let aliases = service_aliases(name, &n, &declared_networks).unwrap_or_default();
                if !aliases.is_empty() {
                    s.insert(
                        "networks".into(),
                        json!({ "default": { "aliases": aliases } }),
                    );
                }
            }
            merge_labels(s, &labels);
            if let Some(Value::Object(b)) = s.get_mut("build") {
                merge_labels(b, &labels);
            } else if let Some(Value::String(c)) = s.get("build").cloned() {
                let mut b = Map::new();
                b.insert("context".into(), json!(c));
                merge_labels(&mut b, &labels);
                s.insert("build".into(), Value::Object(b));
            }
            s.insert("security_opt".into(), json!(["no-new-privileges:true"]));
            s.insert(
                "logging".into(),
                json!({ "driver": "json-file", "options": { "max-size": "10m", "max-file": "3" } }),
            );
            s.entry("pids_limit").or_insert(json!(4096));
            s.entry("restart").or_insert(json!("unless-stopped"));
            merge_env(s, t.env);
        }
    }
    doc
}

fn merge_labels(m: &mut Map<String, Value>, labels: &Value) {
    let mut out: BTreeMap<String, Value> = BTreeMap::new();
    match m.get("labels") {
        Some(Value::Object(o)) => {
            for (k, v) in o {
                out.insert(k.clone(), v.clone());
            }
        }
        Some(Value::Array(a)) => {
            for item in a.iter().filter_map(Value::as_str) {
                let (k, v) = item.split_once('=').unwrap_or((item, ""));
                out.insert(k.to_string(), json!(v));
            }
        }
        _ => {}
    }
    // Ownership labels always win: a file cannot claim another app.
    out.retain(|k, _| !k.starts_with("io.ambideploy."));
    for (k, v) in labels.as_object().expect("object") {
        out.insert(k.clone(), v.clone());
    }
    m.insert("labels".into(), json!(out));
}

fn merge_env(s: &mut Map<String, Value>, env: &[(String, String)]) {
    let mut out: BTreeMap<String, Value> = BTreeMap::new();
    for (k, v) in env {
        out.insert(k.clone(), json!(v));
    }
    match s.get("environment") {
        Some(Value::Object(o)) => {
            for (k, v) in o {
                out.insert(k.clone(), v.clone());
            }
        }
        Some(Value::Array(a)) => {
            for item in a.iter().filter_map(Value::as_str) {
                match item.split_once('=') {
                    Some((k, v)) => out.insert(k.to_string(), json!(v)),
                    None => out.insert(item.to_string(), Value::Null),
                };
            }
        }
        _ => {}
    }
    if !out.is_empty() {
        s.insert("environment".into(), json!(out));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
services:
  web:
    image: nginx:1.27
    expose: ["80"]
    environment:
      MODE: prod
    volumes:
      - data:/usr/share/nginx/html:ro
    depends_on: [db]
  db:
    image: postgres:16
    environment:
      - POSTGRES_PASSWORD=x
    volumes:
      - type: volume
        source: pg
        target: /var/lib/postgresql/data
volumes:
  data: {}
  pg:
"#;

    #[test]
    fn accepts_and_rewrites() {
        let spec = validate_compose(GOOD, false).unwrap();
        assert_eq!(spec.services, vec!["db", "web"]);
        let env = vec![
            ("APP_KEY".to_string(), "k".to_string()),
            ("MODE".into(), "dev".into()),
        ];
        let out = rewrite(
            &spec,
            &ComposeTarget {
                project_name: "ambi-c-abc",
                network: "ambideploy-p-123",
                app_id: "app1",
                project_id: "p1",
                env: &env,
            },
        );
        assert_eq!(out["name"], "ambi-c-abc");
        assert_eq!(out["networks"]["default"]["name"], "ambideploy-p-123");
        assert_eq!(out["networks"]["default"]["external"], true);
        let web = &out["services"]["web"];
        assert_eq!(web["labels"][OWNER_LABEL], "true");
        assert_eq!(web["labels"][APP_LABEL], "app1");
        assert_eq!(web["environment"]["MODE"], "prod", "service value wins");
        assert_eq!(web["environment"]["APP_KEY"], "k");
        assert_eq!(
            out["services"]["db"]["environment"]["POSTGRES_PASSWORD"],
            "x"
        );
        assert_eq!(web["security_opt"][0], "no-new-privileges:true");
        assert_eq!(out["volumes"]["pg"]["labels"][OWNER_LABEL], "true");
    }

    #[test]
    fn plain_networks_collapse_into_the_project_network() {
        let y = r#"
services:
  web:
    image: nginx:1.27
    networks: [frontend, backend]
  api:
    image: nginx:1.27
    networks:
      backend:
        aliases: [api.internal]
  db:
    image: postgres:16
    networks:
      backend:
networks:
  frontend:
  backend:
    driver: bridge
"#;
        let spec = validate_compose(y, false).unwrap();
        let t = ComposeTarget {
            project_name: "ambi-c-x",
            network: "ambideploy-p-1",
            app_id: "a",
            project_id: "p",
            env: &[],
        };
        let out = rewrite(&spec, &t);
        let nets = out["networks"].as_object().unwrap();
        assert_eq!(nets.len(), 1, "{nets:?}");
        assert_eq!(out["networks"]["default"]["name"], "ambideploy-p-1");
        assert!(out["services"]["web"].get("networks").is_none());
        assert!(out["services"]["db"].get("networks").is_none());
        assert_eq!(
            out["services"]["api"]["networks"]["default"]["aliases"],
            json!(["api.internal"])
        );
    }

    #[test]
    fn refuses_host_access() {
        let cases = [
            (
                "services:\n  a:\n    image: x\n    privileged: true\n",
                "privileges",
            ),
            (
                "services:\n  a:\n    image: x\n    network_mode: host\n",
                "namespace",
            ),
            (
                "services:\n  a:\n    image: x\n    ports: ['80:80']\n",
                "publishes",
            ),
            (
                "services:\n  a:\n    image: x\n    volumes: ['/:/host']\n",
                "host path",
            ),
            (
                "services:\n  a:\n    image: x\n    volumes: ['./src:/app']\n",
                "host path",
            ),
            (
                "services:\n  a:\n    image: x\n    volumes: ['/var/run/docker.sock:/var/run/docker.sock']\n",
                "host path",
            ),
            (
                "services:\n  a:\n    image: x\n    volumes: [{type: bind, source: /, target: /h}]\n",
                "bind",
            ),
            (
                "services:\n  a:\n    image: x\n    cap_add: [SYS_ADMIN]\n",
                "privileges",
            ),
            (
                "services:\n  a:\n    image: x\n    devices: ['/dev/sda']\n",
                "privileges",
            ),
            (
                "services:\n  a:\n    image: x\n    pid: host\n",
                "namespace",
            ),
            (
                "services:\n  a:\n    image: x\n    container_name: fixed\n",
                "collide",
            ),
            ("services:\n  a:\n    build: .\n", "Git repository"),
            (
                "services:\n  a:\n    image: x\nnetworks:\n  n: {external: true}\n",
                "outside this application",
            ),
            (
                "services:\n  a:\n    image: x\nnetworks:\n  n: {name: host}\n",
                "outside this application",
            ),
            (
                "services:\n  a:\n    image: x\nnetworks:\n  n: {driver: macvlan}\n",
                "bridge",
            ),
            (
                "services:\n  a:\n    image: x\nnetworks:\n  n: {ipam: {config: [{subnet: 10.0.0.0/24}]}}\n",
                "ipam",
            ),
            (
                "services:\n  a:\n    image: x\n    networks: [other]\n",
                "not declared",
            ),
            (
                "services:\n  a:\n    image: x\n    networks:\n      n: {ipv4_address: 10.0.0.5}\nnetworks:\n  n:\n",
                "only 'aliases'",
            ),
            (
                "services:\n  a:\n    image: x\n    links: [b]\n",
                "service name",
            ),
            (
                "services:\n  a:\n    image: x\nvolumes:\n  v: {external: true}\n",
                "external",
            ),
            (
                "services:\n  a:\n    image: x\nvolumes:\n  v: {name: other_volume}\n",
                "name",
            ),
            (
                "services:\n  a:\n    image: x\nvolumes:\n  v: {driver_opts: {type: none, device: /etc, o: bind}}\n",
                "driver_opts",
            ),
            ("services:\n  a:\n    image: 'x;rm'\n", "image"),
            ("services:\n  A:\n    image: x\n", "service name"),
            ("services: {}\n", "services"),
            ("- a\n", "mapping"),
        ];
        for (y, want) in cases {
            let e = validate_compose(y, false).expect_err(y).to_string();
            assert!(e.contains(want), "{y}: {e}");
        }
    }

    #[test]
    fn repo_builds_stay_inside() {
        assert!(
            validate_compose("services:\n  a:\n    build: .\n", true)
                .unwrap()
                .builds
        );
        assert!(
            validate_compose(
                "services:\n  a:\n    build: {context: ./web, dockerfile: Dockerfile.prod}\n",
                true
            )
            .is_ok()
        );
        assert!(validate_compose("services:\n  a:\n    build: ../outside\n", true).is_err());
        assert!(validate_compose("services:\n  a:\n    build: {context: /etc}\n", true).is_err());
        assert!(
            validate_compose(
                "services:\n  a:\n    image: x\n    env_file: ../../.env\n",
                true
            )
            .is_err()
        );
        assert!(
            validate_compose("services:\n  a:\n    image: x\n    env_file: .env\n", true).is_ok()
        );
        assert!(
            validate_compose(
                "services:\n  a:\n    build: {context: ., ssh: [default]}\n",
                true
            )
            .is_err()
        );
    }

    #[test]
    fn labels_cannot_be_spoofed() {
        let y = "services:\n  a:\n    image: x\n    labels:\n      io.ambideploy.app: other\n      keep: me\n";
        let spec = validate_compose(y, false).unwrap();
        let out = rewrite(
            &spec,
            &ComposeTarget {
                project_name: "p",
                network: "n",
                app_id: "mine",
                project_id: "p",
                env: &[],
            },
        );
        assert_eq!(out["services"]["a"]["labels"][APP_LABEL], "mine");
        assert_eq!(out["services"]["a"]["labels"]["keep"], "me");
    }
}
