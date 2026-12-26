//! Managed `subnet dev` sidecar (hub + node + SQLite hub DB on loopback).
//!
//! * admin token persisted at `<subnet_dir>/admin.token` (0600) and passed via
//!   the `SUBNET_ADMIN_TOKEN` environment variable (never argv);
//! * the generated cluster HCL at `<subnet_dir>/cluster.hcl` (0600);
//! * hub DB at `<subnet_dir>/hub.db`;
//! * output appended to `<subnet_dir>/subnet.log`;
//! * the trusted sidecar child inherits the LLM key and the internal MCP/hook
//!   tokens in its environment only (never in HCL/DB/transcripts).
//!
//! [`start`] is fail-closed for autonomous runs: it errors with the log tail
//! when the binary is missing, the hub does not become ready, the node reports
//! MCP/agent errors, or the sidecar exits during startup. [`ensure_started`]
//! (called at workbench boot) logs the failure instead.

use crate::model::now_iso;
use crate::state::AppState;
use anyhow::{anyhow, Context, Result};
use rand::RngCore;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::process::{Child, Command};

use super::client::{HubClient, NodeSummary, TypeSummary};
use super::hcl::{self, HclOptions};

/// Connection details for the running hub (admin bearer token).
#[derive(Debug, Clone)]
pub struct SidecarEndpoint {
    pub base_url: String,
    pub admin_token: String,
}

/// Handle to the managed `subnet dev` sidecar.
pub struct Sidecar {
    pub endpoint: SidecarEndpoint,
    pub port: u16,
    pub pid: u32,
    pub cluster_hash: String,
    pub cluster_version: Option<i64>,
    pub hcl_path: PathBuf,
    pub db_path: PathBuf,
    pub log_path: PathBuf,
    pub started_at: String,
    child: Arc<Mutex<Option<Child>>>,
}

impl std::fmt::Debug for Sidecar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sidecar")
            .field("base_url", &self.endpoint.base_url)
            .field("pid", &self.pid)
            .field("cluster_hash", &self.cluster_hash)
            .field("cluster_version", &self.cluster_version)
            .field("alive", &self.alive())
            .finish()
    }
}

impl Sidecar {
    pub fn base_url(&self) -> &str {
        &self.endpoint.base_url
    }

    pub fn endpoint(&self) -> SidecarEndpoint {
        self.endpoint.clone()
    }

    /// True while the child process is running.
    pub fn alive(&self) -> bool {
        let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(None)),
            None => false,
        }
    }

    /// Reap an already-exited child (does not signal a live one).
    pub fn reap(&mut self) {
        let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut child) = guard.take() {
            let _ = child.try_wait();
        }
    }

    /// Clean stop: SIGTERM, wait up to 5s, then SIGKILL.
    pub async fn shutdown(&mut self) {
        let Some(mut child) = self.child.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            return;
        };
        #[cfg(unix)]
        {
            unsafe {
                libc::kill(self.pid as libc::pid_t, libc::SIGTERM);
            }
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => {}
                Err(_) => break,
            }
            if Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
}

// ---------------------------------------------------------------------------
// Paths / tokens
// ---------------------------------------------------------------------------

pub fn admin_token_path(state: &AppState) -> PathBuf {
    state.config.subnet_dir.join("admin.token")
}

pub fn hub_db_path(state: &AppState) -> PathBuf {
    state.config.subnet_dir.join("hub.db")
}

pub fn log_path(state: &AppState) -> PathBuf {
    state.config.subnet_dir.join("subnet.log")
}

pub fn hcl_path(state: &AppState) -> PathBuf {
    state.config.subnet_dir.join("cluster.hcl")
}

/// PID file of the managed sidecar (used to clean up an orphan left by a hard
/// workbench kill before starting a new one on the same hub DB).
pub fn pid_path(state: &AppState) -> PathBuf {
    state.config.subnet_dir.join("sidecar.pid")
}

/// Load the persisted hub admin token (generated with 0600 on first use).
/// `LOOPHOLE_SUBNET_ADMIN_TOKEN` overrides the file when set.
pub fn load_or_create_admin_token(state: &AppState) -> Result<String> {
    if let Ok(t) = std::env::var("LOOPHOLE_SUBNET_ADMIN_TOKEN") {
        let t = t.trim().to_string();
        if !t.is_empty() {
            return Ok(t);
        }
    }
    let path = admin_token_path(state);
    if let Ok(s) = std::fs::read_to_string(&path) {
        let t = s.trim().to_string();
        if !t.is_empty() {
            return Ok(t);
        }
    }
    hcl::ensure_private_dir(&state.config.subnet_dir)?;
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    let token = hex::encode(buf);
    hcl::write_private_file(&path, format!("{token}\n").as_bytes())?;
    Ok(token)
}

/// Pick a free loopback TCP port.
pub fn free_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").context("reserve loopback port")?;
    let port = listener.local_addr()?.port();
    drop(listener);
    Ok(port)
}

/// Last `n` lines of a log file (for crash diagnostics).
pub fn log_tail(path: &Path, n: usize) -> String {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let lines: Vec<&str> = text.lines().collect();
            let start = lines.len().saturating_sub(n);
            let mut out = lines[start..].join("\n");
            if out.len() > 4000 {
                out = out[out.len() - 4000..].to_string();
            }
            out
        }
        Err(e) => format!("<no log at {}: {e}>", path.display()),
    }
}

fn sidecar_bin(state: &AppState) -> Result<String> {
    let bin = state.config.subnet_bin.trim();
    if bin.is_empty() {
        return Err(anyhow!("SUBNET_BIN is empty; run scripts/build-subnet.sh or set SUBNET_BIN"));
    }
    let path = Path::new(bin);
    if !path.is_file() {
        return Err(anyhow!(
            "subnet binary not found at {bin} (run scripts/build-subnet.sh or set SUBNET_BIN)"
        ));
    }
    Ok(bin.to_string())
}

// ---------------------------------------------------------------------------
// start / stop / endpoint
// ---------------------------------------------------------------------------

/// Ensure the sidecar is running (starting it if needed). Fail-closed: returns
/// an error with diagnostics when the binary is missing, the hub does not become
/// healthy, the node reports MCP/agent errors, or the child exits.
pub async fn start(state: &Arc<AppState>) -> Result<()> {
    let opts = HclOptions::from_state(state);
    start_with_options(state, opts).await
}

/// Start the sidecar with explicit cluster options (tests override the MCP
/// commands to run against a fixture instead of the workbench binary).
pub async fn start_with_options(state: &Arc<AppState>, opts: HclOptions) -> Result<()> {
    let mut guard = state.subnet.lock().await;
    if let Some(sc) = guard.as_ref() {
        if sc.alive() {
            return Ok(());
        }
        let mut dead = guard.take().unwrap();
        let tail = log_tail(&dead.log_path, 25);
        tracing::warn!(pid = dead.pid, "subnet sidecar is no longer running; restarting.\nlog tail:\n{tail}");
        dead.reap();
    }
    let sc = spawn_sidecar(state, &opts).await?;
    let status = serde_json::json!({
        "action": "started",
        "running": true,
        "base_url": sc.base_url(),
        "port": sc.port,
        "pid": sc.pid,
        "cluster_hash": sc.cluster_hash,
        "cluster_version": sc.cluster_version,
        "log_path": sc.log_path.display().to_string(),
    });
    state.emit("subnet_status", None, None, status);
    *guard = Some(sc);
    Ok(())
}

/// Stop the sidecar cleanly (SIGTERM, then wait/kill).
pub async fn stop(state: &Arc<AppState>) {
    let mut guard = state.subnet.lock().await;
    if let Some(mut sc) = guard.take() {
        sc.shutdown().await;
        let _ = std::fs::remove_file(pid_path(state));
        let status = serde_json::json!({
            "action": "stopped",
            "running": false,
            "port": sc.port,
            "pid": sc.pid,
        });
        state.emit("subnet_status", None, None, status);
    }
}

/// Is the sidecar process currently alive?
pub async fn alive(state: &Arc<AppState>) -> bool {
    let guard = state.subnet.lock().await;
    guard.as_ref().is_some_and(|sc| sc.alive())
}

/// Endpoint of the running sidecar, or an error describing why it is unavailable.
pub async fn endpoint(state: &Arc<AppState>) -> Result<SidecarEndpoint> {
    let guard = state.subnet.lock().await;
    match guard.as_ref() {
        Some(sc) if sc.alive() => Ok(sc.endpoint()),
        Some(sc) => Err(anyhow!(
            "subnet sidecar (pid {}) is not running; log tail:\n{}",
            sc.pid,
            log_tail(&sc.log_path, 12)
        )),
        None => Err(anyhow!(
            "subnet sidecar is not running (start the workbench or set SUBNET_BIN)"
        )),
    }
}

/// Hub client for the running sidecar (admin bearer token).
pub async fn client(state: &Arc<AppState>) -> Result<HubClient> {
    let ep = endpoint(state).await?;
    Ok(HubClient::new(ep.base_url, ep.admin_token, state.http.clone()))
}

async fn spawn_sidecar(state: &Arc<AppState>, opts: &HclOptions) -> Result<Sidecar> {
    let bin = sidecar_bin(state)?;
    let subnet_dir = state.config.subnet_dir.clone();
    hcl::ensure_private_dir(&subnet_dir)?;
    cleanup_orphan_sidecar(state).await;
    let admin_token = load_or_create_admin_token(state)?;
    let generated = hcl::write_cluster(state, opts)?;
    let port = free_port()?;
    let db_path = hub_db_path(state);
    let log_path = log_path(state);
    let base_url = format!("http://127.0.0.1:{port}");

    // Append sidecar output to the log file (0600). Child stdout/stderr go there.
    let mut log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("open sidecar log {}", log_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&log_path, std::fs::Permissions::from_mode(0o600));
    }
    let _ = writeln!(
        log,
        "\n===== freenet-loophole subnet sidecar start {} port={} bin={} db={} =====",
        now_iso(),
        port,
        bin,
        db_path.display()
    );
    let _ = log.flush();
    let out = log.try_clone().context("clone sidecar log handle")?;
    let err = log.try_clone().context("clone sidecar log handle")?;

    let settings = state.settings();
    let mut cmd = Command::new(&bin);
    cmd.arg("dev")
        .arg(&generated.hcl_path)
        .arg("--db")
        .arg(format!("sqlite://{}", db_path.display()))
        .arg("--listen")
        .arg(format!("127.0.0.1:{port}"))
        .current_dir(&subnet_dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(out))
        .stderr(std::process::Stdio::from(err))
        .kill_on_drop(true);
    // Trusted sidecar environment: LLM key + internal MCP/hook tokens + workbench URL.
    cmd.env("SUBNET_ADMIN_TOKEN", &admin_token)
        .env("LOOPHOLE_LLM_API_KEY", &settings.llm_api_key)
        .env("LOOPHOLE_AGENT_MCP_TOKEN", &state.config.agent_mcp_token)
        .env("LOOPHOLE_AGENT_HOOK_TOKEN", &state.config.agent_hook_token)
        .env("LOOPHOLE_WORKBENCH_URL", state.config.workbench_url())
        .env(
            "RUST_LOG",
            std::env::var("LOOPHOLE_SUBNET_LOG").unwrap_or_else(|_| "info,rmcp=warn".into()),
        );

    let child = cmd
        .spawn()
        .with_context(|| format!("spawn subnet dev ({bin})"))?;
    let pid = child.id().unwrap_or(0);
    let _ = hcl::write_private_file(&pid_path(state), format!("{pid}\n").as_bytes());
    let started = Instant::now();
    let timeout_secs: u64 = std::env::var("LOOPHOLE_SUBNET_START_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(30);
    let deadline = started + Duration::from_secs(timeout_secs.max(5));

    let health_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .context("build sidecar health client")?;
    let hc = HubClient::new(&base_url, &admin_token, health_client);

    let mut child = child;
    let mut last_err = String::new();
    let mut ready = false;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            let _ = std::fs::remove_file(pid_path(state));
            let tail = log_tail(&log_path, 25);
            return Err(anyhow!(
                "subnet sidecar exited during startup ({status}); log tail:\n{tail}"
            ));
        }
        match sidecar_ready(&hc).await {
            Ok(()) => {
                ready = true;
                break;
            }
            Err(e) => {
                let msg = format!("{e:#}");
                if msg.starts_with("NODE_ERRORS:") {
                    // The node reported MCP/agent errors: fail fast with details.
                    let tail = log_tail(&log_path, 25);
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    let _ = std::fs::remove_file(pid_path(state));
                    return Err(anyhow!("subnet sidecar node reported errors: {msg}\nlog tail:\n{tail}"));
                }
                last_err = msg;
            }
        }
        if Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if !ready {
        let tail = log_tail(&log_path, 30);
        let _ = child.kill().await;
        let _ = child.wait().await;
        let _ = std::fs::remove_file(pid_path(state));
        return Err(anyhow!(
            "subnet sidecar did not become healthy within {timeout_secs}s ({last_err}); log tail:\n{tail}"
        ));
    }

    let cluster_version = hc.cluster_version().await.ok().flatten();
    if let Some(v) = cluster_version {
        let _ = hcl::record_version(state, v);
    }
    tracing::info!(
        pid,
        port,
        cluster_hash = %generated.hash,
        cluster_version = ?cluster_version,
        "subnet sidecar ready"
    );
    Ok(Sidecar {
        endpoint: SidecarEndpoint {
            base_url,
            admin_token,
        },
        port,
        pid,
        cluster_hash: generated.hash,
        cluster_version,
        hcl_path: generated.hcl_path,
        db_path,
        log_path,
        started_at: now_iso(),
        child: Arc::new(Mutex::new(Some(child))),
    })
}

/// Does a `/proc/<pid>/cmdline` (nul-separated) look like a `subnet dev`
/// sidecar started for this hub DB?
fn cmdline_is_our_sidecar(cmdline: &[u8], db_path: &Path) -> bool {
    let args: Vec<String> = cmdline
        .split(|b| *b == 0)
        .filter(|a| !a.is_empty())
        .map(|a| String::from_utf8_lossy(a).to_string())
        .collect();
    if args.is_empty() {
        return false;
    }
    let db = db_path.display().to_string();
    let exe_is_subnet = Path::new(&args[0])
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "subnet");
    let has_dev = args.iter().skip(1).any(|a| a == "dev");
    let has_db = args.iter().any(|a| a.contains(&db) || a.contains(&format!("sqlite://{db}")));
    exe_is_subnet && has_dev && has_db
}

/// Clean up a sidecar orphaned by a hard workbench kill (`kill -9`): the PID
/// file is ours, the process still looks like `subnet dev <cluster> --db
/// sqlite://<our hub.db>`, so terminate it before opening the same hub DB.
/// A live workbench would have stopped/killed its sidecar on exit; without this
/// cleanup a new hub would join the old DB as a standby and never lead.
async fn cleanup_orphan_sidecar(state: &Arc<AppState>) {
    let path = pid_path(state);
    let Ok(text) = std::fs::read_to_string(&path) else {
        return;
    };
    let Ok(pid) = text.trim().parse::<i32>() else {
        let _ = std::fs::remove_file(&path);
        return;
    };
    if pid <= 1 || pid == std::process::id() as i32 {
        let _ = std::fs::remove_file(&path);
        return;
    }
    let db_path = hub_db_path(state);
    let mut ours = false;
    if let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) {
        ours = cmdline_is_our_sidecar(&cmdline, &db_path);
    }
    if !ours {
        // Stale PID file or PID reused by an unrelated process: leave it alone.
        let _ = std::fs::remove_file(&path);
        return;
    }
    tracing::warn!(pid, "terminating orphaned subnet sidecar from a previous workbench run");
    #[cfg(unix)]
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if !Path::new(&format!("/proc/{pid}")).exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if Path::new(&format!("/proc/{pid}")).exists() {
        #[cfg(unix)]
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let _ = std::fs::remove_file(&path);
}

/// Health probe: hub answers `/v1/nodes` and `/v1/types`; the `local` node is
/// configured with no errors and offers the three agent types and both MCP
/// servers. `Err("NODE_ERRORS: …")` signals a definitive node misconfiguration.
async fn sidecar_ready(hc: &HubClient) -> Result<()> {
    let nodes: Vec<NodeSummary> = hc.list_nodes().await?;
    let Some(local) = nodes.iter().find(|n| n.name == hcl::LOCAL_NODE) else {
        return Err(anyhow!("hub reachable, waiting for node {:?}", hcl::LOCAL_NODE));
    };
    if !local.configured {
        return Err(anyhow!("node {:?} not configured yet", hcl::LOCAL_NODE));
    }
    if !local.errors.is_empty() {
        let errs: Vec<String> = local
            .errors
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect();
        return Err(anyhow!("NODE_ERRORS: {}", errs.join("; ")));
    }
    if local.mcps.len() < 2 {
        return Err(anyhow!(
            "node {:?} has not reported both MCP servers yet ({} of 2)",
            hcl::LOCAL_NODE,
            local.mcps.len()
        ));
    }
    let types: Vec<TypeSummary> = hc.list_types().await?;
    for wanted in [hcl::GOALS_MIXTURE, hcl::PLANNER_MIXTURE, hcl::WORKER_MIXTURE] {
        match types.iter().find(|t| t.name == wanted) {
            Some(t) if t.nodes >= 1 => {}
            Some(t) => {
                return Err(anyhow!(
                    "agent type {wanted:?} not offered by a live node yet ({})",
                    t.nodes
                ))
            }
            None => return Err(anyhow!("agent type {wanted:?} missing from applied cluster")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_tail_returns_last_lines() {
        let dir = std::env::temp_dir().join(format!("lp-sidecar-tail-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("subnet.log");
        std::fs::write(&path, "a\nb\nc\nd\n").unwrap();
        assert_eq!(log_tail(&path, 2), "c\nd");
        assert_eq!(log_tail(&path, 10), "a\nb\nc\nd");
        assert!(log_tail(&dir.join("missing.log"), 5).contains("no log"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn admin_token_is_persisted_private() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "lp-sidecar-token-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = crate::config::Config::from_env();
        cfg.data_dir = dir.clone();
        cfg.subnet_dir = dir.join("subnet");
        let state = AppState::new(cfg).unwrap();
        let a = load_or_create_admin_token(&state).unwrap();
        let b = load_or_create_admin_token(&state).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
        let path = admin_token_path(&state);
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), a);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "admin token must be 0600");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cmdline_matcher_only_matches_our_sidecar() {
        let db = Path::new("/data/subnet/hub.db");
        let ours = b"subnet\0dev\0/data/subnet/cluster.hcl\0--db\0sqlite:///data/subnet/hub.db\0--listen\0 127.0.0.1:9999\0";
        assert!(cmdline_is_our_sidecar(ours, db));
        let full = b"/opt/bin/subnet\0dev\0/data/subnet/cluster.hcl\0--db\0sqlite:///data/subnet/hub.db\0";
        assert!(cmdline_is_our_sidecar(full, db));
        let other_db = b"subnet\0dev\0/data/other/cluster.hcl\0--db\0sqlite:///data/other/hub.db\0";
        assert!(!cmdline_is_our_sidecar(other_db, db));
        let not_subnet = b"sleep\0dev\0--db\0sqlite:///data/subnet/hub.db\0";
        assert!(!cmdline_is_our_sidecar(not_subnet, db));
        let not_dev = b"subnet\0hub\0--db\0sqlite:///data/subnet/hub.db\0";
        assert!(!cmdline_is_our_sidecar(not_dev, db));
        assert!(!cmdline_is_our_sidecar(b"", db));
    }

    #[test]
    fn free_port_returns_usable_port() {
        let p = free_port().unwrap();
        assert!(p > 0);
        let l = std::net::TcpListener::bind(("127.0.0.1", p));
        assert!(l.is_ok());
    }
}
