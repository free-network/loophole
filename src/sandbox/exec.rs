//! bwrap sandbox construction and execution for one agent tool call.
//!
//! Every invocation gets a fresh PID/IPC/UTS/cgroup/net namespace and a fresh
//! mount namespace: read-only FHS rootfs, read-only `/nix/store` (or `/nix` rw
//! + daemon socket for nix), per-run `/workspace` rw, read-only `/skills`,
//! `/freenet-src` and `/crate-src` (cached crates.io sources) plus relay/egress
//! sockets, tmpfs `/tmp`, a minimal `/dev` and a fresh `/proc`.
//! Host `/home`, `/etc`, `/run`, `/var`, the Docker socket and host loopback are
//! never mounted; the environment is cleared and rebuilt from an allowlist.

use super::network::EGRESS_PORT;
use super::toolbox::Toolbox;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkProfile {
    None,
    Lab,
    Web,
    LabWeb,
}

impl Default for NetworkProfile {
    fn default() -> Self {
        Self::LabWeb
    }
}

impl NetworkProfile {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "default" | "lab+web" | "testnet+web" | "both" => Ok(Self::LabWeb),
            "none" | "off" | "isolated" => Ok(Self::None),
            "lab" | "testnet" | "relay" => Ok(Self::Lab),
            "web" | "egress" | "internet" => Ok(Self::Web),
            other => Err(anyhow!(
                "unknown network profile '{other}' (use none | lab | web | lab+web)"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Lab => "lab",
            Self::Web => "web",
            Self::LabWeb => "lab+web",
        }
    }

    pub fn uses_lab(&self) -> bool {
        matches!(self, Self::Lab | Self::LabWeb)
    }

    pub fn uses_web(&self) -> bool {
        matches!(self, Self::Web | Self::LabWeb)
    }
}

/// One tool invocation's sandbox inputs.
#[derive(Debug, Clone)]
pub struct SandboxSpec {
    pub run_id: String,
    pub workspace: PathBuf,
    pub skills_dir: PathBuf,
    /// Host relay socket directory (mounted at /run/loophole/relay when `lab` is on).
    pub relay_dir: Option<PathBuf>,
    /// Host egress proxy socket (mounted at /run/loophole/egress.sock when `web` is on).
    pub egress_sock: Option<PathBuf>,
    pub egress_port: u16,
    pub testnet_id: Option<String>,
    pub gateway_ws_port: Option<u16>,
    /// Latest Freenet source checkout bound read-only at /freenet-src.
    pub freenet_src: Option<PathBuf>,
    /// Shared crates.io source cache bound read-only at /crate-src (`CRATE_SRC=/crate-src`).
    pub crate_src: Option<PathBuf>,
    /// Host directory bound read-only at /run/loophole/nix (nix.conf + pinned registry).
    pub nix_etc_dir: Option<PathBuf>,
    /// Custom-vector directory (`<data>/vectors/<id>`) bound read-only at `/vector`
    /// (script + fixtures for scripted oracle vectors).
    pub vector_dir: Option<PathBuf>,
    pub nix_enabled: bool,
    pub network: NetworkProfile,
    /// argv when `shell` is false; a single shell script string (joined) when true.
    pub argv: Vec<String>,
    pub shell: bool,
    /// Relative cwd inside /workspace (no `..` or absolute paths).
    pub cwd: Option<String>,
    pub timeout_secs: u64,
    pub max_output_bytes: usize,
    pub stdin: Option<Vec<u8>>,
    pub extra_env: BTreeMap<String, String>,
}

impl SandboxSpec {
    pub fn new(run_id: impl Into<String>, workspace: impl Into<PathBuf>, skills_dir: impl Into<PathBuf>) -> Self {
        Self {
            run_id: run_id.into(),
            workspace: workspace.into(),
            skills_dir: skills_dir.into(),
            relay_dir: None,
            egress_sock: None,
            egress_port: EGRESS_PORT,
            testnet_id: None,
            gateway_ws_port: None,
            freenet_src: None,
            crate_src: None,
            nix_etc_dir: None,
            vector_dir: None,
            nix_enabled: false,
            network: NetworkProfile::default(),
            argv: Vec::new(),
            shell: false,
            cwd: None,
            timeout_secs: 120,
            max_output_bytes: 1024 * 1024,
            stdin: None,
            extra_env: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolboxSummary {
    pub name: String,
    pub version: String,
    pub manifest_hash: String,
    pub freenet_sha256: String,
    pub fdev_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxResult {
    pub command: Vec<String>,
    pub shell: bool,
    pub cwd: String,
    pub network: String,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub stdout_len: usize,
    pub stderr_len: usize,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub toolbox: ToolboxSummary,
    pub sandbox_env_keys: Vec<String>,
    pub socket_paths: Vec<String>,
}

/// Environment allowlist/denylist for the sandbox. Never includes LLM keys, tokens,
/// .env contents, or host `HOME`/`PATH`/`LD_*`.
pub fn sandbox_env(spec: &SandboxSpec) -> Result<BTreeMap<String, String>> {
    let mut env = BTreeMap::new();
    env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
    env.insert("HOME".into(), "/workspace".into());
    env.insert("TMPDIR".into(), "/tmp".into());
    env.insert("LANG".into(), "C.UTF-8".into());
    env.insert("LC_ALL".into(), "C.UTF-8".into());
    env.insert("TERM".into(), "dumb".into());
    env.insert("USER".into(), "sandbox".into());
    env.insert("LOGNAME".into(), "sandbox".into());
    env.insert("SHELL".into(), "/usr/bin/bash".into());
    env.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
    env.insert("PIP_DISABLE_PIP_VERSION_CHECK".into(), "1".into());
    // TLS tools: the rootfs CA bundle (Nix cacert), independent of the host /etc/ssl layout.
    for k in [
        "SSL_CERT_FILE",
        "CURL_CA_BUNDLE",
        "REQUESTS_CA_BUNDLE",
        "GIT_SSL_CAINFO",
        "NIX_SSL_CERT_FILE",
    ] {
        env.insert(k.into(), "/etc/ssl/certs/ca-bundle.crt".into());
    }
    if spec.network.uses_lab() {
        if let Some(p) = spec.gateway_ws_port {
            env.insert("WS_API_PORT".into(), p.to_string());
        }
        if let Some(t) = &spec.testnet_id {
            env.insert("LOOPHOLE_TESTNET_ID".into(), t.clone());
        }
    }
    if spec.network.uses_web() {
        let proxy = format!("http://127.0.0.1:{}", spec.egress_port);
        for k in [
            "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy",
        ] {
            env.insert(k.into(), proxy.clone());
        }
        // Loopback is the testnet relay (direct WS/HTTP); never send it through the proxy.
        env.insert("NO_PROXY".into(), "127.0.0.1,localhost,::1".into());
        env.insert("no_proxy".into(), "127.0.0.1,localhost,::1".into());
        env.insert("LOOPHOLE_EGRESS_PORT".into(), spec.egress_port.to_string());
    }
    if spec.freenet_src.is_some() {
        env.insert(
            super::source::SANDBOX_ENV.into(),
            super::source::SANDBOX_MOUNT.into(),
        );
    }
    if spec.crate_src.is_some() {
        env.insert("CRATE_SRC".into(), "/crate-src".into());
    }
    if spec.vector_dir.is_some() {
        env.insert("VECTOR_DIR".into(), "/vector".into());
    }
    if spec.nix_enabled {
        env.insert("NIX_CONF_DIR".into(), "/run/loophole/nix".into());
        env.insert("XDG_CONFIG_HOME".into(), "/run/loophole/nix/xdg".into());
        env.insert("NIX_REMOTE".into(), "daemon".into());
        env.insert("XDG_CACHE_HOME".into(), "/workspace/.cache".into());
    }
    for (k, v) in &spec.extra_env {
        let ku = k.to_ascii_uppercase();
        let denied = [
            "PATH", "HOME", "LD_PRELOAD", "LD_LIBRARY_PATH", "BASH_ENV", "ENV", "NODE_OPTIONS",
            "PYTHONPATH", "PYTHONSTARTUP", "SHELLOPTS", "BASHOPTS",
        ];
        if denied.contains(&ku.as_str())
            || ku.contains("API_KEY")
            || ku.contains("TOKEN")
            || ku.contains("SECRET")
            || ku.contains("PASSWORD")
            || ku.contains("PASSWD")
            || ku.contains("CREDENTIAL")
            || ku.contains("AUTH")
            || ku.contains("DEEPSEEK")
            || ku.contains("OPENAI")
            || ku.contains("LOOPHOLE_LLM")
        {
            return Err(anyhow!("env override '{k}' is not allowed in the tool sandbox"));
        }
        if k.is_empty() || k.contains('=') || v.contains('\0') || k.contains('\0') {
            return Err(anyhow!("invalid env override for '{k}'"));
        }
        env.insert(k.clone(), v.clone());
    }
    Ok(env)
}

/// Validate a cwd relative to /workspace; returns the normalized relative path.
pub fn normalize_cwd(cwd: Option<&str>) -> Result<String> {
    let Some(raw) = cwd else {
        return Ok(String::new());
    };
    let raw = raw.trim();
    if raw.is_empty() || raw == "." || raw == "/workspace" || raw == "/workspace/" {
        return Ok(String::new());
    }
    let raw = match raw.strip_prefix("/workspace/") {
        Some(rest) => rest,
        None => {
            if raw.starts_with('/') {
                return Err(anyhow!(
                    "cwd must be inside /workspace (got '{raw}')"
                ));
            }
            raw
        }
    };
    let lowered = raw.to_ascii_lowercase();
    if lowered.contains("/../") || lowered.ends_with("/..") || lowered == ".." {
        return Err(anyhow!("cwd must not escape /workspace"));
    }
    let mut clean = Vec::new();
    for part in raw.split('/') {
        match part {
            "" | "." => {}
            ".." => return Err(anyhow!("cwd must not escape /workspace")),
            p => clean.push(p),
        }
    }
    Ok(clean.join("/"))
}

/// Build the bwrap argv (pure; unit-tested). `rootfs` is the FHS rootfs path.
pub fn build_bwrap_args(toolbox: &Toolbox, spec: &SandboxSpec, cwd_rel: &str) -> Result<Vec<String>> {
    let rootfs = &toolbox.rootfs;
    let mut a: Vec<String> = Vec::new();

    a.push("--die-with-parent".into());
    a.push("--new-session".into());
    a.push("--unshare-all".into());

    // FHS rootfs (read-only): /usr plus the standard symlinks and /etc.
    let usr = rootfs.join("usr");
    let etc = rootfs.join("etc");
    if !usr.is_dir() {
        return Err(anyhow!("toolbox rootfs missing /usr: {}", rootfs.display()));
    }
    if !etc.is_dir() {
        return Err(anyhow!("toolbox rootfs missing /etc: {}", rootfs.display()));
    }
    a.push("--ro-bind".into());
    a.push(usr.display().to_string());
    a.push("/usr".into());
    for (src, dst) in [
        ("/usr/bin", "/bin"),
        ("/usr/sbin", "/sbin"),
        ("/usr/lib", "/lib"),
        ("/usr/lib64", "/lib64"),
        ("/usr/lib32", "/lib32"),
        ("/usr/libexec", "/libexec"),
    ] {
        a.push("--symlink".into());
        a.push(src.into());
        a.push(dst.into());
    }
    a.push("--ro-bind".into());
    a.push(etc.display().to_string());
    a.push("/etc".into());
    // Do NOT bind the host /etc/ssl: on NixOS it is a symlink farm into /etc/static,
    // which is not mounted here, leaving dangling CA symlinks. The FHS rootfs ships
    // its own cacert bundle (symlinked into /nix/store, which is mounted below).
    // If a custom rootfs lacks the bundle, fall back to a canonical host CA file.
    if !etc.join("ssl/certs/ca-bundle.crt").exists() {
        if let Ok(ca) = std::fs::canonicalize("/etc/ssl/certs/ca-bundle.crt") {
            a.push("--ro-bind".into());
            a.push(ca.display().to_string());
            a.push("/etc/ssl/certs/ca-bundle.crt".into());
        }
    }

    // nix: full /nix rw + daemon socket when enabled; just the store otherwise.
    if spec.nix_enabled {
        a.push("--bind".into());
        a.push("/nix".into());
        a.push("/nix".into());
        if let Some(dir) = &spec.nix_etc_dir {
            a.push("--ro-bind".into());
            a.push(dir.display().to_string());
            a.push("/run/loophole/nix".into());
        }
    } else {
        a.push("--ro-bind".into());
        a.push("/nix/store".into());
        a.push("/nix/store".into());
    }

    a.push("--tmpfs".into());
    a.push("/tmp".into());
    // `/proc` is mounted ONLY for `allow_nix` sandboxes: the `nix` client reads
    // /proc/self/exe and process-related tooling benefits from a PID-namespace
    // procfs. Normal sandboxes deliberately do not mount /proc: mounting a fresh
    // procfs inside Docker requires `--security-opt systempaths=unconfined`
    // (Docker's masked /proc+/sys submounts make the userns proc mount fail),
    // which Docker Swarm/CapRover cannot set. Without /proc the seccomp profile
    // alone is sufficient (see seccomp/README.md).
    if spec.nix_enabled {
        a.push("--proc".into());
        a.push("/proc".into());
    }
    a.push("--dev".into());
    a.push("/dev".into());

    // Per-run workspace (rw) and read-only skills.
    if !spec.workspace.is_dir() {
        return Err(anyhow!("workspace {} does not exist", spec.workspace.display()));
    }
    a.push("--bind".into());
    a.push(spec.workspace.display().to_string());
    a.push("/workspace".into());
    if spec.skills_dir.is_dir() {
        a.push("--dir".into());
        a.push("/skills".into());
        a.push("--ro-bind".into());
        a.push(spec.skills_dir.display().to_string());
        a.push("/skills".into());
    }
    // Latest Freenet source for reference: read-only at /freenet-src.
    if let Some(src) = &spec.freenet_src {
        if !src.is_dir() {
            return Err(anyhow!("freenet source dir {} missing", src.display()));
        }
        a.push("--ro-bind".into());
        a.push(src.display().to_string());
        a.push(super::source::SANDBOX_MOUNT.into());
    }
    // Shared crates.io source cache: read-only at /crate-src (mounted even when empty).
    if let Some(cache) = &spec.crate_src {
        std::fs::create_dir_all(cache)
            .with_context(|| format!("create crate cache dir {}", cache.display()))?;
        a.push("--ro-bind".into());
        a.push(cache.display().to_string());
        a.push("/crate-src".into());
    }
    // Custom-vector directory (script + fixture resources): read-only at /vector.
    if let Some(vdir) = &spec.vector_dir {
        if !vdir.is_dir() {
            return Err(anyhow!("vector dir {} missing", vdir.display()));
        }
        a.push("--ro-bind".into());
        a.push(vdir.display().to_string());
        a.push("/vector".into());
    }

    // Controlled network hops (Unix sockets only; no host loopback).
    a.push("--dir".into());
    a.push("/run/loophole".into());
    if spec.network.uses_lab() {
        if let Some(relay) = &spec.relay_dir {
            if !relay.is_dir() {
                return Err(anyhow!("relay dir {} missing", relay.display()));
            }
            a.push("--dir".into());
            a.push("/run/loophole/relay".into());
            a.push("--ro-bind".into());
            a.push(relay.display().to_string());
            a.push("/run/loophole/relay".into());
        }
    }
    if spec.network.uses_web() {
        if let Some(sock) = &spec.egress_sock {
            if !sock.exists() {
                return Err(anyhow!("egress socket {} missing", sock.display()));
            }
            a.push("--ro-bind".into());
            a.push(sock.display().to_string());
            a.push("/run/loophole/egress.sock".into());
        }
    }

    // cwd inside /workspace.
    a.push("--chdir".into());
    if cwd_rel.is_empty() {
        a.push("/workspace".into());
    } else {
        a.push(format!("/workspace/{cwd_rel}"));
    }

    // Entrypoint: start relay/egress forwarders, then exec the requested command.
    a.push("--".into());
    a.push("/usr/bin/sandbox-entry".into());
    if spec.shell {
        a.push("/usr/bin/bash".into());
        a.push("-lc".into());
        a.push(spec.argv.join(" "));
    } else {
        if spec.argv.is_empty() {
            return Err(anyhow!("empty command"));
        }
        a.extend(spec.argv.iter().cloned());
    }
    Ok(a)
}

fn bwrap_binary() -> Result<String> {
    if let Ok(b) = std::env::var("BWRAP_BIN") {
        if !b.trim().is_empty() {
            return Ok(b);
        }
    }
    crate::config::which("bwrap")
        .or_else(|| {
            let p = "/nix/store/zri6pfys37ih88s5yckr47khz5zw1rzk-bubblewrap-0.12.0/bin/bwrap";
            Path::new(p).exists().then(|| p.to_string())
        })
        .ok_or_else(|| anyhow!("bwrap binary not found (set BWRAP_BIN)"))
}

async fn read_capped<R: AsyncRead + Unpin>(mut r: R, cap: usize) -> (Vec<u8>, bool) {
    let mut out: Vec<u8> = Vec::new();
    let mut buf = [0u8; 8192];
    let mut truncated = false;
    loop {
        match r.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < cap {
                    let take = (cap - out.len()).min(n);
                    out.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (out, truncated)
}

async fn join_reader(task: Option<tokio::task::JoinHandle<(Vec<u8>, bool)>>) -> (Vec<u8>, bool) {
    let Some(task) = task else {
        return (Vec::new(), false);
    };
    match tokio::time::timeout(Duration::from_secs(5), task).await {
        Ok(Ok(v)) => v,
        Ok(Err(_)) => (Vec::new(), true),
        Err(_) => (Vec::new(), true),
    }
}

/// Run one tool call inside a fresh bwrap sandbox.
pub async fn run_sandbox(toolbox: &Toolbox, spec: &SandboxSpec) -> Result<SandboxResult> {
    let tcheck = toolbox.require_ok()?;
    let cwd_rel = normalize_cwd(spec.cwd.as_deref())?;
    // Ensure workspace/cwd exist and stay inside the workspace.
    std::fs::create_dir_all(&spec.workspace)
        .with_context(|| format!("create workspace {}", spec.workspace.display()))?;
    let ws_canon = std::fs::canonicalize(&spec.workspace)?;
    let cwd_host = if cwd_rel.is_empty() {
        ws_canon.clone()
    } else {
        let p = ws_canon.join(&cwd_rel);
        std::fs::create_dir_all(&p).with_context(|| format!("create cwd {}", p.display()))?;
        let c = std::fs::canonicalize(&p)?;
        if !c.starts_with(&ws_canon) {
            return Err(anyhow!("cwd escapes the workspace"));
        }
        c
    };
    let _ = cwd_host;
    let args = build_bwrap_args(toolbox, spec, &cwd_rel)?;
    let env = sandbox_env(spec)?;
    let bwrap = bwrap_binary()?;

    let mut std_cmd = std::process::Command::new(&bwrap);
    std_cmd
        .args(&args)
        .env_clear()
        .envs(&env)
        .stdin(if spec.stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        std_cmd.process_group(0);
    }
    let mut cmd = tokio::process::Command::from(std_cmd);
    let started = Instant::now();
    let mut child = cmd.spawn().with_context(|| format!("spawn bwrap {bwrap}"))?;
    let pid = child.id().map(|p| p as i32).unwrap_or(0);
    if let Some(input) = spec.stdin.clone() {
        if let Some(mut si) = child.stdin.take() {
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                let _ = si.write_all(&input).await;
            });
        }
    }
    let cap = spec.max_output_bytes.clamp(16 * 1024, 8 * 1024 * 1024);
    let out_task = child.stdout.take().map(|s| tokio::spawn(read_capped(s, cap)));
    let err_task = child.stderr.take().map(|s| tokio::spawn(read_capped(s, cap)));

    let timeout = Duration::from_secs(spec.timeout_secs.clamp(1, 600));
    let mut timed_out = false;
    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(st)) => Some(st),
        Ok(Err(_)) => None,
        Err(_) => {
            timed_out = true;
            // Kill the whole process group (bwrap + pid-namespace descendants).
            if pid > 0 {
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
            None
        }
    };
    let (stdout, stdout_truncated) = join_reader(out_task).await;
    let (stderr, stderr_truncated) = join_reader(err_task).await;
    let exit_code = status.as_ref().and_then(|s| s.code());
    let signal = {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            status.as_ref().and_then(|s| s.signal())
        }
        #[cfg(not(unix))]
        {
            None
        }
    };
    let duration_ms = started.elapsed().as_millis() as u64;
    let mut socket_paths = Vec::new();
    if spec.network.uses_lab() {
        if let Some(r) = &spec.relay_dir {
            socket_paths.push(r.display().to_string());
        }
    }
    if spec.network.uses_web() {
        if let Some(s) = &spec.egress_sock {
            socket_paths.push(s.display().to_string());
        }
    }
    Ok(SandboxResult {
        command: if spec.shell {
            vec![spec.argv.join(" ")]
        } else {
            spec.argv.clone()
        },
        shell: spec.shell,
        cwd: if cwd_rel.is_empty() { "/workspace".into() } else { format!("/workspace/{cwd_rel}") },
        network: spec.network.as_str().to_string(),
        exit_code,
        signal,
        timed_out,
        cancelled: false,
        duration_ms,
        stdout: String::from_utf8_lossy(&stdout).to_string(),
        stderr: String::from_utf8_lossy(&stderr).to_string(),
        stdout_len: stdout.len(),
        stderr_len: stderr.len(),
        stdout_truncated,
        stderr_truncated,
        toolbox: ToolboxSummary {
            name: tcheck.name.clone(),
            version: tcheck.version.clone(),
            manifest_hash: tcheck.manifest_hash.clone(),
            freenet_sha256: tcheck.freenet_sha256.clone(),
            fdev_sha256: tcheck.fdev_sha256.clone(),
        },
        sandbox_env_keys: env.keys().cloned().collect(),
        socket_paths,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::toolbox::{Toolbox, ToolboxManifest};

    fn fake_toolbox(root: &Path) -> Toolbox {
        let rootfs = root.join("rootfs");
        std::fs::create_dir_all(rootfs.join("usr/bin")).unwrap();
        std::fs::create_dir_all(rootfs.join("etc")).unwrap();
        let manifest = ToolboxManifest {
            name: "test".into(),
            version: "1".into(),
            nixpkgs: "/nix/store/x-source".into(),
            freenet_sha256: "a".into(),
            fdev_sha256: "b".into(),
            freenet: "/usr/bin/freenet".into(),
            fdev: "/usr/bin/fdev".into(),
            nix: "/usr/bin/nix".into(),
            socat: "/usr/bin/socat".into(),
            entries: vec![],
        };
        Toolbox {
            dir: root.to_path_buf(),
            rootfs,
            manifest,
            manifest_hash: "h".into(),
        }
    }

    fn spec(ws: &Path, skills: &Path) -> SandboxSpec {
        let mut s = SandboxSpec::new("run_test", ws, skills);
        s.network = NetworkProfile::None;
        s.argv = vec!["echo".into(), "hi".into()];
        s
    }

    #[test]
    fn network_profiles_parse_and_default_to_lab_web() {
        assert_eq!(NetworkProfile::parse("").unwrap(), NetworkProfile::LabWeb);
        assert_eq!(NetworkProfile::parse("web").unwrap(), NetworkProfile::Web);
        assert_eq!(NetworkProfile::parse("lab").unwrap(), NetworkProfile::Lab);
        assert_eq!(NetworkProfile::parse("none").unwrap(), NetworkProfile::None);
        assert_eq!(NetworkProfile::parse("testnet+web").unwrap(), NetworkProfile::LabWeb);
        assert!(NetworkProfile::parse("bogus").is_err());
        assert!(NetworkProfile::LabWeb.uses_lab() && NetworkProfile::LabWeb.uses_web());
        assert!(!NetworkProfile::Lab.uses_web());
    }

    #[test]
    fn env_scrubs_secrets_and_injects_proxy_for_web() {
        let dir = std::env::temp_dir().join(format!("loophole-sbx-test-{}", std::process::id()));
        let tb = fake_toolbox(&dir);
        let mut s = spec(&dir.join("ws"), &dir.join("skills"));
        s.network = NetworkProfile::LabWeb;
        s.testnet_id = Some("tn_x".into());
        s.gateway_ws_port = Some(41234);
        s.nix_enabled = true;
        s.extra_env.insert("FOO".into(), "bar".into());
        let env = sandbox_env(&s).unwrap();
        assert_eq!(env.get("WS_API_PORT").unwrap(), "41234");
        assert_eq!(env.get("LOOPHOLE_TESTNET_ID").unwrap(), "tn_x");
        assert_eq!(env.get("https_proxy").unwrap(), "http://127.0.0.1:18080");
        assert_eq!(env.get("HOME").unwrap(), "/workspace");
        assert_eq!(env.get("FOO").unwrap(), "bar");
        assert!(!env.keys().any(|k| k.contains("LOOPHOLE_LLM") || k.contains("DEEPSEEK") || k.contains("API_KEY")));
        for bad in ["LOOPHOLE_LLM_API_KEY", "DEEPSEEK_API_KEY", "GITHUB_TOKEN", "MY_SECRET", "OPENAI_API_KEY"] {
            let mut s2 = s.clone();
            s2.extra_env.insert(bad.into(), "x".into());
            assert!(sandbox_env(&s2).is_err(), "{bad} must be rejected");
        }
        // web-only must not expose testnet vars; none must expose neither.
        let mut s3 = spec(&dir.join("ws"), &dir.join("skills"));
        s3.network = NetworkProfile::Web;
        s3.testnet_id = Some("tn_x".into());
        let e3 = sandbox_env(&s3).unwrap();
        assert!(e3.get("WS_API_PORT").is_none());
        assert!(e3.get("https_proxy").is_some());
        let e4 = sandbox_env(&spec(&dir.join("ws"), &dir.join("skills"))).unwrap();
        assert!(e4.get("WS_API_PORT").is_none() && e4.get("https_proxy").is_none());
        assert!(e4.get("FREENET_SRC").is_none());
        let mut s5 = spec(&dir.join("ws"), &dir.join("skills"));
        s5.freenet_src = Some(dir.join("freenet-src"));
        assert_eq!(sandbox_env(&s5).unwrap().get("FREENET_SRC").unwrap(), "/freenet-src");
        assert!(sandbox_env(&s5).unwrap().get("CRATE_SRC").is_none());
        let mut s6 = spec(&dir.join("ws"), &dir.join("skills"));
        s6.crate_src = Some(dir.join("crate-cache"));
        let e6 = sandbox_env(&s6).unwrap();
        assert_eq!(e6.get("CRATE_SRC").unwrap(), "/crate-src");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cwd_is_confined_to_workspace() {
        assert_eq!(normalize_cwd(None).unwrap(), "");
        assert_eq!(normalize_cwd(Some(".")).unwrap(), "");
        assert_eq!(normalize_cwd(Some("sub/dir")).unwrap(), "sub/dir");
        assert_eq!(normalize_cwd(Some("/workspace/sub")).unwrap(), "sub");
        assert!(normalize_cwd(Some("/etc")).is_err());
        assert!(normalize_cwd(Some("../x")).is_err());
        assert!(normalize_cwd(Some("a/../../x")).is_err());
    }

    #[test]
    fn bwrap_args_mount_only_allowed_paths() {
        let dir = std::env::temp_dir().join(format!("loophole-sbx-args-{}", std::process::id()));
        let tb = fake_toolbox(&dir);
        let ws = dir.join("ws");
        let skills = dir.join("skills");
        let relay = dir.join("relay");
        let nixetc = dir.join("nixetc");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&skills).unwrap();
        std::fs::create_dir_all(&relay).unwrap();
        std::fs::create_dir_all(&nixetc).unwrap();
        let sock = dir.join("egress.sock");
        std::fs::write(&sock, b"").unwrap();
        let mut s = spec(&ws, &skills);
        let src = dir.join("freenet-src");
        std::fs::create_dir_all(&src).unwrap();
        s.freenet_src = Some(src.clone());
        let crate_cache = dir.join("crate-cache");
        assert!(!crate_cache.exists(), "cache dir is created by the mount builder");
        s.crate_src = Some(crate_cache.clone());
        s.relay_dir = Some(relay.clone());
        s.egress_sock = Some(sock.clone());
        s.nix_etc_dir = Some(nixetc.clone());
        s.nix_enabled = true;
        s.network = NetworkProfile::LabWeb;
        let args = build_bwrap_args(&tb, &s, "").unwrap();
        let joined = args.join(" ");
        assert!(joined.contains("--unshare-all"));
        assert!(joined.contains("--die-with-parent"));
        assert!(joined.contains("--proc /proc"), "allow_nix sandbox mounts /proc: {joined}");
        assert!(joined.contains("--dev /dev"));
        assert!(joined.contains("--unshare-net") == false, "unshare-all includes net");
        assert!(joined.contains("/run/loophole/relay"));
        assert!(joined.contains("/run/loophole/egress.sock"));
        assert!(joined.contains("--ro-bind") && joined.contains("/usr"));
        assert!(joined.contains("--bind") && joined.contains("/workspace"));
        assert!(!joined.contains("--ro-bind /nix/store /nix/store"), "nix profile binds /nix rw");
        assert!(joined.contains("--bind /nix /nix"));
        assert!(joined.contains("/usr/bin/sandbox-entry"));
        assert!(joined.contains("/run/loophole/nix"));
        assert!(joined.contains(&format!("--ro-bind {} /freenet-src", src.display())), "freenet src ro-bind missing: {joined}");
        assert!(
            joined.contains(&format!("--ro-bind {} /crate-src", crate_cache.display())),
            "crate cache ro-bind missing: {joined}"
        );
        assert!(crate_cache.is_dir(), "crate cache dir must be created for the mount");
        assert!(!joined.contains("/home/maciej"));
        assert!(!joined.contains("/root/"));
        assert!(!joined.contains("/var/run"));
        // network none: no relay/egress mounts; no rw /nix.
        let mut s2 = s.clone();
        s2.network = NetworkProfile::None;
        s2.nix_enabled = false;
        let j2 = build_bwrap_args(&tb, &s2, "sub").unwrap().join(" ");
        assert!(!j2.contains("/run/loophole/relay"));
        assert!(!j2.contains("/run/loophole/egress.sock"));
        assert!(!j2.contains("--bind /nix /nix"));
        assert!(j2.contains("--ro-bind /nix/store /nix/store"));
        assert!(
            !j2.contains("--proc"),
            "normal sandboxes must not mount /proc (Docker seccomp-only path): {j2}"
        );
        assert!(j2.contains("--chdir /workspace/sub"));
        // still mounted under `network: none` (crate sources are local/read-only)
        assert!(j2.contains("/crate-src"), "{j2}");
        // no crate_src -> no /crate-src mount or env var.
        let mut s3 = spec(&ws, &skills);
        s3.network = NetworkProfile::None;
        let j3 = build_bwrap_args(&tb, &s3, "").unwrap().join(" ");
        assert!(!j3.contains("/crate-src"), "{j3}");
        assert!(sandbox_env(&s3).unwrap().get("CRATE_SRC").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
