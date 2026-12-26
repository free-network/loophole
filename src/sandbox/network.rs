//! Per-run network services for agent tool sandboxes.
//!
//! The sandbox always runs in its own network namespace (`--unshare-net`), so host
//! loopback (`:8787`, `:7509`, DB) is unreachable. Two controlled hops are exposed
//! through read-only Unix sockets:
//!
//! * **LabRelay** — one Unix socket per live testnet node, forwarding only to that
//!   node's WebSocket port (`ws://127.0.0.1:<port>`). The in-sandbox `sandbox-entry`
//!   re-exposes the same port numbers on the sandbox loopback with `socat`.
//! * **WebEgressProxy** — an allowlisted HTTP CONNECT proxy over a Unix socket. The
//!   default allowlist includes github.com (free by default), nix/PyPI/npm hosts;
//!   loopback/private/link-local/metadata addresses are never allowed. DNS is
//!   resolved once by the proxy and the connection is pinned to the checked IP.

use crate::config::Config;
use crate::model::{ContractInstance, NodeInfo, Run};
use crate::state::AppState;
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::task::JoinHandle;

/// Default egress allowlist for the free `web` profile. Exact hosts and `.suffix` rules.
pub const DEFAULT_WEB_ALLOWLIST: &[&str] = &[
    "github.com",
    "api.github.com",
    "raw.githubusercontent.com",
    "codeload.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "gist.github.com",
    "gist.githubusercontent.com",
    ".githubusercontent.com",
    "cache.nixos.org",
    "channels.nixos.org",
    ".nixos.org",
    "pypi.org",
    "files.pythonhosted.org",
    ".pythonhosted.org",
    "registry.npmjs.org",
    ".npmjs.org",
    "crates.io",
    "static.crates.io",
    "index.crates.io",
];

const EGRESS_ALLOWED_PORTS: &[u16] = &[80, 443];

pub fn run_dir(cfg: &Config, run_id: &str) -> PathBuf {
    cfg.data_dir.join("runs").join(run_id)
}

pub fn workspace_dir(cfg: &Config, run_id: &str) -> PathBuf {
    run_dir(cfg, run_id).join("workspace")
}

pub fn net_dir(cfg: &Config, run_id: &str) -> PathBuf {
    run_dir(cfg, run_id).join("net")
}

pub fn relay_dir(cfg: &Config, run_id: &str) -> PathBuf {
    net_dir(cfg, run_id).join("relay")
}

pub fn egress_sock(cfg: &Config, run_id: &str) -> PathBuf {
    net_dir(cfg, run_id).join("egress.sock")
}

pub fn egress_log(cfg: &Config, run_id: &str) -> PathBuf {
    net_dir(cfg, run_id).join("egress.log")
}

pub fn nix_etc_dir(cfg: &Config, run_id: &str) -> PathBuf {
    run_dir(cfg, run_id).join("etc/nix")
}

pub fn tool_logs_dir(cfg: &Config, run_id: &str) -> PathBuf {
    run_dir(cfg, run_id).join("tool-logs")
}

/// One live testnet node exposed to the sandbox through the relay.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RunNode {
    pub index: usize,
    pub role: String,
    pub ws_port: u16,
    pub ws_url: String,
}

/// Parse the TCP port out of a node WebSocket URL (`ws://127.0.0.1:1234/v1/...`).
pub fn ws_port(ws_url: &str) -> Option<u16> {
    let rest = ws_url
        .strip_prefix("ws://")
        .or_else(|| ws_url.strip_prefix("wss://"))?;
    let hostport = rest.split('/').next()?;
    let (_, port) = hostport.rsplit_once(':')?;
    port.parse().ok()
}

/// Network services owned by one autonomous run (testnet relay + web egress proxy).
pub struct RunNetwork {
    pub run_id: String,
    pub run_dir: PathBuf,
    pub workspace: PathBuf,
    pub net_dir: PathBuf,
    pub relay_dir: PathBuf,
    pub egress_sock: PathBuf,
    pub egress_log: PathBuf,
    pub nodes: Vec<RunNode>,
    pub gateway_ws_port: Option<u16>,
    handles: std::sync::Mutex<Vec<JoinHandle<()>>>,
}

impl RunNetwork {
    /// Start the relay + egress proxy for a run and write `/workspace/testnet.json`.
    /// The run must target a live testnet with at least one node.
    pub async fn start(state: &Arc<AppState>, run: &Run) -> Result<Arc<Self>> {
        let testnet_id = run
            .target_testnet_id
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("autonomous run {} has no target_testnet_id", run.id))?;
        let testnet = state.require_testnet(&testnet_id)?;
        if testnet.nodes.is_empty() {
            return Err(anyhow!("testnet {testnet_id} has no nodes"));
        }
        let mut nodes = Vec::new();
        for n in &testnet.nodes {
            let port = ws_port(&n.ws_url)
                .ok_or_else(|| anyhow!("cannot parse WS port from {}", n.ws_url))?;
            nodes.push(RunNode {
                index: n.index,
                role: n.role.clone(),
                ws_port: port,
                ws_url: n.ws_url.clone(),
            });
        }
        let gateway_ws_port = nodes
            .iter()
            .find(|n| n.role == "gateway")
            .or_else(|| nodes.first())
            .map(|n| n.ws_port);

        let run_dir = run_dir(&state.config, &run.id);
        let workspace = workspace_dir(&state.config, &run.id);
        let net_dir = net_dir(&state.config, &run.id);
        let relay_dir = relay_dir(&state.config, &run.id);
        let egress_sock = egress_sock(&state.config, &run.id);
        let egress_log = egress_log(&state.config, &run.id);
        std::fs::create_dir_all(&workspace)?;
        std::fs::create_dir_all(&relay_dir)?;
        std::fs::create_dir_all(tool_logs_dir(&state.config, &run.id))?;
        std::fs::create_dir_all(nix_etc_dir(&state.config, &run.id))?;
        let _ = std::fs::remove_file(&egress_sock);

        // `/workspace/testnet.json`: the in-sandbox source of truth for fdev wrappers/agents.
        let instances = state.db.list_instances_for_testnet(&testnet_id)?;
        write_testnet_json(&workspace, run, &testnet_id, &nodes, &instances)?;

        let mut handles = Vec::new();
        // Relay: one Unix socket per node, forwarding only to that node's WS port.
        for n in &nodes {
            let sock = relay_dir.join(format!("node-{}.sock", n.index));
            let _ = std::fs::remove_file(&sock);
            let listener = UnixListener::bind(&sock)
                .with_context(|| format!("bind relay socket {}", sock.display()))?;
            let target_port = n.ws_port;
            handles.push(tokio::spawn(async move {
                loop {
                    match listener.accept().await {
                        Ok((stream, _)) => {
                            tokio::spawn(async move {
                                relay_conn(stream, target_port).await;
                            });
                        }
                        Err(_) => break,
                    }
                }
            }));
        }

        // Egress proxy: allowlisted CONNECT over a Unix socket.
        let listener = UnixListener::bind(&egress_sock)
            .with_context(|| format!("bind egress socket {}", egress_sock.display()))?;
        let log_path = egress_log.clone();
        let rid = run.id.clone();
        handles.push(tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        let log = log_path.clone();
                        let rid = rid.clone();
                        tokio::spawn(async move {
                            let _ = egress_conn(stream, &rid, &log).await;
                        });
                    }
                    Err(_) => break,
                }
            }
        }));

        Ok(Arc::new(Self {
            run_id: run.id.clone(),
            run_dir,
            workspace,
            net_dir,
            relay_dir,
            egress_sock,
            egress_log,
            nodes,
            gateway_ws_port,
            handles: std::sync::Mutex::new(handles),
        }))
    }

    /// Abort listener tasks and remove sockets (workspace is preserved).
    pub fn stop(&self) {
        if let Ok(mut h) = self.handles.lock() {
            for handle in h.drain(..) {
                handle.abort();
            }
        }
        let _ = std::fs::remove_file(&self.egress_sock);
        if let Ok(rd) = std::fs::read_dir(&self.relay_dir) {
            for e in rd.flatten() {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }

    pub fn testnet_json_path(&self) -> PathBuf {
        self.workspace.join("testnet.json")
    }
}

fn write_testnet_json(
    workspace: &Path,
    run: &Run,
    testnet_id: &str,
    nodes: &[RunNode],
    instances: &[ContractInstance],
) -> Result<()> {
    let json = json!({
        "run_id": run.id,
        "testnet_id": testnet_id,
        "workspace": "/workspace",
        "nodes": nodes.iter().map(|n| json!({
            "index": n.index,
            "role": n.role,
            "ws_port": n.ws_port,
            "ws_url_sandbox": format!("ws://127.0.0.1:{}/v1/contract/command", n.ws_port),
        })).collect::<Vec<_>>(),
        "instances": instances.iter().map(|i| json!({
            "id": i.id,
            "name": i.name,
            "kind": i.kind,
            "instance_id_b58": i.instance_id_b58,
            "artifact_id": i.artifact_id,
            "state_hash": i.state_hash,
            "state_len": i.state_len,
            "imported_nodes": i.imported_nodes,
        })).collect::<Vec<_>>(),
        "network": {
            "relay": "/run/loophole/relay",
            "egress_proxy": "/run/loophole/egress.sock",
            "egress_port": EGRESS_PORT,
            "allowlist": DEFAULT_WEB_ALLOWLIST,
        },
        "note": "Sandbox-only view: relay ports are the same numbers on sandbox loopback. Use fdev-lab / fdev-node <i> or WS_API_PORT; never target port 7509."
    });
    let path = workspace.join("testnet.json");
    std::fs::write(&path, serde_json::to_string_pretty(&json)?)
        .with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

/// Local TCP port inside the sandbox that maps to the host egress proxy Unix socket.
pub const EGRESS_PORT: u16 = 18080;

async fn relay_conn(mut stream: UnixStream, target_port: u16) {
    let Ok(mut up) = TcpStream::connect(("127.0.0.1", target_port)).await else {
        return;
    };
    let _ = tokio::time::timeout(Duration::from_secs(3600), tokio::io::copy_bidirectional(&mut stream, &mut up)).await;
}

fn log_egress(path: &Path, entry: &Value) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{}", entry);
    }
}

#[derive(Debug, Clone)]
pub struct EgressDecision {
    pub allowed: bool,
    pub reason: String,
    pub resolved: Vec<IpAddr>,
}

/// Decide whether a CONNECT host:port is allowed by the free web allowlist.
pub fn egress_decision(host: &str, port: u16) -> EgressDecision {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return deny("empty host");
    }
    if !EGRESS_ALLOWED_PORTS.contains(&port) {
        return deny(format!("port {port} not allowed (only 80/443)"));
    }
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") {
        return deny("loopback/local hostname denied");
    }
    if !host_allowed(&host) {
        return deny(format!("host {host} not in the default web allowlist"));
    }
    // Resolve here (never inside the sandbox); pinned to the checked addresses below.
    let ips: Vec<IpAddr> = match std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port)) {
        Ok(it) => it.map(|s| s.ip()).collect(),
        Err(e) => return deny(format!("DNS resolution failed for {host}: {e}")),
    };
    if ips.is_empty() {
        return deny(format!("no address for {host}"));
    }
    if ips.iter().any(|ip| forbidden_ip(*ip)) {
        return EgressDecision {
            allowed: false,
            reason: format!("host {host} resolves to a forbidden address (loopback/private/metadata)"),
            resolved: ips,
        };
    }
    EgressDecision {
        allowed: true,
        reason: "allowlisted".into(),
        resolved: ips,
    }
}

fn deny(reason: impl Into<String>) -> EgressDecision {
    EgressDecision {
        allowed: false,
        reason: reason.into(),
        resolved: vec![],
    }
}

pub fn host_allowed(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    DEFAULT_WEB_ALLOWLIST.iter().any(|rule| {
        if let Some(suffix) = rule.strip_prefix('.') {
            host == suffix || host.ends_with(&format!(".{suffix}"))
        } else {
            host == *rule
        }
    })
}

/// Never allow loopback, private, link-local, CGNAT, multicast, documentation/special
/// ranges or IPv6 ULA/link-local/loopback/mapped-private in the egress proxy.
pub fn forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let n = u32::from(v4);
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18/15
                || (o[0] == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
                || (o[0] & 0xf0) == 240
                || n == 0xffff_ffff
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return forbidden_ip(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (seg[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
                || (seg[0] & 0xffc0) == 0xfec0 // site-local
                || (seg[0] & 0xe000) != 0x2000 // only global unicast 2000::/3
        }
    }
}

async fn egress_conn(mut stream: UnixStream, run_id: &str, log_path: &Path) -> Result<()> {
    // Read the CONNECT request head (bounded).
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        if buf.len() > 16 * 1024 {
            return Ok(());
        }
        let n = match stream.read(&mut tmp).await {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(_) => return Ok(()),
        };
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let first = head.lines().next().unwrap_or("").trim().to_string();
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let ts = chrono::Utc::now().to_rfc3339();
    if method != "CONNECT" {
        // Plain HTTP forward proxy: only absolute http:// URLs on the allowlist.
        let Some((host, port, path)) = parse_http_target(target) else {
            log_egress(log_path, &json!({"ts": ts, "run_id": run_id, "method": method, "target": target, "decision": "deny", "reason": "plain proxy requests must use an absolute http:// URL"}));
            let _ = stream.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n").await;
            return Ok(());
        };
        let dec = egress_decision(&host, port);
        log_egress(log_path, &json!({"ts": ts, "run_id": run_id, "method": method, "host": host, "port": port, "ips": dec.resolved.iter().map(|i| i.to_string()).collect::<Vec<_>>(), "decision": if dec.allowed {"allow"} else {"deny"}, "reason": dec.reason}));
        if !dec.allowed {
            let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nX-Loophole-Reason: policy\r\n\r\n").await;
            return Ok(());
        }
        let Some(ip) = dec.resolved.first().copied() else {
            let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n").await;
            return Ok(());
        };
        let mut up = match tokio::time::timeout(Duration::from_secs(15), TcpStream::connect((ip, port))).await {
            Ok(Ok(s)) => s,
            _ => {
                let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n").await;
                return Ok(());
            }
        };
        // Rewrite the absolute-form request line to origin-form and drop proxy headers.
        let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4).unwrap_or(buf.len());
        let raw_head = String::from_utf8_lossy(&buf[..head_end]);
        let mut out = format!("{method} {path} HTTP/1.1\r\n");
        for line in raw_head.lines().skip(1) {
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("proxy-") || lower.starts_with("connection:") || lower.starts_with("keep-alive:") {
                continue;
            }
            out.push_str(line);
            out.push_str("\r\n");
        }
        out.push_str("Connection: close\r\n\r\n");
        up.write_all(out.as_bytes()).await?;
        if head_end < buf.len() {
            up.write_all(&buf[head_end..]).await?;
        }
        let _ = tokio::time::timeout(Duration::from_secs(120), tokio::io::copy_bidirectional(&mut stream, &mut up)).await;
        return Ok(());
    }
    let Some((host, port)) = parse_connect_target(target) else {
        log_egress(log_path, &json!({"ts": ts, "run_id": run_id, "method": method, "target": target, "decision": "deny", "reason": "bad target"}));
        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n").await;
        return Ok(());
    };
    let dec = egress_decision(&host, port);
    log_egress(
        log_path,
        &json!({"ts": ts, "run_id": run_id, "host": host, "port": port, "ips": dec.resolved.iter().map(|i| i.to_string()).collect::<Vec<_>>(), "decision": if dec.allowed {"allow"} else {"deny"}, "reason": dec.reason}),
    );
    if !dec.allowed {
        let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nX-Loophole-Reason: policy\r\n\r\n").await;
        return Ok(());
    }
    // Connect to the first resolved address (the one we checked; no second resolution).
    let Some(ip) = dec.resolved.first().copied() else {
        let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n").await;
        return Ok(());
    };
    let mut up = match tokio::time::timeout(Duration::from_secs(15), TcpStream::connect((ip, port))).await {
        Ok(Ok(s)) => s,
        _ => {
            let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n").await;
            return Ok(());
        }
    };
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: loophole-egress\r\n\r\n")
        .await?;
    let _ = tokio::time::timeout(Duration::from_secs(3600), tokio::io::copy_bidirectional(&mut stream, &mut up)).await;
    Ok(())
}

/// Parse an absolute `http://host[:port]/path` proxy target into (host, port, path).
pub fn parse_http_target(target: &str) -> Option<(String, u16, String)> {
    let rest = target.strip_prefix("http://").or_else(|| target.strip_prefix("HTTP://"))?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if hostport.is_empty() {
        return None;
    }
    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        let (h, tail) = stripped.split_once(']')?;
        let port = tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()).unwrap_or(80);
        (h.to_string(), port)
    } else if let Some((h, p)) = hostport.rsplit_once(':') {
        (h.to_string(), p.parse::<u16>().ok()?)
    } else {
        (hostport.to_string(), 80)
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port, path.to_string()))
}

pub fn parse_connect_target(target: &str) -> Option<(String, u16)> {
    let target = target.trim();
    let (host, port) = target.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
    if host.is_empty() {
        return None;
    }
    Some((host, port))
}

/// Helper for tests/diagnostics: list the default allowlist.
pub fn web_allowlist() -> Vec<&'static str> {
    DEFAULT_WEB_ALLOWLIST.to_vec()
}

/// Parse a node list into relay descriptors (used by doctor/tests).
pub fn run_nodes_from(nodes: &[NodeInfo]) -> Vec<RunNode> {
    nodes
        .iter()
        .filter_map(|n| {
            ws_port(&n.ws_url).map(|p| RunNode {
                index: n.index,
                role: n.role.clone(),
                ws_port: p,
                ws_url: n.ws_url.clone(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_allowlist_has_github_and_blocks_everything_else() {
        assert!(host_allowed("github.com"));
        assert!(host_allowed("api.github.com"));
        assert!(host_allowed("raw.githubusercontent.com"));
        assert!(host_allowed("cache.nixos.org"));
        assert!(host_allowed("pypi.org"));
        assert!(!host_allowed("example.com"));
        assert!(!host_allowed("cloudflare.com"));
        assert!(!host_allowed("localhost"));
        assert!(!host_allowed("127.0.0.1"));
        assert!(DEFAULT_WEB_ALLOWLIST.contains(&"github.com"));
    }

    #[test]
    fn forbidden_ip_covers_host_services_and_metadata() {
        for ip in [
            "127.0.0.1",
            "127.1.2.3",
            "10.0.0.1",
            "172.16.5.5",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.1.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(forbidden_ip(ip.parse().unwrap()), "{ip} should be forbidden");
        }
        for ip in ["140.82.112.3", "2606:4700:4700::1111"] {
            assert!(!forbidden_ip(ip.parse().unwrap()), "{ip} should be public");
        }
    }

    #[test]
    fn egress_decision_enforces_ports_allowlist_and_loopback() {
        let d = egress_decision("github.com", 443);
        assert!(d.allowed, "github should be allowed: {}", d.reason);
        assert!(!d.resolved.is_empty());
        let d = egress_decision("github.com", 22);
        assert!(!d.allowed);
        let d = egress_decision("127.0.0.1", 443);
        assert!(!d.allowed);
        let d = egress_decision("localhost", 443);
        assert!(!d.allowed);
        let d = egress_decision("example.com", 443);
        assert!(!d.allowed);
    }

    #[test]
    fn ws_port_parses_loopback_urls_and_connect_targets() {
        assert_eq!(ws_port("ws://127.0.0.1:34895/v1/contract/command"), Some(34895));
        assert_eq!(ws_port("ws://localhost:7509/x"), Some(7509));
        assert_eq!(ws_port("http://x"), None);
        assert_eq!(parse_connect_target("github.com:443"), Some(("github.com".into(), 443)));
        assert_eq!(parse_connect_target("[::1]:443"), Some(("::1".into(), 443)));
        assert_eq!(parse_connect_target("bad"), None);
        assert_eq!(parse_http_target("http://github.com/x?y=1"), Some(("github.com".into(), 80, "/x?y=1".into())));
        assert_eq!(parse_http_target("http://github.com"), Some(("github.com".into(), 80, "/".into())));
        assert_eq!(parse_http_target("https://github.com/"), None);
    }
}
