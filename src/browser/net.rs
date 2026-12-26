//! Browser egress proxy.
//!
//! Chromium is launched with `--proxy-server=http://127.0.0.1:<port>` and
//! `--proxy-bypass-list=<-loopback>` so every request it makes — including loopback HTTP and
//! WebSocket traffic — goes through this proxy. It is the enforcement point for the browser
//! network policy:
//!
//! * public HTTP/HTTPS/WS/WSS is allowed (after DNS resolution the target must resolve to a
//!   public address; the shared browser is a web-application pentesting tool);
//! * loopback targets are allowed **only** on the ports of running lab testnet nodes;
//! * loopback on any other port (`:8787`, `:7509`, …), private/link-local/CGNAT/metadata and
//!   special IP ranges are denied.
//!
//! The proxy is deliberately small: it understands `CONNECT host:port` tunnels and plain
//! `http://host[:port]/path` forward-proxy requests (rewritten to origin-form and forwarded to
//! the target; `Upgrade:` requests are tunnelled as-is so WebSockets work).

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use super::policy::{is_loopback_host, loopback_port_allowed};

const MAX_HEAD_BYTES: usize = 64 * 1024;
const TUNNEL_IDLE_SECS: u64 = 300;

/// Deny response for a blocked proxy request.
fn deny_response(reason: &str) -> Vec<u8> {
    let body = format!("loophole browser proxy: {reason}\n");
    format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes()
}

fn bad_response(reason: &str) -> Vec<u8> {
    let body = format!("loophole browser proxy: {reason}\n");
    format!(
        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes()
}

/// Resolve the target of a proxy request and enforce the browser network policy.
///
/// Loopback names/addresses are allowed only when `port` is in `allowed_ports`; they always
/// connect to `127.0.0.1:<port>` (lab testnet nodes listen there). Public names are resolved
/// here and any forbidden resolution (loopback/private/link-local/metadata) is denied.
pub async fn resolve_target(
    host: &str,
    port: u16,
    allowed_ports: &HashSet<u16>,
) -> std::result::Result<SocketAddr, String> {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err("empty target host".into());
    }
    if port == 0 {
        return Err("invalid target port 0".into());
    }
    if is_loopback_host(&host) {
        if !loopback_port_allowed(port, allowed_ports) {
            let mut allowed: Vec<u16> = allowed_ports.iter().copied().collect();
            allowed.sort_unstable();
            return Err(format!(
                "loopback target {host}:{port} is blocked (allowed lab testnet node ports: {})",
                if allowed.is_empty() {
                    "none running".to_string()
                } else {
                    allowed.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
                }
            ));
        }
        return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if crate::sandbox::network::forbidden_ip(ip) {
            return Err(format!("address {ip} is private/reserved; blocked by the browser egress proxy"));
        }
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| format!("DNS resolution failed for {host}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no address for {host}"));
    }
    if addrs
        .iter()
        .any(|a| a.ip().is_loopback() || crate::sandbox::network::forbidden_ip(a.ip()))
    {
        return Err(format!(
            "host {host} resolves to a loopback/private/reserved address; blocked by the browser egress proxy"
        ));
    }
    Ok(addrs[0])
}

/// One accepted proxy connection.
async fn handle_client(mut client: TcpStream, allowed: Arc<RwLock<HashSet<u16>>>) {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = find_head_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEAD_BYTES {
            let _ = client.write_all(&bad_response("request headers too large")).await;
            return;
        }
        match tokio::time::timeout(Duration::from_secs(20), client.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) => return,
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(_)) => return,
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let rest = buf[head_end + 4..].to_vec();
    let mut lines = head.split("\r\n");
    let Some(first) = lines.next() else { return };
    let parts: Vec<&str> = first.split_whitespace().collect();
    if parts.len() < 3 {
        let _ = client.write_all(&bad_response("malformed proxy request")).await;
        return;
    }
    let (method, target, version) = (parts[0], parts[1], parts[2]);
    let allowed_now = allowed.read().map(|g| g.clone()).unwrap_or_default();

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = crate::sandbox::network::parse_connect_target(target) else {
            let _ = client.write_all(&bad_response("malformed CONNECT target")).await;
            return;
        };
        let addr = match resolve_target(&host, port, &allowed_now).await {
            Ok(a) => a,
            Err(reason) => {
                tracing::debug!(target = %target, %reason, "browser proxy denied CONNECT");
                let _ = client.write_all(&deny_response(&reason)).await;
                return;
            }
        };
        let upstream = match tokio::time::timeout(Duration::from_secs(20), TcpStream::connect(addr)).await {
            Ok(Ok(s)) => s,
            _ => {
                let _ = client.write_all(&bad_response("could not connect to target")).await;
                return;
            }
        };
        if client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.is_err() {
            return;
        }
        let (mut cr, mut cw) = client.into_split();
        let (mut ur, mut uw) = upstream.into_split();
        let a = tokio::io::copy(&mut cr, &mut uw);
        let b = tokio::io::copy(&mut ur, &mut cw);
        let _ = tokio::time::timeout(Duration::from_secs(TUNNEL_IDLE_SECS), async {
            tokio::select! {
                _ = a => {},
                _ = b => {},
            }
        })
        .await;
        return;
    }

    // Plain HTTP forward-proxy request: absolute-form target `http://host[:port]/path`.
    let Some((host, port, path)) = crate::sandbox::network::parse_http_target(target) else {
        let _ = client.write_all(&bad_response("expected CONNECT or an absolute http:// URL")).await;
        return;
    };
    let addr = match resolve_target(&host, port, &allowed_now).await {
        Ok(a) => a,
        Err(reason) => {
            tracing::debug!(target = %target, %reason, "browser proxy denied HTTP request");
            let _ = client.write_all(&deny_response(&reason)).await;
            return;
        }
    };
    let mut upstream = match tokio::time::timeout(Duration::from_secs(20), TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        _ => {
            let _ = client.write_all(&bad_response("could not connect to target")).await;
            return;
        }
    };
    let is_upgrade = head.lines().any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("upgrade:") || l.starts_with("connection: upgrade") || l.contains("upgrade")
            && (l.starts_with("connection:") || l.starts_with("upgrade:"))
    });
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(format!("{method} {path} {version}\r\n").as_bytes());
    let mut saw_connection = false;
    for line in lines {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:") {
            continue;
        }
        if lower.starts_with("connection:") {
            saw_connection = true;
            if !is_upgrade {
                out.extend_from_slice(b"Connection: close\r\n");
            } else {
                out.extend_from_slice(line.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
            continue;
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if !is_upgrade && !saw_connection {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&rest);
    if upstream.write_all(&out).await.is_err() {
        return;
    }
    let (mut cr, mut cw) = client.into_split();
    let (mut ur, mut uw) = upstream.into_split();
    if is_upgrade {
        // WebSocket / HTTP upgrade: raw tunnel after the handshake request.
        let a = tokio::io::copy(&mut cr, &mut uw);
        let b = tokio::io::copy(&mut ur, &mut cw);
        let _ = tokio::time::timeout(Duration::from_secs(TUNNEL_IDLE_SECS), async {
            tokio::select! {
                _ = a => {},
                _ = b => {},
            }
        })
        .await;
    } else {
        // One request per connection (`Connection: close`): stream the request body up while
        // streaming the response back; stop when the server finishes the response.
        let a = tokio::io::copy(&mut cr, &mut uw);
        let b = tokio::io::copy(&mut ur, &mut cw);
        tokio::pin!(a, b);
        tokio::select! {
            _ = &mut b => {},
            _ = &mut a => {
                let _ = tokio::time::timeout(Duration::from_secs(60), &mut b).await;
            }
        }
    }
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Handle to the running browser egress proxy.
pub struct BrowserProxy {
    port: u16,
    task: JoinHandle<()>,
}

impl BrowserProxy {
    /// Bind an ephemeral loopback port and start accepting proxy connections.
    pub async fn start(allowed: Arc<RwLock<HashSet<u16>>>) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let task = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _peer)) => {
                        let allowed = allowed.clone();
                        tokio::spawn(async move { handle_client(stream, allowed).await });
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "browser proxy accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        });
        Ok(Self { port, task })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn stop(&self) {
        self.task.abort();
    }
}

impl Drop for BrowserProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}
