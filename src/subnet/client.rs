//! Typed client for the managed subagent-net hub (`subnet dev` REST API).
//!
//! The hub runs on loopback with a bearer admin token (`user:root`). Shapes
//! follow `vendor/subagent-net/crates/subnet/src/api.rs` and are verified
//! against a real `subnet dev` instance in the sidecar/supervisor tests.
//! Every non-2xx response is surfaced as an error with the status and a
//! bounded body snippet.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push('…');
    out
}

/// A hub agent id is a UUID; reject anything else before putting it in a URL path.
fn clean_id(id: &str) -> Result<&str> {
    if !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        Ok(id)
    } else {
        Err(anyhow!("invalid agent id {id:?}"))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Usage {
    #[serde(default)]
    pub prompt_tokens: u64,
    #[serde(default)]
    pub completion_tokens: u64,
    #[serde(default)]
    pub cached_prompt_tokens: u64,
}

impl Usage {
    pub fn total(&self) -> u64 {
        self.prompt_tokens.saturating_add(self.completion_tokens)
    }
}

/// `GET /v1/agents` entry (`api::AgentSummary`).
#[derive(Debug, Clone, Deserialize, Default)]
pub struct AgentSummary {
    pub id: String,
    #[serde(rename = "type")]
    pub ty: String,
    #[serde(default)]
    pub parent: Option<String>,
    #[serde(default)]
    pub phase: String,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub pause: Option<String>,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub node: Option<String>,
    #[serde(default)]
    pub usage: Usage,
    #[serde(default)]
    pub budget: Value,
    #[serde(default)]
    pub reserved: u64,
    #[serde(default)]
    pub compactions: u32,
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub outdated: bool,
    #[serde(default)]
    pub superseded_by: Option<String>,
    #[serde(default)]
    pub seq: u64,
    /// The tool call waiting for approval, if any (`chat::ToolCall`).
    #[serde(default)]
    pub awaiting_approval: Option<Value>,
    #[serde(default)]
    pub awaiting_client: Vec<Value>,
    #[serde(default)]
    pub hooks: Vec<Value>,
    #[serde(default)]
    pub last: Option<String>,
}

impl AgentSummary {
    /// Role name (`goals` | `planner` | `worker` | `agent`) parsed from the
    /// agent type (`loophole-goals@hash`, …).
    pub fn role(&self) -> String {
        role_from_type(&self.ty).to_string()
    }

    pub fn is_idle(&self) -> bool {
        self.phase == "idle" && self.pause.is_none()
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self.phase.as_str(), "failed" | "cancelled")
    }
}

/// Parse the role from a subnet agent type id: `loophole-goals@hash` → `goals`.
pub fn role_from_type(ty: &str) -> &'static str {
    let base = ty.split('@').next().unwrap_or(ty);
    let lower = base.to_ascii_lowercase();
    if lower.contains("retester") || lower.contains("retest") {
        "retester"
    } else if lower.contains("reverse") || lower.contains("reverser") {
        "reverse"
    } else if lower.contains("goals") || lower.contains("goal") {
        "goals"
    } else if lower.contains("planner") || lower.contains("plan") {
        "planner"
    } else if lower.contains("worker") {
        "worker"
    } else {
        "agent"
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Spawned {
    pub id: String,
    #[serde(rename = "type", default)]
    pub ty: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Done {
    #[serde(default)]
    pub ok: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Mail {
    #[serde(default)]
    pub from: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub status: Option<Value>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct EventEntry {
    #[serde(default)]
    pub seq: u64,
    #[serde(default)]
    pub at_ms: i64,
    #[serde(default)]
    pub event: Value,
}

/// `GET /v1/agents/{id}/events?raw=true` (`api::EventLog`).
#[derive(Debug, Clone, Deserialize, Default)]
pub struct EventLog {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub head: u64,
    #[serde(default)]
    pub from: u64,
    #[serde(default)]
    pub to: u64,
    #[serde(default)]
    pub steps: Vec<Value>,
    #[serde(default)]
    pub events: Vec<EventEntry>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TypeSummary {
    pub name: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub mcp: Vec<String>,
    #[serde(default)]
    pub nodes: u32,
    #[serde(default)]
    pub free: u32,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct NodeSummary {
    pub name: String,
    #[serde(default)]
    pub capacity: u32,
    #[serde(default)]
    pub running: u32,
    #[serde(default)]
    pub configured: bool,
    #[serde(default)]
    pub agents: Vec<String>,
    #[serde(default)]
    pub mcps: Vec<String>,
    #[serde(default)]
    pub errors: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct VersionInfo {
    #[serde(default)]
    pub version: i64,
    #[serde(default)]
    pub applied_at: i64,
    #[serde(default)]
    pub applied_by: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ClusterView {
    #[serde(default)]
    pub version: Option<VersionInfo>,
    #[serde(default)]
    pub files: Vec<Value>,
}

/// Loopback hub client (admin bearer token).
#[derive(Debug, Clone)]
pub struct HubClient {
    base_url: String,
    token: String,
    http: reqwest::Client,
}

impl HubClient {
    pub fn new(base_url: impl Into<String>, token: impl Into<String>, http: reqwest::Client) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token: token.into(),
            http,
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    async fn request<T: serde::de::DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self
            .http
            .request(method.clone(), &url)
            .bearer_auth(&self.token)
            .timeout(Duration::from_secs(60));
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("hub request {method} {url}"))?;
        let status = resp.status();
        let bytes = resp.bytes().await.unwrap_or_default();
        if !status.is_success() {
            let text = String::from_utf8_lossy(&bytes);
            return Err(anyhow!(
                "hub {method} {path} failed: HTTP {}: {}",
                status.as_u16(),
                truncate(text.trim(), 800)
            ));
        }
        if bytes.is_empty() {
            return serde_json::from_str("null")
                .with_context(|| format!("hub {method} {path}: empty non-JSON response"));
        }
        serde_json::from_slice(&bytes).with_context(|| {
            format!(
                "hub {method} {path}: unexpected response: {}",
                truncate(&String::from_utf8_lossy(&bytes), 400)
            )
        })
    }

    pub async fn list_agents(&self) -> Result<Vec<AgentSummary>> {
        self.request(reqwest::Method::GET, "/v1/agents", None).await
    }

    pub async fn list_types(&self) -> Result<Vec<TypeSummary>> {
        self.request(reqwest::Method::GET, "/v1/types", None).await
    }

    pub async fn list_nodes(&self) -> Result<Vec<NodeSummary>> {
        self.request(reqwest::Method::GET, "/v1/nodes", None).await
    }

    /// Spawn a top-level agent (mixture name, prompt, tenant = run id).
    pub async fn spawn(&self, ty: &str, prompt: &str, tenant: Option<&str>) -> Result<Spawned> {
        self.spawn_with_unbounded_children(ty, prompt, tenant, false).await
    }

    /// Spawn a top-level agent with the worker-budget mode: `unbounded_children`
    /// true disables worker budget bounding for its descendants (each child gets
    /// its type cap and reserves nothing from the planner tree, so it may spend
    /// up to all tokens available to the run); false keeps the planner-tree share
    /// bound. The setting is inherited by the agent's descendants.
    pub async fn spawn_with_unbounded_children(
        &self,
        ty: &str,
        prompt: &str,
        tenant: Option<&str>,
        unbounded_children: bool,
    ) -> Result<Spawned> {
        let mut body = serde_json::json!({ "type": ty, "prompt": prompt });
        if let Some(t) = tenant.filter(|t| !t.is_empty()) {
            body["tenant"] = Value::String(t.to_string());
        }
        body["unbounded_children"] = Value::Bool(unbounded_children);
        self.request(reqwest::Method::POST, "/v1/agents", Some(&body)).await
    }

    /// Raw transcript (`GET /v1/agents/{id}?full=<full>`), as JSON.
    pub async fn transcript_value(&self, id: &str, full: bool) -> Result<Value> {
        let id = clean_id(id)?;
        let path = if full {
            format!("/v1/agents/{id}?full=true")
        } else {
            format!("/v1/agents/{id}")
        };
        self.request(reqwest::Method::GET, &path, None).await
    }

    /// Send a message to an agent (`agent:<uuid>`), user or client address.
    pub async fn send(&self, to: &str, content: &str) -> Result<()> {
        let body = serde_json::json!({ "to": to, "content": content });
        let _: Done = self.request(reqwest::Method::POST, "/v1/messages", Some(&body)).await?;
        Ok(())
    }

    pub async fn pause(&self, id: &str, mode: &str, tree: bool) -> Result<()> {
        let id = clean_id(id)?;
        let body = serde_json::json!({ "mode": mode, "tree": tree });
        let _: Done = self
            .request(reqwest::Method::POST, &format!("/v1/agents/{id}/pause"), Some(&body))
            .await?;
        Ok(())
    }

    pub async fn resume(&self, id: &str, tree: bool) -> Result<()> {
        let id = clean_id(id)?;
        let body = serde_json::json!({ "tree": tree });
        let _: Done = self
            .request(reqwest::Method::POST, &format!("/v1/agents/{id}/resume"), Some(&body))
            .await?;
        Ok(())
    }

    pub async fn cancel(&self, id: &str) -> Result<()> {
        let id = clean_id(id)?;
        let _: Done = self
            .request(reqwest::Method::POST, &format!("/v1/agents/{id}/cancel"), Some(&serde_json::json!({})))
            .await?;
        Ok(())
    }

    /// Top up an agent's token budget (`max_tokens`) by `tokens` (`POST /v1/agents/{id}/budget`).
    /// Recorded in the agent's log; an unlimited budget stays unlimited. A failed agent keeps
    /// its state and continues after [`Self::resume`].
    pub async fn add_budget(&self, id: &str, tokens: u64) -> Result<()> {
        let id = clean_id(id)?;
        let body = serde_json::json!({ "tokens": tokens });
        let _: Done = self
            .request(reqwest::Method::POST, &format!("/v1/agents/{id}/budget"), Some(&body))
            .await?;
        Ok(())
    }

    pub async fn approve(&self, id: &str, call_id: &str, approved: bool, reason: Option<&str>) -> Result<()> {
        let id = clean_id(id)?;
        let mut body = serde_json::json!({ "call_id": call_id, "approved": approved });
        if let Some(r) = reason.filter(|r| !r.is_empty()) {
            body["reason"] = Value::String(r.to_string());
        }
        let _: Done = self
            .request(reqwest::Method::POST, &format!("/v1/agents/{id}/approve"), Some(&body))
            .await?;
        Ok(())
    }

    pub async fn fork(&self, id: &str, tree: bool) -> Result<Spawned> {
        let id = clean_id(id)?;
        let body = serde_json::json!({ "tree": tree });
        self.request(reqwest::Method::POST, &format!("/v1/agents/{id}/fork"), Some(&body))
            .await
    }

    /// Move a **root** agent (and, with `tree`, its children) onto the current cluster version
    /// (`POST /v1/agents/{id}/upgrade {tree}`). History is copied into new agents with new ids;
    /// the old agents are superseded/cancelled. Returns the new root id. An outdated agent is
    /// never resumed by a node until it is upgraded.
    pub async fn upgrade(&self, id: &str, tree: bool) -> Result<Spawned> {
        let id = clean_id(id)?;
        let body = serde_json::json!({ "tree": tree });
        self.request(reqwest::Method::POST, &format!("/v1/agents/{id}/upgrade"), Some(&body))
            .await
    }

    /// Take messages addressed to the caller (`user:root` for the admin token).
    /// `timeout_ms = 0` drains without waiting.
    pub async fn inbox(&self, timeout_ms: u64) -> Result<Vec<Mail>> {
        let path = format!("/v1/inbox?timeout_ms={}", timeout_ms);
        self.request(reqwest::Method::GET, &path, None).await
    }

    /// Raw log entries for an agent from `from` (inclusive, 1-based seq).
    pub async fn events(&self, id: &str, from: u64, raw: bool) -> Result<EventLog> {
        let id = clean_id(id)?;
        let path = format!(
            "/v1/agents/{id}/events?from={}&raw={}",
            from,
            if raw { "true" } else { "false" }
        );
        self.request(reqwest::Method::GET, &path, None).await
    }

    /// Applied cluster version (from `GET /v1/cluster`).
    pub async fn cluster_version(&self) -> Result<Option<i64>> {
        let view: ClusterView = self.request(reqwest::Method::GET, "/v1/cluster", None).await?;
        Ok(view.version.map(|v| v.version))
    }

    /// `GET /v1/whoami` — sanity check that the admin token is accepted.
    pub async fn whoami(&self) -> Result<Value> {
        self.request(reqwest::Method::GET, "/v1/whoami", None).await
    }
}

// ---------------------------------------------------------------------------
// SSE: `/v1/events` (loopback HTTP/1.1 chunked stream)
// ---------------------------------------------------------------------------

/// Live hub notice stream over loopback HTTP (`GET /v1/events`).
///
/// The managed hub is always plain HTTP on loopback, so this speaks HTTP/1.1
/// directly with tokio and parses SSE frames without extra dependencies. The
/// supervisor mirrors events via per-agent `/v1/agents/{id}/events` polling (so
/// it can resume from cursors); this stream is available for callers that want
/// live notices.
pub struct SseNotices {
    reader: BufReader<TcpStream>,
    chunked: bool,
    buf: Vec<u8>,
    /// Pending SSE data payload accumulated from `data:` lines.
    data_lines: Vec<String>,
    /// Remaining bytes of the current chunk (chunked transfer encoding).
    chunk_left: usize,
    eof: bool,
}

impl SseNotices {
    /// Connect to `<base_url>/v1/events` (optionally `?agent=<uuid>` / `?tree=<uuid>`).
    pub async fn connect(base_url: &str, token: &str, query: Option<&str>) -> Result<Self> {
        let rest = base_url
            .strip_prefix("http://")
            .ok_or_else(|| anyhow!("SSE client supports plain http:// loopback hubs only: {base_url:?}"))?;
        let rest = rest.trim_end_matches('/');
        let (host_port, _path) = match rest.split_once('/') {
            Some((hp, p)) => (hp, Some(p)),
            None => (rest, None),
        };
        let addr = if host_port.contains(':') {
            host_port.to_string()
        } else {
            format!("{host_port}:80")
        };
        let stream = TcpStream::connect(&addr)
            .await
            .with_context(|| format!("connect SSE stream {addr}"))?;
        let mut stream = stream;
        let target = match query {
            Some(q) if !q.is_empty() => format!("/v1/events?{q}"),
            _ => "/v1/events".to_string(),
        };
        let req = format!(
            "GET {target} HTTP/1.1\r\nHost: {host_port}\r\nAuthorization: Bearer {token}\r\nAccept: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;
        let mut reader = BufReader::new(stream);
        // Read response headers.
        let mut header_bytes = Vec::new();
        loop {
            let mut line = Vec::new();
            let n = reader.read_until(b'\n', &mut line).await?;
            if n == 0 {
                return Err(anyhow!("SSE stream closed before response headers"));
            }
            header_bytes.extend_from_slice(&line);
            if header_bytes.ends_with(b"\r\n\r\n") || header_bytes.ends_with(b"\n\n") {
                break;
            }
            if header_bytes.len() > 64 * 1024 {
                return Err(anyhow!("SSE response headers too large"));
            }
        }
        let headers = String::from_utf8_lossy(&header_bytes).to_string();
        let status = headers.lines().next().unwrap_or_default().to_string();
        if !status.contains(" 200") {
            let snippet = truncate(headers.trim(), 400);
            return Err(anyhow!("SSE subscribe failed: {status} ({snippet})"));
        }
        let chunked = headers
            .to_ascii_lowercase()
            .lines()
            .any(|l| l.starts_with("transfer-encoding:") && l.contains("chunked"));
        Ok(Self {
            reader,
            chunked,
            buf: Vec::new(),
            data_lines: Vec::new(),
            chunk_left: 0,
            eof: false,
        })
    }

    /// Next bytes of the (de-chunked) body; `Ok(0)` at EOF.
    async fn read_body(&mut self) -> Result<usize> {
        if self.eof {
            return Ok(0);
        }
        if !self.chunked {
            let mut tmp = [0u8; 4096];
            let n = self.reader.read(&mut tmp).await?;
            if n == 0 {
                self.eof = true;
            }
            self.buf.extend_from_slice(&tmp[..n]);
            return Ok(n);
        }
        // Chunked transfer encoding: "<hex>[;ext]\r\n<data>\r\n" ... "0\r\n\r\n".
        if self.chunk_left == 0 {
            let mut line = Vec::new();
            let n = self.reader.read_until(b'\n', &mut line).await?;
            if n == 0 {
                self.eof = true;
                return Ok(0);
            }
            let text = String::from_utf8_lossy(&line);
            let hex = text.trim().split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(hex, 16)
                .map_err(|e| anyhow!("bad SSE chunk size {hex:?}: {e}"))?;
            if size == 0 {
                self.eof = true;
                return Ok(0);
            }
            self.chunk_left = size;
        }
        let take = self.chunk_left.min(4096);
        let mut tmp = vec![0u8; take];
        let n = self.reader.read(&mut tmp).await?;
        if n == 0 {
            self.eof = true;
            return Ok(0);
        }
        self.buf.extend_from_slice(&tmp[..n]);
        self.chunk_left -= n;
        if self.chunk_left == 0 {
            // Consume the trailing CRLF after the chunk data.
            let mut crlf = Vec::new();
            let _ = self.reader.read_until(b'\n', &mut crlf).await;
        }
        Ok(n)
    }

    /// Next JSON notice (`Notice` object), or `None` when the stream ends.
    pub async fn next(&mut self) -> Result<Option<Value>> {
        loop {
            // Extract complete SSE frames (separated by a blank line) from `buf`.
            if let Some((frame_len, total)) = find_frame_end(&self.buf) {
                let frame: Vec<u8> = self.buf.drain(..frame_len).collect();
                self.buf.drain(..(total - frame_len));
                let text = String::from_utf8_lossy(&frame);
                let mut data = String::new();
                for line in text.lines() {
                    let line = line.trim_end_matches('\r');
                    if let Some(rest) = line.strip_prefix("data:") {
                        let rest = rest.strip_prefix(' ').unwrap_or(rest);
                        if !data.is_empty() {
                            data.push('\n');
                        }
                        data.push_str(rest);
                    }
                }
                let data = data.trim();
                if data.is_empty() {
                    continue;
                }
                return Ok(Some(serde_json::from_str(data).unwrap_or_else(|_| {
                    serde_json::json!({ "kind": "raw", "data": data })
                })));
            }
            let n = self.read_body().await?;
            if n == 0 {
                // Flush a final unterminated frame if any.
                if !self.buf.is_empty() {
                    let text = String::from_utf8_lossy(&self.buf).to_string();
                    self.buf.clear();
                    for line in text.lines() {
                        if let Some(rest) = line.trim_end_matches('\r').strip_prefix("data:") {
                            let rest = rest.strip_prefix(' ').unwrap_or(rest);
                            if !self.data_lines.is_empty() {
                                self.data_lines.push("\n".into());
                            }
                            self.data_lines.push(rest.to_string());
                        }
                    }
                    let data = self.data_lines.join("");
                    self.data_lines.clear();
                    let data = data.trim();
                    if !data.is_empty() {
                        return Ok(Some(serde_json::from_str(data).unwrap_or_else(|_| {
                            serde_json::json!({ "kind": "raw", "data": data })
                        })));
                    }
                }
                return Ok(None);
            }
        }
    }
}

/// Find the end of the next SSE frame: returns `(frame_len, total_consumed)`.
fn find_frame_end(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i + 1 < buf.len() {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some((i, i + 2));
        }
        if i + 3 < buf.len() && buf[i] == b'\r' && buf[i + 1] == b'\n' && buf[i + 2] == b'\r' && buf[i + 3] == b'\n' {
            return Some((i, i + 4));
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_from_type_parses_agent_type_ids() {
        assert_eq!(role_from_type("loophole-goals@abc123"), "goals");
        assert_eq!(role_from_type("loophole-planner@deadbeef"), "planner");
        assert_eq!(role_from_type("loophole-worker@000000"), "worker");
        assert_eq!(role_from_type("custom"), "agent");
        assert_eq!(role_from_type("goals"), "goals");
    }

    #[test]
    fn agent_summary_deserializes_hub_shape() {
        let v = serde_json::json!({
            "id": "6f1c0f7e-6b0a-4c55-9c3e-2f1f7b6d8a10",
            "type": "loophole-planner@abc123",
            "parent": null,
            "phase": "idle",
            "pause": null,
            "paused": false,
            "node": "local",
            "usage": {"prompt_tokens": 120, "completion_tokens": 30, "cached_prompt_tokens": 5},
            "budget": {"max_tokens": 200000, "max_depth": 1, "max_children": 3},
            "reserved": 50000,
            "tenant": "run_abc",
            "seq": 42,
            "awaiting_approval": null,
            "last": "done"
        });
        let s: AgentSummary = serde_json::from_value(v).unwrap();
        assert_eq!(s.role(), "planner");
        assert_eq!(s.usage.total(), 150);
        assert_eq!(s.tenant.as_deref(), Some("run_abc"));
        assert!(s.is_idle());
        assert!(!s.is_terminal());
    }

    #[test]
    fn clean_id_rejects_path_injection() {
        assert!(clean_id("6f1c-abc_1").is_ok());
        assert!(clean_id("../etc/passwd").is_err());
        assert!(clean_id("a/b").is_err());
        assert!(clean_id("").is_err());
    }

    #[test]
    fn find_frame_end_handles_lf_and_crlf() {
        assert_eq!(find_frame_end(b"data: x\n\nrest"), Some((7, 9)));
        assert_eq!(find_frame_end(b"data: x\r\n\r\nrest"), Some((7, 11)));
        assert_eq!(find_frame_end(b"data: partial"), None);
    }

    #[tokio::test]
    async fn sse_notices_reads_chunked_stream() {
        use axum::response::sse::{Event, KeepAlive, Sse};
        use axum::routing::get;
        use axum::Router;
        use futures::stream;
        let app = Router::new().route(
            "/v1/events",
            get(|| async {
                let s = stream::iter(vec![
                    Ok::<_, std::convert::Infallible>(Event::default().data(r#"{"kind":"agent","seq":1}"#)),
                    Ok(Event::default().data(r#"{"kind":"agent","seq":2}"#)),
                ]);
                Sse::new(s).keep_alive(KeepAlive::default())
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let mut sse = SseNotices::connect(&format!("http://{addr}"), "tok", None).await.unwrap();
        let a = sse.next().await.unwrap().unwrap();
        let b = sse.next().await.unwrap().unwrap();
        assert_eq!(a["seq"], 1);
        assert_eq!(b["seq"], 2);
    }
}
