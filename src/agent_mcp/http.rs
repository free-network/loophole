//! Agent tools HTTP API routes (internal, bearer-token authenticated).
//!
//! The stdio MCP bridge (`freenet-loophole agent-mcp --role …`) spawned by the
//! subagent-net node forwards `tools/list` / `tools/call` to these endpoints:
//!
//! * `GET  /api/agent/tools?role=control|tools` — role-scoped tool definitions
//!   `{role, tools:[{name, description, inputSchema}]}`.
//! * `POST /api/agent/tool` — body `{role, name, arguments, meta, call_id?}`
//!   where `meta` is the MCP `params._meta` forwarded unchanged
//!   (`subnet/agent`, `subnet/parent`, `subnet/tenant`). Returns the MCP
//!   `CallToolResult` shape `{content:[{type:"text",text}], isError,
//!   structuredContent}`. Tool-level failures are HTTP 200 with `isError:true`;
//!   auth/caller-context/role denials are HTTP 401/403 (400 for malformed
//!   requests, 500 for internal errors) with `{"error": "..."}`.
//! * `POST /api/agent/tool/cancel` — body `{call_id}`: request cancellation of
//!   one in-flight tool call (the bridge sends this for MCP
//!   `notifications/cancelled`; `sandbox_exec` kills its bwrap child and records
//!   the call as cancelled). Returns `{call_id, cancelled}`.
//!
//! Authentication: `Authorization: Bearer <state.config.agent_mcp_token>`.
//! The endpoints are internal (loopback) and never exposed to agent sandboxes.

use crate::state::AppState;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub type App = Arc<AppState>;

/// Maximum request body for `/api/agent/tool`. Code-artifact versions can be up
/// to 16 MiB (base64 inline ≈ 21.4 MiB plus JSON overhead); workspace_write
/// allows 4 MiB of content. 32 MiB matches the code-artifact REST router cap
/// (`code_artifacts::MAX_REQUEST_BODY_BYTES`).
const MAX_TOOL_BODY_BYTES: usize = 32 * 1024 * 1024;

pub fn router() -> Router<App> {
    Router::new()
        .route("/api/agent/tools", get(list_tools))
        .route("/api/agent/tool", post(call_tool))
        .route("/api/agent/tool/cancel", post(cancel_tool))
        .layer(DefaultBodyLimit::max(MAX_TOOL_BODY_BYTES))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn unauthorized(message: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": message})),
    )
        .into_response()
}

fn error_response(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({"error": message.into()}))).into_response()
}

fn check_auth(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    let token = state.config.agent_mcp_token.trim();
    if token.is_empty() {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "agent MCP token is not configured (LOOPHOLE_AGENT_MCP_TOKEN)",
        ));
    }
    let Some(raw) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return Err(unauthorized(
            "missing Authorization: Bearer <LOOPHOLE_AGENT_MCP_TOKEN> header",
        ));
    };
    let raw = raw.trim();
    let provided = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .map(str::trim);
    let Some(provided) = provided else {
        return Err(unauthorized(
            "Authorization header must use the Bearer scheme",
        ));
    };
    if !constant_time_eq(provided.as_bytes(), token.as_bytes()) {
        return Err(unauthorized("invalid agent MCP bearer token"));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct ToolsQuery {
    #[serde(default)]
    role: Option<String>,
}

/// `GET /api/agent/tools?role=control|tools` → `{role, tools, count}`.
async fn list_tools(
    State(state): State<App>,
    headers: HeaderMap,
    Query(q): Query<ToolsQuery>,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    let role = q.role.unwrap_or_default().trim().to_ascii_lowercase();
    if !matches!(role.as_str(), "control" | "tools") {
        return error_response(
            StatusCode::BAD_REQUEST,
            "role query parameter is required and must be 'control' or 'tools'",
        );
    }
    let tools = crate::agent_mcp::tools::tool_defs(&role);
    let count = tools.len();
    (
        StatusCode::OK,
        Json(json!({
            "role": role,
            "tools": tools,
            "count": count,
            "transport": "stdio MCP bridge (freenet-loophole agent-mcp --role control|tools)",
        })),
    )
        .into_response()
}

/// `POST /api/agent/tool` → MCP `CallToolResult`.
///
/// Auth is checked before the body is parsed so unauthenticated callers never
/// reach argument processing. `meta` is required and must be an object carrying
/// `subnet/agent`; missing/spoofed context is denied with 403 (handled by
/// [`crate::agent_mcp::tools::handle_http`]).
async fn call_tool(
    State(state): State<App>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("request body must be valid JSON: {e}"),
            )
        }
    };
    let Some(obj) = parsed.as_object() else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "request body must be a JSON object",
        );
    };
    let role = obj
        .get("role")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !matches!(role.as_str(), "control" | "tools") {
        return error_response(
            StatusCode::BAD_REQUEST,
            "role is required and must be 'control' or 'tools'",
        );
    }
    let Some(name) = obj
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return error_response(StatusCode::BAD_REQUEST, "name is required");
    };
    let arguments = obj.get("arguments").cloned().unwrap_or(Value::Null);
    let meta = obj.get("meta").cloned().unwrap_or(Value::Null);
    let call_id = obj
        .get("call_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match crate::agent_mcp::tools::handle_http(&state, &role, name, &arguments, &meta, call_id).await
    {
        Ok(result) => (StatusCode::OK, Json(result)).into_response(),
        Err(denied) => {
            let status = StatusCode::from_u16(denied.status)
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            error_response(status, denied.message)
        }
    }
}

/// `POST /api/agent/tool/cancel` → cancel one in-flight tool call by `call_id`.
/// Internal (bearer token); no caller context is needed because only the bridge
/// (which generated the `call_id`) uses it for `notifications/cancelled`.
async fn cancel_tool(State(state): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("request body must be valid JSON: {e}"),
            )
        }
    };
    let Some(call_id) = parsed
        .get("call_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return error_response(StatusCode::BAD_REQUEST, "call_id is required");
    };
    let cancelled = crate::agent_mcp::tools::cancel_tool_call(call_id);
    (
        StatusCode::OK,
        Json(json!({"call_id": call_id, "cancelled": cancelled})),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::model::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const TOKEN: &str = "http-test-token";
    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_state(tag: &str) -> (Arc<AppState>, PathBuf) {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() % 1_000_000_000)
            .unwrap_or(0);
        let dir = PathBuf::from(format!("/tmp/lp-http-{tag}-{}-{n}-{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = Config::from_env();
        cfg.data_dir = dir.clone();
        cfg.skills_dir = dir.join("skills");
        cfg.freenet_src_dir = dir.join("no-source");
        cfg.toolbox_dir = dir.join("no-toolbox");
        cfg.freenet_binary = dir.join("no-bin").to_string_lossy().to_string();
        cfg.agent_mcp_token = TOKEN.into();
        cfg.crate_cache_dir = dir.join("crate-cache");
        (AppState::new(cfg).unwrap(), dir)
    }

    fn add_agent(state: &AppState, run_id: &str, agent_id: &str, role: &str, parent: Option<&str>) {
        let a = SubnetAgent {
            agent_id: agent_id.into(),
            run_id: run_id.into(),
            parent_agent_id: parent.map(ToString::to_string),
            type_name: role.into(),
            role: role.into(),
            mixture: Some(role.into()),
            status: "running".into(),
            created_at: now_iso(),
            ..Default::default()
        };
        state.db.save_subnet_agent(&a).unwrap();
    }

    fn meta(agent: &str, parent: Option<&str>, tenant: &str) -> Value {
        let mut m = serde_json::Map::new();
        m.insert("subnet/agent".into(), json!(agent));
        if let Some(p) = parent {
            m.insert("subnet/parent".into(), json!(p));
        }
        m.insert("subnet/tenant".into(), json!(tenant));
        Value::Object(m)
    }

    async fn spawn(state: Arc<AppState>) -> String {
        let app = router().with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn agent_endpoints_enforce_bearer_role_and_caller_context() {
        let (state, dir) = temp_state("api");
        let run = Run {
            id: "run_h".into(),
            goal: "Operator goal: audit contracts".into(),
            status: RunStatus::Running,
            kind: RunKind::Autonomous,
            planner: "subnet".into(),
            subnet_planner_id: Some("planner-1".into()),
            subnet_tenant: Some("run_h".into()),
            network_default: Some("none".into()),
            created_at: now_iso(),
            ..Default::default()
        };
        state.db.save_run(&run).unwrap();
        add_agent(&state, "run_h", "planner-1", "planner", None);
        add_agent(&state, "run_h", "worker-1", "worker", Some("planner-1"));
        let base = spawn(state.clone()).await;
        let client = reqwest::Client::new();
        let worker_meta = meta("worker-1", Some("planner-1"), "run_h");
        let planner_meta = meta("planner-1", None, "run_h");

        // ---- GET /api/agent/tools ----
        let r = client.get(format!("{base}/api/agent/tools?role=tools")).send().await.unwrap();
        assert_eq!(r.status(), 401);
        let body: Value = r.json().await.unwrap();
        assert!(body["error"].as_str().unwrap().contains("Authorization"));
        let r = client
            .get(format!("{base}/api/agent/tools?role=tools"))
            .bearer_auth("wrong-token")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
        let r = client
            .get(format!("{base}/api/agent/tools?role=tools"))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let body: Value = r.json().await.unwrap();
        assert_eq!(body["role"], "tools");
        assert_eq!(body["tools"].as_array().unwrap().len(), 72);
        assert_eq!(body["count"], 72);
        let names: Vec<&str> = body["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"sandbox_exec"));
        assert!(names.contains(&"testnet_list"));
        assert!(names.contains(&"testnet_restart"));
        assert!(names.contains(&"fetch_crate_source"));
        assert!(names.contains(&"asset_list"));
        assert!(names.contains(&"skill_resource"));
        assert!(names.contains(&"retest_context"));
        assert!(names.contains(&"vector_create"));
        assert!(names.contains(&"skill_create"));
        assert!(names.contains(&"evidence_write"));
        assert!(names.contains(&"lab_instance_state"));
        assert!(names.contains(&"artifact_list"));
        assert!(names.contains(&"artifact_get"));
        assert!(names.contains(&"artifact_materialize"));
        assert!(names.contains(&"artifact_create"));
        assert!(names.contains(&"artifact_version_add"));
        assert!(names.contains(&"artifact_update"));
        for t in crate::browser::tools::TOOL_NAMES {
            assert!(names.contains(t), "tools role missing browser tool {t}");
        }
        assert!(!names.contains(&"goal_add"));
        // Every tool schema carries the optional `_display` transcript label.
        for t in body["tools"].as_array().unwrap() {
            assert_eq!(
                t["inputSchema"]["properties"]["_display"]["type"], "string",
                "tool {} missing _display: {t}",
                t["name"]
            );
        }
        let r = client
            .get(format!("{base}/api/agent/tools?role=control"))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let body: Value = r.json().await.unwrap();
        assert_eq!(body["tools"].as_array().unwrap().len(), 63);
        let r = client
            .get(format!("{base}/api/agent/tools?role=ops"))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400);
        let r = client
            .get(format!("{base}/api/agent/tools"))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400);

        // ---- POST /api/agent/tool: auth first ----
        let good_worker_call = json!({"role": "tools", "name": "facts_list", "arguments": {}, "meta": worker_meta});
        let r = client
            .post(format!("{base}/api/agent/tool"))
            .json(&good_worker_call)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
        let r = client
            .post(format!("{base}/api/agent/tool"))
            .bearer_auth("wrong-token")
            .json(&good_worker_call)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);

        // Malformed bodies / missing fields -> 400.
        let r = client
            .post(format!("{base}/api/agent/tool"))
            .bearer_auth(TOKEN)
            .header("content-type", "application/json")
            .body("{not json")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400);
        let r = client
            .post(format!("{base}/api/agent/tool"))
            .bearer_auth(TOKEN)
            .json(&json!([1, 2, 3]))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400);
        for bad in [
            json!({"name": "facts_list", "arguments": {}, "meta": worker_meta}),
            json!({"role": "ops", "name": "facts_list", "arguments": {}, "meta": worker_meta}),
            json!({"role": "tools", "arguments": {}, "meta": worker_meta}),
            json!({"role": "tools", "name": "   ", "arguments": {}, "meta": worker_meta}),
        ] {
            let r = client
                .post(format!("{base}/api/agent/tool"))
                .bearer_auth(TOKEN)
                .json(&bad)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 400, "body {bad}");
        }

        // Missing / spoofed / mismatched caller context -> 403.
        for meta_val in [
            Value::Null,
            json!({}),
            json!({"subnet/agent": "unknown-agent"}),
            json!({"subnet/agent": "worker-1", "subnet/parent": "planner-1", "subnet/tenant": "run_missing"}),
            json!({"subnet/agent": "worker-1", "subnet/parent": "wrong-parent", "subnet/tenant": "run_h"}),
            json!({"subnet/agent": "planner-1", "subnet/tenant": "run_h"}),
        ] {
            let r = client
                .post(format!("{base}/api/agent/tool"))
                .bearer_auth(TOKEN)
                .json(&json!({"role": "tools", "name": "facts_list", "arguments": {}, "meta": meta_val}))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 403, "meta {meta_val}");
            let body: Value = r.json().await.unwrap();
            assert!(body["error"].is_string(), "{body}");
        }
        // Worker on the control role -> 403 (role mismatch).
        let r = client
            .post(format!("{base}/api/agent/tool"))
            .bearer_auth(TOKEN)
            .json(&json!({"role": "control", "name": "goal_list", "arguments": {}, "meta": worker_meta}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403);

        // ---- valid worker call ----
        let r = client
            .post(format!("{base}/api/agent/tool"))
            .bearer_auth(TOKEN)
            .json(&json!({"role": "tools", "name": "facts_list", "arguments": {"_display": "Check facts"}, "meta": worker_meta, "call_id": "call_http_1"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let body: Value = r.json().await.unwrap();
        assert_eq!(body["isError"], false);
        assert_eq!(body["content"][0]["type"], "text");
        let inner: Value = serde_json::from_str(body["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(inner["facts"].as_array().unwrap().len(), 0);
        assert_eq!(body["structuredContent"]["count"], 0);

        // ---- valid planner control call ----
        let r = client
            .post(format!("{base}/api/agent/tool"))
            .bearer_auth(TOKEN)
            .json(&json!({"role": "control", "name": "goal_add", "arguments": {"title": "HTTP goal", "acceptance": "evidence"}, "meta": planner_meta}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let body: Value = r.json().await.unwrap();
        assert_eq!(body["isError"], false);
        assert_eq!(body["structuredContent"]["goal"]["title"], "HTTP goal");

        // Tool-level failure: worker calling an out-of-role tool name -> 200 + isError.
        let r = client
            .post(format!("{base}/api/agent/tool"))
            .bearer_auth(TOKEN)
            .json(&json!({"role": "tools", "name": "goal_add", "arguments": {"title": "hijack"}, "meta": worker_meta}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let body: Value = r.json().await.unwrap();
        assert_eq!(body["isError"], true);
        assert!(body["content"][0]["text"].as_str().unwrap().contains("not available in role"));
        // Unknown tool -> 200 + isError.
        let r = client
            .post(format!("{base}/api/agent/tool"))
            .bearer_auth(TOKEN)
            .json(&json!({"role": "tools", "name": "no_such_tool", "arguments": {}, "meta": worker_meta}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let body: Value = r.json().await.unwrap();
        assert_eq!(body["isError"], true);

        // Rows recorded via HTTP (prefixed names, call id honored, outcome statuses).
        let rows = state.db.list_tool_calls("run_h").unwrap();
        let facts = rows.iter().find(|r| r.tool == "tools.facts_list").expect("facts_list row");
        assert_eq!(facts.call_id, "call_http_1");
        assert_eq!(facts.status, ToolCallStatus::Ok);
        assert_eq!(facts.subnet_agent_id, "worker-1");
        // `_display` is accepted, stripped from recorded args and stored on the call.
        assert_eq!(facts.display.as_deref(), Some("Check facts"));
        assert_eq!(facts.args, json!({}));
        assert_eq!(facts.args_digest, crate::sandbox::sha256_hex(b"{}"));
        assert!(facts.result_excerpt.as_deref().map(|s| s.contains("facts")).unwrap_or(false), "{:?}", facts.result_excerpt);
        assert!(rows.iter().any(|r| r.tool == "control.goal_add" && r.status == ToolCallStatus::Ok));
        assert!(rows.iter().any(|r| r.tool == "tools.goal_add" && r.status == ToolCallStatus::Denied));
        assert!(rows.iter().any(|r| r.tool == "tools.no_such_tool" && r.status == ToolCallStatus::Denied));
        // Only the caller-resolved calls are recorded (403s never create rows).
        assert_eq!(
            rows.iter().filter(|r| r.tool == "tools.facts_list").count(),
            1,
            "denied caller context must not be recorded as a tool call: {rows:?}"
        );

        // ---- per-call cancel endpoint (used by MCP notifications/cancelled) ----
        let flag = crate::agent_mcp::tools::call_cancel_flag("call_http_cancel_1");
        assert!(!flag.load(Ordering::SeqCst));
        let r = client
            .post(format!("{base}/api/agent/tool/cancel"))
            .bearer_auth(TOKEN)
            .json(&json!({"call_id": "call_http_cancel_1"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let body: Value = r.json().await.unwrap();
        assert_eq!(body["cancelled"], true);
        assert_eq!(body["call_id"], "call_http_cancel_1");
        assert!(flag.load(Ordering::SeqCst), "cancel endpoint must signal the live call flag");
        // Unknown call ids are a no-op (still 200 + cancelled:false).
        let r = client
            .post(format!("{base}/api/agent/tool/cancel"))
            .bearer_auth(TOKEN)
            .json(&json!({"call_id": "call_unknown"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let body: Value = r.json().await.unwrap();
        assert_eq!(body["cancelled"], false);
        // Auth + validation still apply.
        let r = client
            .post(format!("{base}/api/agent/tool/cancel"))
            .json(&json!({"call_id": "call_http_cancel_1"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
        let r = client
            .post(format!("{base}/api/agent/tool/cancel"))
            .bearer_auth(TOKEN)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400);
        crate::agent_mcp::tools::take_call_cancel_flag("call_http_cancel_1");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
