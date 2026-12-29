//! Subnet integration tests.
//!
//! * hook HTTP policy + approvals route tests (no sidecar; test router);
//! * real `subnet dev` sidecar health/types/HCL acceptance (gated on the
//!   binary + python3 being present; skipped otherwise);
//! * full mock-LLM supervisor loop: goals → planner → workers → policy
//!   allow/deny/ask + operator approval → vector oracle finding → goal_prove
//!   → Completed, against the real sidecar + real hook endpoint + mock MCP
//!   fixture (`tests/subnet/mock_mcp.py`);
//! * pause/resume/cancel with a slow mock LLM;
//! * v1 restart recovery (active run with no sidecar agents → failed);
//! * fork copying goals/constraints/facts/workspace.
//!
//! Commands:
//!   RUSTC_WRAPPER= cargo test --lib subnet::tests
//!   RUSTC_WRAPPER= cargo test --lib subnet::tests::autonomous_supervisor_full_loop -- --nocapture
//! Tests requiring the real sidecar skip cleanly when `target/subnet-vendor/debug/subnet`
//! or `python3` is missing.

use super::*;
use crate::config::{manifest_dir, which, Config};
use crate::model::*;
use crate::state::AppState;
use axum::extract::State as AxState;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::OwnedMutexGuard;

// ---------------------------------------------------------------------------
// Test harness helpers
// ---------------------------------------------------------------------------

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Serialize the heavy tests that launch the real sidecar (memory + env vars).
async fn integration_lock() -> OwnedMutexGuard<()> {
    static LOCK: OnceLock<Arc<tokio::sync::Mutex<()>>> = OnceLock::new();
    LOCK.get_or_init(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
        .lock_owned()
        .await
}

fn subnet_bin_path() -> PathBuf {
    std::env::var("SUBNET_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| manifest_dir().join("target/subnet-vendor/debug/subnet"))
}

fn have_python3() -> bool {
    which("python3").is_some()
}

fn have_subnet() -> bool {
    subnet_bin_path().is_file()
}

fn skip(reason: &str) -> bool {
    eprintln!("SKIP: {reason}");
    true
}

fn temp_config(tag: &str, llm_base_url: &str) -> (Config, PathBuf) {
    let n = TMP_SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("lp-subnet-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = Config::from_env();
    cfg.data_dir = dir.clone();
    cfg.assets_dir = manifest_dir().join("assets");
    cfg.skills_dir = manifest_dir().join("skills");
    cfg.prompts_dir = manifest_dir().join("prompts/agent");
    cfg.subnet_dir = dir.join("subnet");
    cfg.toolbox_dir = manifest_dir().join("nix/toolbox/result");
    cfg.freenet_src_dir = manifest_dir().join("data/freenet-source");
    cfg.subnet_bin = subnet_bin_path().display().to_string();
    cfg.agent_mcp_token = "test-agent-mcp-token".into();
    cfg.agent_hook_token = "test-agent-hook-token".into();
    cfg.llm_api_key = "test-llm-key".into();
    cfg.llm_model = "mock-model".into();
    cfg.llm_base_url = llm_base_url.to_string();
    cfg.default_workers = 2;
    let port = sidecar::free_port().unwrap();
    cfg.bind = format!("127.0.0.1:{port}");
    (cfg, dir)
}

fn test_hcl_options(state: &AppState) -> HclOptions {
    let mut opts = HclOptions::from_state(state);
    let py = which("python3").unwrap_or_else(|| "python3".to_string());
    let script = manifest_dir()
        .join("tests/subnet/mock_mcp.py")
        .display()
        .to_string();
    opts.mcp_command_control = Some(vec![
        py.clone(),
        script.clone(),
        "--role".into(),
        "control".into(),
    ]);
    opts.mcp_command_tools = Some(vec![py, script, "--role".into(), "tools".into()]);
    // The fixture forwards tools/call to the test-only workbench endpoint
    // `/api/agent/tool` (same body shape as the real stdio bridge).
    opts.mcp_env_extra.insert(
        "LOOPHOLE_MOCK_TOOL_URL".into(),
        format!("{}/api/agent/tool", state.config.workbench_url()),
    );
    opts
}

async fn serve_router(app: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

async fn serve_at(addr: &str, app: Router) -> tokio::task::JoinHandle<()> {
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    })
}

/// Poll until `f` returns true or the timeout elapses; returns whether it became true.
async fn wait_until<F, Fut>(timeout: Duration, mut f: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + timeout;
    loop {
        if f().await {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn seed_testnet_and_instance(state: &AppState, net_id: &str, inst_id: &str) {
    let now = now_iso();
    state
        .db
        .save_testnet(&Testnet {
            id: net_id.into(),
            name: format!("testnet-{net_id}"),
            status: TestnetStatus::Running,
            gateways: 1,
            peers: 1,
            binary: "freenet".into(),
            created_at: now.clone(),
            ..Default::default()
        })
        .unwrap();
    state
        .db
        .save_instance(&ContractInstance {
            id: inst_id.into(),
            artifact_id: "art_mock".into(),
            testnet_id: net_id.into(),
            name: "mock-instance".into(),
            kind: "lab".into(),
            instance_id_b58: "mockInstanceB58".into(),
            code_hash_hex: "00".into(),
            params_hex: "".into(),
            created_at: now,
            ..Default::default()
        })
        .unwrap();
}

// ---------------------------------------------------------------------------
// Pre-tool hook HTTP route + approvals route (no sidecar)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pre_tool_hook_http_policy_and_approvals_routes() {
    let (cfg, dir) = temp_config("hookhttp", "http://127.0.0.1:1/v1");
    let state = AppState::new(cfg).unwrap();
    let (url, handle) = serve_router(crate::subnet::http::router().with_state(state.clone())).await;

    // Seed an autonomous run, planner + worker, a vector and an instance outside scope.
    seed_testnet_and_instance(&state, "tn_hook", "inst_hook");
    seed_testnet_and_instance(&state, "tn_other", "inst_other");
    let run = Run {
        id: "run_hook".into(),
        goal: "hook goal".into(),
        status: RunStatus::Running,
        kind: RunKind::Autonomous,
        subnet_tenant: Some("run_hook".into()),
        target_testnet_id: Some("tn_hook".into()),
        network_default: Some("lab+web".into()),
        allow_nix: false,
        ..Default::default()
    };
    state.db.save_run(&run).unwrap();
    let planner = "11111111-1111-1111-1111-111111111111";
    let worker = "22222222-2222-2222-2222-222222222222";
    for (id, role, ty, parent) in [
        (planner, "planner", "loophole-planner@h", None),
        (worker, "worker", "loophole-worker@h", Some(planner)),
    ] {
        state
            .db
            .save_subnet_agent(&SubnetAgent {
                agent_id: id.into(),
                run_id: run.id.clone(),
                parent_agent_id: parent.map(ToString::to_string),
                type_name: ty.into(),
                role: role.into(),
                status: "tools".into(),
                created_at: now_iso(),
                ..Default::default()
            })
            .unwrap();
    }
    let client = state.http.clone();
    let hook_url = format!("{url}/api/agent-hooks/pre-tool");
    let call = |agent: &str, ty: &str, tool: &str, args: Value, call_id: &str| {
        json!({
            "hook": "loophole-policy",
            "point": "pre_tool",
            "agent": {"id": agent, "type": ty, "tenant": "run_hook"},
            "input": {"tool": tool, "args": args, "call_id": call_id, "reason": "test"},
        })
    };

    // Missing/wrong bearer token -> 401.
    let r = client.post(&hook_url).json(&call(planner, "loophole-planner@h", "control.goal_list", json!({}), "c0")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = client
        .post(&hook_url)
        .bearer_auth("wrong")
        .json(&call(planner, "loophole-planner@h", "control.goal_list", json!({}), "c0"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    let post = |body: Value| {
        let client = client.clone();
        let hook_url = hook_url.clone();
        async move {
            let r = client
                .post(&hook_url)
                .bearer_auth("test-agent-hook-token")
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK, "hook endpoint should answer 200 with an outcome");
            r.json::<Value>().await.unwrap()
        }
    };

    // Planner control tool allowed.
    let out = post(call(planner, "loophole-planner@h", "control.goal_list", json!({}), "c1")).await;
    assert_eq!(out["decision"], "allow", "{out}");

    // Worker control tool denied by role.
    let out = post(call(worker, "loophole-worker@h", "control.goal_add", json!({"title": "x"}), "c2")).await;
    assert_eq!(out["decision"], "deny", "{out}");
    assert!(out["reason"].as_str().unwrap().contains("goals/planner"), "{out}");

    // Worker sandbox_exec direct network denied + audited.
    let out = post(call(
        worker,
        "loophole-worker@h",
        "tools.sandbox_exec",
        json!({"command": "curl http://x", "network": "direct"}),
        "c3",
    ))
    .await;
    assert_eq!(out["decision"], "deny", "{out}");
    assert!(out["reason"].as_str().unwrap().contains("direct"), "{out}");
    // Denied approval + denied tool call rows were recorded.
    let approvals = state.db.list_approvals(&run.id).unwrap();
    let denied = approvals.iter().find(|a| a.call_id.as_deref() == Some("c3")).expect("deny audited");
    assert_eq!(denied.status, ApprovalStatus::Denied);
    assert_eq!(denied.decided_by.as_deref(), Some("policy"));
    assert_eq!(denied.tool.as_deref(), Some("tools.sandbox_exec"));
    let tc = state.db.find_tool_call(&run.id, "c3").unwrap().expect("denied tool call audited");
    assert_eq!(tc.status, ToolCallStatus::Denied);
    assert_eq!(tc.subnet_agent_id, worker);

    // Egress allowlist expansion -> ask, pending approval row created.
    let out = post(call(
        worker,
        "loophole-worker@h",
        "tools.sandbox_exec",
        json!({"command": "curl https://example.com", "allow_hosts": ["example.com"]}),
        "c4",
    ))
    .await;
    assert_eq!(out["decision"], "ask", "{out}");
    let pending = state
        .db
        .list_approvals(&run.id)
        .unwrap()
        .into_iter()
        .find(|a| a.call_id.as_deref() == Some("c4"))
        .expect("ask audited");
    assert_eq!(pending.status, ApprovalStatus::Pending);
    let reason = pending.reason.as_deref().unwrap();
    assert!(reason.contains("allowlist") || reason.contains("allow_hosts") || reason.contains("egress"), "{pending:?}");

    // nix disabled for this run -> deny.
    let out = post(call(
        worker,
        "loophole-worker@h",
        "tools.sandbox_exec",
        json!({"command": "nix --version", "allow_nix": true}),
        "c5",
    ))
    .await;
    assert_eq!(out["decision"], "deny", "{out}");
    assert!(out["reason"].as_str().unwrap().contains("allow_nix"), "{out}");

    // Out-of-scope vector instance -> ask.
    let out = post(call(
        worker,
        "loophole-worker@h",
        "tools.vector_run",
        json!({"vector_id": "calliope.thread-cap-eviction", "instance_id": "inst_other"}),
        "c6",
    ))
    .await;
    assert_eq!(out["decision"], "ask", "{out}");

    // Unknown agent / tenant mismatch -> deny.
    let out = post(call("deadbeef-0000-0000-0000-000000000000", "loophole-worker@h", "tools.run_context", json!({}), "c7")).await;
    assert_eq!(out["decision"], "deny", "{out}");
    let mut bad = call(worker, "loophole-worker@h", "tools.run_context", json!({}), "c8");
    bad["agent"]["tenant"] = json!("run_missing");
    let out = post(bad).await;
    assert_eq!(out["decision"], "deny", "{out}");
    // Type/role spoofing (worker id claiming planner type) -> deny.
    let out = post(call(worker, "loophole-planner@h", "control.goal_list", json!({}), "c9")).await;
    assert_eq!(out["decision"], "deny", "{out}");

    // GET approvals route lists all audit rows for the run.
    let r = client
        .get(format!("{url}/api/runs/{}/approvals", run.id))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["run_id"], "run_hook");
    let arr = body["approvals"].as_array().unwrap();
    assert!(arr.iter().any(|a| a["call_id"] == "c4" && a["status"] == "pending"));
    assert!(arr.iter().any(|a| a["call_id"] == "c3" && a["status"] == "denied"));
    // Unknown run -> 404.
    let r = client.get(format!("{url}/api/runs/run_nope/approvals")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // Approval decision route with the sidecar down -> 502 (fail closed) and the
    // row stays pending.
    let r = client
        .post(format!("{url}/api/runs/{}/approvals/{}", run.id, pending.id))
        .json(&json!({"approved": true, "note": "test"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    let still = state.db.get_approval(&pending.id).unwrap().unwrap();
    assert_eq!(still.status, ApprovalStatus::Pending);

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Real sidecar: HCL accepted, health, types, clean stop
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sidecar_real_hcl_health_and_stop() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    let (cfg, dir) = temp_config("health", "http://127.0.0.1:1/v1");
    let state = AppState::new(cfg).unwrap();
    let opts = test_hcl_options(&state);
    let generated = hcl::generate(&opts).unwrap();
    // HCL contains no secrets.
    for secret in [
        state.config.agent_mcp_token.as_str(),
        state.config.agent_hook_token.as_str(),
        state.config.llm_api_key.as_str(),
    ] {
        assert!(!generated.hcl.contains(secret), "generated HCL must not contain secrets");
    }
    sidecar::start_with_options(&state, opts).await.expect("sidecar should start with generated HCL");

    // Files/permissions.
    let hcl_path = sidecar::hcl_path(&state);
    assert!(hcl_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&hcl_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "cluster.hcl must be 0600");
        let dir_mode = std::fs::metadata(&state.config.subnet_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "subnet dir must be 0700");
    }
    assert!(state.db.get_subnet_cluster().unwrap().is_some(), "cluster recorded in DB");
    let pid_file = sidecar::pid_path(&state);
    assert!(pid_file.is_file(), "sidecar pid file written");
    let pid_text = std::fs::read_to_string(&pid_file).unwrap();
    assert!(pid_text.trim().parse::<u32>().unwrap() > 0);

    // Hub client works against the real sidecar.
    let hub = sidecar::client(&state).await.unwrap();
    let agents = hub.list_agents().await.unwrap();
    assert!(agents.is_empty(), "fresh sidecar has no agents");
    let types = hub.list_types().await.unwrap();
    for wanted in ["goals", "planner", "worker"] {
        let t = types.iter().find(|t| t.name == wanted).expect("type listed");
        assert!(t.nodes >= 1, "type {wanted} offered by a live node");
    }
    let nodes = hub.list_nodes().await.unwrap();
    let local = nodes.iter().find(|n| n.name == "local").unwrap();
    assert!(local.configured && local.errors.is_empty());
    assert_eq!(local.mcps.len(), 2, "control + tools MCP servers connected");
    assert!(hub.cluster_version().await.unwrap().unwrap_or(0) >= 1);
    let who = hub.whoami().await.unwrap();
    assert_eq!(who["role"], "admin");
    assert_eq!(who["addr"], "user:root");

    // Log shows cluster applied + node ready.
    let log = std::fs::read_to_string(sidecar::log_path(&state)).unwrap_or_default();
    assert!(log.contains("cluster applied"), "log should show cluster apply:\n{log}");
    assert!(log.contains("node ready"), "log should show node ready:\n{log}");
    let tail = sidecar::log_tail(&sidecar::log_path(&state), 12);
    assert!(!tail.is_empty());

    // Status helper.
    let status = subnet_status(&state).await;
    assert_eq!(status["running"], json!(true));
    assert_eq!(status["cluster_version"], json!(state.db.get_subnet_cluster().unwrap().unwrap().version));
    assert_eq!(status["agents"], json!(0));
    assert!(status["base_url"].as_str().unwrap().starts_with("http://127.0.0.1:"));

    // Clean stop.
    stop(&state).await;
    assert!(!sidecar::alive(&state).await);
    assert!(!pid_file.exists(), "sidecar pid file removed on stop");
    assert!(sidecar::endpoint(&state).await.is_err());
    let status = subnet_status(&state).await;
    assert_eq!(status["running"], json!(false));

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Mock LLM (OpenAI-compatible streaming) for the supervisor tests
// ---------------------------------------------------------------------------

struct MockLlm {
    slow: Arc<AtomicBool>,
    delay_ms: u64,
    /// When set, only the goals agent runs the scripted decomposition; other
    /// roles answer with a short holding text (real-bridge smoke test).
    goals_only: Arc<AtomicBool>,
}

fn parse_json_maybe(s: &str) -> Value {
    let t = s.trim();
    if t.is_empty() {
        return Value::Null;
    }
    serde_json::from_str(t).unwrap_or_else(|_| Value::String(t.to_string()))
}

/// All tool results in the conversation so far, matched by call id and named
/// with the wire tool name from the assistant message that made the call.
/// Returns `(wire_tool_name, parsed_content_or_string, is_error_text)` in
/// conversation order.
fn all_tool_results(messages: &[Value]) -> Vec<(String, Value, bool)> {
    let mut names: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut out = Vec::new();
    for m in messages {
        match m.get("role").and_then(Value::as_str) {
            Some("assistant") => {
                for c in m.get("tool_calls").and_then(Value::as_array).into_iter().flatten() {
                    let id = c["id"].as_str().unwrap_or("").to_string();
                    let name = c["function"]["name"].as_str().unwrap_or("").to_string();
                    if !id.is_empty() {
                        names.insert(id, name);
                    }
                }
            }
            Some("tool") => {
                let id = m.get("tool_call_id").and_then(Value::as_str).unwrap_or("");
                let Some(name) = names.get(id).cloned() else {
                    continue;
                };
                let content = m.get("content").and_then(Value::as_str).unwrap_or("");
                let is_err = content.starts_with("error:");
                out.push((name, parse_json_maybe(content), is_err));
            }
            _ => {}
        }
    }
    out
}

/// Latest tool result for a wire tool name.
fn last_result_json(results: &[(String, Value, bool)], wire: &str) -> Option<Value> {
    results
        .iter()
        .rev()
        .find(|(n, _, _)| n == wire)
        .map(|(_, v, _)| v.clone())
}

/// Parsed result content of a specific tool call id (robust to parallel calls
/// completing out of order).
fn result_for_call(messages: &[Value], call_id: &str) -> Option<Value> {
    messages
        .iter()
        .find(|m| {
            m.get("role").and_then(Value::as_str) == Some("tool")
                && m.get("tool_call_id").and_then(Value::as_str) == Some(call_id)
        })
        .and_then(|m| m.get("content").and_then(Value::as_str))
        .map(parse_json_maybe)
}

fn id_of(v: Option<Value>, key: &str) -> Option<String> {
    v.and_then(|v| v.get(key).and_then(Value::as_str).map(ToString::to_string))
}

fn intent_id_of(v: Option<Value>) -> Option<String> {
    let v = v?;
    v.get("intent_id")
        .or_else(|| v.get("id"))
        .and_then(Value::as_str)
        .map(ToString::to_string)
}

fn first_user_text(messages: &[Value]) -> String {
    messages
        .iter()
        .find(|m| m.get("role").and_then(Value::as_str) == Some("user"))
        .and_then(|m| m.get("content").and_then(Value::as_str))
        .unwrap_or("")
        .to_string()
}

fn is_oracle_goal(g: &Value) -> bool {
    let text = format!(
        "{} {} {}",
        g["title"].as_str().unwrap_or(""),
        g["description"].as_str().unwrap_or(""),
        g["acceptance"].as_str().unwrap_or("")
    )
    .to_lowercase();
    text.contains("oracle") || text.contains("vector") || text.contains("confirmed")
}

fn sse_text(turn: usize, text: &str) -> String {
    let mut body = String::new();
    let chunk = |delta: Value, finish: Value| {
        format!(
            "data: {}\n\n",
            json!({"id": format!("mock-{turn}"), "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})
        )
    };
    body.push_str(&chunk(json!({"role": "assistant", "content": text}), Value::Null));
    body.push_str(&chunk(json!({}), json!("stop")));
    body.push_str(&format!(
        "data: {}\n\n",
        json!({"id": format!("mock-{turn}"), "choices": [], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})
    ));
    body.push_str("data: [DONE]\n\n");
    body
}

fn sse_tools(turn: usize, calls: &[(&str, Value)]) -> String {
    let mut body = String::new();
    body.push_str(&format!(
        "data: {}\n\n",
        json!({"id": format!("mock-{turn}"), "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"role": "assistant", "content": null}, "finish_reason": null}]})
    ));
    for (i, (name, args)) in calls.iter().enumerate() {
        let tc = json!({
            "index": i,
            "id": format!("call_{turn}_{i}"),
            "type": "function",
            "function": {"name": name, "arguments": args.to_string()},
        });
        body.push_str(&format!(
            "data: {}\n\n",
            json!({"id": format!("mock-{turn}"), "choices": [{"index": 0, "delta": {"tool_calls": [tc]}, "finish_reason": null}]})
        ));
    }
    body.push_str(&format!(
        "data: {}\n\n",
        json!({"id": format!("mock-{turn}"), "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]})
    ));
    body.push_str(&format!(
        "data: {}\n\n",
        json!({"id": format!("mock-{turn}"), "choices": [], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})
    ));
    body.push_str("data: [DONE]\n\n");
    body
}

/// Deterministic scripted model for the test scenario:
/// goals: run_context → goal_add(oracle)+goal_add(recon)+constraint_add → report.
/// planner: run_context+goal_list → intent_add×2 → spawn_agent×2 →
///          intent_assign×2+wait_for → findings/facts/goals → goal_prove×3 → report.
/// worker(oracle): run_context → sandbox_exec(allow_hosts → approval ask) →
///          vector_run → intent_complete → report.
/// worker(recon): run_context → sandbox_exec(direct → denied) →
///          sandbox_exec(lab+web) → record_fact → intent_complete → report.
async fn mock_llm_handler(AxState(cfg): AxState<Arc<MockLlm>>, Json(body): Json<Value>) -> Response {
    if cfg.slow.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(cfg.delay_ms)).await;
    }
    let messages: Vec<Value> = body
        .get("messages")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let system = messages
        .first()
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if cfg.goals_only.load(Ordering::SeqCst) && !system.contains("You are the **goals agent**") {
        return sse_text(0, "Planner holding: decomposition phase (real-bridge test).").into_response();
    }
    // Match the agent's own self-description, not any mention of another role in its prompt
    // (the planner prompt legitimately mentions the goals agent and `max_rounds` wrap-up).
    let role = if system.contains("You are the **goals agent**") {
        "goals"
    } else if system.contains("You are the **planner agent**") {
        "planner"
    } else if system.contains("worker agent") {
        "worker"
    } else {
        "unknown"
    };
    let turn = messages
        .iter()
        .filter(|m| m.get("role").and_then(Value::as_str) == Some("assistant"))
        .count();
    let results = all_tool_results(&messages);
    let result_json = |wire: &str| -> Option<Value> { last_result_json(&results, wire) };
    let body_text: String = match role {
        "goals" => match turn {
            0 => sse_tools(0, &[("control__run_context", json!({}))]),
            1 => sse_tools(
                1,
                &[
                    (
                        "control__goal_add",
                        json!({
                            "title": "Confirm the oracle vector on the target",
                            "description": "Run the oracle vector against the run's target and confirm the exploit.",
                            "acceptance": "An oracle vector run returns a confirmed finding linked to this goal.",
                            "priority": 10
                        }),
                    ),
                    (
                        "control__goal_add",
                        json!({
                            "title": "Map the target and record verified recon facts",
                            "description": "Inspect the target testnet/contract state and record atomic observations.",
                            "acceptance": "A recorded fact cites a verified evidence id and describes the target state.",
                            "priority": 5
                        }),
                    ),
                    (
                        "control__constraint_add",
                        json!({"kind": "allow", "text": "Only target the pinned testnet for this run."}),
                    ),
                ],
            ),
            _ => sse_text(turn, "Goals proposed: (1) confirm the oracle vector on the target; (2) map the target and record verified recon facts. Constraint added: target only the pinned testnet."),
        },
        "planner" => match turn {
            0 => sse_tools(
                0,
                &[("control__run_context", json!({})), ("control__goal_list", json!({}))],
            ),
            1 => {
                // Pick the agent-created oracle and recon goals from goal_list.
                let goals = result_json("control__goal_list")
                    .and_then(|v| v.get("goals").cloned())
                    .and_then(|v| v.as_array().cloned())
                    .unwrap_or_default();
                let non_root: Vec<&Value> = goals.iter().filter(|g| g["source"] != "operator").collect();
                let oracle_goal = non_root.iter().find(|g| is_oracle_goal(g)).copied();
                let recon_goal = non_root.iter().find(|g| !is_oracle_goal(g)).copied();
                let (Some(og), Some(rg)) = (oracle_goal, recon_goal) else {
                    return sse_text(turn, "MOCK ERROR: planner missing goals").into_response();
                };
                let og_id = og["id"].as_str().unwrap_or("").to_string();
                let rg_id = rg["id"].as_str().unwrap_or("").to_string();
                sse_tools(
                    1,
                    &[
                        (
                            "control__intent_add",
                            json!({
                                "goal_id": og_id,
                                "title": "Run the oracle vector and confirm the finding",
                                "description": "Use tools.vector_run for the implemented oracle vector and confirm the exploit on the target.",
                                "success_criteria": "A confirmed finding linked to the oracle goal",
                                "priority": 10
                            }),
                        ),
                        (
                            "control__intent_add",
                            json!({
                                "goal_id": rg_id,
                                "title": "Recon the target and record facts",
                                "description": "Inspect the target in the sandbox and record verified facts with evidence.",
                                "success_criteria": "A recorded fact citing verified evidence",
                                "priority": 5
                            }),
                        ),
                    ],
                )
            }
            2 => {
                // The two intent_add results are matched by call id (parallel
                // MCP calls may complete out of order).
                let (Some(oracle_intent), Some(recon_intent)) = (
                    intent_id_of(result_for_call(&messages, "call_1_0")),
                    intent_id_of(result_for_call(&messages, "call_1_1")),
                ) else {
                    return sse_text(turn, "MOCK ERROR: planner missing intent ids").into_response();
                };
                sse_tools(
                    2,
                    &[
                        (
                            "spawn_agent",
                            json!({
                                "type": "worker",
                                "prompt": format!("Intent {oracle_intent} (oracle): Run the oracle vector for the oracle goal and confirm it with tools.vector_run. Use tools.run_context, tools.sandbox_exec, tools.vector_run, tools.intent_complete. Success criteria: a confirmed finding linked to the goal.")
                            }),
                        ),
                        (
                            "spawn_agent",
                            json!({
                                "type": "worker",
                                "prompt": format!("Intent {recon_intent} (recon): Inspect the target in the sandbox and record verified observations. Use tools.run_context, tools.sandbox_exec, tools.record_fact, tools.intent_complete. Success criteria: a recorded fact with evidence.")
                            }),
                        ),
                    ],
                )
            }
            3 => {
                let ids = (
                    intent_id_of(result_for_call(&messages, "call_1_0")),
                    intent_id_of(result_for_call(&messages, "call_1_1")),
                    id_of(result_for_call(&messages, "call_2_0"), "id"),
                    id_of(result_for_call(&messages, "call_2_1"), "id"),
                );
                let (Some(oracle_intent), Some(recon_intent), Some(oracle_child), Some(recon_child)) = ids else {
                    return sse_text(turn, "MOCK ERROR: planner missing intents/children").into_response();
                };
                sse_tools(
                    3,
                    &[
                        ("control__intent_assign", json!({"intent_id": oracle_intent, "agent_id": oracle_child})),
                        ("control__intent_assign", json!({"intent_id": recon_intent, "agent_id": recon_child})),
                        ("wait_for", json!({"ids": [oracle_child, recon_child]})),
                    ],
                )
            }
            4 => sse_tools(
                4,
                &[
                    ("control__findings_list", json!({})),
                    ("control__facts_list", json!({})),
                    ("control__goal_list", json!({})),
                ],
            ),
            5 => {
                let findings = result_json("control__findings_list")
                    .and_then(|v| v.get("findings").cloned())
                    .and_then(|v| v.as_array().cloned())
                    .unwrap_or_default();
                let facts = result_json("control__facts_list")
                    .and_then(|v| v.get("facts").cloned())
                    .and_then(|v| v.as_array().cloned())
                    .unwrap_or_default();
                let goals = result_json("control__goal_list")
                    .and_then(|v| v.get("goals").cloned())
                    .and_then(|v| v.as_array().cloned())
                    .unwrap_or_default();
                let root = goals.iter().find(|g| g["source"] == "operator").cloned();
                let oracle_goal = goals
                    .iter()
                    .find(|g| g["source"] != "operator" && is_oracle_goal(g))
                    .cloned();
                let recon_goal = goals
                    .iter()
                    .find(|g| g["source"] != "operator" && !is_oracle_goal(g))
                    .cloned();
                let confirmed = findings
                    .iter()
                    .find(|f| f["status"] == "confirmed")
                    .cloned();
                let Some(confirmed) = confirmed else {
                    return sse_text(turn, "MOCK ERROR: planner no confirmed finding").into_response();
                };
                let fid = confirmed["id"].as_str().unwrap_or("").to_string();
                let oracle_ev: Vec<String> = confirmed["evidence_ids"]
                    .as_array()
                    .map(|a| a.iter().filter_map(Value::as_str).map(ToString::to_string).collect())
                    .unwrap_or_default();
                let recon_ev: Vec<String> = facts
                    .iter()
                    .flat_map(|f| {
                        f["evidence_ids"]
                            .as_array()
                            .cloned()
                            .unwrap_or_default()
                    })
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect();
                let mut calls: Vec<(String, Value)> = Vec::new();
                if let Some(r) = &root {
                    calls.push((
                        "control__goal_prove".into(),
                        json!({
                            "goal_id": r["id"],
                            "finding_id": fid,
                            "evidence_ids": oracle_ev,
                            "summary": "Operator goal proven via oracle confirmation and recon facts."
                        }),
                    ));
                }
                if let Some(g) = &oracle_goal {
                    calls.push((
                        "control__goal_prove".into(),
                        json!({
                            "goal_id": g["id"],
                            "finding_id": fid,
                            "evidence_ids": oracle_ev,
                            "summary": "Oracle vector confirmed with a confirmed finding."
                        }),
                    ));
                }
                if let Some(g) = &recon_goal {
                    calls.push((
                        "control__goal_prove".into(),
                        json!({
                            "goal_id": g["id"],
                            "evidence_ids": recon_ev,
                            "summary": "Recon facts recorded with verified evidence."
                        }),
                    ));
                }
                if calls.is_empty() {
                    return sse_text(turn, "MOCK ERROR: planner no goals to prove").into_response();
                }
                let calls_ref: Vec<(&str, Value)> = calls.iter().map(|(n, a)| (n.as_str(), a.clone())).collect();
                sse_tools(5, &calls_ref)
            }
            6 => sse_text(
                6,
                "Final planner report: all goals are proven. The oracle vector produced a confirmed finding with evidence; recon facts were recorded with verified evidence. No open intents remain.",
            ),
            _ => sse_text(turn, "No further work remains; every goal is proven and no intents are open."),
        },
        "worker" => {
            let prompt = first_user_text(&messages);
            let intent_id = prompt
                .split("Intent ")
                .nth(1)
                .and_then(|rest| rest.split_whitespace().next())
                .unwrap_or("")
                .trim_end_matches(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                .to_string();
            let oracle = prompt.contains("(oracle)") || prompt.contains("vector_run");
            if oracle {
                match turn {
                    0 => sse_tools(0, &[("tools__run_context", json!({"intent_id": intent_id}))]),
                    1 => sse_tools(
                        1,
                        &[(
                            "tools__sandbox_exec",
                            json!({
                                "command": "echo oracle-prep",
                                "network": "lab+web",
                                "allow_hosts": ["example.com"],
                                "intent_id": intent_id,
                                "_reason": "prepare the oracle run (allowlist expansion requires approval)"
                            }),
                        )],
                    ),
                    2 => sse_tools(
                        2,
                        &[(
                            "tools__vector_run",
                            json!({
                                "vector_id": "calliope.thread-cap-eviction",
                                "intent_id": intent_id,
                                "_reason": "run the implemented oracle vector for confirmation"
                            }),
                        )],
                    ),
                    3 => sse_tools(
                        3,
                        &[(
                            "tools__intent_complete",
                            json!({
                                "intent_id": intent_id,
                                "summary": "Oracle vector confirmed: vector_run returned a confirmed finding with evidence.",
                                "outcome": "done"
                            }),
                        )],
                    ),
                    _ => sse_text(turn, "Worker report (oracle): the oracle vector was confirmed with a confirmed finding and evidence; intent completed."),
                }
            } else {
                match turn {
                    0 => sse_tools(0, &[("tools__run_context", json!({"intent_id": intent_id}))]),
                    1 => sse_tools(
                        1,
                        &[(
                            "tools__sandbox_exec",
                            json!({
                                "command": "curl -s http://example.com",
                                "network": "direct",
                                "intent_id": intent_id,
                                "_reason": "test that direct egress is denied by policy"
                            }),
                        )],
                    ),
                    2 => sse_tools(
                        2,
                        &[(
                            "tools__sandbox_exec",
                            json!({
                                "command": "echo recon-ok && ls /workspace",
                                "network": "lab+web",
                                "intent_id": intent_id,
                                "_reason": "inspect the target inside the sandbox"
                            }),
                        )],
                    ),
                    3 => {
                        let ev = result_json("tools__sandbox_exec")
                            .and_then(|v| v.get("evidence_ids").cloned())
                            .and_then(|v| v.as_array().cloned())
                            .unwrap_or_default();
                        let ev_ids: Vec<String> = ev
                            .iter()
                            .filter_map(|v| v.as_str().map(ToString::to_string))
                            .collect();
                        sse_tools(
                            3,
                            &[(
                                "tools__record_fact",
                                json!({
                                    "text": "Recon: the target testnet/contract state was inspected in the sandbox and mapped.",
                                    "intent_id": intent_id,
                                    "evidence_ids": ev_ids,
                                    "confidence": "high",
                                    "source": "tool"
                                }),
                            )],
                        )
                    }
                    4 => sse_tools(
                        4,
                        &[(
                            "tools__intent_complete",
                            json!({
                                "intent_id": intent_id,
                                "summary": "Recon complete: target inspected and a verified fact recorded with evidence.",
                                "outcome": "done"
                            }),
                        )],
                    ),
                    _ => sse_text(turn, "Worker report (recon): the target was inspected in the sandbox and a verified fact was recorded with evidence; intent completed."),
                }
            }
        }
        _ => sse_text(turn, "mock model: unknown role"),
    };

    (
        [(header::CONTENT_TYPE, "text/event-stream"), (header::CACHE_CONTROL, "no-cache")],
        body_text,
    )
        .into_response()
}

struct MockLlmServer {
    base_url: String,
    slow: Arc<AtomicBool>,
    goals_only: Arc<AtomicBool>,
    handle: tokio::task::JoinHandle<()>,
}

async fn start_mock_llm() -> MockLlmServer {
    let slow = Arc::new(AtomicBool::new(false));
    let goals_only = Arc::new(AtomicBool::new(false));
    let cfg = Arc::new(MockLlm {
        slow: slow.clone(),
        delay_ms: 250,
        goals_only: goals_only.clone(),
    });
    let app = Router::new()
        .route("/v1/chat/completions", post(mock_llm_handler))
        .with_state(cfg);
    let (base_url, handle) = serve_router(app).await;
    MockLlmServer {
        base_url,
        slow,
        goals_only,
        handle,
    }
}

// ---------------------------------------------------------------------------
// Test workbench tool endpoint (`/api/agent/tool` subset used by the fixture)
// ---------------------------------------------------------------------------

fn arg_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

fn arg_strings(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(ToString::to_string).collect())
        .unwrap_or_default()
}

fn oracle_worded(goal: &Goal) -> bool {
    let text = format!("{} {} {}", goal.title, goal.description, goal.acceptance).to_lowercase();
    text.contains("oracle") || text.contains("vector") || text.contains("confirmed")
}

/// Minimal workbench-side domain handlers for the test scenario (mirrors the
/// `src/agent_mcp` tool contract: goals/intents/facts/findings/tool_calls and
/// oracle-confirmed findings + server-validated `goal_prove`).
fn test_tool_dispatch(
    state: &Arc<AppState>,
    role: &str,
    name: &str,
    args: &Value,
    meta: &Value,
) -> Result<Value, String> {
    let caller = meta.get("subnet/agent").and_then(Value::as_str).unwrap_or("").to_string();
    let run_id = meta.get("subnet/tenant").and_then(Value::as_str).unwrap_or("").to_string();
    if caller.is_empty() || run_id.is_empty() {
        return Err("missing _meta subnet/agent or subnet/tenant".into());
    }
    let run = state
        .db
        .get_run(&run_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("unknown run {run_id}"))?;
    let now = now_iso();
    let write = |tool: &str, args: &Value, status: ToolCallStatus, err: Option<String>| {
        let tc = ToolCall {
            id: new_id("tcall"),
            run_id: run_id.clone(),
            intent_id: arg_str(args, "intent_id").map(ToString::to_string),
            subnet_agent_id: caller.clone(),
            call_id: new_id("call"),
            tool: tool.to_string(),
            args: crate::subnet::policy::redact_args(args),
            args_digest: crate::subnet::policy::args_digest(args),
            status,
            error: err,
            created_at: now.clone(),
            finished_at: Some(now.clone()),
            ..Default::default()
        };
        let _ = state.db.save_tool_call(&tc);
        state.emit("tool_call", Some(&run_id), Some(&caller), serde_json::to_value(&tc).unwrap_or(Value::Null));
    };

    let result: Result<Value, String> = match (role, name) {
        ("control", "run_context") | ("tools", "run_context") => {
            let goals = state.db.list_goals(&run_id).map_err(|e| e.to_string())?;
            let constraints = state.db.list_constraints(&run_id).map_err(|e| e.to_string())?;
            let intents = state.db.list_intents(&run_id).map_err(|e| e.to_string())?;
            Ok(json!({
                "run": run,
                "goals": goals,
                "constraints": constraints,
                "intents": intents,
                "workspace": "/workspace",
                "testnet": Value::Null,
                "role": role,
            }))
        }
        ("control", "goal_list") => {
            let goals = state.db.list_goals(&run_id).map_err(|e| e.to_string())?;
            Ok(json!({"goals": goals}))
        }
        ("control", "goal_add") => {
            let title = arg_str(args, "title").ok_or("goal_add requires title")?.to_string();
            let goal = Goal {
                id: new_id("goal"),
                run_id: run_id.clone(),
                parent_id: arg_str(args, "parent_id").map(ToString::to_string),
                title,
                description: arg_str(args, "description").unwrap_or("").to_string(),
                acceptance: arg_str(args, "acceptance").unwrap_or("").to_string(),
                status: GoalStatus::Open,
                priority: args.get("priority").and_then(Value::as_i64).unwrap_or(0) as i32,
                source: "agent".into(),
                created_at: now.clone(),
                updated_at: now.clone(),
                ..Default::default()
            };
            state.db.save_goal(&goal).map_err(|e| e.to_string())?;
            state.emit("goal", Some(&run_id), Some(&caller), serde_json::to_value(&goal).unwrap_or(Value::Null));
            Ok(json!({"goal_id": goal.id, "id": goal.id}))
        }
        ("control", "goal_update") => {
            let gid = arg_str(args, "goal_id").ok_or("goal_update requires goal_id")?;
            let mut goal = state.db.get_goal(gid).map_err(|e| e.to_string())?.ok_or_else(|| format!("unknown goal {gid}"))?;
            if goal.run_id != run_id {
                return Err("goal belongs to another run".into());
            }
            if let Some(t) = arg_str(args, "title") {
                goal.title = t.to_string();
            }
            if let Some(d) = arg_str(args, "description") {
                goal.description = d.to_string();
            }
            if let Some(a) = arg_str(args, "acceptance") {
                goal.acceptance = a.to_string();
            }
            if let Some(s) = arg_str(args, "status") {
                if let Ok(st) = s.parse::<GoalStatus>() {
                    goal.status = st;
                }
            }
            goal.updated_at = now.clone();
            state.db.save_goal(&goal).map_err(|e| e.to_string())?;
            state.emit("goal", Some(&run_id), Some(&caller), serde_json::to_value(&goal).unwrap_or(Value::Null));
            Ok(json!({"ok": true, "goal_id": goal.id}))
        }
        ("control", "goal_prove") => {
            let gid = arg_str(args, "goal_id").ok_or("goal_prove requires goal_id")?;
            let mut goal = state.db.get_goal(gid).map_err(|e| e.to_string())?.ok_or_else(|| format!("unknown goal {gid}"))?;
            if goal.run_id != run_id {
                return Err("goal belongs to another run".into());
            }
            if goal.status.is_closed() {
                return Err(format!("goal {gid} is already {}", goal.status));
            }
            let args_ev = arg_strings(args, "evidence_ids");
            let oracle = oracle_worded(&goal);
            if oracle {
                let finding = match arg_str(args, "finding_id") {
                    Some(fid) => state
                        .db
                        .get_finding(fid)
                        .map_err(|e| e.to_string())?
                        .filter(|f| f.status == FindingStatus::Confirmed && f.run_id.as_deref() == Some(run_id.as_str())),
                    None => state
                        .db
                        .list_findings_for_run(&run_id)
                        .map_err(|e| e.to_string())?
                        .into_iter()
                        .find(|f| f.status == FindingStatus::Confirmed),
                };
                let Some(f) = finding else {
                    return Err("goal_prove rejected: oracle/vector/confirmed goal requires a confirmed finding in this run".into());
                };
                let mut evs = f.evidence_ids.clone();
                for e in args_ev {
                    if !evs.contains(&e) {
                        evs.push(e);
                    }
                }
                if evs.is_empty() {
                    return Err("goal_prove rejected: confirmed finding has no evidence".into());
                }
                goal.finding_id = Some(f.id.clone());
                goal.evidence_ids = evs;
            } else {
                if args_ev.is_empty() {
                    return Err("goal_prove rejected: recon goal requires evidence_ids".into());
                }
                let facts = state.db.list_facts(&run_id).map_err(|e| e.to_string())?;
                let supported = facts.iter().any(|f| {
                    f.goal_id.as_deref() == Some(goal.id.as_str())
                        || f.evidence_ids.iter().any(|e| args_ev.contains(e))
                });
                if !supported {
                    return Err("goal_prove rejected: recon goal requires recorded facts citing the evidence".into());
                }
                goal.evidence_ids = args_ev;
            }
            goal.status = GoalStatus::Proven;
            goal.closed_at = Some(now.clone());
            goal.updated_at = now.clone();
            goal.close_reason = arg_str(args, "summary").map(ToString::to_string);
            goal.closing_intent_id = state
                .db
                .list_intents(&run_id)
                .map_err(|e| e.to_string())?
                .into_iter()
                .filter(|i| i.goal_id.as_deref() == Some(goal.id.as_str()) && i.status == IntentStatus::Done)
                .last()
                .map(|i| i.id);
            state.db.save_goal(&goal).map_err(|e| e.to_string())?;
            state.emit("goal", Some(&run_id), Some(&caller), serde_json::to_value(&goal).unwrap_or(Value::Null));
            Ok(json!({"ok": true, "goal_id": goal.id, "status": "proven"}))
        }
        ("control", "goal_abandon") => {
            let gid = arg_str(args, "goal_id").ok_or("goal_abandon requires goal_id")?;
            let mut goal = state.db.get_goal(gid).map_err(|e| e.to_string())?.ok_or_else(|| format!("unknown goal {gid}"))?;
            if goal.run_id != run_id {
                return Err("goal belongs to another run".into());
            }
            goal.status = GoalStatus::Abandoned;
            goal.closed_at = Some(now.clone());
            goal.updated_at = now.clone();
            goal.close_reason = arg_str(args, "reason").map(ToString::to_string);
            state.db.save_goal(&goal).map_err(|e| e.to_string())?;
            state.emit("goal", Some(&run_id), Some(&caller), serde_json::to_value(&goal).unwrap_or(Value::Null));
            Ok(json!({"ok": true, "goal_id": goal.id}))
        }
        ("control", "constraint_list") => {
            let constraints = state.db.list_constraints(&run_id).map_err(|e| e.to_string())?;
            Ok(json!({"constraints": constraints}))
        }
        ("control", "constraint_add") => {
            let text = arg_str(args, "text").ok_or("constraint_add requires text")?.to_string();
            let c = Constraint {
                id: new_id("con"),
                run_id: run_id.clone(),
                kind: arg_str(args, "kind").unwrap_or("deny").to_string(),
                text,
                source: "agent".into(),
                created_at: now.clone(),
            };
            state.db.save_constraint(&c).map_err(|e| e.to_string())?;
            state.emit("constraint", Some(&run_id), Some(&caller), serde_json::to_value(&c).unwrap_or(Value::Null));
            Ok(json!({"constraint_id": c.id, "id": c.id}))
        }
        ("control", "intent_add") => {
            let goal_id = arg_str(args, "goal_id").map(ToString::to_string);
            let seq = state.db.next_intent_sequence(&run_id).map_err(|e| e.to_string())?;
            let intent = Intent {
                id: new_id("intent"),
                run_id: run_id.clone(),
                title: arg_str(args, "title").ok_or("intent_add requires title")?.to_string(),
                description: arg_str(args, "description").unwrap_or("").to_string(),
                status: IntentStatus::Pending,
                priority: args.get("priority").and_then(Value::as_i64).unwrap_or(0) as i32,
                sequence: seq,
                created_at: now.clone(),
                goal_id,
                kind: Some("tool".into()),
                summary: arg_str(args, "summary").map(ToString::to_string),
                success_criteria: arg_str(args, "success_criteria").map(ToString::to_string),
                vector_id: arg_str(args, "vector_id").map(ToString::to_string),
                created_by: Some(caller.clone()),
                ..Default::default()
            };
            state.db.save_intent(&intent).map_err(|e| e.to_string())?;
            state.emit("intent", Some(&run_id), Some(&caller), serde_json::to_value(&intent).unwrap_or(Value::Null));
            Ok(json!({"intent_id": intent.id, "id": intent.id}))
        }
        ("control", "intent_assign") => {
            let iid = arg_str(args, "intent_id").ok_or("intent_assign requires intent_id")?;
            let aid = arg_str(args, "agent_id").ok_or("intent_assign requires agent_id")?;
            let mut intent = state.db.get_intent(iid).map_err(|e| e.to_string())?.ok_or_else(|| format!("unknown intent {iid}"))?;
            if intent.run_id != run_id {
                return Err("intent belongs to another run".into());
            }
            if let Some(cur) = intent.assigned_agent_id.as_deref() {
                if !cur.is_empty() && cur != aid {
                    return Err(format!("intent {iid} is already assigned to {cur}"));
                }
            }
            intent.assigned_agent_id = Some(aid.to_string());
            if intent.agent_id.is_none() {
                intent.agent_id = Some(aid.to_string());
            }
            state.db.save_intent(&intent).map_err(|e| e.to_string())?;
            state.emit("intent", Some(&run_id), Some(&caller), serde_json::to_value(&intent).unwrap_or(Value::Null));
            Ok(json!({"ok": true, "intent_id": intent.id, "agent_id": aid}))
        }
        ("control", "intent_list") => {
            let intents = state.db.list_intents(&run_id).map_err(|e| e.to_string())?;
            Ok(json!({"intents": intents}))
        }
        ("control", "intent_complete") => complete_intent(state, &run_id, &caller, args, false, &now),
        ("control", "facts_list") | ("tools", "facts_list") => {
            let facts = state.db.list_facts(&run_id).map_err(|e| e.to_string())?;
            Ok(json!({"facts": facts}))
        }
        ("control", "findings_list") | ("tools", "findings_list") => {
            let findings = state.db.list_findings_for_run(&run_id).map_err(|e| e.to_string())?;
            Ok(json!({"findings": findings}))
        }
        ("control", "evidence_read") | ("tools", "evidence_read") => {
            let id = arg_str(args, "evidence_id").unwrap_or("");
            Ok(json!({"evidence_id": id, "text": "mock evidence content"}))
        }
        ("control", "vectors_list") | ("tools", "vectors_list") => {
            let vectors: Vec<Value> = crate::vectors::catalog()
                .into_iter()
                .filter(|v| v.implemented)
                .map(|v| json!({"id": v.id, "code": v.code, "name": v.name, "implemented": v.implemented}))
                .collect();
            Ok(json!({"vectors": vectors}))
        }
        ("control", "skills_list") | ("tools", "skills_list") => Ok(json!({"skills": []})),
        ("control", "skills_read") | ("tools", "skills_read") => {
            Ok(json!({"skill_id": arg_str(args, "skill_id").unwrap_or(""), "body": "mock skill body"}))
        }
        ("control", "testnet_info") | ("tools", "testnet_info") => Ok(json!({"testnet": Value::Null, "instances": []})),
        ("control", "get_freenet_source_path") | ("tools", "get_freenet_source_path") => Ok(json!({
            "path": "/freenet-src", "env": "FREENET_SRC", "commit": "mock", "note": "mock"
        })),
        ("tools", "sandbox_exec") => {
            let ev = state
                .store_evidence(
                    Some(&run_id),
                    arg_str(args, "intent_id"),
                    &EvidenceDraft {
                        kind: EvidenceKind::Log,
                        label: format!("mock sandbox output: {}", arg_str(args, "command").unwrap_or("cmd")),
                        content_type: "text/plain".into(),
                        bytes: format!("mock stdout for {}\n", arg_str(args, "command").unwrap_or("cmd")).into_bytes(),
                        metadata: json!({"mock": true, "network": args.get("network")}),
                    },
                )
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "ok": true,
                "exit_code": 0,
                "stdout": "mock stdout",
                "stderr": "",
                "evidence_ids": [ev.id],
                "network": args.get("network").cloned().unwrap_or(json!("lab+web")),
                "mock": true
            }))
        }
        ("tools", "workspace_list") => Ok(json!({"entries": []})),
        ("tools", "workspace_read") => Ok(json!({"content": ""})),
        ("tools", "workspace_write") => Ok(json!({"ok": true})),
        ("tools", "record_fact") => {
            let intent_id = arg_str(args, "intent_id").map(ToString::to_string);
            let intent = match &intent_id {
                Some(id) => state.db.get_intent(id).map_err(|e| e.to_string())?,
                None => None,
            };
            let goal_id = arg_str(args, "goal_id")
                .map(ToString::to_string)
                .or_else(|| intent.as_ref().and_then(|i| i.goal_id.clone()));
            let fact = Fact {
                id: new_id("fact"),
                run_id: run_id.clone(),
                intent_id,
                agent_id: Some(caller.clone()),
                text: arg_str(args, "text").ok_or("record_fact requires text")?.to_string(),
                source: arg_str(args, "source").map(ToString::to_string),
                created_at: now.clone(),
                goal_id,
                confidence: arg_str(args, "confidence").map(ToString::to_string),
                evidence_ids: arg_strings(args, "evidence_ids"),
            };
            state.db.save_fact(&fact).map_err(|e| e.to_string())?;
            state.emit("fact", Some(&run_id), Some(&caller), serde_json::to_value(&fact).unwrap_or(Value::Null));
            Ok(json!({"fact_id": fact.id, "id": fact.id}))
        }
        ("tools", "propose_finding") => {
            let finding = Finding {
                id: new_id("find"),
                run_id: Some(run_id.clone()),
                title: arg_str(args, "title").unwrap_or("candidate").to_string(),
                summary: arg_str(args, "summary").unwrap_or("").to_string(),
                status: FindingStatus::Open,
                source: Some("agent".into()),
                evidence_ids: arg_strings(args, "evidence_ids"),
                created_at: now.clone(),
                updated_at: now.clone(),
                ..Default::default()
            };
            state.db.save_finding(&finding).map_err(|e| e.to_string())?;
            state.emit("finding", Some(&run_id), Some(&caller), serde_json::to_value(&finding).unwrap_or(Value::Null));
            Ok(json!({"finding_id": finding.id}))
        }
        ("tools", "intent_complete") => complete_intent(state, &run_id, &caller, args, true, &now),
        ("tools", "vector_run") => {
            let raw = arg_str(args, "vector_id").ok_or("vector_run requires vector_id")?;
            let def = crate::subnet::policy::resolve_vector(raw).ok_or_else(|| format!("unknown vector {raw:?}"))?;
            if !def.implemented {
                return Err(format!("vector {} is not implemented", def.id));
            }
            let intent_id = arg_str(args, "intent_id").map(ToString::to_string);
            let intent = match &intent_id {
                Some(id) => state.db.get_intent(id).map_err(|e| e.to_string())?,
                None => None,
            };
            let ev = state
                .store_evidence(
                    Some(&run_id),
                    intent_id.as_deref(),
                    &EvidenceDraft {
                        kind: EvidenceKind::Note,
                        label: format!("mock oracle output for {}", def.id),
                        content_type: "text/plain".into(),
                        bytes: format!("mock oracle confirmed {} on the target\n", def.id).into_bytes(),
                        metadata: json!({"mock": true, "vector_id": def.id}),
                    },
                )
                .map_err(|e| e.to_string())?;
            let finding = Finding {
                id: new_id("find"),
                vector_id: Some(def.id.clone()),
                code: def.code.clone(),
                run_id: Some(run_id.clone()),
                instance_id: arg_str(args, "instance_id").map(ToString::to_string),
                title: format!("{} (mock oracle confirmation)", def.name),
                severity: def.severity,
                class: def.class,
                confidence: Confidence::High,
                status: FindingStatus::Confirmed,
                target: "mock-target".into(),
                summary: format!("Mock oracle confirmed vector {} on the target.", def.id),
                root_cause: "mock root cause".into(),
                exploit_steps: def.steps.clone(),
                evidence_ids: vec![ev.id.clone()],
                remediation: "mock remediation".into(),
                details: json!({"mock": true}),
                tags: vec!["mock".into()],
                created_at: now.clone(),
                updated_at: now.clone(),
                source: Some("oracle".into()),
                ..Default::default()
            };
            state.db.save_finding(&finding).map_err(|e| e.to_string())?;
            state.emit("finding", Some(&run_id), Some(&caller), serde_json::to_value(&finding).unwrap_or(Value::Null));
            if let Some(gid) = intent.as_ref().and_then(|i| i.goal_id.clone()) {
                if let Some(mut g) = state.db.get_goal(&gid).map_err(|e| e.to_string())? {
                    g.finding_id = Some(finding.id.clone());
                    if !g.evidence_ids.contains(&ev.id) {
                        g.evidence_ids.push(ev.id.clone());
                    }
                    g.updated_at = now.clone();
                    state.db.save_goal(&g).map_err(|e| e.to_string())?;
                    state.emit("goal", Some(&run_id), Some(&caller), serde_json::to_value(&g).unwrap_or(Value::Null));
                }
            }
            Ok(json!({
                "confirmed": true,
                "vector_id": def.id,
                "finding_id": finding.id,
                "evidence_ids": finding.evidence_ids,
            }))
        }
        _ => Err(format!("unknown tool {role}.{name}")),
    };

    match &result {
        Ok(_) => write(&format!("{role}.{name}"), args, ToolCallStatus::Ok, None),
        Err(e) => write(&format!("{role}.{name}"), args, ToolCallStatus::Error, Some(e.clone())),
    }
    result
}

fn complete_intent(
    state: &Arc<AppState>,
    run_id: &str,
    caller: &str,
    args: &Value,
    tools_role: bool,
    now: &str,
) -> Result<Value, String> {
    let iid = arg_str(args, "intent_id").ok_or("intent_complete requires intent_id")?;
    let mut intent = state
        .db
        .get_intent(iid)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("unknown intent {iid}"))?;
    if intent.run_id != run_id {
        return Err("intent belongs to another run".into());
    }
    match intent.assigned_agent_id.clone().filter(|s| !s.is_empty()) {
        Some(a) if a != caller => {
            return Err(format!("intent {iid} is assigned to another agent ({a})"));
        }
        None if tools_role => {
            // Auto-bind (mirrors the real handler's intent-carrying call rule).
            intent.assigned_agent_id = Some(caller.to_string());
            intent.agent_id = Some(caller.to_string());
        }
        _ => {}
    }
    intent.status = IntentStatus::Done;
    intent.result_summary = arg_str(args, "summary").map(ToString::to_string);
    intent.outcome = Some(arg_str(args, "outcome").unwrap_or("done").to_string());
    intent.finished_at = Some(now.to_string());
    if intent.started_at.is_none() {
        intent.started_at = Some(now.to_string());
    }
    state.db.save_intent(&intent).map_err(|e| e.to_string())?;
    state.emit("intent", Some(run_id), Some(caller), serde_json::to_value(&intent).unwrap_or(Value::Null));
    Ok(json!({"ok": true, "intent_id": intent.id, "status": "done"}))
}

async fn test_agent_tool(
    AxState(state): AxState<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let expected = state.config.agent_mcp_token.as_str();
    let ok = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| t.trim() == expected)
        .unwrap_or(false);
    if !ok {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid agent MCP token"})),
        )
            .into_response();
    }
    let role = body.get("role").and_then(Value::as_str).unwrap_or("");
    let name = body.get("name").and_then(Value::as_str).unwrap_or("");
    let args = body.get("arguments").cloned().unwrap_or_else(|| json!({}));
    let meta = body.get("meta").cloned().unwrap_or_else(|| json!({}));
    match test_tool_dispatch(&state, role, name, &args, &meta) {
        Ok(v) => Json(json!({
            "content": [{"type": "text", "text": serde_json::to_string(&v).unwrap_or_else(|_| "null".into())}],
            "isError": false,
            "structuredContent": v,
        }))
        .into_response(),
        Err(e) => Json(json!({
            "content": [{"type": "text", "text": format!("error: {e}")}],
            "isError": true,
        }))
        .into_response(),
    }
}

/// Custom workbench router used by the integration tests: the real subnet
/// hook/approvals routes (`subnet::http::router`) + the test-only
/// `/api/agent/tool` domain endpoint the mock MCP fixture forwards to.
fn test_workbench_router(state: Arc<AppState>) -> Router {
    Router::new()
        .merge(crate::subnet::http::router())
        .route("/api/agent/tool", post(test_agent_tool))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Full supervisor loop (mock LLM + real sidecar + real hook endpoint)
// ---------------------------------------------------------------------------

fn autonomous_request(goal: &str) -> CreateRunRequest {
    CreateRunRequest {
        goal: goal.to_string(),
        mode: Some("autonomous".into()),
        goal_mode: Some("decompose".into()),
        worker_count: Some(2),
        max_tool_calls: Some(200),
        max_wall_secs: Some(120),
        max_rounds: Some(6),
        max_agents: Some(8),
        allow_nix: Some(false),
        network_default: Some("lab+web".into()),
        ..Default::default()
    }
}

/// Poll until the supervisor marks the run frozen (budget/wall overrun). Panics if the run
/// finishes/fails instead: budget pressure must freeze the tree, never fail/cancel it.
async fn wait_for_frozen(state: &Arc<AppState>, run_id: &str, timeout: Duration) -> Run {
    let deadline = Instant::now() + timeout;
    loop {
        let cur = state.db.get_run(run_id).unwrap().unwrap();
        if cur.frozen {
            return cur;
        }
        assert!(
            !cur.status.is_terminal(),
            "run terminated instead of freezing: status={:?} error={:?} summary={:?}",
            cur.status,
            cur.error,
            cur.summary
        );
        assert!(Instant::now() < deadline, "run never froze: {cur:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Poll the hub until every live (non-terminal) agent of the run is paused (freeze mode).
async fn wait_for_paused_agents(
    hub: &crate::subnet::client::HubClient,
    run_id: &str,
    timeout: Duration,
) -> Vec<AgentSummary> {
    let deadline = Instant::now() + timeout;
    loop {
        let agents: Vec<AgentSummary> = hub
            .list_agents()
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a.tenant.as_deref() == Some(run_id))
            .collect();
        let live: Vec<&AgentSummary> = agents.iter().filter(|a| !a.is_terminal()).collect();
        if !agents.is_empty() && live.iter().all(|a| a.pause.is_some()) {
            return agents;
        }
        assert!(
            Instant::now() < deadline,
            "agents were not frozen/paused: {:?}",
            agents
                .iter()
                .map(|a| (a.id.clone(), a.role(), a.phase.clone(), a.pause.clone(), a.error.clone()))
                .collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Approve pending approvals until the run finishes; returns the terminal row, approval count,
/// and whether the run was observed unfrozen before finishing.
async fn wait_for_run_completion_approving(
    state: &Arc<AppState>,
    run_id: &str,
    timeout: Duration,
) -> (Run, usize, bool) {
    let deadline = Instant::now() + timeout;
    let mut approved = 0usize;
    let mut saw_unfrozen = false;
    loop {
        let approvals = state.db.list_approvals(run_id).unwrap();
        for a in approvals.iter().filter(|a| a.status == ApprovalStatus::Pending) {
            let _ = supervisor::decide_approval(
                state,
                run_id,
                &a.id,
                true,
                Some("approved by integration test"),
            )
            .await;
            approved += 1;
        }
        let cur = state.db.get_run(run_id).unwrap().unwrap();
        if !cur.frozen && !cur.status.is_terminal() {
            saw_unfrozen = true;
        }
        if cur.status.is_terminal() {
            return (cur, approved, saw_unfrozen);
        }
        if Instant::now() > deadline {
            let agents = state.db.list_subnet_agents(run_id).unwrap_or_default();
            let goals = state.db.list_goals(run_id).unwrap_or_default();
            let intents = state.db.list_intents(run_id).unwrap_or_default();
            let notes: Vec<String> = state
                .db
                .list_events(run_id, 0, 5000)
                .unwrap_or_default()
                .iter()
                .filter(|e| e.kind == "note")
                .map(|e| e.message.clone())
                .collect();
            let tail = sidecar::log_tail(&sidecar::log_path(state), 40);
            panic!(
                "run did not finish: status={:?} frozen={} reason={:?} error={:?} agents={:#?} goals={:#?} intents={:#?} notes={notes:?}\nlog tail:\n{tail}",
                cur.status,
                cur.frozen,
                cur.freeze_reason,
                cur.error,
                agents,
                goals,
                intents
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn autonomous_supervisor_full_loop() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");
    std::env::set_var("LOOPHOLE_WRAPUP_GRACE_MS", "300");

    let llm = start_mock_llm().await;
    let (cfg, dir) = temp_config("full", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    // Give the listener a moment to be accepting connections.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let opts = test_hcl_options(&state);
    sidecar::start_with_options(&state, opts).await.expect("sidecar start");

    let run = crate::pipeline::create_run(&state, autonomous_request("Confirm the target contract is exploitable and map its state")).unwrap();
    assert_eq!(run.kind, RunKind::Autonomous);
    assert_eq!(state.db.list_goals(&run.id).unwrap().len(), 1, "root operator goal created");
    crate::pipeline::start_run(state.clone(), run.id.clone()).await.unwrap();

    // Poll to completion, approving each pending approval (the allowlist
    // expansion ask from the oracle worker) through the public API.
    let mut approved = 0usize;
    let deadline = Instant::now() + Duration::from_secs(120);
    let final_run = loop {
        let approvals = state.db.list_approvals(&run.id).unwrap();
        for a in approvals.iter().filter(|a| a.status == ApprovalStatus::Pending) {
            match supervisor::decide_approval(&state, &run.id, &a.id, true, Some("approved by integration test")).await {
                Ok(updated) => {
                    assert_eq!(updated.status, ApprovalStatus::Approved);
                    assert_eq!(updated.decided_by.as_deref(), Some("operator"));
                    approved += 1;
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    if !msg.contains("already") {
                        eprintln!("approve {:?} failed: {msg}", a.id);
                    }
                }
            }
        }
        let cur = state.db.get_run(&run.id).unwrap().unwrap();
        if cur.status.is_terminal() {
            break cur;
        }
        if Instant::now() > deadline {
            let agents = state.db.list_subnet_agents(&run.id).unwrap_or_default();
            let approvals = state.db.list_approvals(&run.id).unwrap_or_default();
            let goals = state.db.list_goals(&run.id).unwrap_or_default();
            let intents = state.db.list_intents(&run.id).unwrap_or_default();
            let calls = state.db.list_tool_calls(&run.id).unwrap_or_default();
            let tail = sidecar::log_tail(&sidecar::log_path(&state), 40);
            panic!(
                "run did not finish in time: status={:?} error={:?}\nagents={:#?}\napprovals={:#?}\ngoals={:#?}\nintents={:#?}\ncalls={:#?}\nlog tail:\n{tail}",
                cur.status, cur.error, agents, approvals, goals, intents, calls
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    let agents = state.db.list_subnet_agents(&run.id).unwrap();
    let goals = state.db.list_goals(&run.id).unwrap();
    let intents = state.db.list_intents(&run.id).unwrap();
    let facts = state.db.list_facts(&run.id).unwrap();
    let findings = state.db.list_findings_for_run(&run.id).unwrap();
    let approvals = state.db.list_approvals(&run.id).unwrap();
    let calls = state.db.list_tool_calls(&run.id).unwrap();
    let log_tail_txt = sidecar::log_tail(&sidecar::log_path(&state), 60);

    if final_run.status != RunStatus::Completed {
        let events: Vec<Value> = state
            .db
            .list_subnet_events(&run.id, 0, 5000)
            .unwrap_or_default()
            .into_iter()
            .map(|e| json!({"agent": e.agent_id, "seq": e.seq, "event": e.event_json}))
            .collect();
        let mut transcripts = serde_json::Map::new();
        if let Ok(hub) = sidecar::client(&state).await {
            for a in &agents {
                if let Ok(t) = hub.transcript_value(&a.agent_id, true).await {
                    transcripts.insert(a.agent_id.clone(), t);
                }
            }
        }
        let dbg = json!({
            "run": final_run,
            "agents": agents,
            "goals": goals,
            "intents": intents,
            "facts": facts,
            "findings": findings,
            "approvals": approvals,
            "calls": calls,
            "subnet_events": events,
            "transcripts": Value::Object(transcripts),
        });
        let _ = std::fs::write("/tmp/lp-full-debug.json", serde_json::to_string_pretty(&dbg).unwrap_or_default());
    }
    assert_eq!(
        final_run.status,
        RunStatus::Completed,
        "expected completed; error={:?} summary={:?}\nagents={:#?}\ngoals={:#?}\napprovals={:#?}\ncalls={:#?}\nevents={:#?}\nlog:\n{}",
        final_run.error, final_run.summary, agents, goals, approvals, calls,
        state.db.list_subnet_events(&run.id, 0, 200).unwrap_or_default().iter().map(|e| format!("{}:{}", e.agent_id.clone().unwrap_or_default(), e.event_json)).collect::<Vec<_>>(),
        log_tail_txt
    );
    assert!(final_run.finished_at.is_some());
    let summary = final_run.summary.clone().unwrap_or_default();
    assert!(summary.contains("goal(s) proven"), "summary: {summary}");
    assert!(summary.contains("Final planner report"), "summary should include planner report: {summary}");

    // Agent tree: goals + planner + 2 workers, all mirrored with roles/parents.
    let roles: Vec<&str> = agents.iter().map(|a| a.role.as_str()).collect();
    assert_eq!(roles.iter().filter(|r| **r == "goals").count(), 1, "one goals agent: {agents:#?}");
    assert_eq!(roles.iter().filter(|r| **r == "planner").count(), 1, "one planner: {agents:#?}");
    assert_eq!(roles.iter().filter(|r| **r == "worker").count(), 2, "two workers: {agents:#?}");
    let planner = agents.iter().find(|a| a.role == "planner").unwrap();
    assert_eq!(final_run.subnet_planner_id.as_deref(), Some(planner.agent_id.as_str()));
    assert_eq!(final_run.subnet_tenant.as_deref(), Some(run.id.as_str()));
    assert!(final_run.subnet_db.as_deref().unwrap_or("").ends_with("hub.db"));
    assert!(planner.report.as_deref().unwrap_or("").contains("Final planner report"), "planner report: {:?}", planner.report);
    let workers: Vec<&SubnetAgent> = agents.iter().filter(|a| a.role == "worker").collect();
    for w in &workers {
        assert_eq!(w.parent_agent_id.as_deref(), Some(planner.agent_id.as_str()));
        assert!(w.report.is_some(), "worker report fetched");
    }

    // Worker-budget mode: new runs default to unbounded workers (worker budget
    // bounding disabled). The planner tree is still aligned to the run token
    // budget, but spawned workers reserve nothing from it and get no per-type
    // cap (Settings default unlimited), so each may spend up to all tokens
    // available to the run (the run token budget is the hard aggregate cap).
    assert!(
        final_run.token_budget > 8_000_000,
        "test expects the default 9M run budget: {}",
        final_run.token_budget
    );
    assert!(
        final_run.worker_budget_unbounded,
        "default autonomous run disables worker budget bounding: {:?}",
        final_run
    );
    let hub = sidecar::client(&state).await.unwrap();
    let live_agents = hub.list_agents().await.unwrap();
    let live_planner = live_agents
        .iter()
        .find(|a| a.id == planner.agent_id)
        .expect("planner still listed in the hub");
    assert_eq!(
        live_planner.budget["max_tokens"], final_run.token_budget as u64,
        "planner tree budget is aligned to the run token budget: {live_planner:#?}"
    );
    assert_eq!(
        live_planner.reserved, 0,
        "unbounded workers reserve nothing from the planner tree: {live_planner:#?}"
    );
    let mut checked: Vec<&str> = Vec::new();
    for w in &workers {
        let lw = live_agents
            .iter()
            .find(|a| a.id == w.agent_id)
            .unwrap_or_else(|| panic!("worker {} missing from hub", w.agent_id));
        assert!(
            lw.budget["max_tokens"].is_null(),
            "unbounded worker gets no per-type cap (unlimited, not a 2M/3M or half-tree share): {lw:#?}"
        );
        assert_eq!(
            lw.reserved, 0,
            "a worker has no children so it reserves nothing: {lw:#?}"
        );
        checked.push(lw.id.as_str());
    }
    assert!(!checked.is_empty(), "worker budgets checked: {checked:?}");

    // Goals: operator root + 2 proposed, all proven with proof basis.
    assert_eq!(goals.len(), 3, "root + 2 goals: {goals:#?}");
    assert!(goals.iter().all(|g| g.status == GoalStatus::Proven), "all goals proven: {goals:#?}");
    let root = goals.iter().find(|g| g.source == "operator").unwrap();
    assert!(root.finding_id.is_some(), "root proven via confirmed finding");
    assert!(!root.evidence_ids.is_empty());
    let oracle_goal = goals.iter().find(|g| g.source != "operator" && oracle_worded(g)).unwrap();
    assert!(oracle_goal.finding_id.is_some());
    let recon_goal = goals.iter().find(|g| g.source != "operator" && !oracle_worded(g)).unwrap();
    assert!(!recon_goal.evidence_ids.is_empty());
    // Constraints: operator-seeded + goals-agent constraint.
    let constraints = state.db.list_constraints(&run.id).unwrap();
    assert!(constraints.iter().filter(|c| c.source == "operator").count() >= 3);
    assert!(constraints.iter().any(|c| c.source == "agent"));

    // Intents: both done and bound to the workers.
    assert_eq!(intents.len(), 2, "two intents: {intents:#?}");
    assert!(intents.iter().all(|i| i.status == IntentStatus::Done), "{intents:#?}");
    for i in &intents {
        let a = i.assigned_agent_id.as_deref().expect("intent assigned");
        assert!(workers.iter().any(|w| w.agent_id == a), "intent bound to a worker");
    }
    // Facts/findings: recon fact + one oracle-confirmed finding (and no open candidate).
    assert!(!facts.is_empty(), "recon fact recorded");
    let confirmed: Vec<&Finding> = findings.iter().filter(|f| f.status == FindingStatus::Confirmed).collect();
    assert_eq!(confirmed.len(), 1, "one confirmed oracle finding: {findings:#?}");
    assert_eq!(confirmed[0].source.as_deref(), Some("oracle"));
    assert!(!confirmed[0].evidence_ids.is_empty());

    // Policy decisions:
    // * allowlist expansion -> pending row was created by the policy hook, then
    //   approved by the operator through decide_approval;
    // * direct network -> denied + audited as a denied tool call; the worker
    //   continued after the denial.
    assert_eq!(approved, 1, "exactly one operator approval: {approvals:#?}");
    let approved_row = approvals.iter().find(|a| a.status == ApprovalStatus::Approved).expect("approved approval row");
    assert_eq!(approved_row.decided_by.as_deref(), Some("operator"));
    assert!(approved_row.tool.as_deref().unwrap_or("").contains("sandbox_exec"));
    let approved_reason = approved_row.reason.as_deref().unwrap_or("");
    assert!(
        approved_reason.contains("allowlist") || approved_reason.contains("allow_hosts") || approved_reason.contains("egress"),
        "{approved_row:?}"
    );
    let denied_row = approvals.iter().find(|a| a.status == ApprovalStatus::Denied).expect("denied audit row");
    assert_eq!(denied_row.decided_by.as_deref(), Some("policy"));
    assert!(denied_row.reason.as_deref().unwrap_or("").contains("direct"));
    let denied_tc = calls.iter().find(|c| c.status == ToolCallStatus::Denied).expect("denied tool call audit");
    assert!(denied_tc.tool.contains("sandbox_exec"));
    assert!(denied_tc.error.as_deref().unwrap_or("").contains("direct"));
    // All executed tool calls recorded by the test handler succeeded.
    assert!(calls.iter().any(|c| c.status == ToolCallStatus::Ok && c.tool == "tools.vector_run"), "vector_run recorded");
    assert!(calls.iter().any(|c| c.tool == "tools.sandbox_exec" && c.status == ToolCallStatus::Ok));

    // Mirrored raw events exist and include the approval/direct-deny trail.
    let events = state.db.list_subnet_events(&run.id, 0, 5000).unwrap();
    assert!(!events.is_empty(), "hub events mirrored to subnet_events");
    let mut kinds: Vec<String> = events
        .iter()
        .filter_map(|e| e.event_json.get("type").and_then(Value::as_str).map(ToString::to_string))
        .collect();
    kinds.sort();
    kinds.dedup();
    for wanted in ["inbox", "tool_result", "child_spawned", "child_report", "approval_requested", "approval", "llm_done"] {
        assert!(kinds.contains(&wanted.to_string()), "mirrored events missing {wanted}: {kinds:?}");
    }
    // Workbench agent_events (legacy transcript) were also mirrored for the UI.
    let ae = state.db.list_events(&run.id, 0, 5000).unwrap();
    let ae_kinds: Vec<&str> = ae.iter().map(|e| e.kind.as_str()).collect();
    assert!(ae_kinds.contains(&"spawned"), "{ae_kinds:?}");
    assert!(ae_kinds.contains(&"tool_result"), "{ae_kinds:?}");
    assert!(ae_kinds.contains(&"plan") || ae_kinds.contains(&"note"), "{ae_kinds:?}");
    assert!(ae_kinds.contains(&"completed"), "terminal event emitted: {ae_kinds:?}");
    // Budget/usage counters synced.
    assert!(final_run.tokens_used > 0, "token usage synced: {}", final_run.tokens_used);
    assert!(final_run.steps_used > 0, "tool calls synced: {}", final_run.steps_used);

    // Transcript proxy works for a mirrored agent.
    let transcript = supervisor::agent_transcript(&state, &planner.agent_id).await.unwrap();
    assert!(transcript.get("messages").and_then(Value::as_array).is_some_and(|m| !m.is_empty()));

    // Subnet status reports cluster + agent counts + no active supervisors.
    let status = subnet_status(&state).await;
    assert_eq!(status["running"], json!(true));
    assert!(status["agents"].as_u64().unwrap_or(0) >= 4);
    assert_eq!(status["active_supervisors"], json!([]));
    assert!(status["cluster"]["hash"].as_str().is_some());

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Bounded worker budgets (per-run `worker_budget_unbounded: false`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn autonomous_run_bounded_worker_budgets() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");
    std::env::set_var("LOOPHOLE_WRAPUP_GRACE_MS", "300");

    let llm = start_mock_llm().await;
    let (cfg, dir) = temp_config("bounded", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state)).await.expect("sidecar start");

    let mut req = autonomous_request("Confirm the target contract is exploitable and map its state");
    req.worker_budget_unbounded = Some(false);
    let run = crate::pipeline::create_run(&state, req).unwrap();
    assert!(
        !run.worker_budget_unbounded,
        "bounded worker budget mode is recorded on the run"
    );
    crate::pipeline::start_run(state.clone(), run.id.clone()).await.unwrap();

    // Wait for the planner to spawn both mock workers.
    let hub = sidecar::client(&state).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(40);
    let (planner, workers) = loop {
        let agents = hub.list_agents().await.unwrap_or_default();
        let mine: Vec<&AgentSummary> = agents
            .iter()
            .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()))
            .collect();
        let planner = mine.iter().find(|a| a.role() == "planner").copied();
        let workers: Vec<AgentSummary> = mine
            .iter()
            .filter(|a| a.role() == "worker")
            .map(|a| (*a).clone())
            .collect();
        if planner.is_some() && workers.len() >= 2 {
            break (planner.unwrap().clone(), workers);
        }
        assert!(
            Instant::now() < deadline,
            "bounded-mode workers were not spawned: run={:?} agents={agents:#?}",
            state.db.get_run(&run.id).unwrap()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    // Bounded mode: each child gets at most half of the planner's remaining
    // tree budget and the grants are reserved from the planner.
    assert!(
        planner.reserved > 0,
        "bounded mode reserves child budgets from the planner tree: {planner:#?}"
    );
    let mut granted_to_children = 0u64;
    for w in &workers {
        let max = w.budget["max_tokens"]
            .as_u64()
            .unwrap_or_else(|| panic!("bounded worker has a finite max_tokens: {w:#?}"));
        assert!(
            max > 0 && max <= (run.token_budget as u64) / 2,
            "a bounded worker gets at most half of the planner's remaining budget (<= {}): {w:#?}",
            run.token_budget / 2
        );
        assert_eq!(w.reserved, 0, "a worker reserves nothing for descendants: {w:#?}");
        granted_to_children += max;
    }
    assert_eq!(
        planner.reserved, granted_to_children,
        "planner reserved the sum of its children's grants: planner={planner:#?} workers={workers:#?}"
    );

    supervisor::cancel(&state, &run.id).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        let cur = state.db.get_run(&run.id).unwrap().unwrap();
        if cur.status.is_terminal() {
            assert_eq!(cur.status, RunStatus::Cancelled, "error={:?}", cur.error);
            break;
        }
        assert!(Instant::now() < deadline, "bounded run did not cancel: {cur:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Pause / resume / cancel against the real sidecar (slow mock LLM)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn autonomous_pause_resume_and_cancel() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");
    std::env::set_var("LOOPHOLE_WRAPUP_GRACE_MS", "300");

    let llm = start_mock_llm().await;
    llm.slow.store(true, Ordering::SeqCst);
    let (cfg, dir) = temp_config("cancel", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state)).await.expect("sidecar start");

    let run = crate::pipeline::create_run(&state, autonomous_request("Slow run to cancel")).unwrap();
    crate::pipeline::start_run(state.clone(), run.id.clone()).await.unwrap();

    // Wait until the planner is spawned and mirrored.
    let spawned = wait_until(Duration::from_secs(30), || {
        let state = state.clone();
        let id = run.id.clone();
        async move {
            state
                .db
                .list_subnet_agents(&id)
                .map(|rows| rows.iter().any(|r| r.role == "planner"))
                .unwrap_or(false)
        }
    })
    .await;
    assert!(spawned, "planner should be spawned");

    // Pause (safe): run -> paused, hub planner pause mode mirrored.
    let msg = supervisor::pause(&state, &run.id, "safe").await.unwrap();
    assert!(msg.contains("paused"), "{msg}");
    let paused = state.db.get_run(&run.id).unwrap().unwrap();
    assert_eq!(paused.status, RunStatus::Paused);
    let hub = sidecar::client(&state).await.unwrap();
    let planner_id = paused.subnet_planner_id.clone().expect("planner id stored on run");
    let paused_ok = wait_until(Duration::from_secs(10), || {
        let hub = hub.clone();
        let pid = planner_id.clone();
        async move {
            hub.list_agents()
                .await
                .map(|a| a.iter().any(|x| x.id == pid && x.pause.as_deref() == Some("safe")))
                .unwrap_or(false)
        }
    })
    .await;
    assert!(paused_ok, "hub planner should report pause=safe");
    // Invalid pause mode rejected.
    assert!(supervisor::pause(&state, &run.id, "bogus").await.is_err());

    // Resume: run -> running, hub pause cleared.
    let msg = supervisor::resume(&state, &run.id).await.unwrap();
    assert!(msg.contains("resumed") || msg.contains("resume"), "{msg}");
    let resumed = state.db.get_run(&run.id).unwrap().unwrap();
    assert_eq!(resumed.status, RunStatus::Running);
    let resumed_ok = wait_until(Duration::from_secs(10), || {
        let hub = hub.clone();
        let pid = planner_id.clone();
        async move {
            hub.list_agents()
                .await
                .map(|a| a.iter().any(|x| x.id == pid && x.pause.is_none()))
                .unwrap_or(false)
        }
    })
    .await;
    assert!(resumed_ok, "hub planner pause should clear after resume");

    // Steer: operator message delivered to the planner, mirrored as an inbox event.
    let steer_msg = supervisor::steer(&state, &run.id, "Operator steer: focus on the oracle goal first.", None).await.unwrap();
    assert!(steer_msg.contains("planner") || steer_msg.contains("agent"), "{steer_msg}");
    let steered = wait_until(Duration::from_secs(10), || {
        let state = state.clone();
        let id = run.id.clone();
        async move {
            state
                .db
                .list_subnet_events(&id, 0, 5000)
                .map(|evs| {
                    evs.iter().any(|e| {
                        e.event_json.get("type").and_then(Value::as_str) == Some("inbox")
                            && e.event_json
                                .get("content")
                                .and_then(Value::as_str)
                                .is_some_and(|c| c.contains("Operator steer"))
                    })
                })
                .unwrap_or(false)
        }
    })
    .await;
    assert!(steered, "steer message should appear as a mirrored inbox event");
    // Steering an agent from another run is rejected (unknown agent).
    assert!(supervisor::steer(&state, &run.id, "hi", Some("deadbeef-0000-0000-0000-000000000000")).await.is_err());

    // Cancel: run -> cancelled, hub tree cancelled, sandboxes hook called, approvals expired.
    let msg = supervisor::cancel(&state, &run.id).await.unwrap();
    assert_eq!(msg, "cancelled");
    let cancelled = state.db.get_run(&run.id).unwrap().unwrap();
    assert_eq!(cancelled.status, RunStatus::Cancelled);
    assert!(cancelled.finished_at.is_some());
    assert_eq!(cancelled.summary.as_deref(), Some("cancelled by operator"));
    let tree_cancelled = wait_until(Duration::from_secs(15), || {
        let hub = hub.clone();
        let tenant = run.id.clone();
        async move {
            hub.list_agents()
                .await
                .map(|a| {
                    a.iter()
                        .filter(|x| x.tenant.as_deref() == Some(tenant.as_str()))
                        .all(|x| x.phase == "cancelled")
                })
                .unwrap_or(false)
        }
    })
    .await;
    assert!(tree_cancelled, "all run agents should be cancelled on the hub");
    // Supervisor unregisters eventually.
    let unregistered = wait_until(Duration::from_secs(15), || {
        let id = run.id.clone();
        async move { !supervisor::is_supervised(&id) }
    })
    .await;
    assert!(unregistered, "supervisor task should exit after cancel");
    // Idempotent repeat cancel is a no-op message.
    let again = supervisor::cancel(&state, &run.id).await.unwrap();
    assert_eq!(again, "run already finished");

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// v1 restart recovery: active run with no sidecar agents -> failed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn restart_recovery_marks_orphaned_runs_failed() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    let (cfg, dir) = temp_config("recover", "http://127.0.0.1:1/v1");
    let state = AppState::new(cfg).unwrap();

    // Create an autonomous run through the pipeline, then pretend it was active
    // at the previous workbench's crash: Running + planner id + pending approval
    // + a running tool call. The fresh sidecar has no agents for its tenant.
    let run = crate::pipeline::create_run(&state, autonomous_request("Orphaned run")).unwrap();
    let planner = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    let worker = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    for (id, role, ty, parent) in [
        (planner, "planner", "loophole-planner@h", None),
        (worker, "worker", "loophole-worker@h", Some(planner)),
    ] {
        state
            .db
            .save_subnet_agent(&SubnetAgent {
                agent_id: id.into(),
                run_id: run.id.clone(),
                parent_agent_id: parent.map(ToString::to_string),
                type_name: ty.into(),
                role: role.into(),
                created_at: now_iso(),
                ..Default::default()
            })
            .unwrap();
    }
    let _ = state.update_run(&run.id, |r| {
        r.status = RunStatus::Running;
        r.started_at = Some(now_iso());
        r.subnet_planner_id = Some(planner.into());
    });
    let pending = Approval {
        id: new_id("appr"),
        run_id: run.id.clone(),
        subnet_agent_id: Some(worker.into()),
        call_id: Some("call_old".into()),
        tool: Some("tools.sandbox_exec".into()),
        status: ApprovalStatus::Pending,
        created_at: now_iso(),
        ..Default::default()
    };
    state.db.save_approval(&pending).unwrap();
    let running_tc = ToolCall {
        id: new_id("tcall"),
        run_id: run.id.clone(),
        subnet_agent_id: worker.into(),
        call_id: "call_old".into(),
        tool: "tools.sandbox_exec".into(),
        status: ToolCallStatus::Running,
        created_at: now_iso(),
        ..Default::default()
    };
    state.db.save_tool_call(&running_tc).unwrap();

    // Fresh sidecar (hub DB has no agents); recovery must fail the orphaned run.
    sidecar::start_with_options(&state, test_hcl_options(&state)).await.expect("sidecar start");
    supervisor::resume_active_runs(&state).await;

    let after = state.db.get_run(&run.id).unwrap().unwrap();
    assert_eq!(after.status, RunStatus::Failed, "orphaned run must be marked failed");
    let err = after.error.clone().unwrap_or_default();
    assert!(
        err.contains("workbench restarted") && (err.contains("no agents") || err.contains("v1 recovery")),
        "clear recovery error: {err}"
    );
    assert!(after.finished_at.is_some());
    // Pending approvals expired, running tool calls marked interrupted.
    let approvals = state.db.list_approvals(&run.id).unwrap();
    assert!(approvals.iter().all(|a| a.status != ApprovalStatus::Pending), "{approvals:#?}");
    assert!(approvals.iter().any(|a| a.status == ApprovalStatus::Expired));
    let calls = state.db.list_tool_calls(&run.id).unwrap();
    let tc = calls.iter().find(|c| c.call_id == "call_old").unwrap();
    assert_eq!(tc.status, ToolCallStatus::Cancelled);
    assert!(tc.error.as_deref().unwrap_or("").contains("interrupted"));
    // No supervisor left registered.
    assert!(!supervisor::is_supervised(&run.id));

    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Fork (v1): copies goals/constraints/facts/workspace; fresh planner tree
// ---------------------------------------------------------------------------

#[tokio::test]
async fn fork_copies_goals_constraints_facts_and_workspace() {
    let (cfg, dir) = temp_config("fork", "http://127.0.0.1:1/v1");
    let state = AppState::new(cfg).unwrap();
    let src = crate::pipeline::create_run(&state, autonomous_request("Fork me")).unwrap();
    let root = state.db.list_goals(&src.id).unwrap().into_iter().next().unwrap();
    let now = now_iso();
    let child_goal = Goal {
        id: new_id("goal"),
        run_id: src.id.clone(),
        parent_id: Some(root.id.clone()),
        title: "Prove the oracle vector".into(),
        description: "desc".into(),
        acceptance: "confirmed finding".into(),
        status: GoalStatus::Proven,
        priority: 5,
        source: "agent".into(),
        created_at: now.clone(),
        updated_at: now.clone(),
        closed_at: Some(now.clone()),
        finding_id: Some("find_src".into()),
        evidence_ids: vec!["ev_src".into()],
        close_reason: Some("proven in source run".into()),
        ..Default::default()
    };
    state.db.save_goal(&child_goal).unwrap();
    state
        .db
        .save_constraint(&Constraint {
            id: new_id("con"),
            run_id: src.id.clone(),
            kind: "deny".into(),
            text: "Do not touch other hosts.".into(),
            source: "operator".into(),
            created_at: now.clone(),
        })
        .unwrap();
    state
        .db
        .save_fact(&Fact {
            id: new_id("fact"),
            run_id: src.id.clone(),
            intent_id: Some("intent_old".into()),
            agent_id: Some("agent_old".into()),
            text: "Target contract was inspected.".into(),
            source: Some("tool".into()),
            created_at: now.clone(),
            goal_id: Some(child_goal.id.clone()),
            confidence: Some("high".into()),
            evidence_ids: vec!["ev_src".into()],
        })
        .unwrap();
    // Workspace files to copy.
    let src_ws = crate::sandbox::workspace_dir(&state.config, &src.id);
    std::fs::create_dir_all(src_ws.join("notes")).unwrap();
    std::fs::write(src_ws.join("notes/plan.md"), "workspace notes\n").unwrap();
    std::fs::write(src_ws.join("tool.py"), "print('hi')\n").unwrap();
    // Old intents/approvals must not be copied.
    state
        .db
        .save_intent(&Intent {
            id: "intent_old".into(),
            run_id: src.id.clone(),
            title: "old".into(),
            description: String::new(),
            status: IntentStatus::Done,
            priority: 0,
            sequence: 1,
            created_at: now.clone(),
            kind: Some("tool".into()),
            ..Default::default()
        })
        .unwrap();

    let _ = state.update_run(&src.id, |r| {
        r.status = RunStatus::Completed;
        r.finished_at = Some(now.clone());
        r.summary = Some("source finished".into());
    });

    let forked = supervisor::fork(&state, &src.id).await.unwrap();
    assert_ne!(forked.id, src.id);
    assert_eq!(forked.status, RunStatus::Queued, "fork is persisted but not started");
    assert_eq!(forked.parent_run_id.as_deref(), Some(src.id.as_str()));
    assert_eq!(forked.kind, RunKind::Autonomous);
    assert_eq!(forked.goal, src.goal);
    assert_eq!(forked.subnet_tenant.as_deref(), Some(forked.id.as_str()));
    assert!(forked.subnet_planner_id.is_none(), "fresh planner tree");
    assert!(forked.started_at.is_none() && forked.finished_at.is_none() && forked.tokens_used == 0);
    assert_eq!(forked.worker_count, src.worker_count);
    assert_eq!(forked.max_rounds, src.max_rounds);
    assert!(
        forked.worker_budget_unbounded,
        "worker-budget mode is copied to the fork"
    );

    // Goals copied with remapped ids/parents and preserved status/evidence.
    let goals = state.db.list_goals(&forked.id).unwrap();
    assert_eq!(goals.len(), 2, "root + child goal copied: {goals:#?}");
    let froot = goals.iter().find(|g| g.parent_id.is_none()).unwrap();
    let fchild = goals.iter().find(|g| g.parent_id.is_some()).unwrap();
    assert_ne!(froot.id, root.id);
    assert_eq!(fchild.parent_id.as_deref(), Some(froot.id.as_str()));
    assert_eq!(fchild.status, GoalStatus::Proven);
    assert_eq!(fchild.finding_id.as_deref(), Some("find_src"));
    assert_eq!(fchild.evidence_ids, vec!["ev_src".to_string()]);
    assert_eq!(fchild.close_reason.as_deref(), Some("proven in source run"));
    assert!(fchild.closing_intent_id.is_none());

    // Constraints + facts copied with new ids/run; old intent/agent refs dropped.
    let constraints = state.db.list_constraints(&forked.id).unwrap();
    assert!(constraints.iter().any(|c| c.text == "Do not touch other hosts." && c.kind == "deny"));
    let facts = state.db.list_facts(&forked.id).unwrap();
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0].run_id, forked.id);
    assert_eq!(facts[0].goal_id.as_deref(), Some(fchild.id.as_str()), "goal id remapped");
    assert!(facts[0].intent_id.is_none() && facts[0].agent_id.is_none());
    assert_eq!(facts[0].evidence_ids, vec!["ev_src".to_string()]);
    // No intents/approvals/subnet agents copied.
    assert!(state.db.list_intents(&forked.id).unwrap().is_empty());
    assert!(state.db.list_approvals(&forked.id).unwrap().is_empty());
    assert!(state.db.list_subnet_agents(&forked.id).unwrap().is_empty());

    // Workspace copied.
    let dst_ws = crate::sandbox::workspace_dir(&state.config, &forked.id);
    assert_eq!(std::fs::read_to_string(dst_ws.join("notes/plan.md")).unwrap(), "workspace notes\n");
    assert_eq!(std::fs::read_to_string(dst_ws.join("tool.py")).unwrap(), "print('hi')\n");

    // Source run untouched.
    let src_after = state.db.get_run(&src.id).unwrap().unwrap();
    assert_eq!(src_after.status, RunStatus::Completed);
    assert_eq!(state.db.list_goals(&src.id).unwrap().len(), 2);

    // Forking a non-autonomous run is rejected.
    let vec_run = Run {
        id: "run_vec_fork".into(),
        goal: "vector".into(),
        kind: RunKind::Vector,
        ..Default::default()
    };
    state.db.save_run(&vec_run).unwrap();
    assert!(supervisor::fork(&state, "run_vec_fork").await.is_err());
    assert!(supervisor::fork(&state, "run_missing").await.is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Real-bridge smoke (gated): real workbench binary + real `agent-mcp` bridge
// + real workbench tool handlers; mock LLM only drives the goals agent.
// Run: LOOPHOLE_REAL_BRIDGE_TESTS=1 RUSTC_WRAPPER= cargo test --lib \
//        subnet::tests::real_bridge_goal_decomposition -- --nocapture
// Requires target/debug/freenet-loophole (cargo build --bin freenet-loophole).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn real_bridge_goal_decomposition() {
    if std::env::var("LOOPHOLE_REAL_BRIDGE_TESTS").ok().as_deref() != Some("1") {
        skip("set LOOPHOLE_REAL_BRIDGE_TESTS=1 to run the real-bridge smoke");
        return;
    }
    if !have_subnet() {
        skip("subnet binary missing");
        return;
    }
    let workbench_bin = manifest_dir().join("target/debug/freenet-loophole");
    if !workbench_bin.is_file() {
        skip("workbench binary target/debug/freenet-loophole missing (cargo build --bin freenet-loophole)");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");
    std::env::set_var("LOOPHOLE_WRAPUP_GRACE_MS", "300");

    let llm = start_mock_llm().await;
    llm.goals_only.store(true, Ordering::SeqCst);
    let (cfg, dir) = temp_config("realbridge", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    // The real workbench router: real /api/agent/tool* handlers (m1b), real
    // /api/agent-hooks/pre-tool policy route (this module), real server routes.
    let wb = serve_at(&bind, crate::server::router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Real bridge commands: `<workbench-bin> agent-mcp --role control|tools`.
    let mut opts = HclOptions::from_state(&state);
    opts.exe = workbench_bin.display().to_string();
    sidecar::start_with_options(&state, opts).await.expect("sidecar start with real bridge");
    let hub = sidecar::client(&state).await.unwrap();
    let nodes = hub.list_nodes().await.unwrap();
    let local = nodes.iter().find(|n| n.name == "local").unwrap();
    assert!(local.configured && local.errors.is_empty(), "real bridge MCP servers must connect: {:?}", local.errors);
    assert_eq!(local.mcps.len(), 2);

    let run = crate::pipeline::create_run(&state, autonomous_request("Confirm the target contract is exploitable and map its state")).unwrap();
    crate::pipeline::start_run(state.clone(), run.id.clone()).await.unwrap();

    // Wait until the real goals agent proposed goals through the real handlers.
    let proposed = wait_until(Duration::from_secs(60), || {
        let state = state.clone();
        let id = run.id.clone();
        async move {
            state
                .db
                .list_goals(&id)
                .map(|gs| gs.iter().filter(|g| g.source != "operator").count() >= 2)
                .unwrap_or(false)
        }
    })
    .await;
    if !proposed {
        let goals = state.db.list_goals(&run.id).unwrap_or_default();
        let calls = state.db.list_tool_calls(&run.id).unwrap_or_default();
        let agents = state.db.list_subnet_agents(&run.id).unwrap_or_default();
        let tail = sidecar::log_tail(&sidecar::log_path(&state), 40);
        panic!("real bridge did not propose goals: goals={goals:#?}\nagents={agents:#?}\ncalls={calls:#?}\nlog:\n{tail}");
    }
    // Supervisor mirrors the goals agent row with role=goals.
    let mirrored = wait_until(Duration::from_secs(10), || {
        let state = state.clone();
        let id = run.id.clone();
        async move {
            state
                .db
                .list_subnet_agents(&id)
                .map(|rows| rows.iter().any(|r| r.role == "goals"))
                .unwrap_or(false)
        }
    })
    .await;
    assert!(mirrored, "goals agent mirrored into subnet_agents");

    // Cancel promptly (the mock planner only holds).
    let msg = supervisor::cancel(&state, &run.id).await.unwrap();
    assert_eq!(msg, "cancelled");
    let after = state.db.get_run(&run.id).unwrap().unwrap();
    assert_eq!(after.status, RunStatus::Cancelled);

    // Real handlers wrote goals/constraint/tool_calls with prefixed tool names.
    let goals = state.db.list_goals(&run.id).unwrap();
    assert!(goals.iter().filter(|g| g.source == "agent" || g.source == "planner").count() >= 2, "{goals:#?}");
    let constraints = state.db.list_constraints(&run.id).unwrap();
    assert!(constraints.iter().any(|c| c.source == "agent"), "real constraint_add wrote a constraint: {constraints:#?}");
    let calls = state.db.list_tool_calls(&run.id).unwrap();
    for wanted in ["control.run_context", "control.goal_add", "control.constraint_add"] {
        assert!(
            calls.iter().any(|c| c.tool == wanted && c.status == ToolCallStatus::Ok),
            "real tool call {wanted} recorded: {:?}",
            calls.iter().map(|c| (c.tool.clone(), c.status)).collect::<Vec<_>>()
        );
    }
    // Every recorded call carries the real bridge's call_id and caller identity.
    for c in calls.iter().filter(|c| c.tool.starts_with("control.")) {
        assert!(!c.subnet_agent_id.is_empty(), "tool call has caller agent: {c:?}");
        assert!(!c.call_id.is_empty(), "tool call has call id: {c:?}");
    }
    // The policy hook ran on every real bridge tool call (allow outcomes).
    let events = state.db.list_subnet_events(&run.id, 0, 5000).unwrap();
    assert!(events.iter().any(|e| e.event_json.get("type").and_then(Value::as_str) == Some("hook_done")), "hook outcomes mirrored");
    assert!(events.iter().any(|e| e.event_json.get("type").and_then(Value::as_str) == Some("tool_result")), "tool results mirrored");
    // No approvals were needed for goal decomposition.
    assert!(state.db.list_approvals(&run.id).unwrap().iter().all(|a| a.status != ApprovalStatus::Pending));

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// v1 restart recovery: reattach when the sidecar hub DB still has the run's
// agents (simulated clean restart: first process proposes goals without a
// supervisor, sidecar stops, a fresh AppState reopens the same data dir and
// hub.db, `resume_active_runs` reattaches and the run continues to Completed).
// ---------------------------------------------------------------------------

#[test]
fn planner_and_goals_prompts_enforce_operator_target_first() {
    let (cfg, dir) = temp_config("target-first", "http://127.0.0.1:1/v1");
    let state = AppState::new(cfg).unwrap();
    seed_testnet_and_instance(&state, "tn_tf", "inst_tf");
    let run = Run {
        id: "run_tf".into(),
        goal: "audit and exploit https://github.com/scobru/freehole".into(),
        status: RunStatus::Running,
        kind: RunKind::Autonomous,
        planner: "subnet".into(),
        subnet_planner_id: Some("planner-1".into()),
        subnet_tenant: Some("run_tf".into()),
        target_testnet_id: Some("tn_tf".into()),
        goal_mode: Some("operator".into()),
        network_default: Some("lab+web".into()),
        created_at: now_iso(),
        started_at: Some(now_iso()),
        ..Default::default()
    };
    state.db.save_run(&run).unwrap();
    // Context: operator-target-first rules, external-target intake instructions and the
    // "pre-existing lab fixtures are NOT the target" label on deployed instances.
    let ctx = supervisor::build_context_text(&state, &run);
    assert!(ctx.contains("## Operator target first (critical)"), "{ctx}");
    assert!(ctx.contains("Do NOT substitute the built-in Calliope/Radica oracle catalog"));
    assert!(ctx.contains("github.com"));
    assert!(ctx.contains("PRE-EXISTING lab fixtures"));
    assert!(ctx.contains("https://github.com/scobru/freehole"));
    assert!(
        ctx.contains("most bundled skills and ALL oracle vectors target the Calliope/Radica"),
        "skills section must warn that catalog skills are not the default target"
    );
    // Planner prompt: target check before catalog intents + reverse worker for intake.
    let planner_prompt = supervisor::build_planner_prompt(&state, &run, &[]).unwrap();
    assert!(planner_prompt.contains("TARGET CHECK before adding any intent"));
    assert!(planner_prompt.contains("target intake for THAT target"));
    assert!(planner_prompt.contains("Operator target first"));
    assert!(planner_prompt.contains("git clone"));
    // Goals prompt: subgoals must serve the operator target (autonomous mode).
    let goals_prompt = supervisor::build_goals_prompt(&state, &run).unwrap();
    assert!(goals_prompt.contains("Operator target first"));
    assert!(goals_prompt.contains("must serve the operator goal's named target"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn restart_recovery_reattaches_when_sidecar_has_agents() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");
    std::env::set_var("LOOPHOLE_WRAPUP_GRACE_MS", "300");

    let llm = start_mock_llm().await;
    let (cfg, dir) = temp_config("reattach", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();

    // ---- first workbench process ----------------------------------------
    let state_a = AppState::new(cfg.clone()).unwrap();
    let wb_a = serve_at(&bind, test_workbench_router(state_a.clone())).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    sidecar::start_with_options(&state_a, test_hcl_options(&state_a)).await.expect("sidecar start (first)");
    let run = crate::pipeline::create_run(&state_a, autonomous_request("Reattach recovery run")).unwrap();
    let _ = state_a.update_run(&run.id, |r| {
        r.status = RunStatus::Planning;
        r.started_at = Some(now_iso());
    });
    // Spawn the goals agent directly, as a supervisor would have before the
    // crash (no supervisor task exists in this first process).
    let run_now = state_a.db.get_run(&run.id).unwrap().unwrap();
    let prompt = supervisor::build_goals_prompt(&state_a, &run_now).unwrap();
    let hub_a = sidecar::client(&state_a).await.unwrap();
    let sp = hub_a.spawn("goals", &prompt, Some(&run.id)).await.unwrap();
    state_a
        .db
        .save_subnet_agent(&SubnetAgent {
            agent_id: sp.id.clone(),
            run_id: run.id.clone(),
            type_name: sp.ty.clone(),
            role: "goals".into(),
            mixture: Some("goals".into()),
            status: "pending".into(),
            created_at: now_iso(),
            ..Default::default()
        })
        .unwrap();
    let proposed = wait_until(Duration::from_secs(30), || {
        let state = state_a.clone();
        let id = run.id.clone();
        async move {
            state
                .db
                .list_goals(&id)
                .map(|gs| gs.iter().filter(|g| g.source != "operator").count() >= 2)
                .unwrap_or(false)
        }
    })
    .await;
    assert!(proposed, "goals agent (first process) should propose goals through the real handlers");

    // ---- simulate the workbench restart ---------------------------------
    // No supervisor marked the run terminal; the sidecar stops, releasing the
    // hub DB. A fresh process opens the same data dir/subnet dir.
    stop(&state_a).await;
    wb_a.abort();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let state_b = AppState::new(cfg.clone()).unwrap();
    let wb_b = serve_at(&bind, test_workbench_router(state_b.clone())).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    sidecar::start_with_options(&state_b, test_hcl_options(&state_b)).await.expect("sidecar start (restart)");
    let hub_b = sidecar::client(&state_b).await.unwrap();
    let persisted = hub_b.list_agents().await.unwrap();
    assert!(
        persisted.iter().any(|a| a.tenant.as_deref() == Some(run.id.as_str())),
        "hub.db should persist the run's goals agent across a restart: {persisted:#?}"
    );

    // Reattach: the supervisor adopts the existing goals agent, validates the
    // goal tree, spawns the planner and drives the run to completion.
    supervisor::resume_active_runs(&state_b).await;
    let attached = wait_until(Duration::from_secs(30), || {
        let state = state_b.clone();
        let id = run.id.clone();
        async move {
            supervisor::is_supervised(&id)
                && state
                    .db
                    .list_subnet_agents(&id)
                    .map(|rows| rows.iter().any(|r| r.role == "planner"))
                    .unwrap_or(false)
        }
    })
    .await;
    if !attached {
        let agents = state_b.db.list_subnet_agents(&run.id).unwrap_or_default();
        let tail = sidecar::log_tail(&sidecar::log_path(&state_b), 40);
        panic!("reattached supervisor did not spawn the planner: agents={agents:#?}\nlog:\n{tail}");
    }

    // Let the reattached run finish (approving any pending approval).
    let deadline = Instant::now() + Duration::from_secs(90);
    let final_run = loop {
        for a in state_b
            .db
            .list_approvals(&run.id)
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a.status == ApprovalStatus::Pending)
        {
            let _ = supervisor::decide_approval(&state_b, &run.id, &a.id, true, Some("approved by reattach test")).await;
        }
        let cur = state_b.db.get_run(&run.id).unwrap().unwrap();
        if cur.status.is_terminal() {
            break cur;
        }
        if Instant::now() > deadline {
            let agents = state_b.db.list_subnet_agents(&run.id).unwrap_or_default();
            let goals = state_b.db.list_goals(&run.id).unwrap_or_default();
            let intents = state_b.db.list_intents(&run.id).unwrap_or_default();
            let approvals = state_b.db.list_approvals(&run.id).unwrap_or_default();
            let tail = sidecar::log_tail(&sidecar::log_path(&state_b), 50);
            panic!("reattached run did not finish: run={cur:#?}\nagents={agents:#?}\ngoals={goals:#?}\nintents={intents:#?}\napprovals={approvals:#?}\nlog:\n{tail}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(final_run.status, RunStatus::Completed, "reattached run should complete: error={:?}", final_run.error);
    let goals = state_b.db.list_goals(&run.id).unwrap();
    assert_eq!(goals.len(), 3, "root + 2 goals from the first process: {goals:#?}");
    assert!(goals.iter().all(|g| g.status == GoalStatus::Proven));
    // Only one goals agent exists (it was adopted, not re-spawned).
    let agents = state_b.db.list_subnet_agents(&run.id).unwrap();
    assert_eq!(agents.iter().filter(|a| a.role == "goals").count(), 1, "goals agent adopted: {agents:#?}");
    assert_eq!(agents.iter().filter(|a| a.role == "planner").count(), 1);

    llm.handle.abort();
    wb_b.abort();
    stop(&state_b).await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// "Add tokens to this run": active-run top-up + resume after a token-budget failure
// ---------------------------------------------------------------------------

#[test]
fn token_grant_helpers() {
    let mut run = Run {
        token_budget: 1_000,
        ..Default::default()
    };
    assert_eq!(run_budget_after_grant(&run, 5_000_000), 5_001_000);
    // Saturates at u32::MAX rather than wrapping.
    run.token_budget = u32::MAX;
    assert_eq!(run_budget_after_grant(&run, 5_000_000), u32::MAX);
    // An unlimited run-level budget stays unlimited (the grant is carried by the agent tree).
    run.token_budget = 0;
    assert_eq!(run_budget_after_grant(&run, 5_000_000), 0);
    // A run that overshot its cap gets the full grant as *headroom* from what it already used:
    // old cap 200, used 50,238, +50,000 => 100,238 (50,000 left), not 50,200 (still over).
    run.token_budget = 200;
    run.tokens_used = 50_238;
    assert_eq!(run_budget_after_grant(&run, 50_000), 100_238);
    assert_eq!(run_budget_after_grant(&run, 5_000_000), 5_050_238);
    // ...while a run still inside its cap keeps its unused headroom plus the grant.
    run.token_budget = 1_000;
    run.tokens_used = 300;
    assert_eq!(run_budget_after_grant(&run, 5_000_000), 5_001_000);

    let mut failed = Run {
        status: RunStatus::Failed,
        error: Some(
            "planner agent 000b97cf failed: token budget exhausted (8049023 used or reserved for children)"
                .into(),
        ),
        ..Default::default()
    };
    assert!(is_token_budget_failure(&failed));
    failed.summary = Some("limit exhausted: token budget exhausted (120 > 50)".into());
    failed.error = None;
    assert!(is_token_budget_failure(&failed));
    // A non-token limit (tool calls, wall clock, max agents) is not a token-budget failure.
    failed.error = Some("tool-call budget exhausted (121 > 120)".into());
    failed.summary = None;
    assert!(!is_token_budget_failure(&failed));
    failed.error = Some("wall-clock budget exhausted (125s > 120s)".into());
    assert!(!is_token_budget_failure(&failed));
    // Only failed runs can be resumed; an active run that merely mentions tokens is not.
    let mut active = failed.clone();
    active.status = RunStatus::Running;
    assert!(!is_token_budget_failure(&active));
}

// ---------------------------------------------------------------------------
// "Extend wall clock": active-run extension + resume after a wall-clock failure
// ---------------------------------------------------------------------------

#[test]
fn wall_grant_helpers() {
    let now = chrono::Utc::now();
    let started = (now - chrono::Duration::seconds(38_175)).to_rfc3339();
    let mut run = Run {
        max_wall_secs: 28_800,
        started_at: Some(started),
        ..Default::default()
    };
    let elapsed = run_wall_elapsed_secs(&run);
    assert!((38_175..38_200).contains(&elapsed), "elapsed={elapsed}");
    // Overran the old cap (38175 > 28800): +1h adds its full hour of headroom from now.
    assert_eq!(run_wall_after_grant(&run, 38_175, 3_600), 41_775);
    // Inside the cap (3600 < 28800): unused headroom is kept plus the grant.
    assert_eq!(run_wall_after_grant(&run, 3_600, 3_600), 32_400);
    // The grant starts from the actual elapsed time when that is past the cap (e.g. the run
    // failed a while ago and is only now being resumed).
    assert_eq!(run_wall_after_grant(&run, 45_000, 3_600), 48_600);
    // Unlimited budget stays unlimited.
    run.max_wall_secs = 0;
    assert_eq!(run_wall_after_grant(&run, 1_000, 3_600), 0);
    // Saturates at the total cap rather than overflowing.
    run.max_wall_secs = MAX_WALL_SECS_TOTAL - 10;
    assert_eq!(run_wall_after_grant(&run, 0, 3_600), MAX_WALL_SECS_TOTAL);
    // No started_at → no elapsed time (0).
    assert_eq!(run_wall_elapsed_secs(&Run::default()), 0);
    assert_eq!(fmt_wall_secs(3_600), "1h");
    assert_eq!(fmt_wall_secs(38_175), "10h 36m");
    assert_eq!(fmt_wall_secs(86_400), "1d");
    assert_eq!(fmt_wall_secs(540), "9m");
    assert_eq!(fmt_wall_secs(30), "30s");

    let mut failed = Run {
        status: RunStatus::Failed,
        error: Some("wall-clock budget exhausted (38175s > 28800s)".into()),
        ..Default::default()
    };
    assert!(is_wall_clock_failure(&failed));
    failed.summary = Some("limit exhausted: wall-clock budget exhausted (38175s > 28800s)".into());
    failed.error = None;
    assert!(is_wall_clock_failure(&failed));
    // Token failures are not wall-clock failures.
    failed.error =
        Some("planner agent failed: token budget exhausted (69056457 used or reserved for children)".into());
    failed.summary = None;
    assert!(!is_wall_clock_failure(&failed));
    // Only failed runs can be resumed by a wall-clock extension.
    let mut active = failed.clone();
    active.status = RunStatus::Running;
    active.error = Some("wall-clock budget exhausted (125s > 120s)".into());
    assert!(!is_wall_clock_failure(&active));
    // A failure with no error/summary text is not a wall-clock failure.
    assert!(!is_wall_clock_failure(&Run {
        status: RunStatus::Failed,
        ..Default::default()
    }));
}

#[tokio::test]
async fn grant_wall_rejects_runs_it_cannot_resume() {
    let (cfg, dir) = temp_config("wall-reject", "http://127.0.0.1:9/v1");
    let state = AppState::new(cfg).unwrap();
    let mk = |id: &str, status: RunStatus, kind: RunKind, err: Option<&str>, wall: u64| Run {
        id: id.into(),
        goal: "wall reject test".into(),
        status,
        kind,
        error: err.map(ToString::to_string),
        max_wall_secs: wall,
        created_at: now_iso(),
        ..Default::default()
    };
    for run in [
        mk(
            "run_wall_tok",
            RunStatus::Failed,
            RunKind::Autonomous,
            Some("planner agent x failed: token budget exhausted (120 > 50)"),
            28_800,
        ),
        mk("run_wall_done", RunStatus::Completed, RunKind::Autonomous, None, 28_800),
        mk("run_wall_cancel", RunStatus::Cancelled, RunKind::Autonomous, None, 28_800),
        mk("run_wall_unlimited", RunStatus::Running, RunKind::Autonomous, None, 0),
        mk(
            "run_wall_vec",
            RunStatus::Failed,
            RunKind::Vector,
            Some("wall-clock budget exhausted (10s > 5s)"),
            5,
        ),
    ] {
        state.db.save_run(&run).unwrap();
    }
    // Failed on a non-wall-clock limit: cannot be resumed by extending the wall.
    let e = grant_run_wall(&state, "run_wall_tok", 3_600).await.unwrap_err().to_string();
    assert!(e.contains("non-wall-clock"), "err={e}");
    assert!(e.contains("token budget"), "err={e}");
    // Completed / cancelled runs have nothing to extend.
    assert!(grant_run_wall(&state, "run_wall_done", 3_600)
        .await
        .unwrap_err()
        .to_string()
        .contains("completed"));
    assert!(grant_run_wall(&state, "run_wall_cancel", 3_600)
        .await
        .unwrap_err()
        .to_string()
        .contains("cancelled"));
    // Unlimited wall budget: nothing to extend.
    assert!(grant_run_wall(&state, "run_wall_unlimited", 3_600)
        .await
        .unwrap_err()
        .to_string()
        .contains("unlimited"));
    // Failed vector run: only autonomous runs can be resumed by a wall extension.
    assert!(grant_run_wall(&state, "run_wall_vec", 3_600)
        .await
        .unwrap_err()
        .to_string()
        .contains("only autonomous"));
    // Grant bounds and unknown run.
    assert!(grant_run_wall(&state, "run_wall_tok", 0)
        .await
        .unwrap_err()
        .to_string()
        .contains("greater than 0"));
    assert!(grant_run_wall(&state, "run_wall_tok", MAX_WALL_GRANT_SECS + 1)
        .await
        .unwrap_err()
        .to_string()
        .contains("limited to"));
    assert!(grant_run_wall(&state, "run_missing", 3_600)
        .await
        .unwrap_err()
        .to_string()
        .contains("unknown run"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn grant_wall_extends_an_active_run_in_place() {
    let (cfg, dir) = temp_config("wall-active", "http://127.0.0.1:9/v1");
    let state = AppState::new(cfg).unwrap();
    let started = (chrono::Utc::now() - chrono::Duration::seconds(3_500)).to_rfc3339();
    let run = Run {
        id: "run_wall_active".into(),
        goal: "wall active test".into(),
        status: RunStatus::Running,
        kind: RunKind::Autonomous,
        max_wall_secs: 3_600,
        started_at: Some(started),
        created_at: now_iso(),
        ..Default::default()
    };
    state.db.save_run(&run).unwrap();
    // +1h on a running run: budget grows from max(3600, ~3500) by 3600 → ~7200; no resume needed.
    let res = grant_run_wall(&state, "run_wall_active", 3_600).await.unwrap();
    assert_eq!(res["resumed"], false, "{res}");
    assert_eq!(res["previous_max_wall_secs"], 3_600, "{res}");
    let new_max = res["max_wall_secs"].as_u64().unwrap();
    assert!((7_200..7_220).contains(&new_max), "new_max={new_max} res={res}");
    // Unused headroom (100s) is kept and the full grant adds to it: ~3700s remaining.
    let remaining = res["wall_remaining_secs"].as_u64().unwrap();
    assert!((3_690..=3_700).contains(&remaining), "remaining={remaining}");
    assert_eq!(res["status"], "running", "{res}");
    let row = state.db.get_run("run_wall_active").unwrap().unwrap();
    assert_eq!(row.max_wall_secs, new_max);
    assert_eq!(row.status, RunStatus::Running);
    assert!(row.error.is_none());
    assert!(res["message"].as_str().unwrap().contains("extended wall clock by 1h"), "{res}");

    // A run already past its old cap (e.g. wall overrun but not yet failed) gets full headroom
    // from now: +30m from max(3600, 4000) → 5800.
    let started2 = (chrono::Utc::now() - chrono::Duration::seconds(4_000)).to_rfc3339();
    let run2 = Run {
        id: "run_wall_over".into(),
        goal: "wall over test".into(),
        status: RunStatus::Running,
        kind: RunKind::Autonomous,
        max_wall_secs: 3_600,
        started_at: Some(started2),
        created_at: now_iso(),
        ..Default::default()
    };
    state.db.save_run(&run2).unwrap();
    let res2 = grant_run_wall(&state, "run_wall_over", 1_800).await.unwrap();
    let new_max2 = res2["max_wall_secs"].as_u64().unwrap();
    assert_eq!(new_max2, 5_800, "{res2}");
    assert_eq!(res2["resumed"], false, "{res2}");
    let row2 = state.db.get_run("run_wall_over").unwrap().unwrap();
    assert_eq!(row2.max_wall_secs, 5_800);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn grant_tokens_tops_up_an_active_run() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");
    std::env::set_var("LOOPHOLE_WRAPUP_GRACE_MS", "300");

    let llm = start_mock_llm().await;
    llm.slow.store(true, Ordering::SeqCst); // 250 ms per model call: time to top up while active
    let (cfg, dir) = temp_config("grant-active", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state)).await.expect("sidecar start");

    let mut req = autonomous_request("Confirm the target contract is exploitable and map its state");
    req.token_budget = Some(1_000_000);
    let run = crate::pipeline::create_run(&state, req).unwrap();
    crate::pipeline::start_run(state.clone(), run.id.clone()).await.unwrap();

    // Wait for the planner to exist and still be working.
    let hub = sidecar::client(&state).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(40);
    let planner = loop {
        let agents = hub.list_agents().await.unwrap_or_default();
        if let Some(p) = agents.iter().find(|a| {
            a.tenant.as_deref() == Some(run.id.as_str()) && a.role() == "planner" && !a.is_terminal()
        }) {
            break p.clone();
        }
        assert!(Instant::now() < deadline, "planner never became active");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(planner.budget["max_tokens"], 8_000_000, "default planner budget: {}", planner.budget);

    let res = grant_run_tokens(&state, &run.id, 2_000_000).await.unwrap();
    assert_eq!(res["added"], 2_000_000);
    assert_eq!(res["previous_token_budget"], 1_000_000);
    assert_eq!(res["token_budget"], 3_000_000);
    assert_eq!(res["resumed"], false, "{res}");
    assert_eq!(res["pending_grant"], 0, "{res}");
    assert_eq!(res["agent_grant"]["agent_id"], planner.id, "{res}");
    assert_eq!(res["agent_grant"]["budget_before"], 8_000_000, "{res}");
    assert_eq!(res["agent_grant"]["budget_after"], 10_000_000, "{res}");
    assert!(res["warnings"].as_array().unwrap().is_empty(), "{res}");
    // The live planner's budget grew in the sidecar, and the run row carries the new cap.
    let after = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .find(|a| a.id == planner.id)
        .expect("planner still present");
    assert_eq!(after.budget["max_tokens"], 10_000_000);
    let row = state.db.get_run(&run.id).unwrap().unwrap();
    assert_eq!(row.token_budget, 3_000_000);
    assert_eq!(row.token_grant_pending, 0);
    // The grant is recorded in the run's mirrored agent events and the live run feed.
    let events = state.db.list_events(&run.id, 0, 5000).unwrap();
    assert!(
        events.iter().any(|e| e.kind == "note" && e.message.contains("token grant")),
        "token-grant note missing from run events: {:?}",
        events.iter().filter(|e| e.kind == "note").map(|e| e.message.clone()).collect::<Vec<_>>()
    );
    // Usage still syncs against the new cap (the run was not restarted/killed by the grant).
    assert!(!state.db.get_run(&run.id).unwrap().unwrap().status.is_terminal());

    // End the test quickly: cancel and wait for the supervisor to finalize.
    supervisor::cancel(&state, &run.id).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        let cur = state.db.get_run(&run.id).unwrap().unwrap();
        if cur.status.is_terminal() {
            assert_eq!(cur.status, RunStatus::Cancelled, "error={:?}", cur.error);
            break;
        }
        assert!(Instant::now() < deadline, "cancel did not finish: {cur:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn grant_tokens_tops_up_the_live_goals_agent_and_the_planner() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");
    std::env::set_var("LOOPHOLE_WRAPUP_GRACE_MS", "300");

    let llm = start_mock_llm().await;
    llm.slow.store(true, Ordering::SeqCst); // time to top up while the goals agent is active
    let (cfg, dir) = temp_config("grant-goals", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state)).await.expect("sidecar start");

    let mut req = autonomous_request("Confirm the target contract is exploitable and map its state");
    req.token_budget = Some(9_000_000);
    let run = crate::pipeline::create_run(&state, req).unwrap();
    crate::pipeline::start_run(state.clone(), run.id.clone()).await.unwrap();

    // Wait until the goals agent is actively decomposing (before the planner exists).
    let hub = sidecar::client(&state).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(40);
    let goals = loop {
        let agents = hub.list_agents().await.unwrap_or_default();
        if let Some(g) = agents.iter().find(|a| {
            a.tenant.as_deref() == Some(run.id.as_str())
                && a.role() == "goals"
                && !a.is_terminal()
                && a.phase != "idle"
        }) {
            break g.clone();
        }
        assert!(Instant::now() < deadline, "goals agent never became active");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(
        goals.budget["max_tokens"], 1_000_000,
        "default goals budget (was 150k, too tight for larger decompositions): {}",
        goals.budget
    );

    // A grant during the goals phase tops up the live goals agent immediately and is also
    // queued so the planner spawned after decomposition receives it too.
    let res = grant_run_tokens(&state, &run.id, 500_000).await.unwrap();
    assert_eq!(res["added"], 500_000);
    assert_eq!(res["resumed"], false, "{res}");
    assert_eq!(res["agent_grant"]["agent_id"], goals.id, "{res}");
    assert_eq!(res["agent_grant"]["role"], "goals", "{res}");
    assert_eq!(res["agent_grant"]["budget_before"], 1_000_000, "{res}");
    assert_eq!(res["agent_grant"]["budget_after"], 1_500_000, "{res}");
    assert_eq!(res["pending_grant"], 500_000, "{res}");
    let msg = res["message"].as_str().unwrap_or("");
    assert!(msg.contains("goals budget 1M → 1.50M"), "{msg}");
    assert!(msg.contains("queued for the next planner"), "{msg}");
    let after = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .find(|a| a.id == goals.id)
        .expect("goals agent still present");
    assert_eq!(after.budget["max_tokens"], 1_500_000);
    let row = state.db.get_run(&run.id).unwrap().unwrap();
    assert_eq!(row.token_budget, 9_500_000);
    assert_eq!(row.token_grant_pending, 500_000);

    // When the goals agent finishes, the queued grant reaches the fresh planner (8M + 0.5M);
    // the supervisor then aligns the planner tree to the run's 9.5M budget.
    let deadline = Instant::now() + Duration::from_secs(40);
    let planner = loop {
        let agents = hub.list_agents().await.unwrap_or_default();
        if let Some(p) = agents.iter().find(|a| {
            a.tenant.as_deref() == Some(run.id.as_str())
                && a.role() == "planner"
                && !a.is_terminal()
                && a.budget["max_tokens"] == 9_500_000
        }) {
            break p.clone();
        }
        assert!(
            Instant::now() < deadline,
            "planner never received the queued grant + run-budget alignment: {agents:#?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(planner.budget["max_tokens"], 9_500_000);
    let row = state.db.get_run(&run.id).unwrap().unwrap();
    assert_eq!(row.token_grant_pending, 0, "queued grant consumed by the planner");
    let events = state.db.list_events(&run.id, 0, 5000).unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.kind == "note" && e.message.contains("applied to goals budget")),
        "goals-grant note missing from run events"
    );
    assert!(
        events
            .iter()
            .any(|e| e.kind == "note" && e.message.contains("planner tree budget aligned")),
        "alignment note missing from run events"
    );

    // End the test quickly: cancel and wait for the supervisor to finalize.
    supervisor::cancel(&state, &run.id).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        let cur = state.db.get_run(&run.id).unwrap().unwrap();
        if cur.status.is_terminal() {
            break;
        }
        assert!(Instant::now() < deadline, "cancel did not finish: {cur:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn grant_tokens_resumes_agents_that_failed_on_token_budget() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;

    let llm = start_mock_llm().await;
    let (cfg, dir) = temp_config("grant-resume-agents", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Tiny per-type budgets so a goals agent and a worker both fail on token exhaustion
    // before they can finish. They are spawned as roots of the run (no supervisor here).
    state.db.set_setting("agent_goals_token_budget", "100").unwrap();
    state.db.set_setting("agent_worker_token_budget", "100").unwrap();
    sidecar::start_with_options(&state, test_hcl_options(&state)).await.expect("sidecar start");
    let hub = sidecar::client(&state).await.unwrap();

    let run = crate::pipeline::create_run(&state, autonomous_request("Resume token-limited agents")).unwrap();
    let _ = state.update_run(&run.id, |r| {
        r.status = RunStatus::Running;
        r.started_at = Some(now_iso());
    });
    let goals = hub
        .spawn("goals", "Decompose the run goal into goals and constraints.", Some(&run.id))
        .await
        .unwrap();
    let worker = hub
        .spawn("worker", "Intent intent_resume (oracle): run the oracle vector and report.", Some(&run.id))
        .await
        .unwrap();

    // Wait until both have failed specifically on their token budget (their node runners
    // stay alive; no supervisor is running this test).
    let deadline = Instant::now() + Duration::from_secs(40);
    let mut last_agents: Vec<AgentSummary> = Vec::new();
    let (g0, w0) = loop {
        let agents = hub.list_agents().await.unwrap_or_default();
        last_agents = agents.clone();
        let g = agents.iter().find(|a| a.id == goals.id).cloned();
        let w = agents.iter().find(|a| a.id == worker.id).cloned();
        let failed = |a: &AgentSummary| {
            a.phase == "failed"
                && a.error
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains("token budget")
        };
        if let (Some(g), Some(w)) = (g, w) {
            if failed(&g) && failed(&w) {
                break (g, w);
            }
        }
        assert!(
            Instant::now() < deadline,
            "goals and worker never failed on their 100-token budgets: {last_agents:#?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(g0.budget["max_tokens"], 100, "goals budget: {g0:#?}");
    assert_eq!(w0.budget["max_tokens"], 100, "worker budget: {w0:#?}");
    assert!(
        g0.node.is_some() && w0.node.is_some(),
        "failed agents keep their node runners: {g0:#?} {w0:#?}"
    );

    let grant = 5_000_000u64;
    let res = grant_run_tokens(&state, &run.id, grant).await.unwrap();
    assert_eq!(res["added"], grant);
    assert_eq!(res["resumed"], false, "{res}");
    assert_eq!(res["pending_grant"], grant, "also queued for a future planner: {res}");
    assert!(res["agent_grant"].is_null(), "no live planner/goals to top up: {res}");
    assert_eq!(res["resumed_agent_count"], 2, "{res}");
    assert_eq!(res["resumed_agents"].as_array().unwrap().len(), 2, "{res}");
    let resumed = res["resumed_agents"].as_array().unwrap();
    let roles: Vec<&str> = resumed.iter().filter_map(|a| a["role"].as_str()).collect();
    assert!(roles.contains(&"goals") && roles.contains(&"worker"), "{res}");
    for a in resumed {
        assert_eq!(a["budget_before"], 100, "{a}");
        assert_eq!(a["budget_after"], 100 + grant, "{a}");
        assert!(
            a["error_before"].as_str().unwrap_or("").contains("token budget"),
            "{a}"
        );
    }
    let msg = res["message"].as_str().unwrap_or("");
    assert!(msg.contains("2 token-limited agents"), "{msg}");
    assert!(msg.contains("goals") && msg.contains("worker"), "{msg}");
    let row = state.db.get_run(&run.id).unwrap().unwrap();
    assert_eq!(row.token_budget, 9_000_000 + grant as u32);
    assert_eq!(row.token_grant_pending, grant);

    // Both agents are resumed in place with the new budget and continue from where they
    // failed (they finish their scripted turns and leave `failed`).
    let deadline = Instant::now() + Duration::from_secs(40);
    let (g1, w1) = loop {
        let agents = hub.list_agents().await.unwrap_or_default();
        let g = agents.iter().find(|a| a.id == goals.id).cloned();
        let w = agents.iter().find(|a| a.id == worker.id).cloned();
        let ok = |a: &AgentSummary| a.phase != "failed" && a.budget["max_tokens"] == 100 + grant;
        if let (Some(g), Some(w)) = (g, w) {
            if ok(&g) && ok(&w) {
                break (g, w);
            }
        }
        assert!(
            Instant::now() < deadline,
            "both token-limited agents should be running again with the grant"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_ne!(g1.phase, "failed", "{g1:#?}");
    assert_ne!(w1.phase, "failed", "{w1:#?}");
    let events = state.db.list_events(&run.id, 0, 5000).unwrap();
    for id in [&goals.id, &worker.id] {
        assert!(
            events.iter().any(|e| {
                e.agent_id.as_str() == id.as_str()
                    && e.kind == "note"
                    && e.message.contains("resuming after token-budget failure")
            }),
            "resume note missing for {id}"
        );
    }

    // No supervisor runs in this test; stop the sidecar and clean up.
    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn token_budget_overrun_freezes_tree_and_grant_unfreezes_same_agents() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");

    let llm = start_mock_llm().await;
    let (cfg, dir) = temp_config("freeze-token", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state))
        .await
        .expect("sidecar start");

    // 50 tokens: the goals agent's first (120-token) model call overshoots the run-level cap.
    let mut req = autonomous_request("Confirm the target contract is exploitable and map its state");
    req.token_budget = Some(50);
    let run = crate::pipeline::create_run(&state, req).unwrap();
    crate::pipeline::start_run(state.clone(), run.id.clone()).await.unwrap();

    let frozen_run = wait_for_frozen(&state, &run.id, Duration::from_secs(60)).await;
    assert!(!frozen_run.status.is_terminal(), "{frozen_run:?}");
    assert!(
        matches!(frozen_run.status, RunStatus::Planning | RunStatus::Running),
        "frozen run keeps an active status: {:?}",
        frozen_run.status
    );
    assert!(frozen_run.error.is_none(), "freeze must not set an error: {frozen_run:?}");
    assert!(frozen_run.finished_at.is_none(), "freeze must not finish the run: {frozen_run:?}");
    assert!(
        frozen_run.freeze_reason.as_deref().unwrap_or("").contains("token budget"),
        "freeze_reason={:?}",
        frozen_run.freeze_reason
    );
    assert!(frozen_run.frozen_at.is_some());

    let hub = sidecar::client(&state).await.unwrap();
    let frozen_agents = wait_for_paused_agents(&hub, &run.id, Duration::from_secs(15)).await;
    assert!(
        frozen_agents.iter().all(|a| a.phase != "failed" && a.phase != "cancelled"),
        "freeze must pause agents, not fail/cancel them: {:?}",
        frozen_agents
            .iter()
            .map(|a| (a.id.clone(), a.role(), a.phase.clone(), a.pause.clone(), a.error.clone()))
            .collect::<Vec<_>>()
    );
    let live: Vec<&AgentSummary> = frozen_agents.iter().filter(|a| !a.is_terminal()).collect();
    assert!(!live.is_empty(), "expected at least one paused live agent: {frozen_agents:#?}");
    assert!(
        live.iter().all(|a| a.pause.as_deref() == Some("quick")),
        "freeze uses quick pause: {:?}",
        live.iter().map(|a| (&a.id, &a.pause)).collect::<Vec<_>>()
    );
    let planner_before: Vec<String> = frozen_agents
        .iter()
        .filter(|a| a.role() == "planner")
        .map(|a| a.id.clone())
        .collect();
    let goals_before: Vec<String> = frozen_agents
        .iter()
        .filter(|a| a.role() == "goals")
        .map(|a| a.id.clone())
        .collect();
    let open_intents_before: Vec<Intent> = state
        .db
        .list_intents(&run.id)
        .unwrap()
        .into_iter()
        .filter(|i| matches!(i.status, IntentStatus::Pending | IntentStatus::Running))
        .collect();

    // Without a grant the run stays frozen (not failed/cancelled) and paused.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let still = state.db.get_run(&run.id).unwrap().unwrap();
    assert!(still.frozen && !still.status.is_terminal(), "frozen run must wait for a grant: {still:?}");
    let still_agents = hub.list_agents().await.unwrap();
    assert!(
        still_agents
            .iter()
            .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()) && !a.is_terminal())
            .all(|a| a.pause.is_some()),
        "agents stay paused while frozen"
    );

    // "Add tokens" clears the overrun; the same agents resume automatically (no fresh planner,
    // no manual resume, no closed intents).
    let grant = 5_000_000u64;
    let res = grant_run_tokens(&state, &run.id, grant).await.unwrap();
    assert_eq!(res["frozen_before"], true, "{res}");
    assert_eq!(res["resumed"], false, "a frozen run is not revived with a fresh planner: {res}");
    assert!(
        res["message"].as_str().unwrap_or("").contains("resume automatically"),
        "message={:?}",
        res["message"]
    );

    let mut saw_unfrozen_before_completion = false;
    let deadline = Instant::now() + Duration::from_secs(120);
    let final_run = loop {
        let approvals = state.db.list_approvals(&run.id).unwrap();
        for a in approvals.iter().filter(|a| a.status == ApprovalStatus::Pending) {
            let _ = supervisor::decide_approval(&state, &run.id, &a.id, true, Some("approved by integration test")).await;
        }
        let cur = state.db.get_run(&run.id).unwrap().unwrap();
        if !cur.frozen && !cur.status.is_terminal() {
            saw_unfrozen_before_completion = true;
        }
        if cur.status.is_terminal() {
            break cur;
        }
        if Instant::now() > deadline {
            let agents = state.db.list_subnet_agents(&run.id).unwrap_or_default();
            let evs: Vec<String> = state
                .db
                .list_events(&run.id, 0, 5000)
                .unwrap_or_default()
                .iter()
                .filter(|e| e.kind == "note")
                .map(|e| e.message.clone())
                .collect();
            let tail = sidecar::log_tail(&sidecar::log_path(&state), 40);
            panic!(
                "frozen run did not finish after grant: frozen={} reason={:?} status={:?} error={:?} agents={agents:#?} notes={evs:?}\nlog tail:\n{tail}",
                cur.frozen, cur.freeze_reason, cur.status, cur.error
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(
        saw_unfrozen_before_completion,
        "run must visibly unfreeze before completing: {final_run:?}"
    );
    assert_eq!(
        final_run.status,
        RunStatus::Completed,
        "error={:?} summary={:?}",
        final_run.error,
        final_run.summary
    );
    assert!(!final_run.frozen);
    assert!(final_run.freeze_reason.is_none() && final_run.frozen_at.is_none());
    assert!(final_run.tokens_used > 50, "usage went past the old cap: {}", final_run.tokens_used);

    // The same tree continued: no agent was cancelled/failed, the existing goals/planner ids
    // were kept, and at most one planner exists.
    let agents_after: Vec<AgentSummary> = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()))
        .collect();
    assert!(
        agents_after.iter().all(|a| a.phase != "cancelled"),
        "no agent may be cancelled by the freeze/unfreeze: {:?}",
        agents_after
            .iter()
            .map(|a| (a.id.clone(), a.role(), a.phase.clone(), a.pause.clone()))
            .collect::<Vec<_>>()
    );
    let planners_after: Vec<String> = agents_after
        .iter()
        .filter(|a| a.role() == "planner")
        .map(|a| a.id.clone())
        .collect();
    if planner_before.is_empty() {
        assert_eq!(planners_after.len(), 1, "one planner spawned after goals unfroze: {planners_after:?}");
    } else {
        assert_eq!(planners_after, planner_before, "the same planner resumed after unfreeze");
    }
    for gid in &goals_before {
        assert!(
            agents_after.iter().any(|a| &a.id == gid),
            "goals agent {gid} must be kept (not cancelled): {agents_after:#?}"
        );
    }

    // Notes record both transitions; open intents from before the freeze were not closed by
    // the freeze, and every intent finished done by completion.
    let evs = state.db.list_events(&run.id, 0, 5000).unwrap();
    let notes: Vec<&str> = evs.iter().filter(|e| e.kind == "note").map(|e| e.message.as_str()).collect();
    assert!(
        notes.iter().any(|m| m.contains("run frozen:") && m.contains("token budget") && m.contains("not cancelled")),
        "freeze note missing: {notes:?}"
    );
    assert!(
        notes.iter().any(|m| m.contains("run unfrozen:") && m.contains("resumed automatically")),
        "unfreeze note missing: {notes:?}"
    );
    for i in &open_intents_before {
        let after = state.db.get_intent(&i.id).unwrap().unwrap();
        assert!(
            !matches!(after.status, IntentStatus::Failed | IntentStatus::Skipped) || i.status == IntentStatus::Failed,
            "freeze/unfreeze closed an open intent: {i:?} -> {after:?}"
        );
    }
    let intents = state.db.list_intents(&run.id).unwrap();
    assert!(
        intents.iter().all(|i| i.status == IntentStatus::Done),
        "all intents done after unfreeze and completion: {:?}",
        intents.iter().map(|i| (&i.id, i.status, &i.error)).collect::<Vec<_>>()
    );
    let findings = state.db.list_findings_for_run(&run.id).unwrap();
    assert!(
        findings.iter().any(|f| f.status == FindingStatus::Confirmed),
        "the unfrozen run confirmed its oracle finding"
    );

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn legacy_token_budget_failed_run_grant_revives_with_fresh_planner() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");

    let llm = start_mock_llm().await;
    let (cfg, dir) = temp_config("legacy-token-revive", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state))
        .await
        .expect("sidecar start");

    // Simulate a run persisted by the pre-freeze code: failed on its token budget with no live
    // agents. The legacy path must still revive it with a fresh planner carrying the grant.
    let mut req = autonomous_request("Confirm the target contract is exploitable and map its state");
    req.token_budget = Some(50);
    let run = crate::pipeline::create_run(&state, req).unwrap();
    let now = now_iso();
    state
        .update_run(&run.id, |r| {
            r.status = RunStatus::Failed;
            r.error = Some("token budget exhausted (120 > 50)".into());
            r.summary = Some("limit exhausted: token budget exhausted (120 > 50)".into());
            r.started_at = Some(now.clone());
            r.finished_at = Some(now.clone());
            r.tokens_used = 120;
        })
        .unwrap();
    let failed = state.db.get_run(&run.id).unwrap().unwrap();
    assert!(is_token_budget_failure(&failed));

    let grant = 5_000_000u64;
    let res = grant_run_tokens(&state, &run.id, grant).await.unwrap();
    assert_eq!(res["resumed"], true, "legacy failed run is revived: {res}");
    assert_eq!(res["pending_grant"], grant, "{res}");
    assert_eq!(res["status"], "running", "{res}");
    assert_eq!(res["frozen_before"], false, "{res}");
    let expected_budget = (failed.tokens_used as u64).max(50) + grant;
    assert!(
        res["token_budget"].as_u64().unwrap() >= expected_budget,
        "new budget must add the full grant beyond usage: {res}"
    );
    let row = state.db.get_run(&run.id).unwrap().unwrap();
    assert_eq!(row.status, RunStatus::Running);
    assert!(row.summary.as_deref().unwrap_or("").contains("resumed by operator token grant"));

    let (final_run, approved, _) =
        wait_for_run_completion_approving(&state, &run.id, Duration::from_secs(120)).await;
    assert_eq!(
        final_run.status,
        RunStatus::Completed,
        "error={:?} summary={:?}",
        final_run.error,
        final_run.summary
    );
    assert_eq!(final_run.token_grant_pending, 0, "pending grant consumed");
    assert!(approved >= 1);
    let hub = sidecar::client(&state).await.unwrap();
    let agents: Vec<AgentSummary> = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()))
        .collect();
    let planners: Vec<&AgentSummary> = agents.iter().filter(|a| a.role() == "planner").collect();
    assert_eq!(planners.len(), 1, "fresh planner tree: {agents:#?}");
    assert_eq!(planners[0].budget["max_tokens"], 8_000_000 + grant, "fresh planner got the grant");
    let findings = state.db.list_findings_for_run(&run.id).unwrap();
    assert!(findings.iter().any(|f| f.status == FindingStatus::Confirmed));

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn wall_clock_overrun_freezes_tree_and_wall_grant_unfreezes_same_agents() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");

    let llm = start_mock_llm().await;
    let (cfg, dir) = temp_config("freeze-wall", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state))
        .await
        .expect("sidecar start");

    // 1s wall clock: the supervisor hits the wall limit almost immediately and freezes the tree
    // (token budget is generous, so the wall clock is the only limit).
    let req = autonomous_request("Confirm the target contract is exploitable and map its state");
    let run = crate::pipeline::create_run(&state, req).unwrap();
    state.update_run(&run.id, |r| r.max_wall_secs = 1).unwrap();
    crate::pipeline::start_run(state.clone(), run.id.clone()).await.unwrap();

    let frozen_run = wait_for_frozen(&state, &run.id, Duration::from_secs(60)).await;
    assert!(!frozen_run.status.is_terminal(), "{frozen_run:?}");
    assert!(frozen_run.error.is_none(), "freeze must not set an error: {frozen_run:?}");
    assert!(frozen_run.finished_at.is_none(), "freeze must not finish the run: {frozen_run:?}");
    assert!(
        frozen_run.freeze_reason.as_deref().unwrap_or("").contains("wall-clock"),
        "freeze_reason={:?}",
        frozen_run.freeze_reason
    );
    assert_eq!(frozen_run.max_wall_secs, 1);
    assert!(frozen_run.frozen_at.is_some());

    let hub = sidecar::client(&state).await.unwrap();
    let frozen_agents = wait_for_paused_agents(&hub, &run.id, Duration::from_secs(15)).await;
    assert!(
        frozen_agents.iter().all(|a| a.phase != "failed" && a.phase != "cancelled"),
        "freeze must pause agents, not fail/cancel them: {:?}",
        frozen_agents
            .iter()
            .map(|a| (a.id.clone(), a.role(), a.phase.clone(), a.pause.clone(), a.error.clone()))
            .collect::<Vec<_>>()
    );
    let live: Vec<&AgentSummary> = frozen_agents.iter().filter(|a| !a.is_terminal()).collect();
    assert!(!live.is_empty(), "expected at least one paused live agent: {frozen_agents:#?}");
    assert!(live.iter().all(|a| a.pause.as_deref() == Some("quick")));
    let planner_before: Vec<String> = frozen_agents
        .iter()
        .filter(|a| a.role() == "planner")
        .map(|a| a.id.clone())
        .collect();
    let goals_before: Vec<String> = frozen_agents
        .iter()
        .filter(|a| a.role() == "goals")
        .map(|a| a.id.clone())
        .collect();
    let open_intents_before: Vec<Intent> = state
        .db
        .list_intents(&run.id)
        .unwrap()
        .into_iter()
        .filter(|i| matches!(i.status, IntentStatus::Pending | IntentStatus::Running))
        .collect();

    tokio::time::sleep(Duration::from_millis(350)).await;
    let still = state.db.get_run(&run.id).unwrap().unwrap();
    assert!(still.frozen && !still.status.is_terminal(), "frozen run must wait for an extension: {still:?}");

    // "Extend wall clock" clears the overrun; the same tree resumes automatically.
    let res = grant_run_wall(&state, &run.id, 3_600).await.unwrap();
    assert_eq!(res["frozen_before"], true, "{res}");
    assert_eq!(res["resumed"], false, "a frozen run is not revived with a fresh planner: {res}");
    assert!(
        res["message"].as_str().unwrap_or("").contains("resume automatically"),
        "message={:?}",
        res["message"]
    );
    let new_max = res["max_wall_secs"].as_u64().unwrap();
    let elapsed_at_grant = res["elapsed_secs"].as_u64().unwrap();
    assert!(new_max >= elapsed_at_grant + 3_590, "new_max={new_max} elapsed={elapsed_at_grant}");

    let (final_run, approved, saw_unfrozen) =
        wait_for_run_completion_approving(&state, &run.id, Duration::from_secs(120)).await;
    assert!(saw_unfrozen, "run must visibly unfreeze before completing: {final_run:?}");
    assert_eq!(
        final_run.status,
        RunStatus::Completed,
        "error={:?} summary={:?}",
        final_run.error,
        final_run.summary
    );
    assert!(!final_run.frozen);
    assert!(final_run.freeze_reason.is_none() && final_run.frozen_at.is_none());
    assert_eq!(final_run.max_wall_secs, new_max, "wall budget must not change on its own");
    assert!(approved >= 1, "the unfrozen run reached the approval step");
    assert!(run_wall_elapsed_secs(&final_run) >= 1);

    let agents_after: Vec<AgentSummary> = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()))
        .collect();
    assert!(
        agents_after.iter().all(|a| a.phase != "cancelled"),
        "no agent may be cancelled by the freeze/unfreeze: {:?}",
        agents_after
            .iter()
            .map(|a| (a.id.clone(), a.role(), a.phase.clone(), a.pause.clone()))
            .collect::<Vec<_>>()
    );
    let planners_after: Vec<String> = agents_after
        .iter()
        .filter(|a| a.role() == "planner")
        .map(|a| a.id.clone())
        .collect();
    if planner_before.is_empty() {
        assert_eq!(planners_after.len(), 1, "one planner spawned after goals unfroze: {planners_after:?}");
    } else {
        assert_eq!(planners_after, planner_before, "the same planner resumed after unfreeze");
    }
    for gid in &goals_before {
        assert!(
            agents_after.iter().any(|a| &a.id == gid),
            "goals agent {gid} must be kept (not cancelled): {agents_after:#?}"
        );
    }

    let evs = state.db.list_events(&run.id, 0, 5000).unwrap();
    let notes: Vec<&str> = evs.iter().filter(|e| e.kind == "note").map(|e| e.message.as_str()).collect();
    assert!(
        notes.iter().any(|m| m.contains("run frozen:") && m.contains("wall-clock") && m.contains("not cancelled")),
        "freeze note missing: {notes:?}"
    );
    assert!(
        notes.iter().any(|m| m.contains("run unfrozen:") && m.contains("resumed automatically")),
        "unfreeze note missing: {notes:?}"
    );
    for i in &open_intents_before {
        let after = state.db.get_intent(&i.id).unwrap().unwrap();
        assert!(
            !matches!(after.status, IntentStatus::Failed | IntentStatus::Skipped) || i.status == IntentStatus::Failed,
            "freeze/unfreeze closed an open intent: {i:?} -> {after:?}"
        );
    }
    let intents = state.db.list_intents(&run.id).unwrap();
    assert!(
        intents.iter().all(|i| i.status == IntentStatus::Done),
        "all intents done after unfreeze and completion: {:?}",
        intents.iter().map(|i| (&i.id, i.status, &i.error)).collect::<Vec<_>>()
    );
    let findings = state.db.list_findings_for_run(&run.id).unwrap();
    assert!(
        findings.iter().any(|f| f.status == FindingStatus::Confirmed),
        "the unfrozen run confirmed its oracle finding"
    );

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn token_budget_overrun_during_planning_freezes_and_grant_unfreezes_same_planner() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");

    let llm = start_mock_llm().await;
    llm.slow.store(true, Ordering::SeqCst); // 250 ms per model call: freeze lands mid-plan
    let (cfg, dir) = temp_config("freeze-plan", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state))
        .await
        .expect("sidecar start");

    // 400 tokens: goals use 360; the planner's first 120-token call overruns the run cap.
    let mut req = autonomous_request("Confirm the target contract is exploitable and map its state");
    req.token_budget = Some(400);
    let run = crate::pipeline::create_run(&state, req).unwrap();
    crate::pipeline::start_run(state.clone(), run.id.clone()).await.unwrap();

    let frozen_run = wait_for_frozen(&state, &run.id, Duration::from_secs(60)).await;
    assert!(!frozen_run.status.is_terminal(), "{frozen_run:?}");
    assert!(frozen_run.error.is_none(), "freeze must not set an error: {frozen_run:?}");
    assert!(
        frozen_run.freeze_reason.as_deref().unwrap_or("").contains("token budget"),
        "freeze_reason={:?}",
        frozen_run.freeze_reason
    );

    let hub = sidecar::client(&state).await.unwrap();
    let frozen_agents = wait_for_paused_agents(&hub, &run.id, Duration::from_secs(15)).await;
    let planners_before: Vec<String> = frozen_agents
        .iter()
        .filter(|a| a.role() == "planner")
        .map(|a| a.id.clone())
        .collect();
    assert_eq!(planners_before.len(), 1, "freeze happened in the planner phase: {frozen_agents:#?}");
    assert!(
        frozen_agents.iter().all(|a| a.phase != "failed" && a.phase != "cancelled"),
        "freeze must pause agents, not fail/cancel them: {:?}",
        frozen_agents
            .iter()
            .map(|a| (a.id.clone(), a.role(), a.phase.clone(), a.pause.clone(), a.error.clone()))
            .collect::<Vec<_>>()
    );
    let open_intents_before: Vec<Intent> = state
        .db
        .list_intents(&run.id)
        .unwrap()
        .into_iter()
        .filter(|i| matches!(i.status, IntentStatus::Pending | IntentStatus::Running))
        .collect();

    let grant = 5_000_000u64;
    let res = grant_run_tokens(&state, &run.id, grant).await.unwrap();
    assert_eq!(res["frozen_before"], true, "{res}");
    assert_eq!(res["resumed"], false, "{res}");
    assert_eq!(res["agent_grant"]["role"], "planner", "{res}");
    assert!(
        res["message"].as_str().unwrap_or("").contains("resume automatically"),
        "message={:?}",
        res["message"]
    );

    let (final_run, approved, saw_unfrozen) =
        wait_for_run_completion_approving(&state, &run.id, Duration::from_secs(120)).await;
    assert!(saw_unfrozen, "run must visibly unfreeze before completing: {final_run:?}");
    assert_eq!(
        final_run.status,
        RunStatus::Completed,
        "error={:?} summary={:?}",
        final_run.error,
        final_run.summary
    );
    assert!(approved >= 1, "the unfrozen run reached the approval step");
    assert!(!final_run.frozen && final_run.freeze_reason.is_none());

    let agents_after: Vec<AgentSummary> = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()))
        .collect();
    assert!(
        agents_after.iter().all(|a| a.phase != "cancelled"),
        "no agent may be cancelled by the freeze/unfreeze: {:?}",
        agents_after
            .iter()
            .map(|a| (a.id.clone(), a.role(), a.phase.clone(), a.pause.clone()))
            .collect::<Vec<_>>()
    );
    let planners_after: Vec<String> = agents_after
        .iter()
        .filter(|a| a.role() == "planner")
        .map(|a| a.id.clone())
        .collect();
    assert_eq!(
        planners_after, planners_before,
        "the same planner must resume after unfreeze (no fresh planner)"
    );

    let evs = state.db.list_events(&run.id, 0, 5000).unwrap();
    let notes: Vec<&str> = evs.iter().filter(|e| e.kind == "note").map(|e| e.message.as_str()).collect();
    assert!(
        notes.iter().any(|m| m.contains("run frozen:") && m.contains("token budget")),
        "freeze note missing: {notes:?}"
    );
    assert!(
        notes.iter().any(|m| m.contains("run unfrozen:") && m.contains("resumed automatically")),
        "unfreeze note missing: {notes:?}"
    );
    assert!(
        !notes.iter().any(|m| m.contains("wrap-up requested")),
        "token overrun must not start wrap-up: {notes:?}"
    );
    for i in &open_intents_before {
        let after = state.db.get_intent(&i.id).unwrap().unwrap();
        assert!(
            matches!(after.status, IntentStatus::Pending | IntentStatus::Running | IntentStatus::Done),
            "freeze/unfreeze closed an open intent: {i:?} -> {after:?}"
        );
    }
    let intents = state.db.list_intents(&run.id).unwrap();
    assert!(
        intents.iter().all(|i| i.status == IntentStatus::Done),
        "all intents done after unfreeze and completion: {:?}",
        intents.iter().map(|i| (&i.id, i.status, &i.error)).collect::<Vec<_>>()
    );
    let findings = state.db.list_findings_for_run(&run.id).unwrap();
    assert!(findings.iter().any(|f| f.status == FindingStatus::Confirmed));

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn planner_token_budget_failure_freezes_and_grant_resumes_same_planner() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");

    let llm = start_mock_llm().await;
    let (cfg, dir) = temp_config("freeze-planner-budget", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    // The planner's own tree budget is tiny; the run-level token budget is unlimited, so the
    // only overrun is the planner agent failing on its own token budget.
    state.db.set_setting("agent_planner_token_budget", "50").unwrap();
    // Set it before the sidecar starts (HCL embeds the planner tree budget).
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state))
        .await
        .expect("sidecar start");

    let mut req = autonomous_request("Confirm the target contract is exploitable and map its state");
    req.token_budget = Some(0);
    let run = crate::pipeline::create_run(&state, req).unwrap();
    crate::pipeline::start_run(state.clone(), run.id.clone()).await.unwrap();

    let frozen_run = wait_for_frozen(&state, &run.id, Duration::from_secs(60)).await;
    assert!(!frozen_run.status.is_terminal(), "{frozen_run:?}");
    assert!(frozen_run.error.is_none(), "freeze must not set an error: {frozen_run:?}");
    let reason = frozen_run.freeze_reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("planner agent") && reason.contains("token budget"),
        "freeze_reason={:?}",
        frozen_run.freeze_reason
    );

    let hub = sidecar::client(&state).await.unwrap();
    let frozen_agents = wait_for_paused_agents(&hub, &run.id, Duration::from_secs(15)).await;
    let planner = frozen_agents
        .iter()
        .find(|a| a.role() == "planner")
        .cloned()
        .expect("planner agent exists");
    assert_eq!(planner.phase, "failed", "planner failed on its own token budget: {planner:#?}");
    assert!(
        planner.error.as_deref().unwrap_or("").to_ascii_lowercase().contains("token budget"),
        "planner error={:?}",
        planner.error
    );
    let goals = frozen_agents
        .iter()
        .find(|a| a.role() == "goals")
        .cloned()
        .expect("goals agent exists");
    assert!(
        goals.phase != "failed" && goals.phase != "cancelled",
        "the goals agent is paused (not cancelled/failed): {goals:#?}"
    );
    assert!(
        frozen_agents.iter().all(|a| a.role() != "planner" || a.id == planner.id),
        "only the one planner exists: {frozen_agents:#?}"
    );
    assert!(
        frozen_agents.iter().all(|a| a.phase != "cancelled"),
        "freeze must not cancel any agent: {:?}",
        frozen_agents
            .iter()
            .map(|a| (a.id.clone(), a.role(), a.phase.clone(), a.pause.clone()))
            .collect::<Vec<_>>()
    );

    let grant = 5_000_000u64;
    let res = grant_run_tokens(&state, &run.id, grant).await.unwrap();
    assert_eq!(res["frozen_before"], true, "{res}");
    assert_eq!(res["resumed"], false, "{res}");
    assert_eq!(res["pending_grant"], 0, "the failed planner is topped up directly: {res}");
    let resumed = res["resumed_agents"].as_array().cloned().unwrap_or_default();
    assert!(
        resumed.iter().any(|a| a["role"] == "planner" && a["agent_id"] == planner.id),
        "failed planner must be topped up and resumed in place: {res}"
    );
    assert_eq!(resumed[0]["budget_before"], 50, "{res}");
    assert_eq!(resumed[0]["budget_after"], 50 + grant, "{res}");

    let (final_run, approved, saw_unfrozen) =
        wait_for_run_completion_approving(&state, &run.id, Duration::from_secs(120)).await;
    assert!(saw_unfrozen, "run must visibly unfreeze before completing: {final_run:?}");
    assert_eq!(
        final_run.status,
        RunStatus::Completed,
        "error={:?} summary={:?}",
        final_run.error,
        final_run.summary
    );
    assert!(approved >= 1);
    assert!(!final_run.frozen && final_run.freeze_reason.is_none());

    let agents_after: Vec<AgentSummary> = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()))
        .collect();
    assert!(agents_after.iter().all(|a| a.phase != "cancelled"));
    let planners_after: Vec<String> = agents_after
        .iter()
        .filter(|a| a.role() == "planner")
        .map(|a| a.id.clone())
        .collect();
    assert_eq!(planners_after, vec![planner.id.clone()], "same planner resumed (no fresh planner)");
    let goals_after = agents_after.iter().find(|a| a.role() == "goals").cloned().expect("goals kept");
    assert_eq!(goals_after.id, goals.id, "same goals agent kept");
    assert!(agents_after.iter().all(|a| a.phase != "failed"), "resumed planner no longer failed");

    let evs = state.db.list_events(&run.id, 0, 5000).unwrap();
    let notes: Vec<&str> = evs.iter().filter(|e| e.kind == "note").map(|e| e.message.as_str()).collect();
    assert!(
        notes.iter().any(|m| m.contains("run frozen:") && m.contains("planner agent") && m.contains("not cancelled")),
        "freeze note missing: {notes:?}"
    );
    assert!(notes.iter().any(|m| m.contains("run unfrozen:")));
    assert!(notes.iter().any(|m| m.contains("resuming after token-budget failure")));
    let findings = state.db.list_findings_for_run(&run.id).unwrap();
    assert!(findings.iter().any(|f| f.status == FindingStatus::Confirmed));

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn goals_token_budget_failure_freezes_and_grant_resumes_same_goals_agent() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");

    let llm = start_mock_llm().await;
    let (cfg, dir) = temp_config("freeze-goals-budget", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    state.db.set_setting("agent_goals_token_budget", "50").unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state))
        .await
        .expect("sidecar start");

    // Unlimited run budget; the goals agent's own 50-token cap is the only overrun. The grant is
    // queued for the planner spawned after the goals agent finishes.
    let mut req = autonomous_request("Confirm the target contract is exploitable and map its state");
    req.token_budget = Some(0);
    let run = crate::pipeline::create_run(&state, req).unwrap();
    crate::pipeline::start_run(state.clone(), run.id.clone()).await.unwrap();

    let frozen_run = wait_for_frozen(&state, &run.id, Duration::from_secs(60)).await;
    assert!(!frozen_run.status.is_terminal(), "{frozen_run:?}");
    let reason = frozen_run.freeze_reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("goals agent") && reason.contains("token budget"),
        "freeze_reason={:?}",
        frozen_run.freeze_reason
    );

    let hub = sidecar::client(&state).await.unwrap();
    let frozen_agents = wait_for_paused_agents(&hub, &run.id, Duration::from_secs(15)).await;
    let goals = frozen_agents
        .iter()
        .find(|a| a.role() == "goals")
        .cloned()
        .expect("goals agent exists");
    assert_eq!(goals.phase, "failed");
    assert!(
        goals.error.as_deref().unwrap_or("").to_ascii_lowercase().contains("token budget"),
        "goals error={:?}",
        goals.error
    );
    assert!(frozen_agents.iter().all(|a| a.role() != "planner"), "no planner spawned while frozen");
    assert!(frozen_agents.iter().all(|a| a.phase != "cancelled"));

    let grant = 5_000_000u64;
    let res = grant_run_tokens(&state, &run.id, grant).await.unwrap();
    assert_eq!(res["frozen_before"], true, "{res}");
    assert_eq!(res["resumed"], false, "{res}");
    assert_eq!(res["pending_grant"], grant, "the grant is also queued for the planner: {res}");
    let resumed = res["resumed_agents"].as_array().cloned().unwrap_or_default();
    assert!(
        resumed.iter().any(|a| a["role"] == "goals" && a["agent_id"] == goals.id),
        "failed goals agent must be topped up and resumed in place: {res}"
    );

    let (final_run, approved, saw_unfrozen) =
        wait_for_run_completion_approving(&state, &run.id, Duration::from_secs(120)).await;
    assert!(saw_unfrozen, "run must visibly unfreeze before completing: {final_run:?}");
    assert_eq!(
        final_run.status,
        RunStatus::Completed,
        "error={:?} summary={:?}",
        final_run.error,
        final_run.summary
    );
    assert!(approved >= 1);
    assert!(!final_run.frozen && final_run.freeze_reason.is_none());
    assert_eq!(final_run.token_grant_pending, 0, "pending grant consumed by the planner");

    let agents_after: Vec<AgentSummary> = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()))
        .collect();
    assert!(agents_after.iter().all(|a| a.phase != "cancelled"));
    let goals_after = agents_after.iter().find(|a| a.role() == "goals").cloned().expect("goals kept");
    assert_eq!(goals_after.id, goals.id, "same goals agent resumed");
    let planners: Vec<&AgentSummary> = agents_after.iter().filter(|a| a.role() == "planner").collect();
    assert_eq!(planners.len(), 1, "exactly one planner spawned after goals finished: {planners:#?}");
    assert_eq!(
        planners[0].budget["max_tokens"],
        8_000_000 + grant,
        "planner got the queued grant: {:?}",
        planners[0].budget
    );
    let findings = state.db.list_findings_for_run(&run.id).unwrap();
    assert!(findings.iter().any(|f| f.status == FindingStatus::Confirmed));

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn frozen_run_stays_frozen_until_both_token_and_wall_overruns_are_cleared() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");

    let llm = start_mock_llm().await;
    llm.slow.store(true, Ordering::SeqCst);
    let (cfg, dir) = temp_config("freeze-both", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state))
        .await
        .expect("sidecar start");

    let mut req = autonomous_request("Confirm the target contract is exploitable and map its state");
    req.token_budget = Some(400);
    req.max_wall_secs = Some(120);
    let run = crate::pipeline::create_run(&state, req).unwrap();
    crate::pipeline::start_run(state.clone(), run.id.clone()).await.unwrap();

    let frozen_run = wait_for_frozen(&state, &run.id, Duration::from_secs(60)).await;
    assert!(frozen_run.freeze_reason.as_deref().unwrap_or("").contains("token budget"));
    let hub = sidecar::client(&state).await.unwrap();
    let frozen_agents = wait_for_paused_agents(&hub, &run.id, Duration::from_secs(15)).await;
    let planner_before = frozen_agents
        .iter()
        .find(|a| a.role() == "planner")
        .map(|a| a.id.clone())
        .expect("planner exists");

    // Make the wall clock overrun too (as if a long freeze pause pushed it past the cap):
    // the supervisor re-evaluates on every poll and widens the freeze reason.
    let old_start = (chrono::Utc::now() - chrono::Duration::seconds(5_000)).to_rfc3339();
    state
        .update_run(&run.id, |r| {
            r.started_at = Some(old_start.clone());
        })
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let cur = state.db.get_run(&run.id).unwrap().unwrap();
        let reason = cur.freeze_reason.as_deref().unwrap_or("");
        if reason.contains("wall-clock") && reason.contains("token budget") {
            break;
        }
        assert!(Instant::now() < deadline, "freeze reason never included both overruns: {cur:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Token grant alone cannot unfreeze while the wall clock is still overrun; the response
    // warns and the agents stay frozen.
    let t_res = grant_run_tokens(&state, &run.id, 5_000_000).await.unwrap();
    assert_eq!(t_res["frozen_before"], true, "{t_res}");
    assert_eq!(t_res["resumed"], false, "{t_res}");
    assert!(
        t_res["warnings"]
            .as_array()
            .map(|a| a.iter().any(|w| w.to_string().contains("wall-clock budget is also exhausted")))
            .unwrap_or(false),
        "token grant must warn about the wall overrun: {t_res}"
    );
    assert!(
        t_res["message"]
            .as_str()
            .unwrap_or("")
            .contains("stays frozen until the wall clock is extended"),
        "message={:?}",
        t_res["message"]
    );
    tokio::time::sleep(Duration::from_millis(350)).await;
    let still = state.db.get_run(&run.id).unwrap().unwrap();
    assert!(still.frozen, "still wall-overrun => still frozen: {still:?}");
    let agents_still = hub.list_agents().await.unwrap();
    assert!(
        agents_still
            .iter()
            .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()) && !a.is_terminal())
            .all(|a| a.pause.is_some()),
        "agents remain paused while wall-overrun"
    );

    // Extending the wall clock clears the last overrun; same agents resume automatically.
    let w_res = grant_run_wall(&state, &run.id, 3_600).await.unwrap();
    assert_eq!(w_res["frozen_before"], true, "{w_res}");
    assert_eq!(w_res["resumed"], false, "{w_res}");
    assert!(
        w_res["warnings"]
            .as_array()
            .map(|a| !a.iter().any(|w| w.to_string().contains("token budget")))
            .unwrap_or(true),
        "token budget was already raised; no token warning expected: {w_res}"
    );
    assert!(
        w_res["message"].as_str().unwrap_or("").contains("resume automatically"),
        "message={:?}",
        w_res["message"]
    );

    let (final_run, approved, saw_unfrozen) =
        wait_for_run_completion_approving(&state, &run.id, Duration::from_secs(120)).await;
    assert!(saw_unfrozen, "run must unfreeze after both overruns cleared: {final_run:?}");
    assert_eq!(
        final_run.status,
        RunStatus::Completed,
        "error={:?} summary={:?}",
        final_run.error,
        final_run.summary
    );
    assert!(approved >= 1);
    assert!(!final_run.frozen && final_run.freeze_reason.is_none());
    let agents_after: Vec<AgentSummary> = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()))
        .collect();
    assert!(agents_after.iter().all(|a| a.phase != "cancelled"));
    let planners_after: Vec<String> = agents_after
        .iter()
        .filter(|a| a.role() == "planner")
        .map(|a| a.id.clone())
        .collect();
    assert_eq!(planners_after, vec![planner_before]);
    let findings = state.db.list_findings_for_run(&run.id).unwrap();
    assert!(findings.iter().any(|f| f.status == FindingStatus::Confirmed));

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn legacy_wall_clock_failed_run_grant_revives_with_fresh_planner() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");

    let llm = start_mock_llm().await;
    let (cfg, dir) = temp_config("legacy-wall-revive", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state))
        .await
        .expect("sidecar start");

    // Simulate a run persisted by the pre-freeze code: failed on its wall clock with no live
    // agents. The legacy path must still revive it with a fresh planner and a fresh wall window.
    let req = autonomous_request("Confirm the target contract is exploitable and map its state");
    let run = crate::pipeline::create_run(&state, req).unwrap();
    let now = chrono::Utc::now();
    let started = (now - chrono::Duration::seconds(38_175)).to_rfc3339();
    state
        .update_run(&run.id, |r| {
            r.max_wall_secs = 28_800;
            r.started_at = Some(started.clone());
            r.status = RunStatus::Failed;
            r.error = Some("wall-clock budget exhausted (38175s > 28800s)".into());
            r.summary = Some("limit exhausted: wall-clock budget exhausted (38175s > 28800s)".into());
            r.finished_at = Some(now_iso());
        })
        .unwrap();
    let failed = state.db.get_run(&run.id).unwrap().unwrap();
    assert!(is_wall_clock_failure(&failed));
    assert!(!is_token_budget_failure(&failed));

    let res = grant_run_wall(&state, &run.id, 3_600).await.unwrap();
    assert_eq!(res["resumed"], true, "legacy failed run is revived: {res}");
    assert_eq!(res["frozen_before"], false, "{res}");
    assert_eq!(res["status"], "running", "{res}");
    let new_max = res["max_wall_secs"].as_u64().unwrap();
    let elapsed_at_grant = res["elapsed_secs"].as_u64().unwrap();
    assert!(new_max >= elapsed_at_grant + 3_590, "new_max={new_max} elapsed={elapsed_at_grant}");
    let row = state.db.get_run(&run.id).unwrap().unwrap();
    assert_eq!(row.status, RunStatus::Running);
    assert_eq!(row.max_wall_secs, new_max);
    assert!(row.summary.as_deref().unwrap_or("").contains("resumed by operator wall-clock extension"));

    let (final_run, approved, _) =
        wait_for_run_completion_approving(&state, &run.id, Duration::from_secs(120)).await;
    assert_eq!(
        final_run.status,
        RunStatus::Completed,
        "error={:?} summary={:?}",
        final_run.error,
        final_run.summary
    );
    assert!(approved >= 1);
    let hub = sidecar::client(&state).await.unwrap();
    let agents: Vec<AgentSummary> = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()))
        .collect();
    let planners: Vec<&AgentSummary> = agents.iter().filter(|a| a.role() == "planner").collect();
    assert_eq!(planners.len(), 1, "fresh planner tree: {agents:#?}");
    let findings = state.db.list_findings_for_run(&run.id).unwrap();
    assert!(findings.iter().any(|f| f.status == FindingStatus::Confirmed));

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn frozen_run_pause_keeps_tree_frozen_and_grant_unfreezes_after_resume() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");

    let llm = start_mock_llm().await;
    llm.slow.store(true, Ordering::SeqCst);
    let (cfg, dir) = temp_config("freeze-pause", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state))
        .await
        .expect("sidecar start");

    let mut req = autonomous_request("Confirm the target contract is exploitable and map its state");
    req.token_budget = Some(400);
    let run = crate::pipeline::create_run(&state, req).unwrap();
    crate::pipeline::start_run(state.clone(), run.id.clone()).await.unwrap();

    let frozen_run = wait_for_frozen(&state, &run.id, Duration::from_secs(60)).await;
    assert!(!frozen_run.status.is_terminal());
    let hub = sidecar::client(&state).await.unwrap();
    let frozen_agents = wait_for_paused_agents(&hub, &run.id, Duration::from_secs(15)).await;
    let planner_before = frozen_agents
        .iter()
        .find(|a| a.role() == "planner")
        .map(|a| a.id.clone())
        .expect("planner exists");

    // Operator pause while frozen: run status becomes paused; the tree stays frozen.
    supervisor::pause(&state, &run.id, "safe").await.unwrap();
    let paused = state.db.get_run(&run.id).unwrap().unwrap();
    assert_eq!(paused.status, RunStatus::Paused);
    assert!(paused.frozen, "operator pause preserves the freeze condition: {paused:?}");

    // Grant tokens while paused: the budget is green, but the run must not unfreeze until the
    // operator resumes it (pause and freeze are independent gates).
    let res = grant_run_tokens(&state, &run.id, 5_000_000).await.unwrap();
    assert_eq!(res["frozen_before"], true, "{res}");
    assert_eq!(res["resumed"], false, "{res}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let still = state.db.get_run(&run.id).unwrap().unwrap();
    assert_eq!(still.status, RunStatus::Paused, "grant while paused must not resume the run: {still:?}");
    assert!(still.frozen, "frozen until operator resumes: {still:?}");
    let agents_paused = hub.list_agents().await.unwrap();
    assert!(
        agents_paused
            .iter()
            .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()) && !a.is_terminal())
            .all(|a| a.pause.is_some()),
        "agents remain paused while the run is paused+frozen"
    );

    // Operator resume clears the pause gate; the supervisor then unfreezes and resumes the same
    // planner tree automatically (the budget is already green).
    let msg = supervisor::resume(&state, &run.id).await.unwrap();
    assert!(msg.contains("remains frozen") || msg.contains("resume"), "resume message={msg:?}");
    let (final_run, approved, saw_unfrozen) =
        wait_for_run_completion_approving(&state, &run.id, Duration::from_secs(120)).await;
    assert!(saw_unfrozen, "run must unfreeze after operator resume: {final_run:?}");
    assert_eq!(
        final_run.status,
        RunStatus::Completed,
        "error={:?} summary={:?}",
        final_run.error,
        final_run.summary
    );
    assert!(approved >= 1);
    assert!(!final_run.frozen);
    let agents_after: Vec<AgentSummary> = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()))
        .collect();
    assert!(agents_after.iter().all(|a| a.phase != "cancelled"));
    let planners_after: Vec<String> = agents_after
        .iter()
        .filter(|a| a.role() == "planner")
        .map(|a| a.id.clone())
        .collect();
    assert_eq!(planners_after, vec![planner_before], "same planner resumed after pause+grant");

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn restart_reattaches_frozen_run_adopts_failed_planner_root_and_grant_resumes_it() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");

    let llm = start_mock_llm().await;
    let (cfg, dir) = temp_config("freeze-restart-root", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();

    // ---- first workbench process: the planner fails on its own token budget ----
    let state_a = AppState::new(cfg.clone()).unwrap();
    // Tiny planner tree budget: its first model call overruns its own cap.
    state_a.db.set_setting("agent_planner_token_budget", "50").unwrap();
    let wb_a = serve_at(&bind, test_workbench_router(state_a.clone())).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    sidecar::start_with_options(&state_a, test_hcl_options(&state_a))
        .await
        .expect("sidecar start (first)");

    let mut req = autonomous_request("Confirm the target contract is exploitable and map its state");
    // Unlimited run token budget: the planner's own 50-token cap is the only overrun (so the
    // supervisor's tree alignment does not top it up on reattach).
    req.token_budget = Some(0);
    let run = crate::pipeline::create_run(&state_a, req).unwrap();
    let _ = state_a.update_run(&run.id, |r| {
        // The pre-restart supervisor is still in the decomposition phase here; the policy hook
        // only allows an unmirrored goals agent before the run is marked running.
        r.status = RunStatus::Planning;
        r.started_at = Some(now_iso());
    });
    let hub_a = sidecar::client(&state_a).await.unwrap();
    // Decompose first (the mock planner expects agent-created oracle + recon goals), then spawn
    // a planner root directly, as a pre-restart supervisor would have.
    let run_now = state_a.db.get_run(&run.id).unwrap().unwrap();
    let goals_prompt = supervisor::build_goals_prompt(&state_a, &run_now).unwrap();
    let _goals = hub_a.spawn("goals", &goals_prompt, Some(&run.id)).await.unwrap();
    let proposed = wait_until(Duration::from_secs(40), || {
        let state = state_a.clone();
        let id = run.id.clone();
        async move {
            state
                .db
                .list_goals(&id)
                .map(|gs| gs.iter().filter(|g| g.source != "operator").count() >= 2)
                .unwrap_or(false)
        }
    })
    .await;
    assert!(proposed, "goals agent should propose the goal tree");
    let goals_now = state_a.db.list_goals(&run.id).unwrap();
    let run_after_goals = state_a.db.get_run(&run.id).unwrap().unwrap();
    let planner_prompt = supervisor::build_planner_prompt(&state_a, &run_after_goals, &goals_now).unwrap();
    let planner = hub_a
        .spawn_with_unbounded_children("planner", &planner_prompt, Some(&run.id), true)
        .await
        .unwrap();
    let failed = wait_until(Duration::from_secs(40), || {
        let state = state_a.clone();
        let id = planner.id.clone();
        async move {
            let Ok(hub) = sidecar::client(&state).await else { return false };
            let Ok(agents) = hub.list_agents().await else { return false };
            agents.iter().any(|a| a.id == id && a.phase == "failed")
        }
    })
    .await;
    assert!(failed, "planner should fail on its own 50-token budget");
    let planner_err = hub_a
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .find(|a| a.id == planner.id)
        .and_then(|a| a.error)
        .unwrap_or_default();
    assert!(
        planner_err.to_ascii_lowercase().contains("token budget"),
        "planner error={planner_err:?}"
    );
    // Emulate the pre-restart supervisor freeze: the run row is frozen on the planner's own
    // token failure and there are no live agents (the goals agent is idle after decomposing).
    let reason = format!("planner agent {} failed on token budget: {}", planner.id, planner_err);
    state_a
        .update_run(&run.id, |r| {
            r.status = RunStatus::Running;
            r.frozen = true;
            r.freeze_reason = Some(reason.clone());
            r.frozen_at = Some(now_iso());
        })
        .unwrap();

    // ---- second workbench process: reattach the frozen run ----
    stop(&state_a).await;
    wb_a.abort();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let state_b = AppState::new(cfg.clone()).unwrap();
    let wb_b = serve_at(&bind, test_workbench_router(state_b.clone())).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    sidecar::start_with_options(&state_b, test_hcl_options(&state_b))
        .await
        .expect("sidecar start (restart)");
    let hub_b = sidecar::client(&state_b).await.unwrap();
    let persisted = hub_b.list_agents().await.unwrap();
    assert!(
        persisted.iter().any(|a| a.id == planner.id && a.phase == "failed"),
        "hub persists the failed planner root: {persisted:#?}"
    );
    let row = state_b.db.get_run(&run.id).unwrap().unwrap();
    assert_eq!(row.freeze_reason, Some(reason.clone()), "frozen state persisted: {row:?}");
    assert!(row.frozen, "frozen state persisted: {row:?}");

    supervisor::resume_active_runs(&state_b).await;
    let attached = wait_until(Duration::from_secs(30), || {
        let id = run.id.clone();
        async move { supervisor::is_supervised(&id) }
    })
    .await;
    assert!(attached, "supervisor should reattach the frozen run");
    // Several polls: the run must stay frozen (never failed/cancelled) and adopt the terminal
    // planner root instead of spawning a fresh planner.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let cur = state_b.db.get_run(&run.id).unwrap().unwrap();
    assert!(!cur.status.is_terminal(), "frozen run must not terminate on restart: {cur:?}");
    assert!(cur.frozen, "run stays frozen until a grant clears the root token failure: {cur:?}");
    assert_eq!(
        cur.subnet_planner_id.as_deref(),
        Some(planner.id.as_str()),
        "the failed planner root is adopted after restart: {cur:?}"
    );
    let agents = hub_b.list_agents().await.unwrap();
    assert_eq!(
        agents.iter().filter(|a| a.role() == "planner").count(),
        1,
        "no fresh planner is spawned while frozen: {agents:#?}"
    );

    // A token grant tops up and resumes the same failed planner root in place.
    let res = grant_run_tokens(&state_b, &run.id, 5_000_000).await.unwrap();
    assert_eq!(res["frozen_before"], true, "{res}");
    assert_eq!(res["resumed"], false, "{res}");
    let resumed = res["resumed_agents"].as_array().cloned().unwrap_or_default();
    assert!(
        resumed.iter().any(|a| a["role"] == "planner" && a["agent_id"] == planner.id),
        "the failed planner root must be resumed in place: {res}"
    );

    let (final_run, approved, saw_unfrozen) =
        wait_for_run_completion_approving(&state_b, &run.id, Duration::from_secs(120)).await;
    assert!(saw_unfrozen, "run must visibly unfreeze before completing: {final_run:?}");
    assert_eq!(
        final_run.status,
        RunStatus::Completed,
        "error={:?} summary={:?}",
        final_run.error,
        final_run.summary
    );
    assert!(approved >= 1);
    assert!(!final_run.frozen && final_run.freeze_reason.is_none());
    let agents_after: Vec<AgentSummary> = hub_b
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()))
        .collect();
    let planners: Vec<&AgentSummary> = agents_after.iter().filter(|a| a.role() == "planner").collect();
    assert_eq!(planners.len(), 1, "same planner tree, no fresh planner: {agents_after:#?}");
    assert_eq!(planners[0].id, planner.id, "the adopted planner root resumed");
    assert!(agents_after.iter().all(|a| a.phase != "cancelled"));
    let findings = state_b.db.list_findings_for_run(&run.id).unwrap();
    assert!(findings.iter().any(|f| f.status == FindingStatus::Confirmed));

    llm.handle.abort();
    wb_b.abort();
    stop(&state_b).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn legacy_revive_with_real_agents_does_not_resume_dead_tree_on_later_grants() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");

    let llm = start_mock_llm().await;
    llm.slow.store(true, Ordering::SeqCst);
    let (cfg, dir) = temp_config("legacy-real-revive", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    // Tiny planner cap: the old dead-tree planner fails on its own token budget.
    state.db.set_setting("agent_planner_token_budget", "50").unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state))
        .await
        .expect("sidecar start");

    let mut req = autonomous_request("Confirm the target contract is exploitable and map its state");
    req.token_budget = Some(0);
    let run = crate::pipeline::create_run(&state, req).unwrap();
    let _ = state.update_run(&run.id, |r| {
        r.status = RunStatus::Planning;
        r.started_at = Some(now_iso());
    });
    let hub = sidecar::client(&state).await.unwrap();
    let run_now = state.db.get_run(&run.id).unwrap().unwrap();
    let goals_prompt = supervisor::build_goals_prompt(&state, &run_now).unwrap();
    let _goals = hub.spawn("goals", &goals_prompt, Some(&run.id)).await.unwrap();
    let proposed = wait_until(Duration::from_secs(40), || {
        let state = state.clone();
        let id = run.id.clone();
        async move {
            state
                .db
                .list_goals(&id)
                .map(|gs| gs.iter().filter(|g| g.source != "operator").count() >= 2)
                .unwrap_or(false)
        }
    })
    .await;
    assert!(proposed, "goals agent should propose the goal tree");
    let goals_now = state.db.list_goals(&run.id).unwrap();
    let run_after_goals = state.db.get_run(&run.id).unwrap().unwrap();
    let planner_prompt = supervisor::build_planner_prompt(&state, &run_after_goals, &goals_now).unwrap();
    let old_planner = hub
        .spawn_with_unbounded_children("planner", &planner_prompt, Some(&run.id), true)
        .await
        .unwrap();
    let old_failed = wait_until(Duration::from_secs(40), || {
        let state = state.clone();
        let id = old_planner.id.clone();
        async move {
            let Ok(hub) = sidecar::client(&state).await else { return false };
            let Ok(agents) = hub.list_agents().await else { return false };
            agents.iter().any(|a| a.id == id && a.phase == "failed")
        }
    })
    .await;
    assert!(old_failed, "old planner should fail on its 50-token cap");
    let old_err = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .find(|a| a.id == old_planner.id)
        .and_then(|a| a.error)
        .unwrap_or_default();
    assert!(old_err.to_ascii_lowercase().contains("token budget"), "old planner error={old_err:?}");
    // Simulate a run persisted by the legacy failed-run path: failed on its token budget with
    // its old planner tree still present in the hub.
    state
        .update_run(&run.id, |r| {
            r.status = RunStatus::Failed;
            r.subnet_planner_id = Some(old_planner.id.clone());
            r.error = Some(format!("planner agent {} failed: {old_err}", old_planner.id));
            r.summary = Some(format!("limit exhausted: planner agent {} failed: {old_err}", old_planner.id));
            r.finished_at = Some(now_iso());
        })
        .unwrap();

    // Legacy token grant revives the run with a fresh planner; dead-tree agents stay failed.
    let res = grant_run_tokens(&state, &run.id, 5_000_000).await.unwrap();
    assert_eq!(res["resumed"], true, "{res}");
    assert_eq!(res["frozen_before"], false, "{res}");
    assert_eq!(
        res["resumed_agents"].as_array().map(|a| a.len()).unwrap_or(1),
        0,
        "dead-tree agents must not be resumed by a legacy revive: {res}"
    );
    // A second grant immediately after the revive (before the fresh planner exists) must not
    // adopt the dead tree either: a non-frozen run never adopts a terminal goals/planner root.
    let res_immediate = grant_run_tokens(&state, &run.id, 1_000_000).await.unwrap();
    assert_eq!(res_immediate["resumed"], false, "{res_immediate}");
    assert_eq!(
        res_immediate["resumed_agents"].as_array().map(|a| a.len()).unwrap_or(1),
        0,
        "no dead-tree agent may be resumed before the fresh planner exists: {res_immediate}"
    );
    let old_after_immediate = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .find(|a| a.id == old_planner.id)
        .expect("old planner retained");
    assert_eq!(
        old_after_immediate.phase, "failed",
        "the old dead-tree planner is untouched by the immediate second grant: {old_after_immediate:?}"
    );
    let fresh_live = wait_until(Duration::from_secs(40), || {
        let state = state.clone();
        let old = old_planner.id.clone();
        let rid = run.id.clone();
        async move {
            let Ok(hub) = sidecar::client(&state).await else { return false };
            let Ok(agents) = hub.list_agents().await else { return false };
            agents
                .iter()
                .any(|a| a.tenant.as_deref() == Some(rid.as_str()) && a.role() == "planner" && a.id != old && !a.is_terminal())
        }
    })
    .await;
    assert!(fresh_live, "legacy revive should spawn a fresh planner");
    let fresh_id = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .find(|a| a.tenant.as_deref() == Some(run.id.as_str()) && a.role() == "planner" && a.id != old_planner.id && !a.is_terminal())
        .expect("fresh planner")
        .id;

    // A later grant while the fresh planner is active must not resurrect the old failed planner.
    let res2 = grant_run_tokens(&state, &run.id, 1_000_000).await.unwrap();
    let resumed2 = res2["resumed_agents"].as_array().cloned().unwrap_or_default();
    assert!(
        resumed2.iter().all(|a| a["agent_id"] != old_planner.id.as_str()),
        "the old failed planner must not be resumed by a later grant: {res2}"
    );
    assert_eq!(res2["frozen_before"], false, "{res2}");
    assert!(
        res2["agent_grant"]["agent_id"] == fresh_id.as_str()
            || res2["pending_grant"].as_u64().unwrap_or(0) > 0,
        "the fresh planner receives the later grant: {res2}"
    );
    let old_after = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .find(|a| a.id == old_planner.id)
        .expect("old planner retained as history");
    assert_eq!(old_after.phase, "failed", "old dead-tree planner stays failed: {old_after:?}");

    let (final_run, approved, _) =
        wait_for_run_completion_approving(&state, &run.id, Duration::from_secs(120)).await;
    assert_eq!(
        final_run.status,
        RunStatus::Completed,
        "error={:?} summary={:?}",
        final_run.error,
        final_run.summary
    );
    assert!(approved >= 1);
    assert_eq!(
        final_run.subnet_planner_id.as_deref(),
        Some(fresh_id.as_str()),
        "the fresh planner drives the revived run"
    );
    let planners: Vec<AgentSummary> = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()) && a.role() == "planner")
        .collect();
    assert_eq!(planners.len(), 2, "old dead-tree planner + fresh planner: {planners:#?}");
    assert!(planners.iter().all(|a| a.id == old_planner.id || a.id == fresh_id));
    assert_eq!(
        planners.iter().find(|a| a.id == old_planner.id).map(|a| a.phase.as_str()),
        Some("failed")
    );
    let findings = state.db.list_findings_for_run(&run.id).unwrap();
    assert!(findings.iter().any(|f| f.status == FindingStatus::Confirmed));

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn historical_cancelled_planner_does_not_block_frozen_root_grant() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");

    let llm = start_mock_llm().await;
    // Slow model calls let the historical planner be cancelled before it fails on its budget.
    llm.slow.store(true, Ordering::SeqCst);
    let (cfg, dir) = temp_config("freeze-cancelled-planner", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    state.db.set_setting("agent_planner_token_budget", "50").unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state))
        .await
        .expect("sidecar start");

    let mut req = autonomous_request("Confirm the target contract is exploitable and map its state");
    req.token_budget = Some(0);
    let run = crate::pipeline::create_run(&state, req).unwrap();
    let _ = state.update_run(&run.id, |r| {
        r.status = RunStatus::Planning;
        r.started_at = Some(now_iso());
    });
    let hub = sidecar::client(&state).await.unwrap();
    let run_now = state.db.get_run(&run.id).unwrap().unwrap();
    let goals_prompt = supervisor::build_goals_prompt(&state, &run_now).unwrap();
    let _goals = hub.spawn("goals", &goals_prompt, Some(&run.id)).await.unwrap();
    let proposed = wait_until(Duration::from_secs(40), || {
        let state = state.clone();
        let id = run.id.clone();
        async move {
            state
                .db
                .list_goals(&id)
                .map(|gs| gs.iter().filter(|g| g.source != "operator").count() >= 2)
                .unwrap_or(false)
        }
    })
    .await;
    assert!(proposed, "goals agent should propose the goal tree");
    let goals_now = state.db.list_goals(&run.id).unwrap();
    let run_after_goals = state.db.get_run(&run.id).unwrap().unwrap();
    let planner_prompt = supervisor::build_planner_prompt(&state, &run_after_goals, &goals_now).unwrap();

    // Historical planner from an earlier tree (e.g. before an upgrade): terminated as cancelled,
    // with no error, so it is not a token-budget failure.
    let old_planner = hub
        .spawn_with_unbounded_children("planner", &planner_prompt, Some(&run.id), true)
        .await
        .unwrap();
    hub.cancel(&old_planner.id).await.unwrap();
    let old_cancelled = wait_until(Duration::from_secs(20), || {
        let state = state.clone();
        let id = old_planner.id.clone();
        async move {
            let Ok(hub) = sidecar::client(&state).await else { return false };
            let Ok(agents) = hub.list_agents().await else { return false };
            agents.iter().any(|a| a.id == id && a.phase == "cancelled")
        }
    })
    .await;
    assert!(old_cancelled, "historical planner should be cancelled");

    // Current planner root fails on its own 50-token budget; the run is frozen on it.
    let current = hub
        .spawn_with_unbounded_children("planner", &planner_prompt, Some(&run.id), true)
        .await
        .unwrap();
    let current_failed = wait_until(Duration::from_secs(40), || {
        let state = state.clone();
        let id = current.id.clone();
        async move {
            let Ok(hub) = sidecar::client(&state).await else { return false };
            let Ok(agents) = hub.list_agents().await else { return false };
            agents.iter().any(|a| a.id == id && a.phase == "failed")
        }
    })
    .await;
    assert!(current_failed, "current planner should fail on its 50-token cap");
    let current_err = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .find(|a| a.id == current.id)
        .and_then(|a| a.error)
        .unwrap_or_default();
    assert!(
        current_err.to_ascii_lowercase().contains("token budget"),
        "current planner error={current_err:?}"
    );
    let reason = format!("planner agent {} failed on token budget: {current_err}", current.id);
    state
        .update_run(&run.id, |r| {
            r.status = RunStatus::Running;
            r.frozen = true;
            r.freeze_reason = Some(reason.clone());
            r.frozen_at = Some(now_iso());
        })
        .unwrap();

    supervisor::start_autonomous_run(&state, &run.id).await.unwrap();
    let attached = wait_until(Duration::from_secs(30), || {
        let id = run.id.clone();
        async move { supervisor::is_supervised(&id) }
    })
    .await;
    assert!(attached, "supervisor should attach to the frozen run");
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let cur = state.db.get_run(&run.id).unwrap().unwrap();
    assert!(!cur.status.is_terminal(), "frozen run must stay active: {cur:?}");
    assert!(cur.frozen, "run stays frozen until a grant tops up the current root: {cur:?}");
    assert_eq!(
        cur.subnet_planner_id.as_deref(),
        Some(current.id.as_str()),
        "the latest root planner is adopted as current: {cur:?}"
    );
    let agents = hub.list_agents().await.unwrap();
    assert_eq!(
        agents
            .iter()
            .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()) && a.role() == "planner" && a.phase != "cancelled")
            .count(),
        1,
        "no fresh planner is spawned while frozen: {agents:#?}"
    );

    let res = grant_run_tokens(&state, &run.id, 5_000_000).await.unwrap();
    assert_eq!(res["frozen_before"], true, "{res}");
    assert_eq!(res["resumed"], false, "{res}");
    let resumed = res["resumed_agents"].as_array().cloned().unwrap_or_default();
    assert!(
        resumed.iter().any(|a| a["role"] == "planner" && a["agent_id"] == current.id),
        "the current failed planner must resume despite a historical cancelled planner: {res}"
    );
    assert!(
        resumed.iter().all(|a| a["agent_id"] != old_planner.id.as_str()),
        "the historical cancelled planner must never be resumed: {res}"
    );

    let (final_run, approved, saw_unfrozen) =
        wait_for_run_completion_approving(&state, &run.id, Duration::from_secs(120)).await;
    assert!(saw_unfrozen, "run must visibly unfreeze before completing: {final_run:?}");
    assert_eq!(
        final_run.status,
        RunStatus::Completed,
        "error={:?} summary={:?}",
        final_run.error,
        final_run.summary
    );
    assert!(approved >= 1);
    assert_eq!(
        final_run.subnet_planner_id.as_deref(),
        Some(current.id.as_str()),
        "the same current planner drives the run"
    );
    let old_final = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .find(|a| a.id == old_planner.id)
        .expect("historical planner retained");
    assert_eq!(old_final.phase, "cancelled", "historical planner stays cancelled: {old_final:?}");
    let findings = state.db.list_findings_for_run(&run.id).unwrap();
    assert!(findings.iter().any(|f| f.status == FindingStatus::Confirmed));

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn outdated_failed_goals_root_is_upgraded_and_grant_unfreezes() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");

    let llm = start_mock_llm().await;
    let (cfg, dir) = temp_config("freeze-outdated-goals", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    // Tiny goals cap: the goals agent fails on its own token budget before proposing anything.
    state.db.set_setting("agent_goals_token_budget", "50").unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state))
        .await
        .expect("sidecar start");

    let mut req = autonomous_request("Confirm the target contract is exploitable and map its state");
    req.token_budget = Some(0);
    let run = crate::pipeline::create_run(&state, req).unwrap();
    let _ = state.update_run(&run.id, |r| {
        r.status = RunStatus::Planning;
        r.started_at = Some(now_iso());
    });
    let hub = sidecar::client(&state).await.unwrap();
    let run_now = state.db.get_run(&run.id).unwrap().unwrap();
    let goals_prompt = supervisor::build_goals_prompt(&state, &run_now).unwrap();
    let old_goals = hub.spawn("goals", &goals_prompt, Some(&run.id)).await.unwrap();
    let old_failed = wait_until(Duration::from_secs(40), || {
        let state = state.clone();
        let id = old_goals.id.clone();
        async move {
            let Ok(hub) = sidecar::client(&state).await else { return false };
            let Ok(agents) = hub.list_agents().await else { return false };
            agents.iter().any(|a| a.id == id && a.phase == "failed")
        }
    })
    .await;
    assert!(old_failed, "goals agent should fail on its 50-token cap");
    let old_err = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .find(|a| a.id == old_goals.id)
        .and_then(|a| a.error)
        .unwrap_or_default();
    assert!(old_err.to_ascii_lowercase().contains("token budget"), "goals error={old_err:?}");
    let reason = format!("goals agent {} failed on token budget: {old_err}", old_goals.id);
    state
        .update_run(&run.id, |r| {
            r.status = RunStatus::Running;
            r.frozen = true;
            r.freeze_reason = Some(reason);
            r.frozen_at = Some(now_iso());
        })
        .unwrap();

    // Cluster change while the run is frozen: the goals prompt changes, so the failed goals
    // root becomes outdated and the hub will not place/resume it.
    stop(&state).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut opts_v2 = test_hcl_options(&state);
    let mut prompts = PromptSet::load(&state.config.prompts_dir).unwrap();
    prompts.goals.push_str("\n\n[outdated-goals-test] goals prompt changed\n");
    opts_v2.prompts_override = Some(prompts);
    sidecar::start_with_options(&state, opts_v2)
        .await
        .expect("sidecar restart on cluster v2");
    let hub = sidecar::client(&state).await.unwrap();
    assert!(
        hub.list_agents()
            .await
            .unwrap()
            .iter()
            .any(|a| a.id == old_goals.id && a.outdated),
        "the old goals root should be outdated after the prompt change"
    );

    // Boot recovery upgrades the outdated failed goals root and reattaches to the frozen run.
    supervisor::resume_active_runs(&state).await;
    let attached = wait_until(Duration::from_secs(30), || {
        let id = run.id.clone();
        async move { supervisor::is_supervised(&id) }
    })
    .await;
    assert!(attached, "supervisor should reattach the frozen run");
    let upgraded = wait_until(Duration::from_secs(30), || {
        let state = state.clone();
        let rid = run.id.clone();
        let old = old_goals.id.clone();
        async move {
            let Ok(hub) = sidecar::client(&state).await else { return false };
            let Ok(agents) = hub.list_agents().await else { return false };
            agents.iter().any(|a| {
                a.tenant.as_deref() == Some(rid.as_str())
                    && a.role() == "goals"
                    && a.id != old
                    && !a.outdated
            })
        }
    })
    .await;
    if !upgraded {
        let agents = hub.list_agents().await.unwrap_or_default();
        panic!("recovery did not upgrade the outdated failed goals root: agents={agents:#?}");
    }
    let new_goals = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .find(|a| {
            a.tenant.as_deref() == Some(run.id.as_str())
                && a.role() == "goals"
                && a.id != old_goals.id
                && !a.outdated
        })
        .expect("upgraded goals root");
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let cur = state.db.get_run(&run.id).unwrap().unwrap();
    assert!(!cur.status.is_terminal(), "frozen run must not terminate on recovery: {cur:?}");
    assert!(cur.frozen, "run stays frozen until a grant tops up the upgraded root: {cur:?}");
    let agents_now = hub.list_agents().await.unwrap();
    let old_now = agents_now.iter().find(|a| a.id == old_goals.id).expect("old goals root retained");
    assert_eq!(old_now.phase, "failed", "old outdated goals root stays failed as history: {old_now:?}");
    assert!(old_now.outdated, "old goals root remains outdated: {old_now:?}");

    let res = grant_run_tokens(&state, &run.id, 5_000_000).await.unwrap();
    assert_eq!(res["frozen_before"], true, "{res}");
    assert_eq!(res["resumed"], false, "{res}");
    let resumed_goals = res["resumed_agents"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["role"] == "goals"))
        .and_then(|x| x["agent_id"].as_str())
        .map(str::to_string);
    let granted_goals = (res["agent_grant"]["role"] == "goals")
        .then(|| res["agent_grant"]["agent_id"].as_str().map(str::to_string))
        .flatten();
    let target_goals = resumed_goals.or(granted_goals).unwrap_or_default();
    assert_eq!(
        target_goals, new_goals.id,
        "the grant must target the upgraded goals root, not the outdated one: {res}"
    );

    let (final_run, approved, saw_unfrozen) =
        wait_for_run_completion_approving(&state, &run.id, Duration::from_secs(120)).await;
    assert!(saw_unfrozen, "run must visibly unfreeze before completing: {final_run:?}");
    assert_eq!(
        final_run.status,
        RunStatus::Completed,
        "error={:?} summary={:?}",
        final_run.error,
        final_run.summary
    );
    assert!(approved >= 1);
    assert!(!final_run.frozen && final_run.freeze_reason.is_none());
    let goals_agents: Vec<AgentSummary> = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()) && a.role() == "goals")
        .collect();
    assert_eq!(
        goals_agents.iter().find(|a| a.id == old_goals.id).map(|a| a.phase.as_str()),
        Some("failed"),
        "the old outdated goals root is never resumed: {goals_agents:#?}"
    );
    let new_final = goals_agents
        .iter()
        .find(|a| a.id == new_goals.id)
        .expect("upgraded goals root retained");
    assert_ne!(new_final.phase, "failed", "the upgraded goals root finished decomposition: {new_final:?}");
    let proposed_goals = state
        .db
        .list_goals(&run.id)
        .unwrap()
        .iter()
        .filter(|g| g.source != "operator")
        .count();
    assert_eq!(proposed_goals, 2, "goals proposed exactly once by the resumed root");
    let findings = state.db.list_findings_for_run(&run.id).unwrap();
    assert!(findings.iter().any(|f| f.status == FindingStatus::Confirmed));

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn outdated_failed_planner_root_is_upgraded_and_grant_unfreezes() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");

    let llm = start_mock_llm().await;
    let (cfg, dir) = temp_config("freeze-outdated-planner", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    state.db.set_setting("agent_planner_token_budget", "50").unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state))
        .await
        .expect("sidecar start");

    let mut req = autonomous_request("Confirm the target contract is exploitable and map its state");
    req.token_budget = Some(0);
    let run = crate::pipeline::create_run(&state, req).unwrap();
    let _ = state.update_run(&run.id, |r| {
        r.status = RunStatus::Planning;
        r.started_at = Some(now_iso());
    });
    let hub = sidecar::client(&state).await.unwrap();
    let run_now = state.db.get_run(&run.id).unwrap().unwrap();
    let goals_prompt = supervisor::build_goals_prompt(&state, &run_now).unwrap();
    let _goals = hub.spawn("goals", &goals_prompt, Some(&run.id)).await.unwrap();
    let proposed = wait_until(Duration::from_secs(40), || {
        let state = state.clone();
        let id = run.id.clone();
        async move {
            state
                .db
                .list_goals(&id)
                .map(|gs| gs.iter().filter(|g| g.source != "operator").count() >= 2)
                .unwrap_or(false)
        }
    })
    .await;
    assert!(proposed, "goals agent should propose the goal tree");
    let goals_now = state.db.list_goals(&run.id).unwrap();
    let run_after_goals = state.db.get_run(&run.id).unwrap().unwrap();
    let planner_prompt = supervisor::build_planner_prompt(&state, &run_after_goals, &goals_now).unwrap();
    let old_planner = hub
        .spawn_with_unbounded_children("planner", &planner_prompt, Some(&run.id), true)
        .await
        .unwrap();
    let old_failed = wait_until(Duration::from_secs(40), || {
        let state = state.clone();
        let id = old_planner.id.clone();
        async move {
            let Ok(hub) = sidecar::client(&state).await else { return false };
            let Ok(agents) = hub.list_agents().await else { return false };
            agents.iter().any(|a| a.id == id && a.phase == "failed")
        }
    })
    .await;
    assert!(old_failed, "planner should fail on its 50-token cap");
    let old_err = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .find(|a| a.id == old_planner.id)
        .and_then(|a| a.error)
        .unwrap_or_default();
    assert!(old_err.to_ascii_lowercase().contains("token budget"), "planner error={old_err:?}");
    let reason = format!("planner agent {} failed on token budget: {old_err}", old_planner.id);
    state
        .update_run(&run.id, |r| {
            r.status = RunStatus::Running;
            r.frozen = true;
            r.freeze_reason = Some(reason);
            r.frozen_at = Some(now_iso());
            r.subnet_planner_id = Some(old_planner.id.clone());
        })
        .unwrap();

    // Cluster change while frozen: the planner prompt changes, so the failed planner root (and
    // its tree) becomes outdated.
    stop(&state).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut opts_v2 = test_hcl_options(&state);
    let mut prompts = PromptSet::load(&state.config.prompts_dir).unwrap();
    prompts.planner.push_str("\n\n[outdated-planner-test] planner prompt changed\n");
    opts_v2.prompts_override = Some(prompts);
    sidecar::start_with_options(&state, opts_v2)
        .await
        .expect("sidecar restart on cluster v2");
    let hub = sidecar::client(&state).await.unwrap();
    assert!(
        hub.list_agents()
            .await
            .unwrap()
            .iter()
            .any(|a| a.id == old_planner.id && a.outdated),
        "the old planner root should be outdated after the prompt change"
    );

    supervisor::resume_active_runs(&state).await;
    let attached = wait_until(Duration::from_secs(30), || {
        let id = run.id.clone();
        async move { supervisor::is_supervised(&id) }
    })
    .await;
    assert!(attached, "supervisor should reattach the frozen run");
    let upgraded = wait_until(Duration::from_secs(30), || {
        let state = state.clone();
        let rid = run.id.clone();
        let old = old_planner.id.clone();
        async move {
            let Ok(hub) = sidecar::client(&state).await else { return false };
            let Ok(agents) = hub.list_agents().await else { return false };
            agents.iter().any(|a| {
                a.tenant.as_deref() == Some(rid.as_str())
                    && a.role() == "planner"
                    && a.id != old
                    && !a.outdated
            })
        }
    })
    .await;
    if !upgraded {
        let agents = hub.list_agents().await.unwrap_or_default();
        panic!("recovery did not upgrade the outdated failed planner root: agents={agents:#?}");
    }
    let new_planner = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .find(|a| {
            a.tenant.as_deref() == Some(run.id.as_str())
                && a.role() == "planner"
                && a.id != old_planner.id
                && !a.outdated
        })
        .expect("upgraded planner root");
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let cur = state.db.get_run(&run.id).unwrap().unwrap();
    assert!(!cur.status.is_terminal(), "frozen run must not terminate on recovery: {cur:?}");
    assert!(cur.frozen, "run stays frozen until a grant tops up the upgraded root: {cur:?}");
    assert_eq!(
        cur.subnet_planner_id.as_deref(),
        Some(new_planner.id.as_str()),
        "the run's planner follows the upgraded copy: {cur:?}"
    );
    let old_now = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .find(|a| a.id == old_planner.id)
        .expect("old planner retained");
    assert_eq!(old_now.phase, "failed", "old outdated planner stays failed as history: {old_now:?}");
    assert!(old_now.outdated, "old planner remains outdated: {old_now:?}");

    let res = grant_run_tokens(&state, &run.id, 5_000_000).await.unwrap();
    assert_eq!(res["frozen_before"], true, "{res}");
    assert_eq!(res["resumed"], false, "{res}");
    let resumed_planner = res["resumed_agents"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["role"] == "planner"))
        .and_then(|x| x["agent_id"].as_str())
        .map(str::to_string);
    let granted_planner = (res["agent_grant"]["role"] == "planner")
        .then(|| res["agent_grant"]["agent_id"].as_str().map(str::to_string))
        .flatten();
    let target_planner = resumed_planner.or(granted_planner).unwrap_or_default();
    assert_eq!(
        target_planner, new_planner.id,
        "the grant must target the upgraded planner root, not the outdated one: {res}"
    );

    let (final_run, approved, saw_unfrozen) =
        wait_for_run_completion_approving(&state, &run.id, Duration::from_secs(120)).await;
    assert!(saw_unfrozen, "run must visibly unfreeze before completing: {final_run:?}");
    assert_eq!(
        final_run.status,
        RunStatus::Completed,
        "error={:?} summary={:?}",
        final_run.error,
        final_run.summary
    );
    assert!(approved >= 1);
    assert!(!final_run.frozen && final_run.freeze_reason.is_none());
    assert_eq!(
        final_run.subnet_planner_id.as_deref(),
        Some(new_planner.id.as_str()),
        "the upgraded planner drives the run"
    );
    let planners: Vec<AgentSummary> = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()) && a.role() == "planner")
        .collect();
    assert_eq!(planners.len(), 2, "old planner + upgraded copy: {planners:#?}");
    assert_eq!(
        planners.iter().find(|a| a.id == old_planner.id).map(|a| a.phase.as_str()),
        Some("failed"),
        "the old outdated planner is never resumed: {planners:#?}"
    );
    assert!(
        planners.iter().find(|a| a.id == new_planner.id).is_some_and(|a| !a.is_terminal()),
        "the upgraded planner finished the run: {planners:#?}"
    );
    let findings = state.db.list_findings_for_run(&run.id).unwrap();
    assert!(findings.iter().any(|f| f.status == FindingStatus::Confirmed));

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn paused_frozen_failed_root_grant_defers_resume_until_operator_resume() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");

    let llm = start_mock_llm().await;
    let (cfg, dir) = temp_config("freeze-paused-root", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    state.db.set_setting("agent_planner_token_budget", "50").unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state))
        .await
        .expect("sidecar start");

    let mut req = autonomous_request("Confirm the target contract is exploitable and map its state");
    req.token_budget = Some(0);
    let run = crate::pipeline::create_run(&state, req).unwrap();
    crate::pipeline::start_run(state.clone(), run.id.clone()).await.unwrap();

    let frozen = wait_for_frozen(&state, &run.id, Duration::from_secs(60)).await;
    assert!(
        frozen.freeze_reason.as_deref().unwrap_or("").contains("planner agent"),
        "freeze_reason={:?}",
        frozen.freeze_reason
    );
    let hub = sidecar::client(&state).await.unwrap();
    let planner_id = match frozen.subnet_planner_id.clone() {
        Some(p) => p,
        None => hub
            .list_agents()
            .await
            .unwrap()
            .into_iter()
            .find(|a| a.tenant.as_deref() == Some(run.id.as_str()) && a.role() == "planner")
            .map(|a| a.id)
            .expect("planner root"),
    };

    // Operator pause while frozen.
    supervisor::pause(&state, &run.id, "safe").await.unwrap();
    let paused = state.db.get_run(&run.id).unwrap().unwrap();
    assert_eq!(paused.status, RunStatus::Paused);
    assert!(paused.frozen, "operator pause keeps the freeze: {paused:?}");
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Token grant while paused: the budget is topped up, but no agent may resume until Resume.
    let res = grant_run_tokens(&state, &run.id, 5_000_000).await.unwrap();
    assert_eq!(res["frozen_before"], true, "{res}");
    assert_eq!(res["resumed"], false, "{res}");
    assert_eq!(res["stays_frozen"], true, "{res}");
    assert_eq!(res["paused"], true, "{res}");
    assert_eq!(res["resumed_agent_count"], 0, "no agent may resume while paused: {res}");
    let deferred = res["deferred_agents"].as_array().cloned().unwrap_or_default();
    assert!(
        deferred
            .iter()
            .any(|a| a["role"] == "planner" && a["agent_id"] == planner_id),
        "the failed root is topped up and its resume deferred: {res}"
    );
    assert_eq!(res["deferred_agent_count"], 1, "{res}");
    assert!(
        res["warnings"]
            .as_array()
            .map(|w| w.iter().any(|x| x.as_str().unwrap_or("").contains("the run is paused")))
            .unwrap_or(false),
        "{res}"
    );
    let msg = res["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("the run is paused") && msg.contains("Resume it to unfreeze"),
        "message={msg:?}"
    );
    assert!(
        !msg.contains("frozen agents will resume automatically"),
        "paused grant must not promise an automatic resume: {msg:?}"
    );
    tokio::time::sleep(Duration::from_millis(700)).await;
    let still = state.db.get_run(&run.id).unwrap().unwrap();
    assert_eq!(still.status, RunStatus::Paused, "grant while paused must not resume the run: {still:?}");
    assert!(still.frozen, "frozen until operator Resume: {still:?}");
    let planner_now = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .find(|a| a.id == planner_id)
        .expect("planner retained");
    assert_eq!(
        planner_now.phase, "failed",
        "the topped-up root stays failed while the run is paused: {planner_now:?}"
    );

    // Wall grant while paused: the topped-up root has headroom, so there is no false "token
    // budget is still exhausted" warning; the run stays frozen (paused) until Resume.
    let wall = grant_run_wall(&state, &run.id, 3_600).await.unwrap();
    assert_eq!(wall["stays_frozen"], true, "{wall}");
    assert_eq!(wall["paused"], true, "{wall}");
    let wall_warnings: Vec<String> = wall["warnings"]
        .as_array()
        .map(|w| w.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    assert!(wall_warnings.iter().any(|w| w.contains("the run is paused")), "{wall}");
    assert!(
        !wall_warnings.iter().any(|w| w.contains("token budget is still exhausted")),
        "a topped-up root with headroom must not warn that tokens are still exhausted: {wall}"
    );
    let wall_msg = wall["message"].as_str().unwrap_or("");
    assert!(
        wall_msg.contains("the run is paused") && wall_msg.contains("Resume it to unfreeze"),
        "wall message={wall_msg:?}"
    );

    // Operator Resume: all limits are green now, so the frozen run unfreezes and the supervisor
    // resumes the topped-up failed root in place.
    let msg = supervisor::resume(&state, &run.id).await.unwrap();
    assert!(
        msg.contains("unfreezes") && msg.contains("automatically"),
        "resume message={msg:?}"
    );
    let (final_run, approved, saw_unfrozen) =
        wait_for_run_completion_approving(&state, &run.id, Duration::from_secs(120)).await;
    assert!(saw_unfrozen, "run must unfreeze after operator Resume: {final_run:?}");
    assert_eq!(
        final_run.status,
        RunStatus::Completed,
        "error={:?} summary={:?}",
        final_run.error,
        final_run.summary
    );
    assert!(approved >= 1);
    assert!(!final_run.frozen && final_run.freeze_reason.is_none());
    let agents_after: Vec<AgentSummary> = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()))
        .collect();
    let planners: Vec<&AgentSummary> = agents_after.iter().filter(|a| a.role() == "planner").collect();
    assert_eq!(planners.len(), 1, "same planner resumed: {agents_after:#?}");
    assert_eq!(planners[0].id, planner_id, "the same failed planner root resumed");
    assert!(agents_after.iter().all(|a| a.phase != "cancelled"));
    let findings = state.db.list_findings_for_run(&run.id).unwrap();
    assert!(findings.iter().any(|f| f.status == FindingStatus::Confirmed));

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn frozen_root_grant_smaller_than_overshoot_keeps_run_frozen() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");

    let llm = start_mock_llm().await;
    let (cfg, dir) = temp_config("freeze-small-grant", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    state.db.set_setting("agent_planner_token_budget", "50").unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state))
        .await
        .expect("sidecar start");

    let mut req = autonomous_request("Confirm the target contract is exploitable and map its state");
    req.token_budget = Some(0);
    let run = crate::pipeline::create_run(&state, req).unwrap();
    crate::pipeline::start_run(state.clone(), run.id.clone()).await.unwrap();

    let frozen = wait_for_frozen(&state, &run.id, Duration::from_secs(60)).await;
    assert!(
        frozen.freeze_reason.as_deref().unwrap_or("").contains("planner agent"),
        "freeze_reason={:?}",
        frozen.freeze_reason
    );
    let hub = sidecar::client(&state).await.unwrap();
    let planner_id = match frozen.subnet_planner_id.clone() {
        Some(p) => p,
        None => hub
            .list_agents()
            .await
            .unwrap()
            .into_iter()
            .find(|a| a.tenant.as_deref() == Some(run.id.as_str()) && a.role() == "planner")
            .map(|a| a.id)
            .expect("planner root"),
    };

    // 10 tokens: 50 + 10 = 60 max, while the failed call already used ~120. Still zero headroom:
    // the grant must not resume the root (it would re-fail) and the run must stay frozen.
    let small = grant_run_tokens(&state, &run.id, 10).await.unwrap();
    assert_eq!(small["frozen_before"], true, "{small}");
    assert_eq!(small["resumed"], false, "{small}");
    assert_eq!(small["stays_frozen"], true, "a grant below the overshoot keeps the run frozen: {small}");
    assert_eq!(small["resumed_agent_count"], 0, "{small}");
    assert!(
        small["resumed_agents"].as_array().map(|a| a.is_empty()).unwrap_or(false),
        "{small}"
    );
    let small_warnings: Vec<String> = small["warnings"]
        .as_array()
        .map(|w| w.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    assert!(
        small_warnings
            .iter()
            .any(|w| w.contains("smaller than the planner agent's token overshoot")),
        "warnings={small_warnings:?}"
    );
    let small_msg = small["message"].as_str().unwrap_or("");
    assert!(
        small_msg.contains("stays frozen because the leading agent's token budget is still exhausted"),
        "message={small_msg:?}"
    );
    assert!(
        !small_msg.contains("frozen agents will resume automatically"),
        "a too-small grant must not promise an automatic resume: {small_msg:?}"
    );
    tokio::time::sleep(Duration::from_millis(700)).await;
    let still = state.db.get_run(&run.id).unwrap().unwrap();
    assert!(
        still.frozen && !still.status.is_terminal(),
        "a too-small grant must not unfreeze or fail the run: {still:?}"
    );
    let planner_now = hub
        .list_agents()
        .await
        .unwrap()
        .into_iter()
        .find(|a| a.id == planner_id)
        .expect("planner retained");
    assert_eq!(planner_now.phase, "failed", "the failed root stays failed: {planner_now:?}");
    assert_eq!(planner_now.budget["max_tokens"], 60, "budget was topped up by the small grant: {planner_now:?}");

    // A full grant gives real headroom; the same planner resumes and the run completes.
    let full = grant_run_tokens(&state, &run.id, 5_000_000).await.unwrap();
    assert_eq!(full["frozen_before"], true, "{full}");
    assert_eq!(full["resumed"], false, "{full}");
    assert_eq!(full["stays_frozen"], false, "{full}");
    let resumed = full["resumed_agents"].as_array().cloned().unwrap_or_default();
    assert!(
        resumed
            .iter()
            .any(|a| a["role"] == "planner" && a["agent_id"] == planner_id),
        "the same planner root resumes: {full}"
    );
    let (final_run, approved, saw_unfrozen) =
        wait_for_run_completion_approving(&state, &run.id, Duration::from_secs(120)).await;
    assert!(saw_unfrozen, "run must visibly unfreeze before completing: {final_run:?}");
    assert_eq!(
        final_run.status,
        RunStatus::Completed,
        "error={:?} summary={:?}",
        final_run.error,
        final_run.summary
    );
    assert!(approved >= 1);
    assert!(!final_run.frozen && final_run.freeze_reason.is_none());
    assert_eq!(final_run.subnet_planner_id.as_deref(), Some(planner_id.as_str()));
    let findings = state.db.list_findings_for_run(&run.id).unwrap();
    assert!(findings.iter().any(|f| f.status == FindingStatus::Confirmed));

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn max_rounds_wrapup_still_fails_run_without_freezing() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");
    std::env::set_var("LOOPHOLE_WRAPUP_GRACE_MS", "300");

    let llm = start_mock_llm().await;
    // The planner answers with holding text and idles without spawning workers: work stays open,
    // so the supervisor re-prompts it up to max_rounds and then wraps up.
    llm.goals_only.store(true, Ordering::SeqCst);
    let (cfg, dir) = temp_config("max-rounds-wrapup", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state))
        .await
        .expect("sidecar start");

    let mut req = autonomous_request("Confirm the target contract is exploitable and map its state");
    req.max_rounds = Some(1);
    req.token_budget = Some(10_000_000); // generous: only max_rounds may end the run
    let run = crate::pipeline::create_run(&state, req).unwrap();
    crate::pipeline::start_run(state.clone(), run.id.clone()).await.unwrap();

    let deadline = Instant::now() + Duration::from_secs(90);
    let final_run = loop {
        let cur = state.db.get_run(&run.id).unwrap().unwrap();
        if cur.status.is_terminal() {
            break cur;
        }
        assert!(Instant::now() < deadline, "max_rounds run did not finish: {cur:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(
        final_run.status,
        RunStatus::Failed,
        "max_rounds exhaustion still wraps up and fails: error={:?} summary={:?}",
        final_run.error,
        final_run.summary
    );
    assert!(!final_run.frozen, "max_rounds wrap-up fails; it does not freeze: {final_run:?}");
    assert!(final_run.freeze_reason.is_none(), "{final_run:?}");
    let err = final_run.error.clone().unwrap_or_default();
    assert!(err.contains("max rounds reached (1)"), "error={err:?}");
    let notes: Vec<String> = state
        .db
        .list_events(&run.id, 0, 5000)
        .unwrap_or_default()
        .into_iter()
        .filter(|e| e.kind == "note")
        .map(|e| e.message)
        .collect();
    assert!(
        notes
            .iter()
            .any(|m| m.contains("wrap-up requested") && m.contains("max rounds reached (1)")),
        "wrap-up note missing: {notes:?}"
    );

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn remap_subnet_agent_ids_rewrites_agent_references() {
    let (cfg, dir) = temp_config("remap-ids", "http://127.0.0.1:9/v1");
    let state = AppState::new(cfg).unwrap();
    let old_p = "11111111-1111-4111-8111-111111111111";
    let new_p = "22222222-2222-4222-8222-222222222222";
    let old_w = "33333333-3333-4333-8333-333333333333";
    let new_w = "44444444-4444-4444-8444-444444444444";
    let now = now_iso();
    let run = Run {
        id: "run_remap".into(),
        goal: "remap".into(),
        status: RunStatus::Running,
        kind: RunKind::Autonomous,
        subnet_planner_id: Some(old_p.into()),
        created_at: now.clone(),
        ..Default::default()
    };
    state.db.save_run(&run).unwrap();
    for (id, parent, role) in [(old_p, None, "planner"), (old_w, Some(old_p), "worker")] {
        state
            .db
            .save_subnet_agent(&SubnetAgent {
                agent_id: id.into(),
                run_id: "run_remap".into(),
                parent_agent_id: parent.map(ToString::to_string),
                role: role.into(),
                status: "running".into(),
                created_at: now.clone(),
                ..Default::default()
            })
            .unwrap();
    }
    state
        .db
        .save_intent(&Intent {
            id: "int_remap".into(),
            run_id: "run_remap".into(),
            agent_id: Some(old_w.into()),
            assigned_agent_id: Some(old_w.into()),
            title: "t".into(),
            status: IntentStatus::Running,
            created_at: now.clone(),
            ..Default::default()
        })
        .unwrap();
    state
        .db
        .save_fact(&Fact {
            id: "fact_remap".into(),
            run_id: "run_remap".into(),
            agent_id: Some(old_w.into()),
            text: format!("worker {old_w} saw it"),
            created_at: now.clone(),
            ..Default::default()
        })
        .unwrap();
    state
        .db
        .save_tool_call(&ToolCall {
            id: "tc_remap".into(),
            run_id: "run_remap".into(),
            subnet_agent_id: old_w.into(),
            call_id: "call_1".into(),
            tool: "workspace_list".into(),
            status: ToolCallStatus::Ok,
            created_at: now.clone(),
            ..Default::default()
        })
        .unwrap();
    state
        .db
        .save_approval(&Approval {
            id: "appr_remap".into(),
            run_id: "run_remap".into(),
            subnet_agent_id: Some(old_w.into()),
            call_id: Some("call_2".into()),
            tool: Some("sandbox_exec".into()),
            status: ApprovalStatus::Pending,
            created_at: now.clone(),
            ..Default::default()
        })
        .unwrap();
    state
        .agent_event(old_w, "run_remap", "note", &format!("worker {old_w} says hi"), json!({"agent": old_w}))
        .unwrap();
    state
        .db
        .save_code_artifact(&CodeArtifact {
            id: "art_remap".into(),
            name: "note".into(),
            description: format!("by {old_w}"),
            created_by: "agent".into(),
            created_agent_id: Some(old_w.into()),
            created_run_id: Some("run_remap".into()),
            created_at: now.clone(),
            updated_at: now.clone(),
            ..Default::default()
        })
        .unwrap();

    let pairs = vec![
        (old_p.to_string(), new_p.to_string()),
        (old_w.to_string(), new_w.to_string()),
    ];
    let changed = state.db.remap_subnet_agent_ids(&pairs).unwrap();
    assert!(changed >= 8, "expected every reference row to be rewritten, changed={changed}");

    // The run's planner id follows the copy.
    let run = state.db.get_run("run_remap").unwrap().unwrap();
    assert_eq!(run.subnet_planner_id.as_deref(), Some(new_p));
    // Mirrored agent rows: the old agents stay as history (with their own names), and the
    // upgraded copies appear under the new ids with fresh names and the remapped parent link.
    let rows = state.db.list_subnet_agents("run_remap").unwrap();
    let old_p_row = rows.iter().find(|r| r.agent_id == old_p).expect("old planner history row kept");
    let old_w_row = rows.iter().find(|r| r.agent_id == old_w).expect("old worker history row kept");
    assert_eq!(old_p_row.name, "Planner");
    assert_eq!(old_w_row.name, "Worker 1");
    let new_p_row = rows.iter().find(|r| r.agent_id == new_p).expect("upgraded planner row");
    let new_w_row = rows.iter().find(|r| r.agent_id == new_w).expect("upgraded worker row");
    assert!(new_p_row.parent_agent_id.is_none());
    assert_eq!(new_w_row.parent_agent_id.as_deref(), Some(new_p));
    assert_eq!(new_p_row.name, "Planner 2", "upgraded copy gets a fresh name");
    assert_eq!(new_w_row.name, "Worker 2");
    let names: std::collections::HashSet<&str> = rows.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names.len(), rows.len(), "agent names are unique within the run: {rows:#?}");
    // Intent: agent + assigned id.
    let intents = state.db.list_intents("run_remap").unwrap();
    let it = intents.iter().find(|i| i.id == "int_remap").unwrap();
    assert_eq!(it.agent_id.as_deref(), Some(new_w));
    assert_eq!(it.assigned_agent_id.as_deref(), Some(new_w));
    // Fact: agent id + embedded old id in text.
    let facts = state.db.list_facts("run_remap").unwrap();
    let f = facts.iter().find(|f| f.id == "fact_remap").unwrap();
    assert_eq!(f.agent_id.as_deref(), Some(new_w));
    assert!(f.text.contains(new_w) && !f.text.contains(old_w), "fact text not remapped: {}", f.text);
    // Tool call / approval / mirrored event.
    let calls = state.db.list_tool_calls("run_remap").unwrap();
    assert_eq!(calls.iter().find(|c| c.id == "tc_remap").unwrap().subnet_agent_id, new_w);
    let approvals = state.db.list_approvals("run_remap").unwrap();
    assert_eq!(
        approvals.iter().find(|a| a.id == "appr_remap").unwrap().subnet_agent_id.as_deref(),
        Some(new_w)
    );
    let events = state.db.list_events("run_remap", 0, 100).unwrap();
    assert!(
        events.iter().any(|e| {
            e.agent_id == new_w && e.message.contains(new_w) && !e.message.contains(old_w)
        }),
        "events={events:#?}"
    );
    // Code artifact provenance.
    let art = state.db.get_code_artifact("art_remap").unwrap().unwrap();
    assert_eq!(art.created_agent_id.as_deref(), Some(new_w));
    assert!(art.description.contains(new_w));
    // Idempotent second pass: nothing left to rewrite.
    assert_eq!(state.db.remap_subnet_agent_ids(&pairs).unwrap(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn agent_display_names_are_assigned_per_role_and_backfilled() {
    let (cfg, dir) = temp_config("agent-names", "http://127.0.0.1:9/v1");
    let state = AppState::new(cfg.clone()).unwrap();
    let now = now_iso();
    let save = |id: &str, role: &str| {
        state
            .db
            .save_subnet_agent(&SubnetAgent {
                agent_id: id.into(),
                run_id: "run_names".into(),
                role: role.into(),
                created_at: now.clone(),
                ..Default::default()
            })
            .unwrap();
    };
    save("p1", "planner");
    save("g1", "goals");
    save("w1", "worker");
    save("w2", "worker");
    save("r1", "reverse");
    save("t1", "retester");
    save("p2", "planner");
    let rows = state.db.list_subnet_agents("run_names").unwrap();
    let name = |id: &str| rows.iter().find(|r| r.agent_id == id).unwrap().name.clone();
    assert_eq!(name("p1"), "Planner");
    assert_eq!(name("p2"), "Planner 2");
    assert_eq!(name("g1"), "Goals");
    assert_eq!(name("w1"), "Worker 1");
    assert_eq!(name("w2"), "Worker 2");
    assert_eq!(name("r1"), "Reverse 1");
    assert_eq!(name("t1"), "Retester 1");

    // Saving the same row again never renames it; a role guessed wrong on first registration
    // (an unmirrored reverse agent that registered as a worker) corrects its auto name.
    let mut w2 = rows.iter().find(|r| r.agent_id == "w2").unwrap().clone();
    w2.status = "idle".into();
    state.db.save_subnet_agent(&w2).unwrap();
    assert_eq!(state.db.get_subnet_agent("w2").unwrap().unwrap().name, "Worker 2");
    let mut guessed = rows.iter().find(|r| r.agent_id == "w1").unwrap().clone();
    guessed.role = "reverse".into();
    state.db.save_subnet_agent(&guessed).unwrap();
    assert_eq!(state.db.get_subnet_agent("w1").unwrap().unwrap().name, "Reverse 2");
    // A new worker takes the next free worker name (Worker 2 is still used by w2).
    save("w3", "worker");
    assert_eq!(state.db.get_subnet_agent("w3").unwrap().unwrap().name, "Worker 3");

    // Rows persisted before display names existed are backfilled in creation order on open.
    drop(state);
    let db_path = cfg.db_path();
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let mut stmt = conn.prepare("SELECT agent_id, data FROM subnet_agents").unwrap();
        let rows: Vec<(String, String)> = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        drop(stmt);
        for (id, data) in rows {
            let mut v: Value = serde_json::from_str(&data).unwrap();
            v.as_object_mut().unwrap().remove("name");
            conn.execute(
                "UPDATE subnet_agents SET data = ?2 WHERE agent_id = ?1",
                rusqlite::params![id, v.to_string()],
            )
            .unwrap();
        }
    }
    let reopened = AppState::new(cfg.clone()).unwrap();
    let rows = reopened.db.list_subnet_agents("run_names").unwrap();
    let name = |id: &str| rows.iter().find(|r| r.agent_id == id).unwrap().name.clone();
    // Backfilled in creation order per role: p1, g1, w1 (role corrected to reverse), w2, r1, t1, p2, w3.
    assert_eq!(name("p1"), "Planner");
    assert_eq!(name("p2"), "Planner 2");
    assert_eq!(name("g1"), "Goals");
    assert_eq!(name("w1"), "Reverse 1");
    assert_eq!(name("r1"), "Reverse 2");
    assert_eq!(name("w2"), "Worker 1");
    assert_eq!(name("w3"), "Worker 2");
    assert_eq!(name("t1"), "Retester 1");
    let names: std::collections::HashSet<&str> =
        rows.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names.len(), rows.len(), "backfilled names unique: {rows:#?}");
    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn upgrade_outdated_agent_tree_remaps_and_resumes() {
    if !have_subnet() || !have_python3() {
        skip("subnet binary or python3 missing");
        return;
    }
    let _lock = integration_lock().await;
    std::env::set_var("LOOPHOLE_SUPERVISOR_POLL_MS", "100");
    std::env::set_var("LOOPHOLE_WRAPUP_GRACE_MS", "300");

    let llm = start_mock_llm().await;
    let (cfg, dir) = temp_config("upgrade-tree", &format!("{}/v1", llm.base_url));
    let bind = cfg.bind.clone();
    let state = AppState::new(cfg).unwrap();
    let wb = serve_at(&bind, test_workbench_router(state.clone())).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    sidecar::start_with_options(&state, test_hcl_options(&state)).await.expect("sidecar start");

    // ---- 1. a complete agent tree on the first cluster version -------------
    let run = crate::pipeline::create_run(&state, autonomous_request("Upgrade outdated agent tree run")).unwrap();
    crate::pipeline::start_run(state.clone(), run.id.clone()).await.unwrap();
    let mut approved = 0usize;
    let deadline = Instant::now() + Duration::from_secs(120);
    let done = loop {
        for a in state.db.list_approvals(&run.id).unwrap().iter().filter(|a| a.status == ApprovalStatus::Pending) {
            let _ = supervisor::decide_approval(&state, &run.id, &a.id, true, Some("approved by integration test")).await;
            approved += 1;
        }
        let cur = state.db.get_run(&run.id).unwrap().unwrap();
        if cur.status.is_terminal() {
            break cur;
        }
        assert!(Instant::now() < deadline, "initial run did not finish: {cur:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(done.status, RunStatus::Completed, "error={:?} summary={:?}", done.error, done.summary);
    let old_planner = done.subnet_planner_id.clone().expect("planner id");
    let hub = sidecar::client(&state).await.unwrap();
    let agents_v1 = hub.list_agents().await.unwrap();
    let old_tree: Vec<AgentSummary> = agents_v1
        .iter()
        .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()) && (a.id == old_planner || a.parent.as_deref() == Some(old_planner.as_str())))
        .cloned()
        .collect();
    assert!(old_tree.len() >= 2, "expected planner + workers, got {old_tree:#?}");
    let old_children: Vec<String> = old_tree.iter().filter(|a| a.id != old_planner).map(|a| a.id.clone()).collect();
    assert!(!old_children.is_empty());
    let old_intents = state.db.list_intents(&run.id).unwrap();
    let old_assigned: Vec<String> = old_intents
        .iter()
        .filter_map(|i| i.assigned_agent_id.clone().or_else(|| i.agent_id.clone()))
        .filter(|id| old_tree.iter().any(|a| a.id == *id))
        .collect();
    assert!(!old_assigned.is_empty(), "expected intents bound to the old tree");

    // ---- 2. restart the sidecar on a changed cluster (worker/reverse prompts) -------------
    stop(&state).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut opts_v2 = test_hcl_options(&state);
    let mut prompts = PromptSet::load(&state.config.prompts_dir).unwrap();
    prompts.worker.push_str("\n\n[upgrade-test v2] worker prompt changed\n");
    prompts.reverse.push_str("\n\n[upgrade-test v2] reverse prompt changed\n");
    opts_v2.prompts_override = Some(prompts);
    sidecar::start_with_options(&state, opts_v2).await.expect("sidecar restart on cluster v2");
    let hub = sidecar::client(&state).await.unwrap();
    let agents_v2 = hub.list_agents().await.unwrap();
    let planner_v2 = agents_v2.iter().find(|a| a.id == old_planner).expect("old planner persisted");
    assert!(!planner_v2.outdated, "planner prompt did not change, planner should still be current: {planner_v2:#?}");
    let outdated_children: Vec<&AgentSummary> = agents_v2
        .iter()
        .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()) && old_children.contains(&a.id))
        .filter(|a| a.outdated)
        .collect();
    assert!(
        !outdated_children.is_empty(),
        "changed worker/reverse prompts must make the old workers outdated: {agents_v2:#?}"
    );

    // The run is still active from the operator's point of view (workbench restarted/Sidecar
    // changed while it was running): upgrading is allowed.
    state
        .update_run(&run.id, |r| {
            r.status = RunStatus::Running;
            r.finished_at = None;
            r.error = None;
        })
        .unwrap();

    // ---- 3. operator upgrade: whole tree moved onto the current cluster -------------
    let res = crate::subnet::upgrade_run_agents(&state, &run.id).await.unwrap();
    assert_eq!(res["ok"], true, "{res}");
    let upgraded = res["upgraded"].as_array().expect("upgraded array");
    assert_eq!(upgraded.len(), 1, "one planner tree: {res}");
    let entry = &upgraded[0];
    assert_eq!(entry["old_root"].as_str(), Some(old_planner.as_str()));
    let new_planner = entry["new_root"].as_str().expect("new root").to_string();
    assert_ne!(new_planner, old_planner);
    assert_eq!(entry["count"].as_u64().unwrap() as usize, old_tree.len(), "{res}");
    let mapping = res["mapping"].as_object().unwrap();
    assert_eq!(mapping.get(&old_planner).and_then(Value::as_str), Some(new_planner.as_str()));
    let new_children: Vec<String> = old_children
        .iter()
        .map(|o| mapping.get(o).and_then(Value::as_str).expect("mapped worker").to_string())
        .collect();
    assert!(new_children.iter().all(|n| *n != new_planner && !old_children.contains(n)));
    assert!(res["cluster_version"].as_i64().is_some(), "cluster version reported: {res}");
    assert!(res["changed_rows"].as_u64().unwrap() > 0, "workbench rows remapped: {res}");

    // Hub side: old agents superseded by their copies; new agents current, same tree shape.
    let agents_v2b = hub.list_agents().await.unwrap();
    let by_id: std::collections::HashMap<&str, &AgentSummary> =
        agents_v2b.iter().map(|a| (a.id.as_str(), a)).collect();
    let old_planner_row = by_id[old_planner.as_str()];
    assert_eq!(old_planner_row.superseded_by.as_deref(), Some(new_planner.as_str()), "old planner superseded: {old_planner_row:#?}");
    assert_eq!(old_planner_row.phase, "cancelled");
    // The hub marks every old agent of an upgraded tree superseded by the new *root* (its
    // work goes on in the upgraded tree), and the old tree's agents are cancelled.
    for o in &old_children {
        let old = by_id[o.as_str()];
        assert_eq!(
            old.superseded_by.as_deref(),
            Some(new_planner.as_str()),
            "old worker {o} should be superseded by the upgraded root: {old:#?}"
        );
        assert_eq!(old.phase, "cancelled", "old worker {o} is cancelled: {old:#?}");
    }
    let new_planner_row = by_id[new_planner.as_str()];
    assert!(!new_planner_row.outdated, "upgraded planner is current: {new_planner_row:#?}");
    assert_eq!(new_planner_row.parent, None);
    assert_eq!(new_planner_row.tenant.as_deref(), Some(run.id.as_str()));
    for n in &new_children {
        let row = by_id[n.as_str()];
        assert!(!row.outdated, "upgraded worker {n} is current: {row:#?}");
        assert_eq!(row.parent.as_deref(), Some(new_planner.as_str()));
        assert_eq!(row.tenant.as_deref(), Some(run.id.as_str()));
    }

    // Workbench side: planner id, mirror rows, intents, tool calls, facts, events follow the copy.
    let run_row = state.db.get_run(&run.id).unwrap().unwrap();
    assert_eq!(run_row.subnet_planner_id.as_deref(), Some(new_planner.as_str()));
    let rows = state.db.list_subnet_agents(&run.id).unwrap();
    // Old agents stay as history mirrors with their own names; the upgraded copies get fresh
    // names and the remapped parent links.
    for old in std::iter::once(&old_planner).chain(old_children.iter()) {
        assert!(rows.iter().any(|r| r.agent_id == *old), "old history row {old} missing: {rows:#?}");
    }
    for new in std::iter::once(&new_planner).chain(new_children.iter()) {
        assert!(rows.iter().any(|r| r.agent_id == *new), "upgraded agent row {new} missing: {rows:#?}");
    }
    let old_planner_mirror = rows.iter().find(|r| r.agent_id == old_planner).expect("old planner mirror");
    let new_planner_mirror = rows.iter().find(|r| r.agent_id == new_planner).expect("new planner mirror");
    assert!(!old_planner_mirror.name.is_empty() && !new_planner_mirror.name.is_empty());
    assert_ne!(
        old_planner_mirror.name, new_planner_mirror.name,
        "upgraded planner gets a fresh name: {rows:#?}"
    );
    for new in &new_children {
        let r = rows.iter().find(|r| r.agent_id == *new).expect("upgraded worker mirror");
        assert_eq!(
            r.parent_agent_id.as_deref(),
            Some(new_planner.as_str()),
            "upgraded worker parent remapped: {r:#?}"
        );
    }
    let names: std::collections::HashSet<&str> = rows.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names.len(), rows.len(), "agent names unique within the run: {rows:#?}");
    let intents_after = state.db.list_intents(&run.id).unwrap();
    for id in &old_assigned {
        let mapped = mapping.get(id).and_then(Value::as_str).unwrap_or("");
        assert!(!mapped.is_empty(), "old assigned worker {id} not mapped");
        assert!(
            intents_after.iter().any(|i| {
                i.assigned_agent_id.as_deref() == Some(mapped) || i.agent_id.as_deref() == Some(mapped)
            }),
            "no intent follows mapped worker {mapped}: {intents_after:#?}"
        );
    }
    let old_set: std::collections::HashSet<&str> = std::iter::once(old_planner.as_str())
        .chain(old_children.iter().map(String::as_str))
        .collect();
    for t in state.db.list_tool_calls(&run.id).unwrap() {
        assert!(!old_set.contains(t.subnet_agent_id.as_str()), "tool call still references old agent: {t:#?}");
    }
    for f in state.db.list_facts(&run.id).unwrap() {
        if let Some(a) = f.agent_id.as_deref() {
            assert!(!old_set.contains(a), "fact still references old agent: {f:#?}");
        }
    }
    let upgrade_note = |e: &AgentEvent| {
        e.kind == "note" && e.message.contains("agents upgraded to the current cluster version")
    };
    let all_events = state.db.list_events(&run.id, 0, 5000).unwrap();
    assert!(
        all_events.iter().any(|e| upgrade_note(e) && e.agent_id == new_planner),
        "upgrade note recorded under the new planner"
    );
    for e in all_events.iter().filter(|e| !upgrade_note(e)) {
        assert!(!old_set.contains(e.agent_id.as_str()), "event still references old agent: {e:#?}");
        for old in &old_set {
            // The upgrade note itself records the old→new mapping; every other event follows
            // the copy (tool results, reports, prompts, ...).
            assert!(!e.data.to_string().contains(old), "event data still contains old agent {old}: {e:#?}");
            assert!(!e.message.contains(old), "event message still contains old agent {old}: {e:#?}");
        }
    }

    // Nothing left to upgrade; the hub is not asked again.
    let again = crate::subnet::upgrade_run_agents(&state, &run.id).await.unwrap();
    assert_eq!(again["upgraded"].as_array().unwrap().len(), 0, "{again}");
    assert!(again["message"].as_str().unwrap().contains("nothing to upgrade"), "{again}");
    let auto = upgrade::upgrade_outdated_for_run(&state, &hub, &run.id).await.unwrap();
    assert!(auto.is_none(), "no outdated tree remains: {auto:?}");

    // ---- 4. restart recovery: a second cluster change, run active, auto-upgrade + reattach ----
    stop(&state).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut opts_v3 = test_hcl_options(&state);
    let mut prompts = PromptSet::load(&state.config.prompts_dir).unwrap();
    prompts.planner.push_str("\n\n[upgrade-test v3] planner prompt changed\n");
    prompts.worker.push_str("\n\n[upgrade-test v3] worker prompt changed\n");
    opts_v3.prompts_override = Some(prompts);
    sidecar::start_with_options(&state, opts_v3).await.expect("sidecar restart on cluster v3");
    let hub = sidecar::client(&state).await.unwrap();
    let agents_v3 = hub.list_agents().await.unwrap();
    assert!(
        agents_v3.iter().any(|a| a.id == new_planner && a.outdated),
        "the planner copy should be outdated after the planner prompt change: {agents_v3:#?}"
    );
    state
        .update_run(&run.id, |r| {
            r.status = RunStatus::Running;
            r.finished_at = None;
            r.error = None;
        })
        .unwrap();
    // Boot recovery upgrades the outdated tree before reattaching; the supervisor adopts the
    // upgraded planner and finishes the run (all goals are already proven).
    supervisor::resume_active_runs(&state).await;
    let deadline = Instant::now() + Duration::from_secs(45);
    let final_run = loop {
        let cur = state.db.get_run(&run.id).unwrap().unwrap();
        if cur.status.is_terminal() && !supervisor::is_supervised(&run.id) {
            break cur;
        }
        assert!(
            Instant::now() < deadline,
            "recovered run did not finish: status={:?} error={:?} planner={:?} agents={:#?}",
            cur.status,
            cur.error,
            cur.subnet_planner_id,
            state.db.list_subnet_agents(&run.id).unwrap()
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    };
    assert_eq!(final_run.status, RunStatus::Completed, "error={:?} summary={:?}", final_run.error, final_run.summary);
    let planner_v3 = final_run.subnet_planner_id.clone().expect("planner after recovery");
    assert_ne!(planner_v3, new_planner, "recovery should have upgraded the outdated planner tree");
    let agents_v3b = hub.list_agents().await.unwrap();
    let by_id: std::collections::HashMap<&str, &AgentSummary> =
        agents_v3b.iter().map(|a| (a.id.as_str(), a)).collect();
    assert_eq!(
        by_id[new_planner.as_str()].superseded_by.as_deref(),
        Some(planner_v3.as_str()),
        "recovery upgrade supersedes the previous planner"
    );
    assert!(!by_id[planner_v3.as_str()].outdated, "recovered planner is current");
    // The upgraded tree is a fresh copy with the same shape (planner + current children); the
    // supervisor re-mirrors the superseded old agents as history (like any earlier attempt).
    let current_children: Vec<String> = agents_v3b
        .iter()
        .filter(|a| a.tenant.as_deref() == Some(run.id.as_str()) && a.parent.as_deref() == Some(planner_v3.as_str()))
        .map(|a| a.id.clone())
        .collect();
    assert!(!current_children.is_empty(), "recovered planner has upgraded children: {agents_v3b:#?}");
    let rows = state.db.list_subnet_agents(&run.id).unwrap();
    let planner_row = rows.iter().find(|r| r.agent_id == planner_v3).expect("mirror row for recovered planner");
    assert!(
        planner_row.usage_json.get("outdated") != Some(&json!(true)),
        "recovered planner row is current: {planner_row:#?}"
    );
    // Superseded old agents that the supervisor re-mirrors carry the superseded_by marker.
    if let Some(old_row) = rows.iter().find(|r| r.agent_id == new_planner) {
        assert_eq!(
            old_row.usage_json.get("superseded_by").and_then(Value::as_str),
            Some(planner_v3.as_str()),
            "old planner mirror row marked superseded: {old_row:#?}"
        );
    }
    // Every intent follows the current tree (no intent still points at an old-tree agent).
    let old_tree_ids: std::collections::HashSet<&str> = std::iter::once(old_planner.as_str())
        .chain(old_children.iter().map(String::as_str))
        .chain(std::iter::once(new_planner.as_str()))
        .chain(new_children.iter().map(String::as_str))
        .collect();
    for i in state.db.list_intents(&run.id).unwrap() {
        for aid in [i.agent_id.as_deref(), i.assigned_agent_id.as_deref()].into_iter().flatten() {
            assert!(!old_tree_ids.contains(aid), "intent {} still assigned to old-tree agent {aid}", i.id);
            assert!(
                aid == planner_v3 || current_children.iter().any(|c| c == aid),
                "intent {} assigned to {aid}, which is not in the recovered tree (planner {planner_v3}, children {current_children:?})",
                i.id
            );
        }
    }
    assert!(
        state
            .db
            .list_events(&run.id, 0, 5000)
            .unwrap()
            .iter()
            .any(|e| e.agent_id == planner_v3 && e.kind == "note" && e.message.contains("agents upgraded to the current cluster version")),
        "upgrade note recorded under the new planner"
    );

    // Terminal runs cannot be upgraded by the operator action.
    state.update_run(&run.id, |r| r.status = RunStatus::Completed).unwrap();
    let err = crate::subnet::upgrade_run_agents(&state, &run.id).await.unwrap_err().to_string();
    assert!(err.contains("has finished") && err.contains("active runs"), "err={err}");

    // ---- 5. wall grant on an active run whose tree became outdated: auto-upgrade ----
    // (Same hook as token grants: the grant upgrades the current tree before the supervisor
    // keeps driving it on the changed cluster; the run/planner row follows the upgraded root.)
    stop(&state).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut opts_v4 = test_hcl_options(&state);
    let mut prompts = PromptSet::load(&state.config.prompts_dir).unwrap();
    prompts.planner.push_str("\n\n[upgrade-test v4] planner prompt changed again\n");
    opts_v4.prompts_override = Some(prompts);
    sidecar::start_with_options(&state, opts_v4).await.expect("sidecar restart on cluster v4");
    let hub = sidecar::client(&state).await.unwrap();
    let agents_v4 = hub.list_agents().await.unwrap();
    let planner_v3_row = agents_v4.iter().find(|a| a.id == planner_v3).expect("v3 planner persisted");
    assert!(
        planner_v3_row.outdated,
        "planner prompt change must mark the current planner outdated: {planner_v3_row:#?}"
    );
    state
        .update_run(&run.id, |r| {
            r.status = RunStatus::Running;
            r.finished_at = None;
            r.error = None;
        })
        .unwrap();
    let wall = grant_run_wall(&state, &run.id, 3_600).await.unwrap();
    assert_eq!(wall["ok"], true, "{wall}");
    assert_eq!(wall["resumed"], false, "active run keeps running: {wall}");
    assert_eq!(wall["max_wall_secs"].as_u64(), Some(3_720), "120 s + 3600 s: {wall}");
    let up = wall["agents_upgraded"].as_array().expect("agents_upgraded");
    assert_eq!(up.len(), 1, "one planner tree upgraded by the wall grant: {wall}");
    assert_eq!(up[0]["old_root"].as_str(), Some(planner_v3.as_str()), "{wall}");
    let planner_v4 = up[0]["new_root"].as_str().expect("new root").to_string();
    assert_ne!(planner_v4, planner_v3);
    let moved = up[0]["count"].as_u64().expect("count");
    assert!(moved >= 1, "at least the planner moved: {wall}");
    assert_eq!(moved as usize, up[0]["new_agents"].as_array().unwrap().len());
    assert!(
        wall["message"]
            .as_str()
            .unwrap()
            .contains(&format!("upgraded {moved} outdated agent(s) to the current cluster version")),
        "wall message notes the upgrade: {wall}"
    );
    let after_wall = state.db.get_run(&run.id).unwrap().unwrap();
    assert_eq!(after_wall.status, RunStatus::Running);
    assert_eq!(
        after_wall.subnet_planner_id.as_deref(),
        Some(planner_v4.as_str()),
        "run planner row remapped to the upgraded root"
    );
    let agents_v4b = hub.list_agents().await.unwrap();
    let by_id: std::collections::HashMap<&str, &AgentSummary> =
        agents_v4b.iter().map(|a| (a.id.as_str(), a)).collect();
    assert_eq!(
        by_id[planner_v4.as_str()].superseded_by, None,
        "upgraded planner is current"
    );
    assert!(!by_id[planner_v4.as_str()].outdated, "upgraded planner not outdated");
    assert_eq!(
        by_id[planner_v3.as_str()].superseded_by.as_deref(),
        Some(planner_v4.as_str()),
        "old planner superseded by the wall-grant upgrade"
    );
    assert_eq!(by_id[planner_v3.as_str()].phase, "cancelled");
    assert!(
        state
            .db
            .list_events(&run.id, 0, 5000)
            .unwrap()
            .iter()
            .any(|e| e.agent_id == planner_v4 && e.kind == "note" && e.message.contains("agents upgraded to the current cluster version")),
        "upgrade note recorded under the wall-upgraded planner"
    );

    llm.handle.abort();
    wb.abort();
    stop(&state).await;
    let _ = std::fs::remove_dir_all(&dir);
}
