//! Axum HTTP server: REST API, SSE live events, MCP JSON-RPC, embedded SPA.
//!
//! Everything the browser sees is served from this process. The API contract is
//! documented in `docs/API.md`.

use crate::model::*;
use crate::state::AppState;
use crate::{attacks, freenet, pipeline, report, skills, ui};
use axum::extract::{Path, Query, State};
use base64::Engine as _;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use futures::{Stream, StreamExt};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;

type App = Arc<AppState>;

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }
    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: format!("{e:#}"),
        }
    }
}

impl From<String> for ApiError {
    fn from(e: String) -> Self {
        Self::bad(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

type ApiResult<T> = Result<Json<T>, ApiError>;

pub fn router(state: App) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/style.css", get(style))
        .route("/app.js", get(app_js))
        .route("/favicon.ico", get(|| async { StatusCode::NO_CONTENT }))
        // --- health / dashboard / settings
        .route("/api/health", get(health))
        .route("/api/dashboard", get(dashboard))
        .route("/api/settings", get(get_settings).put(put_settings))
        .route("/api/events", get(sse_events))
        // --- testnets
        .route("/api/testnets", get(list_testnets).post(start_testnet))
        .route("/api/testnets/{id}", get(get_testnet).delete(delete_testnet).patch(resize_testnet))
        .route("/api/testnets/{id}/stop", post(stop_testnet))
        .route("/api/testnets/{id}/restart", post(restart_testnet))
        .route("/api/testnets/{id}/resize", post(resize_testnet))
        .route("/api/testnets/{id}/logs", get(node_logs))
        .route("/api/testnets/{id}/smoke", post(smoke_test))
        .route("/api/testnets/{id}/import", post(import_contract))
        .route("/api/testnets/{id}/instances", get(testnet_instances))
        // --- contracts / instances
        .route("/api/contracts", get(list_contracts).post(register_contract))
        .route("/api/contracts/{id}", get(get_contract))
        .route("/api/contracts/{id}/wasm", get(contract_wasm))
        .route("/api/instances", get(list_instances))
        .route("/api/instances/{id}", get(get_instance).delete(delete_instance))
        .route("/api/instances/{id}/state", get(instance_state))
        .route("/api/instances/{id}/manual-update", post(instance_manual_update))
        // --- vectors
        .route("/api/vectors", get(list_vectors))
        .route("/api/vectors/{id}", get(get_vector))
        .route("/api/vectors/{id}/run", post(run_vector))
        .route("/api/vectors/{id}/runs", get(vector_runs))
        // --- runs
        .route("/api/runs", get(list_runs).post(create_run))
        .route("/api/runs/{id}", get(get_run))
        .route("/api/runs/{id}/pause", post(pause_run))
        .route("/api/runs/{id}/resume", post(resume_run))
        .route("/api/runs/{id}/cancel", post(cancel_run))
        .route("/api/runs/{id}/fork", post(fork_run))
        .route("/api/runs/{id}/steer", post(steer_run))
        .route("/api/runs/{id}/tokens", post(add_run_tokens))
        .route("/api/runs/{id}/wall", post(extend_run_wall))
        .route("/api/runs/{id}/upgrade", post(upgrade_run_agents))
        .route("/api/runs/{id}/retarget", post(retarget_run))
        .route("/api/runs/{id}/events", get(run_events))
        .route("/api/runs/{id}/transcript", get(run_transcript))
        .route("/api/runs/{id}/goals", get(run_goals).post(add_run_goal))
        .route("/api/runs/{id}/goals/{goal_id}", patch(patch_run_goal))
        .route("/api/runs/{id}/constraints", get(run_constraints).post(add_run_constraint))
        .route("/api/runs/{id}/tool-calls", get(run_tool_calls))
        .route("/api/runs/{id}/tool-calls/{call_id}", get(run_tool_call))
        .route("/api/runs/{id}/workspace", get(run_workspace_list))
        .route("/api/runs/{id}/workspace/{*path}", get(run_workspace_read))
        .route("/api/runs/{id}/agents/{agent_id}/transcript", get(run_agent_transcript))
        .route("/api/sandbox/check", post(sandbox_check))
        .route("/api/subnet/status", get(subnet_status))
        .route("/api/subnet/restart", post(restart_subnet))
        .route("/api/tools", get(list_agent_tools))
        // --- graph
        .route("/api/graph", get(get_graph))
        // --- findings / evidence
        .route("/api/findings", get(list_findings).post(create_finding))
        .route("/api/findings/export", post(export_findings_zip))
        .route("/api/findings/{id}/export", get(export_finding_md))
        .route("/api/findings/{id}", get(get_finding).patch(patch_finding))
        .route("/api/evidence", get(list_evidence))
        .route("/api/evidence/{id}", get(get_evidence))
        .route("/api/evidence/{id}/raw", get(evidence_raw))
        // --- skills / reports
        .route("/api/skills", get(list_skills))
        .route("/api/skills/reload", post(reload_skills))
        .route("/api/skills/{id}", get(get_skill))
        .route("/api/skills/{id}/resources/{*path}", get(get_skill_resource))
        .route("/api/reports", get(list_reports).post(generate_report))
        .route("/api/reports/{id}", get(get_report))
        .route("/api/reports/{id}/download", get(download_report))
        // --- agent tools API (workbench-side MCP tools, bearer token) and local hooks/sidecar
        .merge(crate::agent_mcp::http::router())
        .merge(crate::subnet::http::router())
        .merge(crate::assets::http::router())
        .merge(crate::retest::http::router())
        .merge(crate::code_artifacts::http::router())
        .merge(crate::browser::http::router())
        // --- MCP
        .route("/mcp", get(mcp_info).post(mcp_rpc))
        .fallback(fallback)
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Static UI
// ---------------------------------------------------------------------------

async fn index() -> Html<&'static str> {
    Html(ui::INDEX_HTML)
}

async fn style() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        ui::STYLE_CSS,
    )
        .into_response()
}

async fn app_js() -> Response {
    (
        [(header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        ui::APP_JS,
    )
        .into_response()
}

async fn fallback(uri: axum::http::Uri) -> Response {
    if uri.path().starts_with("/api/") || uri.path() == "/mcp" {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("no route for {}", uri.path()) })),
        )
            .into_response()
    } else {
        Html(ui::INDEX_HTML).into_response()
    }
}

// ---------------------------------------------------------------------------
// Health, settings, dashboard
// ---------------------------------------------------------------------------

fn health_view(state: &AppState) -> Health {
    let s = state.settings();
    let running = state
        .db
        .list_testnets()
        .unwrap_or_default()
        .into_iter()
        .filter(|t| t.status == TestnetStatus::Running)
        .count();
    Health {
        ok: true,
        version: env!("CARGO_PKG_VERSION").to_string(),
        uptime_secs: state.started_at.elapsed().as_secs(),
        llm_configured: !s.llm_api_key.trim().is_empty(),
        llm_model: Some(s.llm_model),
        active_testnets: running,
        freenet_binary: state.config.resolve_binary(Some(&s.freenet_binary)),
        data_dir: state.config.data_dir.to_string_lossy().to_string(),
        autonomy: s.autonomy,
        agent_nix_enabled: state.config.allow_agent_nix,
    }
}

async fn health(State(state): State<App>) -> Json<Health> {
    Json(health_view(&state))
}

/// Display a per-agent-type token budget setting: `unlimited` or a number.
fn agent_tokens_view(v: Option<u64>) -> String {
    v.map(|n| n.to_string()).unwrap_or_else(|| "unlimited".to_string())
}

/// Display a run-default budget setting: `unlimited` or a number (0 = unlimited).
fn run_budget_view<T: Copy + Into<u64>>(v: Option<T>) -> String {
    match v {
        None => "unlimited".to_string(),
        Some(n) => {
            let n: u64 = n.into();
            if n == 0 { "unlimited".to_string() } else { n.to_string() }
        }
    }
}

/// Budget settings users may edit; each accepts `unlimited` or an integer in range.
const BUDGET_SETTING_KEYS: &[(&str, u64, u64)] = &[
    ("agent_goals_token_budget", 0, 5_000_000),
    ("agent_planner_token_budget", 0, 20_000_000),
    ("agent_worker_token_budget", 0, 10_000_000),
    ("agent_reverse_token_budget", 0, 10_000_000),
    ("agent_retester_token_budget", 0, 10_000_000),
    ("agent_default_token_budget", 0, 20_000_000),
    ("agent_default_max_wall_secs", 0, 28_800),
    ("agent_default_max_rounds", 0, 50),
];

/// Settings that were removed because the corresponding limits no longer exist:
/// subagent spawns and tool calls are unlimited for autonomous runs.
const REMOVED_LIMIT_SETTINGS: &[&str] = &[
    "agent_planner_max_children",
    "agent_default_max_tool_calls",
    "agent_default_max_agents",
];

fn reject_removed_limit_setting(key: &str) -> Result<(), String> {
    if REMOVED_LIMIT_SETTINGS.contains(&key) {
        return Err(format!(
            "setting '{key}' was removed: autonomous runs have no subagent-spawn or tool-call limit"
        ));
    }
    Ok(())
}

/// Validate a budget setting value (`unlimited` / `0` = no cap, or integer in range).
fn validate_budget_setting(key: &str, val: &str) -> Result<(), String> {
    let (_, min, max) = BUDGET_SETTING_KEYS
        .iter()
        .find(|(k, _, _)| *k == key)
        .ok_or_else(|| format!("unknown budget setting '{key}'"))?;
    if matches!(val.trim().to_ascii_lowercase().as_str(), "unlimited" | "none" | "inf" | "infinite")
        || val.trim() == "∞"
    {
        return Ok(());
    }
    let n: u64 = val
        .trim()
        .parse()
        .map_err(|_| format!("{key} must be a whole number between {min} and {max}, or 'unlimited'"))?;
    if n < *min || n > *max {
        return Err(format!("{key} must be a whole number between {min} and {max}, or 'unlimited'"));
    }
    Ok(())
}

/// Validate the `clean_room_retest` setting (`off` | `high_critical` | `all`).
fn validate_clean_room_retest(val: &str) -> Result<(), String> {
    if matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "off" | "none" | "false" | "0" | "high_critical" | "high-critical" | "all"
    ) {
        Ok(())
    } else {
        Err("clean_room_retest must be off, high_critical or all".to_string())
    }
}

/// Settings whose change requires regenerating the cluster HCL (and restarting the
/// sidecar when no autonomous run is active).
fn setting_affects_cluster_hcl(key: &str) -> bool {
    key.starts_with("agent_") || matches!(key, "llm_base_url" | "llm_model")
}

fn settings_view(state: &AppState) -> Value {
    let s = state.settings();
    let masked = if s.llm_api_key.is_empty() {
        String::new()
    } else {
        "********".to_string()
    };
    json!({
        "settings": {
            "llm_base_url": s.llm_base_url,
            "llm_model": s.llm_model,
            "llm_api_key": masked,
            "llm_configured": !s.llm_api_key.is_empty(),
            "autonomy": s.autonomy,
            "default_gateways": s.default_gateways,
            "default_peers": s.default_peers,
            "default_workers": s.default_workers,
            "default_max_steps": s.default_max_steps,
            "default_token_budget": s.default_token_budget,
            "agent_goals_token_budget": agent_tokens_view(s.agent_goals_token_budget),
            "agent_planner_token_budget": agent_tokens_view(s.agent_planner_token_budget),
            "agent_worker_token_budget": agent_tokens_view(s.agent_worker_token_budget),
            "agent_reverse_token_budget": agent_tokens_view(s.agent_reverse_token_budget),
            "agent_retester_token_budget": agent_tokens_view(s.agent_retester_token_budget),
            "clean_room_retest": s.clean_room_retest,
            "agent_default_token_budget": run_budget_view(s.agent_default_token_budget),
            "agent_default_max_wall_secs": run_budget_view(s.agent_default_max_wall_secs),
            "agent_default_max_rounds": run_budget_view(s.agent_default_max_rounds),
            "freenet_binary": s.freenet_binary,
            "real_node_url": state.config.real_node_url,
            "data_dir": state.config.data_dir.to_string_lossy(),
            "skills_dir": state.config.skills_dir.to_string_lossy(),
            "assets_dir": state.config.assets_dir.to_string_lossy(),
        },
        "raw": state.db.all_settings().unwrap_or_default(),
    })
}

async fn get_settings(State(state): State<App>) -> Json<Value> {
    Json(settings_view(&state))
}

async fn put_settings(
    State(state): State<App>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let obj = body
        .as_object()
        .ok_or_else(|| ApiError::bad("expected a JSON object"))?;
    let mut hcl_changed = false;
    if let (Some(k), Some(v)) = (obj.get("key").and_then(|v| v.as_str()), obj.get("value")) {
        let val = match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        reject_removed_limit_setting(k).map_err(ApiError::bad)?;
        if BUDGET_SETTING_KEYS.iter().any(|(bk, _, _)| *bk == k) {
            validate_budget_setting(k, &val).map_err(ApiError::bad)?;
        }
        if k == "autonomy" {
            val.parse::<Autonomy>().map_err(ApiError::bad)?;
        }
        if k == "clean_room_retest" {
            validate_clean_room_retest(&val).map_err(ApiError::bad)?;
        }
        state.db.set_setting(k, &val)?;
        hcl_changed = setting_affects_cluster_hcl(k);
    } else {
        for (k, v) in obj {
            if k == "settings" || k == "raw" || k == "ok" {
                continue;
            }
            let val = match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            if k == "llm_api_key" && (val == "********" || val.is_empty()) {
                continue;
            }
            reject_removed_limit_setting(k).map_err(ApiError::bad)?;
            if k == "autonomy" {
                val.parse::<Autonomy>()
                    .map_err(|e| ApiError::bad(e))?;
            }
            if k == "clean_room_retest" {
                validate_clean_room_retest(&val).map_err(ApiError::bad)?;
            }
            if BUDGET_SETTING_KEYS.iter().any(|(bk, _, _)| bk == k) {
                validate_budget_setting(k, &val).map_err(ApiError::bad)?;
            }
            state.db.set_setting(k, &val)?;
            if setting_affects_cluster_hcl(k) {
                hcl_changed = true;
            }
        }
    }
    // LLM model/endpoint or agent budget changes alter the generated cluster HCL.
    // The sidecar applies HCL only when it starts, so restart it now when no
    // autonomous run is active; otherwise the change applies after those finish.
    let mut view = settings_view(&state);
    if hcl_changed && crate::subnet::sidecar_running(&state).await {
        let apply = crate::subnet::restart_sidecar(&state, false).await;
        view["apply"] = apply;
    } else if hcl_changed {
        view["apply"] = json!({
            "restarted": false,
            "applies": false,
            "reason": "subagent-net sidecar is not running; the new settings apply when it starts",
        });
    }
    Ok(Json(view))
}

async fn dashboard(State(state): State<App>) -> Result<Json<Dashboard>, ApiError> {
    let testnets = state.db.list_testnets()?;
    let artifacts = state.db.list_artifacts()?;
    let instances = state.db.list_instances()?;
    let runs = state.db.list_runs(50)?;
    let findings = state.db.list_findings()?;
    let evidence = state.db.list_evidence()?;
    let reports = state.db.list_reports()?;
    let skill_list = skills::list_skills(&state);
    let vectors = attacks::list_vectors(&state).unwrap_or_default();

    let running_testnets = testnets
        .iter()
        .filter(|t| t.status == TestnetStatus::Running)
        .count();
    let active_runs = runs
        .iter()
        .filter(|r| matches!(r.status, RunStatus::Queued | RunStatus::Planning | RunStatus::Running | RunStatus::Paused))
        .count();
    let proven_vectors = vectors.iter().filter(|v| v.proven).count();
    let implemented_vectors = vectors.iter().filter(|v| v.def.implemented).count();
    let confirmed_findings = findings
        .iter()
        .filter(|f| f.status == FindingStatus::Confirmed)
        .count();
    let critical_findings = findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();

    let counts = DashboardCounts {
        testnets: testnets.len(),
        running_testnets,
        contracts: artifacts.len(),
        instances: instances.len(),
        vectors: vectors.len(),
        implemented_vectors,
        proven_vectors,
        runs: runs.len(),
        active_runs,
        findings: findings.len(),
        confirmed_findings,
        critical_findings,
        evidence: evidence.len(),
        skills: skill_list.len(),
        reports: reports.len(),
    };

    // Severity distribution.
    let mut sev: Vec<SeverityCount> = Vec::new();
    for s in [Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Info] {
        let count = findings.iter().filter(|f| f.severity == s).count();
        if count > 0 || s != Severity::Info {
            sev.push(SeverityCount { severity: s, count });
        }
    }

    // Class coverage.
    let mut classes: Vec<ClassCount> = Vec::new();
    let all_classes = [
        VectorClass::Backdating,
        VectorClass::StaleState,
        VectorClass::SignatureSpoofing,
        VectorClass::OrderExecution,
        VectorClass::Authorization,
        VectorClass::Availability,
        VectorClass::DataIntegrity,
        VectorClass::HostTrust,
        VectorClass::Control,
    ];
    for c in all_classes {
        let vs: Vec<&VectorView> = vectors.iter().filter(|v| v.def.class == c).collect();
        let class_findings = findings.iter().filter(|f| f.class == c).count();
        if vs.is_empty() && class_findings == 0 {
            continue;
        }
        classes.push(ClassCount {
            class: c,
            label: c.label().to_string(),
            vectors: vs.len(),
            proven: vs.iter().filter(|v| v.proven).count(),
            findings: class_findings,
        });
    }

    let vector_coverage: Vec<VectorCoverage> = classes
        .iter()
        .map(|c| VectorCoverage {
            class: c.class,
            label: c.label.clone(),
            total: c.vectors,
            proven: c.proven,
            implemented: vectors
                .iter()
                .filter(|v| v.def.class == c.class && v.def.implemented)
                .count(),
        })
        .collect();

    let mut recent_findings = findings.clone();
    recent_findings.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| b.updated_at.cmp(&a.updated_at))
    });
    recent_findings.truncate(8);

    let mut recent_events: Vec<ServerEvent> = state
        .db
        .list_recent_events(40)?
        .into_iter()
        .map(|e| ServerEvent {
            seq: e.id as u64,
            kind: "agent_event".to_string(),
            run_id: Some(e.run_id.clone()),
            agent_id: Some(e.agent_id.clone()),
            data: json!({
                "id": e.id, "seq": e.seq, "kind": e.kind, "message": e.message,
                "data": e.data, "created_at": e.created_at, "run_id": e.run_id,
                "agent_id": e.agent_id
            }),
            created_at: e.created_at,
        })
        .collect();
    recent_events.sort_by_key(|e| e.seq);

    let health = health_view(&state);
    Ok(Json(Dashboard {
        health,
        counts,
        severity: sev,
        classes,
        recent_runs: runs.into_iter().take(8).collect(),
        recent_findings,
        testnets,
        vector_coverage,
        recent_events,
    }))
}

// ---------------------------------------------------------------------------
// SSE
// ---------------------------------------------------------------------------

async fn sse_events(
    State(state): State<App>,
    Query(q): Query<HashMap<String, String>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.events.subscribe();
    let filter = q.get("run_id").cloned().filter(|s| !s.is_empty());
    let mut shutdown_rx = state.shutdown.subscribe();
    // Replay in-flight restart notices to clients that connect mid-restart (e.g. while a
    // persisted testnet is being restored in the background after a workbench restart).
    // Without this the original `restarting` event is missed because it was emitted before
    // the client connected, so the generic `running` event raises a competing toast.
    let replay: Vec<ServerEvent> = {
        let map = state.restarting.lock().unwrap_or_else(|e| e.into_inner());
        let mut items: Vec<ServerEvent> = map.values().cloned().collect();
        items.sort_by_key(|e| e.seq);
        items
    };
    let replay_events: Vec<Result<Event, Infallible>> = replay
        .into_iter()
        .filter(|ev| match &filter {
            Some(f) => ev.run_id.as_deref() == Some(f.as_str()),
            None => true,
        })
        .map(|ev| {
            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
            Ok(Event::default().event(ev.kind).data(data))
        })
        .collect();
    let live = futures::stream::unfold((rx, filter, shutdown_rx), |(mut rx, filter, mut shutdown_rx)| async move {
        if *shutdown_rx.borrow() {
            return None;
        }
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => return None,
                msg = rx.recv() => match msg {
                    Ok(ev) => {
                        if let Some(f) = &filter {
                            if ev.run_id.as_deref() != Some(f.as_str()) {
                                continue;
                            }
                        }
                        let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
                        let sse = Event::default().event(ev.kind.clone()).data(data);
                        return Some((Ok::<_, Infallible>(sse), (rx, filter, shutdown_rx)));
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        }
    });
    let stream = futures::stream::iter(replay_events).chain(live);
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(20)))
}

// ---------------------------------------------------------------------------
// Testnets / contracts
// ---------------------------------------------------------------------------

async fn list_testnets(State(state): State<App>) -> Result<Json<Vec<Testnet>>, ApiError> {
    Ok(Json(state.db.list_testnets()?))
}

async fn start_testnet(
    State(state): State<App>,
    Json(req): Json<StartTestnetRequest>,
) -> Result<Json<Testnet>, ApiError> {
    // Errors before the background build starts are request/validation problems (e.g. a
    // multi-gateway network with no peer to connect the gateways).
    // Testnet names are unique across all records; check before spawning so a duplicate
    // returns 409 with the existing record id.
    if let Err(e) = freenet::testnet::resolve_new_testnet_name(&state, req.name.as_deref()) {
        return Err(match e {
            freenet::testnet::TestnetNameError::Duplicate(m) => ApiError {
                status: StatusCode::CONFLICT,
                message: m,
            },
            freenet::testnet::TestnetNameError::Invalid(m) => ApiError::bad(m),
        });
    }
    freenet::start_testnet(&state, req)
        .await
        .map(Json)
        .map_err(|e| {
            let msg = format!("{e:#}");
            if msg.contains("already in use by testnet")
                || msg.contains("UNIQUE constraint failed: testnets.name")
            {
                ApiError {
                    status: StatusCode::CONFLICT,
                    message: msg,
                }
            } else {
                ApiError::bad(msg)
            }
        })
}

async fn get_testnet(State(state): State<App>, Path(id): Path<String>) -> Result<Json<Testnet>, ApiError> {
    state
        .db
        .get_testnet(&id)?
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("unknown testnet {id}")))
}

/// Change the size of a running testnet post-creation. Accepts `PATCH /api/testnets/:id` or
/// `POST /api/testnets/:id/resize` with `{gateways?, peers?}`.
async fn resize_testnet(
    State(state): State<App>,
    Path(id): Path<String>,
    Json(req): Json<ResizeTestnetRequest>,
) -> Result<Json<Testnet>, ApiError> {
    match freenet::resize_testnet(&state, &id, req).await {
        Ok(t) => Ok(Json(t)),
        Err(e) => Err(testnet_lifecycle_error(e)),
    }
}

fn testnet_lifecycle_error(e: freenet::testnet::ResizeError) -> ApiError {
    match e {
        freenet::testnet::ResizeError::NotFound(id) => {
            ApiError::not_found(format!("unknown testnet {id}"))
        }
        freenet::testnet::ResizeError::Invalid(m) => ApiError::bad(m),
        freenet::testnet::ResizeError::Conflict(m) => ApiError {
            status: StatusCode::CONFLICT,
            message: m,
        },
        freenet::testnet::ResizeError::Internal(e) => ApiError::from(e),
    }
}

/// Stop a testnet's node processes but keep its record (status `stopped`), so it
/// can be restarted later with `POST /api/testnets/:id/restart`.
async fn stop_testnet(
    State(state): State<App>,
    Path(id): Path<String>,
) -> Result<Json<Testnet>, ApiError> {
    if state.db.get_testnet(&id)?.is_none() {
        return Err(ApiError::not_found(format!("unknown testnet {id}")));
    }
    match freenet::stop_testnet(&state, &id).await {
        Ok(()) => {}
        Err(e) => {
            let msg = format!("{e:#}");
            if msg.contains("being re-provisioned") {
                return Err(ApiError {
                    status: StatusCode::CONFLICT,
                    message: msg,
                });
            }
            return Err(ApiError::bad(msg));
        }
    }
    state
        .db
        .get_testnet(&id)?
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("unknown testnet {id}")))
}

/// Restart a persisted testnet under the same id/name: stop live nodes, re-provision
/// nodes and re-materialize imported instances from live/persisted state.
async fn restart_testnet(
    State(state): State<App>,
    Path(id): Path<String>,
) -> Result<Json<Testnet>, ApiError> {
    match freenet::restart_testnet(&state, &id).await {
        Ok(t) => Ok(Json(t)),
        Err(e) => Err(testnet_lifecycle_error(e)),
    }
}

async fn delete_testnet(State(state): State<App>, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    match freenet::testnet::delete_testnet(&state, &id).await {
        Ok(()) => Ok(Json(json!({ "ok": true, "stopped": true }))),
        Err(e) => Err(testnet_lifecycle_error(e)),
    }
}

async fn node_logs(
    State(state): State<App>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    let node = q.get("node").and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
    let lines = q.get("lines").and_then(|s| s.parse::<usize>().ok()).unwrap_or(200);
    Ok(Json(freenet::list_node_logs(&state, &id, node, lines).await?))
}

async fn smoke_test(State(state): State<App>, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    Ok(Json(freenet::smoke_test(&state, &id).await?))
}

async fn import_contract(
    State(state): State<App>,
    Path(id): Path<String>,
    Json(req): Json<ImportContractRequest>,
) -> Result<Json<ContractInstance>, ApiError> {
    Ok(Json(freenet::import_instance(&state, &id, req).await?))
}

async fn testnet_instances(State(state): State<App>, Path(id): Path<String>) -> Result<Json<Vec<ContractInstance>>, ApiError> {
    Ok(Json(state.db.list_instances_for_testnet(&id)?))
}

async fn list_contracts(State(state): State<App>) -> Result<Json<Vec<ContractArtifact>>, ApiError> {
    Ok(Json(state.db.list_artifacts()?))
}

async fn get_contract(State(state): State<App>, Path(id): Path<String>) -> Result<Json<ContractArtifact>, ApiError> {
    state
        .db
        .get_artifact(&id)?
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("unknown artifact {id}")))
}

async fn register_contract(
    State(state): State<App>,
    Json(req): Json<RegisterContractRequest>,
) -> Result<Json<ContractArtifact>, ApiError> {
    Ok(Json(freenet::register_contract(&state, req).await?))
}

async fn contract_wasm(State(state): State<App>, Path(id): Path<String>) -> Result<Response, ApiError> {
    let a = state
        .db
        .get_artifact(&id)?
        .ok_or_else(|| ApiError::not_found(format!("unknown artifact {id}")))?;
    let bytes = std::fs::read(&a.wasm_path)
        .map_err(|e| ApiError::bad(format!("read {}: {e}", a.wasm_path)))?;
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/wasm"));
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("inline; filename=\"{}.wasm\"", a.id)).unwrap_or(HeaderValue::from_static("inline")),
    );
    Ok((headers, bytes).into_response())
}

async fn list_instances(State(state): State<App>) -> Result<Json<Vec<ContractInstance>>, ApiError> {
    Ok(Json(state.db.list_instances()?))
}

async fn get_instance(State(state): State<App>, Path(id): Path<String>) -> Result<Json<ContractInstance>, ApiError> {
    state
        .db
        .get_instance(&id)?
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("unknown instance {id}")))
}

async fn delete_instance(State(state): State<App>, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    state.db.delete_instance(&id)?;
    crate::freenet::contracts::remove_persisted_instance_state(&state, &id);
    Ok(Json(json!({ "ok": true })))
}

async fn instance_state(
    State(state): State<App>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    let node = q.get("node").and_then(|s| s.parse::<usize>().ok());
    Ok(Json(freenet::get_instance_state(&state, &id, node).await?))
}

async fn instance_manual_update(
    State(state): State<App>,
    Path(id): Path<String>,
    Json(req): Json<ManualUpdateRequest>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(freenet::manual_update(&state, &id, req).await?))
}

// ---------------------------------------------------------------------------
// Vectors
// ---------------------------------------------------------------------------

async fn list_vectors(State(state): State<App>) -> Result<Json<Vec<VectorView>>, ApiError> {
    Ok(Json(attacks::list_vectors(&state)?))
}

async fn get_vector(State(state): State<App>, Path(id): Path<String>) -> Result<Json<VectorView>, ApiError> {
    attacks::get_vector(&state, &id)?
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("unknown vector {id}")))
}

async fn run_vector(
    State(state): State<App>,
    Path(id): Path<String>,
    Json(req): Json<AttackRequest>,
) -> Result<Json<Value>, ApiError> {
    let detail = pipeline::run_single_vector(&state, &id, req).await?;
    let finding = detail.findings.first().cloned();
    let result = finding
        .as_ref()
        .and_then(|f| f.details.get("result").cloned())
        .unwrap_or(Value::Null);
    Ok(Json(json!({
        "run": detail.run,
        "intents": detail.intents,
        "agents": detail.agents,
        "facts": detail.facts,
        "findings": detail.findings,
        "events": detail.events,
        "finding": finding,
        "result": result,
    })))
}

async fn vector_runs(State(state): State<App>, Path(id): Path<String>) -> Result<Json<Vec<Run>>, ApiError> {
    let runs: Vec<Run> = state
        .db
        .list_runs(200)?
        .into_iter()
        .filter(|r| r.vector_ids.iter().any(|v| v == &id))
        .collect();
    Ok(Json(runs))
}

// ---------------------------------------------------------------------------
// Runs
// ---------------------------------------------------------------------------

async fn list_runs(
    State(state): State<App>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Vec<Run>>, ApiError> {
    let limit = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(100);
    Ok(Json(state.db.list_runs(limit)?))
}

async fn create_run(State(state): State<App>, Json(req): Json<CreateRunRequest>) -> Result<Json<Run>, ApiError> {
    let run = pipeline::create_run(&state, req)?;
    let run_id = run.id.clone();
    let st = state.clone();
    pipeline::start_run(st, run_id).await?;
    Ok(Json(run))
}

async fn get_run(State(state): State<App>, Path(id): Path<String>) -> Result<Json<RunDetail>, ApiError> {
    pipeline::run_detail(&state, &id)?
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("unknown run {id}")))
}

async fn pause_run(
    State(state): State<App>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<RunActionResponse>, ApiError> {
    let run = state.db.get_run(&id)?.ok_or_else(|| ApiError::not_found(format!("unknown run {id}")))?;
    if run.status.is_terminal() {
        return Ok(Json(RunActionResponse { run_id: id, status: run.status, message: "run already finished".into() }));
    }
    if run.kind == RunKind::Autonomous {
        let mode = q.get("mode").map(String::as_str).unwrap_or("safe");
        let msg = crate::subnet::pause(&state, &id, mode).await?;
        let status = state.db.get_run(&id)?.map(|r| r.status).unwrap_or(run.status);
        return Ok(Json(RunActionResponse { run_id: id, status, message: msg }));
    }
    state.pause_run(&id);
    let updated = state.update_run(&id, |r| {
        if !r.status.is_terminal() {
            r.status = RunStatus::Paused;
        }
    })?;
    let status = updated.map(|r| r.status).unwrap_or(RunStatus::Paused);
    Ok(Json(RunActionResponse { run_id: id, status, message: "pause requested".into() }))
}

async fn resume_run(State(state): State<App>, Path(id): Path<String>) -> Result<Json<RunActionResponse>, ApiError> {
    let run = state.db.get_run(&id)?.ok_or_else(|| ApiError::not_found(format!("unknown run {id}")))?;
    if run.status.is_terminal() {
        return Ok(Json(RunActionResponse { run_id: id, status: run.status, message: "run already finished".into() }));
    }
    if run.kind == RunKind::Autonomous {
        let msg = crate::subnet::resume(&state, &id).await?;
        let status = state.db.get_run(&id)?.map(|r| r.status).unwrap_or(run.status);
        return Ok(Json(RunActionResponse { run_id: id, status, message: msg }));
    }
    state.resume_run(&id);
    let updated = state.update_run(&id, |r| {
        if r.status == RunStatus::Paused {
            r.status = RunStatus::Running;
        }
    })?;
    let status = updated.map(|r| r.status).unwrap_or(RunStatus::Running);
    Ok(Json(RunActionResponse { run_id: id, status, message: "resumed".into() }))
}

async fn cancel_run(State(state): State<App>, Path(id): Path<String>) -> Result<Json<RunActionResponse>, ApiError> {
    let run = state.db.get_run(&id)?.ok_or_else(|| ApiError::not_found(format!("unknown run {id}")))?;
    if run.status.is_terminal() {
        return Ok(Json(RunActionResponse { run_id: id, status: run.status, message: "run already finished".into() }));
    }
    if run.kind == RunKind::Autonomous {
        let msg = crate::subnet::cancel(&state, &id).await?;
        let status = state.db.get_run(&id)?.map(|r| r.status).unwrap_or(run.status);
        return Ok(Json(RunActionResponse { run_id: id, status, message: msg }));
    }
    state.cancel_run(&id);
    let updated = state.update_run(&id, |r| {
        r.status = RunStatus::Cancelled;
        r.finished_at = Some(now_iso());
        r.summary = Some("cancelled by operator".into());
    })?;
    let status = updated.map(|r| r.status).unwrap_or(RunStatus::Cancelled);
    Ok(Json(RunActionResponse { run_id: id, status, message: "cancelled".into() }))
}

async fn fork_run(
    State(state): State<App>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Run>, ApiError> {
    Ok(Json(pipeline::fork_run(&state, &id, body).await?))
}

async fn run_events(
    State(state): State<App>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Vec<AgentEvent>>, ApiError> {
    let after = q.get("after").and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
    let limit = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(2000);
    Ok(Json(state.db.list_events(&id, after, limit)?))
}

async fn run_transcript(State(state): State<App>, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let run = state
        .db
        .get_run(&id)?
        .ok_or_else(|| ApiError::not_found(format!("unknown run {id}")))?;
    let mut agents = Vec::new();
    for agent in state.db.list_agents(&id)? {
        let events = state.db.list_agent_events(&agent.id, -1, 2000)?;
        agents.push(json!({ "agent": agent, "events": events }));
    }
    Ok(Json(json!({ "run": run, "agents": agents })))
}

async fn get_graph(
    State(state): State<App>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<GraphView>, ApiError> {
    let run_id = q.get("run_id").map(String::as_str).filter(|s| !s.is_empty());
    Ok(Json(state.db.list_graph(run_id)?))
}

// ---------------------------------------------------------------------------
// Findings / evidence
// ---------------------------------------------------------------------------

async fn list_findings(
    State(state): State<App>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Vec<Finding>>, ApiError> {
    let mut findings = state.db.list_findings()?;
    if let Some(v) = q.get("severity").filter(|s| !s.is_empty()) {
        findings.retain(|f| f.severity.as_str() == v);
    }
    if let Some(v) = q.get("class").filter(|s| !s.is_empty()) {
        findings.retain(|f| f.class.as_str() == v);
    }
    if let Some(v) = q.get("status").filter(|s| !s.is_empty()) {
        findings.retain(|f| f.status.as_str() == v);
    }
    if let Some(v) = q.get("run_id").filter(|s| !s.is_empty()) {
        findings.retain(|f| f.run_id.as_deref() == Some(v.as_str()));
    }
    if let Some(v) = q.get("vector_id").filter(|s| !s.is_empty()) {
        findings.retain(|f| f.vector_id.as_deref() == Some(v.as_str()));
    }
    if let Some(v) = q.get("q").filter(|s| !s.is_empty()) {
        let needle = v.to_lowercase();
        findings.retain(|f| {
            f.title.to_lowercase().contains(&needle)
                || f.summary.to_lowercase().contains(&needle)
                || f.root_cause.to_lowercase().contains(&needle)
                || f.code.to_lowercase().contains(&needle)
        });
    }
    findings.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| b.updated_at.cmp(&a.updated_at))
    });
    Ok(Json(findings))
}

async fn create_finding(State(state): State<App>, Json(mut f): Json<Finding>) -> Result<Json<Finding>, ApiError> {
    if f.id.trim().is_empty() {
        f.id = new_id("finding");
    }
    if f.title.trim().is_empty() {
        return Err(ApiError::bad("finding title is required"));
    }
    let now = now_iso();
    if f.created_at.is_empty() {
        f.created_at = now.clone();
    }
    f.updated_at = now;
    state.db.save_finding(&f)?;
    state.emit("finding", f.run_id.as_deref(), None, serde_json::to_value(&f).unwrap_or(Value::Null));
    // Optional automatic clean-room retest of a confirmed finding (setting-gated; off by
    // default). Never fails the create.
    if f.status == FindingStatus::Confirmed {
        let _ = crate::retest::runner::maybe_auto_clean_room(
            &state,
            &f.id,
            "auto:clean_room_retest",
        )
        .await;
    }
    Ok(Json(f))
}

async fn get_finding(State(state): State<App>, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let finding = state
        .db
        .get_finding(&id)?
        .ok_or_else(|| ApiError::not_found(format!("unknown finding {id}")))?;
    let evidence = state.db.evidence_for_finding(&id)?;
    // Linked contract assets (FindingAsset joins + compact asset/version info) and
    // retest history (clean-room + fix/regression), so the finding view is self-contained.
    let links = state.db.list_finding_assets(&id)?;
    let assets: Vec<Value> = links
        .iter()
        .map(|l| {
            let asset = state.db.get_asset(&l.asset_id).ok().flatten();
            let version = l
                .version_id
                .as_deref()
                .and_then(|v| state.db.get_asset_version(v).ok().flatten());
            json!({
                "link": l,
                "asset": asset,
                "version": version,
            })
        })
        .collect();
    let retests = crate::retest::list_retests_view(
        &state,
        &crate::retest::RetestFilters {
            finding_id: Some(id.clone()),
            ..Default::default()
        },
    )?;
    Ok(Json(json!({
        "finding": finding,
        "evidence": evidence,
        "assets": assets,
        "retests": retests,
    })))
}

async fn patch_finding(
    State(state): State<App>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Finding>, ApiError> {
    let mut finding = state
        .db
        .get_finding(&id)?
        .ok_or_else(|| ApiError::not_found(format!("unknown finding {id}")))?;
    let was_confirmed = finding.status == FindingStatus::Confirmed;
    if let Some(v) = body.get("status").and_then(|v| v.as_str()) {
        finding.status = v.parse::<FindingStatus>().map_err(ApiError::bad)?;
    }
    if let Some(v) = body.get("severity").and_then(|v| v.as_str()) {
        finding.severity = v.parse::<Severity>().map_err(ApiError::bad)?;
    }
    if let Some(v) = body.get("summary").and_then(|v| v.as_str()) {
        finding.summary = v.to_string();
    }
    if let Some(v) = body.get("remediation").and_then(|v| v.as_str()) {
        finding.remediation = v.to_string();
    }
    if let Some(v) = body.get("title").and_then(|v| v.as_str()) {
        finding.title = v.to_string();
    }
    if let Some(v) = body.get("root_cause").and_then(|v| v.as_str()) {
        finding.root_cause = v.to_string();
    }
    if let Some(v) = body.get("confidence").and_then(|v| v.as_str()) {
        finding.confidence = v.parse::<Confidence>().map_err(ApiError::bad)?;
    }
    finding.updated_at = now_iso();
    state.db.save_finding(&finding)?;
    state.emit("finding", finding.run_id.as_deref(), None, serde_json::to_value(&finding).unwrap_or(Value::Null));
    if !was_confirmed && finding.status == FindingStatus::Confirmed {
        let _ = crate::retest::runner::maybe_auto_clean_room(
            &state,
            &finding.id,
            "auto:clean_room_retest",
        )
        .await;
    }
    Ok(Json(finding))
}

/// Upper bound on findings accepted in one ZIP export request.
const MAX_FINDING_EXPORT: usize = 500;

/// Validate a `POST /api/findings/export` body: `{ "ids": ["<finding id>", ...] }`
/// (`finding_ids` is accepted as an alias). Ids are trimmed, blanks and
/// non-strings rejected, duplicates collapsed while preserving request order,
/// and the count capped at [`MAX_FINDING_EXPORT`].
fn parse_finding_export_ids(body: &Value) -> Result<Vec<String>, ApiError> {
    let arr = body
        .get("ids")
        .or_else(|| body.get("finding_ids"))
        .and_then(Value::as_array)
        .ok_or_else(|| ApiError::bad("expected a JSON body with an \"ids\" array of finding ids"))?;
    let mut unique: Vec<String> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (i, item) in arr.iter().enumerate() {
        let id = item
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ApiError::bad(format!("ids[{i}] must be a non-empty finding id string")))?;
        if !seen.insert(id.to_string()) {
            continue;
        }
        unique.push(id.to_string());
        if unique.len() > MAX_FINDING_EXPORT {
            return Err(ApiError::bad(format!(
                "at most {MAX_FINDING_EXPORT} findings can be exported in one ZIP"
            )));
        }
    }
    if unique.is_empty() {
        return Err(ApiError::bad("select at least one finding to export"));
    }
    Ok(unique)
}

fn attachment_response(content_type: &'static str, filename: &str, bytes: Vec<u8>) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    let safe_name = filename.replace('"', "").replace('\r', "").replace('\n', "");
    let disposition = format!("attachment; filename=\"{safe_name}\"");
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&disposition).unwrap_or(HeaderValue::from_static("attachment")),
    );
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    (headers, bytes).into_response()
}

/// `GET /api/findings/{id}/export` — one finding as a standalone Markdown file.
async fn export_finding_md(
    State(state): State<App>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    state
        .db
        .get_finding(&id)?
        .ok_or_else(|| ApiError::not_found(format!("unknown finding {id}")))?;
    let out = report::export_finding_markdown(&state, &id)?;
    Ok(attachment_response(
        "text/markdown; charset=utf-8",
        &out.filename,
        out.markdown.into_bytes(),
    ))
}

/// `POST /api/findings/export` — a ZIP with one `.md` per selected finding.
async fn export_findings_zip(
    State(state): State<App>,
    Json(body): Json<Value>,
) -> Result<Response, ApiError> {
    let ids = parse_finding_export_ids(&body)?;
    let mut missing: Vec<String> = Vec::new();
    for id in &ids {
        if state.db.get_finding(id)?.is_none() {
            missing.push(id.clone());
        }
    }
    if !missing.is_empty() {
        return Err(ApiError::not_found(format!(
            "unknown finding(s): {}",
            missing.join(", ")
        )));
    }
    let out = report::export_findings_zip(&state, &ids)?;
    Ok(attachment_response("application/zip", &out.filename, out.bytes))
}

async fn list_evidence(State(state): State<App>) -> Result<Json<Vec<Evidence>>, ApiError> {
    Ok(Json(state.db.list_evidence()?))
}

async fn get_evidence(State(state): State<App>, Path(id): Path<String>) -> Result<Json<Evidence>, ApiError> {
    state
        .db
        .get_evidence(&id)?
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("unknown evidence {id}")))
}

async fn evidence_raw(State(state): State<App>, Path(id): Path<String>) -> Result<Response, ApiError> {
    let ev = state
        .db
        .get_evidence(&id)?
        .ok_or_else(|| ApiError::not_found(format!("unknown evidence {id}")))?;
    let bytes = state.read_evidence(&ev)?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&ev.content_type).unwrap_or(HeaderValue::from_static("application/octet-stream")),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("inline; filename=\"{}.bin\"", ev.id)).unwrap_or(HeaderValue::from_static("inline")),
    );
    Ok((headers, bytes).into_response())
}

// ---------------------------------------------------------------------------
// Skills / reports
// ---------------------------------------------------------------------------

async fn list_skills(State(state): State<App>) -> Json<Vec<SkillInfo>> {
    Json(skills::list_skills(&state))
}

async fn get_skill(State(state): State<App>, Path(id): Path<String>) -> Result<Json<SkillInfo>, ApiError> {
    skills::get_skill(&state, &id)
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("unknown skill {id}")))
}

async fn get_skill_resource(
    State(state): State<App>,
    Path((id, path)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    skills::read_skill_resource(&state, &id, &path)
        .map(Json)
        .map_err(|e| ApiError::not_found(format!("{e:#}")))
}

async fn reload_skills(State(state): State<App>) -> Json<Value> {
    let loaded = skills::load_skills(&state.config.skills_dir);
    Json(json!({ "ok": true, "count": loaded.len() }))
}

async fn list_reports(State(state): State<App>) -> Result<Json<Vec<ReportInfo>>, ApiError> {
    Ok(Json(state.db.list_reports()?))
}

async fn generate_report(
    State(state): State<App>,
    Json(body): Json<Value>,
) -> Result<Json<ReportInfo>, ApiError> {
    let run_id = body.get("run_id").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
    let title = body.get("title").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
    let format = body.get("format").and_then(|v| v.as_str()).unwrap_or("md");
    Ok(Json(report::generate_report(&state, run_id, title, format)?))
}

async fn get_report(State(state): State<App>, Path(id): Path<String>) -> Result<Json<ReportInfo>, ApiError> {
    state
        .db
        .get_report(&id)?
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("unknown report {id}")))
}

async fn download_report(State(state): State<App>, Path(id): Path<String>) -> Result<Response, ApiError> {
    let rep = state
        .db
        .get_report(&id)?
        .ok_or_else(|| ApiError::not_found(format!("unknown report {id}")))?;
    let bytes = std::fs::read(&rep.path).map_err(|e| ApiError::bad(format!("read report: {e}")))?;
    let ctype = match rep.format.as_str() {
        "json" => "application/json",
        "csv" => "text/csv; charset=utf-8",
        _ => "text/markdown; charset=utf-8",
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{}\"", rep.filename)).unwrap_or(HeaderValue::from_static("attachment")),
    );
    Ok((headers, bytes).into_response())
}

// ---------------------------------------------------------------------------
// MCP (minimal Streamable HTTP JSON-RPC)
// ---------------------------------------------------------------------------

fn mcp_tools() -> Value {
    json!([
        {
            "name": "list_vectors",
            "description": "List the Freenet attack-vector catalog with class, severity, targets and proven status.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "list_findings",
            "description": "List evidence-backed findings, optionally filtered by severity/class/status/run.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "severity": { "type": "string" },
                    "class": { "type": "string" },
                    "status": { "type": "string" },
                    "run_id": { "type": "string" }
                }
            }
        },
        {
            "name": "get_finding",
            "description": "Get one finding with its evidence metadata.",
            "inputSchema": { "type": "object", "required": ["id"], "properties": { "id": { "type": "string" } } }
        },
        {
            "name": "start_run",
            "description": "Start an agentic run: goal -> planner -> intents -> workers -> evidence -> findings.",
            "inputSchema": {
                "type": "object",
                "required": ["goal"],
                "properties": {
                    "goal": { "type": "string" },
                    "target_testnet_id": { "type": "string" },
                    "target_instance_id": { "type": "string" },
                    "vector_ids": { "type": "array", "items": { "type": "string" } },
                    "planner": { "type": "string" },
                    "worker_count": { "type": "integer" },
                    "max_steps": { "type": "integer" },
                    "worker_budget_unbounded": { "type": "boolean", "description": "Disable worker budget bounding for this autonomous run (default true): workers may use up to all tokens available to the run; false bounds each worker to at most half of the planner's remaining tree budget." }
                }
            }
        },
        {
            "name": "run_status",
            "description": "Get a run, its intents, agents, facts and findings.",
            "inputSchema": { "type": "object", "required": ["run_id"], "properties": { "run_id": { "type": "string" } } }
        },
        {
            "name": "run_vector",
            "description": "Execute a single attack vector against a running testnet/instance and return the resulting run.",
            "inputSchema": {
                "type": "object",
                "required": ["vector_id"],
                "properties": {
                    "vector_id": { "type": "string" },
                    "testnet_id": { "type": "string" },
                    "instance_id": { "type": "string" }
                }
            }
        },
        {
            "name": "export_report",
            "description": "Generate a markdown, JSON or CSV report of findings (optionally for one run).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "run_id": { "type": "string" },
                    "title": { "type": "string" },
                    "format": { "type": "string", "enum": ["md", "json", "csv"] }
                }
            }
        }
    ])
}

async fn mcp_info() -> Json<Value> {
    Json(json!({
        "name": "freenet-loophole",
        "version": env!("CARGO_PKG_VERSION"),
        "transport": "streamable-http",
        "tools": mcp_tools().as_array().map(|a| a.iter().filter_map(|t| t.get("name").and_then(|n| n.as_str())).collect::<Vec<_>>()).unwrap_or_default(),
    }))
}

async fn mcp_rpc(State(state): State<App>, Json(req): Json<Value>) -> Response {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    if id.is_null() {
        // JSON-RPC notification (e.g. notifications/initialized).
        return StatusCode::ACCEPTED.into_response();
    }

    let result: Result<Value, String> = match method {
        "initialize" => {
            let proto = params
                .get("protocolVersion")
                .and_then(|p| p.as_str())
                .unwrap_or("2025-03-26");
            Ok(json!({
                "protocolVersion": proto,
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "freenet-loophole", "version": env!("CARGO_PKG_VERSION") }
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": mcp_tools() })),
        "tools/call" => {
            let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match mcp_call(&state, name, args).await {
                Ok(v) => Ok(json!({
                    "content": [{ "type": "text", "text": serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string()) }],
                    "isError": false
                })),
                Err(e) => Ok(json!({
                    "content": [{ "type": "text", "text": e }],
                    "isError": true
                })),
            }
        }
        other => Err(format!("unknown method {other}")),
    };

    match result {
        Ok(r) => Json(json!({ "jsonrpc": "2.0", "id": id, "result": r })).into_response(),
        Err(e) => Json(json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": e } })).into_response(),
    }
}

async fn mcp_call(state: &App, name: &str, args: Value) -> Result<Value, String> {
    match name {
        "list_vectors" => {
            let v = attacks::list_vectors(state).map_err(|e| e.to_string())?;
            Ok(json!({ "vectors": v }))
        }
        "list_findings" => {
            let mut findings = state.db.list_findings().map_err(|e| e.to_string())?;
            for (key, field) in [("severity", "severity"), ("class", "class"), ("status", "status"), ("run_id", "run_id")] {
                if let Some(v) = args.get(key).and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
                    findings.retain(|f| match field {
                        "severity" => f.severity.as_str() == v,
                        "class" => f.class.as_str() == v,
                        "status" => f.status.as_str() == v,
                        "run_id" => f.run_id.as_deref() == Some(v),
                        _ => true,
                    });
                }
            }
            Ok(json!({ "findings": findings }))
        }
        "get_finding" => {
            let id = args.get("id").and_then(|v| v.as_str()).ok_or("id is required")?;
            let f = state.db.get_finding(id).map_err(|e| e.to_string())?.ok_or("finding not found")?;
            let ev = state.db.evidence_for_finding(id).map_err(|e| e.to_string())?;
            Ok(json!({ "finding": f, "evidence": ev }))
        }
        "start_run" => {
            let req: CreateRunRequest = serde_json::from_value(args).map_err(|e| format!("invalid start_run arguments: {e}"))?;
            let run = pipeline::create_run(state, req).map_err(|e| e.to_string())?;
            let run_id = run.id.clone();
            pipeline::start_run(state.clone(), run_id).await.map_err(|e| e.to_string())?;
            Ok(json!({ "run": run }))
        }
        "run_status" => {
            let id = args.get("run_id").and_then(|v| v.as_str()).ok_or("run_id is required")?;
            let run = state.db.get_run(id).map_err(|e| e.to_string())?.ok_or("run not found")?;
            let intents = state.db.list_intents(id).map_err(|e| e.to_string())?;
            let findings = state.db.list_findings_for_run(id).map_err(|e| e.to_string())?;
            let agents = state.db.list_agents(id).map_err(|e| e.to_string())?;
            Ok(json!({ "run": run, "intents": intents, "findings": findings, "agents": agents }))
        }
        "run_vector" => {
            let vector_id = args.get("vector_id").and_then(|v| v.as_str()).ok_or("vector_id is required")?.to_string();
            let req: AttackRequest = serde_json::from_value(args).map_err(|e| format!("invalid run_vector arguments: {e}"))?;
            let detail = pipeline::run_single_vector(state, &vector_id, req).await.map_err(|e| e.to_string())?;
            Ok(json!({ "run": detail.run, "findings": detail.findings, "facts": detail.facts }))
        }
        "export_report" => {
            let run_id = args.get("run_id").and_then(|v| v.as_str());
            let title = args.get("title").and_then(|v| v.as_str());
            let format = args.get("format").and_then(|v| v.as_str()).unwrap_or("md");
            let rep = report::generate_report(state, run_id, title, format).map_err(|e| e.to_string())?;
            Ok(json!({ "report": rep }))
        }
        other => Err(format!("unknown tool {other}")),
    }
}

// ---------------------------------------------------------------------------
// Serve
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Autonomous run helpers: steer, goals, constraints, tool calls, workspace
// ---------------------------------------------------------------------------

async fn steer_run(
    State(state): State<App>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<RunActionResponse>, ApiError> {
    let run = state.db.get_run(&id)?.ok_or_else(|| ApiError::not_found(format!("unknown run {id}")))?;
    if run.kind != RunKind::Autonomous {
        return Err(ApiError::bad("steer is only supported for autonomous runs"));
    }
    let message = body
        .get("message")
        .and_then(|m| m.as_str())
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .ok_or_else(|| ApiError::bad("message must not be empty"))?;
    let agent_id = body.get("agent_id").and_then(|a| a.as_str());
    let msg = crate::subnet::steer(&state, &id, message, agent_id).await?;
    Ok(Json(RunActionResponse { run_id: id, status: run.status, message: msg }))
}

/// Parse an "Add tokens" grant body: `tokens` as a positive integer, or a string like `"5m"`
/// (millions). `amount` is accepted as an alias.
fn parse_token_grant(body: &Value) -> Result<u64, String> {
    let raw = body
        .get("tokens")
        .or_else(|| body.get("amount"))
        .ok_or_else(|| "missing 'tokens' (positive integer, or a string like \"5m\")".to_string())?;
    if let Some(n) = raw.as_u64() {
        return Ok(n);
    }
    if let Some(f) = raw.as_f64() {
        if f > 0.0 && f.fract() == 0.0 && f <= u64::MAX as f64 {
            return Ok(f as u64);
        }
        return Err("'tokens' must be a positive integer (or a string like \"5m\")".into());
    }
    if let Some(sv) = raw.as_str() {
        let t = sv.trim().to_ascii_lowercase();
        if let Some(m) = t.strip_suffix('m') {
            let v: f64 = m
                .trim()
                .parse()
                .map_err(|_| "'tokens' is not a valid amount".to_string())?;
            if v > 0.0 && v.is_finite() {
                return Ok((v * 1_000_000.0).round() as u64);
            }
            return Err("tokens must be greater than 0".into());
        }
        if let Ok(n) = t.parse::<u64>() {
            return Ok(n);
        }
    }
    Err("'tokens' must be a positive integer (or a string like \"5m\")".into())
}

/// `POST /api/runs/:id/tokens` — "Add tokens to this run".
///
/// Adds tokens to the run's token budget and (for autonomous runs) to the agent-tree budget:
/// a running or frozen run is topped up in place (a frozen run auto-unfreezes once its budget
/// and wall overruns are cleared); a legacy run that failed on its token budget is resumed with
/// a fresh planner carrying the grant. Other terminal runs cannot be extended.
async fn add_run_tokens(
    State(state): State<App>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let run = state
        .db
        .get_run(&id)?
        .ok_or_else(|| ApiError::not_found(format!("unknown run {id}")))?;
    let tokens = parse_token_grant(&body).map_err(ApiError::bad)?;
    if tokens == 0 {
        return Err(ApiError::bad("tokens must be greater than 0"));
    }
    if tokens > crate::subnet::MAX_TOKEN_GRANT {
        return Err(ApiError::bad(format!(
            "a single grant is limited to {} tokens",
            crate::subnet::MAX_TOKEN_GRANT
        )));
    }
    match run.status {
        RunStatus::Completed => {
            return Err(ApiError::bad(format!(
                "run {id} has already completed; there is nothing to extend"
            )))
        }
        RunStatus::Cancelled => {
            return Err(ApiError::bad(format!(
                "run {id} was cancelled; there is nothing to extend"
            )))
        }
        RunStatus::Failed => {
            if !crate::subnet::is_token_budget_failure(&run) {
                return Err(ApiError::bad(format!(
                    "run {id} failed for a non-token reason ({}); adding tokens cannot resume it",
                    run.error.clone().unwrap_or_else(|| "unknown error".into())
                )));
            }
            if run.kind != RunKind::Autonomous {
                return Err(ApiError::bad(format!(
                    "run {id} failed and cannot be resumed by a token grant (only autonomous runs can); start a new run"
                )));
            }
        }
        _ => {}
    }
    let value = crate::subnet::grant_run_tokens(&state, &id, tokens).await?;
    Ok(Json(value))
}

/// Parse an "Extend wall clock" grant body: `seconds` as a positive integer (or a duration
/// string like `"1h"`, `"90m"`, `"1h30m"`, `"2d"`), or `hours` as a positive number.
/// `amount` is accepted as an alias for `seconds`.
fn parse_wall_grant(body: &Value) -> Result<u64, String> {
    let err = || "'seconds' must be a positive integer, a duration string like \"1h\" / \"90m\" / \"1h30m\", or an 'hours' number".to_string();
    if let Some(raw) = body.get("hours") {
        let hours = match raw {
            Value::Number(n) => n.as_f64(),
            Value::String(sv) => sv.trim().parse::<f64>().ok(),
            _ => None,
        };
        let Some(h) = hours else { return Err(err()) };
        if !h.is_finite() || h <= 0.0 {
            return Err("'hours' must be a positive number".into());
        }
        let secs = (h * 3600.0).round();
        if secs < 1.0 || secs > u64::MAX as f64 {
            return Err(err());
        }
        return Ok(secs as u64);
    }
    let raw = body.get("seconds").or_else(|| body.get("amount")).ok_or_else(err)?;
    if let Some(n) = raw.as_u64() {
        return Ok(n);
    }
    if let Some(f) = raw.as_f64() {
        if f > 0.0 && f.fract() == 0.0 && f <= u64::MAX as f64 {
            return Ok(f as u64);
        }
        return Err(err());
    }
    if let Some(sv) = raw.as_str() {
        return parse_duration_secs(sv).ok_or_else(err);
    }
    Err(err())
}

/// Parse a duration like `"1h"`, `"90m"`, `"1h30m"`, `"2d"`, `"45s"` or a bare number of
/// seconds into seconds. Units may be combined in order d/h/m/s; zero/negative/invalid → None.
fn parse_duration_secs(raw: &str) -> Option<u64> {
    let t = raw.trim().to_ascii_lowercase();
    if t.is_empty() {
        return None;
    }
    if let Ok(n) = t.parse::<u64>() {
        return Some(n);
    }
    let mut total: u64 = 0;
    let mut num = String::new();
    let mut any = false;
    for ch in t.chars() {
        if ch.is_ascii_digit() || ch == '.' {
            num.push(ch);
            continue;
        }
        let mult: u64 = match ch {
            'd' => 86_400,
            'h' => 3_600,
            'm' => 60,
            's' => 1,
            _ => return None,
        };
        if num.is_empty() {
            return None;
        }
        let v: f64 = num.parse().ok()?;
        if !v.is_finite() || v <= 0.0 {
            return None;
        }
        total = total.saturating_add((v * mult as f64).round() as u64);
        num.clear();
        any = true;
    }
    if !num.is_empty() || !any || total == 0 {
        return None;
    }
    Some(total)
}

/// `POST /api/runs/:id/wall` — "Extend wall clock".
///
/// Raises the run's wall-clock budget by the requested seconds (from `max(max_wall_secs,
/// elapsed)` so the grant is full headroom from now) and, for a run that failed on its
/// wall-clock budget, resumes it with a fresh planner (legacy failed-run path). An active or
/// frozen run raises its budget in place; a frozen run auto-unfreezes once its wall and token
/// overruns are cleared. Completed/cancelled runs, non-wall failures, non-autonomous failed runs
/// and runs with an unlimited wall budget are rejected with `400`.
async fn extend_run_wall(
    State(state): State<App>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let run = state
        .db
        .get_run(&id)?
        .ok_or_else(|| ApiError::not_found(format!("unknown run {id}")))?;
    let secs = parse_wall_grant(&body).map_err(ApiError::bad)?;
    if secs == 0 {
        return Err(ApiError::bad("seconds must be greater than 0"));
    }
    if secs > crate::subnet::MAX_WALL_GRANT_SECS {
        return Err(ApiError::bad(format!(
            "a single wall-clock extension is limited to {} seconds (7 days)",
            crate::subnet::MAX_WALL_GRANT_SECS
        )));
    }
    match run.status {
        RunStatus::Completed => {
            return Err(ApiError::bad(format!(
                "run {id} has already completed; there is nothing to extend"
            )))
        }
        RunStatus::Cancelled => {
            return Err(ApiError::bad(format!(
                "run {id} was cancelled; there is nothing to extend"
            )))
        }
        RunStatus::Failed => {
            if !crate::subnet::is_wall_clock_failure(&run) {
                return Err(ApiError::bad(format!(
                    "run {id} failed for a non-wall-clock reason ({}); extending the wall clock cannot resume it",
                    run.error.clone().unwrap_or_else(|| "unknown error".into())
                )));
            }
            if run.kind != RunKind::Autonomous {
                return Err(ApiError::bad(format!(
                    "run {id} failed and cannot be resumed by a wall-clock extension (only autonomous runs can); start a new run"
                )));
            }
        }
        _ => {
            if run.max_wall_secs == 0 {
                return Err(ApiError::bad(format!(
                    "run {id} has an unlimited wall-clock budget; there is nothing to extend"
                )));
            }
        }
    }
    let value = crate::subnet::grant_run_wall(&state, &id, secs).await?;
    Ok(Json(value))
}

/// `POST /api/runs/:id/upgrade` — upgrade the run's outdated agent tree(s) onto the current
/// cluster version: the hub copies the root's and its workers' history into new agents on the
/// current prompts/tools (old agents superseded; ids remapped across the workbench rows), so an
/// active run continues on the new cluster instead of being stuck on agents no node offers.
/// Only active runs; a failed/finished run has no live tree to move (resuming a failed run
/// starts a fresh planner).
async fn upgrade_run_agents(
    State(state): State<App>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let run = state
        .db
        .get_run(&id)?
        .ok_or_else(|| ApiError::not_found(format!("unknown run {id}")))?;
    if run.kind != RunKind::Autonomous {
        return Err(ApiError::bad(format!(
            "run {id} is not an autonomous run; only autonomous runs have an agent tree to upgrade"
        )));
    }
    if run.status.is_terminal() {
        return Err(ApiError::bad(format!(
            "run {id} has finished (status={}); outdated agents are only upgraded for active runs (resuming a failed run starts a fresh planner)",
            run.status.as_str()
        )));
    }
    let value = crate::subnet::upgrade_run_agents(&state, &id).await?;
    Ok(Json(value))
}

#[derive(Debug, serde::Deserialize)]
struct RetargetRunRequest {
    testnet_id: String,
}

/// `POST /api/runs/:id/retarget {testnet_id}` — re-pin an active run to a running lab testnet.
///
/// Operator recovery for the "pinned target testnet is dead" blocker: when the run's pinned
/// testnet is stopped/failed/removed (or failed to restore), the run cannot run vectors or
/// sandbox relays against it. Re-pinning makes the run's sandbox relay, `/workspace/testnet.json`
/// and `vector_run` use the chosen running testnet; contracts/instances deployed only on the old
/// testnet are NOT moved — re-provision target assets/instances on the new testnet (`asset_import`)
/// first. A target instance that belongs to another testnet is cleared.
async fn retarget_run(
    State(state): State<App>,
    Path(id): Path<String>,
    Json(req): Json<RetargetRunRequest>,
) -> Result<Json<Value>, ApiError> {
    let run = state
        .db
        .get_run(&id)?
        .ok_or_else(|| ApiError::not_found(format!("unknown run {id}")))?;
    if run.status.is_terminal() {
        return Err(ApiError::bad(format!(
            "run {id} has finished (status={}); only active runs can be re-targeted to another testnet",
            run.status.as_str()
        )));
    }
    let testnet_id = req.testnet_id.trim().to_string();
    if testnet_id.is_empty() {
        return Err(ApiError::bad("testnet_id is required".to_string()));
    }
    let testnet = state
        .db
        .get_testnet(&testnet_id)?
        .ok_or_else(|| ApiError::bad(format!("unknown testnet {testnet_id}")))?;
    if testnet.status != TestnetStatus::Running {
        return Err(ApiError::bad(format!(
            "testnet {testnet_id} is not running (status {}); start a testnet or pick a running one",
            testnet.status
        )));
    }
    let prev_testnet = run.target_testnet_id.clone();
    let prev_instance = run.target_instance_id.clone();
    let cleared_instance = match &prev_instance {
        Some(iid) => match state.db.get_instance(iid)? {
            Some(inst) if inst.testnet_id != testnet_id => Some(iid.clone()),
            _ => None,
        },
        None => None,
    };
    state.update_run(&id, |r| {
        r.target_testnet_id = Some(testnet_id.clone());
        if cleared_instance.is_some() {
            r.target_instance_id = None;
        }
    })?;
    let _ = state.emit(
        "run",
        Some(&id),
        None,
        json!({
            "action": "retargeted",
            "run_id": id,
            "previous_target_testnet_id": prev_testnet,
            "target_testnet_id": testnet_id,
            "previous_target_instance_id": prev_instance,
            "cleared_instance_id": cleared_instance,
        }),
    );
    if let Some(pid) = state
        .db
        .get_run(&id)?
        .and_then(|r| r.subnet_planner_id)
    {
        let _ = state.agent_event(
            &pid,
            &id,
            "note",
            &format!(
                "run target testnet re-pinned by the operator: {} → {} (cluster {}); contracts/instances deployed only on the old testnet are not moved — re-provision target assets/instances on the new testnet (asset_import) before running vectors",
                prev_testnet.clone().unwrap_or_else(|| "none".into()),
                testnet_id,
                testnet.name
            ),
            json!({
                "previous_target_testnet_id": prev_testnet,
                "target_testnet_id": testnet_id,
                "cleared_instance_id": cleared_instance,
            }),
        );
    }
    Ok(Json(json!({
        "ok": true,
        "run_id": id,
        "target_testnet_id": testnet_id,
        "previous_target_testnet_id": prev_testnet,
        "cleared_instance_id": cleared_instance,
        "message": format!(
            "run target testnet re-pinned to {testnet_id} ({}); the run's sandbox relay, testnet.json and vector_run now use it — re-provision target assets/instances on the new testnet if they were only deployed on the old one",
            testnet.name
        ),
    })))
}

async fn run_goals(State(state): State<App>, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let run = state.db.get_run(&id)?.ok_or_else(|| ApiError::not_found(format!("unknown run {id}")))?;
    Ok(Json(json!({
        "run_id": run.id,
        "goals": state.db.list_goals(&id)?,
        "constraints": state.db.list_constraints(&id)?,
    })))
}

async fn add_run_goal(
    State(state): State<App>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Goal>, ApiError> {
    let run = state.db.get_run(&id)?.ok_or_else(|| ApiError::not_found(format!("unknown run {id}")))?;
    let title = body
        .get("title")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad("title is required"))?;
    let now = now_iso();
    let goal = Goal {
        id: new_id("goal"),
        run_id: run.id.clone(),
        parent_id: body.get("parent_id").and_then(|v| v.as_str()).map(ToString::to_string),
        title: title.to_string(),
        description: body.get("description").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        acceptance: body.get("acceptance").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        status: GoalStatus::Open,
        priority: body.get("priority").and_then(|v| v.as_i64()).unwrap_or(50) as i32,
        source: "operator".into(),
        created_at: now.clone(),
        updated_at: now,
        ..Default::default()
    };
    if let Some(pid) = &goal.parent_id {
        let parent = state
            .db
            .get_goal(pid)?
            .ok_or_else(|| ApiError::bad(format!("unknown parent goal {pid}")))?;
        if parent.run_id != run.id {
            return Err(ApiError::bad("parent goal belongs to another run"));
        }
    }
    state.db.save_goal(&goal)?;
    state.emit("goal", Some(&run.id), None, serde_json::to_value(&goal).unwrap_or(Value::Null));
    Ok(Json(goal))
}

async fn patch_run_goal(
    State(state): State<App>,
    Path((id, goal_id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Result<Json<Goal>, ApiError> {
    let run = state.db.get_run(&id)?.ok_or_else(|| ApiError::not_found(format!("unknown run {id}")))?;
    let mut goal = state
        .db
        .get_goal(&goal_id)?
        .ok_or_else(|| ApiError::not_found(format!("unknown goal {goal_id}")))?;
    if goal.run_id != run.id {
        return Err(ApiError::bad("goal belongs to another run"));
    }
    if let Some(v) = body.get("title").and_then(|v| v.as_str()) {
        if !v.trim().is_empty() {
            goal.title = v.trim().to_string();
        }
    }
    if let Some(v) = body.get("description").and_then(|v| v.as_str()) {
        goal.description = v.to_string();
    }
    if let Some(v) = body.get("acceptance").and_then(|v| v.as_str()) {
        goal.acceptance = v.to_string();
    }
    if let Some(v) = body.get("priority").and_then(|v| v.as_i64()) {
        goal.priority = v as i32;
    }
    if let Some(st) = body.get("status").and_then(|v| v.as_str()) {
        match st {
            "open" => {
                goal.status = GoalStatus::Open;
                goal.closed_at = None;
            }
            "in_progress" => {
                goal.status = GoalStatus::InProgress;
                goal.closed_at = None;
            }
            "abandoned" | "exhausted" => {
                goal.status = st.parse::<GoalStatus>().map_err(ApiError::bad)?;
                goal.closed_at = Some(now_iso());
                goal.close_reason = body.get("reason").and_then(|v| v.as_str()).map(ToString::to_string);
            }
            other => return Err(ApiError::bad(format!("operator may set open|in_progress|abandoned|exhausted, not '{other}'"))),
        }
    }
    goal.updated_at = now_iso();
    state.db.save_goal(&goal)?;
    state.emit("goal", Some(&run.id), None, serde_json::to_value(&goal).unwrap_or(Value::Null));
    Ok(Json(goal))
}

async fn run_constraints(State(state): State<App>, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let run = state.db.get_run(&id)?.ok_or_else(|| ApiError::not_found(format!("unknown run {id}")))?;
    Ok(Json(json!({
        "run_id": run.id,
        "constraints": state.db.list_constraints(&id)?,
    })))
}

async fn add_run_constraint(
    State(state): State<App>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Constraint>, ApiError> {
    let run = state.db.get_run(&id)?.ok_or_else(|| ApiError::not_found(format!("unknown run {id}")))?;
    let kind = body.get("kind").and_then(|v| v.as_str()).unwrap_or("deny").trim().to_ascii_lowercase();
    if !matches!(kind.as_str(), "allow" | "deny") {
        return Err(ApiError::bad("kind must be allow or deny"));
    }
    let text = body
        .get("text")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad("text is required"))?;
    let c = Constraint {
        id: new_id("con"),
        run_id: run.id.clone(),
        kind,
        text: text.to_string(),
        source: "operator".into(),
        created_at: now_iso(),
    };
    state.db.save_constraint(&c)?;
    state.emit("constraint", Some(&run.id), None, serde_json::to_value(&c).unwrap_or(Value::Null));
    Ok(Json(c))
}

async fn run_tool_calls(State(state): State<App>, Path(id): Path<String>) -> Result<Json<Vec<ToolCall>>, ApiError> {
    state.db.get_run(&id)?.ok_or_else(|| ApiError::not_found(format!("unknown run {id}")))?;
    Ok(Json(state.db.list_tool_calls(&id)?))
}

async fn run_tool_call(
    State(state): State<App>,
    Path((id, call_id)): Path<(String, String)>,
) -> Result<Json<ToolCall>, ApiError> {
    state.db.get_run(&id)?.ok_or_else(|| ApiError::not_found(format!("unknown run {id}")))?;
    if let Some(t) = state.db.find_tool_call(&id, &call_id)? {
        return Ok(Json(t));
    }
    if let Some(t) = state.db.get_tool_call(&call_id)? {
        if t.run_id == id {
            return Ok(Json(t));
        }
    }
    Err(ApiError::not_found(format!("unknown tool call {call_id}")))
}

async fn run_agent_transcript(
    State(state): State<App>,
    Path((id, agent_id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    state.db.get_run(&id)?.ok_or_else(|| ApiError::not_found(format!("unknown run {id}")))?;
    let row = state
        .db
        .get_subnet_agent(&agent_id)?
        .ok_or_else(|| ApiError::not_found(format!("unknown subnet agent {agent_id}")))?;
    if row.run_id != id {
        return Err(ApiError::not_found(format!("agent {agent_id} does not belong to run {id}")));
    }
    let transcript = crate::subnet::agent_transcript(&state, &agent_id)
        .await
        .map_err(|e| ApiError { status: StatusCode::BAD_GATEWAY, message: format!("{e:#}") })?;
    Ok(Json(transcript))
}

async fn sandbox_check(State(state): State<App>) -> Json<Value> {
    Json(crate::sandbox::sandbox_doctor(&state).await)
}

async fn subnet_status(State(state): State<App>) -> Json<Value> {
    Json(crate::subnet::subnet_status(&state).await)
}

async fn list_agent_tools(State(_state): State<App>) -> Json<Value> {
    let roles: Vec<&str> = vec!["control", "tools"];
    let mut out = serde_json::Map::new();
    for role in roles {
        out.insert(
            role.to_string(),
            json!({
                "role": role,
                "tools": crate::agent_mcp::tools::tool_defs(role),
            }),
        );
    }
    Json(json!({
        "transport": "stdio MCP bridge (freenet-loophole agent-mcp --role control|tools)",
        "roles": out,
    }))
}

// ---------------------------------------------------------------------------
// Run workspace (read-only view of data/runs/<run_id>/workspace)
// ---------------------------------------------------------------------------

fn workspace_root(state: &AppState, run_id: &str) -> Result<std::path::PathBuf, ApiError> {
    let ws = crate::sandbox::workspace_dir(&state.config, run_id);
    std::fs::create_dir_all(&ws).map_err(|e| ApiError::bad(format!("create workspace: {e}")))?;
    Ok(ws)
}

fn safe_workspace_path(ws: &std::path::Path, rel: &str) -> Result<std::path::PathBuf, ApiError> {
    let rel = rel.trim_start_matches('/');
    let rel = rel.strip_prefix("workspace/").unwrap_or(rel);
    if rel.contains("..") || rel.starts_with('/') {
        return Err(ApiError::bad("path must be relative to /workspace"));
    }
    let mut cur = ws.to_path_buf();
    for part in rel.split('/').filter(|p| !p.is_empty()) {
        if part == "." {
            continue;
        }
        cur.push(part);
        let canon = std::fs::canonicalize(&cur).map_err(|e| ApiError::not_found(format!("{rel}: {e}")))?;
        let ws_canon = std::fs::canonicalize(ws).map_err(|e| ApiError::bad(format!("workspace: {e}")))?;
        if !canon.starts_with(&ws_canon) {
            return Err(ApiError::bad("path escapes /workspace"));
        }
        cur = canon;
    }
    Ok(cur)
}

async fn run_workspace_list(
    State(state): State<App>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    state.db.get_run(&id)?.ok_or_else(|| ApiError::not_found(format!("unknown run {id}")))?;
    let ws = workspace_root(&state, &id)?;
    let mut entries: Vec<Value> = Vec::new();
    fn walk(root: &std::path::Path, dir: &std::path::Path, entries: &mut Vec<Value>, depth: usize) {
        if depth > 6 || entries.len() > 1000 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(meta) = e.metadata() else { continue };
            let rel = p.strip_prefix(root).unwrap_or(&p).display().to_string();
            if meta.is_dir() {
                entries.push(json!({"path": rel, "dir": true}));
                walk(root, &p, entries, depth + 1);
            } else {
                entries.push(json!({"path": rel, "dir": false, "size": meta.len()}));
            }
        }
    }
    walk(&ws, &ws, &mut entries, 0);
    entries.sort_by(|a, b| a["path"].as_str().unwrap_or("").cmp(b["path"].as_str().unwrap_or("")));
    Ok(Json(json!({
        "run_id": id,
        "workspace": "/workspace",
        "entries": entries,
        "total": entries.len(),
    })))
}

async fn run_workspace_read(
    State(state): State<App>,
    Path((id, path)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    state.db.get_run(&id)?.ok_or_else(|| ApiError::not_found(format!("unknown run {id}")))?;
    let ws = workspace_root(&state, &id)?;
    let target = safe_workspace_path(&ws, &path)?;
    let meta = std::fs::metadata(&target).map_err(|e| ApiError::not_found(format!("{path}: {e}")))?;
    if meta.is_dir() {
        return Err(ApiError::bad("path is a directory; use the workspace listing"));
    }
    const CAP: usize = 512 * 1024;
    let bytes = std::fs::read(&target).map_err(|e| ApiError::bad(format!("read {path}: {e}")))?;
    let size = bytes.len();
    let truncated = size > CAP;
    let slice = &bytes[..size.min(CAP)];
    let rel = target.strip_prefix(&ws).unwrap_or(&target).display().to_string();
    match std::str::from_utf8(slice) {
        Ok(text) => Ok(Json(json!({
            "run_id": id, "path": rel, "size": size, "truncated": truncated,
            "encoding": "utf-8", "content": text,
        }))),
        Err(_) => Ok(Json(json!({
            "run_id": id, "path": rel, "size": size, "truncated": truncated,
            "encoding": "base64",
            "content": base64::engine::general_purpose::STANDARD.encode(slice),
        }))),
    }
}

async fn restart_subnet(
    State(state): State<App>,
    Query(q): Query<HashMap<String, String>>,
) -> Json<Value> {
    let force = q
        .get("force")
        .map(|v| matches!(v.as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    Json(crate::subnet::restart_sidecar(&state, force).await)
}

pub async fn serve(state: App, addr: &str) -> anyhow::Result<()> {
    let app = router(state.clone());
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| anyhow::anyhow!("bind {addr}: {e}"))?;
    let local = listener.local_addr()?;
    println!("freenet-loophole listening on http://{local}");
    println!("  UI:  http://{local}/");
    println!("  API: http://{local}/api/health");
    println!("  MCP: http://{local}/mcp");
    // Testnet persistence: re-provision testnets that were running/starting before
    // this workbench process started (in the background; records become `starting`).
    // A testnet already started by `serve --testnet` is live here and skipped.
    crate::freenet::testnet::restore_persisted_testnets(&state).await;
    // Start the managed subagent-net sidecar (hub+node) only after this server is
    // accepting requests: the node's control/tools MCP servers immediately call
    // `/api/agent/tools` during startup, so starting earlier makes them fail to load
    // (node ready with no tools). Autonomous runs fail closed if the sidecar,
    // bwrap or toolbox is unavailable; vector runs are unaffected.
    {
        let boot_state = state.clone();
        let health_url = format!("{}/api/health", boot_state.config.workbench_url());
        tokio::spawn(async move {
            for _ in 0..150 {
                let ok = boot_state
                    .http
                    .get(&health_url)
                    .timeout(std::time::Duration::from_secs(2))
                    .send()
                    .await
                    .map(|r| r.status().is_success())
                    .unwrap_or(false);
                if ok {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            crate::subnet::ensure_started(&boot_state).await;
        });
    }
    let shutdown_state = state.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{signal, SignalKind};
                let mut term = signal(SignalKind::terminate()).ok();
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {},
                    _ = async {
                        match term.as_mut() {
                            Some(t) => { t.recv().await; },
                            None => std::future::pending::<()>().await,
                        }
                    } => {},
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
            }
            println!("\nshutting down…");
            // Persist live testnet instance state before the node processes stop;
            // statuses stay `running` so the next boot restores the testnets under
            // the same ids/names. Bound the snapshot wait so an unresponsive node cannot
            // block shutdown forever; earlier persisted snapshots remain as a fallback.
            let persist_timeout = std::time::Duration::from_secs(
                shutdown_state.config.testnet_timeout_secs.max(30) + 30,
            );
            match tokio::time::timeout(
                persist_timeout,
                crate::freenet::testnet::persist_live_testnets(&shutdown_state),
            )
            .await
            {
                Ok(n) => tracing::info!(testnets = n, "persisted live testnet state before shutdown"),
                Err(_) => tracing::warn!(
                    timeout_secs = persist_timeout.as_secs(),
                    "timed out persisting live testnet state before shutdown; last persisted snapshots remain"
                ),
            }
            // End long-lived SSE streams (UI event feed, browser stream) so axum can drain
            // and the workbench exits instead of waiting for open browser tabs.
            let _ = shutdown_state.shutdown.send(true);
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_state(tag: &str) -> (App, PathBuf) {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "loophole-server-test-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = Config::from_env();
        cfg.data_dir = dir.clone();
        cfg.assets_dir = dir.join("assets");
        cfg.skills_dir = dir.join("skills");
        let state = AppState::new(cfg).unwrap();
        (state, dir)
    }

    #[test]
    fn wall_grant_parsing() {
        use serde_json::json;
        assert_eq!(parse_wall_grant(&json!({"seconds": 3600})), Ok(3600));
        assert_eq!(parse_wall_grant(&json!({"seconds": "3600"})), Ok(3600));
        assert_eq!(parse_wall_grant(&json!({"seconds": "1h"})), Ok(3600));
        assert_eq!(parse_wall_grant(&json!({"seconds": "90m"})), Ok(5400));
        assert_eq!(parse_wall_grant(&json!({"seconds": "1h30m"})), Ok(5400));
        assert_eq!(parse_wall_grant(&json!({"seconds": "1.5h"})), Ok(5400));
        assert_eq!(parse_wall_grant(&json!({"seconds": "2d"})), Ok(172800));
        assert_eq!(parse_wall_grant(&json!({"hours": 1.5})), Ok(5400));
        assert_eq!(parse_wall_grant(&json!({"hours": "2"})), Ok(7200));
        assert_eq!(parse_wall_grant(&json!({"amount": 600})), Ok(600));
        // Zero parses here and is rejected by the handler with a clear message.
        assert_eq!(parse_wall_grant(&json!({"seconds": 0})), Ok(0));
        for bad in [
            json!({}),
            json!({"seconds": -5}),
            json!({"seconds": 1.5}),
            json!({"seconds": "abc"}),
            json!({"seconds": "1x"}),
            json!({"seconds": "h"}),
            json!({"seconds": "0h"}),
            json!({"hours": 0}),
            json!({"hours": -1}),
            json!({"hours": true}),
        ] {
            assert!(parse_wall_grant(&bad).is_err(), "expected error for {bad}");
        }
    }

    fn seed_run(state: &App, id: &str, kind: RunKind) -> Run {
        let run = Run {
            id: id.into(),
            goal: "Audit the deployed contracts".into(),
            status: RunStatus::Running,
            kind,
            created_at: now_iso(),
            ..Default::default()
        };
        state.db.save_run(&run).unwrap();
        run
    }

    #[tokio::test]
    async fn workspace_listing_reads_and_rejects_escapes() {
        let (state, dir) = temp_state("ws");
        let run = seed_run(&state, "run_ws", RunKind::Autonomous);
        let ws = crate::sandbox::workspace_dir(&state.config, &run.id);
        std::fs::create_dir_all(ws.join("sub")).unwrap();
        std::fs::write(ws.join("note.txt"), "hello workspace").unwrap();
        std::fs::write(ws.join("sub/data.json"), "{\"a\":1}").unwrap();
        std::fs::write(dir.join("secret.txt"), "top secret").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("secret.txt"), ws.join("leak")).unwrap();

        let list = run_workspace_list(State(state.clone()), Path(run.id.clone())).await.unwrap();
        assert_eq!(list["total"], json!(4));
        let paths: Vec<String> = list["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["path"].as_str().unwrap_or("").to_string())
            .collect();
        assert!(paths.contains(&"note.txt".to_string()), "{paths:?}");
        assert!(paths.contains(&"sub/data.json".to_string()), "{paths:?}");

        let read = run_workspace_read(State(state.clone()), Path((run.id.clone(), "sub/data.json".into())))
            .await
            .unwrap();
        assert_eq!(read["content"], "{\"a\":1}");
        assert_eq!(read["encoding"], "utf-8");
        assert_eq!(read["truncated"], false);

        // Directory read is rejected; traversal, symlink escape and missing files error.
        assert!(run_workspace_read(State(state.clone()), Path((run.id.clone(), "sub".into()))).await.is_err());
        assert!(run_workspace_read(State(state.clone()), Path((run.id.clone(), "../secret.txt".into()))).await.is_err());
        assert!(run_workspace_read(State(state.clone()), Path((run.id.clone(), "a/../../secret.txt".into()))).await.is_err());
        #[cfg(unix)]
        assert!(run_workspace_read(State(state.clone()), Path((run.id.clone(), "leak".into()))).await.is_err());
        assert!(run_workspace_read(State(state.clone()), Path((run.id.clone(), "nope.txt".into()))).await.is_err());
        assert!(run_workspace_list(State(state.clone()), Path("run_missing".into())).await.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn operator_goals_constraints_tool_calls_and_run_detail() {
        let (state, dir) = temp_state("goals");
        let run = seed_run(&state, "run_goals", RunKind::Autonomous);

        let goal = add_run_goal(
            State(state.clone()),
            Path(run.id.clone()),
            Json(json!({"title": "Map deployed contracts", "acceptance": "Facts citing WASM hashes", "priority": 80})),
        )
        .await
        .unwrap();
        assert_eq!(goal.source, "operator");
        assert_eq!(goal.status, GoalStatus::Open);
        let sub = add_run_goal(
            State(state.clone()),
            Path(run.id.clone()),
            Json(json!({"title": "Subgoal", "parent_id": goal.id})),
        )
        .await
        .unwrap();
        assert_eq!(sub.parent_id.as_deref(), Some(goal.id.as_str()));

        // Operator may waive/abandon, but cannot self-certify a goal as proven.
        let waived = patch_run_goal(
            State(state.clone()),
            Path((run.id.clone(), goal.id.clone())),
            Json(json!({"status": "abandoned", "reason": "out of time"})),
        )
        .await
        .unwrap();
        assert_eq!(waived.status, GoalStatus::Abandoned);
        assert_eq!(waived.close_reason.as_deref(), Some("out of time"));
        assert!(waived.closed_at.is_some());
        let err = patch_run_goal(
            State(state.clone()),
            Path((run.id.clone(), goal.id.clone())),
            Json(json!({"status": "proven"})),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Cross-run parent and foreign goal are rejected.
        let other = seed_run(&state, "run_other", RunKind::Autonomous);
        let foreign = add_run_goal(
            State(state.clone()),
            Path(other.id.clone()),
            Json(json!({"title": "Other goal"})),
        )
        .await
        .unwrap();
        assert!(add_run_goal(
            State(state.clone()),
            Path(run.id.clone()),
            Json(json!({"title": "Bad parent", "parent_id": foreign.id})),
        )
        .await
        .is_err());
        assert!(patch_run_goal(
            State(state.clone()),
            Path((run.id.clone(), foreign.id.clone())),
            Json(json!({"title": "x"})),
        )
        .await
        .is_err());

        // Constraints: valid kinds accepted, invalid rejected.
        let c = add_run_constraint(
            State(state.clone()),
            Path(run.id.clone()),
            Json(json!({"kind": "deny", "text": "Do not touch the live node"})),
        )
        .await
        .unwrap();
        assert_eq!(c.kind, "deny");
        assert_eq!(c.source, "operator");
        assert!(add_run_constraint(
            State(state.clone()),
            Path(run.id.clone()),
            Json(json!({"kind": "maybe", "text": "x"})),
        )
        .await
        .is_err());
        assert!(add_run_constraint(
            State(state.clone()),
            Path(run.id.clone()),
            Json(json!({"kind": "deny", "text": "  "})),
        )
        .await
        .is_err());

        // Tool calls: recorded, listed, and fetchable by call id or row id.
        let tc = ToolCall {
            id: new_id("tcall"),
            run_id: run.id.clone(),
            subnet_agent_id: "agent_w".into(),
            call_id: "call_abc123".into(),
            tool: "tools.sandbox_exec".into(),
            status: ToolCallStatus::Ok,
            exit_code: Some(0),
            duration_ms: 12,
            created_at: now_iso(),
            ..Default::default()
        };
        state.db.save_tool_call(&tc).unwrap();
        let for_run = run_tool_calls(State(state.clone()), Path(run.id.clone())).await.unwrap();
        assert_eq!(for_run.len(), 1);
        assert_eq!(for_run[0].call_id, "call_abc123");
        let by_call = run_tool_call(State(state.clone()), Path((run.id.clone(), "call_abc123".into()))).await.unwrap();
        assert_eq!(by_call.id, tc.id);
        let by_row = run_tool_call(State(state.clone()), Path((run.id.clone(), tc.id.clone()))).await.unwrap();
        assert_eq!(by_row.call_id, "call_abc123");
        assert!(run_tool_call(State(state.clone()), Path((run.id.clone(), "missing".into()))).await.is_err());
        // Cross-run lookup denied.
        assert!(run_tool_call(State(state.clone()), Path((other.id.clone(), "call_abc123".into()))).await.is_err());

        // Run detail includes the autonomous projections.
        let detail = get_run(State(state.clone()), Path(run.id.clone())).await.unwrap().0;
        assert_eq!(detail.run.id, "run_goals");
        assert_eq!(detail.goals.len(), 2);
        assert_eq!(detail.constraints.len(), 1);
        assert_eq!(detail.tool_calls.len(), 1);
        assert!(detail.subnet_agents.is_empty());

        let goals = run_goals(State(state.clone()), Path(run.id.clone())).await.unwrap();
        assert_eq!(goals["goals"].as_array().unwrap().len(), 2);
        assert_eq!(goals["constraints"].as_array().unwrap().len(), 1);
        let constraints = run_constraints(State(state.clone()), Path(run.id.clone())).await.unwrap();
        assert_eq!(constraints["constraints"].as_array().unwrap().len(), 1);

        // Tool catalog route shape (registries may be filled by the MCP layer).
        let tools = list_agent_tools(State(state.clone())).await.0;
        assert!(tools["roles"]["control"].is_object());
        assert!(tools["roles"]["tools"].is_object());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn settings_budget_validation_view_and_restart_refusal() {
        let (state, dir) = temp_state("settings");
        let view = get_settings(State(state.clone())).await.0;
        assert_eq!(view["settings"]["agent_goals_token_budget"], "1000000");
        assert_eq!(view["settings"]["agent_planner_token_budget"], "8000000");
        assert_eq!(
            view["settings"]["agent_worker_token_budget"], "unlimited",
            "workers have no per-type cap by default"
        );
        assert_eq!(
            view["settings"]["agent_reverse_token_budget"], "unlimited",
            "reverse workers have no per-type cap by default"
        );
        assert_eq!(view["settings"]["agent_retester_token_budget"], "2000000");
        assert_eq!(view["settings"]["clean_room_retest"], "off");
        assert_eq!(view["settings"]["agent_default_token_budget"], "9000000");
        assert_eq!(view["settings"]["agent_default_max_wall_secs"], "3600");
        assert_eq!(view["settings"]["agent_default_max_rounds"], "12");
        // Removed limits are not present in the settings view.
        for k in REMOVED_LIMIT_SETTINGS {
            assert!(view["settings"].get(*k).is_none(), "{k} should be removed from settings");
        }

        // Valid save including "unlimited".
        let res = put_settings(
            State(state.clone()),
            Json(json!({
                "agent_planner_token_budget": "unlimited",
                "agent_goals_token_budget": "200000",
                "agent_default_max_rounds": "unlimited",
                "llm_model": "deepseek-flash",
            })),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(res["settings"]["agent_planner_token_budget"], "unlimited");
        assert_eq!(res["settings"]["agent_goals_token_budget"], "200000");
        assert_eq!(res["settings"]["agent_default_max_rounds"], "unlimited");
        // No sidecar is running in this unit test: the change is saved and noted.
        assert_eq!(res["apply"]["applies"], false);
        assert!(res["apply"]["reason"].as_str().unwrap().contains("sidecar"));

        // Removed spawn/tool-call limit settings are rejected (single-key and bulk forms).
        for k in REMOVED_LIMIT_SETTINGS {
            let err = put_settings(
                State(state.clone()),
                Json(json!({"key": *k, "value": "unlimited"})),
            )
                .await
                .err()
                .unwrap();
            assert_eq!(err.status, StatusCode::BAD_REQUEST, "{k}");
            assert!(err.message.contains("was removed"), "{}", err.message);
            let mut body = serde_json::Map::new();
            body.insert((*k).to_string(), json!("unlimited"));
            let err = put_settings(State(state.clone()), Json(Value::Object(body)))
                .await
                .err()
                .unwrap();
            assert_eq!(err.status, StatusCode::BAD_REQUEST, "bulk {k}");
            assert!(err.message.contains("was removed"), "{}", err.message);
        }

        // Invalid values are rejected with 400 (bad integer, out of range, negative).
        for (k, v) in [
            ("agent_planner_token_budget", "lots"),
            ("agent_default_max_wall_secs", "99999"),
            ("agent_goals_token_budget", "-1"),
            ("agent_default_max_rounds", "999"),
        ] {
            let err = put_settings(State(state.clone()), Json(json!({ k: v })))
                .await
                .err()
                .unwrap();
            assert_eq!(err.status, StatusCode::BAD_REQUEST, "{k}={v}");
        }

        // Single-key form validates and stores.
        let res = put_settings(
            State(state.clone()),
            Json(json!({"key": "agent_worker_token_budget", "value": "unlimited"})),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(res["settings"]["agent_worker_token_budget"], "unlimited");

        // Restart is refused (and does not touch the sidecar) while an autonomous run is active.
        seed_run(&state, "run_active", RunKind::Autonomous);
        let r = crate::subnet::restart_sidecar(&state, false).await;
        assert_eq!(r["restarted"], false);
        assert_eq!(r["applies"], false);
        assert_eq!(r["active_runs"][0], "run_active");

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ------------------------------------------------------------------
    // "Add tokens to this run" endpoint
    // ------------------------------------------------------------------

    #[test]
    fn token_grant_body_parsing() {
        assert_eq!(parse_token_grant(&json!({"tokens": 5_000_000})).unwrap(), 5_000_000);
        assert_eq!(parse_token_grant(&json!({"tokens": 5})).unwrap(), 5);
        assert_eq!(parse_token_grant(&json!({"tokens": "5m"})).unwrap(), 5_000_000);
        assert_eq!(parse_token_grant(&json!({"tokens": "7.5M"})).unwrap(), 7_500_000);
        assert_eq!(parse_token_grant(&json!({"amount": 1_000_000})).unwrap(), 1_000_000);
        assert_eq!(parse_token_grant(&json!({"tokens": 2_000_000.0})).unwrap(), 2_000_000);
        assert_eq!(parse_token_grant(&json!({"tokens": "250000"})).unwrap(), 250_000);
        assert!(parse_token_grant(&json!({})).is_err());
        assert!(parse_token_grant(&json!({"tokens": -5})).is_err());
        assert!(parse_token_grant(&json!({"tokens": 1.5})).is_err());
        assert!(parse_token_grant(&json!({"tokens": "abc"})).is_err());
        assert!(parse_token_grant(&json!({"tokens": "0m"})).is_err());
    }

    #[tokio::test]
    async fn add_tokens_endpoint_validates_and_updates_vector_runs() {
        let (state, dir) = temp_state("tokens");
        // Active vector run with a run-level cap: the grant grows the cap (no sidecar needed).
        let mut run = seed_run(&state, "run_tok", RunKind::Vector);
        run.token_budget = 1_000_000;
        run.tokens_used = 200_000;
        state.db.save_run(&run).unwrap();
        let out = add_run_tokens(
            State(state.clone()),
            Path("run_tok".into()),
            Json(json!({"tokens": "5m"})),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(out["added"], 5_000_000);
        assert_eq!(out["previous_token_budget"], 1_000_000);
        assert_eq!(out["token_budget"], 6_000_000);
        assert_eq!(out["budget_remaining"], 5_800_000);
        assert_eq!(out["resumed"], false);
        assert_eq!(out["status"], "running");
        assert_eq!(state.db.get_run("run_tok").unwrap().unwrap().token_budget, 6_000_000);
        // Tokens add up across calls; integer bodies work too.
        let out = add_run_tokens(
            State(state.clone()),
            Path("run_tok".into()),
            Json(json!({"tokens": 2_000_000})),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(out["token_budget"], 8_000_000);
        // An unlimited run-level budget stays unlimited (nothing to raise for a vector run).
        let unlim = seed_run(&state, "run_unlim", RunKind::Vector);
        assert_eq!(unlim.token_budget, 0);
        let out = add_run_tokens(
            State(state.clone()),
            Path("run_unlim".into()),
            Json(json!({"tokens": 5_000_000})),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(out["token_budget"], 0);
        assert_eq!(out["resumed"], false);
        assert!(!out["warnings"].as_array().unwrap().is_empty());

        // Zero / oversized / malformed are 400.
        for body in [
            json!({"tokens": 0}),
            json!({"tokens": 2_000_000_000u64}),
            json!({"nope": 1}),
            json!({"tokens": "abc"}),
        ] {
            let err = add_run_tokens(State(state.clone()), Path("run_tok".into()), Json(body))
                .await
                .unwrap_err();
            assert_eq!(err.status, StatusCode::BAD_REQUEST, "{}", err.message);
        }
        // Unknown run -> 404.
        let err = add_run_tokens(
            State(state.clone()),
            Path("run_nope".into()),
            Json(json!({"tokens": 5})),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::NOT_FOUND);
        // Completed / cancelled runs cannot be extended.
        for (id, status, want) in [
            ("run_done", RunStatus::Completed, "already completed"),
            ("run_cancel", RunStatus::Cancelled, "was cancelled"),
        ] {
            let mut r = seed_run(&state, id, RunKind::Autonomous);
            r.status = status;
            state.db.save_run(&r).unwrap();
            let err = add_run_tokens(
                State(state.clone()),
                Path(id.into()),
                Json(json!({"tokens": 5_000_000})),
            )
            .await
            .unwrap_err();
            assert_eq!(err.status, StatusCode::BAD_REQUEST, "{}", err.message);
            assert!(err.message.contains(want), "{}", err.message);
        }
        // A run that failed on a non-token limit cannot be resumed by tokens.
        let mut r = seed_run(&state, "run_calls", RunKind::Autonomous);
        r.status = RunStatus::Failed;
        r.error = Some("tool-call budget exhausted (121 > 120)".into());
        state.db.save_run(&r).unwrap();
        let err = add_tokens_for_test(&state, "run_calls").await;
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert!(err.message.contains("non-token reason"), "{}", err.message);
        // A failed vector run that stopped on its token budget still cannot be resumed.
        let mut r = seed_run(&state, "run_vtok", RunKind::Vector);
        r.status = RunStatus::Failed;
        r.error = Some("token budget exceeded (101 > 100)".into());
        state.db.save_run(&r).unwrap();
        let err = add_tokens_for_test(&state, "run_vtok").await;
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert!(err.message.contains("only autonomous runs"), "{}", err.message);
        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn add_tokens_for_test(state: &App, id: &str) -> ApiError {
        add_run_tokens(State(state.clone()), Path(id.into()), Json(json!({"tokens": 5_000_000})))
            .await
            .unwrap_err()
    }

    #[tokio::test]
    async fn finding_markdown_and_zip_export_endpoints() {
        let (state, dir) = temp_state("finding-export");
        let now = now_iso();
        let base = Finding {
            id: "FDA-C-04-79befe".into(),
            code: "FDA-C-04".into(),
            title: "Board equal-bump metadata merge is order-dependent".into(),
            severity: Severity::High,
            class: VectorClass::OrderExecution,
            confidence: Confidence::High,
            status: FindingStatus::Confirmed,
            target: "calliope_board".into(),
            summary: "Two equal-bump entries for one thread resolve first-writer-wins.".into(),
            root_cause: "update_state replaces metadata only when bump is strictly greater.".into(),
            exploit_steps: vec!["Apply two equal-bump entries in opposite orders.".into()],
            remediation: "Make equal-bump merges deterministic.".into(),
            tags: vec!["calliope".into()],
            created_at: now.clone(),
            updated_at: now.clone(),
            ..Default::default()
        };
        state.db.save_finding(&base).unwrap();
        let mut second = base.clone();
        second.id = "finding_second".into();
        second.code = "FDA-R-03".into();
        second.title = "Second finding for ZIP export".into();
        state.db.save_finding(&second).unwrap();

        // ---- single finding: attachment headers + standalone Markdown
        let resp = export_finding_md(State(state.clone()), Path("FDA-C-04-79befe".into()))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap(),
            "text/markdown; charset=utf-8"
        );
        let disp = resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(disp.contains("attachment") && disp.contains("FDA-C-04-79befe.md"), "{disp}");
        assert_eq!(
            resp.headers().get("x-content-type-options").unwrap().to_str().unwrap(),
            "nosniff"
        );
        let body = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
        let md = String::from_utf8(body.to_vec()).unwrap();
        assert!(md.starts_with(
            "# [High] FDA-C-04 — Board equal-bump metadata merge is order-dependent\n\n"
        ));
        assert!(md.contains("**Root cause**"));
        assert!(md.contains("Apply two equal-bump entries in opposite orders."));
        assert!(md.contains("_No source run is available for this finding"));
        assert!(md.contains("## Methodology") && md.contains("## Limitations"));
        assert!(!md.contains("Second finding for ZIP export"));

        // Unknown finding -> 404.
        let err = export_finding_md(State(state.clone()), Path("nope".into()))
            .await
            .unwrap_err();
        assert_eq!(err.status, StatusCode::NOT_FOUND);
        assert!(err.message.contains("unknown finding nope"), "{}", err.message);

        // ---- batch ZIP: dedupes ids, keeps order, one .md per finding
        let resp = export_findings_zip(
            State(state.clone()),
            Json(json!({"ids": ["FDA-C-04-79befe", "finding_second", "FDA-C-04-79befe"]})),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(header::CONTENT_TYPE).unwrap(), "application/zip");
        let disp = resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(disp.contains("loophole-findings-2-") && disp.ends_with(".zip\""), "{disp}");
        let body = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
        let entries = crate::zip::parse_store_zip(&body);
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["FDA-C-04-79befe.md", "FDA-R-03-second.md"]);
        let first_md = String::from_utf8(entries[0].data.clone()).unwrap();
        let second_md = String::from_utf8(entries[1].data.clone()).unwrap();
        assert!(first_md.contains("Board equal-bump metadata merge"));
        assert!(!first_md.contains("Second finding for ZIP export"));
        assert!(second_md.contains("Second finding for ZIP export"));
        assert!(!second_md.contains("Board equal-bump metadata merge"));

        // `finding_ids` is accepted as an alias for `ids`.
        let resp = export_findings_zip(
            State(state.clone()),
            Json(json!({"finding_ids": ["finding_second"]})),
        )
        .await
        .unwrap();
        let body = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
        let entries = crate::zip::parse_store_zip(&body);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "FDA-R-03-second.md");

        // Malformed / empty / oversized selections are 400.
        for body in [
            json!({}),
            json!({"ids": []}),
            json!({"ids": ["FDA-C-04-79befe", 7]}),
            json!({"ids": "nope"}),
            json!({"ids": ["  "]}),
        ] {
            let err = export_findings_zip(State(state.clone()), Json(body.clone()))
                .await
                .unwrap_err();
            assert_eq!(err.status, StatusCode::BAD_REQUEST, "{body}: {}", err.message);
        }
        let too_many: Vec<String> = (0..MAX_FINDING_EXPORT + 1).map(|i| format!("id_{i}")).collect();
        let err = export_findings_zip(State(state.clone()), Json(json!({"ids": too_many})))
            .await
            .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert!(err.message.contains("at most 500"), "{}", err.message);

        // Unknown ids are reported together with a 404.
        let err = export_findings_zip(
            State(state.clone()),
            Json(json!({"ids": ["nope", "finding_second", "also_missing"]})),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::NOT_FOUND);
        assert!(err.message.contains("nope") && err.message.contains("also_missing"), "{}", err.message);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn testnet_name_uniqueness_restart_and_stop_endpoints() {
        let (state, dir) = temp_state("tn-lifecycle");
        state
            .db
            .save_testnet(&Testnet {
                id: "tn_primary".into(),
                name: "primary".into(),
                status: TestnetStatus::Stopped,
                gateways: 1,
                peers: 2,
                binary: "freenet".into(),
                created_at: now_iso(),
                ..Default::default()
            })
            .unwrap();

        // Duplicate names (trimmed, case-insensitive) are 409 with the existing id.
        let err = start_testnet(
            State(state.clone()),
            Json(StartTestnetRequest {
                name: Some("  PRIMARY  ".into()),
                gateways: Some(1),
                peers: Some(2),
                binary: None,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::CONFLICT);
        assert!(err.message.contains("already in use by testnet tn_primary"), "{}", err.message);
        assert!(err.message.contains("names must be unique"), "{}", err.message);

        // Invalid names are 400 and nothing is persisted.
        let long = "x".repeat(81);
        for bad in ["bad\nname", long.as_str()] {
            let err = start_testnet(
                State(state.clone()),
                Json(StartTestnetRequest {
                    name: Some(bad.into()),
                    gateways: Some(1),
                    peers: Some(2),
                    binary: None,
                }),
            )
            .await
            .unwrap_err();
            assert_eq!(err.status, StatusCode::BAD_REQUEST, "{bad:?}: {}", err.message);
            assert!(err.message.contains("testnet name"), "{bad:?}: {}", err.message);
        }
        assert_eq!(state.db.list_testnets().unwrap().len(), 1);

        // Restart unknown -> 404; restart a starting record -> 409 before provisioning.
        let err = restart_testnet(State(state.clone()), Path("tn_missing".into()))
            .await
            .unwrap_err();
        assert_eq!(err.status, StatusCode::NOT_FOUND, "{}", err.message);
        state
            .db
            .save_testnet(&Testnet {
                id: "tn_starting".into(),
                name: "starting-lab".into(),
                status: TestnetStatus::Starting,
                gateways: 1,
                peers: 2,
                binary: "freenet".into(),
                created_at: now_iso(),
                ..Default::default()
            })
            .unwrap();
        let err = restart_testnet(State(state.clone()), Path("tn_starting".into()))
            .await
            .unwrap_err();
        assert_eq!(err.status, StatusCode::CONFLICT, "{}", err.message);
        assert!(err.message.contains("still starting"), "{}", err.message);

        // Stop keeps the record (status stopped, restartable) instead of deleting it.
        let stopped = stop_testnet(State(state.clone()), Path("tn_starting".into()))
            .await
            .unwrap()
            .0;
        assert_eq!(stopped.id, "tn_starting");
        assert_eq!(stopped.status, TestnetStatus::Stopped);
        assert!(state.db.get_testnet("tn_starting").unwrap().is_some());
        // Stop unknown -> 404.
        let err = stop_testnet(State(state.clone()), Path("tn_missing".into()))
            .await
            .unwrap_err();
        assert_eq!(err.status, StatusCode::NOT_FOUND);
        // Delete unknown -> 404; delete a persisted stopped record -> hard delete.
        let err = delete_testnet(State(state.clone()), Path("tn_missing".into()))
            .await
            .unwrap_err();
        assert_eq!(err.status, StatusCode::NOT_FOUND);
        state
            .db
            .save_testnet(&Testnet {
                id: "tn_delete_me".into(),
                name: "delete-me".into(),
                status: TestnetStatus::Stopped,
                gateways: 1,
                peers: 2,
                binary: "freenet".into(),
                created_at: now_iso(),
                ..Default::default()
            })
            .unwrap();
        let deleted = delete_testnet(State(state.clone()), Path("tn_delete_me".into()))
            .await
            .unwrap()
            .0;
        assert_eq!(deleted["ok"], json!(true));
        assert!(state.db.get_testnet("tn_delete_me").unwrap().is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn delete_instance_removes_persisted_state_snapshot() {
        let (state, dir) = temp_state("instance-delete");
        let path = crate::freenet::contracts::persisted_instance_state_path(&state, "inst_delete_me");
        crate::freenet::contracts::write_persisted_instance_state(&state, "inst_delete_me", b"state")
            .unwrap();
        assert!(path.exists(), "snapshot file written");

        let _ = delete_instance(State(state.clone()), Path("inst_delete_me".into()))
            .await
            .unwrap();
        assert!(!path.exists(), "snapshot file removed with the instance record");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
