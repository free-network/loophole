//! Agent pipeline: run lifecycle, planner, worker execution, pause/resume/
//! cancel/fork and single-vector runs.
//!
//! A run is event-sourced: the agent event log is the source of truth and the
//! `runs` / `intents` / `agents` / `findings` / `facts` rows are projections
//! kept in sync as events are committed. The flow is the ARTeX chain adapted to
//! Freenet:
//!
//! ```text
//! goal -> planner -> intents -> workers -> execute_vector -> facts -> findings
//! ```
//!
//! * [`create_run`] validates the request, persists a `queued` run, creates the
//!   planner agent (`spawned` event), anchors a `goal:<run_id>` graph node and
//!   emits `run`. It never blocks.
//! * [`start_run`] spawns the background execution task and returns
//!   immediately; it is idempotent and safe to call twice.
//! * [`run_to_completion`] awaits an in-flight run (or starts and awaits it);
//!   used by the CLI/demo.
//! * [`run_single_vector`] runs one vector synchronously (Attack Lab).
//! * [`fork_run`] clones goal/config/vectors into a new run with
//!   `parent_run_id` set and (by default) starts it.
//!
//! Only [`crate::attacks::execute_vector`] decides whether a vector is proven;
//! the planner (deterministic or LLM) only chooses intents.

pub mod engine;
pub mod planner;

use crate::agents::AgentSession;
use crate::model::*;
use crate::state::AppState;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::Notify;

// ---------------------------------------------------------------------------
// Active-run registry (one task per run in this process)
// ---------------------------------------------------------------------------

pub(super) struct RunSlot {
    done: Notify,
    finished: AtomicBool,
}

fn run_slots() -> &'static Mutex<HashMap<String, Arc<RunSlot>>> {
    static SLOTS: OnceLock<Mutex<HashMap<String, Arc<RunSlot>>>> = OnceLock::new();
    SLOTS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Claim the execution slot for `run_id`. Returns `None` when a task is already
/// active for that run.
fn claim_run(run_id: &str) -> Option<Arc<RunSlot>> {
    let mut map = run_slots().lock().unwrap();
    if let Some(existing) = map.get(run_id) {
        if !existing.finished.load(Ordering::SeqCst) {
            return None;
        }
    }
    let slot = Arc::new(RunSlot {
        done: Notify::new(),
        finished: AtomicBool::new(false),
    });
    map.insert(run_id.to_string(), slot.clone());
    Some(slot)
}

fn release_run(run_id: &str) {
    let slot = run_slots().lock().unwrap().remove(run_id);
    if let Some(slot) = slot {
        slot.finished.store(true, Ordering::SeqCst);
        // Cover both registered waiters and a waiter that has not polled yet.
        slot.done.notify_waiters();
        slot.done.notify_one();
    }
}

async fn wait_slot(slot: &Arc<RunSlot>) {
    loop {
        let notified = slot.done.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if slot.finished.load(Ordering::SeqCst) {
            break;
        }
        notified.await;
        if slot.finished.load(Ordering::SeqCst) {
            break;
        }
    }
}

/// True if a background task is currently executing this run in this process.
pub fn is_run_active(run_id: &str) -> bool {
    run_slots()
        .lock()
        .unwrap()
        .get(run_id)
        .map(|s| !s.finished.load(Ordering::SeqCst))
        .unwrap_or(false)
}

/// Per-run execution overrides supplied by [`run_single_vector`] (vector
/// `params`, `node_index`, testnet/instance). The run model does not carry
/// vector-specific options, so they ride alongside the active run.
#[derive(Debug, Clone, Default)]
pub(crate) struct RunOverrides {
    pub testnet_id: Option<String>,
    pub instance_id: Option<String>,
    pub node_index: Option<usize>,
    pub params: Value,
}

fn run_overrides_map() -> &'static Mutex<HashMap<String, RunOverrides>> {
    static OV: OnceLock<Mutex<HashMap<String, RunOverrides>>> = OnceLock::new();
    OV.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn set_run_overrides(run_id: &str, ov: RunOverrides) {
    run_overrides_map().lock().unwrap().insert(run_id.to_string(), ov);
}

pub(crate) fn clear_run_overrides(run_id: &str) {
    run_overrides_map().lock().unwrap().remove(run_id);
}

pub(crate) fn run_overrides_for(run_id: &str) -> Option<RunOverrides> {
    run_overrides_map().lock().unwrap().get(run_id).cloned()
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

pub(crate) fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

fn build_scope(testnet_id: Option<&str>, instance_id: Option<&str>) -> Vec<String> {
    let mut scope = Vec::new();
    if let Some(t) = testnet_id.filter(|s| !s.is_empty()) {
        scope.push(format!("testnet:{t}"));
    }
    if let Some(i) = instance_id.filter(|s| !s.is_empty()) {
        scope.push(format!("instance:{i}"));
    }
    scope
}

/// Resolve the effective planner mode. With no LLM key the mode is always
/// `deterministic` (even when `llm` or `auto` was requested); `auto` and an
/// omitted mode both mean "try LLM, fall back to deterministic" when a key is
/// configured.
fn resolve_planner(requested: Option<&str>, has_llm_key: bool) -> Result<&'static str> {
    let req = requested.map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
    match req.as_str() {
        "" | "auto" => Ok(if has_llm_key { "auto" } else { "deterministic" }),
        "deterministic" | "det" | "none" => Ok("deterministic"),
        "llm" | "openai" => Ok(if has_llm_key { "llm" } else { "deterministic" }),
        other => Err(anyhow!(
            "unknown planner mode '{other}' (expected one of: auto, deterministic, llm)"
        )),
    }
}

fn clean_opt(s: Option<&String>) -> Option<String> {
    s.map(|x| x.trim().to_string()).filter(|x| !x.is_empty())
}

/// Resolve a single vector id or finding code to the canonical id within `catalog`
/// (the built-in attack catalog merged with agent-authored custom vectors).
fn resolve_vector_id(raw: &str, catalog: &[VectorDef]) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    catalog
        .iter()
        .find(|v| v.id == raw || v.code.eq_ignore_ascii_case(raw))
        .map(|v| v.id.clone())
}

fn resolve_vector_ids_in(raw: &[String], catalog: &[VectorDef]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for r in raw {
        let t = r.trim();
        if t.is_empty() {
            continue;
        }
        let id = resolve_vector_id(t, catalog)
            .ok_or_else(|| anyhow!("unknown vector id '{t}'"))?;
        if !out.contains(&id) {
            out.push(id);
        }
    }
    Ok(out)
}

/// Pick the first running testnet (newest first, matching `list_testnets`).
fn first_running_testnet(state: &AppState) -> Option<Testnet> {
    state
        .db
        .list_testnets()
        .ok()?
        .into_iter()
        .find(|t| t.status == TestnetStatus::Running)
}

// ---------------------------------------------------------------------------
// create_run
// ---------------------------------------------------------------------------

/// Validate and persist a new run in `queued` status.
///
/// Validates: goal non-empty; target testnet/instance exist and agree; vector
/// ids exist (codes are accepted and mapped to ids); planner mode is known.
/// Defaults come from [`AppState::settings`]. Creates the planner agent and its
/// `spawned` event, anchors the goal graph node and emits `run`. Does not start
/// execution — call [`start_run`] (or [`create_and_start`]).
pub fn create_run(state: &Arc<AppState>, req: CreateRunRequest) -> Result<Run> {
    let settings = state.settings();
    let goal = req.goal.trim().to_string();
    if goal.is_empty() {
        return Err(anyhow!("goal must not be empty"));
    }
    let has_key = !settings.llm_api_key.trim().is_empty() && !settings.llm_base_url.trim().is_empty();
    let mode = req
        .mode
        .as_deref()
        .unwrap_or("vector")
        .trim()
        .to_ascii_lowercase();
    let autonomous = match mode.as_str() {
        "" | "vector" => false,
        "autonomous" | "agent" | "agents" => true,
        other => {
            return Err(anyhow!(
                "unknown run mode '{other}' (expected vector or autonomous)"
            ))
        }
    };
    if autonomous && !has_key {
        return Err(anyhow!(
            "autonomous runs require an LLM API key and base URL (set LOOPHOLE_LLM_API_KEY / settings)"
        ));
    }
    let planner = if autonomous {
        "subnet".to_string()
    } else {
        resolve_planner(req.planner.as_deref(), has_key)?.to_string()
    };

    // Targets: instance -> its testnet; explicit testnet must exist; if none
    // was given, auto-select a running testnet when one is up.
    let target_instance_id = clean_opt(req.target_instance_id.as_ref());
    let mut target_testnet_id = clean_opt(req.target_testnet_id.as_ref());
    if let Some(iid) = &target_instance_id {
        let inst = state
            .db
            .get_instance(iid)?
            .ok_or_else(|| anyhow!("unknown target instance {iid}"))?;
        match &target_testnet_id {
            Some(tid) if tid != &inst.testnet_id => {
                return Err(anyhow!(
                    "target instance {iid} belongs to testnet {}, not {tid}",
                    inst.testnet_id
                ));
            }
            None => target_testnet_id = Some(inst.testnet_id.clone()),
            _ => {}
        }
    }
    if let Some(tid) = &target_testnet_id {
        if state.db.get_testnet(tid)?.is_none() {
            return Err(anyhow!("unknown target testnet {tid}"));
        }
    } else if let Some(t) = first_running_testnet(state) {
        target_testnet_id = Some(t.id);
    }

    let vector_catalog = crate::custom_vectors::catalog_with_custom(state);
    let vector_ids = resolve_vector_ids_in(&req.vector_ids, &vector_catalog)?;
    // Guard: vector-mode runs execute the oracle vector catalog (built-in Calliope/Radica
    // vectors + agent-authored custom vectors). When the goal names an external target
    // (repo/URL) that the catalog does not cover and no vector_ids were pinned, the
    // deterministic planner would silently sweep the whole catalog instead of the operator's
    // target — reject with guidance to use autonomous mode.
    if !autonomous && vector_ids.is_empty() {
        let lower = goal.to_ascii_lowercase();
        let external_target = lower.contains("http://")
            || lower.contains("https://")
            || lower.contains("github.com")
            || lower.contains("gitlab.com")
            || lower.contains("git@");
        if external_target
            && !planner::goal_matches_any_vector(&goal, &vector_catalog)
        {
            return Err(anyhow!(
                "vector-mode runs only execute the built-in Calliope/Radica oracle catalog, which does not cover the target in this goal; start the run with mode=autonomous (the planner can fetch/clone and reverse-engineer a new target with a reverse worker) or pin explicit vector_ids"
            ));
        }
    }
    // Contract-asset scope: explicit asset ids must be registered assets (deduped,
    // order preserved). An unscoped run sees the whole catalog.
    let mut asset_ids: Vec<String> = Vec::new();
    for aid in &req.asset_ids {
        let aid = aid.trim();
        if !aid.is_empty() && !asset_ids.iter().any(|x| x == aid) {
            asset_ids.push(aid.to_string());
        }
    }
    if !asset_ids.is_empty() {
        crate::assets::validate_asset_ids(state, &asset_ids)?;
    }

    let autonomy = req.autonomy.unwrap_or(settings.autonomy);
    let max_steps = req.max_steps.unwrap_or(settings.default_max_steps).min(1000);
    // Autonomous runs have no subagent-spawn limit: worker_count is stored as 0
    // (unlimited) and the cluster's planner max_children is unlimited; a request
    // worker_count is ignored for autonomous runs. Vector runs still use 1..=16
    // parallel attack workers.
    let worker_count = if autonomous {
        0
    } else {
        req.worker_count
            .unwrap_or(settings.default_workers)
            .clamp(1, 16)
    };
    // Run token budget: for autonomous runs 0 = unlimited; the default comes from
    // the persisted agent_default_token_budget setting (unlimited when unset/"unlimited").
    let token_budget = if autonomous {
        match req.token_budget {
            Some(0) => 0,
            Some(n) => n.min(100_000_000),
            None => settings.agent_default_token_budget.unwrap_or(0).min(100_000_000) as u32,
        }
    } else {
        req.token_budget
            .unwrap_or(settings.default_token_budget)
            .min(100_000_000)
    };
    let model = if planner == "deterministic" {
        None
    } else {
        Some(
            req.model
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| settings.llm_model.clone()),
        )
    };
    let scope = build_scope(target_testnet_id.as_deref(), target_instance_id.as_deref());

    // Autonomous run defaults/validation.
    let goal_mode = match req.goal_mode.as_deref().unwrap_or("decompose").trim() {
        "decompose" | "operator" | "autonomous" => req.goal_mode.clone().unwrap_or_else(|| "decompose".into()),
        other => return Err(anyhow!("unknown goal_mode '{other}' (expected decompose|operator|autonomous)")),
    };
    let network_default = req
        .network_default
        .as_deref()
        .unwrap_or("lab+web")
        .trim()
        .to_ascii_lowercase();
    if autonomous && !matches!(network_default.as_str(), "none" | "lab" | "web" | "lab+web") {
        return Err(anyhow!(
            "unsupported network_default '{network_default}' (expected none|lab|web|lab+web)"
        ));
    }
    // Agent `nix` self-serve tooling needs a Nix daemon/store DB *and* a
    // `/proc` mount in the sandbox (nix reads /proc/self/exe). Hosts with a Nix
    // daemon allow it; the Docker image disables it (`LOOPHOLE_ALLOW_AGENT_NIX=0`)
    // because the container has neither a daemon nor `/proc` in normal sandboxes.
    let requested_nix = autonomous && req.allow_nix.unwrap_or(false);
    if requested_nix && !state.config.allow_agent_nix {
        return Err(anyhow!(
            "agent nix (allow_nix) is disabled on this server (LOOPHOLE_ALLOW_AGENT_NIX=0); \
             it needs a Nix daemon/store DB and a /proc mount in the sandbox, which the Docker \
             container does not provide"
        ));
    }
    // Run budgets: for autonomous runs 0 = unlimited (supervisor skips the cap);
    // defaults come from the persisted Settings and can be overridden per run.
    // Tool calls and subagent spawns are deliberately NOT capped: legacy
    // `max_tool_calls`/`max_agents` request fields are ignored and stored as 0.
    let max_wall_secs = match req.max_wall_secs {
        Some(0) => 0,
        Some(n) => n.clamp(30, 28_800),
        None => settings.agent_default_max_wall_secs.unwrap_or(0).min(28_800),
    };
    let max_rounds = match req.max_rounds {
        Some(0) => 0,
        Some(n) => n.clamp(1, 50),
        None => settings.agent_default_max_rounds.unwrap_or(0).min(50),
    };
    // Worker budget bounding is disabled by default: each spawned worker/reverse
    // gets its per-type cap from Settings (unlimited by default) and reserves
    // nothing from the planner tree, so it may use up to all tokens available to
    // the run. `worker_budget_unbounded: false` restores the bounded share rule.
    // Vector runs have no subnet worker tree, so they keep the default.
    let worker_budget_unbounded = !autonomous || req.worker_budget_unbounded.unwrap_or(true);
    let run_id = new_id("run");

    let run = Run {
        id: run_id.clone(),
        goal,
        status: RunStatus::Queued,
        planner: planner.to_string(),
        target_testnet_id,
        target_instance_id,
        vector_ids,
        autonomy,
        max_steps,
        steps_used: 0,
        token_budget,
        tokens_used: 0,
        worker_count,
        scope,
        created_at: now_iso(),
        started_at: None,
        finished_at: None,
        error: None,
        summary: None,
        parent_run_id: None,
        model,
        kind: if autonomous { RunKind::Autonomous } else { RunKind::Vector },
        subnet_planner_id: None,
        subnet_tenant: if autonomous { Some(run_id.clone()) } else { None },
        subnet_db: if autonomous {
            Some(state.config.subnet_dir.join("hub.db").display().to_string())
        } else {
            None
        },
        goal_mode: if autonomous { Some(goal_mode.clone()) } else { None },
        allow_nix: requested_nix,
        network_default: if autonomous { Some(network_default.clone()) } else { None },
        tool_profile: if autonomous {
            Some(req.tool_profile.clone().unwrap_or_else(|| "default".into()))
        } else {
            None
        },
        max_tool_calls: 0,
        max_wall_secs: if autonomous { max_wall_secs } else { 0 },
        max_rounds: if autonomous { max_rounds } else { 0 },
        max_agents: 0,
        worker_budget_unbounded,
        asset_ids,
        ..Default::default()
    };
    state.db.save_run(&run)?;
    if autonomous {
        init_autonomous_records(state, &run)?;
    } else {
        init_run_records(state, &run, None)?;
    }
    Ok(run)
}

/// Emit the run-creation event and graph node for an autonomous run (no legacy
/// planner agent session; the subagent-net supervisor owns the agents).
fn init_autonomous_records(state: &Arc<AppState>, run: &Run) -> Result<()> {
    state.emit(
        "run",
        Some(&run.id),
        None,
        serde_json::to_value(run).unwrap_or(Value::Null),
    );
    let _ = state.sync_asset_graph();
    let gid = format!("goal:{}", run.id);
    state.ensure_graph_node(
        &gid,
        Some(&run.id),
        "goal",
        &truncate_chars(run.goal.trim(), 100),
        json!({
            "goal": run.goal,
            "run_id": run.id,
            "status": run.status,
            "planner": run.planner,
            "kind": run.kind,
        }),
    )?;
    if let Some(tid) = run.target_testnet_id.as_deref() {
        if state.db.get_testnet(tid)?.is_some() {
            let _ = state.add_graph_edge(Some(&run.id), &gid, &format!("testnet:{tid}"), "targets");
        }
    }
    if let Some(iid) = run.target_instance_id.as_deref() {
        if state.db.get_instance(iid)?.is_some() {
            let _ = state.add_graph_edge(Some(&run.id), &gid, &format!("instance:{iid}"), "targets");
        }
    }
    // Operator root goal (immutable source=operator); the goals agent adds subgoals.
    let now = now_iso();
    let root = Goal {
        id: new_id("goal"),
        run_id: run.id.clone(),
        parent_id: None,
        title: truncate_chars(run.goal.trim(), 140),
        description: run.goal.clone(),
        acceptance: "Operator goal (root). Prove it via the goal tree: oracle goals need a confirmed finding; recon goals need verified evidence.".into(),
        status: GoalStatus::Open,
        priority: 100,
        source: "operator".into(),
        created_at: now.clone(),
        updated_at: now,
        ..Default::default()
    };
    state.db.save_goal(&root)?;
    state.emit(
        "goal",
        Some(&run.id),
        None,
        serde_json::to_value(&root).unwrap_or(Value::Null),
    );
    Ok(())
}

/// Emit the run creation event, spawn the planner agent, sync the asset graph
/// and anchor the goal node with edges to its targets (and parent, for forks).
fn init_run_records(state: &Arc<AppState>, run: &Run, parent: Option<&Run>) -> Result<()> {
    state.emit(
        "run",
        Some(&run.id),
        None,
        serde_json::to_value(run).unwrap_or(Value::Null),
    );
    // Planner agent + `spawned` event.
    let _planner = AgentSession::spawn(state.clone(), &run.id, "planner", "planner", run.model.clone())?;
    // Make sure target assets have graph nodes before we add edges to them.
    let _ = state.sync_asset_graph();
    let gid = format!("goal:{}", run.id);
    let label = truncate_chars(run.goal.trim(), 100);
    state.ensure_graph_node(
        &gid,
        Some(&run.id),
        "goal",
        &label,
        json!({
            "goal": run.goal,
            "run_id": run.id,
            "status": run.status,
            "planner": run.planner,
            "parent_run_id": run.parent_run_id,
        }),
    )?;
    if let Some(tid) = run.target_testnet_id.as_deref() {
        if state.db.get_testnet(tid)?.is_some() {
            let _ = state.add_graph_edge(Some(&run.id), &gid, &format!("testnet:{tid}"), "targets");
        }
    }
    if let Some(iid) = run.target_instance_id.as_deref() {
        if state.db.get_instance(iid)?.is_some() {
            let _ = state.add_graph_edge(Some(&run.id), &gid, &format!("instance:{iid}"), "targets");
        }
    }
    if let Some(parent) = parent {
        let pgid = format!("goal:{}", parent.id);
        let _ = state.ensure_graph_node(
            &pgid,
            Some(&parent.id),
            "goal",
            &truncate_chars(parent.goal.trim(), 100),
            json!({"goal": parent.goal, "run_id": parent.id}),
        );
        let _ = state.add_graph_edge(Some(&run.id), &gid, &pgid, "forked_from");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// start_run / run_to_completion
// ---------------------------------------------------------------------------

fn claim_and_spawn(state: &Arc<AppState>, run_id: &str) -> Option<Arc<RunSlot>> {
    let slot = claim_run(run_id)?;
    let st = state.clone();
    let rid = run_id.to_string();
    tokio::spawn(async move {
        use futures::FutureExt;
        let result = std::panic::AssertUnwindSafe(engine::execute_run_inner(&st, &rid))
            .catch_unwind()
            .await;
        match result {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::error!("run {rid} engine error: {e:#}");
                if let Err(e2) = engine::handle_run_error(&st, &rid, &format!("{e:#}")).await {
                    tracing::error!("run {rid} failure handling error: {e2:#}");
                }
            }
            Err(_panic) => {
                tracing::error!("run {rid} execution task panicked");
                let _ = engine::handle_run_error(&st, &rid, "run execution task panicked").await;
            }
        }
        release_run(&rid);
    });
    Some(slot)
}

/// Spawn the background execution task for a queued run and return immediately.
///
/// Idempotent: calling it twice (or on a run that is already active/terminal)
/// is a no-op. A `paused` run is not started; use [`resume_run`] or
/// [`run_to_completion`] to continue it.
pub async fn start_run(state: Arc<AppState>, run_id: String) -> Result<()> {
    let run = state
        .db
        .get_run(&run_id)?
        .ok_or_else(|| anyhow!("unknown run {run_id}"))?;
    if run.status.is_terminal() {
        return Ok(());
    }
    if run.status == RunStatus::Paused {
        // A paused run only continues on resume.
        return Ok(());
    }
    if run.kind == RunKind::Autonomous {
        return crate::subnet::start_autonomous_run(&state, &run_id).await;
    }
    let _ = claim_and_spawn(&state, &run_id);
    Ok(())
}

/// Start the run if needed and wait until it reaches a terminal status.
///
/// Used by the CLI (`run to completion`, demo) and [`run_single_vector`]. If
/// the run is paused it is resumed first (for CLI/demo convenience). Safe to
/// call concurrently: all callers await the same execution task.
pub async fn run_to_completion(state: Arc<AppState>, run_id: &str) -> Result<Run> {
    let run = state
        .db
        .get_run(run_id)?
        .ok_or_else(|| anyhow!("unknown run {run_id}"))?;
    if run.status.is_terminal() {
        return Ok(run);
    }
    if run.status == RunStatus::Paused {
        state.resume_run(run_id);
        let _ = state.update_run(run_id, |r| {
            if r.status == RunStatus::Paused {
                r.status = RunStatus::Running;
            }
        })?;
    }
    // Reuse an active slot if there is one, otherwise start the task. If a
    // concurrent caller claimed (and possibly already finished) the slot, pick
    // up its slot or fall through to reading the final run state.
    for _ in 0..4 {
        let existing = run_slots()
            .lock()
            .unwrap()
            .get(run_id)
            .cloned()
            .filter(|s| !s.finished.load(Ordering::SeqCst));
        if let Some(slot) = existing {
            wait_slot(&slot).await;
            break;
        }
        if let Some(slot) = claim_and_spawn(&state, run_id) {
            wait_slot(&slot).await;
            break;
        }
        // NB: extract the slot before awaiting — an `if let` scrutinee would
        // keep the MutexGuard alive across the await and make this future !Send.
        let raced = { run_slots().lock().unwrap().get(run_id).cloned() };
        if let Some(slot) = raced {
            wait_slot(&slot).await;
            break;
        }
        let cur = state.db.get_run(run_id)?;
        if cur.map(|r| r.status.is_terminal()).unwrap_or(true) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    state
        .db
        .get_run(run_id)?
        .ok_or_else(|| anyhow!("run {run_id} disappeared"))
}

/// Create a run and start it asynchronously, returning the freshly created run
/// (which may already have advanced past `queued`).
pub async fn create_and_start(state: &Arc<AppState>, req: CreateRunRequest) -> Result<Run> {
    let run = create_run(state, req)?;
    start_run(state.clone(), run.id.clone()).await?;
    Ok(state.db.get_run(&run.id)?.unwrap_or(run))
}

// ---------------------------------------------------------------------------
// Run control helpers
// ---------------------------------------------------------------------------

/// Request a pause. The engine observes the control flag between intents,
/// marks the run/agents paused and emits `pause_requested`. Returns the current
/// status (paused) or the terminal status if the run already finished.
pub fn pause_run(state: &Arc<AppState>, run_id: &str) -> Result<RunActionResponse> {
    let run = state
        .db
        .get_run(run_id)?
        .ok_or_else(|| anyhow!("unknown run {run_id}"))?;
    if run.status.is_terminal() {
        return Ok(RunActionResponse {
            run_id: run_id.to_string(),
            status: run.status,
            message: "run already finished".into(),
        });
    }
    state.pause_run(run_id);
    let updated = state.update_run(run_id, |r| {
        if !r.status.is_terminal() {
            r.status = RunStatus::Paused;
        }
    })?;
    let status = updated.map(|r| r.status).unwrap_or(RunStatus::Paused);
    Ok(RunActionResponse {
        run_id: run_id.to_string(),
        status,
        message: "pause requested".into(),
    })
}

/// Resume a paused run. The engine emits `resumed` and continues scheduling.
pub fn resume_run(state: &Arc<AppState>, run_id: &str) -> Result<RunActionResponse> {
    let run = state
        .db
        .get_run(run_id)?
        .ok_or_else(|| anyhow!("unknown run {run_id}"))?;
    if run.status.is_terminal() {
        return Ok(RunActionResponse {
            run_id: run_id.to_string(),
            status: run.status,
            message: "run already finished".into(),
        });
    }
    state.resume_run(run_id);
    let updated = state.update_run(run_id, |r| {
        if r.status == RunStatus::Paused {
            r.status = RunStatus::Running;
        }
    })?;
    let status = updated.map(|r| r.status).unwrap_or(RunStatus::Running);
    Ok(RunActionResponse {
        run_id: run_id.to_string(),
        status,
        message: "resumed".into(),
    })
}

/// Cancel a run: pending intents are dropped (skipped), in-flight intents are
/// allowed to finish, the run becomes `cancelled`.
pub fn cancel_run(state: &Arc<AppState>, run_id: &str) -> Result<RunActionResponse> {
    let run = state
        .db
        .get_run(run_id)?
        .ok_or_else(|| anyhow!("unknown run {run_id}"))?;
    if run.status.is_terminal() {
        return Ok(RunActionResponse {
            run_id: run_id.to_string(),
            status: run.status,
            message: "run already finished".into(),
        });
    }
    state.cancel_run(run_id);
    let updated = state.update_run(run_id, |r| {
        if !r.status.is_terminal() {
            r.status = RunStatus::Cancelled;
            r.finished_at = Some(now_iso());
            r.summary = Some("cancelled by operator".into());
        }
    })?;
    let status = updated.map(|r| r.status).unwrap_or(RunStatus::Cancelled);
    Ok(RunActionResponse {
        run_id: run_id.to_string(),
        status,
        message: "cancelled".into(),
    })
}

// ---------------------------------------------------------------------------
// Run detail
// ---------------------------------------------------------------------------

/// Assemble the full API view of a run from the projections.
pub fn run_detail(state: &AppState, run_id: &str) -> Result<Option<RunDetail>> {
    let Some(run) = state.db.get_run(run_id)? else {
        return Ok(None);
    };
    let mut assets: Vec<Asset> = Vec::new();
    for aid in &run.asset_ids {
        if let Some(a) = state.db.get_asset(aid)? {
            assets.push(a);
        }
    }
    Ok(Some(RunDetail {
        run,
        intents: state.db.list_intents(run_id)?,
        agents: state.db.list_agents(run_id)?,
        facts: state.db.list_facts(run_id)?,
        findings: state.db.list_findings_for_run(run_id)?,
        events: state.db.list_events(run_id, 0, 2000)?,
        goals: state.db.list_goals(run_id)?,
        constraints: state.db.list_constraints(run_id)?,
        tool_calls: state.db.list_tool_calls(run_id)?,
        approvals: state.db.list_approvals(run_id)?,
        subnet_agents: state.db.list_subnet_agents(run_id)?,
        cluster: state.db.get_subnet_cluster()?,
        assets,
    }))
}

// ---------------------------------------------------------------------------
// Single-vector runs (Attack Lab)
// ---------------------------------------------------------------------------

/// Run one vector synchronously and return the full [`RunDetail`].
///
/// Creates a single-intent run (deterministic planner, 1 worker, 1 step,
/// autonomy `full` — the operator explicitly asked for this vector), executes
/// it to completion and returns the projections. `req.params` and
/// `req.node_index` are passed through to `execute_vector`. If
/// `req.testnet_id` is omitted the first running testnet is used; if no testnet
/// is running this errors with a clear message.
pub async fn run_single_vector(
    state: &Arc<AppState>,
    vector_id: &str,
    req: AttackRequest,
) -> Result<RunDetail> {
    let vector = crate::custom_vectors::find_def(state, vector_id)
        .ok_or_else(|| anyhow!("unknown vector {vector_id}"))?;
    if !vector.implemented {
        return Err(anyhow!(
            "vector '{}' is listed in the catalog but is not implemented yet",
            vector.id
        ));
    }

    let instance_id = clean_opt(req.instance_id.as_ref());
    let mut testnet_id = clean_opt(req.testnet_id.as_ref());
    if let Some(iid) = &instance_id {
        let inst = state
            .db
            .get_instance(iid)?
            .ok_or_else(|| anyhow!("unknown instance {iid}"))?;
        match &testnet_id {
            Some(tid) if tid != &inst.testnet_id => {
                return Err(anyhow!(
                    "instance {iid} belongs to testnet {}, not {tid}",
                    inst.testnet_id
                ));
            }
            None => testnet_id = Some(inst.testnet_id.clone()),
            _ => {}
        }
    }
    if testnet_id.is_none() {
        testnet_id = first_running_testnet(state).map(|t| t.id);
    }
    let Some(tid) = testnet_id else {
        return Err(anyhow!(
            "no running testnet: start a testnet first (POST /api/testnets) or pass testnet_id"
        ));
    };
    if state.db.get_testnet(&tid)?.is_none() {
        return Err(anyhow!("unknown testnet {tid}"));
    }

    let goal = format!(
        "Single-vector proof: {} {} — {}",
        vector.code, vector.name, vector.summary
    );
    let run_req = CreateRunRequest {
        goal: truncate_chars(&goal, 4000),
        target_testnet_id: Some(tid.clone()),
        target_instance_id: instance_id.clone(),
        vector_ids: vec![vector.id.clone()],
        planner: Some("deterministic".into()),
        autonomy: Some(Autonomy::Full),
        max_steps: Some(1),
        worker_count: Some(1),
        token_budget: Some(0),
        model: None,
        ..Default::default()
    };
    let run = create_run(state, run_req)?;
    let params = if req.params.is_null() { json!({}) } else { req.params.clone() };
    set_run_overrides(
        &run.id,
        RunOverrides {
            testnet_id: clean_opt(req.testnet_id.as_ref()),
            instance_id,
            node_index: req.node_index,
            params,
        },
    );
    let result = async {
        start_run(state.clone(), run.id.clone()).await?;
        run_to_completion(state.clone(), &run.id).await
    }
    .await;
    clear_run_overrides(&run.id);
    let final_run = result?;
    if final_run.status == RunStatus::Failed {
        return Err(anyhow!(
            "single-vector run failed: {}",
            final_run.error.unwrap_or_else(|| "unknown error".into())
        ));
    }
    run_detail(state, &run.id)?.ok_or_else(|| anyhow!("run {} disappeared", run.id))
}

// ---------------------------------------------------------------------------
// Fork
// ---------------------------------------------------------------------------

fn fork_target(source: Option<&String>, ov: &Value, key: &str) -> Option<String> {
    match ov.get(key) {
        Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
        _ => source.cloned(),
    }
}

/// Build the new run for a fork: clone goal/config/vector_ids/targets from
/// `source`, apply supported overrides and set `parent_run_id`. Pure (no DB, no
/// clock-dependent behaviour beyond `created_at`/`id`), so it is unit-testable.
/// Supported overrides: `goal`, `vector_ids`, `target_testnet_id`,
/// `target_instance_id`, `planner`, `autonomy`, `max_steps`, `worker_count`,
/// `token_budget`, `model`. `start` (default true) is handled by [`fork_run`].
pub fn build_fork_run(
    source: &Run,
    ov: &Value,
    has_llm_key: bool,
    default_model: &str,
    vector_catalog: &[VectorDef],
) -> Result<Run> {
    let goal = match ov.get("goal") {
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                return Err(anyhow!("fork goal must not be empty"));
            }
            t.to_string()
        }
        Some(Value::Null) | None => source.goal.clone(),
        Some(_) => return Err(anyhow!("goal override must be a string")),
    };
    if goal.trim().is_empty() {
        return Err(anyhow!("fork goal must not be empty"));
    }
    let vector_ids: Vec<String> = match ov.get("vector_ids") {
        Some(Value::Array(items)) => {
            let mut raw = Vec::new();
            for item in items {
                let s = item
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| anyhow!("vector_ids override must be an array of vector id strings"))?;
                raw.push(s.to_string());
            }
            resolve_vector_ids_in(&raw, vector_catalog)?
        }
        Some(Value::Null) | None => source.vector_ids.clone(),
        Some(_) => return Err(anyhow!("vector_ids override must be an array of vector ids")),
    };
    let target_testnet_id = fork_target(source.target_testnet_id.as_ref(), ov, "target_testnet_id");
    let target_instance_id = fork_target(source.target_instance_id.as_ref(), ov, "target_instance_id");
    let planner = match ov.get("planner") {
        Some(Value::String(s)) if !s.trim().is_empty() => resolve_planner(Some(s), has_llm_key)?,
        Some(Value::Null) | None => {
            let src = source.planner.trim();
            if src == "deterministic" || src.is_empty() {
                "deterministic"
            } else if has_llm_key {
                match src {
                    "llm" => "llm",
                    _ => "auto",
                }
            } else {
                "deterministic"
            }
        }
        Some(_) => return Err(anyhow!("planner override must be a string")),
    };
    let model = if planner == "deterministic" {
        None
    } else {
        match ov.get("model") {
            Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
            _ => source
                .model
                .clone()
                .or_else(|| Some(default_model.to_string())),
        }
    };
    let autonomy = match ov.get("autonomy") {
        Some(Value::String(s)) if !s.trim().is_empty() => s
            .trim()
            .parse::<Autonomy>()
            .map_err(|e| anyhow!("invalid autonomy override: {e}"))?,
        Some(Value::Null) | None => source.autonomy,
        Some(_) => return Err(anyhow!("autonomy override must be a string")),
    };
    let max_steps = ov
        .get("max_steps")
        .and_then(Value::as_u64)
        .map(|n| n.min(1000) as u32)
        .unwrap_or(source.max_steps);
    let worker_count = ov
        .get("worker_count")
        .and_then(Value::as_u64)
        .map(|n| (n as u32).clamp(1, 16))
        .unwrap_or(source.worker_count);
    let token_budget = ov
        .get("token_budget")
        .and_then(Value::as_u64)
        .map(|n| n.min(100_000_000) as u32)
        .unwrap_or(source.token_budget);
    let scope = build_scope(target_testnet_id.as_deref(), target_instance_id.as_deref());
    Ok(Run {
        id: new_id("run"),
        goal,
        status: RunStatus::Queued,
        planner: planner.to_string(),
        target_testnet_id,
        target_instance_id,
        vector_ids,
        autonomy,
        max_steps,
        steps_used: 0,
        token_budget,
        tokens_used: 0,
        worker_count,
        scope,
        created_at: now_iso(),
        started_at: None,
        finished_at: None,
        error: None,
        summary: None,
        parent_run_id: Some(source.id.clone()),
        model,
        asset_ids: source.asset_ids.clone(),
        worker_budget_unbounded: source.worker_budget_unbounded,
        ..Default::default()
    })
}

/// Fork a run: clone goal/config/vector_ids/targets into a new run with
/// `parent_run_id` set, link the goal graph nodes (`forked_from`), anchor the
/// new goal node and start the new run (pass `{"start": false}` to only persist
/// it). Intents are not copied — the forked run plans fresh.
pub async fn fork_run(state: &Arc<AppState>, run_id: &str, req: Value) -> Result<Run> {
    let source = state
        .db
        .get_run(run_id)?
        .ok_or_else(|| anyhow!("unknown run {run_id}"))?;
    let settings = state.settings();
    let has_key = !settings.llm_api_key.trim().is_empty() && !settings.llm_base_url.trim().is_empty();
    let overrides = if req.is_object() { req.clone() } else { json!({}) };
    if source.kind == RunKind::Autonomous {
        let new_run = crate::subnet::fork(state, run_id).await?;
        let start = overrides.get("start").and_then(Value::as_bool).unwrap_or(true);
        if start {
            start_run(state.clone(), new_run.id.clone()).await?;
            return Ok(state.db.get_run(&new_run.id)?.unwrap_or(new_run));
        }
        return Ok(new_run);
    }
    let vector_catalog = crate::custom_vectors::catalog_with_custom(state);
    let mut new_run = build_fork_run(&source, &overrides, has_key, &settings.llm_model, &vector_catalog)?;

    // Validate/repair targets against the DB.
    if let Some(iid) = new_run.target_instance_id.clone() {
        let inst = state
            .db
            .get_instance(&iid)?
            .ok_or_else(|| anyhow!("unknown target instance {iid} in fork overrides"))?;
        match &new_run.target_testnet_id {
            Some(tid) if tid != &inst.testnet_id => {
                return Err(anyhow!(
                    "target instance {iid} belongs to testnet {}, not {tid}",
                    inst.testnet_id
                ));
            }
            None => new_run.target_testnet_id = Some(inst.testnet_id.clone()),
            _ => {}
        }
    }
    if let Some(tid) = &new_run.target_testnet_id {
        if state.db.get_testnet(tid)?.is_none() {
            return Err(anyhow!("unknown target testnet {tid} in fork overrides"));
        }
    } else if let Some(t) = first_running_testnet(state) {
        new_run.target_testnet_id = Some(t.id);
    }
    new_run.scope = build_scope(
        new_run.target_testnet_id.as_deref(),
        new_run.target_instance_id.as_deref(),
    );

    state.db.save_run(&new_run)?;
    init_run_records(state, &new_run, Some(&source))?;

    let start = overrides.get("start").and_then(Value::as_bool).unwrap_or(true);
    if start {
        start_run(state.clone(), new_run.id.clone()).await?;
        return Ok(state.db.get_run(&new_run.id)?.unwrap_or(new_run));
    }
    Ok(new_run)
}

// ---------------------------------------------------------------------------
// Recovery
// ---------------------------------------------------------------------------

/// Mark runs that were active when the process died as failed so they do not
/// linger in `queued`/`running`/`paused` forever after a restart.
///
/// Pending/running intents are finalized, active agents are failed and a
/// `failed` agent event is appended. Returns the number of recovered runs.
/// Call this once on server startup.
pub fn recover_interrupted(state: &Arc<AppState>) -> Result<usize> {
    let runs = state.db.list_active_runs()?;
    let mut count = 0usize;
    const REASON: &str = "interrupted: server restarted while the run was active";
    for run in runs {
        // Do not clobber a run that is genuinely executing in this process.
        if is_run_active(&run.id) {
            continue;
        }
        // Autonomous runs are recovered by the subnet supervisor (it reattaches to
        // the sidecar or marks them failed if the sidecar/DB is gone).
        if run.kind == RunKind::Autonomous {
            continue;
        }
        let now = now_iso();
        if let Ok(intents) = state.db.list_intents(&run.id) {
            for mut it in intents {
                let new = match it.status {
                    IntentStatus::Pending => Some(IntentStatus::Skipped),
                    IntentStatus::Running => Some(IntentStatus::Failed),
                    _ => None,
                };
                if let Some(st) = new {
                    it.status = st;
                    it.error = Some(REASON.to_string());
                    it.result_summary = Some(REASON.to_string());
                    it.finished_at = Some(now.clone());
                    let _ = state.db.save_intent(&it);
                    let _ = state.emit(
                        "intent",
                        Some(&run.id),
                        None,
                        serde_json::to_value(&it).unwrap_or(Value::Null),
                    );
                }
            }
        }
        if let Ok(agents) = state.db.list_agents(&run.id) {
            for mut a in agents {
                if matches!(a.status, AgentStatus::Completed | AgentStatus::Failed | AgentStatus::Cancelled) {
                    continue;
                }
                a.status = AgentStatus::Failed;
                a.last_error = Some(REASON.to_string());
                a.updated_at = now.clone();
                let _ = state.db.save_agent(&a);
                let _ = state.agent_event(&a.id, &run.id, "failed", REASON, json!({"type": "failed", "error": REASON, "recovered": true}));
            }
        }
        let _ = state.update_run(&run.id, |r| {
            if !r.status.is_terminal() {
                r.status = RunStatus::Failed;
                r.error = Some(REASON.to_string());
                r.finished_at = Some(now.clone());
                if r.summary.is_none() {
                    r.summary = Some("interrupted by server restart (marked failed on recovery)".into());
                }
            }
        });
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source_run() -> Run {
        Run {
            id: "run_source".into(),
            goal: "Audit Calliope and Radica".into(),
            status: RunStatus::Completed,
            planner: "deterministic".into(),
            target_testnet_id: Some("tn_1".into()),
            target_instance_id: Some("inst_1".into()),
            vector_ids: vec!["calliope.board-equal-bump-order".into(), "radica.handle-backdate".into()],
            autonomy: Autonomy::Full,
            max_steps: 16,
            steps_used: 9,
            token_budget: 5000,
            tokens_used: 123,
            worker_count: 3,
            scope: vec!["testnet:tn_1".into(), "instance:inst_1".into()],
            created_at: "2026-01-01T00:00:00Z".into(),
            started_at: Some("2026-01-01T00:00:01Z".into()),
            finished_at: Some("2026-01-01T00:01:00Z".into()),
            error: Some("old error".into()),
            summary: Some("old summary".into()),
            parent_run_id: None,
            model: None,
            ..Default::default()
        }
    }

    #[test]
    fn fork_copies_goal_config_and_vectors_and_resets_progress() {
        let src = source_run();
        let fork = build_fork_run(&src, &json!({}), false, "test-model", &crate::vectors::catalog()).unwrap();
        assert_ne!(fork.id, src.id);
        assert_eq!(fork.parent_run_id.as_deref(), Some("run_source"));
        assert_eq!(fork.goal, src.goal);
        assert_eq!(fork.planner, "deterministic");
        assert_eq!(fork.target_testnet_id, src.target_testnet_id);
        assert_eq!(fork.target_instance_id, src.target_instance_id);
        assert_eq!(fork.vector_ids, src.vector_ids);
        assert_eq!(fork.autonomy, src.autonomy);
        assert_eq!(fork.max_steps, src.max_steps);
        assert_eq!(fork.worker_count, src.worker_count);
        assert_eq!(fork.token_budget, src.token_budget);
        assert_eq!(fork.scope, src.scope);
        // fresh lifecycle
        assert_eq!(fork.status, RunStatus::Queued);
        assert_eq!(fork.steps_used, 0);
        assert_eq!(fork.tokens_used, 0);
        assert!(fork.started_at.is_none());
        assert!(fork.finished_at.is_none());
        assert!(fork.error.is_none());
        assert!(fork.summary.is_none());
        assert!(fork.model.is_none());
        assert!(fork.created_at != src.created_at || !fork.created_at.is_empty());
    }

    #[test]
    fn fork_applies_overrides() {
        let src = source_run();
        let ov = json!({
            "goal": "Retest just the thread vector",
            "vector_ids": ["calliope.board-equal-bump-order", "FDA-C-04"],
            "target_instance_id": "inst_2",
            "target_testnet_id": null,
            "worker_count": 1,
            "max_steps": 4,
            "token_budget": 100,
            "autonomy": "destructive_only",
            "planner": "llm",
            "model": "custom-model",
            "start": false
        });
        let fork = build_fork_run(&src, &ov, true, "default-model", &crate::vectors::catalog()).unwrap();
        assert_eq!(fork.goal, "Retest just the thread vector");
        // code mapped to id and deduped
        assert_eq!(fork.vector_ids, vec!["calliope.board-equal-bump-order".to_string()]);
        assert_eq!(fork.target_instance_id.as_deref(), Some("inst_2"));
        assert_eq!(fork.target_testnet_id, None, "explicit null clears the testnet");
        assert_eq!(fork.worker_count, 1);
        assert_eq!(fork.max_steps, 4);
        assert_eq!(fork.token_budget, 100);
        assert_eq!(fork.autonomy, Autonomy::DestructiveOnly);
        assert_eq!(fork.planner, "llm");
        assert_eq!(fork.model.as_deref(), Some("custom-model"));
        // scope recomputed from the overridden targets
        assert_eq!(fork.scope, vec!["instance:inst_2".to_string()]);
    }

    #[test]
    fn fork_planner_normalization_respects_llm_key_availability() {
        let mut src = source_run();
        src.planner = "llm".into();
        src.model = Some("old-model".into());

        // no key: llm falls back to deterministic and clears the model
        let fork = build_fork_run(&src, &json!({}), false, "default-model", &crate::vectors::catalog()).unwrap();
        assert_eq!(fork.planner, "deterministic");
        assert!(fork.model.is_none());

        // with key: preserved
        let fork = build_fork_run(&src, &json!({}), true, "default-model", &crate::vectors::catalog()).unwrap();
        assert_eq!(fork.planner, "llm");
        assert_eq!(fork.model.as_deref(), Some("old-model"));

        // auto preserved with key
        src.planner = "auto".into();
        src.model = None;
        let fork = build_fork_run(&src, &json!({}), true, "default-model", &crate::vectors::catalog()).unwrap();
        assert_eq!(fork.planner, "auto");
        assert_eq!(fork.model.as_deref(), Some("default-model"));

        // override planner deterministic even with key
        let fork = build_fork_run(&src, &json!({"planner": "deterministic"}), true, "default-model", &crate::vectors::catalog()).unwrap();
        assert_eq!(fork.planner, "deterministic");
        assert!(fork.model.is_none());
    }

    #[test]
    fn fork_rejects_invalid_overrides() {
        let src = source_run();
        assert!(build_fork_run(&src, &json!({"vector_ids": ["nope.vector"]}), false, "m", &crate::vectors::catalog()).is_err());
        assert!(build_fork_run(&src, &json!({"vector_ids": "not-an-array"}), false, "m", &crate::vectors::catalog()).is_err());
        assert!(build_fork_run(&src, &json!({"planner": "magic"}), false, "m", &crate::vectors::catalog()).is_err());
        assert!(build_fork_run(&src, &json!({"autonomy": "yolo"}), false, "m", &crate::vectors::catalog()).is_err());
        assert!(build_fork_run(&src, &json!({"goal": "   "}), false, "m", &crate::vectors::catalog()).is_err());
    }

    #[test]
    fn planner_mode_resolution() {
        assert_eq!(resolve_planner(None, false).unwrap(), "deterministic");
        assert_eq!(resolve_planner(None, true).unwrap(), "auto");
        assert_eq!(resolve_planner(Some("auto"), true).unwrap(), "auto");
        assert_eq!(resolve_planner(Some("auto"), false).unwrap(), "deterministic");
        assert_eq!(resolve_planner(Some("deterministic"), true).unwrap(), "deterministic");
        assert_eq!(resolve_planner(Some("llm"), true).unwrap(), "llm");
        assert_eq!(resolve_planner(Some("llm"), false).unwrap(), "deterministic");
        assert_eq!(resolve_planner(Some(" LLM "), true).unwrap(), "llm");
        assert!(resolve_planner(Some("magic"), true).is_err());
    }

    #[test]
    fn vector_id_resolution_accepts_ids_and_codes_and_rejects_unknown() {
        assert_eq!(
            resolve_vector_id("calliope.board-equal-bump-order", &crate::vectors::catalog()).as_deref(),
            Some("calliope.board-equal-bump-order")
        );
        assert_eq!(
            resolve_vector_id("FDA-C-04", &crate::vectors::catalog()).as_deref(),
            Some("calliope.board-equal-bump-order")
        );
        assert_eq!(resolve_vector_id("nope", &crate::vectors::catalog()), None);
        assert!(resolve_vector_ids_in(&["bogus".into()], &crate::vectors::catalog()).is_err());
        let ids = resolve_vector_ids_in(
            &[
                "FDA-C-04".into(),
                "calliope.board-equal-bump-order".into(),
                "".into(),
                "radica.handle-backdate".into(),
            ],
            &crate::vectors::catalog(),
        )
        .unwrap();
        assert_eq!(
            ids,
            vec![
                "calliope.board-equal-bump-order".to_string(),
                "radica.handle-backdate".to_string()
            ]
        );
    }

    #[test]
    fn scope_building() {
        assert_eq!(build_scope(None, None), Vec::<String>::new());
        assert_eq!(build_scope(Some("tn"), None), vec!["testnet:tn".to_string()]);
        assert_eq!(
            build_scope(Some("tn"), Some("inst")),
            vec!["testnet:tn".to_string(), "instance:inst".to_string()]
        );
        assert_eq!(build_scope(Some(""), Some("inst")), vec!["instance:inst".to_string()]);
    }

    // -----------------------------------------------------------------------
    // Integration-style tests against a temporary AppState (no network, no
    // attack execution): run creation validation, planner-mode resolution,
    // fork persistence + graph linking, run controls and recovery.
    // -----------------------------------------------------------------------

    fn temp_state_with(
        tag: &str,
        mutate: impl FnOnce(&mut crate::config::Config),
    ) -> (Arc<AppState>, std::path::PathBuf) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let n = TMP_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "loophole-pipeline-test-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = crate::config::Config::from_env();
        cfg.data_dir = dir.clone();
        cfg.assets_dir = dir.join("assets");
        cfg.skills_dir = dir.join("skills");
        mutate(&mut cfg);
        let state = AppState::new(cfg).unwrap();
        (state, dir)
    }

    fn temp_state(tag: &str) -> (Arc<AppState>, std::path::PathBuf) {
        temp_state_with(tag, |_| {})
    }

    fn seed_testnet(state: &Arc<AppState>, id: &str, status: TestnetStatus) -> Testnet {
        let t = Testnet {
            id: id.to_string(),
            name: format!("testnet {id}"),
            status,
            gateways: 1,
            peers: 2,
            binary: "freenet".into(),
            run_root: None,
            created_at: now_iso(),
            started_at: None,
            stopped_at: None,
            error: None,
            nodes: Vec::new(),
            restart_count: 0,
            last_restarted_at: None,
        };
        state.db.save_testnet(&t).unwrap();
        t
    }

    fn seed_instance(state: &Arc<AppState>, id: &str, testnet_id: &str, kind: &str) -> ContractInstance {
        let inst = ContractInstance {
            id: id.to_string(),
            artifact_id: "art_test".into(),
            testnet_id: testnet_id.to_string(),
            name: format!("instance {id}"),
            kind: kind.to_string(),
            instance_id_b58: "5xTestInstance".into(),
            created_at: now_iso(),
            ..Default::default()
        };
        state.db.save_instance(&inst).unwrap();
        inst
    }

    fn base_req(goal: &str) -> CreateRunRequest {
        CreateRunRequest {
            goal: goal.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn autonomous_run_creation_sets_kind_goal_and_budgets() {
        let (state, dir) = temp_state("auto");
        let tn = seed_testnet(&state, "tn_a", TestnetStatus::Running);
        let base = CreateRunRequest {
            goal: "Audit the deployed contracts".into(),
            mode: Some("autonomous".into()),
            goal_mode: Some("decompose".into()),
            allow_nix: Some(true),
            network_default: Some("lab+web".into()),
            // Legacy limit fields are accepted but ignored for autonomous runs.
            worker_count: Some(2),
            max_tool_calls: Some(42),
            max_wall_secs: Some(600),
            max_rounds: Some(4),
            max_agents: Some(5),
            target_testnet_id: Some(tn.id.clone()),
            ..Default::default()
        };

        // Without an LLM key autonomous runs fail closed.
        let saved_key = state.db.get_setting("llm_api_key").unwrap();
        let saved_url = state.db.get_setting("llm_base_url").unwrap();
        state.db.set_setting("llm_api_key", "").unwrap();
        state.db.set_setting("llm_base_url", "").unwrap();
        let err = create_run(&state, base.clone()).unwrap_err().to_string();
        assert!(err.contains("LLM API key"), "unexpected error: {err}");

        // With a key the run is created with autonomous settings + operator root goal.
        state.db.set_setting("llm_api_key", "test-key").unwrap();
        state.db.set_setting("llm_base_url", "http://127.0.0.1:9/v1").unwrap();
        let run = create_run(&state, base.clone()).unwrap();
        assert_eq!(run.kind, RunKind::Autonomous);
        assert_eq!(run.planner, "subnet");
        assert_eq!(run.subnet_tenant.as_deref(), Some(run.id.as_str()));
        assert_eq!(run.goal_mode.as_deref(), Some("decompose"));
        assert!(run.allow_nix);
        assert_eq!(run.network_default.as_deref(), Some("lab+web"));
        assert_eq!(run.max_tool_calls, 0, "no tool-call limit for autonomous runs");
        assert_eq!(run.max_wall_secs, 600);
        assert_eq!(run.max_rounds, 4);
        assert_eq!(run.max_agents, 0, "no subagent-spawn limit for autonomous runs");
        assert_eq!(run.worker_count, 0, "no worker concurrency cap for autonomous runs");
        assert!(
            run.worker_budget_unbounded,
            "worker budget bounding is disabled by default (workers may use up to all run tokens)"
        );
        assert_eq!(run.target_testnet_id.as_deref(), Some("tn_a"));
        assert_eq!(run.status, RunStatus::Queued);
        // Legacy pipeline planner agent is not spawned for autonomous runs.
        assert!(state.db.list_agents(&run.id).unwrap().is_empty());
        // Operator root goal exists and is immutable-source operator.
        let goals = state.db.list_goals(&run.id).unwrap();
        assert_eq!(goals.len(), 1);
        assert_eq!(goals[0].source, "operator");
        assert_eq!(goals[0].status, GoalStatus::Open);
        assert!(goals[0].parent_id.is_none());

        // Validation of mode/goal/network knobs.
        for (bad_mode, needle) in [("magic", "unknown run mode"), ("vector", "")] {
            let mut req = base.clone();
            req.mode = Some(bad_mode.into());
            let res = create_run(&state, req);
            if needle.is_empty() {
                assert!(res.is_ok(), "vector mode should still work");
            } else {
                assert!(res.unwrap_err().to_string().contains(needle));
            }
        }
        let mut req = base.clone();
        req.goal_mode = Some("yolo".into());
        assert!(create_run(&state, req).unwrap_err().to_string().contains("goal_mode"));
        let mut req = base.clone();
        req.network_default = Some("direct".into());
        assert!(create_run(&state, req).unwrap_err().to_string().contains("network_default"));

        // Restore settings and clean up.
        if let Some(k) = saved_key { state.db.set_setting("llm_api_key", &k).unwrap(); } else { let _ = state.db.set_setting("llm_api_key", ""); }
        if let Some(u) = saved_url { state.db.set_setting("llm_base_url", &u).unwrap(); } else { let _ = state.db.set_setting("llm_base_url", ""); }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_nix_is_disabled_when_allow_agent_nix_is_false() {
        let (state, dir) = temp_state_with("nix_off", |cfg| cfg.allow_agent_nix = false);
        state.db.set_setting("llm_api_key", "test-key").unwrap();
        state.db.set_setting("llm_base_url", "http://127.0.0.1:9/v1").unwrap();
        let mut req = CreateRunRequest {
            goal: "Agent nix policy".into(),
            mode: Some("autonomous".into()),
            allow_nix: Some(true),
            network_default: Some("none".into()),
            ..Default::default()
        };
        let err = create_run(&state, req.clone()).unwrap_err().to_string();
        assert!(err.contains("LOOPHOLE_ALLOW_AGENT_NIX"), "unexpected error: {err}");
        // Opting out (or not asking for nix) still creates a normal run.
        req.allow_nix = None;
        let run = create_run(&state, req).unwrap();
        assert!(!run.allow_nix);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn autonomous_run_budgets_come_from_settings_and_support_unlimited() {
        let (state, dir) = temp_state("auto_budgets");
        seed_testnet(&state, "tn_a", TestnetStatus::Running);
        state.db.set_setting("llm_api_key", "test-key").unwrap();
        state.db.set_setting("llm_base_url", "http://127.0.0.1:9/v1").unwrap();
        let base = CreateRunRequest {
            goal: "Budget test".into(),
            mode: Some("autonomous".into()),
            target_testnet_id: Some("tn_a".into()),
            ..Default::default()
        };

        // Defaults from Settings (agent_default_*); spawns and tool calls are unlimited.
        let run = create_run(&state, base.clone()).unwrap();
        assert_eq!(run.token_budget, crate::state::AGENT_RUN_TOKENS_DEFAULT as u32);
        assert_eq!(run.max_wall_secs, crate::state::AGENT_RUN_WALL_SECS_DEFAULT);
        assert_eq!(run.max_rounds, crate::state::AGENT_RUN_ROUNDS_DEFAULT);
        assert_eq!(run.max_tool_calls, 0);
        assert_eq!(run.max_agents, 0);
        assert_eq!(run.worker_count, 0);
        assert!(
            run.worker_budget_unbounded,
            "default: worker budget bounding disabled"
        );

        // Per-run override: `worker_budget_unbounded: false` restores the bounded
        // half-of-planner-remaining share rule; explicit true stays unbounded.
        let mut req = base.clone();
        req.worker_budget_unbounded = Some(false);
        let bounded = create_run(&state, req).unwrap();
        assert!(!bounded.worker_budget_unbounded, "bounded override recorded");
        let mut req = base.clone();
        req.worker_budget_unbounded = Some(true);
        let unbounded = create_run(&state, req).unwrap();
        assert!(unbounded.worker_budget_unbounded, "explicit unbounded override");

        // Finite custom settings for the remaining budgets.
        state.db.set_setting("agent_default_token_budget", "500000").unwrap();
        state.db.set_setting("agent_default_max_wall_secs", "123").unwrap();
        state.db.set_setting("agent_default_max_rounds", "4").unwrap();
        let run = create_run(&state, base.clone()).unwrap();
        assert_eq!(run.token_budget, 500_000);
        assert_eq!(run.max_wall_secs, 123);
        assert_eq!(run.max_rounds, 4);
        assert_eq!(run.max_tool_calls, 0);
        assert_eq!(run.max_agents, 0);
        assert_eq!(run.worker_count, 0);

        // Per-run overrides win for token/wall/re-prompts; spawn/tool-call limits stay removed.
        let mut req = base.clone();
        req.token_budget = Some(0);
        req.max_tool_calls = Some(0);
        req.max_wall_secs = Some(0);
        req.max_rounds = Some(0);
        req.max_agents = Some(0);
        req.worker_count = Some(0);
        let run = create_run(&state, req).unwrap();
        assert_eq!(run.token_budget, 0);
        assert_eq!(run.max_tool_calls, 0);
        assert_eq!(run.max_wall_secs, 0);
        assert_eq!(run.max_rounds, 0);
        assert_eq!(run.max_agents, 0);
        assert_eq!(run.worker_count, 0);
        // Even an explicit worker/max limits request is ignored for autonomous runs.
        let mut req = base.clone();
        req.worker_count = Some(7);
        req.max_tool_calls = Some(11);
        req.max_agents = Some(9);
        let run = create_run(&state, req).unwrap();
        assert_eq!(run.worker_count, 0);
        assert_eq!(run.max_tool_calls, 0);
        assert_eq!(run.max_agents, 0);

        // Settings "unlimited" makes omitted per-run token/wall/re-prompt budgets unlimited too.
        for k in [
            "agent_default_token_budget",
            "agent_default_max_wall_secs",
            "agent_default_max_rounds",
        ] {
            state.db.set_setting(k, "unlimited").unwrap();
        }
        let run = create_run(&state, base.clone()).unwrap();
        assert_eq!(run.token_budget, 0);
        assert_eq!(run.max_wall_secs, 0);
        assert_eq!(run.max_rounds, 0);
        assert_eq!(run.max_tool_calls, 0);
        assert_eq!(run.max_agents, 0);
        assert_eq!(run.worker_count, 0);

        // Non-autonomous runs are unaffected: token budget keeps the legacy default.
        let vec_req = CreateRunRequest {
            goal: "Vector run".into(),
            target_testnet_id: Some("tn_a".into()),
            ..Default::default()
        };
        let vrun = create_run(&state, vec_req).unwrap();
        assert_eq!(vrun.kind, RunKind::Vector);
        assert_eq!(vrun.token_budget, state.settings().default_token_budget.min(100_000_000));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_run_validates_and_bootstraps_planner_goal_and_graph() {
        let (state, dir) = temp_state("create");
        let tn = seed_testnet(&state, "tn_a", TestnetStatus::Running);
        let inst = seed_instance(&state, "inst_a", &tn.id, "calliope_board");
        let other = seed_testnet(&state, "tn_b", TestnetStatus::Stopped);

        // --- validation errors
        assert!(create_run(&state, base_req("   ")).is_err(), "empty goal");
        assert!(
            create_run(&state, CreateRunRequest { goal: "x".into(), vector_ids: vec!["nope".into()], ..Default::default() }).is_err(),
            "unknown vector"
        );
        assert!(
            create_run(&state, CreateRunRequest { goal: "x".into(), target_testnet_id: Some("tn_missing".into()), ..Default::default() })
                .is_err(),
            "unknown testnet"
        );
        assert!(
            create_run(&state, CreateRunRequest { goal: "x".into(), target_instance_id: Some("inst_missing".into()), ..Default::default() })
                .is_err(),
            "unknown instance"
        );
        assert!(
            create_run(
                &state,
                CreateRunRequest {
                    goal: "x".into(),
                    target_testnet_id: Some(other.id.clone()),
                    target_instance_id: Some(inst.id.clone()),
                    ..Default::default()
                }
            )
            .is_err(),
            "instance belongs to another testnet"
        );
        assert!(
            create_run(&state, CreateRunRequest { goal: "x".into(), planner: Some("magic".into()), ..Default::default() }).is_err(),
            "unknown planner"
        );
        assert_eq!(state.db.list_runs(50).unwrap().len(), 0, "failed validation must not persist a run");

        // --- valid creation with vector codes mapped to ids and defaults filled
        let run = create_run(
            &state,
            CreateRunRequest {
                goal: "  Audit the board equal-bump order  ".into(),
                target_testnet_id: Some(tn.id.clone()),
                vector_ids: vec!["FDA-C-04".into(), "calliope.board-equal-bump-order".into()],
                planner: Some("deterministic".into()),
                max_steps: Some(5),
                worker_count: Some(2),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(run.goal, "Audit the board equal-bump order");
        assert_eq!(run.status, RunStatus::Queued);
        assert_eq!(run.planner, "deterministic");
        assert_eq!(run.vector_ids, vec!["calliope.board-equal-bump-order".to_string()]);
        assert_eq!(run.target_testnet_id.as_deref(), Some(tn.id.as_str()));
        assert_eq!(run.target_instance_id, None);
        assert_eq!(run.max_steps, 5);
        assert_eq!(run.worker_count, 2);
        assert_eq!(run.steps_used, 0);
        assert_eq!(run.tokens_used, 0);
        assert!(run.model.is_none());
        assert_eq!(run.scope, vec![format!("testnet:{}", tn.id)]);
        assert!(state.db.get_run(&run.id).unwrap().is_some());

        // planner agent + spawned event + goal graph node + edges
        let agents = state.db.list_agents(&run.id).unwrap();
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].role, "planner");
        assert_eq!(agents[0].status, AgentStatus::Idle);
        assert_eq!(agents[0].event_count, 1);
        let events = state.db.list_events(&run.id, 0, 100).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "spawned");
        assert_eq!(events[0].agent_id, agents[0].id);
        let graph = state.db.list_graph(Some(&run.id)).unwrap();
        let goal_id = format!("goal:{}", run.id);
        assert!(graph.nodes.iter().any(|n| n.id == goal_id && n.kind == "goal"), "goal node missing");
        assert!(graph.edges.iter().any(|e| e.from == goal_id && e.to == format!("testnet:{}", tn.id) && e.relation == "targets"));
        // detail view assembles projections
        let detail = run_detail(&state, &run.id).unwrap().unwrap();
        assert_eq!(detail.run.id, run.id);
        assert_eq!(detail.agents.len(), 1);
        assert_eq!(detail.events.len(), 1);
        assert!(run_detail(&state, "run_missing").unwrap().is_none());

        // --- target testnet auto-selected when omitted (first running)
        let auto = create_run(&state, base_req("auto-pick testnet")).unwrap();
        assert_eq!(auto.target_testnet_id.as_deref(), Some(tn.id.as_str()));

        // --- target instance implies its testnet and is added to scope + graph
        let via_inst = create_run(
            &state,
            CreateRunRequest {
                goal: "target a board instance".into(),
                target_instance_id: Some(inst.id.clone()),
                vector_ids: vec!["calliope.board-equal-bump-order".into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(via_inst.target_testnet_id.as_deref(), Some(tn.id.as_str()));
        assert_eq!(via_inst.target_instance_id.as_deref(), Some(inst.id.as_str()));
        assert!(via_inst.scope.contains(&format!("testnet:{}", tn.id)));
        assert!(via_inst.scope.contains(&format!("instance:{}", inst.id)));
        let g2 = state.db.list_graph(Some(&via_inst.id)).unwrap();
        assert!(g2.edges.iter().any(|e| e.from == format!("goal:{}", via_inst.id)
            && e.to == format!("instance:{}", inst.id)
            && e.relation == "targets"));

        // --- planner mode resolution from settings
        let no_key = create_run(&state, CreateRunRequest { goal: "llm without key".into(), planner: Some("llm".into()), ..Default::default() }).unwrap();
        assert_eq!(no_key.planner, "deterministic", "no key: llm degrades to deterministic");
        assert!(no_key.model.is_none());

        state.db.set_setting("llm_api_key", "test-key").unwrap();
        state.db.set_setting("llm_base_url", "http://127.0.0.1:9/v1").unwrap();
        state.db.set_setting("llm_model", "test-model").unwrap();
        let auto_llm = create_run(&state, CreateRunRequest { goal: "auto with key".into(), planner: Some("auto".into()), ..Default::default() }).unwrap();
        assert_eq!(auto_llm.planner, "auto");
        assert_eq!(auto_llm.model.as_deref(), Some("test-model"));
        let explicit_llm = create_run(&state, CreateRunRequest { goal: "llm with key".into(), planner: Some("llm".into()), ..Default::default() }).unwrap();
        assert_eq!(explicit_llm.planner, "llm");
        assert_eq!(explicit_llm.model.as_deref(), Some("test-model"));
        let det = create_run(&state, CreateRunRequest { goal: "det with key".into(), planner: Some("deterministic".into()), ..Default::default() }).unwrap();
        assert_eq!(det.planner, "deterministic");
        assert!(det.model.is_none());

        // --- no testnet at all: creation is allowed (auto-resolved at execution)
        let (state2, dir2) = temp_state("create-notn");
        let r2 = create_run(&state2, base_req("no testnet yet")).unwrap();
        assert_eq!(r2.target_testnet_id, None);
        assert!(r2.scope.is_empty());
        let _ = std::fs::remove_dir_all(&dir2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fork_run_persists_overrides_links_graph_and_does_not_auto_start_when_asked() {
        let (state, dir) = temp_state("fork");
        let tn = seed_testnet(&state, "tn_fork", TestnetStatus::Running);
        let inst = seed_instance(&state, "inst_fork", &tn.id, "radica_log");
        let src = create_run(
            &state,
            CreateRunRequest {
                goal: "source goal".into(),
                target_testnet_id: Some(tn.id.clone()),
                vector_ids: vec!["calliope.board-equal-bump-order".into()],
                planner: Some("deterministic".into()),
                autonomy: Some(Autonomy::DestructiveOnly),
                worker_count: Some(2),
                max_steps: Some(7),
                ..Default::default()
            },
        )
        .unwrap();

        let fork = fork_run(
            &state,
            &src.id,
            json!({"goal": "forked goal", "vector_ids": ["radica.handle-backdate"], "worker_count": 1, "start": false}),
        )
        .await
        .unwrap();
        assert_ne!(fork.id, src.id);
        assert_eq!(fork.parent_run_id.as_deref(), Some(src.id.as_str()));
        assert_eq!(fork.goal, "forked goal");
        assert_eq!(fork.vector_ids, vec!["radica.handle-backdate".to_string()]);
        assert_eq!(fork.worker_count, 1);
        assert_eq!(fork.max_steps, 7, "unspecified config copied from source");
        assert_eq!(fork.autonomy, Autonomy::DestructiveOnly);
        assert_eq!(fork.target_testnet_id.as_deref(), Some(tn.id.as_str()));
        assert_eq!(fork.status, RunStatus::Queued);
        assert_eq!(fork.steps_used, 0);
        assert_eq!(fork.tokens_used, 0);
        assert!(fork.started_at.is_none());

        // persisted + planner agent + fork graph linkage
        let stored = state.db.get_run(&fork.id).unwrap().unwrap();
        assert_eq!(stored.parent_run_id.as_deref(), Some(src.id.as_str()));
        assert_eq!(state.db.list_agents(&fork.id).unwrap().len(), 1);
        let graph = state.db.list_graph(Some(&fork.id)).unwrap();
        let new_goal = format!("goal:{}", fork.id);
        let old_goal = format!("goal:{}", src.id);
        assert!(
            graph
                .edges
                .iter()
                .any(|e| e.from == new_goal && e.to == old_goal && e.relation == "forked_from"),
            "forked_from edge missing: {:?}",
            graph.edges
        );
        // start:false means no background task and no intents yet
        assert!(!is_run_active(&fork.id));
        assert!(state.db.list_intents(&fork.id).unwrap().is_empty());

        // instance override implies its testnet
        let fork2 = fork_run(&state, &src.id, json!({"target_instance_id": inst.id, "start": false})).await.unwrap();
        assert_eq!(fork2.target_instance_id.as_deref(), Some(inst.id.as_str()));
        assert_eq!(fork2.target_testnet_id.as_deref(), Some(tn.id.as_str()));
        assert_eq!(fork2.goal, "source goal", "goal copied when not overridden");
        assert_eq!(fork2.vector_ids, src.vector_ids, "vectors copied when not overridden");

        // validation on overrides
        assert!(fork_run(&state, &src.id, json!({"vector_ids": ["nope"]})).await.is_err());
        assert!(fork_run(&state, &src.id, json!({"target_instance_id": "inst_missing"})).await.is_err());
        assert!(fork_run(&state, &src.id, json!({"goal": "  "})).await.is_err());
        assert!(fork_run(&state, "run_missing", json!({})).await.is_err());
        assert!(fork_run(&state, &src.id, json!({"target_testnet_id": "tn_missing"})).await.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_control_helpers_on_a_queued_run() {
        let (state, dir) = temp_state("control");
        let tn = seed_testnet(&state, "tn_ctl", TestnetStatus::Running);
        let run = create_run(
            &state,
            CreateRunRequest {
                goal: "control helpers".into(),
                target_testnet_id: Some(tn.id.clone()),
                vector_ids: vec!["control.blob-immutability".into()],
                ..Default::default()
            },
        )
        .unwrap();
        let control = state.control_for(&run.id);

        let p = pause_run(&state, &run.id).unwrap();
        assert_eq!(p.status, RunStatus::Paused);
        assert!(control.pause.load(Ordering::SeqCst));
        assert_eq!(state.db.get_run(&run.id).unwrap().unwrap().status, RunStatus::Paused);

        let r = resume_run(&state, &run.id).unwrap();
        assert_eq!(r.status, RunStatus::Running);
        assert!(!control.pause.load(Ordering::SeqCst));
        assert_eq!(state.db.get_run(&run.id).unwrap().unwrap().status, RunStatus::Running);

        let c = cancel_run(&state, &run.id).unwrap();
        assert_eq!(c.status, RunStatus::Cancelled);
        assert!(control.cancel.load(Ordering::SeqCst));
        let stored = state.db.get_run(&run.id).unwrap().unwrap();
        assert_eq!(stored.status, RunStatus::Cancelled);
        assert!(stored.finished_at.is_some());
        assert_eq!(stored.summary.as_deref(), Some("cancelled by operator"));

        // idempotent on terminal runs: no state change, message says finished
        let again = cancel_run(&state, &run.id).unwrap();
        assert_eq!(again.status, RunStatus::Cancelled);
        assert!(again.message.contains("already finished"));
        let paused = pause_run(&state, &run.id).unwrap();
        assert_eq!(paused.status, RunStatus::Cancelled);
        let resumed = resume_run(&state, &run.id).unwrap();
        assert_eq!(resumed.status, RunStatus::Cancelled);

        assert!(pause_run(&state, "run_missing").is_err());
        assert!(resume_run(&state, "run_missing").is_err());
        assert!(cancel_run(&state, "run_missing").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recover_interrupted_marks_active_runs_failed_and_finalizes_agents_and_intents() {
        let (state, dir) = temp_state("recover");
        let tn = seed_testnet(&state, "tn_rec", TestnetStatus::Running);
        let run = create_run(
            &state,
            CreateRunRequest {
                goal: "interrupted run".into(),
                target_testnet_id: Some(tn.id.clone()),
                vector_ids: vec!["control.blob-immutability".into(), "calliope.board-equal-bump-order".into()],
                ..Default::default()
            },
        )
        .unwrap();
        // Simulate a process that died mid-run: run running, planner running,
        // one intent running + one pending.
        state
            .update_run(&run.id, |r| {
                r.status = RunStatus::Running;
                r.started_at = Some(now_iso());
                r.steps_used = 1;
            })
            .unwrap();
        let planner = state.db.list_agents(&run.id).unwrap().remove(0);
        let mut planner_row = planner.clone();
        planner_row.status = AgentStatus::Running;
        state.db.save_agent(&planner_row).unwrap();
        let mut running = Intent {
            id: "intent_running".into(),
            run_id: run.id.clone(),
            vector_id: Some("control.blob-immutability".into()),
            title: "running intent".into(),
            status: IntentStatus::Running,
            sequence: 0,
            created_at: now_iso(),
            started_at: Some(now_iso()),
            ..Default::default()
        };
        state.db.save_intent(&running).unwrap();
        let pending = Intent {
            id: "intent_pending".into(),
            run_id: run.id.clone(),
            vector_id: Some("calliope.board-equal-bump-order".into()),
            title: "pending intent".into(),
            status: IntentStatus::Pending,
            sequence: 1,
            created_at: now_iso(),
            ..Default::default()
        };
        state.db.save_intent(&pending).unwrap();
        running.title = "running intent".into();

        let n = recover_interrupted(&state).unwrap();
        assert_eq!(n, 1, "one orphaned run recovered");
        let stored = state.db.get_run(&run.id).unwrap().unwrap();
        assert_eq!(stored.status, RunStatus::Failed);
        assert!(stored.error.as_deref().unwrap_or("").contains("interrupted"));
        assert!(stored.finished_at.is_some());
        assert!(stored.summary.as_deref().unwrap_or("").contains("interrupted"));

        let intents = state.db.list_intents(&run.id).unwrap();
        let ir = intents.iter().find(|i| i.id == "intent_running").unwrap();
        let ip = intents.iter().find(|i| i.id == "intent_pending").unwrap();
        assert_eq!(ir.status, IntentStatus::Failed, "in-flight intent fails");
        assert!(ir.error.as_deref().unwrap_or("").contains("interrupted"));
        assert!(ir.finished_at.is_some());
        assert_eq!(ip.status, IntentStatus::Skipped, "never-started intent is skipped");
        assert!(ip.error.as_deref().unwrap_or("").contains("interrupted"));
        assert!(ip.finished_at.is_some());

        let agents = state.db.list_agents(&run.id).unwrap();
        assert_eq!(agents[0].status, AgentStatus::Failed);
        assert!(agents[0].last_error.as_deref().unwrap_or("").contains("interrupted"));
        let planner_events = state.db.list_agent_events(&planner.id, -1, 100).unwrap();
        assert_eq!(planner_events.last().map(|e| e.kind.as_str()), Some("failed"));
        assert!(planner_events.last().unwrap().message.contains("interrupted"));

        // Second call is a no-op (no active runs left); terminal runs untouched.
        assert_eq!(recover_interrupted(&state).unwrap(), 0);
        let still = state.db.get_run(&run.id).unwrap().unwrap();
        assert_eq!(still.status, RunStatus::Failed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_single_vector_validates_inputs_before_touching_the_network() {
        let (state, dir) = temp_state("single");
        // unknown vector
        let e = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(run_single_vector(&state, "nope.vector", AttackRequest::default()))
            .unwrap_err()
            .to_string();
        assert!(e.contains("unknown vector"), "err: {e}");
        // catalogued but not implemented (pick dynamically: the catalog grows)
        let rt0 = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        if let Some(unimpl) = crate::vectors::catalog().into_iter().find(|v| !v.implemented) {
            let e = rt0
                .block_on(run_single_vector(&state, &unimpl.id, AttackRequest::default()))
                .unwrap_err()
                .to_string();
            assert!(e.contains("not implemented"), "err: {e}");
        }
        // no running testnet
        let e = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(run_single_vector(&state, "control.blob-immutability", AttackRequest::default()))
            .unwrap_err()
            .to_string();
        assert!(e.contains("no running testnet"), "err: {e}");
        // unknown instance / mismatched testnet are rejected up front
        let tn1 = seed_testnet(&state, "tn_one", TestnetStatus::Running);
        let tn2 = seed_testnet(&state, "tn_two", TestnetStatus::Running);
        seed_instance(&state, "inst_one", &tn1.id, "freepic_blob");
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let e = rt
            .block_on(run_single_vector(
                &state,
                "control.blob-immutability",
                AttackRequest { instance_id: Some("inst_missing".into()), ..Default::default() },
            ))
            .unwrap_err()
            .to_string();
        assert!(e.contains("unknown instance"), "err: {e}");
        let e = rt
            .block_on(run_single_vector(
                &state,
                "control.blob-immutability",
                AttackRequest {
                    testnet_id: Some(tn2.id.clone()),
                    instance_id: Some("inst_one".into()),
                    ..Default::default()
                },
            ))
            .unwrap_err()
            .to_string();
        assert!(e.contains("belongs to testnet"), "err: {e}");
        // validation failures must not leave runs behind
        assert_eq!(state.db.list_runs(20).unwrap().len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn vector_run_with_external_target_goal_is_rejected_unless_vectors_pinned() {
        let (state, dir) = temp_state("vec-external-guard");
        // A URL/repo goal with empty vector_ids would silently sweep the whole built-in
        // Calliope/Radica catalog — reject with guidance to use autonomous mode.
        let err = create_run(
            &state,
            CreateRunRequest {
                goal: "audit and exploit https://github.com/scobru/freehole".into(),
                mode: Some("vector".into()),
                ..Default::default()
            },
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("vector-mode runs only execute the built-in Calliope/Radica oracle catalog"),
            "{msg}"
        );
        assert!(msg.contains("mode=autonomous"), "{msg}");
        assert!(msg.contains("vector_ids"), "{msg}");

        // Explicitly pinned vectors remain the operator's choice (even with a URL in the goal).
        let pinned = create_run(
            &state,
            CreateRunRequest {
                goal: "audit https://github.com/scobru/freehole".into(),
                mode: Some("vector".into()),
                vector_ids: vec!["calliope.thread-cap-eviction".into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(pinned.kind, RunKind::Vector);

        // Non-external goals can still sweep the catalog deterministically (existing behavior).
        let broad = create_run(
            &state,
            CreateRunRequest {
                goal: "audit all deployed contracts".into(),
                mode: Some("vector".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(broad.kind, RunKind::Vector);
        // A goal that does name catalog contracts is allowed even with a URL alongside it.
        let catalog_goal = create_run(
            &state,
            CreateRunRequest {
                goal: "audit calliope thread cap eviction (reference https://example.com/notes)".into(),
                mode: Some("vector".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(catalog_goal.kind, RunKind::Vector);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_persisted_runs_without_worker_budget_mode_stay_bounded() {
        // A run row persisted before `worker_budget_unbounded` existed lacks the
        // field: it must deserialize as bounded (`false`) so its old planner tree
        // keeps the behavior it was spawned with.
        let mut run = Run {
            id: "run_legacy".into(),
            goal: "legacy run".into(),
            worker_budget_unbounded: true,
            ..Default::default()
        };
        let mut value = serde_json::to_value(&run).unwrap();
        value.as_object_mut().unwrap().remove("worker_budget_unbounded");
        let legacy: Run = serde_json::from_value(value).unwrap();
        assert!(
            !legacy.worker_budget_unbounded,
            "legacy persisted run keeps bounded worker budgets"
        );
        // New runs round-trip the explicit mode.
        run.worker_budget_unbounded = false;
        let bounded: Run = serde_json::from_value(serde_json::to_value(&run).unwrap()).unwrap();
        assert!(!bounded.worker_budget_unbounded);
        run.worker_budget_unbounded = true;
        let unbounded: Run = serde_json::from_value(serde_json::to_value(&run).unwrap()).unwrap();
        assert!(unbounded.worker_budget_unbounded);
    }

}
