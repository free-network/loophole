//! Run execution engine.
//!
//! `execute_run_inner` drives one run from `queued` to a terminal status:
//! planning (deterministic or LLM, via [`super::planner`]), intent persistence,
//! a bounded worker pool executing intents with
//! [`crate::attacks::execute_vector`], pause/resume/cancel checks between
//! intents, budget enforcement and finalization. Runtime errors are caught and
//! recorded as failed intents (one bad vector never aborts the run); only
//! engine-level failures bubble up to `handle_run_error`.

use super::planner::plan_run;
use super::{build_scope, run_overrides_for, truncate_chars};
use crate::agents::{AgentEventKind, AgentSession};
use crate::attacks::AttackOutcome;
use crate::model::*;
use crate::state::{AppState, RunControl};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;

// ---------------------------------------------------------------------------
// Small abstractions
// ---------------------------------------------------------------------------

enum Flow {
    Continue,
    Cancelled(String),
}

fn transition_status<F>(state: &Arc<AppState>, run_id: &str, status: RunStatus, f: F) -> Result<Option<Run>>
where
    F: FnOnce(&mut Run) + Send + 'static,
{
    state.update_run(run_id, move |r| {
        if !r.status.is_terminal() {
            r.status = status;
            f(r);
        }
    })
}

fn open_or_spawn_planner(state: &Arc<AppState>, run_id: &str, model: Option<String>) -> Result<AgentSession> {
    if let Some(agent) = state.db.list_agents(run_id)?.into_iter().find(|a| a.role == "planner") {
        if let Some(session) = AgentSession::open(state.clone(), &agent.id)? {
            return Ok(session);
        }
    }
    AgentSession::spawn(state.clone(), run_id, "planner", "planner", model)
}

fn open_planner_session(state: &Arc<AppState>, run_id: &str) -> Result<Option<AgentSession>> {
    if let Some(agent) = state.db.list_agents(run_id)?.into_iter().find(|a| a.role == "planner") {
        AgentSession::open(state.clone(), &agent.id)
    } else {
        Ok(None)
    }
}

/// Best-effort DB update of active agent rows while the run is paused. The
/// planner's AgentSession owns its own projection; in-flight workers overwrite
/// their row when they next emit, which is correct (they keep running).
fn set_agents_paused(state: &Arc<AppState>, run_id: &str, paused: bool) {
    let Ok(agents) = state.db.list_agents(run_id) else {
        return;
    };
    for mut a in agents {
        let target = if paused { AgentStatus::Running } else { AgentStatus::Paused };
        if a.status == target {
            a.status = if paused { AgentStatus::Paused } else { AgentStatus::Running };
            a.updated_at = now_iso();
            let _ = state.db.save_agent(&a);
        }
    }
}

async fn control_change(control: &RunControl) {
    let notified = control.wake.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    let _ = tokio::time::timeout(Duration::from_millis(250), notified).await;
}

/// Block while the run is paused, emitting `pause_requested` on the planner
/// once per pause and `resumed` when the operator resumes. Returns
/// `Cancelled` when cancel (or an external terminal status) is observed.
async fn wait_while_paused(
    state: &Arc<AppState>,
    run_id: &str,
    planner: &mut AgentSession,
    control: &Arc<RunControl>,
    phase: &str,
) -> Result<Flow> {
    let mut announced = false;
    loop {
        if control.cancel.load(Ordering::SeqCst) {
            return Ok(Flow::Cancelled("run cancelled".into()));
        }
        let cur = state
            .db
            .get_run(run_id)?
            .ok_or_else(|| anyhow!("run {run_id} disappeared"))?;
        if cur.status == RunStatus::Cancelled {
            return Ok(Flow::Cancelled("run cancelled".into()));
        }
        if cur.status.is_terminal() {
            return Ok(Flow::Cancelled(format!("run {}", cur.status)));
        }
        // The pause flag is authoritative; a Paused status set without the flag
        // is honoured once, then treated as resumed (so a stuck status can
        // never deadlock the engine).
        let paused = control.pause.load(Ordering::SeqCst) || (cur.status == RunStatus::Paused && !announced);
        if paused {
            if !announced {
                announced = true;
                let _ = state.update_run(run_id, |r| {
                    if !r.status.is_terminal() {
                        r.status = RunStatus::Paused;
                    }
                });
                set_agents_paused(state, run_id, true);
                planner.emit(AgentEventKind::PauseRequested {
                    reason: Some(format!("paused during {phase}")),
                })?;
                planner.emit(AgentEventKind::Note {
                    text: format!("run paused during {phase}; waiting for resume or cancel"),
                })?;
            }
            let notified = control.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if control.cancel.load(Ordering::SeqCst) {
                return Ok(Flow::Cancelled("run cancelled".into()));
            }
            let _ = tokio::time::timeout(Duration::from_millis(300), notified).await;
            continue;
        }
        if announced {
            // Resuming ends this wait call; a new call starts with announced=false.
            let _ = transition_status(state, run_id, RunStatus::Running, |_| {});
            set_agents_paused(state, run_id, false);
            planner.emit(AgentEventKind::Resumed)?;
            planner.emit(AgentEventKind::Note {
                text: format!("run resumed ({phase})"),
            })?;
        }
        return Ok(Flow::Continue);
    }
}

// ---------------------------------------------------------------------------
// Intent / finding / fact projections
// ---------------------------------------------------------------------------

fn emit_intent_created(state: &Arc<AppState>, run_id: &str, intent: &Intent, skill_ids: &[String]) -> Result<()> {
    state.emit(
        "intent",
        Some(run_id),
        None,
        serde_json::to_value(intent).unwrap_or(Value::Null),
    );
    let goal_node = format!("goal:{run_id}");
    let inode = format!("intent:{}", intent.id);
    state.ensure_graph_node(
        &inode,
        Some(run_id),
        "intent",
        &intent.title,
        json!({
            "intent_id": intent.id,
            "vector_id": intent.vector_id,
            "priority": intent.priority,
            "sequence": intent.sequence,
            "status": intent.status,
            "skills": skill_ids,
        }),
    )?;
    let _ = state.add_graph_edge(Some(run_id), &goal_node, &inode, "spawns");
    if let Some(vid) = intent.vector_id.as_deref() {
        if let Some(vdef) = crate::custom_vectors::find_def(state, vid) {
            let vnode = format!("vector:{vid}");
            // Vector nodes are global asset nodes (same convention as the
            // attack engine), so every run graph can reference them.
            let _ = state.ensure_graph_node(
                &vnode,
                None,
                "vector",
                &vdef.name,
                json!({"vector_id": vdef.id, "code": vdef.code, "class": vdef.class, "severity": vdef.severity, "skill": vdef.skill}),
            );
            let _ = state.add_graph_edge(Some(run_id), &inode, &vnode, "uses");
        }
    }
    Ok(())
}

fn skip_intent(state: &Arc<AppState>, intent: &Intent, reason: &str) -> Result<()> {
    let mut it = intent.clone();
    it.status = IntentStatus::Skipped;
    it.error = Some(reason.to_string());
    it.result_summary = Some(reason.to_string());
    it.finished_at = Some(now_iso());
    state.db.save_intent(&it)?;
    state.emit(
        "intent",
        Some(&it.run_id),
        None,
        serde_json::to_value(&it).unwrap_or(Value::Null),
    );
    Ok(())
}

fn mark_intent_failed(state: &Arc<AppState>, intent: &Intent, error: &str) -> Result<()> {
    let mut it = state.db.get_intent(&intent.id)?.unwrap_or_else(|| intent.clone());
    if !matches!(it.status, IntentStatus::Pending | IntentStatus::Running) {
        return Ok(());
    }
    it.status = IntentStatus::Failed;
    it.error = Some(error.to_string());
    it.result_summary = Some(format!("failed: {}", truncate_chars(error, 200)));
    it.finished_at = Some(now_iso());
    state.db.save_intent(&it)?;
    state.emit(
        "intent",
        Some(&it.run_id),
        None,
        serde_json::to_value(&it).unwrap_or(Value::Null),
    );
    Ok(())
}

/// Finalize intents left Pending/Running by an external finalize, budget stop
/// or cancellation. `reason = None` uses default run-end wording.
async fn reconcile_intents(state: &Arc<AppState>, run_id: &str, reason: Option<&str>) -> Result<()> {
    let pending_reason = reason.unwrap_or("run ended before this intent was executed");
    let running_reason = reason.unwrap_or("worker task ended without reporting a result");
    for mut it in state.db.list_intents(run_id)? {
        let (st, msg) = match it.status {
            IntentStatus::Pending => (IntentStatus::Skipped, pending_reason.to_string()),
            IntentStatus::Running => (IntentStatus::Failed, running_reason.to_string()),
            _ => continue,
        };
        it.status = st;
        it.error = Some(msg.clone());
        it.result_summary = Some(msg);
        it.finished_at = Some(now_iso());
        state.db.save_intent(&it)?;
        state.emit(
            "intent",
            Some(run_id),
            None,
            serde_json::to_value(&it).unwrap_or(Value::Null),
        );
    }
    Ok(())
}

fn link_fact_graph(state: &Arc<AppState>, run_id: &str, intent_id: &str, fact: &Fact) -> Result<()> {
    let fnode = format!("fact:{}", fact.id);
    state.ensure_graph_node(
        &fnode,
        Some(run_id),
        "fact",
        &truncate_chars(&fact.text, 100),
        json!({"fact_id": fact.id, "intent_id": intent_id, "source": fact.source}),
    )?;
    let _ = state.add_graph_edge(Some(run_id), &format!("intent:{intent_id}"), &fnode, "yields");
    Ok(())
}

fn link_finding_graph(state: &Arc<AppState>, run_id: &str, intent: &Intent, finding: &Finding) -> Result<()> {
    let fnode = format!("finding:{}", finding.id);
    state.ensure_graph_node(
        &fnode,
        Some(run_id),
        "finding",
        &finding.title,
        json!({
            "finding_id": finding.id,
            "code": finding.code,
            "severity": finding.severity,
            "vector_id": finding.vector_id,
            "intent_id": intent.id,
            "run_id": run_id,
        }),
    )?;
    let _ = state.add_graph_edge(Some(run_id), &format!("intent:{}", intent.id), &fnode, "produced");
    let _ = state.add_graph_edge(Some(run_id), &format!("goal:{run_id}"), &fnode, "yielded");
    if let Some(vid) = finding.vector_id.as_deref().or(intent.vector_id.as_deref()) {
        if let Some(vdef) = crate::custom_vectors::find_def(state, vid) {
            let vnode = format!("vector:{vid}");
            // Global asset node, matching the attack engine's convention.
            let _ = state.ensure_graph_node(
                &vnode,
                None,
                "vector",
                &vdef.name,
                json!({"vector_id": vdef.id, "code": vdef.code, "class": vdef.class, "severity": vdef.severity}),
            );
            let _ = state.add_graph_edge(Some(run_id), &fnode, &vnode, "via");
        }
    }
    if let Some(iid) = finding.instance_id.as_deref().filter(|s| !s.is_empty()) {
        if let Ok(Some(inst)) = state.db.get_instance(iid) {
            let anode = format!("instance:{}", inst.id);
            // Asset nodes are global (run_id None), anchored to the finding.
            let _ = state.ensure_graph_node(
                &anode,
                None,
                "instance",
                &inst.name,
                json!({"kind": inst.kind, "instance": inst.instance_id_b58}),
            );
            let _ = state.add_graph_edge(Some(run_id), &fnode, &anode, "affects");
            if state.db.get_testnet(&inst.testnet_id).ok().flatten().is_some() {
                let tnode = format!("testnet:{}", inst.testnet_id);
                if let Ok(Some(t)) = state.db.get_testnet(&inst.testnet_id) {
                    let _ = state.ensure_graph_node(
                        &tnode,
                        None,
                        "testnet",
                        &t.name,
                        json!({"status": t.status, "gateways": t.gateways, "peers": t.peers}),
                    );
                    let _ = state.add_graph_edge(Some(run_id), &anode, &tnode, "hosted_on");
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Finding resolution + linking
// ---------------------------------------------------------------------------

/// Find the finding produced by this intent: prefer the outcome's own finding,
/// then findings linked to the run for this vector (preferring one whose
/// details mention the intent, else the most recently updated), then a finding
/// for the same vector+instance.
fn resolve_finding(
    state: &Arc<AppState>,
    run_id: &str,
    vector_id: &str,
    outcome_finding: Option<Finding>,
    outcome_instance: Option<&str>,
    intent_id: &str,
) -> Option<Finding> {
    if let Some(f) = outcome_finding {
        return Some(f);
    }
    let for_run = state.db.list_findings_for_run(run_id).unwrap_or_default();
    let exact: Vec<Finding> = for_run
        .iter()
        .filter(|f| f.vector_id.as_deref() == Some(vector_id))
        .cloned()
        .collect();
    let mut candidates: Vec<Finding> = if exact.is_empty() {
        for_run.into_iter().filter(|f| f.vector_id.is_none()).collect()
    } else {
        exact
    };
    if candidates.is_empty() {
        if let Some(iid) = outcome_instance.filter(|s| !s.is_empty()) {
            if let Ok(Some(f)) = state.db.find_finding_for_vector_instance(vector_id, Some(iid)) {
                return Some(f);
            }
        }
        return None;
    }
    if let Some(f) = candidates
        .iter()
        .find(|f| f.details.get("intent_id").and_then(Value::as_str) == Some(intent_id))
    {
        return Some(f.clone());
    }
    candidates.sort_by(|a, b| {
        b.updated_at
            .cmp(&a.updated_at)
            .then_with(|| b.created_at.cmp(&a.created_at))
            .then_with(|| b.id.cmp(&a.id))
    });
    candidates.into_iter().next()
}

/// Reconcile linkage between a finding, its evidence rows and the run/intent.
/// The attack engine may already have done this; we make it idempotent and
/// fill any gaps so reports always find the evidence.
fn reconcile_finding_links(
    state: &Arc<AppState>,
    run_id: &str,
    intent_id: &str,
    finding: &mut Finding,
    outcome_evidence_ids: &[String],
) -> Result<()> {
    let mut changed = false;
    if finding.run_id.as_deref() != Some(run_id) {
        finding.run_id = Some(run_id.to_string());
        changed = true;
    }
    for eid in outcome_evidence_ids {
        if !eid.is_empty() && !finding.evidence_ids.contains(eid) {
            finding.evidence_ids.push(eid.clone());
            changed = true;
        }
    }
    if !outcome_evidence_ids.is_empty() {
        let _ = state.db.link_evidence_to_finding(outcome_evidence_ids, &finding.id);
    }
    let mut rows = state.db.evidence_for_finding(&finding.id).unwrap_or_default();
    let mut seen: HashSet<String> = rows.iter().map(|e| e.id.clone()).collect();
    for eid in finding.evidence_ids.clone() {
        if !seen.contains(&eid) {
            if let Ok(Some(e)) = state.db.get_evidence(&eid) {
                seen.insert(e.id.clone());
                rows.push(e);
            }
        }
    }
    for mut e in rows {
        let mut dirty = false;
        if e.finding_id.as_deref() != Some(finding.id.as_str()) {
            e.finding_id = Some(finding.id.clone());
            dirty = true;
        }
        if e.run_id.is_none() {
            e.run_id = Some(run_id.to_string());
            dirty = true;
        }
        if e.intent_id.is_none() {
            e.intent_id = Some(intent_id.to_string());
            dirty = true;
        }
        if dirty {
            state.db.save_evidence(&e)?;
        }
        if !finding.evidence_ids.contains(&e.id) {
            finding.evidence_ids.push(e.id.clone());
            changed = true;
        }
    }
    if changed {
        finding.updated_at = now_iso();
        state.db.save_finding(finding)?;
    }
    Ok(())
}

/// Defense in depth: if a vector reports `proven` but the attack engine did not
/// persist a finding (interface drift), derive one from the `AttackResult` and
/// store its evidence drafts. Normally unused because `execute_vector` persists
/// everything and returns `outcome.finding`.
fn persist_fallback_finding(
    state: &Arc<AppState>,
    run: &Run,
    intent: &Intent,
    result: &AttackResult,
    instance_id: Option<&str>,
) -> Result<Finding> {
    let run_id = run.id.as_str();
    let mut ev_ids = Vec::new();
    for draft in &result.evidence {
        if let Ok(ev) = state.store_evidence(Some(run_id), Some(&intent.id), draft) {
            ev_ids.push(ev.id);
        }
    }
    let vdef = intent
        .vector_id
        .as_deref()
        .and_then(|v| crate::custom_vectors::find_def(state, v));
    let now = now_iso();
    let mut details = if result.details.is_null() {
        json!({})
    } else {
        result.details.clone()
    };
    if !result.observations.is_empty() {
        details["observations"] = json!(result.observations);
    }
    if details.get("intent_id").is_none() {
        details["intent_id"] = json!(intent.id);
    }
    let title = if result.title.trim().is_empty() {
        vdef.as_ref().map(|v| v.name.clone()).unwrap_or_else(|| "Proven finding".to_string())
    } else {
        result.title.clone()
    };
    let finding = Finding {
        id: new_id("find"),
        vector_id: intent.vector_id.clone(),
        code: vdef.as_ref().map(|v| v.code.clone()).unwrap_or_default(),
        run_id: Some(run_id.to_string()),
        instance_id: instance_id
            .map(ToString::to_string)
            .filter(|s| !s.is_empty())
            .or_else(|| run.target_instance_id.clone()),
        title,
        severity: result.severity,
        class: vdef.as_ref().map(|v| v.class).unwrap_or(VectorClass::DataIntegrity),
        confidence: result.confidence,
        status: FindingStatus::Confirmed,
        target: if result.target.trim().is_empty() {
            vdef.as_ref()
                .map(|v| v.targets.join(", "))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "freenet".to_string())
        } else {
            result.target.clone()
        },
        summary: result.summary.clone(),
        root_cause: result.root_cause.clone(),
        exploit_steps: result.exploit_steps.clone(),
        evidence_ids: ev_ids.clone(),
        remediation: result.remediation.clone(),
        details,
        tags: vdef.as_ref().map(|v| v.tags.clone()).unwrap_or_default(),
        created_at: now.clone(),
        updated_at: now,
        source: Some("vector".into()),
        ..Default::default()
    };
    state.db.save_finding(&finding)?;
    if !ev_ids.is_empty() {
        let _ = state.db.link_evidence_to_finding(&ev_ids, &finding.id);
    }
    Ok(finding)
}

// ---------------------------------------------------------------------------
// Worker execution
// ---------------------------------------------------------------------------

async fn execute_intent(
    state: &Arc<AppState>,
    run: &Run,
    intent: &Intent,
    worker_index: usize,
) -> Result<()> {
    let name = format!("worker-{}", worker_index + 1);
    // Workers execute deterministic Rust vectors; only the planner uses the model.
    let mut worker = match AgentSession::spawn(state.clone(), &run.id, "worker", &name, None) {
        Ok(w) => w,
        Err(e) => {
            let msg = format!("failed to spawn worker agent: {e:#}");
            let _ = mark_intent_failed(state, intent, &msg);
            return Err(e);
        }
    };
    let res = run_intent_inner(state, run, intent, &mut worker).await;
    if let Err(e) = res {
        let msg = format!("{e:#}");
        tracing::warn!("intent {} ({:?}) worker error: {msg}", intent.id, intent.vector_id);
        if !worker.is_terminal() {
            let _ = worker.emit(AgentEventKind::Failed { error: msg.clone() });
        }
        let _ = mark_intent_failed(state, intent, &msg);
    }
    Ok(())
}

async fn run_intent_inner(
    state: &Arc<AppState>,
    run: &Run,
    intent: &Intent,
    worker: &mut AgentSession,
) -> Result<()> {
    let run_id = run.id.as_str();
    let vector_id = intent.vector_id.clone().unwrap_or_default();
    let vector = crate::custom_vectors::find_def(state, &vector_id);
    let agent_id = worker.id().to_string();

    // Mark the intent running and assigned to this worker agent.
    let mut it = state.db.get_intent(&intent.id)?.unwrap_or_else(|| intent.clone());
    it.agent_id = Some(agent_id.clone());
    it.status = IntentStatus::Running;
    it.started_at = Some(now_iso());
    it.error = None;
    state.db.save_intent(&it)?;
    state.emit(
        "intent",
        Some(run_id),
        Some(&agent_id),
        serde_json::to_value(&it).unwrap_or(Value::Null),
    );

    worker.emit(AgentEventKind::Inbox {
        intent_id: it.id.clone(),
        vector_id: Some(vector_id.clone()),
        title: it.title.clone(),
    })?;

    // Autonomy policy. `full` (default) and `destructive_only` both execute on
    // the isolated local testnet without interactive approval; `ask` runs are
    // handled by the scheduler (all intents skipped with "approval required").
    let destructive = vector.as_ref().map(|v| v.destructive).unwrap_or(false);
    if run.autonomy == Autonomy::DestructiveOnly && destructive {
        worker.emit(AgentEventKind::Note {
            text: format!("autonomy=destructive_only: destructive vector '{vector_id}' runs against the isolated local testnet only; no interactive approval requested"),
        })?;
    }

    // Resolve the execution context. Single-vector runs may carry params /
    // node_index overrides; otherwise the run target is used.
    let ov = run_overrides_for(run_id).unwrap_or_default();
    let testnet_id = ov
        .testnet_id
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| run.target_testnet_id.clone())
        .unwrap_or_default();
    let instance_id = ov
        .instance_id
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| run.target_instance_id.clone())
        .unwrap_or_default();
    let node_index = ov.node_index;
    let params = if ov.params.is_null() { json!({}) } else { ov.params.clone() };
    let ctx = AttackContext {
        run_id: Some(run_id.to_string()),
        intent_id: Some(it.id.clone()),
        testnet_id: testnet_id.clone(),
        instance_id: instance_id.clone(),
        node_index,
        params: params.clone(),
    };
    worker.emit(AgentEventKind::ToolCall {
        tool: "execute_vector".into(),
        vector_id: Some(vector_id.clone()),
        intent_id: Some(it.id.clone()),
        args: json!({
            "vector_id": vector_id,
            "testnet_id": testnet_id,
            "instance_id": instance_id,
            "node_index": node_index,
            "params": params,
        }),
    })?;

    // The one and only verdict source: the vector's oracle inside execute_vector.
    match crate::attacks::execute_vector(state, &vector_id, &ctx).await {
        Ok(outcome) => {
            let AttackOutcome {
                result,
                instance_id: outcome_instance,
                finding: outcome_finding,
                evidence_ids,
                facts: outcome_facts,
            } = outcome;
            let proven = result.proven;

            // 1. Resolve + link the finding (if the oracle produced one). For a
            // non-proven outcome we never go looking for a finding (a stale
            // finding from another run must not be attached to this intent).
            let mut finding = match outcome_finding {
                Some(f) => Some(f),
                None if proven => {
                    resolve_finding(state, run_id, &vector_id, None, outcome_instance.as_deref(), &it.id)
                }
                None => None,
            };
            if finding.is_none() && proven {
                finding = persist_fallback_finding(state, run, &it, &result, outcome_instance.as_deref()).ok();
            }
            if let Some(f) = finding.as_mut() {
                reconcile_finding_links(state, run_id, &it.id, f, &evidence_ids)?;
            }

            // 2. Facts: engine-provided ones (fill linkage), or a summary fact.
            let mut facts: Vec<Fact> = outcome_facts;
            for f in facts.iter_mut() {
                if f.id.trim().is_empty() {
                    f.id = new_id("fact");
                }
                if f.run_id.trim().is_empty() {
                    f.run_id = run_id.to_string();
                }
                if f.intent_id.is_none() {
                    f.intent_id = Some(it.id.clone());
                }
                if f.agent_id.is_none() {
                    f.agent_id = Some(agent_id.clone());
                }
                if f.source.is_none() {
                    f.source = Some(format!("vector:{vector_id}"));
                }
                state.db.save_fact(f)?;
            }
            if facts.is_empty() {
                let text = if !result.summary.trim().is_empty() {
                    result.summary.clone()
                } else if !result.title.trim().is_empty() {
                    format!(
                        "{}: {}",
                        result.title,
                        if proven { "proven" } else { "not proven" }
                    )
                } else {
                    format!("vector {vector_id} executed: proven={proven}")
                };
                let fact = Fact {
                    id: new_id("fact"),
                    run_id: run_id.to_string(),
                    intent_id: Some(it.id.clone()),
                    agent_id: Some(agent_id.clone()),
                    text,
                    source: Some(format!("vector:{vector_id}")),
                    created_at: now_iso(),
        ..Default::default()
                };
                state.db.save_fact(&fact)?;
                facts.push(fact);
            }

            // 3. Tool result event.
            let finding_id = finding.as_ref().map(|f| f.id.clone());
            let short_summary = if proven {
                match finding.as_ref() {
                    Some(f) => format!("proven: [{}] {} ({})", f.code, f.title, f.confidence),
                    None => format!("proven: {} ({})", truncate_chars(&result.title, 120), result.confidence),
                }
            } else {
                let why = if result.summary.trim().is_empty() { &result.title } else { &result.summary };
                format!("not proven: {}", truncate_chars(why, 160))
            };
            worker.emit(AgentEventKind::ToolResult {
                tool: "execute_vector".into(),
                ok: true,
                vector_id: Some(vector_id.clone()),
                intent_id: Some(it.id.clone()),
                finding_id: finding_id.clone(),
                proven: Some(proven),
                summary: short_summary.clone(),
            })?;

            // 4. Facts: graph + agent event + SSE.
            for fact in &facts {
                link_fact_graph(state, run_id, &it.id, fact)?;
                state.emit(
                    "fact",
                    Some(run_id),
                    Some(&agent_id),
                    serde_json::to_value(fact).unwrap_or(Value::Null),
                );
                worker.emit(AgentEventKind::Fact {
                    fact_id: fact.id.clone(),
                    text: fact.text.clone(),
                    source: fact.source.clone(),
                })?;
            }

            // 5. Finding: graph + agent event + SSE.
            if let Some(f) = finding.as_ref() {
                link_finding_graph(state, run_id, &it, f)?;
                state.emit(
                    "finding",
                    Some(run_id),
                    Some(&agent_id),
                    serde_json::to_value(f).unwrap_or(Value::Null),
                );
                worker.emit(AgentEventKind::Finding {
                    finding_id: f.id.clone(),
                    vector_id: f.vector_id.clone(),
                    title: f.title.clone(),
                    severity: f.severity.to_string(),
                    proven: proven || f.status == FindingStatus::Confirmed,
                })?;
            }

            // 5b. Optional automatic clean-room retest of a newly confirmed finding
            // (setting-gated, off by default; never fatal). Retest runners call
            // `attacks::execute_vector` directly and never pass through this engine, so the
            // oracle future stays non-recursive.
            if let Some(f) = finding.as_ref() {
                if f.status == FindingStatus::Confirmed {
                    let _ = crate::retest::runner::maybe_auto_clean_room(
                        state,
                        &f.id,
                        "auto:clean_room_retest",
                    )
                    .await;
                }
            }

            // 6. Finalize the intent + worker.
            it.status = IntentStatus::Done;
            it.finding_id = finding_id;
            it.result_summary = Some(short_summary.clone());
            it.finished_at = Some(now_iso());
            it.error = None;
            state.db.save_intent(&it)?;
            state.emit(
                "intent",
                Some(run_id),
                Some(&agent_id),
                serde_json::to_value(&it).unwrap_or(Value::Null),
            );
            worker.emit(AgentEventKind::Completed {
                summary: format!("intent done: {short_summary}"),
            })?;
            Ok(())
        }
        Err(e) => {
            let err_text = format!("{e:#}");
            let _ = worker.emit(AgentEventKind::ToolResult {
                tool: "execute_vector".into(),
                ok: false,
                vector_id: Some(vector_id.clone()),
                intent_id: Some(it.id.clone()),
                finding_id: None,
                proven: None,
                summary: truncate_chars(&err_text, 300),
            });
            // Failure fact for traceability in the transcript/report.
            let fact = Fact {
                id: new_id("fact"),
                run_id: run_id.to_string(),
                intent_id: Some(it.id.clone()),
                agent_id: Some(agent_id.clone()),
                text: format!(
                    "vector {vector_id} execution failed: {}",
                    truncate_chars(&err_text, 400)
                ),
                source: Some(format!("vector:{vector_id}:error")),
                created_at: now_iso(),
        ..Default::default()
            };
            let _ = state.db.save_fact(&fact);
            let _ = link_fact_graph(state, run_id, &it.id, &fact);
            let _ = state.emit(
                "fact",
                Some(run_id),
                Some(&agent_id),
                serde_json::to_value(&fact).unwrap_or(Value::Null),
            );
            let _ = worker.emit(AgentEventKind::Fact {
                fact_id: fact.id.clone(),
                text: fact.text.clone(),
                source: fact.source.clone(),
            });
            // Mark the intent failed; one failed vector never aborts the run.
            it.status = IntentStatus::Failed;
            it.error = Some(err_text.clone());
            it.result_summary = Some(format!("failed: {}", truncate_chars(&err_text, 200)));
            it.finished_at = Some(now_iso());
            state.db.save_intent(&it)?;
            state.emit(
                "intent",
                Some(run_id),
                Some(&agent_id),
                serde_json::to_value(&it).unwrap_or(Value::Null),
            );
            worker.emit(AgentEventKind::Failed { error: err_text })?;
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Finalization
// ---------------------------------------------------------------------------

async fn finalize_completed(
    state: &Arc<AppState>,
    run_id: &str,
    planner: &mut AgentSession,
    notes: &[String],
) -> Result<()> {
    for note in notes {
        planner.emit(AgentEventKind::Note { text: note.clone() })?;
    }
    let intents = state.db.list_intents(run_id)?;
    let findings = state.db.list_findings_for_run(run_id).unwrap_or_default();
    let total = intents.len();
    let done = intents.iter().filter(|i| i.status == IntentStatus::Done).count();
    let failed = intents.iter().filter(|i| i.status == IntentStatus::Failed).count();
    let skipped = intents.iter().filter(|i| i.status == IntentStatus::Skipped).count();
    let proven_vectors: HashSet<&str> = findings
        .iter()
        .filter(|f| f.status != FindingStatus::FalsePositive)
        .filter_map(|f| f.vector_id.as_deref())
        .collect();
    let summary = format!(
        "{total} intent(s): {done} done, {failed} failed, {skipped} skipped; {} proven finding(s) from {} vector(s)",
        findings.len(),
        proven_vectors.len()
    );
    let updated = state.update_run(run_id, |r| {
        if !r.status.is_terminal() {
            r.status = RunStatus::Completed;
            r.finished_at = Some(now_iso());
            r.summary = Some(summary.clone());
            r.error = None;
        }
    })?;
    let final_status = updated.as_ref().map(|r| r.status).unwrap_or(RunStatus::Completed);
    let final_summary = updated
        .as_ref()
        .and_then(|r| r.summary.clone())
        .unwrap_or(summary);
    if planner.is_terminal() {
        return Ok(());
    }
    match final_status {
        RunStatus::Cancelled => {
            planner.emit(AgentEventKind::Cancelled { reason: Some(final_summary) })?;
        }
        RunStatus::Failed => {
            planner.emit(AgentEventKind::Failed { error: final_summary })?;
        }
        _ => {
            planner.emit(AgentEventKind::Completed { summary: final_summary })?;
        }
    };
    Ok(())
}

async fn finalize_cancelled(
    state: &Arc<AppState>,
    run_id: &str,
    planner: &mut AgentSession,
    reason: &str,
) -> Result<()> {
    let intents = state.db.list_intents(run_id)?;
    let findings = state.db.list_findings_for_run(run_id).unwrap_or_default();
    let total = intents.len();
    let done = intents.iter().filter(|i| i.status == IntentStatus::Done).count();
    let failed = intents.iter().filter(|i| i.status == IntentStatus::Failed).count();
    let skipped = intents.iter().filter(|i| i.status == IntentStatus::Skipped).count();
    let summary = format!(
        "cancelled ({reason}): {total} intent(s): {done} done, {failed} failed, {skipped} skipped; {} finding(s)",
        findings.len()
    );
    let _ = state.update_run(run_id, |r| {
        if !r.status.is_terminal() {
            r.status = RunStatus::Cancelled;
        }
        if r.finished_at.is_none() {
            r.finished_at = Some(now_iso());
        }
        r.summary = Some(summary.clone());
    })?;
    if !planner.is_terminal() {
        planner.emit(AgentEventKind::Cancelled {
            reason: Some(reason.to_string()),
        })?;
    }
    Ok(())
}

/// Handle an engine-level error: reconcile intents, fail the planner agent and
/// mark the run `failed` (unless it already reached a terminal status).
pub(super) async fn handle_run_error(state: &Arc<AppState>, run_id: &str, error: &str) -> Result<()> {
    let run = state
        .db
        .get_run(run_id)?
        .ok_or_else(|| anyhow!("unknown run {run_id}"))?;
    if run.status.is_terminal() {
        return Ok(());
    }
    let _ = reconcile_intents(state, run_id, Some("run failed before this intent completed")).await;
    if let Ok(Some(mut planner)) = open_planner_session(state, run_id) {
        if !planner.is_terminal() {
            let _ = planner.emit(AgentEventKind::Failed {
                error: truncate_chars(error, 600),
            });
        }
    }
    let summary = format!("failed: {}", truncate_chars(error, 300));
    let _ = state.update_run(run_id, |r| {
        if !r.status.is_terminal() {
            r.status = RunStatus::Failed;
            r.error = Some(error.to_string());
            r.finished_at = Some(now_iso());
            if r.summary.is_none() {
                r.summary = Some(summary.clone());
            }
        }
    });
    Ok(())
}

// ---------------------------------------------------------------------------
// Run driver
// ---------------------------------------------------------------------------

/// Execute one run to a terminal status. Called from the background task
/// spawned by `start_run` (or awaited by `run_to_completion`).
pub(super) async fn execute_run_inner(state: &Arc<AppState>, run_id: &str) -> Result<()> {
    let control = state.control_for(run_id);
    let mut run = state
        .db
        .get_run(run_id)?
        .ok_or_else(|| anyhow!("unknown run {run_id}"))?;
    if run.status.is_terminal() {
        return Ok(());
    }

    // Resolve a target testnet if none was set at creation time and one is
    // running now (e.g. a run created before the testnet finished starting).
    if run.target_testnet_id.is_none() {
        if let Ok(testnets) = state.db.list_testnets() {
            if let Some(t) = testnets.into_iter().find(|t| t.status == TestnetStatus::Running) {
                if let Some(updated) = state.update_run(run_id, |r| {
                    if !r.status.is_terminal() && r.target_testnet_id.is_none() {
                        r.target_testnet_id = Some(t.id.clone());
                        if r.scope.is_empty() {
                            r.scope = build_scope(
                                r.target_testnet_id.as_deref(),
                                r.target_instance_id.as_deref(),
                            );
                        }
                    }
                })? {
                    run = updated;
                }
            }
        }
    }
    if run.status == RunStatus::Paused {
        // A run paused before the engine picked it up: engage the wait loop.
        control.pause.store(true, Ordering::SeqCst);
    }

    // Planner agent (replayed from its event log if it already exists).
    let mut planner = open_or_spawn_planner(state, run_id, run.model.clone())?;

    // Wait while paused / handle cancel before planning.
    match wait_while_paused(state, run_id, &mut planner, &control, "planning").await? {
        Flow::Continue => {}
        Flow::Cancelled(reason) => {
            reconcile_intents(state, run_id, Some("run cancelled")).await?;
            return finalize_cancelled(state, run_id, &mut planner, &reason).await;
        }
    }

    // ---- Planning ---------------------------------------------------------
    // If intents already exist for this run (the process restarted mid-run or
    // the engine was re-attached), do not re-plan: execute the remaining
    // pending intents. This also makes re-attaching to a paused run safe.
    let existing_intents = state.db.list_intents(run_id)?;
    if existing_intents.is_empty() {
        let _ = transition_status(state, run_id, RunStatus::Planning, |r| {
            if r.started_at.is_none() {
                r.started_at = Some(now_iso());
            }
        })?;
        run = state
            .db
            .get_run(run_id)?
            .ok_or_else(|| anyhow!("run {run_id} disappeared"))?;
        if run.status.is_terminal() {
            return Ok(());
        }
        planner.emit(AgentEventKind::Note {
            text: format!("planning started: {}", truncate_chars(&run.goal, 200)),
        })?;
        let outcome = plan_run(state, &run, &mut planner).await?;
        for note in &outcome.notes {
            planner.emit(AgentEventKind::Note { text: note.clone() })?;
        }

        // Cancelled while planning (e.g. during an LLM call)?
        if control.cancel.load(Ordering::SeqCst) {
            return finalize_cancelled(state, run_id, &mut planner, "run cancelled during planning").await;
        }
        let after_plan = state
            .db
            .get_run(run_id)?
            .ok_or_else(|| anyhow!("run {run_id} disappeared"))?;
        if after_plan.status.is_terminal() {
            if after_plan.status == RunStatus::Cancelled {
                return finalize_cancelled(state, run_id, &mut planner, "run cancelled during planning").await;
            }
            return Ok(());
        }
        run = after_plan;

        // Persist intents, emit intent events and graph nodes/edges.
        let mut created: Vec<Intent> = Vec::new();
        let mut seq = state.db.next_intent_sequence(run_id)?;
        for planned in &outcome.intents {
            let intent = Intent {
                id: new_id("intent"),
                run_id: run_id.to_string(),
                agent_id: None,
                vector_id: Some(planned.vector_id.clone()),
                title: planned.title.clone(),
                description: planned.description.clone(),
                status: IntentStatus::Pending,
                priority: planned.priority,
                sequence: seq,
                result_summary: None,
                finding_id: None,
                error: None,
                created_at: now_iso(),
                started_at: None,
                finished_at: None,
        ..Default::default()
            };
            state.db.save_intent(&intent)?;
            emit_intent_created(state, run_id, &intent, &planned.skill_ids)?;
            created.push(intent);
            seq += 1;
        }
        let mut all_skills: Vec<String> = outcome.intents.iter().flat_map(|p| p.skill_ids.clone()).collect();
        all_skills.sort();
        all_skills.dedup();
        planner.emit(AgentEventKind::Plan {
            source: outcome.source.clone(),
            intent_ids: created.iter().map(|i| i.id.clone()).collect(),
            vector_ids: outcome.intents.iter().map(|p| p.vector_id.clone()).collect(),
            goal: run.goal.clone(),
            skills: all_skills,
        })?;
        planner.emit(AgentEventKind::Note {
            text: format!(
                "plan committed: {} intent(s) from {} planner{}",
                created.len(),
                outcome.source,
                if outcome.fallback { " (fallback from LLM)" } else { "" }
            ),
        })?;
    } else {
        planner.emit(AgentEventKind::Note {
            text: format!(
                "resuming with {} existing intent(s); skipping planning",
                existing_intents.len()
            ),
        })?;
        run = state
            .db
            .get_run(run_id)?
            .ok_or_else(|| anyhow!("run {run_id} disappeared"))?;
        if run.status.is_terminal() {
            return Ok(());
        }
    }

    if !control.pause.load(Ordering::SeqCst) {
        let _ = transition_status(state, run_id, RunStatus::Running, |_| {})?;
    }

    // ---- Worker pool ------------------------------------------------------
    let worker_count = run.worker_count.clamp(1, 16) as usize;
    let mut pending: VecDeque<Intent> = state
        .db
        .list_intents(run_id)?
        .into_iter()
        .filter(|i| i.status == IntentStatus::Pending)
        .collect();
    let mut set: JoinSet<Result<()>> = JoinSet::new();
    let mut in_flight: usize = 0;
    let mut worker_seq: usize = 0;
    let mut cancelled: Option<String> = None;
    let mut skipped_budget: usize = 0;
    let mut skipped_autonomy: usize = 0;
    let mut budget_limit: Option<String> = None;

    loop {
        if control.cancel.load(Ordering::SeqCst) {
            cancelled = Some("run cancelled".into());
            break;
        }
        {
            let cur = state
                .db
                .get_run(run_id)?
                .ok_or_else(|| anyhow!("run {run_id} disappeared"))?;
            if cur.status == RunStatus::Cancelled {
                cancelled = Some("run cancelled".into());
                break;
            }
            if cur.status.is_terminal() {
                break;
            }
            if pending.is_empty() && in_flight == 0 {
                break;
            }
        }
        // Pause/resume/cancel handling between intents.
        match wait_while_paused(state, run_id, &mut planner, &control, "execution").await? {
            Flow::Continue => {}
            Flow::Cancelled(reason) => {
                cancelled = Some(reason);
                break;
            }
        }

        // Fill free worker slots.
        while in_flight < worker_count && !pending.is_empty() {
            if control.cancel.load(Ordering::SeqCst) {
                cancelled = Some("run cancelled".into());
                break;
            }
            if control.pause.load(Ordering::SeqCst) {
                break;
            }
            let cur = state
                .db
                .get_run(run_id)?
                .ok_or_else(|| anyhow!("run {run_id} disappeared"))?;
            if cur.status.is_terminal() {
                if cur.status == RunStatus::Cancelled {
                    cancelled = Some("run cancelled".into());
                }
                break;
            }
            let intent = pending.pop_front().expect("pending checked non-empty");
            // Budget: stop scheduling new intents once steps or tokens are
            // exhausted (tokens only accrue from LLM usage).
            if cur.steps_used >= cur.max_steps {
                budget_limit
                    .get_or_insert_with(|| format!("max_steps budget reached ({}/{})", cur.steps_used, cur.max_steps));
                skip_intent(state, &intent, "budget: max_steps reached")?;
                skipped_budget += 1;
                continue;
            }
            if cur.tokens_used > cur.token_budget {
                let why = format!("token budget exceeded ({} > {})", cur.tokens_used, cur.token_budget);
                budget_limit.get_or_insert_with(|| why.clone());
                skip_intent(state, &intent, &format!("budget: {why}"))?;
                skipped_budget += 1;
                continue;
            }
            // Autonomy `ask`: we do not implement interactive approvals, so
            // intents are skipped with an explicit reason.
            if cur.autonomy == Autonomy::Ask {
                skip_intent(
                    state,
                    &intent,
                    "approval required (autonomy=ask; interactive approvals are not enabled)",
                )?;
                skipped_autonomy += 1;
                continue;
            }
            // Charge one step, then spawn a worker for this intent.
            let Some(updated) = state.update_run(run_id, |r| {
                if !r.status.is_terminal() {
                    r.steps_used = r.steps_used.saturating_add(1);
                }
            })?
            else {
                pending.push_front(intent);
                break;
            };
            if updated.status.is_terminal() {
                // Cancelled/finalized in the race window: the intent did not run.
                pending.push_front(intent);
                if updated.status == RunStatus::Cancelled {
                    cancelled = Some("run cancelled".into());
                }
                break;
            }
            let worker_n = worker_seq;
            worker_seq += 1;
            let st = state.clone();
            let run_ctx = updated.clone();
            let intent_ctx = intent.clone();
            set.spawn(async move { execute_intent(&st, &run_ctx, &intent_ctx, worker_n).await });
            in_flight += 1;
        }

        if cancelled.is_some() {
            break;
        }
        if pending.is_empty() && in_flight == 0 {
            break;
        }
        if in_flight == 0 {
            // Nothing in flight: either we are about to pause (handled at the
            // loop top) or all remaining intents were skipped above.
            if pending.is_empty() {
                break;
            }
            continue;
        }
        // Wait for a worker to finish or for a control change (pause/cancel).
        tokio::select! {
            joined = set.join_next() => {
                match joined {
                    Some(Ok(Ok(()))) => {}
                    Some(Ok(Err(e))) => tracing::warn!("run {run_id}: worker returned error: {e:#}"),
                    Some(Err(e)) => tracing::error!("run {run_id}: worker task failed/panicked: {e}"),
                    None => {}
                }
                in_flight = in_flight.saturating_sub(1);
            }
            _ = control_change(&control) => {}
        }
    }

    // Drain in-flight workers; they always finish even after a cancel request
    // (pending intents are the ones dropped on cancel).
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!("run {run_id}: worker returned error: {e:#}"),
            Err(e) => tracing::error!("run {run_id}: worker task failed/panicked: {e}"),
        }
    }

    if let Some(reason) = cancelled {
        reconcile_intents(state, run_id, Some("run cancelled")).await?;
        return finalize_cancelled(state, run_id, &mut planner, &reason).await;
    }

    // Normal completion: reconcile any straggler intents and finalize.
    reconcile_intents(state, run_id, None).await?;
    let mut notes: Vec<String> = Vec::new();
    if skipped_budget > 0 {
        notes.push(format!(
            "budget: {} intent(s) skipped{}",
            skipped_budget,
            budget_limit
                .as_ref()
                .map(|b| format!(" ({b})"))
                .unwrap_or_default()
        ));
    }
    if skipped_autonomy > 0 {
        notes.push(format!(
            "autonomy=ask: {} intent(s) skipped (approval required; interactive approvals are not enabled)",
            skipped_autonomy
        ));
    }
    finalize_completed(state, run_id, &mut planner, &notes).await
}
