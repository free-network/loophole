//! subagent-net sidecar orchestration for autonomous agent runs.
//!
//! * [`hcl`] — generated cluster HCL (`data/subnet/cluster.hcl`) + hash;
//! * [`sidecar`] — managed `subnet dev` process (hub + node + SQLite hub DB on
//!   loopback, admin token, logs);
//! * [`client`] — typed hub REST/SSE client;
//! * [`policy`] — server-side pre-tool policy for the `loophole-policy` hook;
//! * [`supervisor`] — autonomous-run state machine (goals → planner → workers →
//!   goal proofs), controls (pause/resume/cancel/steer/approvals/fork), budgets,
//!   mirroring and v1 restart recovery;
//! * [`http`] — workbench routes: pre-tool hook, run approvals, approval decision.
//!
//! Seams owned by the workbench (`server::serve` calls [`ensure_started`] and
//! merges [`http::router`]; `state.subnet` holds the [`Sidecar`] handle;
//! `pipeline::start_run` dispatches autonomous runs to
//! [`start_autonomous_run`]; `pipeline::fork_run` calls [`fork`]).
//!
//! Setup: build the vendored sidecar with `scripts/build-subnet.sh` (or set
//! `SUBNET_BIN`) and the sandbox toolbox with `scripts/build-toolbox.sh`;
//! `sandbox doctor` / `subnet status` are exposed through the workbench API.

pub mod client;
pub mod hcl;
pub mod http;
pub mod policy;
pub mod sidecar;
pub mod supervisor;
pub mod upgrade;

#[cfg(test)]
mod tests;

pub use client::{AgentSummary, HubClient};
pub use hcl::{GeneratedCluster, HclOptions, PromptSet};
pub use sidecar::{Sidecar, SidecarEndpoint};
pub use supervisor::{
    agent_transcript, cancel, decide_approval, extract_final_report, fork, pause, resume,
    resume_active_runs, start_autonomous_run, steer, subnet_status,
};
pub use upgrade::upgrade_run_agents;

use crate::model::{IntentStatus, Run, RunKind, RunStatus};
use crate::state::AppState;
use anyhow::{anyhow, bail, Context};
use serde_json::{json, Value};
use std::sync::Arc;

pub type App = Arc<AppState>;

/// Canonical worker token-budget rule text embedded in the supervisor context,
/// `run_context.rules` and docs/tests.
///
/// `unbounded` is the default (worker budget bounding disabled): each spawned
/// worker/reverse gets its per-type cap from Settings (unlimited by default)
/// and reserves nothing from the planner tree, so it may spend up to all tokens
/// available to the run. `false` is the legacy bounded mode: at most half of
/// the planner's remaining tree budget, reserved from the tree.
pub fn worker_budget_rule(unbounded: bool) -> &'static str {
    if unbounded {
        "Worker budget bounding is disabled: a spawned worker/reverse gets its per-type cap from Settings (unlimited by default) and reserves nothing from the planner tree, so it may spend up to all tokens available to the run; a finite per-type cap still applies. The run token budget is the hard aggregate cap, and the planner tree is still topped up to at least the run token budget when that is finite."
    } else {
        "Workers inherit from the planner tree: a spawned worker/reverse gets up to half of the planner's remaining tree budget (reserved from the tree) unless a per-type cap is set; the planner tree is topped up to at least the run token budget when it is finite. Each spawn keeps its reservation for the run, so favour focused intents."
    }
}

/// Ensure the `subnet dev` sidecar is running with the generated cluster HCL,
/// then reattach supervisors for active autonomous runs (or mark them failed
/// when the sidecar/hub DB has no agents for them — v1 recovery).
///
/// Non-fatal at boot: a missing sidecar is logged; autonomous runs fail closed
/// later, vector runs are unaffected.
pub async fn ensure_started(state: &Arc<AppState>) {
    match sidecar::start(state).await {
        Ok(()) => {
            let cluster = state.db.get_subnet_cluster().ok().flatten();
            tracing::info!(
                cluster_hash = ?cluster.as_ref().map(|c| c.hash.clone()),
                cluster_version = ?cluster.as_ref().and_then(|c| c.version),
                hcl = %sidecar::hcl_path(state).display(),
                "subnet sidecar ready"
            );
        }
        Err(e) => {
            tracing::error!(
                error = %format!("{e:#}"),
                "subnet sidecar unavailable at boot; autonomous runs will fail closed"
            );
        }
    }
    supervisor::resume_active_runs(state).await;
}

/// Stop the managed sidecar cleanly (used by tests; the workbench exits with
/// its child via `kill_on_drop`).
pub async fn stop(state: &Arc<AppState>) {
    sidecar::stop(state).await;
}

/// True when the managed sidecar is currently running.
pub async fn sidecar_running(state: &Arc<AppState>) -> bool {
    state
        .subnet
        .lock()
        .await
        .as_ref()
        .map(|s| s.alive())
        .unwrap_or(false)
}

/// Restart the sidecar so a regenerated cluster HCL (LLM settings, agent token
/// budgets, planner max_children) takes effect. Refuses while autonomous runs are
/// active unless `force` is set (a forced restart makes their supervisors fail).
pub async fn restart_sidecar(state: &Arc<AppState>, force: bool) -> serde_json::Value {
    use serde_json::json;
    let active: Vec<String> = state
        .db
        .list_active_runs()
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.kind == crate::model::RunKind::Autonomous)
        .map(|r| r.id)
        .collect();
    if !active.is_empty() && !force {
        return json!({
            "restarted": false,
            "applies": false,
            "active_runs": active,
            "reason": format!(
                "{} autonomous run(s) active; settings will apply when they finish (or restart with force=1)",
                active.len()
            ),
        });
    }
    let was_running = sidecar_running(state).await;
    sidecar::stop(state).await;
    match sidecar::start(state).await {
        Ok(()) => {
            let cluster = state.db.get_subnet_cluster().ok().flatten();
            json!({
                "restarted": true,
                "applies": true,
                "was_running": was_running,
                "forced": force && !active.is_empty(),
                "active_runs": active,
                "cluster": cluster.map(|c| json!({"version": c.version, "hash": c.hash, "model": c.model, "prompts_hash": c.prompts_hash})),
                "note": if force && !active.is_empty() {
                    "forced restart: active autonomous runs are marked failed by their supervisors"
                } else {
                    "subagent-net sidecar restarted with regenerated cluster HCL; new settings/budgets apply immediately"
                },
            })
        }
        Err(e) => json!({
            "restarted": false,
            "applies": false,
            "was_running": was_running,
            "active_runs": active,
            "error": format!("{e:#}"),
        }),
    }
}

// ---------------------------------------------------------------------------
// Operator token grants ("Add tokens to this run")
// ---------------------------------------------------------------------------

/// Maximum tokens accepted in a single grant request.
pub const MAX_TOKEN_GRANT: u64 = 1_000_000_000;

/// True when a failed run stopped on a token budget (run-level or an agent budget).
/// Only such a run can be resumed by a token grant.
pub fn is_token_budget_failure(run: &Run) -> bool {
    if run.status != RunStatus::Failed {
        return false;
    }
    let text = format!(
        "{}\n{}",
        run.error.as_deref().unwrap_or(""),
        run.summary.as_deref().unwrap_or("")
    )
    .to_ascii_lowercase();
    text.contains("token budget")
}

/// Run-level token budget after granting `add` tokens. A capped budget grows by `add`
/// (saturating at `u32::MAX`); an unlimited budget (`0` = no run-level cap) stays unlimited
/// and the grant goes to the agent tree instead.
///
/// A run that failed on its run-level cap may already have used *more* than that cap (the
/// supervisor notices the overrun a poll after the model call that crossed it, and wrap-up
/// lets the planner finish a turn). Starting from `max(cap, used)` means "+N tokens" always
/// adds N tokens of *headroom* rather than spending the grant on the overshoot.
pub fn run_budget_after_grant(run: &Run, add: u64) -> u32 {
    if run.token_budget == 0 {
        0
    } else {
        let base = (run.token_budget as u64).max(run.tokens_used as u64);
        base.saturating_add(add).min(u32::MAX as u64) as u32
    }
}

// ---------------------------------------------------------------------------
// Operator wall-clock extensions ("Extend wall clock")
// ---------------------------------------------------------------------------

/// Maximum wall-clock time accepted in a single extension request (7 days).
pub const MAX_WALL_GRANT_SECS: u64 = 7 * 24 * 3600;
/// Upper bound on a run's wall-clock budget after extensions (366 days).
pub const MAX_WALL_SECS_TOTAL: u64 = 366 * 24 * 3600;

/// True when a failed run stopped on its wall-clock budget (run-level limit). Only such a
/// run can be resumed by extending the wall clock.
pub fn is_wall_clock_failure(run: &Run) -> bool {
    if run.status != RunStatus::Failed {
        return false;
    }
    let text = format!(
        "{}\n{}",
        run.error.as_deref().unwrap_or(""),
        run.summary.as_deref().unwrap_or("")
    )
    .to_ascii_lowercase();
    text.contains("wall-clock") || text.contains("wall clock")
}

/// Seconds elapsed since the run started (`started_at`; 0 when unset/unparseable).
/// Matches the supervisor's wall-clock accounting (`wall_elapsed_secs`).
pub fn run_wall_elapsed_secs(run: &Run) -> u64 {
    run.started_at
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| {
            chrono::Utc::now()
                .signed_duration_since(dt.with_timezone(&chrono::Utc))
                .num_seconds()
                .max(0) as u64
        })
        .unwrap_or(0)
}

/// Wall-clock budget after granting `add` seconds. A capped budget grows from
/// `max(max_wall_secs, elapsed)` (saturating at [`MAX_WALL_SECS_TOTAL`]): a run that already
/// overran its old cap gets the full grant as *headroom* from now, exactly like "+N tokens"
/// starts from `max(cap, used)`. An unlimited budget (`0`) stays unlimited.
pub fn run_wall_after_grant(run: &Run, elapsed: u64, add: u64) -> u64 {
    if run.max_wall_secs == 0 {
        0
    } else {
        run.max_wall_secs
            .max(elapsed)
            .saturating_add(add)
            .min(MAX_WALL_SECS_TOTAL)
    }
}

fn fmt_wall_secs(secs: u64) -> String {
    if secs == 0 {
        return "0s".into();
    }
    let d = secs / 86_400;
    let h = (secs % 86_400) / 3_600;
    let m = (secs % 3_600) / 60;
    let s = secs % 60;
    let mut parts: Vec<String> = Vec::new();
    if d > 0 {
        parts.push(format!("{d}d"));
    }
    if h > 0 {
        parts.push(format!("{h}h"));
    }
    if m > 0 {
        parts.push(format!("{m}m"));
    }
    if s > 0 && d == 0 && h == 0 {
        parts.push(format!("{s}s"));
    }
    parts.join(" ")
}

fn subagent_budget_max(a: &AgentSummary) -> Option<u64> {
    a.budget.get("max_tokens").and_then(Value::as_u64)
}

fn fmt_token_amount(n: u64) -> String {
    if n >= 1_000_000 && n % 1_000_000 == 0 {
        format!("{}M", n / 1_000_000)
    } else if n >= 1_000_000 {
        format!("{:.2}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 && n % 1_000 == 0 {
        format!("{}k", n / 1_000)
    } else {
        n.to_string()
    }
}

/// Ensure this process owns a live supervisor for `run_id`. The previous supervisor may
/// still be unwinding when a failed run is resumed (its run row is already `failed` but its
/// `ActiveGuard` is not dropped yet); `start_autonomous_run` is idempotent per run, so retry
/// briefly until a supervisor is attached.
async fn ensure_supervisor_started(state: &Arc<AppState>, run_id: &str) -> anyhow::Result<()> {
    for attempt in 0..60 {
        supervisor::start_autonomous_run(state, run_id).await?;
        if supervisor::is_supervised(run_id) {
            return Ok(());
        }
        if attempt == 59 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    bail!("the resumed run has no live supervisor (it may have finished again immediately)")
}

/// "Add tokens to this run": top up a run's token budget — and for autonomous runs the agent
/// tree budget — and resume a run that failed on its token budget.
///
/// * A capped `run.token_budget` grows by `add`; an unlimited budget (`0`) stays unlimited
///   (the grant is then carried by the agent tree).
/// * Active autonomous run: the live planner's budget is topped up in place (or the grant is
///   queued for the next planner when planning hasn't produced one yet). If the planner has
///   already failed, the run is about to fail; we wait for that and resume it.
/// * Failed run: only when its error/summary mentions a token budget. It is resumed with a
///   fresh planner (old failed/cancelled agents keep their spent budgets and child slots); the
///   grant is applied to that planner by the supervisor (`token_grant_pending`).
/// * Other terminal runs (completed/cancelled, or failed for another limit) cannot be extended.
pub async fn grant_run_tokens(state: &Arc<AppState>, run_id: &str, add: u64) -> anyhow::Result<Value> {
    if add == 0 {
        bail!("tokens must be greater than 0");
    }
    if add > MAX_TOKEN_GRANT {
        bail!("a single grant is limited to {MAX_TOKEN_GRANT} tokens (got {add})");
    }
    let run = state
        .db
        .get_run(run_id)?
        .ok_or_else(|| anyhow!("unknown run {run_id}"))?;
    match run.status {
        RunStatus::Completed => bail!("run {run_id} has already completed; there is nothing to extend"),
        RunStatus::Cancelled => bail!("run {run_id} was cancelled; there is nothing to extend"),
        _ => {}
    }
    let was_failed = run.status == RunStatus::Failed;
    let token_failure = is_token_budget_failure(&run);
    if was_failed && !token_failure {
        bail!(
            "run {run_id} failed for a non-token reason ({}); adding tokens cannot resume it",
            run.error.clone().unwrap_or_else(|| "unknown error".into())
        );
    }
    if was_failed && run.kind != RunKind::Autonomous {
        bail!(
            "run {run_id} failed and cannot be resumed by a token grant (only autonomous runs can); start a new run"
        );
    }

    let prev_budget = run.token_budget;
    let mut new_budget = run_budget_after_grant(&run, add);
    let mut agent_grant: Option<Value> = None;
    let mut resumed_agents: Vec<Value> = Vec::new();
    let mut pending_grant = 0u64;
    let mut revive = was_failed;
    let mut warnings: Vec<String> = Vec::new();
    let mut agents_upgraded: Vec<Value> = Vec::new();

    if run.kind == RunKind::Autonomous {
        // The sidecar is needed for agent budgets (and to resume a failed run).
        sidecar::start(state).await?;
        let hub = sidecar::client(state).await?;
        // An active run continuing after a cluster change may have outdated agents, which the
        // hub will not resume or place. Upgrade its live tree first (history preserved; ids
        // remapped in the workbench) so the top-ups/resumes below target the current agents.
        if !was_failed {
            match upgrade::upgrade_outdated_for_run(state, &hub, run_id).await {
                Ok(Some(report)) => {
                    agents_upgraded = report["upgraded"].as_array().cloned().unwrap_or_default();
                    if !agents_upgraded.is_empty() {
                        tracing::info!(
                            run = %run_id,
                            "token grant: {}",
                            report["message"].as_str().unwrap_or("upgraded outdated agents")
                        );
                    }
                }
                Ok(None) => {}
                Err(e) => warnings.push(format!("could not upgrade outdated agents: {e:#}")),
            }
        }
        // Refresh the run row: an upgrade moves run.subnet_planner_id to the new planner.
        let run = state
            .db
            .get_run(run_id)?
            .unwrap_or_else(|| run.clone());
        let all = hub.list_agents().await?;
        let mine: Vec<AgentSummary> = all
            .into_iter()
            .filter(|a| a.tenant.as_deref() == Some(run_id))
            .collect();
        // The run row's token counter can lag behind the hub (e.g. a goals-phase failure is
        // finalized before the next usage sync). Include the hub's usage in the base so a
        // grant always adds its full amount of headroom beyond what was actually spent.
        if run.token_budget > 0 {
            let used_hub: u64 = mine.iter().map(|a| a.usage.total()).sum();
            let base = (run.token_budget as u64)
                .max(run.tokens_used as u64)
                .max(used_hub);
            new_budget = base.saturating_add(add).min(u32::MAX as u64) as u32;
        }
        if was_failed {
            // Resume with a fresh planner: the old planner/goals are failed or cancelled and
            // their child slots/budgets are spent; the fresh one gets clean budgets plus the
            // pending grant (applied by the supervisor when it spawns).
            pending_grant = add;
        } else {
            let live_planners: Vec<&AgentSummary> = mine
                .iter()
                .filter(|a| a.role() == "planner" && !a.is_terminal())
                .collect();
            let planner = run
                .subnet_planner_id
                .as_ref()
                .and_then(|pid| live_planners.iter().find(|a| &a.id == pid).copied())
                .or_else(|| live_planners.iter().copied().max_by_key(|a| a.seq));
            if let Some(p) = planner {
                if run.token_grant_pending > 0 {
                    // A previous grant is already queued for this planner (e.g. set while it
                    // was being spawned); queue this one too and let the supervisor apply it.
                    pending_grant = add;
                } else {
                    let before = subagent_budget_max(p);
                    hub.add_budget(&p.id, add)
                        .await
                        .with_context(|| format!("could not top up planner {} budget", p.id))?;
                    let after = before.map(|b| b.saturating_add(add));
                    agent_grant = Some(json!({
                        "agent_id": p.id,
                        "role": p.role(),
                        "budget_before": before,
                        "budget_after": after,
                        "unlimited": before.is_none(),
                    }));
                    let _ = state.agent_event(
                        &p.id,
                        run_id,
                        "note",
                        &format!(
                            "operator token grant +{} applied to planner budget",
                            fmt_token_amount(add)
                        ),
                        json!({"grant": add, "budget_before": before, "budget_after": after}),
                    );
                    if before.is_none() {
                        warnings.push(
                            "the live planner's token budget is unlimited (no agent cap to raise); only the run-level budget was updated"
                                .into(),
                        );
                    }
                }
            } else {
                // No live planner yet: during the goals phase a token grant also tops up the
                // live goals agent immediately (the same grant is still queued so the planner
                // spawned after decomposition receives it too). Without this the goals agent
                // keeps its old budget and can exhaust mid-decomposition even after the
                // operator added tokens.
                if let Some(g) = mine
                    .iter()
                    .find(|a| a.role() == "goals" && !a.is_terminal() && a.phase != "idle")
                {
                    let before = subagent_budget_max(g);
                    hub.add_budget(&g.id, add)
                        .await
                        .with_context(|| format!("could not top up goals {} budget", g.id))?;
                    let after = before.map(|b| b.saturating_add(add));
                    agent_grant = Some(json!({
                        "agent_id": g.id,
                        "role": g.role(),
                        "budget_before": before,
                        "budget_after": after,
                        "unlimited": before.is_none(),
                    }));
                    let _ = state.agent_event(
                        &g.id,
                        run_id,
                        "note",
                        &format!(
                            "operator token grant +{} applied to goals budget",
                            fmt_token_amount(add)
                        ),
                        json!({"grant": add, "budget_before": before, "budget_after": after}),
                    );
                    if before.is_none() {
                        warnings.push(
                            "the live goals agent's token budget is unlimited (no agent cap to raise); only the run-level budget was updated"
                                .into(),
                        );
                    }
                }
                // Queue the grant for the next planner. If a planner already exists but is
                // terminal, the supervisor is about to fail this run; wait briefly for that so
                // we can resume it with a fresh planner right away.
                pending_grant = add;
                if mine.iter().any(|a| a.role() == "planner") {
                    let mut observed = run.status;
                    for _ in 0..40 {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        let Some(cur) = state.db.get_run(run_id)? else { break };
                        observed = cur.status;
                        if cur.status.is_terminal() {
                            break;
                        }
                    }
                    if observed == RunStatus::Failed {
                        let cur = state.db.get_run(run_id)?.unwrap_or_else(|| run.clone());
                        if is_token_budget_failure(&cur) {
                            revive = true;
                        } else {
                            pending_grant = 0;
                            warnings.push(format!(
                                "the run failed while handling the grant: {}",
                                cur.error.clone().unwrap_or_else(|| "unknown error".into())
                            ));
                        }
                    }
                }
            }
        }
        // Active run: a grant is also the operator saying "continue" to agents in this run
        // that stopped only because their own token budget ran out (workers, reverse, goals).
        // Top each up by the grant and resume it in place from where it failed. The planner
        // and goals top-up above is unchanged; a failed run (was_failed/revive) still resumes
        // with a fresh planner tree, so agents of the dead tree are left alone.
        let planner_dying = !mine.iter().any(|a| a.role() == "planner" && !a.is_terminal())
            && mine.iter().any(|a| a.role() == "planner");
        if !was_failed && !revive && !planner_dying {
            let still_active = state
                .db
                .get_run(run_id)
                .ok()
                .flatten()
                .is_some_and(|r| !r.status.is_terminal());
            if still_active {
                match hub.list_agents().await {
                    Ok(all) => {
                        let failed: Vec<AgentSummary> = all
                            .into_iter()
                            .filter(|a| a.tenant.as_deref() == Some(run_id))
                            .filter(|a| a.role() != "planner" && a.phase == "failed")
                            .filter(|a| {
                                let e = a.error.as_deref().unwrap_or("").to_ascii_lowercase();
                                e.contains("token budget") || e.contains("budget exhausted")
                            })
                            .collect();
                        for a in failed {
                            if a.outdated {
                                // The run's live tree was upgraded above, so an outdated failed
                                // agent here belongs to a cancelled/superseded tree that an
                                // upgrade cannot revive (its copied history ends cancelled).
                                warnings.push(format!(
                                    "failed {} agent {} is outdated and its tree could not be upgraded (cancelled or superseded); it cannot be resumed — start a fresh run",
                                    a.role(),
                                    a.id
                                ));
                                continue;
                            }
                            let before = subagent_budget_max(&a);
                            if before.is_none() {
                                warnings.push(format!(
                                    "failed {} agent {} has an unlimited token budget; resuming without a top-up",
                                    a.role(),
                                    a.id
                                ));
                            } else if let Err(e) = hub.add_budget(&a.id, add).await {
                                warnings.push(format!(
                                    "could not top up failed {} agent {}: {e:#}; it was not resumed",
                                    a.role(),
                                    a.id
                                ));
                                continue;
                            }
                            match hub.resume(&a.id, false).await {
                                Ok(()) => {
                                    let after = before.map(|b| b.saturating_add(add));
                                    let _ = state.agent_event(
                                        &a.id,
                                        run_id,
                                        "note",
                                        &format!(
                                            "operator token grant +{} applied to {} budget; resuming after token-budget failure",
                                            fmt_token_amount(add),
                                            a.role()
                                        ),
                                        json!({
                                            "grant": add,
                                            "budget_before": before,
                                            "budget_after": after,
                                            "resumed": true,
                                        }),
                                    );
                                    resumed_agents.push(json!({
                                        "agent_id": a.id,
                                        "role": a.role(),
                                        "budget_before": before,
                                        "budget_after": after,
                                        "error_before": a.error,
                                    }));
                                }
                                Err(e) => warnings.push(format!(
                                    "could not resume failed {} agent {}: {e:#}",
                                    a.role(),
                                    a.id
                                )),
                            }
                        }
                    }
                    Err(e) => warnings.push(format!(
                        "could not list agents to resume token-limited failures: {e:#}"
                    )),
                }
            }
        }
    } else if new_budget == prev_budget {
        warnings.push(
            "this run's token budget is unlimited and it has no agent tree; there is nothing to add".into(),
        );
    }

    let now = crate::model::now_iso();
    let mut revive_note: Option<String> = None;
    if revive {
        // Close intents left open by the cancelled attempt so the resumed run starts from a
        // clean plan: the old workers are gone, and an open intent would otherwise keep the
        // supervisor re-prompting (and look like work in progress to the fresh planner). The
        // reason says what happened, so the planner can re-add the intent if still needed.
        let stale_reason = format!(
            "interrupted: run resumed by operator token grant (+{} tokens); the previous agents were cancelled — re-plan if still needed",
            fmt_token_amount(add)
        );
        if let Ok(intents) = state.db.list_intents(run_id) {
            for mut it in intents {
                let new_status = match it.status {
                    IntentStatus::Pending => Some(IntentStatus::Skipped),
                    IntentStatus::Running => Some(IntentStatus::Failed),
                    _ => None,
                };
                if let Some(st) = new_status {
                    it.status = st;
                    it.error = Some(stale_reason.clone());
                    it.result_summary = Some(stale_reason.clone());
                    it.finished_at = Some(now.clone());
                    let _ = state.db.save_intent(&it);
                    let _ = state.emit(
                        "intent",
                        Some(run_id),
                        None,
                        serde_json::to_value(&it).unwrap_or(Value::Null),
                    );
                }
            }
        }
        if run.max_wall_secs > 0 {
            if let Some(started) = run.started_at.as_deref() {
                if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(started) {
                    let elapsed = chrono::Utc::now()
                        .signed_duration_since(dt.with_timezone(&chrono::Utc))
                        .num_seconds()
                        .max(0) as u64;
                    if elapsed >= run.max_wall_secs {
                        warnings.push(format!(
                            "the wall-clock budget is also exhausted ({}s / {}s); the resumed run will stop again unless that budget is raised",
                            elapsed, run.max_wall_secs
                        ));
                    }
                }
            }
        }
        let prior: String = run
            .error
            .clone()
            .unwrap_or_default()
            .trim()
            .chars()
            .take(300)
            .collect();
        let note = format!(
            "resumed by operator token grant (+{} tokens){}",
            fmt_token_amount(add),
            if prior.is_empty() {
                String::new()
            } else {
                format!("; prior: {prior}")
            }
        );
        state.update_run(run_id, |r| {
            r.token_budget = new_budget;
            r.token_grant_pending = r.token_grant_pending.saturating_add(pending_grant);
            r.status = RunStatus::Running;
            r.error = None;
            r.finished_at = None;
            r.summary = Some(note.clone());
            if r.started_at.is_none() {
                r.started_at = Some(now.clone());
            }
        })?;
        revive_note = Some(note);
        // A finished run's `cancel_run_sandboxes` left the transport-level cancel flag set;
        // clear it so the fresh supervisor does not immediately cancel the resumed run.
        state.reset_run_control(run_id);
        ensure_supervisor_started(state, run_id).await?;
    } else {
        state.update_run(run_id, |r| {
            r.token_budget = new_budget;
            if pending_grant > 0 {
                r.token_grant_pending = r.token_grant_pending.saturating_add(pending_grant);
            }
        })?;
    }

    let after = state.db.get_run(run_id)?.unwrap_or(run);
    state.emit(
        "run",
        Some(run_id),
        None,
        json!({
            "action": "tokens_added",
            "run_id": run_id,
            "added": add,
            "previous_token_budget": prev_budget,
            "token_budget": new_budget,
            "tokens_used": after.tokens_used,
            "agent_grant": agent_grant,
            "resumed_agents": resumed_agents,
            "resumed_agent_count": resumed_agents.len(),
            "pending_grant": pending_grant,
            "resumed": revive,
            "warnings": warnings,
        }),
    );

    let mut message = format!("added {} tokens", fmt_token_amount(add));
    if new_budget != prev_budget {
        message.push_str(&format!(
            "; run budget {} → {}",
            fmt_token_amount(prev_budget as u64),
            fmt_token_amount(new_budget as u64)
        ));
    }
    if let Some(g) = &agent_grant {
        let role = g["role"].as_str().unwrap_or("agent");
        if g["unlimited"] == json!(true) {
            message.push_str(&format!("; {role} budget is unlimited"));
        } else {
            message.push_str(&format!(
                "; {role} budget {} → {}",
                g["budget_before"]
                    .as_u64()
                    .map(fmt_token_amount)
                    .unwrap_or_else(|| "unlimited".into()),
                g["budget_after"]
                    .as_u64()
                    .map(fmt_token_amount)
                    .unwrap_or_else(|| "unlimited".into())
            ));
        }
    }
    if pending_grant > 0 {
        message.push_str(&format!(
            "; {} token grant queued for the next planner",
            fmt_token_amount(pending_grant)
        ));
    }
    if !resumed_agents.is_empty() {
        let roles: Vec<String> = resumed_agents
            .iter()
            .filter_map(|a| a["role"].as_str().map(ToString::to_string))
            .collect();
        message.push_str(&format!(
            "; resumed {} token-limited agent{} ({})",
            resumed_agents.len(),
            if resumed_agents.len() == 1 { "" } else { "s" },
            roles.join(", ")
        ));
    }
    if revive {
        message.push_str("; run resumed");
    }
    if !agents_upgraded.is_empty() {
        let moved: u64 = agents_upgraded.iter().map(|u| u["count"].as_u64().unwrap_or(0)).sum();
        message.push_str(&format!(
            "; upgraded {} outdated agent(s) to the current cluster version",
            moved
        ));
    }
    for w in &warnings {
        message.push_str(&format!(" (note: {w})"));
    }
    let remaining = if new_budget == 0 {
        Value::Null
    } else {
        json!((new_budget as u64).saturating_sub(after.tokens_used as u64))
    };
    Ok(json!({
        "run_id": run_id,
        "added": add,
        "previous_token_budget": prev_budget,
        "token_budget": new_budget,
        "tokens_used": after.tokens_used,
        "budget_remaining": remaining,
        "agent_grant": agent_grant,
        "resumed_agents": resumed_agents,
        "resumed_agent_count": resumed_agents.len(),
        "pending_grant": pending_grant,
        "resumed": revive,
        "revive_note": revive_note,
        "agents_upgraded": agents_upgraded,
        "status": after.status.as_str(),
        "warnings": warnings,
        "message": message,
    }))
}

/// "Extend wall clock": raise a run's wall-clock budget — and resume a run that failed on it.
///
/// * A capped `run.max_wall_secs` grows by `add_secs` from `max(max_wall_secs, elapsed)` so an
///   extension always adds its full amount of headroom from now (a run that already overran its
///   old cap gets the full grant on top of the elapsed time).
/// * Active autonomous run: the budget is raised in place; the supervisor re-reads the run row
///   every poll and cancels an in-progress wall-clock wrap-up when the overrun is gone.
/// * Failed run: only when its error/summary mentions the wall clock. It is resumed with a fresh
///   planner (old agents were cancelled; stale open intents are closed with a re-plan note;
///   existing goals, facts, findings, assets and workspace are kept).
/// * Completed/cancelled runs, failures for other reasons, vector runs and unlimited wall
///   budgets cannot be extended here.
pub async fn grant_run_wall(
    state: &Arc<AppState>,
    run_id: &str,
    add_secs: u64,
) -> anyhow::Result<Value> {
    if add_secs == 0 {
        bail!("seconds must be greater than 0");
    }
    if add_secs > MAX_WALL_GRANT_SECS {
        bail!(
            "a single wall-clock extension is limited to {} (got {})",
            fmt_wall_secs(MAX_WALL_GRANT_SECS),
            fmt_wall_secs(add_secs)
        );
    }
    let run = state
        .db
        .get_run(run_id)?
        .ok_or_else(|| anyhow!("unknown run {run_id}"))?;
    match run.status {
        RunStatus::Completed => {
            bail!("run {run_id} has already completed; there is nothing to extend")
        }
        RunStatus::Cancelled => {
            bail!("run {run_id} was cancelled; there is nothing to extend")
        }
        _ => {}
    }
    let was_failed = run.status == RunStatus::Failed;
    if was_failed {
        if !is_wall_clock_failure(&run) {
            bail!(
                "run {run_id} failed for a non-wall-clock reason ({}); extending the wall clock cannot resume it",
                run.error.clone().unwrap_or_else(|| "unknown error".into())
            );
        }
        if run.kind != RunKind::Autonomous {
            bail!(
                "run {run_id} failed and cannot be resumed by a wall-clock extension (only autonomous runs can); start a new run"
            );
        }
    } else if run.max_wall_secs == 0 {
        bail!("this run's wall-clock budget is unlimited; there is nothing to extend");
    }

    let prev_max = run.max_wall_secs;
    let elapsed = run_wall_elapsed_secs(&run);
    let mut new_max = run_wall_after_grant(&run, elapsed, add_secs);
    let mut revive = was_failed;
    let mut warnings: Vec<String> = Vec::new();
    let mut revive_note: Option<String> = None;
    let mut closed_intents = 0usize;
    let mut agents_upgraded: Vec<Value> = Vec::new();
    let now = crate::model::now_iso();

    if !revive {
        // Active run: raise the budget in place. The supervisor re-reads the run row every poll,
        // and cancels a wall-clock wrap-up in progress once the overrun is gone.
        state.update_run(run_id, |r| {
            r.max_wall_secs = new_max;
        })?;
        // It may have failed concurrently (e.g. the wall check ran just before our update).
        let cur = state.db.get_run(run_id)?.unwrap_or_else(|| run.clone());
        if cur.status == RunStatus::Failed {
            if is_wall_clock_failure(&cur) {
                // Recompute in the revive block below from the *original* cap and the latest
                // elapsed time: the first update already raised `max_wall_secs`, so using the
                // current row would add the extension twice.
                revive = true;
                warnings.push(
                    "the run hit its wall-clock budget while the extension was being applied; it was resumed".into(),
                );
            } else {
                warnings.push(format!(
                    "the run failed while extending the wall clock: {}",
                    cur.error.clone().unwrap_or_else(|| "unknown error".into())
                ));
            }
        }
    }

    if !revive && run.kind == RunKind::Autonomous {
        // An active run continuing after a cluster change may have outdated agents, which the
        // hub will not resume or place. Upgrade its current tree first (history preserved; ids
        // remapped in the workbench) so the supervisor keeps driving it on the current cluster.
        if let Ok(hub) = sidecar::client(state).await {
            match upgrade::upgrade_outdated_for_run(state, &hub, run_id).await {
                Ok(Some(report)) => {
                    agents_upgraded = report["upgraded"].as_array().cloned().unwrap_or_default();
                    if !agents_upgraded.is_empty() {
                        tracing::info!(
                            run = %run_id,
                            "wall grant: {}",
                            report["message"].as_str().unwrap_or("upgraded outdated agents")
                        );
                    }
                }
                Ok(None) => {}
                Err(e) => warnings.push(format!("could not upgrade outdated agents: {e:#}")),
            }
        }
    }

    if revive {
        let cur = state.db.get_run(run_id)?.unwrap_or_else(|| run.clone());
        // Recompute from the original cap and the latest elapsed time so the extension always
        // adds its full amount of headroom from now.
        let e2 = run_wall_elapsed_secs(&cur);
        new_max = if prev_max == 0 {
            0
        } else {
            prev_max
                .max(e2)
                .saturating_add(add_secs)
                .min(MAX_WALL_SECS_TOTAL)
        };
        // Close intents left open by the cancelled attempt so the fresh planner starts from a
        // clean plan (the old workers are gone; an open intent would otherwise look like work
        // in progress and keep the supervisor re-prompting).
        let stale_reason = format!(
            "interrupted: run resumed by operator wall-clock extension (+{}); the previous agents were cancelled — re-plan if still needed",
            fmt_wall_secs(add_secs)
        );
        if let Ok(intents) = state.db.list_intents(run_id) {
            for mut it in intents {
                let new_status = match it.status {
                    IntentStatus::Pending => Some(IntentStatus::Skipped),
                    IntentStatus::Running => Some(IntentStatus::Failed),
                    _ => None,
                };
                if let Some(st) = new_status {
                    it.status = st;
                    it.error = Some(stale_reason.clone());
                    it.result_summary = Some(stale_reason.clone());
                    it.finished_at = Some(now.clone());
                    let _ = state.db.save_intent(&it);
                    let _ = state.emit(
                        "intent",
                        Some(run_id),
                        None,
                        serde_json::to_value(&it).unwrap_or(Value::Null),
                    );
                    closed_intents += 1;
                }
            }
        }
        let prior: String = cur
            .error
            .clone()
            .unwrap_or_default()
            .trim()
            .chars()
            .take(300)
            .collect();
        let note = format!(
            "resumed by operator wall-clock extension (+{}){}",
            fmt_wall_secs(add_secs),
            if prior.is_empty() {
                String::new()
            } else {
                format!("; prior: {prior}")
            }
        );
        state.update_run(run_id, |r| {
            r.max_wall_secs = new_max;
            r.status = RunStatus::Running;
            r.error = None;
            r.finished_at = None;
            r.summary = Some(note.clone());
            if r.started_at.is_none() {
                r.started_at = Some(now.clone());
            }
        })?;
        revive_note = Some(note);
        // A finished run's `cancel_run_sandboxes` left the transport-level cancel flag set;
        // clear it so the fresh supervisor does not immediately cancel the resumed run.
        state.reset_run_control(run_id);
        ensure_supervisor_started(state, run_id).await?;
        // Starting the supervisor/hub can take a few seconds (longer under load). Re-anchor the
        // extension on the elapsed time *now* so the run really gets the full added headroom
        // from the moment it is running again (as documented), instead of losing those seconds
        // from the extension. Only ever raises the cap.
        let resumed = state.db.get_run(run_id)?.unwrap_or(cur.clone());
        let e3 = run_wall_elapsed_secs(&resumed);
        let new_max2 = if prev_max == 0 {
            0
        } else {
            prev_max
                .max(e3)
                .saturating_add(add_secs)
                .min(MAX_WALL_SECS_TOTAL)
        };
        if new_max2 > new_max {
            new_max = new_max2;
            state.update_run(run_id, |r| {
                r.max_wall_secs = new_max;
            })?;
        }
    }

    let after = state.db.get_run(run_id)?.unwrap_or(run);
    let elapsed_after = run_wall_elapsed_secs(&after);
    let remaining = if after.max_wall_secs == 0 {
        Value::Null
    } else {
        json!(after.max_wall_secs.saturating_sub(elapsed_after))
    };
    state.emit(
        "run",
        Some(run_id),
        None,
        json!({
            "action": "wall_extended",
            "run_id": run_id,
            "added_secs": add_secs,
            "previous_max_wall_secs": prev_max,
            "max_wall_secs": after.max_wall_secs,
            "elapsed_secs": elapsed_after,
            "wall_remaining_secs": remaining,
            "resumed": revive,
            "closed_intents": closed_intents,
            "agents_upgraded": agents_upgraded,
            "warnings": warnings,
        }),
    );

    let mut message = format!("extended wall clock by {}", fmt_wall_secs(add_secs));
    if after.max_wall_secs != prev_max {
        message.push_str(&format!(
            "; run wall budget {} → {}",
            fmt_wall_secs(prev_max),
            fmt_wall_secs(after.max_wall_secs)
        ));
    }
    if let Some(rem) = remaining.as_u64() {
        message.push_str(&format!(" ({} left)", fmt_wall_secs(rem)));
    }
    if revive {
        message.push_str("; run resumed with a fresh planner");
    }
    if !agents_upgraded.is_empty() {
        let moved: u64 = agents_upgraded.iter().map(|u| u["count"].as_u64().unwrap_or(0)).sum();
        message.push_str(&format!(
            "; upgraded {moved} outdated agent(s) to the current cluster version"
        ));
    }
    for w in &warnings {
        message.push_str(&format!(" (note: {w})"));
    }
    Ok(json!({
        "ok": true,
        "run_id": run_id,
        "added_secs": add_secs,
        "previous_max_wall_secs": prev_max,
        "max_wall_secs": after.max_wall_secs,
        "elapsed_secs": elapsed_after,
        "wall_remaining_secs": remaining,
        "resumed": revive,
        "revive_note": revive_note,
        "closed_intents": closed_intents,
        "agents_upgraded": agents_upgraded,
        "status": after.status.as_str(),
        "warnings": warnings,
        "message": message,
    }))
}
