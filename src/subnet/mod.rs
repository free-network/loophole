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

#[cfg(test)]
mod tests;

pub use client::{AgentSummary, HubClient};
pub use hcl::{GeneratedCluster, HclOptions, PromptSet};
pub use sidecar::{Sidecar, SidecarEndpoint};
pub use supervisor::{
    agent_transcript, cancel, decide_approval, extract_final_report, fork, pause, resume,
    resume_active_runs, start_autonomous_run, steer, subnet_status,
};

use crate::state::AppState;
use std::sync::Arc;

pub type App = Arc<AppState>;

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
