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
