//! subagent-net sidecar manager, generated cluster HCL, hub client and run
//! supervisor (stub — implemented in M2).

use crate::state::AppState;
use axum::Router;
use std::sync::Arc;

pub type App = Arc<AppState>;

/// Handle to the managed `subnet dev` sidecar (replaced in M2).
#[derive(Debug, Default)]
pub struct Sidecar;

pub mod http {
    use super::*;

    pub fn router() -> Router<App> {
        Router::new()
    }
}

/// Ensure the `subnet dev` sidecar is running with the generated cluster HCL.
/// Non-fatal at boot: autonomous runs fail closed if it is unavailable.
pub async fn ensure_started(_state: &Arc<AppState>) {}

// --- M3 wiring interface (lead calls these from pipeline/server; m2 replaces
// these temporary stubs with the real implementations). ---

/// Start (or reattach) the supervisor for an autonomous run. Idempotent per run.
pub async fn start_autonomous_run(_state: &Arc<AppState>, run_id: &str) -> anyhow::Result<()> {
    anyhow::bail!("autonomous supervisor for run {run_id} is not implemented yet")
}

/// Fork an autonomous run (v1): new run copying goals/constraints/open facts and
/// workspace, with a fresh planner tree. Persisted, not started.
pub async fn fork(_state: &Arc<AppState>, run_id: &str) -> anyhow::Result<crate::model::Run> {
    anyhow::bail!("autonomous fork for run {run_id} is not implemented yet")
}

pub async fn pause(_state: &Arc<AppState>, run_id: &str, _mode: &str) -> anyhow::Result<String> {
    anyhow::bail!("autonomous pause for run {run_id} is not implemented yet")
}
pub async fn resume(_state: &Arc<AppState>, run_id: &str) -> anyhow::Result<String> {
    anyhow::bail!("autonomous resume for run {run_id} is not implemented yet")
}
pub async fn cancel(_state: &Arc<AppState>, run_id: &str) -> anyhow::Result<String> {
    anyhow::bail!("autonomous cancel for run {run_id} is not implemented yet")
}
pub async fn steer(_state: &Arc<AppState>, run_id: &str, _message: &str, _agent_id: Option<&str>) -> anyhow::Result<String> {
    anyhow::bail!("autonomous steer for run {run_id} is not implemented yet")
}
pub async fn decide_approval(_state: &Arc<AppState>, run_id: &str, approval_id: &str, _approved: bool, _note: Option<&str>) -> anyhow::Result<crate::model::Approval> {
    anyhow::bail!("approval decision for run {run_id}/{approval_id} is not implemented yet")
}
pub async fn agent_transcript(_state: &Arc<AppState>, agent_id: &str) -> anyhow::Result<serde_json::Value> {
    anyhow::bail!("agent transcript for {agent_id} is not implemented yet")
}
pub async fn subnet_status(_state: &Arc<AppState>) -> serde_json::Value {
    serde_json::json!({"implemented": false})
}
