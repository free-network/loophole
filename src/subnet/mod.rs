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
