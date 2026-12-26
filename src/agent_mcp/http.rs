//! Agent tools HTTP API routes (stub — implemented in M1b).

use crate::state::AppState;
use axum::Router;
use std::sync::Arc;

pub type App = Arc<AppState>;

pub fn router() -> Router<App> {
    Router::new()
}
