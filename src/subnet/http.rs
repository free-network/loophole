//! Workbench HTTP routes owned by the subnet integration:
//!
//! * `POST /api/agent-hooks/pre-tool` — the hub's `loophole-policy` pre-tool
//!   hook endpoint (bearer `config.agent_hook_token`; body `{hook, point,
//!   agent:{id,type,tenant}, input:{tool,args,call_id,reason}}`; returns the
//!   hub's `Outcome` JSON `{decision: "allow"|"deny"|"ask", reason?, args?}`);
//! * `GET  /api/runs/{id}/approvals` — approvals (pending + decided + audit
//!   records) for an autonomous run;
//! * `POST /api/runs/{id}/approvals/{approval_id}` — operator decision
//!   `{approved, note?}`: forwards to the hub (`approve`) and records it.
//!
//! `GET /api/subnet/status` lives in `server::router` and calls
//! [`supervisor::subnet_status`]; it is intentionally not registered here
//! (axum panics on overlapping routes merged from two routers).

use super::policy::{self, HookRequest, Outcome};
use super::supervisor;
use crate::state::AppState;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub type App = Arc<AppState>;

/// Maximum request body for `POST /api/agent-hooks/pre-tool`. The hub forwards
/// the full tool arguments to the policy hook, so this route sees every agent
/// tool payload (including inline code-artifact uploads up to ~21.4 MiB base64).
/// Without an explicit limit axum's 2 MiB default rejects large tool arguments
/// before they can reach `/api/agent/tool`.
pub const MAX_HOOK_BODY_BYTES: usize = 32 * 1024 * 1024;

pub fn router() -> Router<App> {
    Router::new()
        .route(
            "/api/agent-hooks/pre-tool",
            post(pre_tool_hook).layer(DefaultBodyLimit::max(MAX_HOOK_BODY_BYTES)),
        )
        .route("/api/runs/{id}/approvals", get(list_approvals))
        .route("/api/runs/{id}/approvals/{approval_id}", post(decide_approval))
}

/// Small JSON error response (`{"error": "..."}`) for these routes.
struct HttpError {
    status: StatusCode,
    message: String,
}

impl HttpError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
    fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }
    fn bad(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }
    fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, message)
    }
    fn bad_gateway(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_GATEWAY, message)
    }
}

impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

impl From<anyhow::Error> for HttpError {
    fn from(e: anyhow::Error) -> Self {
        Self::internal(format!("{e:#}"))
    }
}

/// Constant-time byte comparison for bearer tokens.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .map(str::trim)?;
    (!token.is_empty()).then_some(token)
}

fn token_ok(headers: &HeaderMap, expected: &str) -> bool {
    match (bearer(headers), expected.is_empty()) {
        (Some(t), false) => ct_eq(t.as_bytes(), expected.as_bytes()),
        _ => false,
    }
}

/// `POST /api/agent-hooks/pre-tool`: bearer-authenticated policy decision.
async fn pre_tool_hook(State(state): State<App>, headers: HeaderMap, Json(req): Json<HookRequest>) -> Response {
    if !token_ok(&headers, &state.config.agent_hook_token) {
        return HttpError::new(StatusCode::UNAUTHORIZED, "invalid or missing hook bearer token").into_response();
    }
    if req.point != "pre_tool" {
        // This endpoint implements the pre_tool hook only; never block an
        // unexpected point on a misconfiguration.
        return Json(Outcome::allow()).into_response();
    }
    let outcome = match policy::resolve_agent(&state, &req.agent) {
        Ok((run, role)) => {
            let out = policy::evaluate(
                &state,
                &run,
                role,
                &req.agent.id,
                &req.input.tool,
                &req.input.args,
            );
            if let Err(e) = policy::audit_outcome(
                &state,
                &run,
                &req.agent.id,
                &req.input.tool,
                req.input.call_id.as_deref(),
                &req.input.args,
                &out,
            ) {
                tracing::warn!(run = %run.id, tool = %req.input.tool, error = %format!("{e:#}"), "policy audit write failed");
            }
            out
        }
        Err(reason) => {
            // Unknown/cross-tenant/spoofed caller: deny. If a run can still be
            // resolved from the tenant, audit the denial.
            let out = Outcome::deny(reason.clone());
            if let Some(t) = req.agent.tenant.as_deref() {
                if let Ok(Some(run)) = state.db.get_run(t) {
                    if run.kind == crate::model::RunKind::Autonomous {
                        let _ = policy::audit_outcome(
                            &state,
                            &run,
                            &req.agent.id,
                            &req.input.tool,
                            req.input.call_id.as_deref(),
                            &req.input.args,
                            &out,
                        );
                    }
                }
            }
            out
        }
    };
    Json(outcome).into_response()
}

/// `GET /api/runs/{id}/approvals`: all approval/audit rows for the run.
async fn list_approvals(State(state): State<App>, Path(id): Path<String>) -> Result<Json<Value>, HttpError> {
    let run = state
        .db
        .get_run(&id)
        .map_err(|e| HttpError::internal(format!("{e:#}")))?
        .ok_or_else(|| HttpError::not_found(format!("unknown run {id}")))?;
    let approvals = state
        .db
        .list_approvals(&id)
        .map_err(|e| HttpError::internal(format!("{e:#}")))?;
    Ok(Json(json!({
        "run_id": run.id,
        "approvals": approvals,
    })))
}

#[derive(Debug, Deserialize)]
struct ApprovalBody {
    approved: bool,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

/// `POST /api/runs/{id}/approvals/{approval_id}`: operator approve/deny.
async fn decide_approval(
    State(state): State<App>,
    Path((id, approval_id)): Path<(String, String)>,
    Json(body): Json<ApprovalBody>,
) -> Result<Json<Value>, HttpError> {
    state
        .db
        .get_run(&id)
        .map_err(|e| HttpError::internal(format!("{e:#}")))?
        .ok_or_else(|| HttpError::not_found(format!("unknown run {id}")))?;
    let existing = state
        .db
        .get_approval(&approval_id)
        .map_err(|e| HttpError::internal(format!("{e:#}")))?
        .ok_or_else(|| HttpError::not_found(format!("unknown approval {approval_id}")))?;
    if existing.run_id != id {
        return Err(HttpError::not_found(format!(
            "approval {approval_id} does not belong to run {id}"
        )));
    }
    let note = body.note.as_deref().or(body.reason.as_deref());
    let updated = supervisor::decide_approval(&state, &id, &approval_id, body.approved, note)
        .await
        .map_err(|e| {
            let msg = format!("{e:#}");
            if msg.contains("already") || msg.contains("unknown") || msg.contains("does not belong") {
                HttpError::bad(msg)
            } else {
                HttpError::bad_gateway(msg)
            }
        })?;
    Ok(Json(json!({
        "run_id": updated.run_id,
        "approval": updated,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_token_auth_helpers() {
        let mut h = HeaderMap::new();
        assert!(!token_ok(&h, "secret"));
        h.insert(header::AUTHORIZATION, "Bearer secret".parse().unwrap());
        assert!(token_ok(&h, "secret"));
        assert!(!token_ok(&h, "other"));
        assert!(!token_ok(&h, ""));
        h.insert(header::AUTHORIZATION, "secret".parse().unwrap());
        assert!(!token_ok(&h, "secret"));
        let mut h2 = HeaderMap::new();
        h2.insert(header::AUTHORIZATION, "Bearer  secret ".parse().unwrap());
        assert!(token_ok(&h2, "secret"));
        assert_eq!(bearer(&h2), Some("secret"));
    }

    #[test]
    fn ct_eq_compares_bytes() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(ct_eq(b"", b""));
    }
}
