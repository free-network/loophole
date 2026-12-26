//! Workbench REST routes for finding retests.
//!
//! Merged into `server::router` by the lead:
//! `.merge(crate::retest::http::router())`. The module is self-contained and does not touch
//! `server/mod.rs`.
//!
//! Routes (JSON; errors are `{"error": "..."}` with the proper status):
//!
//! * `POST /api/findings/{id}/retests` `{mode?, version_id?, deployment_id?, asset_id?,
//!   testnet_id?, notes?}` → `{retest: <retest view>, created: bool}`
//!   — `202` when a new retest was started, `200` when an active retest for the same
//!   finding+mode already existed (the existing row is returned, no duplicate runner);
//!   `404` unknown finding; `400` bad mode/JSON/notes; `created_by = "operator:api"`.
//! * `GET  /api/findings/{id}/retests` → `{finding_id, retests: [view...], count}` (`404`
//!   unknown finding).
//! * `GET  /api/retests?status=&finding_id=&asset_id=&limit=` → `{retests: [view...], count}`
//!   — `limit` default 20 (1..=100), `status` ∈ pending|running|completed|failed|cancelled;
//!   unfiltered queries scan up to 10 000 rows and filter in memory.
//! * `GET  /api/retests/{id}` → retest view (`404` unknown).
//! * `POST /api/retests/{id}/cancel` → `{cancelled: true, retest: <view>}`; `409` when the
//!   retest is already terminal (`{"error":"retest <id> already finished (<status>)"}`);
//!   `404` unknown; `400` other.
//! * `GET  /api/retests/{id}/transcript` → `{retest_id, agent_id, available: bool,
//!   transcript: <hub agent transcript JSON or null>}`; when there is no assigned agent or
//!   the hub/sidecar is unavailable: `available=false`, `transcript=null`, optional `error`
//!   string, still HTTP `200` (`404` only for an unknown retest).
//!
//! A **retest view** is the flat `Retest` row (`id`, `finding_id`, `mode`, `status`,
//! `verdict`, `asset_id`, `version_id`, `deployment_id`, `testnet_id`, `instance_id`,
//! `agent_id`, `run_id`, `summary`, `notes`, `negative_control`, `evidence_ids`, `before`,
//! `after`, `error`, `created_by`, `created_at`, `started_at`, `finished_at`) plus nested
//! `finding` (`{id, code, title, status, severity, run_id}` | null), `asset`
//! (`{id, name, kind, description}` | null), `version` (`{id, label, source, artifact_id,
//! code_hash_hex, code_hash_b58, wasm_len, created_at}` | null), `deployment` (`{id,
//! asset_id, version_id, environment, testnet_id, instance_id, contract_key, params_hex,
//! state_hash, state_len, created_at}` | null) and `transcript` (`{agent_id, available,
//! url}`).
//!
//! Host data paths in error messages are replaced with `<data>`.

use super::runner::{
    cancel_retest, list_retests_view, parse_mode, retest_view, start_retest_created,
    RetestFilters, StartRetestRequest,
};
use crate::model::{RetestMode, RetestStatus};
use crate::state::AppState;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub type App = Arc<AppState>;

/// Retests router; the lead merges this into `server::router`:
/// `.merge(crate::retest::http::router())`.
pub fn router() -> Router<App> {
    Router::new()
        .route(
            "/api/findings/{id}/retests",
            get(list_finding_retests).post(create_retest),
        )
        .route("/api/retests", get(list_retests))
        .route("/api/retests/{id}", get(get_retest))
        .route("/api/retests/{id}/cancel", post(post_cancel_retest))
        .route("/api/retests/{id}/transcript", get(retest_transcript))
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
    fn bad(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }
    fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }
    fn from_anyhow(state: &AppState, e: anyhow::Error) -> Self {
        let message = super::sanitize_error(state, &format!("{e:#}"));
        let status = classify_error(&message);
        Self::new(status, message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

/// Known errors map to 404, terminal-cancel conflicts to 409, everything else to 400.
fn classify_error(message: &str) -> StatusCode {
    let l = message.to_ascii_lowercase();
    if l.starts_with("unknown ") || l.contains("was not found") {
        StatusCode::NOT_FOUND
    } else if l.contains("already finished") {
        StatusCode::CONFLICT
    } else {
        StatusCode::BAD_REQUEST
    }
}

fn trim_opt(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

// ---------------------------------------------------------------------------
// Bodies / queries
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct CreateRetestBody {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    version_id: Option<String>,
    #[serde(default)]
    deployment_id: Option<String>,
    #[serde(default)]
    asset_id: Option<String>,
    #[serde(default)]
    testnet_id: Option<String>,
    #[serde(default)]
    notes: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct ListRetestsQuery {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    finding_id: Option<String>,
    #[serde(default)]
    asset_id: Option<String>,
    #[serde(default)]
    limit: Option<String>,
}

// ---------------------------------------------------------------------------
// POST /api/findings/{id}/retests
// ---------------------------------------------------------------------------

async fn create_retest(
    State(state): State<App>,
    Path(finding_id): Path<String>,
    body: Result<Json<CreateRetestBody>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(body) = body.map_err(|e| {
        ApiError::bad(format!("invalid JSON body: {}", e.body_text()))
    })?;
    let finding_id = finding_id.trim().to_string();
    let finding = state
        .db
        .get_finding(&finding_id)
        .map_err(|e| ApiError::from_anyhow(&state, e))?
        .ok_or_else(|| ApiError::not_found(format!("unknown finding '{finding_id}'")))?;
    let mode = match body.mode.as_deref() {
        None => RetestMode::Fix,
        Some(raw) if raw.trim().is_empty() => RetestMode::Fix,
        Some(raw) => parse_mode(raw).map_err(|e| ApiError::bad(format!("{e:#}")))?,
    };
    let req = StartRetestRequest {
        finding_id: finding.id.clone(),
        mode,
        version_id: trim_opt(body.version_id.as_deref()),
        deployment_id: trim_opt(body.deployment_id.as_deref()),
        asset_id: trim_opt(body.asset_id.as_deref()),
        testnet_id: trim_opt(body.testnet_id.as_deref()),
        notes: body.notes,
        created_by: Some("operator:api".to_string()),
    };
    let (retest, created) = start_retest_created(&state, req)
        .await
        .map_err(|e| ApiError::from_anyhow(&state, e))?;
    let view = retest_view(&state, &retest).map_err(|e| ApiError::from_anyhow(&state, e))?;
    let status = if created {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(json!({"retest": view, "created": created}))).into_response())
}

// ---------------------------------------------------------------------------
// GET /api/findings/{id}/retests
// ---------------------------------------------------------------------------

async fn list_finding_retests(
    State(state): State<App>,
    Path(finding_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let finding_id = finding_id.trim().to_string();
    state
        .db
        .get_finding(&finding_id)
        .map_err(|e| ApiError::from_anyhow(&state, e))?
        .ok_or_else(|| ApiError::not_found(format!("unknown finding '{finding_id}'")))?;
    let filters = RetestFilters {
        finding_id: Some(finding_id.clone()),
        ..Default::default()
    };
    let retests = list_retests_view(&state, &filters)
        .map_err(|e| ApiError::from_anyhow(&state, e))?;
    let count = retests.len();
    Ok(Json(json!({
        "finding_id": finding_id,
        "retests": retests,
        "count": count,
    })))
}

// ---------------------------------------------------------------------------
// GET /api/retests
// ---------------------------------------------------------------------------

async fn list_retests(
    State(state): State<App>,
    query: Result<Query<ListRetestsQuery>, QueryRejection>,
) -> Result<Json<Value>, ApiError> {
    let Query(q) = query.map_err(|e| ApiError::bad(format!("invalid query string: {}", e.body_text())))?;
    let status = match trim_opt(q.status.as_deref()) {
        None => None,
        Some(raw) => Some(raw.parse::<RetestStatus>().map_err(|_| {
            ApiError::bad(format!(
                "invalid status '{raw}' (expected pending, running, completed, failed or cancelled)"
            ))
        })?),
    };
    let limit = match trim_opt(q.limit.as_deref()) {
        None => 20usize,
        Some(raw) => {
            let n: usize = raw.parse().map_err(|_| {
                ApiError::bad(format!(
                    "invalid limit '{raw}' (expected an integer between 1 and 100)"
                ))
            })?;
            if n == 0 || n > 100 {
                return Err(ApiError::bad(format!(
                    "limit must be between 1 and 100 (got {n})"
                )));
            }
            n
        }
    };
    let filters = RetestFilters {
        finding_id: trim_opt(q.finding_id.as_deref()),
        asset_id: trim_opt(q.asset_id.as_deref()),
        status,
        limit: Some(limit),
    };
    let retests = list_retests_view(&state, &filters)
        .map_err(|e| ApiError::from_anyhow(&state, e))?;
    let count = retests.len();
    Ok(Json(json!({"retests": retests, "count": count})))
}

// ---------------------------------------------------------------------------
// GET /api/retests/{id}
// ---------------------------------------------------------------------------

async fn get_retest(State(state): State<App>, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let id = id.trim().to_string();
    let retest = state
        .db
        .get_retest(&id)
        .map_err(|e| ApiError::from_anyhow(&state, e))?
        .ok_or_else(|| ApiError::not_found(format!("unknown retest '{id}'")))?;
    let view = retest_view(&state, &retest).map_err(|e| ApiError::from_anyhow(&state, e))?;
    Ok(Json(view))
}

// ---------------------------------------------------------------------------
// POST /api/retests/{id}/cancel
// ---------------------------------------------------------------------------

async fn post_cancel_retest(
    State(state): State<App>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let id = id.trim().to_string();
    let retest = cancel_retest(&state, &id)
        .await
        .map_err(|e| ApiError::from_anyhow(&state, e))?;
    let view = retest_view(&state, &retest).map_err(|e| ApiError::from_anyhow(&state, e))?;
    Ok(Json(json!({"cancelled": true, "retest": view})))
}

// ---------------------------------------------------------------------------
// GET /api/retests/{id}/transcript
// ---------------------------------------------------------------------------

async fn retest_transcript(
    State(state): State<App>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let id = id.trim().to_string();
    let retest = state
        .db
        .get_retest(&id)
        .map_err(|e| ApiError::from_anyhow(&state, e))?
        .ok_or_else(|| ApiError::not_found(format!("unknown retest '{id}'")))?;
    let agent_id = retest
        .agent_id
        .clone()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let Some(agent_id) = agent_id else {
        return Ok(Json(json!({
            "retest_id": retest.id,
            "agent_id": Value::Null,
            "available": false,
            "transcript": Value::Null,
            "note": "no clean-room agent is assigned to this retest",
        })));
    };
    let unavailable = |state: &AppState, err: String| {
        Json(json!({
            "retest_id": retest.id.clone(),
            "agent_id": agent_id.clone(),
            "available": false,
            "transcript": Value::Null,
            "error": super::sanitize_error(state, &err),
        }))
    };
    match crate::subnet::sidecar::client(&state).await {
        Ok(client) => match client.transcript_value(&agent_id, true).await {
            Ok(transcript) => Ok(Json(json!({
                "retest_id": retest.id,
                "agent_id": agent_id,
                "available": true,
                "transcript": transcript,
            }))),
            Err(e) => Ok(unavailable(&state, format!("{e:#}"))),
        },
        Err(e) => Ok(unavailable(&state, format!("{e:#}"))),
    }
}
