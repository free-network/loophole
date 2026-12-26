//! Workbench REST routes for the contract-asset system.
//!
//! Merged into `server::router` by the lead (`Router::merge(crate::assets::http::router())`);
//! this module is self-contained and does not touch `server/mod.rs`.
//!
//! Routes (JSON; errors are `{"error": "..."}`):
//!
//! * `GET    /api/assets?kind=&q=&tag=&source=` → `{assets:[summary], count}`
//! * `POST   /api/assets` `{name, kind, description?, tags?, metadata?}` → Asset
//! * `POST   /api/assets/capture` `{asset_id?|name?+kind?, contract_key?|wasm_base64?|wasm_path?|artifact_id?|preset?, node_url?, params_hex?, state_hex?, label?, source?, notes?}` → capture result
//! * `POST   /api/assets/import` `{asset_id?|version_id?|deployment_id?, ...}` → import result
//! * `GET    /api/assets/{id}` → detail
//! * `PATCH  /api/assets/{id}` `{name?, description?, tags?, metadata?}` → Asset
//! * `DELETE /api/assets/{id}?force=1` → `{ok, ...}`
//! * `GET    /api/assets/{id}/versions` → `{versions, count}`
//! * `POST   /api/assets/{id}/versions` `{label?, source?, artifact_id?|preset?|wasm_path?|wasm_base64?, params_hex?, state_hex?, notes?, metadata?}` → AssetVersion
//! * `POST   /api/assets/{id}/links` `{to_asset_id, relation, note?}` → AssetRelation
//! * `DELETE /api/assets/{id}/links/{relation_id}` → `{ok, relation}`
//! * `GET    /api/assets/{id}/deployments` → `{deployments, count}`
//! * `GET    /api/assets/{id}/findings` → `{findings, count}`
//! * `POST   /api/assets/{id}/findings` `{finding_id, version_id?, deployment_id?, role?}` → FindingAsset
//! * `DELETE /api/assets/{id}/findings/{finding_id}` → `{ok, removed}`
//! * `POST   /api/assets/{id}/capture` (same body as capture; asset id from the path)
//! * `POST   /api/assets/{id}/import` `{version_id?, deployment_id?, testnet_id?, params_hex?, state_hex?, name?, all_nodes?, create_testnet?, testnet_name?, gateways?, peers?}` → import result
//! * `GET    /api/assets/{id}/retests` → `{retests, count}`
//!
//! Static `/api/assets/capture` and `/api/assets/import` are registered separately from the
//! `/api/assets/{id}` routes; axum prioritizes static segments, so `capture` is never treated as
//! an asset id.

use super::capture::{self, CaptureRealRequest, ImportToTestnetRequest};
use super::store::{self, AttachFindingLinkRequest, CreateAssetRequest, LinkRequest, UpdateAssetRequest};
use crate::model::Asset;
use crate::state::AppState;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub type App = Arc<AppState>;

/// Request body cap: 16 MiB WASM base64 (~21.4 MiB) + 8 MiB state hex (~16 MiB) + JSON overhead.
pub const MAX_REQUEST_BODY_BYTES: usize = 48 * 1024 * 1024;

/// Assets router; the lead merges this into `server::router`:
/// `.merge(crate::assets::http::router())`.
pub fn router() -> Router<App> {
    Router::new()
        .route("/api/assets", get(list_assets).post(create_asset))
        // Static routes are distinct from `/api/assets/{id}` (axum matches static segments first).
        .route("/api/assets/capture", post(capture_real))
        .route("/api/assets/import", post(import_asset_any))
        .route(
            "/api/assets/{id}",
            get(get_asset).patch(update_asset).delete(delete_asset),
        )
        .route("/api/assets/{id}/versions", get(list_versions).post(add_version))
        .route("/api/assets/{id}/links", post(add_link))
        .route("/api/assets/{id}/links/{relation_id}", delete(remove_link))
        .route("/api/assets/{id}/deployments", get(list_deployments))
        .route(
            "/api/assets/{id}/findings",
            get(list_findings).post(attach_finding),
        )
        .route(
            "/api/assets/{id}/findings/{finding_id}",
            delete(detach_finding),
        )
        .route("/api/assets/{id}/capture", post(capture_real_for_asset))
        .route("/api/assets/{id}/import", post(import_asset))
        .route("/api/assets/{id}/retests", get(list_retests))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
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
    fn from_anyhow(e: anyhow::Error) -> Self {
        let message = format!("{e:#}");
        Self::new(classify_error(&message), message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

/// Map store/capture error text onto an HTTP status. Lookup failures → 404, conflicts/limits →
/// 409, node/WS failures → 502, everything else (validation) → 400.
fn classify_error(message: &str) -> StatusCode {
    let l = message.to_ascii_lowercase();
    if l.starts_with("unknown ") || l.contains("not found on node") {
        StatusCode::NOT_FOUND
    } else if l.contains("not live")
        || l.contains("limit reached")
        || l.contains("cannot be deleted")
        || l.contains("still in use")
    {
        StatusCode::CONFLICT
    } else if l.contains("timeout")
        || l.contains("connect")
        || l.contains("websocket")
        || l.contains("failed to") && l.contains("node")
        || l.contains("read-only capture")
    {
        StatusCode::BAD_GATEWAY
    } else {
        StatusCode::BAD_REQUEST
    }
}

fn to_json<T: serde::Serialize>(v: T) -> Result<Json<Value>, ApiError> {
    serde_json::to_value(v)
        .map(Json)
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, format!("encode response: {e}")))
}

fn ensure_asset(state: &AppState, id: &str) -> Result<Asset, ApiError> {
    state
        .db
        .get_asset(id.trim())
        .map_err(ApiError::from_anyhow)?
        .ok_or_else(|| ApiError::not_found(format!("unknown asset '{id}'")))
}

// ---------------------------------------------------------------------------
// Query/body helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct ListQuery {
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    tag: Option<String>,
    #[serde(default)]
    source: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct DeleteQuery {
    #[serde(default)]
    force: Option<String>,
}

fn parse_force(raw: Option<&str>) -> Result<bool, ApiError> {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("0") | Some("false") | Some("no") | Some("off") => Ok(false),
        Some("1") | Some("true") | Some("yes") | Some("on") => Ok(true),
        Some(other) => Err(ApiError::bad(format!(
            "invalid force value '{other}' (use 1 or true)"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Asset CRUD
// ---------------------------------------------------------------------------

async fn list_assets(
    State(state): State<App>,
    Query(q): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    let out = store::list_assets_view_filtered(
        &state,
        q.kind.as_deref(),
        q.q.as_deref(),
        q.tag.as_deref(),
        q.source.as_deref(),
    )
    .map_err(ApiError::from_anyhow)?;
    Ok(Json(out))
}

async fn create_asset(
    State(state): State<App>,
    Json(req): Json<CreateAssetRequest>,
) -> Result<Json<Value>, ApiError> {
    let asset = store::create_asset(&state, req).map_err(ApiError::from_anyhow)?;
    to_json(asset)
}

async fn get_asset(
    State(state): State<App>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let detail = store::asset_detail(&state, &id).map_err(ApiError::from_anyhow)?;
    Ok(Json(detail))
}

async fn update_asset(
    State(state): State<App>,
    Path(id): Path<String>,
    Json(req): Json<UpdateAssetRequest>,
) -> Result<Json<Value>, ApiError> {
    let asset = store::update_asset(&state, &id, req).map_err(ApiError::from_anyhow)?;
    to_json(asset)
}

async fn delete_asset(
    State(state): State<App>,
    Path(id): Path<String>,
    Query(q): Query<DeleteQuery>,
) -> Result<Json<Value>, ApiError> {
    let force = parse_force(q.force.as_deref())?;
    let out = store::delete_asset(&state, &id, force).map_err(ApiError::from_anyhow)?;
    Ok(Json(out))
}

// ---------------------------------------------------------------------------
// Versions
// ---------------------------------------------------------------------------

async fn list_versions(
    State(state): State<App>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let asset = ensure_asset(&state, &id)?;
    let versions = state
        .db
        .list_asset_versions(&asset.id)
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(json!({"versions": versions, "count": versions.len()})))
}

async fn add_version(
    State(state): State<App>,
    Path(id): Path<String>,
    Json(req): Json<store::AddVersionRequest>,
) -> Result<Json<Value>, ApiError> {
    ensure_asset(&state, &id)?;
    let version = store::add_version(&state, &id, req).map_err(ApiError::from_anyhow)?;
    to_json(version)
}

// ---------------------------------------------------------------------------
// Relations
// ---------------------------------------------------------------------------

async fn add_link(
    State(state): State<App>,
    Path(id): Path<String>,
    Json(req): Json<LinkRequest>,
) -> Result<Json<Value>, ApiError> {
    ensure_asset(&state, &id)?;
    if let Some(from) = req
        .from_asset_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if from != id.trim() {
            return Err(ApiError::bad(format!(
                "body from_asset_id '{from}' does not match path asset '{id}'"
            )));
        }
    }
    let rel = store::add_relation(&state, &id, req).map_err(ApiError::from_anyhow)?;
    to_json(rel)
}

async fn remove_link(
    State(state): State<App>,
    Path((id, relation_id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let rel = store::remove_relation(&state, Some(&id), &relation_id)
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(json!({"ok": true, "relation_id": rel.id, "relation": rel})))
}

// ---------------------------------------------------------------------------
// Deployments / findings / retests
// ---------------------------------------------------------------------------

async fn list_deployments(
    State(state): State<App>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let asset = ensure_asset(&state, &id)?;
    let deployments = state
        .db
        .list_asset_deployments(&asset.id)
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(
        json!({"deployments": deployments, "count": deployments.len()}),
    ))
}

async fn list_findings(
    State(state): State<App>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let findings = store::asset_findings_view(&state, &id).map_err(ApiError::from_anyhow)?;
    Ok(Json(json!({"findings": findings, "count": findings.len()})))
}

async fn attach_finding(
    State(state): State<App>,
    Path(id): Path<String>,
    Json(req): Json<AttachFindingLinkRequest>,
) -> Result<Json<Value>, ApiError> {
    let link = store::attach_finding(
        &state,
        &req.finding_id,
        &id,
        req.version_id.as_deref(),
        req.deployment_id.as_deref(),
        req.role.as_deref(),
    )
    .map_err(ApiError::from_anyhow)?;
    to_json(link)
}

async fn detach_finding(
    State(state): State<App>,
    Path((id, finding_id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let removed = store::detach_finding(&state, &id, &finding_id).map_err(ApiError::from_anyhow)?;
    Ok(Json(json!({"ok": true, "removed": removed})))
}

async fn list_retests(
    State(state): State<App>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let asset = ensure_asset(&state, &id)?;
    let retests = state
        .db
        .list_retests_for_asset(&asset.id)
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(json!({"retests": retests, "count": retests.len()})))
}

// ---------------------------------------------------------------------------
// Capture / import
// ---------------------------------------------------------------------------

async fn capture_real(
    State(state): State<App>,
    Json(req): Json<CaptureRealRequest>,
) -> Result<Json<Value>, ApiError> {
    let out = capture::capture_real(&state, req)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(out))
}

async fn capture_real_for_asset(
    State(state): State<App>,
    Path(id): Path<String>,
    Json(mut req): Json<CaptureRealRequest>,
) -> Result<Json<Value>, ApiError> {
    let id = id.trim().to_string();
    if let Some(body_id) = req
        .asset_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if body_id != id {
            return Err(ApiError::bad(format!(
                "body asset_id '{body_id}' does not match path asset '{id}'"
            )));
        }
    }
    req.asset_id = Some(id);
    let out = capture::capture_real(&state, req)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(out))
}

async fn import_asset_any(
    State(state): State<App>,
    Json(req): Json<ImportToTestnetRequest>,
) -> Result<Json<Value>, ApiError> {
    let out = capture::import_to_testnet(&state, req)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(out))
}

async fn import_asset(
    State(state): State<App>,
    Path(id): Path<String>,
    Json(mut req): Json<ImportToTestnetRequest>,
) -> Result<Json<Value>, ApiError> {
    let id = id.trim().to_string();
    if let Some(body_id) = req
        .asset_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if body_id != id {
            return Err(ApiError::bad(format!(
                "body asset_id '{body_id}' does not match path asset '{id}'"
            )));
        }
    }
    req.asset_id = Some(id);
    let out = capture::import_to_testnet(&state, req)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(out))
}
