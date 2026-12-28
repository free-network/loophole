//! Workbench REST routes for shared code artifacts.
//!
//! Merged into `server::router` via `Router::merge(crate::code_artifacts::http::router())`.
//! Errors are `{"error": "..."}`; HTTP callers are the operator (agent tool calls use
//! [`super::tools`] and record run/agent provenance).
//!
//! Routes:
//!
//! * `GET    /api/code-artifacts?q=&kind=&language=&tag=&asset_id=&asset_version_id=&finding_id=&run_id=&limit=&offset=`
//!   → `{artifacts:[summary], count, total, limit, offset}`
//! * `POST   /api/code-artifacts` `{name, description?, kind?, language?, tags?, asset_id?, asset_version_id?, finding_id?, message?, files:[{path, content?|content_base64?, encoding?}]}` → detail (version 1)
//! * `GET    /api/code-artifacts/{id}?version=N` → detail (`artifact`, `versions`, `version`, `version_info`, `files`, `latest_version`)
//! * `PATCH  /api/code-artifacts/{id}` `{name?, description?, kind?, language?, tags?, asset_id?, asset_version_id?, finding_id?}` → detail
//! * `DELETE /api/code-artifacts/{id}` → `{ok, id, versions_removed, blobs_removed}`
//! * `POST   /api/code-artifacts/{id}/versions` `{base_version?, message?, files:[...], remove_paths?:[path]}` → detail
//! * `GET    /api/code-artifacts/{id}/download` → latest version ZIP attachment
//! * `GET    /api/code-artifacts/{id}/versions/{version}/download` → that version's ZIP attachment
//! * `GET    /api/code-artifacts/{id}/versions/{version}/files/{*path}?download=1` → raw file bytes
//!   (text inline by default; binary and `download=1` as attachments)
//!
//! Limits: 32 MiB request body (16 MiB version as base64 + JSON overhead), 4 MiB/file,
//! 16 MiB/version, 200 files/version, 100 versions/artifact, 500 artifacts, 500 list limit.

use super::store::{self, Actor, AddVersionRequest, ArtifactFilter, CreateArtifactRequest, UpdateArtifactRequest};
use super::MAX_REQUEST_BODY_BYTES;
use crate::state::AppState;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

pub type App = Arc<AppState>;

pub fn router() -> Router<App> {
    Router::new()
        .route("/api/code-artifacts", get(list_artifacts).post(create_artifact))
        .route(
            "/api/code-artifacts/{id}",
            get(get_artifact).patch(update_artifact).delete(delete_artifact),
        )
        .route("/api/code-artifacts/{id}/versions", post(add_version))
        .route("/api/code-artifacts/{id}/download", get(download_latest))
        .route(
            "/api/code-artifacts/{id}/versions/{version}/download",
            get(download_version),
        )
        .route(
            "/api/code-artifacts/{id}/versions/{version}/files/{*path}",
            get(get_file),
        )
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
        Self { status, message: message.into() }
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

fn classify_error(message: &str) -> StatusCode {
    let l = message.to_ascii_lowercase();
    if l.starts_with("unknown ") {
        StatusCode::NOT_FOUND
    } else if l.contains("limit reached") || l.contains("no changes") {
        StatusCode::CONFLICT
    } else if l.contains("could not ") || l.contains("sqlite") || l.contains("database") {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::BAD_REQUEST
    }
}

// ---------------------------------------------------------------------------
// Query helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct ListQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    tag: Option<String>,
    #[serde(default)]
    asset_id: Option<String>,
    #[serde(default)]
    asset_version_id: Option<String>,
    #[serde(default)]
    finding_id: Option<String>,
    #[serde(default)]
    run_id: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    offset: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
struct VersionQuery {
    #[serde(default)]
    version: Option<u32>,
}

fn parse_version(raw: &str) -> Result<u32, ApiError> {
    raw.trim()
        .parse::<u32>()
        .map_err(|_| ApiError::bad(format!("invalid version '{raw}' (expected a positive integer)")))
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn list_artifacts(
    State(state): State<App>,
    Query(q): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    let filter = ArtifactFilter {
        q: q.q,
        kind: q.kind,
        language: q.language,
        tag: q.tag,
        asset_id: q.asset_id,
        asset_version_id: q.asset_version_id,
        finding_id: q.finding_id,
        run_id: q.run_id,
        limit: q.limit,
        offset: q.offset,
    };
    let out = store::list_artifacts(&state, &filter).map_err(ApiError::from_anyhow)?;
    Ok(Json(out))
}

async fn create_artifact(
    State(state): State<App>,
    Json(req): Json<CreateArtifactRequest>,
) -> Result<Json<Value>, ApiError> {
    let out = store::create_artifact(&state, req, &Actor::operator()).map_err(ApiError::from_anyhow)?;
    Ok(Json(out))
}

async fn get_artifact(
    State(state): State<App>,
    Path(id): Path<String>,
    Query(q): Query<VersionQuery>,
) -> Result<Json<Value>, ApiError> {
    let out = store::artifact_detail(&state, &id, q.version).map_err(ApiError::from_anyhow)?;
    Ok(Json(out))
}

async fn update_artifact(
    State(state): State<App>,
    Path(id): Path<String>,
    Json(req): Json<UpdateArtifactRequest>,
) -> Result<Json<Value>, ApiError> {
    let out = store::update_artifact(&state, &id, req).map_err(ApiError::from_anyhow)?;
    Ok(Json(out))
}

async fn delete_artifact(
    State(state): State<App>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let out = store::delete_artifact(&state, &id).map_err(ApiError::from_anyhow)?;
    Ok(Json(out))
}

async fn add_version(
    State(state): State<App>,
    Path(id): Path<String>,
    Json(req): Json<AddVersionRequest>,
) -> Result<Json<Value>, ApiError> {
    let out = store::add_version(&state, &id, req, &Actor::operator()).map_err(ApiError::from_anyhow)?;
    Ok(Json(out))
}

fn attachment_response(
    content_type: &'static str,
    filename: &str,
    bytes: Vec<u8>,
) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    let disposition = format!("attachment; filename=\"{}\"", ascii_header_filename(filename));
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&disposition).unwrap_or(HeaderValue::from_static("attachment")),
    );
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    (headers, bytes).into_response()
}

async fn download_latest(State(state): State<App>, Path(id): Path<String>) -> Result<Response, ApiError> {
    let (filename, bytes) = store::download_zip(&state, &id, None).map_err(ApiError::from_anyhow)?;
    Ok(attachment_response("application/zip", &filename, bytes))
}

async fn download_version(
    State(state): State<App>,
    Path((id, version)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let version = parse_version(&version)?;
    let (filename, bytes) =
        store::download_zip(&state, &id, Some(version)).map_err(ApiError::from_anyhow)?;
    Ok(attachment_response("application/zip", &filename, bytes))
}

async fn get_file(
    State(state): State<App>,
    Path((id, version, path)): Path<(String, String, String)>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    let version = parse_version(&version)?;
    let (ver, manifest, bytes) =
        store::read_file_data(&state, &id, Some(version), &path).map_err(ApiError::from_anyhow)?;
    let download = q
        .get("download")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false);
    let is_text = manifest.encoding == "utf-8";
    let ctype = if is_text { "text/plain; charset=utf-8" } else { "application/octet-stream" };
    let basename = manifest.path.rsplit('/').next().unwrap_or(&manifest.path);
    let as_attachment = download || !is_text;
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    let disp_kind = if as_attachment { "attachment" } else { "inline" };
    let ascii = ascii_header_filename(basename);
    let disposition = if ascii == basename {
        format!("{disp_kind}; filename=\"{ascii}\"")
    } else {
        format!(
            "{disp_kind}; filename=\"{ascii}\"; filename*=UTF-8''{}",
            percent_encode(basename)
        )
    };
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&disposition).unwrap_or(HeaderValue::from_static("inline")),
    );
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(
        "x-code-artifact-version",
        HeaderValue::from_str(&ver.version.to_string()).unwrap_or(HeaderValue::from_static("0")),
    );
    headers.insert(
        "x-code-artifact-blake3",
        HeaderValue::from_str(&manifest.blake3).unwrap_or(HeaderValue::from_static("")),
    );
    Ok((headers, bytes).into_response())
}

// ---------------------------------------------------------------------------
// Header helpers
// ---------------------------------------------------------------------------

fn ascii_header_filename(raw: &str) -> String {
    let base = raw.rsplit('/').next().unwrap_or(raw);
    let cleaned: String = base
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('.');
    if trimmed.is_empty() {
        "file".to_string()
    } else {
        trimmed.to_string()
    }
}

fn percent_encode(raw: &str) -> String {
    let mut out = String::new();
    for b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'.' | b'_' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_filename_helpers_are_safe() {
        assert_eq!(ascii_header_filename("src/Calliope Board.js"), "Calliope_Board.js");
        assert_eq!(ascii_header_filename("../../etc/passwd"), "passwd");
        assert_eq!(ascii_header_filename(""), "file");
        assert_eq!(percent_encode("a b/é.txt"), "a%20b%2F%C3%A9.txt");
    }
}
