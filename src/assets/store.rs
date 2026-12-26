//! Contract-asset store: seeding, CRUD, relations, versions, finding links and scoped views.
//!
//! Asset bytes live under `<data_dir>/contract-assets/<asset_id>/<version_id>/`
//! (`contract.wasm`, optional `state.bin`); DB rows refer to those files by relative name only,
//! so API/MCP responses never leak host paths.

use super::ASSET_STORE_DIR;
use crate::freenet::contracts::{load_artifact_parts, resolve_artifact};
use crate::freenet::ws::blake3_hex;
use crate::keys;
use crate::model::*;
use crate::state::AppState;
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

// ---------------------------------------------------------------------------
// Limits and vocabularies
// ---------------------------------------------------------------------------

/// States up to this size are stored inline as hex on the version; larger states are written
/// to `state.bin` and referenced via `metadata.state_file`.
pub const STATE_INLINE_MAX: usize = 4096;
/// Maximum accepted WASM size for a version (uploaded, preset or captured).
pub const MAX_VERSION_WASM_BYTES: usize = 16 * 1024 * 1024;
/// Maximum accepted state size for a version.
pub const MAX_VERSION_STATE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum accepted parameters size for a version.
pub const MAX_VERSION_PARAMS_BYTES: usize = 1024 * 1024;
/// Maximum accepted asset description length (characters).
pub const MAX_ASSET_DESCRIPTION_CHARS: usize = 4000;
/// Maximum serialized `metadata` size (bytes).
pub const MAX_METADATA_BYTES: usize = 64 * 1024;

/// Allowed `AssetRelation.relation` values.
pub const RELATIONS: &[&str] = &["uses", "references", "depends_on", "part_of", "related"];
/// Allowed `AssetVersion.source` values.
pub const ASSET_SOURCES: &[&str] = &["preset", "lab", "reconstructed", "real_world", "fixed", "uploaded"];
/// Allowed `FindingAsset.role` values.
pub const FINDING_ROLES: &[&str] = &["affected", "fixed", "related"];

// ---------------------------------------------------------------------------
// Request shapes
// ---------------------------------------------------------------------------

/// `POST /api/assets` / `asset_register` body.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CreateAssetRequest {
    #[serde(default)]
    pub name: String,
    /// `app` | `utility` | `blob` (validated; required).
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub metadata: Option<Value>,
}

/// `PATCH /api/assets/:id` / `asset_update` body. Absent fields keep their current value.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct UpdateAssetRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub metadata: Option<Value>,
}

/// `POST /api/assets/:id/versions` / `asset_version_add` body.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AddVersionRequest {
    #[serde(default)]
    pub label: Option<String>,
    /// preset | lab | reconstructed | real_world | fixed | uploaded
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub artifact_id: Option<String>,
    /// Artifact id or preset-kind alias (same resolution as `register_contract`).
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub wasm_path: Option<String>,
    #[serde(default)]
    pub wasm_base64: Option<String>,
    #[serde(default)]
    pub params_hex: Option<String>,
    #[serde(default)]
    pub state_hex: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub metadata: Option<Value>,
}

/// `POST /api/assets/:id/links` / `asset_link` body.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct LinkRequest {
    #[serde(default)]
    pub from_asset_id: Option<String>,
    #[serde(default)]
    pub to_asset_id: String,
    #[serde(default)]
    pub relation: String,
    #[serde(default)]
    pub note: Option<String>,
}

/// `POST /api/assets/:id/findings` / `asset_link_finding` body (asset id is in the path/args).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AttachFindingLinkRequest {
    #[serde(default)]
    pub finding_id: String,
    #[serde(default)]
    pub version_id: Option<String>,
    #[serde(default)]
    pub deployment_id: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
}

// ---------------------------------------------------------------------------
// Small validation / decoding helpers
// ---------------------------------------------------------------------------

pub(crate) fn opt_trim(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

pub(crate) fn trim_opt(v: Option<&str>) -> Option<&str> {
    v.map(str::trim).filter(|s| !s.is_empty())
}

/// Parse an asset kind (`app` | `utility` | `blob`).
pub fn parse_asset_kind(raw: &str) -> Result<AssetKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "app" => Ok(AssetKind::App),
        "utility" => Ok(AssetKind::Utility),
        "blob" => Ok(AssetKind::Blob),
        other => bail!("invalid asset kind '{other}' (expected app, utility or blob)"),
    }
}

/// Map a known contract-family artifact kind to the asset kind it belongs to.
pub fn artifact_kind_to_asset_kind(kind: &str) -> Option<AssetKind> {
    match kind.trim().to_ascii_lowercase().as_str() {
        "calliope_web" => Some(AssetKind::App),
        "calliope_board" | "calliope_thread" | "radica_feed" | "radica_log" => {
            Some(AssetKind::Utility)
        }
        "freepic_blob" | "radica_media" => Some(AssetKind::Blob),
        _ => None,
    }
}

/// Decode a bounded, validated hex field (`0x` prefix and whitespace tolerated); returns bytes.
pub(crate) fn decode_hex_max(label: &str, raw: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let s = raw.trim();
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if s.is_empty() {
        return Ok(Vec::new());
    }
    if s.len() % 2 != 0 {
        bail!("invalid {label}: odd number of hex digits");
    }
    if s.len() / 2 > max_bytes {
        bail!("{label} too large ({} bytes; max {max_bytes})", s.len() / 2);
    }
    hex::decode(&s).map_err(|e| anyhow!("invalid {label}: {e}"))
}

/// Decode a bounded base64 blob (whitespace tolerated).
pub(crate) fn decode_base64_max(label: &str, raw: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let cleaned: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    let est = cleaned.len() / 4 * 3;
    if est > max_bytes + 3 {
        bail!(
            "{label} too large ({} encoded chars; max {max_bytes} bytes)",
            cleaned.len()
        );
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(cleaned.as_bytes())
        .map_err(|e| anyhow!("invalid {label}: {e}"))?;
    if bytes.len() > max_bytes {
        bail!("{label} too large ({} bytes; max {max_bytes})", bytes.len());
    }
    Ok(bytes)
}

/// Read a file after bounding its size (avoids loading huge paths into memory).
pub(crate) fn read_file_max(label: &str, path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let meta = std::fs::metadata(path).with_context(|| format!("read {label}"))?;
    if !meta.is_file() {
        bail!("{label} is not a regular file");
    }
    if meta.len() > max_bytes as u64 {
        bail!("{label} too large ({} bytes; max {max_bytes})", meta.len());
    }
    std::fs::read(path).with_context(|| format!("read {label}"))
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(crate) fn valid_source(raw: Option<&str>, default: &str) -> Result<String> {
    let s = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default)
        .to_ascii_lowercase();
    if !ASSET_SOURCES.contains(&s.as_str()) {
        bail!(
            "invalid version source '{s}' (expected one of: {})",
            ASSET_SOURCES.join(", ")
        );
    }
    Ok(s)
}

fn validate_name(raw: &str) -> Result<String> {
    let name = raw.trim();
    if name.is_empty() {
        bail!("asset name is required");
    }
    if name.chars().count() > 160 {
        bail!("asset name is too long (max 160 chars)");
    }
    if name.chars().any(|c| c.is_control()) {
        bail!("asset name must not contain control characters");
    }
    Ok(name.to_string())
}

fn validate_description(raw: Option<&str>) -> Result<String> {
    let description = raw.unwrap_or("").trim().to_string();
    if description.chars().count() > MAX_ASSET_DESCRIPTION_CHARS {
        bail!("asset description is too long (max {MAX_ASSET_DESCRIPTION_CHARS} chars)");
    }
    Ok(description)
}

fn validate_tags(raw: &[String]) -> Result<Vec<String>> {
    if raw.len() > 32 {
        bail!("too many tags (max 32)");
    }
    let mut out: Vec<String> = Vec::new();
    for t in raw {
        let t = t.trim();
        if t.is_empty() {
            continue;
        }
        if t.chars().count() > 64 {
            bail!("tag too long (max 64 chars)");
        }
        if t.chars().any(|c| c.is_control()) {
            bail!("tag must not contain control characters");
        }
        if !out.iter().any(|x| x.eq_ignore_ascii_case(t)) {
            out.push(t.to_string());
        }
    }
    Ok(out)
}

fn validate_metadata(m: Option<Value>) -> Result<Value> {
    match m {
        None | Some(Value::Null) => Ok(json!({})),
        Some(v @ Value::Object(_)) => {
            let size = serde_json::to_string(&v).map(|s| s.len()).unwrap_or(0);
            if size > MAX_METADATA_BYTES {
                bail!("metadata too large ({size} bytes; max {MAX_METADATA_BYTES})");
            }
            Ok(v)
        }
        Some(_) => bail!("metadata must be a JSON object"),
    }
}

fn validate_notes(raw: Option<&str>) -> Result<String> {
    let notes = raw.unwrap_or("").trim().to_string();
    if notes.chars().count() > 4000 {
        bail!("notes too long (max 4000 chars)");
    }
    Ok(notes)
}

// ---------------------------------------------------------------------------
// Store paths
// ---------------------------------------------------------------------------

fn safe_component<'a>(raw: &'a str, what: &str) -> Result<&'a str> {
    let s = raw.trim();
    if s.is_empty()
        || s == "."
        || s == ".."
        || s.contains('/')
        || s.contains('\\')
        || s.contains('\0')
    {
        bail!("invalid {what} '{raw}'");
    }
    Ok(s)
}

/// Validate a relative file reference stored in version metadata (no absolute paths or `..`).
fn safe_relative_file(raw: &str) -> Result<PathBuf> {
    let raw = raw.trim();
    if raw.is_empty() {
        bail!("empty asset file reference");
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        bail!("asset file reference must be relative");
    }
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(part) => out.push(part),
            _ => bail!("asset file reference must not contain '..' or prefixes"),
        }
    }
    if out.as_os_str().is_empty() {
        bail!("empty asset file reference");
    }
    Ok(out)
}

/// Root of the asset store (`<data_dir>/contract-assets`).
pub fn assets_root(state: &AppState) -> PathBuf {
    state.config.data_dir.join(ASSET_STORE_DIR)
}

/// Directory for one asset (`<data_dir>/contract-assets/<asset_id>`).
pub fn asset_store_dir(state: &AppState, asset_id: &str) -> Result<PathBuf> {
    Ok(assets_root(state).join(safe_component(asset_id, "asset id")?))
}

/// Directory for one asset version (`<data_dir>/contract-assets/<asset_id>/<version_id>`).
pub fn version_store_dir(state: &AppState, asset_id: &str, version_id: &str) -> Result<PathBuf> {
    Ok(asset_store_dir(state, asset_id)?.join(safe_component(version_id, "version id")?))
}

fn version_relative_file(state: &AppState, version: &AssetVersion, rel: &str) -> Result<PathBuf> {
    Ok(version_store_dir(state, &version.asset_id, &version.id)?.join(safe_relative_file(rel)?))
}

/// Path to the stored WASM file for a version (metadata `wasm_file`, default `contract.wasm`).
pub fn version_wasm_path(state: &AppState, version: &AssetVersion) -> Result<PathBuf> {
    let rel = version
        .metadata
        .get("wasm_file")
        .and_then(Value::as_str)
        .unwrap_or("contract.wasm");
    let p = version_relative_file(state, version, rel)?;
    if !p.is_file() {
        bail!(
            "stored wasm for version '{}' is missing from the asset store",
            version.id
        );
    }
    Ok(p)
}

/// Read a version's WASM bytes and verify them against the recorded code hash.
pub fn version_wasm_bytes(state: &AppState, version: &AssetVersion) -> Result<Vec<u8>> {
    let path = version_wasm_path(state, version)?;
    let wasm = read_file_max("stored wasm", &path, MAX_VERSION_WASM_BYTES)?;
    let actual = blake3_hex(&wasm);
    if !version.code_hash_hex.is_empty() && actual != version.code_hash_hex {
        bail!(
            "stored wasm for version '{}' does not match its recorded code hash (expected {}, got {})",
            version.id,
            version.code_hash_hex,
            actual
        );
    }
    Ok(wasm)
}

/// Resolve a version's default/captured state bytes.
///
/// Order: inline `default_state_hex` (if present, even when empty) → `metadata.state_file` →
/// `<version dir>/state.bin` → `None`.
pub fn version_state_bytes(state: &AppState, version: &AssetVersion) -> Result<Option<Vec<u8>>> {
    if let Some(h) = &version.default_state_hex {
        let bytes = decode_hex_max("default_state_hex", h, MAX_VERSION_STATE_BYTES)?;
        return Ok(Some(bytes));
    }
    if let Some(rel) = version.metadata.get("state_file").and_then(Value::as_str) {
        let p = version_relative_file(state, version, rel)?;
        if p.is_file() {
            return Ok(Some(read_file_max("stored state", &p, MAX_VERSION_STATE_BYTES)?));
        }
    }
    let fallback = version_store_dir(state, &version.asset_id, &version.id)?.join("state.bin");
    if fallback.is_file() {
        return Ok(Some(read_file_max("stored state", &fallback, MAX_VERSION_STATE_BYTES)?));
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// Lookup helpers
// ---------------------------------------------------------------------------

fn require_asset(state: &AppState, asset_id: &str) -> Result<Asset> {
    let id = asset_id.trim();
    if id.is_empty() {
        bail!("asset id is required");
    }
    state
        .db
        .get_asset(id)?
        .ok_or_else(|| anyhow!("unknown asset '{id}'"))
}

fn require_version(state: &AppState, version_id: &str) -> Result<AssetVersion> {
    let id = version_id.trim();
    if id.is_empty() {
        bail!("version id is required");
    }
    state
        .db
        .get_asset_version(id)?
        .ok_or_else(|| anyhow!("unknown asset version '{id}'"))
}

fn require_deployment(state: &AppState, deployment_id: &str) -> Result<AssetDeployment> {
    let id = deployment_id.trim();
    if id.is_empty() {
        bail!("deployment id is required");
    }
    state
        .db
        .get_asset_deployment(id)?
        .ok_or_else(|| anyhow!("unknown asset deployment '{id}'"))
}

/// The most relevant existing deployment for a version/asset (used as a params/state fallback
/// and as the default deployment when importing without an explicit one). Prefers an exact
/// version match over asset-level deployments and a real-world capture over lab deployments,
/// then the most recent.
pub fn default_deployment_for(
    state: &AppState,
    asset_id: &str,
    version_id: &str,
) -> Result<Option<AssetDeployment>> {
    let deps = state.db.list_asset_deployments(asset_id)?;
    let exact: Vec<&AssetDeployment> = deps
        .iter()
        .filter(|d| d.version_id.as_deref() == Some(version_id))
        .collect();
    let pool: Vec<&AssetDeployment> = if exact.is_empty() {
        deps.iter().filter(|d| d.version_id.is_none()).collect()
    } else {
        exact
    };
    Ok(pool
        .iter()
        .rev()
        .find(|d| d.environment == "real")
        .or_else(|| pool.last())
        .map(|d| (*d).clone()))
}

// ---------------------------------------------------------------------------
// Graph projection helpers (global asset nodes / typed relation edges)
// ---------------------------------------------------------------------------

fn sync_asset_node(state: &AppState, asset: &Asset) -> Result<()> {
    state.ensure_graph_node(
        &format!("asset:{}", asset.id),
        None,
        "asset",
        &asset.name,
        json!({
            "asset_id": asset.id,
            "kind": asset.kind,
            "tags": asset.tags,
            "description": asset.description,
        }),
    )
}

fn sync_relation_edge(state: &AppState, r: &AssetRelation) -> Result<()> {
    if let Some(a) = state.db.get_asset(&r.from_asset_id)? {
        sync_asset_node(state, &a)?;
    }
    if let Some(a) = state.db.get_asset(&r.to_asset_id)? {
        sync_asset_node(state, &a)?;
    }
    state.add_graph_edge(
        None,
        &format!("asset:{}", r.from_asset_id),
        &format!("asset:{}", r.to_asset_id),
        &r.relation,
    )
}

/// Idempotently project every asset, typed relation and deployment link into the graph.
///
/// Asset nodes use the id `asset:<asset_id>` (global, `run_id = None`); relations become edges
/// `asset:<from> -[relation]-> asset:<to>`. Lab deployments add `asset:<id> -[deployed_as]->
/// instance:<instance_id>` when the instance still exists; real captures add
/// `asset:<id> -[captured_from]-> node:<contract_key>`.
pub fn sync_asset_graph(state: &AppState) -> Result<()> {
    let assets = state.db.list_assets()?;
    for a in &assets {
        sync_asset_node(state, a)?;
    }
    for r in state.db.list_asset_relations(None)? {
        sync_relation_edge(state, &r)?;
    }
    for d in state.db.list_all_asset_deployments()? {
        let anode = format!("asset:{}", d.asset_id);
        if state.db.get_asset(&d.asset_id)?.is_none() {
            continue;
        }
        if d.environment == "lab" {
            if let Some(iid) = d.instance_id.as_deref() {
                if state.db.get_instance(iid)?.is_some() {
                    let _ = state.add_graph_edge(None, &anode, &format!("instance:{iid}"), "deployed_as");
                }
            }
        } else if let Some(key) = d.contract_key.as_deref() {
            let knode = format!("contract:{}", key);
            let _ = state.ensure_graph_node(
                &knode,
                None,
                "contract_instance",
                &format!("contract {}", &key[..key.len().min(12)]),
                json!({"contract_key": key, "environment": "real"}),
            );
            let _ = state.add_graph_edge(None, &anode, &knode, "captured_from");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// CRUD
// ---------------------------------------------------------------------------

/// Create a new asset from a request (`kind` is required: app | utility | blob).
pub fn create_asset(state: &AppState, req: CreateAssetRequest) -> Result<Asset> {
    let name = validate_name(&req.name)?;
    let kind_raw = trim_opt(req.kind.as_deref())
        .ok_or_else(|| anyhow!("asset kind is required (app | utility | blob)"))?;
    let kind = parse_asset_kind(kind_raw)?;
    let description = validate_description(req.description.as_deref())?;
    let tags = validate_tags(&req.tags.unwrap_or_default())?;
    let metadata = validate_metadata(req.metadata)?;
    let now = now_iso();
    let asset = Asset {
        id: new_id("asset"),
        name,
        kind,
        description,
        tags,
        metadata,
        created_at: now.clone(),
        updated_at: now,
    };
    state.db.save_asset(&asset)?;
    let _ = sync_asset_node(state, &asset);
    state.emit(
        "asset",
        None,
        None,
        json!({"action": "created", "asset": asset}),
    );
    Ok(asset)
}

/// Patch an asset's mutable fields. `kind` is immutable (the contract type does not change);
/// pass `name`, `description`, `tags` and/or `metadata`.
pub fn update_asset(state: &AppState, asset_id: &str, req: UpdateAssetRequest) -> Result<Asset> {
    let mut asset = require_asset(state, asset_id)?;
    if let Some(name) = &req.name {
        asset.name = validate_name(name)?;
    }
    if let Some(description) = &req.description {
        asset.description = validate_description(Some(description))?;
    }
    if let Some(tags) = &req.tags {
        asset.tags = validate_tags(tags)?;
    }
    if let Some(metadata) = req.metadata {
        asset.metadata = validate_metadata(Some(metadata))?;
    }
    asset.updated_at = now_iso();
    state.db.save_asset(&asset)?;
    let _ = sync_asset_node(state, &asset);
    state.emit(
        "asset",
        None,
        None,
        json!({"action": "updated", "asset": asset}),
    );
    Ok(asset)
}

/// Delete an asset.
///
/// * `force = false`: refuses when the asset has any deployments, retests, finding links or
///   relations; the error lists the blockers.
/// * `force = true`: cascades relations and finding links (removing the asset from each
///   finding's `asset_ids`), deletes asset versions + stored files, then the asset. Deployments
///   and retests are history records and **still block** deletion even with `force`.
pub fn delete_asset(state: &AppState, asset_id: &str, force: bool) -> Result<Value> {
    let asset = require_asset(state, asset_id)?;
    let deployments = state.db.list_asset_deployments(&asset.id)?;
    let retests = state.db.list_retests_for_asset(&asset.id)?;
    let relations = state.db.list_asset_relations(Some(&asset.id))?;
    let finding_links = state.db.list_asset_finding_links(&asset.id)?;

    let mut blockers: Vec<String> = Vec::new();
    if !deployments.is_empty() {
        blockers.push(format!("{} deployment(s)", deployments.len()));
    }
    if !retests.is_empty() {
        blockers.push(format!("{} retest(s)", retests.len()));
    }
    if !relations.is_empty() {
        blockers.push(format!("{} relation(s)", relations.len()));
    }
    if !finding_links.is_empty() {
        blockers.push(format!("{} finding link(s)", finding_links.len()));
    }
    if !force {
        if !blockers.is_empty() {
            bail!(
                "asset '{}' is still in use ({}); pass force=true to delete (relations and finding links are cascaded, deployments/retests still block)",
                asset.id,
                blockers.join(", ")
            );
        }
    } else {
        let mut hard: Vec<String> = Vec::new();
        if !deployments.is_empty() {
            hard.push(format!("{} deployment(s)", deployments.len()));
        }
        if !retests.is_empty() {
            hard.push(format!("{} retest(s)", retests.len()));
        }
        if !hard.is_empty() {
            bail!(
                "asset '{}' cannot be deleted even with force: it has {} (delete/stop those records first)",
                asset.id,
                hard.join(", ")
            );
        }
    }

    // Cascade finding links and keep Finding.asset_ids in sync.
    let affected: HashSet<String> = finding_links.iter().map(|l| l.finding_id.clone()).collect();
    for l in &finding_links {
        state.db.delete_finding_asset(&l.id)?;
    }
    for fid in &affected {
        sync_finding_asset_ids(state, fid)?;
    }
    let relations_removed = relations.len();
    state.db.delete_asset_relations_for_asset(&asset.id)?;

    let versions = state.db.list_asset_versions(&asset.id)?;
    let versions_removed = versions.len();
    state.db.delete_asset_versions_for_asset(&asset.id)?;
    if let Ok(dir) = asset_store_dir(state, &asset.id) {
        if dir.is_dir() {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
    state.db.delete_asset(&asset.id)?;
    state.emit(
        "asset",
        None,
        None,
        json!({
            "action": "deleted",
            "asset_id": asset.id,
            "versions_deleted": versions_removed,
            "relations_deleted": relations_removed,
            "finding_links_deleted": finding_links.len(),
        }),
    );
    Ok(json!({
        "ok": true,
        "deleted": asset.id,
        "versions_deleted": versions_removed,
        "relations_deleted": relations_removed,
        "finding_links_deleted": finding_links.len(),
    }))
}

// ---------------------------------------------------------------------------
// Relations
// ---------------------------------------------------------------------------

fn normalize_relation(raw: &str) -> Result<String> {
    let rel = raw.trim().to_ascii_lowercase();
    if rel.is_empty() {
        bail!("relation is required");
    }
    if !RELATIONS.contains(&rel.as_str()) {
        bail!(
            "invalid relation '{rel}' (expected one of: {})",
            RELATIONS.join(", ")
        );
    }
    Ok(rel)
}

/// Add a typed relation `from -> to`. Duplicate `(from, to, relation)` calls are idempotent
/// and return the existing relation (updating the note when a new non-empty note is given).
pub fn add_relation(
    state: &AppState,
    from_asset_id: &str,
    req: LinkRequest,
) -> Result<AssetRelation> {
    let from = require_asset(state, from_asset_id)?;
    let to_id = trim_opt(Some(req.to_asset_id.as_str()))
        .ok_or_else(|| anyhow!("to_asset_id is required"))?;
    let to = require_asset(state, to_id)?;
    let relation = normalize_relation(&req.relation)?;
    let note = validate_notes(req.note.as_deref())?;
    if from.id == to.id {
        bail!("an asset cannot relate to itself");
    }
    let existing = state.db.list_asset_relations(Some(&from.id))?;
    if let Some(mut existing_rel) = existing.into_iter().find(|r| {
        r.from_asset_id == from.id && r.to_asset_id == to.id && r.relation == relation
    }) {
        if !note.is_empty() && note != existing_rel.note {
            existing_rel.note = note;
            state.db.save_asset_relation(&existing_rel)?;
        }
        let _ = sync_relation_edge(state, &existing_rel);
        return Ok(existing_rel);
    }
    let rel = AssetRelation {
        id: new_id("arel"),
        from_asset_id: from.id.clone(),
        to_asset_id: to.id.clone(),
        relation,
        note,
        created_at: now_iso(),
    };
    state.db.save_asset_relation(&rel)?;
    let _ = sync_relation_edge(state, &rel);
    state.emit(
        "asset",
        None,
        None,
        json!({"action": "relation_added", "relation": rel}),
    );
    Ok(rel)
}

/// Remove a relation. When `asset_id` is given the relation must touch that asset (the HTTP
/// route `/api/assets/:id/links/:relation_id`); `asset_unlink` passes `None`.
pub fn remove_relation(
    state: &AppState,
    asset_id: Option<&str>,
    relation_id: &str,
) -> Result<AssetRelation> {
    let rid = relation_id.trim();
    if rid.is_empty() {
        bail!("relation id is required");
    }
    let rel = state
        .db
        .get_asset_relation(rid)?
        .ok_or_else(|| anyhow!("unknown asset relation '{rid}'"))?;
    if let Some(aid) = asset_id.map(str::trim).filter(|s| !s.is_empty()) {
        if rel.from_asset_id != aid && rel.to_asset_id != aid {
            bail!("relation '{rid}' does not belong to asset '{aid}'");
        }
    }
    state.db.delete_asset_relation(&rel.id)?;
    state.emit(
        "asset",
        None,
        None,
        json!({"action": "relation_removed", "relation": rel}),
    );
    Ok(rel)
}

// ---------------------------------------------------------------------------
// Versions
// ---------------------------------------------------------------------------

/// Internal resolved version creation input.
pub(crate) struct VersionInput {
    /// Deterministic id for seeded versions (fall back to a fresh id if already taken).
    pub seed_id: Option<String>,
    pub label: Option<String>,
    pub fallback_label: Option<String>,
    pub source: String,
    pub artifact_id: Option<String>,
    pub wasm: Vec<u8>,
    pub params: Option<Vec<u8>>,
    pub state: Option<Vec<u8>>,
    /// Capture always writes `state.bin` (even for small/empty states).
    pub force_state_file: bool,
    /// When true, dedupe also matches source + state hash (captures keep history when the
    /// on-chain state changes); otherwise dedupe matches asset + code hash + params.
    pub dedupe_state: bool,
    pub notes: String,
    pub metadata: Value,
}

fn version_hash_of_state(version: &AssetVersion) -> Option<String> {
    if let Some(h) = version.metadata.get("state_hash").and_then(Value::as_str) {
        if !h.is_empty() {
            return Some(h.to_string());
        }
    }
    version
        .default_state_hex
        .as_ref()
        .map(|hex_state| blake3_hex(&hex::decode(hex_state).unwrap_or_default()))
}

/// Create (or reuse) a version row + its WASM/state files under the asset store.
///
/// Returns `(version, created)`. Reuse is keyed on the asset and the code identity:
/// * `dedupe_state == false` (add_version / seeding): same asset + code hash + params;
/// * `dedupe_state == true` (real capture): same asset + code hash + params + source + state
///   hash, so a changed on-chain state yields a new version while repeated captures are
///   idempotent.
pub(crate) fn create_version(
    state: &AppState,
    asset: &Asset,
    input: VersionInput,
) -> Result<(AssetVersion, bool)> {
    if input.wasm.is_empty() {
        bail!("cannot store an empty WASM module");
    }
    if input.wasm.len() > MAX_VERSION_WASM_BYTES {
        bail!(
            "wasm too large ({} bytes; max {MAX_VERSION_WASM_BYTES})",
            input.wasm.len()
        );
    }
    if let Some(p) = &input.params {
        if p.len() > MAX_VERSION_PARAMS_BYTES {
            bail!(
                "params too large ({} bytes; max {MAX_VERSION_PARAMS_BYTES})",
                p.len()
            );
        }
    }
    if let Some(s) = &input.state {
        if s.len() > MAX_VERSION_STATE_BYTES {
            bail!(
                "state too large ({} bytes; max {MAX_VERSION_STATE_BYTES})",
                s.len()
            );
        }
    }
    let wasm_sha256 = sha256_hex(&input.wasm);
    let code_hash = keys::wasm_code_hash(&input.wasm);
    let code_hash_hex = hex::encode(code_hash);
    let code_hash_b58 = keys::base58(&code_hash);
    let params_norm = input.params.as_ref().map(hex::encode);
    let params_cmp = params_norm.clone().unwrap_or_default();
    let state_hash = input.state.as_ref().map(|s| blake3_hex(s));

    // Reuse an existing equivalent version to keep repeated calls idempotent.
    for v in state.db.list_asset_versions(&asset.id)? {
        if v.code_hash_hex != code_hash_hex {
            continue;
        }
        if v.params_hex.clone().unwrap_or_default() != params_cmp {
            continue;
        }
        if input.dedupe_state {
            if v.source != input.source {
                continue;
            }
            if version_hash_of_state(&v) != state_hash {
                continue;
            }
        }
        return Ok((v, false));
    }

    let version_id = match input.seed_id {
        Some(sid) if state.db.get_asset_version(&sid)?.is_none() => sid,
        _ => new_id("aver"),
    };
    let dir = version_store_dir(state, &asset.id, &version_id)?;
    std::fs::create_dir_all(&dir).with_context(|| "create asset version directory")?;
    std::fs::write(dir.join("contract.wasm"), &input.wasm)
        .with_context(|| "write asset version wasm")?;

    let mut meta = match &input.metadata {
        Value::Null => Map::new(),
        Value::Object(m) => m.clone(),
        _ => bail!("version metadata must be a JSON object"),
    };
    meta.insert("wasm_file".into(), json!("contract.wasm"));
    meta.insert("wasm_len".into(), json!(input.wasm.len()));
    meta.insert(
        "params_len".into(),
        json!(input.params.as_ref().map(|p| p.len()).unwrap_or(0)),
    );

    let mut default_state_hex: Option<String> = None;
    if let Some(s) = &input.state {
        meta.insert("state_hash".into(), json!(state_hash.clone().unwrap_or_default()));
        meta.insert("state_len".into(), json!(s.len()));
        let write_file = input.force_state_file || s.len() > STATE_INLINE_MAX;
        if write_file {
            let rel = "state.bin";
            std::fs::write(dir.join(rel), s).with_context(|| "write asset version state")?;
            meta.insert("state_file".into(), json!(rel));
        } else {
            default_state_hex = Some(hex::encode(s));
        }
    }

    let label = input
        .label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            input
                .fallback_label
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| {
            let short: String = version_id
                .trim_start_matches("aver_")
                .chars()
                .take(8)
                .collect();
            format!("{}-{short}", input.source)
        });

    let version = AssetVersion {
        id: version_id,
        asset_id: asset.id.clone(),
        label,
        source: input.source,
        artifact_id: input.artifact_id,
        wasm_sha256,
        code_hash_hex,
        code_hash_b58,
        wasm_len: input.wasm.len(),
        params_hex: params_norm,
        default_state_hex,
        notes: input.notes,
        metadata: Value::Object(meta),
        created_at: now_iso(),
    };
    state.db.save_asset_version(&version)?;
    Ok((version, true))
}

pub(crate) fn resolve_artifact_opt(
    state: &AppState,
    artifact_id: Option<&str>,
    preset: Option<&str>,
) -> Result<Option<ContractArtifact>> {
    let aid = trim_opt(artifact_id);
    let pre = trim_opt(preset);
    if aid.is_some() && pre.is_some() {
        bail!("pass only one of artifact_id or preset");
    }
    match aid.or(pre) {
        Some(id) => Ok(Some(resolve_artifact(state, id)?)),
        None => Ok(None),
    }
}

pub(crate) fn validate_artifact_for_asset(artifact: &ContractArtifact, asset: &Asset) -> Result<()> {
    if let Some(k) = artifact_kind_to_asset_kind(&artifact.kind) {
        if k != asset.kind {
            bail!(
                "artifact '{}' has kind '{}' ({}), which does not match asset '{}' ({})",
                artifact.id,
                artifact.kind,
                k.as_str(),
                asset.id,
                asset.kind.as_str()
            );
        }
    }
    Ok(())
}

/// Add a version to an asset from a preset/registered artifact, an uploaded WASM path/base64,
/// with optional params/state overrides.
///
/// * WASM resolution order: artifact/preset → `wasm_path` → `wasm_base64` (later overrides).
/// * `params_hex` defaults to the artifact's params (or empty when no artifact);
///   `state_hex` defaults to the artifact's default state.
/// * Source defaults to `preset` for `preset-*` artifacts, else `uploaded`.
/// * Idempotent: an equivalent existing version (same asset + code hash + params) is returned
///   unchanged instead of duplicated.
pub fn add_version(state: &AppState, asset_id: &str, req: AddVersionRequest) -> Result<AssetVersion> {
    let asset = require_asset(state, asset_id)?;
    let artifact = resolve_artifact_opt(state, req.artifact_id.as_deref(), req.preset.as_deref())?;
    if let Some(a) = &artifact {
        validate_artifact_for_asset(a, &asset)?;
    }

    let mut wasm: Option<Vec<u8>> = None;
    let mut params: Option<Vec<u8>> = None;
    let mut state_bytes: Option<Vec<u8>> = None;
    if let Some(a) = &artifact {
        let (w, p, s) = load_artifact_parts(state, a, None, None)
            .map_err(|e| anyhow!("load artifact '{}': {e:#}", a.id))?;
        wasm = Some(w);
        params = Some(p);
        state_bytes = Some(s);
    }
    if let Some(p) = opt_trim(&req.wasm_path) {
        wasm = Some(read_file_max("wasm_path", Path::new(p), MAX_VERSION_WASM_BYTES)?);
    }
    if let Some(b64) = opt_trim(&req.wasm_base64) {
        wasm = Some(decode_base64_max("wasm_base64", b64, MAX_VERSION_WASM_BYTES)?);
    }
    let wasm = wasm.ok_or_else(|| {
        anyhow!("one of artifact_id, preset, wasm_path or wasm_base64 is required to add a version")
    })?;
    if wasm.is_empty() {
        bail!("wasm is empty");
    }
    if let Some(h) = opt_trim(&req.params_hex) {
        params = Some(decode_hex_max("params_hex", h, MAX_VERSION_PARAMS_BYTES)?);
    }
    if let Some(h) = opt_trim(&req.state_hex) {
        state_bytes = Some(decode_hex_max("state_hex", h, MAX_VERSION_STATE_BYTES)?);
    }
    // Params are always known for a stored version: absent artifact/override means empty params.
    let params = Some(params.unwrap_or_default());

    let default_source = match &artifact {
        Some(a) if a.id.starts_with("preset-") => "preset",
        _ => "uploaded",
    };
    let source = valid_source(req.source.as_deref(), default_source)?;

    let mut metadata = validate_metadata(req.metadata)?;
    if let Some(obj) = metadata.as_object_mut() {
        obj.entry("origin").or_insert(json!("add_version"));
        if let Some(a) = &artifact {
            obj.entry("artifact_kind").or_insert(json!(a.kind));
            obj.entry("artifact_name").or_insert(json!(a.name));
        }
    }

    let input = VersionInput {
        seed_id: None,
        label: req.label,
        fallback_label: artifact.as_ref().map(|a| a.name.clone()),
        source: source.clone(),
        artifact_id: artifact.as_ref().map(|a| a.id.clone()),
        wasm,
        params,
        state: state_bytes,
        force_state_file: false,
        dedupe_state: false,
        notes: validate_notes(req.notes.as_deref())?,
        metadata,
    };
    let (version, created) = create_version(state, &asset, input)?;
    if created {
        state.emit(
            "asset",
            None,
            None,
            json!({"action": "version_added", "asset_id": asset.id, "version": version}),
        );
    }
    Ok(version)
}

fn ensure_seed_version(state: &AppState, asset: &Asset, artifact: &ContractArtifact) -> Result<bool> {
    let artifact_params = artifact.params_hex.trim().to_ascii_lowercase();
    for v in state.db.list_asset_versions(&asset.id)? {
        if v.artifact_id.as_deref() == Some(artifact.id.as_str())
            && v.code_hash_hex == artifact.code_hash_hex
            && v.params_hex.clone().unwrap_or_default() == artifact_params
        {
            return Ok(false);
        }
    }
    let (wasm, params, state_bytes) = load_artifact_parts(state, artifact, None, None)
        .with_context(|| format!("load preset artifact '{}'", artifact.id))?;
    let seed_id = format!("aver_{}", artifact.id.replace('-', "_"));
    let input = VersionInput {
        seed_id: Some(seed_id),
        label: Some(artifact.name.clone()),
        fallback_label: None,
        source: "preset".to_string(),
        artifact_id: Some(artifact.id.clone()),
        wasm,
        params: Some(params),
        state: Some(state_bytes),
        force_state_file: false,
        dedupe_state: false,
        notes: artifact.description.clone(),
        metadata: json!({
            "origin": "seed",
            "seeded": true,
            "artifact_kind": artifact.kind,
            "artifact_name": artifact.name,
            "artifact_source": artifact.source,
        }),
    };
    let (_version, created) = create_version(state, asset, input)?;
    Ok(created)
}

// ---------------------------------------------------------------------------
// Seeding of the built-in preset catalog
// ---------------------------------------------------------------------------

struct SeedAssetSpec {
    id: &'static str,
    name: &'static str,
    kind: AssetKind,
    domain: &'static str,
    artifact_kinds: &'static [&'static str],
    description: &'static str,
    note: &'static str,
}

const SEED_ASSETS: &[SeedAssetSpec] = &[
    SeedAssetSpec {
        id: "asset_calliope_web",
        name: "Calliope Web Container",
        kind: AssetKind::App,
        domain: "calliope",
        artifact_kinds: &["calliope_web"],
        description: "Calliope web-container contract: serves the signed site state and routes board/thread content. The Calliope app contract; seeded from the recovered real WASM.",
        note: "Calliope web container is the app contract; board/thread are utilities and freepic blob is the content blob.",
    },
    SeedAssetSpec {
        id: "asset_calliope_board",
        name: "Calliope Board",
        kind: AssetKind::Utility,
        domain: "calliope",
        artifact_kinds: &["calliope_board"],
        description: "Calliope board/registry contract: threads, pins and removals with owner-signed admin operations.",
        note: "Utility used by the Calliope web container.",
    },
    SeedAssetSpec {
        id: "asset_calliope_thread",
        name: "Calliope Thread",
        kind: AssetKind::Utility,
        domain: "calliope",
        artifact_kinds: &["calliope_thread"],
        description: "Calliope append-only thread contract: posts and removals with a 300-post cap.",
        note: "Utility used by the Calliope web container.",
    },
    SeedAssetSpec {
        id: "asset_freepic_blob",
        name: "FreePic Blob",
        kind: AssetKind::Blob,
        domain: "calliope",
        artifact_kinds: &["freepic_blob"],
        description: "FreePic content-addressed immutable blob contract (params = blake3(state)); used for images/content.",
        note: "Blob referenced by Calliope boards/threads.",
    },
    SeedAssetSpec {
        id: "asset_radica_feed",
        name: "Radica Feed",
        kind: AssetKind::Utility,
        domain: "radica",
        artifact_kinds: &["radica_feed"],
        description: "Radica feed contract: profiles, posts/comments/likes; params = feed owner key.",
        note: "No Radica app contract exists in the repo assets; feed and log are utilities and media is a blob.",
    },
    SeedAssetSpec {
        id: "asset_radica_log",
        name: "Radica Log",
        kind: AssetKind::Utility,
        domain: "radica",
        artifact_kinds: &["radica_log"],
        description: "Radica shared log contract: handles, reports and DM logs (append-only entries).",
        note: "Utility used alongside the Radica feed; three preset instances (handles/reports/dm).",
    },
    SeedAssetSpec {
        id: "asset_radica_media",
        name: "Radica Media",
        kind: AssetKind::Blob,
        domain: "radica",
        artifact_kinds: &["radica_media"],
        description: "Radica immutable media blob contract (params = blake3(state)).",
        note: "Blob referenced by Radica feed/log content.",
    },
];

/// Built-in relations between preset assets. Notes record that these are seeded from the
/// locked asset design and should be corrected if contract/reverse evidence says otherwise.
const SEED_RELATIONS: &[(&str, &str, &str, &str)] = &[
    (
        "asset_calliope_web",
        "uses",
        "asset_calliope_board",
        "Seeded relation (plan §5.1): the Calliope web container uses the board contract.",
    ),
    (
        "asset_calliope_web",
        "uses",
        "asset_calliope_thread",
        "Seeded relation (plan §5.1): the Calliope web container uses the thread contract.",
    ),
    (
        "asset_calliope_board",
        "references",
        "asset_freepic_blob",
        "Seeded relation (plan §5.1): board content references FreePic content-addressed blobs.",
    ),
    (
        "asset_calliope_thread",
        "references",
        "asset_freepic_blob",
        "Seeded relation (plan §5.1): thread posts reference FreePic content-addressed blobs.",
    ),
    (
        "asset_radica_feed",
        "uses",
        "asset_radica_log",
        "Seeded relation (plan §5.1): the Radica feed uses the shared Radica log contracts.",
    ),
    (
        "asset_radica_feed",
        "references",
        "asset_radica_media",
        "Seeded relation (plan §5.1): Radica feed posts reference Radica media blobs.",
    ),
    (
        "asset_radica_log",
        "references",
        "asset_radica_media",
        "Seeded relation (plan §5.1): Radica log entries may reference Radica media blobs.",
    ),
];

fn ensure_seed_relation(
    state: &AppState,
    from: &str,
    relation: &str,
    to: &str,
    note: &str,
) -> Result<bool> {
    let existing = state.db.list_asset_relations(Some(from))?;
    if existing.iter().any(|r| {
        r.from_asset_id == from && r.to_asset_id == to && r.relation == relation
    }) {
        return Ok(false);
    }
    let strip = |s: &str| s.trim_start_matches("asset_").to_string();
    let mut id = format!("arel_{}_{}_{}", strip(from), relation, strip(to));
    if state.db.get_asset_relation(&id)?.is_some() {
        id = new_id("arel");
    }
    let rel = AssetRelation {
        id,
        from_asset_id: from.to_string(),
        to_asset_id: to.to_string(),
        relation: relation.to_string(),
        note: note.to_string(),
        created_at: now_iso(),
    };
    state.db.save_asset_relation(&rel)?;
    let _ = sync_relation_edge(state, &rel);
    Ok(true)
}

/// Idempotently seed the built-in preset assets, versions and relations.
///
/// Preset artifacts (`preset-*`) are mapped to stable assets by artifact kind; every artifact
/// of a mapped kind becomes a `source=preset` version. Assets are keyed by stable ids
/// (`asset_calliope_web`, …) and versions/relations are deduplicated, so this is safe to call
/// at boot and repeatedly from list/repair paths. Existing assets are never overwritten
/// (operator edits survive); missing versions/relations are added.
///
/// Returns the number of assets newly created (`0` on an idempotent re-run).
pub fn ensure_seeded(state: &AppState) -> Result<usize> {
    let preset_artifacts: Vec<ContractArtifact> = state
        .db
        .list_artifacts()?
        .into_iter()
        .filter(|a| a.id.starts_with("preset-"))
        .collect();

    let mut created_assets = 0usize;
    let mut changed = false;

    for spec in SEED_ASSETS {
        let asset = match state.db.get_asset(spec.id)? {
            Some(a) => a,
            None => {
                let now = now_iso();
                let mut tags = vec!["preset".to_string()];
                if !spec.domain.is_empty() {
                    tags.push(spec.domain.to_string());
                }
                let asset = Asset {
                    id: spec.id.to_string(),
                    name: spec.name.to_string(),
                    kind: spec.kind,
                    description: spec.description.to_string(),
                    tags,
                    metadata: json!({
                        "seeded": true,
                        "seed_key": spec.id.trim_start_matches("asset_"),
                        "artifact_kinds": spec.artifact_kinds,
                        "note": spec.note,
                    }),
                    created_at: now.clone(),
                    updated_at: now,
                };
                state.db.save_asset(&asset)?;
                created_assets += 1;
                changed = true;
                asset
            }
        };
        for artifact in &preset_artifacts {
            if !spec
                .artifact_kinds
                .iter()
                .any(|k| k.eq_ignore_ascii_case(&artifact.kind))
            {
                continue;
            }
            if ensure_seed_version(state, &asset, artifact)? {
                changed = true;
            }
        }
        let _ = sync_asset_node(state, &asset);
    }

    for (from, relation, to, note) in SEED_RELATIONS {
        if state.db.get_asset(from)?.is_none() || state.db.get_asset(to)?.is_none() {
            continue;
        }
        if ensure_seed_relation(state, from, relation, to, note)? {
            changed = true;
        }
    }
    if changed {
        let _ = sync_asset_graph(state);
        state.emit(
            "asset",
            None,
            None,
            json!({"action": "seeded", "assets_created": created_assets}),
        );
    }
    Ok(created_assets)
}

// ---------------------------------------------------------------------------
// Views
// ---------------------------------------------------------------------------

fn version_brief(v: &AssetVersion) -> Value {
    json!({
        "id": v.id,
        "label": v.label,
        "source": v.source,
        "artifact_id": v.artifact_id,
        "code_hash_hex": v.code_hash_hex,
        "code_hash_b58": v.code_hash_b58,
        "wasm_len": v.wasm_len,
        "created_at": v.created_at,
    })
}

fn relation_views(
    state: &AppState,
    relations: &[AssetRelation],
    perspective: Option<&str>,
) -> Result<Vec<Value>> {
    let assets = state.db.list_assets()?;
    let names: HashMap<&str, &str> = assets
        .iter()
        .map(|a| (a.id.as_str(), a.name.as_str()))
        .collect();
    let mut out = Vec::with_capacity(relations.len());
    for r in relations {
        let mut v = serde_json::to_value(r)?;
        if let Value::Object(m) = &mut v {
            m.insert(
                "from_asset_name".into(),
                json!(names.get(r.from_asset_id.as_str()).copied().unwrap_or("")),
            );
            m.insert(
                "to_asset_name".into(),
                json!(names.get(r.to_asset_id.as_str()).copied().unwrap_or("")),
            );
            if let Some(p) = perspective {
                let direction = if r.from_asset_id == p {
                    "outgoing"
                } else if r.to_asset_id == p {
                    "incoming"
                } else {
                    "none"
                };
                m.insert("direction".into(), json!(direction));
            }
        }
        out.push(v);
    }
    Ok(out)
}

fn finding_summary(f: &Finding) -> Value {
    json!({
        "id": f.id,
        "finding_id": f.id,
        "code": f.code,
        "title": f.title,
        "status": f.status,
        "severity": f.severity,
        "confidence": f.confidence,
        "class": f.class,
        "run_id": f.run_id,
        "instance_id": f.instance_id,
        "source": f.source,
        "created_at": f.created_at,
        "updated_at": f.updated_at,
        "asset_ids": f.asset_ids,
    })
}

/// Findings linked to an asset, one entry per (finding, link) so `affected` and `fixed` roles
/// with different versions/deployments are both visible.
pub fn asset_findings_view(state: &AppState, asset_id: &str) -> Result<Vec<Value>> {
    let asset = require_asset(state, asset_id)?;
    let links = state.db.list_asset_finding_links(&asset.id)?;
    let mut out = Vec::with_capacity(links.len());
    for l in &links {
        let mut v = match state.db.get_finding(&l.finding_id)? {
            Some(f) => finding_summary(&f),
            None => json!({
                "id": l.finding_id,
                "finding_id": l.finding_id,
                "title": "(missing finding)",
                "status": null,
                "severity": null,
                "confidence": null,
                "class": null,
                "run_id": null,
                "instance_id": null,
                "source": null,
                "created_at": null,
                "updated_at": null,
            }),
        };
        if let Value::Object(m) = &mut v {
            m.insert("role".into(), json!(l.role));
            m.insert("version_id".into(), json!(l.version_id));
            m.insert("deployment_id".into(), json!(l.deployment_id));
            m.insert("link_id".into(), json!(l.id));
            m.insert("asset_id".into(), json!(l.asset_id));
            m.insert("linked_at".into(), json!(l.created_at));
        }
        out.push(v);
    }
    Ok(out)
}

/// Compact asset view with counts and relations (for the Assets list and prompts).
pub fn asset_summary(state: &AppState, asset: &Asset) -> Result<Value> {
    let versions = state.db.list_asset_versions(&asset.id)?;
    let deployments = state.db.list_asset_deployments(&asset.id)?;
    let links = state.db.list_asset_finding_links(&asset.id)?;
    let retests = state.db.list_retests_for_asset(&asset.id)?;
    let relations = state.db.list_asset_relations(Some(&asset.id))?;
    let finding_ids: HashSet<&str> = links.iter().map(|l| l.finding_id.as_str()).collect();
    let relation_views = relation_views(state, &relations, Some(&asset.id))?;
    let mut v = serde_json::to_value(asset)?;
    if let Value::Object(m) = &mut v {
        m.insert(
            "counts".into(),
            json!({
                "versions": versions.len(),
                "deployments": deployments.len(),
                "findings": finding_ids.len(),
                "finding_links": links.len(),
                "retests": retests.len(),
                "relations": relations.len(),
                "relations_outgoing": relations.iter().filter(|r| r.from_asset_id == asset.id).count(),
                "relations_incoming": relations.iter().filter(|r| r.to_asset_id == asset.id).count(),
            }),
        );
        m.insert("relations".into(), Value::Array(relation_views));
        m.insert(
            "latest_version".into(),
            versions.last().map(version_brief).unwrap_or(Value::Null),
        );
    }
    Ok(v)
}

fn asset_matches_query(asset: &Asset, versions: &[AssetVersion], q: &str) -> bool {
    let needle = q.to_ascii_lowercase();
    let hit = |s: &str| s.to_ascii_lowercase().contains(&needle);
    if hit(&asset.id) || hit(&asset.name) || hit(&asset.description) {
        return true;
    }
    if asset.tags.iter().any(|t| hit(t)) {
        return true;
    }
    if versions.iter().any(|v| {
        hit(&v.label)
            || hit(&v.source)
            || hit(&v.code_hash_hex)
            || hit(&v.code_hash_b58)
            || v.artifact_id.as_deref().map(hit).unwrap_or(false)
    }) {
        return true;
    }
    false
}

/// List assets with counts/relations, filtered by kind, free-text `q` (name/description/tags/
/// version label/artifact/code hash) and exact tag. Invalid kind/source filters are errors.
pub fn list_assets_view(
    state: &AppState,
    kind: Option<&str>,
    q: Option<&str>,
    tag: Option<&str>,
) -> Result<Value> {
    list_assets_view_filtered(state, kind, q, tag, None)
}

/// Like [`list_assets_view`] plus an optional `source` filter (assets with at least one version
/// of that source).
pub fn list_assets_view_filtered(
    state: &AppState,
    kind: Option<&str>,
    q: Option<&str>,
    tag: Option<&str>,
    source: Option<&str>,
) -> Result<Value> {
    let kind_filter = match trim_opt(kind) {
        Some(k) => Some(parse_asset_kind(k)?),
        None => None,
    };
    let q_norm = trim_opt(q).map(str::to_string);
    let tag_norm = trim_opt(tag).map(|t| t.to_ascii_lowercase());
    let source_filter = match trim_opt(source) {
        Some(s) => {
            let s = s.to_ascii_lowercase();
            if !ASSET_SOURCES.contains(&s.as_str()) {
                bail!(
                    "invalid source filter '{s}' (expected one of: {})",
                    ASSET_SOURCES.join(", ")
                );
            }
            Some(s)
        }
        None => None,
    };
    let mut out: Vec<Value> = Vec::new();
    for asset in state.db.list_assets()? {
        if let Some(k) = kind_filter {
            if asset.kind != k {
                continue;
            }
        }
        if let Some(t) = &tag_norm {
            if !asset.tags.iter().any(|x| x.eq_ignore_ascii_case(t)) {
                continue;
            }
        }
        let versions = state.db.list_asset_versions(&asset.id)?;
        if let Some(src) = &source_filter {
            if !versions.iter().any(|v| v.source == *src) {
                continue;
            }
        }
        if let Some(qn) = &q_norm {
            if !asset_matches_query(&asset, &versions, qn) {
                continue;
            }
        }
        out.push(asset_summary(state, &asset)?);
    }
    Ok(json!({"assets": out, "count": out.len()}))
}

/// Full asset detail: asset, versions, deployments, relations (both directions, with names),
/// linked findings (with roles/versions/deployments), retests and counts.
pub fn asset_detail(state: &AppState, asset_id: &str) -> Result<Value> {
    let asset = require_asset(state, asset_id)?;
    let versions = state.db.list_asset_versions(&asset.id)?;
    let deployments = state.db.list_asset_deployments(&asset.id)?;
    let relations = state.db.list_asset_relations(Some(&asset.id))?;
    let links = state.db.list_asset_finding_links(&asset.id)?;
    let retests = state.db.list_retests_for_asset(&asset.id)?;
    let findings = asset_findings_view(state, &asset.id)?;
    let relation_views = relation_views(state, &relations, Some(&asset.id))?;
    let finding_ids: HashSet<&str> = links.iter().map(|l| l.finding_id.as_str()).collect();
    let counts = json!({
        "versions": versions.len(),
        "deployments": deployments.len(),
        "findings": finding_ids.len(),
        "finding_links": links.len(),
        "retests": retests.len(),
        "relations": relations.len(),
    });
    Ok(json!({
        "asset": asset,
        "versions": versions,
        "deployments": deployments,
        "relations": relation_views,
        "findings": findings,
        "retests": retests,
        "counts": counts,
    }))
}

/// Assets in scope for a run/intent, with compact versions/deployments/relations for prompts.
/// Unknown ids are skipped (use [`validate_asset_ids`] to reject them up front); order is kept
/// and duplicates are removed.
pub fn scoped_assets(state: &AppState, asset_ids: &[String]) -> Vec<Value> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<Value> = Vec::new();
    for raw in asset_ids {
        let id = raw.trim();
        if id.is_empty() || !seen.insert(id.to_string()) {
            continue;
        }
        let Ok(Some(asset)) = state.db.get_asset(id) else {
            continue;
        };
        let versions: Vec<Value> = state
            .db
            .list_asset_versions(&asset.id)
            .unwrap_or_default()
            .iter()
            .map(|v| {
                json!({
                    "id": v.id,
                    "label": v.label,
                    "source": v.source,
                    "artifact_id": v.artifact_id,
                    "code_hash_hex": v.code_hash_hex,
                    "code_hash_b58": v.code_hash_b58,
                    "wasm_len": v.wasm_len,
                    "params_hex": v.params_hex,
                    "has_default_state": v.default_state_hex.is_some()
                        || v.metadata.get("state_file").is_some(),
                    "state_hash": v.metadata.get("state_hash"),
                    "state_len": v.metadata.get("state_len"),
                    "notes": v.notes,
                    "created_at": v.created_at,
                })
            })
            .collect();
        let deployments: Vec<Value> = state
            .db
            .list_asset_deployments(&asset.id)
            .unwrap_or_default()
            .iter()
            .map(|d| {
                json!({
                    "id": d.id,
                    "version_id": d.version_id,
                    "environment": d.environment,
                    "testnet_id": d.testnet_id,
                    "instance_id": d.instance_id,
                    "contract_key": d.contract_key,
                    "params_hex": d.params_hex,
                    "state_hash": d.state_hash,
                    "state_len": d.state_len,
                    "node_url": d.node_url,
                    "notes": d.notes,
                    "created_at": d.created_at,
                })
            })
            .collect();
        let relations = state
            .db
            .list_asset_relations(Some(&asset.id))
            .unwrap_or_default();
        let relation_views = relation_views(state, &relations, Some(&asset.id)).unwrap_or_default();
        out.push(json!({
            "id": asset.id,
            "name": asset.name,
            "kind": asset.kind,
            "description": asset.description,
            "tags": asset.tags,
            "metadata": asset.metadata,
            "versions": versions,
            "deployments": deployments,
            "relations": relation_views,
        }));
    }
    out
}

/// Validate a list of asset ids (dedupe preserving order; unknown ids are errors).
pub fn validate_asset_ids(state: &AppState, asset_ids: &[String]) -> Result<Vec<Asset>> {
    if asset_ids.len() > 100 {
        bail!("too many asset ids (max 100)");
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<Asset> = Vec::new();
    for raw in asset_ids {
        let id = raw.trim();
        if id.is_empty() {
            bail!("asset_ids must not contain empty ids");
        }
        if !seen.insert(id.to_string()) {
            continue;
        }
        out.push(require_asset(state, id)?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Finding links
// ---------------------------------------------------------------------------

fn sync_finding_asset_ids(state: &AppState, finding_id: &str) -> Result<()> {
    let links = state.db.list_finding_assets(finding_id)?;
    let mut ids: Vec<String> = Vec::new();
    for l in &links {
        if !ids.contains(&l.asset_id) {
            ids.push(l.asset_id.clone());
        }
    }
    if let Some(mut f) = state.db.get_finding(finding_id)? {
        if f.asset_ids != ids {
            f.asset_ids = ids;
            f.updated_at = now_iso();
            state.db.save_finding(&f)?;
        }
    }
    Ok(())
}

/// Rebuild `Finding.asset_ids` from the `finding_assets` link rows for every finding.
/// Returns the number of findings whose `asset_ids` changed. Used by seeding/repair.
pub fn sync_all_finding_asset_ids(state: &AppState) -> Result<usize> {
    let mut changed = 0usize;
    for f in state.db.list_findings()? {
        let links = state.db.list_finding_assets(&f.id)?;
        let mut ids: Vec<String> = Vec::new();
        for l in &links {
            if !ids.contains(&l.asset_id) {
                ids.push(l.asset_id.clone());
            }
        }
        if f.asset_ids != ids {
            let mut updated = f.clone();
            updated.asset_ids = ids;
            updated.updated_at = now_iso();
            state.db.save_finding(&updated)?;
            changed += 1;
        }
    }
    Ok(changed)
}

fn normalize_role(raw: Option<&str>, default: &str) -> Result<String> {
    let role = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default)
        .to_ascii_lowercase();
    if !FINDING_ROLES.contains(&role.as_str()) {
        bail!(
            "invalid finding role '{role}' (expected one of: {})",
            FINDING_ROLES.join(", ")
        );
    }
    Ok(role)
}

/// Link a finding to an asset (optionally a specific version/deployment) with a role
/// (`affected` | `fixed` | `related`, default `affected`). Validates that the finding, asset,
/// version and deployment exist and that the version/deployment belong to the asset. Keeps
/// `Finding.asset_ids` in sync. Idempotent on
/// `(finding_id, asset_id, role, version_id, deployment_id)`.
///
/// When `deployment_id` is given without `version_id`, the deployment's version is used.
pub fn attach_finding(
    state: &AppState,
    finding_id: &str,
    asset_id: &str,
    version_id: Option<&str>,
    deployment_id: Option<&str>,
    role: Option<&str>,
) -> Result<FindingAsset> {
    let asset = require_asset(state, asset_id)?;
    let fid = finding_id.trim();
    if fid.is_empty() {
        bail!("finding_id is required");
    }
    let finding = state
        .db
        .get_finding(fid)?
        .ok_or_else(|| anyhow!("unknown finding '{fid}'"))?;
    let role = normalize_role(role, "affected")?;

    let mut dep: Option<AssetDeployment> = None;
    if let Some(did) = trim_opt(deployment_id) {
        let d = require_deployment(state, did)?;
        if d.asset_id != asset.id {
            bail!(
                "deployment '{did}' belongs to asset '{}', not '{}'",
                d.asset_id,
                asset.id
            );
        }
        dep = Some(d);
    }
    let version_id = match (trim_opt(version_id), dep.as_ref()) {
        (Some(vid), _) => Some(vid.to_string()),
        (None, Some(d)) => d.version_id.clone(),
        (None, None) => None,
    };
    if let Some(vid) = version_id.as_deref() {
        let v = require_version(state, vid)?;
        if v.asset_id != asset.id {
            bail!(
                "version '{vid}' belongs to asset '{}', not '{}'",
                v.asset_id,
                asset.id
            );
        }
        if let Some(d) = dep.as_ref() {
            if let Some(dv) = d.version_id.as_deref() {
                if dv != vid {
                    bail!("deployment '{}' is for version '{dv}', not '{vid}'", d.id);
                }
            }
        }
    }
    let dep_id = dep.as_ref().map(|d| d.id.clone());

    // Deduplicate on the full link identity.
    for l in state.db.list_finding_assets(&finding.id)? {
        if l.asset_id == asset.id
            && l.role == role
            && l.version_id == version_id
            && l.deployment_id == dep_id
        {
            let _ = sync_finding_asset_ids(state, &finding.id);
            return Ok(l);
        }
    }

    let link = FindingAsset {
        id: new_id("fal"),
        finding_id: finding.id.clone(),
        asset_id: asset.id.clone(),
        version_id,
        deployment_id: dep_id,
        role: role.clone(),
        created_at: now_iso(),
    };
    state.db.save_finding_asset(&link)?;
    sync_finding_asset_ids(state, &finding.id)?;

    // Graph: anchor the finding to the asset (edge relation reflects the role).
    let edge_rel = match role.as_str() {
        "fixed" => "fixed_by",
        "related" => "related_to",
        _ => "affects_asset",
    };
    let _ = sync_asset_node(state, &asset);
    let _ = state.add_graph_edge(
        finding.run_id.as_deref(),
        &format!("finding:{}", finding.id),
        &format!("asset:{}", asset.id),
        edge_rel,
    );
    state.emit(
        "asset",
        finding.run_id.as_deref(),
        None,
        json!({"action": "finding_linked", "link": link}),
    );
    Ok(link)
}

/// Remove finding links between an asset and a finding (all roles/versions/deployments), and
/// keep `Finding.asset_ids` in sync. Returns the number of links removed.
pub fn detach_finding(state: &AppState, asset_id: &str, finding_id: &str) -> Result<usize> {
    let asset = require_asset(state, asset_id)?;
    let fid = finding_id.trim();
    if fid.is_empty() {
        bail!("finding_id is required");
    }
    let mut removed = 0usize;
    for l in state.db.list_asset_finding_links(&asset.id)? {
        if l.finding_id == fid {
            state.db.delete_finding_asset(&l.id)?;
            removed += 1;
        }
    }
    if removed > 0 {
        sync_finding_asset_ids(state, fid)?;
        state.emit(
            "asset",
            None,
            None,
            json!({"action": "finding_unlinked", "asset_id": asset.id, "finding_id": fid, "removed": removed}),
        );
    }
    Ok(removed)
}

/// Auto-link helper for vector/propose paths: attach the asset deployment that owns
/// `instance_id` to `finding_id` with role `affected`.
///
/// Resolution:
/// 1. a recorded `AssetDeployment` with `instance_id = instance_id` (lab import through the
///    asset system) → attach its asset/version/deployment;
/// 2. otherwise, if the instance's artifact matches a stored asset version's artifact (e.g. a
///    preset artifact imported with `testnet_import`) → attach that asset/version (no
///    deployment);
/// 3. otherwise `Ok(None)` (the instance is not associated with an asset).
///
/// Returns the link when one was found/created.
pub fn attach_asset_to_finding_by_instance(
    state: &AppState,
    finding_id: &str,
    instance_id: &str,
) -> Result<Option<FindingAsset>> {
    let iid = instance_id.trim();
    if iid.is_empty() {
        return Ok(None);
    }
    let finding = match state.db.get_finding(finding_id.trim())? {
        Some(f) => f,
        None => return Ok(None),
    };
    if let Some(dep) = state.db.find_deployment_by_instance(iid)? {
        let link = attach_finding(
            state,
            &finding.id,
            &dep.asset_id,
            dep.version_id.as_deref(),
            Some(dep.id.as_str()),
            Some("affected"),
        )?;
        return Ok(Some(link));
    }
    // Fallback: match the lab instance's artifact against an asset version.
    if let Some(inst) = state.db.get_instance(iid)? {
        let mut matching: Option<AssetVersion> = None;
        for v in state.db.list_all_asset_versions()? {
            if v.artifact_id.as_deref() == Some(inst.artifact_id.as_str()) {
                matching = Some(v);
                break;
            }
        }
        if let Some(v) = matching {
            let link = attach_finding(
                state,
                &finding.id,
                &v.asset_id,
                Some(v.id.as_str()),
                None,
                Some("affected"),
            )?;
            return Ok(Some(link));
        }
    }
    Ok(None)
}
