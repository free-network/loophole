//! MCP-ready tool surface for the contract-asset system.
//!
//! The lead's agent tool registry (`src/agent_mcp/tools.rs`) exposes these by calling
//! [`tool_specs`] for the schema entries and [`dispatch`] for execution. Tool names follow the
//! plan (§5.3):
//!
//! `asset_list`, `asset_get`, `asset_register`, `asset_update`, `asset_version_add`,
//! `asset_link`, `asset_unlink`, `asset_capture_real`, `asset_import`, `asset_link_finding`.
//!
//! `_display` / `_reason` keys are ignored here (the registry strips/records them). Results and
//! error strings never expose the workbench data directory (host paths are replaced with
//! `<data>`; asset bytes are referenced by relative store names only).

use super::capture::{
    self, CaptureRealRequest, ImportToTestnetRequest,
};
use super::store::{
    self, AddVersionRequest, CreateAssetRequest, LinkRequest, UpdateAssetRequest,
};
use crate::state::AppState;
use serde_json::{json, Map, Value};
use std::sync::Arc;

const TOOL_NAMES: &[&str] = &[
    "asset_list",
    "asset_get",
    "asset_register",
    "asset_update",
    "asset_version_add",
    "asset_link",
    "asset_unlink",
    "asset_capture_real",
    "asset_import",
    "asset_link_finding",
];

/// Names of the MCP asset tools (in registry order).
pub fn tool_names() -> &'static [&'static str] {
    TOOL_NAMES
}

// ---------------------------------------------------------------------------
// Schema helpers (self-contained so this module does not depend on agent_mcp)
// ---------------------------------------------------------------------------

fn s(desc: &str) -> Value {
    json!({"type": "string", "description": desc})
}
fn b(desc: &str) -> Value {
    json!({"type": "boolean", "description": desc})
}
fn i(desc: &str) -> Value {
    json!({"type": "integer", "description": desc})
}
fn sa(desc: &str) -> Value {
    json!({"type": "array", "items": {"type": "string"}, "description": desc})
}
fn enum_s(values: &[&str], desc: &str) -> Value {
    json!({"type": "string", "enum": values, "description": desc})
}
fn obj(properties: Value, required: &[&str]) -> Value {
    let mut m = Map::new();
    m.insert("type".into(), json!("object"));
    m.insert("properties".into(), properties);
    if !required.is_empty() {
        m.insert("required".into(), json!(required));
    }
    m.insert("additionalProperties".into(), json!(false));
    Value::Object(m)
}

const KIND_VALUES: &[&str] = &["app", "utility", "blob"];
const RELATION_VALUES: &[&str] = &["uses", "references", "depends_on", "part_of", "related"];
const SOURCE_VALUES: &[&str] = &[
    "preset",
    "lab",
    "reconstructed",
    "real_world",
    "fixed",
    "uploaded",
];
const CAPTURE_SOURCE_VALUES: &[&str] = &["real_world", "fixed", "uploaded", "lab"];
const ROLE_VALUES: &[&str] = &["affected", "fixed", "related"];

/// `(name, description, inputSchema)` entries for the registry. The registry injects
/// `_display`; it is intentionally not part of these schemas.
pub fn tool_specs() -> Vec<(String, String, Value)> {
    let mut specs: Vec<(String, String, Value)> = Vec::new();

    specs.push((
        "asset_list".into(),
        "List contract assets (app/utility/blob) with counts of versions, deployments, findings and retests, plus typed relations. Filter by kind, free-text q, or tag. Read-only and idempotent.".into(),
        obj(
            json!({
                "kind": enum_s(KIND_VALUES, "Filter by asset kind (optional)."),
                "q": s("Free-text search over name/description/tags/version label/artifact/code hash (optional)."),
                "tag": s("Filter by exact tag (optional)."),
            }),
            &[],
        ),
    ));

    specs.push((
        "asset_get".into(),
        "Get one asset's full detail: versions, deployments, typed relations (both directions), linked findings with roles/versions/deployments, retests and counts. Read-only and idempotent.".into(),
        obj(
            json!({
                "asset_id": s("Asset id (e.g. asset_calliope_web or asset_…)."),
            }),
            &["asset_id"],
        ),
    ));

    specs.push((
        "asset_register".into(),
        "Register a new contract asset (a logical contract type). kind is app, utility or blob. Use asset_version_add to attach WASM versions and asset_capture_real to record a real-world deployment.".into(),
        obj(
            json!({
                "name": s("Human-readable asset name."),
                "kind": enum_s(KIND_VALUES, "Contract type: app, utility or blob."),
                "description": s("Short description (optional)."),
                "tags": sa("Optional tags."),
            }),
            &["name", "kind"],
        ),
    ));

    specs.push((
        "asset_update".into(),
        "Update an asset's name, description and/or tags (kind is immutable). At least one field is required.".into(),
        obj(
            json!({
                "asset_id": s("Asset id to update."),
                "name": s("New name (optional)."),
                "description": s("New description (optional)."),
                "tags": sa("Replacement tags list (optional)."),
            }),
            &["asset_id"],
        ),
    ));

    specs.push((
        "asset_version_add".into(),
        "Add a WASM version to an asset from a preset/artifact (artifact_id or preset alias), a sandbox workspace file (workspace_path, e.g. 'target/contracts/chunk.wasm' — relative to the run workspace mounted at /workspace), an uploaded wasm_base64, or a wasm_path, with optional params_hex/state_hex overrides. The WASM is copied into the workbench asset store and hashes are computed. Idempotent: an equivalent version (same asset + code hash + params) is reused. Returns the version (id, hashes, params, artifact_id).".into(),
        obj(
            json!({
                "asset_id": s("Asset id to add the version to."),
                "label": s("Version label (default: artifact name or <source>-<short id>)."),
                "source": enum_s(SOURCE_VALUES, "Version source (default: preset for preset-* artifacts, else uploaded)."),
                "artifact_id": s("Existing contract artifact id to take WASM/params/state from."),
                "preset": s("Preset artifact id or kind alias (same resolution as testnet_import)."),
                "workspace_path": s("A file in THIS run's sandbox workspace, relative to /workspace (e.g. 'target/contracts/chunk.wasm'; a leading '/workspace/' is stripped). Preferred for files cloned/fetched/built in sandbox_exec: the workbench reads <data>/runs/<run>/workspace/<workspace_path> for you."),
                "wasm_path": s("WASM file path. In an agent call: '/workspace/...' or a plain relative path (e.g. 'freehole/contracts/chunk.wasm') is resolved against the run workspace; an absolute host/data path is used by operator/API callers. Agents can equivalently use workspace_path."),
                "wasm_base64": s("Base64-encoded WASM to upload (overrides wasm_path/workspace_path/artifact)."),
                "params_hex": s("Hex parameters override (defaults to the artifact params or empty)."),
                "state_hex": s("Hex default state override (defaults to the artifact default state)."),
                "notes": s("Optional notes stored on the version."),
            }),
            &["asset_id"],
        ),
    ));

    specs.push((
        "asset_link".into(),
        "Add a typed relation between two assets (e.g. app uses utility, utility references blob). Relation must be uses, references, depends_on, part_of or related. Duplicate relations are idempotent. Returns the relation (id).".into(),
        obj(
            json!({
                "from_asset_id": s("Source asset id (the app/utility that uses/references the other)."),
                "to_asset_id": s("Target asset id."),
                "relation": enum_s(RELATION_VALUES, "Typed relation."),
                "note": s("Optional note explaining the relation."),
            }),
            &["from_asset_id", "to_asset_id", "relation"],
        ),
    ));

    specs.push((
        "asset_unlink".into(),
        "Remove an asset relation by relation id. Returns the removed relation.".into(),
        obj(
            json!({
                "relation_id": s("Relation id (arel_…)."),
            }),
            &["relation_id"],
        ),
    ));

    specs.push((
        "asset_capture_real".into(),
        "Capture a real-world contract into an asset version + real deployment. Fetch mode: pass contract_key and no WASM source — reads the contract READ-ONLY over WS GET{return_contract_code:true} from node_url (default ws://127.0.0.1:7509/v1/contract/command); never mutates the node. Manual mode: pass artifact_id/preset/wasm_base64/workspace_path/wasm_path (+ params_hex/state_hex). Give asset_id, or name (+ kind; kind can be inferred from a matching preset/artifact). source defaults to real_world (fixed/uploaded/lab allowed). Stores contract.wasm + state.bin under the asset store and records contract_key, params_hex, state_hash/state_len, node_url. Repeated identical captures are idempotent. Returns {asset, version, deployment, verification, warnings, created}.".into(),
        obj(
            json!({
                "asset_id": s("Existing asset id to attach to (optional; else name is required)."),
                "name": s("Name for a new asset (required when asset_id is absent)."),
                "kind": enum_s(KIND_VALUES, "Kind for a new asset (optional if it can be inferred from a matched preset/artifact)."),
                "description": s("Description for a new asset (optional)."),
                "contract_key": s("Base58 contract key / instance id. With no WASM source this selects read-only fetch mode; for manual uploads it is verified against the derived instance id (mismatch is recorded as a warning)."),
                "node_url": s("Node WS URL for read-only fetch (default ws://127.0.0.1:7509/v1/contract/command; path normalized)."),
                "wasm_base64": s("Base64 WASM for a manual upload."),
                "workspace_path": s("A file in THIS run's sandbox workspace, relative to /workspace (e.g. 'target/contracts/chunk.wasm'); mapped to the run workspace host path automatically."),
                "wasm_path": s("WASM file path: '/workspace/...' or a relative path is resolved against the run workspace in an agent call; absolute host/data paths are for operator/API callers."),
                "artifact_id": s("Existing artifact id for a manual upload (WASM/params/state defaults)."),
                "preset": s("Preset artifact id or kind alias for a manual upload."),
                "params_hex": s("Hex params override."),
                "state_hex": s("Hex state override."),
                "label": s("Version label (default real-<key[..8]> / fixed-… / uploaded-…)."),
                "source": enum_s(CAPTURE_SOURCE_VALUES, "Version source (default real_world)."),
                "notes": s("Optional notes."),
            }),
            &[],
        ),
    ));

    specs.push((
        "asset_import".into(),
        "Import an asset version/deployment into a lab testnet: registers (or reuses) a contract artifact for the version, PUTs WASM+params+state onto the lab nodes via the workbench import path, and records a lab deployment. Target: asset_id (only version), version_id, or deployment_id (path /asset_id/import also accepts asset_id in the path). With no testnet_id, a FRESH lab testnet (1 gateway, 2 peers; lab limits: ≤3 running, ≤1 gateway, ≤2 peers) is created by default; set create_testnet=false to reuse the first running lab testnet. The live node :7509 is never touched. Returns {asset, version, artifact, testnet, instance, deployment, created_testnet, params_hex, state_hash, state_len}.".into(),
        obj(
            json!({
                "asset_id": s("Asset id (use when the asset has exactly one version, or with version_id)."),
                "version_id": s("Asset version id (aver_…)."),
                "deployment_id": s("Asset deployment id (adep_…); resolves its asset/version."),
                "testnet_id": s("Existing LIVE lab testnet id to import onto (no new testnet is created)."),
                "params_hex": s("Hex params override (default: version params → deployment params → artifact params)."),
                "state_hex": s("Hex state override (default: version default/captured state → deployment state → artifact default)."),
                "name": s("Lab instance name (default '<asset name> · <version label>')."),
                "all_nodes": b("Import on every lab node (default true)."),
                "create_testnet": b("Create a fresh lab testnet when testnet_id is absent (default true); false reuses the first running lab testnet."),
                "testnet_name": s("Name for a fresh lab testnet (default asset-<short asset id>)."),
                "gateways": i("Fresh lab testnet gateways (bounded: 1)."),
                "peers": i("Fresh lab testnet peers (bounded: 0–2; default 2)."),
            }),
            &[],
        ),
    ));

    specs.push((
        "asset_link_finding".into(),
        "Link a finding to an asset (optionally a specific version and/or lab/real deployment) with role affected, fixed or related (default affected). The finding must belong to the caller's run. Keeps Finding.asset_ids in sync; idempotent on (finding, asset, role, version, deployment). Returns {link, finding_id, asset_id, role, finding_asset_ids}.".into(),
        obj(
            json!({
                "finding_id": s("Finding id to link."),
                "asset_id": s("Asset id to attach the finding to."),
                "version_id": s("Version id (optional; defaults to the deployment's version when deployment_id is given)."),
                "deployment_id": s("Deployment id (optional; must belong to the asset)."),
                "role": enum_s(ROLE_VALUES, "Role of the asset/version for this finding (default affected)."),
            }),
            &["finding_id", "asset_id"],
        ),
    ));

    specs
}

// ---------------------------------------------------------------------------
// Argument parsing helpers
// ---------------------------------------------------------------------------

fn opt_string(args: &Value, key: &str) -> Result<Option<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let t = s.trim();
            Ok(if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            })
        }
        Some(_) => Err(format!("argument '{key}' must be a string")),
    }
}

fn req_string(args: &Value, key: &str) -> Result<String, String> {
    opt_string(args, key)?.ok_or_else(|| format!("missing required argument '{key}' (non-empty string)"))
}

fn opt_string_list(args: &Value, key: &str) -> Result<Option<Vec<String>>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item
                    .as_str()
                    .ok_or_else(|| format!("argument '{key}' must be an array of strings"))?;
                out.push(s.to_string());
            }
            Ok(Some(out))
        }
        Some(_) => Err(format!("argument '{key}' must be an array of strings")),
    }
}

fn opt_bool(args: &Value, key: &str) -> Result<Option<bool>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(v)) => Ok(Some(*v)),
        Some(_) => Err(format!("argument '{key}' must be a boolean")),
    }
}

fn opt_usize(args: &Value, key: &str) -> Result<Option<usize>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(|n| Some(n as usize))
            .ok_or_else(|| format!("argument '{key}' must be a non-negative integer")),
    }
}

fn err_str(e: anyhow::Error) -> String {
    format!("{e:#}")
}

fn sanitize_error(state: &AppState, msg: &str) -> String {
    let data = state.config.data_dir.display().to_string();
    let mut out = msg.replace(&data, "<data>");
    if let Ok(canon) = std::fs::canonicalize(&state.config.data_dir) {
        let c = canon.display().to_string();
        if c != data && !c.is_empty() {
            out = out.replace(&c, "<data>");
        }
    }
    out
}

/// Resolve a WASM upload path for an agent tool call.
///
/// Agents work in the per-run sandbox where their run workspace is mounted at `/workspace`
/// (the sandbox cwd/HOME); the workbench process sees the same files at
/// `<data>/runs/<run>/workspace`. For a run-scoped agent call all of these resolve to the run
/// workspace: `workspace_path` (relative, or `/workspace/...`), a `wasm_path` written in sandbox
/// form (`/workspace/...`), and a plain **relative** `wasm_path` (e.g. `freehole/contracts/x.wasm`,
/// since the sandbox cwd is `/workspace`). An absolute host/data `wasm_path` is passed through
/// unchanged (operator/API callers). The resolved path must stay inside the run workspace and be
/// a regular file.
fn resolve_upload_path(
    state: &AppState,
    caller_run_id: &str,
    wasm_path: Option<String>,
    workspace_path: Option<String>,
) -> Result<Option<String>, String> {
    if wasm_path.is_some() && workspace_path.is_some() {
        return Err("pass either 'wasm_path' or 'workspace_path', not both".into());
    }
    let run_scoped = !caller_run_id.trim().is_empty();
    let rel: Option<String> = if let Some(w) = workspace_path {
        Some(w)
    } else if let Some(p) = wasm_path {
        let trimmed = p.trim();
        if trimmed == "/workspace" || trimmed.starts_with("/workspace/") {
            Some(
                trimmed
                    .trim_start_matches("/workspace")
                    .trim_start_matches('/')
                    .to_string(),
            )
        } else if run_scoped && !trimmed.is_empty() && !trimmed.starts_with('/') {
            // Sandbox cwd is /workspace: a relative path in an agent call is workspace-relative.
            Some(trimmed.to_string())
        } else {
            return Ok(Some(p));
        }
    } else {
        return Ok(None);
    };
    let Some(rel) = rel else {
        return Ok(None);
    };
    resolve_run_workspace_file(state, caller_run_id, &rel).map(Some)
}

fn resolve_run_workspace_file(state: &AppState, run_id: &str, rel: &str) -> Result<String, String> {
    let rel = rel.trim();
    let rel = rel.strip_prefix("/workspace").unwrap_or(rel);
    let rel = rel.trim_start_matches('/');
    if rel.is_empty() {
        return Err(
            "provide a file inside the run workspace (e.g. workspace_path='target/contracts/chunk.wasm' or wasm_path='/workspace/target/contracts/chunk.wasm')"
                .into(),
        );
    }
    if rel.split('/').any(|c| c.is_empty() || c == "." || c == "..") {
        return Err(format!(
            "path '{rel}' must be a clean relative path inside /workspace"
        ));
    }
    let run_id = run_id.trim();
    if run_id.is_empty() {
        return Err("workspace_path/wasm_path requires a run-scoped caller (no run id in the tool context)".into());
    }
    let root = crate::sandbox::ensure_workspace(state, run_id)
        .map_err(|_| "the run workspace is not available".to_string())?;
    let canon_root = std::fs::canonicalize(&root)
        .map_err(|_| "the run workspace is not available".to_string())?;
    let canon = std::fs::canonicalize(root.join(rel)).map_err(|_| {
        format!(
            "file '{rel}' not found in the run workspace (write or copy it there in sandbox_exec / workspace_write first)"
        )
    })?;
    if !canon.starts_with(&canon_root) {
        return Err(format!("path '{rel}' escapes the run workspace"));
    }
    if !canon.is_file() {
        return Err(format!("path '{rel}' is not a regular file"));
    }
    Ok(canon.display().to_string())
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

/// Execute one `asset_*` tool. `caller_run_id` / `caller_agent_id` come from the MCP caller
/// context; `asset_link_finding` requires the finding to belong to `caller_run_id` when it is
/// non-empty. Errors are human-readable strings with host data paths redacted.
pub async fn dispatch(
    state: &Arc<AppState>,
    caller_run_id: &str,
    caller_agent_id: &str,
    name: &str,
    args: &Value,
) -> Result<Value, String> {
    let _ = caller_agent_id;
    let result = dispatch_inner(state, caller_run_id, name, args).await;
    result.map_err(|e| sanitize_error(state, &e))
}

async fn dispatch_inner(
    state: &Arc<AppState>,
    caller_run_id: &str,
    name: &str,
    args: &Value,
) -> Result<Value, String> {
    if !args.is_object() {
        return Err("arguments must be a JSON object".into());
    }
    match name {
        "asset_list" => {
            let kind = opt_string(args, "kind")?;
            let q = opt_string(args, "q")?;
            let tag = opt_string(args, "tag")?;
            let out = store::list_assets_view(
                state,
                kind.as_deref(),
                q.as_deref(),
                tag.as_deref(),
            )
            .map_err(err_str)?;
            Ok(out)
        }
        "asset_get" => {
            let asset_id = req_string(args, "asset_id")?;
            store::asset_detail(state, &asset_id).map_err(err_str)
        }
        "asset_register" => {
            let name = req_string(args, "name")?;
            let kind = req_string(args, "kind")?;
            let description = opt_string(args, "description")?;
            let tags = opt_string_list(args, "tags")?;
            let asset = store::create_asset(
                state,
                CreateAssetRequest {
                    name,
                    kind: Some(kind),
                    description,
                    tags,
                    metadata: None,
                },
            )
            .map_err(err_str)?;
            Ok(json!({"asset": asset}))
        }
        "asset_update" => {
            let asset_id = req_string(args, "asset_id")?;
            let name = opt_string(args, "name")?;
            let description = opt_string(args, "description")?;
            let tags = opt_string_list(args, "tags")?;
            if name.is_none() && description.is_none() && tags.is_none() {
                return Err(
                    "asset_update needs at least one of 'name', 'description' or 'tags'".into(),
                );
            }
            let asset = store::update_asset(
                state,
                &asset_id,
                UpdateAssetRequest {
                    name,
                    description,
                    tags,
                    metadata: None,
                },
            )
            .map_err(err_str)?;
            Ok(json!({"asset": asset}))
        }
        "asset_version_add" => {
            let asset_id = req_string(args, "asset_id")?;
            let wasm_path = resolve_upload_path(
                state,
                caller_run_id,
                opt_string(args, "wasm_path")?,
                opt_string(args, "workspace_path")?,
            )?;
            let req = AddVersionRequest {
                label: opt_string(args, "label")?,
                source: opt_string(args, "source")?,
                artifact_id: opt_string(args, "artifact_id")?,
                preset: opt_string(args, "preset")?,
                wasm_path,
                wasm_base64: opt_string(args, "wasm_base64")?,
                params_hex: opt_string(args, "params_hex")?,
                state_hex: opt_string(args, "state_hex")?,
                notes: opt_string(args, "notes")?,
                metadata: None,
            };
            let version = store::add_version(state, &asset_id, req).map_err(err_str)?;
            Ok(json!({"asset_id": asset_id, "version": version}))
        }
        "asset_link" => {
            let from = req_string(args, "from_asset_id")?;
            let to = req_string(args, "to_asset_id")?;
            let relation = req_string(args, "relation")?;
            let note = opt_string(args, "note")?;
            let rel = store::add_relation(
                state,
                &from,
                LinkRequest {
                    from_asset_id: None,
                    to_asset_id: to,
                    relation,
                    note,
                },
            )
            .map_err(err_str)?;
            Ok(json!({"relation": rel}))
        }
        "asset_unlink" => {
            let relation_id = req_string(args, "relation_id")?;
            let rel = store::remove_relation(state, None, &relation_id).map_err(err_str)?;
            Ok(json!({"ok": true, "relation": rel}))
        }
        "asset_capture_real" => {
            let wasm_path = resolve_upload_path(
                state,
                caller_run_id,
                opt_string(args, "wasm_path")?,
                opt_string(args, "workspace_path")?,
            )?;
            let req = CaptureRealRequest {
                asset_id: opt_string(args, "asset_id")?,
                name: opt_string(args, "name")?,
                kind: opt_string(args, "kind")?,
                description: opt_string(args, "description")?,
                contract_key: opt_string(args, "contract_key")?,
                node_url: opt_string(args, "node_url")?,
                wasm_base64: opt_string(args, "wasm_base64")?,
                wasm_path,
                artifact_id: opt_string(args, "artifact_id")?,
                preset: opt_string(args, "preset")?,
                params_hex: opt_string(args, "params_hex")?,
                state_hex: opt_string(args, "state_hex")?,
                label: opt_string(args, "label")?,
                source: opt_string(args, "source")?,
                notes: opt_string(args, "notes")?,
            };
            capture::capture_real(state, req).await.map_err(err_str)
        }
        "asset_import" => {
            let req = ImportToTestnetRequest {
                asset_id: opt_string(args, "asset_id")?,
                version_id: opt_string(args, "version_id")?,
                deployment_id: opt_string(args, "deployment_id")?,
                testnet_id: opt_string(args, "testnet_id")?,
                params_hex: opt_string(args, "params_hex")?,
                state_hex: opt_string(args, "state_hex")?,
                name: opt_string(args, "name")?,
                all_nodes: opt_bool(args, "all_nodes")?,
                create_testnet: opt_bool(args, "create_testnet")?,
                testnet_name: opt_string(args, "testnet_name")?,
                gateways: opt_usize(args, "gateways")?,
                peers: opt_usize(args, "peers")?,
            };
            capture::import_to_testnet(state, req).await.map_err(err_str)
        }
        "asset_link_finding" => {
            let finding_id = req_string(args, "finding_id")?;
            let asset_id = req_string(args, "asset_id")?;
            let version_id = opt_string(args, "version_id")?;
            let deployment_id = opt_string(args, "deployment_id")?;
            let role = opt_string(args, "role")?;
            let finding = state
                .db
                .get_finding(&finding_id)
                .map_err(|e| format!("{e:#}"))?
                .ok_or_else(|| format!("unknown finding '{finding_id}'"))?;
            if !caller_run_id.trim().is_empty()
                && finding.run_id.as_deref() != Some(caller_run_id.trim())
            {
                return Err(format!(
                    "finding '{finding_id}' does not belong to this run; only findings of the calling run can be linked"
                ));
            }
            let link = store::attach_finding(
                state,
                &finding.id,
                &asset_id,
                version_id.as_deref(),
                deployment_id.as_deref(),
                role.as_deref(),
            )
            .map_err(err_str)?;
            let updated = state
                .db
                .get_finding(&finding.id)
                .map_err(|e| format!("{e:#}"))?
                .map(|f| f.asset_ids)
                .unwrap_or_default();
            Ok(json!({
                "link": link,
                "finding_id": finding.id,
                "asset_id": asset_id,
                "role": link.role,
                "finding_asset_ids": updated,
            }))
        }
        other => Err(format!("unknown asset tool '{other}'")),
    }
}
