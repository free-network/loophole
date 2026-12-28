//! Real-world contract capture (read-only WS `Get{return_contract_code:true}` or manual
//! upload) and import of an asset version/deployment into a lab testnet.
//!
//! Constraints enforced here:
//! * **GET only** — the capture path never sends PUT/UPDATE to any node, so it is safe against
//!   the live node (`:7509`); only the lab-testnet import path PUTs, and only to workbench lab
//!   testnets.
//! * bounded sizes: WASM ≤ 16 MiB, state ≤ 8 MiB, params ≤ 1 MiB;
//! * fetched code/params are verified against the requested contract key (derived instance id
//!   and code hash must match); manual uploads with a supplied key record any mismatch;
//! * fresh lab testnets are bounded like agent testnets (exactly 1 gateway, ≤ 2 peers, ≤ 3
//!   running/starting lab testnets) and are serialized against concurrent creations.

use super::store;
use crate::freenet::ws::{self, WsClient};
use crate::keys;
use crate::model::*;
use crate::state::AppState;
use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Default read-only capture endpoint: the live Freenet node's native WS client API.
pub const DEFAULT_REAL_NODE_URL: &str = "ws://127.0.0.1:7509/v1/contract/command";
/// Connect + GET timeout for read-only capture.
pub const CAPTURE_WS_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum captured/uploaded WASM size.
pub const MAX_CAPTURE_WASM_BYTES: usize = 16 * 1024 * 1024;
/// Maximum captured/uploaded state size.
pub const MAX_CAPTURE_STATE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum captured/uploaded params size.
pub const MAX_CAPTURE_PARAMS_BYTES: usize = 1024 * 1024;
/// Agent-style lab testnet limits for testnets created by asset import.
pub const MAX_RUNNING_LAB_TESTNETS: usize = 3;
pub const MAX_LAB_GATEWAYS: usize = 1;
pub const MAX_LAB_PEERS: usize = 2;

/// `POST /api/assets/capture` / `asset_capture_real` body.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CaptureRealRequest {
    /// Existing asset to attach the captured version/deployment to (`name` ignored when set).
    #[serde(default)]
    pub asset_id: Option<String>,
    /// Name for a new asset (required when `asset_id` is absent).
    #[serde(default)]
    pub name: Option<String>,
    /// `app` | `utility` | `blob` (or a known artifact kind alias); inferred from a matched
    /// preset/artifact when omitted.
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    /// Contract key (base58 instance id). With no WASM source this selects read-only fetch mode.
    #[serde(default)]
    pub contract_key: Option<String>,
    /// Node WS URL (default [`DEFAULT_REAL_NODE_URL`]); normalized to the native WS command path.
    #[serde(default)]
    pub node_url: Option<String>,
    #[serde(default)]
    pub wasm_base64: Option<String>,
    #[serde(default)]
    pub wasm_path: Option<String>,
    #[serde(default)]
    pub artifact_id: Option<String>,
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub params_hex: Option<String>,
    #[serde(default)]
    pub state_hex: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    /// `real_world` (default) | `fixed` | `uploaded` | `lab`.
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

/// `POST /api/assets/:id/import` / `asset_import` body.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ImportToTestnetRequest {
    #[serde(default)]
    pub asset_id: Option<String>,
    #[serde(default)]
    pub version_id: Option<String>,
    #[serde(default)]
    pub deployment_id: Option<String>,
    /// Import onto this existing live lab testnet; when absent a fresh one is created by
    /// default (`create_testnet` defaults to true).
    #[serde(default)]
    pub testnet_id: Option<String>,
    #[serde(default)]
    pub params_hex: Option<String>,
    #[serde(default)]
    pub state_hex: Option<String>,
    /// Lab `ContractInstance` name (default `<asset name> · <version label>`).
    #[serde(default)]
    pub name: Option<String>,
    /// Import on every node of the lab testnet (default true).
    #[serde(default)]
    pub all_nodes: Option<bool>,
    /// Create a fresh lab testnet when `testnet_id` is absent (default true); when false the
    /// first running lab testnet is used (error if none).
    #[serde(default)]
    pub create_testnet: Option<bool>,
    /// Name for a freshly created lab testnet (default `asset-<short asset id>`).
    #[serde(default)]
    pub testnet_name: Option<String>,
    /// Fresh lab testnet size (bounded: 1 gateway, ≤ 2 peers; defaults 1/2).
    #[serde(default)]
    pub gateways: Option<usize>,
    #[serde(default)]
    pub peers: Option<usize>,
}

// ---------------------------------------------------------------------------
// URL / key helpers
// ---------------------------------------------------------------------------

/// Normalize a node URL for the native WS client API: accepts bare `host:port`, `http(s)://`
/// or `ws(s)://`, appends `/v1/contract/command` when no path is given (query preserved), and
/// trims a trailing slash. Defaults to [`DEFAULT_REAL_NODE_URL`].
pub fn normalize_node_url(raw: Option<&str>) -> String {
    let Some(raw) = store::trim_opt(raw) else {
        return DEFAULT_REAL_NODE_URL.to_string();
    };
    let mut u = raw.to_string();
    if let Some(rest) = u.strip_prefix("http://") {
        u = format!("ws://{rest}");
    } else if let Some(rest) = u.strip_prefix("https://") {
        u = format!("wss://{rest}");
    } else if !u.starts_with("ws://") && !u.starts_with("wss://") {
        u = format!("ws://{u}");
    }
    let (base, query) = match u.split_once('?') {
        Some((b, q)) => (b.to_string(), Some(q.to_string())),
        None => (u.clone(), None),
    };
    let base = base.trim_end_matches('/');
    let after_scheme = match base.find("://") {
        Some(idx) => &base[idx + 3..],
        None => base,
    };
    let has_path = after_scheme.contains('/');
    let mut out = if has_path {
        base.to_string()
    } else {
        format!("{base}/v1/contract/command")
    };
    if let Some(q) = query.filter(|q| !q.is_empty()) {
        out.push('?');
        out.push_str(&q);
    }
    out
}

fn validate_contract_key(key: &str) -> Result<()> {
    let k = key.trim();
    if k.is_empty() {
        bail!("contract_key is empty");
    }
    freenet_stdlib::prelude::ContractInstanceId::from_base58(k)
        .map(|_| ())
        .map_err(|e| anyhow!("invalid contract_key '{k}': {e}"))
}

fn parse_kind_alias(raw: &str) -> Result<AssetKind> {
    match store::parse_asset_kind(raw) {
        Ok(k) => Ok(k),
        Err(_) => store::artifact_kind_to_asset_kind(raw)
            .ok_or_else(|| anyhow!("invalid asset kind '{raw}' (expected app, utility or blob)")),
    }
}

fn resolve_capture_kind(
    req_kind: Option<&str>,
    explicit_artifact: Option<&ContractArtifact>,
    matched_artifact: Option<&ContractArtifact>,
) -> Result<AssetKind> {
    if let Some(raw) = store::trim_opt(req_kind) {
        return parse_kind_alias(raw);
    }
    if let Some(a) = explicit_artifact.or(matched_artifact) {
        if let Some(k) = store::artifact_kind_to_asset_kind(&a.kind) {
            return Ok(k);
        }
    }
    bail!(
        "kind is required (app | utility | blob): pass kind when it cannot be inferred from a preset/artifact"
    )
}

/// True when `artifact` is byte-identical to the captured/uploaded code+params+state (so a
/// version can reference it and later imports can reuse it).
fn artifact_matches(
    state: &AppState,
    artifact: &ContractArtifact,
    code_hash_hex: &str,
    params_hex: &str,
    state_bytes: &[u8],
) -> bool {
    if !artifact.code_hash_hex.eq_ignore_ascii_case(code_hash_hex) {
        return false;
    }
    if !artifact.params_hex.trim().eq_ignore_ascii_case(params_hex) {
        return false;
    }
    match crate::freenet::contracts::load_artifact_parts(state, artifact, None, None) {
        Ok((wasm, params, state)) => {
            hex::encode(keys::wasm_code_hash(&wasm)) == code_hash_hex.to_ascii_lowercase()
                && hex::encode(&params) == params_hex
                && state == state_bytes
        }
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// capture_real
// ---------------------------------------------------------------------------

/// Capture a real-world contract into an asset version + real deployment.
///
/// Two modes:
/// * **fetch** — `contract_key` given and no WASM source: read-only WS `Get` with
///   `return_contract_code: true` against `node_url` (default `ws://127.0.0.1:7509/v1/contract/command`);
///   the returned WASM/params must derive the requested instance id and code hash.
/// * **manual** — WASM from `wasm_base64` / `wasm_path` / `artifact_id` / `preset`, plus optional
///   `params_hex` / `state_hex`; the contract key defaults to the derived instance id and a
///   supplied key that does not match is recorded (with a warning) rather than rejected.
///
/// Resolves the asset (`asset_id`, else `name` + `kind` or inferred kind), stores `contract.wasm`
/// and `state.bin` under `<data_dir>/contract-assets/<asset>/<version>/`, creates a version
/// (`source` default `real_world`, label default `real-<key[..8]>` / `fixed-…`) and a real
/// `AssetDeployment` (`contract_key`, `params_hex`, `state_hash`, `state_len`, `node_url`).
/// Repeated identical captures are idempotent (existing version + deployment are reused);
/// captures with a changed state create a new version.
pub async fn capture_real(state: &Arc<AppState>, req: CaptureRealRequest) -> Result<Value> {
    let contract_key_in = store::opt_trim(&req.contract_key).map(str::to_string);
    let node_url_in = store::opt_trim(&req.node_url).map(str::to_string);
    let has_wasm_source = store::opt_trim(&req.wasm_base64).is_some()
        || store::opt_trim(&req.wasm_path).is_some()
        || store::opt_trim(&req.artifact_id).is_some()
        || store::opt_trim(&req.preset).is_some();
    let fetch_mode = contract_key_in.is_some() && !has_wasm_source;

    let source = store::valid_source(req.source.as_deref(), "real_world")?;
    if !matches!(source.as_str(), "real_world" | "fixed" | "uploaded" | "lab") {
        bail!(
            "invalid capture source '{source}' (expected real_world, fixed, uploaded or lab)"
        );
    }

    let mut warnings: Vec<String> = Vec::new();
    let mut explicit_artifact: Option<ContractArtifact> = None;
    let node_url_used: Option<String>;
    let requested_key: Option<String>;
    let mut verification = Map::new();

    let (wasm, params, state_bytes) = if fetch_mode {
        let requested = contract_key_in.clone().unwrap_or_default();
        validate_contract_key(&requested)?;
        let url = normalize_node_url(
            node_url_in
                .as_deref()
                .or(Some(state.config.real_node_url.as_str())),
        );
        let mut client = WsClient::connect(&url)
            .await
            .map_err(|e| anyhow!("connect to node {url} for read-only capture failed: {e:#}"))?;
        let cap = client
            .get_contract_with_code(&requested, CAPTURE_WS_TIMEOUT)
            .await
            .map_err(|e| anyhow!("read-only capture from {url} failed: {e:#}"))?;
        if cap.wasm.is_empty() {
            bail!("node {url} returned empty WASM for contract {requested}");
        }
        if cap.wasm.len() > MAX_CAPTURE_WASM_BYTES {
            bail!(
                "captured WASM too large ({} bytes; max {MAX_CAPTURE_WASM_BYTES})",
                cap.wasm.len()
            );
        }
        if cap.params.len() > MAX_CAPTURE_PARAMS_BYTES {
            bail!(
                "captured params too large ({} bytes; max {MAX_CAPTURE_PARAMS_BYTES})",
                cap.params.len()
            );
        }
        if cap.state.len() > MAX_CAPTURE_STATE_BYTES {
            bail!(
                "captured state too large ({} bytes; max {MAX_CAPTURE_STATE_BYTES})",
                cap.state.len()
            );
        }
        let ck = ws::contract_key(&cap.wasm, &cap.params);
        let derived_instance = ck.encoded_contract_id();
        let derived_code_hash = ck.encoded_code_hash();
        if cap.instance_b58 != requested {
            bail!(
                "node {url} answered for contract {} while {requested} was requested",
                cap.instance_b58
            );
        }
        if derived_instance != requested {
            bail!(
                "node {url} returned code+params for {requested} that derive instance id {derived_instance}; refusing inconsistent capture"
            );
        }
        if cap.code_hash_b58 != derived_code_hash {
            bail!(
                "node {url} reported code hash {} but the returned WASM hashes to {derived_code_hash}",
                cap.code_hash_b58
            );
        }
        verification.insert("mode".into(), json!("fetch"));
        verification.insert("node_url".into(), json!(url));
        verification.insert("requested_contract_key".into(), json!(requested));
        verification.insert("derived_instance_id_b58".into(), json!(derived_instance));
        verification.insert("derived_code_hash_b58".into(), json!(derived_code_hash));
        verification.insert("node_reported_instance_id_b58".into(), json!(cap.instance_b58));
        verification.insert("node_reported_code_hash_b58".into(), json!(cap.code_hash_b58));
        verification.insert("key_match".into(), json!(true));
        requested_key = Some(requested);
        node_url_used = Some(url);
        (cap.wasm, cap.params, cap.state)
    } else {
        if contract_key_in.is_none() && !has_wasm_source {
            bail!(
                "capture needs contract_key (read-only fetch) or one of wasm_base64, wasm_path, artifact_id, preset (manual upload)"
            );
        }
        let artifact = store::resolve_artifact_opt(state, req.artifact_id.as_deref(), req.preset.as_deref())?;
        let (mut wasm, mut params, mut st) : (Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>) =
            (None, None, None);
        if let Some(a) = &artifact {
            let (w, p, s) = crate::freenet::contracts::load_artifact_parts(state, a, None, None)
                .map_err(|e| anyhow!("load artifact '{}': {e:#}", a.id))?;
            wasm = Some(w);
            params = Some(p);
            st = Some(s);
        }
        if let Some(p) = store::opt_trim(&req.wasm_path) {
            wasm = Some(store::read_file_max(
                "wasm_path",
                Path::new(p),
                MAX_CAPTURE_WASM_BYTES,
            )?);
        }
        if let Some(b64) = store::opt_trim(&req.wasm_base64) {
            wasm = Some(store::decode_base64_max(
                "wasm_base64",
                b64,
                MAX_CAPTURE_WASM_BYTES,
            )?);
        }
        let wasm = wasm.ok_or_else(|| {
            anyhow!(
                "capture needs contract_key (read-only fetch) or one of wasm_base64, wasm_path, artifact_id, preset (manual upload)"
            )
        })?;
        if wasm.is_empty() {
            bail!("wasm is empty");
        }
        if wasm.len() > MAX_CAPTURE_WASM_BYTES {
            bail!(
                "wasm too large ({} bytes; max {MAX_CAPTURE_WASM_BYTES})",
                wasm.len()
            );
        }
        if let Some(h) = store::opt_trim(&req.params_hex) {
            params = Some(store::decode_hex_max(
                "params_hex",
                h,
                MAX_CAPTURE_PARAMS_BYTES,
            )?);
        }
        if let Some(h) = store::opt_trim(&req.state_hex) {
            st = Some(store::decode_hex_max(
                "state_hex",
                h,
                MAX_CAPTURE_STATE_BYTES,
            )?);
        }
        let params = params.unwrap_or_default();
        let st = st.unwrap_or_default();
        if params.len() > MAX_CAPTURE_PARAMS_BYTES {
            bail!(
                "params too large ({} bytes; max {MAX_CAPTURE_PARAMS_BYTES})",
                params.len()
            );
        }
        if st.len() > MAX_CAPTURE_STATE_BYTES {
            bail!(
                "state too large ({} bytes; max {MAX_CAPTURE_STATE_BYTES})",
                st.len()
            );
        }
        let ck = ws::contract_key(&wasm, &params);
        let derived_instance = ck.encoded_contract_id();
        let derived_code_hash = ck.encoded_code_hash();
        let (deployment_key, key_match) = match &contract_key_in {
            Some(k) => {
                validate_contract_key(k)?;
                let k = k.trim().to_string();
                let m = k == derived_instance;
                (k, m)
            }
            None => (derived_instance.clone(), true),
        };
        if !key_match {
            warnings.push(format!(
                "supplied contract_key {deployment_key} does not match the instance id {derived_instance} derived from the uploaded WASM+params"
            ));
        }
        verification.insert("mode".into(), json!("manual"));
        verification.insert("requested_contract_key".into(), json!(contract_key_in));
        verification.insert("derived_instance_id_b58".into(), json!(derived_instance));
        verification.insert("derived_code_hash_b58".into(), json!(derived_code_hash));
        verification.insert("key_match".into(), json!(key_match));
        verification.insert("wasm_source".into(), json!(manual_wasm_source(&req)));
        verification.insert(
            "state_source".into(),
            json!(if store::opt_trim(&req.state_hex).is_some() {
                "state_hex"
            } else if artifact.is_some() {
                "artifact"
            } else {
                "empty"
            }),
        );
        requested_key = Some(deployment_key);
        node_url_used = node_url_in.as_deref().map(|u| normalize_node_url(Some(u)));
        explicit_artifact = artifact;
        (wasm, params, st)
    };

    let ck = ws::contract_key(&wasm, &params);
    let derived_instance = ck.encoded_contract_id();
    let derived_code_hash_b58 = ck.encoded_code_hash();
    let code_hash = keys::wasm_code_hash(&wasm);
    let code_hash_hex = hex::encode(code_hash);
    let code_hash_b58 = keys::base58(&code_hash);
    if code_hash_b58 != derived_code_hash_b58 {
        bail!("internal error: code hash derivation mismatch");
    }
    let params_hex = hex::encode(&params);
    let params_len = params.len();
    let state_hash = ws::blake3_hex(&state_bytes);
    let state_len = state_bytes.len();
    let deployment_key = requested_key
        .clone()
        .unwrap_or_else(|| derived_instance.clone());

    let matched_artifact: Option<ContractArtifact> = state
        .db
        .list_artifacts()?
        .into_iter()
        .find(|a| a.code_hash_hex.eq_ignore_ascii_case(&code_hash_hex));
    let kind_artifact: Option<&ContractArtifact> = explicit_artifact
        .as_ref()
        .or(matched_artifact.as_ref());

    let (asset, asset_existed) = if let Some(aid) = store::opt_trim(&req.asset_id) {
        let asset = state
            .db
            .get_asset(aid)?
            .ok_or_else(|| anyhow!("unknown asset '{aid}'"))?;
        if let Some(raw) = store::trim_opt(req.kind.as_deref()) {
            let requested_kind = parse_kind_alias(raw)?;
            if requested_kind != asset.kind {
                bail!(
                    "asset '{}' is kind '{}', not '{}'",
                    asset.id,
                    asset.kind.as_str(),
                    requested_kind.as_str()
                );
            }
        }
        (asset, true)
    } else {
        let name = store::trim_opt(req.name.as_deref()).ok_or_else(|| {
            anyhow!("capture needs asset_id, or name (+ kind) to register a new asset")
        })?;
        let kind = resolve_capture_kind(
            req.kind.as_deref(),
            explicit_artifact.as_ref(),
            matched_artifact.as_ref(),
        )?;
        // Check the contract family before creating anything, so a mismatched kind never
        // leaves an orphan asset behind.
        if let Some(a) = kind_artifact {
            if let Some(k) = store::artifact_kind_to_asset_kind(&a.kind) {
                if k != kind {
                    bail!(
                        "contract family '{}' ({}) does not match requested asset kind '{}'",
                        a.kind,
                        k.as_str(),
                        kind.as_str()
                    );
                }
            }
        }
        let description = match store::trim_opt(req.description.as_deref()) {
            Some(d) => d.to_string(),
            None => {
                if fetch_mode {
                    format!(
                        "Real-world contract captured read-only from {}",
                        node_url_used.as_deref().unwrap_or(&state.config.real_node_url)
                    )
                } else {
                    "Contract version registered from a manual capture/upload.".to_string()
                }
            }
        };
        let metadata = json!({
            "origin": "capture_real",
            "capture_mode": if fetch_mode { "fetch" } else { "manual" },
            "source": source,
            "contract_key": deployment_key,
        });
        let asset = store::create_asset(
            state,
            store::CreateAssetRequest {
                name: name.to_string(),
                kind: Some(kind.as_str().to_string()),
                description: Some(description),
                tags: None,
                metadata: Some(metadata),
            },
        )?;
        (asset, false)
    };

    // Reject mixing contract families across asset kinds when the artifact kind is known.
    if let Some(a) = kind_artifact {
        store::validate_artifact_for_asset(a, &asset)?;
    }

    let artifact_id = kind_artifact
        .filter(|a| artifact_matches(state, a, &code_hash_hex, &params_hex, &state_bytes))
        .map(|a| a.id.clone());
    verification.insert(
        "artifact_id".into(),
        artifact_id.clone().map(Value::String).unwrap_or(Value::Null),
    );
    verification.insert("code_hash_hex".into(), json!(code_hash_hex));
    verification.insert("code_hash_b58".into(), json!(code_hash_b58));
    verification.insert("wasm_len".into(), json!(wasm.len()));
    verification.insert("params_len".into(), json!(params_len));
    verification.insert("state_hash".into(), json!(state_hash));
    verification.insert("state_len".into(), json!(state_len));

    let key_short: String = deployment_key.chars().take(8).collect();
    let default_label = match source.as_str() {
        "fixed" => format!("fixed-{key_short}"),
        "uploaded" => format!("uploaded-{key_short}"),
        "lab" => format!("lab-{key_short}"),
        _ => format!("real-{key_short}"),
    };
    let label = store::trim_opt(req.label.as_deref())
        .map(str::to_string)
        .unwrap_or(default_label);
    let default_notes = if fetch_mode {
        format!(
            "Read-only capture from {} (WS Get return_contract_code=true); contract_key {}",
            node_url_used.as_deref().unwrap_or(""),
            deployment_key
        )
    } else {
        format!(
            "Manual upload/capture; contract_key {}",
            deployment_key
        )
    };
    let notes = store::trim_opt(req.notes.as_deref())
        .map(str::to_string)
        .unwrap_or(default_notes);

    let version_meta = json!({
        "origin": "capture_real",
        "capture_mode": if fetch_mode { "fetch" } else { "manual" },
        "verification": Value::Object(verification.clone()),
        "artifact_kind": kind_artifact.map(|a| a.kind.clone()),
        "warnings": warnings.clone(),
    });
    let (version, version_created) = store::create_version(
        state,
        &asset,
        store::VersionInput {
            seed_id: None,
            label: Some(label),
            fallback_label: None,
            source: source.clone(),
            artifact_id,
            wasm,
            params: Some(params),
            state: Some(state_bytes),
            force_state_file: true,
            dedupe_state: true,
            notes,
            metadata: version_meta,
        },
    )?;

    let existing_deployment = state
        .db
        .list_asset_deployments(&asset.id)?
        .into_iter()
        .rev()
        .find(|d| {
            d.environment == "real"
                && d.version_id.as_deref() == Some(version.id.as_str())
                && d.contract_key.as_deref() == Some(deployment_key.as_str())
                && d.node_url == node_url_used
        });
    let (deployment, deployment_created) = match existing_deployment {
        Some(d) => (d, false),
        None => {
            let d = AssetDeployment {
                id: new_id("adep"),
                asset_id: asset.id.clone(),
                version_id: Some(version.id.clone()),
                environment: "real".to_string(),
                testnet_id: None,
                instance_id: None,
                contract_key: Some(deployment_key.clone()),
                params_hex: Some(params_hex.clone()),
                state_hash: Some(state_hash.clone()),
                state_len: Some(state_len),
                node_url: node_url_used.clone(),
                notes: if fetch_mode {
                    format!(
                        "Captured read-only from {} (GET return_contract_code=true)",
                        node_url_used.as_deref().unwrap_or("")
                    )
                } else {
                    "Manual upload/capture (real deployment record)".to_string()
                },
                created_at: now_iso(),
            };
            state.db.save_asset_deployment(&d)?;
            (d, true)
        }
    };

    if version_created || deployment_created || !asset_existed {
        let _ = store::sync_asset_graph(state);
        state.emit(
            "asset",
            None,
            None,
            json!({
                "action": "captured_real",
                "asset_id": asset.id,
                "version_id": version.id,
                "deployment_id": deployment.id,
                "mode": if fetch_mode { "fetch" } else { "manual" },
                "source": source,
            }),
        );
    }

    let captured = json!({
        "mode": if fetch_mode { "fetch" } else { "manual" },
        "node_url": node_url_used,
        "contract_key": deployment_key,
        "derived_instance_id_b58": derived_instance,
        "code_hash_hex": code_hash_hex,
        "code_hash_b58": code_hash_b58,
        "wasm_len": version.wasm_len,
        "params_len": params_len,
        "state_hash": state_hash,
        "state_len": state_len,
        "label": version.label,
        "source": version.source,
    });
    Ok(json!({
        "asset": asset,
        "version": version,
        "deployment": deployment,
        "verification": Value::Object(verification),
        "warnings": warnings,
        "captured": captured,
        "created": {
            "asset": !asset_existed,
            "version": version_created,
            "deployment": deployment_created,
        },
    }))
}

fn manual_wasm_source(req: &CaptureRealRequest) -> &'static str {
    if store::opt_trim(&req.wasm_base64).is_some() {
        "wasm_base64"
    } else if store::opt_trim(&req.wasm_path).is_some() {
        "wasm_path"
    } else if store::opt_trim(&req.artifact_id).is_some() {
        "artifact_id"
    } else if store::opt_trim(&req.preset).is_some() {
        "preset"
    } else {
        "none"
    }
}

// ---------------------------------------------------------------------------
// import_to_testnet
// ---------------------------------------------------------------------------

/// Resolved import target: which asset/version/deployment to materialize.
#[derive(Debug, Clone)]
pub struct ImportTarget {
    pub asset: Asset,
    pub version: AssetVersion,
    /// Existing deployment used for params/state fallbacks (or the explicitly requested one).
    pub deployment: Option<AssetDeployment>,
    /// True when the caller named a specific deployment.
    pub explicit_deployment: bool,
}

/// Everything needed to PUT an asset version onto a lab testnet, after resolving parameters,
/// state and the backing contract artifact (no testnet side effects).
#[derive(Debug, Clone)]
pub struct PreparedImport {
    pub asset: Asset,
    /// Version with `artifact_id` updated when a new artifact was registered for it.
    pub version: AssetVersion,
    /// Existing deployment used as a fallback, if any.
    pub deployment: Option<AssetDeployment>,
    pub artifact: ContractArtifact,
    /// True when an existing matching artifact was reused instead of registering a new one.
    pub artifact_reused: bool,
    pub params_hex: String,
    pub state: Vec<u8>,
    pub state_hash: String,
    pub state_len: usize,
}

/// Resolve which asset/version/deployment an import request refers to.
///
/// * `version_id` → that version (and its asset); `deployment_id` must match it if given,
///   otherwise the default real deployment for that version is used for params/state defaults.
/// * `deployment_id` (without version) → that deployment's version, or the asset's only version.
/// * `asset_id` (without version/deployment) → the asset's only version; an asset with more than
///   one version is ambiguous and requires `version_id` or `deployment_id`.
pub fn resolve_import_target(
    state: &AppState,
    req: &ImportToTestnetRequest,
) -> Result<ImportTarget> {
    let asset_id_in = store::opt_trim(&req.asset_id);
    let version_id_in = store::opt_trim(&req.version_id);
    let deployment_id_in = store::opt_trim(&req.deployment_id);
    if asset_id_in.is_none() && version_id_in.is_none() && deployment_id_in.is_none() {
        bail!("asset_import needs one of asset_id, version_id or deployment_id");
    }

    if let Some(vid) = version_id_in {
        let version = state
            .db
            .get_asset_version(vid)?
            .ok_or_else(|| anyhow!("unknown asset version '{vid}'"))?;
        let asset = state
            .db
            .get_asset(&version.asset_id)?
            .ok_or_else(|| anyhow!("unknown asset '{}' (version '{vid}')", version.asset_id))?;
        if let Some(aid) = asset_id_in {
            if aid != asset.id {
                bail!(
                    "version '{vid}' belongs to asset '{}', not '{aid}'",
                    asset.id
                );
            }
        }
        let (deployment, explicit) = match deployment_id_in {
            Some(did) => {
                let d = state
                    .db
                    .get_asset_deployment(did)?
                    .ok_or_else(|| anyhow!("unknown asset deployment '{did}'"))?;
                if d.asset_id != asset.id {
                    bail!(
                        "deployment '{did}' belongs to asset '{}', not '{}'",
                        d.asset_id,
                        asset.id
                    );
                }
                if let Some(dv) = d.version_id.as_deref() {
                    if dv != version.id {
                        bail!(
                            "deployment '{did}' is for version '{dv}', not '{}'",
                            version.id
                        );
                    }
                }
                (Some(d), true)
            }
            None => (
                store::default_deployment_for(state, &asset.id, &version.id)?,
                false,
            ),
        };
        return Ok(ImportTarget {
            asset,
            version,
            deployment,
            explicit_deployment: explicit,
        });
    }

    if let Some(did) = deployment_id_in {
        let d = state
            .db
            .get_asset_deployment(did)?
            .ok_or_else(|| anyhow!("unknown asset deployment '{did}'"))?;
        let asset = state
            .db
            .get_asset(&d.asset_id)?
            .ok_or_else(|| anyhow!("unknown asset '{}' (deployment '{did}')", d.asset_id))?;
        if let Some(aid) = asset_id_in {
            if aid != asset.id {
                bail!(
                    "deployment '{did}' belongs to asset '{}', not '{aid}'",
                    asset.id
                );
            }
        }
        let version = match d.version_id.as_deref() {
            Some(vid) => state
                .db
                .get_asset_version(vid)?
                .ok_or_else(|| anyhow!("deployment '{did}' references missing version '{vid}'"))?,
            None => {
                let versions = state.db.list_asset_versions(&asset.id)?;
                match versions.len() {
                    0 => bail!("asset '{}' has no versions to import", asset.id),
                    1 => versions.into_iter().next().unwrap(),
                    n => bail!(
                        "deployment '{did}' has no version_id and asset '{}' has {n} versions; pass version_id explicitly",
                        asset.id
                    ),
                }
            }
        };
        return Ok(ImportTarget {
            asset,
            version,
            deployment: Some(d),
            explicit_deployment: true,
        });
    }

    let aid = asset_id_in.unwrap_or_default();
    let asset = state
        .db
        .get_asset(aid)?
        .ok_or_else(|| anyhow!("unknown asset '{aid}'"))?;
    let versions = state.db.list_asset_versions(&asset.id)?;
    let version = match versions.len() {
        0 => bail!("asset '{}' has no versions to import; add a version first", asset.id),
        1 => versions.into_iter().next().unwrap(),
        n => bail!(
            "asset '{}' has {n} versions; pass version_id (or deployment_id) to choose one",
            asset.id
        ),
    };
    let deployment = store::default_deployment_for(state, &asset.id, &version.id)?;
    Ok(ImportTarget {
        asset,
        version,
        deployment,
        explicit_deployment: false,
    })
}

fn resolve_import_params(
    req: &ImportToTestnetRequest,
    version: &AssetVersion,
    deployment: Option<&AssetDeployment>,
    artifact: Option<&ContractArtifact>,
) -> Result<String> {
    if let Some(h) = store::opt_trim(&req.params_hex) {
        let bytes = store::decode_hex_max(
            "params_hex",
            h,
            store::MAX_VERSION_PARAMS_BYTES,
        )?;
        return Ok(hex::encode(bytes));
    }
    if let Some(p) = &version.params_hex {
        let bytes = store::decode_hex_max(
            "version params_hex",
            p,
            store::MAX_VERSION_PARAMS_BYTES,
        )?;
        return Ok(hex::encode(bytes));
    }
    if let Some(d) = deployment {
        if let Some(p) = &d.params_hex {
            let p = p.trim();
            if !p.is_empty() {
                let bytes = store::decode_hex_max(
                    "deployment params_hex",
                    p,
                    store::MAX_VERSION_PARAMS_BYTES,
                )?;
                return Ok(hex::encode(bytes));
            }
        }
    }
    if let Some(a) = artifact {
        let bytes = store::decode_hex_max(
            "artifact params_hex",
            &a.params_hex,
            store::MAX_VERSION_PARAMS_BYTES,
        )?;
        return Ok(hex::encode(bytes));
    }
    Ok(String::new())
}

fn resolve_import_state(
    state: &AppState,
    req: &ImportToTestnetRequest,
    version: &AssetVersion,
    deployment: Option<&AssetDeployment>,
    artifact: Option<&ContractArtifact>,
) -> Result<Vec<u8>> {
    if let Some(h) = store::opt_trim(&req.state_hex) {
        return store::decode_hex_max("state_hex", h, MAX_CAPTURE_STATE_BYTES);
    }
    // Version default state (inline hex or state.bin / metadata.state_file).
    if let Some(bytes) = store::version_state_bytes(state, version)? {
        return Ok(bytes);
    }
    // Deployment-specific captured state file: a deployment may reference another version
    // whose state.bin holds the captured snapshot.
    if let Some(d) = deployment {
        if d.version_id.as_deref() != Some(version.id.as_str()) {
            if let Some(dv) = d
                .version_id
                .as_deref()
                .and_then(|vid| state.db.get_asset_version(vid).ok().flatten())
            {
                if let Some(bytes) = store::version_state_bytes(state, &dv)? {
                    return Ok(bytes);
                }
            }
        }
    }
    // Fall back to the artifact's default state.
    if let Some(a) = artifact {
        let (_, _, bytes) = crate::freenet::contracts::load_artifact_parts(state, a, None, None)
            .map_err(|e| anyhow!("load artifact '{}' default state: {e:#}", a.id))?;
        return Ok(bytes);
    }
    Ok(Vec::new())
}

fn unique_artifact_name(state: &AppState, base: &str) -> Result<String> {
    let existing: HashSet<String> = state
        .db
        .list_artifacts()?
        .into_iter()
        .map(|a| a.name)
        .collect();
    if !existing.contains(base) {
        return Ok(base.to_string());
    }
    for _ in 0..8 {
        let suffix: String = uuid::Uuid::new_v4()
            .simple()
            .to_string()
            .chars()
            .take(6)
            .collect();
        let candidate = format!("{base}-{suffix}");
        if !existing.contains(&candidate) {
            return Ok(candidate);
        }
    }
    Ok(format!("{base}-{}", new_id("imp")))
}

/// Concrete contract kind of the asset's existing version artifacts (e.g. `calliope_thread`),
/// ignoring generic asset kinds (`app`/`utility`/`blob`) and the version being imported.
fn sibling_artifact_kind(
    state: &Arc<AppState>,
    asset: &Asset,
    exclude_version_id: &str,
) -> Option<String> {
    let versions = state.db.list_asset_versions(&asset.id).ok()?;
    let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for v in versions {
        if v.id == exclude_version_id {
            continue;
        }
        let Some(aid) = v.artifact_id.as_deref() else {
            continue;
        };
        let Some(kind) = state.db.get_artifact(aid).ok().flatten().map(|a| a.kind) else {
            continue;
        };
        let k = kind.trim();
        if k.is_empty() || matches!(k, "app" | "utility" | "blob" | "contract") {
            continue;
        }
        *counts.entry(k.to_string()).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
        .map(|(k, _)| k)
}

async fn ensure_import_artifact(
    state: &Arc<AppState>,
    asset: &Asset,
    version: &mut AssetVersion,
    params_hex: &str,
    state_bytes: &[u8],
) -> Result<(ContractArtifact, bool)> {
    let existing = match version.artifact_id.as_deref() {
        Some(id) => state.db.get_artifact(id)?,
        None => None,
    };
    if let Some(art) = existing.as_ref() {
        if artifact_matches(state, art, &version.code_hash_hex, params_hex, state_bytes) {
            return Ok((art.clone(), true));
        }
    }
    // Another artifact may already encode exactly this code+params+state (for example one
    // registered by an earlier import of a version whose artifact_id points at a preset with
    // different params/state, or a shared preset for a new asset). Reuse it instead of
    // registering a duplicate artifact on every import.
    let mut matching: Option<ContractArtifact> = None;
    for art in state.db.list_artifacts()? {
        if art.code_hash_hex.eq_ignore_ascii_case(&version.code_hash_hex)
            && artifact_matches(state, &art, &version.code_hash_hex, params_hex, state_bytes)
        {
            matching = Some(art);
            break;
        }
    }
    if let Some(art) = matching {
        let old_missing = match version.artifact_id.as_deref() {
            None => true,
            Some(id) => state.db.get_artifact(id)?.is_none(),
        };
        if old_missing {
            version.artifact_id = Some(art.id.clone());
            state.db.save_asset_version(version)?;
        }
        return Ok((art, true));
    }

    // Validate the stored WASM against the recorded code hash and locate it for registration.
    let _ = store::version_wasm_bytes(state, version)?;
    let wasm_path = store::version_wasm_path(state, version)?;

    let kind = existing
        .as_ref()
        .map(|a| a.kind.clone())
        .or_else(|| {
            version
                .metadata
                .get("artifact_kind")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        // A new version (e.g. a fixed/uploaded WASM for a preset asset) should keep the
        // contract kind of the asset's existing version artifacts: vectors and instance
        // checks dispatch on the concrete contract kind ("calliope_thread", "calliope_board",
        // "radica_log", ...), not the generic asset kind ("utility"/"app"/"blob"). Prefer a
        // concrete kind from sibling versions, falling back to the asset kind.
        .or_else(|| sibling_artifact_kind(state, asset, &version.id))
        .unwrap_or_else(|| asset.kind.as_str().to_string());
    let base_name = format!(
        "asset-{}-{}",
        asset.id.trim_start_matches("asset_"),
        version.id.trim_start_matches("aver_")
    );
    let name = unique_artifact_name(state, &base_name)?;
    let description = format!(
        "Lab import artifact for asset {} ({}) version {} ({})",
        asset.name, asset.id, version.label, version.id
    );

    // State: hex for small states, a temporary state file for large ones (deleted after
    // register_contract copies it into the states dir).
    let mut temp_state: Option<std::path::PathBuf> = None;
    let (state_hex, default_state_path): (Option<String>, Option<String>) = if state_bytes.is_empty() {
        (None, None)
    } else if state_bytes.len() <= 64 * 1024 {
        (Some(hex::encode(state_bytes)), None)
    } else {
        let sd = state.config.state_dir();
        std::fs::create_dir_all(&sd).with_context(|| "create state directory")?;
        let p = sd.join(format!("asset-import-{}.state", new_id("tmp")));
        std::fs::write(&p, state_bytes).with_context(|| "write temporary import state")?;
        temp_state = Some(p.clone());
        (None, Some(p.display().to_string()))
    };

    let registered = crate::freenet::register_contract(
        state,
        RegisterContractRequest {
            name,
            kind,
            description,
            wasm_path: Some(wasm_path.display().to_string()),
            wasm_base64: None,
            preset: None,
            params_hex: Some(params_hex.to_string()),
            state_hex,
            default_state_path,
        },
    )
    .await;
    if let Some(p) = temp_state {
        let _ = std::fs::remove_file(p);
    }
    let artifact = registered?;

    // Point the version at its canonical artifact when it had none (or the old one vanished).
    let old_missing = match version.artifact_id.as_deref() {
        None => true,
        Some(id) => state.db.get_artifact(id)?.is_none(),
    };
    if old_missing {
        version.artifact_id = Some(artifact.id.clone());
        state.db.save_asset_version(version)?;
    }
    Ok((artifact, false))
}

/// Resolve parameters/state and ensure the backing contract artifact for an import, without
/// touching any testnet. Useful for tests and for callers that want to inspect the plan before
/// starting a lab testnet.
pub async fn prepare_import(
    state: &Arc<AppState>,
    req: &ImportToTestnetRequest,
) -> Result<PreparedImport> {
    let target = resolve_import_target(state, req)?;
    let artifact_hint = match target.version.artifact_id.as_deref() {
        Some(id) => state.db.get_artifact(id)?,
        None => None,
    };
    let params_hex = resolve_import_params(
        req,
        &target.version,
        target.deployment.as_ref(),
        artifact_hint.as_ref(),
    )?;
    // Validate the resolved params are well-formed hex.
    let params_bytes = store::decode_hex_max(
        "params_hex",
        &params_hex,
        store::MAX_VERSION_PARAMS_BYTES,
    )?;
    let params_hex = hex::encode(params_bytes);
    let state_bytes = resolve_import_state(
        state,
        req,
        &target.version,
        target.deployment.as_ref(),
        artifact_hint.as_ref(),
    )?;
    if state_bytes.len() > MAX_CAPTURE_STATE_BYTES {
        bail!(
            "state too large ({} bytes; max {MAX_CAPTURE_STATE_BYTES})",
            state_bytes.len()
        );
    }
    let state_hash = ws::blake3_hex(&state_bytes);
    let state_len = state_bytes.len();
    let mut version = target.version.clone();
    let (artifact, artifact_reused) =
        ensure_import_artifact(state, &target.asset, &mut version, &params_hex, &state_bytes)
            .await?;
    Ok(PreparedImport {
        asset: target.asset,
        version,
        deployment: target.deployment,
        artifact,
        artifact_reused,
        params_hex,
        state: state_bytes,
        state_hash,
        state_len,
    })
}

fn import_testnet_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn validate_testnet_name(raw: &str) -> Result<String> {
    let name = raw.trim();
    if name.is_empty() {
        bail!("testnet name must not be empty");
    }
    if name.chars().count() > 80 {
        bail!("testnet name is too long (max 80 chars)");
    }
    if name.chars().any(|c| c.is_control()) {
        bail!("testnet name must not contain control characters");
    }
    Ok(name.to_string())
}

fn testnet_summary(t: &Testnet, live: bool) -> Value {
    json!({
        "id": t.id,
        "name": t.name,
        "status": t.status,
        "gateways": t.gateways,
        "peers": t.peers,
        "live": live,
        "node_count": t.nodes.len(),
        "created_at": t.created_at,
        "started_at": t.started_at,
        "restart_count": t.restart_count,
        "last_restarted_at": t.last_restarted_at,
    })
}

async fn select_or_create_testnet(
    state: &Arc<AppState>,
    req: &ImportToTestnetRequest,
    asset: &Asset,
) -> Result<(Testnet, bool)> {
    if let Some(tid) = store::opt_trim(&req.testnet_id) {
        let t = state
            .db
            .get_testnet(tid)?
            .ok_or_else(|| anyhow!("unknown testnet '{tid}'"))?;
        if !state.testnets.lock().await.contains_key(tid) {
            bail!(
                "testnet '{tid}' is not live (status {}); start it first or omit testnet_id to create a fresh lab testnet",
                t.status
            );
        }
        if t.nodes.is_empty() {
            bail!("testnet '{tid}' has no nodes");
        }
        return Ok((t, false));
    }
    let create = req.create_testnet.unwrap_or(true);
    if !create {
        let testnets = state.db.list_testnets()?;
        let live: HashSet<String> = state.testnets.lock().await.keys().cloned().collect();
        let found = testnets
            .into_iter()
            .find(|t| t.status == TestnetStatus::Running && live.contains(&t.id) && !t.nodes.is_empty());
        return match found {
            Some(t) => Ok((t, false)),
            None => bail!(
                "no running lab testnet available; pass testnet_id or set create_testnet=true"
            ),
        };
    }

    // Serialize fresh lab testnet creation + limit check.
    let _guard = import_testnet_lock().lock().await;
    let testnets = state.db.list_testnets()?;
    let active = testnets
        .iter()
        .filter(|t| matches!(t.status, TestnetStatus::Running | TestnetStatus::Starting))
        .count();
    if active >= MAX_RUNNING_LAB_TESTNETS {
        bail!(
            "lab testnet limit reached ({MAX_RUNNING_LAB_TESTNETS} running/starting); stop one first or pass testnet_id"
        );
    }
    let gateways = req.gateways.unwrap_or(1);
    let peers = req.peers.unwrap_or(2);
    if gateways > MAX_LAB_GATEWAYS {
        bail!(
            "lab asset testnet limit: at most {MAX_LAB_GATEWAYS} gateway is allowed (requested {gateways})"
        );
    }
    if peers > MAX_LAB_PEERS {
        bail!(
            "lab asset testnet limit: at most {MAX_LAB_PEERS} peers are allowed (requested {peers})"
        );
    }
    crate::freenet::testnet::validate_topology(gateways, peers)
        .map_err(|e| anyhow!("{e:#}"))?;
    let name = match store::opt_trim(&req.testnet_name) {
        Some(n) => validate_testnet_name(n)?,
        None => {
            let short: String = asset
                .id
                .trim_start_matches("asset_")
                .chars()
                .take(24)
                .collect();
            crate::freenet::testnet::unique_testnet_name(state, &format!("asset-{short}"))?
        }
    };
    let t = crate::freenet::start_testnet_blocking(
        state,
        StartTestnetRequest {
            name: Some(name),
            gateways: Some(gateways),
            peers: Some(peers),
            binary: None,
        },
    )
    .await
    .map_err(|e| anyhow!("create fresh lab testnet for asset import failed: {e:#}"))?;
    Ok((t, true))
}

/// Import an asset version (or deployment) into a lab testnet: ensure the contract artifact,
/// PUT the WASM + resolved params/state on the lab nodes via [`crate::freenet::import_instance`],
/// record a lab `AssetDeployment` and return `{asset, version, artifact, testnet, instance,
/// deployment}`.
///
/// Testnet selection: explicit `testnet_id` (must exist and be live) → else a fresh lab
/// testnet (1 gateway + 2 peers, bounded/limited) when `create_testnet` is true (default) →
/// else the first running lab testnet. Failed imports on a freshly created testnet stop it
/// again (best effort) so no slot leaks.
pub async fn import_to_testnet(
    state: &Arc<AppState>,
    req: ImportToTestnetRequest,
) -> Result<Value> {
    let prepared = prepare_import(state, &req).await?;
    let (testnet, created_testnet) = select_or_create_testnet(state, &req, &prepared.asset).await?;

    let instance_name = match store::opt_trim(&req.name) {
        Some(n) => n.to_string(),
        None => {
            let label = prepared.version.label.trim();
            if label.is_empty() {
                format!("{} · {}", prepared.asset.name, prepared.version.id)
            } else {
                format!("{} · {}", prepared.asset.name, label)
            }
        }
    };
    let all_nodes = req.all_nodes.unwrap_or(true);
    let import_req = ImportContractRequest {
        artifact_id: prepared.artifact.id.clone(),
        name: Some(instance_name),
        // The ensured artifact's defaults equal the resolved params/state, so no overrides are
        // needed (avoids re-sending large state hex).
        params_hex: None,
        state_hex: None,
        all_nodes,
    };
    let instance = match crate::freenet::import_instance(state, &testnet.id, import_req).await {
        Ok(i) => i,
        Err(e) => {
            if created_testnet {
                let _ = crate::freenet::stop_testnet(state, &testnet.id).await;
                return Err(anyhow!(
                    "import asset version '{}' into fresh lab testnet '{}' failed (testnet stopped): {e:#}",
                    prepared.version.id,
                    testnet.id
                ));
            }
            return Err(anyhow!(
                "import asset version '{}' into lab testnet '{}' failed: {e:#}",
                prepared.version.id,
                testnet.id
            ));
        }
    };

    let deployment_state_hash = instance
        .state_hash
        .clone()
        .unwrap_or_else(|| prepared.state_hash.clone());
    let deployment_state_len = instance.state_len.or(Some(prepared.state_len));
    let deployment = AssetDeployment {
        id: new_id("adep"),
        asset_id: prepared.asset.id.clone(),
        version_id: Some(prepared.version.id.clone()),
        environment: "lab".to_string(),
        testnet_id: Some(testnet.id.clone()),
        instance_id: Some(instance.id.clone()),
        contract_key: None,
        params_hex: Some(prepared.params_hex.clone()),
        state_hash: Some(deployment_state_hash.clone()),
        state_len: deployment_state_len,
        node_url: None,
        notes: format!(
            "Imported into lab testnet '{}' ({}) via artifact {}; instance_id_b58 {}",
            testnet.name, testnet.id, prepared.artifact.id, instance.instance_id_b58
        ),
        created_at: now_iso(),
    };
    state.db.save_asset_deployment(&deployment)?;

    let live = state.testnets.lock().await.contains_key(&testnet.id);
    let testnet_json = testnet_summary(&testnet, live);
    let artifact_json = json!({
        "id": prepared.artifact.id,
        "name": prepared.artifact.name,
        "kind": prepared.artifact.kind,
        "instance_id_b58": prepared.artifact.instance_id_b58,
        "code_hash_b58": prepared.artifact.code_hash_b58,
        "wasm_len": prepared.artifact.wasm_len,
        "params_hex": prepared.artifact.params_hex,
        "reused": prepared.artifact_reused,
    });
    let instance_json = serde_json::to_value(&instance)?;

    state.emit(
        "asset",
        None,
        None,
        json!({
            "action": "imported",
            "asset_id": prepared.asset.id,
            "version_id": prepared.version.id,
            "deployment_id": deployment.id,
            "testnet_id": testnet.id,
            "instance_id": instance.id,
            "created_testnet": created_testnet,
        }),
    );
    tracing::info!(
        asset = %prepared.asset.id,
        version = %prepared.version.id,
        artifact = %prepared.artifact.id,
        testnet = %testnet.id,
        instance = %instance.id,
        "imported asset version into lab testnet"
    );

    Ok(json!({
        "asset": prepared.asset,
        "version": prepared.version,
        "artifact": artifact_json,
        "testnet": testnet_json,
        "instance": instance_json,
        "deployment": deployment,
        "created_testnet": created_testnet,
        "params_hex": prepared.params_hex,
        "state_hash": deployment_state_hash,
        "state_len": prepared.state_len,
    }))
}
