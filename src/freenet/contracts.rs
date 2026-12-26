//! Contract import, inspection, manual updates and user-supplied artifact registration.
//!
//! Every operation targets REAL contract WASM on REAL Freenet nodes over the node's WebSocket
//! client API. No in-process WASM emulation is used for state transitions.

use crate::freenet::ws::{self, Reply, WsClient, BIG_TIMEOUT};
use crate::keys;
use crate::model::*;
use crate::state::AppState;
use anyhow::{anyhow, Context, Result};
use base64::Engine;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// Load the WASM bytes, effective parameters and effective initial state for an artifact,
/// applying request overrides. Returns `(wasm, params, state)`.
pub fn load_artifact_parts(
    _state: &AppState,
    artifact: &ContractArtifact,
    params_hex: Option<&str>,
    state_hex: Option<&str>,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let wasm = std::fs::read(&artifact.wasm_path)
        .with_context(|| format!("read wasm {}", artifact.wasm_path))?;
    if wasm.is_empty() {
        return Err(anyhow!("artifact {} has empty wasm", artifact.id));
    }
    let params = match params_hex.filter(|s| !s.trim().is_empty()) {
        Some(h) => hex::decode(h.trim()).map_err(|e| anyhow!("invalid params_hex: {e}"))?,
        None => hex::decode(&artifact.params_hex).unwrap_or_default(),
    };
    let state = match state_hex.filter(|s| !s.trim().is_empty()) {
        Some(h) => hex::decode(h.trim()).map_err(|e| anyhow!("invalid state_hex: {e}"))?,
        None => {
            if !artifact.default_state_path.is_empty() && Path::new(&artifact.default_state_path).exists() {
                std::fs::read(&artifact.default_state_path)
                    .with_context(|| format!("read default state {}", artifact.default_state_path))?
            } else if !artifact.default_state_hex.is_empty() {
                hex::decode(&artifact.default_state_hex).unwrap_or_default()
            } else {
                Vec::new()
            }
        }
    };
    Ok((wasm, params, state))
}

/// Resolve a request's `artifact_id` (or a preset alias) to a stored artifact.
pub fn resolve_artifact(state: &AppState, id: &str) -> Result<ContractArtifact> {
    if let Some(a) = state.db.get_artifact(id)? {
        return Ok(a);
    }
    if let Some(a) = state.db.find_artifact_by_kind(id)? {
        return Ok(a);
    }
    Err(anyhow!("unknown artifact '{id}' (see GET /api/contracts)"))
}

/// Result of importing on one node, kept in instance metadata for evidence/debug.
#[derive(Debug, Clone, Default)]
pub struct NodeImport {
    pub index: usize,
    pub ws_url: String,
    pub put: Reply,
    pub get: Reply,
    pub hosted: bool,
}

/// PUT `state` for a contract on one node and GET it back. Used by import and by attacks that
/// need a fresh first PUT with a crafted state.
pub async fn put_and_get(
    ws_url: &str,
    wasm: &[u8],
    params: &[u8],
    state: &[u8],
    timeout: Duration,
) -> Result<NodeImport> {
    let mut client = WsClient::connect(ws_url)
        .await
        .with_context(|| format!("connect {ws_url}"))?;
    let put = client.put(wasm, params, state, timeout).await;
    let get = if put.ok {
        client.get(wasm, params, timeout).await
    } else {
        Reply::default()
    };
    let hosted = put.is_put_ok() && get.is_get_ok();
    Ok(NodeImport {
        index: 0,
        ws_url: ws_url.to_string(),
        put,
        get,
        hosted,
    })
}

fn reply_brief(r: &Reply) -> Value {
    let mut v = json!({
        "ok": r.ok,
        "response": r.response,
        "error": r.error,
    });
    if let Some(s) = &r.state {
        v["state_len"] = json!(s.len());
        v["state_hash"] = json!(ws::blake3_hex(s));
    }
    v
}

/// Import a contract instance: PUT the artifact WASM + parameters + initial state (or overrides)
/// on every node (or node 0 when `all_nodes=false`), wait for PutResponse, then GET to verify
/// hosting and capture the state hash/length.
pub async fn import_instance(
    state: &Arc<AppState>,
    testnet_id: &str,
    req: ImportContractRequest,
) -> Result<ContractInstance> {
    let testnet = state.require_testnet(testnet_id)?;
    if testnet.nodes.is_empty() {
        return Err(anyhow!("testnet {testnet_id} has no nodes"));
    }
    // Require the testnet to be live; a DB record from a previous process has dead URLs.
    if !state.testnets.lock().await.contains_key(testnet_id) {
        return Err(anyhow!(
            "testnet {testnet_id} is not live (status {}); start a testnet first",
            testnet.status
        ));
    }
    let artifact = resolve_artifact(state, &req.artifact_id)?;
    let (wasm, params, init_state) = load_artifact_parts(
        state,
        &artifact,
        req.params_hex.as_deref(),
        req.state_hex.as_deref(),
    )?;
    let code_hash = keys::wasm_code_hash(&wasm);
    let code_hash_hex = hex::encode(code_hash);
    let instance_b58 = keys::instance_id_b58(&code_hash, &params);
    let instance_hex = hex::encode(keys::instance_id_bytes(&code_hash, &params));

    let nodes: Vec<NodeInfo> = if req.all_nodes {
        testnet.nodes.clone()
    } else {
        testnet.nodes.iter().take(1).cloned().collect()
    };

    let timeout = BIG_TIMEOUT;
    let mut imports: Vec<NodeImport> = Vec::new();
    for node in &nodes {
        let mut client = match WsClient::connect(&node.ws_url).await {
            Ok(c) => c,
            Err(e) => {
                imports.push(NodeImport {
                    index: node.index,
                    ws_url: node.ws_url.clone(),
                    put: Reply {
                        ok: false,
                        error: Some(format!("connect failed: {e:#}")),
                        response: json!({"type": "connect_error", "error": format!("{e:#}")}),
                        ..Default::default()
                    },
                    ..Default::default()
                });
                continue;
            }
        };
        let put = client.put(&wasm, &params, &init_state, timeout).await;
        let get = if put.ok {
            client.get(&wasm, &params, timeout).await
        } else {
            Reply::default()
        };
        let hosted = put.is_put_ok() && get.is_get_ok();
        imports.push(NodeImport {
            index: node.index,
            ws_url: node.ws_url.clone(),
            put,
            get,
            hosted,
        });
    }

    let imported_nodes: Vec<usize> = imports
        .iter()
        .filter(|i| i.hosted || i.put.is_put_ok())
        .map(|i| i.index)
        .collect();
    let hosted_nodes: Vec<usize> = imports.iter().filter(|i| i.hosted).map(|i| i.index).collect();
    let successful_puts = imports.iter().filter(|i| i.put.is_put_ok()).count();

    // Capture state hash/len from the first verified GET.
    let (state_hash, state_len) = imports
        .iter()
        .find_map(|i| {
            i.get
                .state
                .as_ref()
                .map(|s| (Some(ws::blake3_hex(s)), Some(s.len())))
        })
        .unwrap_or((None, None));

    let per_node: Vec<Value> = imports
        .iter()
        .map(|i| {
            json!({
                "node": i.index,
                "ws_url": i.ws_url,
                "hosted": i.hosted,
                "put": reply_brief(&i.put),
                "get": reply_brief(&i.get),
            })
        })
        .collect();

    if successful_puts == 0 {
        let detail = imports
            .iter()
            .map(|i| {
                format!(
                    "node {}: {}",
                    i.index,
                    i.put.error.clone().unwrap_or_else(|| "no PUT response".into())
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        return Err(anyhow!(
            "import of {} on testnet {testnet_id} failed on every node: {detail}",
            artifact.id
        ));
    }

    let inst_id = new_id("inst");
    let name = req
        .name
        .clone()
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| format!("{} · {}", artifact.name, &inst_id[5..]));
    let instance = ContractInstance {
        id: inst_id.clone(),
        artifact_id: artifact.id.clone(),
        testnet_id: testnet_id.to_string(),
        name,
        kind: artifact.kind.clone(),
        instance_id_b58: instance_b58.clone(),
        code_hash_hex: code_hash_hex.clone(),
        params_hex: hex::encode(&params),
        imported_nodes: imported_nodes.clone(),
        state_hash: state_hash.clone(),
        state_len,
        created_at: now_iso(),
        metadata: json!({
            "artifact_id": artifact.id,
            "wasm_len": wasm.len(),
            "code_hash_b58": keys::base58(&code_hash),
            "instance_id_hex": instance_hex,
            "params_len": params.len(),
            "initial_state_len": init_state.len(),
            "initial_state_hash": ws::blake3_hex(&init_state),
            "all_nodes": req.all_nodes,
            "hosted_nodes": hosted_nodes,
            "imported_nodes": imported_nodes,
            "per_node": per_node,
        }),
    };
    state.db.save_instance(&instance)?;

    // Update NodeInfo.hosted + events for the testnet record.
    if let Ok(Some(mut tn)) = state.db.get_testnet(testnet_id) {
        for n in &mut tn.nodes {
            if imported_nodes.contains(&n.index) && !n.hosted.contains(&instance.id) {
                n.hosted.push(instance.id.clone());
            }
        }
        state.db.save_testnet(&tn)?;
        state.emit("testnet", None, None, json!({"action": "instance_imported", "testnet": tn, "instance": instance}));
    }

    // Graph: artifact -> instance -> node.
    let _ = state.ensure_graph_node(
        &format!("artifact:{}", artifact.id),
        None,
        "contract",
        &artifact.name,
        json!({"kind": artifact.kind}),
    );
    let _ = state.ensure_graph_node(
        &format!("instance:{}", instance.id),
        None,
        "instance",
        &instance.name,
        json!({"instance": instance.instance_id_b58, "kind": instance.kind, "testnet_id": testnet_id}),
    );
    let _ = state.add_graph_edge(None, &format!("artifact:{}", artifact.id), &format!("instance:{}", instance.id), "instantiated_as");
    let _ = state.add_graph_edge(None, &format!("testnet:{}", testnet_id), &format!("instance:{}", instance.id), "hosts");
    let _ = state.add_graph_edge(None, &format!("instance:{}", instance.id), &format!("artifact:{}", artifact.id), "is_a");
    for idx in &imported_nodes {
        let nid = format!("node:{}:{}", testnet_id, idx);
        let _ = state.ensure_graph_node(&nid, None, "node", &format!("node-{idx}"), json!({}));
        let _ = state.add_graph_edge(None, &format!("instance:{}", instance.id), &nid, "hosted_on");
    }
    state.emit("instance", None, None, json!({"action": "imported", "instance": instance}));
    tracing::info!(
        instance = %instance.id,
        instance_id = %instance.instance_id_b58,
        hosted = hosted_nodes.len(),
        nodes = nodes.len(),
        "imported contract instance"
    );
    Ok(instance)
}

/// GET the current state of an imported instance from a selected node (default node 0).
pub async fn get_instance_state(
    state: &Arc<AppState>,
    instance_id: &str,
    node_index: Option<usize>,
) -> Result<Value> {
    let inst = state
        .db
        .get_instance(instance_id)?
        .ok_or_else(|| anyhow!("unknown instance {instance_id}"))?;
    let testnet = state.require_testnet(&inst.testnet_id)?;
    let idx = node_index.unwrap_or(0);
    let node = testnet
        .nodes
        .iter()
        .find(|n| n.index == idx)
        .ok_or_else(|| anyhow!("testnet {} has no node {idx}", inst.testnet_id))?;
    let mut client = WsClient::connect(&node.ws_url).await?;
    let reply = client
        .get_by_instance(&inst.instance_id_b58, Duration::from_secs(30))
        .await;
    if !reply.is_get_ok() {
        return Ok(json!({
            "instance_id": instance_id,
            "freenet_instance_id": inst.instance_id_b58,
            "node": idx,
            "ok": false,
            "error": reply.error_text(),
            "response": reply.response,
        }));
    }
    let bytes = reply.state.clone().unwrap_or_default();
    Ok(json!({
        "instance_id": instance_id,
        "freenet_instance_id": inst.instance_id_b58,
        "node": idx,
        "ok": true,
        "state_b64": base64::engine::general_purpose::STANDARD.encode(&bytes),
        "state_hex_prefix": ws::hex_prefix(&bytes, 512),
        "state_len": bytes.len(),
        "state_hash": ws::blake3_hex(&bytes),
        "response": reply.response,
    }))
}

/// Send a manual `State` or `Delta` update to an instance on a selected node. Returns
/// `{ok, node, response, error?, state_hash?, state_len?}`. Contract rejections are reported as
/// `ok=false` with the node's error text rather than an HTTP error.
pub async fn manual_update(
    state: &Arc<AppState>,
    instance_id: &str,
    req: ManualUpdateRequest,
) -> Result<Value> {
    let inst = state
        .db
        .get_instance(instance_id)?
        .ok_or_else(|| anyhow!("unknown instance {instance_id}"))?;
    let testnet = state.require_testnet(&inst.testnet_id)?;
    let idx = req.node_index.unwrap_or(0);
    let node = testnet
        .nodes
        .iter()
        .find(|n| n.index == idx)
        .ok_or_else(|| anyhow!("testnet {} has no node {idx}", inst.testnet_id))?;
    let artifact = state
        .db
        .get_artifact(&inst.artifact_id)?
        .ok_or_else(|| anyhow!("unknown artifact {}", inst.artifact_id))?;
    let wasm = std::fs::read(&artifact.wasm_path)
        .with_context(|| format!("read wasm {}", artifact.wasm_path))?;
    let params = hex::decode(&inst.params_hex).unwrap_or_default();
    let data = hex::decode(req.data_hex.trim()).map_err(|e| anyhow!("invalid data_hex: {e}"))?;
    let mut client = WsClient::connect(&node.ws_url).await?;
    let kind = req.kind.trim().to_ascii_lowercase();
    let reply = match kind.as_str() {
        "state" => client.update_state(&wasm, &params, &data, BIG_TIMEOUT).await,
        "delta" => client.update_delta(&wasm, &params, &data, BIG_TIMEOUT).await,
        other => return Err(anyhow!("unknown update kind '{other}' (expected state or delta)")),
    };
    let mut out = json!({
        "ok": reply.is_update_ok(),
        "instance_id": instance_id,
        "freenet_instance_id": inst.instance_id_b58,
        "node": idx,
        "kind": kind,
        "data_len": data.len(),
        "response": reply.response,
        "error": reply.error,
    });
    if reply.is_update_ok() {
        // Read the resulting state so callers get hash/len without a second manual step.
        let get = client
            .get_by_instance(&inst.instance_id_b58, Duration::from_secs(30))
            .await;
        if get.is_get_ok() {
            let bytes = get.state.unwrap_or_default();
            out["state_hash"] = json!(ws::blake3_hex(&bytes));
            out["state_len"] = json!(bytes.len());
            out["summary_hex"] = json!(reply.summary.as_ref().map(hex::encode));
        }
    }
    Ok(out)
}

/// Register a user-supplied contract artifact: raw WASM by path or base64, a preset (existing
/// artifact id/kind), optional params and default state, plus the artifact's initial state path.
pub async fn register_contract(
    state: &Arc<AppState>,
    req: RegisterContractRequest,
) -> Result<ContractArtifact> {
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(anyhow!("name is required"));
    }
    let mut wasm: Option<Vec<u8>> = None;
    let mut params: Option<Vec<u8>> = None;
    let mut default_state = Vec::new();
    let mut source = "registered".to_string();

    if let Some(preset) = req.preset.as_deref().filter(|p| !p.trim().is_empty()) {
        let a = resolve_artifact(state, preset)?;
        wasm = Some(
            std::fs::read(&a.wasm_path).with_context(|| format!("read preset wasm {}", a.wasm_path))?,
        );
        params = Some(hex::decode(&a.params_hex).unwrap_or_default());
        if !a.default_state_path.is_empty() && Path::new(&a.default_state_path).exists() {
            default_state = std::fs::read(&a.default_state_path).unwrap_or_default();
        } else if !a.default_state_hex.is_empty() {
            default_state = hex::decode(&a.default_state_hex).unwrap_or_default();
        }
        source = format!("preset:{}", a.id);
    }
    if let Some(p) = req.wasm_path.as_deref().filter(|p| !p.trim().is_empty()) {
        wasm = Some(std::fs::read(p).with_context(|| format!("read wasm path {p}"))?);
        source = format!("wasm_path:{p}");
    }
    if let Some(b64) = req.wasm_base64.as_deref().filter(|b| !b.trim().is_empty()) {
        let cleaned: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
        wasm = Some(
            base64::engine::general_purpose::STANDARD
                .decode(cleaned.as_bytes())
                .context("decode wasm_base64")?,
        );
        source = "wasm_base64".to_string();
    }
    let wasm = wasm.ok_or_else(|| {
        anyhow!("one of wasm_path, wasm_base64 or preset is required to register a contract")
    })?;
    if wasm.is_empty() {
        return Err(anyhow!("wasm is empty"));
    }

    if let Some(p) = req.params_hex.as_deref().filter(|p| !p.trim().is_empty()) {
        params = Some(hex::decode(p.trim()).map_err(|e| anyhow!("invalid params_hex: {e}"))?);
    }
    let params = params.unwrap_or_default();

    if let Some(h) = req.state_hex.as_deref().filter(|h| !h.trim().is_empty()) {
        default_state = hex::decode(h.trim()).map_err(|e| anyhow!("invalid state_hex: {e}"))?;
    } else if let Some(path) = req
        .default_state_path
        .as_deref()
        .filter(|p| !p.trim().is_empty())
    {
        default_state = std::fs::read(path).with_context(|| format!("read default state path {path}"))?;
    }

    let kind = if req.kind.trim().is_empty() {
        "custom".to_string()
    } else {
        req.kind.trim().to_string()
    };
    let id = new_id("ct");
    let dir = state.config.artifacts_dir();
    std::fs::create_dir_all(&dir)?;
    let wasm_path = dir.join(format!("{id}.wasm"));
    std::fs::write(&wasm_path, &wasm)?;
    let code_hash = keys::wasm_code_hash(&wasm);
    let default_state_path = if default_state.is_empty() {
        String::new()
    } else {
        let sd = state.config.state_dir();
        std::fs::create_dir_all(&sd)?;
        let p = sd.join(format!("{id}.state"));
        std::fs::write(&p, &default_state)?;
        p.display().to_string()
    };
    let artifact = ContractArtifact {
        id: id.clone(),
        name,
        kind,
        description: req.description,
        wasm_path: wasm_path.display().to_string(),
        wasm_sha256: hex::encode(blake3::hash(&wasm).as_bytes()),
        wasm_len: wasm.len(),
        code_hash_hex: hex::encode(code_hash),
        code_hash_b58: keys::base58(&code_hash),
        params_hex: hex::encode(&params),
        params_len: params.len(),
        instance_id_b58: keys::instance_id_b58(&code_hash, &params),
        instance_id_hex: hex::encode(keys::instance_id_bytes(&code_hash, &params)),
        default_state_hex: if default_state.len() <= 4096 {
            hex::encode(&default_state)
        } else {
            String::new()
        },
        default_state_path,
        default_state_len: default_state.len(),
        source,
        created_at: now_iso(),
    };
    state.db.save_artifact(&artifact)?;
    let _ = state.sync_asset_graph();
    state.emit("contract", None, None, json!({"action": "registered", "artifact": artifact}));
    Ok(artifact)
}

/// Convenience wrapper used by attack vectors: GET state bytes from a node by instance id.
pub async fn get_state_bytes(ws_url: &str, instance_b58: &str, timeout: Duration) -> Result<Reply> {
    let mut client = WsClient::connect(ws_url).await?;
    Ok(client.get_by_instance(instance_b58, timeout).await)
}

/// Build an `ImportContractRequest` for an artifact with a fresh, unique parameter block so
/// repeated runs do not collide with instances already hosted on a long-lived testnet. The
/// artifact's parameters are extended/appended with `suffix` using the artifact-specific
/// builder in `crate::freenet::calliope`/`radica`; this helper is only for raw params.
pub fn unique_suffix(prefix: &str) -> String {
    let raw = uuid::Uuid::new_v4().simple().to_string();
    format!("{prefix}{}", &raw[..10])
}
