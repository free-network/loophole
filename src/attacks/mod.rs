//! Executable attack engine: runs a vector against REAL contract WASM on REAL testnet nodes,
//! stores evidence bytes, persists Findings/Facts, updates the graph and emits events.
//!
//! Entry points:
//! * [`execute_vector`] — run one vector with an explicit [`AttackContext`] (pipeline/server)
//! * [`resolve_and_execute`] — resolve the default running testnet and run from an
//!   [`AttackRequest`] (CLI/MCP/manual)
//! * [`list_vectors`] / [`get_vector`] — catalog merged with run/finding counters
//!
//! Control vectors (`control.*`) set `AttackResult.proven = true` when the *secure* behaviour
//! is observed (the control holds), and produce an `Info`/`Confirmed` finding; a control that
//! unexpectedly fails yields `proven = false` and no finding.

pub mod calliope;
pub mod controls;
pub mod host;
pub mod radica;
pub mod radica_client;

#[cfg(test)]
pub mod runner;

use crate::freenet::ws::{self, Reply, WsClient};
use crate::model::*;
use crate::state::AppState;
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

pub use crate::freenet::calliope as cbor;
pub use crate::freenet::radica as radica_codec;

/// Result of one executable vector run, before persistence.
pub struct AttackRun {
    pub result: AttackResult,
    pub instance_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AttackOutcome {
    pub result: AttackResult,
    pub instance_id: Option<String>,
    pub finding: Option<Finding>,
    pub evidence_ids: Vec<String>,
    pub facts: Vec<Fact>,
}

// ---------------------------------------------------------------------------
// Environment helpers shared by attack modules
// ---------------------------------------------------------------------------

/// Resolved execution environment for an attack: the testnet's node WebSocket URLs.
#[derive(Debug, Clone)]
pub struct AttackEnv {
    pub testnet_id: String,
    pub ws_urls: Vec<String>,
}

impl AttackEnv {
    pub async fn resolve(state: &Arc<AppState>, ctx: &AttackContext) -> Result<Self> {
        let testnet_id = if !ctx.instance_id.is_empty() {
            let inst = state
                .db
                .get_instance(&ctx.instance_id)?
                .ok_or_else(|| anyhow!("unknown instance {}", ctx.instance_id))?;
            inst.testnet_id
        } else if !ctx.testnet_id.is_empty() {
            ctx.testnet_id.clone()
        } else {
            return Err(anyhow!("AttackContext.testnet_id is empty"));
        };
        let urls = crate::freenet::live_ws_urls(state, &testnet_id).await?;
        Ok(Self {
            testnet_id,
            ws_urls: urls,
        })
    }

    pub fn ws(&self, node: usize) -> Result<&str> {
        self.ws_urls
            .get(node)
            .map(|s| s.as_str())
            .ok_or_else(|| anyhow!("node {node} not available (have {})", self.ws_urls.len()))
    }

    pub fn node_count(&self) -> usize {
        self.ws_urls.len()
    }
}

/// Everything needed to talk to a hosted contract instance on the nodes.
#[derive(Debug, Clone)]
pub struct InstanceCtx {
    /// Loophole DB instance id.
    pub db_id: String,
    pub testnet_id: String,
    /// Freenet instance id (base58).
    pub freenet_id: String,
    pub artifact_id: String,
    pub kind: String,
    pub wasm: Vec<u8>,
    pub params: Vec<u8>,
    pub params_hex: String,
    pub node_count: usize,
    pub ws_urls: Vec<String>,
}

impl InstanceCtx {
    pub fn ws(&self, node: usize) -> Result<&str> {
        self.ws_urls
            .get(node)
            .map(|s| s.as_str())
            .ok_or_else(|| anyhow!("node {node} not available (have {})", self.ws_urls.len()))
    }
}

/// Load an existing DB instance into an execution context (WASM + effective params + nodes).
pub async fn load_instance_ctx(state: &Arc<AppState>, instance_db_id: &str) -> Result<InstanceCtx> {
    let inst = state
        .db
        .get_instance(instance_db_id)?
        .ok_or_else(|| anyhow!("unknown instance {instance_db_id}"))?;
    let artifact = state
        .db
        .get_artifact(&inst.artifact_id)?
        .ok_or_else(|| anyhow!("unknown artifact {}", inst.artifact_id))?;
    let wasm = std::fs::read(&artifact.wasm_path)
        .with_context(|| format!("read wasm {}", artifact.wasm_path))?;
    let params = hex::decode(&inst.params_hex).unwrap_or_default();
    let ws_urls = crate::freenet::live_ws_urls(state, &inst.testnet_id).await?;
    Ok(InstanceCtx {
        db_id: inst.id,
        testnet_id: inst.testnet_id,
        freenet_id: inst.instance_id_b58,
        artifact_id: inst.artifact_id,
        kind: inst.kind,
        wasm,
        params_hex: inst.params_hex,
        params,
        node_count: ws_urls.len(),
        ws_urls,
    })
}

/// Import a fresh instance of `artifact_id` on all nodes of `testnet_id` with the given
/// parameters and (optional) explicit initial state. Returns the instance context.
pub async fn fresh_instance(
    state: &Arc<AppState>,
    testnet_id: &str,
    artifact_id: &str,
    name: &str,
    params_hex: String,
    state_hex: Option<String>,
) -> Result<InstanceCtx> {
    let req = ImportContractRequest {
        artifact_id: artifact_id.to_string(),
        name: Some(name.to_string()),
        params_hex: Some(params_hex),
        state_hex,
        all_nodes: true,
    };
    let inst = crate::freenet::import_instance(state, testnet_id, req).await?;
    load_instance_ctx(state, &inst.id).await
}

/// Connect to a node and GET the current state bytes of an instance. Returns the Reply.
pub async fn fetch_state(ws_url: &str, freenet_id: &str, timeout: Duration) -> Result<Reply> {
    let mut client = WsClient::connect(ws_url).await?;
    Ok(client.get_by_instance(freenet_id, timeout).await)
}

/// Send a State or Delta update to one node. `kind` is "state" or "delta".
pub async fn send_update(
    ctx: &InstanceCtx,
    node: usize,
    kind: &str,
    data: &[u8],
    timeout: Duration,
) -> Result<Reply> {
    let ws = ctx.ws(node)?;
    let mut client = WsClient::connect(ws).await?;
    let reply = match kind {
        "state" => client.update_state(&ctx.wasm, &ctx.params, data, timeout).await,
        "delta" => client.update_delta(&ctx.wasm, &ctx.params, data, timeout).await,
        other => return Err(anyhow!("unknown update kind {other}")),
    };
    Ok(reply)
}

/// Run a closure against an auxiliary, isolated single-node testnet (1 gateway, 0 peers) to
/// obtain deterministic replica isolation without gossip interference. The testnet is always
/// stopped afterwards.
pub async fn with_aux_testnet<F, Fut, T>(state: &Arc<AppState>, name: &str, f: F) -> Result<T>
where
    F: FnOnce(Testnet) -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let name = crate::freenet::testnet::unique_testnet_name(state, name)?;
    let t = crate::freenet::start_testnet_blocking(
        state,
        StartTestnetRequest {
            name: Some(name),
            gateways: Some(1),
            peers: Some(0),
            binary: None,
        },
    )
    .await
    .context("start auxiliary isolated testnet")?;
    let res = f(t.clone()).await;
    if let Err(e) = crate::freenet::stop_testnet(state, &t.id).await {
        tracing::warn!(testnet = %t.id, error = %e, "failed to stop auxiliary testnet");
    }
    res
}

// ---------------------------------------------------------------------------
// Evidence helpers
// ---------------------------------------------------------------------------

pub fn draft(kind: EvidenceKind, label: &str, content_type: &str, bytes: Vec<u8>, metadata: Value) -> EvidenceDraft {
    EvidenceDraft {
        kind,
        label: label.to_string(),
        content_type: content_type.to_string(),
        bytes,
        metadata,
    }
}

pub fn json_bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec_pretty(v).unwrap_or_else(|_| b"{}".to_vec())
}

pub fn json_draft(kind: EvidenceKind, label: &str, value: &Value) -> EvidenceDraft {
    draft(kind, label, "application/json", json_bytes(value), json!({}))
}

pub fn text_draft(kind: EvidenceKind, label: &str, text: &str) -> EvidenceDraft {
    draft(kind, label, "text/plain; charset=utf-8", text.as_bytes().to_vec(), json!({}))
}

pub fn bytes_draft(kind: EvidenceKind, label: &str, bytes: Vec<u8>, metadata: Value) -> EvidenceDraft {
    draft(kind, label, "application/octet-stream", bytes, metadata)
}

/// Standard request evidence payload for a node update/put/get.
pub fn request_payload(
    action: &str,
    node: usize,
    ws_url: &str,
    freenet_instance: &str,
    params_hex: &str,
    data: Option<&[u8]>,
    extra: Value,
) -> Value {
    let mut v = json!({
        "action": action,
        "node": node,
        "ws_url": ws_url,
        "freenet_instance_id": freenet_instance,
        "params_hex": params_hex,
        "extra": extra,
    });
    if let Some(d) = data {
        v["data_len"] = json!(d.len());
        v["data_blake3"] = json!(ws::blake3_hex(d));
        v["data_hex_prefix"] = json!(ws::hex_prefix(d, 256));
        v["data_hex"] = if d.len() <= 4096 { json!(hex::encode(d)) } else { Value::Null };
    }
    v
}

/// Standard response evidence payload.
pub fn response_payload(reply: &Reply) -> Value {
    json!({
        "ok": reply.ok,
        "response": reply.response,
        "error": reply.error,
        "state_len": reply.state.as_ref().map(|s| s.len()),
        "state_hash": reply.state.as_ref().map(|s| ws::blake3_hex(s)),
        "state_hex_prefix": reply.state.as_ref().map(|s| ws::hex_prefix(s, 256)),
    })
}

// ---------------------------------------------------------------------------
// Public execution API
// ---------------------------------------------------------------------------

fn vector_is_implemented(id: &str) -> bool {
    matches!(
        id,
        "calliope.thread-cap-eviction"
            | "calliope.board-cap-freeze"
            | "calliope.board-equal-bump-order"
            | "calliope.board-fake-tombstone"
            | "calliope.board-metadata-spoof"
            | "calliope.thread-first-put-seq-freeze"
            | "control.thread-state-merge-parity"
            | "control.thread-update-seq"
            | "control.board-pin-join"
            | "radica.handle-backdate"
            | "radica.feed-future-divergence"
            | "radica.log-shared-fill"
            | "radica.feed-legacy-pow-bypass"
            | "radica.feed-legacy-comment-replay"
            | "radica.log-dm-acl"
            | "radica.room-takeover"
            | "radica.handles-fold-trust"
            | "radica.chat-delete-local"
            | "control.feed-legacy-profile"
            | "control.blob-immutability"
            | "control.web-signature"
    )
}

/// Dispatch to the attack implementation for `vector_id`.
async fn run_attack(state: &Arc<AppState>, def: &VectorDef, ctx: &AttackContext) -> Result<AttackRun> {
    if !vector_is_implemented(&def.id) {
        return Err(anyhow!(
            "vector '{}' is catalogued but has no executable attack in this build (catalog-only)",
            def.id
        ));
    }
    match def.id.as_str() {
        "calliope.thread-cap-eviction" => calliope::attack_thread_cap_eviction(state, def, ctx).await,
        "calliope.board-cap-freeze" => calliope::attack_board_cap_freeze(state, def, ctx).await,
        "calliope.board-equal-bump-order" => calliope::attack_board_equal_bump(state, def, ctx).await,
        "calliope.board-fake-tombstone" => calliope::attack_board_fake_tombstone(state, def, ctx).await,
        "calliope.board-metadata-spoof" => calliope::attack_board_metadata_spoof(state, def, ctx).await,
        "calliope.thread-first-put-seq-freeze" => calliope::attack_thread_first_put_freeze(state, def, ctx).await,
        "control.thread-state-merge-parity" => calliope::control_thread_state_merge_parity(state, def, ctx).await,
        "control.thread-update-seq" => calliope::control_thread_update_seq(state, def, ctx).await,
        "control.board-pin-join" => calliope::control_board_pin_join(state, def, ctx).await,
        "radica.handle-backdate" => radica::attack_handle_backdate(state, def, ctx).await,
        "radica.feed-future-divergence" => radica::attack_feed_future_divergence(state, def, ctx).await,
        "radica.log-shared-fill" => radica::attack_log_shared_fill(state, def, ctx).await,
        "radica.feed-legacy-pow-bypass" => radica::attack_feed_legacy_pow_bypass(state, def, ctx).await,
        "radica.feed-legacy-comment-replay" => radica::attack_feed_legacy_comment_replay(state, def, ctx).await,
        "radica.log-dm-acl" => radica::attack_log_dm_acl(state, def, ctx).await,
        "radica.room-takeover" => radica_client::attack_room_takeover(state, def, ctx).await,
        "radica.handles-fold-trust" => radica_client::attack_handles_fold_trust(state, def, ctx).await,
        "radica.chat-delete-local" => radica_client::attack_chat_delete_local(state, def, ctx).await,
        "control.feed-legacy-profile" => radica::control_feed_legacy_profile(state, def, ctx).await,
        "control.blob-immutability" => controls::control_blob_immutability(state, def, ctx).await,
        "control.web-signature" => controls::control_web_signature(state, def, ctx).await,
        other => Err(anyhow!("no attack implementation for vector '{other}'")),
    }
}

/// Execute one vector, then persist evidence, finding, facts and graph nodes/edges and emit
/// events. The Finding is created only when the vector is proven (`AttackResult.proven`);
/// not-proven runs still store evidence and facts. Findings are deduplicated per
/// (vector_id, instance_id).
pub async fn execute_vector(
    state: &Arc<AppState>,
    vector_id: &str,
    ctx: &AttackContext,
) -> Result<AttackOutcome> {
    let def = crate::custom_vectors::find_def(state, vector_id)
        .ok_or_else(|| anyhow!("unknown vector '{vector_id}'"))?;
    // Resolve the working testnet early so a missing/stopped testnet fails fast and clearly.
    if ctx.testnet_id.is_empty() && ctx.instance_id.is_empty() {
        return Err(anyhow!(
            "no testnet selected for vector {vector_id}: start a testnet and pass testnet_id"
        ));
    }
    // Agent-authored scripted vectors run their own sandboxed program; the built-in
    // catalog dispatches to the Rust attack modules.
    if let Some(cv) = crate::custom_vectors::find_custom(state, &def.id)? {
        let run = crate::custom_vectors::run_custom_vector(state, &cv, &def, ctx).await?;
        return finalize(state, &def, ctx, run).await;
    }
    let run = run_attack(state, &def, ctx).await?;
    finalize(state, &def, ctx, run).await
}

async fn finalize(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
    mut run: AttackRun,
) -> Result<AttackOutcome> {
    let mut result = run.result;
    let instance_id = run.instance_id.take().or_else(|| {
        if ctx.instance_id.is_empty() {
            None
        } else {
            Some(ctx.instance_id.clone())
        }
    });

    // 1) Store evidence drafts.
    let mut evidence_ids: Vec<String> = Vec::new();
    for d in &result.evidence {
        let ev = state
            .store_evidence(ctx.run_id.as_deref(), ctx.intent_id.as_deref(), d)
            .with_context(|| format!("store evidence '{}'", d.label))?;
        evidence_ids.push(ev.id);
    }
    result.details["evidence_ids"] = json!(evidence_ids);
    result.details["instance_id"] = json!(instance_id);
    result.details["testnet_id"] = json!(ctx.testnet_id);
    if result.details.get("observations").is_none() {
        result.details["observations"] = json!(result.observations);
    }
    if result.details.get("vector_id").is_none() {
        result.details["vector_id"] = json!(def.id);
    }
    if result.details.get("code").is_none() {
        result.details["code"] = json!(def.code);
    }

    // 2) Finding (only when proven; controls produce Info/Confirmed findings when they hold).
    let finding = if result.proven {
        let finding = upsert_finding(state, def, ctx, &result, instance_id.as_deref(), &evidence_ids)?;
        state.db.link_evidence_to_finding(&evidence_ids, &finding.id)?;
        Some(finding)
    } else {
        None
    };

    // 3) Facts.
    let mut fact_rows: Vec<Fact> = Vec::new();
    for text in &result.facts {
        let f = Fact {
            id: new_id("fact"),
            run_id: ctx.run_id.clone().unwrap_or_default(),
            intent_id: ctx.intent_id.clone(),
            agent_id: None,
            text: text.clone(),
            source: Some("attack-engine".to_string()),
            created_at: now_iso(),
        ..Default::default()
        };
        state.db.save_fact(&f)?;
        fact_rows.push(f);
    }

    // 4) Graph + events.
    let g = write_graph(state, &def, ctx, &result, instance_id.as_deref(), finding.as_ref(), &evidence_ids, &fact_rows);
    if let Err(e) = g {
        tracing::warn!(vector = %def.id, error = %e, "attack graph write failed");
    }
    if let Some(f) = &finding {
        state.emit(
            "finding",
            ctx.run_id.as_deref(),
            None,
            serde_json::to_value(f).unwrap_or(Value::Null),
        );
    }
    state.emit(
        "attack",
        ctx.run_id.as_deref(),
        None,
        json!({
            "vector_id": def.id,
            "code": def.code,
            "proven": result.proven,
            "instance_id": instance_id,
            "testnet_id": ctx.testnet_id,
            "finding_id": finding.as_ref().map(|f| f.id.clone()),
            "evidence_ids": evidence_ids,
            "severity": result.severity,
            "title": result.title,
        }),
    );

    Ok(AttackOutcome {
        result,
        instance_id,
        finding,
        evidence_ids,
        facts: fact_rows,
    })
}

fn short_suffix(instance_id: &str) -> String {
    let clean: String = instance_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let n = clean.len();
    clean[n.saturating_sub(6)..].to_lowercase()
}

/// Stable finding id: `FDA-C-01`; append a short instance suffix only when another instance
/// (or a different vector) already owns the bare code.
fn allocate_finding_id(state: &AppState, def: &VectorDef, instance_id: Option<&str>) -> Result<String> {
    let existing = state.db.list_findings()?;
    let base = def.code.clone();
    let owner_ok = |f: &Finding| -> bool {
        f.vector_id.as_deref() == Some(def.id.as_str())
            && f.instance_id.as_deref() == instance_id
    };
    // Reuse the existing finding's id when this vector+instance already has one.
    if let Some(f) = existing.iter().find(|f| owner_ok(f)) {
        return Ok(f.id.clone());
    }
    if !existing.iter().any(|f| f.id == base) {
        return Ok(base);
    }
    let suffix = instance_id.map(short_suffix).filter(|s| !s.is_empty()).unwrap_or_else(|| {
        uuid::Uuid::new_v4().simple().to_string()[..6].to_string()
    });
    let mut candidate = format!("{base}-{suffix}");
    let mut i = 1;
    while existing.iter().any(|f| f.id == candidate) {
        // If the colliding finding is the same vector+instance, reuse it (handled above);
        // otherwise extend the suffix.
        if let Some(f) = existing.iter().find(|f| f.id == candidate) {
            if owner_ok(f) {
                return Ok(candidate);
            }
        }
        candidate = format!("{base}-{suffix}-{i}");
        i += 1;
    }
    Ok(candidate)
}

fn upsert_finding(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
    result: &AttackResult,
    instance_id: Option<&str>,
    evidence_ids: &[String],
) -> Result<Finding> {
    let existing = state
        .db
        .find_finding_for_vector_instance(&def.id, instance_id)?;
    let now = now_iso();
    let id = match &existing {
        Some(f) => f.id.clone(),
        None => allocate_finding_id(state, def, instance_id)?,
    };
    let mut merged_evidence: Vec<String> = existing
        .as_ref()
        .map(|f| f.evidence_ids.clone())
        .unwrap_or_default();
    for e in evidence_ids {
        if !merged_evidence.contains(e) {
            merged_evidence.push(e.clone());
        }
    }
    let status = if result.proven {
        FindingStatus::Confirmed
    } else {
        FindingStatus::Open
    };
    let created_at = existing
        .as_ref()
        .map(|f| f.created_at.clone())
        .unwrap_or_else(|| now.clone());
    let mut details = result.details.clone();
    // Never persist raw evidence blobs inside the finding: they are already stored in the
    // content-addressed evidence store and referenced by evidence_ids. Keeping them here made
    // /api/findings multi-megabyte (e.g. 10k-entry state) and stalled the UI.
    let mut result_for_store = result.clone();
    result_for_store.evidence.clear();
    details["result"] = serde_json::to_value(&result_for_store).unwrap_or(Value::Null);
    details["instance_id"] = json!(instance_id);
    details["testnet_id"] = json!(ctx.testnet_id);
    details["params"] = ctx.params.clone();
    details["observations"] = json!(result.observations);
    let mut tags = def.tags.clone();
    if def.class == VectorClass::Control {
        tags.push("control".into());
    } else {
        tags.push("exploit".into());
    }
    tags.sort();
    tags.dedup();
    let finding = Finding {
        id,
        vector_id: Some(def.id.clone()),
        code: def.code.clone(),
        run_id: ctx.run_id.clone().or_else(|| existing.as_ref().and_then(|f| f.run_id.clone())),
        instance_id: instance_id.map(ToString::to_string),
        title: result.title.clone(),
        severity: result.severity,
        class: def.class,
        confidence: result.confidence,
        status,
        target: result.target.clone(),
        summary: result.summary.clone(),
        root_cause: result.root_cause.clone(),
        exploit_steps: result.exploit_steps.clone(),
        evidence_ids: merged_evidence,
        remediation: result.remediation.clone(),
        details,
        tags,
        created_at,
        updated_at: now,
        source: Some("attack-engine".to_string()),
        ..Default::default()
    };
    state.db.save_finding(&finding)?;
    Ok(finding)
}

#[allow(clippy::too_many_arguments)]
fn write_graph(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
    result: &AttackResult,
    instance_id: Option<&str>,
    finding: Option<&Finding>,
    evidence_ids: &[String],
    facts: &[Fact],
) -> Result<()> {
    state.ensure_graph_node(
        &format!("vector:{}", def.id),
        None,
        "vector",
        &def.name,
        json!({"code": def.code, "class": def.class, "severity": def.severity, "implemented": def.implemented}),
    )?;
    if let Some(rid) = ctx.run_id.as_deref() {
        state.ensure_graph_node(&format!("run:{rid}"), Some(rid), "run", rid, json!({}))?;
        state.add_graph_edge(Some(rid), &format!("run:{rid}"), &format!("vector:{}", def.id), "ran")?;
    }
    let iid = instance_id.map(|i| format!("instance:{i}"));
    if let Some(iid) = &iid {
        state.ensure_graph_node(iid, None, "instance", iid, json!({}))?;
        state.add_graph_edge(None, &format!("vector:{}", def.id), iid, "tested_on")?;
    }
    if let Some(intent_id) = ctx.intent_id.as_deref() {
        let label = state
            .db
            .get_intent(intent_id)?
            .map(|i| i.title)
            .unwrap_or_else(|| intent_id.to_string());
        state.ensure_graph_node(&format!("intent:{intent_id}"), ctx.run_id.as_deref(), "intent", &label, json!({}))?;
        if let Some(rid) = ctx.run_id.as_deref() {
            state.add_graph_edge(Some(rid), &format!("run:{rid}"), &format!("intent:{intent_id}"), "has_intent")?;
        }
    }
    if let Some(f) = finding {
        state.ensure_graph_node(
            &format!("finding:{}", f.id),
            ctx.run_id.as_deref(),
            "finding",
            &f.title,
            json!({"code": f.code, "severity": f.severity, "status": f.status, "vector_id": f.vector_id, "instance_id": f.instance_id}),
        )?;
        let fid = format!("finding:{}", f.id);
        state.add_graph_edge(ctx.run_id.as_deref(), &fid, &format!("vector:{}", def.id), "instance_of")?;
        if let Some(rid) = ctx.run_id.as_deref() {
            state.add_graph_edge(Some(rid), &format!("run:{rid}"), &fid, "found")?;
        }
        if let Some(iid) = &iid {
            state.add_graph_edge(ctx.run_id.as_deref(), &fid, iid, "affects")?;
        }
        if let Some(intent_id) = ctx.intent_id.as_deref() {
            state.add_graph_edge(ctx.run_id.as_deref(), &format!("intent:{intent_id}"), &fid, "produced")?;
        }
        for eid in evidence_ids {
            let en = format!("evidence:{eid}");
            state.ensure_graph_node(&en, ctx.run_id.as_deref(), "evidence", eid, json!({}))?;
            state.add_graph_edge(ctx.run_id.as_deref(), &fid, &en, "supported_by")?;
        }
        for iid in &result.details["evidence_ids"].as_array().cloned().unwrap_or_default() {
            if let Some(eid) = iid.as_str() {
                if !evidence_ids.iter().any(|x| x == eid) {
                    let en = format!("evidence:{eid}");
                    state.ensure_graph_node(&en, ctx.run_id.as_deref(), "evidence", eid, json!({}))?;
                    state.add_graph_edge(ctx.run_id.as_deref(), &format!("finding:{}", f.id), &en, "supported_by")?;
                }
            }
        }
    }
    for fact in facts {
        let fnode = format!("fact:{}", fact.id);
        state.ensure_graph_node(&fnode, ctx.run_id.as_deref(), "fact", &fact.text.chars().take(80).collect::<String>(), json!({"text": fact.text}))?;
        if let Some(rid) = ctx.run_id.as_deref() {
            state.ensure_graph_node(&format!("run:{rid}"), Some(rid), "run", rid, json!({}))?;
            state.add_graph_edge(Some(rid), &format!("run:{rid}"), &fnode, "recorded")?;
        }
        if let Some(f) = finding {
            state.add_graph_edge(ctx.run_id.as_deref(), &fnode, &format!("finding:{}", f.id), "supports")?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Catalog views
// ---------------------------------------------------------------------------

fn vector_view(state: &AppState, def: VectorDef, findings: &[Finding], runs: &[Run]) -> Result<VectorView> {
    let vf: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.vector_id.as_deref() == Some(def.id.as_str()))
        .collect();
    let proven = vf
        .iter()
        .any(|f| matches!(f.status, FindingStatus::Confirmed | FindingStatus::Fixed));
    let mut matching_runs: Vec<&Run> = runs
        .iter()
        .filter(|r| r.vector_ids.iter().any(|v| v == &def.id))
        .collect();
    // Also count runs whose intents target the vector (planner may not fill `vector_ids`).
    for r in runs {
        if matching_runs.iter().any(|m| m.id == r.id) {
            continue;
        }
        if let Ok(intents) = state.db.list_intents(&r.id) {
            if intents.iter().any(|i| i.vector_id.as_deref() == Some(def.id.as_str())) {
                matching_runs.push(r);
            }
        }
    }
    matching_runs.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    let last_run = matching_runs.first().map(|r| r.created_at.clone());
    let mut view = VectorView {
        def,
        proven,
        findings: vf.len(),
        runs: matching_runs.len(),
        last_run,
        ..Default::default()
    };
    // Attach custom-vector metadata (language, script hash, resources, author…) for
    // agent-authored vectors so API/UI consumers can tell them apart from built-ins.
    if let Ok(Some(cv)) = crate::custom_vectors::get(state, &view.def.id) {
        view.custom = Some(true);
        view.language = Some(cv.language);
        view.timeout_secs = Some(cv.timeout_secs);
        view.script_file = Some(cv.script_file);
        view.script_len = Some(cv.script_len);
        view.script_sha256 = Some(cv.script_sha256);
        view.resources = Some(cv.resources);
        view.created_by = cv.created_by;
        view.created_at = Some(cv.created_at);
        view.updated_at = Some(cv.updated_at);
    }
    Ok(view)
}

/// Merge the static vector catalog with finding/run counters.
pub fn list_vectors(state: &AppState) -> Result<Vec<VectorView>> {
    let findings = state.db.list_findings()?;
    let runs = state.db.list_runs(500)?;
    let mut out = Vec::new();
    for def in crate::custom_vectors::catalog_with_custom(state) {
        out.push(vector_view(state, def, &findings, &runs)?);
    }
    Ok(out)
}

pub fn get_vector(state: &AppState, id: &str) -> Result<Option<VectorView>> {
    let Some(def) = crate::custom_vectors::find_def(state, id) else {
        return Ok(None);
    };
    let findings = state.db.list_findings()?;
    let runs = state.db.list_runs(500)?;
    Ok(Some(vector_view(state, def, &findings, &runs)?))
}

/// Pick the default running testnet (first live testnet in the DB with status running) and run
/// the vector from an [`AttackRequest`].
pub async fn resolve_and_execute(
    state: &Arc<AppState>,
    vector_id: &str,
    req: AttackRequest,
) -> Result<AttackOutcome> {
    let testnet_id = match req.testnet_id.clone().filter(|s| !s.trim().is_empty()) {
        Some(t) => t,
        None => {
            let testnets = state.db.list_testnets()?;
            let live = state.testnets.lock().await;
            testnets
                .iter()
                .find(|t| t.status == TestnetStatus::Running && live.contains_key(&t.id))
                .map(|t| t.id.clone())
                .ok_or_else(|| anyhow!("no running testnet: start one with POST /api/testnets first"))?
        }
    };
    let ctx = AttackContext {
        run_id: None,
        intent_id: None,
        testnet_id,
        instance_id: req.instance_id.unwrap_or_default(),
        node_index: req.node_index,
        params: req.params,
    };
    execute_vector(state, vector_id, &ctx).await
}

// ---------------------------------------------------------------------------
// Shared vector options
// ---------------------------------------------------------------------------

/// Read an integer option from `ctx.params`, falling back to `default`.
pub fn param_u64(ctx: &AttackContext, key: &str, default: u64) -> u64 {
    ctx.params
        .get(key)
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        })
        .unwrap_or(default)
}

pub fn param_bool(ctx: &AttackContext, key: &str, default: bool) -> bool {
    ctx.params
        .get(key)
        .and_then(|v| v.as_bool().or_else(|| v.as_str().map(|s| s == "true" || s == "1")))
        .unwrap_or(default)
}

pub fn param_str(ctx: &AttackContext, key: &str) -> Option<String> {
    ctx.params.get(key).and_then(|v| v.as_str()).map(|s| s.to_string())
}

/// Unix ms now.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
