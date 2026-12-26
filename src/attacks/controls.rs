//! Negative controls against the real immutable Calliope contracts:
//! * FDA-N-04 `control.blob-immutability` — freepic_blob requires params == blake3(state) and
//!   accepts only byte-identical updates.
//! * FDA-N-05 `control.web-signature` — the web container verifies ed25519(version_be4 || web)
//!   and requires strictly increasing versions.
//!
//! Both controls run against lab data (fresh unique state/key) so they are repeatable on any
//! testnet while exercising the real deployed WASM.

use crate::attacks::*;
use crate::freenet::ws::{blake3_hex, BIG_TIMEOUT};
use crate::keys;
use crate::model::*;
use crate::state::AppState;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::sync::Arc;

const BLOB_ARTIFACT: &str = "preset-freepic-blob";
const WEB_ARTIFACT: &str = "preset-calliope-web";

fn pick_node(ctx: &AttackContext, inst: &InstanceCtx) -> usize {
    ctx.node_index.unwrap_or(0).min(inst.node_count.saturating_sub(1))
}

fn base_details(inst: &InstanceCtx, extra: Value) -> Value {
    let mut m = json!({
        "artifact_id": inst.artifact_id,
        "instance_id": inst.db_id,
        "freenet_instance_id": inst.freenet_id,
        "testnet_id": inst.testnet_id,
        "artifact_kind": inst.kind,
        "params_hex": inst.params_hex,
        "node_count": inst.node_count,
    });
    if let (Some(a), Some(b)) = (m.as_object_mut(), extra.as_object()) {
        for (k, v) in b {
            a.insert(k.clone(), v.clone());
        }
    }
    m
}

async fn get_state_at(inst: &InstanceCtx, node: usize) -> Result<Vec<u8>> {
    let mut last = String::new();
    for attempt in 0..3 {
        let r = fetch_state(inst.ws(node)?, &inst.freenet_id, BIG_TIMEOUT).await?;
        if let Some(s) = r.state {
            return Ok(s);
        }
        last = r.error_text();
        if attempt < 2 {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }
    Err(anyhow!("GET {} on node {node} failed: {last}", inst.freenet_id))
}

// ===========================================================================
// FDA-N-04  control.blob-immutability
// ===========================================================================

pub async fn control_blob_immutability(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
) -> Result<AttackRun> {
    let env = AttackEnv::resolve(state, ctx).await?;
    let unique = crate::freenet::contracts::unique_suffix("blob");
    let mut evidence = Vec::new();
    let mut observations = Vec::new();
    let mut facts = Vec::new();
    let mut steps = Vec::new();

    // Lab blob: arbitrary bytes; params = blake3(state). Unique per run -> fresh instance.
    let blob = format!("loophole-blob-fixture:{unique}:immutable-content-v1").into_bytes();
    let params = blake3::hash(&blob).as_bytes().to_vec();
    let params_hex = hex::encode(&params);

    let inst = fresh_instance(
        state,
        &env.testnet_id,
        BLOB_ARTIFACT,
        "blob immutability control",
        params_hex.clone(),
        Some(hex::encode(&blob)),
    )
    .await?;
    let node = pick_node(ctx, &inst);
    let ws0 = inst.ws(node)?.to_string();
    let after_put = get_state_at(&inst, node).await?;
    let put_ok = after_put == blob;
    observations.push(format!(
        "valid blob first PUT ({} bytes, params=blake3(state)={params_hex}): accepted, GET matches={put_ok}",
        blob.len()
    ));
    steps.push(format!(
        "First-PUT a valid blob ({} bytes, params=blake3(state)) to the real freepic_blob.wasm: accepted, state hash {}.",
        blob.len(),
        blake3_hex(&after_put)
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateBefore,
        "valid blob state",
        blob.clone(),
        json!({"params_hex": params_hex, "hash": blake3_hex(&blob)}),
    ));

    // 1) Re-send the identical state -> no-op success.
    let identical_req = request_payload(
        "UpdateData::State",
        node,
        &ws0,
        &inst.freenet_id,
        &params_hex,
        Some(&blob),
        json!({"case": "identical state update"}),
    );
    let identical = send_update(&inst, node, "state", &blob, BIG_TIMEOUT).await?;
    observations.push(format!(
        "identical-state update: update_ok={}, response={}",
        identical.is_update_ok(),
        serde_json::to_string(&identical.response).unwrap_or_default()
    ));

    // 2) Mutated state under the same params (one byte flipped) -> must be rejected.
    let mut mutated = blob.clone();
    mutated[0] ^= 0xff;
    let mutated_req = request_payload(
        "UpdateData::State",
        node,
        &ws0,
        &inst.freenet_id,
        &params_hex,
        Some(&mutated),
        json!({"case": "mutated state under correct params"}),
    );
    let mutated_reply = send_update(&inst, node, "state", &mutated, BIG_TIMEOUT).await?;
    let mutated_error = mutated_reply.error.clone().unwrap_or_default();
    let mutated_rejected = !mutated_reply.is_update_ok();
    let after_mutated = get_state_at(&inst, node).await?;
    let state_unchanged = after_mutated == blob;
    observations.push(format!(
        "mutated-state update: update_ok={}, error={mutated_error:?}, rejected={mutated_rejected}, state_unchanged={state_unchanged}",
        mutated_reply.is_update_ok()
    ));
    steps.push(format!(
        "Sent a one-byte-mutated state under the same params via UpdateData::State: rejected={mutated_rejected} ({mutated_error:?}), state unchanged={state_unchanged}."
    ));

    // 3) Correct state under wrong params on a fresh instance -> first PUT must be rejected.
    let wrong_params_blob = format!("loophole-blob-fixture:{unique}:other-content-v1").into_bytes();
    let wrong_params = blake3::hash(&wrong_params_blob).as_bytes().to_vec();
    let wrong_params_hex = hex::encode(&wrong_params);
    let wrong_state_hex = hex::encode(&blob);
    let wrong_err = crate::freenet::import_instance(
        state,
        &env.testnet_id,
        ImportContractRequest {
            artifact_id: BLOB_ARTIFACT.to_string(),
            name: Some("blob wrong-params control".to_string()),
            params_hex: Some(wrong_params_hex.clone()),
            state_hex: Some(wrong_state_hex.clone()),
            all_nodes: false,
        },
    )
    .await
    .err()
    .map(|e| format!("{e:#}"));
    let wrong_params_rejected = wrong_err.is_some();
    observations.push(format!(
        "correct state under wrong params (params=blake3(other bytes)) fresh PUT: rejected={wrong_params_rejected}, error={wrong_err:?}"
    ));
    steps.push(format!(
        "First-PUT the correct state under wrong params (params=blake3(other content)): rejected={wrong_params_rejected} ({wrong_err:?})."
    ));

    let control_holds = put_ok && identical.is_update_ok() && mutated_rejected && state_unchanged && wrong_params_rejected;
    if control_holds {
        facts.push(format!(
            "FDA-N-04 control holds: freepic_blob accepted a valid content-addressed blob (params=blake3(state)), accepted a byte-identical no-op update, rejected a one-byte-mutated state under the same params ({mutated_error:?}) leaving the state unchanged, and rejected a correct state under wrong params."
        ));
    }

    let result = AttackResult {
        vector_id: def.id.clone(),
        proven: control_holds,
        confidence: Confidence::High,
        severity: def.severity,
        title: if control_holds { def.name.clone() } else { format!("{} — CONTROL FAILED", def.name) },
        summary: format!(
            "Negative control on real freepic_blob.wasm: valid blob accepted (state matches={put_ok}); identical-state update ok={}; mutated state under correct params rejected={mutated_rejected} ({mutated_error:?}) with state unchanged={state_unchanged}; correct state under wrong params rejected={wrong_params_rejected}. The blob is effectively immutable and content-addressed.",
            identical.is_update_ok()
        ),
        root_cause: "Negative control: freepic_blob validates blake3(state)==params and its update_state accepts only payload bytes identical to the stored state (otherwise InvalidState). Content changes require a new params/instance.".to_string(),
        exploit_steps: steps,
        observations,
        remediation: "No remediation required for this control; immutability and parameter binding are enforced. Keep regression coverage for the content-addressing rule.".to_string(),
        target: format!("freepic_blob.wasm instance {}", inst.freenet_id),
        facts: facts.clone(),
        evidence: {
            evidence.push(json_draft(
                EvidenceKind::Request,
                "blob immutability update requests",
                &json!({
                    "identical_update": identical_req,
                    "mutated_update": mutated_req,
                    "wrong_params_fresh_put": {"params_hex": wrong_params_hex, "state_hex": wrong_state_hex, "note": "params=blake3(other content); state=valid blob"},
                }),
            ));
            evidence.push(json_draft(
                EvidenceKind::Response,
                "blob immutability responses",
                &json!({
                    "put_ok": put_ok,
                    "identical_update": response_payload(&identical),
                    "mutated_update": {"ok": mutated_reply.is_update_ok(), "response": mutated_reply.response, "error": mutated_error, "state_unchanged": state_unchanged},
                    "wrong_params_fresh_put": {"rejected": wrong_params_rejected, "error": wrong_err},
                    "state_hash": blake3_hex(&after_mutated),
                }),
            ));
            evidence.push(bytes_draft(
                EvidenceKind::StateAfter,
                "blob state after rejected mutation (unchanged)",
                after_mutated.clone(),
                json!({"hash": blake3_hex(&after_mutated), "equals_original": state_unchanged}),
            ));
            evidence
        },
        details: base_details(
            &inst,
            json!({
                "node": node,
                "blob_len": blob.len(),
                "params_hex": params_hex,
                "put_ok": put_ok,
                "identical_update_ok": identical.is_update_ok(),
                "mutated_update_rejected": mutated_rejected,
                "mutated_error": mutated_error,
                "state_unchanged": state_unchanged,
                "wrong_params_rejected": wrong_params_rejected,
                "wrong_params_error": wrong_err,
                "control_holds": control_holds,
            }),
        ),
    };
    Ok(AttackRun {
        result,
        instance_id: Some(inst.db_id),
    })
}

// ===========================================================================
// FDA-N-05  control.web-signature
// ===========================================================================

/// Web-container state framing: `[u64 BE meta_len][CBOR metadata][u64 BE web_len][web]`.
/// metadata = `{"version": u32, "signature": [64 bytes]}`; signature is over
/// `version.to_be_bytes() || web` with the key in params[..32].
fn build_web_state(version: u32, web: &[u8], key_label: &str) -> Result<Vec<u8>> {
    let msg = {
        let mut m = version.to_be_bytes().to_vec();
        m.extend_from_slice(web);
        m
    };
    let sig = keys::sign_bytes(key_label, &msg);
    let meta = json!({"version": version, "signature": sig.to_vec()});
    let mut mb = Vec::new();
    ciborium::into_writer(&meta, &mut mb).map_err(|e| anyhow!("encode web metadata: {e}"))?;
    let mut out = Vec::with_capacity(8 + mb.len() + 8 + web.len());
    out.extend_from_slice(&(mb.len() as u64).to_be_bytes());
    out.extend_from_slice(&mb);
    out.extend_from_slice(&(web.len() as u64).to_be_bytes());
    out.extend_from_slice(web);
    Ok(out)
}

fn web_version(bytes: &[u8]) -> Option<u32> {
    if bytes.len() < 8 {
        return None;
    }
    let mlen = u64::from_be_bytes(bytes[..8].try_into().ok()?) as usize;
    if bytes.len() < 8 + mlen {
        return None;
    }
    let v: Value = ciborium::from_reader(&bytes[8..8 + mlen]).ok()?;
    v.get("version").and_then(Value::as_u64).map(|x| x as u32)
}

pub async fn control_web_signature(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
) -> Result<AttackRun> {
    let env = AttackEnv::resolve(state, ctx).await?;
    let unique = crate::freenet::contracts::unique_suffix("web");
    let mut evidence = Vec::new();
    let mut observations = Vec::new();
    let mut facts = Vec::new();
    let mut steps = Vec::new();

    // Fresh lab signing key: params = 32-byte ed25519 public key. The real web wasm treats the
    // web section as opaque bytes, so lab payload bytes exercise the same signature/version code.
    let key_label = format!("freenet-loophole:web-owner:{unique}");
    let params = keys::pubkey_bytes(&key_label).to_vec();
    let params_hex = hex::encode(&params);
    let web_v1 = format!("loophole-web-fixture:{unique}:v1").into_bytes();
    let state_v1000 = build_web_state(1000, &web_v1, &key_label)?;

    let inst = fresh_instance(
        state,
        &env.testnet_id,
        WEB_ARTIFACT,
        "web signature control",
        params_hex.clone(),
        Some(hex::encode(&state_v1000)),
    )
    .await?;
    let node = pick_node(ctx, &inst);
    let ws0 = inst.ws(node)?.to_string();
    let after_put = get_state_at(&inst, node).await?;
    let put_ok = after_put == state_v1000 && web_version(&after_put) == Some(1000);
    observations.push(format!(
        "valid web state v1000 first PUT: accepted, GET version={:?}, matches={put_ok}",
        web_version(&after_put)
    ));
    steps.push(
        "First-PUT a valid web-container state (version 1000, ed25519 over version_be4||web, params=verifying key): accepted."
            .to_string(),
    );
    evidence.push(bytes_draft(
        EvidenceKind::StateBefore,
        "valid web-container state v1000",
        state_v1000.clone(),
        json!({"version": 1000, "web_len": web_v1.len(), "hash": blake3_hex(&state_v1000), "params_hex": params_hex}),
    ));

    // 1) Same version update (different valid web, signed) -> "must be higher".
    let web_same = format!("loophole-web-fixture:{unique}:v1-alt").into_bytes();
    let state_same_version = build_web_state(1000, &web_same, &key_label)?;
    let same_req = request_payload(
        "UpdateData::State",
        node,
        &ws0,
        &inst.freenet_id,
        &params_hex,
        Some(&state_same_version),
        json!({"case": "same-version state update", "version": 1000}),
    );
    let same_reply = send_update(&inst, node, "state", &state_same_version, BIG_TIMEOUT).await?;
    let same_error = same_reply.error.clone().unwrap_or_default();
    let same_rejected = !same_reply.is_update_ok() && same_error.contains("must be higher");
    observations.push(format!(
        "same-version (1000) update: update_ok={}, error={same_error:?}, rejected_must_be_higher={same_rejected}",
        same_reply.is_update_ok()
    ));
    steps.push(format!(
        "Sent a signed same-version state (1000): rejected={same_rejected} ({same_error:?})."
    ));

    // 2) Lower version (999) signed -> "must be higher" (rollback refused).
    let web_low = format!("loophole-web-fixture:{unique}:v0").into_bytes();
    let state_v999 = build_web_state(999, &web_low, &key_label)?;
    let low_reply = send_update(&inst, node, "state", &state_v999, BIG_TIMEOUT).await?;
    let low_error = low_reply.error.clone().unwrap_or_default();
    let low_rejected = !low_reply.is_update_ok() && low_error.contains("must be higher");
    observations.push(format!(
        "lower-version (999) update: update_ok={}, error={low_error:?}, rejected_must_be_higher={low_rejected}",
        low_reply.is_update_ok()
    ));
    steps.push(format!(
        "Sent a signed lower-version state (999, rollback): rejected={low_rejected} ({low_error:?})."
    ));

    // 3) Valid higher version (1001) -> accepted (monotonic bump works).
    let web_v2 = format!("loophole-web-fixture:{unique}:v2").into_bytes();
    let state_v1001 = build_web_state(1001, &web_v2, &key_label)?;
    let up_reply = send_update(&inst, node, "state", &state_v1001, BIG_TIMEOUT).await?;
    let up_error = up_reply.error.clone().unwrap_or_default();
    let after_up = get_state_at(&inst, node).await?;
    let up_ok = up_reply.is_update_ok() && web_version(&after_up) == Some(1001) && after_up == state_v1001;
    observations.push(format!(
        "valid higher-version (1001) update: update_ok={}, stored version={:?}, matches={up_ok}, error={up_error:?}",
        up_reply.is_update_ok(),
        web_version(&after_up)
    ));
    steps.push(format!(
        "Sent a valid signed higher-version state (1001): accepted={up_ok}; stored version={:?}.",
        web_version(&after_up)
    ));

    // 4) Tampered web bytes under version 1002 with a signature over the original web -> node
    //    re-validates the result and rejects the signature.
    let mut web_tampered = web_v2.clone();
    web_tampered[0] ^= 0xff;
    let state_tampered_update = build_web_state(1002, &web_v2, &key_label)?; // sig over web_v2
    // Corrupt the web section in the framed state while keeping metadata/signature.
    let mut state_tampered_update_bytes = state_tampered_update.clone();
    let mlen = u64::from_be_bytes(state_tampered_update_bytes[..8].try_into().unwrap()) as usize;
    let web_off = 8 + mlen + 8;
    state_tampered_update_bytes[web_off] ^= 0xff;
    let tamper_req = request_payload(
        "UpdateData::State",
        node,
        &ws0,
        &inst.freenet_id,
        &params_hex,
        Some(&state_tampered_update_bytes),
        json!({"case": "tampered web bytes version 1002", "version": 1002}),
    );
    let tamper_reply = send_update(&inst, node, "state", &state_tampered_update_bytes, BIG_TIMEOUT).await?;
    let tamper_error = tamper_reply.error.clone().unwrap_or_default();
    let after_tamper = get_state_at(&inst, node).await?;
    let tamper_rejected = !tamper_reply.is_update_ok()
        && (tamper_error.to_lowercase().contains("signature") || tamper_error.to_lowercase().contains("invalid"))
        && after_tamper == state_v1001;
    observations.push(format!(
        "tampered web bytes (version 1002, stale signature): update_ok={}, error={tamper_error:?}, rejected={tamper_rejected}, state still v1001={}",
        tamper_reply.is_update_ok(),
        after_tamper == state_v1001
    ));
    steps.push(format!(
        "Sent version 1002 with one web byte flipped while keeping the old signature: rejected={tamper_rejected} ({tamper_error:?}), state remained version {:?}.",
        web_version(&after_tamper)
    ));

    // 5) Tampered state on a fresh instance (fresh key) -> first PUT rejected by validate_state.
    let fresh_key_label = format!("freenet-loophole:web-owner-tampered:{unique}");
    let fresh_params = keys::pubkey_bytes(&fresh_key_label).to_vec();
    let original_web = format!("loophole-web-fixture:{unique}:tamper-target").into_bytes();
    let valid_state = build_web_state(1000, &original_web, &fresh_key_label)?;
    let mut tampered_state = valid_state.clone();
    let tmlen = u64::from_be_bytes(tampered_state[..8].try_into().unwrap()) as usize;
    let twoff = 8 + tmlen + 8;
    tampered_state[twoff] ^= 0xff;
    let fresh_err = crate::freenet::import_instance(
        state,
        &env.testnet_id,
        ImportContractRequest {
            artifact_id: WEB_ARTIFACT.to_string(),
            name: Some("web tampered fresh PUT".to_string()),
            params_hex: Some(hex::encode(&fresh_params)),
            state_hex: Some(hex::encode(&tampered_state)),
            all_nodes: false,
        },
    )
    .await
    .err()
    .map(|e| format!("{e:#}"));
    let fresh_tampered_rejected = fresh_err.is_some();
    observations.push(format!(
        "tampered web state on a fresh instance (fresh verifying key): first PUT rejected={fresh_tampered_rejected}, error={fresh_err:?}"
    ));

    let control_holds = put_ok && same_rejected && low_rejected && up_ok && tamper_rejected && fresh_tampered_rejected;
    if control_holds {
        facts.push(format!(
            "FDA-N-05 control holds: calliope_web verified the ed25519 signature over version_be4||web — a valid v1000 state was accepted, same-version and lower-version (999) updates were refused with 'must be higher', a valid v1001 bump was accepted, tampered web bytes under v1002 were rejected ({tamper_error:?}) leaving the state at v1001, and a tampered first PUT was rejected."
        ));
    }

    let result = AttackResult {
        vector_id: def.id.clone(),
        proven: control_holds,
        confidence: Confidence::High,
        severity: def.severity,
        title: if control_holds { def.name.clone() } else { format!("{} — CONTROL FAILED", def.name) },
        summary: format!(
            "Negative control on real calliope_web.wasm: valid state accepted (v1000); same-version update rejected={same_rejected} ({same_error:?}); lower-version rollback rejected={low_rejected}; valid v1001 bump accepted={up_ok}; tampered web bytes under v1002 rejected={tamper_rejected} ({tamper_error:?}) with state still version {:?}; tampered fresh PUT rejected={fresh_tampered_rejected}.",
            web_version(&after_tamper)
        ),
        root_cause: "Negative control: calliope_web validate_state verifies ed25519 over version_be4||web against params[..32] and update_state requires strictly increasing versions (full-state replacement). Signature tampering and rollback are refused.".to_string(),
        exploit_steps: steps,
        observations,
        remediation: "No remediation required for this control; signature verification and version monotonicity are enforced. Note update_state itself only checks the version and defers signature checks to the host's post-update validate_state.".to_string(),
        target: format!("calliope_web.wasm instance {}", inst.freenet_id),
        facts: facts.clone(),
        evidence: {
            evidence.push(json_draft(
                EvidenceKind::Request,
                "web signature control requests",
                &json!({
                    "params_hex": params_hex,
                    "verifying_key_label": key_label,
                    "same_version": same_req,
                    "lower_version": {"version": 999, "state_len": state_v999.len()},
                    "valid_higher_version": {"version": 1001, "state_len": state_v1001.len()},
                    "tampered_version": tamper_req,
                    "fresh_tampered_put": {"params_hex": hex::encode(&fresh_params), "state_len": tampered_state.len()},
                }),
            ));
            evidence.push(json_draft(
                EvidenceKind::Response,
                "web signature control responses",
                &json!({
                    "first_put": {"ok": put_ok, "version": web_version(&after_put)},
                    "same_version": {"ok": same_reply.is_update_ok(), "response": same_reply.response, "error": same_error, "rejected": same_rejected},
                    "lower_version": {"ok": low_reply.is_update_ok(), "response": low_reply.response, "error": low_error, "rejected": low_rejected},
                    "valid_higher_version": {"ok": up_reply.is_update_ok(), "response": up_reply.response, "error": up_error, "accepted": up_ok, "stored_version": web_version(&after_up)},
                    "tampered_version": {"ok": tamper_reply.is_update_ok(), "response": tamper_reply.response, "error": tamper_error, "rejected": tamper_rejected, "state_after_version": web_version(&after_tamper)},
                    "fresh_tampered_put": {"rejected": fresh_tampered_rejected, "error": fresh_err},
                }),
            ));
            evidence.push(bytes_draft(
                EvidenceKind::StateAfter,
                "web-container state after valid v1001 update (tampered v1002 rejected)",
                after_tamper.clone(),
                json!({"version": web_version(&after_tamper), "hash": blake3_hex(&after_tamper)}),
            ));
            evidence
        },
        details: base_details(
            &inst,
            json!({
                "node": node,
                "initial_version": 1000,
                "first_put_ok": put_ok,
                "same_version_rejected": same_rejected,
                "same_version_error": same_error,
                "lower_version_rejected": low_rejected,
                "lower_version_error": low_error,
                "valid_higher_version_accepted": up_ok,
                "stored_version": web_version(&after_up),
                "tampered_update_rejected": tamper_rejected,
                "tampered_update_error": tamper_error,
                "state_after_tamper_version": web_version(&after_tamper),
                "fresh_tampered_put_rejected": fresh_tampered_rejected,
                "fresh_tampered_put_error": fresh_err,
                "control_holds": control_holds,
            }),
        ),
    };
    Ok(AttackRun {
        result,
        instance_id: Some(inst.db_id),
    })
}
