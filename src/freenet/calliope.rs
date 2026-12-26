//! Calliope board and thread codecs + cryptographic helpers.
//!
//! The deployed `calliope_board.wasm` and `calliope_thread.wasm` serialize their state and
//! updates with CBOR. Byte arrays (`thread` ids, `nonce`, `sig`, `thumb`, `post` ids) are encoded
//! as CBOR arrays of integers by the contract (as observed on the real instances), so building
//! states from `serde_json::Value` and encoding with `ciborium` matches the wire format byte for
//! byte.
//!
//! Signing messages (verified against the real WASM by direct probes):
//! * board removal: `"calliope-board-remove-v1" || blake3(params) || thread32 || bump_be8 || at_be8`
//! * board pin:     `"calliope-board-pin-v1" || blake3(params) || thread32 || pinned_byte || at_be8`
//! * thread removal:`"calliope-remove-v1" || blake3(params) || post_id16 || seq_be8 || at_be8`

use crate::keys::{self, LAB_OWNER_LABEL};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// CBOR encoding / decoding
// ---------------------------------------------------------------------------

pub fn encode<T: serde::Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf).context("encode CBOR")?;
    Ok(buf)
}

/// Encode a JSON-shaped value (arrays of ints stand in for byte strings, matching the contracts).
pub fn encode_value(value: &Value) -> Result<Vec<u8>> {
    encode(value)
}

/// Decode CBOR into a JSON-shaped value. Calliope states use integer arrays for bytes, so this
/// round-trips the real contract states.
pub fn decode_value(bytes: &[u8]) -> Result<Value> {
    let v: Value = ciborium::from_reader(bytes).context("decode CBOR to JSON value")?;
    Ok(v)
}

pub fn b32(n: u8) -> [u8; 32] {
    [n; 32]
}

pub fn b16(n: u8) -> [u8; 16] {
    [n; 16]
}

pub fn b64(n: u8) -> [u8; 64] {
    [n; 64]
}

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------

/// Board params: version byte 0x01 || owner pubkey (32) || slug (UTF-8).
pub fn board_params(owner_pub: &[u8; 32], slug: &str) -> Vec<u8> {
    let mut p = vec![0x01u8];
    p.extend_from_slice(owner_pub);
    p.extend_from_slice(slug.as_bytes());
    p
}

/// Thread params: version byte 0x01 || owner pubkey (32) || nonce (16) || tag (UTF-8).
pub fn thread_params(owner_pub: &[u8; 32], nonce: &[u8; 16], tag: &str) -> Vec<u8> {
    let mut p = vec![0x01u8];
    p.extend_from_slice(owner_pub);
    p.extend_from_slice(nonce);
    p.extend_from_slice(tag.as_bytes());
    p
}

/// Fresh unique board params owned by the lab key. `slug` should be globally unique per run.
pub fn lab_board_params(slug: &str) -> Vec<u8> {
    board_params(&keys::pubkey_bytes(LAB_OWNER_LABEL), slug)
}

/// Fresh unique thread params owned by the lab key. The nonce is derived from the tag so the
/// params are deterministic for a given tag while still unique across runs.
pub fn lab_thread_params(tag: &str) -> Vec<u8> {
    let nonce_hash = blake3::hash(format!("freenet-loophole:thread-nonce:{tag}").as_bytes());
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_hash.as_bytes()[..16]);
    thread_params(&keys::pubkey_bytes(LAB_OWNER_LABEL), &nonce, tag)
}

/// Unique tag for a fresh, collision-free params block.
pub fn unique_tag(prefix: &str) -> String {
    let raw = uuid::Uuid::new_v4().simple().to_string();
    format!("{prefix}-{}", &raw[..12])
}

// ---------------------------------------------------------------------------
// Board builders
// ---------------------------------------------------------------------------

pub fn empty_board() -> Value {
    json!({"threads": [], "removals": [], "pins": []})
}

pub fn empty_thread() -> Value {
    json!({"posts": [], "removals": []})
}

#[allow(clippy::too_many_arguments)]
pub fn thread_entry(
    thread: &[u8; 32],
    nonce: &[u8; 16],
    bump: u64,
    replies: u32,
    created_ms: u64,
    title: &str,
    preview: &str,
    thumb: Option<&[u8; 32]>,
) -> Value {
    json!({
        "thread": thread.to_vec(),
        "nonce": nonce.to_vec(),
        "bump": bump,
        "replies": replies,
        "created_ms": created_ms,
        "title": title,
        "preview": preview,
        "thumb": thumb.map(|t| t.to_vec()),
    })
}

pub fn removal(thread: &[u8; 32], bump: u64, at_ms: u64, sig: &[u8; 64]) -> Value {
    json!({
        "thread": thread.to_vec(),
        "bump": bump,
        "at_ms": at_ms,
        "sig": sig.to_vec(),
    })
}

pub fn pin(thread: &[u8; 32], pinned: bool, at_ms: u64, sig: &[u8; 64]) -> Value {
    json!({
        "thread": thread.to_vec(),
        "pinned": pinned,
        "at_ms": at_ms,
        "sig": sig.to_vec(),
    })
}

pub fn board_delta(threads: Vec<Value>, removals: Vec<Value>, pins: Vec<Value>) -> Value {
    json!({"threads": threads, "removals": removals, "pins": pins})
}

/// `"calliope-board-remove-v1" || blake3(params) || thread || bump_be8 || at_be8`.
pub fn board_rm_msg(params: &[u8], thread: &[u8; 32], bump: u64, at_ms: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(23 + 32 + 32 + 8 + 8);
    m.extend_from_slice(b"calliope-board-remove-v1");
    m.extend_from_slice(blake3::hash(params).as_bytes());
    m.extend_from_slice(thread);
    m.extend_from_slice(&bump.to_be_bytes());
    m.extend_from_slice(&at_ms.to_be_bytes());
    m
}

/// `"calliope-board-pin-v1" || blake3(params) || thread || pinned_byte || at_be8`.
pub fn board_pin_msg(params: &[u8], thread: &[u8; 32], pinned: bool, at_ms: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(21 + 32 + 32 + 1 + 8);
    m.extend_from_slice(b"calliope-board-pin-v1");
    m.extend_from_slice(blake3::hash(params).as_bytes());
    m.extend_from_slice(thread);
    m.push(if pinned { 1 } else { 0 });
    m.extend_from_slice(&at_ms.to_be_bytes());
    m
}

pub fn sign_board_removal(
    label: &str,
    params: &[u8],
    thread: &[u8; 32],
    bump: u64,
    at_ms: u64,
) -> [u8; 64] {
    keys::sign_bytes(label, &board_rm_msg(params, thread, bump, at_ms))
}

pub fn sign_board_pin(
    label: &str,
    params: &[u8],
    thread: &[u8; 32],
    pinned: bool,
    at_ms: u64,
) -> [u8; 64] {
    keys::sign_bytes(label, &board_pin_msg(params, thread, pinned, at_ms))
}

// ---------------------------------------------------------------------------
// Thread builders
// ---------------------------------------------------------------------------

pub fn post(
    seq: u64,
    body: &str,
    name: &str,
    kind: u8,
    nonce: &[u8; 8],
    created_ms: u64,
) -> Value {
    json!({
        "seq": seq,
        "nonce": nonce.to_vec(),
        "kind": kind,
        "name": name,
        "trip": null,
        "body": body,
        "image": null,
        "created_ms": created_ms,
    })
}

pub fn thread_delta(posts: Vec<Value>, removals: Vec<Value>) -> Value {
    json!({"posts": posts, "removals": removals})
}

pub fn thread_removal(post16: &[u8; 16], seq: u64, at_ms: u64, sig: &[u8; 64]) -> Value {
    json!({
        "post": post16.to_vec(),
        "seq": seq,
        "at_ms": at_ms,
        "sig": sig.to_vec(),
    })
}

/// `"calliope-remove-v1" || blake3(params) || post_id16 || seq_be8 || at_be8`.
pub fn thread_rm_msg(params: &[u8], post16: &[u8; 16], seq: u64, at_ms: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(17 + 32 + 16 + 8 + 8);
    m.extend_from_slice(b"calliope-remove-v1");
    m.extend_from_slice(blake3::hash(params).as_bytes());
    m.extend_from_slice(post16);
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(&at_ms.to_be_bytes());
    m
}

pub fn sign_thread_removal(
    label: &str,
    params: &[u8],
    post16: &[u8; 16],
    seq: u64,
    at_ms: u64,
) -> [u8; 64] {
    keys::sign_bytes(label, &thread_rm_msg(params, post16, seq, at_ms))
}

/// Canonical post bytes used for the post id (mirrors the contract's canonical encoding):
/// seq_be8 || nonce8 || kind1 || name_len_be4 || name || trip_opt || body_len_be4 || body ||
/// image_opt || created_ms_be8.
pub fn canon_post(p: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    let seq = p["seq"].as_u64().unwrap_or(0);
    out.extend_from_slice(&seq.to_be_bytes());
    let nonce = p["nonce"].as_array().cloned().unwrap_or_default();
    for i in 0..8 {
        out.push(nonce.get(i).and_then(Value::as_u64).unwrap_or(0) as u8);
    }
    out.push(p["kind"].as_u64().unwrap_or(1) as u8);
    let name = p["name"].as_str().unwrap_or("");
    out.extend_from_slice(&(name.len() as u32).to_be_bytes());
    out.extend_from_slice(name.as_bytes());
    match p.get("trip").and_then(Value::as_str) {
        None => out.push(0),
        Some(t) => {
            out.push(1);
            let mut b = t.as_bytes().to_vec();
            b.resize(9, 0);
            out.extend_from_slice(&b[..9]);
        }
    }
    let body = p["body"].as_str().unwrap_or("");
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body.as_bytes());
    match p.get("image").and_then(Value::as_object) {
        None => out.push(0),
        Some(im) => {
            out.push(1);
            for key in ["thumb", "full"] {
                let arr = im.get(key).and_then(Value::as_array).cloned().unwrap_or_default();
                for v in arr {
                    out.push(v.as_u64().unwrap_or(0) as u8);
                }
            }
            out.extend_from_slice(&(im.get("width").and_then(Value::as_u64).unwrap_or(0) as u16).to_be_bytes());
            out.extend_from_slice(&(im.get("height").and_then(Value::as_u64).unwrap_or(0) as u16).to_be_bytes());
            out.extend_from_slice(&(im.get("bytes").and_then(Value::as_u64).unwrap_or(0) as u32).to_be_bytes());
        }
    }
    out.extend_from_slice(&(p["created_ms"].as_u64().unwrap_or(0)).to_be_bytes());
    out
}

/// 16-byte post id = first 16 bytes of blake3(canonical post).
pub fn post_id(p: &Value) -> [u8; 16] {
    let h = blake3::hash(&canon_post(p));
    let mut id = [0u8; 16];
    id.copy_from_slice(&h.as_bytes()[..16]);
    id
}

/// Synthetic post id used by callers that want a chosen 16-byte id.
pub fn post_id_hex(p: &Value) -> String {
    hex::encode(post_id(p))
}

// ---------------------------------------------------------------------------
// State inspection + contract summaries
// ---------------------------------------------------------------------------

pub fn bytes_field(v: &Value, key: &str) -> Vec<u8> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| a.iter().map(|x| x.as_u64().unwrap_or(0) as u8).collect())
        .unwrap_or_default()
}

pub fn hex_field(v: &Value, key: &str) -> String {
    hex::encode(bytes_field(v, key))
}

pub fn u64_field(v: &Value, key: &str) -> u64 {
    v.get(key).and_then(Value::as_u64).unwrap_or(0)
}

/// Compact JSON description of a board state for evidence.
pub fn describe_board(state: &[u8]) -> Value {
    let Ok(v) = decode_value(state) else {
        return json!({"error": "not decodable as CBOR", "len": state.len(), "hash": hex::encode(blake3::hash(state).as_bytes())});
    };
    let threads = v.get("threads").and_then(Value::as_array).cloned().unwrap_or_default();
    let removals = v.get("removals").and_then(Value::as_array).cloned().unwrap_or_default();
    let pins = v.get("pins").and_then(Value::as_array).cloned().unwrap_or_default();
    let thread_view: Vec<Value> = threads
        .iter()
        .map(|t| {
            json!({
                "thread": hex_field(t, "thread"),
                "nonce": hex_field(t, "nonce"),
                "bump": u64_field(t, "bump"),
                "replies": u64_field(t, "replies"),
                "created_ms": u64_field(t, "created_ms"),
                "title": t.get("title").cloned().unwrap_or(Value::Null),
                "preview": t.get("preview").cloned().unwrap_or(Value::Null),
                "thumb": t.get("thumb").map(|x| if x.is_null() { Value::Null } else { json!(hex_field(t, "thumb")) }).unwrap_or(Value::Null),
            })
        })
        .collect();
    let removal_view: Vec<Value> = removals
        .iter()
        .map(|r| json!({"thread": hex_field(r, "thread"), "bump": u64_field(r, "bump"), "at_ms": u64_field(r, "at_ms"), "sig_hex": hex_field(r, "sig")}))
        .collect();
    let pin_view: Vec<Value> = pins
        .iter()
        .map(|p| json!({"thread": hex_field(p, "thread"), "pinned": p.get("pinned").and_then(Value::as_bool).unwrap_or(false), "at_ms": u64_field(p, "at_ms"), "sig_hex": hex_field(p, "sig")}))
        .collect();
    json!({
        "len": state.len(),
        "hash": hex::encode(blake3::hash(state).as_bytes()),
        "thread_count": threads.len(),
        "removal_count": removals.len(),
        "pin_count": pins.len(),
        "threads": thread_view,
        "removals": removal_view,
        "pins": pin_view,
    })
}

/// Compact JSON description of a thread state for evidence.
pub fn describe_thread(state: &[u8]) -> Value {
    let Ok(v) = decode_value(state) else {
        return json!({"error": "not decodable as CBOR", "len": state.len(), "hash": hex::encode(blake3::hash(state).as_bytes())});
    };
    let posts = v.get("posts").and_then(Value::as_array).cloned().unwrap_or_default();
    let removals = v.get("removals").and_then(Value::as_array).cloned().unwrap_or_default();
    let post_view: Vec<Value> = posts
        .iter()
        .map(|p| {
            let body = p.get("body").and_then(Value::as_str).unwrap_or("");
            json!({
                "seq": u64_field(p, "seq"),
                "post_id": post_id_hex(p),
                "name": p.get("name").cloned().unwrap_or(Value::Null),
                "body_prefix": body.chars().take(64).collect::<String>(),
                "created_ms": u64_field(p, "created_ms"),
            })
        })
        .collect();
    let removal_view: Vec<Value> = removals
        .iter()
        .map(|r| json!({"post": hex_field(r, "post"), "seq": u64_field(r, "seq"), "at_ms": u64_field(r, "at_ms"), "sig_hex": hex_field(r, "sig")}))
        .collect();
    let seqs: Vec<u64> = posts.iter().map(|p| u64_field(p, "seq")).collect();
    let max_seq = seqs.iter().copied().max().unwrap_or(0);
    json!({
        "len": state.len(),
        "hash": hex::encode(blake3::hash(state).as_bytes()),
        "post_count": posts.len(),
        "removal_count": removals.len(),
        "max_seq": max_seq,
        "min_seq": seqs.iter().copied().min().unwrap_or(0),
        "seqs": seqs,
        "posts": post_view,
        "removals": removal_view,
    })
}

/// Board summary as returned by the contract's `summarize_state` (CBOR
/// `{"threads": {thread32: bump}}`). `get_state_delta` looks only at id -> bump, which is why
/// equal-bump metadata divergence is invisible to anti-entropy.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct BoardSummary {
    #[serde(default)]
    pub threads: BTreeMap<Vec<u8>, u64>,
    #[serde(default)]
    pub removed: Vec<Vec<u8>>,
    #[serde(default)]
    pub pins: BTreeMap<Vec<u8>, u64>,
    #[serde(default)]
    pub horizon: String,
}

/// Thread summary: `{"post_ids": [16-byte ids], "removed": [...], "horizon": "Open"|...}`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ThreadSummary {
    #[serde(default)]
    pub post_ids: Vec<Vec<u8>>,
    #[serde(default)]
    pub removed: Vec<Vec<u8>>,
    #[serde(default)]
    pub horizon: String,
}

pub fn decode_board_summary(bytes: &[u8]) -> Result<BoardSummary> {
    let s: BoardSummary = ciborium::from_reader(bytes).context("decode board summary CBOR")?;
    Ok(s)
}

pub fn decode_thread_summary(bytes: &[u8]) -> Result<ThreadSummary> {
    let s: ThreadSummary = ciborium::from_reader(bytes).context("decode thread summary CBOR")?;
    Ok(s)
}

pub fn board_summary_json(bytes: &[u8]) -> Value {
    match decode_board_summary(bytes) {
        Ok(s) => {
            let mut threads: Vec<Value> = s
                .threads
                .iter()
                .map(|(k, v)| json!({"thread": hex::encode(k), "bump": v}))
                .collect();
            threads.sort_by(|a, b| a["thread"].as_str().cmp(&b["thread"].as_str()));
            let pins: Vec<Value> = s
                .pins
                .iter()
                .map(|(k, v)| json!({"thread": hex::encode(k), "at_ms": v}))
                .collect();
            json!({
                "len": bytes.len(),
                "hash": hex::encode(blake3::hash(bytes).as_bytes()),
                "thread_count": s.threads.len(),
                "threads": threads,
                "removed": s.removed.iter().map(hex::encode).collect::<Vec<_>>(),
                "pins": pins,
                "horizon": s.horizon,
            })
        }
        Err(e) => json!({"error": format!("{e:#}"), "len": bytes.len(), "hash": hex::encode(blake3::hash(bytes).as_bytes())}),
    }
}

pub fn thread_summary_json(bytes: &[u8]) -> Value {
    match decode_thread_summary(bytes) {
        Ok(s) => {
            let post_ids: Vec<String> = s.post_ids.iter().map(hex::encode).collect();
            let removed: Vec<String> = s.removed.iter().map(hex::encode).collect();
            json!({
                "len": bytes.len(),
                "hash": hex::encode(blake3::hash(bytes).as_bytes()),
                "post_ids": post_ids,
                "removed": removed,
                "horizon": s.horizon,
            })
        }
        Err(e) => json!({"error": format!("{e:#}"), "len": bytes.len(), "hash": hex::encode(blake3::hash(bytes).as_bytes())}),
    }
}

/// Build a `State`-variant CBOR board delta with fake/forged removal + pin signatures.
pub fn board_fake_tombstone_state(
    threads: Vec<Value>,
    removal_thread: &[u8; 32],
    removal_bump: u64,
    removal_at: u64,
    pin_thread: &[u8; 32],
    pin_at: u64,
) -> Value {
    let zero64 = b64(0);
    let mut rems = vec![removal(removal_thread, removal_bump, removal_at, &zero64)];
    rems.sort_by_key(|r| (u64_field(r, "bump"), bytes_field(r, "thread")));
    let pins = vec![pin(pin_thread, false, pin_at, &zero64)];
    board_delta(threads, rems, pins)
}

// ---------------------------------------------------------------------------
// Faithful re-implementation of the contract's `summarize_state`
// ---------------------------------------------------------------------------
//
// The installed freenet binary (1.0.0, 7907b3f) predates the host fix that makes
// `ContractResponse::UpdateResponse.summary` carry the contract's real summary; it relabels the
// full state as the summary. So to reason about the *summary-blind* anti-entropy property we
// rebuild the exact bytes the contract emits via the algorithm observed on the real wasm:
//   board: {threads: {id->bump}, removed: [id], pins: {id->at_ms}, horizon: "Open"}
//   thread: {post_ids: [id16], removed: [id16], horizon: "Open"}
// `board_summary_from_state` is regression-tested against the auditor's direct-WASM summary of
// the real general board (blake3 3058722e...).

#[derive(Serialize)]
struct BoardSummaryOut {
    threads: BTreeMap<Vec<u8>, u64>,
    removed: Vec<Vec<u8>>,
    pins: BTreeMap<Vec<u8>, u64>,
    horizon: &'static str,
}

#[derive(Serialize)]
struct ThreadSummaryOut {
    post_ids: Vec<Vec<u8>>,
    removed: Vec<Vec<u8>>,
    horizon: &'static str,
}

/// Compute the board contract's `summarize_state` bytes for a state.
pub fn board_summary_from_state(state: &[u8]) -> Result<Vec<u8>> {
    let v = decode_value(state)?;
    let threads_in = v.get("threads").and_then(Value::as_array).cloned().unwrap_or_default();
    let removals_in = v.get("removals").and_then(Value::as_array).cloned().unwrap_or_default();
    let pins_in = v.get("pins").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut threads: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
    for t in &threads_in {
        threads.insert(bytes_field(t, "thread"), u64_field(t, "bump"));
    }
    let mut removed: Vec<Vec<u8>> = removals_in.iter().map(|r| bytes_field(r, "thread")).collect();
    removed.sort();
    removed.dedup();
    let mut pins: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
    for p in &pins_in {
        pins.insert(bytes_field(p, "thread"), u64_field(p, "at_ms"));
    }
    encode(&BoardSummaryOut {
        threads,
        removed,
        pins,
        horizon: "Open",
    })
}

/// Compute the thread contract's `summarize_state` bytes for a state.
pub fn thread_summary_from_state(state: &[u8]) -> Result<Vec<u8>> {
    let v = decode_value(state)?;
    let posts = v.get("posts").and_then(Value::as_array).cloned().unwrap_or_default();
    let removals = v.get("removals").and_then(Value::as_array).cloned().unwrap_or_default();
    let post_ids: std::collections::BTreeSet<Vec<u8>> = posts
        .iter()
        .map(|p| post_id(p).to_vec())
        .collect();
    let removed: std::collections::BTreeSet<Vec<u8>> = removals
        .iter()
        .map(|r| bytes_field(r, "post"))
        .collect();
    encode(&ThreadSummaryOut {
        post_ids: post_ids.into_iter().collect(),
        removed: removed.into_iter().collect(),
        horizon: "Open",
    })
}

/// Faithful port of the deployed board contract's `get_state_delta`: returns the entries of
/// `state` the peer holding `summary` is missing. Threads are compared by id membership ONLY
/// (a changed bump or metadata does not cause a re-send), removals by id, pins by id. Two
/// states with identical summaries therefore produce empty deltas in both directions.
pub fn board_delta_for_summary(state: &[u8], summary: &[u8]) -> Result<Vec<u8>> {
    let v = decode_value(state)?;
    let s = decode_board_summary(summary)?;
    let threads_in = v.get("threads").and_then(Value::as_array).cloned().unwrap_or_default();
    let removals_in = v.get("removals").and_then(Value::as_array).cloned().unwrap_or_default();
    let pins_in = v.get("pins").and_then(Value::as_array).cloned().unwrap_or_default();
    let threads: Vec<Value> = threads_in
        .into_iter()
        .filter(|t| !s.threads.contains_key(&bytes_field(t, "thread")))
        .collect();
    let known_removed: std::collections::BTreeSet<Vec<u8>> = s.removed.iter().cloned().collect();
    let removals: Vec<Value> = removals_in
        .into_iter()
        .filter(|r| !known_removed.contains(&bytes_field(r, "thread")))
        .collect();
    let pins: Vec<Value> = pins_in
        .into_iter()
        .filter(|p| !s.pins.contains_key(&bytes_field(p, "thread")))
        .collect();
    encode(&board_delta(threads, removals, pins))
}

/// Verify the summary builder against the real board artifact's known summary hash, and that
/// two states differing only in equal-bump metadata produce identical summaries.
#[cfg(test)]
mod summary_tests {
    use super::*;

    fn hex_to_bytes(h: &str) -> Vec<u8> {
        hex::decode(h).unwrap()
    }

    #[test]
    fn board_summary_matches_real_wasm_hash() {
        let state = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/states/calliope_board_general.state")).unwrap();
        let summary = board_summary_from_state(&state).unwrap();
        // From research/calliope/evidence/board/results.json baseline_real_board.
        assert_eq!(summary.len(), 3190, "summary length");
        assert_eq!(
            hex::encode(blake3::hash(&summary).as_bytes()),
            "3058722e8519e263b301a02be40a88e585fa5b3fd34d1d0f28784a13db3dff58",
            "summary blake3 must match the real wasm's summarize_state"
        );
    }

    #[test]
    fn equal_bump_metadata_is_summary_blind() {
        let state = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/states/calliope_board_general.state")).unwrap();
        let v = decode_value(&state).unwrap();
        let threads = v["threads"].as_array().unwrap();
        let t0 = threads[0].clone();
        let mut tid = [0u8; 32];
        tid.copy_from_slice(&bytes_field(&t0, "thread"));
        let bump = u64_field(&t0, "bump") + 1;
        let a = thread_entry(&tid, &[0x0a; 16], bump, 0, 1_700_000_000_001, "TITLE-A", "preview-A", None);
        let b = thread_entry(&tid, &[0x0b; 16], bump, 0, 1_700_000_000_002, "TITLE-B", "preview-B", None);
        // Apply A then B vs B then A the way the board merge does: first writer wins at equal bump.
        let mut va = v.clone();
        va["threads"][0] = a.clone();
        let mut vb = v.clone();
        vb["threads"][0] = b.clone();
        let sa = board_summary_from_state(&encode_value(&va).unwrap()).unwrap();
        let sb = board_summary_from_state(&encode_value(&vb).unwrap()).unwrap();
        assert_ne!(encode_value(&va).unwrap(), encode_value(&vb).unwrap());
        assert_eq!(sa, sb, "summaries identical despite metadata divergence");
        assert_eq!(sa.len(), 3190);
        let _ = hex_to_bytes("00");
    }

    #[test]
    fn equal_bump_states_produce_empty_deltas_in_both_directions() {
        let state = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/states/calliope_board_general.state")).unwrap();
        let v = decode_value(&state).unwrap();
        let t0 = v["threads"][0].clone();
        let mut tid = [0u8; 32];
        tid.copy_from_slice(&bytes_field(&t0, "thread"));
        let bump = u64_field(&t0, "bump") + 1;
        let a = thread_entry(&tid, &[0x0a; 16], bump, 0, 1_700_000_000_001, "TITLE-A", "preview-A", None);
        let b = thread_entry(&tid, &[0x0b; 16], bump, 0, 1_700_000_000_002, "TITLE-B", "preview-B", None);
        let mut va = v.clone();
        va["threads"][0] = a;
        let mut vb = v.clone();
        vb["threads"][0] = b;
        let sa = encode_value(&va).unwrap();
        let sb = encode_value(&vb).unwrap();
        let sum_a = board_summary_from_state(&sa).unwrap();
        let sum_b = board_summary_from_state(&sb).unwrap();
        assert_eq!(sum_a, sum_b);
        let da = board_delta_for_summary(&sa, &sum_b).unwrap();
        let db = board_delta_for_summary(&sb, &sum_a).unwrap();
        assert_eq!(da.len(), 26, "empty board delta is 26 CBOR bytes");
        assert_eq!(db.len(), 26);
        assert_eq!(da, db);
        assert_eq!(hex::encode(&da), "a36774687265616473806872656d6f76616c73806470696e7380");
    }

    #[test]
    fn thread_summary_roundtrip() {
        let state = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/states/calliope_thread_3rS9sW.state")).unwrap();
        let summary = thread_summary_from_state(&state).unwrap();
        let parsed = decode_thread_summary(&summary).unwrap();
        assert_eq!(parsed.post_ids.len(), 15);
        assert_eq!(parsed.horizon, "Open");
    }
}

pub fn ensure_ok(cond: bool, msg: impl Into<String>) -> Result<()> {
    if cond {
        Ok(())
    } else {
        Err(anyhow!(msg.into()))
    }
}
