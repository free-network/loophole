//! Reconstructed `calliope_board` Freenet contract (freenet-stdlib 0.8.5).
//!
//! Behavioural reconstruction from the shipped wasm (see ../../analysis/board/REPORT.md).
//! Canonical encoding is CBOR via ciborium; byte fields are plain `[u8; N]` (CBOR arrays of
//! integers, not bstr), matching the on-wire states observed on the live network.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use freenet_stdlib::prelude::*;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------- limits (from wasm consts)
pub const MAX_THREADS: usize = 150; // func 149: i32.const 150
pub const MAX_REMOVALS: usize = 150; // func 149 (same cap)
pub const MAX_PINS: usize = 150; // func 149 (same cap)
pub const MAX_TITLE_BYTES: usize = 120; // func 134: i32.const 120
pub const MAX_PREVIEW_BYTES: usize = 300; // func 134: i32.const 300
pub const BUMP_CEILING: u64 = 1 << 40; // func 134: i64.const 1099511627776
pub const MAX_STATE_BYTES: usize = 400 * 1024; // func 149: i32.const 409600

pub const REMOVE_DOMAIN: &[u8] = b"calliope-board-remove-v1";
pub const PIN_DOMAIN: &[u8] = b"calliope-board-pin-v1";

// ---------------------------------------------------------------- types
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadEntry {
    pub thread: [u8; 32],
    pub nonce: [u8; 16],
    pub bump: u64,
    pub replies: u64,
    pub created_ms: u64,
    pub title: String,
    pub preview: String,
    pub thumb: Option<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Removal {
    pub thread: [u8; 32],
    pub bump: u64,
    pub at_ms: u64,
    pub sig: Vec<u8>, // serde has no [u8;64]; the wasm encodes 64-element integer arrays
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    pub thread: [u8; 32],
    pub pinned: bool,
    pub at_ms: u64,
    pub sig: Vec<u8>, // serde has no [u8;64]; the wasm encodes 64-element integer arrays
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardState {
    pub threads: Vec<ThreadEntry>,
    pub removals: Vec<Removal>,
    pub pins: Vec<Pin>,
}

/// Delta accepted from clients. `threads` is required (missing -> serde error), the other two
/// default to empty (probed: a delta with only `threads` is accepted).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BoardDelta {
    pub threads: Vec<ThreadEntry>,
    #[serde(default)]
    pub removals: Vec<Removal>,
    #[serde(default)]
    pub pins: Vec<Pin>,
}

/// Observed on the wire: `{threads: {id->bump}, removed: [id], pins: {id->at_ms}, horizon}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardSummary {
    pub threads: BTreeMap<[u8; 32], u64>,
    pub removed: Vec<[u8; 32]>,
    pub pins: BTreeMap<[u8; 32], u64>,
    pub horizon: RetentionHorizon,
}

/// Unit variants serialize as bare strings ("Open" / "OldestRetained") in CBOR.
/// `OldestRetained` is present in the wasm but never emitted by this build (uncertain trigger).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RetentionHorizon {
    Open,
    OldestRetained,
}

// ---------------------------------------------------------------- helpers
fn entry_ok(e: &ThreadEntry) -> bool {
    e.bump <= BUMP_CEILING
        && e.title.len() <= MAX_TITLE_BYTES
        && e.preview.len() <= MAX_PREVIEW_BYTES
}

fn sort_threads(v: &mut [ThreadEntry]) {
    v.sort_by(|a, b| (a.bump, a.thread).cmp(&(b.bump, b.thread)));
}

fn sort_removals(v: &mut [Removal]) {
    v.sort_by(|a, b| (a.bump, a.thread).cmp(&(b.bump, b.thread)));
}

fn sort_pins(v: &mut [Pin]) {
    v.sort_by(|a, b| a.thread.cmp(&b.thread));
}

fn owner_key(params: &Parameters) -> Option<VerifyingKey> {
    let p = params.as_ref();
    if p.len() < 33 || p[0] != 1 {
        return None;
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&p[1..33]);
    VerifyingKey::from_bytes(&k).ok()
}

fn params_hash(params: &Parameters) -> [u8; 32] {
    *blake3::hash(params.as_ref()).as_bytes()
}

fn verify_sig(params: &Parameters, msg: &[u8], sig: &[u8]) -> bool {
    let Some(key) = owner_key(params) else {
        return false;
    };
    let Ok(bytes) = <[u8; 64]>::try_from(sig) else {
        return false;
    };
    key.verify(msg, &Signature::from_bytes(&bytes)).is_ok()
}

fn removal_message(params: &Parameters, r: &Removal) -> Vec<u8> {
    let mut m = Vec::with_capacity(21 + 32 + 32 + 8 + 8);
    m.extend_from_slice(REMOVE_DOMAIN);
    m.extend_from_slice(&params_hash(params));
    m.extend_from_slice(&r.thread);
    m.extend_from_slice(&r.bump.to_be_bytes());
    m.extend_from_slice(&r.at_ms.to_be_bytes());
    m
}

fn pin_message(params: &Parameters, p: &Pin) -> Vec<u8> {
    let mut m = Vec::with_capacity(21 + 32 + 32 + 1 + 8);
    m.extend_from_slice(PIN_DOMAIN);
    m.extend_from_slice(&params_hash(params));
    m.extend_from_slice(&p.thread);
    m.push(if p.pinned { 1 } else { 0 });
    m.extend_from_slice(&p.at_ms.to_be_bytes());
    m
}

fn canonicalize(state: &mut BoardState) {
    // Tombstones win: anything removed disappears from threads and pins.
    let removed: Vec<[u8; 32]> = state.removals.iter().map(|r| r.thread).collect();
    state.threads.retain(|t| !removed.contains(&t.thread));
    state.pins.retain(|p| !removed.contains(&p.thread));

    sort_threads(&mut state.threads);
    sort_removals(&mut state.removals);
    sort_pins(&mut state.pins);

    // Dedupe by id, keeping the first canonical entry for removals/pins.
    state.removals.dedup_by(|a, b| a.thread == b.thread);
    state.pins.dedup_by(|a, b| a.thread == b.thread);

    // Caps: keep the LAST (highest) elements, as observed (150 threads + 1 new -> new kept,
    // lowest bump dropped).
    let t = state.threads.len().saturating_sub(MAX_THREADS);
    state.threads.drain(..t);
    let r = state.removals.len().saturating_sub(MAX_REMOVALS);
    state.removals.drain(..r);
    let p = state.pins.len().saturating_sub(MAX_PINS);
    state.pins.drain(..p);
}

// ---------------------------------------------------------------- validation
pub fn validate(state: &BoardState) -> bool {
    if state.threads.len() > MAX_THREADS
        || state.removals.len() > MAX_REMOVALS
        || state.pins.len() > MAX_PINS
    {
        return false; // "board over thread/removal/pin cap"
    }
    // threads: strictly ordered by (bump, thread), no duplicate ids
    for w in state.threads.windows(2) {
        if (w[0].bump, w[0].thread) >= (w[1].bump, w[1].thread) {
            return false; // "threads not canonically ordered" / "duplicate thread entry"
        }
    }
    if state.threads.iter().any(|e| !entry_ok(e)) {
        return false; // "title too long" / "preview too long" / "bump above ceiling"
    }
    for w in state.removals.windows(2) {
        if (w[0].bump, w[0].thread) >= (w[1].bump, w[1].thread) {
            return false; // "removals not canonically ordered" / "duplicate removal"
        }
    }
    for w in state.pins.windows(2) {
        if w[0].thread >= w[1].thread {
            return false; // "pins not canonically ordered" / "duplicate pin"
        }
    }
    for r in &state.removals {
        if state.threads.iter().any(|t| t.thread == r.thread) {
            return false; // "thread present despite its removal"
        }
    }
    true
}

// ---------------------------------------------------------------- merge
/// Merge a delta/full state into the current state. Invalid and badly-signed items are dropped
/// silently (never an error), matching the wasm.
pub fn merge(mut current: BoardState, delta: BoardDelta, params: &Parameters) -> BoardState {
    for e in delta.threads.into_iter().filter(entry_ok) {
        match current.threads.iter_mut().find(|x| x.thread == e.thread) {
            None => current.threads.push(e),
            Some(x) => {
                x.replies = x.replies.max(e.replies);
                if e.bump > x.bump {
                    x.bump = e.bump;
                    x.title = e.title;
                    x.preview = e.preview;
                    x.thumb = e.thumb;
                    x.created_ms = e.created_ms;
                    x.nonce = e.nonce; // UNCERTAIN: JS client does not carry nonce over
                }
            }
        }
    }

    for r in delta.removals {
        if !verify_sig(params, &removal_message(params, &r), &r.sig) {
            continue; // silently skipped
        }
        if !current.removals.iter().any(|x| x.thread == r.thread) {
            current.removals.push(r);
        }
    }

    for p in delta.pins {
        if !verify_sig(params, &pin_message(params, &p), &p.sig) {
            continue;
        }
        // pins are only accepted for a thread entry that exists in the resulting state
        if !current.threads.iter().any(|t| t.thread == p.thread) {
            continue;
        }
        match current.pins.iter_mut().find(|x| x.thread == p.thread) {
            Some(x) => *x = p,
            None => current.pins.push(p),
        }
    }

    canonicalize(&mut current);
    current
}

// ---------------------------------------------------------------- summary / delta
pub fn summarize(state: &BoardState) -> BoardSummary {
    BoardSummary {
        threads: state.threads.iter().map(|t| (t.thread, t.bump)).collect(),
        removed: {
            let mut v: Vec<[u8; 32]> = state.removals.iter().map(|r| r.thread).collect();
            v.sort();
            v.dedup();
            v
        },
        // NB: pinned:false entries are summarised too (probed) — the summary is id->at_ms.
        pins: state.pins.iter().map(|p| (p.thread, p.at_ms)).collect(),
        horizon: RetentionHorizon::Open, // never observed anything else from this build
    }
}

/// Entries of `state` that the peer holding `summary` is missing. Comparison is by id only
/// (a changed bump in the summary did not cause the entry to be re-sent).
pub fn state_delta(state: &BoardState, summary: &BoardSummary) -> BoardDelta {
    let removed: std::collections::BTreeSet<[u8; 32]> = summary.removed.iter().copied().collect();
    BoardDelta {
        threads: state
            .threads
            .iter()
            .filter(|t| !summary.threads.contains_key(&t.thread))
            .cloned()
            .collect(),
        removals: state
            .removals
            .iter()
            .filter(|r| !removed.contains(&r.thread))
            .cloned()
            .collect(),
        pins: state
            .pins
            .iter()
            .filter(|p| !summary.pins.contains_key(&p.thread))
            .cloned()
            .collect(),
    }
}

// ---------------------------------------------------------------- contract iface
pub struct CalliopeBoard;

#[contract]
impl ContractInterface for CalliopeBoard {
    fn validate_state(
        parameters: Parameters,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let board: BoardState = match ciborium::de::from_reader(state.as_ref()) {
            Ok(v) => v,
            Err(e) => return Err(ContractError::Deser(format!("{e}"))),
        };
        if validate(&board) && state.size() <= MAX_STATE_BYTES {
            Ok(ValidateResult::Valid)
        } else {
            Ok(ValidateResult::Invalid)
        }
    }

    fn update_state(
        parameters: Parameters,
        state: State<'static>,
        updates: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let mut board: BoardState = ciborium::de::from_reader(state.as_ref())
            .map_err(|e| ContractError::Deser(format!("state: {e}")))?;
        for update in updates {
            match update {
                // NOTE: State and StateAndDelta are MERGED, not replaced (probed on the real wasm).
                UpdateData::State(s) => {
                    let d: BoardDelta = ciborium::de::from_reader(s.as_ref())
                        .map_err(|e| ContractError::Deser(format!("state: {e}")))?;
                    board = merge(board, d, &parameters);
                }
                UpdateData::Delta(d) => {
                    let d: BoardDelta = ciborium::de::from_reader(d.as_ref())
                        .map_err(|e| ContractError::Deser(format!("delta: {e}")))?;
                    board = merge(board, d, &parameters);
                }
                UpdateData::StateAndDelta { state: s, delta } => {
                    let mut d: BoardDelta = ciborium::de::from_reader(s.as_ref())
                        .map_err(|e| ContractError::Deser(format!("state: {e}")))?;
                    let extra: BoardDelta = ciborium::de::from_reader(delta.as_ref())
                        .map_err(|e| ContractError::Deser(format!("delta: {e}")))?;
                    d.threads.extend(extra.threads);
                    d.removals.extend(extra.removals);
                    d.pins.extend(extra.pins);
                    board = merge(board, d, &parameters);
                }
                // Related* variants carry no state for this contract; ignored.
                _ => {}
            }
        }
        let mut out = Vec::new();
        ciborium::ser::into_writer(&board, &mut out)
            .map_err(|e| ContractError::Other(format!("{e}")))?;
        Ok(UpdateModification::valid(State::from(out)))
    }

    fn summarize_state(
        _parameters: Parameters,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let board: BoardState = ciborium::de::from_reader(state.as_ref())
            .map_err(|e| ContractError::Deser(format!("{e}")))?;
        let mut out = Vec::new();
        ciborium::ser::into_writer(&summarize(&board), &mut out)
            .map_err(|e| ContractError::Other(format!("{e}")))?;
        Ok(StateSummary::from(out))
    }

    fn get_state_delta(
        _parameters: Parameters,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let board: BoardState = ciborium::de::from_reader(state.as_ref())
            .map_err(|e| ContractError::Deser(format!("{e}")))?;
        let sum: BoardSummary = if summary.as_ref().is_empty() {
            BoardSummary {
                threads: Default::default(),
                removed: Vec::new(),
                pins: Default::default(),
                horizon: RetentionHorizon::Open,
            }
        } else {
            ciborium::de::from_reader(summary.as_ref())
                .map_err(|e| ContractError::Deser(format!("{e}")))?
        };
        let mut out = Vec::new();
        ciborium::ser::into_writer(&state_delta(&board, &sum), &mut out)
            .map_err(|e| ContractError::Other(format!("{e}")))?;
        Ok(StateDelta::from(out))
    }
}
