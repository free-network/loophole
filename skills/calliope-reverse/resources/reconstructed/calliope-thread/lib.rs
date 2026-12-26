//! Reconstruction of the **Calliope thread** Freenet contract.
//!
//! Source wasm: `target-contract/site/contracts/calliope_thread.wasm`
//! (287497 bytes, blake3 code hash `27581540…`, rustc
//! `e408947bfd200af42db322daf0fadfe7e26d3bd1`, freenet-stdlib 0.8.5,
//! ciborium 0.2.2, blake3 1.8.5, ed25519-dalek 2.2.0). No name section.
//!
//! Everything below is grounded in:
//!  * the wasm data-section vocabulary (`seq nonce kind name trip body image
//!    created_ms post at_ms sig thumb full width height bytes id posts
//!    removals post_ids removed horizon Retention Horizon Open OldestRetained`,
//!    the 14 rule strings, `calliope-remove-v1`),
//!  * the call graph (exports 379–382 -> glue 153/147/154/151 ->
//!    contract logic 123/81/126/120),
//!  * the lean canonical post encoder `func4` and the
//!    `(seq, post_id)` comparators `func225/func230`,
//!  * the JS client `site/app.pretty.js` (`ct`, `sn`, `G2`, `hg`, `ph`,
//!    `su`, `on`, `Xd`).
//!
//! Uncertainties are marked `// UNCERTAIN:`.

use std::collections::BTreeSet;

use blake3::Hasher;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use freenet_stdlib::prelude::*;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Constants (all confirmed: immediates 2000/32/1/300/256/409600/4294967296
// appear verbatim in the wasm; JS constants fr=300, Mt=2000, q2=256, ug=2**32,
// F2=400*1024, dg=32, lg=1).
// ---------------------------------------------------------------------------

pub const MAX_POSTS: usize = 300;
pub const MAX_REMOVALS: usize = 300;
pub const MAX_BODY: usize = 2000; // bytes, UTF-8
pub const MAX_NAME: usize = 32; // bytes, UTF-8
pub const MAX_SEQ_GAP: u64 = 256;
pub const MAX_SEQ: u64 = 1 << 32; // seq > 2^32 rejected ("above ceiling")
pub const MAX_STATE: usize = 400 * 1024; // 409600 bytes
pub const POST_KIND: u8 = 1;
pub const REMOVE_DOMAIN: &[u8] = b"calliope-remove-v1";

// ---------------------------------------------------------------------------
// State schema (CBOR map; ciborium, canonical struct-field order)
// ---------------------------------------------------------------------------

/// `image` value of a post. The wasm interns exactly these field names in this
/// order: `thumb full width height bytes` — there is **no** `chunked` field in
/// this contract (contrary to an earlier guess), and no `id` stored in state.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub thumb: [u8; 32],
    pub full: [u8; 32],
    pub width: u16,
    pub height: u16,
    pub bytes: u32,
}

/// `posts[]` element of the thread state.
///
/// Field order is the state's CBOR field order: seq, nonce, kind, name, trip,
/// body, image, created_ms (`func4` encodes in the same order).
///
/// UNCERTAIN: `trip`. The struct slot is a 1-byte Option tag plus a *fixed*
/// 9-byte value (`func4` appends 0x01 then exactly 9 bytes; the JS `ct()`
/// appends `Fn(trip, 9)`). All observed states have `trip: null`. It is
/// therefore modelled as an optional 9-byte trip code; the CBOR text form used
/// by the client would be a 9-byte tstr, which serde cannot feed into
/// `Option<[u8;9]>` directly, so either a custom (de)serializer or a tstr ->
/// bytes adapter is required. Left as `Option<Trip>` with a helper below.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Post {
    pub seq: u64,
    pub nonce: [u8; 8],
    pub kind: u8,
    pub name: String,
    #[serde(default)]
    pub trip: Option<Trip>,
    pub body: String,
    #[serde(default)]
    pub image: Option<Image>,
    pub created_ms: u64,
}

/// 9-byte trip code. Serializes as a tstr of length 9 in CBOR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trip(pub [u8; 9]);

impl Serialize for Trip {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        // UNCERTAIN: the exact wire form; the client sends a 9-byte string.
        s.serialize_str(std::str::from_utf8(&self.0).unwrap_or("\0\0\0\0\0\0\0\0\0"))
    }
}

impl<'de> Deserialize<'de> for Trip {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        let b = s.as_bytes();
        let mut out = [0u8; 9];
        let n = b.len().min(9);
        out[..n].copy_from_slice(&b[..n]);
        Ok(Trip(out))
    }
}

/// `removals[]` element: `{post: bstr16, seq: u64, at_ms: u64, sig: bstr64}`.
/// Struct slot in wasm memory is 48 bytes: id 16 + seq 8 + at_ms 8 + Vec sig 12
/// (+ padding), i.e. `sig` is a `Vec<u8>` / byte string (checked to be 64).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Removal {
    pub post: [u8; 16],
    pub seq: u64,
    pub at_ms: u64,
    pub sig: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ThreadState {
    #[serde(default)]
    pub posts: Vec<Post>,
    #[serde(default)]
    pub removals: Vec<Removal>,
}

/// Incoming delta: same shape as the state (posts and/or removals may be
/// omitted; the JS union type `on()` defaults both to `[]`).
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ThreadDelta {
    #[serde(default)]
    pub posts: Vec<Post>,
    #[serde(default)]
    pub removals: Vec<Removal>,
}

// ---------------------------------------------------------------------------
// Post id: blake3(canonical_post_bytes)[0..16]
// ---------------------------------------------------------------------------
//
// `func4` builds a lean (non-CBOR) encoding, hashes it with blake3 and copies
// the first 16 digest bytes out; `func111`/`func120`/`func81` use the result as
// the post identity. The JS `ct()` builds exactly the same bytes.
//
// Layout (big-endian for every integer, exactly as `func4` appends):
//   seq:        u64 BE
//   nonce:      [u8; 8]
//   kind:       u8
//   name:       u32 BE len || utf8(name)
//   trip:       0x00                      (None)
//               0x01 || 9 bytes            (Some)
//   body:       u32 BE len || utf8(body)
//   image:      0x00                      (None)
//               0x01 || thumb32 || full32 || width u16 BE || height u16 BE
//                        || bytes u32 BE (Some)
//   created_ms: u64 BE
pub fn canonical_post_bytes(p: &Post) -> Vec<u8> {
    let mut b = Vec::with_capacity(64 + p.body.len() + p.name.len());
    b.extend_from_slice(&p.seq.to_be_bytes());
    b.extend_from_slice(&p.nonce);
    b.push(p.kind);
    b.extend_from_slice(&(p.name.len() as u32).to_be_bytes());
    b.extend_from_slice(p.name.as_bytes());
    match &p.trip {
        None => b.push(0),
        Some(t) => {
            b.push(1);
            b.extend_from_slice(&t.0);
        }
    }
    b.extend_from_slice(&(p.body.len() as u32).to_be_bytes());
    b.extend_from_slice(p.body.as_bytes());
    match &p.image {
        None => b.push(0),
        Some(im) => {
            b.push(1);
            b.extend_from_slice(&im.thumb);
            b.extend_from_slice(&im.full);
            b.extend_from_slice(&im.width.to_be_bytes());
            b.extend_from_slice(&im.height.to_be_bytes());
            b.extend_from_slice(&im.bytes.to_be_bytes());
        }
    }
    b.extend_from_slice(&p.created_ms.to_be_bytes());
    b
}

pub fn post_id(p: &Post) -> [u8; 16] {
    let digest = blake3::hash(&canonical_post_bytes(p));
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest.as_bytes()[..16]);
    id
}

// ---------------------------------------------------------------------------
// Per-post validation (`func111`) — order of checks confirmed by branch targets
// ---------------------------------------------------------------------------
pub fn validate_post(p: &Post) -> Result<(), &'static str> {
    if p.body.len() > MAX_BODY {
        return Err("post body too long");
    }
    if p.name.len() > MAX_NAME {
        return Err("post name too long");
    }
    if p.kind != POST_KIND {
        return Err("unknown post kind");
    }
    // wasm: (image option tag == None) && body is empty -> error
    if p.body.is_empty() && p.image.is_none() {
        return Err("post must have a body or an image");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Removal signatures
// ---------------------------------------------------------------------------
//
// `func81` verifies a delta removal only when `params.len() >= 33` and
// `params[0] == 1`; otherwise the removal is *silently dropped* (not an
// error). Message signed (ed25519-dalek `verify` over a blake3 digest):
//
//   blake3( b"calliope-remove-v1" || blake3(params) || post_id16
//           || seq u64 BE || at_ms u64 BE )
//
// wasm evidence: append buffer pre-sized to 82 = 18+32+16+8+8; `f_ld(_, 82)`;
// `f_zba(_, "calliope-remove-v1", 18)`; `f_eea(_, params_ptr, params_len)`
// (blake3); append id16; append byte-swapped seq (u64 BE); append at_ms BE;
// `func419` = ed25519 verify. JS `ph()` builds the identical message.
pub fn removal_message(params: &[u8], r: &Removal) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(REMOVE_DOMAIN);
    h.update(blake3::hash(params).as_bytes());
    h.update(&r.post);
    h.update(&r.seq.to_be_bytes());
    h.update(&r.at_ms.to_be_bytes());
    *h.finalize().as_bytes()
}

pub fn removal_sig_ok(params: &[u8], r: &Removal) -> bool {
    if params.len() < 33 || params[0] != 1 {
        return false;
    }
    if r.sig.len() != 64 {
        return false;
    }
    // UNCERTAIN: which 32 bytes are used as the ed25519 verification key.
    // The thread params are `0x01 || owner(32) || nonce(16) || tag`, and the
    // JS client signs with the single admin secret key matching params[1..33];
    // the wasm only ever hashes the *whole* params for the domain separator and
    // its verify call takes the signature + 32-byte digest. The natural reading
    // (and the only key available to a reader) is params[1..33].
    let Ok(vk) = VerifyingKey::from_bytes(<&[u8; 32]>::try_from(&params[1..33]).unwrap()) else {
        return false;
    };
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&r.sig);
    vk.verify(&removal_message(params, r), &Signature::from_bytes(&sig))
        .is_ok()
}

// ---------------------------------------------------------------------------
// Canonical ordering (comparators `func225` / `func230`)
// ---------------------------------------------------------------------------
//
// Posts: strictly ascending by `(seq, post_id)`.
// Removals: strictly ascending by `(seq, post_id)` as well (the removal
// comparator compares the u64 at slot +16 = seq and then the 16 id bytes).
// NOTE: this corrects the earlier guess "sorted by (seq, canonical-cbor bytes)"
// — the wasm compares the *post id*, exactly like the JS `hg`/`G2` helpers
// which call `ct()`/`t.post`.
pub fn cmp_posts(a: &Post, b: &Post) -> std::cmp::Ordering {
    a.seq.cmp(&b.seq).then_with(|| post_id(a).cmp(&post_id(b)))
}

pub fn cmp_removals(a: &Removal, b: &Removal) -> std::cmp::Ordering {
    a.seq.cmp(&b.seq).then_with(|| a.post.cmp(&b.post))
}

pub fn sort_posts(posts: &mut [Post]) {
    posts.sort_by(cmp_posts); // stable; duplicates handled separately
}

pub fn sort_removals(rs: &mut [Removal]) {
    rs.sort_by(cmp_removals);
}

// ---------------------------------------------------------------------------
// State validation (`func120`, exported `validate_state`)
// ---------------------------------------------------------------------------
//
// Checks, in wasm order:
//   1. raw state bytes > 409600            -> invalid
//   2. posts.len() > 300                   -> "thread over post cap"
//   3. per post: validate_post()           -> its message
//   4. consecutive seq gap > 256           -> "sequence gap too large"
//   5. max seq > 2^32                      -> "sequence number above ceiling"
//   6. adjacent posts not strictly ascending by (seq, id)
//                                          -> "posts not canonically ordered"
//   7. duplicate post id                   -> "duplicate post id"
//   8. removals.len() > 300                -> "thread over removal cap"
//   9. duplicate removal (same post id)    -> "duplicate removal"
//  10. adjacent removals not strictly ascending by (seq, id)
//                                          -> "removals not canonically ordered"
//  11. a post whose id also appears in removals
//                                          -> "post present despite its removal"
//
// The rule strings are constructed inside validate_state but the exported
// result is `ValidateResult::Invalid` (the node surfaces a generic
// "not valid"/InvalidState); they DO surface as `ContractError::Other` when
// the same checks are reached from update_state / summarize_state / delta.
pub fn validate_thread(state: &ThreadState) -> Result<(), &'static str> {
    if state.posts.len() > MAX_POSTS {
        return Err("thread over post cap");
    }
    for p in &state.posts {
        validate_post(p)?;
    }
    // consecutive sequence gaps (no constraint on the first seq itself)
    for w in state.posts.windows(2) {
        if w[1].seq.saturating_sub(w[0].seq) > MAX_SEQ_GAP {
            return Err("sequence gap too large");
        }
    }
    if state.posts.iter().map(|p| p.seq).max().unwrap_or(0) > MAX_SEQ {
        return Err("sequence number above ceiling");
    }
    for w in state.posts.windows(2) {
        if !(cmp_posts(&w[0], &w[1]) == std::cmp::Ordering::Less) {
            return Err("posts not canonically ordered");
        }
    }
    let mut seen_posts = BTreeSet::new();
    for p in &state.posts {
        if !seen_posts.insert(post_id(p)) {
            return Err("duplicate post id");
        }
    }
    if state.removals.len() > MAX_REMOVALS {
        return Err("thread over removal cap");
    }
    let mut seen_rm = BTreeSet::new();
    for r in &state.removals {
        if !seen_rm.insert(r.post) {
            return Err("duplicate removal");
        }
    }
    for w in state.removals.windows(2) {
        if !(cmp_removals(&w[0], &w[1]) == std::cmp::Ordering::Less) {
            return Err("removals not canonically ordered");
        }
    }
    for p in &state.posts {
        if seen_rm.contains(&post_id(p)) {
            return Err("post present despite its removal");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// CBOR helpers
// ---------------------------------------------------------------------------
pub fn decode<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, ContractError> {
    ciborium::de::from_reader(bytes)
        .map_err(|e| ContractError::Deser(format!("delta: {e}")))
}

pub fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>, ContractError> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(v, &mut out)
        .map_err(|e| ContractError::Other(format!("encode: {e}")))?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Contract implementation
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ThreadSummary {
    pub post_ids: Vec<[u8; 16]>,
    pub removed: Vec<[u8; 16]>,
    pub horizon: Retention,
}

/// Horizon / retention marker. Encoded as the plain string `"Open"` or as an
/// externally tagged `{"OldestRetained": u64}` (strings
/// `Retention`, `Horizon`, `Open`, `OldestRetained` are interned by the wasm;
/// a real summary fetched from a node is `{post_ids, removed,
/// horizon:"Open"}`).
///
/// UNCERTAIN: when the wasm flips to `OldestRetained`. It never appeared for
/// ordinary threads; the plausible trigger is post-cap pruning (oldest kept
/// seq after the 300-post truncation), but this was not confirmed by probe.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum Retention {
    Open,
    OldestRetained(u64),
}

pub struct ThreadContract;

#[contract]
impl ContractInterface for ThreadContract {
    fn validate_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        if state.as_ref().len() > MAX_STATE {
            return Ok(ValidateResult::Invalid);
        }
        let Ok(st) = decode::<ThreadState>(state.as_ref()) else {
            return Ok(ValidateResult::Invalid);
        };
        if validate_thread(&st).is_err() {
            return Ok(ValidateResult::Invalid);
        }
        Ok(ValidateResult::Valid)
    }

    // UpdateData handling (func81). Semantics established from the wasm:
    //  * State(s)     -> replace the working posts/removals with s's contents
    //                    (this is a *merge source*, not a full replacement of
    //                    the final state — the node then re-serves the state
    //                    the contract returns; see NOTE below).
    //  * Delta(d)     -> decode d as {posts?, removals?}; union posts by id
    //                    (skip any that fail validate_post), verify + union
    //                    removals (skip on bad/missing signature).
    //  * StateAndDelta, Related* -> the wasm has branches for all six variants;
    //                    Related* behave like their non-related forms because
    //                    the contract ignores related contracts.
    // After every update the working set is sorted, truncated to the newest 300
    // posts and 300 removals, re-validated and re-encoded; if the encoded state
    // exceeds 400 KiB the update fails with "thread would exceed its byte cap".
    //
    // NOTE (UNCERTAIN): `update_state` never *deletes* a post when it accepts a
    // removal. Because validation rejects "post present despite its removal",
    // a delta that only carries a removal for a still-present post cannot
    // produce a valid final state; the wasm's removal branch is nonetheless
    // present and verified, so either (a) the final validation drops such
    // updates with the rule error, or (b) the merge filters posts covered by
    // removals. The decompiled print shows the posts list being built *before*
    // the removals are applied and no second filter pass, favouring (a).
    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        updates: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let mut st: ThreadState = decode(state.as_ref())?;

        let max_seq = st.posts.iter().map(|p| p.seq).max().unwrap_or(0);
        let ceiling = max_seq.saturating_add(MAX_SEQ_GAP).min(MAX_SEQ);

        for update in updates {
            match update {
                UpdateData::State(s) | UpdateData::RelatedState { state: s, .. } => {
                    let mut ns: ThreadState = decode(s.as_ref())?;
                    // State path: the wasm does not run the ed25519 removal
                    // verification here (no reference to the domain string in
                    // this branch) — removals are taken as-is.
                    sort_posts(&mut ns.posts);
                    sort_removals(&mut ns.removals);
                    st.posts = ns.posts;
                    st.removals = ns.removals;
                }
                UpdateData::Delta(d) | UpdateData::RelatedDelta { delta: d, .. } => {
                    let delta: ThreadDelta = decode(d.as_ref())?;
                    merge_delta(&parameters, &mut st, delta, ceiling);
                }
                UpdateData::StateAndDelta { state: s, delta, .. }
                | UpdateData::RelatedStateAndDelta { state: s, delta, .. } => {
                    let mut ns: ThreadState = decode(s.as_ref())?;
                    sort_posts(&mut ns.posts);
                    sort_removals(&mut ns.removals);
                    st.posts = ns.posts;
                    st.removals = ns.removals;
                    let delta: ThreadDelta = decode(delta.as_ref())?;
                    merge_delta(&parameters, &mut st, delta, ceiling);
                }
                _ => {}
            }

            sort_posts(&mut st.posts);
            sort_removals(&mut st.removals);
            // keep the newest MAX_POSTS / MAX_REMOVALS entries
            if st.posts.len() > MAX_POSTS {
                let cut = st.posts.len() - MAX_POSTS;
                st.posts.drain(0..cut);
            }
            if st.removals.len() > MAX_REMOVALS {
                let cut = st.removals.len() - MAX_REMOVALS;
                st.removals.drain(0..cut);
            }

            validate_thread(&st).map_err(|m| ContractError::Other(m.to_string()))?;

            let encoded = encode(&st)?;
            if encoded.len() > MAX_STATE {
                return Err(ContractError::Other(
                    "thread would exceed its byte cap".to_string(),
                ));
            }
            st = decode(&encoded)?;
        }

        let out = encode(&st)?;
        Ok(UpdateModification::valid(State::from(out)))
    }

    // func126: decode state, build {post_ids, removed, horizon}, CBOR-encode a
    // 3-key map. post_ids = ids of all posts (sorted, since state is sorted);
    // removed = removal post ids (sorted by (seq,id)); horizon = Open here.
    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let st: ThreadState = decode(state.as_ref())?;
        validate_thread(&st).map_err(|m| ContractError::Other(format!("encode: {m}")))?;
        let summary = ThreadSummary {
            post_ids: st.posts.iter().map(post_id).collect::<BTreeSet<_>>().into_iter().collect(),
            removed: st.removals.iter().map(|r| r.post).collect::<BTreeSet<_>>().into_iter().collect(),
            horizon: Retention::Open,
        };
        Ok(StateSummary::from(encode(&summary)?))
    }

    // func123: decode state and summary; emit the delta of everything the
    // summary does not already list: posts whose id is not in
    // summary.post_ids, removals whose post id is not in summary.removed.
    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let st: ThreadState = decode(state.as_ref())?;
        let sum: ThreadSummary = if summary.as_ref().is_empty() {
            ThreadSummary { post_ids: Vec::new(), removed: Vec::new(), horizon: Retention::Open }
        } else {
            decode(summary.as_ref())?
        };
        let known_posts: BTreeSet<[u8; 16]> = sum.post_ids.into_iter().collect();
        let known_removed: BTreeSet<[u8; 16]> = sum.removed.into_iter().collect();
        let delta = ThreadDelta {
            posts: st
                .posts
                .into_iter()
                .filter(|p| !known_posts.contains(&post_id(p)))
                .collect(),
            removals: st
                .removals
                .into_iter()
                .filter(|r| !known_removed.contains(&r.post))
                .collect(),
        };
        Ok(StateDelta::from(encode(&delta)?))
    }
}

/// Delta union, as performed by func81 for posts (`BTreeSet` of ids, ids
/// already present are skipped) and removals (set keyed by post id, signature
/// verified first, bad signatures silently dropped).
fn merge_delta(
    parameters: &Parameters<'static>,
    st: &mut ThreadState,
    delta: ThreadDelta,
    ceiling: u64,
) {
    let mut ids: BTreeSet<[u8; 16]> = st.posts.iter().map(post_id).collect();
    for p in delta.posts {
        // UNCERTAIN: posts above `max_seq + 256` are filtered out (the wasm
        // computes exactly this ceiling right after decoding the state and the
        // JS client applies `seq <= min(max+256, 2^32)`); the observed filter
        // order (validate_post -> dedupe -> ceiling) is inferred from branches.
        if p.seq > ceiling {
            continue;
        }
        if validate_post(&p).is_err() {
            continue;
        }
        let id = post_id(&p);
        if ids.insert(id) {
            st.posts.push(p);
        }
    }
    let mut removed: BTreeSet<[u8; 16]> = st.removals.iter().map(|r| r.post).collect();
    for r in delta.removals {
        if !removal_sig_ok(parameters.as_ref(), &r) {
            continue;
        }
        if removed.insert(r.post) {
            st.removals.push(r);
        }
    }
}
