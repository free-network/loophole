//! Radica contract state builders, signature/PoW helpers, and a faithful Rust port of the
//! `@handle` oracle planner/fold (`shared/handles.js`).
//!
//! Targets the real deployed contracts:
//! * `radica_feed.wasm` (`contract/src/lib.rs`): JSON `FeedState`; v3 message format with
//!   12-bit BLAKE3 PoW for non-owner comments/likes; legacy `v == None` records use the old
//!   colon-joined messages and skip PoW (FDA-R-04); legacy comment messages omit the feed owner
//!   (FDA-R-05); validate_state is clock-free while update_state drops future non-owner records
//!   (FDA-R-02).
//! * `radica_log.wasm` (`log-contract/src/lib.rs`): JSON `LogState`; v2 entries need 12-bit PoW,
//!   legacy v1 entries do not; ownerless shared logs cap at 10,000 entries and never evict
//!   (FDA-R-03); timestamps have no past floor (FDA-R-01).

use crate::keys;
use anyhow::{anyhow, Context, Result};
use ed25519_dalek::Signer;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const POW_BITS: u32 = 12;
pub const MAX_LOG_SKEW_MS: u64 = 10 * 60 * 1000;
pub const MAX_ENTRIES: usize = 10_000;
pub const MAX_COMMENTS_PER_POST: usize = 500;
pub const MAX_LIKES_PER_POST: usize = 2_000;
pub const MAX_OTHERS_COMMENTS: usize = 2_500;

/// Production `HANDLE_ISSUERS` from `shared/protocol.js` (maintainer + attester bot).
pub const PROD_HANDLE_ISSUERS: [&str; 2] = [
    "464b576da4cc5bcf31febd41a863ac251d04024c19f1786b24ca6620a0cce53b",
    "f1701795fa6b4a2e367ce09980a82c8f896a7a00a413f863502838789acb0830",
];

pub fn is_zero(n: &u64) -> bool {
    *n == 0
}

pub fn lp(tag: &str, fields: &[&str]) -> String {
    let mut m = format!("{tag}|");
    for f in fields {
        m.push_str(&f.len().to_string());
        m.push(':');
        m.push_str(f);
    }
    m
}

/// Leading zero bits of BLAKE3(msg).
pub fn pow_bits(msg: &str) -> u32 {
    let mut n = 0;
    for b in blake3::hash(msg.as_bytes()).as_bytes() {
        n += b.leading_zeros();
        if *b != 0 {
            break;
        }
    }
    n
}

pub fn sign_hex(label: &str, msg: &str) -> String {
    hex::encode(keys::signing_key(label).sign(msg.as_bytes()).to_bytes())
}

// ===========================================================================
// Log contract (log-contract/src/lib.rs)
// ===========================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct LogEntry {
    pub author: String,
    pub id: String,
    pub ts: u64,
    pub body: String,
    pub sig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v: Option<u8>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub nonce: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct LogState {
    #[serde(default)]
    pub entries: BTreeMap<String, LogEntry>,
}

impl LogState {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).context("serialize LogState")
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Ok(Self::default());
        }
        serde_json::from_slice(bytes).context("deserialize LogState")
    }
    pub fn entry_key(entry: &LogEntry) -> String {
        format!("{}:{}", entry.author, entry.id)
    }
    pub fn insert(&mut self, entry: LogEntry) {
        self.entries.insert(Self::entry_key(&entry), entry);
    }
    pub fn entry_by_id(&self, id: &str) -> Option<&LogEntry> {
        self.entries.values().find(|e| e.id == id)
    }
}

/// `radica/log/v2|` + length-prefixed [params_hex, author, id, ts, blake3_hex(body), nonce].
pub fn entry_msg2(params_hex: &str, e: &LogEntry) -> String {
    let body = blake3::hash(e.body.as_bytes()).to_hex();
    lp(
        "radica/log/v2",
        &[
            params_hex,
            &e.author,
            &e.id,
            &e.ts.to_string(),
            body.as_str(),
            &e.nonce.to_string(),
        ],
    )
}

/// Legacy (`v` absent) message: `radica/log/v1:<params_hex>:<author>:<id>:<ts>:<body>`.
pub fn entry_msg1(params_hex: &str, e: &LogEntry) -> String {
    format!(
        "radica/log/v1:{params_hex}:{}:{}:{}:{}",
        e.author, e.id, e.ts, e.body
    )
}

/// Build a legacy `v=None` log entry (NO proof of work). Signs `radica/log/v1:...`.
pub fn log_entry_legacy(label: &str, params_hex: &str, id: &str, ts: u64, body: &str) -> LogEntry {
    let author = keys::pubkey_hex(label);
    let mut e = LogEntry {
        author,
        id: id.to_string(),
        ts,
        body: body.to_string(),
        sig: String::new(),
        cert: None,
        v: None,
        nonce: 0,
    };
    e.sig = sign_hex(label, &entry_msg1(params_hex, &e));
    e
}

/// Build a v2 log entry and grind its nonce until BLAKE3(msg) has `POW_BITS` leading zero bits.
pub fn log_entry_v2(label: &str, params_hex: &str, id: &str, ts: u64, body: &str) -> LogEntry {
    let author = keys::pubkey_hex(label);
    let mut e = LogEntry {
        author,
        id: id.to_string(),
        ts,
        body: body.to_string(),
        sig: String::new(),
        cert: None,
        v: Some(2),
        nonce: 0,
    };
    loop {
        let msg = entry_msg2(params_hex, &e);
        if pow_bits(&msg) >= POW_BITS {
            e.sig = sign_hex(label, &msg);
            return e;
        }
        e.nonce += 1;
    }
}

/// A log whose last name segment is a 64-hex key is owned by that key; chats and owned logs evict.
pub fn log_kind(params: &[u8]) -> (Option<String>, bool) {
    let s = String::from_utf8_lossy(params);
    let name = s.split('|').next().unwrap_or("").strip_prefix("radica/").unwrap_or("");
    let last = name.rsplit('/').next().unwrap_or("");
    let owner = (name.contains('/')
        && last.len() == 64
        && last.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then(|| last.to_string());
    let chat = ["room/", "dm/", "community-chat/"]
        .iter()
        .any(|p| name.starts_with(p));
    let evicts = owner.is_some() || chat;
    (owner, evicts)
}

/// Test handles-log params: a unique ownerless shared log shaped like production `radica/handles`.
pub fn handles_log_params(unique: &str) -> Vec<u8> {
    format!("radica/handles/{unique}|/v1/contract/web/radica/").into_bytes()
}

/// DM log params for a pair of pubkeys, shaped like production `radica/dm/<pkA>:<pkB>`.
/// A unique suffix keeps repeated runs from colliding while preserving the `dm/` chat prefix.
pub fn dm_log_params(pk_a_hex: &str, pk_b_hex: &str, unique: &str) -> Vec<u8> {
    format!("radica/dm/{pk_a_hex}:{pk_b_hex}:{unique}|/v1/contract/web/radica/").into_bytes()
}

pub fn handle_claim_body(handle: &str) -> String {
    // Compact, matching the real client shape.
    format!("{{\"type\":\"handle_claim\",\"handle\":\"{handle}\"}}")
}

pub fn handle_attest_body(
    owner: &str,
    handle: &str,
    claim_ts: u64,
    claim_sig: &str,
    observed_at: u64,
) -> String {
    format!(
        "{{\"type\":\"handle_attest\",\"owner\":\"{owner}\",\"handle\":\"{handle}\",\"claim_ts\":{claim_ts},\"claim_sig\":\"{claim_sig}\",\"observed_at\":{observed_at}}}"
    )
}

// ===========================================================================
// Feed contract (contract/src/lib.rs)
// ===========================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ProfileInfo {
    pub display_name: String,
    pub bio: String,
    pub avatar_url: String,
    #[serde(default)]
    pub enc_pub: String,
    pub updated_at: u64,
    pub sig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Comment {
    pub id: String,
    pub post_id: String,
    pub author: String,
    pub text: String,
    pub timestamp: u64,
    pub sig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v: Option<u8>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub nonce: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Like {
    pub liked: bool,
    pub ts: u64,
    pub sig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v: Option<u8>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub nonce: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Post {
    pub id: String,
    pub author: String,
    pub category: String,
    pub caption: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub community_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_date: Option<String>,
    #[serde(default)]
    pub is_nsfw: bool,
    pub timestamp: u64,
    pub sig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v: Option<u8>,
    #[serde(default)]
    pub likes: BTreeMap<String, Like>,
    #[serde(default)]
    pub comments: BTreeMap<String, Comment>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Deletion {
    pub sig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct FeedState {
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub profile: Option<ProfileInfo>,
    #[serde(default)]
    pub posts: BTreeMap<String, Post>,
    #[serde(default)]
    pub following: BTreeSet<String>,
    #[serde(default)]
    pub following_updated_at: u64,
    #[serde(default)]
    pub following_sig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub following_cert: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub following_v: Option<u8>,
    #[serde(default)]
    pub deleted: BTreeMap<String, Deletion>,
}

impl FeedState {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).context("serialize FeedState")
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Ok(Self::default());
        }
        serde_json::from_slice(bytes).context("deserialize FeedState")
    }
    pub fn post(&self, id: &str) -> Option<&Post> {
        self.posts.get(id)
    }
}

/// Feed params: owner pubkey (32 bytes) || app path. A unique app suffix gives a fresh instance
/// per run without changing any signatures (none of the feed messages bind params).
pub fn feed_params(owner_label: &str, unique: &str) -> Vec<u8> {
    let mut p = keys::pubkey_bytes(owner_label).to_vec();
    p.extend_from_slice(format!("/v1/contract/web/loophole-{unique}/").as_bytes());
    p
}

pub fn feed_owner_hex(owner_label: &str) -> String {
    keys::pubkey_hex(owner_label)
}

pub fn post_msg3(p: &Post) -> String {
    let o = |v: &Option<String>| v.clone().unwrap_or_default();
    let (nsfw, ts) = (p.is_nsfw.to_string(), p.timestamp.to_string());
    let (m, c, l, e) = (
        o(&p.media_uri),
        o(&p.community_id),
        o(&p.location),
        o(&p.event_date),
    );
    lp(
        "radica/post/v3",
        &[&p.id, &p.author, &p.category, &p.caption, &m, &c, &l, &e, &nsfw, &ts],
    )
}

pub fn post_msg2(p: &Post) -> String {
    let o = |v: &Option<String>| v.clone().unwrap_or_default();
    format!(
        "radica/post/v2:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
        p.id,
        p.author,
        p.category,
        p.caption,
        o(&p.media_uri),
        o(&p.community_id),
        o(&p.location),
        o(&p.event_date),
        p.is_nsfw,
        p.timestamp
    )
}

/// Build a post by the feed owner. `v3=true` signs the v3 message (`v: Some(3)`), otherwise the
/// legacy post/v2 message (`v` absent). Both are accepted by the deployed contract.
pub fn make_post(owner_label: &str, id: &str, caption: &str, ts: u64, v3: bool) -> Post {
    let mut p = Post {
        id: id.to_string(),
        author: keys::pubkey_hex(owner_label),
        category: "thought".to_string(),
        caption: caption.to_string(),
        community_id: None,
        media_uri: None,
        location: None,
        event_date: None,
        is_nsfw: false,
        timestamp: ts,
        sig: String::new(),
        cert: None,
        v: if v3 { Some(3) } else { None },
        likes: BTreeMap::new(),
        comments: BTreeMap::new(),
    };
    let msg = if v3 { post_msg3(&p) } else { post_msg2(&p) };
    p.sig = sign_hex(owner_label, &msg);
    p
}

pub fn comment_msg2(c: &Comment) -> String {
    format!(
        "radica/comment/v2:{}:{}:{}:{}:{}",
        c.id, c.post_id, c.author, c.text, c.timestamp
    )
}

pub fn comment_msg3(owner_hex: &str, c: &Comment) -> String {
    lp(
        "radica/comment/v3",
        &[
            owner_hex,
            &c.post_id,
            &c.id,
            &c.author,
            &c.text,
            &c.timestamp.to_string(),
            &c.nonce.to_string(),
        ],
    )
}

/// Legacy comment (`v` absent, no PoW). Signs `radica/comment/v2:...`, which does not bind the
/// feed owner (FDA-R-05).
pub fn make_comment_legacy(author_label: &str, id: &str, post_id: &str, text: &str, ts: u64) -> Comment {
    let mut c = Comment {
        id: id.to_string(),
        post_id: post_id.to_string(),
        author: keys::pubkey_hex(author_label),
        text: text.to_string(),
        timestamp: ts,
        sig: String::new(),
        cert: None,
        v: None,
        nonce: 0,
    };
    c.sig = sign_hex(author_label, &comment_msg2(&c));
    c
}

/// v3 comment. For a non-owner author (comparing `author_label`'s pubkey with `owner_hex`) the
/// nonce is ground to 12-bit PoW unless `grind` is false (used for the negative control).
pub fn make_comment_v3(
    author_label: &str,
    owner_hex: &str,
    id: &str,
    post_id: &str,
    text: &str,
    ts: u64,
    grind: bool,
) -> Comment {
    let mut c = Comment {
        id: id.to_string(),
        post_id: post_id.to_string(),
        author: keys::pubkey_hex(author_label),
        text: text.to_string(),
        timestamp: ts,
        sig: String::new(),
        cert: None,
        v: Some(3),
        nonce: 0,
    };
    let is_owner = c.author.eq_ignore_ascii_case(owner_hex);
    let need_pow = !is_owner && grind;
    if need_pow {
        loop {
            let msg = comment_msg3(owner_hex, &c);
            if pow_bits(&msg) >= POW_BITS {
                c.sig = sign_hex(author_label, &msg);
                return c;
            }
            c.nonce += 1;
        }
    } else {
        let msg = comment_msg3(owner_hex, &c);
        c.sig = sign_hex(author_label, &msg);
        c
    }
}

pub fn like_msg2(owner_hex: &str, post_id: &str, liker: &str, l: &Like) -> String {
    format!(
        "radica/like/v2:{owner_hex}:{post_id}:{liker}:{}:{}",
        l.liked, l.ts
    )
}

pub fn like_msg3(owner_hex: &str, post_id: &str, liker: &str, l: &Like) -> String {
    lp(
        "radica/like/v3",
        &[
            owner_hex,
            post_id,
            liker,
            &l.liked.to_string(),
            &l.ts.to_string(),
            &l.nonce.to_string(),
        ],
    )
}

/// Legacy like (`v` absent, no PoW).
pub fn make_like_legacy(liker_label: &str, owner_hex: &str, post_id: &str, liked: bool, ts: u64) -> (String, Like) {
    let liker = keys::pubkey_hex(liker_label);
    let mut l = Like {
        liked,
        ts,
        sig: String::new(),
        cert: None,
        v: None,
        nonce: 0,
    };
    l.sig = sign_hex(liker_label, &like_msg2(owner_hex, post_id, &liker, &l));
    (liker, l)
}

/// v3 like; grinds nonce for non-owner likers.
pub fn make_like_v3(liker_label: &str, owner_hex: &str, post_id: &str, liked: bool, ts: u64) -> (String, Like) {
    let liker = keys::pubkey_hex(liker_label);
    let mut l = Like {
        liked,
        ts,
        sig: String::new(),
        cert: None,
        v: Some(3),
        nonce: 0,
    };
    if liker.eq_ignore_ascii_case(owner_hex) {
        l.sig = sign_hex(liker_label, &like_msg3(owner_hex, post_id, &liker, &l));
        return (liker, l);
    }
    loop {
        let msg = like_msg3(owner_hex, post_id, &liker, &l);
        if pow_bits(&msg) >= POW_BITS {
            l.sig = sign_hex(liker_label, &msg);
            return (liker, l);
        }
        l.nonce += 1;
    }
}

/// Legacy-ish profile signed over the `profile/v2` message (`radica/profile/v2:...`, no enc_pub).
/// The deployed contract rejects this (it verifies `profile/v3` even for v=None) — control
/// FDA-N-05.
pub fn make_profile_v2(owner_label: &str, display_name: &str, bio: &str, avatar: &str, enc_pub_hex: &str, ts: u64) -> ProfileInfo {
    let owner = keys::pubkey_hex(owner_label);
    let msg = format!(
        "radica/profile/v2:{owner}:{display_name}:{bio}:{avatar}:{ts}"
    );
    ProfileInfo {
        display_name: display_name.to_string(),
        bio: bio.to_string(),
        avatar_url: avatar.to_string(),
        enc_pub: enc_pub_hex.to_string(),
        updated_at: ts,
        sig: sign_hex(owner_label, &msg),
        cert: None,
        v: None,
    }
}

/// Accepted profile: v3 message including enc_pub. `v` may be `Some(3)` or `None` (both verify the
/// v3 message on the deployed contract; only `Some(3)` adds the lowercase-hex rule).
pub fn make_profile_v3(
    owner_label: &str,
    display_name: &str,
    bio: &str,
    avatar: &str,
    enc_pub_hex: &str,
    ts: u64,
    v: Option<u8>,
) -> ProfileInfo {
    let owner = keys::pubkey_hex(owner_label);
    let msg = lp(
        "radica/profile/v4",
        &[
            &owner,
            display_name,
            bio,
            avatar,
            enc_pub_hex,
            &ts.to_string(),
        ],
    );
    // The deployed contract's ProfileInfo verification uses `profile_msg4` (tag radica/profile/v4)
    // for Some(3); for v=None it uses `profile_msg` (radica/profile/v3 with the same fields).
    let msg = if v.is_none() {
        format!(
            "radica/profile/v3:{owner}:{display_name}:{bio}:{avatar}:{enc_pub_hex}:{ts}"
        )
    } else {
        msg
    };
    ProfileInfo {
        display_name: display_name.to_string(),
        bio: bio.to_string(),
        avatar_url: avatar.to_string(),
        enc_pub: enc_pub_hex.to_string(),
        updated_at: ts,
        sig: sign_hex(owner_label, &msg),
        cert: None,
        v,
    }
}

/// Build an empty feed state owned by `owner_label`.
pub fn empty_feed(owner_label: &str) -> FeedState {
    FeedState {
        owner: feed_owner_hex(owner_label),
        ..Default::default()
    }
}

/// Flatten a feed state into an evidence-friendly description: counts, comments with timestamps,
/// and per-post comment/like counts.
pub fn describe_feed(state: &FeedState) -> Value {
    let mut posts = Vec::new();
    for (id, p) in &state.posts {
        let comments: Vec<Value> = p
            .comments
            .values()
            .map(|c| {
                json!({
                    "key": format!("{}:{}", c.author, c.id),
                    "author": c.author,
                    "id": c.id,
                    "post_id": c.post_id,
                    "text": c.text,
                    "timestamp": c.timestamp,
                    "v": c.v,
                    "nonce": c.nonce,
                    "sig_prefix": c.sig.chars().take(16).collect::<String>(),
                })
            })
            .collect();
        let likes: Vec<Value> = p
            .likes
            .iter()
            .map(|(k, l)| {
                json!({
                    "liker": k,
                    "liked": l.liked,
                    "ts": l.ts,
                    "v": l.v,
                    "nonce": l.nonce,
                    "sig_prefix": l.sig.chars().take(16).collect::<String>(),
                })
            })
            .collect();
        posts.push(json!({
            "id": id,
            "author": p.author,
            "caption": p.caption,
            "timestamp": p.timestamp,
            "v": p.v,
            "comment_count": p.comments.len(),
            "like_count": p.likes.len(),
            "comments": comments,
            "likes": likes,
        }));
    }
    json!({
        "owner": state.owner,
        "profile": state.profile.as_ref().map(|p| json!({
            "display_name": p.display_name,
            "enc_pub": p.enc_pub,
            "updated_at": p.updated_at,
            "v": p.v,
            "sig_prefix": p.sig.chars().take(16).collect::<String>(),
        })),
        "post_count": state.posts.len(),
        "posts": posts,
    })
}

// ===========================================================================
// `@handle` oracle: faithful Rust port of shared/handles.js
// ===========================================================================

pub const RESERVED_HANDLES: [&str; 15] = [
    "radica", "admin", "administrator", "root", "system", "moderator", "official", "support",
    "help", "security", "null", "undefined", "anonymous", "freenet", "viso",
];

pub fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Mirrors `normalizeHandle`: trim, strip '@', lowercase, `[a-z0-9_]{3,20}`, not reserved.
pub fn normalize_handle(input: &str) -> Option<String> {
    let s = input.trim();
    let s = s.strip_prefix('@').unwrap_or(s).to_lowercase();
    if s.len() < 3 || s.len() > 20 {
        return None;
    }
    if !s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
        return None;
    }
    if RESERVED_HANDLES.contains(&s.as_str()) {
        return None;
    }
    Some(s)
}

#[derive(Debug, Clone, Default)]
pub struct OracleState {
    pub bootstrapped: bool,
    /// `${owner}:${claimSig}` -> observed_at (ms).
    pub first_seen: BTreeMap<String, u64>,
}

impl OracleState {
    pub fn to_json(&self) -> Value {
        json!({
            "bootstrapped": self.bootstrapped,
            "firstSeen": self.first_seen,
        })
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct HandleAttest {
    #[serde(rename = "type")]
    pub kind: String,
    pub owner: String,
    pub handle: String,
    pub claim_ts: u64,
    pub claim_sig: String,
    pub observed_at: u64,
}

impl HandleAttest {
    pub fn body(&self) -> String {
        handle_attest_body(&self.owner, &self.handle, self.claim_ts, &self.claim_sig, self.observed_at)
    }
}

#[derive(Debug, Clone, Default)]
pub struct PlannerOutput {
    pub to_publish: Vec<HandleAttest>,
    pub next_state: OracleState,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FoldResult {
    pub by_handle: BTreeMap<String, String>,
    pub by_pubkey: BTreeMap<String, String>,
    pub attested: BTreeSet<String>,
}

impl FoldResult {
    pub fn to_json(&self) -> Value {
        json!({"byHandle": self.by_handle, "byPubkey": self.by_pubkey, "attested": self.attested})
    }
}

#[derive(Debug, Clone)]
struct PreparedEntry {
    author: String,
    id: String,
    sig: String,
    ts: u64,
    body: Value,
}

#[derive(Debug, Clone)]
struct SelfAction {
    kind: &'static str, // "claim" | "release"
    handle: Option<String>,
    ts: u64,
    id: String,
    sig: String,
}

#[derive(Debug, Clone)]
struct AttestRec {
    issuer: String,
    owner: String,
    handle: String,
    claim_ts: u64,
    claim_sig: String,
    observed_at: u64,
    entry_id: String,
    entry_sig: String,
}

fn prepare_entries(entries: &[LogEntry], max_ts: Option<u64>) -> Vec<PreparedEntry> {
    let mut out = Vec::new();
    for e in entries {
        if let Some(m) = max_ts {
            if e.ts > m {
                continue;
            }
        }
        let author = e.author.to_lowercase();
        if !is_hex64(&author) {
            continue;
        }
        let Ok(b) = serde_json::from_str::<Value>(&e.body) else {
            continue;
        };
        if !b.is_object() {
            continue;
        }
        out.push(PreparedEntry {
            author,
            id: e.id.clone(),
            sig: e.sig.clone(),
            ts: e.ts,
            body: b,
        });
    }
    out.sort_by(|a, b| {
        a.ts.cmp(&b.ts)
            .then_with(|| (a.author.clone() + &a.id).cmp(&(b.author.clone() + &b.id)))
            .then_with(|| a.sig.cmp(&b.sig))
    });
    out
}

fn analyze(
    sorted: &[PreparedEntry],
    trusted: &BTreeSet<String>,
) -> (BTreeMap<String, SelfAction>, BTreeMap<String, AttestRec>) {
    let mut latest_self: BTreeMap<String, SelfAction> = BTreeMap::new();
    let mut latest_attest: BTreeMap<String, AttestRec> = BTreeMap::new();
    for e in sorted {
        let ty = e.body.get("type").and_then(Value::as_str).unwrap_or("");
        if ty == "handle_claim" {
            let target = e
                .body
                .get("handle")
                .and_then(Value::as_str)
                .and_then(normalize_handle);
            let action = match target {
                Some(h) => SelfAction {
                    kind: "claim",
                    handle: Some(h),
                    ts: e.ts,
                    id: e.id.clone(),
                    sig: e.sig.clone(),
                },
                None => SelfAction {
                    kind: "release",
                    handle: None,
                    ts: e.ts,
                    id: e.id.clone(),
                    sig: e.sig.clone(),
                },
            };
            latest_self.insert(e.author.clone(), action);
        } else if ty == "handle_release" {
            latest_self.insert(
                e.author.clone(),
                SelfAction {
                    kind: "release",
                    handle: None,
                    ts: e.ts,
                    id: e.id.clone(),
                    sig: e.sig.clone(),
                },
            );
        } else if ty == "handle_attest" && trusted.contains(&e.author) {
            let owner = e
                .body
                .get("owner")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_lowercase();
            let handle = match e.body.get("handle").and_then(Value::as_str) {
                Some(h) => h.to_string(),
                None => continue,
            };
            if !is_hex64(&owner) {
                continue;
            }
            let observed_at = match e.body.get("observed_at").and_then(Value::as_u64) {
                Some(v) => v,
                None => continue,
            };
            if !handle.is_empty() && normalize_handle(&handle).as_deref() != Some(handle.as_str()) {
                continue;
            }
            let claim_sig = e
                .body
                .get("claim_sig")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let claim_ts = e.body.get("claim_ts").and_then(Value::as_u64).unwrap_or(e.ts);
            latest_attest.insert(
                format!("{}:{}", e.author, owner),
                AttestRec {
                    issuer: e.author.clone(),
                    owner,
                    handle,
                    claim_ts,
                    claim_sig,
                    observed_at,
                    entry_id: e.id.clone(),
                    entry_sig: e.sig.clone(),
                },
            );
        }
    }
    (latest_self, latest_attest)
}

fn fold_from_analyzed(
    sorted: &[PreparedEntry],
    latest_self: &BTreeMap<String, SelfAction>,
    latest_attest: &BTreeMap<String, AttestRec>,
) -> FoldResult {
    let mut by_handle: BTreeMap<String, String> = BTreeMap::new();
    let mut by_pubkey: BTreeMap<String, String> = BTreeMap::new();
    let mut attested: BTreeSet<String> = BTreeSet::new();
    let mut tier1_owners: BTreeSet<String> = BTreeSet::new();

    let mut live: Vec<AttestRec> = Vec::new();
    for att in latest_attest.values() {
        if att.handle.is_empty() || att.claim_sig.is_empty() {
            continue;
        }
        let Some(s) = latest_self.get(&att.owner) else { continue };
        if s.kind != "claim" || s.handle.as_deref() != Some(att.handle.as_str()) || s.sig.is_empty() || s.sig != att.claim_sig {
            continue;
        }
        live.push(att.clone());
    }
    live.sort_by(|a, b| {
        a.observed_at
            .cmp(&b.observed_at)
            .then_with(|| a.claim_ts.cmp(&b.claim_ts))
            .then_with(|| a.owner.cmp(&b.owner))
            .then_with(|| a.issuer.cmp(&b.issuer))
            .then_with(|| a.entry_id.cmp(&b.entry_id))
            .then_with(|| a.entry_sig.cmp(&b.entry_sig))
    });
    for att in &live {
        if by_handle.contains_key(&att.handle) || by_pubkey.contains_key(&att.owner) {
            continue;
        }
        by_handle.insert(att.handle.clone(), att.owner.clone());
        by_pubkey.insert(att.owner.clone(), att.handle.clone());
        attested.insert(att.handle.clone());
        tier1_owners.insert(att.owner.clone());
    }

    for e in sorted {
        if tier1_owners.contains(&e.author) {
            continue;
        }
        let ty = e.body.get("type").and_then(Value::as_str).unwrap_or("");
        if ty == "handle_claim" {
            let target = e.body.get("handle").and_then(Value::as_str).and_then(normalize_handle);
            let current = by_pubkey.get(&e.author).cloned();
            let Some(target) = target else {
                if let Some(cur) = current {
                    by_pubkey.remove(&e.author);
                    if by_handle.get(&cur) == Some(&e.author) {
                        by_handle.remove(&cur);
                    }
                }
                continue;
            };
            if attested.contains(&target) {
                continue;
            }
            if let Some(existing) = by_handle.get(&target) {
                if existing != &e.author {
                    continue;
                }
            }
            if let Some(cur) = current {
                if cur != target && by_handle.get(&cur) == Some(&e.author) {
                    by_handle.remove(&cur);
                }
            }
            by_handle.insert(target.clone(), e.author.clone());
            by_pubkey.insert(e.author.clone(), target);
        } else if ty == "handle_release" {
            if let Some(cur) = by_pubkey.remove(&e.author) {
                if by_handle.get(&cur) == Some(&e.author) {
                    by_handle.remove(&cur);
                }
            }
        }
    }

    FoldResult {
        by_handle,
        by_pubkey,
        attested,
    }
}

/// Mirrors `foldHandles(entries, issuers)`.
pub fn fold_handles(entries: &[LogEntry], issuers: &[String]) -> FoldResult {
    let sorted = prepare_entries(entries, None);
    let trusted: BTreeSet<String> = issuers
        .iter()
        .map(|s| s.to_lowercase())
        .filter(|s| is_hex64(s))
        .collect();
    let (latest_self, latest_attest) = analyze(&sorted, &trusted);
    fold_from_analyzed(&sorted, &latest_self, &latest_attest)
}

/// Mirrors `planHandleAttestations({entries, attesterPk, issuers, state, now})`.
pub fn plan_handle_attestations(
    entries: &[LogEntry],
    attester_pk: &str,
    issuers: &[String],
    state: &OracleState,
    now: u64,
) -> PlannerOutput {
    let attester_norm = attester_pk.to_lowercase();
    let mut all_issuers: BTreeSet<String> = issuers
        .iter()
        .map(|s| s.to_lowercase())
        .filter(|s| is_hex64(s))
        .collect();
    if is_hex64(&attester_norm) {
        all_issuers.insert(attester_norm.clone());
    }
    let max_ts = now.saturating_add(MAX_LOG_SKEW_MS);
    let sorted = prepare_entries(entries, Some(max_ts));
    let (latest_self, latest_attest) = analyze(&sorted, &all_issuers);

    let bootstrapped = state.bootstrapped;
    let mut next_first_seen: BTreeMap<String, u64> = BTreeMap::new();
    for (owner, action) in &latest_self {
        if action.kind != "claim" || action.sig.is_empty() {
            continue;
        }
        let seen_key = format!("{owner}:{}", action.sig);
        let value = match state.first_seen.get(&seen_key) {
            Some(prev) => *prev,
            None => {
                if !bootstrapped {
                    action.ts.min(now)
                } else {
                    now
                }
            }
        };
        next_first_seen.insert(seen_key, value);
    }

    let folded = fold_from_analyzed(&sorted, &latest_self, &latest_attest);
    let mut winners: BTreeMap<String, HandleAttest> = BTreeMap::new();
    let mut taken_handles: BTreeSet<String> = folded.attested.clone();
    let mut taken_owners: BTreeSet<String> = BTreeSet::new();

    for handle in &folded.attested {
        let Some(owner) = folded.by_handle.get(handle) else { continue };
        taken_owners.insert(owner.clone());
        let Some(claim) = latest_self.get(owner) else { continue };
        if claim.kind != "claim" || claim.sig.is_empty() {
            continue;
        }
        let seen_key = format!("{owner}:{}", claim.sig);
        let observed_at = next_first_seen.get(&seen_key).copied().unwrap_or(now);
        winners.insert(
            owner.clone(),
            HandleAttest {
                kind: "handle_attest".into(),
                owner: owner.clone(),
                handle: handle.clone(),
                claim_ts: claim.ts,
                claim_sig: claim.sig.clone(),
                observed_at,
            },
        );
    }

    struct Unattested {
        owner: String,
        handle: String,
        claim_ts: u64,
        claim_sig: String,
        id: String,
        seen_at: u64,
        effective_ts: u64,
    }
    let mut unattested: Vec<Unattested> = Vec::new();
    for (owner, action) in &latest_self {
        if action.kind != "claim" || action.sig.is_empty() {
            continue;
        }
        let Some(handle) = action.handle.clone() else { continue };
        if taken_owners.contains(owner) || taken_handles.contains(&handle) {
            continue;
        }
        let seen_key = format!("{owner}:{}", action.sig);
        let seen_at = next_first_seen.get(&seen_key).copied().unwrap_or(now);
        let effective_ts = if action.ts >= seen_at.saturating_sub(MAX_LOG_SKEW_MS)
            && action.ts <= seen_at.saturating_add(MAX_LOG_SKEW_MS)
        {
            action.ts
        } else {
            seen_at
        };
        unattested.push(Unattested {
            owner: owner.clone(),
            handle,
            claim_ts: action.ts,
            claim_sig: action.sig.clone(),
            id: action.id.clone(),
            seen_at,
            effective_ts,
        });
    }
    unattested.sort_by(|a, b| {
        a.effective_ts
            .cmp(&b.effective_ts)
            .then_with(|| (a.owner.clone() + &a.id).cmp(&(b.owner.clone() + &b.id)))
            .then_with(|| a.claim_sig.cmp(&b.claim_sig))
    });
    for c in unattested {
        if taken_handles.contains(&c.handle) || taken_owners.contains(&c.owner) {
            continue;
        }
        taken_handles.insert(c.handle.clone());
        taken_owners.insert(c.owner.clone());
        winners.insert(
            c.owner.clone(),
            HandleAttest {
                kind: "handle_attest".into(),
                owner: c.owner.clone(),
                handle: c.handle.clone(),
                claim_ts: c.claim_ts,
                claim_sig: c.claim_sig.clone(),
                observed_at: c.seen_at,
            },
        );
    }

    let mut to_publish = Vec::new();
    let mut sorted_winners: Vec<&HandleAttest> = winners.values().collect();
    sorted_winners.sort_by(|a, b| a.owner.cmp(&b.owner));
    for w in sorted_winners {
        let prev = if is_hex64(&attester_norm) {
            latest_attest.get(&format!("{attester_norm}:{}", w.owner))
        } else {
            None
        };
        if let Some(p) = prev {
            if p.handle == w.handle && p.claim_sig == w.claim_sig {
                continue;
            }
        }
        to_publish.push(w.clone());
    }
    if is_hex64(&attester_norm) {
        let mut to_clear: Vec<String> = latest_attest
            .values()
            .filter(|a| a.issuer == attester_norm && !a.handle.is_empty() && !winners.contains_key(&a.owner))
            .map(|a| a.owner.clone())
            .collect();
        to_clear.sort();
        for owner in to_clear {
            to_publish.push(HandleAttest {
                kind: "handle_attest".into(),
                owner,
                handle: String::new(),
                claim_ts: 0,
                claim_sig: String::new(),
                observed_at: now,
            });
        }
    }

    PlannerOutput {
        to_publish,
        next_state: OracleState {
            bootstrapped: true,
            first_seen: next_first_seen,
        },
    }
}

/// Build a signed handle_attest log entry for an attestation body (v2, PoW), as the attester
/// would publish it. The id is deterministic per owner.
pub fn attestation_entry(attester_label: &str, params_hex: &str, att: &HandleAttest, ts: u64) -> LogEntry {
    let owner_prefix: String = att.owner.chars().take(16).collect();
    let id = format!("handle_attest:{owner_prefix}");
    log_entry_v2(attester_label, params_hex, &id, ts, &att.body())
}

/// Grind a deterministic key whose pubkey hex sorts before `bound_hex` (the tie-break is
/// `owner + id`; with equal id prefixes the pubkey decides). Mirrors the repro's `keyBefore`.
pub fn grind_key_before(bound_hex: &str, id: &str) -> (String, String, String) {
    for i in 1u32..200_000 {
        let label = format!("freenet-loophole:attacker-grind:{i}");
        let pk = keys::pubkey_hex(&label);
        if pk.as_str() < bound_hex {
            return (label, pk, id.to_string());
        }
    }
    // Extremely unlikely; fall back to the plain attacker key.
    let label = keys::ATTACKER_LABEL.to_string();
    let pk = keys::pubkey_hex(&label);
    (label, pk, id.to_string())
}

/// Build a v2 handle_claim log entry with PoW.
pub fn handle_claim_entry(
    label: &str,
    params_hex: &str,
    id: &str,
    handle: &str,
    ts: u64,
) -> LogEntry {
    log_entry_v2(label, params_hex, id, ts, &handle_claim_body(handle))
}

/// Build a log state from entries, verifying each is canonical (BTreeMap ordering).
pub fn log_state_from(entries: Vec<LogEntry>) -> LogState {
    let mut s = LogState::default();
    for e in entries {
        s.insert(e);
    }
    s
}

/// Convenience: convert a LogState to a JSON value for evidence.
pub fn describe_log(state: &LogState) -> Value {
    let entries: Vec<Value> = state
        .entries
        .iter()
        .map(|(k, e)| {
            json!({
                "key": k,
                "author": e.author,
                "id": e.id,
                "ts": e.ts,
                "v": e.v,
                "nonce": e.nonce,
                "body": e.body.chars().take(120).collect::<String>(),
                "sig_prefix": e.sig.chars().take(16).collect::<String>(),
            })
        })
        .collect();
    json!({"entry_count": state.entries.len(), "entries": entries})
}

pub fn err_ctx<T>(r: Result<T>, ctx: &str) -> Result<T> {
    r.map_err(|e| anyhow!("{ctx}: {e:#}"))
}

/// Parse a `handle_claim`/`handle_release`/`handle_attest` JSON body (helper for tests).
pub fn parse_body(body: &str) -> Result<Value> {
    serde_json::from_str(body).with_context(|| format!("parse body {body}"))
}

/// Salt a `handle_claim` id deterministically so callers can produce distinct ids per case.
pub fn claim_id(tag: &str) -> String {
    format!("handle_claim:{tag}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(author: &str, sig: &str, ts: u64) -> LogEntry {
        LogEntry {
            author: author.to_string(),
            id: "handle_claim:unit".into(),
            ts,
            body: handle_claim_body("unit"),
            sig: sig.to_string(),
            cert: None,
            v: Some(2),
            nonce: 0,
        }
    }

    #[test]
    fn lp_and_pow_match_the_documented_format() {
        let m = lp("radica/log/v2", &["abc", "x"]);
        assert_eq!(m, "radica/log/v2|3:abc1:x");
        assert!(pow_bits("anything") <= 256);
    }

    #[test]
    fn oracle_bootstrap_picks_ts1_attacker_but_post_bootstrap_control_picks_victim() {
        let attacker = "aa".repeat(32);
        let victim = "bb".repeat(32);
        let attester = "cc".repeat(32);
        let t = 1_700_000_000_000u64;
        let a = claim(&attacker, "sig-attacker", 1);
        let v = claim(&victim, "sig-victim", t);

        // Bootstrap: firstSeen = min(ts, now) -> attacker observed_at=1 wins.
        let plan = plan_handle_attestations(&[a.clone(), v.clone()], &attester, &[], &OracleState::default(), t + 5_000);
        assert_eq!(plan.to_publish.len(), 1);
        assert_eq!(plan.to_publish[0].owner, attacker);
        assert_eq!(plan.to_publish[0].observed_at, 1);
        assert_eq!(plan.next_state.first_seen.get(&format!("{attacker}:sig-attacker")), Some(&1));
        let fold = fold_handles(&[a.clone(), v.clone()], &[]);
        assert_eq!(fold.by_handle.get("unit"), Some(&attacker));

        // Post-bootstrap control: attacker ts=1 clamps to now > victim.ts -> victim wins.
        let state = OracleState { bootstrapped: true, first_seen: BTreeMap::new() };
        let plan2 = plan_handle_attestations(&[a.clone(), v.clone()], &attester, &[], &state, t + 5_000);
        assert_eq!(plan2.to_publish.len(), 1);
        assert_eq!(plan2.to_publish[0].owner, victim);

        // Tier-2 offline fallback still picks the ts=1 attacker.
        let tier2 = fold_handles(&[a, v], &[]);
        assert_eq!(tier2.by_handle.get("unit"), Some(&attacker));
    }

    #[test]
    fn oracle_in_window_backdate_and_tie_grind_win() {
        let attacker = "aa".repeat(32);
        let low = "00".repeat(32);
        let victim = "ff".repeat(32);
        let attester = "cc".repeat(32);
        let t = 1_700_000_000_000u64;
        let state = OracleState { bootstrapped: true, first_seen: BTreeMap::new() };

        // In-window backdate: attacker ts = victim_ts - 1 wins.
        let a = claim(&attacker, "sig-a", t - 1);
        let v = claim(&victim, "sig-v", t);
        let plan = plan_handle_attestations(&[a, v], &attester, &[], &state, t + 5_000);
        assert_eq!(plan.to_publish[0].owner, attacker);

        // Equal-ts tie: lower owner+id wins deterministically (grindable key).
        let l = claim(&low, "sig-l", t);
        let v = claim(&victim, "sig-v", t);
        let plan = plan_handle_attestations(&[l, v], &attester, &[], &state, t + 5_000);
        assert_eq!(plan.to_publish[0].owner, low);
    }

    #[test]
    fn normalize_handle_rules() {
        assert_eq!(normalize_handle("@Alice"), Some("alice".into()));
        assert_eq!(normalize_handle("admin"), None);
        assert_eq!(normalize_handle("ab"), None);
        assert_eq!(normalize_handle("bad-handle"), None);
        assert_eq!(normalize_handle("ok_handle1"), Some("ok_handle1".into()));
    }
}
