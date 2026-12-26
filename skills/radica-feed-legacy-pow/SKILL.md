---
name: radica-feed-legacy-pow
description: "Invoke this skill when proving or triaging FDA-R-05: new Radica feed comments and likes that omit the optional v field are verified with the legacy message and skip the 12-bit BLAKE3 proof of work, letting an attacker mint free writes, fill comment/like caps and evict honest legacy records."
category: radica
tags: [radica, feed, legacy, pow-bypass, anti-spam, cap, eviction, signature]
vector_ids: [radica.feed-legacy-pow-bypass]
version: "1.0.0"
updated_at: 2026-12-26
---

# Radica Feed Legacy PoW Bypass (FDA-R-05)

Radica's feed contract requires 12 bits of BLAKE3 proof of work for non-owner comments and likes, but only
when the record declares `v: 3`. The `v` field is optional, and `v=None` selects the legacy message —
which has no PoW check. Any new comment or like can simply omit `v`.

## When to use

- You are proving `radica.feed-legacy-pow-bypass` (code FDA-R-05; the same finding also covers the legacy comment replay in FDA-R-05B) or assessing the feed's anti-spam assumptions.
- You need to explain how cheap legacy spam is generated (and how it combines with the shared-log fill and
  legacy comment replay).
- You are triaging a "not enough proof of work" rejection or a legacy record that validated unexpectedly.

## Root cause

`contract/src/lib.rs` (final finding IDs: FDA-R-05 is the PoW bypass; the owner-less legacy comment
replay is FDA-R-05B and is covered in `radica-feed-legacy-comment-replay`):

- `Owner::signed` (lines 325-340) branches on the optional `v`: `None` verifies `legacy()` (the v2-style
  message) with no PoW; `Some(3)` requires a lowercase 64-hex author, checks `pow_bits(v3) >= POW_BITS`
  (12) when `pow` is true (non-owner), and verifies the length-prefixed v3 message.
- `check_comment` (lines 359-368) calls `o.signed(&c.author, c.v, &comment_msg3(&o.hex, c), ||
  comment_msg(c), c.author != o.hex, &c.sig, &c.cert)`. The `pow` flag is `c.author != owner`, but it is
  only consulted in the `Some(3)` arm — a `v=None` comment by anyone skips it.
- Likes are verified inline in `merge` (lines ~432-440) the same way: `like_msg3` with `pow = liker !=
  owner`, legacy `like_msg` without PoW for `v=None`.
- `comment_msg` (lines 257-259) is `radica/comment/v2:<id>:<post_id>:<author>:<text>:<timestamp>`;
  `like_msg` (lines 260-262) is `radica/like/v2:<owner>:<post_id>:<liker>:<liked>:<ts>`.
- Nothing requires a newly created record to use `v: 3`; old client records stay readable by design, so
  the legacy path is open to new writes.

Eviction nuance: `evict` (lines 453-492) ranks `(v.is_none(), Reverse(timestamp), sig, ...)`, so v3
records rank **ahead** of legacy ones. Free legacy writes therefore do not directly push out honest v3
records, but they fill the caps — `MAX_COMMENTS_PER_POST = 500`, `MAX_OTHERS_COMMENTS = 2500`,
`MAX_LIKES_PER_POST = 2000`, `MAX_OTHERS_LIKES = 3500` — and evict honest legacy comments/likes, and they
consume state budget. (A fresh legacy comment needs no PoW at all; a successful ed25519 signature by the
attacker's key is the only cost.)

## Proof playbook

Run the feed legacy reproducer (real `contract.wasm`, plus fdev node checks):

```bash
cd /home/maciej/freenet-rev/freenet-loophole
node research/radica/scripts/repro_feed_legacy.mjs
jq -c '.checks.pow_bypass' research/radica/evidence/feed-legacy.json
jq -c '.checks.node | {update_replay_legacy, update_replay_v3_control, update_replay_legacy_like_control}' \
  research/radica/evidence/feed-legacy.json
```

Expected (`research/radica/evidence/feed-legacy.json`):

- `pow_bypass.fresh_legacy_comment_no_pow_validate`: `valid: true` — a brand-new comment with `v` absent
  and no nonce/PoW validates.
- `pow_bypass.fresh_v3_comment_without_12bit_pow_validate`: `valid: false` — the equivalent `v:3` comment
  without 12 bits is rejected.
- Node: a legacy comment pushed via update is accepted (`update_replay_legacy.status: 0`, comment present);
  the v3 control without PoW fails with `not enough proof of work`; a replayed legacy **like** fails with
  `bad signature` (likes include the feed owner, so they are not replayable across feeds).
- Note: the node checks were run on the replay case; direct `validateState` covers the fresh no-PoW
  comment. Catalog status is `implemented: true` (FDA-R-05) and `destructive: false`.

Workbench path:

```bash
BASE=http://127.0.0.1:8787
TN=$(curl -s $BASE/api/testnets | jq -r '.[]|select(.status=="running")|.id'|head -1)
curl -s -X POST $BASE/api/vectors/radica.feed-legacy-pow-bypass/run \
  -H 'content-type: application/json' -d '{"testnet_id":"'"$TN"'"}' | jq
```

Success: validate accepts a fresh legacy comment (and/or like) with no PoW, while the v3 control without
PoW is rejected, and the node accepts the legacy write. Failure: using a record that still carries `v:3`
without PoW (rejected), or a like replay across feeds (rejected because owner is in the message).

## Evidence checklist

- [ ] The exact record JSON (`id`, `post_id`, `author`, `text`, `timestamp`, `sig`, `v` absent, `nonce`
      absent/0) and the signed legacy message string.
- [ ] Validate result for the fresh legacy record and the matching v3-without-PoW negative control.
- [ ] Node update request/response and resulting state hash/comment presence.
- [ ] If claiming cap/eviction effects: entry counts before/after, the 500/2500 caps, and confirmation of
      which records were evicted (legacy first).
- [ ] Separation from FDA-R-05B cross-feed replay (different property, same legacy format).

## False positives / pitfalls

- **Signatures are still required.** "No PoW" is not "no authentication": you cannot forge a comment by
  another author; legacy comments are signed by their own author key. The issue is cost/anti-spam, not
  impersonation.
- **`v:3` without PoW is correctly rejected** with `not enough proof of work`; don't report that as a bypass.
- **Legacy likes are not replayable** across feeds (owner is inside `like_msg`); don't generalize the
  R-05 comment replay to likes/posts/deletes.
- **Eviction order matters:** v3 records outrank legacy ones, so 500 free legacy comments cannot directly
  evict honest v3 comments on a post; measure the actual counts and don't overclaim.
- **Owner exemptions:** the feed owner's own comments/likes never need PoW; the bypass is about non-owner
  authors.
- **Profile is not affected by this issue** — the deployed wasm signs `radica/profile/v3` including
  `enc_pub` even for `v=None`; historical `profile/v2` is rejected (see `radica-feed-legacy-profile`).

## Impact

The feed's anti-spam cost model is bypassed: unlimited new comments and likes from arbitrary keys cost
only ed25519 signatures. Attackers can spam a feed, fill per-post/per-feed comment and like caps, evict
honest legacy records, and consume state/sync budget. Combined with FDA-R-05B, legacy comments also carry
no feed-owner binding; combined with shared-log fill, free legacy entries enable the 10k-entry DoS.
No direct confidentiality/integrity loss beyond legacy replay.

## Remediation

- Contract: require `v: 3` (and PoW for non-owners) on new records; if legacy records must remain readable
  for carry-forward, accept them only as pre-existing/read-only in a migration window (e.g. a hard fork
  height/state version), or require a valid PoW nonce for legacy comments/likes too. Keep legacy ranking
  behind v3 (already done) and add per-author caps so one key cannot fill the caps alone.
- Client: sign new comments/likes as v3; hide/flag legacy records where the UI should not trust them;
  surface the PoW requirement in the composer.
- Migration: any change re-keys `contract.wasm`; plan carry-forward and old-record filtering.

## Related

`radica-feed-legacy-comment-replay` (FDA-R-05B: owner-less legacy comments), `radica-feed-legacy-profile` (negative
control for the enc_pub hypothesis), `radica-future-dated-divergence` (cap exhaustion), `radica-shared-log-fill`
(free legacy entries fill logs), `freenet-contract-state-engineering`.
