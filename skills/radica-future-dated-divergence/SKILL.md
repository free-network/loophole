---
name: radica-future-dated-divergence
description: "Invoke this skill when proving or triaging FDA-R-02: future-dated non-owner Radica feed comments accepted on first PUT but dropped on update, causing replica divergence and a 500-comment cap lock that evicts real comments (the same first-PUT clock asymmetry exists in the radica log contract)."
category: radica
tags: [radica, feed, log, stale-state, future-dated, first-put, divergence, cap, eviction]
vector_ids: [radica.feed-future-divergence]
version: "1.0.0"
updated_at: 2026-12-26
---

# Radica Future-Dated First-PUT Divergence (FDA-R-02)

A state that `validate_state` accepts on a fresh install is not the state `update_state` produces on an
existing contract. Future-dated non-owner records exploit that gap: the first-PUT node keeps them, update
nodes drop them, and for feed comments the future records also take over the eviction ranking.

## When to use

- You are proving `radica.feed-future-divergence` or assessing TASK-062's accepted trade-off.
- A feed shows comments that other nodes do not have, or a real comment "succeeds" yet never appears.
- You need the equivalent log-class argument (future-dated entries on an owned/chat log).

## Root cause

**Feed (`contract/src/lib.rs`):**

- `Owner::from_params` sets `now = u64::MAX / 2`; `validate_state` (lines 580-588) re-derives the state
  with `merge(..)` using that clock-free `now`, so non-owner comments/likes with arbitrarily large
  timestamps validate.
- `update_state` (lines 590-609) calls `merge_at(.., now_ms())`. In `merge` (lines 371-447) non-owner
  comments with `timestamp > o.now + MAX_SKEW_MS` (10 min, line 175) are skipped, and likes with
  `ts > now + MAX_SKEW_MS` are skipped.
- `evict` (lines 453-492) ranks comments by `(v.is_none(), Reverse(timestamp), sig, post_id, key)` and
  keeps the top `MAX_COMMENTS_PER_POST = 500` (line 169); newer timestamps rank first. So 500 future-dated
  **v3** comments (12-bit PoW each) fill a post's comment cap, and a subsequent real (older) comment is
  accepted by `update_state` but immediately evicted from the canonical result.
- First PUT runs only `validate_state` and stores the bytes as sent (host trust asymmetry, FDA-H-01).

**Log class (`log-contract/src/lib.rs`):** the same split exists — `validate_state` (lines 230-237) calls
`merge` with `now = u64::MAX/2`, while `update_state` (239-254) calls `merge_at(.., now_ms())`, which
skips non-owner entries dated `> now + MAX_SKEW_MS` (lines 162-194). A node seeded by first PUT with a
future-dated entry keeps it while a node receiving the same state via update drops it; on owned/chat logs
the future entry also ranks newest for eviction.

## Proof playbook

Run the node + direct-WASM reproducer:

```bash
cd /home/maciej/freenet-rev/freenet-loophole
node research/radica/scripts/repro_future_divergence.mjs
jq -c '.summary' research/radica/evidence/future-divergence.json
```

Expected (`research/radica/evidence/future-divergence.json`, recorded 2026-12-26 with `now` and
`future_ts = now + 24h`):

- `A_direct_validate_future_legacy` / `A2_direct_validate_future_v3`: `valid: true` (validate accepts).
- `B_first_put_future`: first PUT to feed `GsiuWofBFqdRevsE5mn7zyikacsy99sXVeGf34v4jRg` succeeds and
  `stored_has_future_comment: true` (`stored_comment_timestamp` in the future).
- `C_update_future_dropped`: the same state delivered as an update to feed
  `E5mJpPt7oyYZJu6SEuRvLa82gm6TtLRvhgJX5w6Zf7q5` returns success (`update_status: 0`) but
  `stored_has_future_comment: false` → divergence between the two feeds.
- `D_direct` / `D_node`: `validate_500_future_comments` is valid; 500 future comments + 1 real comment is
  Invalid because the canonical merge evicts the real one; node feed `3dUSTaQC2yP4JnRzhNrFDrNtPq8fdMoyGKZETvMA5gG1`
  stores 500 after PUT and, after the real comment update returns success, still has 500 and
  `stored_has_real_comment: false`.

Workbench path (`implemented: true`):

```bash
BASE=http://127.0.0.1:8787
TN=$(curl -s $BASE/api/testnets | jq -r '.[]|select(.status=="running")|.id'|head -1)
curl -s -X POST $BASE/api/vectors/radica.feed-future-divergence/run \
  -H 'content-type: application/json' -d '{"testnet_id":"'"$TN"'"}' | jq
```

Success: a finding with the first-PUT feed state hash containing the future comment, the update feed state
hash without it, and (for the cap lock) the 500-entry state before/after the real-comment update. Failure:
rerunning on a feed that already hosts the state (the update drops the future comment, so no first-PUT
divergence), or using a timestamp within the 10-minute skew window.

## Evidence checklist

- [ ] `future_ts`, `now`, `MAX_SKEW_MS`, comment author keys (non-owner), post id, comment text/timestamps.
- [ ] First-PUT node: request bytes, `PutResponse`, stored state hash, future comment present.
- [ ] Update node: baseline state hash, update request/response, resulting state hash, future comment absent.
- [ ] Cap lock: 500 future comments + real comment; direct validate result; node comment counts before and
      after the real-comment update; confirmation the real comment is absent.
- [ ] For log variant: the analogous first-PUT and update hashes with `log-contract/src/lib.rs` refs.

## False positives / pitfalls

- **Requires a fresh node/instance.** On a node that already holds the feed, the update path drops the
  future comment; that is the expected control, not a failure.
- **"Update success" does not mean the comment stuck.** For the 500-cap case the update returns success
  while eviction removes the real comment; compare stored state/counts, not just the response.
- **Timestamps are milliseconds.** `now + 24h` is well beyond `now + 600000`; a "future" timestamp within
  the 10-minute window will not reproduce.
- **Ranking is v3-before-legacy, then newest first.** Legacy records are evicted before v3 ones; craft the
  500 entries in the format you claim. Legacy v=None comments also need no PoW (FDA-R-05).
- **Don't conflate feed and log.** The vector targets `radica_feed`; the log class is the same mechanism in
  `log-contract`, cite it separately.
- **Clock-free validate is deliberate** (TASK-062) to keep validation deterministic; the finding is the
  first-PUT/update disagreement and ranking consequence, not "validation reads no clock" by itself.

## Impact

Feed replicas diverge permanently: nodes that first learn the feed via PUT keep attacker-chosen future
comments; nodes that already host it never accept them. Anti-entropy does not repair the difference
because the first-PUT node's state is valid and the late node keeps filtering the incoming entry. On any
post, 500 future-dated comments lock the comment cap so legitimate comments are accepted but immediately
evicted and never appear — a targeted silencing of replies on a post. The log variant gives the same
split-brain and eviction dominance on shared/owned logs.

## Remediation

- Contract: make the validation predicate agree with the merge outcome — e.g. reject non-owner records
  whose timestamp exceeds the node-observed bound in `validate_state` (accepting a clock dependence or an
  explicit `max_ts` in state), or canonicalize future records out on both paths so first PUT and update
  produce the same state. Alternatively clamp/ignore future timestamps in the eviction rank and in
  `effectiveTs` so they cannot outrank honest records.
- Eviction: rank comments by a trusted observation/arrival order or capped timestamp, not by
  attacker-supplied future `timestamp`; keep per-author quotas so one key cannot occupy 500 slots.
- Host/tooling: treat first-install and update-side validity as separate oracles; flag any contract whose
  `validate_state` accepts state that `update_state` filters (FDA-H-01).

## Related

`radica-feed-legacy-pow` (FDA-R-05), `radica-shared-log-fill`, `radica-handle-backdating`, `freenet-host-trust`
(FDA-H-01 first-install asymmetry), `freenet-contract-state-engineering`.
