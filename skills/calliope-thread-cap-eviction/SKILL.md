---
name: calliope-thread-cap-eviction
description: "Invoke this skill when proving or triaging FDA-C-01: one unauthenticated Calliope thread Delta with 300 posts at seq = max+256 evicts every existing post and drops tombstones below the retained horizon; 300 over-ceiling posts at seq=2^32 empty the thread entirely. Includes the disproven State-replacement false lead as a negative control."
category: calliope
tags: [calliope, thread, cap-eviction, unauthenticated-write, deletion, dos, over-ceiling, tombstone-horizon]
vector_ids: [calliope.thread-cap-eviction]
version: "1.1.0"
updated_at: 2026-12-26
---

# Calliope Thread 300-Post Cap Eviction (FDA-C-01)

A Calliope thread keeps the newest 300 posts. Any peer can append posts, and the truncation runs on
attacker-controlled sequence numbers. One unauthenticated Delta with 300 posts at `seq = base_max + 256`
evicts every existing post; **300 posts above the delta ceiling (e.g. `seq = 2^32`) evict everything and
are then filtered out, leaving an empty 18-byte thread**. Removals below the retained-post horizon are
dropped too. No signature, owner key or removal is needed.

## When to use

- You are proving `calliope.thread-cap-eviction` or responding to a wiped Calliope thread.
- You need to distinguish this from the *disproven* "`UpdateData::State` replaces the thread" lead and from
  the first-PUT-only `seq=2^32` freeze (FDA-C-07).
- You are assessing thread retention/tombstone-horizon or writing remediation for the cap rule.

## Root cause

`calliope_thread.wasm` (287,497 B, blake3 code hash
`27581540617754e5e4440eabad77c3e6bef05cb82fa33570d788b71257981a9a`):

- `update_state` implementation **func 81**: computes `ceiling = min(base_max_seq + 256, 2^32)` **once from
  the current state**, merges incoming Delta/State posts by post id (failing posts skipped, `seq > ceiling`
  filtered), then **sorts posts by `(seq, post_id)` and truncates to the newest 300**
  (`st.posts.drain(0..len-300)`), revalidates and re-encodes. Crucially, **the 300-post truncation runs
  before the seq-ceiling filter**.
- `validate_state` **func 120** (per-post **func 111**): max 300 posts, body ≤2000 B, name ≤32 B, kind = 1,
  non-empty body or image, seq gap ≤256 between consecutive posts (so the **first** seq is unconstrained),
  max seq ≤2^32, strictly ascending `(seq, id)`, distinct post ids, ≤300 removals, state ≤409,600 B.
- Post ids are `blake3(lean_post_bytes)[..16]` (**func 4**); posts are identified by id.
- Retention horizon: when posts are trimmed, removals whose `seq` is below the minimum retained post seq
  are dropped; `seq=260` survives a `min_retained_seq=260` trim, `seq=259` does not.
- `UpdateData::State` merges like Delta (FDA-N-01); zero-signature removals are dropped.

## Proof playbook

Direct-WASM probe on the real 15-post rooms thread state (`max_seq=14`, ceiling 270):

```bash
cd /home/maciej/freenet-rev/freenet-loophole
python3 research/calliope/scripts/probe_thread.py     # or: bash research/calliope/scripts/run_all.sh
jq -c '{flood:.fda_c01_flood_300posts_check, wipe:.fda_c01_over_ceiling_wipe_300at2pow32,
        wipe299:.fda_c01_over_ceiling_299at5000, legit:.fda_c01_legit_append_check,
        second:.fda_c01_second_flood_check, horizon:.fda_c01_trim_removals_horizon}' \
  research/calliope/evidence/thread/results.json
```

Expected (`research/calliope/evidence/thread/results.json`, see also `FINDINGS.md` §FDA-C-01):

- **In-ceiling flood:** `fda_c01_flood_300posts`: 300 posts at `seq = 270`, `Ok(new_state 25662 bytes)`,
  output blake3 `b744809a…f93a6`, `validate: Ok(Valid)`; `out_posts: 300`,
  `real_posts_remaining: 0`, `all_attacker: true`.
- **Over-ceiling wipe:** 300 posts at `seq = 2^32` → `Ok(new_state 18 bytes)`, output
  `{posts:[],removals:[]}`, `validate: Ok(Valid)`, blake3
  `ec2185ef2974013ab50b372bba4638abfc0847d75984c6321be1cad1521458dd`; 299 posts at `seq=5000` leave
  exactly 1 original post, proving truncation-before-filter.
- **Repeatability:** a legit append at `seq=271` is accepted (`legit_present: true`, still 300 posts), then
  a second 300-post flood at `seq=527` erases it again (`legit_present: false`).
- **Horizon:** a 298-post delta at `seq=260` on a 3-post + 4-removal base keeps removal seqs
  `[100,259,260]` and drops the `seq=1` tombstone.
- On node 1 (own-key instance `Jm2RLKz3XDPUDSKhC9qmT6iKtuUjgDNm6RgoLWduSqL`): 300 posts at `seq=260`
  wiped a 3-post/1-tombstone thread to 300 attacker posts and 0 removals; then 300 posts at `seq=2^32`
  produced the 18-byte empty state (`evidence/node/th_after_eviction_flood.state.cbor`,
  `th_after_over_ceiling_wipe.state.cbor`, logs 49–52).

Artifacts per case: `evidence/thread/fda_c01_*` (`.update.cbor`/`.bincode`, `.output.state.cbor`,
`.summary.cbor`, `.json`). Workbench (`implemented: true`, destructive):

```bash
BASE=http://127.0.0.1:8787
TN=$(curl -s $BASE/api/testnets | jq -r '.[]|select(.status=="running")|.id'|head -1)
curl -s -X POST $BASE/api/vectors/calliope.thread-cap-eviction/run \
  -H 'content-type: application/json' -d '{"testnet_id":"'"$TN"'"}' | jq
# CLI: freenet-loophole vector run calliope.thread-cap-eviction
```

Success: after the Delta, zero original post ids remain in a valid state (300 attacker posts, or the
empty 18-byte state for the over-ceiling variant), and a re-flood works. Failure: treating an
over-ceiling single post as filtered-with-no-effect (it only gets filtered *after* truncation), using
duplicate post ids or invalid per-post fields, or expecting a replacement from `UpdateData::State`.

## Evidence checklist

- [ ] Pre-attack state hash, post count, max seq, post ids and tombstone seqs; params/instance id.
- [ ] Exact delta bytes (300 posts; in-ceiling `seq=max+256` and/or over-ceiling `seq=2^32`), limits.
- [ ] Response and post state hash; counts and whether any original post id remains; validate result.
- [ ] Tombstone-horizon case if claiming removal loss; repeatability (legit append + second flood).
- [ ] On-node confirmation/logs where available; WASM hash and `func 81`/`func 120` refs.

## False positives / pitfalls

- **The old "State replaces the thread without signature checks" lead is disproven** (FDA-N-01): State and
  Delta both merge; zero-signature removals are dropped. Do not report replacement or signature bypass.
- **Truncation happens before the ceiling filter.** 300 posts at `seq=2^32` are not harmless: they evict
  the old posts and then disappear, leaving an empty state. A single over-ceiling post is filtered with no
  effect; the wipe needs enough of them to fill the 300 cap.
- **A Delta (not a State) is the clean delivery**; State behaves the same, but `Related*` variants are
  rejected (`InvalidUpdate`).
- **Legit append visibility:** a post at a higher seq can appear temporarily; the attacker re-floods at the
  next allowed seq. Claim "repeatable", not "no post can ever be added".
- **Empty over-ceiling state is not a freeze in the FDA-C-07 sense:** it is a valid thread with no posts
  and its own (first-PUT) seq semantics; the old content is gone. FDA-C-07 is the fresh-install
  `seq=2^32` state, a different mechanism.
- **Not permanent across all replicas:** nodes that never receive the delta keep the old state. Don't claim
  key compromise or global erasure; the merged state loses the posts.
- **Severity note:** catalog marks this Critical; `research/calliope/FINDINGS.md` rates it High. Reconcile
  before publishing (the finding is unauthenticated full-history deletion; no key required).

## Impact

Anyone can erase or rewrite the complete post history of any Calliope thread — including all moderator
removal tombstones — in one ~26 KB unauthenticated update. The thread stays valid and usable, so clients
get no alert; repeating the flood after each legitimate post keeps it censored. The over-ceiling variant
leaves an empty 18-byte thread. Applies to every thread instance (boards/rooms) with public params.

## Remediation

- Never evict pre-existing posts when applying a Delta: reject updates that would exceed the 300-post cap
  (an error path already exists for the byte cap), or prune only entries proven obsolete.
- Apply the seq-ceiling filter **before** sort/truncate and bound the number of new posts per update
  (e.g. ≤256 or a per-update budget).
- Treat removals as monotonic and never drop tombstones on cap trim; keep the retention horizon from
  silently deleting moderation state.
- Require post-author signatures/PoW if unauthenticated deletion of others' posts must remain impossible;
  per-author quotas or a fair eviction rank instead of raw `seq`.
- Client: cache/archive thread history; detect mass eviction; any contract change re-keys the WASM.

## Related

`calliope-thread-seq-freeze` (first-PUT `seq=2^32`), `calliope-board-cap-freeze` (same cap class),
`freenet-contract-recon` (FDA-N-01), `freenet-host-trust` (first-install asymmetry),
`freenet-contract-state-engineering`.
