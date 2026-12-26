---
name: calliope-board-cap-freeze
description: "Invoke this skill when proving or triaging FDA-C-02: a single unauthenticated Calliope board Delta with 150 thread entries at bump=2^40 and the highest thread ids fills the 150-entry cap, evicts the real 43 threads, clears the 4 real removals and 1 pin, and blocks every future legitimate thread."
category: calliope
tags: [calliope, board, dos, availability, caps, eviction, unauthenticated-write, metadata]
vector_ids: [calliope.board-cap-freeze]
version: "1.0.0"
updated_at: 2026-12-26
---

# Calliope Board 150-Entry Cap Freeze (FDA-C-02)

`calliope_board` caps threads, removals and pins at 150 and enforces the cap by truncating to the **last**
150 in canonical order. Thread entries are unauthenticated and `bump` accepts up to `2^40` (far above real
Unix-ms bumps). One delta with 150 attacker threads at `bump = 2^40` **and the 150 highest 32-byte thread
ids** replaces the visible board, clears real moderation records and pins, and makes legitimate new
threads silently drop. It is the most severe Calliope finding (`FINDINGS.md` rates it Critical; the catalog
marks it High — reconcile before reporting).

## When to use

- You are proving `calliope.board-cap-freeze` (High) or assessing board availability/recovery.
- You need to reproduce the real general board (43 threads / 4 removals / 1 pin) being wiped.
- You need to differentiate this from the metadata-only hijack (FDA-C-06) and the pin-join negative control
  (FDA-N-02).

## Root cause

`calliope_board.wasm` (303,376 B, code hash `22ab1dd6…ea36`, freenet-stdlib 0.8.5):

- `update_state` implementation **func 103**: merges `threads` by id (`replies = max`, metadata replaced
  only on a higher `bump`), applies signature-verified removals (first per thread, deleting that thread and
  its pin), applies pins (max-join on `(at_ms, pinned)` for existing threads), sorts threads by
  `(bump, thread)` and removals by `(bump, thread)`, then **truncates each vector to the last 150**; when
  the thread cap trims, removals sorting before the first retained thread are dropped (retention horizon)
  and pins on evicted threads are dropped. `UpdateData::State` is merged like a Delta.
- `validate_state` **func 149** / per-entry **func 134** (`entry_ok`): canonical order, no duplicates,
  150-entry caps, title ≤120 B, preview ≤300 B, bump ≤2^40, removals ∩ threads = ∅, state ≤409,600 B.
  Thread entries carry **no signature**; only removals/pins are verified, and only by `update_state`
  (FDA-C-03).
- Ordering rule: with `bump=2^40` and the 150 highest ids (`0xff…`, descending), the attacker entries
  always sort last. All legitimate entries (lower bump) are dropped; the top 150 ids stay occupied, so a
  later legitimate thread with a lower bump — or an equal `2^40` bump with a lower id — is added and then
  truncated. A flood with ordinary ids at `bump=2^40` still evicts the real board but can be displaced by
  a higher-id `2^40` entry.
- Real board state: 43 threads (Unix-ms bumps), 4 removals, 1 pin, 17,257 B, blake3
  `3ccd9755…0c2b`; instance `9RHRiFk4vRy9zKxQNMjubJopgUG9WbQBCfDxnGYUXtsu`.

## Proof playbook

Direct-WASM probe on the real general board state:

```bash
cd /home/maciej/freenet-rev/freenet-loophole
python3 research/calliope/scripts/probe_board.py     # or: bash research/calliope/scripts/run_all.sh
jq -c '{flood:.fda_c02_flood_check, legit:.fda_c02_legit_after_flood_check,
        pin_ev:.fda_c02_trim_pin_evicted_thread, pin_abs:.fda_c02_trim_pin_absent_thread,
        rem_below:.fda_c02_trim_removal_below_horizon, rem_at:.fda_c02_trim_removal_at_horizon}' \
  research/calliope/evidence/board/results.json
```

Expected (`research/calliope/evidence/board/results.json`):

- Flood delta (`evidence/board/fda_c02_flood_150_threads.update.cbor`, 27,693 B, blake3
  `394a87cc…d798`): 150 threads with `thread = 0xff…(255-i)`, `bump = 1099511627776` (2^40), title
  `attacker`.
- `fda_c02_flood_check`: `Ok(new_state 27693 bytes)`, `base_threads: 43`, `base_removals: 4`,
  `base_pins: 1`, `out_threads: 150`, `real_threads_remaining: 0`, `out_removals: 0`, `out_pins: 0`,
  `state_blake3: d7be1838a65832bf63591dbe8b1e3ecec93859bf65b4b9f6cfb1ae5eb2151d1d`, `validate: Ok(Valid)`.
- `fda_c02_legit_after_flood_check`: a future legit thread at `bump=2^40` with a normal id (`0x12*32`)
  and one at `bump=10^6` both return `Ok` with the state unchanged and neither present — silent drop.
- Trim controls (synthetic, threads bumps 1000..1149): removal at `bump=999` dropped, at `bump=1000` kept;
  pin on the evicted lowest thread dropped; pin on an already-absent thread survives.

On-node confirmation (`research/calliope/scripts/node_probes.py`, private nodes on 7535/7536; see
`FINDINGS.md` §FDA-C-02): `node_board_baseline` matches the real board (43/4/1) at instance `9RHR…`;
after the flood delta, `node_board_flood` reports `threads: 150, removals: 0, pins: 0, real_remaining: 0`,
same `d7be…` state, `validate: Ok(Valid)`; `node_board_legit_after_flood` is `unchanged: true,
present: false` (`evidence/node/board_after_flood.state.cbor`, logs 19–26).

Workbench path (`implemented: true`, destructive):

```bash
BASE=http://127.0.0.1:8787
TN=$(curl -s $BASE/api/testnets | jq -r '.[]|select(.status=="running")|.id'|head -1)
curl -s -X POST $BASE/api/vectors/calliope.board-cap-freeze/run \
  -H 'content-type: application/json' -d '{"testnet_id":"'"$TN"'"}' | jq
# CLI: freenet-loophole vector run calliope.board-cap-freeze
```

Success: the flooded state has 150 threads, none of the original 43, and 0 removals/pins, `validate` Valid;
a legitimate thread is accepted-but-dropped. Failure: bump > 2^40 (entries filtered), fewer than 150
entries, real thread bumps above 2^40 (not the production case), or a non-canonical/over-limit entry.

## Evidence checklist

- [ ] Baseline real board state hash and counts (43/4/1), instance id/params, artifact code hash.
- [ ] Exact 150-entry delta: thread ids, bump=2^40, titles/previews within limits, ordering.
- [ ] Update response, post state hash `d7be…`, counts 150/0/0, `real_remaining: 0`, validate Valid.
- [ ] Legit-after-flood attempt and unchanged state; second legit attempt.
- [ ] Trim controls (removal horizon, pin on evicted/absent thread) and on-node confirmation hashes/logs.
- [ ] Explicit note that no signature was used.

## False positives / pitfalls

- **Different vectors overlap:** metadata hijack at `bump=2^40` is FDA-C-06; forged tombstones on first PUT
  are FDA-C-03; board pin replay is disproven (FDA-N-02). Attribute the cap-flood effect to C-02.
- **Bump ceiling:** `2^40` is accepted, `2^40+1` is filtered by the per-entry filter. Use exactly `2^40`.
- **Thread ids matter for the permanent freeze:** without the 150 highest ids, a later `2^40` entry with
  a higher id could displace the attacker's; with the highest ids, the top 150 is closed to future
  legitimate threads (all have lower bumps/ids).
- **Delta `threads` is required** (missing field → deserialization error). `removals`/`pins` are optional.
- **Silent drop:** a legitimate thread after the flood is not rejected with an error; the update succeeds
  with unchanged state. Compare state hashes/counts, not the response status.
- **Not every pin is cleared:** a pin for a thread absent from the state survives trim; only pins on
  evicted threads drop. The real board's 1 pin is cleared because its thread is evicted.
- **Removals and pins need valid signatures to enter via update**; the flood does not need any. Do not claim
  forged removal/pin injection in this vector (that is the first-PUT C-03 path).
- **Recovery is not automatic:** normal client posts cannot displace the flood. Recovery needs the owner
  key to publish signed removals for the 150 attacker threads (an operator incident); the evicted real
  threads' content/positions are not retained in the state and cannot be re-added through the normal bump
  path while the top-150 ids are occupied. The attacker can re-flood after recovery.
- **Don't claim the flood is a hash/state-validation bug:** the state is canonical and valid; it is a
  cap/ordering design flaw.

## Impact

Critical impact on any Calliope board (public params, one ~28 KB delta): the real 43 entries are evicted,
the 4 real removals and 1 pin are cleared (so previously banned thread ids become re-addable), legitimate
new threads are silently discarded, and the attacker controls the board's visible content and metadata
(bump=2^40 + replies=u32::MAX). Every node that merges the delta truncates the same way, so it is not
local. Repairable only by an owner-key incident (signed removals for the 150 attacker threads); the
evicted content is lost from the state and the attacker can re-flood. The state stays small and valid, so
it does not trip size caps.

## Remediation

- Authenticate thread-entry mutations (owner signature over thread, bump, replies, created_ms, title,
  preview, thumb with a domain separator and replay-resistant counter), at minimum for metadata/bump
  changes; or do not let unauthenticated updates evict existing entries (reject updates that would exceed
  150 threads; process evictions only on signed removals; bound new threads per update).
- Cap `bump` to a trusted clock/signed monotonic value so unauthenticated entries cannot outrank
  legitimate ones; keep removals/pins independent of the thread retention trim (or trim them only with
  authentication).
- Recovery: an owner-signed administrative reset/removal path (or a new board generation) that does not
  depend on bump ordering; export/restore of the real state.
- Client: snapshot boards; surface cap-eviction events; avoid treating dropped-thread updates as success.
  Any contract change re-keys the board WASM (new instances/links).

## Related

`calliope-board-metadata-spoof`, `calliope-board-forged-validate`, `calliope-thread-cap-eviction`
(same cap class), `freenet-host-trust` (FDA-H-01 first-install), `freenet-contract-recon`, `calliope-board-pin-join`.
