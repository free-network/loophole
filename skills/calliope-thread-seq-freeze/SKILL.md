---
name: calliope-thread-seq-freeze
description: "Invoke this skill when proving or triaging FDA-C-07: a fresh-installed Calliope thread state whose first post is at seq=2^32 freezes normal client appends (seq=2^32+1 is filtered), while the same seq cannot be installed via update on an existing thread; includes the first-seq-gap validation detail and the N-03 disproof."
category: calliope
tags: [calliope, thread, first-put, seq, freeze, dos, stale-state, validate-update-gap]
vector_ids: [calliope.thread-first-put-seq-freeze]
version: "1.0.0"
updated_at: 2026-12-26
---

# Calliope Thread First-PUT `seq=2^32` Freeze (FDA-C-07)

`validate_state` places no lower bound on a thread's first post `seq` and allows up to `2^32`. A thread
fresh-installed with one post at `seq=2^32` cannot be extended by a normal client: its next append uses
`seq = max + 1 = 2^32 + 1`, which the update ceiling filters and validation rejects. This is a
**fresh-install-only** issue; it is not reachable through `update_state` on an existing thread. FINDINGS
rates it Low-Medium; the catalog marks it Low and `implemented: true` (executable first-PUT vector).

## When to use

- You are assessing a newly created / front-run thread instance, or a thread that accepts no new posts
  despite having one post.
- You are proving `calliope.thread-first-put-seq-freeze` or retesting the seq-ceiling rules.
- You need to distinguish it from the cap-eviction wipe (FDA-C-01) and from the disproven State-replacement
  or update-side seq-install leads (FDA-N-01, calliope FINDINGS N-03).

## Root cause

`calliope_thread.wasm` (287,497 B, blake3
`27581540617754e5e4440eabad77c3e6bef05cb82fa33570d788b71257981a9a`):

- `validate_state` **func 120** (`validate_thread`): the `sequence gap too large` rule compares only
  **consecutive** posts, so the first post's seq is unconstrained; the only ceiling check is
  `max_seq > 2^32` → invalid (`2^32` itself is allowed). A single post at `seq=5000` also validates (the
  horizon can be set high, then raised by ≤256 per update); `seq=2^32+1` is invalid.
- `update_state` **func 81**: computes `ceiling = min(base_max + 256, 2^32)` from the current state and
  filters delta/state posts with `seq > ceiling`. From an installed `seq=2^32` state, a normal client
  append at `2^32+1` is filtered out (state unchanged). A custom client can still add another post at the
  **same** seq `2^32` with different content (two posts allowed at equal seq, ordered by id), but normal
  `max+1` appends are frozen.
- Fresh-install path: the host admits a new contract via `validate_state` only and stores the bytes as
  sent (`executor_impl.rs` fresh path, `contract_ops.rs:427-560`), so an attacker who PUTs first (or
  answers the GET / seeds a node that does not yet host the thread) installs the frozen state. See
  `freenet-host-trust` FDA-H-01 and `calliope-board-forged-validate` for the same validate/update gap.
- **Not reachable via update on an existing thread** (calliope FINDINGS N-03): on the real 15-post thread
  (max 14, ceiling 270), `UpdateData::State` with a post at `seq=2^32` or `5000` is filtered and the state
  is unchanged. Reaching `2^32` through updates would need ~16.7M increments of ≤256. (Do not confuse
  calliope FINDINGS `N-03` with catalog `FDA-N-03`, which is the blob control.)

## Proof playbook

Direct-WASM probe (`research/calliope/scripts/probe_thread.py`; case names in
`evidence/thread/results.json`):

```bash
cd /home/maciej/freenet-rev/freenet-loophole
python3 research/calliope/scripts/probe_thread.py
jq -c '{fresh_2p32:.fda_c07_validate_fresh_seq_2pow32, fresh_5000:.fda_c07_validate_fresh_first_seq_5000,
        fresh_plus1:.fda_c07_validate_fresh_seq_2pow32_plus1,
        append_2p32p1:.fda_c07_delta_append_2pow32_plus1,
        append_same:.fda_c07_delta_append_same_seq, append_check:.fda_c07_delta_append_check,
        state_rejected:.n03_state_seq_2pow32_on_real_rejected}' \
  research/calliope/evidence/thread/results.json
```

Expected (`research/calliope/evidence/thread/results.json`, `FINDINGS.md` §FDA-C-07):

- Fresh state (`evidence/thread/fda_c07_fake_fresh_seq2pow32.state.cbor`, 132 B, blake3
  `a1d50ee8a08841d4c786920f3bd4d7fe0f55a64e9063b172cae14fd3ab7616eb`):
  `{posts:[{seq:4294967296, nonce:0x33*8, kind:1, name:"attacker", body:"seq ceiling freeze", …}],
  removals:[]}` → `validate: Ok(Valid)`; first seq 5000 also `Ok(Valid)`; `seq=2^32+1` → `Ok(Invalid)`.
- From that state: a Delta post at `seq=2^32+1` → `Ok(new_state 132 bytes)` unchanged (filtered); a
  same-seq (`2^32`) post with different content → 2 posts, state changes.
- Control: on the real 15-post thread, a State/Delta with `seq=2^32` leaves state `8015cd3e…` unchanged.
- On node 1 (`node_probes.py`): fresh PUT of the `seq=2^32` state at instance
  `BZkZHsbqDjAR1ib2KLKBgWhtrdxJmNPzRgbyeZSPUPsg` was accepted; GET showed `seqs:[4294967296]`; the
  `seq=2^32+1` append left it unchanged (`evidence/node/th_seq2pow32_installed.state.cbor`,
  `th_after_append_2pow32_plus1.state.cbor`, logs 15–18).

Workbench: catalog vector `calliope.thread-first-put-seq-freeze` is `implemented: true` (executable first-PUT
vector; `vector run calliope.thread-first-put-seq-freeze`); the manual fresh-instance PUT below is an alternative. To reproduce manually:
import `preset-calliope-thread-lab` with fresh `state_hex` = the 132-byte state (or use the direct harness
case), PUT to a node that does not host it, then send the `seq=2^32+1` delta and compare state hashes.
`freenet-loophole vector run calliope.thread-first-put-seq-freeze` may report unimplemented — record the
manual evidence instead.

Success: the fresh state validates and is stored with `seq=2^32`; a `max+1` append is filtered (state
unchanged); the same state delivered to an existing thread is filtered. Failure: applying it through an
update on an existing thread (N-03), or using `seq=2^32+1` in the fresh state (invalid).

## Evidence checklist

- [ ] Fresh state bytes (132 B, hash), post fields/seq, validate result; first-seq 5000 and 2^32+1 controls.
- [ ] Fresh node PUT response and stored state; node/instance id.
- [ ] Append attempt at 2^32+1 (unchanged) and same-seq control (2 posts); existing-thread update control.
- [ ] Explicit precondition: only fresh install / first contact; not an existing thread.
- [ ] WASM hash + func 120 / func 81 refs.

## False positives / pitfalls

- **Not exploitable against an existing thread via update.** The update ceiling is computed from current
  max; an attacker's `seq=2^32` post is filtered (N-03). Claiming otherwise is a false positive.
- **The cap-eviction over-ceiling wipe is FDA-C-01, not this.** 300 over-ceiling posts in a Delta empty a
  thread (truncation before filter); a single fresh-install `seq=2^32` post freezes appends. Different
  mechanisms and preconditions.
- **State vs Delta:** State and Delta share the merge; neither lets an update install `seq=2^32` on an
  existing thread. The old State-replacement lead is disproven (FDA-N-01).
- **`seq=2^32` itself is allowed; `2^32+1` is invalid.** The freeze comes from the append ceiling, not
  from rejecting the installed state.
- **Normal clients append at `max+1`;** a custom client can add another post at the same `seq=2^32`
  (ordered by post id). Phrase the impact as freezing normal appends, not mathematically forbidding every
  post.
- **Low severity:** only new/front-run instances or nodes that do not yet host the thread; recovery is a
  fresh re-install from a lower-max state. Do not inflate it.
- **Catalog vs calliope FINDINGS `N-03`:** separate negative control (seq via update); catalog `FDA-N-03`
  is blob immutability.

## Impact

A durable freeze for thread instances created or seeded with the malicious state (one post shows, normal
appends are accepted-but-filtered); any node that installs the attacker state keeps it. Limited
exploitability: fresh instances or publisher front-runs only; existing threads are unaffected. It also
demonstrates that validate and update disagree on first-seq rules, which is the general host-trust gap.

## Remediation

- Contract: bound the first post's seq in `validate_state` (e.g. treat seq 0 as baseline and enforce
  `first_seq ≤ 256`, or require `first_seq == 1`), or reserve headroom below the ceiling
  (`max_seq < 2^32`) and make the append ceiling consistent; use the same gap/ceiling rules in validate
  and update.
- Host: for fresh installs, verify the state would also be reachable by `update_state` from a canonical
  baseline, or cross-check first contact (FDA-H-01).
- Client: detect a single post at extreme seq and warn; operators re-install from a sane state.

## Related

`calliope-thread-cap-eviction` (over-ceiling wipe / cap eviction), `calliope-board-forged-validate`
(validate/update gap), `freenet-contract-recon` (N-01, N-03 blob control), `freenet-host-trust`.
