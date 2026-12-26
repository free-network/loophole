---
name: calliope-board-pin-join
description: "Invoke this skill when reviewing the FDA-N-02 negative control that replaced the disproven board pin-replay hypothesis: real calliope_board.wasm merges pins as a commutative max-join on (at_ms, pinned), older pins never win and equal at_ms keeps pinned=true; includes the pin-signature and summary caveats."
category: control
tags: [control, calliope, board, pins, disproven-lead, merge-law, replay]
vector_ids: [control.board-pin-join]
version: "1.0.0"
updated_at: 2026-12-26
---

# Calliope Board Pin Merge — Negative Control (FDA-N-02)

An earlier report claimed pins were upserted by thread id regardless of `at_ms`, so replaying an old
signed pin/unpin (or replaying an old removal) would flip a newer decision — a stale-state/replay finding
(FDA-C-05). Real-WASM probing **disproved** it: pin merge is a commutative max-join on `(at_ms, pinned)`.
This skill preserves the correction and guards future board builds.

## When to use

- A finding or draft claims "old admin-signed pin replay overwrites a newer pin/unpin", or
  `control.board-pin-join` is being reviewed.
- You are validating the board's pin semantics, or wondering why a replayed pin had no effect.
- You are checking that you are not confusing pins with removals or with the validate-state signature gap.

## What was believed vs what the real wasm does

**Believed** (analysis/board/REPORT.md §4; reconstructed `reconstructed/calliope-board/src/lib.rs:249-252`):
pins are upserted by thread id, replacing the whole `Pin` even with an older `at_ms`, so any previously
published admin-signed pin record is replayable forever to flip `pinned`.

**Actual** (deployed `calliope_board.wasm`, blake3
`22ab1dd66e1128ccbe678b8a8203f39c9aebd06c6b45f12bef1a2c12a893ea36`; `FINDINGS.md` §N-02):

- Pin merge (board `update_state` **func 103**) is a **commutative max-join on `(at_ms, pinned)`**, with
  `pinned=true` beating `pinned=false` when `at_ms` is equal. An older `at_ms` never replaces a newer one,
  regardless of arrival order.
- Replay sequence `(true,1000) → (false,2000) → replay (true,1000)` ends with `[(false,2000)]`; the older
  replay is ignored. Reverse `(false,2000) → (true,1999)` also keeps `[(false,2000)]`.
- 16-pair cross-product over `(true,100), (false,100), (true,200), (false,200)` has
  `all_commutative: true`; `(true,200)` vs `(false,200)` yields `(true,200)` in both orders.
- A pin still requires a valid ed25519 signature by `params[1..33]` over
  `"calliope-board-pin-v1" ‖ blake3(params) ‖ thread32 ‖ pinned(1B) ‖ at_ms_be8`; a zero-signature pin
  is dropped by `update_state` (state unchanged). (`validate_state` does not verify it — FDA-C-03—but a
  forged pin can only be installed via the first-PUT path, not via delta replay.)
- Pins are applied only when the thread exists in the resulting state; a pin for an absent thread is a
  no-op (and can survive a cap trim — FDA-C-02).
- **Not a pin issue:** removals are deduped by thread id, first stored wins; an old removal cannot be
  re-opened, and tombstones are only lost via cap/horizon trimming (FDA-C-02). Do not attribute that to
  pin replay.

**Caveat (not an exploit, worth knowing):** `summarize_state` maps pins `id → at_ms` only, not `pinned`.
Two *different admin-signed* pins with the same `at_ms` (e.g. `(true,2000)` and `(false,2000)`) could sit
on different nodes with identical summaries and different pinned bits. Creating that requires the admin
key and same-millisecond timestamps, so it is not attacker-forgeable or replayable; it is a summary
completeness note, not a vector.

## Proof playbook

Direct-WASM probe (`research/calliope/scripts/probe_board.py`; case names in
`evidence/board/results.json`):

```bash
cd /home/maciej/freenet-rev/freenet-loophole
python3 research/calliope/scripts/probe_board.py
jq -c '{seq:.n02_pin_replay_sequence, matrix:.n02_pin_merge_matrix, older:.n02_older_true_pin_vs_newer_false,
        zero:.n02_control_zero_sig_pin}' research/calliope/evidence/board/results.json
```

Expected (`research/calliope/evidence/board/results.json`, `FINDINGS.md` §N-02):

- `n02_pin_replay_sequence`: steps `[Ok(408 B) pins [[true,1000]]] → [Ok(409 B) pins [[false,2000]]] →
  [Ok(409 B) pins [[false,2000]]]`; `old_pin_replay_overwrote_newer: false`;
  `note: "FALSE: newer (False,2000) kept; old (True,1000) replay ignored"`.
- `n02_pin_merge_matrix`: `all_commutative: true`; `(true,200)` vs `(false,200)` → `(true,200)` both ways.
- `n02_older_true_pin_vs_newer_false`: `pins: [[false,2000]]`, `older_rejected: true`.
- `n02_control_zero_sig_pin`: `Ok(new_state 189 bytes)`, `pins: []`, `unchanged: true`.
- Artifacts: `evidence/board/n02_replay_step{0,1,2}_*`, `n02_*` JSON/CBOR files.

Workbench: `control.board-pin-join` is `implemented: false` (negative control; no attack runner). Do not
look for a `pin_replay` vector — it was removed. If you need to re-run on a node, use the probe script's
cases or the direct harness with the board wasm/params/state; also run `control.board-pin-join` only as a
manual/direct check.

## Success / failure criteria

- **Control passes:** newer `(at_ms, pinned)` wins regardless of order; equal `at_ms` yields
  `pinned=true`; the matrix is commutative; a replayed older pin and a zero-signature pin are no-ops.
- **Regression:** if a board build lets an older signed pin replace a newer one, reopen the pin-replay
  hypothesis for that specific wasm hash and record the evidence.

## Evidence checklist

- [ ] Deployed board wasm path + blake3 hash; pin signature message definition.
- [ ] Replay sequence states/hashes; 16-pair matrix with `all_commutative`; equal-`at_ms` true result.
- [ ] Zero-signature pin control; older-true-vs-newer-false control.
- [ ] Statement that the old claim came from REPORT §4/reconstruction and is superseded by FINDINGS §N-02.
- [ ] If mentioning the summary caveat: both pins admin-signed with same `at_ms`, and the non-exploitability
      reasoning.

## Pitfalls

- **Do not report pin replay or implement `pin_replay`.** The old claim is wrong on the deployed wasm.
- **Equal `at_ms` resolves to `pinned=true` in both orders** — if your test sees `false`, check arrival
  order/at_ms values or the wasm hash.
- **Zero-signature pins are dropped by update_state**; seeing a stored zero-sig pin means it came through
  first-PUT `validate_state` (FDA-C-03), not pin replay.
- **Pins ≠ removals:** removals are first-writer-wins by thread; their loss under cap trim is FDA-C-02.
- **Summary maps `at_ms` only:** identical summaries for same-`at_ms` different-`pinned` pins are a
  theoretical summary gap requiring the admin key; do not present it as a replay exploit.
- **Pin semantics alone do not create a DoS;** the `bump=2^40`/replies freeze and cap flood are FDA-C-06 /
  FDA-C-02.

## Impact

None: this control confirms the pin register is safe against replay and is order-independent. Its value is
correcting the prior report, preventing a false finding, and pinning the behavior in regression tests. The
only note is a non-exploitable summary-coverage gap for admin-signed same-`at_ms` pins.

## Remediation

- No contract change needed for replay safety; keep the commutative `(at_ms, pinned)` max-join and add the
  16-pair matrix as a regression test on any board-wasm rebuild.
- If summaries should distinguish pinned bits, include `pinned` in the pin summary (a completeness
  improvement, not a vulnerability fix); note that changing it changes the summary format.
- Fix the prior report/reconstruction (`analysis/board/REPORT.md` §4, reconstructed `lib.rs:249-252`) so
  future analysis does not repeat the stale claim.

## Related

`calliope-board-forged-validate` (pin signatures verified only in update), `calliope-board-metadata-spoof`,
`calliope-board-cap-freeze` (pin loss under cap trim), `freenet-contract-recon` (N-01/N-03/N-04 controls).
