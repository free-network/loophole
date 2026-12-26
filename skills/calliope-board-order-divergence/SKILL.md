---
name: calliope-board-order-divergence
description: "Invoke this skill when proving or triaging FDA-C-04: Calliope board equal-bump thread entries with different titles/previews resolve first-writer-wins, so delivery order decides each replica's metadata while summaries (id to bump) stay byte-identical and anti-entropy never heals the split."
category: calliope
tags: [calliope, board, merge-law, split-brain, order, summary-blind, anti-entropy, metadata]
vector_ids: [calliope.board-equal-bump-order]
version: "1.0.0"
updated_at: 2026-12-26
---

# Calliope Board Equal-Bump Order Divergence (FDA-C-04)

Board thread metadata is merged with a non-commutative rule: update the metadata only when the incoming
`bump` is strictly greater. Two unauthenticated entries for the same thread with **equal bump** and
different titles therefore keep whichever arrived first. Because `summarize_state` exposes only
`id → bump` and `get_state_delta` only sends ids absent from the summary, the two divergent replicas have
byte-identical summaries and exchange an empty delta — a permanent split that anti-entropy cannot repair.

## When to use

- You are proving `calliope.board-equal-bump-order` or analyzing divergent board titles/previews
  (`research/calliope/FINDINGS.md` rates it Medium-High; the catalog marks it High).
- You need a clean order-execution / merge-law finding that is independent of the cap flood and metadata
  hijack.
- You are evaluating whether summary/delta anti-entropy can heal a board (see host FDA-H-04).

## Root cause

`calliope_board.wasm` (303,376 B, code hash `22ab1dd6…ea36`), `update_state` implementation **func 103**:

- Merge of `threads` by id: `replies = max`; metadata (`bump/title/preview/thumb/created_ms`) is replaced
  **only if `incoming.bump > current.bump`**. Equal bump keeps the existing entry's metadata
  (`nonce` kept as well).
- Entries carry no signature, so any key can submit an entry for any thread id with any allowed bump
  (≤ `2^40`).
- `summarize_state` (export 501) maps threads `id → bump` (plus `removed`, `pins id → at_ms`,
  `horizon`). `get_state_delta` (export 500) selects entries whose **id is not a key** of
  `summary.threads`; the stored bump value is ignored. Two states differing only in equal-bump metadata
  have identical summaries and produce an empty delta (`{threads:[],removals:[],pins:[]}`, 26 bytes).
- The host trusts summaries/deltas as the convergence oracle (builds 0.8.5 board; see `freenet-host-trust`
  FDA-H-04) and treats an empty delta as converged.

## Proof playbook

Direct-WASM probe (base thread `TID` at bump `B0`, two entries A/B at `B0+1` with different titles):

```bash
cd /home/maciej/freenet-rev/freenet-loophole
python3 research/calliope/scripts/probe_board.py
jq -c '{order:.fda_c04_order_dependence, summaries:.fda_c04_summaries, blind:.fda_c04_summary_blind,
        fullstate:.fda_c04_fullstate_merge, control:.fda_c04_control_different_bumps}' \
  research/calliope/evidence/board/results.json
```

Expected (`research/calliope/evidence/board/results.json`):

- Target real thread `8b3ddc5e…` ("Marina Village", bump 1); Delta A/B are 194 B each with bump 2 and
  `title: TITLE-A/TITLE-B`, `preview: preview-A/preview-B`, `created_ms: …001/…002`.
- `fda_c04_order_dependence`: AB state blake3 `c7a51960…1e6a90`, BA state `5efda4e7…3a70b`
  (both 17,199 B), `states_differ: true`, `AB_title: TITLE-A`, `BA_title: TITLE-B`, `bump: 2`.
- `fda_c04_summaries`: both 3190 bytes, `summaries_byte_identical: true`, blake3
  `8bcbd232…2a90`.
- `fda_c04_summary_blind`: `get_state_delta(AB, summary_BA)` → `Ok(delta 26 bytes)`;
  `get_state_delta(BA, summary_AB)` → `Ok(delta 26 bytes)`; hex
  `a36774687265616473806872656d6f76616c73806470696e7380` = empty threads/removals/pins.
- `fda_c04_fullstate_merge`: merging AB into BA keeps `TITLE-B`; BA into AB keeps `TITLE-A`; neither
  changes — full-state exchange does not heal either.
- `fda_c04_control_different_bumps`: with different bumps the replicas converge (`TITLE-B2`).

On-node confirmation (`node_probes.py`, private nodes; own params `eqbump`, instance
`Afjcjbs2FZctv7B9jq3Z8DW2iD5fhNxMZRZzpTw3DrnN`): base thread bump 1 installed on both nodes; node 1 applies
A then B → `TITLE-A` (blake3 `96a56906…`), node 2 applies B then A → `TITLE-B` (blake3 `96187f80…`);
`node2_fda_c04_two_node_divergence` reports different state hashes and byte-identical summaries
(`evidence/node/eq_node{1,2}_final.state.cbor`, `eq_node{1,2}_summary.cbor`, logs 37–48);
`node2_fda_c04_fullstate_heal_ineffective` shows neither node adopts the other's title after a state PUT.

Workbench path (`implemented: true`, destructive):

```bash
BASE=http://127.0.0.1:8787
TN=$(curl -s $BASE/api/testnets | jq -r '.[]|select(.status=="running")|.id'|head -1)
curl -s -X POST $BASE/api/vectors/calliope.board-equal-bump-order/run \
  -H 'content-type: application/json' -d '{"testnet_id":"'"$TN"'"}' | jq
```

Success: two replicas (or two delivery orders) hold different titles/previews for the same thread id at
the same bump, with identical summary bytes and empty mutual deltas. Failure: different bumps (the
higher-bump entry wins deterministically, control) or a non-matching `replies`/metadata (replies max-join
converges; titles/previews are the divergent fields).

## Evidence checklist

- [ ] Base state and target thread id/bump; entries A and B (same thread id, equal bump, differing
      title/preview/nonce/created_ms).
- [ ] Separate delivery orders (or separate nodes) and resulting state hashes + titles/previews.
- [ ] Both summaries with byte equality/hash and the returned empty delta(s).
- [ ] Full-state merge attempt showing no convergence; different-bump control showing convergence.
- [ ] On-node (two nodes) evidence or the direct-WASM pair; explicit note that summaries are identical.

## False positives / pitfalls

- **Equal bump is required.** With different bumps the larger bump wins deterministically and the
  replicas converge — that is the control, not a replay of this bug.
- **Summaries being identical does not mean states are identical.** That is the point; record state
  hashes plus a diff (title/preview/thumb/created_ms) and the empty delta.
- **Don't confuse with cap flood/metadata hijack:** C-02 is the 150-entry wipe; C-06 is bump=2^40
  hijack/freeze; here both entries are equal-bump (e.g. attacker races a legitimate bump or targets a
  thread at its current bump). The unauthenticated-metadata root cause is shared.
- **Full-state exchange is non-commutative too.** Do not claim "sending the full state repairs it"; the
  merge keeps local metadata at equal bump.
- **Host anti-entropy is not separately to blame:** it faithfully uses the contract's summary/delta; cite
  FDA-H-04 as the trust assumption that makes the contract flaw persistent, not as a second exploit.
- **Ordering setup:** on one node, apply A then B (or B then A) in separate updates; on two nodes, install
  the same base and deliver A→B / B→A. Re-applying the losing entry later is a no-op (equal bump), so the
  split persists.

## Impact

Medium-High: any unauthenticated peer can cause permanent split-brain in a board's thread metadata —
different replicas show different titles, previews, thumbnails and creation times for the same thread,
while the network's summary/delta anti-entropy sees identical summaries and never reconciles them (even a
full-state resync applies the same non-commutative merge). This enables title/preview impersonation and
confusion, and makes the board's displayed content node-dependent. An attacker can force it by racing a
legitimate bump with an equal-bump delta; it also occurs with honest concurrent edits. It is the
correctness counterpart to the deterministic `bump=2^40` hijack (FDA-C-06), which is the quicker win for
an attacker.

## Remediation

- Contract: make the metadata join commutative/associative — include a signed/logical version and a
  deterministic tie-breaker (e.g. `(bump, created_ms, nonce, hash)`) or a dedicated metadata sequence;
  `replies` max-join is already commutative. Include a metadata digest in the summary so
  `get_state_delta` re-sends differing metadata. Signing metadata updates (FDA-C-06 fix) prevents
  adversarial forced ordering; deterministic tie-breaking is needed even for honest races.
- Host (defence in depth): if summaries differ, never short-circuit to converged on an empty contract
  delta when state hashes differ; escalate/fall back to full state (FDA-H-04).
- Client: verify/flag conflicting board views; surface differing metadata across peers; snapshot metadata
  for recovery. Any contract change re-keys the board WASM.

## Related

`calliope-board-metadata-spoof`, `calliope-board-cap-freeze`, `calliope-board-forged-validate`,
`freenet-host-trust` (FDA-H-04 anti-entropy trust), `freenet-contract-recon`.
