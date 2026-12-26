---
name: calliope-board-forged-validate
description: "Invoke this skill when proving or triaging FDA-C-03: Calliope board validate_state never verifies ed25519 removal/pin signatures, so a first PUT can seed zero-signature tombstones and pins on a fresh node; update_state verifies and drops them, so poisoned nodes diverge and fake tombstones persist through honest updates."
category: calliope
tags: [calliope, board, thread, validate-update-gap, forged-signature, first-put, tombstones, pins, divergence]
vector_ids: [calliope.board-fake-tombstone]
version: "1.0.0"
updated_at: 2026-12-26
---

# Calliope Board Forged Validate/Update Gap (FDA-C-03)

Board `validate_state` checks ordering, caps and limits but never calls the ed25519 verifier — it does not
even read the owner key (`params[1..33]`); signature checking lives only in `update_state`. A fresh install
(first PUT / GET-cache) runs only `validate_state` and stores the bytes as sent, so a state containing
zero-signature removals/pins is accepted, including at the **real production instance id**. Existing
nodes receiving the same state through update drop the forged incoming records — producing persistent
divergence and tombstones that honest merges cannot remove. `research/calliope/FINDINGS.md` rates this
**Medium** (catalog: High); it is not a one-shot remote wipe of already-hosting nodes.

## When to use

- You are proving `calliope.board-fake-tombstone` (High) or analyzing a poisoned/diverged board node.
- You need to explain why a fresh PUT with a forged removal succeeds while an update with the same bytes
  is a silent no-op.
- You are assessing thread tombstones too (the same validate-state omission is observable on
  `calliope_thread`).

## Root cause

`calliope_board.wasm` (303,376 B, code hash `22ab1dd6…ea36`):

- `validate_state` (export 503 → **func 149**, per-entry **func 134**): schema, canonical order
  (`(bump, thread)` for threads/removals, `thread` for pins), no duplicate/overlap
  (`thread present despite its removal`), 150-entry caps, title ≤120 B, preview ≤300 B, bump ≤2^40,
  state ≤409,600 B. **It never calls the ed25519 verifier** — a state with 64 zero-byte removal/pin
  signatures validates (analysis/board/REPORT.md §3.8, §5). A minimal state containing only a fake
  zero-sig removal + pin also validates.
- `update_state` (export 502 → **func 103**): removals and pins are applied only when their signature
  verifies against `params[1..33]` (message domains `calliope-board-remove-v1`/`calliope-board-pin-v1` +
  `blake3(params)`); invalid ones are silent no-ops. A forged removal already stored is kept: removals are
  first-writer-wins by thread id, and tombstones drop the matching thread/pin on every merge.
- Host: a fresh contract is admitted by `validate_state` only and stored verbatim (`executor_impl.rs`
  fresh path, `contract_ops.rs:427-560`); existing holders merge (`update_state`). See `freenet-host-trust`
  FDA-H-01.
- Thread variant: `calliope_thread` `validate_state` (func 120) likewise accepts zero-signature removals
  (15 forged tombstones validate; a fresh PUT with one zero-sig tombstone was accepted on-node).

## Proof playbook

Direct-WASM probe (real general board state + lab-forged additions):

```bash
cd /home/maciej/freenet-rev/freenet-loophole
python3 research/calliope/scripts/probe_board.py
jq -c '{v1:.fda_c03_validate_fake_tombstone_pin, v2:.fda_c03_validate_minimal_fake, ctrl:.fda_c03_control_update_drops_zero_sig, ctrl2:.fda_c03_control_removed_thread_present_invalid}' \
  research/calliope/evidence/board/results.json
```

Expected (`research/calliope/evidence/board/results.json`):

- Fake state (`evidence/board/fda_c03_fake_board_state.cbor`, 17,238 B, blake3
  `465d4aa25063c1bfa77bd12bd533cb30f627f1b2fbee810f601a98c22d88b7e8`): real board state with one real
  thread (`03df3b79…`, bump 163) moved from `threads` into a fake `Removal{sig:[0;64]}` and a fake
  `Pin{thread: 8b3ddc5e…, pinned:false, at_ms:…0001, sig:[0;64]}`. `fda_c03_validate_fake_tombstone_pin`:
  `validate: Ok(Valid)`, `threads: 42`, `removals: 5`, `pins: 2`, `fake_removal_sig_zero: true`,
  `fake_pin_sig_zero: true`.
- `fda_c03_validate_minimal_fake`: `Ok(Valid)` — even a pins/removals-only forged state validates.
- Controls: zero-sig removal/pin sent via `UpdateData::Delta` or `State` is dropped (`state_unchanged:
  true`, both routes); a state with the removed thread present is `Ok(Invalid)`.

On-node confirmation (private nodes, `node_probes.py`; `FINDINGS.md` §FDA-C-03): first PUT of the fake
state to a fresh node **at the real production instance id** `9RHRiFk4vRy9zKxQNMjubJopgUG9WbQBCfDxnGYUXtsu`
is accepted — `node2_fda_c03_fake_state_installed` has 42/5/2 with the fake ids and `validate: Ok(Valid)`
(`evidence/node/n2_board_fake_installed.state.cbor`, logs 33–36); sending the honest real board state
afterwards is merged (`State`) and the fake removal/pin persist (`node2_fda_c03_fake_persists_after_real_put`,
same state hash; `n2_board_real_over_fake.state.cbor`). Thread:
`fda_c03_fake_tombstones_fresh.state.cbor` (1,932 B, blake3 `deb9e079…9ef0`: `posts:[]`, 15 fake
tombstones) validates `Ok(Valid)`; a fresh node PUT of a zero-sig tombstone state was accepted
(`node_th_fresh_fake_tombstone`, `evidence/node/th_fake_tombstone_installed.state.cbor`, logs 13–14).

Workbench path (`implemented: true`, destructive):

```bash
BASE=http://127.0.0.1:8787
TN=$(curl -s $BASE/api/testnets | jq -r '.[]|select(.status=="running")|.id'|head -1)
curl -s -X POST $BASE/api/vectors/calliope.board-fake-tombstone/run \
  -H 'content-type: application/json' -d '{"testnet_id":"'"$TN"'"}' | jq
```

Success: the forged removal survives `validate` on a fresh node and persists after an honest state is
merged; the honest update path drops a forged *incoming* removal. Failure: PUTting the forged state to a
node that already hosts the board (the update path drops it), or expecting the update path to return an
error (it is a silent no-op).

## Evidence checklist

- [ ] Forged state bytes: victim thread id, forged removal (`bump`, `at_ms`, zero sig), forged pin
      (thread, `pinned`, `at_ms`, zero sig), state hash, validate result.
- [ ] Fresh-node first PUT request/response and stored state; node instance id and artifact hash.
- [ ] Honest-state PUT/update to the poisoned node and resulting state (forged record persists, thread out).
- [ ] Existing-node control: same forged removal/pin via update → `Ok`, state unchanged.
- [ ] Divergence evidence: states/summaries on the poisoned vs honest node.
- [ ] Thread variant if claimed (15 zero-sig tombstones, fresh PUT accepted).

## False positives / pitfalls

- **Needs a fresh node/instance.** A PUT to a node already hosting the board is an update/merge; the
  forged incoming removal/pin is silently dropped (`Ok`, unchanged). That is the control, not a failed
  exploit. On the production board instance it requires first-contact/eviction or being the GET answerer
  (FDA-H-01); lab params give a deterministic proof.
- **The update path does not reject bad signatures with an error.** It returns success/no-op; compare
  state hashes, not HTTP/response status.
- **An existing fake tombstone is not removed by an honest merge.** The board keeps the first removal per
  thread; the honest state has no removal to replace it. So "sending the real state repairs the node" is
  false.
- **Thread vs board:** the same validate omission is observable on `calliope_thread` (`validate_state`
  func 120 never verifies removal signatures and ignores params), but the thread's main impact is
  different (blocking specific deterministic post ids / burning the 300-removal cap), not restoring a
  wipe. Attribute board claims to the board.
- **Severity/exploitability:** it affects fresh installs/PUTs and any path that trusts `validate_state` on
  full states; clean nodes that already host the real state reject forged incoming removals/pins. Do not
  describe it as a one-shot wipe of all existing nodes.
- **Pin semantics:** a forged pin is persisted on first PUT; `update_state`'s max-join on `(at_ms,
  pinned)` means a later valid pin can overwrite it (and pin replay is disproven, FDA-N-02). A fake pin
  cannot by itself remove threads; removals can.
- **Don't claim admin key compromise:** signatures are invalid (zeros), not forged ed25519.

## Impact

Medium: a node that does not already host the board will install and serve a forged-signature full
state at the production instance id, with fake zero-sig removals/pins that no later honest merge removes
(forged entries already stored are never re-verified). This enables state poisoning of unhosted/new
nodes, misleading state/summary delivery (wrong `removed`/`pins`, UI hiding threads, fake pin state), and
divergence from honest nodes; fake records also occupy the 150-entry removal/pin caps. It is not by
itself a remote wipe of already-hosting nodes; the production general board needs a first-contact /
GET-cache / eviction race (FDA-H-01), while any fresh or re-keyed board is direct.

## Remediation

- Contract (preferred): make `validate_state` verify removal and pin signatures with the same rules as
  `update_state`, so a fresh PUT cannot establish records an update would reject; or define a canonical
  rule that invalid-signature records are stripped by validation. Consider making removals replaceable by
  a higher-signed/ newer record (with replay protection) so a poisoned tombstone can be corrected, and
  ensure merge output is validate-clean.
- Host: on first install, also check `update_state` against a canonical/empty baseline (or require
  validate/update agreement) so validate-only gaps cannot be installed; see `freenet-host-trust`.
- Client/operator: independently verify removal/pin signatures against `params[1..33]` before trusting a
  board state; snapshot correct states for recovery; treat divergent nodes as suspect.

## Related

`freenet-host-trust` (FDA-H-01 first-install asymmetry), `calliope-board-cap-freeze`,
`calliope-board-metadata-spoof`, `calliope-board-pin-join` (pin merge is a max-join; replay disproven),
`freenet-contract-recon`.
