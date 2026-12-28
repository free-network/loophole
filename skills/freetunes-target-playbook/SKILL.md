---
name: freetunes-target-playbook
description: "Load when auditing/exploiting or re-testing scobru/freetunes (Freenet comments/labels/directory/reports contracts): repo map + WASM hashes, proven oracle vectors FT-01..FT-04 (bundled resources), how to run them, the ante proof format for reports, and the pitfalls that previously buried good findings (missing /vector WASM, stopped target testnet — persisted testnets auto-restore/restart, aborted verdicts)."
category: workflow
tags: [freetunes, freenet, target-playbook, oracle-vectors, ft01, ft02, ft03, ft04, authorization, availability, ante, whoiam]
vector_ids: []
version: "1.1.0"
updated_at: 2026-12-28
---

# Freetunes (https://github.com/scobru/freetunes) target playbook

Proven oracle vectors + verified target map for the freetunes Freenet contracts. **Check the
existing findings first** (`facts_list`/`findings_list`/`vectors_list`) and reuse these vectors
instead of re-authoring or re-deriving them.

## Proven findings & oracle vectors (all confirmed, high/high)

| Finding | Vector id | Code | Oracle artifact | Proof (2026-12-27, testnet tn_0d0d87b70f39, now named `primary-0d0d87b70f39` after the unique-name migration) |
|---|---|---|---|---|
| FT-01 comments: `ts=u64::MAX` flood evicts all honest comments and owner removals (state freeze) | `custom.ft01-comments-evict` | `FT-01` | `data/vectors/custom.ft01-comments-evict/` (`attack.py` + `comments.wasm` resource; script can also fetch comments.wasm from the chunk contract) | confirmed findings `finding_8665d7dc3a60` (autonomous run `run_d85d4081b3ec`) and `finding_12ee8887302a` (single-vector run `run_75c47ff89232`) |
| FT-02 labels: permanent label-name squatting — any self-minted persona takes a name forever; the real owner's later claim is ignored at any ts | `custom.ft02-labels-squat` | `FT-02` | `data/vectors/custom.ft02-labels-squat/` (`attack.py` + `labels.wasm` resource) | confirmed finding `FT-02` (run `run_504d46b65ee6`, ~7 s; gateway+peer readback, negative controls) |
| FT-03 directory: any self-minted persona can publish/overwrite any instance-id listing at `ts=u64::MAX` (+500-entry prune evicts every honest listing) | `custom.ft03-directory-takeover` | `FT-03` | `data/vectors/custom.ft03-directory-takeover/` (`attack.py` + `directory.wasm` resource) | confirmed finding `FT-03` (run `run_bea41609e88d`, ~25 s; negative controls incl. bad PoW / tampered sig / stale ts / unauthorized blocklist) |
| FT-04 reports: unauthenticated reports for arbitrary targets + 2000-entry `ts=u64::MAX` prune evicts all honest reports | `custom.ft04-reports-evict` | `FT-04` | `data/vectors/custom.ft04-reports-evict/` (`attack.py` + `reports.wasm`, `ante.js`, `grind2.js`, `reports_node.js` resources; timeout 900 s) | confirmed finding `FT-04` (run `run_fc3e67b71ef5`; 26/26 checks, 2000 valid 18-bit ante proofs, two 1000-report deltas, peer readback identical, 14 negative controls; ~17 s sandbox) |

The oracle scripts are **self-contained**: they PUT their own contract WASM (from `/vector`)
onto the run's pinned lab testnet, so no pre-deployed instance or `asset_import` is required to
prove them. `asset_id`/`version_id` only link the confirmed finding to the catalog asset:

- `custom.ft01-comments-evict` → `asset_dca9c0e89c28` / `aver_1db4d21290ea` (freetunes-comments)
- `custom.ft02-labels-squat` → `asset_cff8cac17870` / `aver_c30ab4da8658` (freetunes-labels)
- `custom.ft03-directory-takeover` → `asset_b049aa852791` / `aver_d5c8716466bd` (freetunes-directory)
- `custom.ft04-reports-evict` → `asset_1d5d4d99d298` / `aver_63d4e4304735` (freetunes-reports)

### How to run them

- **Agent (`tools.vector_run`)** — first confirm the run's pinned target testnet is `running`
  (`testnet_get`/`testnet_info`); then e.g.
  `vector_run(vector_id="custom.ft02-labels-squat", asset_id="asset_cff8cac17870", version_id="aver_c30ab4da8658")`.
  On `proven=true` the confirmed finding is copied into the run and can back `goal_prove`.
- **Operator** — `POST /api/vectors/<id>/run {"testnet_id":"<running tn_…>"}` returns
  `{run, result, findings, facts}` (synchronous; e.g. FT-02 ~7 s, FT-03 ~25 s, FT-04 ~20-30 s
  wall). `proven=true` creates the confirmed finding with the vector's code; the Findings page
  then shows FT-01..FT-04.
- Need a fresh run target? Persisted running testnets are re-provisioned automatically after a
  workbench restart under the same id/name (and `serve --testnet` reuses/restarts the persisted
  `primary`), so the run's pinned target normally comes back by itself. If it was explicitly
  stopped, removed or failed to restore, restart it under the same id/name with
  `POST /api/testnets/:id/restart` (`testnet_restart {testnet_id}`, or the UI **Restart** button;
  imported instances are restored from state snapshots/artifact defaults), or re-pin the active
  run to another running testnet with `POST /api/runs/:id/retarget {"testnet_id":"<running tn>"}`.
  Re-import target assets/instances on a different testnet if an oracle needs them — these
  vectors do **not** (they PUT their own WASM), but `asset_link_finding`/`asset_import` still make
  the asset pages/retests useful.

## Target map (verified @ `786e633ef2323cc6ebadc514ff26799940ff4741`)

All four contracts are built from `ui/src/{comments,labels,directory,reports}.wasm`:

- **comments.wasm** — sha256 `ecec12ff16d9d359571651c680c4c94dddc59f9f45f9166b1d7cc64ccb33b701`
  (271,275 B; asset `asset_dca9c0e89c28`). Per-release comment store: `State{items, removed}`;
  16-bit sha256 PoW, caller-chosen `ts`; `MAX_ITEMS`/`removed` kept at 1000 by largest `ts` (the
  FT-01 flood evicts honest comments and owner removals permanently).
- **labels.wasm** — sha256 `2400dd8397aca8f747f000fe3e6d99ff23b3984b38f27578fa24291399a04606`
  (244,460 B; asset `asset_cff8cac17870`). Global, no parameters; `State{names: BTreeMap<norm(name),
  Claim>}`; 18-bit PoW; `MAX_NAMES=5000` never pruned; `owner(claim)=params[..64]` (self-named
  whoiam persona); a taken name only accepts a strictly newer claim from the same owner.
- **directory.wasm** — sha256 `bcbb99dbd8789155954fd2d1ad8bff8bb60f7aed6c8031ed7566b8c4c7add79a`
  (264,783 B; asset `asset_b049aa852791`). `params` = admin ed25519 pubkey (empty => no admin);
  `RegState{entries: BTreeMap<instance_id, Entry>, blocked}`; `MAX_ENTRIES=500`, 18-bit PoW,
  `prune` keeps the 500 largest submitter-chosen `ts`; `check_entry` never binds the map key to
  the entry params; `apply` skips only when blocked or `old.ts >= new.ts`.
- **reports.wasm** — sha256 `1ece132a552f21fa7010939f3d484fd9eb0ebe1caef8d3c2511203110beb3951`
  (297,945 B; asset `asset_1d5d4d99d298`). Global, no parameters; `State{reports: BTreeMap<
  "<target>:<track>:<a>", Report>}`; `Report{target, track, kind, note, contact, ts, a, proof}`;
  target = arbitrary 1..=64 ASCII alnum (never cross-checked against the directory); track <50 or
  `WHOLE_RELEASE=255`; kind in `copyright|illegal|other` (`other` needs non-empty note); note<=300,
  contact<=100, control-free; `MIN_BITS=18`; `MAX_REPORTS=2000`; `prune` keeps the 2000 largest
  caller-chosen `ts`; `apply` keeps the first report per key; `check_report` verifies a CBOR
  `AnteProof` over purpose `freetunes:report:v1:<hex blake3(...)>` (proof.identity_vk hex ==
  `r.a`; note: `check_report` does not compare `proof.ts` to `r.ts`, though the purpose commits to
  `r.ts` — the FT-04 oracle sets `proof.ts == r.ts`).

## Oracle pitfalls that once buried these findings (avoid them)

1. **Missing target WASM in the vector sandbox.** A vector-run sandbox gets a **fresh, empty
   `/workspace`** (only `/workspace/testnet.json`); only the vector's `/vector` resources carry
   over. FT-02/FT-03 originally aborted with `could not locate labels.wasm / directory.wasm` and
   were recorded as `proven=false` (hidden as "no finding"). All FT vectors now bundle their
   contract WASM (`comments.wasm`, `labels.wasm`, `directory.wasm`, `reports.wasm`) as `/vector`
   resources; `vector_validate` warns about `/workspace/...` paths and unbundled `.wasm` names.
2. **Stopped target testnet.** Persisted running testnets are auto-restored on workbench boot under
   the same id/name, so the old primary normally comes back on its own; a testnet that was
   explicitly stopped (`testnet_stop` / `POST /api/testnets/:id/stop`) or failed stays down, and
   every oracle then fails (`target testnet … is not running` / WS handshake errors). That is an
   **infrastructure blocker, not a negative result**: bring the same testnet back with
   `testnet_restart {testnet_id}` / `POST /api/testnets/:id/restart` (or the UI **Restart** button;
   imported instances are restored from state snapshots/artifact defaults), or run the oracle
   against another running testnet (`POST /api/vectors/:id/run {"testnet_id": …}` or operator
   re-pin); record the blocker + resume steps, and never abandon the goal as "not vulnerable".
3. **Aborted oracle recorded as `proven=false`.** An oracle that could not run must set
   `"aborted": true` (or `"error"`; legacy `"oracle aborted: …"` / traceback summaries are also
   detected) so the workbench fails the run and returns an error instead of a silent `proven=false`.
   Keep `observations` an array of strings; the parser tolerates cosmetic slips (object
   observations, bad severity/confidence, malformed evidence items) with visible notes.
4. **Silent no-op deltas (FT-04).** Contract `State` structs use `#[serde(default)]`: a delta
   written as a bare map (`{"key": Report}`) instead of the State envelope (`{"reports": {...}}`)
   deserializes as an empty State and `update_state` succeeds without changing anything. Always
   wrap deltas in the contract's State field (`{"reports": {...}}`, `{"names": {...}}`,
   `{"entries": {...}}`, ...) and verify the state actually changed after each update.
5. **Persist early.** Create the vector and write its resources (WASM, proof helpers, grinders)
   as soon as they exist; do not wait until the end of a long turn. FT-04's ante proof helpers
   (`ante.js` pure-JS blake3 + CBOR/proof verify, `grind2.js` unrolled parallel grinder,
   `reports_node.js`) are bundled in the vector and recorded as code artifacts.
6. **PoW/ante cost (FT-04).** Each report needs its own 18-bit blake3 ante proof (2000 reports ≈
   524M hashes; use the bundled 16-worker grinder, ~11 s in-sandbox; timeout 900 s). Report proofs:
   purpose = `freetunes:report:v1:` + hex(blake3(`ftr1\n{target}\n{track}\n{kind}\n{note}\n{contact}\n{ts}`));
   `AnteProof` CBOR map `{identity_vk:bstr32, purpose:tstr, nonce:u64, ts:u64, signature:bstr64}`;
   PoW digest = blake3(`ante:pow-challenge:v1` || u32le(len(purpose)) || purpose || identity_vk ||
   u64le(nonce)) with >=18 leading zero bits; ed25519 over `ante:proof-signature:v1` ||
   identity_vk || u32le(len(purpose)) || purpose || u64le(nonce) || u64le(ts). FT-04 uses one
   self-generated ed25519 ante identity and 2000 unique arbitrary targets (`a000..a999`,
   `b000..b999`, track 0) to fill the cap in two 1000-report deltas.
7. **Don't claim more than the oracle proved.** FT-04 proves arbitrary-target reports are accepted
   without any directory instance existing in that run's instance set, and that honest reports are
   evicted; it does not need a pre-deployed directory/release.

## Running another oracle sweep or extending coverage

- `vectors_list`/`GET /api/vectors` → custom FT vectors carry `custom: true`, resources, and
  proven/findings counts.
- If the operator wants fresh per-run findings, run the proven vector via `vector_run` on the
  run's pinned testnet (or the operator runs `POST /api/vectors/:id/run` on a running testnet).
- To add a new freetunes oracle: clone the FT-02/FT-03 pattern (PUT wasm from `/vector`, build
  state before/after, add negative controls + gateway/peer readback), bundle the WASM as a
  resource, validate (`vector_validate` warnings must be empty), and prove on a running testnet.
- The live node on `:7509` is never targeted by these oracles; they only touch the isolated lab
  testnet.
