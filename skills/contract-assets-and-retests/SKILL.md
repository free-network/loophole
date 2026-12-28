---
name: contract-assets-and-retests
description: "Invoke this skill when working with the workbench's contract-centric assets or retests: register/version/link app, utility and blob contracts, capture real-world contracts read-only (never mutate :7509), import asset versions into lab testnets, scope runs/intents to assets, and run or interpret clean-room versus fix retests (retest_start/retest_context/retest_record_result, verdicts and required negative controls)."
category: workflow
tags: [assets, versions, relations, deployments, capture, import, retest, clean-room, fix-retest, oracle, negative-control, display]
vector_ids: []
version: "1.0.0"
updated_at: 2026-12-26
---

# Contract Assets and Retests

This skill explains the asset system (app / utility / blob contracts with
versions, relations and deployments) and the two retest modes. It is the map
for reverse/planner/worker agents and for operators driving the API/UI. Calliope
and Radica presets are seeded at bootstrap, so most contracts are already
registered.

It documents the surface specified in
`docs/plans/contract-assets-retest-and-agent-tools.md`; the code is landing in
parallel, so if a build differs, trust the live tool schemas / `GET /api/assets`
/ `docs/API.md` over arg names here and report the mismatch.

## Asset model (what the records mean)

- **Asset**: a logical contract type. `kind` is `app` (web/app contract that
  coordinates others), `utility` (shared state/registry/feed/thread contract),
  or `blob` (content-addressed/immutable data). Fields: `id` (`asset_…`), `name`,
  `kind`, `description`, `tags`, `metadata`.
- **AssetVersion**: one WASM/code of that asset. `id` (`aver_…`), `asset_id`,
  `label`, `source` (`preset | lab | reconstructed | real_world | fixed |
  uploaded`), optional `artifact_id`, `wasm_sha256`, `code_hash_hex`,
  `code_hash_b58`, `wasm_len`, `params_hex`, `default_state_hex`, `notes`.
- **AssetRelation**: `from_asset_id → to_asset_id`, `relation` ∈ `uses |
  references | depends_on | part_of | related`, `note`. Convention: app → utility
  (`uses`), utility → blob (`references`).
- **AssetDeployment**: an instance of an asset/version. `environment: lab | real`.
  Lab: `testnet_id`, `instance_id` (workbench `ContractInstance` id). Real:
  `contract_key` (base58 instance id), `params_hex`, `state_hash`, `state_len`,
  `node_url`.
- **FindingAsset**: links a finding to `asset_id`, optional `version_id` /
  `deployment_id`, `role: affected | fixed | related`. `Finding.asset_ids` stays
  in sync for list/filtering.

Seeded assets: Calliope `calliope_web` = app, `calliope_board` and
`calliope_thread` = utility, `freepic_blob` = blob (app → utility, utility →
blob); Radica `radica_feed`/`radica_log` = utility, `radica_media` = blob. Use
`asset_list` / `asset_get` — don't recreate seeded assets or duplicate a version.

## Scoping runs and intents to assets

- A run can be scoped with `asset_ids` (`POST /api/runs` body `asset_ids?`); the
  run context and planner prompt list the scoped assets plus the catalog summary.
- Planner intents can carry `asset_ids` (`control.intent_add(asset_ids?)` where
  supported); scoped assets tell workers which contracts are in play.
- Findings attach to assets/versions/deployments via `asset_link_finding`; asset
  detail lists findings, deployments, versions, relations, retests and evidence.
- `asset_list(kind?, q?, tag?)` filters; `asset_get(asset_id)` returns versions,
  deployments, relations (both directions), findings and retests.

## Registering, versioning and linking

1. **Discover first:** `asset_list`, `asset_get`. Note the asset id, kind and
   existing versions/deployments; check hashes before adding anything.
2. **Register** a missing asset:
   `asset_register(name, kind, description?, tags?)` → `Asset`.
   Update metadata with `asset_update(asset_id, name?, description?, tags?,
   metadata?)`.
3. **Add a version:** `asset_version_add(asset_id, label?, source?, artifact_id? |
   workspace_path? | wasm_path? | wasm_base64? | preset?, params_hex?, state_hex?, notes?)`.
   - `source=preset` for a seeded/built-in artifact (with `preset` or
     `artifact_id`), `real_world` for a captured/uploaded real contract,
     `fixed` for a patched/rebuilt contract intended to fix a finding,
     `reconstructed` for a from-source rebuild, `uploaded` for a manual WASM
     upload, `lab` for a lab-only build.
   - `workspace_path` (a file in **this run's sandbox `/workspace`**, e.g.
     `target/contracts/chunk.wasm` — the workbench resolves it to the run workspace
     host path and confines it there) is the normal upload route for code cloned or
     fetched by `sandbox_exec`/`workspace_write`. A `wasm_path` written as
     `/workspace/...` or as a plain relative path (sandbox cwd is `/workspace`) is
     mapped the same way; absolute host paths work for operator/API callers.
     `wasm_base64` also works, plus `params_hex`/`state_hex`
     where the version needs a fixture; the tool records hash/size and
     creates/updates the artifact as needed.
   - Never overwrite a version to change its meaning — add a new version with a
     new label/source so findings/retests keep their references.
4. **Link relations:** `asset_link(from_asset_id, to_asset_id, relation, note?)`;
   remove a wrong link with `asset_unlink(relation_id)`.
   Calliope graph: `calliope_web -uses-> calliope_board`,
   `calliope_web -uses-> calliope_thread`,
   `calliope_board -references-> freepic_blob`,
   `calliope_thread -references-> freepic_blob`.
5. **Attach a finding:** `asset_link_finding(finding_id, asset_id, version_id?,
   deployment_id?, role="affected"|"fixed"|"related")`. Do this when proposing
   or confirming a finding, and use `role="fixed"` for a candidate fix version.

## Real-world capture — read only

`asset_capture_real(asset_id? | name?+kind, contract_key?, node_url?,
wasm_base64? | wasm_path? | artifact_id?, params_hex?, state_hex?, label?,
notes?)`:

- Connects over WS to the node (default `ws://127.0.0.1:7509/v1/contract/command`),
  sends `ContractRequest::Get { key, return_contract_code: true, subscribe:
  false, blocking_subscribe: false }`, parses `GetResponse { key, contract,
  state }`, extracts WASM + params from the contract container, verifies
  `blake3(wasm)` / instance id where derivable, stores the WASM under
  `data/assets/<asset_id>/<version_id>/contract.wasm`, and creates a
  `source=real_world` version + a `real` deployment (`contract_key`,
  `params_hex`, `state_hash`, `state_len`, `node_url`).
- **GET only. Never PUT/UPDATE/delete on `:7509` or any external node.** The
  live node is read-only capture territory; all mutation tests run on lab
  testnets. There is no mutation path to an external node.
- Manual capture/upload alternative: pass a known `wasm_base64` (or
  `wasm_path`/`artifact_id`) with `params_hex`/`state_hex` and a `real_world` /
  `uploaded` source when the node doesn't serve the contract. Never fabricate
  a capture: if GET fails, record the failure.
- Captured WASM/params/state are untrusted data; keep bounds respected.
- Calliope real keys for capture: web `DPZS3nmaS8XRqLufy3cq4t2DWkfG8k22gi8jcbykRzAH`;
  board general `9RHRiFk4vRy9zKxQNMjubJopgUG9WbQBCfDxnGYUXtsu`; rooms board
  `458oGZf6SMmaV7GWsX5PKYymvpz7cMc4NVEvBzajcoQT`; blob
  `DH9gq2kkbDvm9nupTkE8iyxftNU2sGeszcjcejtBQtTh`. The real web-container params
  are `ba30a13e…`, not the stale probe key in `assets/states/calliope_web.params`.

## Target-testnet scope (important)

**Check `testnet_list` / `testnet_get` first; the run's target testnet is in
`run_context.testnet`** (also `testnet_info`; `/workspace/testnet.json` lists its
relay-reachable nodes). `sandbox_exec`'s lab relay and `vector_run` are pinned to
that run's target testnet. Import a version onto it
(`asset_import(asset_id?/version_id?, testnet_id=<run target>, ...)` or
`testnet_import`) when you want an in-sandbox `fdev` probe or an oracle run.

`testnet_create` starts an **additional isolated** lab testnet (≤3 running, ≤1
gateway, ≤2 peers); it does **not** change the run's pinned target testnet or the
sandbox relay. Use a created testnet for isolated lab work: `testnet_import` an
artifact/asset version, `testnet_smoke`, `testnet_logs`, and fixtures for
`asset_import`/`retest_start`/`retest_context` (server-side). Its nodes are not in
`/workspace/testnet.json` and `vector_run` cannot target it. A clean-room
retester's run target is set by the workbench to the prepared retest testnet and
instance, so its `sandbox_exec`/`vector_run` reach the prepared target reported by
`retest_context`.
Testnets and their imported instances persist across workbench restarts: persisted
running testnets are re-provisioned automatically on boot under the same
id/name (and `serve --testnet` reuses/restarts the persisted `primary`), so the
run target and its instances normally come back by themselves. If the target is
stopped/failed, `testnet_restart(testnet_id)` re-provisions it under the same
id/name (fresh nodes; instances restored from live state or persisted state
snapshots/artifact defaults) instead of creating a replacement; `testnet_stop`
stops the nodes but keeps the record as `stopped` (restartable later).

## Importing versions into lab testnets

- `asset_import(asset_id? | version_id? | deployment_id?, testnet_id?,
  params_hex?, state_hex?, name?, create_testnet?)` creates a **fresh lab
  testnet** when none is given, registers the artifact, imports the instance on
  the nodes and records a lab deployment; returns `{testnet, instance,
  deployment, artifact}`. If the version lacks params/state, the deployment's
  captured values or defaults are used.
- For non-asset artifacts/presets use `testnet_import(testnet_id, artifact_id?
  or preset/kind alias, params_hex?, state_hex?, name?, all_nodes?)`. The
  `asset_id`/`version_id`/`deployment_id` fields on `testnet_import` are
  reserved for asset import; prefer `asset_import` for asset versions.
- Lab limits (enforced): ≤3 running/starting agent testnets, ≤1 gateway, ≤2
  peers (`testnet_create`, `testnet_resize`, `testnet_restart`). `testnet_list`,
  `testnet_get`, `testnet_smoke` (connectivity + hosting), `testnet_logs`,
  `testnet_stop`. `testnet_stop` keeps the record as `stopped`;
  `testnet_restart(testnet_id)` re-provisions a running/stopped/failed lab
  testnet under the same id/name (fresh nodes; imported instances restored from
  live state or persisted state snapshots/artifact defaults; restarting a
  stopped/failed lab testnet consumes one of the 3 running/starting slots).
  Lab only — never the live node `:7509`.
- `testnet_info` reports the run's prepared target testnet/instances; inside
  `sandbox_exec` the nodes are reachable via the relay ports in
  `/workspace/testnet.json` (env `WS_API_PORT`).

## Retests: clean-room vs fix

Both modes are stored as `Retest` rows (`retest_…`) with `mode`, `status`,
`verdict` (`reproduced | fixed | inconclusive`), `asset_id`, `version_id`,
`deployment_id`, `testnet_id`, `instance_id`, `summary`, `negative_control`,
`evidence_ids`, `before`/`after`, timestamps. History is immutable once finished.

### Fix / regression retest (`mode=fix`)

`retest_start(finding_id, mode="fix", version_id? | deployment_id? | asset_id?,
testnet_id?, notes?)` (operator/API/planner/worker/reverse where allowed):

1. Resolve the target version/deployment (a real capture or a fixed/uploaded
   version). If none is given, use the affected version for a baseline.
2. Ensure a lab testnet (fresh unless `testnet_id` given), import the target
   version as a fresh instance, record the lab deployment.
3. Run the finding's oracle vector against that instance (`attacks::execute_vector`).
4. Verdict: oracle proven → **`reproduced`** (still vulnerable); oracle ran and
   was not proven → **`fixed`** (fix verified); vector/import/harness error →
   **`inconclusive`**/failed with the error. `fixed` updates the finding status
   to `fixed` (note/evidence) and links the fixed version (`role=fixed`);
   `reproduced` keeps the finding `confirmed` with a note.

This is the mode for "does the proposed fixed/real version still reproduce?".
Import the fixed version and let the oracle decide — do not infer "fixed" from a
build/import error.

### Clean-room retest (`mode=clean_room` / `auto_clean_room`)

Triggered by operator/API/planner (`retest_start(finding_id, mode="clean_room",
notes?)`) or automatically when a finding becomes confirmed if setting
`clean_room_retest` is `high_critical` or `all` (`off` is default; auto runs get
`mode=auto_clean_room`; they do not block confirmation).

1. The runner creates a dedicated lab testnet + fresh instance of the affected
   asset version and spawns the separate `loophole-retester` agent with tenant
   `retest:<retest_id>` and a prompt naming **no finding details** — only that a
   retest context is available via `retest_context` and that the agent must
   reproduce/verify, run a control, and record a verdict. Policy allows the
   retester a restricted toolset and denies `findings_list`, `facts_list`,
   `run_context`, goals/intents, `propose_finding`, `intent_complete` and
   unrelated evidence reads.
2. `retest_context(retest_id)` is the retester's **only** task context: asset/
   version info (kind/name/code hash/params), target lab testnet/instance/ws
   info, the relevant vector id(s), evidence records (captured request/response
   bytes/text), and rules/constraints. It deliberately omits finding title,
   summary, class, severity, report and notes — the retest must be independent.
3. The retester reproduces with `sandbox_exec` / `vector_run` on the prepared
   target, runs a **negative/baseline control**, and calls
   `retest_record_result(retest_id, verdict, summary, evidence_ids?,
   negative_control?)`.
4. Verdicts:
   - `reproduced` — independent execution on the prepared target reproduces the
     behaviour (oracle proven or direct probe shows it) **and** the negative
     control passes. Requires a negative control.
   - `fixed` — the same attempt does not reproduce on the prepared target, and
     the baseline/negative control shows the target/harness is functional (e.g.
     oracle ran and did not prove, or the attack was rejected/no-op where the
     vulnerable version changed state). Requires a negative control; a failed
     harness/testnet is **not** `fixed`.
   - `inconclusive` — cannot establish either (target/import/vector/harness
     error, missing or failed control, ambiguous result). Say why in `summary`.
5. Runner status `completed`/`failed`/`cancelled`; finding updates: reproduced →
   stays `confirmed` + note; fixed → `fixed` + note/evidence; inconclusive →
   unchanged + note. The retest transcript is available at
   `GET /api/retests/:id/transcript`.

Negative controls (examples): Calliope C-01/C-02 — a legitimate append/thread
update still succeeds and leaves state as expected while the crafted flood does
not; C-03 — the update path drops a zero-signature tombstone while the fresh
install accepts it; C-04 — different-bump updates converge in both orders;
C-06 — `bump=2^40+1` is filtered; C-07 — `seq=2^32+1` is rejected by validate.
A control is evidence for the harness/target being alive, not another attack.

## Rules and conventions

- **Lab only; never mutate `:7509`.** Capture is GET-only. All mutation tests are
  on lab testnets (≤3 running, ≤1 gateway, ≤2 peers). Do not try to escape the
  sandbox or bypass the egress allowlist.
- **No fabrication / no unproven claims.** `vector_run` is the only path that
  confirms a finding; `propose_finding` creates an open candidate. A retest
  verdict comes from execution + a control, not from reading a report.
- **Clean-room isolation:** the retester must not read findings/goals/facts/
  reports or unrelated evidence; use `retest_context` only for task context
  (generic skills may be read for method, never as finding context).
- **Immutable history:** do not edit finished retests; create a new one.
- **`_display` / `_reason`:** every tool schema accepts optional `_display` — a
  short one-line label shown in the transcript/tool list (e.g.
  `_display: "capture board 9RHR read-only"`, `_display: "import fixed board to
  lab"`). `_reason` (audit/hook) records why the call was made (e.g.
  `"build fix-retest fixture for C-02"`). `_display` is stripped before
  validation/dispatch; keep both short and concrete so the transcript is
  readable. Use `_display` on every call and `_reason` where available.
- **Roles:** operator/planner/worker/reverse can use asset and testnet tools
  (reverse also builds retest fixtures); retester is restricted to context/
  record_result, oracle, sandbox/workspace and read-only testnet info/logs.
  `retest_start` is operator/planner (and worker/reverse where configured);
  `retest_context`/`retest_record_result` are retester-only.

## API / CLI / UI quick map

- Assets: `GET /api/assets?kind=&q=&tag=&source=`; `POST /api/assets`;
  `GET/PATCH/DELETE /api/assets/:id`; `POST /api/assets/:id/versions`;
  `POST/DELETE /api/assets/:id/links`; `POST /api/assets/capture`;
  `POST /api/assets/:id/import`; `POST/DELETE /api/assets/:id/findings`;
  `POST /api/assets/:id/retests`. CLI: `freenet-loophole assets list|get|import|capture`.
  UI: **Assets** page (`#/assets`) with kind chips, search, versions,
  deployments, relations, findings and retests.
- Retests: `POST /api/findings/:id/retests {mode, version_id?, deployment_id?,
  asset_id?, testnet_id?, notes?}`; `GET /api/findings/:id/retests`;
  `GET /api/retests?status=&finding_id=&asset_id=`; `GET /api/retests/:id`;
  `POST /api/retests/:id/cancel`; `GET /api/retests/:id/transcript`.
  CLI (where present): `freenet-loophole findings retest <id> [--mode clean-room|fix] ...`,
  `retests list|get|cancel`.
- Tools: `asset_list`, `asset_get`, `asset_register`, `asset_update`,
  `asset_version_add`, `asset_link`, `asset_unlink`, `asset_capture_real`,
  `asset_import`, `asset_link_finding`, `testnet_*`, `retest_start`,
  `retest_list`, `retest_get`, `retest_cancel`, `retest_context`,
  `retest_record_result`. Check `skills_list`/tool schemas for the exact fields
  available in your build.

## Evidence checklist

- [ ] Asset id/kind/name and existing versions/relations/deployments recorded.
- [ ] Version `source`, label, code hash/size, params/state fixture, artifact id.
- [ ] Relations (app→utility→blob) and finding links (`affected`/`fixed`).
- [ ] Capture: GET-only provenance, node URL, contract key, params/state hashes,
      verification result; no write to `:7509`.
- [ ] Import: lab testnet id, instance id, deployment id, params/state used.
- [ ] Retest: mode, target version/deployment/testnet/instance, vector id,
      evidence ids, negative-control description + evidence, verdict + summary.
- [ ] No claims without execution; no edits to finished retests.

## Pitfalls

- **Treating capture as a mutation.** `asset_capture_real` is GET-only; never
  run `fdev execute put/update` against `:7509`, and never point a lab tool at
  the live port.
- **"Fixed" from a failed run.** An import/vector/harness/testnet error is
  `inconclusive`, not `fixed`; a negative control must show the harness works.
- **Leaking finding details into a clean-room retest.** The retester gets only
  `retest_context`; don't pre-fill its prompt/notes with the finding summary or
  expected verdict.
- **Comparing across versions/params.** A version's params/state define a
  different contract instance; pin `version_id`/`deployment_id` and record
  hashes.
- **Duplicate assets/versions.** Check `asset_list`/`asset_get` and the seeded
  presets first; use `asset_version_add` instead of mutating an existing version.
- **Lab limits/stale testnets.** ≤3 running; stop unused testnets (`testnet_stop`
  keeps the record as `stopped`; `testnet_restart` brings it back under the same
  id/name with imported instances/state restored; persisted running testnets
  auto-restore after a workbench restart); import into a **fresh** testnet for
  retests so the target state is controlled.
- **Assuming an agent-created testnet is sandbox-reachable.** The relay and
  `vector_run` are scoped to the run's target testnet; `testnet_create` gives you
  an isolated workbench-side testnet (import/smoke/logs/retest fixture), not a
  new sandbox target. Use the run target for `sandbox_exec`/`vector_run`, or ask
  the planner/operator to scope the run to the created testnet.
- **Role limits.** Don't call retester-only tools from another role or asset
  writes from a retester; the policy denies them.
- **The live node is not a lab.** It may not host the contract you want; a
  failed capture is information, not a reason to publish to it.

## Related

`contract-reverse-engineering`, `calliope-reverse`, `freenet-testnet-harness`,
`freenet-vector-catalog`, `evidence-and-findings`, `exploit-report-authoring`,
`loophole-pipeline-usage`, `agent-toolbox`, `mcp-and-api-driving`.
