# Plan: contract assets, retests, reverse worker, testnet/crate tools and readable transcripts

Status: **implemented** (decisions locked 2026-12-26; verification/E2E in progress — see
[§11 Implementation status](#11-implementation-status-2026-12-26)). Builds on
[`autonomous-agent-runs.md`](autonomous-agent-runs.md) (subagent-net runtime, bwrap/Nix sandbox, MCP
bridges, goals/intents/facts/findings). This document is the contract for the stages below.


## 0. Locked decisions (user, 2026-12-26)

1. **Assets** are **contract-type** entities (`kind = app | utility | blob`) with separate
   **versions** (lab preset / real-world capture / fixed / reconstructed / uploaded), typed
   **relations** (app → uses → utility → references → blob, version_of, related), **deployments**
   (lab `ContractInstance` or real-world contract key/instance + params/state), and links to
   findings, intents/goals, evidence and retests. Existing presets are seeded:
   Calliope `web_container` = app; `calliope_board`, `calliope_thread` = utility;
   `freepic_blob` = blob. Radica `radica_feed`, `radica_log` = utility; `radica_media` = blob
   (no app contract in repo assets).
2. **Real-world contracts**: capture read-only from a Freenet node (`ws://127.0.0.1:7509` default,
   or any node URL given) via WS `Get{return_contract_code:true}` — **never mutate** — **and**
   manual upload of WASM + params + state. A captured/uploaded real or fixed version can be
   imported into a lab testnet and retested: oracle no longer reproduces ⇒ fix verified; still
   reproduces ⇒ still vulnerable.
3. **Retests**: *both* (a) ArTeX-style clean-room finding retest (separate restricted
   `loophole-retester` agent, evidence/context only — no finding title/summary/class/severity/report,
   negative control required, verdicts `reproduced | fixed | inconclusive`, history) and
   (b) fix/regression retest of a finding against a chosen asset version/real-world contract
   imported into a lab testnet (oracle rerun).
4. **Retest triggers**: operator/API + planner/agent tool; plus optional automatic clean-room retest
   for high/critical confirmed findings via setting `clean_room_retest` (`off` default |
   `high_critical` | `all`), like ArTeX's opt-in clean-room.
5. **Agent testnet tools**: planner + reverse/retester/worker agents get lab testnet management via
   tools, **free (no approval)** inside lab limits: max 3 running testnets, gateways ≤ 1, peers ≤ 2;
   only lab testnets; live node 7509 is never mutated (read-only capture only).
6. **Reverse worker**: new agent type `loophole-reverse` / mixture `reverse` (planner spawns both
   `worker` and `reverse`), with reverse prompt + tools (skills, sandbox, crate source, Freenet
   source, testnets, assets, vector_run, facts/findings/evidence). Calliope reverse material is
   packaged as a skill bundle with **reference resources** (reconstructed board/thread/web-container/
   freepic-blob Rust sources, FINDINGS, analysis notes, fixture map, attack primitives), readable via
   `skills_list`/`skills_read` + `skill_resource`.
7. **crates.io source fetch**: workbench tool `fetch_crate_source(crate, version?)` downloads from
   crates.io/static.crates.io (checksum verified against the crates.io API), extracts to shared
   `data/crate-cache/<name>-<version>`, mounted **read-only at `/crate-src`** in every tool sandbox;
   returns `/crate-src/<name>-<version>`; any crate allowed; optional exact version. Plus a
   `rust-crate-sources` skill with common contract crates (freenet-stdlib 0.8.5, ciborium 0.2,
   ed25519-dalek 2, blake3, serde, byteorder, …).
8. **Readable transcript/tools**: Transcript tab rebuilt from the real agent conversation (hub
   `messages`: user/assistant/tool): assistant/reasoning text rendered as Markdown; each tool call
   collapsed to one line showing `_display` (else `_reason`, else tool name) + status, expanding to
   formatted input args and output; raw event log kept as a secondary toggle. Add optional
   `_display` argument to **every** tool schema (stripped before handlers; recorded with the call),
   shown alongside existing `_reason` (subagent-net `call_reasons`); tool-call cards also expose a
   short result excerpt.

## 1. Agent testnet tools

Role: `control` + `tools` (new specs in `src/agent_mcp/tools.rs`; policy in `src/subnet/policy.rs`).

| Tool | args | behaviour |
| --- | --- | --- |
| `testnet_list` | — | list lab testnets (`id,name,status,gateways,peers,nodes[],created_at`) |
| `testnet_get` | `testnet_id` | one testnet + node/instance summary |
| `testnet_create` | `name?`, `gateways?=1` (≤1), `peers?=2` (≤2) | start a lab testnet; **limits**: ≤3 running agent-created testnets; reject > limits; never live 7509 |
| `testnet_stop` | `testnet_id` | stop a lab testnet (other agent's or planner's; not live) |
| `testnet_resize` | `testnet_id`, `peers?`, `gateways?` | resize within limits |
| `testnet_restart` | `testnet_id` | re-provision under the same id/name; restores instances from live/persisted state; active-run/oversize refused |
| `testnet_smoke` | `testnet_id` | run workbench smoke test |
| `testnet_logs` | `testnet_id`, `node?=0`, `lines?=120` | node log excerpt |
| `testnet_import` | `testnet_id`, `artifact_id?`, `asset_id?`, `version_id?`, `deployment_id?`, `params_hex?`, `state_hex?`, `name?`, `all_nodes?=true` | import a contract version (existing artifact/preset or asset version) to lab nodes; records `AssetDeployment(env=lab)` |

Creation limits are enforced in the tool handler (not policy) so the error explains the cap; policy
denies `testnet_*` for `goals` and for `retester` only allows list/get/smoke/logs (retester uses its
prepared testnet; no create/stop needed unless retest runner handles it). No approval needed for
allowed testnet ops (Q5).

## 2. Reverse worker and Calliope skills

- Agents: `loophole-reverse` (mixture `reverse`), `loophole-retester` (mixture `retester`); planner
  `spawns = ["worker", "reverse"]`. Both `isolated = true`, hooks `loophole-policy`, `call_reasons =
  true`, `grep_results = 16000`, `compact`. Budgets: `agent_reverse_token_budget` (default 3M),
  `agent_retester_token_budget` (default 2M), both user-settable/unlimited in Settings.
- Prompts: `prompts/agent/reverse.md`, `prompts/agent/retester.md`; HCL embeds them (PromptSet gains
  `reverse`/`retester`; hash covers them).
- Skills loader: each skill dir may contain extra reference files (e.g. `resources/*`); `SkillInfo`
  gains `resources: Vec<SkillResource {path, size, kind}>`; `skills_read(skill_id, resource?)` /
  `GET /api/skills/:id?resource=` / MCP tool `skill_resource(skill_id, path)` serve them (bounded
  text; binary -> base64); skill resources are not executed.
- Calliope reverse skill bundle (from `research/calliope/FINDINGS.md`, `reconstructed/calliope-*`,
  `research/calliope/{keys,scripts,evidence}`, `analysis/{CONTEXT,PARITY,lead-probes}.md`,
  `assets/contracts/*.wasm`): `calliope-reverse` index/method + `resources/` with reconstructed
  sources, findings, analysis, fixture/evidence map, attack primitives; plus `contract-reverse-
  engineering` (generic method: WASM inspect, reconstructed Rust, crate sources, state layout,
  update/validate auth, oracle mapping, asset registration) and `rust-crate-sources` skill.
- Reverse worker prompt: reconstruct/read contract source, map WASM/state, use crates/Freenet
  source, register/version/link assets (app/utility/blob), write facts/evidence, propose findings,
  build retest fixtures; never claims oracle confirmation.
- Retester prompt: clean-room rules — use only `retest_context` (evidence/contract/vector/testnet),
  do not read run findings/goals/facts/reports, reproduce with `sandbox_exec`/`vector_run`, run a
  negative/baseline control, record `retest_record_result(verdict, summary, evidence_ids,
  negative_control)`; no claims without execution.

## 3. crates.io source fetch

- Config: `crate_cache_dir` (`LOOPHOLE_CRATE_CACHE`, default `data/crate-cache`).
- New module `src/crates.rs`: `fetch_crate_source(state, name, version?) -> CrateSourceInfo`:
  resolve version via `https://crates.io/api/v1/crates/<name>` (or given exact/`=x.y.z`); verify
  `checksum` (sha256) from the API; download
  `https://static.crates.io/crates/<name>/<name>-<version>.crate`; extract safely (tar.gz, no
  traversal/links outside) to `<cache>/<name>-<version>/`; write `SOURCE.json` (name, version,
  sha256, url, VCS/commit, fetched_at). Idempotent; cache hit returns existing. `crate_source_list`
  lists cached crates.
- Sandbox: `SandboxSpec.crate_src: Option<PathBuf>`; bwrap `--ro-bind <cache> /crate-src` when
  present (even empty dir), env `CRATE_SRC=/crate-src`; available to all tool sandboxes.
- Tools: `fetch_crate_source(crate, version?)`, `crate_source_list()` in both roles (policy allows;
  idempotent `fetch_crate_source`). Skill `rust-crate-sources` documents common deps/versions and
  recipes (`rg`, `cat`, comparing pinned 0.8.5 vs latest).

## 4. Readable transcript, tool calls, `_display`/`_reason`

- Every tool schema gets optional `_display` (`string`: short one-line label shown in the transcript
  and tool list) via the tool registry; handlers strip it before validation/dispatch.
- `ToolCall` gains `display: Option<String>`, `result_excerpt: Option<String>` (first ~2 KiB of
  stdout/stderr or result content), plus existing args/digest/evidence/sandbox. `_reason` is
  stripped by subagent-net before MCP and lives in the hub transcript tool_call arguments and the
  policy hook `reason`; the Transcript tab shows both `_display` and `_reason`.
- Transcript tab (frontend): for each agent fetch the hub transcript (`GET
  /api/runs/:id/agents/:agent_id/transcript`, already proxied) and render messages in order:
  - `user`: prompt bubble (collapsed if long);
  - `assistant`: Markdown-rendered content (`renderMarkdown`), optional collapsible reasoning;
    tool_calls are **collapsed** cards whose one-line summary is `_display` ?? `_reason` ?? tool
    name, plus status/result state; expanding shows formatted input args and the paired tool result
    output (Markdown when it looks like text/Markdown, pretty JSON otherwise; bounded with "view
    evidence" link);
  - `tool`: paired to its call; standalone results still collapsed.
  - Live refresh while running; raw event log (current `agent_events` view) behind a toggle
    "Events / Conversation" (default Conversation).
- Tool calls tab: summary line shows `_display`/`_reason` when available; expanding shows args,
  sandbox metadata, error and `result_excerpt` (collapsed); evidence links stay. `_display` in
  report tool-call appendix and workbench SSE tool events.
- Markdown rendering uses the existing safe `renderMarkdown` (no raw HTML injection).

## 5. Contract-centric asset system

### 5.1 Model (workbench DB)

```rust
enum AssetKind { App, Utility, Blob }               // serde snake_case: app | utility | blob
struct Asset { id ("asset_…"), name, kind, description, tags: Vec<String>, metadata: Value,
               created_at, updated_at }
struct AssetVersion { id ("aver_…"), asset_id, label, source,   // preset|lab|reconstructed|real_world|fixed|uploaded
                      artifact_id: Option<String>, wasm_sha256, code_hash_hex, code_hash_b58, wasm_len,
                      params_hex: Option<String>, default_state_hex: Option<String>,
                      notes, metadata: Value, created_at }
struct AssetRelation { id ("arel_…"), from_asset_id, to_asset_id,
                       relation: "uses"|"references"|"depends_on"|"part_of"|"related", note, created_at }
struct AssetDeployment { id ("adep_…"), asset_id, version_id: Option<String>,
                         environment: "lab"|"real",
                         testnet_id: Option<String>, instance_id: Option<String>,   // lab ContractInstance.id
                         contract_key: Option<String>, params_hex: Option<String>,  // real contract key (b58 instance id)
                         state_hash: Option<String>, state_len: Option<usize>,
                         node_url: Option<String>, notes, created_at }
struct FindingAsset { finding_id, asset_id, version_id: Option<String>,
                      deployment_id: Option<String>, role: "affected"|"fixed"|"related", created_at }
```

- `Finding.asset_ids: Vec<String>` kept in sync with `finding_assets` (for list/detail/filtering).
- `Run.asset_ids: Vec<String>` (scope; optional on `POST /api/runs`) and `Intent.asset_ids:
  Vec<String>` (planner scopes intents; `control.intent_add(asset_ids?)`). Run context/planner
  prompt lists scoped assets (+ the catalog summary).
- Existing presets seeded as assets/versions at bootstrap: Calliope (web_container app; board/thread
  utility; freepic blob) with relations app→utility, utility→blob; Radica (feed/log utility, media
  blob). Seed idempotently by stable asset ids/names.
- Real-world capture creates `AssetVersion(source=real_world)` + `AssetDeployment(environment=real,
  contract_key, params_hex, state_hash/state_len, node_url)`; manual upload creates
  `AssetVersion(source=uploaded|fixed)` + real deployment as applicable.
- Findings attach to asset/version/deployment (`finding_assets`); evidence already linked to
  finding; retests reference asset/version/deployment.

### 5.2 DB tables

`assets`, `asset_versions(asset_id)`, `asset_relations(from,to)`, `asset_deployments(asset_id)`,
`finding_assets(finding_id, asset_id)`, `retests` (below). JSON-blob style as existing tables (data
column + indexed id/run/finding/asset columns).

### 5.3 Operations / API / tools

API routes (new `src/assets/http.rs` or merged router; operator + agents):
- `GET /api/assets?kind=&q=&tag=&source=` → assets with counts (versions, deployments, findings,
  retests) + relations.
- `POST /api/assets` `{name, kind, description?, tags?, metadata?}` → Asset.
- `GET /api/assets/:id` → asset + versions + deployments + relations (both directions) + findings +
  retests + evidence summary.
- `PATCH /api/assets/:id` `{name?, description?, tags?, metadata?}`.
- `DELETE /api/assets/:id` (refuse if deployments/findings linked unless `?force=1`).
- `POST /api/assets/:id/versions` `{label?, source?, artifact_id?|wasm_path?|wasm_base64?|preset?,
  params_hex?, state_hex?, notes?}` → AssetVersion (creates/updates artifact as needed).
- `POST /api/assets/:id/links` `{to_asset_id, relation, note?}`; `DELETE /api/assets/:id/links/:rel_id`.
- `POST /api/assets/capture` `{asset_id?|name?+kind, contract_key?, node_url?, wasm_base64?|wasm_path?|
  artifact_id?, params_hex?, state_hex?, label?, notes?}` → capture real-world (read-only WS Get or
  manual); creates version + real deployment.
- `POST /api/assets/:id/import` `{version_id?, deployment_id?, testnet_id?, params_hex?, state_hex?,
  name?, create_testnet?}` → import to lab testnet (creates a fresh lab testnet when none given),
  registers artifact, imports instance, records lab deployment; returns `{testnet, instance,
  deployment, artifact}`.
- `POST /api/assets/:id/findings` `{finding_id, version_id?, deployment_id?, role?}` /
  `DELETE ...`; `GET /api/assets/:id/findings`.
- `POST /api/assets/:id/retests` (delegates to retest API below).

MCP tools (role `control`/`tools`; policy as above):
`asset_list(kind?, q?, tag?)`, `asset_get(asset_id)`, `asset_register(name, kind, description?,
tags?)`, `asset_update(asset_id, ...)`, `asset_version_add(asset_id, label?, source?, artifact_id?,
wasm_path?, wasm_base64?, preset?, params_hex?, state_hex?, notes?)`, `asset_link(from_asset_id,
to_asset_id, relation, note?)`, `asset_unlink(relation_id)`, `asset_capture_real(asset_id?|name?+kind,
contract_key?, node_url?, wasm_base64?|wasm_path?|artifact_id?, params_hex?, state_hex?, label?,
notes?)`, `asset_import(asset_id?|version_id?|deployment_id?, testnet_id?, params_hex?, state_hex?,
name?, create_testnet?)`, `asset_link_finding(finding_id, asset_id, version_id?, deployment_id?,
role?)`. Read-only tools idempotent.

Real-world capture (`src/assets/capture.rs`): connect WS to `node_url` (default
`ws://127.0.0.1:7509/v1/contract/command`), send `ContractRequest::Get { key, return_contract_code:
true, subscribe: false, blocking_subscribe: false }`, parse `GetResponse { key, contract, state }`;
extract WASM + params from the contract container; verify `blake3(wasm)`/instance id against the key
when derivable; store WASM under `data/assets/<asset_id>/<version_id>/contract.wasm`; create
version + real deployment. **GET only; never PUT/UPDATE on the live node.**

Import to testnet: ensure artifact (register with wasm path/preset + code hash + params/state),
call `freenet::import_instance`, record lab `AssetDeployment`. If version's params/state missing,
use deployment's captured values or defaults.

### 5.4 UI

- New **Assets** page (`#/assets`, nav "Assets"): kind chips (app/utility/blob), search, cards/table
  with version/deployment/finding/retest counts; asset detail (`#/assets/:id`): description,
  relations (app→utility→blob), versions table (source/commit/hash/actions: import to testnet,
  capture real, retest), deployments (lab instances + real contract keys), findings, retests;
  buttons: register asset, add version/upload, capture real, link relation, import to testnet.
- Run form/goal: optional asset scope picker; run detail Overview shows scoped assets; findings show
  linked assets; graph has asset nodes/edges; finding detail has Retests section; retest views.
- API/CLI: `freenet-loophole assets list|get|import|capture`; `findings retest ...`; `retests list|get`
  (or `run`? — see CLI).

## 6. Retest system

### 6.1 Model

```rust
enum RetestMode { CleanRoom, Fix, AutoCleanRoom }       // clean_room | fix | auto_clean_room
enum RetestStatus { Pending, Running, Completed, Failed, Cancelled }
struct Retest {
  id ("retest_…"), finding_id, mode, status, verdict: Option<String>, // reproduced|fixed|inconclusive
  asset_id: Option<String>, version_id: Option<String>, deployment_id: Option<String>,
  testnet_id: Option<String>, instance_id: Option<String>,
  agent_id: Option<String>, run_id: Option<String>,       // clean-room agent / oracle run
  summary, notes, negative_control: Option<String>, evidence_ids: Vec<String>,
  before: Value, after: Value, error: Option<String>, created_by: Option<String>,
  created_at, started_at, finished_at
}
```
Setting `clean_room_retest`: `off` (default) | `high_critical` | `all`. Auto runs are created when a
finding becomes confirmed (via `attacks::finalize` / `vector_run` handler / confirmed finding API),
tagged `mode=auto_clean_room`; they do not block the finding from being `confirmed` but record the
clean-room verdict and update finding status if `fixed` (and note/evidence otherwise). History is
immutable once finished.

### 6.2 Fix/regression retest (`mode=fix`)

`retest_start(finding_id, mode="fix", version_id?|deployment_id?|asset_id?, testnet_id?, notes?)`:
1. Resolve target version/deployment (real-world capture or fixed/uploaded version). If none given,
   use the finding's vector's default/affected version (baseline reproduction) when available.
2. Ensure a lab testnet (fresh unless `testnet_id` given), import the target version as an instance
   (params/state from version/deployment; fresh instance), record lab deployment if new.
3. Run the finding's oracle vector against that instance (`attacks::execute_vector` with
   `AttackContext { testnet_id, instance_id, ... }`) — or `run_single_vector` with the instance.
4. Verdict: oracle proven (finding created) ⇒ `reproduced` (still vulnerable); oracle ran and was
   not proven ⇒ `fixed` (fix verified); vector/import error ⇒ `inconclusive`/`failed` with error.
   Store before (finding snapshot) + after (oracle run id, confirmed findings, evidence, state
   hashes), summary, evidence ids. Update finding: `fixed` verdict ⇒ `FindingStatus::Fixed` with
   note/evidence; `reproduced` ⇒ stays `Confirmed` (note); link fixed version to the finding
   (`finding_assets role=fixed`) when relevant.

### 6.3 Clean-room retest (`mode=clean_room` / `auto_clean_room`)

`retest_start(finding_id, mode="clean_room", notes?)`:
1. Create retest row; prepare a dedicated lab testnet + fresh instance of the affected asset version
   (or use the finding's run testnet/instance if still alive? prefer fresh lab testnet + imported
   affected version so clean-room is independent; record testnet/instance).
2. Spawn `loophole-retester` agent via the subagent-net sidecar with `tenant = "retest:<retest_id>"`
   and a prompt that names **no finding details**: only "a retest context is available via
   `retest_context`; reproduce/verify, run a control, record your verdict with
   `retest_record_result`". The agent uses tools through the existing `/api/agent/tool` for the
   `tools` role; caller resolution maps `retest:<id>` tenants to the retest (auto-register the
   `SubnetAgent` row role=`retester`, type `loophole-retester`); policy allows the retester a
   restricted toolset and denies `findings_list`, `facts_list`, `run_context`, goals/intents,
   `propose_finding`, `intent_complete`, `evidence_read` of unrelated evidence? (context returns its
   evidence; evidence_read allowed for ids in context only would need handler check; v1 allows
   evidence_read since ids come from context, or denies and embeds evidence in context — choose:
   `retest_context` returns evidence metadata+content, policy denies `evidence_read` for retester).
3. `retest_context` (retester-only) returns: asset/version info (kind/name/code hash/params), target
   testnet/instance/ws info, vector id(s) relevant (from the finding), evidence records (captured
   request/response bytes/text; no finding title/summary/class/severity/report/notes), constraints
   (lab-only, no live node, negative control required, verdict rules).
4. Retester runs `vector_run` (or `sandbox_exec`) against the prepared instance/testnet, runs a
   negative/baseline control, records `retest_record_result(retest_id, verdict, summary,
   evidence_ids, negative_control)`. Negative control is required for `reproduced`/`fixed`.
5. Runner polls the retest row/agent (hub list_agents + transcript/poll), timeout ~10 min, cancels
   the agent tree on completion/timeout, updates the retest (`completed`/`failed`/`cancelled`) and
   finding (reproduced → stays `confirmed` + note; fixed → `fixed` + note/evidence; inconclusive →
   unchanged + note). History listed on finding/asset/retest API/UI.

### 6.4 API/CLI/UI/tools

- API: `POST /api/findings/:id/retests {mode, version_id?, deployment_id?, asset_id?, testnet_id?,
  notes?}` → Retest (202 accepted/created or 200 existing active); `GET
  /api/findings/:id/retests`; `GET /api/retests?status=&finding_id=&asset_id=`; `GET
  /api/retests/:id`; `POST /api/retests/:id/cancel`. Also `GET
  /api/retests/:id/transcript` (retester agent transcript).
- MCP tools: `retest_start(finding_id, mode, version_id?, deployment_id?, asset_id?, testnet_id?,
  notes?)`, `retest_list(finding_id?|asset_id?)`, `retest_get(retest_id)`, `retest_cancel(retest_id)`,
  `retest_context(retest_id)`, `retest_record_result(retest_id, verdict, summary, evidence_ids?,
  negative_control?)` (retester-only). `retest_start` allowed planner/worker/reverse (and operator).
- UI: finding detail "Retests" panel (list + Clean-room retest + Fix retest modal: pick asset version
  / real deployment / testnet, notes; status polling; transcript link); assets page shows retests;
  retest verdict badges (`reproduced`/`fixed`/`inconclusive`).
- CLI: `findings retest <finding_id> [--mode clean-room|fix] [--version ID|--deployment ID]
  [--testnet ID] [--notes …]`; `retests list|get|cancel` (optional).

## 7. Security / policy

- Live node 7509: **read-only capture only** (`Get`); never PUT/UPDATE/delete; workbench testnets are
  lab-only; agent-created testnets limited (≤3 running, 1 gateway, ≤2 peers); policy blocks live
  mutation attempt (node_url not 7509 target mutation; there is no mutation path to external nodes).
- Captured WASM/params/state are untrusted data; bounds on sizes; checksum verification; extraction
  path safety; no secrets.
- Clean-room retester: restricted toolset + context; cannot read finding report/title/summary;
  negative control required; verdicts recorded with evidence.
- Asset/retest tools validate run/asset/finding ownership and role; `_display` stripped/truncated;
  markdown rendering sanitized by `renderMarkdown` (no raw HTML).
- All artefacts (captures, crate cache, assets) stay under the workbench data dir; no host paths
  leaked to sandbox except `/crate-src`, `/freenet-src` (ro).

## 8. Tests & verification

- Unit/integration: testnet tool limits + create/stop/resize/import (mock agent, real lab testnet
  when available); crate fetch (checksum, extraction, cache hit, error paths; live crates.io smoke
  optional); `_display` schema/stripping/tool_calls/result_excerpt; asset CRUD/relations/versions/
  find links/seed + capture (read-only WS against a lab node; manual upload) + import to testnet;
  retest fix (vector run on imported version, verdicts), clean-room context (no forbidden fields),
  verdict rules/negative control, auto clean-room setting, history/immutability; skills resources +
  Calliope bundle; reverse/retester agent HCL acceptance (real subnet binary) + prompts.
- UI: Playwright screenshots — transcript markdown + collapsed tool call expand, tool calls tab
  display/result_excerpt, Assets page, finding retests, run scoped assets.
- Live E2E: real DeepSeek run with a reverse worker + assets in scope; retest a confirmed finding
  (clean-room) and a fix retest against a captured/uploaded real or fixed version; verify reports.
- Docs: `docs/API.md`, `README.md`, `docs/ARCHITECTURE.md`, `docs/UI.md`, `docs/SKILLS.md`,
  `docs/plans/automated-agent-runs.md` progress + this plan, `agent-toolbox` skill updates.

## 9. Stages

1. **Foundation + tools/readability**: `_display`/`result_excerpt` + tool schema injection; skills
   resource loading; testnet agent tools; crates.io fetch + `/crate-src` mount; reverse/retester agent
   types + prompts + budgets + HCL; policy updates; transcripts UI (parallel).
2. **Assets**: model/DB, presets seed, capture (read-only WS + manual), import to testnet,
   API/MCP/CLI/UI, run/intent asset scope, finding links, graph; tests.
3. **Retests**: model/DB, fix retest, clean-room retester runner + context/verdict tools, auto
   setting, API/MCP/CLI/UI; tests.
4. **Reverse worker + Calliope skills** (parallel, content): skill bundle + prompts; wire into HCL;
   validate real subagent-net accepts the cluster; live E2E with a reverse intent + asset scope.
5. **Final**: docs/screenshots/reports, full tests, clean live restart, commit per stage.

## 10. Open items / implementation notes

- Clean-room retester caller resolution is the main integration point: map tenant `retest:<id>` in
  `/api/agent/tool` (m1b's `http.rs`), auto-register `subnet_agents` role `retester`; policy allows
  only the restricted toolset; `retest_context`/`retest_record_result` are in the `tools` registry
  but policy-gated to role `retester`.
- Auto clean-room triggers: central helper `retest::maybe_auto_clean_room(state, finding)` invoked
  where findings become confirmed (`attacks::finalize`, `agent_mcp::tools` vector_run path, manual
  finding create); setting `clean_room_retest`.
- Reverse/retester budget settings: `agent_reverse_token_budget` (3M), `agent_retester_token_budget`
  (2M), both `unlimited`/`0` supported, in Settings/API/UI and HCL.
- Asset/retest/UI file ownership during implementation: disjoint modules (`src/assets/**`,
  `src/retest/**`, `web/**` UI workstreams) with lead owning shared `model/db/hcl/server/policy`.

## 11. Implementation status (2026-12-26)

All five stages are implemented in the single crate; the verification report is
[`docs/reports/assets-retests-e2e-report.md`](../reports/assets-retests-e2e-report.md).

| Stage | Status | Where |
| --- | --- | --- |
| 1. Foundation + tools/readability | done | `src/model.rs` (`_display`/`result_excerpt`, skill resources), `src/crates.rs`, `src/sandbox/**` (`/crate-src`), `src/agent_mcp/**` (testnet + crate + `skill_resource` tools, `_display` injection/strip, excerpts), `src/subnet/{hcl,policy,supervisor,client}.rs` (reverse/retester agents + budgets + policy + prompts), `src/skills.rs` resources API, `web/**` transcript |
| 2. Assets | done | `src/assets/**` (store/capture/http/tools/tests), `src/freenet/ws.rs` (`get_contract_with_code`, GET only), DB tables in `src/db.rs`, boot seeding in `src/main.rs`, router merge + finding enrichment in `src/server/mod.rs`, run/intent scope (`Run.asset_ids`, `Intent.asset_ids`), finding links, graph projection, CLI `assets`, UI Assets page + detail |
| 3. Retests | done | `src/retest/**` (runner/tools/http/tests), DB `retests`, policy `AgentRole::Retester` + restricted allowlist, MCP caller resolution for `retest:<id>`, auto clean-room triggers, CLI `findings retest` + `retests`, UI finding Retests panel + transcript modal |
| 4. Reverse worker + Calliope skills | done | `prompts/agent/{reverse,retester}.md`, `skills/calliope-reverse/**` (117 resources), `contract-reverse-engineering`, `rust-crate-sources`, `contract-assets-and-retests`, `docs/SKILLS.md` (30 skills), HCL mixtures `reverse`/`retester` |
| 5. Final | done | `docs/API.md`, `README.md`, `docs/ARCHITECTURE.md`, `docs/UI.md`, `docs/SKILLS.md`, [`docs/reports/assets-retests-e2e-report.md`](../reports/assets-retests-e2e-report.md) + fixtures + screenshots, full test suite (206 tests: 196 passed / 10 ignored), live data backup + clean restart, live assets/retests E2E, live autonomous reverse-worker runs (`run_bbaaafc910af` goal proven, `run_f2c5c4f0d469` completed), commits + push; final full clean start: entire `data/` (161 MB, all runs/findings/assets/retests/evidence/subnet/testnets) moved to `freenet-loophole-data-backup-full-20261226-192738`, service restarted from an empty data dir |

### Deviations / decisions made during implementation

- **Auto clean-room trigger point.** The plan suggested calling
  `retest::maybe_auto_clean_room` from `attacks::finalize`. The retest runner itself executes
  oracle vectors through `attacks::execute_vector`, so awaiting the retest module from `finalize`
  makes the oracle future recursive and non-`Send` (Rust cannot prove the future type cycle). The
  trigger therefore lives in:
  - `src/pipeline/engine.rs` after a vector run records a confirmed finding (covers Attack-lab
    vector runs, deterministic/LLM pipeline runs and agent `vector_run` oracle runs);
  - `handle_vector_run` after `attach_oracle_confirmed_findings` copies findings into an
    autonomous run (the `maybe_auto_clean_room` dedupe reuses the oracle finding's active retest by
    `(vector_id, instance_id)` / `oracle_finding_id`);
  - `POST /api/findings` and `PATCH /api/findings/:id` when a finding becomes confirmed.
  Fix-retest oracle runs pass `run_id = None` and never trigger auto retests.
- **Sandbox relay scope (decision (b)).** Agent-created lab testnets do not change the run's pinned
  target testnet or the sandbox relay: `sandbox_exec` (`network=lab`) and `vector_run` use the run
  target (`run_context.testnet`, `/workspace/testnet.json`); `testnet_create` is for isolated lab
  work (`testnet_import`/`asset_import`, `testnet_smoke`, `testnet_logs`, retest fixtures). The
  clean-room retester's synthetic run targets the prepared retest testnet/instance, so its
  `vector_run`/`sandbox_exec` reach the prepared target. Documented in the skills/prompts and the
  `testnet_create` tool description.
- **Reference "fixed" version for the E2E.** To exercise a `fixed` verdict end to end, the
  reconstruction of `calliope_thread` was patched with an eviction guard (reject updates that
  would evict pre-existing posts through the 300-post cap) and built to wasm; the patch is checked
  in at [`docs/reports/fixtures/calliope-thread-fix.patch`](../reports/fixtures/calliope-thread-fix.patch)
  and used by `scripts/e2e-assets-retests.sh`.
- **`_display`/`_reason` in policy digests.** `policy::args_digest` strips `_display` so hook
  digests match workbench `ToolCall.args_digest` (effective args); `redact_args` drops `_display`.
- **Reverse workers hold intents.** The planner can assign intents to `reverse` agents like to
  `worker` agents (`intent_assign` accepts both; the supervisor's prompt→intent fallback also
  maps reverse agents). Found by the first live reverse-worker run and fixed (regression test in
  `agent_mcp::tools::tests::run_context_intents_assignment_and_completion`).
- **Cross-run finding links.** Agents may only link findings of their own run (or unscoped
  manual findings) to assets via `asset_link_finding` (policy + handler); linking another run's
  finding is denied by design — use the operator API/UI or record a fact. The live demo runs
  surfaced this and were adjusted accordingly.
- **Auto clean-room recursion guard.** `maybe_auto_clean_room` skips findings whose
  `instance_id` belongs to an active retest's prepared instance, and the retester's `vector_run`
  returns the oracle result directly without copying findings into the original run or
  auto-triggering retests; the retester's sandbox relay/workspace are keyed by the retest id.
  Found during the temp-server E2E (a clean-room retester's `vector_run` had spawned another
  clean-room retest chain) and fixed (regression test in `retest::tests`).
- **Live verification.** See the report for the fresh-data E2E, live E2E after the backup +
  clean restart, Playwright UI suite (39/39) and the live autonomous reverse-worker runs.
- **Asset deletion / graph.** Force-delete removes asset rows, versions, stored bytes, relations and
  finding links, but lab/real deployments and retests always block (history); the graph has no
  delete helpers, so deleted assets may leave their graph node behind.
- **Test counts.** Control/tools agent tool registries now hold 45/44 tools respectively (30/27
  static + `skill_resource` + 10 `asset_*` + 4/6 `retest_*`), asserted equal to the HCL
  `CONTROL_TOOLS`/`TOOLS_TOOLS` lists by `subnet::hcl::tests::registry_and_policy_tool_lists_match`.
