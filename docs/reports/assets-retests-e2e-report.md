# Contract assets, retests, reverse worker, agent tools and readable transcripts — implementation & verification report

Date: 2026-12-26 (second session). Plan/contract:
[`docs/plans/contract-assets-retest-and-agent-tools.md`](../plans/contract-assets-retest-and-agent-tools.md).
Companion docs: [`docs/API.md`](../API.md), [`docs/UI.md`](../UI.md),
[`docs/SKILLS.md`](../SKILLS.md), [`README.md`](../../README.md),
[`docs/ARCHITECTURE.md`](../ARCHITECTURE.md), [`docs/plans/calliope-reverse-material.md`](../plans/calliope-reverse-material.md).

This report records what was delivered, the verification performed (unit tests, fresh-data
end-to-end run, Playwright UI checks, live end-to-end run on the restarted workbench) and the
known limitations/deviations.

## 1. Delivered

| Workstream | Location | Summary |
| --- | --- | --- |
| Contract assets | `src/assets/**` (store, capture, http, tools, tests), DB tables in `src/db.rs`, seed at boot in `src/main.rs`, router merge + finding enrichment in `src/server/mod.rs`, graph projection in `src/state.rs` / `src/assets/store.rs`, UI (`#/assets`, `#/assets/:id`) | `app`/`utility`/`blob` contract assets, versions (`preset`/`lab`/`reconstructed`/`real_world`/`fixed`/`uploaded`), typed relations, lab/real deployments, finding links, read-only real-world capture (WS `Get{return_contract_code:true}`; never a mutation) + manual upload, import to lab testnets, run/intent/finding asset scope. Seeded catalog: Calliope web (app), board/thread (utility), freepic (blob); Radica feed/log (utility), media (blob) — 7 assets / 11 versions / 7 relations. |
| Retests | `src/retest/**` (runner, tools, http, tests), DB `retests`, policy/caller resolution in `src/subnet/{policy,hcl}.rs` + `src/agent_mcp/{tools,http}.rs`, triggers in `src/pipeline/engine.rs`, `handle_vector_run`, `POST/PATCH /api/findings` | Fix/regression retest (oracle re-run against a chosen/captured/fixed asset version on a fresh lab testnet; verdict `reproduced`/`fixed`/`inconclusive`; updates finding status/links/evidence/notes) and clean-room retest (restricted `loophole-retester` agent with tenant `retest:<id>`, synthetic lab-only run target, `retest_context` redacted of finding writeup, mandatory negative control for `reproduced`/`fixed`, `retest_record_result`, transcript endpoint); optional auto clean-room via `clean_room_retest` (`off`/`high_critical`/`all`). |
| Reverse worker + skills | `prompts/agent/{reverse,retester}.md`, HCL agents `loophole-reverse`/`loophole-retester` + mixtures `reverse`/`retester`, `skills/calliope-reverse/**` (117 resources, ~3.0 MB), `skills/contract-reverse-engineering`, `skills/rust-crate-sources`, `skills/contract-assets-and-retests`, `docs/SKILLS.md` (30 skills), skill resources API + `skill_resource` tool | Planner can spawn `worker` or `reverse`; the clean-room retester is spawned only by the retest runner. The Calliope reverse bundle ships reconstructed sources, findings/analysis, attack primitives, fixtures, scripts, keys and an evidence manifest as readable skill resources. Budgets `agent_reverse_token_budget` (3M) / `agent_retester_token_budget` (2M), user-settable/unlimited. |
| Agent tools | `src/agent_mcp/{tools,http}.rs`, `src/crates.rs`, `src/sandbox/{exec,mod}.rs`, `src/config.rs` | 10 new tools in both roles: `testnet_list/get/create/stop/resize/smoke/logs/import` (lab-only; ≤3 running/starting, ≤1 gateway, ≤2 peers; never the live node) and `fetch_crate_source` / `crate_source_list` (crates.io API, sha256 check, safe extraction, shared cache mounted read-only at `/crate-src`, `CRATE_SRC=/crate-src`). Plus lead-added `skill_resource`, 10 `asset_*` and 6 `retest_*` tools → control 45 / tools 44 (asserted equal to HCL lists by a test). `_display` is injected into every schema, stripped before dispatch/args/digest and recorded on `ToolCall.display` with `result_excerpt`; SSE carries both. |
| Readable transcript | `web/app.js`, `web/style.css`, `docs/UI.md` | Conversation/Events toggle on the Transcript tab: Markdown assistant text, collapsed prompt bubbles, lazy collapsed tool-call cards labelled by `_display` → `_reason` → name with expandable inputs + paired results + show-more, optional reasoning blocks, live refresh preserving open cards/scroll; Tool calls tab shows `display`/`result_excerpt` and hides sandbox noise. |
| Assets / retests / scope UI | `web/{app.js,index.html,style.css}`, `docs/UI.md`, `docs/screenshots/**` | Assets list (kind chips, search, register/capture/import modals) and detail (versions, deployments, relations, linked findings, retest history); finding detail Linked-assets panel + Retests panel (clean-room + fix modals, cancel, transcript modal, polling/SSE); run form asset-scope picker; run detail Scoped assets panel; settings for reverse/retester budgets + auto clean-room; graph asset nodes/links. |
| CLI / fixtures | `src/main.rs`, `scripts/e2e-assets-retests.sh`, `docs/reports/fixtures/**` | `assets list|show|register|capture|import`, `retests list|show|cancel|start`, `findings retest`. `scripts/e2e-assets-retests.sh` automates capture → fixed-version upload → lab import → oracle finding → auto clean-room → fix retest. Reference fix patch `docs/reports/fixtures/calliope-thread-fix.patch` (eviction guard) for the `fixed` verdict demonstration. |
| Docs | `docs/API.md`, `README.md`, `docs/ARCHITECTURE.md`, `docs/UI.md`, `docs/SKILLS.md`, plan progress | Routes/tools/CLI/settings/UI/architecture updated; plan §11 records implementation status and deviations. |

## 2. Automated tests

`RUSTC_WRAPPER= cargo test --lib --quiet` → **206 tests, 196 passed, 0 failed, 10 ignored**
(ignored = real-sandbox / live-network tests gated on environment variables; the bwrap and live
crates.io testnet tests were run separately earlier and passed).

Module highlights (test counts): `assets::` 16 (seed/CRUD/version/relations/finding links/
graph, capture manual + gated lab-WS + gated live-7509 GET, import/artifact reuse/fallbacks,
tools incl. ownership + redaction, HTTP router, contract-kind inheritance for fixed versions),
`retest::` 18 (target resolution, fix-runner failure paths, clean-room context redaction,
negative-control enforcement, verdict → finding mapping, auto clean-room setting/severity/dedupe/
recursion guard, ownership, list/get/cancel, tools, views, transcript), `subnet::policy` 11
(reverse/retester roles, retester tenant resolution, restricted allowlist, vector/testnet
targets, spawn rules, finding/run ownership, `_display` digest stripping, goals read-only),
`subnet::hcl` 8 (incl. registry ↔ HCL tool-list equality), `agent_mcp::` 29, `crates::` 10,
`skills::` 6, `config::` 4, `sandbox::` 13.

Selected environment-gated checks that were run and passed during the workstreams:

- `LOOPHOLE_ASSET_WS_TESTS=1` assets WS capture roundtrip against a real lab testnet
  (imported `preset-calliope-web`, captured over read-only WS `Get{return_contract_code:true}`,
  verified key `DPZS3nmaS8…`, WASM 219,525 B, state 209,220 B; three-running-testnet cap).
- `LOOPHOLE_LIVE_CAPTURE_KEY=DPZS3nmaS8XRqLufy3cq4t2DWkfG8k22gi8jcbykRzAH` live capture from
  `ws://127.0.0.1:7509` into a temp data dir — GET only, live data untouched.
- `LOOPHOLE_LIVE_CRATES_TESTS=1` real crates.io fetch (`cfg-if`) with sha256 verification and
  cache hit; `LOOPHOLE_LIVE_TESTNET_TESTS=1` agent `testnet_*` create/list/get/logs/stop.
- Real bwrap sandbox tests: isolation/limits + doctor incl. `/crate-src` readable & read-only.

## 3. End-to-end: fresh data dir (temp server on `127.0.0.1:18991`)

Command (temp data dir `/tmp/lp-ui-assets`, new release binary, new HCL cluster with
`loophole-reverse` + `loophole-retester`):

```bash
scripts/e2e-assets-retests.sh   # LOOPHOLE_URL=http://127.0.0.1:18991
```

Result: **exit 0** (`OK — assets + retests E2E passed`). Evidence from the run:

1. **Seeded assets**: 7 assets — app 1, utility 4, blob 2 (Calliope Web Container, Calliope
   Board, Calliope Thread, FreePic Blob, Radica Feed, Radica Log, Radica Media).
2. **Read-only real-world capture** from the live node `ws://127.0.0.1:7509/v1/contract/command`:
   `mode=fetch`, `key_match=true`, WASM 219,525 B, state 209,220 B, `state_hash f88adbb7…`,
   version `aver_f36ffc291f38` (`source=real_world`), deployment `adep_5e4ace861d3d`
   (`environment=real`, key `DPZS3nmaS8XRqLufy3cq4t2DWkfG8k22gi8jcbykRzAH`).
3. **Fixed reference version** uploaded to `asset_calliope_thread`: `aver_c44168162c95`
   (`source=fixed`, label "reference-fix (eviction guard)"), import artifact inherits contract
   kind `calliope_thread`; affected preset version `aver_preset_calliope_thread_rooms` imported
   into a fresh lab testnet `tn_7da287e00b10` (instance `inst_24c561518a45`, deployment
   `adep_96a8b7568054`).
4. **Oracle run** (`POST /api/vectors/calliope.thread-cap-eviction/run`) → run
   `run_bdcd0590abfc` completed, confirmed finding `FDA-C-01` (High, on the prepared affected
   asset version) linked to `asset_calliope_thread`.
5. **Auto clean-room retest**: `clean_room_retest=high_critical` was enabled before the oracle
   run, so the workbench created `retest_86b3798c9840` (`mode=auto_clean_room`) and spawned the
   restricted `loophole-retester`. The agent verified the finding from the redacted context
   alone, executed negative/baseline controls (benign single-post and double-post deltas,
   state restoration, read-back) and recorded **verdict `reproduced`** with a negative control
   description and 9 evidence ids; finding stayed `confirmed`. Transcript: 69 hub messages
   (available via `GET /api/retests/retest_86b3798c9840/transcript`).
6. **Fix/regression retest**: `retest_412addabe389` (`mode=fix`) imported
   `aver_c44168162c95` into a fresh lab testnet and ran the finding's oracle; the fixed WASM
   rejected the eviction flood → **verdict `fixed`**; finding `FDA-C-01` became `status=fixed`
   with the fixed version linked (`FindingAsset role=fixed version_id=aver_c44168162c95`).
7. **Asset history**: `asset_calliope_thread` counts versions 3, deployments 3, findings 1,
   retests 2; retest list shows `reproduced` (auto clean-room) and `fixed` (fix).

## 4. End-to-end: live workbench (`http://127.0.0.1:8787`, new release binary)

Backup of the pre-restart live data directory (taken after a clean stop of the old server and
sidecar, with the live Freenet node on :7509 untouched):

- `/home/maciej/freenet-rev/freenet-loophole-data-backup-20261226-191246`
  (141 MB copy of `data/` taken before the restart: `loophole.db` + WAL/SHM, `evidence/`,
  `artifacts/`, `runs/`, `subnet/` incl. `cluster.hcl` + `hub.db` + tokens, `testnets/`,
  `reports/`, `states/`, `freenet-source/`, `crate-cache/`, `sandbox-doctor/`).
- **Full clean start after verification** (final state): the workbench was stopped together with
  its sidecar and lab testnet nodes (the live Freenet node on :7509 stayed untouched), and the
  **entire `data/` directory** — including the E2E captures/fixed version, the live E2E finding and
  retests, the autonomous reverse-worker runs, evidence (530 blobs), 39 runs, 56 findings,
  7 assets / 13 versions / 4 deployments / 2 retests, 12 artifacts, 37 subnet agent rows, the old
  hub DB/HCL/tokens and testnet directories — was moved without remainder into
  `/home/maciej/freenet-rev/freenet-loophole-data-backup-full-20261226-192738` (161 MB; verified
  present: `loophole.db`, `subnet/{hub.db,cluster.hcl,agent-mcp.token}`, `contract-assets/`,
  `runs/run_c14d98d5ec50`, `runs/run_f2c5c4f0d469`). `data/` was then recreated from an empty
  state by the new release binary (`serve --testnet --peers 2`): fresh `data/` (8.4 MB) with
  0 runs / 0 findings / 0 evidence / 0 reports / 0 retests / 0 deployments / 0 subnet agents,
  the 7 seeded preset assets (11 preset versions), 11 preset artifacts, 30 skills,
  auto-generated fresh subnet/admin/MCP/hook tokens, a fresh hub DB/HCL (cluster version 1,
  0 agents) and a fresh primary lab testnet `tn_9de28298190b` (1 gateway + 2 peers). Live
  server PID 1360659, sidecar PID 1360798; live Freenet node on :7509 (PID 4957) untouched.

Clean start with the new binary (`serve --testnet --peers 2`, log `/tmp/loophole-serve.log`,
PID 1347342): health ok, fresh `primary` lab testnet `tn_7d142f2b2f78` running (1 gateway +
2 peers), sidecar running with the regenerated HCL (cluster hash `a9b6ea7c…`, cluster version
15, agents incl. `loophole-reverse` / `loophole-retester`), **7 assets seeded**, 51 existing
findings and `run_c14d98d5ec50` preserved, 30 skills, agent tool registry control 45 /
tools 44.

Live E2E (`scripts/e2e-assets-retests.sh` against `http://127.0.0.1:8787`): **exit 0**.
Evidence:

| Step | Result |
| --- | --- |
| Seeded catalog | 7 assets (app 1, utility 4, blob 2) |
| Read-only capture from :7509 | `key_match=true`, WASM 219,525 B, state 209,220 B, version `aver_f91f574229c8` (`real_world`), real deployment; live node only GET |
| Fixed reference version | `aver_be8a8b75af27` (`fixed`, eviction guard) on `asset_calliope_thread` |
| Affected import | preset rooms version → lab testnet `tn_ce66d9bd9f9e` / instance `inst_d661ffd0decb` (deployment `adep_b8e8530df634`), testnet stopped afterwards to free a lab slot |
| Oracle run | `run_31cf72676993` completed → confirmed finding `FDA-C-01-d0decb` (code `FDA-C-01`, High) |
| Auto clean-room | `retest_063b1605f0a4` (`auto_clean_room`) → **reproduced** with two negative controls; 56-message retester transcript; testnet `tn_bc12dc2a8156` stopped afterwards |
| Fix retest | `retest_ad4038c7fd7e` (`fix`, `aver_be8a8b75af27`) on lab testnet `tn_66a71614ee70` → **fixed**; finding `FDA-C-01-d0decb` status `fixed`, fixed version linked |
| Final state | finding `asset_ids=["asset_calliope_thread"]`, assets `[{Calliope Thread, role=fixed, version=aver_be8a8b75af27}]`, retests `[fix→fixed, auto_clean_room→reproduced]`; asset counts 3 versions / 3 deployments / 1 finding / 2 retests |

### 4.1 Live autonomous runs with a reverse worker + asset scope

Three bounded autonomous runs were launched on the restarted live workbench with
`mode=autonomous`, `goal_mode=operator`, `worker_count=2`,
`asset_ids=[asset_calliope_thread, asset_calliope_board]`, `target_testnet_id=<primary>`, and a
goal asking for a **reverse worker** to inspect the Calliope thread asset/versions, record facts
on the 300-post cap eviction and (optionally) confirm the issue with the oracle.

1. **`run_258e15c6ec85`** (token budget 400k, tool-call budget 40) — first attempt, exercised the
   reverse worker path and exposed two integration issues that were then fixed:
   - `control.intent_assign` rejected the reverse agent ("only workers can be assigned
     intents") → fixed: worker-like roles (`worker` + `reverse`) may hold intents; the
     supervisor's prompt→intent fallback also maps reverse agents; regression test added in
     `agent_mcp::tools::tests::run_context_intents_assignment_and_completion` (reverse worker
     assigned, sees the intent in `run_context`, cannot hold a second open intent).
   - `tools.asset_link_finding` on a finding from another run was denied by the ownership rule
     (as designed — agents may only link findings of their own run); the demo goal was adjusted
     to record a fact instead.
   Run ended `failed: token budget exhausted (408641 > 400000)`; assets were scoped, a reverse
   agent was spawned, 15 tool calls (skills_read, sandbox_exec, asset_get, findings_list).
2. **`run_bbaaafc910af`** (token budget 2.5M, tool-call budget 35) — reverse worker assigned and
   completed its intent (Calliope reverse skill + bundle probes, 3 facts), planner added an
   oracle intent for a normal worker, `tools.vector_run` confirmed `finding_5e8330b76220`
   (FDA-C-01, auto-linked to `asset_calliope_thread` / `aver_preset_calliope_thread_rooms` as
   `affected`), and the operator goal was **proven** using that confirmed finding. The run was
   marked `failed: tool-call budget exhausted (36 > 35)` on the planner's final
   `control.intent_list` verification call — a budget-cap setting on the demo run, after all
   work was done (1,199,879 tokens, 36 tool calls).
3. **`run_f2c5c4f0d469`** (token budget 3M, tool-call budget 70, wall 540s) — **completed**:
   - `status=completed`, 1,013,812 tokens, 32 tool calls, 0 planner re-prompts.
   - Assets scoped: `Calliope Thread`, `Calliope Board`; agents: `planner`, `reverse`, `worker`
     (reverse worker spawned by the planner and bound to its intent).
   - Operator goal `goal_9a912dc82c46` **proven** (server-validated, proof basis = oracle
     finding `finding_50dbe118d6e5`); intents: "Reverse-inspect Calliope Thread asset
     (versions/deployments)" done, "Oracle-verify FDA-C-01 calliope.thread-cap-eviction …" done.
   - Facts (4): FDA-C-01 oracle verdict; the older `FDA-C-01-d0decb` finding belongs to another
     run (recorded as a fact instead of linking); 300-post cap-eviction mechanics (WASM 287,497
     B, code hash `27581540…`); `asset_calliope_thread` versions/deployments.
   - Findings: `finding_50dbe118d6e5` (confirmed, code `FDA-C-01`, `asset_ids=[asset_calliope_thread]`).
   - Tool calls (all with `_display` labels where supplied) show the reverse worker reading the
     Calliope reverse skill bundle in the sandbox (`sandbox_exec`), `skills_read`, `asset_get`,
     `record_fact`, `intent_complete`, and the worker running `tools.vector_run`; the readable
     transcript/tool-call cards were exercised live.

## 5. UI verification (Playwright, Chromium)

Script: `/tmp/ui-verify-assets.cjs` (not committed; reproducible steps below) against the temp
server with the E2E state above. **39/39 checks passed, 0 page errors, 0 console errors**:

- Assets page renders 7+ cards with kind chips (All/App/Utility/Blob), search and kind filters;
  register-asset modal persists a new asset; capture modal opens with fetch fields and switches
  to manual-upload fields; capture/import/add-version/link modals open from list/detail.
- Asset detail (`Calliope Thread`): versions table (3), deployments table (3), relations (2),
  linked findings (1), retest history (2).
- Finding detail (`FDA-C-01`): retest cards for fix + clean-room with verdict pills, negative
  control, evidence links and snapshot; linked-asset row; Clean-room/Fix buttons; clean-room
  transcript modal loads real messages and mentions `retest_context`/`retest_record_result`;
  fix retest modal lists target versions.
- Findings list shows linked-asset chips. Run form lists 7 asset-scope checkboxes; a vector run
  created with `asset_ids` stores them and its run detail shows the Scoped assets panel with
  chips. Settings show reverse/retester budgets (3000000/2000000) and the `clean_room_retest`
  select (off after E2E reset). Graph shows `Asset` nodes/legend.

Screenshots (in [`docs/screenshots/`](../screenshots/)):

| File | Content |
| --- | --- |
| [`assets.png`](../screenshots/assets.png) | Contract assets page (seeded Calliope/Radica catalog, kind chips, search, cards) |
| [`asset-capture-modal.png`](../screenshots/asset-capture-modal.png) | Capture real-world contract modal (fetch + manual modes) |
| [`asset-detail.png`](../screenshots/asset-detail.png) | Calliope Thread asset detail: versions (preset + fixed), deployments, relations, counts |
| [`finding-retests.png`](../screenshots/finding-retests.png) | Finding Retests panel: fix retest `FIXED` + auto clean-room `REPRODUCED` with negative control |
| [`finding-retests-page.png`](../screenshots/finding-retests-page.png) | Finding detail page with the Retests panel in context |
| [`retest-transcript.png`](../screenshots/retest-transcript.png) | Clean-room retester transcript modal (prompt names no finding details; tool cards with `_display`) |
| [`run-form-asset-scope.png`](../screenshots/run-form-asset-scope.png) | New-run modal with the contract asset scope picker |
| [`run-scoped-assets.png`](../screenshots/run-scoped-assets.png) | Run detail Overview with the Scoped assets panel |
| [`settings-assets.png`](../screenshots/settings-assets.png) | Settings: reverse/retester token budgets + auto clean-room select |
| [`run-transcript.png`](../screenshots/run-transcript.png), [`run-transcript-report.png`](../screenshots/run-transcript-report.png) | Readable run transcript: Markdown assistant text, collapsed prompt, expanded tool-call card with `_display`, collapsed cards; final report Markdown |

Existing transcript-ui Playwright suite on a copied-data server: 50/50 checks passed (0 page /
console errors); fixture/mock suite 21/21.

## 6. Deviations and limitations

- **Auto clean-room trigger location** differs from the plan text (`attacks::finalize`): the
  retest runner executes oracle vectors through `attacks::execute_vector`, so awaiting the
  retest module from `finalize` creates a recursive non-`Send` future. Triggers therefore live in
  `src/pipeline/engine.rs` (all vector-run engines incl. Attack lab, pipeline and agent
  `vector_run` oracle runs), `handle_vector_run` copies, and manual `POST/PATCH /api/findings`.
  `maybe_auto_clean_room` additionally skips findings whose instance belongs to an active retest
  (recursion guard: a clean-room retester's `vector_run` must not spawn another clean-room
  retest) and dedupes by finding, `(vector_id, instance_id)` and `oracle_finding_id`.
- **Retester isolation**: the clean-room retester's synthetic run targets the prepared retest
  testnet/instance; its `sandbox_exec` relay and workspace are keyed by the retest id (not the
  original run's), and its `vector_run` returns the oracle result directly without copying
  findings into the original run or auto-triggering retests.
- **Sandbox relay scope**: agent-created testnets do not change the run's pinned target testnet
  or sandbox relay (documented in skills/prompts and the `testnet_create` tool description);
  they are used for imports, smoke/logs and retest fixtures. The clean-room retester's target
  is its prepared testnet.
- **Retest testnets are not auto-stopped** on completion (history keeps the testnet id); the
  lab limit is 3 running/starting testnets, so the E2E script stops the import and clean-room
  testnets to free slots. On the live workbench the E2E left the primary testnet running.
- **`fixed` verdict demonstration** uses a reference-fixed `calliope_thread` wasm built from the
  reconstruction with an eviction guard (`docs/reports/fixtures/calliope-thread-fix.patch`);
  it is a retest fixture, not an upstream patch (the real fix needs authenticated post writes
  and delta-growth bounds). Vectors that fabricate their own lab fixtures (e.g.
  `calliope.board-equal-bump-order`) do not honour a caller-supplied instance, so fix retests
  are meaningful for vectors that reuse `ctx.instance_id` (e.g. `calliope.thread-cap-eviction`);
  noted as a vector-level limitation.
- **Artifact kind inheritance**: a fixed/uploaded version of a preset asset inherits the
  concrete contract kind of its sibling version artifacts (e.g. `calliope_thread`) so vector
  instance-kind checks pass; tested.
- **Asset deletion** force-cascades versions/relations/finding links but deployments and retests
  always block; graph nodes/edges of deleted assets are not removed (no graph delete helpers).
- **Live restart**: the old server (PID 1242052) did not exit within 15 s on SIGTERM and was
  KILLed; its sidecar (PID 1266266) was then stopped; the live Freenet node on :7509 (PID 4957)
  was never touched.
- **`Config.bind` / sidecar URL**: `--addr` is now copied into `Config.bind`, so the generated
  HCL/MCP bridges/policy hook target the actual server port (before this, a server on a
  non-default port pointed its sidecar at `127.0.0.1:8787` and got 401s).
- **Test counts**: full suite 206 (196 passed, 10 ignored). Tool registry 45/44 matches HCL.

## 7. Reproduce

```bash
# 1. tests
RUSTC_WRAPPER= cargo test --lib --quiet

# 2. build (web/** is embedded via include_str! — rebuild after web changes)
RUSTC_WRAPPER= cargo build --release

# 3. assets + retests E2E (needs a running workbench with LLM configured for clean-room,
#    the reference-fixed wasm, and a reachable node for the read-only capture)
LOOPHOLE_URL=http://127.0.0.1:8787 \
LOOPHOLE_FIXED_WASM=/tmp/calliope-fixed-thread.wasm \
  scripts/e2e-assets-retests.sh
```

`docs/reports/fixtures/README.md` explains how to build the reference-fixed thread wasm from
`docs/reports/fixtures/calliope-thread-fix.patch`.

## 8. Live run evidence summary

| Run | Status | Lead outcome |
| --- | --- | --- |
| `run_31cf72676993` (vector run, E2E) | completed | confirmed finding `FDA-C-01-d0decb` → auto clean-room retest `reproduced` → fix retest `fixed` |
| `run_258e15c6ec85` (autonomous, first attempt) | failed (token budget 400k) | exposed reverse `intent_assign` gap + cross-run `asset_link_finding` ownership rule; fixed |
| `run_bbaaafc910af` (autonomous, 35 tool calls) | failed (tool-call cap at 36, after goal proven) | reverse intent done, oracle confirmed `finding_5e8330b76220`, goal proven |
| `run_f2c5c4f0d469` (autonomous, final) | **completed** | reverse worker + oracle worker, 4 facts, confirmed `finding_50dbe118d6e5` linked to `asset_calliope_thread`, goal proven |
| `run_c14d98d5ec50` (previous session's E2E) | completed | preserved through backup/restart |

Live data after all work: the full pre-clean data directory is preserved at
`/home/maciej/freenet-rev/freenet-loophole-data-backup-full-20261226-192738` (161 MB, 39 runs /
56 findings / 530 evidence blobs / 7 assets / 13 versions / 4 deployments / 2 retests; the
earlier `...data-backup-20261226-191246` snapshot is also kept). The workbench was then started
**fully clean** from an empty data directory: `http://127.0.0.1:8787` (release binary built
19:20, PID 1360659), fresh `primary` lab testnet `tn_9de28298190b`, fresh sidecar cluster
version 1 (0 agents), 7 seeded assets (11 preset versions), 30 skills, 45/44 tools, and zero
runs/findings/evidence/retests/reports.
