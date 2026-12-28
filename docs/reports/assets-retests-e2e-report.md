# Contract assets, retests, reverse worker, agent tools and readable transcripts — implementation & verification report

Date: 2026-12-26 (second session; §§13–14 added later the same day). Plan/contract:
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

## 9. Follow-up (same day): target-first fix, freehole runs and target-provisioning MCP tools

Sections 1–8 describe the contract-assets/retests/reverse workstream and its live verification.
This section records the follow-up after the clean start: why the first freehole goal missed, the
two live freehole runs, and the MCP tooling that makes new targets self-provisioning.

### 9.1 Why `run_ce2793ebc19e` missed `https://github.com/scobru/freehole`

- `run_a8f3b25a3da5` (vector mode, 18:29:32Z, `vector_ids=[]`): `select_vectors` falls back to all
  implemented non-control catalog vectors when a goal matches none, so the run swept all 15
  Calliope/Radica vectors (15 intents, 10 findings, 14 catalog fixtures) and never touched freehole.
- `run_ce2793ebc19e` (autonomous, 18:32:27Z; cancelled 18:35:11Z at 2.66M tokens): the goals agent
  decomposed the goal into four Calliope/Radica oracle groups plus a "Controls and freehole repo
  recon" group, and wave 1 put three plain workers on catalog oracle intents; the repo was never
  cloned (workspace only held `testnet.json`/`.loophole`).
- Fixes: operator-target-first block in `build_context_text` (`src/subnet/supervisor.rs`), TARGET
  CHECK + reverse-intake rules in the planner prompt, operator-goal requirement in the goals
  prompt, pre-existing testnet instances labelled as earlier lab fixtures, a skills caveat,
  `goal_matches_any_vector` (`src/pipeline/planner.rs`), a `create_run` guard rejecting vector-mode
  runs whose external-target goal (URL/repo) the catalog does not cover and that pin no vectors
  (message recommends `mode=autonomous`), and the New Run form defaulting to **Autonomous agents**
  when an LLM is configured with the same guard in `web/app.js`. Regression tests:
  `goal_matches_any_vector_distinguishes_external_targets`, the `vector_run` external-target guard
  test in `src/pipeline/mod.rs`, and `planner_and_goals_prompts...` in `src/subnet/tests.rs`.

### 9.2 Live freehole runs after the fix (target-first works; budget was the limit)

| Run | Created → finished | Config | Outcome |
| --- | --- | --- | --- |
| `run_7feeaab89d58` | 18:39:41Z → 18:47:10Z | `mode=autonomous`, `goal_mode=decompose`, `worker_count=3`, target `tn_69301575f25b`, `token_budget=5M`, `max_tool_calls=120`, `max_wall_secs=900`, `max_rounds=3`, `max_agents=10` | 5 freehole-specific goals; 2 **reverse** workers cloned `scobru/freehole` (commit `5acb62e…`), hashed `chunk.wasm` / `wormhole_channel.wasm`, read `contracts/channel/src/lib.rs`; registered 4 FreeHole assets; 12 facts; intake + reverse-engineering goals proven; **failed: tool-call budget exhausted (121 > 120)** before the deploy/exploit/report goals; 0 findings; 4.58M tokens. No catalog vector was substituted. |
| `run_6cf62cb420f0` | 18:48:36Z → 18:59:43Z | default budgets (`worker_count=3`, run-level tool/wall/token unlimited → planner agent 8M default), same target | 4 intents: bounded inventory (done), reverse `contracts/channel/src/lib.rs` (done), register assets + import onto lab testnet (done), initial clone/map (failed: a reverse worker over-read the repo and exhausted its token budget after ~460 steps / 6 compactions). 14 facts, 2 more FreeHole assets plus lab imports; **failed: planner agent token budget exhausted (8,049,023 used or reserved for children)**; 0 findings; 6.48M run tokens. |

Both runs stayed on the operator target. Neither produced a confirmed exploit, so the goal is not
yet proven; the target is now mapped and provisioned (contract source semantics, parameters, WASM
hashes, assets and lab imports). Gaps exposed by these runs, and addressed below:

- 4 × `asset_version_add(wasm_path="/workspace/freehole/contracts/…")` and 2 ×
  `wasm_path="freehole/contracts/…"` failed with `read wasm_path: No such file or directory`:
  the workbench read host paths while agents naturally use the sandbox view of `/workspace`.
  Fixed with `workspace_path` and automatic mapping of `/workspace/...` and relative `wasm_path`
  in agent calls (`src/assets/tools.rs`, test `mcp_workspace_path_uploads_wasm_from_run_workspace`).
- The goals agent's `control.testnet_info` was denied (policy denied every `testnet_*` for goals
  even though the goals prompt tells it to call that). Fixed with a read-only exception in
  `src/subnet/policy.rs` and a policy test.
- There was no executable oracle for a new target (the built-in vectors only cover Calliope/Radica).
  Fixed by custom scripted vectors below.
- A reverse worker over-read the repo and exhausted its budget; the new `target-provisioning`
  skill instructs agents to clone/map once, write a target map and record facts early.

### 9.3 Target-provisioning MCP tooling delivered

**Custom oracle vectors** (`src/custom_vectors.rs`, DB table `custom_vectors`,
`<data>/vectors/<id>/attack.{py,js,sh}` + resources):

- MCP tools (both roles): `vector_create`, `vector_update`, `vector_get`, `vector_delete`,
  `vector_validate`, `vector_resource_write`; existing `vectors_list`, `vector_run`, `run_context`
  and intent validation now include custom vectors.
- A custom vector is a Python/Node/Bash script executed in a **fresh bwrap sandbox with
  `network=lab` only**: `/vector` = the vector directory (read-only), a fresh `/workspace` (removed
  afterwards), `/workspace/testnet.json` with lab nodes/instances, relay env (`WS_API_PORT`,
  `LOOPHOLE_VECTOR_ID/CODE/TESTNET_ID/INSTANCE_ID/RESULT_PATH`, `VECTOR_DIR`), and the toolbox
  (`fdev-lab`/`fdev-node`, `python3`, `node`, `jq`, `socat`). The script must exit 0 after writing
  a verdict JSON (`{proven: bool, title, summary, root_cause, exploit_steps, observations,
  remediation, target, severity?, confidence?, facts, evidence:[{kind,label,text|bytes_base64,…}],
  details}`) to `$LOOPHOLE_RESULT_PATH` (`/workspace/vector-result.json`); stdout/stderr are kept
  as execution-log evidence. `vector_get` returns the full result protocol; the gated real-sandbox
  test and the live E2E below exercise it.
- Verdict → existing oracle path: evidence blobs + facts are stored; **only `proven=true`** creates
  a `confirmed` finding (with the vector's `code`), usable by `goal_prove`, retests and reports;
  `proven=false` still records evidence and execution log. Findings are deduplicated per
  (vector, instance). Built-in catalog vectors are read-only; deleting a custom vector is refused
  while findings reference it. Limits: 128 KiB script, 8 MiB/resource, 20 files / 32 MiB total,
  10–900 s timeout, 4 MiB verdict, 32 evidence items / 16 MiB; script syntax checked on
  create/update (`python3 -m py_compile`, `node --check`, `bash -n`); ids/codes validated and unique
  (auto id `custom.<slug>`, auto code `CUSTOM-NN`).
- Wiring: `attacks::execute_vector/list_vectors/get_vector`; `pipeline` (`create_run`, fork,
  `run_single_vector`, planner catalog, engine intents/graph, vector-mode guard uses the combined
  catalog); `subnet::policy` resolution/scope checks; `retest::runner` target resolution + fix
  retests; `report` catalog; agent tools (`run_context`, `vectors_list`, `vector_run`,
  `intent_add`); REST `/api/vectors` `VectorView` now carries `custom: true` plus `language`,
  `timeout_secs`, `script_file`, `script_len`, `script_sha256`, `resources`, `created_by/at`,
  `updated_at` (`src/model.rs`, `src/attacks/mod.rs`); Attack Lab cards show a **custom** pill and
  the script metadata (web/app.js).

**Agent-authored skills** (`src/skill_admin.rs`): `skill_create`, `skill_update`, `skill_delete`,
`skill_resource_write` (both roles). Skills are written under `skills_dir/<id>/SKILL.md` in the
usual seven-key frontmatter (title from the first H1) + resources; `skill_update` bumps the version
unless given; `skill_resource_write` validates path/size and confines writes to the skill directory.
A `.agent-created` marker protects built-in/operator skills (update/delete/resource-write refused);
the marker is excluded from the resource listing and hidden dot paths are rejected in
`skills.rs`. `skills_list`/`skills_read`/`skill_resource` and the planner see new skills immediately.

**Evidence + lab state**: `evidence_write` (tools role) stores run-scoped evidence bytes (≤1 MiB,
kind/label/content_type/metadata ≤16 KiB, optional intent) and returns an id for `record_fact` /
`propose_finding` / `retest_record_result`; `lab_instance_state` (both roles) returns a bounded
read of a lab instance's state from a node (GET; default 4096 B, max 65536 B of `state_b64` plus
`state_b64_returned_bytes/truncated`, `state_len`, `state_hash`, `state_hex_prefix`; never touches
:7509). Both are usable by clean-room retesters (`vector_get`, `vector_validate`,
`lab_instance_state`, `evidence_write` added to the retester allowlist).

**Policy/HCL/tool registry** (`src/subnet/hcl.rs`, `src/subnet/policy.rs`, `src/agent_mcp/tools.rs`):
56 control / 56 tools definitions (11 new both-role tools + `evidence_write` tools-only), HCL tool
lists and read-only idempotent lists (`vector_get`, `vector_validate`, `lab_instance_state`)
updated; goals denied vector/skill mutators and `testnet_*` except read-only `testnet_info`;
retester denies vector/skill mutations. Tests updated to the exact 56/56 registry and HCL parity.

**Skill + docs**: new `skills/target-provisioning/SKILL.md` (intake → assets/`workspace_path` →
lab import → custom oracle → retest → skill authoring → goal closure → pitfalls) with
`resources/vector-template.py`; README, `docs/API.md`, `docs/UI.md` and `docs/SKILLS.md` (31 skills)
updated; reference skills `agent-toolbox`, `freenet-vector-catalog` and
`contract-assets-and-retests` updated for the new tools and upload mapping.

### 9.4 Verification

- **Unit/integration tests**: `RUSTC_WRAPPER= cargo test --lib --quiet` → **223 tests, 212 passed,
  0 failed, 11 ignored** (new: 8 `custom_vectors` incl. one gated real-sandbox test, 3
  `skill_admin`, provisioning roundtrip in `agent_mcp/tools`, policy gating, workspace upload,
  3 target-first regression tests; tool-registry/HTTP/HCL count assertions updated to 56/56).
- **Gated real-sandbox custom-vector test**: `LOOPHOLE_LIVE_CUSTOM_VECTOR_TESTS=1
  LOOPHOLE_TEST_FREENET_BIN=/home/maciej/.local/bin/freenet cargo test --lib --quiet
  run_custom_vector_real_sandbox_and_finding -- --ignored` → **passed** (temp lab testnet, python
  stub oracle in bwrap checking `/workspace/testnet.json` + `WS_API_PORT`, verdict `proven=true` →
  confirmed finding with evidence ≥ 2: result evidence + execution log). The test also caught a
  real bug: the synthetic run id made the relay Unix-socket path exceed `SUN_LEN`; the id is now
  `v-<slug10>-<6hex>`.
- **Live MCP E2E** (binary 20:00:01, testnet `tn_c5fc114db42c`, caller = the failed freehole run's
  planner; scripts `/tmp/live-provisioning-{e2e,verify}.py`, log
  `/tmp/live-provisioning-e2e.log`):
  - `GET /api/agent/tools`: control **56** / tools **56**, all 12 new tools present.
  - Custom-vector CRUD: `vector_create` → `custom.prov-smoke-1` (`PROV-SMOKE-1`, python,
    `attack.py`, custom=true); `vector_get` by code returns script + result protocol;
    `vector_validate` stored valid / inline broken script invalid; `vector_resource_write`
    (`fixtures/smoke.txt`, 13 B); `vector_update` (name + timeout 120); `vectors_list` count 31
    and custom flag; `vector_delete` → removed; `vector_validate` → unknown (error).
  - Skill lifecycle: `skill_create` → `provisioning-smoke-skill`; `skill_resource_write`
    (`resources/probe.txt`); `skills_read` lists it; `skill_update` → version 2; `skill_delete`;
    bundled `target-provisioning` update refused read-only; `/api/skills` back to 31.
  - Provisioning: `POST /api/assets/import {asset_id: asset_freepic_blob, testnet_id:
    tn_c5fc114db42c}` → instance `inst_c4760b9386df`; `lab_instance_state(max_bytes=64)` → ok,
    `state_len=81558`, returned 64 B, truncated=true, hash `0d34321a075df9bf…`.
  - **Custom oracle run**: control vector `custom.prov-c-01` / `PROV-C-01` (class control,
    severity info, python 1967 B, sha256 `c9088f32…`, fixture `fixtures/probe.txt`):
    `POST /api/vectors/custom.prov-c-01/run` → run `run_c10b73901963` completed in 2.0 s;
    `result.proven=true`; finding `PROV-C-01` confirmed (class control/Info), evidence
    `ev_04bc608bcbcb` (note, 141 B) + `ev_b321168a6371` (execution log, 176 B); `/api/vectors`
    entry `custom=true, proven=true, findings=1, runs=1` with language/script hash/author;
    `/api/vectors/custom.prov-c-01/runs` lists the run; no `data/runs/v-*` left behind;
    `vector_delete` refused: `referenced by finding(s) PROV-C-01`.
  - The first E2E pass exposed that the REST `VectorView` omitted custom metadata; fixed by adding
    the optional fields to `VectorView`/`vector_view` (test `vector_views_expose_custom_metadata`)
    and re-verified after rebuild/restart.
  - UI: served `/app.js` (200, 566 KB) contains the custom pill; `/` index 200.

### 9.5 Final live state and notes

- Final live workbench: binary built **20:09:58**, server PID **1402843**, sidecar PID **1402966**
  (cluster v2), running primary lab testnet **`tn_305934040103`**, `http://127.0.0.1:8787` health
  ok; the live Freenet node on **:7509 was never touched** (HTTP 200).
- Preserved live data: **20 runs** (17 completed / 2 failed / 1 cancelled), **33 confirmed
  findings** (32 earlier + `PROV-C-01`), **13 assets** (incl. 4 + 2 FreeHole assets from the two
  runs), **31 vectors** (30 built-in + `custom.prov-c-01`), **31 skills**, 56/56 agent tools.
  `run_a8f3b25a3da5`, the cancelled `run_ce2793ebc19e`, the two failed freehole runs, the earlier
  findings and the E2E control finding/vector/imported instance were left in place (user data).
- Custom-vector sandbox is deliberately **lab-only with a fresh workspace**: only `/vector`
  resources persist into it; fetch target code with `sandbox_exec(network="web")` and either copy
  what the oracle needs into resources or act on an already-imported lab instance (documented in
  `vector_get`, the `target-provisioning` skill and `docs/API.md`).
- Agent-authored skills are written under `skills_dir` (live: repo `skills/`); inspect/commit them
  as operator-owned content; bundled skills are protected by the `.agent-created` marker check.
- Budgets were the binding limit for the freehole runs (the first run's `max_tool_calls=120`; the
  second run's default 8M planner token budget). I did not change global budget settings; for long
  reverse+exploit targets consider raising `agent_planner_token_budget` / `agent_reverse_token_budget`
  (Settings, regenerates HCL; sidecar restarts when idle) or splitting stages across runs/forks.
  The new provisioning tools and `target-provisioning` skill reduce re-work, but the freehole
  exploit still needs an agent run that authors and executes a custom oracle within budget.
- Remaining compiler warnings are pre-existing (vendor `freenet-test-network`, unused `ApiResult`
  alias, a sandbox test helper).

## 10. Follow-up (same day): "Add tokens to this run" (operator token grants)

The run detail page now has an **Add tokens** button: presets **+5M / +10M / +15M** and an
**Enter amount** field (millions of tokens, e.g. `7.5` → 7,500,000; single-grant limit 1B). The
modal shows the current used/budget, a live grant/new-budget preview, and — for a run that failed on
its token budget — a note that the run will be resumed with a fresh planner. Backend:
`POST /api/runs/:id/tokens` (`{tokens}`: positive integer, a string like `"5m"`, or `amount`).

### 10.1 Behaviour

- **Run-level cap.** A capped `run.token_budget` grows by the grant from
  `max(token_budget, tokens_used, hub usage)` (saturating at `u32::MAX`): an active run keeps its
  unused headroom plus the grant, and a run that already overshot its cap when it failed gets the
  full grant as *new headroom* rather than spending it on the overshoot. An unlimited run-level
  budget (`0`) stays unlimited; the grant is then carried by the agent tree.
- **Active autonomous run.** The live planner's `max_tokens` is topped up in place via the hub's
  new event-sourced `add_budget` op (`POST /v1/agents/:id/budget`), so the planner and the workers
  it spawns can spend the additional tokens. If the run-level overrun had already started the
  supervisor's **wrap-up grace window**, the top-up cancels wrap-up and the run keeps going. If the
  planner had already failed, the handler waits briefly for the supervisor to mark the run failed
  and then resumes it.
- **Failed run.** Only when its `error`/`summary` mentions a token budget. The run is reset to
  `running` and a **fresh planner** is spawned carrying the grant through `run.token_grant_pending`
  (the HCL default 8M + the grant; the supervisor applies it on spawn and clears the field).
  Existing goals, facts, findings, assets and workspace are kept; old failed/cancelled agents are
  not reused. Intents left `pending`/`running` by the cancelled attempt are closed on resume
  (`skipped`/`failed`, reason `interrupted: run resumed by operator token grant … re-plan if still
  needed`) because their workers are gone; this also lets the supervisor's open-intent check settle.
- **Not revived:** completed/cancelled runs, vector runs that failed, and runs that failed on a
  non-token limit (tool calls, wall clock, agent count). The endpoint returns `400` with the reason;
  `warnings` are returned when another hard cap is also exhausted and the resumed run is likely to
  stop again. A `run` SSE event with `action: "tokens_added"` is emitted (event feed: **Tokens
  added**), and the response reports `agent_grant` / `pending_grant` / `resumed` / `revive_note`.

### 10.2 Implementation

- **Vendored runtime patch** (`vendor/subagent-net`, documented in
  `README.freenet-loophole.md`): `Event::BudgetAdded { tokens }` + `StepKind::BudgetAdded`
  (event-sourced: replicas, snapshots and reloads fold the same top-up; a failed agent is not
  auto-resumed, `resume` continues it with the larger budget), `Op::AddBudget` and the hub op
  `add_budget` → `POST /v1/agents/{id}/budget` (operators only; agents cannot change budgets;
  unlimited stays unlimited). `scripts/build-subnet.sh` rebuilt the sidecar
  (`target/subnet-vendor/debug/subnet`, 20:20:09).
- **Workbench**: `Run.token_grant_pending` (`src/model.rs`); `HubClient::add_budget`
  (`src/subnet/client.rs`); supervisor pending-grant application on planner spawn/reattach and
  wrap-up cancellation when a token overrun disappears (`src/subnet/supervisor.rs`);
  `grant_run_tokens` (`src/subnet/mod.rs`: budget arithmetic, agent selection/top-up, revive +
  stale-intent close + `State::reset_run_control`); `POST /api/runs/:id/tokens` and
  `parse_token_grant` (`src/server/mod.rs`); `State::reset_run_control` (`src/state.rs`);
  `web/app.js` button/modal/event rendering and `web/style.css` styles.
- **Docs**: README, `docs/API.md`, `docs/UI.md`, vendor README, this section.

### 10.3 Bugs found while verifying (all fixed and covered by tests)

1. **Revived runs were instantly cancelled.** `cancel_run_sandboxes` sets the run's transport-level
   `cancel` flag whenever a run finishes; the flag survived into the resumed run, whose new
   supervisor immediately took the "cancelled by operator" branch. Fixed with
   `State::reset_run_control(run_id)` called before starting the resumed supervisor.
2. **Grant eaten by the failure overshoot.** A failed run can have `tokens_used` above its old cap
   (the supervisor notices a poll after the call that crossed it and wrap-up lets the turn finish).
   Adding to the old cap only (e.g. 200 + 50,000 = 50,200 against 50,238 used) left no headroom.
   Fixed to start from `max(cap, row usage, hub usage)` + grant; the UI preview uses
   `max(cap, used)` + grant too.
3. **Stale open intents blocked the resumed run.** Intents from the cancelled attempt stayed
   `pending`/`running`; after the fresh planner finished all goals, the supervisor kept
   re-prompting for the 2 open intents until `max rounds reached`. Fixed by closing them on revive
   (above). This was also the source of a flaky integration test: the first failure can land in
   the goals phase (no intents) or after workers were assigned (stale intents), depending on
   scheduling; with the cleanup both paths complete.

### 10.4 Verification

- **Tests** (`RUSTC_WRAPPER= cargo test --lib --quiet`): **229 tests, 218 passed, 0 failed,
  11 ignored** (~93 s). New: `subnet::tests::token_grant_helpers`,
  `grant_tokens_tops_up_an_active_run` (real sidecar + mock LLM: live planner 8M → 10M, run cap
  1M → 3M, grant note persisted, run still active), `grant_tokens_resumes_a_token_budget_failed_run`
  (tiny cap fails → grant → fresh planner 8M + 5M = 13M, stale intents closed, run completes with
  the oracle-confirmed finding, pending consumed), `grant_tokens_during_wrapup_cancels_the_token_budget_failure`
  (run cap 400 overruns during monitoring → wrap-up requested → grant → wrap-up cancelled, planner
  8M → 13M, run completes past the old cap); server `token_grant_body_parsing`,
  `add_tokens_endpoint_validates_and_updates_vector_runs` (capped/unlimited vector runs,
  completed/cancelled/non-token-failed/vector-token-failed rejections, 400/404 validation).
  Token-grant tests were run 3× together to confirm the intent-flake is gone.
- **Vendored runtime tests**: `subnet-core`
  `budget_top_up_extends_remaining_replays_and_does_not_auto_resume`; `subnet` `tests/hub.rs`
  `add_budget_tops_up_an_agent_and_reaches_the_node` and
  `add_budget_is_a_noop_on_an_unlimited_budget` (SQLite: `SUBNET_TEST_DB=sqlite`). All pass.
- **Live UI** (Playwright, `http://127.0.0.1:8787`, final binary 20:53:16): `run_6cf62cb420f0`
  (failed corner: `planner agent … token budget exhausted`) shows **Add tokens**; the modal has
  presets `+5M / +10M / +15M`, default amount `5` (millions), live preview (`+15,000,000` after
  clicking +15M), subtitle "Run … stopped on its token budget. Adding tokens resumes it with a
  fresh planner — existing goals, facts, intents, findings and assets are kept." No page/console
  errors. The button is **absent** on `run_7feeaab89d58` (failed on tool-call budget) and
  `run_c10b73901963` (completed). Screenshot: `/tmp/live-tokens-modal.png`.
- **Live API / hub probes** (non-mutating): `POST hub /v1/agents/000b97cf…/budget {"tokens":0}` →
  `400 tokens must be positive` (op present on the new sidecar); completed run → `400 … already
  completed`; tool-call-failed run → `400 … non-token reason (tool-call budget exhausted
  (121 > 120))`; unknown run → `404`; zero → `400`; 2B → `400` single-grant limit. The freehole run
  `run_6cf62cb420f0` was left untouched: still `failed`, `token_budget=0`, `token_grant_pending=0`,
  `tokens_used=6,483,335` — clicking **Add tokens** (e.g. +5M) resumes it.
- **Isolated workbench E2E with the real LLM** (`/tmp/lp-tokens` on `127.0.0.1:18991`, real
  `deepseek-flash`, real sidecar; removed afterwards): created an operator-mode run with
  `token_budget=200`; it failed `token budget exhausted (24980 > 200)` (tokens_used 50,150). On the
  run page the **Add tokens** button opened the modal; `0.1` M previewed `+100,000` / new budget
  `150,150`; submitting returned `200 {resumed:true, token_budget:150150, budget_remaining:100000,
  pending_grant:100000, revive_note:"resumed by operator token grant (+100k tokens); prior: token
  budget exhausted (24980 > 200)"}`; the header switched to **RUNNING** with
  `50,150 tokens / 150,150`; the hub showed a fresh planner `c4bdd884…` with `max_tokens=8,100,000`
  (8M + 100k grant, pending consumed) while the old planner kept `8,000,000` and stayed cancelled.
  The resumed run spent 126,161 tokens (past the old 50,150 cap) and then ended on the run's
  `max_rounds=1` ("max rounds reached (1) with 1 open goal(s) and 0 open intent(s)"), after which a
  second grant was correctly rejected with that non-token reason. Zero UI errors.
- **Notes**: the grant does not raise `max_tool_calls`, `max_wall_secs` or `max_agents` (warnings
  say so when they are also exhausted); `run.token_budget`/`tokens_used` remain `u32` (saturating);
  the agent budgets in Settings/HCL are unchanged — per-run grants live on the run and its agents.

### 10.5 Final live state

- Server PID **1450286** (binary built **20:53:16**), sidecar PID **1450725** (hub port 43783,
  cluster v2, built 20:20:09 with `add_budget`), running primary lab testnet **`tn_61a0b0ef1bdf`**,
  `http://127.0.0.1:8787` healthy; the live Freenet node on **:7509 was never touched** (HTTP 200).
- Preserved data: 20 runs, 33 confirmed findings (32 earlier + `PROV-C-01`), 13 assets, 31 vectors
  (30 built-in + `custom.prov-c-01`), 31 skills; 56/56 agent tools. No live runs were started or
  resumed by this work; the failed freehole run and all earlier history remain intact.

## 11. Follow-up (same day): native steer composer below the transcript

Steering used to open a browser `window.prompt` from the header **Steer** button (no visible
history, no target choice, no feedback if delivery failed). It is now a first-class part of the
run page.

### 11.1 What changed

- **Composer below the transcript** (`#run-agents-panel`, after the transcript footer): a
  “Steer this run” box with a **Send to** select (default **Planner (default)**, plus every run
  agent as `role · short-id (status)`, refreshed as agents spawn/change state), a native
  `<textarea>` (Enter sends, Shift+Enter adds a newline, IME composition is respected), a
  **Send** button (disabled while empty/sending/terminal), an inline hint and a status/error
  feedback line. Typed text and the chosen target survive the 1.7 s/SSE re-renders (only the
  option list and enabled state are refreshed).
- **Delivery + feedback**: `POST /api/runs/:id/steer {message, agent_id?}`; the response message
  (`steer message sent to agent <id>`) is shown inline and as a toast; the textarea clears, the
  transcript refreshes (the hub mirror records the message as a `USER MESSAGE` in the agent's
  conversation), and failures show inline in red instead of a toast only. The API and
  `supervisor::steer` are unchanged (no backend changes).
- **Header Steer button** now switches to the Transcript tab, scrolls to the composer and focuses
  the textarea (and shows a short hint when the box is empty). `window.prompt` is gone from the
  web app.
- **States**: `autonomous` runs only (hidden for vector runs); disabled with
  “This run has finished — steering is unavailable.” on completed/failed/cancelled runs; the
  header Steer button remains hidden on terminal runs (as before).
- **Files**: `web/app.js` (composer markup, `renderSteerBox`, `setSteerFeedback`, `sendSteer`,
  event listeners, header action), `web/style.css` (steer composer styles), README and
  `docs/UI.md` updated.

### 11.2 Verification

- **Live UI, read-only** (Playwright, `http://127.0.0.1:8787`, binary 20:57:20):
  - `run_6cf62cb420f0` (autonomous, failed on its token budget): Transcript tab shows the
    composer visibly **below** the transcript (verified in DOM order and geometry), textarea,
    target select and Send all disabled, hint/placeholder “This run has finished — steering is
    unavailable.”, no header Steer button; screenshot `/tmp/live-steer-terminal.png`.
  - `run_7feeaab89d58` (autonomous, failed on tool-call budget): same disabled composer.
  - `run_c10b73901963` (vector run): composer hidden, no header Steer button.
  - No page or console errors.
- **Active steering E2E** (isolated workbench `/tmp/lp-steer` on `127.0.0.1:18991`, real
  `deepseek-flash` + real sidecar; removed afterwards): created an operator-mode autonomous run
  (`run_80abace549dc`, multi-step workspace-inventory goal) and drove the actual UI:
  - Default tab Overview → clicked the header **Steer** → Transcript tab active and focus on
    `run-steer-message`; composer visible below the transcript, enabled, options
    `Planner (default)` + `planner · 1b83c75c… (thinking)`, Send disabled while empty.
  - `Shift+Enter` inserted a newline without sending (`"first line\nsecond line"`, 0 steer
    requests); typing enabled Send.
  - Message 1 typed + **Enter**: `POST /steer` 200, request `{message: "STEER-E2E-1-…"}` (no
    `agent_id`), response `steer message sent to agent 1b83c75c-43e4-44d4-959f-358669a25117`;
    textarea cleared, Send re-disabled, inline green feedback; the message was found as an
    `inbox` event in the hub agent's event log (delivered to the planner) and appeared in the
    planner conversation as a `USER MESSAGE` (`/tmp/temp-steer-after-send.png`).
  - Message 2 with the target select set to the planner and the **Send** button: request included
    `agent_id: 1b83c75c-…`, 200, delivered to that agent's inbox and shown in its transcript.
  - Cancelled the run: the composer became disabled with the finished hint and the header Steer
    button disappeared. Zero UI errors. Screenshots: `/tmp/temp-steer-composer.png`,
    `/tmp/temp-steer-after-send.png`, `/tmp/temp-steer-terminal.png`.
- **Live state after the rebuild/restart**: server PID **1454141** (binary built **20:57:20**),
  sidecar PID **1454263** (port 43799, cluster v2), running primary lab testnet
  **`tn_9f1946b7dc1b`**, `:7509` untouched; 20 runs / 33 findings / 13 assets / 31 vectors /
  31 skills preserved; no live run was steered or resumed.

## 12. Follow-up (same day): export a finding as Markdown + multi-select ZIP of Markdown

Findings could previously leave the workbench only as part of a generated report (or as raw
evidence). They can now be exported individually as standalone Markdown, or multi-selected on
the Findings page and downloaded as one ZIP of `.md` files.

### 12.1 What changed

- **Single finding — `GET /api/findings/:id/export`** returns `text/markdown; charset=utf-8`
  with `Content-Disposition: attachment; filename="<code-or-id>.md"` and
  `X-Content-Type-Options: nosniff`. The document is a standalone security write-up: heading
  `# [Severity] CODE — Title`, provenance line, and the **same finding body used by full
  reports** (field table, summary, root cause, exploit steps, observations, evidence manifest
  with blake3 hashes, remediation, technical details), followed by `## Source run and target`
  (run goal/status/planner/model/budgets, target testnet + nodes, target instance),
  `## Methodology` and `## Limitations`. The finding body, scope table, methodology and
  limitations were factored out of `render_markdown` so reports and exports cannot drift.
  Evidence is still listed as metadata/hashes only, never raw bytes.
- **Selected findings — `POST /api/findings/export`** accepts `{ "ids": ["<finding id>", ...] }`
  (`finding_ids` is accepted as an alias), trims and dedupes ids, keeps request order, and caps
  one request at **500** findings. It returns `application/zip` as
  `loophole-findings-<n>-<UTC-stamp>.zip`. Empty, malformed or oversized selections are `400`;
  any unknown id is `404` (`unknown finding(s): ...`). Nothing is persisted or mutated.
- **ZIP writer (`src/zip.rs`, no new dependency):** a small, deterministic ZIP32 writer using
  method 0 (`STORE`), CRC-32 via the existing `flate2` CRC, UTF-8 names, Unix `0644` attributes,
  DOS timestamps and no extra fields/data descriptors; output is readable by `unzip`, Python
  `zipfile`, Finder and Explorer. Entry names are sanitized to `[A-Za-z0-9._-]`, derived from
  the finding `code` plus the id (or a short id suffix when ids do not embed the code), with
  case-insensitive `-2`, `-3`, … suffixes for repeated stems. All entries in one ZIP share one
  generated-at timestamp.
- **Findings page (`#/findings`):** every card and table row has a selection checkbox, and each
  card has an **MD** link / each table row has an export icon for a single finding. A bulk bar
  above the list always shows **Select all visible**, the selected count (including how many
  selected findings are hidden by the current filters), **Clear**, and **Export ZIP of MD**
  (disabled until a finding is selected; shows a “Building ZIP…” busy state, then a toast with
  the count, filename and size). Selection lives in page state and survives search/filter
  changes, the card/table toggle and SSE/refresh reloads; ids that disappear are pruned. The
  table adds checkbox and Export columns; card controls are siblings of the card link (never
  nested interactive elements).
- **Finding detail (`#/findings/:id`):** an **Export MD** button sits in the header next to
  triage, and the Deliver panel also offers **Export MD** alongside Generate report/Reports.
- **Files:** `src/zip.rs` (new), `src/lib.rs`, `src/report.rs`, `src/server/mod.rs`,
  `web/app.js`, `web/style.css`, README, `docs/API.md` and `docs/UI.md` updated.

### 12.2 Verification

- **Automated:** full suite `cargo test --lib` → **225 passed, 11 ignored** (236 tests; 7 new):
  `zip::tests::{stores_entries_with_crc_names_and_structure, empty_archive_and_large_entry_are_valid, crc32_matches_reference_vectors}`;
  `report::tests::{single_finding_markdown_is_standalone_and_reuses_detail_blocks, export_stems_are_safe_and_unique_for_shared_codes, export_finding_markdown_and_zip_are_self_contained}`;
  `server::tests::finding_markdown_and_zip_export_endpoints` (headers, body, dedupe/order,
  `finding_ids` alias, 400/404 paths and the 500 cap). Existing report tests still pass after
  the shared-block refactor. `node --check web/app.js` passes.
- **Live API** (`http://127.0.0.1:8787`, final binary 21:13:45):
  - `GET /api/findings/FDA-R-07/export` → `200`, 12,072 bytes, `text/markdown; charset=utf-8`,
    `attachment; filename="FDA-R-07.md"`, `nosniff`; document starts
    `# [Critical] FDA-R-07 — Private-room takeover…` and includes the finding body, source
    run/testnet/instance, methodology and limitations.
  - `POST /api/findings/export` with all **33** ids returned `200`, 398,388 bytes,
    `loophole-findings-33-20261226-201427.zip`;
    Python `zipfile.testzip()` reported no bad entries, all 33 names were unique and matched
    `[A-Za-z0-9._-]+\.md`, every entry was a standalone document, and `unzip -t` reported no
    errors. A 4-id request with a duplicate (`FDA-R-07`, `finding_984cf6f515ee`,
    `FDA-R-03-f5cc0b`, duplicate `FDA-R-07`) produced a 3-entry ZIP with names
    `FDA-R-07.md`, `FDA-R-03-984cf6f515ee.md`, `FDA-R-03-f5cc0b.md` (shared code disambiguated).
  - Errors: `{}` → `400` (`expected a JSON body with an "ids" array…`), `{"ids":[]}` → `400`
    (`select at least one finding to export`), `{"ids":["nope"]}` → `404`
    (`unknown finding(s): nope`), `GET /api/findings/nope/export` → `404`.
- **Live UI** (Playwright/Chromium on the real workbench; no console or page errors):
  - 33 finding cards, 33 selection checkboxes and 33 **MD** links; checkbox/MD controls are
    top-aligned (15 px/12 px from the card top) and outside the card anchor. Selecting
    `FDA-R-07` + `finding_984cf6f515ee` showed “2 selected”, enabled **Export ZIP of MD**
    (title “Download 2 findings as Markdown files in one ZIP”) and highlighted both cards;
    unchecking one showed the singular title “Download 1 finding as a Markdown file in one ZIP”.
    The downloaded ZIP (`loophole-findings-2-20261226-201419.zip`, 23,743 bytes) passed
    `zipfile.testzip()`, contained exactly `[FDA-R-07.md, FDA-R-03-984cf6f515ee.md]` and no
    cross-finding content; toast: “ZIP export ready · 2 findings · … · 23 KB”.
  - **Clear** reset to “0 selected”, zero checked inputs and a disabled ZIP button. Switching
    to table view kept the selection; the table has the pick + Severity/Finding/Code/Class/
    Status/Conf./Evid./Updated/Export columns, 33 row export links and non-wrapping codes.
    In an earlier run, **Select all visible** on the confirmed filter selected all 33 rows, then
    filtering to Negative control showed “33 selected · 28 outside current filters”; selecting
    one row showed “1 selected”.
  - Single exports from a card **MD** link, a table row export icon, the detail header **Export
    MD** and the Deliver-panel **Export MD** each downloaded `FDA-R-07.md` (12,072 bytes) and
    left the page hash untouched; detail had two export links and the updated Deliver copy.
  - Screenshots: dark theme `/tmp/final-findings-export-dark.png`,
    `/tmp/final-findings-table-dark.png`, `/tmp/final-finding-detail-dark.png`; light theme
    `/tmp/final-findings-cards.png`, `/tmp/final-findings-table.png`,
    `/tmp/final-finding-detail.png`.
- **Live state after the final rebuild/restart**: server PID **1475982** (binary built
  **21:13:45**), sidecar PID **1476128** (port 43883, cluster v2), running primary lab testnet
  **`tn_69295d06ab50`**, `:7509` untouched; 20 runs / 33 findings / 13 assets / 31 vectors /
  31 skills preserved. Export endpoints are read-only; no live run was started, steered or
  resumed and no workbench data was mutated.

## 13. Follow-up (same day): shared code artifacts library

Operator request: add **code artifacts** that can be shared between workers (for example
decompiled contracts), persist between sessions and are shared workbench-wide. Choices made
with the operator: named multi-file bundles (text/code + optional small binaries), persistent
library with optional asset(+version) link, agent MCP tools + compact `run_context` summary +
copy into `/workspace` for execution, immutable revisions, a dedicated **Code artifacts** page
with asset/finding links, run agents may write (clean-room retester excluded by default),
humans curate/edit/delete, and explicit caps.

### 13.1 What was delivered

| Workstream | Location | Summary |
| --- | --- | --- |
| Store | `src/code_artifacts/{mod,store,tests}.rs`, models in `src/model.rs`, tables in `src/db.rs`, `Config::code_artifacts_dir()` in `src/config.rs` | `CodeArtifact` / `CodeArtifactVersion` / `CodeArtifactFile`; SQLite rows (`code_artifacts`, `code_artifact_versions`) plus content-addressed blobs at `<data>/code-artifacts/blobs/<2>/<blake3>`. Immutable versions are full snapshots built from a base version + file upserts − `remove_paths`; no-op and empty versions rejected. A process-local mutation lock prevents blob-GC races; delete removes rows and garbage-collects unreferenced blobs. Limits: 4 MiB/file, 16 MiB/version, 200 files/version, 100 versions/artifact, 500 artifacts, 32 MiB request body. Paths are relative POSIX (no `..`, leading `/`, `:`, control characters; `\` normalized); text is auto-detected UTF-8 or forced via `encoding`; base64 accepts any bytes. |
| Links & queries | `src/code_artifacts/store.rs` | At most one optional contract asset (+ version belonging to it) and one optional finding; `asset_version_id` alone derives its asset, changing/clearing the asset clears a stale version; tri-state PATCH keeps omitted fields and clears with `null`/`""`. `run_id` filtering matches the creator run, any version's run, or a linked finding's run. List `q` searches metadata, tags, ids, version notes and file paths (not file contents); list descriptions are capped at 400 chars. `run_context_summary` returns `{count, shown, truncated, artifacts[≤10], tools[6], note}` prioritizing artifacts linked to the run's assets/findings, then recent, with no file bodies. |
| REST API | `src/code_artifacts/http.rs`, merged in `src/server/mod.rs` | `GET/POST /api/code-artifacts`, `GET/PATCH/DELETE /api/code-artifacts/:id`, `POST /:id/versions`, `GET /:id/download`, `GET /:id/versions/:version/download`, `GET /:id/versions/:version/files/{*path}?download=1`. `200/400/404/409` JSON errors (`{error}`), `nosniff`, per-file `x-code-artifact-version`/`x-code-artifact-blake3`; create/version/update/delete emit SSE `code_artifact` events. Full contract documented in `docs/API.md`. |
| Agent tools & policy | `src/code_artifacts/tools.rs`, `src/agent_mcp/{tools,http}.rs`, `src/subnet/{policy,hcl,http}.rs`, `src/retest/{runner,tools}.rs`, prompts, skills | Six tools, both roles: `artifact_list`, `artifact_get`, `artifact_materialize`, `artifact_create`, `artifact_version_add`, `artifact_update` (tool counts **62 control / 62 tools**). `artifact_create`/`artifact_version_add` accept agent-only `workspace_path` per file (resolved host-side from the caller run's `/workspace`, base64-inlined before store, max 4 MiB); `artifact_materialize` copies a version into `/workspace/artifacts/<id>-v<version>/` (or `target_dir`, overwrite default false, symlink/escape guarded). `artifact_list`/`artifact_get` are idempotent; the goals agent may read but not mutate; clean-room retesters are excluded by the policy allowlist, MCP dispatch, `retest_context`, and the retester prompt. `run_context` carries the compact `code_artifacts` summary; the supervisor context has a compact Code artifacts section and tool briefing; prompts/skills (`agent-toolbox`, `target-provisioning`) document the workflow and the untrusted-data rule. Agent tool body limit raised to 32 MiB and the pre-tool hook route got `DefaultBodyLimit::max(32 MiB)`. |
| UI | `web/index.html`, `web/app.js`, `web/style.css` | Sidebar **Code artifacts** + routes `#/code-artifacts` and `#/code-artifacts/:id`; list with search, kind/language filters, removable asset/finding filter chips and cards with sibling Open / ZIP / Edit metadata / Delete; create modal with metadata, tags, asset+version, finding, multi-file upload, editable staged paths, pasted text file, binary base64 and client-side caps. Detail page: Download ZIP, Add version, Edit metadata, Delete; version selector, lazy file tree + line-numbered viewer (bounded), binary hex dump, copy/raw download/blake3; inline text edit on the latest version → new version; Add-version modal (base version, upserts, removals); version history ZIP links; provenance/links/identity panels; SSE refresh deferred while editing. Asset detail (`#asset-artifacts`) and finding detail (`#fd-artifacts`) panels are lazy-loaded with refresh/SSE, ZIP links and **New artifact** deep links (`?new=1&asset_id=…` / `?new=1&finding_id=…`); global search includes a Code artifacts group. |
| Docs | `README.md`, `docs/API.md`, `docs/UI.md`, prompts, skills | Routes, tools, limits, CLI-visible settings, page map, component/query-parameter inventory and prompt guidance updated. |

### 13.2 Automated verification

- `RUSTC_WRAPPER= cargo test --lib --quiet` → **250 tests, 239 passed, 0 failed, 11 ignored**
  (ignored are the existing environment-gated real-sandbox/live-network tests).
- New code-artifact coverage (11 tests): `src/code_artifacts/tests.rs` (8: create/versions/links/
  filters/ZIP, delete + GC + dedupe, validation/paths/sizes/encoding/caps, persistence across
  reopen, run-context prioritization/truncation, HTTP router CRUD/errors, blob-path containment,
  tools dispatch + `workspace_path` + materialize + role guards), `http.rs` (1), `tools.rs` (2:
  tool definitions/roles and roundtrip). Additional tests: agent
  `code_artifact_tools_roundtrip_and_role_gating`, supervisor
  `context_text_lists_code_artifacts_and_tool_briefing`, policy/HCL registry checks, settings
  removed-limit rejection, autonomous-run budget persistence, HCL `search_history` and
  unlimited `max_children`, and `run_context`/`testnet_info` cluster-name assertions.
- `node --check web/app.js` passes; `git diff --check` is clean.

### 13.3 Live workbench UI end-to-end (Playwright, real backend)

Run on `http://127.0.0.1:8787` against the real backend with the release binary (all actions
through the browser; no console or page errors):

- **Create:** opened `#/code-artifacts` → **New artifact**, uploaded `decompiled.js` and binary
  `state.bin`, pasted `src/poc.js`, linked asset `asset_calliope_web` / version
  `aver_preset_calliope_web` and finding `FDA-R-07` → artifact `caf_1a225b89d245`
  ("E2E Decompiled Bundle"), v1 with 3 files / 75 B and 1 version row.
- **Viewer:** text file rendered with line numbers and **Edit latest**; `state.bin` rendered as a
  hex dump with editing disabled; raw bytes readable via download.
- **Versions:** inline edit → v2 (content changed); **Add version** from v2 adding `extra.txt`
  and removing `state.bin` → v3; 3 version rows; viewing v1 showed only **Edit latest**.
- **ZIPs:** v3 `E2E-Decompiled-Bundle-v3.zip` (411 B) and v1 `E2E-Decompiled-Bundle-v1.zip`
  (389 B) were downloaded and validated with Python `zipfile`: exact names
  `[decompiled.js, extra.txt, src/poc.js]` / `[decompiled.js, src/poc.js, state.bin]`, matching
  contents (including the raw `state.bin` bytes 0–5) and no CRC errors.
- **Panels:** asset detail Code artifacts panel showed count 1 with row "E2E Decompiled Bundle"
  and a ZIP link; New artifact deep link `#/code-artifacts?new=1&asset_id=asset_calliope_web`.
  Finding detail panel showed the same artifact and `?new=1&finding_id=FDA-R-07`.
- **Metadata:** renamed to "E2E Decompiled Bundle (renamed)" and cleared asset/finding links
  (UI sends `""`); links disappeared and tags updated.
- **Search & delete:** global search hit showed the Code artifacts group; deleting the artifact
  left the list at `0 of 0 artifacts`, DB `code_artifacts`/`code_artifact_versions` rows at 0/0
  and no blobs; old live counts (20 runs / 33 findings / 13 assets / 31 vectors / 31 skills)
  were unchanged.
- Screenshots: `/tmp/live-ca-detail.png`, `/tmp/live-ca-create-modal.png`,
  `/tmp/live-ca-asset-panel.png`, `/tmp/live-ca-finding-panel.png`,
  `/tmp/live-run-cluster-target.png`; ZIPs `/tmp/live-ca-v1.zip`, `/tmp/live-ca-v3.zip`.

### 13.4 Real-LLM agent E2E: persistence and cross-session reuse

A temporary workbench (`/tmp/lp-ca-agent` on `127.0.0.1:18991`, real DeepSeek
`deepseek-flash`, debug sidecar) was used for real-agent verification and then removed:

- **Run 1** (`run_88b08a2a54a2`, planner `0fc38c77-a97c-4b08-b20c-41ee37e1ff73`) completed.
  Its planner actually called the built-in `search_history` tool with
  `{"pattern":"shared code-artifact library","page":1}` → `messages:2, matches:1` (one hit on
  its own prompt; the second message was summarised), and called `control.artifact_create`
  successfully. Created artifact `caf_276068656b58` `e2e-shared-code` (kind `notes`, language
  `Text`, message "initial real-LLM version", file `hello.txt` = `hello from the shared code
  library\n`, 35 B, blake3 `98935fa1ee8eeebcb3a63d94e4921f8836c2c9c6d0a93f6db6f59bbeb50d80a3`),
  provenance `created_by=agent`, planner, run. Raw file GET returned the content.
- **Restart persistence:** the temp server (and its sidecar) was restarted on the same data
  dir; `GET /api/code-artifacts` still returned the artifact (`count=1`, latest version 1).
- **Cross-session read:** a second real-LLM run (`run_c18593a9d55b`, fresh planner
  `46c05480-a9a9-4f0e-8b98-ec1635cc6e2d`) completed and its recorded tool calls include
  `control.run_context` (ok) and `control.artifact_get` (ok; args `artifact_id`, `path`).
  Its planner report states `code_artifacts.count = 1`, names `e2e-shared-code`
  (`caf_276068656b58`), and quotes `hello.txt` verbatim. (It also attempted `goal_prove`,
  which the server correctly rejected because the operator goal was oracle-worded and no
  confirmed finding existed; it then abandoned the goal with a reason. This is expected
  validation behaviour, not a library defect.) The library remained 1 artifact / v1 after
  the run.
- **Direct agent-tool checks** (bearer token, run-1 planner meta): `run_context` returned
  `code_artifacts {count:1, shown:1, truncated:false, artifacts:[…], tools:[6], note}`;
  `artifact_get` returned the 35-byte content with matching blake3; `artifact_materialize`
  copied the version to `artifacts/caf_276068656b58-v1` and reported
  `/workspace/artifacts/caf_276068656b58-v1/hello.txt`, present on the host under the run
  workspace (`runs/run_88b08a2a54a2/workspace/...`).
- Cleanup: temp server/sidecar stopped, `:18991` down, `/tmp/lp-ca-agent` removed.

### 13.5 Notes and limitations

- `q` on REST list and `artifact_list` searches metadata/paths/notes, not file contents;
  `artifact_get` reads bounded content slices. Versions are immutable full snapshots (no
  diffs/merges); identical manifests are rejected with `409 no changes`.
- Artifact contents are untrusted data; the tool prompt/result notes say so and the clean-room
  retester cannot call artifact tools or see the library. Role exclusion is covered by unit
  tests and policy/allowlist checks (no live retester artifact call was exercised).
- Limits are enforced server-side (see 13.1); the UI mirrors the client-side caps.

## 14. Follow-up (same day): history search, cluster-named testnets, limit removal and clean restart

### 14.1 Cross-session history search (`search_history`)

- `src/subnet/hcl.rs` now writes `search_history = true` into **every** agent type block (5
  agents: goals, planner, worker, reverse, retester); a unit test asserts the count is 5 and
  that the generated HCL contains it. The built-in tool searches the agent's whole
  conversation history, including messages compaction summarised away (oldest hits first, 20
  per page; `search_history(pattern, page?)`).
- Prompts (`planner`, `worker`, `reverse`, `goals`, `retester`) and the agent-toolbox skill
  explain when to use it to recover earlier goals/ids/facts/commands instead of guessing.
- Verified live in the real-LLM run-1 transcript (§13.4): the planner actually invoked
  `search_history`, and the runtime returned `{"pattern":"shared code-artifact library",
  "messages":2,"hits":[…],"matches":1,"page":1,"pages":1,"next_page":null}`.

### 14.2 Testnet targets named by cluster name

- **Backend context:** `run_context` now includes a top-level `target_testnet_cluster`
  (cluster name + id) and `testnet.testnet.cluster_name`; `testnet_info` adds
  `cluster_name` and a note naming the cluster; the supervisor's run context renders
  `- Target testnet cluster: **primary** (`tn_…`, status=running)`, the target instance as
  `Target instance: … (on target testnet cluster **primary** (`tn_…`))` and an explicit
  `Target testnet cluster for this run: **primary** (`tn_…`)` line; the clean-room retest
  context adds `testnet.cluster_name`. Prompts for planner/worker/reverse/goals/retester
  instruct agents to mention the cluster name together with its id.
- **UI:** run list target cell and run detail target chip show `primary · tn_…` with the title
  `Target testnet cluster: primary (tn_…)`; New Run, Fork, Vector and Import modals label the
  selector **Target testnet cluster** and list options like `primary — running · 3 node(s)`.
- **Verified:** on the pre-restart live data, run list/detail chips read
  `primary · tn_6930157…` with title `Target testnet cluster: primary (tn_69301575f25b)`
  (screenshot `/tmp/live-run-cluster-target.png`); unit tests assert the supervisor/run_context
  text (`context_text_names_testnet_cluster_and_states_limits_are_removed`,
  `skills_vectors_and_testnet_info`). On the clean workbench the New Run modal shows
  `Target testnet cluster` with `primary — running · 3 node(s)` and the testnet page names
  `primary` / `tn_b1889d208118` (screenshots `/tmp/clean-new-run.png`,
  `/tmp/clean-testnet.png`). Lower-level deployment tables/retest metadata still show short
  testnet ids where they refer to a deployment rather than the run target.

### 14.3 Subagent-spawn and tool-call limits removed

Operator request: remove the subagent spawn limit and the tool-call limit.

- **Settings:** removed `agent_planner_max_children`, `agent_default_max_tool_calls` and
  `agent_default_max_agents` from `src/state.rs` (fields/defaults/constants) and from the
  settings view/validation in `src/server/mod.rs`. `PUT /api/settings` now rejects those keys
  with `400` ("… was removed …") both as a single-key body and inside a bulk map; the view no
  longer contains them. Existing tests were updated and assert both forms.
- **Generated HCL / runs:** `max_children` is always `u32::MAX` (rendered
  `max_children = 4294967295`), worker count is `u32::MAX`; autonomous runs always store
  `worker_count = 0`, `max_tool_calls = 0`, `max_agents = 0` and ignore legacy request fields
  (`0` = unlimited). Vector-mode runs keep their 1–16 worker validation.
- **Enforcement:** the supervisor no longer checks tool-call or agent caps, and the run context
  / prompts state `No subagent-spawn limit and no tool-call limit` (with a note that token,
  wall-clock, re-prompt and per-agent token budgets still apply). The removed token-grant
  warnings are gone; only the wall-clock warning remains. Prompt wording in `planner`/`worker`
  dropped "spawn at most the configured number" in favour of unlimited concurrency within the
  token/wall budgets. Still enforced: token budgets, wall clock, max rounds/re-prompts,
  per-agent token budgets, lab testnet caps (≤3 running, ≤1 gateway, ≤2 peers), sandbox/network
  allowlists and the clean-room retester allowlist.
- **UI:** New Run modal and Settings no longer show max-tool-call/max-agent/planner-children
  fields; autonomous runs hide the worker-count field (vector mode keeps 1–16); budget copy
  explains there is no spawn or tool-call cap.
- **Verified:** `/api/settings` has no removed keys and PUT returns `400`; clean HCL has
  `search_history = true` ×5 and `max_children = 4294967295`; tools count 62/62; the live/clean
  New Run modal has `hasMaxToolCalls: false`, `hasMaxAgents: false`, token/wall/re-prompt fields
  present and workers hidden; Settings has none of the removed fields and says there is no
  subagent-spawn or tool-call cap. Legacy runs in the backup DB may still store old
  `max_tool_calls`/`max_agents` values, but they are ignored by the current code.

### 14.4 Clean data dir: backup and fresh start

Operator request: after everything is done, restart Loophole with a clean data dir (back up
the old data dir and start from scratch).

| | Pre-restart | After clean restart |
| --- | --- | --- |
| Server | PID 1519155, binary built 21:49:43, data dir `freenet-loophole/data` | PID 1525116, same binary 21:49:43, fresh `data/` |
| Sidecar | PID 1519286, port 44141, cluster v4 hash `c22ac16b…` | PID 1525245, port 40755, cluster v1 hash `c22ac16b…` |
| Lab testnet | `tn_019a336a48dc` **primary**, 3 running nodes | `tn_b1889d208118` **primary**, 3 running nodes |
| Runs / findings / code artifacts | 20 / 33 / 0 | 0 / 0 / 0 |
| Evidence / reports | existing from prior runs | 0 / 0 |
| Assets | 13 | 7 seeded presets |
| Vectors / skills | 31 / 31 | 30 built-in / 31 |
| Data size | 74 MB | 8.5 MB |
| `:7509` | PID 4957, HTTP 200 | PID 4957, HTTP 200 (untouched) |

- **Backup:** the entire old data dir was moved (same filesystem) to
  **`/home/maciej/freenet-rev/freenet-loophole-data-backup-full-20261226-215607`** (74 MB at
  move; 70 MB on disk after WAL settling). It retains `loophole.db` (verified
  `runs=20`, `findings=33`, `assets=13`), `runs/`, `code-artifacts/`, `reports/`, `evidence/`,
  `testnets/`, `subnet/`, `contract-assets/`, `crate-cache/` etc. The previous backup
  `…-20261226-192738` was left untouched. The old 31st vector was the custom vector
  `custom.prov-c-01` created during the target-provisioning E2E; the clean catalog is the 30
  built-ins. To restore, stop the server and swap the backup dir back to `data/` (not done).
- **Stop:** the old server received `SIGTERM`; it did not exit within 25 s and was `SIGKILL`ed,
  after which its remaining children (3 `freenet network` nodes + the sidecar) were terminated.
  `:8787` was confirmed down; `:7509` remained HTTP 200 throughout.
- **Fresh start:** `./target/release/freenet-loophole serve --testnet --peers 2` started from
  the clean data dir (log `/tmp/loophole-serve.log`, PID in `/tmp/loophole-serve.pid`); health
  `ok`, LLM configured from the environment, sidecar running, new primary testnet 3/3 alive.
  Clean-data checks: 0 runs, 0 findings, 0 code artifacts, 0 evidence, 0 reports, 7 seeded
  asset presets, 30 vectors, 31 skills; HCL `search_history = true` ×5 and
  `max_children = 4294967295`; removed settings absent; `/api/agent/tools` 62 control / 62
  tools with the 6 artifact tools in both roles.
- **Clean-state Playwright smoke (read-only, 0 console/page errors):** Overview and all pages
  render; Code artifacts shows `0 of 0 artifacts`, empty state and **New artifact**
  (`/tmp/clean-code-artifacts.png`); Assets shows 7 cards; Agent runs has 0 rows; New Run modal
  has no max-tool-call/max-agent fields, hides workers for autonomous mode, labels the target
  **Target testnet cluster** with `primary — running · 3 node(s)` (`/tmp/clean-new-run.png`);
  Settings has no removed limit fields and states there is no subagent-spawn/tool-call cap
  (`/tmp/clean-settings.png`); Test network shows `primary` / `tn_b1889d208118` running
  (`/tmp/clean-testnet.png`); Overview `/tmp/clean-overview.png`. Findings, Evidence, Vectors,
  Skills and Reports pages also rendered.
- **Final state (as verified at ~21:57 CET):** the live workbench at
  `http://127.0.0.1:8787` was the fresh, empty instance; all previous runs, findings, assets,
  evidence, reports, testnets and the custom vector are preserved in the backup directory. The
  clean-start server, fresh `primary` testnet, sidecar, 8.5 MB data dir and the 30-vector /
  31-skill catalog remain as described above.
- **After verification:** at **21:58:40 CET** an autonomous run `run_4d0d8c1e80a3`
  ("audit and exploit https://github.com/scobru/freehole", `goal_mode=autonomous`, 20M token
  budget) was created through the live workbench and is running (planner + a `reverse` worker;
  intent "Fetch, map and provision scobru/freehole target"; `max_tool_calls=0`,
  `max_agents=0`, `worker_count=0`). It was not created by the verification scripts or tests
  (which use isolated temp data dirs) and was left untouched; the clean-state counts above are
  the snapshot taken before that run, and the clean-state screenshots predate it.

## 15. Follow-up (same day): worker budgets inherit from the planner; goals budget raised; grant fixes

### 15.1 What went wrong on the live freehole run

The operator's `freehole` run (`run_4d0d8c1e80a3`) showed two budget failures while the run
still had plenty of headroom:

- Workers `c7f6b1a2-a238-48e3-ae04-98729b81596a` (2,034,166 tokens used) and
  `49894034-9ef9-43ad-83c4-3fba39ee1421` (2,047,908) failed with
  `worker agent failed: token budget exhausted (… used or reserved for children)` while the
  run budget was already 20M→35M (planner 23M, 2.2M used + 9M reserved, ~12M free).
- Cause: the generated HCL gave `loophole-worker` a fixed `max_tokens = 2,000,000` (reverse
  `3,000,000`). subagent-net's `spec_for` grants a child
  `min(type_max_tokens, planner_remaining / 2)` and reserves that from the parent, so the 2M
  type cap prevented inheritance even though the planner had far more budget.
- A second mismatch: the planner's type budget (default 8M) was not aligned to the run token
  budget. A run budget above 8M (20M/24M/35M) was therefore only partly reachable by the
  planner tree: grants raised the run and planner budgets by the same amount and kept the
  initial gap (e.g. 35M run vs 23M planner).
- On the next run (`run_1b1c5133745a`, `scobru/freetunes`) the goals agent
  `70d36d29-e862-40cf-8b6a-bbe367cb2998` failed at 155,308 tokens against the 150,000 default
  after it had already added all 6 proposed goals + operator root (it was finishing the
  decomposition). The operator's +15M grant then resumed the run with a fresh planner, but the
  goals agent stayed failed and the summary carried `prior: goals agent … failed: token budget
  exhausted`. A grant made while a goals agent is still working did not top up that agent at
  all (it was only queued for the future planner).

### 15.2 What changed

#### Worker/reverse budgets inherit from the planner

- `AGENT_WORKER_TOKENS_DEFAULT` and `AGENT_REVERSE_TOKENS_DEFAULT` are now **`None`**
  (unlimited = omit `max_tokens` in HCL). subagent-net's runtime treats an unlimited child type
  as *inherit*: each spawned worker/reverse gets up to half of the planner's remaining tree
  budget (reserved from the tree), bounded by the run token budget. Workers are no longer
  capped at 2M/3M; set a finite `agent_worker_token_budget` / `agent_reverse_token_budget` in
  Settings to impose an explicit per-type cap again. Goals (now 1M default) and clean-room
  retester (2M default) remain separate roots and do not inherit from the planner.
- `run_context.rules`, the supervisor context's Budgets section, the agent prompts
  (`planner`, `worker`, `reverse`), `skills/agent-toolbox`, and README/API/UI explain the rule
  and that a child's reservation stays with it for the rest of the run (so the planner should
  keep intents focused and watch `list_agents` for remaining/reserved budget). The Settings UI
  and New Run modal explain the defaults; worker/reverse show **Unlimited** by default.

#### Planner tree aligned to the run token budget

- New `Sup::planner_budget_top_up` + `Sup::ensure_planner_tree_budget` in
  `src/subnet/supervisor.rs`: when a run has a finite `token_budget` and the planner has a
  finite `max_tokens` below it, the supervisor tops the planner up via the hub's
  `add_budget` (a `BudgetAdded` event + run note `planner tree budget aligned to run token
  budget: +X (before → target)`). It runs after planner spawn (goals→planner and direct
  planner), on restart reattach, and once in the monitor loop; a pending operator grant resets
  the check. An unlimited planner is left unlimited; an unlimited run budget (0) leaves a
  finite planner budget alone. Operator "Add tokens" still raises run + planner together, and
  the run-level cap remains the hard limit. `run_context`/`context`/docs state that the run
  token budget is the hard cap.

#### Goals agent: 1M default and grants during decomposition

- `AGENT_GOALS_TOKENS_DEFAULT` and `GOALS_MAX_TOKENS` raised **150,000 → 1,000,000**
  (settings validation range stays 0–5M; `unlimited` still supported). The goals phase reads
  `run_context`, skills and writes a full goal tree + constraints in one pass; 150k was
  repeatedly exhausted just before completion on larger targets.
- `grant_run_tokens` (`src/subnet/mod.rs`): with no live planner yet, a grant now **tops up a
  live, non-idle goals agent immediately** (`agent_grant` has `role: "goals"`, a run note
  `operator token grant +X applied to goals budget`, and the response message names the goals
  budget) **and** queues the same grant for the planner spawned after decomposition (existing
  `token_grant_pending` behavior). A grant made before the goals agent spawns is applied to it
  at spawn as before (consume=false, then planner). The response message is role-aware
  (`planner budget …` / `goals budget …`). Failed-run resume semantics are unchanged (fresh
  planner; existing goals are reused; if no proposed goals exist a fresh goals agent gets the
  queued grant).

#### Files

`src/state.rs` (defaults), `src/subnet/{hcl,supervisor,mod,tests}.rs`,
`src/agent_mcp/tools.rs` (`run_context.rules`), `src/server/mod.rs` (test),
`prompts/agent/{planner,worker,reverse}.md`, `skills/agent-toolbox/SKILL.md`,
`web/app.js`, `README.md`, `docs/{API,UI,ARCHITECTURE,SKILLS}.md`.

### 15.3 Verification

#### Automated

- `RUSTC_WRAPPER= cargo test --lib --quiet` → **252 tests, 241 passed, 0 failed, 11 ignored**
  (ignored = existing environment-gated real-sandbox/live-network tests). Release binary
  rebuilt: `target/release/freenet-loophole` at **22:29:05 CET**.
- New/updated coverage:
  - `state::tests::agent_budget_settings_defaults_and_unlimited_overrides` — worker/reverse
    default `None`, goals default `Some(1_000_000)`.
  - `subnet::hcl::tests::from_state_uses_persisted_agent_budget_settings` — default generated
    HCL omits `max_tokens` for worker/reverse, keeps planner 8M and goals 1M; explicit finite
    caps still render; unlimited still omits all.
  - `server::tests::settings_budget_validation_view_and_restart_refusal` — view shows
    `agent_goals_token_budget = 1000000`, worker/reverse `unlimited`.
  - `subnet::supervisor::tests::planner_budget_is_aligned_to_the_run_token_budget` —
    `(8M, 20M) → +12M`, `(8M, 35M) → +27M`, above-budget/unlimited/zero cases → 0.
  - `context_text_names_testnet_cluster_and_states_limits_are_removed` — planner context
    explains worker inheritance, the half-of-remaining grant and the planner top-up.
  - `subnet::tests::autonomous_supervisor_full_loop` (mock LLM + real sidecar): default 9M run
    budget → planner budget **9M** (aligned from HCL 8M), the two spawned workers inherit
    **>2M** budgets (asserted live from hub `list_agents`); full run still completes with the
    existing goals/facts/findings/approvals checks.
  - `subnet::tests::grant_tokens_tops_up_the_live_goals_agent_and_the_planner` (new, real
    sidecar + mock LLM): while the goals agent is actively decomposing at its 1M default, a
    +500k grant returns `agent_grant.role=goals`, `1M → 1.5M`, `pending_grant=500k`, message
    `goals budget 1M → 1.50M; 500k token grant queued for the next planner`; the queued grant
    reaches the planner (`8M + 0.5M`) and the new alignment then brings the planner tree to the
    9.5M run budget; notes for both the goals grant and the planner alignment are recorded;
    `grant_tokens_tops_up_an_active_run` still passes.

#### Live hot-fix for the active freehole run (no restart)

Because agent type hashes cover prompt + budget, a workbench restart with changed prompts would
mark the running agents `outdated` (a new sidecar node only offers current type hashes, so old
agents cannot be placed/resumed). The live runs were therefore **not restarted**. Instead the
live sidecar was hot-updated through its admin API:

- Backed up the HCL (`/tmp/cluster-before-inherit.hcl`), removed only the worker/reverse
  `max_tokens`, and `subnet apply --dry-run` showed exactly `loophole-worker` +
  `loophole-reverse` changed; the planner block/hash was unchanged. Applied as cluster
  **version 2**; `data/subnet/cluster.hcl` updated to match.
- Topped up the freehole planner `0adb7c4e…` **+12M** (23M → **35M**, matching the run
  budget) and the then-active worker `04d15ce9…` **+6M** (2M → **8M**) via
  `POST /v1/agents/{id}/budget`. Existing old-hash workers/reverse became `outdated` but stayed
  on the node and continued; the planner was `outdated: null` (still current).
- A worker spawned **after** the hot apply, `96904ece…` (`loophole-worker@043e9b0c0be2`,
  `outdated: null`), inherited **7,883,378** tokens from the planner tree instead of 2M.
- Hot-applied a second change (cluster **version 3**) setting the goals agent
  `max_tokens = 1,000,000` (only `loophole-goals` changed); the active run's failed goals
  agent was already terminal and the planner/reverse hashes were unaffected. New runs started
  before the workbench restart therefore also get the 1M goals budget.
- **Freehole run outcome:** `run_4d0d8c1e80a3` **completed** at 21:21:22Z / 22:21:22 CET:
  7/7 goals proven, 3 oracle-confirmed findings + 2 candidates, 8 intents (6 done, 2 early
  attempts failed), 311 tool calls, **14,959,798 / 35,000,000 tokens**, 0 planner re-prompts.
  The hot-fixed budgets did not interrupt it.

#### Second run (`scobru/freetunes`) under the hot-fixed cluster

- `run_1b1c5133745a` was created at 21:18:55Z (22:18:55 CET) with the default 9M run budget;
  the operator granted +15M twice (run 9M → 24M → 39M; planner `f4fcb0a2…` 8M → 23M → 38M).
- Its goals agent `70d36d29…` failed at 155,308 against the old 150k budget (before the hot
  goals update/redeploy); the +15M grant resumed the run with a fresh planner and 7 goals.
- Its two reverse workers spawned after the hot worker/reverse change inherited **11,442,344**
  (`27a02b76…`) and **5,721,172** (`a4c37cb6…`) tokens — versus the old fixed 3M. The first
  was still running at report time (3.8M used); the second exhausted its 5.72M share
  (`5,765,772` used, last-call overshoot) on the client/web-layer audit and failed; the
  planner continues and can spawn a replacement (with ~9M inheritable from the remaining
  38M planner tree at that point). This is the intended finite-budget behaviour: a child gets
  a **share** of the tree (up to half of remaining at spawn), not an unlimited allowance; the
  updated planner prompt/context (active after the workbench restart) asks for focused intents
  and warns that each spawn reserves its grant for the rest of the run.
- At report time the freetunes run was still running (9.93M / 39M tokens), untouched by this
  work; the live server is still the pre-change binary (PID 1525116) with the hot-applied
  sidecar cluster v3. `/api/subnet/status` reports the stale cached `cluster_version: 1`
  while the hub itself is at version 3 (the old binary only records it at startup).

### 15.4 Deployment status and notes

- The new binary (**22:29:05**) contains all of §15 (worker/reverse inherit, planner
  alignment, goals 1M + goals-phase grant top-up, `run_context` rules, supervisor context,
  prompts, settings/UI). It is **not yet running** on `:8787`: restarting while
  `run_1b1c5133745a` is active would make its agents `outdated` (prompt changes change type
  hashes) and they would not resume. The operator asked not to interrupt the run, so the
  restart is deferred until no autonomous run is active.
- To deploy when idle: stop the workbench server (and its sidecar/testnet children; leave the
  `:7509` node alone), then start `./target/release/freenet-loophole serve --testnet --peers 2`
  from the repo (log `/tmp/loophole-serve.log`, PID `/tmp/loophole-serve.pid`). The new binary
  regenerates `cluster.hcl` with the updated prompts/defaults and starts a fresh sidecar; the
  completed `freehole` run's data stays in SQLite. After the first start, verify
  `/api/health`, `/api/testnets`, `/api/subnet/status` (cluster version/hash), and that the
  new run's planner gets aligned to its run budget.
- Avoid forcing a sidecar restart / settings change while the old binary is serving an active
  run: the old binary would regenerate HCL from its built-in defaults (2M worker, 150k goals)
  and lose the hot-applied budgets.
- `skills/freehole-target-playbook/` (`.agent-created`, v2) was authored by the completed
  freehole run and is left untracked in the working tree for operator review; it is not part
  of this change's commit.
- Design notes: subagent-net keeps a child's reserved grant for the rest of the run (it is not
  released when the child ends), so parallel spawns reduce the share available to later
  children; the supervisor only aligns the planner tree, never overrides a finite operator
  per-type cap; an unlimited run budget does not lift a finite planner type budget (set the
  planner budget to Unlimited if no tree cap is wanted; the run budget still caps spend).

## 16. Follow-up (same day): Add tokens resumes agents that failed on token limits

### 16.1 Behaviour

`POST /api/runs/:id/tokens` ("Add tokens") on an **active autonomous run** now also revives
agents in that run that stopped only because their own token budget ran out:

- After the existing planner / goals-phase top-up, `grant_run_tokens` lists the run's agents and
  selects every **goals, worker or reverse** agent with `phase == "failed"` whose error mentions
  `token budget` / `budget exhausted` (the planner is excluded; a failed planner is handled by
  the existing failed-run revive). For each selected agent it records `budget_before`, calls
  `hub.add_budget(id, tokens)` and then `hub.resume(id, tree=false)`; the agent keeps its
  conversation/state and continues from where it failed. Each resumed agent gets the **same
  `tokens` amount** as the grant (like the planner/goals top-up).
- A run-level `note` event is recorded per agent (`operator token grant +X applied to <role>
  budget; resuming after token-budget failure`), and a hub `resumed` event appears in the
  transcript. The response gains `resumed_agents` (`agent_id`, `role`, `budget_before`,
  `budget_after`, `error_before`) and `resumed_agent_count`, and the message ends with
  `; resumed N token-limited agent(s) (roles…)`; the SSE `tokens_added` event carries the same
  fields. The Add tokens modal copy now says agents that failed only on their token budget are
  topped up and resumed (the toast shows the server message).
- Boundaries: the run's `token_budget` remains the hard cap (the planner's existing child
  reservations are not recomputed for the extra budgets); agents that failed for a non-token
  reason are untouched; an `outdated` agent with no node is skipped with a warning; a **failed**
  run (`was_failed`) still resumes with a fresh planner tree and does not resume agents of the
  dead tree; an active goals-phase grant still tops up a live goals agent and queues the grant
  for the future planner as before. A second grant with no token-failed agents resumes nobody.
- Files: `src/subnet/mod.rs` (`grant_run_tokens`), `src/subnet/tests.rs`, `web/app.js`,
  `README.md`, `docs/{API,UI}.md`, `skills/agent-toolbox/SKILL.md`.

### 16.2 Verification

- **New test** `subnet::tests::grant_tokens_resumes_agents_that_failed_on_token_budget`
  (temporary data dir + real sidecar + mock LLM; tiny 100-token goals/worker type budgets; a
  run row in `running` with a goals agent and a worker spawned as roots so no supervisor is
  involved): both agents fail with `token budget exhausted (120 used or reserved for children)`
  with their node runners alive; `grant_run_tokens(..., +5_000_000)` returns
  `resumed_agent_count = 2`, `resumed_agents` = goals + worker with `budget_before = 100`,
  `budget_after = 5_000_100`, `pending_grant = 5_000_000`, run budget 9M → 14M and message
  `… resumed 2 token-limited agents (goals, worker)`; both agents leave `failed` and run with
  the new budget; both resume notes are in the event log. (The test also confirmed a budget of
  250 only makes the worker fail — a goals agent that completes its final text can go `idle`
  over budget — hence the 100-token budget so both fail after the first LLM call.)
- **Full suite:** `RUSTC_WRAPPER= cargo test --lib --quiet` → **253 tests, 242 passed,
  0 failed, 11 ignored**; release binary rebuilt (`target/release/freenet-loophole` at
  **22:40:23**). Existing grant tests (`grant_tokens_tops_up_an_active_run`,
  `grant_tokens_resumes_a_token_budget_failed_run`,
  `grant_tokens_tops_up_the_live_goals_agent_and_the_planner`,
  `grant_tokens_during_wrapup_cancels_the_token_budget_failure`) still pass.
- **Live mitigation on the active freetunes run (old binary, no restart):** the new code is not
  running yet, so the same operation was applied manually through the sidecar admin API to the
  two token-failed agents of `run_1b1c5133745a`:
  - Before: goals `70d36d29…` failed at 155,308/150k; reverse `a4c37cb6…` failed at
    5,765,772/5,721,172; its intent "Client/web-layer threat model audit of freetunes" was still
    `running`; the operator had pushed the run budget to 54M (planner 53M).
  - `POST /v1/agents/{id}/budget` + `resume`: goals +2M (150k → 2.15M), reverse +8M
    (5.72M → 13.72M); planner `f4fcb0a2…` +1M (53M → 54M, aligned to the run budget).
  - Result: both left `failed` (goals `thinking` → `idle` at 246,365 used; reverse `thinking`,
    continuing its audit, back up to 5.97M used by 22:38); the resumed goals agent completed its
    work and added **3 constraints** (5 → 8) with **no duplicate goals** (7 before/after); the
    run kept running (12.0M/54M at 22:38, both intents running) and the planner received the
    resumed reverse's work. The old goals agent was `outdated` relative to hot cluster v3 but
    still had a live node runner, so the in-place resume worked.
  - Because the live server still runs the pre-change binary, future Add tokens clicks will not
    auto-resume agents until the new binary is deployed (after the active run finishes, per
    §15.4); the manual admin calls above were the equivalent for this run.

## 17. Follow-up (same day): shared Chromium browser for agents + in-app Browser page; Nix flake/devshell/NixOS module

Request: "add a shared chromium browser driven over chromiumoxide by the agents for pentesting
web applications and for the user to browse on the testnet via a graphical browser in the app,
add a flake.nix for running the loophole service via devshell and via nixos module".

Contract/design: [`docs/plans/browser-and-nix.md`](../plans/browser-and-nix.md) (§2 architecture,
§3 operator HTTP API, §4 agent tools + policy, §5 UI, §6 Nix). This section records what was
delivered and how it was verified.

### 17.1 What was delivered

**Shared Chromium core (`src/browser/`).**

- `manager.rs` — `BrowserManager`: one lazily-launched headless Chromium (`chromiumoxide` 0.9.1,
  Chrome 159), persistent profile `<data>/browser/profile`, viewport 1440×900 (env-configurable),
  sessions = pages in the shared default context: `operator` + `agent:<agent_id>` (one per
  worker/reverse agent). Provides navigate / snapshot (visible text + interactive elements with
  fresh `eN` refs stored as `data-lh-ref`, ≤150) / click by ref, CSS or coordinates / type /
  press / wheel+scroll / eval / wait / PNG+JPEG screenshots / history / close. Agent pages of a
  run are closed when the run becomes terminal (`close_run_sessions`, spawned from
  `State::update_run`); the operator page is kept.
- `net.rs` — `BrowserProxy`: the workbench-launched Chromium is forced through
  `--proxy-server=http://127.0.0.1:<ephemeral>` **and** `--proxy-bypass-list=<-loopback>` (the
  latter removes Chrome's implicit loopback bypass, so loopback HTTP **and WebSockets** hit the
  proxy; verified in the API spike). Allows public web (the resolved target must be public) and
  loopback **only** on running lab-testnet node WS/HTTP ports (refreshed from the DB); blocks the
  workbench (`:8787`), the live node (`:7509`), other loopback ports, and
  private/link-local/CGNAT/metadata/special ranges. Handles `CONNECT` tunnels (HTTPS/WSS/WS),
  plain HTTP forward requests (origin-form rewrite) and `Upgrade:` tunnels.
- `policy.rs` — shared navigation rules: `validate_agent_navigation` (http/https; running lab
  testnet node ports; free web allowlist; `allow_hosts`; private/loopback-testnet-only/host
  services always denied) and `validate_operator_navigation` (public http(s), `about:blank`,
  running lab testnet node ports; loopback on any other port/private rejected with the list of
  currently allowed testnet ports).
- `http.rs` — operator API `/api/browser/{status,session,navigate,history,input,close}` and the
  live `GET /api/browser/stream?session=&fps=1..4` SSE (base64 JPEG `frame` events + `status`
  events). Errors: 400 validation/policy, 404 unknown session, 503 disabled/no Chromium/launch,
  502 other browser errors.
- `tools.rs` + `src/agent_mcp/tools.rs` — nine **tools-role only** tools (worker/reverse; never
  goals/planner/retester; counts **62 control / 71 tools**): `browser_navigate`,
  `browser_snapshot`, `browser_click`, `browser_type`, `browser_press`, `browser_scroll`,
  `browser_eval`, `browser_screenshot`, `browser_wait`. `browser_navigate` is validated in the
  handler *and* in the pre-tool hook (`src/subnet/policy.rs::check_browser_navigate`) **before**
  the generic `allow_hosts` approval ask: testnet loopback ports and the free web allowlist are
  allowed; an unapproved public host is denied with an "add allow_hosts" hint (or `ask` when
  `allow_hosts` is present); `:8787`/`:7509`/private/link-local/metadata/non-http(s) are denied
  even with `allow_hosts`. Screenshots are confined to `<run workspace>/browser/screenshots/*.png`
  via `safe_workspace_path`; page text/DOM/eval output is treated as untrusted data.
- `src/subnet/hcl.rs` — `TOOLS_TOOLS` += 9 (HCL registry ↔ tool spec test updated;
  `TOOLS_IDEMPOTENT` unchanged since page state changes between calls).
- `src/config.rs`, `src/state.rs`, `src/lib.rs`, `src/server/mod.rs` — browser config fields
  (`LOOPHOLE_CHROMIUM_BIN`, `LOOPHOLE_BROWSER_DISABLED`, `LOOPHOLE_BROWSER_WIDTH/HEIGHT`),
  `AppState.browser`, router merge, `src/subnet/supervisor.rs` planner tool briefing mention.
- `tests.rs` — unit tests (navigation policy, proxy allow/deny/tunnel, PNG/JPEG dimensions) plus a
  gated real-browser integration test (`LOOPHOLE_BROWSER_TESTS=1`, `#[ignore]`).

**Chromiumoxide 0.9 API findings (from the spike, `/tmp/chromium-spike/REPORT.md`; all applied):**

- `BrowserConfigBuilder::arg()` takes a **bare key**, not a flag: `.arg("--proxy-server=…")` is
  emitted as `----proxy-server=…` and silently ignored (no proxy at all!). Use
  `.arg("disable-gpu")` and `.arg(("proxy-server", url))` / `.arg(("proxy-bypass-list",
  "<-loopback>"))`. This was the single most important pitfall.
- `--proxy-bypass-list=<-loopback>` is required for loopback to hit the proxy (control run
  without it: loopback HTTP+WS went direct); WS is tunnelled via `CONNECT host:port`.
- `goto` waits for `load`; a stalled subresource can hold it to Chrome's hard 30 s navigation
  timeout and the timed-out future keeps its watcher (next navigation queues). The manager wraps
  `goto` in its own timeout and **replaces the session page** on timeout so the session stays
  usable.
- `page.evaluate` auto-awaits promises and handles arrow functions, but `async () => {}` can be
  treated as an expression (returns `{}`) and anonymous `function(){}` throws; the manager's
  `eval_js` retries through `evaluate_function` and surfaces JS exception descriptions. JSON
  output truncated on a UTF-8 char boundary (32 KiB bound).
- `Element::clickable_point()` does **not** scroll; the manager scrolls the element into view
  before computing its click point.
- `Space` key is `" "` in key definitions (`normalize_key_name` maps `Space`), Unicode text uses
  `Input.insertText`, and HTTPS-first upgrades are disabled so plain `http://` testnet URLs stay
  http.
- Screenshot dimensions come from viewport emulation (1440×900); `from_surface(false)` would
  shrink to 757 px in headless=new, so leave the default.

**Operator Browser page (`web/`).**

- Sidebar **Browser** (`#/browser`, `data-nav="browser"`, new `i-browser` sprite icon) between
  Attack lab and Agent runs. `pageBrowser()` renders: session selector (Operator + each agent
  session, agent count, Close session with confirm), URL bar + Go + Back/Forward/Reload, live
  view (`<img>` fed by the SSE frames, 1440×900 aspect), click at mapped viewport coordinates,
  wheel→coalesced scroll forwarding, keyboard forwarding (single chars, Enter/Tab/Esc/Backspace/
  Delete/arrows/Home/End/PageUp/PageDown/Space; Ctrl/Cmd/Alt chords and Shift+Tab stay in the
  workbench), a capture badge + Release keyboard, status bar (connection state, URL, title,
  viewport), runtime panel (enabled/running/executable/version/viewport/session), and a
  **Testnet quick-open** panel listing running testnet node dashboards and deployed web contracts
  (always targets the Operator session, never an agent page). Overlays for connecting/starting,
  session missing, disabled, no executable, launch/SSE errors; inline URL errors; responsive
  down to 390 px; light/dark themes; a stale-frame watchdog reconnects a silent SSE stream.
  `docs/UI.md` documents the page, selectors, endpoints, a11y/keyboard and verification.

**Nix (details in §17.4; docs in [`docs/NIX.md`](../NIX.md)).**

- `flake.nix` (+ `flake.lock`): `packages.default`/`freenet-loophole` (wrapped binary embedding
  the UI, installing assets/skills/prompts under `share/loophole`, default Chromium +
  runtime tool PATH), `packages.subnet` (vendored sidecar), `apps`, `devShells.default`,
  `checks.freenet-loophole`, `nixosModules.default` (+ `freenet-loophole`/`loophole` aliases,
  `nixosModule` alias) and `nix/{package,subnet,devshell,module}.nix`.

**Docs/prompts/skills/docs config:** `docs/API.md` (agent browser tools + `/api/browser/*` +
route `#/browser`, counts 62/71), `docs/ARCHITECTURE.md` (§2.3 browser, §2.4 Nix, non-goals
updated), `docs/UI.md`, `docs/SKILLS.md`, `docs/NIX.md`, `docs/plans/browser-and-nix.md`,
`README.md` (browser section, feature bullet, Nix section, layout, skill count 32), `.env.example`
(browser variables), `prompts/agent/{worker,reverse}.md` (Browser section), `skills/agent-toolbox/
SKILL.md`, new `skills/web-app-pentesting/SKILL.md` (32 tracked skills after this commit; the
agent-authored `skills/freehole-target-playbook/` remains untracked as before).

### 17.2 Automated verification

- **Full suite** (`RUSTC_WRAPPER= cargo test --lib --quiet`): **251 passed, 0 failed, 12 ignored**
  (263 tests, 219.74 s). Before this change: 253 tests / 242 passed / 11 ignored; +10 tests, +9
  passed, +1 ignored (the gated real-browser test).
- **Browser unit tests** (`cargo test --lib browser::`): **7 passed, 1 ignored** — policy
  (loopback only on running testnet ports, free allowlist vs allow_hosts, schemes/private/garbage,
  allow_hosts parsing/rules), `resolve_target` allow/deny, proxy `CONNECT` tunnel to an allowed
  port + block of `:8787`/`:7509`/private, image dimension parsing.
- **Agent tools / policy / HCL:** `cargo test --lib agent_mcp::` → **30 passed, 2 ignored**;
  `cargo test --lib -- subnet::policy:: subnet::hcl::` → **21 passed** (includes role gating,
  hook navigate decisions, tool-count 62/71, registry↔HCL equality).
- **Gated real-browser test** (`LOOPHOLE_BROWSER_TESTS=1 RUSTC_WRAPPER= cargo test --lib
  browser::tests::real_ -- --ignored --nocapture`): **1 passed** (8.19 s; throwaway data dir, own
  loopback HTTP server). Covers: launch, navigate, snapshot refs, type by ref, click button +
  click link navigation, eval expression/async arrow/JS exception, history back/forward/reload,
  wait (present + missing timeout), PNG (1000×700) + JPEG frames, proxy block of a non-allowed
  loopback listener (the listener receives no connection), agent session creation + status,
  `close_run_sessions` closing only the finished run's agent page, operator kept, session
  recreation, shutdown.
- `node --check web/app.js` OK; `git diff --check` clean; `nix flake show`, `nix flake check
  --no-build` and NixOS-module evaluation results in §17.4.

### 17.3 Real-browser, agent-tool and Browser-page E2E (temp workbench; live `:8787`/`data/` untouched)

Setup: debug binary from the working tree on **`127.0.0.1:18992`**, data dir `/tmp/lp-browser`,
its own 3-node testnet `tn_b578cac1db72` (nodes `:38222`/`:35408`/`:51874`), sidecar `:43433`.
A paused run row `run_browsere2e` (target testnet `tn_b578cac1db72`, planner `planner-e2e`) was
inserted so a worker agent (`worker-e2e`) could call the tools API directly; a real Calliope web
contract was imported via `POST /api/assets/asset_calliope_web/import`
(`inst_525537724a99`, deployment `adep_65bf08d6e1eb`, `instance_id_b58 =
DPZS3nmaS8XRqLufy3cq4t2DWkfG8k22gi8jcbykRzAH`; node serves `/v1/contract/web/<id>/` → 200,
176,229 bytes).

**Operator API.** `POST /api/browser/navigate` to `http://127.0.0.1:38222/` launched Chromium in
~1.2 s → `{ok:true, url, title:"Freenet: 2 peers"}`; status reported running, executable
`/run/current-system/sw/bin/google-chrome-stable`, version `Chrome/159.0.8154.58`, viewport
1440×900. Blocked loopback targets were rejected up front with HTTP 400 and a helpful error:
`http://127.0.0.1:18992/` and `http://127.0.0.1:7509/` → `loopback target … is blocked in the
shared browser; only running lab testnet node ports are reachable (…), plus allowed public web
hosts`. `GET /api/browser/stream?session=operator&fps=2` for 5 s → 1 `status` (running) + **9
`frame` events** (1440×900 JPEG, ~95 KB base64; saved `/tmp/browser-frame.jpg`). Clicking the
Dashboard Diagnostics tab by mapped coordinates changed the page URL to `#diagnostics`; public
navigation `https://example.org/` → title `Example Domain`; `https://html.duckduckgo.com/html/`
loaded; typing `freenet loophole` + Enter submitted the form (DuckDuckGo bot-challenge page).
Operator click / type / Enter all worked (screenshots: `/tmp/browser-ui-operator.png`,
`/tmp/browser-frame.jpg`, `/tmp/browser-search.jpg`).

**Agent tools (`POST /api/agent/tool`, role `tools`, meta agent `worker-e2e`).** `GET
/api/agent/tools?role=tools` → **71** tools including the 9 `browser_*`; `role=control` → **62**
without browser tools. Observed results:

- `browser_navigate` `http://127.0.0.1:38222/` → `{ok:true, url, title:"Freenet: 2 peers"}`.
  Denials: `:18992`, `:7509` → `loopback target … is blocked … only running lab testnet node
  ports are reachable (35408, 38222, 51874), plus allowed public web hosts`; `10.0.0.1` →
  `address 10.0.0.1 is private/reserved and is never reachable from the shared browser`;
  `https://example.com/` → `host example.com is not allowed … pass allow_hosts: ["example.com"]
  … or use a lab testnet node port / free-allowlist host …` (all `isError:true`).
- `browser_snapshot` → `{ok, url, title, text, count:19, elements:[{ref:"e1",tag:"button",
  text:"Copy peer ID",…}, …]}` with page text.
- `browser_click {target:"e5"}` (Diagnostics) → `{ok:true, url:"…/#diagnostics", title:"Freenet:
  2 peers"}`.
- `browser_eval {expression:"async () => ({title: document.title, hash: location.hash, tabs:
  document.querySelectorAll('[role=tab]').length})"}` → `{type:"object", value:{title:"Freenet:
  2 peers", hash:"#diagnostics", tabs:2}}`.
- `browser_scroll {direction:"down",amount:700}` → `{ok:true}`; `browser_scroll {selector:
  "#dash-tab-apps"}` → `{ok:true}`; `browser_wait {selector:"#dash-tab-apps",timeout_ms:2000}` →
  `{ok:true, found:true}`; `browser_press {key:"Tab"}` → `{ok:true,…}`.
- `browser_screenshot {full_page:false}` → `{ok:true, path:"browser/screenshots/
  shot-20261226-230634-702.png", bytes:75782, width:1440, height:900, url, title}`; file exists at
  `<data>/runs/run_browsere2e/workspace/browser/screenshots/…`.
- Status listed `agent:worker-e2e` (kind agent, label `worker · browsere… · worker-e…`, url/
  title); SSE for that session delivered 5 frames in 3 s; the agent page was visible in the
  Browser page mirror.
- Public web with approval: `browser_navigate {url:"https://html.duckduckgo.com/html/",
  allow_hosts:["html.duckduckgo.com"]}` → loaded; snapshot elements `e1 a`, `e2 input[name=q]`,
  `e3 input[type=submit]`; `browser_type {target:"e2", text:"freenet loophole", clear:true}`;
  `browser_press {key:"Enter"}` → title `DuckDuckGo` and the bot-challenge body (search form
  submitted).

**Pre-tool policy hook (`POST /api/agent-hooks/pre-tool`) — 13 decisions, all as designed:**
testnet node port → `allow`; `https://github.com/` (free allowlist) → `allow`; unapproved
`https://example.com/` → `deny` (hint); same **with** `allow_hosts:["example.com"]` → `ask`
(operator approval); `:18992` and `:7509` → `deny` both without and **with** `allow_hosts:
["127.0.0.1"]`; `10.0.0.1` with `allow_hosts` → `deny`; `browser_snapshot`, `browser_click`,
`browser_eval`, `browser_screenshot` → `allow`; `tools.sandbox_exec` still `allow`.

**Browser page (Playwright against the temp workbench, 14/14 checks, zero page/console errors):**
`#/browser` route + active sidebar; live SSE frame (1440×900) + `live` status; session selector
lists `operator` + `agent:worker-e2e`; URL-bar navigation to node `:38222` (`Freenet: 2 peers`);
**click forwarded** (tab switch → URL hash; the shared Chromium profile remembers the last
dashboard tab in localStorage, so the test clicked Apps after Diagnostics was already active;
input POSTs observed, hash `#apps`, frames updated); navigate second node; back/forward/reload;
**quick-open node** (`http://127.0.0.1:35408/`, title `Freenet: 2 peers`); **quick-open web
contract** → `http://127.0.0.1:38222/v1/contract/web/DPZS3nmaS8XRqLufy3cq4t2DWkfG8k22gi8jcbykRzAH/`
title `/general/ — Calliope` (real Calliope UI rendered in the live view, `/tmp/browser-e2e-
contract.png`); agent session mirror (label, frames, Close session); closing the agent session
through the UI confirm removed it from the selector while keeping the operator tab, and the
next `browser_snapshot` tool call recreated `agent:worker-e2e` at `about:blank`; blocked loopback
URL (`http://127.0.0.1:18992/`) showed the inline error and did not navigate. Screenshots:
`/tmp/browser-e2e-{node,clicked,contract,agent,blocked}.png`; earlier probe screenshots
`/tmp/bw-flicker-final.png`, `/tmp/bw-probe-img.png`.

The Browser UI workstream additionally ran a **mock-API E2E 26/26** (live view/status, coordinate
mapping desktop+390 px, wheel coalescing, the full keyboard forwarding list + Shift/Ctrl
boundaries, URL normalisation/validation, history, node + contract quick-open, agent-session
mirroring/close, overlays for missing/disabled/no-executable/launch/SSE-error/status-500,
stalled-stream watchdog recovery, light/dark, widths 1600/1000/760/560/390) and a **real-backend**
run on a separate temp workbench (`:8899`): launch ~1.3 s, about:blank → example.com → Wikipedia
frames, loopback rejection, click+type+Enter on the Wikipedia search → navigated to
`https://de.wikipedia.org/wiki/Freenet`, node dashboard, web-contract quick-open, and real
`LOOPHOLE_BROWSER_DISABLED=1` / `LOOPHOLE_CHROMIUM_BIN=/nonexistent/...` overlays — zero
page/console errors (38 screenshots under `/tmp/browser-ui-*.png`; scripts `/tmp/bw-mock/`,
`/tmp/bw-real/`).

**Notes/limitations found during E2E:**

- The shared Chromium profile is deliberately shared: node-dashboard tab choice (localStorage)
  persists across operator/agent pages. This is browser behavior, not a browser-page bug; the UI
  live view shows the actual page.
- The Data-URL `<img>` live view can look blank for a single Playwright screenshot if captured
  exactly while a new JPEG frame is being decoded; canvas pixel sampling showed frames rendered
  steadily (`/tmp/bw-flicker.js`), and full-page screenshots after settle render the page.
- An earlier browser-ui attempt to quick-open `preset-calliope-board-lab` hit a testnet
  "failed unpacking contract" error from that preset; importing `asset_calliope_web` worked and
  rendered the web contract (above). Not a browser feature issue.
- Builds/tests in this environment need `RUSTC_WRAPPER=` (the host's sccache wrapper is broken).

### 17.4 Nix verification

Verified on the NixOS workstation (Nix 2.36, flakes enabled; `flake.lock` pins nixpkgs
`nixos-unstable` to `cdaea047fcab9e534ffff5011e32872ec500665d`):

- **`nix flake show`** — outputs for x86_64/aarch64: `packages.{default,freenet-loophole,subnet}`,
  `apps.{default,freenet-loophole}`, `devShells.default`, `checks.freenet-loophole`,
  `nixosModules.{default,freenet-loophole,loophole}`. The singular `nixosModule` output was
  omitted: Nix 2.36 warns that it is deprecated, and `nix flake check` is clean without it
  (`nixosModules.default` is the supported name).
- **`nix build .#default`** — exit 0 → `/nix/store/d4zcrlqzmysn4h3zzgsfchzsilzshjbk-
  freenet-loophole-0.1.0` (release binary, 40 MB; built from the current `Cargo.lock` including
  `chromiumoxide` 0.9.1, with the vendored `vendor/freenet-test-network` path patch; `ldd`
  resolves libssl/libcrypto/libz/glibc from the store). The real ELF lives at
  `libexec/freenet-loophole/freenet-loophole`; `bin/freenet-loophole` is a sh wrapper that
  defaults `LOOPHOLE_DATA_DIR` (to `${XDG_DATA_HOME:-~/.local/share}/loophole`),
  `LOOPHOLE_ASSETS_DIR`, `LOOPHOLE_SKILLS_DIR`, `LOOPHOLE_PROMPTS_DIR`,
  `LOOPHOLE_CHROMIUM_BIN` (nixpkgs chromium) and prepends coreutils/bash/bubblewrap/socat/jq/
  curl/git/nodejs/grep/sed to `PATH`; `share/loophole/{assets,skills,prompts/agent,LICENSE,
  NOTICE.md}` are installed. `dontCargoUseSystemLibs = true` is required: nixpkgs' cargo hook
  otherwise forces system SQLite/libssh2 and the link fails (`cannot find -lsqlite3`) — it keeps
  rusqlite's `bundled` feature and vendored libssh2.
- **`nix build .#subnet`** — exit 0 (≈6 m 51 s) → `/nix/store/d6gqcg8xslbz1xz8av976fz792736y8k-
  subnet-0.1.0/bin/subnet`; `subnet --version` = `subnet 0.1.0`, `--help` lists
  hub/node/dev/tail/watch/tui/apply. Built from `vendor/subagent-net` with `--locked -p subnet
  --no-default-features` (no web UI, no fastembed); adds `cmake`/`perl` and
  `dontCargoUseSystemLibs = true` (first attempt failed: `AWS_LC_SYS_USE_SYSTEM=1 requires a
  system-installed AWS-LC`; disabling system libs builds the vendored AWS-LC/SQLite sources).
- **`nix flake check --no-build`** — `all checks passed!` (module evaluated +
  `checks.x86_64-linux.freenet-loophole`; aarch64 omitted on this host). No deprecated-output
  warning.
- **`nix develop -c bash -c …`** — cargo/rustc 1.100.1, node v26.15.1, bubblewrap 0.13.1,
  Chromium 159.0.8154.112 via `LOOPHOLE_CHROMIUM_BIN`, OpenSSL 3.5.10 dev paths; the shellHook
  auto-detects host `FREENET_BIN`/`FDEV_BIN`, `SUBNET_BIN`, `LOOPHOLE_TOOLBOX`,
  `LOOPHOLE_FREENET_SRC` when present and prints build/run/sandbox hints.
- **NixOS module evaluation** (`nixosSystem` with the module in a temp flake, example config and
  default-user config): 25 options under `services.loophole` (`enable`, `package`, `user`,
  `group`, `dataDir`, `workingDir`, `address`, `port`, `openFirewall`, `envFile`, `environment`,
  `testnet`, `gateways`, `peers`, `chromiumBinary`, `freenetBinary`, `fdevBinary`, `subnetBin`,
  `toolboxDir`, `freenetSrcDir`, `promptsDir`, `skillsDir`, `assetsDir`, `extraPackages`,
  `extraArgs`). Example config resolved `ExecStart=<pkg>/bin/freenet-loophole serve --data-dir
  /var/lib/loophole --addr 127.0.0.1:8787 --testnet --gateways 1 --peers 2 --goal audit`,
  `User=maciej`, `Group=users`, `StateDirectory=loophole`, `WorkingDirectory=/var/lib/loophole`,
  `Restart=on-failure`, `RestartSec=3`, `LimitNOFILE=65536`,
  `EnvironmentFile=/run/secrets/loophole.env`, computed env (`BWRAP_BIN`,
  `LOOPHOLE_CHROMIUM_BIN`, `FREENET_BIN`, `FDEV_BIN`, `SUBNET_BIN`, `LOOPHOLE_TOOLBOX`,
  `LOOPHOLE_FREENET_SRC`, `RUST_LOG`) and a PATH including nodejs/wasm-tools. Default-user
  config creates the `loophole` system user/group and firewall rule; custom `dataDir=/srv/...`
  gets `ExecStartPre=… mkdir -p` instead of `StateDirectory`; loopback + `openFirewall`
  produces the warning. The module intentionally sets no systemd hardening (agent sandboxes use
  `bwrap --unshare-all` and need rw `/nix` for nix tools).
- **Packaged binary smoke test** against a temp data dir `/tmp/lh-data` and temp port
  `127.0.0.1:18787` (live `:8787`/`:7509` untouched): `--version` = `freenet-loophole 0.1.0`;
  `init` = 11 artifacts, 32 skills, 0 findings; `serve` → `/api/health` ok, `/` 200,
  `/api/skills` 32, `/api/browser/status` `{"enabled":true,"executable":"…/chromium-159.0.8154.
  112/bin/chromium",…}`; clean shutdown and port released; `sandbox check` with the host
  toolbox/source/freenet → `ok: true` with all 9 checks (`toolbox`, `bwrap`, `freenet_source`,
  `host_loopback_blocked`, `env_scrubbed`, `toolbox_tools`, `freenet_source_mount`,
  `crate_src_mount`, `probe`). `nix run .# -- --version` ok; `nix run .# -- init` with
  `XDG_DATA_HOME=/tmp/lh-xdg` created `/tmp/lh-xdg/loophole`.
- **Not verified / caveats:** no `nixos-rebuild switch` or live systemd activation (unit
  evaluated only; live server untouched); no aarch64-linux build; full Chromium launch/stream
  from the *Nix-built* binary was not exercised (status reported enabled with the packaged
  Chromium path; browser E2E used the host `google-chrome-stable`); no autonomous agent run via
  the Nix package (`subnet` only `--version`/`--help`; sandbox doctor passed separately);
  `nix/toolbox` `callPackage` evaluated but not built. Runtime prerequisites: with the default
  `loophole` user, host paths under `/home/maciej` (0700) are not traversable — set
  `user = "maciej"; group = "users";` or move binaries/toolbox/source; `freenet`/`fdev` are not
  packaged; `subnetBin`/`toolboxDir`/`freenetSrcDir` are options (null = feature unavailable,
  fail closed); secrets belong in `envFile` (`environment` lands in the world-readable unit);
  API is unauthenticated — keep it on loopback. The flake wrapper's default data dir is
  `~/.local/share/loophole` (module uses `/var/lib/loophole`); `nix flake update` moves the
  pinned nixpkgs.
- **Git-tree packaging:** flake `src` contains tracked files. The verified build packaged the
  then-intent-to-add `skills/freehole-target-playbook` and not the still-untracked
  `skills/web-app-pentesting`; after this commit (web-app-pentesting added, freehole playbook
  excluded) a fresh `nix build .#default` rebuilds because the source hash changes and packages
  the 32 committed skills — no flake change is needed.
- **Post-commit rebuild (verified):** `nix build .#default` after commit `48ff75d` → **EXIT 0**,
  `result` → `/nix/store/njms66gl0xn6zmlmgh9iagv311d5qwwi-freenet-loophole-0.1.0`;
  `share/loophole/skills` = **32** (includes `web-app-pentesting`, excludes the untracked
  `freehole-target-playbook`); `result/bin/freenet-loophole --version` = `freenet-loophole 0.1.0`.

### 17.5 Deployment (live workbench restarted) and notes

- **Both autonomous runs finished before the deployment window.** `run_d85d4081b3ec` (freetunes)
  failed at **00:30:31 CET** when its planner exhausted the 69M token budget
  (`planner agent bfc4e982… failed: token budget exhausted (69056457 used or reserved for
  children)`; the run row shows 38.75M/69M used) — the run had been granted +15M on top of the
  initial 54M earlier; `run_3424bfdbf24b` (FH) failed at **00:36:49 CET** when its 1 h wall clock
  ran out (`limit exhausted: wall-clock budget exhausted (3602s > 3600s)`; 17.7M/35M). Neither
  outcome is related to this change: both ran on the old binary (no browser tools yet). Their
  runs and findings/evidence/artifacts are preserved.
- **Live workbench restarted at 00:40:23 CET (2026-12-26 23:40Z)** with the new release binary
  (`target/release/freenet-loophole`, built 00:38, 33.6 MB): server **PID 186614**, new primary
  testnet **`tn_2f5b3712c949`** (3 nodes on `:38452`/`:48036`/`:36001`; the previous
  `tn_a16cfd66147f` row is marked stopped), sidecar PID **186761** port **44739**, **cluster
  v5** hash `6bef11f03335248b24acb23f6e21c1e91f2de3cdc0d0afd77ed482f88520d8ce`. The previous
  server could not complete graceful shutdown because the operator's Firefox tab held an SSE
  connection (`axum` graceful shutdown waits for all connections); it was force-stopped with
  its testnet/sidecar children and the new server's boot recovery marked stale testnets
  stopped (all runs were already terminal; data unaffected). Startup log: `testnet running
  testnet=tn_2f5b3712c949 nodes=3` and `subnet sidecar ready … cluster_version=Some(5)`.
- **Live verification after restart:** `/api/health` ok; `/api/subnet/status` cluster v5;
  `/api/agent/tools?role=tools` → **71** (9 `browser_*`), `role=control` → **62**;
  `/api/skills` → 33 on disk (32 committed + the untracked freehole playbook);
  `/api/browser/status` → enabled, executable `/run/current-system/sw/bin/google-chrome-stable`,
  running=false before first use; `POST /api/browser/navigate` to `http://127.0.0.1:38452/`
  launched Chrome and returned `{ok:true, title:"Freenet: 2 peers"}` (Chrome/159.0.8154.58,
  1440×900); `:8787` and `:7509` blocked with HTTP 400 listing the allowed ports (36001, 38452,
  48036); SSE 3 s → 6 frames. Playwright on the **live** workbench: `#/browser` live frame
  (`live`, 1440×900), quick-open lists 3 nodes, clicking node #0 navigated the operator tab to
  `http://127.0.0.1:38452/` (`Freenet: 2 peers`), `/runs` and the failed FH run detail load,
  zero page/console errors (`/tmp/live-browser-page.png`, `/tmp/live-browser-node.png`,
  `/tmp/live-runs.png`, `/tmp/live-frame.jpg`).
- **What this means for users:** the browser feature is live — open the **Browser** page in the
  sidebar to watch/control the shared Chromium and quick-open the running testnet node
  dashboards and any deployed web contracts; new autonomous runs' worker/reverse agents get the
  9 browser tools. Chromium is auto-detected here (`google-chrome-stable`); set
  `LOOPHOLE_CHROMIUM_BIN` if it moves, `LOOPHOLE_BROWSER_DISABLED=1` to turn the feature off.
  Nix users: `nix build .#default` / `nixosModules.default` (see §17.4; a fresh build after this
  commit packages the 32 committed skills).
- **Untracked/left alone:** the agent-authored `skills/freehole-target-playbook/` stays
  uncommitted for operator review (its index intent-to-add entries were reset so it is not part
  of the commit), consistent with §15.4/§16.

## 18. Follow-up (same day): extend the wall clock when a run hits its wall-clock limit; "Max" buttons in the run-creation form

User requests: "`wall-clock budget exhausted (38175s > 28800s)` — add a button to extend it when
the error comes" and "also when creating a run add 'max' buttons that set the value to its
maximum as allowed at creation".

### 18.1 The problem

`run_d85d4081b3ec` (freetunes) started 2026-12-26T22:36:41Z with a 28,800 s (8 h) wall clock.
After its first token-budget failure it was resumed with a fresh planner at 09:12:54Z on
2026-12-27 (+15M tokens), but the supervisor's wall check ran immediately afterwards with
`elapsed = 38,175 s > 28,800 s` and failed it at 09:13:00Z:
`wall-clock budget exhausted (38175s > 28800s)`. The run page showed the error (and a working
**Add tokens** button), but there was no way to raise the wall clock — a token grant is rejected
for non-token failures with "the wall-clock budget is also exhausted … the resumed run will stop
again unless that budget is raised". `run_3424bfdbf24b` (FH) had failed the same way at its 1 h
wall (`3602s > 3600s`). Separately, the **New agent run** form required typing budget values by
hand with no shortcut to the creation maxima.

### 18.2 Backend: `POST /api/runs/:id/wall` + `grant_run_wall`

- `src/subnet/mod.rs`: `MAX_WALL_GRANT_SECS` (7 days per request), `MAX_WALL_SECS_TOTAL`
  (366 days), `is_wall_clock_failure` (failed run whose `error`/`summary` mentions wall
  clock), `run_wall_elapsed_secs` (elapsed from `run.started_at`, same accounting as the
  supervisor), `run_wall_after_grant` = `max(max_wall_secs, elapsed) + added` (capped), and
  `grant_run_wall(state, run_id, add_secs)`.
- **Semantics:** the new cap is `max(old cap, elapsed at request time) + added` — an extension
  always adds its full amount as **new headroom from now** (a run that already overran its old
  cap gets elapsed + extension, e.g. 28,800 s cap, 38,175 s elapsed, +1 h → 41,775 s), mirroring
  "+N tokens" starting from `max(cap, used)`. `started_at` is **not** reset, so the wall clock
  keeps counting from the original start and the extension is not a fresh window.
- **Failed-on-wall run:** validated (`is_wall_clock_failure`, autonomous only); stale open
  intents (`pending`/`running`) are closed (`skipped`/`failed`, reason `interrupted: run resumed
  by operator wall-clock extension (+1h) … re-plan if still needed`); the run is reset to
  `running` (error/`finished_at` cleared; summary `resumed by operator wall-clock extension
  (+1h); prior: …`), control flags reset and a **fresh planner** is started (`ensure_supervisor_started`);
  existing goals/facts/findings/assets/workspace are kept. Response `resumed: true`.
- **Active run** (queued/planning/running/paused): the budget is raised in place (`resumed:
  false`); the supervisor re-reads the run row every poll. If the run failed concurrently and
  the failure is the wall clock, it is revived as above. A wall-clock wrap-up in its grace
  window is cancelled once the overrun is gone: `src/subnet/supervisor.rs` now also re-checks
  `budget_exceeded` for `wall-clock` reasons (previously only token top-ups cancelled wrap-up)
  and records `wall-clock extension detected; wrap-up cancelled`.
- **Rejections (`400`, clear reason; `404` unknown run):** invalid/zero/over-limit amounts;
  completed/cancelled runs; failures for a non-wall-clock reason (e.g. token budget); failed
  vector runs; runs with an unlimited wall budget (`max_wall_secs == 0`).
- `src/server/mod.rs`: route `/api/runs/{id}/wall`, `parse_wall_grant` (`seconds` integer,
  duration strings like `"1h"`, `"90m"`, `"1h30m"`, `"2d"`, or `hours` positive number), handler
  `extend_run_wall`; emits the `run` SSE event `{action:"wall_extended", added_secs,
  previous_max_wall_secs, max_wall_secs, elapsed_secs, wall_remaining_secs, resumed,
  closed_intents, warnings}`.
- The token-grant docs/warning now point to **Extend wall clock** for wall-clock failures
  (`docs/API.md` → "Wall-clock extensions", `README.md`).

### 18.3 UI: button where the error appears + modal

- `web/app.js`: `runStoppedOnWallClock`, `wallElapsedSecs`, `fmtWallSecs`, `openExtendWallModal`.
  - A failed wall-clock autonomous run shows **Extend wall clock** inside the run error banner
    (`run-note` alert) — right where `wall-clock budget exhausted (Ns > Ms)` is displayed — and
    an **Extend wall** button in the run header; active autonomous runs with a finite wall
    budget also get the header button. Hidden for completed/cancelled, non-wall failures,
    non-autonomous/vector runs and unlimited wall budgets (the add-tokens button is unchanged
    and still appears for token failures).
  - Modal (`EXTEND WALL CLOCK`): **Elapsed** (from `started_at`), **Current max wall**,
    **Extension**, **New max wall** with the same `max(old, elapsed) + added` arithmetic shown
    as a hint when the run overran its old cap; presets **+1h / +2h / +4h** and a custom
    **hours** field (0 < h ≤ 168, rounded to whole seconds); inline `#wall-error` on `400`;
    `POST /api/runs/:id/wall {seconds}`; success toast `Wall clock extended — run resumed`
    (`resumed`) or `Wall clock extended`, modal closes and the run refreshes.
  - The run progress row shows a wall entry (`wall 10h 56m / 14h 55m · 3h 59m left` /
    `· wall budget exhausted`), and a `wall_extended` SSE event renders as **Wall clock
    extended** in the feed.
- `web/style.css`: `.wall-grant-summary`, `.wall-arith-hint`, `.run-wall-meta` (+ `.is-over`),
  `.run-note-actions`. `docs/UI.md`: **Extending the wall clock** section, page map, SSE table,
  component inventory, verification notes.

### 18.4 UI: "Max" buttons in the New agent run form

The **New agent run** modal now has a **Max** button beside each numeric creation limit; it sets
the input to the largest value the form validation accepts at creation, clears any stale launch
error, fires `input`/`change` and focuses the input. Inputs also got matching `max` attributes.

| Field | Input | Max (allowed at creation) |
| --- | --- | --- |
| Token budget | `#run-token-budget` (`data-run-max-target`) | **20,000,000** tokens |
| Max wall seconds | `#run-max-wall` | **28,800** s (8 h) |
| Max re-prompts | `#run-max-rounds` | **50** |
| Worker agents (vector mode) | `#run-workers` | **16** |
| Max steps (vector mode; visible in both) | `#run-max-steps` | **512** |

The values match the existing client validation and server clamps (`create_run`:
`token_budget ≤ 100M`, `max_wall_secs` clamp 30..28,800, `max_rounds` 1..50, `worker_count`
1..16, `max_steps` ≤ 1000; the form's own maxima are 20M / 28,800 / 50 / 16 / 512). `0 =
unlimited` fields keep `0` as a valid value, but the Max button sets the finite maximum.
`web/style.css`: `.field-input-row`, `.input-max-btn`. `docs/UI.md`: **Create-run "Max"
shortcuts** subsection; `README.md` mentions the maxima.

### 18.5 Verification

- **Rust tests:** new `subnet::tests::wall_grant_helpers`, `server::tests::wall_grant_parsing`,
  `subnet::tests::grant_wall_rejects_runs_it_cannot_resume`,
  `subnet::tests::grant_wall_extends_an_active_run_in_place`, and
  `subnet::tests::grant_wall_resumes_a_wall_clock_failed_run` (real sidecar + mock LLM: a run
  with a 1 s wall fails on the wall clock; `grant_run_wall(3600)` resumes it with a fresh
  planner, sets `max_wall_secs = elapsed + 3600` keeping `started_at`, closes stale intents,
  and the run completes with a confirmed finding).
  - `cargo test --lib -- wall` → **5 passed** (25.44 s); `cargo test --lib -- grant_tokens` →
    **5 passed** (61.13 s; the supervisor wrap-up change did not regress token grants).
  - Full suite `RUSTC_WRAPPER= cargo test --lib --quiet` → **256 passed, 0 failed, 12 ignored**
    (268 tests, 148.87 s).
- **Temp workbench API E2E** (`:18992`, mock LLM on `:18996`, synthetic wall-failed run
  `run_walle2e` started 38,175 s earlier with a 28,800 s cap):
  - `POST /wall {"seconds":7200}` → `{ok:true, resumed:true, previous_max_wall_secs:28800,
    max_wall_secs:45375, elapsed_secs:38184, wall_remaining_secs:7191, status:"running"}`;
    fresh planner `e9a2c5ce` spawned, summary `resumed by operator wall-clock extension (+2h);
    prior: wall-clock budget exhausted …`, `started_at` unchanged.
  - Active extension `POST /wall {"seconds":"1h30m"}` on the running run → `resumed:false`,
    45,375 → 50,775, 12,582 s left, via `hours` `0.5` → +1,800; SSE capture contains
    `wall_extended` (`added_secs:5400, previous_max_wall_secs:45375, max_wall_secs:50775, …`).
  - Rejections: `{seconds:0}` → 400 `seconds must be greater than 0`; unknown run → 404; wall
    on a cancelled run → 400 `run … was cancelled; there is nothing to extend`.
- **Real-backend Playwright E2E** (temp workbench, mock LLM, `run_walle2e` + `run_walltok`
  fixtures): **11/11 checks passed, 0 console/page errors** — error-banner CTA + header button +
  `wall 10h 35m / 8h · wall budget exhausted`; modal opens (`EXTEND WALL CLOCK`, Elapsed 10h 36m,
  Current max 8h, +1h default, overrun hint, +2h preset → `12h 36m`); submit POSTs
  `{seconds:7200}` → response `{prev:28800, max:45383, elapsed:38192, remaining:7191,
  resumed:true}`, toast `Wall clock extended — run resumed`, modal closes, run page refreshes to
  running with no error, `wall 10h 36m / 12h 36m · 1h 59m left`, fresh planner `b2354504`;
  active run +1h → POST `{seconds:3600}`, 45,383 → 48,983, `resumed:false`, toast, wall entry
  `13h 36m`; non-wall (token) failure shows no Extend wall button (Add tokens only). Screenshots
  `/tmp/wall-e2e-{banner,modal,resumed,active,nonwall}.png`.
- **Mock-API E2E** (UI workstream): wall UI **52/52**; Max buttons **24/24** (all five hooks/values,
  focus/input events, over-max rejected by client validation and cleared by Max, autonomous and
  vector submit bodies, 390×844 and dark theme) — scripts `/tmp/wall-ui-e2e.js`,
  `/tmp/run-max-e2e.js`; screenshots `/tmp/wall-ui-*.png`, `/tmp/run-max-*.png`.
- **Max buttons real-backend E2E** (temp workbench): **6/6** — autonomous modal Maxes set
  `20000000 / 28800 / 50 / 512`; vector mode `#run-workers` → `16`; submitting the maxed form
  POSTed `{goal, mode:"autonomous", goal_mode, network_default, allow_nix, token_budget:20000000,
  max_wall_secs:28800, max_rounds:50}` (no `worker_count`/`max_steps` for autonomous), created
  `run_6f053ce15c07` which stored 20,000,000 / 28,800 / 50; UI opened the new run page
  (`/tmp/run-max-real.png`); the run was cancelled after the check.

### 18.6 Deployment and live verification

- **Live workbench restarted at 10:31:31 CET** with the new release binary (built 10:31,
  33.66 MB, includes `/api/runs/{id}/wall` and the Max buttons): server **PID 404171**, new
  primary testnet **`tn_0d0d87b70f39`** (nodes `:51627`/`:60522`/`:36646`; previous
  `tn_2f5b3712c949` stopped), sidecar PID **404333** port **37277**, **cluster v5** (HCL hash
  unchanged `6bef11f0…` — no prompt/tool/HCL change), all runs and data preserved. The old
  server exited gracefully in 6 s.
- **The operator used the new UI immediately after deploy on `run_d85d4081b3ec`:** the run page
  now showed **Extend wall clock** in the error banner; an extension of **+4h** was applied at
  **10:31:47** (planner `a6598aae` spawned, `0144d5bd` cancelled) and **+15M tokens** added at
  **10:32:24** (84M → 99M). Live run row: `status=running`, `error=null`,
  `summary="resumed by operator wall-clock extension (+4h); prior: wall-clock budget exhausted
  (38175s > 28800s)"`, `max_wall_secs = 53705` (~14h 55m), `started_at` unchanged
  (22:36:41Z), fresh planner `a6598aae` thinking, 13 intents, 39.7M/99M tokens at 10:33.
  The run page showed **RUNNING**, `wall 10h 56m / 14h 55m · 3h 59m left`, no error banner, and
  the header **Extend wall** button for further extensions (`/tmp/live-wall-running.png`).
- **Live read-only Playwright checks: 4/4 passed, 0 console/page errors** — extended run page
  running/no error/raised wall/header button/resume note + fresh planner; the FH run
  `run_3424bfdbf24b` (failed at `3602s > 3600s`) still shows the **Extend wall clock** CTA in
  its error banner (`wall 1h / 1h · wall budget exhausted`, `/tmp/live-wall-fh.png`) so it can
  be extended the same way; runs page preserves both runs (`/tmp/live-runs-wall.png`). The live
  New-run modal Max buttons were also verified (`20,000,000 / 28,800 / 50 / 512`,
  `/tmp/live-run-max.png`).
- **Notes/limits:** the resumed `run_d85d4081b3ec` is still pinned to its original target
  testnet `tn_a16cfd66147f` (now `stopped`); the planner context states that status and the
  currently running testnet is `tn_0d0d87b70f39` (`primary`). Wall extensions add headroom from
  the request time and can be repeated; the 7-day per-request / 366-day total caps apply.
  Vector runs, completed/cancelled runs and non-wall failures cannot be extended (API 400 / no
  button). Agent sessions/pages are unaffected by restarts.

## 19. Follow-up (same day): upgrade outdated agent trees when an upgrade is needed

User question: "should outdated workers / agents be upgraded when upgrade is needed?"

### 19.1 The question and the decision

**Yes.** Agent types in subagent-net are content-addressed by prompt, tools and budget
(`loophole-planner@<hash>`, `loophole-worker@<hash>`, …). Changing a prompt or an MCP tool (a
workbench upgrade or a hot cluster change) changes the type ids, so every existing agent becomes
`outdated`: no node offers its old type id, and the hub **never resumes or places an outdated
agent** — `Resumed` only revives a `failed` agent, and only on a type the current cluster has.
The workbench had no way to move such a tree onto the current cluster (the operator saw
outdated agents after a restart or hot change with no action to take), and `run_d85d4081b3ec`
had already accumulated historical outdated workers from the v4 planner `bfc4e982` after the
v5 deploy.

The hub has the sanctioned path for this: `POST /v1/agents/{id}/upgrade {tree:true}` copies a
**root** agent and its descendants into new agents built from the current cluster version. The
workbench now uses it whenever an outdated tree still needs to run:

- **Upgrade the run's current tree, not its history.** Only the active planner tree
  (`run.subnet_planner_id`, or the latest live planner root) and a live `goals` root (plus their
  descendants) are considered. Old planners/workers from earlier attempts (e.g. `bfc4e982`'s
  workers, a superseded planner copy) remain history and are never upgraded.
- **The hub only upgrades roots.** Children cannot be upgraded individually (`<id> is a child
  of <p>: upgrade the root of its tree`); passing `tree:true` on the root moves the whole tree.
- **New ids, copied history.** The upgrade assigns new UUIDs to the root and every descendant,
  copies each agent's event log (tool results, reports, prompts; ids remapped in the copy), keeps
  budgets, tenant and parent links, marks the old agents **superseded** (each old agent's
  `superseded_by` is the new **root**) and cancels the old tree. In-flight work of a busy tree is
  aborted and recovered from the copied log by the new agents on the current cluster.
- **Cancelled trees cannot be revived.** `Resumed` revives `failed` agents but not `cancelled`
  ones, so a tree cancelled by a failed/stopped run cannot be upgraded back to life: **failed
  runs still resume with a fresh planner** as before, and their old outdated agents stay history.
- **The run's rows follow the new ids.** After an upgrade the workbench remaps every row that
  referenced the old agent ids to the new ones so the run continues seamlessly on the upgraded
  tree.

### 19.2 Backend: hub upgrade, tree mapping, DB remap, hooks and endpoint

- `src/subnet/client.rs`: `HubClient::upgrade(id, tree) -> Result<Spawned>` →
  `POST /v1/agents/{id}/upgrade {tree}`.
- `src/db.rs`: `Db::remap_subnet_agent_ids(&[(old, new)]) -> Result<usize>` — an exact textual
  UUID replace inside the JSON `data` columns of `runs`, `intents`, `agents`, `goals`,
  `constraints`, `facts`, `findings`, `evidence`, `tool_calls`, `approvals`, `assets`,
  `asset_versions`, `asset_deployments`, `asset_relations`, `code_artifacts`,
  `code_artifact_versions`, `retests`, `custom_vectors`, `artifacts`, `reports`,
  `finding_assets`, `graph_edges` and `graph_nodes`; plus `agent_events` (`agent_id`, `message`,
  `data`) and `subnet_events` (`agent_id`, `event_json`). For `subnet_agents` the old agents'
  mirror rows **stay as history** (with their own display names and links) while a copy row is
  inserted for each new agent (fresh name, remapped parent link, current-cluster usage snapshot
  with `outdated:false`/`superseded_by:null`, old report and transcript cursor). Runs in one
  transaction; a second pass over the same pairs rewrites 0 rows (idempotent). This mirrors how
  the hub remaps the copied event log. (See §20 for the display-name rules.)
- **New `src/subnet/upgrade.rs`** (exported as `subnet::upgrade_run_agents`):
  - `run_agents(all, run_id)` collects a run's agents (by tenant plus parent-link expansion);
    `current_roots(run, agents)` selects the active planner root and a live (non-terminal) goals
    root, never historical roots.
  - `child_spawned_ids(hub, id)` reads the agent's raw event log (`child_spawned` events) and
    `map_upgraded_tree` pairs the old tree's and the new root's copied `child_spawned` ids
    breadth-first, giving the full old→new map for every descendant.
  - `upgrade_core`: for each current root whose tree contains any outdated agent, skips a
    cancelled root (recorded in `skipped` with a reason) and otherwise calls
    `hub.upgrade(old_root, tree=true)`, maps the tree, remaps the DB rows, moves
    `run.subnet_planner_id` to the new root when the planner was upgraded, emits a `run` SSE
    event `{action:"agents_upgraded", run_id, upgraded:[{old_root,new_root,role,old_agents,
    new_agents,count}], mapping, cluster_version, changed_rows}` and records a `note` agent event
    under the new root (`agents upgraded to the current cluster version: N agent(s) moved from
    planner/tree <old8> → <new8> (history preserved; old agents superseded)`). The report is
    `{ok, run_id, cluster_version, upgraded, skipped, mapping, changed_rows, message}`.
  - `upgrade_outdated_for_run(state, hub, run_id)` is the automatic path: it returns `None` when
    the current trees are all current, and `Some(report)` otherwise.
  - `upgrade_run_agents(state, run_id)` is the operator action. It rejects non-autonomous runs
    and terminal runs (`run <id> has finished (status=…); outdated agents are only upgraded for
    active runs (resuming a failed run starts a fresh planner)`).
- **Automatic upgrade hooks** (each calls `upgrade_outdated_for_run` first, so the supervisor and
  the grant operate on the current cluster's agents):
  - **Restart recovery** — `supervisor::resume_active_runs` upgrades each live run's outdated
    current tree before reattaching the supervisor / reconciling after restart; on error the run
    is marked failed with the upgrade error instead of leaving unplaceable agents. This is the
    restart-with-active-run case: same cluster → plain reattach; changed cluster → upgrade then
    reattach.
  - **Token grants** — `grant_run_tokens` upgrades an active autonomous run's outdated current
    tree before topping up budgets/resuming agents; the response gains `agents_upgraded[]` and
    the message ends `; upgraded N outdated agent(s) to the current cluster version`. Outdated
    failed agents in the in-place resume loop are skipped with
    `failed <role> agent <id> is outdated and its tree could not be upgraded (cancelled or
    superseded); it cannot be resumed — start a fresh run`.
  - **Wall-clock grants** — `grant_run_wall` does the same for an active autonomous run
    (`agents_upgraded[]` in the response and the `wall_extended` SSE event, message note).
  - **Resume** — `supervisor::resume` upgrades first when the run has no live supervisor (e.g.
    paused across a restart); a paused run whose supervisor is still attached is upgraded through
    the operator action (the supervisor adopts the upgraded planner on its next refresh).
  - **Supervisor adoption** — `supervisor::refresh_agents` adopts the latest live,
    non-terminal, non-superseded root planner and goals agent when the stored `planner_id`/
    `goals_id` is missing, superseded or terminal, so an active or paused run keeps being driven
    after an external or automatic upgrade. `upsert_agent` now also mirrors
    `usage_json.superseded_by` for the UI.
- `src/server/mod.rs`: route `POST /api/runs/{id}/upgrade` → `upgrade_run_agents` handler
  (`{}` body; 404 unknown run; 400 non-autonomous/terminal; 500 upgrade error).

### 19.3 UI: outdated pill, superseded note, Upgrade agents button

- `web/app.js`: `agentUsage(a)` parses `usage_json`; each agent row (`.agent-row[data-agent-id]`,
  `data-agent-outdated="1|0"`) shows an amber **outdated** pill (`.agent-outdated-pill`) and a
  dim hint (`.agent-outdated-hint`) `older type/tools version — not resumed until upgraded`
  for outdated, non-superseded agents. Superseded rows show the dim note
  `superseded by <short id>` (`.agent-superseded`, full id in the title) and suppress the
  outdated pill (a superseded agent is history, not a resumable outdated worker).
- The Agent tree header (`.agent-tree-head`) shows **Upgrade agents**
  (`data-run-action="upgrade-agents"`, refresh icon) when the run is non-terminal **and** an
  outdated agent is in the run's **current tree** (the active planner from
  `run.subnet_planner_id` or the latest live planner root, a live goals root, and their
  descendants via `parent_agent_id`). Historical outdated agents from earlier attempts keep
  their pill but never show the button (the backend upgrades only the current tree).
- The button POSTs `POST /api/runs/:id/upgrade {}` via `withBusy`, shows a toast
  **Agents upgraded** with the server message (or **Could not upgrade agents** with the error),
  and refreshes the run page; the SSE feed shows **Agents upgraded** for `agents_upgraded`.
  Styling in `web/style.css`; documented in `docs/UI.md` → "Upgrading outdated agents (run
  Overview)" and the component/verification inventory.

### 19.4 Verification

- **Unit tests** `remap_subnet_agent_ids_rewrites_agent_references` and
  `agent_display_names_are_assigned_per_role_and_backfilled`: run planner id, intents
  (`agent_id`/`assigned_agent_id`), facts (id + embedded text), tool calls, approvals, agent
  events (agent id + message + data), code artifact provenance are all rewritten; the old
  `subnet_agents` rows stay as history with their names and new copies appear with fresh unique
  names and remapped parent links; a second pass returns 0 changed rows. Names are assigned per
  role (`Planner`, `Planner 2`, `Goals`, `Worker 1`, `Worker 2`, `Reverse 1`, `Retester 1`, …),
  preserved on re-save, corrected when a guessed role changes, and backfilled in creation order
  for rows persisted before names existed.
- **Integration test** `upgrade_outdated_agent_tree_remaps_and_resumes` (real sidecar + mock LLM,
  **25.32 s**): a complete planner+worker run → restart the sidecar on a changed cluster
  (worker/reverse prompts) → old workers outdated → **operator** `POST`-path upgrade moves the
  tree (asserted mapping, new children, all old agents superseded by the new root and
  cancelled, DB planner id/intents/tool calls/facts/events/artifacts remapped, note under the
  new planner, second call "nothing to upgrade", `upgrade_outdated_for_run` → `None`) → a second
  cluster change (planner+worker prompts) → mark the run active → `resume_active_runs`
  **auto-upgrades**, the supervisor adopts the upgraded planner and the recovered run completes
  under it (old planner superseded, mirror rows current, intents follow the recovered tree) →
  terminal run operator call errors `has finished` / `active runs` → a third cluster change
  (planner prompt again) → `grant_run_wall` on the active outdated run **auto-upgrades** the
  planner tree (`agents_upgraded`, `resumed:false`, 120 s → 1 h 2 m, planner row remapped to the
  new root, old planner superseded/cancelled, note recorded).
- **Full suite:** `258 passed; 0 failed; 12 ignored` (270 tests, **166.35 s**) after the
  wall-grant hook and the extra integration-test section (log `/tmp/full-tests-upgrade.log`); the
  run before the wall-grant addition was also green (258/12, 178.36 s).
- **Mock-API UI E2E** (UI teammate): outdated-agents **23/23**, run-max 24/24, wall 52/52; zero
  console/page errors; scripts `/tmp/agent-upgrade-e2e.js`, screenshots
  `/tmp/agent-upgrade-{outdated,after,error,feed,terminal,mobile}.png`.
- **Real-backend UI E2E** (temp workbench, mock LLM, run `run_45db94be249c`): **7/7 checks
  passed, 0 console/page errors** (`/tmp/agent-upgrade-real.js`, screenshots
  `/tmp/agent-upgrade-real-{before,after}.png`). Hot-applied a changed planner prompt via
  `PUT /v1/cluster` (cluster v4) → the running run's planner `8e519082` showed the amber
  outdated pill + hint and the **Upgrade agents** button; clicking it POSTed `{}` and returned
  `200 {ok:true, upgraded:[{old_root:"8e519082-…", new_root:"ab6ef8c6-3c6d-410b-91d1-0793565d1657",
  role:"planner", count:1}], cluster_version:4, changed_rows:153, message:"upgraded 1 agent tree
  (1 agent) to the current cluster version; history preserved"}`; toast **Agents upgraded**;
  the page refreshed to the new current planner, the old planner row `cancelled superseded by
  ab6ef8c6…` without an outdated pill and no Upgrade button; the run kept running with
  `subnet_planner_id` remapped to `ab6ef8c6`; the hub showed the old planner
  `cancelled/superseded_by ab6ef8c6` and the new planner current; the upgrade note was recorded
  under the new planner.
- **Token-grant hook check on the real backend** (temp workbench, run `run_83162074cb0d`):
  hot-applied a changed planner prompt (cluster v6) while the run was active; planner `5ab4d7b0`
  became outdated; `POST /api/runs/run_83162074cb0d/tokens {"tokens":100000}` returned
  `agents_upgraded:[{old_root:"5ab4d7b0-…", new_root:"c9a1ec0a-633b-4089-a7c2-dbcfd82d5a76",
  role:"planner", count:1}]`, message `added 100k tokens; run budget 2M → 2.10M; planner budget
  8M → 8.10M; upgraded 1 outdated agent(s) to the current cluster version`; the run stayed
  running with planner `c9a1ec0a` (2.1M budget), the supervisor adopted the upgraded planner,
  the note was recorded under the new planner, and the hub showed the old planner
  `cancelled/superseded_by c9a1ec0a`. The temp workbench, sidecar, mock LLM and temp data were
  removed afterwards.

### 19.5 Deployment status and live notes

- **Committed + release binary built** for the upgrade feature; the **live workbench on
  `:8787` was NOT restarted** because `run_d85d4081b3ec` (freetunes) is active (running, planner
  `a6598aae`, ~61M/99M tokens, `max_wall_secs = 53705` at 10:55 CET). The feature activates on
  the next restart of the live server. Restarting with active runs is now handled: same cluster
  → reattach; changed cluster → automatic upgrade of the current tree before reattach.
- After deploy, the live run's historical outdated workers (from the old v4 planner
  `bfc4e982`) show the amber **outdated** pill as history but **no Upgrade agents button** —
  the run's current tree is current, so there is nothing to upgrade. If the live cluster
  changes while the run is active, the next token/wall grant, restart, or the **Upgrade agents**
  button moves its current tree onto the new cluster version.
- **Notes/limits:** only the current tree is upgraded (historical agents stay as superseded
  history); cancelled roots are skipped (failed runs still start a fresh planner on resume);
  the DB remap is an exact textual UUID replace (mirrors the hub's event-log remap); the
  operator action is limited to active runs (`queued`/`planning`/`running`/`paused`), while
  terminal runs get the explicit 400 reason; in-flight tool calls of a busy upgraded tree are
  aborted and recovered by the hub from the copied log; a paused run with no live supervisor is
  upgraded on resume, and any other active run can be upgraded with the button (the supervisor
  adopts the upgraded planner/goals root on its next refresh).

## 20. Follow-up (same day): transcript sessions side panel + named agents

User request: "give the transcripts a side-panel ui and name the individual agents" (with the ArTeX
sessions tab as the visual reference: a session list grouped by role on the left, the selected
transcript on the right).

### 20.1 Named agents (backend)

- **`SubnetAgent.name`** (`src/model.rs`): a human-readable display name assigned once when an
  agent is first mirrored and persisted on its `subnet_agents` row (also returned by
  `GET /api/runs/:id`). Rules (`Db::next_agent_name` in `src/db.rs`): `Planner` / `Planner 2` /
  `Planner 3` … (a resumed or upgraded planner gets the next number), `Goals` / `Goals 2` …, and
  always-numbered `Worker 1`, `Worker 2`, …, `Reverse 1`, …, `Retester 1`, …, `Agent 1`, ….
  Names are unique within a run, never reused and stable across restarts; they do not depend on
  the agent UUID.
- **Assignment & backfill**: `Db::save_subnet_agent` assigns the next free name when a row is
  created without one; a role guessed wrong on first registration (an unmirrored reverse agent
  that registered as a worker) renames its auto name to the new role; `backfill_agent_names` (run
  from `migrate()`) names rows persisted before this feature in `created_at, rowid` order. Rows
  created before names existed therefore get names the first time the new binary opens the DB.
- **Upgrades keep history named** (`src/db.rs::remap_subnet_agent_ids`, cf. §19.2): the old
  agents' `subnet_agents` rows are no longer moved/deleted — they stay as history with their own
  names, and a new copy row is inserted for each upgraded agent with the **next** name (e.g.
  `Planner 3` history, `Planner 4` copy), the remapped parent link and a current usage snapshot
  (`outdated:false`, `superseded_by:null`). The UI can thus show `Planner 3 cancelled superseded by
  Planner 4` instead of a bare id.
- **Verified backfill on a copy of the live DB** (no live mutation): `run_d85d4081b3ec` →
  `Goals`, `Planner`, `Reverse 1`, `Worker 1`–`Worker 6`, `Planner 2`, `Planner 3`,
  `Worker 7`, `Reverse 2`, `Worker 8`; `run_3424bfdbf24b` → `Planner`, `Reverse 1`, `Worker 1`,
  `Planner 2`, `Reverse 2`, `Reverse 3`, `Planner 3` (current), `Reverse 4`, `Worker 2`.
- Tests: `agent_display_names_are_assigned_per_role_and_backfilled` (assignment, stable re-save,
  role correction, backfill), updated `remap_subnet_agent_ids_rewrites_agent_references` (old rows
  kept/named, copies fresh/unique, parent remap) and
  `upgrade_outdated_agent_tree_remaps_and_resumes` (names after operator upgrade, recovery and
  wall-grant auto-upgrade).

### 20.2 Transcript sessions side panel (UI)

`web/app.js` + `web/style.css` (docs/UI.md → "Transcript sessions side panel & agent names"):

- The run **Transcript** tab is now **"Sessions & transcript"**: a two-column
  `.transcript-sessions` layout with the **Sessions sidebar** (`.sessions-side`, 220 px,
  scrollable) on the left and the selected transcript (`.session-main`: `#run-session-head`,
  `#run-transcript`, foot with `#run-transcript-meta` + `#run-jump-latest`, existing steer box)
  on the right.
- Sidebar groups by role in order **Planner, Goals, Workers, Reverse, Retesters, Other** (only
  groups present; `.session-group[data-session-group]`, header with count). Each session item
  (`.session-item[data-agent-id]`, `.is-active`) shows the **name** (`.session-name`), status dot
  + phase (`.session-phase`/`.session-id`), markers `.session-mark.mark-current` /
  `.mark-live` / `.mark-outdated` / `.mark-superseded`, a subtitle (`.session-sub`: the
  assigned intent — preferring running → pending → latest finished — for workers/reverse/
  retesters, otherwise the sanitized `usage_json.last`), and a count (`.session-count`: cached
  messages in Conversation mode, event count otherwise).
- **Default session = the current planner** (`run.subnet_planner_id`, else the latest live
  planner), fixing the old default that picked the first planner in payload order (the failed
  historical planner `bfc4e982` on the long freenet-loophole run). The current tree (active
  planner / live goals root + descendants) is marked `current`; historical agents are reachable
  in their groups.
- **Events mode** has an **All agents** item first (`.session-item--all`, selects `all` events)
  and per-agent filtering; selecting "All agents" and switching back to Conversation returns to
  the current planner, while a manually selected agent persists across mode toggles. Event rows
  show the display name (`.ev-agent` text; raw agent id stays in `data-agent-id`/title).
- **Names everywhere**: Overview Agent tree rows show the name (`.agent-row-name`), `current`
  pill (`.agent-current-pill`, `data-agent-current`), short id, parent id + name
  (`.agent-parent`), and keep `.agent-row[data-agent-id]`, `data-agent-outdated`,
  `.agent-outdated-pill`, `.agent-outdated-hint`, `.agent-superseded`,
  `[data-run-action="upgrade-agents"]`; the steer "Send to" options are `Planner (default)` and
  `<name> · <role> (<status>)`; facts meta, intent assignment rows, approvals (requester +
  decider), recent/tools-tab tool calls, events, transcript head/meta and loading/empty/error
  strings all use names. Legacy/unnamed rows fall back to per-role derived names in payload
  order (`Planner`/`Planner 2`…, `Worker N`, …).
- **Mobile** (≤900 px): the sidebar collapses; a grouped `<select id="run-session-select">`
  (optgroups by role; current marker in the label) switches sessions; verified 390×844 with zero
  horizontal overflow.

### 20.3 Verification

- **Mock-API Playwright E2E** (UI workstream): sessions **29/29** passed, 0 console/page errors
  (`/tmp/sessions-ui-e2e.js`, port 19039, rich 8-agent fixture incl. a failed + a live planner,
  goals, workers, reverse, retester, intents, events, transcripts): current-planner default,
  group order, 220 px aside, markers, subtitles/counts, worker click → transcript switch +
  endpoint call, historical planner reachable, Events All/per-agent, Conversation return,
  steer/agent-tree/facts/approvals/tool-call names, mobile select/optgroups/Events/overflow.
  Screenshots `/tmp/sessions-ui-{conversation,worker,events-all,events-worker,steer,overview,
  mobile,mobile-events}.png`. Regressions re-run: **agent-upgrade 23/23**, **run-max 24/24**,
  **wall 52/52**.
- **Real-backend E2E** (temp workbench :18994, new debug binary; run `run_bcc28a41e144` with
  `Planner` + `Worker 1` + `Reverse 1` — the extra worker/reverse were spawned through the hub
  API with `tenant=run_id` so the supervisor mirrored them): **17/17 checks passed, 0
  console/page errors** (`/tmp/sessions-real-e2e.js`). API names (`Planner`, `Worker 1`,
  `Reverse 1`); Overview tree names + current marker; sidebar groups PLANNER/WORKERS/REVERSE with
  `CURRENT` on Planner; default session = current planner and its transcript requested; clicking
  Worker 1 / Reverse 1 switches selection + `#run-session-head` + `#run-transcript-meta` + the
  worker/reverse transcripts (worker prompt visible, transcript endpoint called); Events: All
  agents first (109 events), Worker 1 filter → exactly 2 events with display name `Worker 1` and
  raw id in `data-agent-id`; All → Conversation returns to Planner; manual worker selection
  persists across Events → Conversation; steer options `Planner (default)`,
  `Planner · planner (idle)`, `Worker 1 · worker (idle)`, `Reverse 1 · reverse (idle)`; mobile
  390×844: sidebar hidden, grouped select (`Planner`/`Workers`/`Reverse`), selecting Worker 1
  switches the transcript, no horizontal overflow. Screenshots
  `/tmp/sessions-real-{overview,planner,worker,events-worker,planner2,mobile}.png`.
- **Full test suite:** updated tests green (`agent_display_names_are_assigned_per_role_and_backfilled`,
  remap, upgrade integration, custom-vectors parser/abort/warning tests); full-suite result in
  §21.4.

### 20.4 Deployment

- Committed and pushed with the §21 oracle-hardening work; **live workbench restarted** with the
  new release binary (see §21.5): the live freetunes run page now shows the named sessions side
  panel (`Goals`, `Planner`, `Planner 2`, `Planner 3`, `Worker 1`–`Worker 8`, `Reverse 1`,
  `Reverse 2`) with the current planner default.

## 21. Follow-up (same day): restore the missing freetunes findings (FT-02/FT-03/FT-04) and harden the oracle pipeline so good findings are not buried

User: "there are more than FT-01 freetunes issues but i only see the finding FT-01 not FT-02 etc
can you fix that?" and "also update the related code/skills to make sure the freetunes issue does
not reoccur (by that i mean good findings being buried due to oracle script problems)". A
transcript side-panel UI + named agents were requested in the same turn (§20).

### 21.1 What actually buried the findings

The FT-02 (labels squatting), FT-03 (directory takeover) and FT-04 (reports flooding) issues had
been analysed in `run_d85d4081b3ec`, but produced **no confirmed findings** because of four
oracle-script/target problems, none of which was "the issue is not real":

1. **The run's pinned target testnet died.** After the 09:31 workbench restart the old primary
   `tn_a16cfd66147f` was stopped; the run was pinned to it, its oracle vector runs failed with
   `target testnet 'tn_a16cfd66147f' is not running (status stopped)` / WS handshake errors, and
   the agents had no way to re-pin the run or restart the testnet. The goals were abandoned as
   "BLOCKED by lab infrastructure".
2. **FT-02/FT-03 oracle scripts could not find their WASM in a vector-run sandbox.** A vector-run
   sandbox gets a fresh, empty `/workspace`; the scripts looked in `/workspace/target/ui/src/…`
   (the run workspace) and aborted with `oracle aborted: RuntimeError('could not locate
   labels.wasm …')`. Those aborts were written as `proven:false` and recorded as completed runs
   with "0 proven finding(s)" — indistinguishable from a real negative result.
3. **FT-03's successful verdict was rejected over schema.** The oracle proved the issue and wrote
   `proven:true`, but `observations` was an object instead of an array of strings; the workbench
   rejected the whole verdict (`verdict field 'observations' must be an array of strings`) and
   recorded a failed run with no finding — a good finding discarded over a cosmetic field type.
4. **FT-04 had no oracle at all.** The reports oracle was never authored (the reverse worker hit
   its token limit after reconstructing the ante proof format); `custom.ft04-reports-evict` did
   not exist. On top of that, the reports contract's `State` uses `#[serde(default)]`, so a delta
   sent as a bare map silently deserializes as an empty State and `update_state` succeeds as a
   no-op — an oracle bug that looks like a passing update.

### 21.2 The findings are now confirmed and visible

All four freetunes findings now exist on the live workbench (`GET /api/findings`; Findings page
shows FT-01, FT-02, FT-03, FT-04, all `confirmed`, high severity):

| Finding | Vector | Run | Result |
|---|---|---|---|
| **FT-01** comments `ts=u64::MAX` flood evicts honest comments/owner removals | `custom.ft01-comments-evict` (existing; `comments.wasm` resource added for self-containment) | `run_d85d4081b3ec` (`finding_8665d7dc3a60`), `run_75c47ff89232` (`finding_12ee8887302a`) | confirmed high (unchanged) |
| **FT-02** labels: permanent name squatting by any self-minted persona | `custom.ft02-labels-squat` (+ `labels.wasm` resource) | `run_504d46b65ee6` on live primary `tn_0d0d87b70f39` | `proven=true` in **7.1 s**; finding `FT-02` confirmed high/high |
| **FT-03** directory: arbitrary instance-id listing takeover + 500-entry prune eviction | `custom.ft03-directory-takeover` (+ `directory.wasm` resource; verdict `observations` fixed to an array of strings, raw obs moved to `details.observations`) | `run_bea41609e88d` on `tn_0d0d87b70f39` | `proven=true` in **25.2 s**; finding `FT-03` confirmed high/high |
| **FT-04** reports: arbitrary-target reports + 2000-entry `ts=u64::MAX` prune eviction | `custom.ft04-reports-evict` (new; `reports.wasm`, `ante.js`, `grind2.js`, `reports_node.js` resources; 900 s timeout) | `run_fc3e67b71ef5` (first proven: `run_d2e46d3168cd`; finding `FT-04` reused, updated) | `proven=true`; **26/26 checks**; finding `FT-04` confirmed high/high; sandbox **17.1 s** / wall ~22.5 s |

- **FT-02/FT-03 method:** attached the contract WASM to each vector as a `/vector` resource (the
  oracles PUT their own contract, so no pre-deployed instance / `asset_import` was needed) and
  ran them on the running primary testnet via `POST /api/vectors/:id/run {"testnet_id":
  "tn_0d0d87b70f39"}`. FT-02: 18-bit PoW claims, honest re-claim ignored at any ts, squatter
  `removed` never frees the name, peer readback identical, negative controls (bad PoW, tampered
  sig, foreign owner). FT-03: honest-listing overwrite at `ts=u64::MAX`, arbitrary/third-party
  ids, 500-entry eviction on gateway + peer, 17-bit PoW / tampered sig / stale ts / non-admin
  blocklist rejected, admin blocklist enforced.
- **FT-04 method (new oracle, `custom.ft04-reports-evict`, script 58,205 B sha256 `9e7106…`,
  timeout 900 s):** PUT `reports.wasm` (empty parameters, canonical instance `5LW4BkZ…`), two
  honest reports stored byte-identical, arbitrary target `NoSuchRelease` stored without any
  directory instance existing, first-writer-wins (a valid second report on the same key ignored),
  then **2000 attacker reports at `ts=u64::MAX`** (one self-generated ed25519 ante identity, 2000
  unique arbitrary targets `a000..a999`/`b000..b999`, track 0, all with valid 18-bit blake3 ante
  proofs; 16-worker unrolled grinder; two 1000-report deltas of ~910 KB each) fill
  `MAX_REPORTS=2000` and evict H1/H2/A1/F1 from the gateway state; honest re-submission is
  accepted by `update_state` without error but pruned in the same update (state sha identical,
  keys absent); all 2000 stored reports re-verified as valid ante proofs; peer readback identical
  on attempt 1; **14 negative controls** each rejected with state unchanged (bad PoW 2 bits,
  tampered signature, proof for another report, `proof.identity_vk != r.a`, empty / 65-char /
  non-alnum target, track 50/254, unknown kind, note 301 chars/newline, contact 101 chars,
  `other` with empty note). Source nuance recorded: `check_report` does not compare `proof.ts` to
  `r.ts` (the oracle sets them equal anyway; the purpose commits to `r.ts`).
- The reports-oracle work also produced the reconstruction (facts `fact_1631cacb28cf`,
  `fact_9e39823b8d4f`): purpose `freetunes:report:v1:` + hex(blake3(`ftr1\n…`)), CBOR `AnteProof`
  `{identity_vk, purpose, nonce, ts, signature}`, challenge `ante:pow-challenge:v1` + lengths,
  18-bit leading-zero digest, ed25519 over `ante:proof-signature:v1` + lengths; helpers bundled
  as vector resources (`ante.js` pure-JS blake3/CBOR/proof, `grind2.js`, `reports_node.js`).
  Lab side effects on the (now stopped) primary `tn_0d0d87b70f39`: canonical reports instance
  `5LW4…` holds the 2000 attacker reports (the demonstrated eviction), plus fresh-params
  instances `B7qy…` (2000) and `BrkZ…` (empty); the oracle auto-falls back to a fresh-params
  instance when the canonical one is polluted (reports ignores params).

### 21.3 Code hardening: an oracle problem must never look like a negative result

- **Verdict parser leniency** (`src/custom_vectors.rs::parse_result_json`): a proven verdict is
  kept even if the script's JSON is cosmetically off — `observations`/`facts`/`exploit_steps`
  accept a string or object (coerced to strings, objects flattened to `key: value`), `proven`
  accepts `"true"`/`"false"`, invalid `severity`/`confidence` fall back to defaults, malformed
  evidence items are skipped (unknown kinds stored as `note`, missing label skipped, oversized
  items truncated, too many items capped) and `details` non-object/oversize is wrapped/truncated.
  Every coercion is visible as a `verdict note: …` observation and in `details.verdict_notes`.
  Only invalid JSON, a non-object verdict, or a missing/non-boolean `proven` remain hard errors
  (with the verdict keys in the message).
- **Aborted oracles are errors, not `proven=false`** (`oracle_abort_reason`, `run_custom_vector`):
  an explicit `"aborted": true`/string or `"error"` (top level or in `details`), or legacy
  markers (`oracle aborted`, `oracle errored`, `could not locate`, `could not fetch`, `no testnet
  ports`, `handshake not finished`, `is not running (status`, `connection refused`, traceback /
  `RuntimeError(`), make the oracle run **fail** with
  `oracle '…' aborted before reaching a verdict: <reason> — this is NOT a negative result (the
  hypothesis was not tested)…`; the intent is `failed`, the run summary/fact carry the reason,
  `vector_run` returns a tool **error** and `POST /api/vectors/:id/run` errors. A genuine negative
  (`proven=false` with observations, no abort markers) stays a completed run.
- **Script linting before running** (`oracle_script_warnings`): `/workspace/...` references
  (not mounted in vector runs) and `.wasm` names not bundled as resources; returned as
  `warnings` by `vector_validate` (with an explanatory note) and by `vector_create`/
  `vector_update` replies.
- **Protocol/tool docs**: `RESULT_PROTOCOL_DOC` and the `vector_run` description now state the
  fresh `/workspace` + `/vector` resources rule, the `aborted: true` contract and the
  "tool error = not a negative result; fix and re-run" rule.
- **`POST /api/runs/:id/retarget {testnet_id}`** (`src/server/mod.rs::retarget_run`): operator
  re-pin of an active (incl. paused) run to a running lab testnet when its pinned one is stopped
  (the dead-testnet blocker): updates `run.target_testnet_id`, clears a target instance that
  belongs to another testnet, emits a `run` SSE `retargeted` event and records a planner `note`
  with re-provisioning guidance; rejects unknown/non-running testnets, empty id and terminal
  runs. Verified in the real-backend E2E (§20.3: 17/17 incl. pause→retarget→note + 400/404
  checks) and used on the live FH run during deploy (§21.5).
- **Wall-grant re-anchor** (`grant_run_wall`): a slow resume (`ensure_supervisor_started` can
  take seconds under load) used to shrink the "full extension as headroom from now"; the cap is
  now re-anchored after the supervisor is up (only raises). Fixed the flaky
  `grant_wall_resumes_a_wall_clock_failed_run` (`new_max=3603` vs `elapsed=18`); it now passes.
- **Tests:** `custom_vectors` parser/abort/warning tests (9 passed + 1 ignored), `vector_`
  tests (14 passed + 1 ignored), `agent_display_names_are_assigned_per_role_and_backfilled`,
  remap/upgrade tests, and the full suite: **261 passed; 0 failed; 12 ignored** (273 tests,
  183.34 s; `/tmp/full-tests-final2.log`). (One full-suite run before the re-anchor fix failed
  only `grant_wall_resumes_a_wall_clock_failed_run` for the timing reason above.)

### 21.4 Skills, prompts and docs updated so it does not recur

- `skills/target-provisioning/SKILL.md` + `resources/vector-template.py`: fresh/empty vector
  `/workspace`; **bundle the target WASM/fixtures as `/vector` resources** (or fetch them);
  `vector_validate` warnings; check the pinned testnet is running; **aborted ≠ not proven** (use
  `"aborted": true`; aborts are tool errors; fix/re-run or record an infra blocker with resume
  steps); genuine negatives include observations; include negative controls + gateway/peer
  readback; persist vectors/resources early; record reusable recipes. The template's exception
  handler now sets `aborted: true`/`error`; `observations` are strings.
- `skills/agent-toolbox/SKILL.md` and `skills/freenet-vector-catalog/SKILL.md`: same oracle
  pitfalls (fresh `/workspace`/bundled WASM, testnet check, abort semantics, forgiving schema,
  non-vacuous proofs, persist early) and the `vector_run` error semantics.
- `prompts/agent/worker.md`, `reverse.md`, `planner.md`: oracle-run rules — verify the pinned
  testnet is running; bundle WASM resources; an aborted oracle is not a negative result (fix &
  re-run; infra blocker → resume steps for the operator, never "not vulnerable"/abandoned while
  the oracle never ran); persist work early; reuse proven vectors/findings before re-authoring.
- **New bundled skill `skills/freetunes-target-playbook/SKILL.md`** (33 bundled skills now):
  target map + WASM hashes, assets and params for comments/labels/directory/reports, the proven
  FT-01..FT-04 oracle vectors (resources, codes, findings, runs), how to run them
  (`vector_run`/`POST /api/vectors/:id/run`), the ante proof format, the `{"reports": …}` State
  envelope / silent no-op trap, stopped-testnet re-pin recovery, and the other pitfalls above;
  `docs/SKILLS.md` index + counts updated.
- `docs/API.md` (custom-vector semantics, leniency/abort rules, `retarget` endpoint/row),
  `README.md` (oracle hardening + retarget + sessions/names; 33 skills), `docs/UI.md` (sessions
  side panel + names; §20).

### 21.5 Deployment and live verification

- Committed and pushed `8f6e2cc` (code, tests, skills, prompts, docs, report §20); release binary
  rebuilt at 12:13 (33.56 MB). Live DBs backed up first: `/tmp/loophole-backup-pre-deploy.db`,
  `/tmp/hub-backup-pre-deploy.db`. The old server (PID 404171, 10:31 binary) needed SIGKILL after
  20 s on SIGTERM; the new server (PID 515647) started at 12:14:03 CET, terminated the orphaned
  old sidecar, and is at **cluster v6** (hash `a72cbed8…`, new prompts), sidecar PID 515828 port
  40521, new primary testnet **`tn_aad614caa015`** (3 nodes, root `20261227-111405`); previous
  testnets stopped. On boot the recovery log shows
  `recovery: upgraded 1 agent tree (3 agents) to the current cluster version; history preserved
  run=run_3424bfdbf24b` and `reattaching autonomous supervisor … agents=12` — the new
  restart-recovery auto-upgrade worked live on the paused FH run.
- **Agent names backfilled live:** `run_d85d4081b3ec` now has `Goals`, `Planner`, `Planner 2`,
  `Planner 3`, `Worker 1`–`Worker 8`, `Reverse 1`, `Reverse 2`; the FH run's current tree was
  upgraded to `Planner 4` + `Worker 3` + `Reverse 5` (old agents superseded by `a71be375`).
- **Retargeted the paused FH run** (`run_3424bfdbf24b`) from dead `tn_a16cfd66147f` to the new
  primary `tn_aad614caa015` via `POST /api/runs/run_3424bfdbf24b/retarget` (200; note recorded
  under `Planner 4`; run still paused at 42,652,984/50,058,666 tokens — the operator can resume it
  when ready; its FH instances were only on the dead testnet and need re-importing on the new
  primary).
- **Live UI verification (7/7 passed, 0 console/page errors, `/tmp/live-deploy-verify.js`):**
  - freetunes run page → Transcript: 14 named sessions in PLANNER (Planner, Planner 2, Planner 3
    `CURRENT`), GOALS, WORKERS (Worker 1–8), REVERSE (Reverse 1, Reverse 2); default session
    **Planner 3** (current planner `a6598aae`) with 200 messages / 85 tool calls loaded; clicking
    historical Planner 2 loads its transcript (10 messages); screenshot `/tmp/live-run-sessions.png`.
  - Findings page lists **FT-01, FT-02, FT-03, FT-04** (all confirmed, high); screenshot
    `/tmp/live-findings-ft.png`.
  - FH run page: **paused**, current session `Planner 4` (71 messages / 44 tool calls) with the
    "run target testnet re-pinned by the operator …" note visible; screenshot
    `/tmp/live-fh-paused.png`.
- Notes: the old primary `tn_0d0d87b70f39` is stopped, so its FT-02/03/04 evidence/testnet links
  refer to a stopped cluster (findings/evidence persist); FT-04's lab side effects are recorded
  above; the new primary is empty and ready for new runs/vectors.
