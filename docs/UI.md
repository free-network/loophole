# freenet-loophole Web UI

The embedded single-page console for **freenet-loophole**. It is served by the same Rust
process as the REST/SSE API, uses no build step, no package manager, no external
fonts/images/CDNs and no runtime dependencies.

| File | Role | Size |
| --- | --- | --- |
| `web/index.html` | Document shell, sidebar (incl. Code artifacts + Browser), topbar, theme bootstrap script, inline SVG icon sprite (62 symbols), inline SVG logo/favicon data URI | ~243 lines / 19 KB |
| `web/style.css` | Design tokens (light + dark), legacy component layer, "Enterprise theme" overrides, contract-asset / retest / code-artifact components, **shared-browser components** (`.bw-*`), responsive rules, print styles, reduced-motion support | ~4,630 lines / 315 KB |
| `web/app.js` | Entire SPA: utilities, theme toggle, API client, safe markdown renderer, chart/force-graph engines, router, SSE, pages (incl. Assets + Asset detail, Code artifacts + detail, **Browser**), modals (assets, capture, versions, retests, transcript, code artifacts/file edit/metadata, run budgets: tokens + wall clock + create-run Max shortcuts), agent-tree outdated/superseded status + Upgrade agents, transcript sessions side panel + agent names, search | ~12,930 lines / 781 KB |

Served by `src/server/mod.rs` at:

- `GET /` → `web/index.html`
- `GET /style.css` → `web/style.css`
- `GET /app.js` → `web/app.js`

Those are the **only** static routes the UI needs. There are no extra JS/CSS chunks,
no hashed assets, no service worker and no image files. Everything is embedded with
`include_str!` in `src/ui.rs`, so **rebuild the binary after changing `web/`**;
`cargo run -- serve` picks up the new files.

Browser target: any current evergreen browser (Chrome/Chromium, Firefox, Safari,
Edge). `EventSource`, `fetch`, CSS custom properties, `color-mix()`, `:focus-visible`
and `:has()` (progressive enhancement for the vector-picker highlight) are used.
JavaScript is required; the REST API remains usable without it (see `docs/API.md`).

---

## 1. Page map

Hash routing (`#/...`). Unknown hashes render a friendly 404 page. Hash query
strings are parsed into `state.route.query`; all ids in links are
`encodeURIComponent`-escaped.

| Route | Page | Primary data dependencies | Highlights |
| --- | --- | --- | --- |
| `#/` | **Overview** (dashboard) | `GET /api/dashboard`, `GET /api/events` (SSE) | Operational overview: status strip (API, testnets, events, planner, autonomy, uptime), command hints, 6 KPI cards, static coverage radar + readout, severity donut + bars, vector-class coverage grid, recent runs (frozen runs show an amber **Frozen** pill), system status, top findings, live event feed, "New run" CTA |
| `#/runs` | **Agent runs** | `GET /api/runs?limit=100`, `GET /api/testnets`, `GET /api/vectors` (codes), `POST /api/runs` | Status filter chips with counts, goal/id search, run table (status, planner/model, target testnet **cluster name + id**, vector codes, steps, started; frozen runs show an amber **Frozen** pill next to their status without changing the status filters, and search also matches `frozen`/`freeze_reason`), create-run modal (engine defaults to **Autonomous agents** when an LLM is configured; **Vector pipeline** runs only the built-in Calliope/Radica oracle catalog and is rejected for external repo/URL goals unless vectors are pinned; target testnets are labelled by cluster name; autonomous runs have **no max-tool-calls / max-agents fields and no worker cap** (the backend ignores those legacy limits) while vector runs keep 1–16 workers; each bounded field has a **Max** button that fills the creation-time maximum — **20,000,000** tokens, **28,800** s (8h), **50** re-prompts, **16** workers, **512** steps; the autonomous Run budgets block also has a **Disable worker budget bounding** checkbox, checked by default; see **Create-run "Max" shortcuts** and **Worker budget mode** below) |
| `#/runs/:id` | **Run detail** | `GET /api/runs/:id`, `GET /api/testnets`, `GET /api/evidence`, `GET /api/graph?run_id=`, `GET /api/runs/:id/events?after=`, `GET /api/runs/:id/agents/:agent_id/transcript`, SSE, `GET /api/runs/:id/workspace[/:path]`, `POST .../steer`, `POST .../tokens`, `POST .../wall`, `POST .../upgrade`, `POST .../approvals/:id`, actions | Header (goal/status/tags/progress/targets — the target testnet chip shows **cluster name + short id** (`primary · tn_…`) with the full cluster name/id in its title; the worker-budget mode pill shows `worker budgets: unbounded` (default) or `bounded (½ planner share)`; a frozen run shows an amber **Frozen** pill + a **Run frozen** banner (reason + inline Add tokens / Extend wall clock actions), hides Pause while frozen and keeps Resume when paused (including paused+frozen); **Add tokens** button on active, frozen and legacy token-budget-failed runs — opens a modal with **+5M / +10M / +15M** presets and an **Enter amount** field in millions, a live "Grant / New budget" preview, a frozen run unfreezes and resumes the same agents automatically once all overruns clear (warning when the wall clock is also exhausted), paused+frozen grants top up budgets/token-limited agents only and Resume unfreezes, a legacy token-budget-failed run resumes with a fresh planner, and an active run also tops up + resumes agents that failed only on their token budget (the toast message reports warnings/resumed agents); `POST /api/runs/:id/tokens`; **Extend wall** button (`data-run-action="extend-wall"`) on active/frozen autonomous runs with a finite wall budget and on a legacy wall-clock-failed autonomous run — legacy failures also show an **Extend wall clock** CTA inside the run error banner, while frozen runs get the CTA in the **Run frozen** banner; the modal offers **+1h / +2h / +4h** presets and a custom hours input, with a live Extension / New max wall preview and `POST /api/runs/:id/wall`; see **Frozen runs (token/wall overrun)** and **Extending the wall clock** below; **Upgrade agents** button (`data-run-action="upgrade-agents"`) in the Overview **Agent tree** header when an active run has outdated agents, amber **outdated** pills + hints on those rows, dim **superseded** notes on old rows, `POST /api/runs/:id/upgrade` `{}` and an **Agents upgraded** toast/SSE row; see **Upgrading outdated agents** below), 6 counters, **tab bar** (Overview, Plan, Findings, Tool calls, Transcript, Graph; Tool calls/Overview autonomy shown for autonomous runs), Overview = scoped assets (`run.asset_ids` → chips linking to `#/assets/:id`) + goal tree/constraints/agent tree/approvals + facts, Plan = intent timeline, Findings = findings + evidence, Tool calls = recorded tool invocations (collapsed cards showing the `display`/`_display` or `_reason` label, status, exit, duration, evidence, sandbox metadata, and a bounded `result_excerpt` when the backend provides one) + read-only workspace browser, Transcript = **Conversation / Events** toggle with a **Sessions** side panel: left list grouped by role (Planner, Goals, Workers, Reverse, Retesters, Other) with named agents, status dot + phase, current/live/outdated/superseded markers, assigned-intent/last-activity subtitle and message/event count (the sidebar collapses into a grouped `<select>` at ≤900 px); right pane = selected-session head + transcript + foot + steer box. Conversation renders the selected hub session (default = current planner `run.subnet_planner_id`, not the first historical planner; user prompt bubbles collapsed when long, Markdown assistant blocks, collapsed tool-call cards with paired results, optional collapsed reasoning, streaming `partial`); Events is the raw event log with an **All agents** item + per-agent filter (note/report events Markdown-rendered when they look like Markdown; event rows show agent names with raw ids in `data-agent-id`/`title`); both live-refresh while the run is non-terminal (SSE + polling fallback). Agent names (`subnet_agents[].name`, fallback derived per role from payload order) are used in the Agent tree, facts, intents, approvals, tool calls, steer `Send to` options, transcript head/meta/loading/empty/error text and event rows; see **Transcript sessions side panel & agent names** below, Graph = mini exploration graph; pause/resume/cancel/steer/fork/report actions; **steer composer** below the transcript (autonomous runs only: “Send to” target select defaulting to the current planner name or a specific named run agent, native textarea, Send button, Enter sends / Shift+Enter newline, inline success/error feedback and a live “sending…” state; disabled with a finished hint on terminal runs; target options update with agent roles/status; the header Steer button opens the Transcript tab and focuses the composer — no browser prompt) |
| `#/assets` | **Contract assets** | `GET /api/assets`, `GET /api/findings`, `GET /api/testnets`, `POST /api/assets`, `POST /api/assets/capture`, `POST /api/assets/:id/import` | Kind chips (app/utility/blob with counts), search, asset cards (kind pill, description, version/deployment/finding/retest counts, latest version, tags), actions: register asset (name/kind/description/tags), capture real-world contract (read-only WS GET from a node or manual WASM/params/state upload), import a version into a lab testnet; live refresh on `asset`/`finding`/`retest` SSE |
| `#/assets/:id` | **Asset detail** | `GET /api/assets/:id`, `GET /api/retests?asset_id=`, `GET /api/assets`, `GET /api/code-artifacts?asset_id=`, `POST /api/assets/:id/versions`, `POST/DELETE /api/assets/:id/links`, `POST /api/assets/:id/capture`, `POST /api/assets/:id/import`, `POST/DELETE /api/assets/:id/findings`, `DELETE /api/assets/:id?force=1` | Header (kind, name, id, description, tags, counts, actions: add version, import, capture, delete), versions table (source, artifact, code hash/params, import), deployments (lab testnet/instance or real contract key/node/state), linked findings (role affected/fixed/related + version, link/unlink), **Code artifacts panel** (`#asset-artifacts`: artifacts linked to the asset, lazy-loaded with refresh/SSE, artifact + ZIP links, **New artifact** deep link `#/code-artifacts?new=1&asset_id=…`, View all), retest history cards, typed relations (link/unlink + direction), provenance; delete confirms force-delete semantics (deployments/retests always block) |
| `#/testnet` | **Test network** | `GET/POST /api/testnets`, `GET/DELETE /api/testnets/:id`, `POST .../stop`, `POST .../restart`, `PATCH /api/testnets/:id` / `POST .../resize`, `POST .../smoke`, `POST .../import`, `GET .../logs`, `GET /api/instances`, `GET /api/contracts`, `GET .../instances/:id/state` | Spawn form (unique name hint: trimmed/case-insensitive, max 80 chars, blank → auto `lab-<6hex>`) and page copy noting testnets/instances persist across workbench restarts and are auto-restored; network cards with status/progress and restart metadata (`restarted X ago · N×`), **Restart** button + confirm modal on running/stopped/failed cards (not while `starting` or re-provisioning; explains node re-provisioning, live/snapshot state restore and kept identity; busy + inline error + success flow), **Stop** on running/starting cards (keeps the record as `stopped`; replaced by a disabled **Restarting…** button while a restart/re-provisioning is in flight), **Remove** on stopped/failed cards (hard-deletes the record), Resize button + modal (running only; gateways/peers, live new-size preview, re-provision warning, disabled until changed and valid), node cards (role/alive/ws/port/hosted/logs), import modal (artifact + name + params/state overrides + all-nodes), smoke-test modal, logs drawer (per-node tabs, tail size, auto-refresh, 2 s), instances table with live state modal + delete, auto-refresh while starting; see **Testnet persistence, restart, stop & unique names** below |
| `#/browser` | **Browser** (shared Chromium) | `GET /api/browser/status` (3 s poll), `GET /api/browser/stream?session=<id>&fps=2` (per-session SSE), `POST /api/browser/{session,navigate,history,input,close}`, `GET /api/testnets`, `GET /api/testnets/:id/instances` | Live headless-Chromium view shared by Operator + agents: session selector (Operator first, then agent sessions labelled with role/agent/run short ids; agent-session count badge; **Close session** for agents), URL bar + **Go** (auto-scheme for bare hosts, accepts only `http(s)`/`about:blank`, inline validation and server errors), Back/Forward/Reload via `POST /api/browser/history`, live `<img>` fed by SSE `frame` events (aspect-preserving fit; overlay states: connecting/starting/waiting for first frame/error/missing session/disabled/no executable/status unavailable, each with `LOOPHOLE_CHROMIUM_BIN` guidance where relevant), click → `input.click` viewport coordinates, wheel → throttled/accumulated `input.scroll`, keyboard capture (focusable frame + focus ring + "Keyboard captured" badge + Release keyboard; single characters and Enter/Tab/Esc/Backspace/Delete/arrows/Home/End/PageUp/PageDown/Space; Shift+Tab leaves; Ctrl/Cmd/Alt chords stay with the workbench), status bar (connection, current URL/title, viewport), runtime panel (feature/process/session/executable/version/viewport/launch error), **Testnet quick-open** (running testnets by cluster name + short id; per-node **Open node** → `http://127.0.0.1:<port>/`; per-testnet web-contract + node selects → `/v1/contract/web/<instance_id_b58>/`), help notes (shared profile, egress restrictions, Testnet app URLs, keyboard/input limits); quick-open always navigates the Operator session |
| `#/contracts` | **Contracts & artifacts** | `GET/POST /api/contracts`, `GET /api/instances`, `GET /api/testnets`, `GET /api/contracts/:id/wasm` | Artifact cards (kind/source/hashes/params/WASM/default state), "WASM & state" modal with raw JSON + download, register modal (preset / WASM path / base64 + params/state), instances table, "Import to testnet" deep link |
| `#/vectors` | **Attack Lab** | `GET /api/vectors`, `POST /api/vectors/:id/run`, `POST /api/runs`, `GET /api/testnets`, `GET /api/instances` | Class chips, search, status filter (all/implemented/proven/unproven), vector cards with severity, class, targets, implemented/**custom**/proven/state-write chips, expandable description/preconditions/steps/tags/references (custom vectors also show language, script file/sha256, timeout, author and a note that they are agent-authored sandbox scripts editable via the `vector_*` MCP tools), per-vector run modal (testnet, instance, node, params JSON), resulting proven/finding/observations inline + persistent banner, "Run all compatible" sweep modal, playbook links. Custom vectors created by agents through MCP appear alongside the built-in catalog (same run modal works for them) |
| `#/findings` | **Findings** | `GET /api/findings`, `GET /api/assets` (asset index), `GET /api/findings/:id/export`, `POST /api/findings/export` | Search, severity chips, class + triage-status selects, card/table toggle (persisted), severity stripes, evidence/confidence metadata, linked-asset chips (`finding.asset_ids`); **multi-select export**: a checkbox on every card and table row (plus select-all visible in the bulk bar and table header), a bulk bar showing the selected count (including how many are outside the current filters), **Select all visible**, **Clear**, and **Export ZIP of MD** (POSTs the selected ids and downloads one `.md` per finding in a ZIP; selection survives filtering, card/table toggles and refresh, and is pruned when findings disappear); each card has an **MD** link and each table row an export icon for a single finding via `GET /api/findings/:id/export` |
| `#/findings/:id` | **Finding detail** | `GET /api/findings/:id` (now includes `assets[]` + `retests[]`), `GET /api/findings/:id/export`, `GET /api/code-artifacts?finding_id=`, `GET /api/vectors`, `PATCH /api/findings/:id`, `GET /api/evidence` fallback, `POST /api/findings/:id/retests`, `GET /api/retests/:id/transcript`, `POST /api/retests/:id/cancel`, `GET/POST/DELETE /api/assets/:id/findings` | Header (**Export MD** button + triage status select), root cause (markdown), exploit steps, observations & facts, evidence gallery, **Retests panel** (history cards with mode/status/verdict/summary/negative control/evidence/snapshot; Clean-room retest + Fix retest modals; cancel; transcript modal for clean-room agent; 3.5 s polling while active + SSE refresh), **Linked assets panel** (role pill, version, link/unlink, link-asset modal), **Code artifacts panel** (`#fd-artifacts`: artifacts linked to the finding, lazy-loaded, **New artifact** deep link `#/code-artifacts?new=1&finding_id=…`, View all; SSE refresh), provenance, remediation, Deliver panel (Export MD + report generation shortcut) |
| `#/code-artifacts` | **Code artifacts** | `GET /api/code-artifacts?q=&kind=&language=&asset_id=&finding_id=`, `GET /api/assets`, `GET /api/findings`, `POST /api/code-artifacts` | Shared workbench-wide code/decompiled-contract library: search + kind/language filters + removable asset/finding filter chips; cards (name, kind/language pills, latest version, file/size/version counts, tags, linked asset/finding, operator/agent provenance, updated) with sibling Open / Download ZIP / Edit metadata / Delete actions; create/upload modal (`?new=1` deep link, prefilled asset/finding; metadata + tags + asset/version + finding + initial message; multi-file upload with editable paths, pasted text file, binary base64, client-side caps); empty/error/loading states; SSE `code_artifact` refresh |
| `#/code-artifacts/:id` | **Code artifact detail** | `GET /api/code-artifacts/:id?version=`, `GET .../versions/:version/files/{*path}`, `POST .../versions`, `PATCH /api/code-artifacts/:id`, `DELETE /api/code-artifacts/:id`, `GET .../versions/:version/download`, SSE | Header (kind/language/tags/description, id + copy, updated, actions: Download ZIP, Add version, Edit metadata, Delete with confirm); stats; version selector with notes/dates/provenance; lazy file tree + bounded line-numbered viewer (2000 lines / 300 KB cap, copy raw, raw download, blake3); binary hex dump + download; inline text editing on the latest version (Save as new version, unsaved-change guards); Add-version modal (base version, multi-file upserts, remove paths, message); Edit-metadata modal incl. clearing asset/finding links; version history table with per-version ZIP links; provenance + linked asset/finding panels; SSE refresh (deferred while editing) |
| `#/evidence` | **Evidence** | `GET /api/evidence`, `GET /api/evidence/:id/raw` (viewer) | Search, kind chips, list/grid toggle (persisted), raw viewer (pretty JSON/text, image, hex dump, download, copy, run/finding links), deep link opens viewer |
| `#/evidence/:id` | Evidence + auto-open viewer | same + `GET /api/evidence/:id` | Opens the raw viewer for that blob after the list loads |
| `#/graph` | **Graph explorer** | `GET /api/graph?run_id=`, `GET /api/runs?limit=100` | Deterministic client-side force layout, SVG canvas with pan/zoom, kind legend with counts/toggles, run filter, hover tooltip, click-to-inspect rail (kind, data JSON, links, incident edges), empty states, live refresh on relevant SSE events |
| `#/skills` | **Skills library** | `GET /api/skills`, `POST /api/skills/reload` | Search, category chips, card grid (category icon, tags, vector ids, version, updated), reload button |
| `#/skills/:id` | **Skill detail** | `GET /api/skills/:id`, `GET /api/vectors` (related labels) | Safe markdown render, generated TOC with smooth scroll, metadata/path/version, related vector links, category styling, reload |
| `#/reports` | **Reports** | `GET /api/reports`, `GET /api/reports/:id/download`, `POST /api/reports`, `GET /api/runs?limit=100` | Master/detail: report list, inline preview (markdown rendered / JSON pretty / CSV table) with Raw toggle, download, copy raw, generate modal (title, scope, md/json/csv) |
| `#/reports/:id` | Reports with a selected report | same | Deep link into a report preview |
| `#/settings` | **Settings** | `GET/PUT /api/settings`, `GET /api/health` | LLM base URL/model/API key (masked, show/hide, only sent when retyped; environment/`.env` values are the defaults until overridden), autonomy radio cards, testnet/worker defaults (worker count is vector-pipeline only), freenet binary + resolved path, **agent budgets (worker/reverse default Unlimited = no per-type cap; worker budget bounding is a per-run toggle on the New Run form, defaulting to unbounded; planner tree aligned to the run token budget) incl. reverse worker + retester tokens (with unlimited toggles) and the `clean_room_retest` auto-retest select (off / high_critical / all)**; no subagent-spawn or tool-call limit settings (removed), sticky save bar with dirty state/discard, health card, API/MCP endpoints, data paths, persisted overrides |
| anything else | **404** | — | Link back to Overview / Attack Lab / Findings |

### Query parameters supported inside hashes

| Hash | Params | Effect |
| --- | --- | --- |
| `#/vectors` | `q`, `class`, `filter=all\|implemented\|proven\|unproven` | Initial search / class chip / status filter (global search and dashboard links use these) |
| `#/findings` | `q`, `severity`, `class`, `status` | Initial filters |
| `#/evidence` | `q`, `kind` | Initial filters |
| `#/skills` | `q`, `category` | Initial filters |
| `#/graph` | `run_id` | Scope graph to a run |
| `#/testnet` | `import=<artifact_id>` | Open the import modal preselected (used by "Import to testnet" on Contracts) |
| `#/browser` | — | No query parameters. The selected session is in-page state; it resets to `operator` when the page is re-entered |
| `#/code-artifacts` | `q`, `kind`, `language`, `asset_id`, `finding_id`, `new=1` | Initial filters; `new=1` opens the create modal (optionally prefilled with `asset_id` / `finding_id`) then clears the query |

### Testnet persistence, restart, stop & unique names

The Test network page reflects the persistent testnet model (see `docs/API.md`):

- **Start form:** the name input is `maxlength="160"` UTF-16 code units (so any valid name of up to
  80 Unicode scalar values can be typed) with a hint that names are unique across all
  testnets (trimmed, case-insensitive), at most 80 characters with no control characters, and
  optional (blank generates an auto `lab-<6hex>` name). The client checks the length/control
  characters and shows the server's message inline (`#tn-start-error`) when `POST /api/testnets`
  rejects a duplicate name with `409` ("testnet name '…' is already in use by testnet <id>; testnet
  names must be unique"; shown with the error toast).
- **Page copy:** the page header, start panel and tip strip note that testnets and imported
  instances persist across workbench restarts, running testnets auto-restore on boot, and Restart
  re-provisions nodes and restores instance state.
- **Card metadata:** a card with `restart_count > 0` or `last_restarted_at` shows
  `restarted <timeAgo> · <N>×` in its meta line (title: full timestamp + restart count). A
  provisioning error is shown as a "Provisioning failed" alert with `error`.
- **Restart (`data-tn-action="restart"`):** shown for `running`, `stopped` and `failed` cards (not
  while `starting`). Opens the confirm-style **Restart testnet** modal (`openRestartModal`): a
  warning explains that every current node is stopped and replaced with fresh nodes (new run root
  and WebSocket ports), that imported instances are re-materialized from live state (running) or
  from the last saved state snapshot/artifact default (stopped/failed), and that id, name, binary,
  `created_at`, gateways/peers, findings, evidence, run history and instance records are kept while
  `restart_count`/`last_restarted_at` update. A running testnet with an active run is noted as not
  restartable. Submitting sends `POST /api/testnets/:id/restart` `{}` with a busy
  "Restarting network…" button and a non-closable modal; success closes the modal, shows a "Testnet
  restarted" toast and reloads cards/shell; failure stays in the modal with an inline
  "Restart failed" alert (`#rst-error`) + error toast and reloads the list. (The synchronous
  response and the SSE `restarted` event each surface the success, matching the Resize flow.)
- **Stop (`data-tn-action="stop"`):** shown on `running`/`starting` cards unless the testnet is
  being re-provisioned (the server rejects stop with `409` while the restart guard is held, so the
  card shows a disabled **Restarting…** button in place of Stop/Resize/Restart during that window,
  including a boot auto-restore observed while it is still running). The confirm dialog
  explains that node processes are terminated and the record is **kept** as `stopped` with its
  imported instances and latest snapshots, restartable later, and that findings/evidence/run
  history are kept; its note adds that a run targeting the testnet would be interrupted. It sends
  `POST /api/testnets/:id/stop` (no body) with busy "Stopping…",
  then toasts "Testnet stopped — kept as stopped; restart it any time" and reloads.
- **Remove (`data-tn-action="remove"`):** shown on `stopped`/`failed` cards. The confirm dialog
  explains that the record is deleted (the local imported-instance registry, findings, evidence and
  run history stay), sends `DELETE /api/testnets/:id` (hard delete) with busy "Removing…", and
  toasts "Testnet removed". Errors toast and reload the list.
- **SSE actions:** `restarting` → feed row "… — restarting · re-provisioning nodes · N instance(s)"
  (or "automatic restore after workbench restart"), with an info "Restoring testnet" toast for
  `automatic: true` while the restart is in flight. The server replays an in-flight `restarting`
  event to clients that connect mid-restore (the event was emitted before the HTTP server started
  listening), so a page opened during a boot auto-restore still gets the info toast and the
  in-progress card state; if the restore finished before the page connected, the card simply loads
  as running (no toast). A reconnect also rebuilds `state.sse.restarting` from the replay.
  `restarted` → "… — restarted · N node(s) ready · N instance(s) re-materialized"
  (plus "automatic restore" and a "some instances not hosted on all nodes" note when
  `all_instances_hosted === false`) and a green "Testnet restarted" / "Testnet restored" toast with
  node/instance counts and `restart #N`. Generic "Testnet online" toasts are suppressed while a
  restart is in flight so the restart does not produce two success toasts; `failed` clears that
  state and shows the error toast.
- **Live refresh:** the existing Test network SSE reload (500 ms) plus the 1.3 s poll while any
  testnet is `starting` cover the `restarting`/`restarted` and stop transitions; the count chip and
  nav badges update via the shell refresh.

### Frozen runs (token/wall overrun)

When a run-level token or wall-clock limit is exceeded (`elapsed > max_wall_secs`; exactly at the
cap is not an overrun) — or the current leading goals/planner agent fails on its own token budget —
the supervisor freezes the agent tree: live agents are paused (not cancelled), `run.status` stays
active (`planning`/`running`; `paused` if the operator also paused), and `run.frozen` /
`run.freeze_reason` / `run.frozen_at` are set. When the run is not operator-paused, the same
planner and subagents resume automatically once every overrun is cleared by **Add tokens** /
**Extend wall** — no fresh planner and no manual Resume. If the operator also paused the run,
grants top up budgets only (no agents resume) and **Resume** unfreezes the run once the limits are
green. Hard goals/planner failures and sidecar death still fail the run, and `max_rounds`
exhaustion still wraps up/fails it (a wrap-up already in its grace window finishes instead of
freezing). Legacy failed runs (old data that failed on token/wall) keep the
old grant-with-fresh-planner flow.

- **Run detail header** (`renderRunHead`): a frozen run shows an amber **Frozen** pill
  (`.run-frozen-pill`, pause icon, title = freeze reason) next to its status pill, and the progress
  meta status text becomes `frozen — <reason>; add tokens / extend wall to resume automatically`
  (or `paused — frozen: <reason>; add tokens / extend wall, then Resume to continue` when the
  operator also paused it). While frozen, **Pause** is hidden; **Cancel**, **Steer**, **Fork**,
  **Report**, **Add tokens** (active/frozen) and **Extend wall** (autonomous with a finite wall
  cap) stay available; a `paused` run keeps **Resume** (including paused+frozen). Frozen runs are
  not terminal, so the normal polling/SSE refresh keeps running.
- **Run frozen banner** (`[data-run-frozen]`, `.alert.alert-warn.run-note.run-frozen-note`):
  title **Run frozen**, `data-run-freeze-reason` with `run.freeze_reason` (plus `frozen X ago`
  from `run.frozen_at`), text that agents are paused (not cancelled) and that the same
  planner/subagents resume automatically when the budget/wall is green again (for paused+frozen:
  "also paused by the operator … then Resume"), and inline **Add tokens** /
  **Extend wall clock** buttons using `data-run-action` (delegated by the existing run-page
  click handler; no duplicate element ids). The inline Extend button renders only when
  `max_wall_secs > 0`; Add tokens is always shown for frozen runs.
- **Runs list** (`pageRuns`): frozen rows get `data-run-frozen="1"` and an amber **Frozen** pill
  next to `runStatusPill(run.status)` (title = reason); filters still match on `run.status`
  (`Active`/`Running` include frozen planning/running runs; `Paused` includes operator-paused
  frozen runs); the search haystack also includes `frozen` and `freeze_reason`. The dashboard's
  **Recent runs** table shows the same frozen pill.
- **Add tokens modal** (`openAddTokensModal`): for a frozen run the subtitle explains that adding
  tokens raises the run/agent-tree budget and that the same planner/subagents unfreeze and resume
  automatically once every overrun is clear (no fresh planner / manual Resume). For a
  **paused+frozen** run the copy instead says the run is also paused by the operator: adding
  tokens raises budgets and tops up token-limited agents (deferred — not resumed), and **Resume**
  unfreezes and resumes the same planner/subagents automatically once every overrun is clear;
  `#token-amount-hint` and the footer repeat the Resume requirement ("The run stays paused; press
  Resume to unfreeze…"), and the no-fresh-planner claim is kept without claiming no manual Resume
  is needed. It mentions the wall clock when `runFreezeLimits` says the wall is also over (that
  helper now prefers the actual budgets over the stored reason, so a token grant applied while
  paused clears a stale token warning; the wall boundary is strict `>`; a grant on a paused+frozen
  run also refreshes `run.freeze_reason` to the remaining overruns or `overruns cleared — waiting
  for operator Resume`), shows an inline warning
  alert ("Wall-clock budget is also exhausted") + footer "stays frozen until the wall clock is
  extended too" (paused+frozen adds "stays paused and frozen … then press Resume"). The legacy
  `tokenFailure` (failed run) copy still says a fresh planner resumes it, and the active-run copy
  is unchanged. Success uses the explicit server fields: `res.resumed` → **Tokens added — run
  resumed** (success); else `res.stays_frozen === true` → **Tokens added — run stays frozen**
  (warning); else `res.frozen_before && res.paused` → **Tokens added — Resume the run to unfreeze**
  (warning); else `res.frozen_before` → **Tokens added — frozen run will resume** (success); else
  `warnings.length` → **Tokens added — warning** (warning); else **Tokens added** (success).
  `warnings` alone never implies "stays frozen" (the earlier message/warnings heuristic was
  removed; if the new fields are absent on an old server only `stays_frozen === true` counts as
  stays-frozen, with `frozen_before` still giving the frozen auto-resume title). The toast message
  is the server `message` (it includes auto-resume / stays-frozen / paused / deferred-agent notes);
  `deferred_agents` needs no extra UI (the server message + warnings explain). Then the modal
  closes, calls `onDone` (run refresh) and refreshes the shell.
- **Extend wall modal** (`openExtendWallModal`): mirror of the token modal for the wall clock —
  frozen subtitle explains auto-unfreeze/resume with the same agents (paused+frozen: also paused
  by the operator, press Resume to unfreeze/resume; `#wall-hours-hint` and footer say so),
  mentions the token budget when `runFreezeLimits` sees it as also over (actual budgets; a wall
  grant while paused clears a stale wall warning), adds an inline warning ("Token budget is also
  exhausted") + footer "stays frozen until tokens are added too" (paused+frozen adds "stays paused
  and frozen … then press Resume"); legacy wall-failed copy keeps "resumes it with a fresh
  planner"; active copy is unchanged. Success toasts use the same explicit fields:
  `res.resumed` → **Wall clock extended — run resumed**; `res.stays_frozen === true` → **Wall
  clock extended — run stays frozen** (warning); `res.frozen_before && res.paused` → **Wall clock
  extended — Resume the run to unfreeze** (warning); `res.frozen_before` → **Wall clock extended —
  frozen run will resume** (success); else `warnings.length` → **Wall clock extended — warning**;
  else **Wall clock extended** — with the server message.
- **Operator pause/resume:** `Pause` is not offered while frozen; if the run was paused before/while
  frozen, `Resume` calls `POST /api/runs/:id/resume`. If a limit is still overrun, the backend
  returns a message containing "remains frozen" (fresh reason computed from current usage/wall)
  and the toast is a warning titled **Resume requested — run stays frozen** with that message; if
  the limits are green (e.g. grants were applied while paused), the message is `resume requested;
  frozen run unfreezes and resumes the frozen agents automatically` and the toast is the normal
  success **Run resumed** with that message, and the pill/banner clear after the refresh.
  Non-frozen resume keeps its success toast. Grants while paused raise budgets/top up agents but
  do not unfreeze or resume them (their `deferred_agents` resume after Resume + unfreeze).
- **SSE / feed / toasts:** `run` action `frozen` renders **Run frozen** — `run <shortId> — <reason>;
  agents paused (not cancelled) · frozen <timeAgo>`; `unfrozen` renders **Run unfrozen** — `run
  <shortId> — agents resumed automatically · overrun cleared: <reason>`. When not already on that
  run's page, `frozen` toasts info **Run frozen** (`<reason> — agents paused (not cancelled); add
  tokens or extend the wall clock to resume automatically`) deduped by `(run id, frozen_at)`, and
  `unfrozen` toasts success **Run unfrozen** (`Overrun cleared: <reason> — agents resumed
  automatically`) deduped by the event's `seq`. The full-Run update event emitted alongside them
  does not toast (only terminal statuses do), so a freeze is not announced twice.
- **Grant round-trip:** after a grant response the modal closes and `onDone` refreshes the run; the
  supervisor's `frozen`/`unfrozen` SSE events and the 1.7 s run-detail polling update the pill,
  banner and status text when the tree unfreezes. The `frozen_before`/`frozen`/`stays_frozen`/
  `paused` fields in the response describe the state at grant time / after the budget update /
  whether it will stay frozen (other limit still over, operator-paused — including a pause still
  in progress via the control flag — or the leading agent still out of tokens after the grant,
  e.g. a grant below its overshoot) / whether the run is operator-paused; `deferred_agents` lists
  token-limited agents topped up while paused; the banner only clears when the run payload itself
  has `frozen: false`. A grant on a paused+frozen run refreshes `run.freeze_reason` through the
  normal full-Run update (no extra `frozen` action event), so the banner/modals do not keep a
  stale reason.

### Extending the wall clock (run detail)

When an autonomous run is **frozen** on its wall clock (`run.frozen`), the **Run frozen** banner
carries the inline **Extend wall clock** CTA and the header run actions show **Extend wall**; the
header shows these for any active (`queued`/`planning`/`running`/`paused`) or frozen autonomous run
with a finite cap (`Number(run.max_wall_secs) > 0`), and for a legacy wall-clock-failed run
(`run.status === 'failed'` and `run.error`/`run.summary` matching `/wall[-\s]?clock/i`, e.g.
`wall-clock budget exhausted (38175s > 28800s)`), whose error banner (`run-note`) shows the
**Extend wall clock** CTA (`data-run-action="extend-wall"`). Completed/cancelled runs, other
failures, vector runs and unlimited caps (`max_wall_secs == 0`) get no button. Extending a
**frozen** run unfreezes and resumes the same planner/subagents automatically once the wall
overrun (and any token overrun) is clear — unless the run is operator-paused, where the grant
raises the budget only and Resume unfreezes/resumes once both limits are green; extending a
**legacy** wall-failed run resumes it with a fresh planner (existing goals, facts, intents,
findings and assets are kept; stale open intents are closed with a re-plan note); an active run
keeps running with the larger budget (no restart).

The modal (`openExtendWallModal`, `#wall-form`, kicker `EXTEND WALL CLOCK`, title
**Extend wall clock**, `md`) shows **Elapsed** (`#wall-elapsed`: `run.started_at` → now, the
supervisor's `wall_elapsed_secs` semantics; 0 when `started_at` is missing), **Current max wall**
(`#wall-current-max`, `fmtWallSecs`, `unlimited` when 0), **Extension**
(`#wall-extension-preview`) and **New max wall** (`#wall-new-max`, with the live arithmetic
note `#wall-new-max-note`, e.g. `(10h 36m elapsed + 2h)` or `(8h max + 2h)`). Presets **+1h / +2h / +4h**
(`data-wall-preset="1|2|4"`) fill the custom `#wall-hours` number input (hours, > 0 and ≤ 168,
rounded to whole seconds ≥ 1); the preview updates live and `#wall-arith-hint` explains the
arithmetic when the run already overran its old cap. Base arithmetic mirrors the server:
`new_max = max(old_max, elapsed_now) + added` — the extension always adds its full amount of
**headroom from now**, even when the run already overran the old cap.

Submit (`#wall-submit`, busy state; modal non-closable in flight) sends
`POST /api/runs/:id/wall` with `{seconds}`. Success toasts follow the response:
`Wall clock extended — run resumed` when `res.resumed`; else `res.stays_frozen === true` →
`Wall clock extended — run stays frozen` (warning); else `res.frozen_before && res.paused` →
`Wall clock extended — Resume the run to unfreeze` (warning); else `res.frozen_before` →
`Wall clock extended — frozen run will resume` (success); else `warnings.length` →
`Wall clock extended — warning`; else `Wall clock extended` (success) — the message is the server
`message`. `warnings` alone never implies "stays frozen"; if the new fields are absent, only
`stays_frozen === true` counts. It closes the modal and refreshes the run + shell; a non-2xx
`{error}` is shown inline in `#wall-error` and focus returns to the hours input. Frozen-modal
copy/warnings are described in **Frozen runs (token/wall overrun)**; the overrun boundary and
`runFreezeLimits` warnings use strict `elapsed > max_wall_secs` (exactly at the cap is not an
overrun). The server emits a `run` SSE event with `action: "wall_extended"` (`added_secs`,
`previous_max_wall_secs`, `max_wall_secs`, `elapsed_secs`, `resumed`, `frozen_before`, `frozen`,
`stays_frozen`, `paused`), rendered in the feed as **Wall clock extended** — `run <shortId> — +1h
(max wall 12h 40m) · resumed`; the supervisor emits `unfrozen` when a frozen tree resumes. The run
progress meta row also gains a wall entry when `max_wall_secs > 0`:
`wall <elapsed> / <max> · <remaining> left` (or `· wall budget exhausted`, `.is-over`, once over),
recomputed on each render/refresh; the tokens entry is unchanged. For active runs elapsed counts
from `started_at` to now (pause time included); finished runs stop at `finished_at`, so a
completed run does not drift into "wall budget exhausted" as time passes. The modal's Elapsed and
New max use elapsed-now even for a failed run, matching the server's resume arithmetic.

### Create-run "Max" shortcuts (New agent run modal)

The **New agent run** modal (`openCreateRunModal`, `#run-form`) puts a compact **Max** button
next to each bounded field. Each button carries `data-run-max="<value>"` and
`data-run-max-target="#<input-id>"`; one handler in the modal `onMount` sets the target input to
that value, clears any inline `#run-error`, dispatches `input`/`change` and focuses the field.
The values mirror the inputs' `max` attributes and the submit validation/server clamps, so
clicking Max can never produce a rejected value:

| Field | Input (`min` / `max`) | Max sets | Creation-time maximum |
| --- | --- | --- | --- |
| Token budget | `#run-token-budget` (0 / `20000000`) | `20000000` | 20,000,000 tokens (20M); 0 stays unlimited, Max sets the finite cap |
| Max wall seconds | `#run-max-wall` (0 / `28800`) | `28800` | 28,800 s = 8h |
| Max re-prompts | `#run-max-rounds` (0 / `50`) | `50` | 50 re-prompts |
| Worker agents | `#run-workers` (1 / `16`) | `16` | 16 worker agents (vector mode only; the field is hidden for autonomous runs) |
| Max steps | `#run-max-steps` (1 / `512`) | `512` | 512 steps |

Token budget, max wall, max re-prompts and the **Disable worker budget bounding** checkbox live
in the autonomous-only run-budget block, so in vector mode only Worker agents and Max steps are
visible/used; autonomous runs send `token_budget` / `max_wall_secs` / `max_rounds` /
`worker_budget_unbounded` (no `worker_count`, no `max_steps`), vector runs send `worker_count` +
`max_steps`. Buttons use `.field-input-row` + `.input-max-btn`; input and button stay on one row
at 390 px, and the long run-budget section caption wraps instead of squeezing the row.

### Worker budget mode (New agent run modal + run detail)

The autonomous-only **Run budgets** block has a **Disable worker budget bounding** checkbox,
checked by default, with a hint explaining the two modes. Checked
(`worker_budget_unbounded: true`, the default) gives each spawned worker/reverse its per-type cap
from Settings (unlimited by default) and reserves nothing from the planner tree, so a child may
use up to all tokens available to the run; the run token budget stays the hard aggregate cap and
the planner tree is still topped up to at least it when finite. Unchecked sends
`worker_budget_unbounded: false` (bounded mode): each spawned child gets at most half of the
planner's remaining tree budget, reserved from the tree for the rest of the run (min with a
finite per-type cap; a child below a tenth of its type cap is refused). The run detail header
shows the mode as a pill: `worker budgets: unbounded` or `bounded (½ planner share)`.

### Upgrading outdated agents (run Overview)

Each row in the **Agent tree** block of the run **Overview** reads `usage_json` from
`GET /api/runs/:id` → `subnet_agents`. When `usage_json.outdated` is truthy the row shows an
amber **outdated** pill (`.agent-outdated-pill`, alert icon) next to the role/status and a dim
hint (`.agent-outdated-hint`, row `data-agent-outdated="1"`) reading
`older type/tools version — not resumed until upgraded`; the hub does not resume outdated
agents until they are moved onto the current cluster version. When `usage_json.superseded_by`
is present the row shows a subtle dim note `superseded by <short id>` (`.agent-superseded`,
title with the full new id) instead of the outdated pill/hint (a superseded agent is history —
its work moved to the new root); if the row status is itself `superseded`, the status text is
omitted so it is not repeated.

When the run is non-terminal (`queued`/`planning`/`running`/`paused`) **and** an agent in
the run's **current tree** has `usage_json.outdated`, the Agent tree header
(`.agent-tree-head`) shows **Upgrade agents** (`data-run-action="upgrade-agents"`, refresh
icon, title "Move outdated agents (and their workers) onto the current cluster version —
history is copied, old agents are superseded"). The current tree is computed client-side the
same way the backend selects it: the run's active planner (`run.subnet_planner_id` when
present and not cancelled/superseded, else the latest live planner root), a live `goals`
root, and all their descendants; outdated agents from **earlier attempts** (old planners /
workers from previous trees) keep their amber pill as history but do **not** show the
button. Terminal runs (`completed`/`failed`/`cancelled`) never show the button (the outdated
pill may still render); runs with no outdated agents show neither the button nor the pill.
The button is the operator fallback for a hot cluster change — the backend also
auto-upgrades on restart recovery and on token/wall grants for active runs. Outdated agents
are identified client-side from `usage_json` (a JSON string is tolerated); the button is
driven by `!local.terminal && outdatedAgents.some(a => currentTree.has(a.agent_id))`.

Clicking it runs `withBusy` (`Upgrading…`) and sends `POST /api/runs/:id/upgrade` with `{}`
(no required body). On success the response (`ok`, `run_id`, `cluster_version`, `upgraded[]`
with `old_root`/`new_root`/`old_agents`/`new_agents`/`count`, `skipped[]`, `mapping`,
`message`) drives a success toast **Agents upgraded** with the server `message`, then a run
refresh: the payload shows new agent ids with no `outdated` flags, any old rows carrying
`superseded_by` get the dim superseded note, and the pill + button disappear. A non-2xx
`{error}` (e.g. `400` because the run finished between render and
click) shows the error toast **Could not upgrade agents** with the server error; `withBusy`
restores the button so it stays usable. The server emits a `run` SSE event with
`action: "agents_upgraded"` (`upgraded`, `mapping`, `cluster_version`), rendered in the feed
as **Agents upgraded** — `run <shortId> — 2 agents upgraded to cluster v5` (N = sum of
`upgraded[].count`, falling back to `new_agents`/`old_agents` lengths), linking to the run.
The run page refreshes on the `run` event, so the tree updates for auto-upgrades too.
At ≤760 px the Goal tree + Agent tree grid stacks to one column so the outdated hints and
the Upgrade agents button stay readable.

### Transcript sessions side panel & agent names

The run **Transcript** tab is a two-column layout: a scrollable **Sessions** sidebar
(`.sessions-side`, 220 px, `#run-agent-tabs` / `.session-list`) on the left and the main pane
(`.session-main`: selected-session head `#run-session-head`, `#run-transcript`, the existing
`#run-transcript-meta`/`#run-jump-latest` foot and the steer box) on the right. At ≤900 px the
sidebar is hidden and collapses into a grouped `<select id="run-session-select">` above the
session head (optgroups by role; the selected value is written back to `local.activeAgent`).

**Agent identity & names.** `subnet_agents[].name` (backend contract; unique per run, creation
order) is the display name everywhere. When `name` is missing/empty the client derives a
fallback per role from payload order: first planner `Planner` then `Planner 2`, `Planner 3`, …;
first goals agent `Goals` then `Goals 2`, …; `Worker N`, `Reverse N`, `Retester N` (1-based
within the role); unknown roles get `<Role> N`. Counters run over the combined list — subnet/hub
agents first in `subnet_agents` order, then legacy event-only `agents` not already present.
Names are used in:

- **Agent tree rows** (`.agent-row`): role pill, `.agent-row-name` name, short id (full id in
  `title`), status, `current` pill (`.agent-current-pill`, `data-agent-current="1"`), parent as
  `parent <short id> · <parent name>` (full parent id in `title`), plus the existing outdated /
  superseded notes. The `data-agent-id`, `data-agent-outdated`, `.agent-outdated-pill`,
  `.agent-outdated-hint`, `.agent-superseded` and `[data-run-action="upgrade-agents"]` hooks are
  unchanged; superseded notes append the new agent's name (`superseded by <short id> (<name>)`)
  and keep the full id in `title`.
- **Facts** meta, **intent timeline** assignment (`assigned_agent_id || agent_id`, raw id in
  `title`), **approvals** (requesting agent from `subnet_agent_id`, decider from `decided_by`
  resolved through the agent names), **recent tool calls** and the **Tool calls** tab
  (`subnet_agent_id` → name, raw id in `title`).
- **Steer `Send to`** (`#run-steer-target`): default option `<current planner name> (default)`
  and one option per agent `<name> · <role> (<status>)` (the value stays the raw agent id; the
  default values stays empty/planner).
- **Event rows** (`transcriptItemHTML`): the `.ev-agent` text is the display name, while
  `data-agent-id` and `title` keep the raw agent id (unknown ids render as themselves).
- **Transcript head/meta and status text**: the selected session head shows name, role, short id
  and markers; `#run-transcript-meta` includes the name; loading/error/empty messages name the
  agent (`Loading Planner 2 conversation…`, `No events were recorded for Worker 1.`, …).

**Sessions sidebar.** Groups are rendered in the fixed order **Planner, Goals, Workers, Reverse,
Retesters, Other** and only when non-empty (`.session-group[data-session-group]` with
`.session-group-title` + count). Each item is a `.session-item` button carrying
`data-agent-tab`, `data-agent-id`, `data-session-id` and `data-session-role` (the active one has
`.is-active` and `aria-selected="true"`). An item shows:

- the display name + message/event count (`.session-name`, `.session-count` with `data-count`;
  Conversation mode shows the cached message count once the transcript is loaded, otherwise the
  event count; Events mode always shows the event count);
- the status dot (`.agent-dot.st-<phase>`, including `thinking`/`tools`/`idle`/`failed`/
  `cancelled`/`completed`) + phase, a short id, and up to four compact markers
  (`.session-mark`): `mark-current` (current tree), `mark-live` (actively running; paused or
  idle/terminal phases are not live), `mark-outdated` (`usage_json.outdated` and not
  superseded) and `mark-superseded` (`usage_json.superseded_by`);
- a two-line subtitle (`.session-sub`): for workers/reverse/retesters the assigned intent title
  from `intents[].assigned_agent_id || agent_id`, preferring `running`, then `pending`, then the
  latest finished intent; for planners/goals (or any agent without an intent) the sanitized
  `usage_json.last` activity snippet; `No activity recorded yet` when neither exists;
- a `title` with name, role, status, parent name, full id and count.

**Current tree / markers.** `currentTreeInfo()` marks the active planner (`run.subnet_planner_id`
when it is a live root that is not cancelled/superseded; otherwise the latest live planner), a
live goals root (latest goals agent that is not failed/cancelled/superseded) and every descendant
via `parent_agent_id`. Outdated/superseded agents from earlier attempts are history and are not
marked current; a superseded row is never marked current. The same helper drives the Agent tree's
upgrade-button condition and `data-agent-current`. Only active runs can show **Upgrade agents**;
an outdated agent outside the current tree still shows the outdated pill but does not enable the
button.

**Selection & modes.** `local.activeAgent` holds the selected raw agent id (`all` in Events
mode). Clicking a session (or changing `#run-session-select`) selects it; Conversation mode
fetches `GET /api/runs/:id/agents/:agent_id/transcript` for that agent (cached per agent;
`local.transcripts`). The Conversation default is the **current planner**
(`run.subnet_planner_id`) or the latest live planner — never the first historical/failed planner
in payload order (this fixes runs where the first planner failed and a later planner is live);
if no planner exists it falls back to the latest planner, then the first agent. A manual
selection persists while the id exists and resets to the default after it disappears (e.g. an
upgrade remaps ids). **Events** mode adds an **All agents** item
(`.session-item--all[data-agent-id="all"]`) at the top of the sidebar (and as the first `<option>`
in the mobile select) plus the per-agent items as filters; selecting an agent filters
`detail.events` by `agent_id`. Switching to Events selects `all`; switching back to Conversation
selects the current planner unless a valid session was already selected. In Conversation mode
the "All agents" item is omitted. Vector/legacy runs (no `subnet_agents`) have no Conversation
mode and list only their event agents (+ All agents).

### Global chrome

- **Sidebar**: `Loophole` wordmark + `Freenet Security Workbench` subtitle, grouped
  navigation (Overview, Test network, Contracts, Attack lab, **Browser**, Agent runs / Findings,
  Assets, Code artifacts, Evidence, Graph explorer, Skills library, Reports / Settings), live badges for
  running testnets, vector catalog size, active runs, findings (hot when critical >
  0), evidence; system-status pill + version + MCP hint. Collapses to an icon rail
  at ≤1120 px; becomes an off-canvas drawer with scrim + hamburger at ≤760 px.
- **Topbar**: breadcrumbs (`Loophole › …`), global search with `/` shortcut, live
  testnet indicator chip (links to `#/testnet`), SSE live dot/label, **theme toggle**
  (sun/moon; light/dark, persisted `loophole.theme`, follows OS until chosen),
  refresh button (`R`), "New run" button.
- **Global search**: quick-jump list on empty focus; searches findings (code/title/
  id/target), vectors (id/code/name/summary/tags/targets), code artifacts (name/kind/
  language/tags/description) and runs (id/goal/status/vectors/cluster name) from cached
  `GET /api/findings`, `/api/vectors`, `/api/code-artifacts?limit=200`, `/api/runs?limit=100`
  (20 s TTL). `↑`/`↓` move, `Enter` opens, `Esc` closes, `Tab` dismisses. Results
  carry highlighted matches; clicking navigates.
- **Toasts**: finding recorded/updated, run terminal states, testnet online/failed,
  plus action-level feedback (copy, run launched, import, save, errors). Max 4
  visible, clickable when they carry a route.
- **Overlays**: single modal root + drawer root + toast root; Esc closes modal →
  drawer → search → mobile sidebar, in that order.

---

## 2. Design system

**Aesthetic:** flat enterprise security console — matte neutral surfaces, one desaturated teal
accent (replacing the earlier neon cyan/violet pairing), muted semantic severity tones, thin
1 px borders, 4–8 px radii, no gradients/glows/blur/pulse animations. Monospace-first typography
(system UI sans for prose). The overview keeps a compact, static coverage radar as the only
decorative data graphic; everything else is status strips, KPIs and tables.

### Themes

- `data-theme="light" | "dark"` on `<html>`. The default follows `prefers-color-scheme` (an
  inline script in `web/index.html` sets it before first paint to avoid a flash); the top-bar
  sun/moon button toggles and persists the explicit choice in `localStorage` under
  `loophole.theme`.
- `applyTheme()` / `toggleTheme()` / `syncThemeUi()` in `app.js` update `data-theme`,
  `color-scheme`, `<meta name="theme-color">` and the toggle's icon/aria-label. While the user
  has not chosen a theme, OS changes are followed live.
- Both themes are defined with CSS custom properties only: dark values on `:root`, light
  overrides on `[data-theme="light"]`. Legacy token names (`--cyan*`, `--violet*`, `--pink*`)
  remain as aliases to teal/slate tokens so existing component rules keep working; JS colors
  (`SEV_META`, `GRAPH_KINDS`, donut segments) use `var(--sev-*)` / `var(--graph-*)`.

### Tokens (`web/style.css` `:root` + `[data-theme="light"]`)

| Token | Dark | Light | Use |
| --- | --- | --- | --- |
| `--bg`, `--bg-2` | `#0a0d11`, `#0d1116` | `#f4f5f6`, `#eceef0` | Canvas / layered background |
| `--panel`, `--panel-2`, `--panel-3` | `#11151b`, `#151a21`, `#1b222b` | `#ffffff`, `#f7f8f9`, `#eef0f2` | Panels, cards, insets, raised |
| `--surface-base`, `--surface-float`, `--surface-inset` | `#0c1016`, `#12171e`, `#0b0f14` | `#f0f2f4`, `#ffffff`, `#f7f8f9` | Flat fills for legacy rules/popovers/code |
| `--line`, `--line-2`, `--line-3` | `#222a33`, `#2d3742`, `#3c4855` | `#d9dee3`, `#c4cbd2`, `#a9b2bb` | Hairlines, control borders, hover borders |
| `--text`, `--text-2`, `--text-strong` | `#e4e8ed`, `#bfc7d0`, `#f4f6f8` | `#1a1f25`, `#333b44`, `#0c1116` | Body, secondary, headings/hover |
| `--muted`, `--dim` | `#8a95a1`, `#78838f` | `#5b6570`, `#6b7480` | Labels/meta (~4.5:1+ on panels) |
| `--accent`, `--accent-strong`, `--accent-text` | `#2a7f76`, `#24756d`, `#7cc4ba` | `#0f6b62`, `#0b5a53`, `#0f6b62` | Primary buttons/fills, hover, links/active text |
| `--accent-bg`, `--accent-border` | teal `10% / 32%` | teal `8% / 28%` | Active nav, soft tints |
| `--accent-2`, `--accent-2-text` | `#6f8794`, `#9db4c0` | `#4a6270`, `#3f5a66` | Secondary slate accent (replaces violet) |
| `--red`, `--orange`, `--amber`, `--green`, `--blue`, `--gray` | muted semantic tones; `*-2` text variants | darker AA-safe variants; `*-2` text variants | Severity/status; `--sev-*` aliases |
| `--graph-*` | 13 muted node colors + `--graph-edge`, `--graph-halo` | darker equivalents | Graph nodes/edges/labels in both themes |
| `--font-mono` | `"JetBrains Mono", "IBM Plex Mono", "DejaVu Sans Mono", ui-monospace, …` | same | Default UI font (body, nav, tables, controls, labels, titles) |
| `--font-sans` | `ui-sans-serif, system-ui, -apple-system, …` | same | Prose only (`.md`, page/panel subs, summaries) |
| `--radius-sm/--radius/--radius-lg` | `3 / 5 / 7 px` | same | Controls, cards/lists, panels |
| `--sidebar-w`, `--topbar-h` | `232 px`, `52 px` | same | Shell |
| `--shadow-panel`, `--shadow-pop` | none; flat popover shadow + border | same | Enterprise flat depth |
| `--ease` | `cubic-bezier(.2,.6,.35,1)` | same | Short hover/state transitions |

Severity tones (`sev-critical/high/medium/low/info`), pill tones
(`red/orange/amber/green/cyan/violet/pink/blue/gray`), class-code tones (`cc-*`),
evidence-kind tones (`ek-*`), graph-kind colors (`--graph-*`, `GRAPH_KINDS` in JS) and
run/testnet/agent/intent/finding status tones are centralized in the token blocks and the first
~150 lines of `app.js`. `--cyan*`, `--violet*` and `--pink*` are aliases only (teal/slate), so the
old neon palette is gone while legacy component selectors remain compatible.

**Legacy vs enterprise layer.** `web/style.css` keeps the original component layout rules
(useful for the dense page-specific grids), with hard-coded colors rewritten to tokens, and ends
with an `ENTERPRISE THEME` section that overrides the glossy layer (flat panels/buttons, no
aurora/grid/glass, static radar, compact type/spacing, theme-aware graph/table states). When
adding components, prefer the tokens and append to that section.

### Component inventory

- **Shell**: `.sidebar`, `.brand`, `.nav-item`, `.topbar`, `.crumbs`, `.status-chip`,
  `.sse-chip`, `.global-search`, `.search-pop`, `.app-foot`, `.toast-root`,
  `.modal-backdrop/.modal`, `.drawer-backdrop/.drawer`.
- **Primitives**: `.panel` (+ `.panel-head`, `.panel-kicker`, `.panel-title`),
  `.btn` (primary/secondary/ghost/danger/danger-ghost/amber-ghost/green-ghost/
  outline-cyan; sm/xs/lg), `.icon-btn`, `.copy-btn`, `.pill`, `.sev`, `.chip`,
  `.tag`, `.code-chip`, `.class-chip`, `.cov-code`, `.meter`, `.dot` (live/up/
  warn/bad/idle), `.spinner`, `.sk` skeletons, `.empty`, `.alert`, `.kv`,
  `.table-wrap table.data`, `.form-*` fields/inputs/selects/textarea/checkbox/
  segmented/radio-cards, `.tabs`-style toggles, `.toast`.
- **Feature components**: `.overview` (status strip `.overview-status`/`.ov-item`,
  command hints, static `.radar`, readout `.ov-readout`), KPI stat cards, donut,
  coverage cards, event feed, system rows, finding cards/table, evidence
  tiles/cards/gallery/viewer, vector cards/picker, intent timeline, **transcript
  sessions side panel** (`.transcript-sessions`, `.sessions-side`,
  `.sessions-side-head`, `.session-list`, `.session-group`/`.session-group-title`/
  `.session-group-count`, `.session-item` (+ `.is-active`/`.is-current`/`.is-outdated`/
  `.is-superseded`/`.session-item--all`), `.session-item-top`, `.session-name`,
  `.session-count`, `.session-meta`, `.session-phase`, `.session-id`, `.session-mark`
  (`.mark-current`/`.mark-live`/`.mark-outdated`/`.mark-superseded`), `.session-sub`,
  `.session-empty`, `.session-main`, `.sessions-mobile`/`#run-session-select`,
  `.session-head`/`.session-head-main`/`.session-head-name`/`.session-head-role`/
  `.session-head-id`/`.session-head-meta`, `.agent-row-name`, `.agent-parent`,
  `.agent-current-pill`), transcript event rows, **conversation transcript** (`.transcript.is-conversation`,
  `.transcript-modes`/`.transcript-mode` toggle, `.conv-user` prompt bubbles,
  `.conv-msg`/`.conv-assistant-md` Markdown blocks, `.conv-call` collapsed tool
  cards with `.conv-call-body` arguments/result/output sections, `.conv-reason`,
  `.conv-pre`/`.conv-out-md` output blocks, `.conv-callout` display/reason/error
  hints, `.conv-evidence` links), mini graph, full graph SVG (`.gnode`, `.gedge`),
  markdown (`md`), skill cards, report list/preview/CSV table, **code-artifact cards +
  tree/viewer** (`.ca-card*`, `.ca-layout`, `.ca-tree`, `.ca-pre`, `.ca-ln`/`.ca-lc`,
  `.ca-version-table`, `.ca-stage`/`.ca-paste` file stager), settings sections/
  health/API list, logs drawer, state modal, smoke results, **shared-browser page**
  (`.bw-layout`, `.bw-toolbar`, `.bw-row`, `.bw-session-select`, `.bw-agent-count`,
  `.bw-nav-group`/`.bw-nav-btn`, `.bw-url-field`/`.bw-url-input`/`.bw-go-btn`,
  `.bw-url-error`, `.bw-statusbar` (`.bw-conn`, `.bw-status-url`, `.bw-status-title`,
  `.bw-status-viewport`), `.bw-view-panel`/`.bw-view-head`/`.bw-view-session`,
  `.bw-frame`/`.bw-img`, `.bw-capture` (keyboard-captured badge),
  `.bw-overlay`/`.bw-overlay-card`/`.bw-overlay-icon`/`.bw-overlay-title`/
  `.bw-overlay-text`/`.bw-overlay-hint`/`.bw-overlay-actions`, `.bw-hintbar`,
  `.bw-side-panel`, testnet quick-open (`.bw-tn`, `.bw-node-btn`, `.bw-contract*`,
  `.bw-contract-empty`), runtime (`.bw-rt*`), help (`.bw-help-list`, `.bw-side-note`)).
  **Run budget modals**: token-grant modal (`.token-grant-summary`, `.token-presets`/
  `.token-preset`, `.token-amount-wrap`/`.token-amount-suffix`) and wall-clock modal
  (`.wall-grant-summary`, `.wall-arith-hint`); run error-banner CTA
  (`.run-note-actions`); run wall progress entry (`.run-wall-meta`, `.is-over`);
  create-run Max shortcuts (`.field-input-row`, `.input-max-btn`); agent-tree status
  (`.agent-row` + `.is-outdated`/`.is-superseded`, `.agent-tree-head`,
  `.agent-upgrade-btn`, `.agent-outdated-pill`, `.agent-outdated-hint`,
  `.agent-superseded`, `.run-auto-grid`).
  `.hero`/`.how-*` rules
  remain only as the overridden legacy layer.

### Layout & breakpoints

| Breakpoint | Behavior |
| --- | --- |
| ≥1321 px | 6 KPI cards, 2-col dashboard grids, 3-col coverage, 2-col overview (main + radar side) |
| ≤1320 px | stat cards 3-up, run stats 3-up, coverage 2-up |
| ≤1180 px | overview stacks (radar side below the copy), dashboard rows stack, finding detail side stacks, settings side moves below, reports 280 px list, skills 250 px TOC |
| 761–1120 px | **icon-rail sidebar** (74 px) with title tooltips |
| ≤1020 px | run detail single column, graph stage moves first (canvas → inspector → filters), testnet form wraps, report list scrolls horizontally, skill TOC below article |
| ≤900 px | stat cards 2-up, findings cards single column, breadcrumbs collapse to current |
| ≤760 px | **off-canvas sidebar** + hamburger + scrim; shell margin 0; mobile topbar; bottom-sheet modals; 1-col forms; 2-col testnet form; mobile graph canvas 58vh; toasts become bottom banners |
| ≤560 px | 2-col stats, coverage grid compact (wrapping labels), compact save bar (discard hidden), hidden testnet chip, modal-style search popover, run evidence wraps |
| print | chrome/overlays hidden; panels/findings/vectors flattened to light print styling |

Tables wider than the viewport scroll inside `.table-wrap` (`table.data` has a
720 px min-width so mobile columns stay legible instead of squishing). CSV preview
tables scroll inside `.rep-csv-wrap`.

**Browser page** (`.bw-layout`, main live view + 340 px side column): at ≤1180 px the
side column narrows to 300 px and the "Operator tab plus one page per agent" hint
hides; at ≤1020 px the layout stacks to one column and quick-open / runtime / help
become a 2-col grid below the live view (help spans both); at ≤760 px the frame
max-height is 58vh, the session select is full width, the "click · scroll · type"
note hides and the side panels return to one column; at ≤560 px the URL field and
Go button each take a full row, the frame max-height is 54vh, and the overlay /
capture badge compact. Verified at 1600×1100, 1000×900, 760×900, 560×900 and
390×844 with no horizontal overflow.

### Motion & accessibility

- The enterprise theme is **static**: no reveal/shimmer/pulse/radar-sweep animations, no glow,
  no blur, no gradient chrome. Only short (0.12–0.2 s) hover/border/opacity transitions, the
  functional refresh spinner and modal/drawer opacity/transform remain; all are disabled under
  `prefers-reduced-motion: reduce`. The overview radar is a fixed, muted graphic.
- Theme colours are AA-checked for the primary pairs (dark accent buttons 4.8:1, body text
  14.9:1; light accent buttons 6.4:1, muted text 5.9:1); `--dim` is kept ≥4.4:1 on panels.
- Route changes scroll instantly to top; markdown TOC uses explicit smooth
  `scrollIntoView`. (Do **not** set `html { scroll-behavior: smooth }` — it makes
  programmatic route scrolls animate and breaks pointer targeting mid-scroll.)
- Skip link (`Skip to content`), semantic landmarks (`aside`, `nav`, `header`,
  `main`, `footer`), `aria-current="page"` on active nav/breadcrumb, `aria-label`
  on icon-only controls, `role="dialog" aria-modal="true"` + labelled titles on
  modals/drawers, focus restoration on close, focus trap-ish initial focus,
  `:focus-visible` rings, `aria-live` on toast/search counts/feed, `role="log"`
  transcript, keyboard-operable graph nodes (`tabindex`, Enter/Space, Esc),
  `aria-pressed` on chips/legend, `aria-expanded` on search.
- **Browser frame**: `.bw-frame` is a focusable `role="application"` region
  (`aria-label` + `aria-describedby="bw-hint"`), `tabindex="0"` only while the live
  view is interactive and `tabindex="-1"` otherwise (so it is skipped when the
  browser is disabled/erroring). Clicking focuses it and shows a teal focus ring;
  a "Keyboard captured" badge with a **Release keyboard** button appears while it
  has focus. Shift+Tab leaves the frame (not forwarded) so keyboard users can
  reach the rest of the workbench; overlay actions are regular focusable buttons.
  The page's global `/` and `R` shortcuts do not fire while the frame is focused
  (the frame handler stops propagation for forwarded keys); Ctrl/Cmd/Alt chords
  are never forwarded and keep their workbench/browser-tab meaning.
- Body scroll locks while a modal/drawer is open.

### Keyboard shortcuts

| Key | Scope | Action |
| --- | --- | --- |
| `/` | any non-input | Focus global search & show quick links |
| `Esc` | layered | Close modal → drawer → search → mobile sidebar; in graph clears node selection; in markdown closes nothing else |
| `R` | not typing, no modal/drawer/search | Refresh current view (spin indicator) |
| `/` `R` | Browser live frame focused | **Not** workbench shortcuts — forwarded to the remote page (along with every printable key); use `Shift+Tab` to leave the frame |
| Printable char, `Enter`, `Tab`, `Esc`, `Backspace`, `Delete`, arrows, `Home`, `End`, `PageUp`, `PageDown`, `Space` | Browser live frame focused | Forwarded as `POST /api/browser/input {action:"key"}` (Space is sent as `"Space"`; Shift+letter sends the shifted character) |
| `Shift+Tab`, `Ctrl/Cmd/Alt` chords, function keys | Browser live frame focused | Not forwarded: Shift+Tab moves workbench focus out of the frame; Ctrl/Cmd/Alt stay with the browser tab; use the Reload button for the remote page |
| `↑` `↓` `Enter` `Tab` | global search | Move / open highlighted result / dismiss |
| `Enter` `Space` | focused graph node | Select node; `Esc` deselects |
| `Enter` `Space` | toast with link | Follow toast link |

---

## 3. Data dependencies & payload handling

All requests go through `api.request()`: JSON in/out, `{error}` extraction for
non-2xx, network failures mapped to a friendly "Cannot reach the freenet-loophole
server" error. Every page owns its loading skeleton, error state with **Retry**,
and empty state with a call-to-action. Partial/404 responses degrade gracefully
(see "Defensive normalization" below).

### Endpoints used

`GET /api/health` · `GET /api/dashboard` · `GET /api/settings` · `PUT /api/settings` ·
`GET /api/events` (SSE) ·
`GET/POST /api/testnets` · `GET/DELETE /api/testnets/:id` · `PATCH /api/testnets/:id` ·
`POST /api/testnets/:id/{stop,restart,resize,smoke,import}` ·
`GET /api/testnets/:id/logs` · `GET /api/testnets/:id/instances` ·
`GET/POST /api/contracts` · `GET /api/contracts/:id` · `GET /api/contracts/:id/wasm` ·
`GET /api/instances` · `GET /api/instances/:id` · `DELETE /api/instances/:id` ·
`GET /api/instances/:id/state?node=` ·
`GET /api/vectors` · `GET /api/vectors/:id` · `POST /api/vectors/:id/run` · `GET /api/vectors/:id/runs` ·
`GET/POST /api/runs` · `GET /api/runs/:id` · `POST /api/runs/:id/{pause,resume,cancel,fork}` ·
`GET /api/runs/:id/events?after=&limit=` · `GET /api/runs/:id/transcript` ·
`GET /api/runs/:id/agents/:agent_id/transcript` ·
`GET /api/graph?run_id=` ·
`GET/POST /api/findings` · `GET/PATCH /api/findings/:id` ·
`GET /api/evidence` · `GET /api/evidence/:id` · `GET /api/evidence/:id/raw` ·
`GET /api/skills` · `GET /api/skills/:id` · `POST /api/skills/reload` ·
`GET/POST /api/reports` · `GET /api/reports/:id` · `GET /api/reports/:id/download` ·
`GET /mcp` (opened in a new tab from the dashboard/API card) ·
`GET /api/browser/status` · `GET /api/browser/stream` (per-session SSE) ·
`POST /api/browser/{session,navigate,history,input,close}` (Browser page).

**Contract assets & retests** (added with the asset/retest workstreams; all JSON):

| Method | Path | Used by |
| --- | --- | --- |
| GET | `/api/assets` | asset index (findings/run chips), Assets page, pickers |
| POST | `/api/assets` | register asset modal |
| GET/PATCH/DELETE | `/api/assets/:id` (`?force=1` on delete) | asset detail, edit, delete |
| GET/POST | `/api/assets/:id/versions` | versions table, add-version modal |
| POST/DELETE | `/api/assets/:id/links`, `/api/assets/:id/links/:relation_id` | relations panel |
| GET | `/api/assets/:id/deployments` | deployments (also in detail) |
| POST | `/api/assets/capture`, `/api/assets/:id/capture` | capture real-world contract (read-only GET or manual upload) |
| POST | `/api/assets/import`, `/api/assets/:id/import` | import version/deployment to a lab testnet |
| GET/POST/DELETE | `/api/assets/:id/findings`, `/api/assets/:id/findings/:finding_id` | asset ↔ finding links |
| POST | `/api/findings/:id/retests` | Clean-room / Fix retest start |
| GET | `/api/findings/:id/retests`, `/api/retests?status=&finding_id=&asset_id=&limit=` | retest history (finding page, asset page) |
| GET | `/api/retests/:id`, `/api/retests/:id/transcript` | retest detail / transcript modal |
| POST | `/api/retests/:id/cancel` | cancel an active retest |

**Shared browser** (Browser page; all JSON except the stream, `session` defaults to
`operator` server-side — the UI always sends it explicitly):

| Method | Path | Used by |
| --- | --- | --- |
| GET | `/api/browser/status` | runtime panel, session options, overlay states (polled every 3 s while the page is open) |
| GET | `/api/browser/stream?session=<id>&fps=2` | live view `EventSource` (`frame` + `status` events) |
| POST | `/api/browser/session` | best-effort warm-up before navigation (`{session}`) so the operator page exists / Chromium launches lazily; errors here are ignored because `/navigate` reports the authoritative failure |
| POST | `/api/browser/navigate` | URL bar **Go** and testnet quick-open (`{session, url}` → `{ok, url, title}`) |
| POST | `/api/browser/history` | **Back / Forward / Reload** (`{session, action}` → `{ok, url, title}`) |
| POST | `/api/browser/input` | click / scroll / key (`{session, action, …}`; the UI does not send `type`) |
| POST | `/api/browser/close` | **Close session** for agent sessions (`{session}`) — the operator session is never closed from the UI |

### Request bodies sent

- `POST /api/testnets` → `{name?, gateways, peers, binary?}` (only non-empty optionals; the name is
  trimmed, optional, max 80 chars and no control characters; duplicates return `409`).
- `POST /api/testnets/:id/stop` → no JSON body (`postNoBody`); `POST /api/testnets/:id/restart` → `{}`
  (both endpoints accept an empty/optional body).
- `POST /api/testnets/:id/import` → `{artifact_id, name?, params_hex?, state_hex?, all_nodes}` (empty overrides omitted).
- `POST /api/testnets/:id/smoke`, `POST /api/skills/reload`, `POST /api/runs/:id/{pause,resume,cancel}` → no JSON body.
- `POST /api/contracts` → `{name, kind, description?, preset | wasm_path | wasm_base64, params_hex?, state_hex?, default_state_path?}`.
- `POST /api/vectors/:id/run` → `{params}` + optional `testnet_id`, `instance_id`, `node_index` (only when chosen; params must be a JSON object, validated inline).
- `POST /api/runs` → vector `{goal, vector_ids, planner, autonomy, worker_count, max_steps}` or autonomous `{goal, mode: "autonomous", goal_mode, network_default, allow_nix, token_budget?, max_wall_secs?, max_rounds?, worker_budget_unbounded}` (the **Disable worker budget bounding** toggle, `true` by default) + optional `vector_ids`, `asset_ids`, `target_testnet_id`, `target_instance_id`.
- `POST /api/runs/:id/fork` → `{goal, vector_ids}` + optional `target_testnet_id`, `target_instance_id`.
- `POST /api/runs/:id/wall` → `{seconds}` (positive whole seconds, computed from the hours input; the server also accepts `"1h"`-style strings and `hours`, which the UI does not send).
- `POST /api/runs/:id/upgrade` → `{}` (no required body; upgrades outdated agent trees on an active run).
- `PATCH /api/findings/:id` → `{status}`.
- `PUT /api/settings` → object with `llm_base_url`, `llm_model`, `autonomy`, `default_gateways`, `default_peers`, `default_workers`, `default_max_steps`, `freenet_binary`, plus `llm_api_key` **only when a new key was typed** (masked/blank keys are never sent).
- `POST /api/reports` → `{format}` + optional `title`, `run_id`.
- `POST /api/browser/session` → `{session}` (operator or agent id).
- `POST /api/browser/navigate` → `{session, url}`; `url` is normalised client-side first: `http://`/`https://`/`about:blank` only, bare `localhost`/`127.0.0.1`/`host:port` hosts get `http://`, other bare hosts get `https://`.
- `POST /api/browser/history` → `{session, action}` with `action` ∈ `back | forward | reload`.
- `POST /api/browser/input` → `{session, action}`: `click {x, y}` (viewport pixels, 1-decimal precision), `scroll {dy, x?, y?}` (accumulated wheel delta, throttled ~55 ms; `deltaMode` lines/pages normalised to pixels), `key {key}` (`Enter`, `Tab`, `Escape`, `Backspace`, `Delete`, `ArrowUp/Down/Left/Right`, `Home`, `End`, `PageUp`, `PageDown`, `"Space"` for the space bar, or the single character from `KeyboardEvent.key`). Inputs are sent through a promise chain so keys/clicks/scrolls arrive in order, and are dropped if the session/stream changed before they flush.
- `POST /api/browser/close` → `{session}` (agent session only).

### Defensive normalization (API drift tolerance)

| Input | Handling |
| --- | --- |
| `GET /api/dashboard` fails/404 | Falls back to composing a dashboard from `/api/health`, testnets, vectors, findings, runs, evidence, skills, contracts, instances, reports; the error state only appears if all of those fail too |
| `GET /api/findings/:id` | Accepts both `{finding, evidence}` (current server) and a flat `Finding` + `evidence`; if evidence is missing it retries via `/api/evidence` using `finding_id` / `evidence_ids` |
| Finding/vector/run lists | Non-array payloads coerce to `[]`; missing optional fields get safe defaults |
| `POST /api/vectors/:id/run` | Reads `finding`, `result`, `run`; observations/facts merged from `result.observations`, `finding.details.result.observations`, and `finding.details.observations` (engine findings store the latter, so the modal shows them even when the server's `result` is `null`); proven = `finding != null \|\| result.proven` |
| `GET /api/graph` | Dedupes nodes by id, drops edges with missing endpoints or self-loops, tolerates duplicate ids; unknown kinds get a default color/label; empty graph / empty run / all-hidden kinds each get distinct empty states |
| `GET /api/testnets/:id/logs` | `{node, path, exists?, lines[], tail}`; empty logs show a precise message (missing file vs no lines captured) and the path; failures show the error inside the drawer |
| `GET /api/settings` | Accepts `{settings, raw}` or a flat object; `raw` may be an array of `[key, value]` pairs (current server), an array of `{key, value}` objects, or a map. Secret-looking keys (`key/secret/token/password/auth`) are always masked in the UI |
| `GET /api/reports/:id/download` | Fetched as text for preview; markdown rendered, JSON pretty-printed, CSV parsed to a table (with raw fallback); download links use the endpoint directly |
| `GET /api/browser/status` | Normalised defensively: `enabled` defaults to true unless explicitly `false`; `executable`/`version`/`error` accept `null`; `viewport` missing → 1440×900 aspect until a frame arrives; `sessions` non-array coerces to `[]`; a synthetic `operator` option is always offered so the selector works before the operator page exists. If the request fails entirely (404/500/network) and no prior status was loaded, the page shows a "Browser API unavailable" overlay with Retry; a later failure keeps the last good state/live view and the stream itself drives error/missing overlays |
| `GET /api/browser/stream` | Separate `EventSource`; `frame` events with a non-string/empty `data` are ignored; `width`/`height` fall back to the last known/status viewport; `format` other than `png` is treated as JPEG; frames tagged for another session are ignored. `status` events: `starting`, `running`, `error` (uses `error` text), `missing` (clears the frame, offers **View Operator** for agent sessions). Unknown states are ignored |
| `POST /api/browser/{navigate,history,session,close,input}` | Success payloads tolerate missing `url`/`title`/`session` (falls back to the submitted URL or the last known values); non-2xx `{error}` messages are shown inline under the URL bar (and as a toast for quick-open) or as an action toast (history/close/input). Input failures are toast-throttled (same message within 4 s shown once) so a dead browser does not flood notifications |
| `GET /api/testnets` + `GET /api/testnets/:id/instances` (Browser quick-open) | Testnets response may be an array or `{testnets: [...]}`; only `status === "running"` testnets are listed; instances may be an array or `{instances: [...]}`; each testnet's instance fetch is independent (a failure keeps that testnet's previous/empty list rather than hiding all). Node HTTP base is parsed from `nodes[].ws_url` (`ws://127.0.0.1:<port>/…` → `http://127.0.0.1:<port>`; `localhost`/`::1` mapped to `127.0.0.1`); nodes without a parseable WS URL get a disabled **Open node** button. Only instances with `instance_id_b58` are offered as web contracts |
| Skills | `id` = directory name under `skills/`; vector `skill` links resolve to `#/skills/<id>`; a missing skill renders the defensive error state with Retry and a way back to the library |
| SSE payloads | Tolerates flat or wrapped payloads (see §4) and ignores malformed frames |

### Safe rendering rules

- All API strings pass through `esc()` (`& < > " '`) before HTML insertion; IDs in
  paths use `encodeURIComponent`; attribute values are escaped.
- **The only unescaped HTML** comes from `renderMarkdown()` (skills, report
  preview, finding root cause/remediation). It is a self-contained renderer:
  source text is escaped first; it emits a fixed allow-list of tags (`h1–h4`, `p`,
  `br`, `strong`, `em`, `del`, `code`, `pre`, `ul`, `ol`, `li`, `blockquote`,
  `table/thead/tbody/tr/th/td`, `hr`, `a`, `input[type=checkbox][disabled]`,
  `span.md-anchor`). Links are accepted only for `http(s)://`, `mailto:`,
  root-relative `/…`, internal `#/…`, and in-page anchors (rendered as
  `data-scroll-to` buttons — never navigating the hash router). Supported syntax:
  headings, fenced code, inline code, bold/italic/strikethrough, nested + task
  lists, tables, blockquotes, horizontal rules, autolinks. Raw HTML is shown as
  text; images are not fetched; `javascript:`/`data:` URLs are rejected.
- API values inside `data-copy` attributes are escaped; copy uses the Clipboard
  API with a hidden-textarea fallback.
- Modals/drawers are built from escaped strings; user-entered fields are read via
  `.value` and validated before submission (JSON params, numeric bounds, required
  fields), with inline error boxes.
- No `eval`, `new Function`, `innerHTML` with raw API data, inline event handlers,
  external scripts, or third-party requests. `innerHTML` is only assigned from
  templates built in this file (with API values escaped) or from sanitized
  markdown output.

---

## 4. SSE & live behavior

`EventSource('/api/events')` is opened once at boot (`connectSSE()`). The server
sends **named events** (`event: <kind>`), so listeners are registered for every
kind the server can emit:

`agent_event`, `run`, `finding`, `evidence`, `testnet`, `intent`, `graph`, `log`,
`instance`, `contract`, `report`.

`onmessage` also handles unnamed frames. Keep-alive/comment frames are ignored.
The URL can be filtered server-side by `?run_id=`, but the UI opens the global
stream and filters client-side.

The **Browser page** additionally opens one per-session
`EventSource('/api/browser/stream?session=<id>&fps=2')` while it is mounted (see
"Browser live view stream" below). It is independent of `/api/events`: the global
stream still drives shell status, toasts and the quick-open panel, while the browser
stream carries frames and browser status for the selected session.

### Connection lifecycle

- `onopen` → status `live`, green pulsing dot + `live` label in the topbar.
- `onerror` → status `reconnecting` (amber) and the browser reconnects
  automatically; if `readyState === CLOSED` a manual reconnect is scheduled after
  3 s. A 20 s watchdog also reconnects when the stream is down.
- `online`/`offline` window events are reflected in the SSE indicator and trigger
  a shell refresh/reconnect.
- `updateSseUi()` refreshes the tooltip (`last event …`) and is called on every
  event, on a 20 s interval and from the run-detail ticker.

### Browser live view stream

- Opened in `pageBrowser()` with `new EventSource('/api/browser/stream?session=<id>&fps=2')`;
  `fps=2` (server clamps 1..4). Only one browser stream is open at a time.
- Named listeners: `frame` → `{session, ts, url, title, width, height, format:"jpeg", data}`
  sets `<img id="bw-img">` `src` to `data:image/jpeg;base64,<data>` (PNG tolerated),
  updates the status bar URL/title, the URL bar (unless the operator is editing it),
  the viewport readout and the frame aspect ratio, marks the connection `live` /
  state `running`, and triggers a debounced `/api/browser/status` refresh when the
  session is not yet listed or status still says not running. `status` → `starting`
  (clears frame, spinner overlay), `running` (waiting-for-first-frame until the first
  `frame`), `error` (overlay with the server's `error` text + `LOOPHOLE_CHROMIUM_BIN`
  hint), `missing` (overlay + **View Operator**, clears the frame).
- `onopen` → `live`, resets reconnect backoff. `onerror`: state `reconnecting`
  (status bar turns amber; the last frame and input remain usable while the browser
  retries automatically when `readyState` is CONNECTING/OPEN). If the server closes
  the stream (`readyState === CLOSED`), the UI reconnects manually with backoff
  1.5 s → 3 s → 6 s → 8 s; if the connection closed while status shows no executable /
  a launch error and the browser is not running (e.g. a 503 stream response), it
  stops retrying and leaves the status-based guidance overlay up instead of looping
  (the current server normally keeps the SSE open and emits `status: error` instead).
  `Retry` on any overlay resets the stream and re-runs status.
- Switching session closes the old stream, clears the frame/URL bar (prefilled from
  the session's status `url`/`title`), and opens a stream for the new session. The
  stream is closed on route leave (`onLeave`), together with the poll timers and any
  pending scroll flush.
- **Frame watchdog** (2 s tick): if the stream is `live` and `running` but no frame
  has arrived for 8 s (or no first frame/status for 20 s while idle/starting), the
  stream is treated as stalled and reconnected (close + backoff reconnect); a
  stalled proxy/SSE pipe therefore recovers instead of leaving a stale last frame
  on screen. Reconnect is silent (no toast); the overlay/status bar show the
  reconnect while it happens.
- Pressing **Release keyboard**, clicking outside the frame, or shifting focus does
  not close the stream; the page stays live. Nothing is persisted client-side.

### Event normalization & feed

`handleServerEvent()` updates SSE state, pushes into the global feed (deduped by
`data.id` for agent events, by `seq+kind` otherwise; ring of 80, rendered newest
first, 40 items in the dashboard feed), fires toasts, schedules shell refresh,
and forwards to the current page handler (`state.pageEventHandler`, reset on
route change).

| Kind | Payload handled | Feed presentation |
| --- | --- | --- |
| `agent_event` | `AgentEvent` in `data` | Title from event kind (finding/tool/plan/fact/completed/failed/pause/resume/…) + message; links to the run |
| `finding` | `Finding` in `data` | "Finding · <severity>", title; links to `#/findings/:id` |
| `run` | `Run` in `data`; also action payloads `frozen` (`run_id`, `reason`, `frozen_at`, `testnet_id`, `token_budget`, `max_wall_secs`), `unfrozen` (`run_id`, `reason`), `tokens_added`, `wall_extended` (`added_secs`, `previous_max_wall_secs`, `max_wall_secs`, `elapsed_secs`, `resumed`, `frozen_before`, `frozen`) and `agents_upgraded` (`upgraded`, `mapping`, `cluster_version`) | goal + status; **Run frozen** — `run <shortId> — <reason>; agents paused (not cancelled) · frozen <timeAgo>`; **Run unfrozen** — `run <shortId> — agents resumed automatically · overrun cleared: <reason>`; **Tokens added**; **Wall clock extended** — `run <shortId> — +1h (max wall 12h 40m) · resumed`; **Agents upgraded** — `run <shortId> — 2 agents upgraded to cluster v5`; links to `#/runs/:id` |
| `testnet` | `{action, testnet, ws_urls?, alive_nodes?, automatic?, instances?, all_instances_hosted?}` (also tolerates a flat `Testnet`); `action` ∈ `running`, `failed`, `starting`, `stopped`, `restarting`, `restarted`, `resizing`, `resized`, `instance_imported`, … | e.g. "ui-real-verify — running · 3 node(s) alive", "… — restarting · re-provisioning nodes · 2 instance(s)", "… — restarted · 3 node(s) ready · 2 instance(s) re-materialized", "… — instance imported: name", "… — failed: error" |
| `instance` | `{action, instance}` | name + action; links to Test network |
| `contract` | `{action, artifact}` | artifact name + action; links to Contracts |
| `report` | `ReportInfo` | title + format; links to `#/reports/:id` |
| `intent` | `Intent` | title/message; links to the run |
| `evidence` | `Evidence` | label/kind; links to `#/evidence/:id` |
| `graph` | message/`{…}` | graph projection update; links to `#/graph?run_id=` |
| `log` | message/line | generic log row |

Unknown kinds fall back to a generic terminal row.

### Toasts

- **Finding** events: severity + code + title; skipped when the operator is
  already viewing that finding; deduped by `(id, status, updated_at)`; 7 s.
- **Run** events: terminal statuses (`completed`, `failed`, `cancelled`) as before (8 s); plus
  `frozen` → info **Run frozen** with the reason and "agents paused (not cancelled); add tokens or
  extend the wall clock to resume automatically" (8.5 s) and `unfrozen` → success **Run unfrozen**
  with "Overrun cleared: … — agents resumed automatically" (6.5 s). Both are skipped when already
  on that run's page; `frozen` is deduped by `(run id, frozen_at)` and `unfrozen` by the event
  `seq`; the full-`Run` update emitted alongside them does not toast (non-terminal), so a freeze
  is not announced twice; links to the run.
- **Testnet** events: `running` (except `instance_imported`) → green "Testnet
  online" with node count, suppressed while that testnet is mid-restart
  (`state.sse.restarting`, replayed on connect for restores already in flight and rebuilt on
  reconnect); `restarting` → info "Restoring testnet" only for
  `automatic` boot restores (manual restarts rely on the modal); `restarted` →
  green "Testnet restarted" (or "Testnet restored" when `automatic`) with node
  count, re-materialized instance count, optional "some instances not hosted on
  all nodes" and `restart #N`; `resized` → green "Testnet resized" with
  gateway/peer/node counts; `failed` → red toast with error; deduped by
  `(testnet id, status)` plus the action for `resizing`/`resized`/`restarting`/
  `restarted` so those are not swallowed by the already-notified `running`
  event.
- Action toasts cover copy, launch, import, run-vector failures, triage, settings
  save, report generation, etc. Max 4 visible; 8 s for errors, 4.8 s default.
- Dedupe sets are capped (~240 entries) to avoid unbounded growth.

### Per-page live behavior

| Page | On SSE | Fallback / polling |
| --- | --- | --- |
| Dashboard | New event prepended to the live feed; sections (overview, stats, donut, coverage, runs, findings, status) re-fetched after 900 ms debounce; feed DOM not re-ordered | 20 s fetch; refresh on tab visible |
| Testnet | `testnet`/`log`/`instance`/`contract` → reload list after 500 ms | Auto-reload every **1.3 s while any testnet is `starting`**, else 8 s; plus explicit refresh |
| Browser | `testnet`/`instance`/`contract` → quick-open panel reload (testnets + per-testnet instances) after 500 ms; quick-open also has its own **Refresh** | `/api/browser/status` every **3 s** (plus immediately-ish after navigation, frame arrival when status is stale/unknown session, stream status errors/missing, and session switches); quick-open testnets every **8 s**; browser stream reconnects with backoff; explicit **Refresh** in the page head refreshes status + testnets |
| Contracts | none | Manual refresh; contract/instance events update shell counts |
| Attack Lab | `finding`/`run`/`agent_event` → reload vectors after 1.2 s (proven/finding counts) | Explicit refresh |
| Runs list | `run`; terminal/finding/spawned `agent_event`; `finding` → reload after 0.9 s | Explicit refresh |
| Run detail | `agent_event` (matching run) appended live to the Events transcript and the Sessions sidebar/head; structural agent events + `run`/`intent`/`finding`/`evidence`/`graph` trigger a debounced projection refresh; when the Transcript tab is in Conversation mode, `agent_event`/`tool_call`/`tool_result`/`agent`/`run` events also schedule a 350–500 ms debounced transcript refetch for the selected session; `run`/`finding` event handlers do not filter by run when `run_id` is absent | Every 1.7 s while non-terminal: when SSE is down, `GET /api/runs/:id/events?after=<last event id>&limit=500`; projection refresh every second tick or when SSE is down; Conversation mode refetches the selected session's `GET /api/runs/:id/agents/:agent_id/transcript` on each tick while the Transcript tab is visible; stops when terminal. Refresh on tab visible |
| Findings list | `finding` → reload after 0.55 s | Refresh button |
| Finding detail | `finding` with same id; `evidence` for same run → reload after 0.65 s | Refresh button / route reload |
| Evidence | `evidence`/`finding` → reload after 0.7 s | Refresh button |
| Graph | `graph`/`run`/`finding`/`evidence`/`testnet` and structural `agent_event`s → reload after 1.1 s; respects run filter (events for other runs ignored); selection/zoom/filters retained | Refresh button |
| Skills | none | Reload skills button (`POST /api/skills/reload`) |
| Reports / Settings | none (reports do not auto-regenerate; settings are manual) | Explicit refresh buttons |

Shell status (`refreshShell()`, debounced 1.8 s on `run`/`finding`/`evidence`/
`testnet`/`instance`/`contract`/`report`) fetches `/api/dashboard` and updates the
sidebar status pill, version, topbar testnet chip, and nav badges; on failure it
falls back to `/api/health` and keeps the last good values.

Run detail transcript behavior: the Transcript panel has a **Conversation /
Events** toggle (`#run-transcript-mode`) in its header, a **Sessions** side
panel (`.sessions-side` / `#run-agent-tabs`, grouped by role; collapses into a
grouped `<select id="run-session-select">` at ≤900 px), a selected-session head
(`#run-session-head`), the transcript (`#run-transcript`), the
`#run-transcript-meta`/`#run-jump-latest` foot and the steer box. Agents are
named from `subnet_agents[].name` (fallback derived per role — see **Transcript
sessions side panel & agent names** above).

- **Conversation** (default for autonomous runs, i.e. when `detail.subnet_agents`
  is non-empty; auto-selected once the planner spawns agents if the operator
  has not toggled the view manually) fetches
  `GET /api/runs/:id/agents/:agent_id/transcript` and renders the hub
  `messages` array in order:
  - `user` messages become prompt bubbles; prompts longer than ~480 chars or
    12 lines start collapsed as a `<details>` with a one-line preview and
    expand to the Markdown-rendered prompt (short messages render inline).
  - `assistant` messages with text render `content` through the safe
    `renderMarkdown`; `reasoning_content`/`reasoning` (when present) is shown
    behind a collapsed "Reasoning" `<details>`; `content: null` messages with
    only tool calls render just their tool cards. A live `partial` streaming
    string is appended as a streaming assistant block.
  - Each assistant `tool_calls[]` entry becomes a **collapsed** `<details>`
    card. Its one-line summary shows a tool icon, the tool name, the label
    (`_display` from the call arguments, then `ToolCall.display`, then
    `_reason`, then a one-line `description` argument used by sandbox-style
    tools, else the tool name), the short `_reason` when a display label is
    present, status pill, and clock/duration/exit when known. The hub
    transcript uses provider call ids (`call_00_…`) that normally differ from
    workbench `ToolCall.call_id` (`call_<hex>`), so a record is matched by
    `call_id` first and then, for tools whose result embeds it (e.g.
    `sandbox_exec` results carry `call_id`/`tool_call_id`), by parsing the
    paired result; otherwise status is inferred from the result text
    (`error…`, error JSON) or shown as running/no-result. Expanding (lazily
    filled on toggle) shows `_display`/`_reason` callouts, the remaining
    arguments as pretty JSON, the paired `tool` message (`tool_call_id`) as
    output — Markdown when it looks like Markdown, pretty-printed JSON when it
    parses as JSON, else a scrollable `<pre>` (JSON-looking text that fails to
    parse, e.g. a truncated 16 KB result, stays raw text rather than being
    interpreted as Markdown) — error callouts, exit/duration/network metadata
    and evidence links from the matched record. Output is bounded to 4 KB with
    a "Show N more chars" button (up to 120 KB), and expanded cards/scroll
    position survive re-renders (`local.convOpen`, `local.convMore`,
    `local.convCalls`). Prompt/reasoning open keys are scoped per agent so
    expanding the planner prompt does not expand a worker prompt.
  - `tool` messages paired to a call are not rendered separately; unmatched
    tool messages render as collapsed "tool result" cards.
  - The selected session is `local.activeAgent` (a raw agent id; `all` in
    Events mode). Conversation defaults to the **current planner**
    (`run.subnet_planner_id`) or, when absent/stale, the latest live planner —
    never the first historical/failed planner; it falls back to the latest
    planner, then the first agent. A manual selection persists while the id
    exists (and resets to the default once it disappears, e.g. after an upgrade
    remaps ids). In Conversation mode the "All agents" item is omitted;
    switching to Events selects `all`, and switching back selects the current
    planner unless a valid session is already selected.
  - If the transcript fetch fails (e.g. sidecar/hub unavailable) the panel
    shows an error with Retry and "Show events"; new live data arriving in an
    unchanged render is skipped via a signature hash, so polling does not
    tear down open cards or jump scroll. `local.transcriptMode` is per-page
    state (not persisted).
- **Events** is the raw event log (`detail.events`, SSE-appended): entity
  rows still render in arrival order, `note`/`completed`/`plan`/`llm_done`
  messages that look like Markdown are rendered with `renderMarkdown`
  (others stay escaped `pre-wrap`), and each event's JSON `data` is available
  in a collapsible `<details>` (truncated to 4 KB). Selecting a session (or
  **All agents**) re-renders from `detail.events`; event rows show the display
  name and keep the raw agent id in `data-agent-id`/`title`.
- Vector/legacy runs (no `subnet_agents`) default to Events; the Conversation
  mode button is disabled with a tooltip, so they keep working unchanged.

Both modes auto-scroll only when the operator is near the bottom (within
~56–64 px); otherwise a "Jump to latest" control appears and scroll position is
preserved across refreshes. Refresh operations preserve locally received events
that the projection may not yet include and dedupe by event id.

Tool calls tab: `tool_calls[]` cards are collapsed by default. The summary
line shows the tool icon/name plus the same label fallback (`display` field,
then `_display`, `_reason`, or `description` parsed from args, else just the
tool pill); expanding shows
`_display`/`_reason` callouts, redacted arguments, a `result_excerpt` when the
backend provides one (bounded), error text, evidence/artifact links, and
sandbox metadata with noise (empty values, `network: none`, empty egress)
filtered out. Older runs without `display`/`result_excerpt` fall back to
`_reason` and simply omit the excerpt section.

---

## 5. State & persistence

Client state (`state` in `app.js`) is intentionally small: route, cleanup stack,
page event handler, SSE status/ring (plus the transient set of testnet ids
currently being restarted, used to avoid duplicate online/restarted toasts),
feed, shell snapshot, search cache, view preferences, last vector result.
Nothing sensitive is stored.

`localStorage` keys (best-effort, wrapped in try/catch):

- `loophole.theme` — `light` | `dark` (unset → follow `prefers-color-scheme`)
- `loophole.findingsView` — `cards` | `table`
- `loophole.evidenceView` — `list` | `grid`

Per-page state (filters, selection, tabs, graph transform/selection, form drafts,
logs tail, report preview tab) lives in page closures and is discarded on
navigation. Modals close on navigation; toast links navigate through the hash
router.

The **Browser** page adds no `localStorage` keys: the selected session (default
`operator`), URL-bar dirty flag, last frame metadata, input queue and quick-open
contract/node selections (`quickSel`, keyed by testnet id) are page closure state.
Re-entering the page starts at `operator`; a selected agent session that disappears
while the page is open falls back to `operator` with an info toast. The browser
stream and all timers are closed on navigation.

---

## 6. Server notes, assumptions & gaps

The non-browser pages work against the current server with **no API additions required**.
The Browser page consumes the `/api/browser/*` endpoints added with the shared-Chromium
backend (see the request/response notes below). Things worth keeping in mind (or
tightening server-side):

1. **Static assets**: only `/`, `/style.css`, `/app.js` are requested. If the
   embedded asset list changes, the UI does not need extra routes. Rebuild the
   binary to embed changed `web/` files (`include_str!`).
2. **Findings detail shape**: `docs/API.md` describes "Finding + evidence"; the
   handler returns `{finding, evidence}`. The UI accepts both; keep one consistent
   if the shape changes again.
3. **Testnet SSE payloads** are wrapped: `{action, testnet, …}` (running/failed/
   starting/stopped/restarting/restarted/resizing/resized/instance_imported,
   with `automatic`, `instances` and `all_instances_hosted` on restart events),
   not a bare `Testnet`. The UI unwraps them and also accepts a flat `Testnet`.
   `instance`, `contract` and `report` events exist on the server beyond the
   list in `docs/API.md`; the UI listens for them.
4. **`POST /api/vectors/:id/run` response**: the handler returns
   `result = finding.details["result"]`, but findings produced by the agent
   engine store observations/facts at `details.observations` (and do not set
   `details.result`), so `result` is currently `null` for engine-backed runs. The
   UI merges `result.*`, `details.result.*` and `details.observations/facts` and
   still shows the full result. If you want the raw `AttackResult` in the
   response, have the engine store `details["result"]` too (or populate it in the
   handler); no UI change is needed.
5. **Node logs**: `GET /api/testnets/:id/logs` returns `{testnet_id, node, path,
   exists, lines, tail}`. In the current test-network harness, `peer.log` files
   are created empty (freenet output goes to stdout), so the drawer shows the
   path and a precise empty-state message. If log capture is added later, the
   drawer already tails lines, switches nodes, changes tail size and auto-refreshes
   every 2 s.
6. **CSV preview**: parsed client-side (quoted fields, escaped quotes, CRLF).
   Preview shows the first 400 data rows and notes truncation; download serves
   the full file.
7. **Evidence raw**: images (`image/*`) are rendered from
   `GET /api/evidence/:id/raw` directly; all other content is fetched and shown
   as pretty JSON/text, text, or a 16-byte-row hex dump (first 32 KB, truncated
   note). Evidence kinds follow `src/model.rs`; the fixture/demo `artifact` kind is
   the right choice for an image content type.
8. **Skills IDs** are directory names under `skills/` (confirmed in
   `src/skills.rs`); vector `skill` fields match those directories. `vector_ids`
   are linked back to the Attack Lab with `?q=` filtering.
9. **Settings**: `raw` is `Vec<(String,String)>` (array of pairs); the UI masks
   secret-looking keys before display. The API key input is write-only — only a
   newly typed value is sent; `default_token_budget` is shown read-only in raw
   overrides but not editable in the form (not part of the requested settings
   surface).
10. **No auth**: the UI assumes the documented localhost-only default. If a
    token/auth layer is added later, add a bearer/token header in
    `api.request()` and the `EventSource` URL (e.g., `?token=`).
11. **Out of scope / not exposed**: `POST /api/instances/:id/manual-update` and
    `POST /api/findings` (manual import) are implemented server-side but have no
    UI form; the graph has no node dragging/pinning or saved layouts (pan/zoom/
    select/filter only); run fork uses the server's accepted `{goal, vector_ids,
    target_*}` surface (no `at_seq` scrubber since the endpoint does not take one);
    report preview fetches text via `/download` (no separate preview endpoint).
12. **MCP**: `/mcp` is linked as a GET endpoint for inspection; the UI does not
    invoke MCP tools itself.
13. **Shared browser (`/api/browser/*`)**: the Browser page is written against the
    plan contract (`docs/plans/browser-and-nix.md` §3) and the current server
    handlers. Assumptions/notes:
    - `GET /api/browser/status` reports `error` for both config problems
      (`LOOPHOLE_BROWSER_DISABLED`, no executable) and a failed launch, and
      `running:false`; the overlay prefers the stream's `error` status event when
      one arrives, otherwise the status `error` text, so the operator sees the real
      message plus a `LOOPHOLE_CHROMIUM_BIN` hint. `enabled:false` takes precedence
      and shows the disabled overlay.
    - `POST /api/browser/session` is best-effort warm-up before every navigation
      (it ensures the operator page/Chromium launch); its failure is ignored and
      `/navigate` reports the authoritative error. `POST /api/browser/navigate`
      and `/api/browser/history` return `{ok, url, title}` (no `session`); the UI
      falls back to the submitted URL and updates the URL bar/title from the
      response and the next frames.
    - The stream emits `status: running` (no `starting` event in the current
      handler) followed by `frame` events; while Chromium launches the overlay
      shows "Connecting to the shared browser…" and the stream's error/missing
      events drive the error and session-missing overlays. The UI also handles a
      `starting` event if one is sent. If the stream connection itself closes while
      status reports no executable / a launch error and the browser is not running
      (not the normal SSE path — that emits `status: error`), the UI stops
      reconnecting and leaves the status-based guidance overlay up (Retry
      re-attempts).
    - Agent sessions are created by agent browser tools, not by the UI; the stream
      for a non-existent agent session yields `missing` and the selector only
      lists sessions from `/api/browser/status`. Agent-session labels from the
      server already include role/run/agent tokens; the UI appends any of
      role/agent/run short ids that the label does not already show.
    - Quick-open always navigates the **operator** session (switching the selector
      to Operator first) so an agent's page is never hijacked. Node HTTP URLs come
      from `nodes[].ws_url`; web contracts use `/v1/contract/web/<instance_id_b58>/`
      served by the chosen node (default: alive gateway, else first alive node).
      A testnet with no `instance_id_b58` instances shows an "Import a contract"
      hint instead of a contract picker.
    - Typing is character-by-character via `input.key`; **paste (Ctrl+V), IME
      composition, right-click, file dialogs and hover-only menus are not
      forwarded** (the UI documents this in the help panel). The `input.type`
      action exists in the API for agents/tools but the Browser page does not use
      it. `POST /api/browser/close` is only offered for non-operator sessions.
    - The UI opens `/api/browser/stream?session=<id>&fps=2` (fps 2 of the 1..4
      range) only while the Browser page is mounted and only after status says the
      feature is enabled; it does not open a stream when status is unavailable.
    - Served from the workbench origin, so `EventSource` and `fetch` need no CORS
      handling; if auth is ever added, the browser stream URL needs the same
      token treatment as `/api/events`.

---

## 7. Verification

Exercised in headless Chromium (Playwright) against the real release server:

- **Both themes across all pages** — overview, findings, evidence, attack lab, testnet, graph,
  skills, reports, settings and contracts at 1600×1100 in dark and light: **zero console/page
  errors**, no old-brand strings, charts/graph/severity colours resolved from theme tokens.
- **Theme toggle** — click switches `data-theme`, icon/aria-label and `<meta name="theme-color">`
  and persists `loophole.theme` across reload; an unset preference follows
  `prefers-color-scheme` (verified with dark and light emulation).
- **Interactions** — overview command copy + toast, global search (`/` + query, grouped
  results), new-run modal (vector picker, forms), finding detail (severity tint, timeline,
  evidence gallery), evidence viewer modal (preview/raw/hex), testnet resize modal (live size
  preview, invalid/unchanged submit disabled, topology hint) and logs drawer, skills grid and
  skill detail.
- **Mobile** — 390×844: no horizontal overflow (`scrollWidth == innerWidth`), off-canvas
  navigation with scrim, stacked overview, 2-col KPI rail, mobile topbar with theme toggle,
  bottom-sheet modals.
- **Server tests** — `cargo test --lib`: 64 passed, 0 failed, 4 ignored; `node --check web/app.js`;
  release build embeds the UI (`include_str!`).
- **Re-verified 2026-12-26 (executable findings):** with the 21-finding demo state, all pages were
  re-checked in both themes (zero console/page errors, no horizontal overflow), the findings page
  shows 21 of 21 findings with no host rows, the attack lab lists 30 catalog vectors (21 implemented;
  host entries catalog-only/planned), and the screenshots in `docs/screenshots/` were refreshed.
- **Re-verified 2026-12-26 (resize):** the Test network Resize modal was checked in dark and light
  themes and at 390×844 (fits viewport, submit reachable, zero console/page errors); the unchanged
  and invalid-topology states disable submit, the preview updates before submitting, and a UI-driven
  resize re-provisioned the network to the new node count with imported instances still hosted
  (`smoke ok`). An ignored integration test (`freenet::testnet::tests::resize_roundtrip`) covers
  grow, multi-gateway reshape, shrink, state-hash preservation and post-stop rejection.
- **Testnet restart/stop/remove + unique names (2026-12-28, mock E2E)** — verified in headless
  Chromium (Playwright) against a local **mock** API serving the real `web/` SPA (the backend
  restart/persistence work was landing concurrently; no real testnet or data was touched):
  **57/57 checks passed**, zero unexpected console/page errors (only the intentionally triggered
  409/500 responses). Covered: card actions per status (running restart+resize+stop, stopped/failed
  restart+remove, starting stop-only; a starting card hides Stop and shows a disabled
  "Restarting…" while a re-provisioning event is in flight), restart metadata
  `restarted X ago · N×` + full title, `Provisioning failed` error, name `maxlength=160` UTF-16
  units + scalar-count >80 client validation + hint/page copy, duplicate-name 409 message
  inline + toast, running restart modal (live-state capture, active-run
  note), stopped restart modal (snapshot/artifact-default restore, identity kept, restart
  metadata), busy label/disabled submit, `{}` body, success toast + card refresh, 500 inline error
  + toast + modal stays open, Stop confirm → `POST /stop` kept record + toast + card becomes
  stopped, Remove confirm → `DELETE` + toast, and SSE `restarting`/`running`/`restarted` feed
  labels + toasts (automatic "Restoring testnet"/"Testnet restored", manual "Testnet restarted",
  `restart #N`, no duplicate "Testnet online" mid-restart).
- **Re-verified 2026-12-26 (`.env`):** with a local `.env` (`LOOPHOLE_LLM_API_KEY` + model
  `deepseek-flash`), the binary logs `loaded .env`, `/api/health` reports LLM ready with the model,
  and the Settings page shows the base URL/model with the key masked (`********`) and absent from the
  DOM in both themes; zero console/page errors. Alias loading (`DEEPSEEK_API_KEY`/`DEEPSEEK_MODEL`)
  and the missing-`LOOPHOLE_ENV_FILE` warning were also checked.
- **Frozen runs on token/wall exhaustion (2026-12-28, mock E2E; re-run after the review fixes)** —
  verified in headless Chromium (Playwright) against a local **mock** API serving the real `web/`
  SPA (the backend freeze work was landing concurrently; no live data was touched): **110/110
  checks passed**, zero unexpected console/page errors. The follow-up run added paused+frozen
  grant coverage: paused modal copy (subtitle/hint/footer say paused by the operator, press
  Resume to unfreeze/resume, no "No fresh planner or manual Resume is needed"), both-limits
  warnings with paused wording, paused+frozen token grant → `Tokens added — run stays frozen`
  warning with paused + deferred-agent message and run staying paused+frozen, wall modal after
  that token grant no longer warns token budget (actual budgets override the stale stored
  reason), paused+frozen wall grant → `Wall clock extended — run stays frozen` warning, Resume
  with green limits → success `Run resumed` with `resume requested; frozen run unfreezes and
  resumes the frozen agents automatically` and cleared pill/banner, warnings-only response keeps
  `Tokens added — frozen run will resume` (success; warnings alone do not claim stays-frozen,
  old-server fallback), and explicit `stays_frozen`/`paused` fields drive the toast titles. The
  original coverage still passes: runs list Frozen pill + `data-run-frozen` + title reason, search
  matches `frozen`/`freeze_reason`, filters still keyed on `run.status`; run detail Frozen pill,
  `frozen — <reason>; add tokens / extend wall to resume automatically` status text, Run frozen
  banner (reason, frozen X ago, paused-not-cancelled/auto-resume copy, inline Add tokens + Extend
  wall clock actions), Pause hidden with Steer/Cancel/Fork/Report/Add tokens/Extend wall kept;
  frozen Add tokens modal copy (same planner/subagents auto-unfreeze, no fresh-planner copy), no
  wall warning on token-only freeze, success toast "Tokens added — frozen run will resume" with
  the server message and banner/pill clearing after unfreeze + Pause returning; both-limits token
  modal warning + footer, warning toast "Tokens added — run stays frozen" and run staying frozen;
  both-limits wall modal warning + footer, warning toast "Wall clock extended — run stays
  frozen"; wall-only frozen Extend wall auto-unfreeze toast and cleared banner; paused+frozen
  header (Paused+Frozen pills, Resume/no Pause, grant-then-Resume banner copy, warning toast
  "Resume requested — run stays frozen" and run staying frozen); legacy token-failed Add tokens
  modal (fresh-planner copy) + success "Tokens added — run resumed"; legacy wall-failed error
  banner CTA + fresh-planner modal copy; dashboard Recent runs Frozen pill; SSE
  `frozen`/`unfrozen` feed rows + info/success toasts, `(run id, frozen_at)` / `seq` dedupe, no
  duplicate toast from the full-Run update, and no toast on the run's own page. Real-backend E2E
  is re-run by the lead after the rebuild.
- **Wall-clock extension (2026-12-27, mock E2E)** — verified in headless Chromium (Playwright)
  against a local **mock** API serving the real `web/` SPA (the real
  `POST /api/runs/:id/wall` endpoint was landing concurrently; no live data was touched):
  **52/52 checks passed**, zero console/page errors. On a
  failed wall-clock run (`status: failed`, `kind: autonomous`, `max_wall_secs: 28800`,
  `error: "wall-clock budget exhausted (38175s > 28800s)"`) the **Extend wall clock** CTA
  renders inside the `.run-note` error banner and the header **Extend wall** button renders;
  clicking opens the modal with Elapsed (`started_at` → now), Current max wall `8h`, presets
  `+1h`/`+2h`/`+4h`, custom hours and a live Extension / New max preview
  (`max(old_max, elapsed_now) + added`, with the overrun arithmetic hint); preset and custom
  edits update the preview; submit POSTs `{seconds}` to `/api/runs/:id/wall`, shows the
  success toast, closes the modal and refreshes the run; a forced 400 `{error}` renders inline
  in `#wall-error` and keeps the modal open; the header button is shown for active finite-wall
  autonomous runs and hidden for completed, non-wall-failed, non-autonomous and unlimited
  (`max_wall_secs: 0`) runs; a `run` SSE `wall_extended` event renders the **Wall clock
  extended** feed row; the progress row shows `wall <elapsed> / <max> · <remaining> left`
  (or `wall budget exhausted`); client validation (0 h, > 168 h) shows inline errors without a
  POST; the modal fits 390×844 with no horizontal overflow. Real-backend E2E is re-run by the
  lead once the endpoint is rebuilt.
- **Create-run Max shortcuts (2026-12-27, mock E2E)** — verified in headless Chromium
  (Playwright) against a local **mock** API serving the real `web/` SPA: **24/24 checks passed**,
  zero console/page errors. In the **New agent run** modal all five **Max** buttons expose
  `data-run-max` / `data-run-max-target` with matching `aria-label`/`title` and input `max`
  attributes; clicking Max sets `#run-token-budget` `20000000`, `#run-max-wall` `28800`,
  `#run-max-rounds` `50`, `#run-max-steps` `512` in autonomous mode and `#run-workers` `16` /
  `#run-max-steps` `512` in vector mode, focuses the input and dispatches `input`/`change`.
  `20000001` is rejected inline by the existing client validation (no POST) and the Token budget
  Max button clears `#run-error`; a maxed submit POSTs `token_budget: 20000000`,
  `max_wall_secs: 28800`, `max_rounds: 50` (autonomous) or `worker_count: 16`, `max_steps: 512`
  (vector), which the mock server accepts; at 390×844 each Max button stays beside its input
  within the viewport with no horizontal overflow; in dark theme the Max buttons keep their
  token styling and alignment. Real-backend E2E is re-run by the lead after the rebuild.
- **Outdated-agent badges + Upgrade agents (2026-12-27, mock E2E)** — verified in headless
  Chromium (Playwright) against a local **mock** API serving the real `web/` SPA: **23/23
  checks passed**, zero console/page errors. With a run payload containing one outdated agent
  (`usage_json.outdated: true`) + one current agent, the Agent tree shows the amber
  **outdated** pill + dim `older type/tools version — not resumed until upgraded` hint (with
  title) on the outdated row only, and **Upgrade agents** in the Agent tree header (refresh
  icon, help title); clicking it disables the button with a spinner (`Upgrading…`), POSTs `{}`
  to `/api/runs/:id/upgrade`, shows the **Agents upgraded** toast with the server message and
  refreshes the run: the refreshed payload has new agents with new ids and `outdated: false`,
  old rows with `superseded_by` notes, and the pill + button disappear; the `run` SSE
  `agents_upgraded` event renders **Agents upgraded** (`run run_d85d4081… — 2 agents upgraded
  to cluster v5`) in the feed. A forced 400 `{error}` shows the **Could not upgrade agents**
  error toast, leaves the pill/agents unchanged and restores the button (a second click
  issues another POST); a completed run and a failed run with an outdated agent show the pill
  but no button; an active run with no outdated agents shows neither; at 390×844 the
  Goal/Agent tree grid stacks and the button/pill/hint fit with no horizontal overflow.
  Real-backend E2E is re-run by the lead after the rebuild.
- **Transcript sessions side panel & agent names (2026-12-27, mock E2E)** — verified in
  headless Chromium (Playwright) against a local **mock** API serving the real `web/` SPA:
  **29/29 checks passed**, zero console/page errors. Fixture: 8 hub agents (failed + live
  planners, goals, three workers — one without `name` → fallback `Worker 3` — reverse, retester),
  intents, events, facts, approvals, tool calls and per-agent transcripts. Verified: the
  Conversation default is the current planner (`run.subnet_planner_id`; the first transcript
  request is for it), not the first failed historical planner; the sidebar renders groups in
  Planner/Goals/Workers/Reverse/Retesters order as a 220 px aside beside the transcript;
  current/live/outdated/superseded markers; assigned-intent subtitles (running > pending >
  latest done; reverse intent; `usage_json.last` fallback) and message/event counts; clicking
  Worker 1 switches the transcript and GETs `/api/runs/:id/agents/<worker>/transcript`; the
  historical planner session is reachable as `Planner`; Events mode has **All agents** first +
  per-agent filtering (5 → 2 events), event rows showing names with raw ids in
  `data-agent-id`/`title`; switching back to Conversation with all agents selected returns to
  Planner 2; steer options are `Planner 2 (default)` / `Worker 1 · worker (tools)`; Agent tree
  rows show name, short id, parent as `parent <short id> · <name>` and
  current/outdated/superseded state; facts/approvals/tool calls use names; at 390×844 the
  sidebar collapses into `#run-session-select` with optgroups (current planner selected,
  selecting Worker 1 switches the transcript, Events adds All agents first) with no horizontal
  overflow. Regression re-runs after the change: **agent-upgrade 23/23**, **run-max 24/24**,
  **wall 52/52**. Real-backend E2E is re-run by the lead after the rebuild.
- Earlier API/fixture/real-end-to-end checks (pages, forms, SSE toasts, triage, graph
  pan/zoom, report preview, settings PUT) still apply: the redesign changed presentation, theme
  tokens, overview markup and copy only.
- **Browser page (2026-12-26)** — verified in headless Chromium (Playwright) against a
  local **mock** of the browser + testnet API (the real `/api/browser/*` backend was being
  implemented concurrently; no live data was touched). The mock serves the real
  `web/` SPA and implements `status`/`stream` (SSE `frame`/`status` with real JPEG
  captures)/`session`/`navigate`/`history`/`input`/`close`, `/api/testnets` +
  `/api/testnets/:id/instances`, and switchable modes (ok, disabled, no-executable,
  launch error, SSE error, missing session, status 500, navigate 502, no running testnet).
  **26/26 checks passed**: initial live view + 3 s status sync; session selector
  (Operator + agent label with role/agent/run short ids, agent-count badge, close only
  for agents); click coordinate mapping (desktop + 390 px); wheel accumulation/throttle
  (`dy=360` coalesced, x/y included); keyboard forwarding of printable chars + all
  special keys (`Space` → `"Space"`, Shift+A → `A`), Shift+Tab focus release, Ctrl+A not
  forwarded, typed `r`/`/` not triggering workbench shortcuts; URL validation
  (`javascript:`, malformed), scheme normalisation (`example.com` → `https://example.com/`),
  `about:blank`; Back/Forward/Reload via `/history`; node quick-open; web-contract
  quick-open with selected instance + node; selection preserved on quick-open refresh;
  agent session mirroring, selection surviving status polls, and **Close session**
  confirm → `/close` → Operator; quick-open from an agent session switching to Operator
  without navigating the agent page; overlays for disabled / no-executable / launch
  error / SSE error / missing session / status unavailable with controls disabled and
  `LOOPHOLE_CHROMIUM_BIN` guidance; server navigation error shown inline; empty
  quick-open state + refresh; agent-session disappearance falling back to Operator with
  a toast; a silent stalled SSE stream reconnected by the frame watchdog (second stream
  opened, live view recovers silently); light + dark themes; 1600×1100, 1000×900,
  760×900, 560×900 and 390×844 with no horizontal overflow. Console/page errors: zero
  in normal runs; only the expected
  failed resource entries for the injected status-500 / navigate-502 scenarios and the
  browser-disabled/no-executable/launch-error modes (the stream/status attempt is
  refused), never page errors. Screenshots: `/tmp/browser-ui-*.png` (not committed);
  `node --check web/app.js` passes; sprite count is 62 symbols.
- **Browser page — real backend (2026-12-27):** tested against an isolated temp workbench
  (debug binary built from the in-progress browser backend, `--addr 127.0.0.1:8899`,
  data dir `/tmp/bw-real/data`, `LOOPHOLE_CHROMIUM_BIN=/run/current-system/sw/bin/google-chrome`)
  with the current `web/` served by a small local streaming proxy; the live `:8787`
  workbench and `data/` were **not** touched. Verified: real headless Chromium launch
  (~1.3 s; connecting overlay → live `about:blank` frame); real navigation to
  `https://example.com/` (title/URL/frames updated); real proxy rejection shown inline
  for `http://127.0.0.1:8787/` (`loopback target 127.0.0.1:8787 is blocked in the shared
  browser; only running lab testnet node ports are reachable…`); **real click + type +
  Enter**: clicked the Wikipedia search input at mapped viewport coordinates, typed
  `Freenet`, pressed Enter → the remote page navigated to
  `https://de.wikipedia.org/wiki/Freenet`, URL bar/title/frame updated, keyboard-captured
  badge shown; a temp 1-gateway/2-peer testnet was spawned on the temp workbench and
  `preset-calliope-board-lab` imported, quick-open listed `browser-e2e · tn_bc2a1f0…`
  with 3 nodes + the contract, **Open node** rendered the real Freenet node dashboard
  (`Freenet: 2 peers`) in the live view, **Open contract** navigated to
  `http://127.0.0.1:51919/v1/contract/web/<instance_id_b58>/` and rendered the node's
  response (that preset returned `failed unpacking contract: <id>` from the temp testnet
  — a contract/testnet issue, not a UI one; URL, title and frames were correct); zero
  console/page errors throughout. Error modes were also checked against real temp
  workbenches: with `LOOPHOLE_BROWSER_DISABLED=1` the page showed the "Shared browser is
  disabled" overlay + env guidance, controls disabled, no stream opened, runtime feature
  `DISABLED`; with `LOOPHOLE_CHROMIUM_BIN=/nonexistent/…` the server reports the path as
  `executable` and the stream's launch failure drove the "Browser unavailable" overlay
  (`failed to launch Chromium (/nonexistent/…): No such file or directory`) with the
  `LOOPHOLE_CHROMIUM_BIN` hint, controls disabled and runtime/error text — zero
  console/page errors in both. Real **agent-session** creation via agent browser tools
  was not driven from this workstream (needs an agent run/MCP tool call) — the selector,
  mirroring, close flow and missing-session handling were verified with the mock; the
  final rebuilt binary embedding the current `web/` should still get the lead's full E2E
  (including agent sessions and the live `:8787` testnet).

---

## 8. Extending the UI

1. **New page**: add the route name in `parseRoute()`, a nav item in
   `web/index.html` (with an icon symbol in the sprite), `ROUTE_NAV`/`crumbsFor`/
   `titleFor`, a `case` in `renderRoute()`, and a `pageX(view, token)` function.
   Build the skeleton first (`view.innerHTML = …`), `await` data, guard with
   `isCurrent(token)`, bind listeners on elements inside the page (they disappear
   on navigation) or register cleanup with `onLeave()` for `view`/document/window
   listeners and timers. Register `state.pageEventHandler` for SSE.
   A page that needs its own stream (as `#/browser` does with
   `/api/browser/stream`) keeps the `EventSource` in its page closure, closes it
   on session change and in `onLeave()`, and guards every handler with
   `closed`/`isCurrent(token)` so late frames from a torn-down page are ignored.
2. **New SSE kind**: add it to `SSE_EVENTS`, `eventPresentation()` (feed/toast
   text), optionally `maybeToastForEvent()` and the shell-refresh list, and the
   relevant page handlers.
3. **New endpoint**: add a method to `api` usage inside the page (all calls go
   through `api.get/post/put/patch/del`); wrap failing optional calls with
   `.catch(() => [])` so partial data still renders; escape everything with
   `esc()`.
4. **New component styles**: use the tokens (never raw colours) so both themes work;
   add classes in the `ENTERPRISE THEME` section at the end of `style.css` (or extend the
   token blocks), reuse `.panel`, `.pill`, `.chip`, `.btn`, `.empty`, `.kv`, `.md`. If the
   component is injected from JS, use `var(--token)` (works in SVG attributes and inline
   styles). Add responsive rules in the enterprise breakpoint block and verify at 390 px with
   `document.documentElement.scrollWidth <= innerWidth` in dark and light.
5. **No build step**: edit files, `node --check web/app.js`, rebuild the Rust
   binary, and reload. For fast iteration you can serve `web/` statically and
   proxy `/api` + `/mcp` to a running server (SSE must be streamed through, not
   buffered), exactly as done during verification.

### File ownership

`web/**` and `docs/UI.md` are owned by the web UI workstream. Do not add external
network resources to the UI — the console must keep working fully offline from
the embedded binary.
