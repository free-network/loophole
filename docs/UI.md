# freenet-loophole Web UI

The embedded single-page console for **freenet-loophole**. It is served by the same Rust
process as the REST/SSE API, uses no build step, no package manager, no external
fonts/images/CDNs and no runtime dependencies.

| File | Role | Size |
| --- | --- | --- |
| `web/index.html` | Document shell, sidebar, topbar, inline SVG icon sprite (60 symbols), inline SVG logo/favicon data URI | ~225 lines / 18 KB |
| `web/style.css` | Design tokens, shell + component styles, responsive rules, print styles, reduced-motion support | ~2,220 lines / 161 KB |
| `web/app.js` | Entire SPA: utilities, API client, safe markdown renderer, chart/force-graph engines, router, SSE, 14 pages, modals, search | ~6,300 lines / 374 KB |

Served by `src/server/mod.rs` at:

- `GET /` → `web/index.html`
- `GET /style.css` → `web/style.css`
- `GET /app.js` → `web/app.js`

Those are the **only** static routes the UI needs. There are no extra JS/CSS chunks,
no hashed assets, no service worker and no image files. Everything is embedded with
`include_str!` in `src/ui.rs`, so **rebuild the binary after changing `web/`**;
`cargo run -- serve` picks up the new files.

Browser target: any current evergreen browser (Chrome/Chromium, Firefox, Safari,
Edge). `EventSource`, `fetch`, CSS custom properties, `:focus-visible` and
`backdrop-filter` are required; `:has()` is used only as a progressive enhancement
for the vector-picker highlight. JavaScript is required; the REST API remains
usable without it (see `docs/API.md`).

---

## 1. Page map

Hash routing (`#/...`). Unknown hashes render a friendly 404 page. Hash query
strings are parsed into `state.route.query`; all ids in links are
`encodeURIComponent`-escaped.

| Route | Page | Primary data dependencies | Highlights |
| --- | --- | --- | --- |
| `#/` | **Mission control** (dashboard) | `GET /api/dashboard`, `GET /api/events` (SSE) | Hero with radar art + command hints, 6 stat cards, severity donut + bars, vector-class coverage grid, "How it works" pipeline, recent runs, system status, top findings, live event feed, "New run" CTA |
| `#/runs` | **Agent runs** | `GET /api/runs?limit=100`, `GET /api/vectors` (codes), `POST /api/runs` | Status filter chips with counts, goal/id search, run table (status, planner/model, target, vector codes, steps, started), create-run modal |
| `#/runs/:id` | **Run detail** | `GET /api/runs/:id`, `GET /api/evidence`, `GET /api/graph?run_id=`, `GET /api/runs/:id/events?after=`, SSE, actions | Header (goal/status/tags/progress/targets), 6 counters, intent timeline, findings, evidence, live agents + transcript (SSE + polling fallback), facts, mini exploration graph, pause/resume/cancel/fork/report actions |
| `#/testnet` | **Test network** | `GET/POST /api/testnets`, `DELETE /api/testnets/:id`, `POST .../smoke`, `POST .../import`, `GET .../logs`, `GET /api/instances`, `GET /api/contracts`, `GET .../instances/:id/state` | Spawn form, network cards with status/progress, node cards (role/alive/ws/port/hosted/logs), import modal (artifact + name + params/state overrides + all-nodes), smoke-test modal, logs drawer (per-node tabs, tail size, auto-refresh, 2 s), instances table with live state modal + delete, auto-refresh while starting |
| `#/contracts` | **Contracts & artifacts** | `GET/POST /api/contracts`, `GET /api/instances`, `GET /api/testnets`, `GET /api/contracts/:id/wasm` | Artifact cards (kind/source/hashes/params/WASM/default state), "WASM & state" modal with raw JSON + download, register modal (preset / WASM path / base64 + params/state), instances table, "Import to testnet" deep link |
| `#/vectors` | **Attack Lab** | `GET /api/vectors`, `POST /api/vectors/:id/run`, `POST /api/runs`, `GET /api/testnets`, `GET /api/instances` | Class chips, search, status filter (all/implemented/proven/unproven), vector cards with severity, class, targets, implemented/proven/state-write chips, expandable description/preconditions/steps/tags/references, per-vector run modal (testnet, instance, node, params JSON), resulting proven/finding/observations inline + persistent banner, "Run all compatible" sweep modal, playbook links |
| `#/findings` | **Findings** | `GET /api/findings` | Search, severity chips, class + triage-status selects, card/table toggle (persisted), severity stripes, evidence/confidence metadata |
| `#/findings/:id` | **Finding detail** | `GET /api/findings/:id` (wrapper or flat), `GET /api/vectors` (playbook link), `PATCH /api/findings/:id`, `GET /api/evidence` fallback | Header + triage status select, root cause (markdown), exploit steps, observations & facts, evidence gallery with inspect/download, provenance timeline + source links, remediation, report generation shortcut |
| `#/evidence` | **Evidence vault** | `GET /api/evidence`, `GET /api/evidence/:id/raw` (viewer) | Search, kind chips, list/grid toggle (persisted), raw viewer (pretty JSON/text, image, hex dump, download, copy, run/finding links), deep link opens viewer |
| `#/evidence/:id` | Evidence vault + auto-open viewer | same + `GET /api/evidence/:id` | Opens the raw viewer for that blob after the list loads |
| `#/graph` | **Graph explorer** | `GET /api/graph?run_id=`, `GET /api/runs?limit=100` | Deterministic client-side force layout, SVG canvas with pan/zoom, kind legend with counts/toggles, run filter, hover tooltip, click-to-inspect rail (kind, data JSON, links, incident edges), empty states, live refresh on relevant SSE events |
| `#/skills` | **Skills library** | `GET /api/skills`, `POST /api/skills/reload` | Search, category chips, card grid (category icon, tags, vector ids, version, updated), reload button |
| `#/skills/:id` | **Skill detail** | `GET /api/skills/:id`, `GET /api/vectors` (related labels) | Safe markdown render, generated TOC with smooth scroll, metadata/path/version, related vector links, category styling, reload |
| `#/reports` | **Reports** | `GET /api/reports`, `GET /api/reports/:id/download`, `POST /api/reports`, `GET /api/runs?limit=100` | Master/detail: report list, inline preview (markdown rendered / JSON pretty / CSV table) with Raw toggle, download, copy raw, generate modal (title, scope, md/json/csv) |
| `#/reports/:id` | Reports with a selected report | same | Deep link into a report preview |
| `#/settings` | **Settings** | `GET/PUT /api/settings`, `GET /api/health` | LLM base URL/model/API key (masked, show/hide, only sent when retyped), autonomy radio cards, testnet/worker defaults, freenet binary + resolved path, sticky save bar with dirty state/discard, health card (live check), API/MCP endpoints, data paths, persisted overrides (secret-masked) |
| anything else | **404** | — | Link back to Mission control / Attack Lab / Findings |

### Query parameters supported inside hashes

| Hash | Params | Effect |
| --- | --- | --- |
| `#/vectors` | `q`, `class`, `filter=all\|implemented\|proven\|unproven` | Initial search / class chip / status filter (global search and dashboard links use these) |
| `#/findings` | `q`, `severity`, `class`, `status` | Initial filters |
| `#/evidence` | `q`, `kind` | Initial filters |
| `#/skills` | `q`, `category` | Initial filters |
| `#/graph` | `run_id` | Scope graph to a run |
| `#/testnet` | `import=<artifact_id>` | Open the import modal preselected (used by "Import to testnet" on Contracts) |

### Global chrome

- **Sidebar**: brand logo/wordmark, grouped navigation (Operations / Intelligence /
  System), live badges for running testnets, vector catalog size, active runs,
  findings (hot when critical > 0), evidence; system-status pill + version + MCP
  hint. Collapses to an icon rail at ≤1120 px; becomes an off-canvas drawer with
  scrim + hamburger at ≤760 px.
- **Topbar**: breadcrumbs (`LOOPHOLE › …`), global search with `/` shortcut, live
  testnet indicator chip (links to `#/testnet`), SSE live dot/label, refresh
  button (`R`), "New run" button.
- **Global search**: quick-jump list on empty focus; searches findings (code/title/
  id/target), vectors (id/code/name/summary/tags/targets) and runs (id/goal/status/
  vectors) from cached `GET /api/findings`, `/api/vectors`, `/api/runs?limit=100`
  (20 s TTL). `↑`/`↓` move, `Enter` opens, `Esc` closes, `Tab` dismisses. Results
  carry highlighted matches; clicking navigates.
- **Toasts**: finding recorded/updated, run terminal states, testnet online/failed,
  plus action-level feedback (copy, run launched, import, save, errors). Max 4
  visible, clickable when they carry a route.
- **Overlays**: single modal root + drawer root + toast root; Esc closes modal →
  drawer → search → mobile sidebar, in that order.

---

## 2. Design system

**Aesthetic:** dark offensive-security mission control — near-black navy canvas,
subtle blueprint grid + cyan/violet aurora glows, monospace technical labels and
IDs, cyan/violet signal accents, amber/orange/red severity. No stock Bootstrap
look; intentional product chrome (radar hero, status telemetry, evidence-first
language).

### Tokens (`web/style.css` `:root`)

| Token | Value | Use |
| --- | --- | --- |
| `--bg`, `--bg-2` | `#05070d`, `#070b13` | Canvas / layered dark |
| `--panel`, `--panel-2`, `--panel-3` | `#0b1220`, `#0e1729`, `#131f37` | Cards, inputs, raised surfaces |
| `--line`, `--line-2`, `--line-3` | `rgba(126,160,230,.13 / .22 / .34)` | Hairlines and borders |
| `--text`, `--text-2`, `--muted`, `--dim` | `#eaf0fb`, `#b9c5dc`, `#7e8dab`, `#5c6985` | Type hierarchy |
| `--cyan`, `--cyan-2` | `#22d3ee`, `#67e8f9` | Primary signal, links, active nav |
| `--violet`, `--violet-2` | `#8b5cf6`, `#a78bfa` | Secondary signal, planner/agents |
| `--pink` | `#e879f9` | Signature-spoofing class, gradient tips |
| `--red`, `--red-2` | `#fb5570`, `#ff8ba0` | Critical severity, errors, destructive |
| `--orange`, `--orange-2` | `#fb923c`, `#fdba74` | High severity |
| `--amber`, `--amber-2` | `#fbbf24`, `#fde68a` | Medium severity, warnings, paused |
| `--green`, `--green-2` | `#34d399`, `#6ee7b7` | Live/connected/completed/confirmed |
| `--blue`, `--blue-2` | `#60a5fa`, `#93c5fd` | Low severity, evidence |
| `--gray` | `#94a3b8` | Info, neutral chips |
| `--font-sans` | `"Inter", "Segoe UI", system-ui, …` | Body/UI (system stack only — no downloads) |
| `--font-mono` | `"JetBrains Mono", "SFMono-Regular", ui-monospace, Menlo, …` | Kickers, IDs, hashes, labels |
| `--radius-sm/--radius/--radius-lg` | `8 / 13 / 18 px` | Inputs, cards, panels/modals |
| `--sidebar-w` | `246 px` (`74 px` rail at 761–1120 px, `0` margin on mobile) | Shell |
| `--topbar-h` | `64 px` (`58 px` mobile) | Sticky topbar |
| `--ease` | `cubic-bezier(.22,.61,.36,1)` | Transitions |
| `--shadow-panel`, `--shadow-pop` | layered dark shadows + inset highlight | Depth |

Severity tones (`sev-critical/high/medium/low/info`), pill tones
(`red/orange/amber/green/cyan/violet/pink/blue/gray`), class-code tones
(`cc-*`), evidence-kind tones (`ek-*`), graph-kind colors (`GRAPH_KINDS` in JS)
and run/testnet/agent/intent/finding status tones are centralized in the first
~150 lines of `app.js` and matching CSS classes.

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
- **Feature components**: hero/radar, stat cards, donut, coverage cards,
  how-it-works steps, event feed, system rows, finding cards/table, evidence
  tiles/cards/gallery/viewer, vector cards/picker, intent timeline, agent tabs,
  transcript event rows, mini graph, full graph SVG (`.gnode`, `.gedge`), markdown
  (`md`), skill cards, report list/preview/CSV table, settings sections/health/
  API list, logs drawer, state modal, smoke results.

### Layout & breakpoints

| Breakpoint | Behavior |
| --- | --- |
| ≥1321 px | 6 stat cards, 2-col dashboard grids, 3-col coverage, 5-col how-it-works |
| ≤1320 px | stat cards 3-up, run stats 3-up, coverage 2-up, how-it-works 3-up |
| ≤1180 px | dashboard rows stack, finding detail side stacks, settings side moves below, reports 280 px list, skills 250 px TOC |
| 761–1120 px | **icon-rail sidebar** (74 px) with title tooltips |
| ≤1020 px | run detail single column, graph stage moves first (canvas → inspector → filters), testnet form wraps, report list scrolls horizontally, skill TOC below article |
| ≤900 px | hero visual hidden, stat cards 2-up, findings cards single column, breadcrumbs collapse to current |
| ≤760 px | **off-canvas sidebar** + hamburger + scrim; shell margin 0; mobile topbar; bottom-sheet modals; 1-col forms; 2-col testnet form; mobile graph canvas 60vh; toasts become bottom banners |
| ≤560 px | 2-col stats, coverage grid compact (wrapping labels), compact save bar (discard hidden), hidden testnet chip, modal-style search popover, run evidence wraps |
| print | chrome/overlays hidden; panels/findings/vectors flattened to light print styling |

Tables wider than the viewport scroll inside `.table-wrap` (`table.data` has a
720 px min-width so mobile columns stay legible instead of squishing). CSV preview
tables scroll inside `.rep-csv-wrap`.

### Motion & accessibility

- Small reveal animations, radar sweep/blips, shimmer skeletons, live-dot pulses;
  all disabled under `prefers-reduced-motion: reduce`.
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
- Body scroll locks while a modal/drawer is open.

### Keyboard shortcuts

| Key | Scope | Action |
| --- | --- | --- |
| `/` | any non-input | Focus global search & show quick links |
| `Esc` | layered | Close modal → drawer → search → mobile sidebar; in graph clears node selection; in markdown closes nothing else |
| `R` | not typing, no modal/drawer/search | Refresh current view (spin indicator) |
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
`GET/POST /api/testnets` · `GET/DELETE /api/testnets/:id` · `GET /api/testnets/:id/logs` ·
`POST /api/testnets/:id/smoke` · `POST /api/testnets/:id/import` · `GET /api/testnets/:id/instances` ·
`GET/POST /api/contracts` · `GET /api/contracts/:id` · `GET /api/contracts/:id/wasm` ·
`GET /api/instances` · `GET /api/instances/:id` · `DELETE /api/instances/:id` ·
`GET /api/instances/:id/state?node=` ·
`GET /api/vectors` · `GET /api/vectors/:id` · `POST /api/vectors/:id/run` · `GET /api/vectors/:id/runs` ·
`GET/POST /api/runs` · `GET /api/runs/:id` · `POST /api/runs/:id/{pause,resume,cancel,fork}` ·
`GET /api/runs/:id/events?after=&limit=` · `GET /api/runs/:id/transcript` ·
`GET /api/graph?run_id=` ·
`GET/POST /api/findings` · `GET/PATCH /api/findings/:id` ·
`GET /api/evidence` · `GET /api/evidence/:id` · `GET /api/evidence/:id/raw` ·
`GET /api/skills` · `GET /api/skills/:id` · `POST /api/skills/reload` ·
`GET/POST /api/reports` · `GET /api/reports/:id` · `GET /api/reports/:id/download` ·
`GET /mcp` (opened in a new tab from the dashboard/API card).

### Request bodies sent

- `POST /api/testnets` → `{name?, gateways, peers, binary?}` (only non-empty optionals).
- `POST /api/testnets/:id/import` → `{artifact_id, name?, params_hex?, state_hex?, all_nodes}` (empty overrides omitted).
- `POST /api/testnets/:id/smoke`, `POST /api/skills/reload`, `POST /api/runs/:id/{pause,resume,cancel}` → no JSON body.
- `POST /api/contracts` → `{name, kind, description?, preset | wasm_path | wasm_base64, params_hex?, state_hex?, default_state_path?}`.
- `POST /api/vectors/:id/run` → `{params}` + optional `testnet_id`, `instance_id`, `node_index` (only when chosen; params must be a JSON object, validated inline).
- `POST /api/runs` → `{goal, vector_ids, planner, autonomy, worker_count, max_steps}` + optional `target_testnet_id`, `target_instance_id`.
- `POST /api/runs/:id/fork` → `{goal, vector_ids}` + optional `target_testnet_id`, `target_instance_id`.
- `PATCH /api/findings/:id` → `{status}`.
- `PUT /api/settings` → object with `llm_base_url`, `llm_model`, `autonomy`, `default_gateways`, `default_peers`, `default_workers`, `default_max_steps`, `freenet_binary`, plus `llm_api_key` **only when a new key was typed** (masked/blank keys are never sent).
- `POST /api/reports` → `{format}` + optional `title`, `run_id`.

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

### Connection lifecycle

- `onopen` → status `live`, green pulsing dot + `live` label in the topbar.
- `onerror` → status `reconnecting` (amber) and the browser reconnects
  automatically; if `readyState === CLOSED` a manual reconnect is scheduled after
  3 s. A 20 s watchdog also reconnects when the stream is down.
- `online`/`offline` window events are reflected in the SSE indicator and trigger
  a shell refresh/reconnect.
- `updateSseUi()` refreshes the tooltip (`last event …`) and is called on every
  event, on a 20 s interval and from the run-detail ticker.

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
| `run` | `Run` in `data` | goal + status; links to `#/runs/:id` |
| `testnet` | `{action, testnet, ws_urls?, alive_nodes?}` (also tolerates a flat `Testnet`); `action` ∈ `running`, `failed`, `instance_imported`, … | e.g. "ui-real-verify — running · 3 node(s) alive", "… — instance imported: name", "… — failed: error" |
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
- **Run** events: only terminal (`completed`, `failed`, `cancelled`); skipped on
  that run's own page; deduped by `(run id, status)`; links to the run; 8 s.
- **Testnet** events: `running` (except `instance_imported`) → green "Testnet
  online" with node count; `failed` → red toast with error; deduped by
  `(testnet id, status)`.
- Action toasts cover copy, launch, import, run-vector failures, triage, settings
  save, report generation, etc. Max 4 visible; 8 s for errors, 4.8 s default.
- Dedupe sets are capped (~240 entries) to avoid unbounded growth.

### Per-page live behavior

| Page | On SSE | Fallback / polling |
| --- | --- | --- |
| Dashboard | New event prepended to the live feed; sections (hero, stats, donut, coverage, runs, findings, status) re-fetched after 900 ms debounce; feed DOM not re-ordered | 20 s fetch; refresh on tab visible |
| Testnet | `testnet`/`log`/`instance`/`contract` → reload list after 500 ms | Auto-reload every **1.3 s while any testnet is `starting`**, else 8 s; plus explicit refresh |
| Contracts | none | Manual refresh; contract/instance events update shell counts |
| Attack Lab | `finding`/`run`/`agent_event` → reload vectors after 1.2 s (proven/finding counts) | Explicit refresh |
| Runs list | `run`; terminal/finding/spawned `agent_event`; `finding` → reload after 0.9 s | Explicit refresh |
| Run detail | `agent_event` (matching run) appended live to the transcript and agent tabs; structural agent events + `run`/`intent`/`finding`/`evidence`/`graph` trigger a debounced projection refresh; `run`/`finding` event handlers do not filter by run when `run_id` is absent | Every 1.7 s while non-terminal: when SSE is down, `GET /api/runs/:id/events?after=<last event id>&limit=500`; projection refresh every second tick or when SSE is down; stops when terminal. Refresh on tab visible |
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

Run detail transcript behavior: events are appended to the DOM in arrival order;
the transcript auto-scrolls only when the operator is near the bottom (within
~56 px); otherwise a "Jump to latest" control appears. Switching agent tabs
re-renders the transcript from `detail.events`. Each event's JSON `data` is
available in a collapsible `<details>` (truncated to 4 KB for display).
Refresh operations preserve locally received events that the projection may not
yet include, dedupe by event id, and preserve scroll position when the operator
has scrolled up.

---

## 5. State & persistence

Client state (`state` in `app.js`) is intentionally small: route, cleanup stack,
page event handler, SSE status/ring, feed, shell snapshot, search cache, view
preferences, last vector result. Nothing sensitive is stored.

`localStorage` keys (best-effort, wrapped in try/catch):

- `loophole.findingsView` — `cards` | `table`
- `loophole.evidenceView` — `list` | `grid`

Per-page state (filters, selection, tabs, graph transform/selection, form drafts,
logs tail, report preview tab) lives in page closures and is discarded on
navigation. Modals close on navigation; toast links navigate through the hash
router.

---

## 6. Server notes, assumptions & gaps

The UI works against the current server with **no API additions required**.
Things worth keeping in mind (or tightening server-side):

1. **Static assets**: only `/`, `/style.css`, `/app.js` are requested. If the
   embedded asset list changes, the UI does not need extra routes. Rebuild the
   binary to embed changed `web/` files (`include_str!`).
2. **Findings detail shape**: `docs/API.md` describes "Finding + evidence"; the
   handler returns `{finding, evidence}`. The UI accepts both; keep one consistent
   if the shape changes again.
3. **Testnet SSE payloads** are wrapped: `{action, testnet, …}` (running/failed/
   instance_imported), not a bare `Testnet`. The UI unwraps them and also accepts
   a flat `Testnet`. `instance`, `contract` and `report` events exist on the
   server beyond the list in `docs/API.md`; the UI listens for them.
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

---

## 7. Verification

The UI was exercised in headless Chromium via Playwright at 1440×1000, 1024×900
(icon rail), 820×900 and 390×844 (mobile):

- **Mock API suite** (fixture server implementing `docs/API.md` + real skill
  markdown): **79/79** and **97/97** checks across every page, modal, form,
  viewer, SSE toast/auto-refresh, triage, graph pan/zoom/select/filter, search,
  keyboard shortcuts, defensive 404s and mobile overflow — zero console/page
  errors.
- **Real server** (built `target/debug/freenet-loophole`, 30 vectors / 25 skills / 12
  seed findings / 11 artifacts): **38/38** UI checks with the current static files
  proxied over the real API — dashboard, vectors, findings, evidence viewer,
  graph → finding navigation, skills, report generation + 29 KB markdown preview,
  settings PUT, testnet empty state, mobile.
- **Real end-to-end** with a live 3-node testnet: **21/21** checks — real smoke
  test, real contract import via the UI (verified 3-node hosting), live state
  read, real vector execution from the Attack Lab (Exploit proven, finding
  recorded, observations/root cause shown, run link, inline banner), real run
  page (13 events, 1 finding, 7 evidence, graph mini-map) and dashboard update —
  zero console/page errors.
- **Real-time toasts** verified against real SSE: "Testnet online", "High ·
  FDA-C-04" finding, and "Run completed" all rendered from live events.
- Mobile checks: no horizontal overflow at 390 px on any page; off-canvas
  navigation, bottom-sheet run modal, hamburger menu, graph canvas-first ordering
  and readable scrollable tables verified.

---

## 8. Extending the UI

1. **New page**: add the route name in `parseRoute()`, a nav item in
   `web/index.html` (with an icon symbol in the sprite), `ROUTE_NAV`/`crumbsFor`/
   `titleFor`, a `case` in `renderRoute()`, and a `pageX(view, token)` function.
   Build the skeleton first (`view.innerHTML = …`), `await` data, guard with
   `isCurrent(token)`, bind listeners on elements inside the page (they disappear
   on navigation) or register cleanup with `onLeave()` for `view`/document/window
   listeners and timers. Register `state.pageEventHandler` for SSE.
2. **New SSE kind**: add it to `SSE_EVENTS`, `eventPresentation()` (feed/toast
   text), optionally `maybeToastForEvent()` and the shell-refresh list, and the
   relevant page handlers.
3. **New endpoint**: add a method to `api` usage inside the page (all calls go
   through `api.get/post/put/patch/del`); wrap failing optional calls with
   `.catch(() => [])` so partial data still renders; escape everything with
   `esc()`.
4. **New component styles**: add tokens/classes near related sections in
   `style.css`; reuse `.panel`, `.pill`, `.chip`, `.btn`, `.empty`, `.kv`, `.md`.
   Add responsive rules in the existing breakpoint blocks and verify at 390 px
   with `document.documentElement.scrollWidth <= innerWidth`.
5. **No build step**: edit files, `node --check web/app.js`, rebuild the Rust
   binary, and reload. For fast iteration you can serve `web/` statically and
   proxy `/api` + `/mcp` to a running server (SSE must be streamed through, not
   buffered), exactly as done during verification.

### File ownership

`web/**` and `docs/UI.md` are owned by the web UI workstream. Do not add external
network resources to the UI — the console must keep working fully offline from
the embedded binary.
