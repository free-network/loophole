# freenet-loophole Web UI

The embedded single-page console for **freenet-loophole**. It is served by the same Rust
process as the REST/SSE API, uses no build step, no package manager, no external
fonts/images/CDNs and no runtime dependencies.

| File | Role | Size |
| --- | --- | --- |
| `web/index.html` | Document shell, sidebar (incl. Code artifacts), topbar, theme bootstrap script, inline SVG icon sprite (61 symbols), inline SVG logo/favicon data URI | ~239 lines / 19 KB |
| `web/style.css` | Design tokens (light + dark), legacy component layer, "Enterprise theme" overrides, contract-asset / retest / code-artifact components, responsive rules, print styles, reduced-motion support | ~4,350 lines / 293 KB |
| `web/app.js` | Entire SPA: utilities, theme toggle, API client, safe markdown renderer, chart/force-graph engines, router, SSE, pages (incl. Assets + Asset detail, Code artifacts + detail), modals (assets, capture, versions, retests, transcript, code artifacts/file edit/metadata), search | ~11,130 lines / 682 KB |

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
| `#/` | **Overview** (dashboard) | `GET /api/dashboard`, `GET /api/events` (SSE) | Operational overview: status strip (API, testnets, events, planner, autonomy, uptime), command hints, 6 KPI cards, static coverage radar + readout, severity donut + bars, vector-class coverage grid, recent runs, system status, top findings, live event feed, "New run" CTA |
| `#/runs` | **Agent runs** | `GET /api/runs?limit=100`, `GET /api/testnets`, `GET /api/vectors` (codes), `POST /api/runs` | Status filter chips with counts, goal/id search, run table (status, planner/model, target testnet **cluster name + id**, vector codes, steps, started), create-run modal (engine defaults to **Autonomous agents** when an LLM is configured; **Vector pipeline** runs only the built-in Calliope/Radica oracle catalog and is rejected for external repo/URL goals unless vectors are pinned; target testnets are labelled by cluster name; autonomous runs have **no max-tool-calls / max-agents fields and no worker cap** (the backend ignores those legacy limits) while vector runs keep 1–16 workers) |
| `#/runs/:id` | **Run detail** | `GET /api/runs/:id`, `GET /api/testnets`, `GET /api/evidence`, `GET /api/graph?run_id=`, `GET /api/runs/:id/events?after=`, `GET /api/runs/:id/agents/:agent_id/transcript`, SSE, `GET /api/runs/:id/workspace[/:path]`, `POST .../steer`, `POST .../tokens`, `POST .../approvals/:id`, actions | Header (goal/status/tags/progress/targets — the target testnet chip shows **cluster name + short id** (`primary · tn_…`) with the full cluster name/id in its title; **Add tokens** button on active runs and on a failed run that stopped on its token budget — opens a modal with **+5M / +10M / +15M** presets and an **Enter amount** field in millions, a live "Grant / New budget" preview, resumes a token-budget-failed run after the grant, and on an active run also tops up + resumes agents that failed only on their token budget (the toast message reports how many were resumed); `POST /api/runs/:id/tokens`), 6 counters, **tab bar** (Overview, Plan, Findings, Tool calls, Transcript, Graph; Tool calls/Overview autonomy shown for autonomous runs), Overview = scoped assets (`run.asset_ids` → chips linking to `#/assets/:id`) + goal tree/constraints/agent tree/approvals + facts, Plan = intent timeline, Findings = findings + evidence, Tool calls = recorded tool invocations (collapsed cards showing the `display`/`_display` or `_reason` label, status, exit, duration, evidence, sandbox metadata, and a bounded `result_excerpt` when the backend provides one) + read-only workspace browser, Transcript = **Conversation / Events** toggle with per-agent tabs: Conversation renders the hub transcript (user prompt bubbles collapsed when long, Markdown assistant blocks, collapsed tool-call cards with paired results, optional collapsed reasoning, streaming `partial`), Events is the raw event log (note/report events Markdown-rendered when they look like Markdown); both live-refresh while the run is non-terminal (SSE + polling fallback), Graph = mini exploration graph; pause/resume/cancel/steer/fork/report actions; **steer composer** below the transcript (autonomous runs only: “Send to” target select defaulting to the Planner or a specific run agent, native textarea, Send button, Enter sends / Shift+Enter newline, inline success/error feedback and a live “sending…” state; disabled with a finished hint on terminal runs; target options update with agent roles/status; the header Steer button opens the Transcript tab and focuses the composer — no browser prompt) |
| `#/assets` | **Contract assets** | `GET /api/assets`, `GET /api/findings`, `GET /api/testnets`, `POST /api/assets`, `POST /api/assets/capture`, `POST /api/assets/:id/import` | Kind chips (app/utility/blob with counts), search, asset cards (kind pill, description, version/deployment/finding/retest counts, latest version, tags), actions: register asset (name/kind/description/tags), capture real-world contract (read-only WS GET from a node or manual WASM/params/state upload), import a version into a lab testnet; live refresh on `asset`/`finding`/`retest` SSE |
| `#/assets/:id` | **Asset detail** | `GET /api/assets/:id`, `GET /api/retests?asset_id=`, `GET /api/assets`, `GET /api/code-artifacts?asset_id=`, `POST /api/assets/:id/versions`, `POST/DELETE /api/assets/:id/links`, `POST /api/assets/:id/capture`, `POST /api/assets/:id/import`, `POST/DELETE /api/assets/:id/findings`, `DELETE /api/assets/:id?force=1` | Header (kind, name, id, description, tags, counts, actions: add version, import, capture, delete), versions table (source, artifact, code hash/params, import), deployments (lab testnet/instance or real contract key/node/state), linked findings (role affected/fixed/related + version, link/unlink), **Code artifacts panel** (`#asset-artifacts`: artifacts linked to the asset, lazy-loaded with refresh/SSE, artifact + ZIP links, **New artifact** deep link `#/code-artifacts?new=1&asset_id=…`, View all), retest history cards, typed relations (link/unlink + direction), provenance; delete confirms force-delete semantics (deployments/retests always block) |
| `#/testnet` | **Test network** | `GET/POST /api/testnets`, `PATCH /api/testnets/:id` / `POST .../resize`, `DELETE /api/testnets/:id`, `POST .../smoke`, `POST .../import`, `GET .../logs`, `GET /api/instances`, `GET /api/contracts`, `GET .../instances/:id/state` | Spawn form, network cards with status/progress, Resize button + modal (gateways/peers, live new-size preview, re-provision warning, disabled until changed and valid), node cards (role/alive/ws/port/hosted/logs), import modal (artifact + name + params/state overrides + all-nodes), smoke-test modal, logs drawer (per-node tabs, tail size, auto-refresh, 2 s), instances table with live state modal + delete, auto-refresh while starting |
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
| `#/settings` | **Settings** | `GET/PUT /api/settings`, `GET /api/health` | LLM base URL/model/API key (masked, show/hide, only sent when retyped; environment/`.env` values are the defaults until overridden), autonomy radio cards, testnet/worker defaults (worker count is vector-pipeline only), freenet binary + resolved path, **agent budgets (worker/reverse default Unlimited = inherit from the planner tree; planner tree aligned to the run token budget) incl. reverse worker + retester tokens (with unlimited toggles) and the `clean_room_retest` auto-retest select (off / high_critical / all)**; no subagent-spawn or tool-call limit settings (removed), sticky save bar with dirty state/discard, health card, API/MCP endpoints, data paths, persisted overrides |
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
| `#/code-artifacts` | `q`, `kind`, `language`, `asset_id`, `finding_id`, `new=1` | Initial filters; `new=1` opens the create modal (optionally prefilled with `asset_id` / `finding_id`) then clears the query |

### Global chrome

- **Sidebar**: `Loophole` wordmark + `Freenet Security Workbench` subtitle, grouped
  navigation (Overview, Test network, Contracts, Attack lab, Agent runs / Findings,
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
  tiles/cards/gallery/viewer, vector cards/picker, intent timeline, agent tabs,
  transcript event rows, **conversation transcript** (`.transcript.is-conversation`,
  `.transcript-modes`/`.transcript-mode` toggle, `.conv-user` prompt bubbles,
  `.conv-msg`/`.conv-assistant-md` Markdown blocks, `.conv-call` collapsed tool
  cards with `.conv-call-body` arguments/result/output sections, `.conv-reason`,
  `.conv-pre`/`.conv-out-md` output blocks, `.conv-callout` display/reason/error
  hints, `.conv-evidence` links), mini graph, full graph SVG (`.gnode`, `.gedge`),
  markdown (`md`), skill cards, report list/preview/CSV table, **code-artifact cards +
  tree/viewer** (`.ca-card*`, `.ca-layout`, `.ca-tree`, `.ca-pre`, `.ca-ln`/`.ca-lc`,
  `.ca-version-table`, `.ca-stage`/`.ca-paste` file stager), settings sections/
  health/API list, logs drawer, state modal, smoke results. `.hero`/`.how-*` rules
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
`GET /api/runs/:id/agents/:agent_id/transcript` ·
`GET /api/graph?run_id=` ·
`GET/POST /api/findings` · `GET/PATCH /api/findings/:id` ·
`GET /api/evidence` · `GET /api/evidence/:id` · `GET /api/evidence/:id/raw` ·
`GET /api/skills` · `GET /api/skills/:id` · `POST /api/skills/reload` ·
`GET/POST /api/reports` · `GET /api/reports/:id` · `GET /api/reports/:id/download` ·
`GET /mcp` (opened in a new tab from the dashboard/API card).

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
| Dashboard | New event prepended to the live feed; sections (overview, stats, donut, coverage, runs, findings, status) re-fetched after 900 ms debounce; feed DOM not re-ordered | 20 s fetch; refresh on tab visible |
| Testnet | `testnet`/`log`/`instance`/`contract` → reload list after 500 ms | Auto-reload every **1.3 s while any testnet is `starting`**, else 8 s; plus explicit refresh |
| Contracts | none | Manual refresh; contract/instance events update shell counts |
| Attack Lab | `finding`/`run`/`agent_event` → reload vectors after 1.2 s (proven/finding counts) | Explicit refresh |
| Runs list | `run`; terminal/finding/spawned `agent_event`; `finding` → reload after 0.9 s | Explicit refresh |
| Run detail | `agent_event` (matching run) appended live to the Events transcript and agent tabs; structural agent events + `run`/`intent`/`finding`/`evidence`/`graph` trigger a debounced projection refresh; when the Transcript tab is in Conversation mode, `agent_event`/`tool_call`/`tool_result`/`agent`/`run` events also schedule a 350–500 ms debounced transcript refetch for the active agent; `run`/`finding` event handlers do not filter by run when `run_id` is absent | Every 1.7 s while non-terminal: when SSE is down, `GET /api/runs/:id/events?after=<last event id>&limit=500`; projection refresh every second tick or when SSE is down; Conversation mode refetches the active agent's `GET /api/runs/:id/agents/:agent_id/transcript` on each tick while the Transcript tab is visible; stops when terminal. Refresh on tab visible |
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
Events** toggle (`#run-transcript-mode`) in its header and one agent tab per
hub agent (`subnet_agents`).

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
  - The active agent is `local.activeAgent`; if it is `all` (or stale) the
    conversation defaults to the planner agent, else the first agent. In
    Conversation mode the "ALL" tab is omitted; switching to Events selects
    `all` and switching back selects the planner/active agent.
  - If the transcript fetch fails (e.g. sidecar/hub unavailable) the panel
    shows an error with Retry and "Show events"; new live data arriving in an
    unchanged render is skipped via a signature hash, so polling does not
    tear down open cards or jump scroll. `local.transcriptMode` is per-page
    state (not persisted).
- **Events** is the raw event log (`detail.events`, SSE-appended): entity
  rows still render in arrival order, `note`/`completed`/`plan`/`llm_done`
  messages that look like Markdown are rendered with `renderMarkdown`
  (others stay escaped `pre-wrap`), and each event's JSON `data` is available
  in a collapsible `<details>` (truncated to 4 KB). Switching agent tabs
  re-renders from `detail.events`.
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
page event handler, SSE status/ring, feed, shell snapshot, search cache, view
preferences, last vector result. Nothing sensitive is stored.

`localStorage` keys (best-effort, wrapped in try/catch):

- `loophole.theme` — `light` | `dark` (unset → follow `prefers-color-scheme`)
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
- **Re-verified 2026-12-26 (`.env`):** with a local `.env` (`LOOPHOLE_LLM_API_KEY` + model
  `deepseek-flash`), the binary logs `loaded .env`, `/api/health` reports LLM ready with the model,
  and the Settings page shows the base URL/model with the key masked (`********`) and absent from the
  DOM in both themes; zero console/page errors. Alias loading (`DEEPSEEK_API_KEY`/`DEEPSEEK_MODEL`)
  and the missing-`LOOPHOLE_ENV_FILE` warning were also checked.
- Earlier API/fixture/real-end-to-end checks (pages, forms, SSE toasts, triage, graph
  pan/zoom, report preview, settings PUT) still apply: the redesign changed presentation, theme
  tokens, overview markup and copy only.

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
