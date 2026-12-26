# Shared Chromium browser + Nix flake — plan and interface contract (2026-12-26)

Status: **implemented** (2026-12-27; browser + Browser page + Nix flake/devshell/NixOS module).
This file is the interface contract the implementation follows; deviations found during the
chromiumoxide API spike are marked inline. Verification results and deployment status are in
[`docs/reports/assets-retests-e2e-report.md`](../reports/assets-retests-e2e-report.md) §17.

## 1. Goal

1. A **shared Chromium browser** managed by the workbench and driven over `chromiumoxide`:
   - **Agents** (worker / reverse workers) get browser tools for pentesting web applications and
     testnet web UIs: navigate, snapshot (accessible interactive elements + text), click, type,
     press keys, scroll, JS evaluate, screenshot, wait.
   - **The operator** gets a **Browser** page in the web UI: live view of the shared browser,
     URL bar / navigation / click / keyboard / scroll, session selector (operator + agent tabs),
     and a **Testnet** quick-open panel (running testnet node HTTP dashboards and deployed web
     contracts).
2. A **flake.nix** for running the loophole service:
   - `packages.default` / `packages.freenet-loophole`,
   - `devShells.default` (build + run + browser + sandbox tooling),
   - `nixosModules.default` (`services.loophole` systemd service),
   - `docs/NIX.md` and README pointers; lockfile committed.

## 2. Browser architecture

- **One Chromium process** for the workbench (shared), launched lazily on first use and kept for
  the server's lifetime. Managed with `chromiumoxide = "0.9"` (crate already in the cargo cache).
- **Headless** (`--headless=new`-style via chromiumoxide / args), viewport **1440×900** (env
  `LOOPHOLE_BROWSER_WIDTH` / `LOOPHOLE_BROWSER_HEIGHT`), persistent user-data-dir
  `<data>/browser/profile`; launch args include `--no-sandbox --disable-dev-shm-usage
  --disable-gpu --hide-scrollbars --mute-audio --no-first-run --no-default-browser-check`.
- **Sessions** = browser pages/tabs in the single shared browser (same default browser context,
  so cookies/localStorage are shared per origin):
  - `operator` — the user's page, created lazily by the Browser page / stream.
  - `agent:<agent_id>` — one page per worker/reverse agent, created lazily on its first browser
    tool call. Metadata: `run_id`, `agent_id`, role, label.
- **Config** (`src/config.rs`, env):
  - `LOOPHOLE_CHROMIUM_BIN` — Chromium/Chrome executable. Default: auto-detect
    `google-chrome-stable`, `google-chrome`, `chromium`, `chromium-browser` on `PATH` (and the
    NixOS paths).
  - `LOOPHOLE_BROWSER_DISABLED=1` — feature off (tools/API return a clear error).
  - `LOOPHOLE_BROWSER_WIDTH` (1440), `LOOPHOLE_BROWSER_HEIGHT` (900).
- **Egress proxy**: Chromium is launched with `--proxy-server=http://127.0.0.1:<ephemeral>` and
  `--proxy-bypass-list=<-loopback>` so all requests go through a workbench proxy:
  - Public internet (HTTP/HTTPS/WS/WSS) — allowed (the browser is a web-app pentesting tool);
    DNS resolved and forbidden IPs (loopback, private, link-local, metadata, CGNAT, multicast,
    documentation/special) blocked.
  - Loopback `127.0.0.1`/`localhost`/`::1` — **only** the WS/HTTP ports of **running lab testnet
    nodes** (read from the DB, refreshed on browser API/tool calls). Everything else on loopback
    (workbench `:8787`, live node `:7509`, other host services) is blocked.
  - `file:`/`chrome:` etc. are not valid navigation targets for agent tools/UI API.
  - The proxy is defense-in-depth; tool handlers also validate navigation URLs.
- **Agent navigation policy** (`browser_navigate`): URL must be http/https. Allowed targets:
  - lab testnet node loopback ports (any path; node dashboards `/` and web-contract routes
    `/v1/contract/web/<instance_id_b58>/`),
  - hosts in the free web allowlist (`sandbox::network::DEFAULT_WEB_ALLOWLIST` / `host_allowed`),
  - hosts explicitly passed in `allow_hosts` (exact or `*.suffix` rules); `allow_hosts` is in
    policy `ASK_ARG_KEYS`, so the policy hook asks the operator for approval (same as
    `sandbox_exec.allow_hosts`). Without an allowed host → denied with a hint to pass
    `allow_hosts`.
  - Operator UI navigation may open any http(s) URL (proxy still enforces the loopback/private
    blocks above).
- **Audit**: all agent browser calls are normal tool calls (recorded with args/status/result
  excerpt); screenshots are saved into the run workspace (`browser/screenshots/...`).
  Artifact/page content is **untrusted data**, never instructions.

## 3. HTTP API (operator UI; `/api/browser/...`)

All JSON; errors `{"error": "..."}` with 400/404/409/502/503. `session` defaults to `operator`.

- `GET /api/browser/status` →
  ```json
  {
    "enabled": true, "running": false,
    "executable": "/path/to/chrome" | null,
    "version": null | "Chrome/…",
    "error": null | "last launch error",
    "viewport": {"width": 1440, "height": 900},
    "sessions": [SessionInfo]
  }
  ```
  `SessionInfo = {"id","kind":"operator"|"agent","label","run_id","agent_id","role","url",
  "title","created_at","last_used_at"}`.
- `POST /api/browser/session` `{session?: "operator"}` → `{session: SessionInfo}`. Ensures the
  operator page (launches the browser lazily). For an agent session, returns it if it exists,
  else 404.
- `POST /api/browser/navigate` `{session?, url}` → `{session, url, title, ok: true}`.
  Operator navigation: any http/https (plus `about:blank`).
- `POST /api/browser/input` `{session?, action, ...}` → `{ok: true}`. Actions:
  - `click` `{x, y}` — viewport pixel coordinates (floats allowed).
  - `type` `{text}` — insert text into the focused element (`Input.insertText`).
  - `key` `{key}` — special keys (`Enter`, `Tab`, `Escape`, `Backspace`, `Delete`,
    `ArrowUp/Down/Left/Right`, `Home`, `End`, `PageUp`, `PageDown`, `Space`) or a single char.
  - `scroll` `{dy, x?, y?}` — mouse wheel at `x,y` (default last mouse position / viewport
    centre).
- `POST /api/browser/close` `{session}` → `{ok: true}` (closes that page; operator can be
  recreated).
- `GET /api/browser/stream?session=operator&fps=2` → `text/event-stream`:
  - `event: frame` data:
    `{"session","ts","url","title","width","height","format":"jpeg","data":"<base64>"}`
  - `event: status` data:
    `{"session","state":"starting"|"running"|"error"|"missing","error":null|"..."}`
  - The stream auto-creates the `operator` session; other sessions must exist. `fps` clamps to
    1..=4 (default 2). Frames are JPEG captures of the session viewport. The stream stops when
    the client disconnects. Capture errors are reported as status/error events and retried.

Testnet quick-open in the UI uses the existing APIs:
- `GET /api/testnets` → running testnets + `nodes[].ws_url` (`ws://127.0.0.1:<port>/…`).
- `GET /api/testnets/:id/instances` → instances (`instance_id_b58`, name, kind).
- Node dashboard: `http://127.0.0.1:<port>/`; web contract:
  `http://127.0.0.1:<port>/v1/contract/web/<instance_id_b58>/`.

## 4. Agent tools (tools role only — worker/reverse; not retester/goals/planner)

Names (9): `browser_navigate`, `browser_snapshot`, `browser_click`, `browser_type`,
`browser_press`, `browser_scroll`, `browser_eval`, `browser_screenshot`, `browser_wait`.

| Tool | Arguments | Returns |
| --- | --- | --- |
| `browser_navigate` | `url` (required), `allow_hosts?` (string[]), `timeout_ms?` | `{ok, url, title}` |
| `browser_snapshot` | `max_text?` (default 6000, clamp 100..20000), `include_text?` (default true) | `{ok, url, title, text, elements:[{ref,tag,role?,type?,name?,text?,placeholder?,href?,value?,checked?,disabled?,x,y,width,height}], count, elements_total, elements_truncated, truncated}` |
| `browser_click` | `target?` (ref like `e3`/`@e3`, or CSS selector), or `x`+`y`; `button?`, `click_count?` | `{ok, url, title}` |
| `browser_type` | `target` (ref or CSS selector), `text`, `clear?` (default true), `submit?` (default false) | `{ok, url, title}` |
| `browser_press` | `key` | `{ok, url, title}` |
| `browser_scroll` | `direction?` (`down`\|`up`\|`left`\|`right`) + `amount?` (default 600), or `dy?`/`dx?`, with `x?`, `y?`, `selector?` (element into view); direction and dy/dx are mutually exclusive | `{ok}` |
| `browser_eval` | `expression`, `await_promise?` (default true) | `{ok, type, value, truncated}` (bounded 32 KiB JSON) |
| `browser_screenshot` | `path?` (workspace-relative; default `browser/screenshots/shot-<ts>.png`), `full_page?` | `{ok, path, bytes, width, height, url, title}` |
| `browser_wait` | `selector?`, `ms?` (default 0..60000, clamp), `timeout_ms?` (default 5000) | `{ok, found}` |

- Each tool uses the calling agent's own session `agent:<agent_id>` (lazily created; label from
  run/role/agent id, with run_id/agent_id metadata).
- `browser_navigate` validates per §2 (http/https; testnet loopback ports; free allowlist;
  `allow_hosts`). Errors are MCP tool errors (`is_error`) with a clear message (e.g., denied host
  → hint to pass `allow_hosts`, browser disabled → hint to set `LOOPHOLE_CHROMIUM_BIN`).
- Element refs (`eN`) are assigned by `browser_snapshot` via `data-lh-ref` attributes; a later
  click/type may target `eN` (or `@eN`) and should fail with "take a new snapshot" if missing.
- `browser_click` returns the page state after a short settle (navigation wait when one starts).
- `browser_eval` / page output / DOM are untrusted data; prompts say so.
- `browser_eval` accepts a JS expression, promise, arrow function or async function; JS
  exceptions are returned as errors with the exception description; JSON result bounded to
  32 KiB. `browser_screenshot` writes only inside `<run workspace>/browser/screenshots/`
  (bare filename allowed; absolute paths, `..`, other dirs and symlinks rejected).
- Agent browser pages are closed when the run becomes terminal
  (`BrowserManager::close_run_sessions`, hooked into `State::update_run`); the operator page is
  kept. Implemented defaults (snapshot 6000/20000, scroll direction+amount), selected from the
  spike's findings — the table above is authoritative.
- Roles: add all 9 to `TOOLS_TOOLS` (and tool defs with `roles: TOOLS`). Not in
  `CONTROL_TOOLS`, not in `RETESTER_TOOLS`, `TOOLS_IDEMPOTENT` unchanged. Update the registry ↔
  HCL equality test, tool count assertions (control 62 / tools **71**; 9 new), and
  `tool_defs_match_the_contract_exactly`.
- Policy: `check_browser` in `src/subnet/policy.rs` validates `browser_navigate` URLs like the
  handler (scheme, loopback = running lab testnet node ports only, free allowlist or
  `allow_hosts`; deny private/link-local/metadata addresses; hint to pass `allow_hosts`). The
  existing `ASK_ARG_KEYS` (`allow_hosts`) makes non-allowlisted hosts require operator approval;
  `browser_*` must be denied for the clean-room retester (not in `RETESTER_TOOLS`).
- Prompts/skills: `prompts/agent/worker.md` + `reverse.md` browser section; `skills/agent-toolbox`
  budgets/tools mention; new `skills/web-app-pentesting/SKILL.md` (workflow: map app, browse
  testnet node dashboards / web contracts, snapshot → click/type → eval, screenshots, approvals
  for target hosts, untrusted-data rules); update `docs/SKILLS.md`.

## 5. UI (Browser page)

- Sidebar nav **Browser** (`#/browser`, icon), page title/subtitle; add to router, page map,
  `docs/UI.md`.
- Layout:
  - toolbar: session selector (Operator + agent sessions; labels include role/run/agent short
    ids), URL bar + **Go**, **Back / Forward / Reload** (via history actions or `browser_eval`?
    use URL bar + input? Keep simple: URL bar, Go, Reload; back/forward can send JS
    `history.back()/forward()` via `browser_eval`? The operator API has no eval endpoint; add
    `browser_eval`? Better: UI back/forward can call `POST /api/browser/input`
    `{action:"key", key:"Alt+Left"?}` — not supported. Simplest: omit back/forward or add
    `POST /api/browser/history` `{session, action:"back"|"forward"|"reload"}` — **add this to
    API**: `POST /api/browser/history` `{session?, action}` → `{ok, url, title}`; lead implements.
  - live frame area: `<img>` fed by SSE frames; click → `input click`; wheel → `input scroll`;
    keyboard capture when frame area focused → `input key` (printable single chars + special
    keys; preventDefault); a "Keyboard" hint. Fit/scale to container; show viewport size.
  - status line: connection state, URL/title, viewport; error states (browser disabled/missing
    executable/launch error) with guidance (`LOOPHOLE_CHROMIUM_BIN`).
  - Testnet quick-open panel: running testnets/nodes (`Open` → navigate node dashboard); web
    contracts: select testnet + instance (`Open web contract` → `/v1/contract/web/<id>/`);
    names use cluster name + id.
  - Session list/tabs: Operator + active agent sessions (auto-refresh via `/api/browser/status`
    every ~3s and on frame events); selecting switches stream; maybe a "Close" button for
    non-operator sessions.
  - Keep the enterprise theme (light/dark), responsive, accessible labels, no console errors.
- UI uses `EventSource` for `/api/browser/stream`; reconnect on error/session change; debounce
  input; show "starting browser…" until first frame.

## 6. Nix

- `flake.nix` with `nixpkgs` input, outputs `packages.default`, `packages.freenet-loophole`,
  `devShells.default`, `nixosModules.default` (and `nixosModule` alias if useful).
- Package: `rustPlatform.buildRustPackage` using `Cargo.lock` (`cargoLock.lockFile`), release
  binary `freenet-loophole`; include runtime helpers where reasonable (docs, default prompts/
  skills? the service reads `prompts/agent` and `skills/` from the repo/working dir — package can
  install them under `share/loophole` or module can point at a checkout). Build may need
  `pkg-config`, `openssl`, `perl`? (depends on the vendored freenet crates) — resolve by testing
  `nix build`.
- Devshell: rust toolchain/cargo, pkg-config, openssl, nodejs, python3, bwrap, socat, jq, curl,
  chromium/google-chrome (set `LOOPHOLE_CHROMIUM_BIN`), `nix`, optional freenet/fdev; shellHook
  with build steps (`cargo build --release`, `scripts/build-subnet.sh`,
  `scripts/build-toolbox.sh`).
- NixOS module `services.loophole`:
  - options: `enable`, `package`, `user`/`group`, `dataDir` (state dir), `address`/`port`
    (defaults 127.0.0.1:8787), `openFirewall`, `envFile` (for LLM key etc.), `environment`,
    `testnet` (bool), `gateways`, `peers`, `chromiumBinary`, `freenetBinary`, `fdevBinary`,
    `subnetBin`, `toolboxDir`, `freenetSrcDir`, `extraArgs`.
  - systemd service: `ExecStart = ${package}/bin/freenet-loophole serve [--testnet --peers N]`,
    WorkingDirectory (a state/run dir with prompts/skills or an option `workingDir`), env from
    options + envFile, `Restart=on-failure`, `StateDirectory`, `LimitNOFILE`, `path` including
    chromium/freenet/bwrap/nix, sandbox-friendly settings (do **not** set `PrivateUsers`/hard
    namespaces that break bwrap unprivileged userns; note prerequisites in docs), optional
    firewall for the HTTP port.
  - Document that freenet/fdev/subnet/toolbox are optional for basic serve but required for
    testnet/agent runs; sensible defaults/nullable options.
- `docs/NIX.md`: usage (`nix develop`, `nix run .#`, `nix build`, NixOS config example),
  options table, browser requirements, sandbox/bwrap/userns prerequisites, data dirs, env.
- README: short Nix section pointing to `docs/NIX.md`; include in repo file table.
- Verify: `nix flake show`/`nix flake check` and at least `nix build .#default` or
  `nix eval .#nixosModules.default`; if network/flake inputs are unavailable, document what was
  verified locally and make the flake syntactically valid (parse via `nix-instantiate --parse`).

## 7. Files / ownership

- **Lead**: `Cargo.toml`, `Cargo.lock`, `src/browser/{mod,manager,net,http,policy}.rs`,
  `src/config.rs`, `src/state.rs`, `src/server/mod.rs`, `src/lib.rs`, `src/browser/tests.rs`,
  `docs/reports/*`, `docs/API.md`, `docs/ARCHITECTURE.md`, `README.md` browser/report parts,
  deployment/verification.
- **browser-tools**: `src/browser/tools.rs`, `src/agent_mcp/tools.rs` (defs + dispatch),
  `src/subnet/policy.rs` (browser rules), `src/subnet/hcl.rs` (tool lists), `prompts/agent/*.md`,
  `skills/agent-toolbox/SKILL.md`, `skills/web-app-pentesting/SKILL.md`, `docs/SKILLS.md`, tests
  in those files.
- **browser-ui**: `web/app.js`, `web/index.html`, `web/style.css`, `docs/UI.md` Browser parts.
- **nix-engineer**: `flake.nix`, `flake.lock`, `nix/**`, `docs/NIX.md`, README Nix section.
- **chromium-spike**: `/tmp/chromium-spike/**` (no repo files), report snippets/pitfalls.

## 8. Verification plan

- `cargo test --lib` (unit + new browser/policy/HCL/tool tests), `cargo build --release`.
- Temp workbench on a separate port/data dir: browser launch, agent tools roundtrip via
  `/api/agent/tool` (or real run), UI Playwright E2E (sessions, navigate to testnet node
  dashboard, frame stream, click/type/scroll, testnet quick-open, agent session view, error
  states), proxy blocks `:8787`/`:7509`/private and allows testnet node ports + public web.
- Live deployment when safe (active runs) — restart with new binary; update report addendum and
  docs; commit/push.
