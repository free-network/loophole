# freenet-loophole

[![CI](https://github.com/free-network/loophole/actions/workflows/ci.yml/badge.svg)](https://github.com/free-network/loophole/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Freenet security workbench — test network, exploit vectors, evidence-backed findings.**

`freenet-loophole` boots an isolated multi-node Freenet test network, imports real Calliope and
Radica contracts, executes an evidence-bound attack catalog against the real WASM on those
nodes, and drives the whole thing through an ARTeX-style agent pipeline (planner → intents →
workers → facts → findings) built in Rust with subagent-net's event-sourced agent model.
Every claim links to the request, response and before/after state that prove it.

```
                 ┌────────────────────────── browser ───────────────────────────┐
                 │  dashboard · testnet · contracts · attack lab · runs · graph │
                 │  findings · evidence · skills · reports · settings           │
                 └───────────────▲─────────────────────┬────────────────────────┘
                                 │ REST + SSE + MCP    │
┌────────────────────────────────┴─────────────────────▼────────────────────────┐
│  freenet-loophole (single Rust binary, Axum, SQLite, embedded SPA)            │
│  planner (deterministic | OpenAI-compatible) → intents → workers              │
│  vector registry + oracles → evidence CAS → findings → reports                │
│  freenet-test-network (1 gateway + N peers) + WS node clients                 │
└──────────────────────────────┬────────────────────────────────────────────────┘
                               │ loopback
                 ┌─────────────▼─────────────┐
                 │ freenet 1.0.0 test peers  │  real Calliope/Radica WASM
                 └───────────────────────────┘
```

## Quick start

Requirements: Linux, Rust stable (1.85+), `pkg-config` and OpenSSL headers (`libssl-dev` on
Debian/Ubuntu), `freenet` 1.0.0 on `PATH` (or `FREENET_BIN`). **Node.js 22+** (with
`--experimental-strip-types`) is required for the three Radica client-fold vectors (FDA-R-07/08/09)
and optional for the R-01 JavaScript handles cross-check; the other vectors and the UI run without
Node. This repository includes the real Calliope/Radica WASM/state fixtures and the pinned
vulnerable Radica client snapshot under `assets/`; it does **not** need the public Freenet network.

```bash
git clone https://github.com/free-network/loophole.git
cd loophole
cargo build --release
./target/release/freenet-loophole init          # presets + catalog (no findings)
./target/release/freenet-loophole demo          # start testnet, run all 21 vectors, write report
./target/release/freenet-loophole serve --testnet   # live UI at http://127.0.0.1:8787
# optional: import the historical 2026-12-26 audit snapshot (12 research findings)
./target/release/freenet-loophole archive import
```

**Autonomous agent runs** additionally need the subagent-net runtime, the Nix toolbox (bwrap +
pinned tool rootfs), and the latest Freenet source reference:

```bash
./scripts/fetch-freenet-source.sh          # latest freenet-core source -> data/freenet-source (ro at /freenet-src)
./scripts/build-toolbox.sh                 # Nix FHS toolbox -> nix/toolbox/result (needs nix + bwrap)
./scripts/build-subnet.sh                  # vendored subagent-net `subnet` binary -> target/subnet
./target/release/freenet-loophole sandbox check   # doctor: bwrap, toolbox, network policy, Freenet source, relay/egress
./target/release/freenet-loophole run start "audit the deployed contracts" --mode autonomous --testnet demo
# optional: bound each worker to half of the planner's remaining tree budget (default: unbounded)
./target/release/freenet-loophole run start "audit the deployed contracts" --mode autonomous --testnet demo --worker-budget-unbounded false
./target/release/freenet-loophole run get <run_id>  # goals, agents, tool calls, approvals
./target/release/freenet-loophole tools             # agent tool catalog per role
./target/release/freenet-loophole settings set agent_planner_token_budget unlimited
./target/release/freenet-loophole settings set agent_worker_token_budget 600000
./target/release/freenet-loophole subnet status     # sidecar, cluster hash, active runs
./target/release/freenet-loophole subnet restart    # apply changed LLM/budget settings now
```

A DeepSeek/OpenAI-compatible LLM key is required for autonomous runs. Autonomous runs default to
network profile **`lab+web`**: the testnet relay plus a **free allowlisted web egress** (GitHub,
nix cache/channels, PyPI, npm, crates.io) — no approval needed for allowlisted access; host
loopback (`:8787`, `:7509`) and direct internet are blocked. Approvals are reserved for allowlist
expansion, `direct` egress and scope/budget changes. The **latest Freenet source** is mounted
read-only at `/freenet-src` and discoverable through the `get_freenet_source_path` tool (both
`control` and `tools` roles). See [`docs/plans/autonomous-agent-runs.md`](docs/plans/autonomous-agent-runs.md)
and the [`agent-toolbox`](skills/agent-toolbox/SKILL.md) skill.

One-command demo + live UI:

```bash
./target/release/freenet-loophole demo --serve --no-report
# in another terminal: ./target/release/freenet-loophole run start "audit all contracts" --testnet demo
```

### Configuration and `.env`

Copy [`.env.example`](.env.example) to `.env` (gitignored — never commit real keys) and fill in the
optional LLM credentials:

```bash
cp .env.example .env
# .env
LOOPHOLE_LLM_BASE_URL=https://api.deepseek.com/v1   # OpenAI-compatible endpoint (default)
LOOPHOLE_LLM_API_KEY=sk-...                         # or DEEPSEEK_API_KEY / OPENAI_API_KEY
LOOPHOLE_LLM_MODEL=deepseek-flash                   # or DEEPSEEK_MODEL (default deepseek-chat)
```

The binary loads `.env` at startup from the working directory — falling back to the repository root,
or an explicit `LOOPHOLE_ENV_FILE=/path/.env` — **before** CLI options and configuration are read, so
`LOOPHOLE_ADDR`, `LOOPHOLE_DATA_DIR`, `LOOPHOLE_PEERS`, `RUST_LOG`, etc. can live there too. Variables
already set in the process environment are never overwritten. Browser settings
(`LOOPHOLE_CHROMIUM_BIN`, `LOOPHOLE_BROWSER_DISABLED`, `LOOPHOLE_BROWSER_WIDTH/HEIGHT`) live in
the same environment; see `.env.example`. Keys are never logged or emitted in
events; `GET /api/settings` returns them masked. Without a key the planner stays deterministic; with a
key, `planner=llm` / `auto` (or the Settings page) can use the LLM. Settings saved in the UI/API
persist as SQLite overrides and take precedence over environment defaults.

### Nix (flake: devshell + NixOS module)

[`flake.nix`](flake.nix) provides a release package, a `nix develop` shell and a NixOS module
(`services.loophole`) for running the workbench as a systemd service. The flake packages the Rust
binary, the embedded web UI, `assets/`, `skills/` and `prompts/agent`, the vendored `subnet`
sidecar, hash-pinned `freenet`/`fdev` 1.0.0 release binaries, the Nix FHS toolbox (built from those
binaries) and the **Nix-built Docker image** (`dockerTools`). The Freenet source reference and the
LLM key remain runtime inputs (module options / env / `/data`).

```bash
nix develop                                  # Rust/OpenSSL, Node.js, Python, bwrap, Chromium, Nix; cargo build --release
nix build .#default                          # -> result/bin/freenet-loophole (wrapped: assets/skills/prompts + Chromium defaults)
nix run .# -- serve --testnet --peers 2      # run from the Nix store (state under ~/.local/share/loophole unless overridden)
nix build .#subnet                           # optional vendored subagent-net sidecar (autonomous runs)
nix build .#toolbox                          # Nix FHS toolbox (built with pinned freenet/fdev)
nix build .#dockerImage                      # Nix-built Docker image archive (Chromium + toolbox + subnet + freenet/fdev)
nix flake check                              # checks: freenet-loophole, docker-image, docker-sandbox (NixOS test)
```

The NixOS module options, example configuration, Chromium/browser requirements, `freenet`/`fdev`/
toolbox/sidecar paths, sandbox (bwrap/unprivileged userns) prerequisites, data directories and
troubleshooting are documented in [`docs/NIX.md`](docs/NIX.md).

### Docker image (Nix-built, published from GitHub Actions)

The container image is built **entirely by Nix** with nixpkgs `dockerTools` (`nix/docker-image.nix`;
there is no `Dockerfile`). It bundles the workbench, Chromium, the `subnet` sidecar, pinned
`freenet`/`fdev` and the Nix FHS toolbox, so full autonomous sandbox runs work. GitHub Actions
(`.github/workflows/docker.yml`) builds `linux/amd64` + `linux/arm64` images and publishes a
multi-arch manifest to `ghcr.io/free-network/loophole` (`latest` and `main` from `main`, `X.Y.Z`
from `v*` tags, `sha-<short>` for every pushed commit; PRs build only). Agent `nix` is disabled in
the image (`LOOPHOLE_ALLOW_AGENT_NIX=0`): it has no Nix daemon/store DB and normal sandboxes do
not mount `/proc`.

```bash
nix build .#dockerImage && docker load -i result     # -> freenet-loophole:latest
docker run -d --name loophole -p 8787:8787 -v loophole-data:/data \
  --security-opt seccomp="$PWD/seccomp/loophole-bwrap.json" \
  freenet-loophole:latest
```

The `seccomp` flag (and `apparmor=unconfined` on AppArmor hosts) is required for bubblewrap to
create the agent sandbox inside Docker; see [`seccomp/README.md`](seccomp/README.md) and
[`CAPROVER.md`](CAPROVER.md). Because normal sandboxes do not mount `/proc`, the profile alone is
enough — no `systempaths=unconfined` — so Docker Swarm/CapRover can run the sandbox via its seccomp
Service Update Override (see `seccomp/README.md` §5). The NixOS test
`nix build .#checks.x86_64-linux.docker-sandbox` loads the image into a VM with Docker, runs it
with the seccomp profile and a mock LLM, and verifies a full autonomous run calls
`tools.sandbox_exec` (bwrap + toolbox) successfully.

### Shared Chromium browser (agents + in-app Browser page)

One headless Chromium process (`chromiumoxide` 0.9; auto-detected or `LOOPHOLE_CHROMIUM_BIN`) is
shared by the workbench: the operator gets a **Browser** page and each worker/reverse agent gets
its own page (`agent:<agent_id>`) in the same browser profile.

```bash
# optional: point at a specific Chrome/Chromium (otherwise google-chrome-stable/google-chrome/chromium is auto-detected)
LOOPHOLE_CHROMIUM_BIN=/run/current-system/sw/bin/google-chrome-stable
# optional: disable the feature or change the 1440x900 viewport
LOOPHOLE_BROWSER_DISABLED=0 LOOPHOLE_BROWSER_WIDTH=1440 LOOPHOLE_BROWSER_HEIGHT=900
```

- **Operator Browser page (`#/browser`).** Live JPEG view streamed over SSE
  (`GET /api/browser/stream`), URL bar + back/forward/reload, click / scroll / keyboard forwarding
  to the remote page, a session selector to mirror or take over any agent page, and a **Testnet
  quick-open** panel listing running testnet node dashboards (`http://127.0.0.1:<node port>/`) and
  deployed web contracts (`/v1/contract/web/<instance_id_b58>/`). Refreshable by the operator; a
  real Calliope web contract renders inside the app.
- **Agent browser tools** (tools role only — worker/reverse; never goals/planner/retester; 9 new
  tools, counts **63 control / 72 tools**): `browser_navigate`, `browser_snapshot` (visible text +
  `eN` element refs, max 150), `browser_click`, `browser_type`, `browser_press`, `browser_scroll`,
  `browser_eval` (expression/promise/arrow/async; 32 KiB JSON bound), `browser_screenshot` (PNG
  under `<run workspace>/browser/screenshots/`) and `browser_wait`, plus the
  `skills/web-app-pentesting` playbook. Page text/DOM/eval output is untrusted data; every call is
  an audited tool call and page content can't execute host actions.
- **Egress policy (enforced by a local proxy, not the model).** Chromium is launched with
  `--proxy-server=http://127.0.0.1:<port>` + `--proxy-bypass-list=<-loopback>` so **all** traffic —
  including loopback HTTP and WebSockets — passes through the workbench proxy. Allowed: public web
  (target must resolve to a public address) and loopback **only** on running lab testnet node
  ports. Blocked: the workbench (`:8787`), the live node (`:7509`), other loopback ports and
  private/link-local/CGNAT/metadata addresses. Agents may open free-allowlist hosts (e.g.
  `github.com`) or request `allow_hosts` (operator approval via the policy hook); everything else
  is denied with a hint. `:8787`/`:7509`/private targets can never be approved.
- **Config/API/docs:** `.env.example` (browser variables), `docs/API.md` (`/api/browser/*` +
  browser tools), `docs/UI.md` (Browser page), `docs/ARCHITECTURE.md` §2.3–2.4, and the full
  interface contract in [`docs/plans/browser-and-nix.md`](docs/plans/browser-and-nix.md). Read
  `docs/NIX.md` for Chromium packaging in the flake/devshell/NixOS module.

### Screenshots

The UI ships with **light and dark themes** — it follows the OS preference until you toggle it
from the top bar (persisted under `loophole.theme`).

| Overview — dark | Overview — light |
| --- | --- |
| ![Overview dark](docs/screenshots/dashboard.png) | ![Overview light](docs/screenshots/dashboard-light.png) |

| Findings — dark | Findings — light |
| --- | --- |
| ![Findings dark](docs/screenshots/findings.png) | ![Findings light](docs/screenshots/findings-light.png) |

| Agent run (live evidence) | Attack lab |
| --- | --- |
| ![Run](docs/screenshots/run.png) | ![Attack lab](docs/screenshots/attack-lab.png) |

| Autonomous run — Overview tab (goal tree, agent tree, approvals) | Autonomous run — Tool calls & workspace tabs |
| --- | --- |
| ![Autonomous overview](docs/screenshots/run-autonomous-overview.png) | ![Autonomous tools](docs/screenshots/run-autonomous-tools.png) |

A completed live run (real testnet + DeepSeek) is published as
[`docs/reports/autonomous-e2e-report.md`](docs/reports/autonomous-e2e-report.md) (workbench report with
goals/proofs, agent tree, tool-call appendix, approvals, reproducibility) and
[`docs/reports/autonomous-e2e-agent-report.md`](docs/reports/autonomous-e2e-agent-report.md) (report
written by the run's own worker agents into `/workspace/report`).

| Test network | Graph explorer |
| --- | --- |
| ![Testnet](docs/screenshots/testnet.png) | ![Graph](docs/screenshots/graph.png) |

| Readable run transcript (Markdown + collapsed tool calls) | Contract assets |
| --- | --- |
| ![Run transcript](docs/screenshots/run-transcript.png) | ![Assets](docs/screenshots/assets.png) |

| Finding retests (clean-room + fix) |
| --- |
| ![Finding retests](docs/screenshots/finding-retests.png) |

A full demo report is checked in at [docs/reports/demo-report.md](docs/reports/demo-report.md)
(21/21 executable vectors, generated by the run shown above).

> **Build note.** On Debian/Ubuntu install `pkg-config` and `libssl-dev` (libssh2, pulled in by
> `freenet-test-network`, links OpenSSL). Host-specific build settings are **not** committed:
> `.cargo/config.toml` is git-ignored. If OpenSSL lives outside the default search path (e.g.
> Nix), copy `.cargo/config.example.toml` to `.cargo/config.toml` and uncomment the paths. CI
> builds against system OpenSSL.

Data lives in `./data/` by default (`--data-dir` / `LOOPHOLE_DATA_DIR`):

```
data/loophole.db       SQLite: artifacts, instances, testnets, runs, intents, agents, events,
                       findings, evidence metadata, graph, settings, reports
data/artifacts/        imported WASM modules
data/states/           default states + persisted testnet instance-state snapshots
data/testnets/         testnet node run roots (fresh per start/restart/resize)
data/evidence/         content-addressed blobs (blake3)
data/reports/          generated markdown / JSON / CSV reports
data/contract-assets/  asset version bytes (<asset>/<version>/contract.wasm, state.bin)
data/crate-cache/      crates.io sources fetched by fetch_crate_source (mounted ro as /crate-src)
```

## What it does

- **Multi-node test network.** `freenet-test-network` starts a loopback gateway + N peers.
  Contracts are imported on **every** node with a real `Put` and verified with `Get`; the node
  cards show WS URLs, ports, data dirs, hosted instances and logs. Testnet records and their
  imported instances **persist across workbench restarts**: running testnets are re-provisioned
  automatically on boot from persisted instance-state snapshots (saved on graceful shutdown,
  stop, resize, restart, import and `manual_update`), and `serve --testnet` reuses/restarts a persisted `primary`
  instead of creating duplicates. Testnet names are **unique** (trimmed, case-insensitive;
  explicit duplicates are rejected with `409`, omitted names get `lab-<6hex>`). A testnet can be
  **stopped** (`POST /api/testnets/:id/stop`, keeping the record and state), **restarted**
  (`POST /api/testnets/:id/restart`, `testnet restart`, or the **Restart** button: old nodes
  stopped, fresh topology, instances re-materialized with live/snapshot state, same id/name),
  **removed** (hard delete) or **resized after creation** (`PATCH /api/testnets/:id`,
  `testnet resize`, or the **Resize** button): the old nodes are stopped, a fresh topology starts
  with the requested gateways/peers, and imported instances are re-materialized with the state
  captured from the old nodes.
- **Real-WASM attack catalog.** 30 vectors (21 executable in this build) across backdating, stale state, signature spoofing,
  order execution, authorization, availability, host trust and negative controls. Attacks run
  against real contracts on real nodes and against the pinned vulnerable Radica client snapshot —
  not mocks. The remaining catalog entries are host advisories and preconditions/skills kept for
  operators to extend the engine.
- **Findings are outputs, not seeds.** A fresh data directory starts with **no findings and no
  evidence**; findings are created only when an executable vector's oracle passes on captured
  evidence. The historical audit snapshot is opt-in via `freenet-loophole archive import`.
- **Agent pipeline.** An event-sourced planner/worker loop modelled on subagent-net
  (`apply(event) → effects`, replayable agent logs) and ARTeX (goal → intent → worker → fact →
  finding, dual asset/exploration graph, budgets, pause/resume/cancel/fork). The deterministic
  planner works with **no LLM key**; an OpenAI-compatible model can plan and narrate, but only
  vector oracles can certify a finding.
- **Evidence-bound findings.** Every finding carries the exact request/response, before/after
  states, hashes, node and testnet, plus root cause, steps and remediation. Negative controls
  and disproven leads are recorded instead of hidden. Findings export as standalone Markdown
  (the **Export MD** / **MD** action on a finding or its list row/card); multi-select on
  `#/findings` and **Export ZIP of MD** downloads one `.md` per selected finding in a single
  ZIP. A single export embeds the same finding-details block as reports plus its source
  run/target, methodology and limitations.
- **Shared code artifacts.** A workbench-wide, persistent library for sharing code between
  workers, runs and sessions — decompiled contracts, reusable source, PoCs, scripts, patches
  and notes. Each artifact is a named multi-file bundle (text/code + optional small binaries)
  with optional language/kind/tags, an optional contract-asset + version link and finding
  link, and run/agent/role provenance. Revisions are **immutable**: adding a version applies
  file upserts/removals on top of a base version; history, files, hashes and provenance are
  browsable. Content is stored content-addressed under `<data>/code-artifacts/` and survives
  restarts/backups. Agents discover the library via `run_context.code_artifacts`, and use
  `artifact_list`/`artifact_get`/`artifact_materialize` to inspect or copy a version into
  `/workspace`, and `artifact_create`/`artifact_version_add`/`artifact_update` to publish and
  curate (including `workspace_path` uploads straight from `/workspace`). Clean-room retesters
  are excluded from the library. The **Code artifacts** page browses/searches artifacts, shows
  the file tree and a bounded line-numbered viewer, edits text files as new versions, manages
  metadata/links, downloads a version ZIP and deletes artifacts; asset and finding detail pages
  list linked artifacts. HTTP: `GET/POST /api/code-artifacts`, `GET/PATCH/DELETE
  /api/code-artifacts/:id`, `POST /api/code-artifacts/:id/versions`, version ZIP/raw file routes.
- **Shared Chromium browser.** A workbench-managed headless Chromium (chromiumoxide) gives
  worker/reverse agents web-application pentesting tools (`browser_navigate`, `browser_snapshot`,
  `browser_click`, `browser_type`, `browser_press`, `browser_scroll`, `browser_eval`,
  `browser_screenshot`, `browser_wait`; each agent gets its own page, screenshots land in the run
  workspace) and gives the operator an in-app **Browser** page that live-streams the shared
  browser, forwards click/scroll/keyboard input, mirrors agent pages and quick-opens running
  testnet node dashboards and deployed web contracts. All browser traffic — including loopback
  HTTP/WebSocket — is forced through a workbench egress proxy: public web plus running lab
  testnet node ports only; the workbench, live node, other loopback ports and private/metadata
  addresses are blocked; agent navigation is validated by the policy hook and handler.
- **Web UI.** Dense, monospace-first console with flat enterprise styling, light and dark
  themes (top-bar toggle, persisted), live SSE, run timeline, transcripts, attack lab, findings
  browser (with multi-select Markdown/ZIP export), code-artifact library, evidence viewer, SVG
  graph, skills browser, report export and the shared **Browser** page (`#/browser`). The overview replaces the old hero with a status
  strip, KPIs, a static coverage radar and data tables.
- **Skills.** 25 `SKILL.md` playbooks (ARTeX-compatible frontmatter) loaded by the agent
  pipeline and readable in the UI. They cover each attack, the testnet harness, state
  engineering, evidence quality, reporting, MCP/API usage and the pipeline itself.
- **Interfaces.** REST + SSE, a minimal Streamable-HTTP MCP endpoint, and a CLI that serves the
  app, runs the demo, or drives a running server.

## Findings at a glance

The full evidence-backed write-up is in [docs/FINDINGS.md](docs/FINDINGS.md); host advisories are
in [docs/ADVISORIES.md](docs/ADVISORIES.md); per-target deep dives and raw probe output are under
`research/`. **21 findings** are produced live by executable vectors (15 attack findings + 6
control/info findings); the 9 host items (`FDA-H-01..H-09`) are versioned advisories, not findings,
and are not loaded into the database by default.

| Code | Severity | Vector class | Target | Finding |
| --- | --- | --- | --- | --- |
| FDA-C-01 | High | Authorization / deletion | `calliope_thread` | Unauthenticated 300-post delta at `seq=max+256` evicts all existing posts via the cap. |
| FDA-C-02 | Critical | Availability | `calliope_board` | 150 unauthenticated threads at `bump=2^40` wipe real threads, clear real tombstones/pins and freeze the board. |
| FDA-C-03 | Medium | Signature spoofing | `calliope_board` / `calliope_thread` | `validate_state` ignores removal/pin signatures; fresh PUT can seed forged tombstones. |
| FDA-C-04 | High | Order execution | `calliope_board` | Equal-bump metadata merge is order-dependent; identical summaries + empty delta hide the split. |
| FDA-C-06 | High | Authorization | `calliope_board` | Unauthenticated metadata hijack; `bump=2^40` + `replies=u32::MAX` pins a thread permanently. |
| FDA-C-07 | Low | Order execution | `calliope_thread` | Fresh-install seq=2^32 freeze (first-PUT only). |
| FDA-R-01 | High | Backdating | `radica_log` + handles oracle | Four oracle bypasses: bootstrap ts=1, in-window backdate, equal-ts key grind, stale-tie key grind. |
| FDA-R-02 | High | Stale state | `radica_log` | Future-dated first PUT is retained while updates drop it → replica divergence. |
| FDA-R-03 | High | Availability | `radica_log` | 10k free legacy entries fill a shared log (3.6 MB); claims/attestations fail `log is full`. |
| FDA-R-04 | — | Control | `radica_feed` | Disproven: legacy profile `enc_pub` is signed by deployed `profile/v3`; old v2 records rejected. |
| FDA-R-05 | Medium | PoW bypass + replay | `radica_feed` | Legacy `v=None` comments/likes skip the 12-bit PoW; legacy comment signatures omit the feed owner → cross-feed replay (node-confirmed). |
| FDA-R-06 | High | Authorization / availability | `radica_log` | DM/room logs accept non-participants; DM `owner=None`; 10k cap lets one entry evict a victim's message. |
| FDA-R-07 | Critical | Authorization / client fold | Radica rooms | Attacker room descriptor becomes creator; victim adopts attacker's room key and encrypts future messages to them (executable vector, real vendored client modules + node). |
| FDA-R-08 | Low | Trust boundary | Radica handles fold | `foldHandles` trusts attestation fields without verifying; shipped callers verify first (executable vector, real foldHandles + forged attestation). |
| FDA-R-09 | Low | Client integrity | Radica inbox | `chat_delete`/`chat_burn` honors any author (executable vector; exact handler branch, handler-level reproduction). |
| FDA-N-01..N-03, R-04 | Info | Controls | — | Disproven leads: thread State-replacement, board pin replay, seq=2^32 via update, Radica profile enc_pub. |
| FDA-N-04, N-05 | Info | Controls | — | Negative controls pass: blob immutability, web signature/version monotonicity. |

**Host advisories** (`FDA-H-01..H-09`): first-install trust asymmetry, `StateAndDelta` delta drop,
update coalescing, dedup/anti-entropy assumptions, unvalidated related state,
`__frnt__update_validates`, init-queue ACK-before-apply, cross-node full-state forwarding and the
web-container boundary. They are code-audit results for Freenet host 1.0.0, documented in
[docs/ADVISORIES.md](docs/ADVISORIES.md) with source references and a revalidation checklist; they
are **not** seeded as findings and have no executable target in the workbench.

Exact proof status, evidence hashes and reproduction commands live in `docs/FINDINGS.md`,
`docs/ADVISORIES.md` and `research/*/FINDINGS.md`. The demo run creates the attack and control
findings from live evidence on the testnet against pinned vulnerable snapshots; a fresh data
directory contains zero findings and zero evidence. The 2026-12-26 audit snapshot (12 research
entries, including the host advisories) is an explicit, labelled archive import only:
`freenet-loophole archive import` (marker `audit_archive_v1`; source `audit-archive`).

## The attack catalog

Vector IDs, codes and skills live in `src/vectors.rs`; each **implemented** vector (21) is
runnable from the UI Attack Lab, the API (`POST /api/vectors/:id/run`), the CLI
(`freenet-loophole vector run <id>`) or a run. The remaining catalog entries are host advisories
and vector definitions whose preconditions/skills are kept for future implementations; the three
Radica client-fold vectors use the pinned vulnerable client modules under `assets/radica-client/`.

| Class | Vectors |
| --- | --- |
| Authorization / deletion | `calliope.thread-cap-eviction`, `calliope.board-metadata-spoof`, `radica.log-dm-acl`, `radica.room-takeover`, `radica.chat-delete-local` |
| Availability | `calliope.board-cap-freeze`, `radica.log-shared-fill` |
| Signature spoofing / PoW | `calliope.board-fake-tombstone`, `radica.feed-legacy-pow-bypass`, `radica.feed-legacy-comment-replay` |
| Order execution | `calliope.board-equal-bump-order`, `calliope.thread-first-put-seq-freeze`, `host.concurrent-order-race` |
| Stale state | `radica.feed-future-divergence`, `host.put-vs-update-asymmetry`, `host.dedup-antientropy-trust`, `host.init-queue-ack-drop` |
| Backdating | `radica.handle-backdate` |
| Host trust | `host.*` (catalog-only advisories; see `docs/ADVISORIES.md`), `radica.handles-fold-trust` (client-fold trust boundary) |
| Negative controls / corrections | `control.thread-state-merge-parity` (N-01), `control.board-pin-join` (N-02), `control.thread-update-seq` (N-03), `control.blob-immutability` (N-04), `control.web-signature` (N-05), `control.feed-legacy-profile` (R-04) |

A vector is more than a scanner rule: it has preconditions, a reproducible step list, a skill,
an oracle and an evidence checklist. See `docs/SKILLS.md` for the playbooks.

- **Contract assets.** Freenet contracts are tracked as contract-type **assets** — `app`
  (web container), `utility` (board/thread/feed/log) or `blob` (image/media) — with versions
  (`preset`, `lab`, `reconstructed`, `real_world`, `fixed`, `uploaded`), typed relations
  (`uses`, `references`, `depends_on`, `part_of`, `related`), **deployments** (lab testnet
  instances or real-world contract keys/state) and links to findings, runs, intents and retests.
  Calliope (web = app, board/thread = utility, freepic = blob) and Radica (feed/log = utility,
  media = blob) are seeded from the preset artifacts at boot. Real-world contracts are captured
  **read-only** from a node (`ws://127.0.0.1:7509` by default: WS `Get{return_contract_code:true}`,
  never a mutation) or uploaded manually; captured/fixed versions can be imported into a lab
  testnet and retested. See `docs/plans/contract-assets-retest-and-agent-tools.md`.
- **Retests (ArTeX-style).** *Clean-room* retests spawn a restricted `loophole-retester` agent
  that sees only `retest_context` (asset/version/deployment, prepared lab target, target vector,
  evidence and rules — never the finding title/summary/class/severity/report), must run a
  negative/baseline control and records `reproduced` | `fixed` | `inconclusive`. *Fix/regression*
  retests re-run the finding's oracle against a chosen/captured/fixed asset version in a fresh lab
  testnet. Verdicts update the finding (`fixed` → `FindingStatus::Fixed` with fixed-version link
  and evidence). Optional automatic clean-room retests of confirmed findings are controlled by
  the `clean_room_retest` setting (`off` default | `high_critical` | `all`).
- **Agent lab-testnet + source tools.** Autonomous agents can create/restart/resize/stop/inspect/
  smoke/log lab testnets (bounded: ≤3 running, ≤1 gateway, ≤2 peers; never the live node).
  Testnet names are unique: explicit duplicate names are rejected and auto-derived names get a
  `-2`/`-3` suffix. `testnet_stop` keeps the record as `stopped` (restartable) and
  `testnet_restart` re-provisions under the same id/name. Agents can also import artifacts or
  asset versions, fetch crates.io sources into `/crate-src` (`fetch_crate_source` /
  `crate_source_list`, sha256-verified and safely extracted) and read skill reference resources
  (`skill_resource`).
- **Reverse worker + Calliope reverse skills.** `loophole-reverse` (mixture `reverse`) is a
  worker-like agent the planner can spawn alongside `worker` for reverse-engineering tasks. The
  `calliope-reverse` skill bundle ships the Calliope reverse-engineering material (reconstructed
  sources, findings, attack primitives, fixtures, scripts, evidence manifest — 117 resource files),
  plus `contract-reverse-engineering`, `rust-crate-sources` and `contract-assets-and-retests`.
- **Readable transcript with a sessions side panel.** The run Transcript tab renders the hub
  conversation (Markdown assistant text, collapsed prompt bubbles, collapsed tool-call cards
  labelled by `_display` / `_reason` with expandable inputs + outputs, `_result_excerpt`) one
  session at a time, with a **Sessions side panel** listing every agent in the run grouped by
  role (Planner, Goals, Workers, Reverse, Retesters) with its status, current / live / outdated /
  superseded markers, the intent it serves and message counts; selecting a session switches the
  transcript (the current planner is the default). Agents are **named** — `Planner`, `Planner 2`,
  `Goals`, `Worker 1`, `Worker 2`, `Reverse 1`, `Retester 1`, … — instead of showing raw ids, and
  the same names appear in the agent tree, facts, approvals and the steer target picker. An
  Events toggle switches to the raw log (all agents or one session); the Tool calls tab surfaces
  `display` / `result_excerpt` and hides sandbox noise.

## Agent pipeline (subagent-net + ARTeX)

- **Event-sourced agents.** Each run has a planner agent and worker agents; every action is an
  append-only `AgentEvent` (`spawned`, `plan`, `inbox`, `tool_call`, `tool_result`, `fact`,
  `finding`, `pause_requested`, `resumed`, `completed`, `failed`, ...). The agent state is a
  fold over the log; the event log is persisted in SQLite and streamed over SSE.
- **Planner.** Deterministic by default: selects compatible implemented vectors from the
  catalog and emits intents, no model required. `planner=llm` (or `auto` when a key is
  configured) asks an OpenAI-compatible chat endpoint for a JSON intent plan and falls back to
  deterministic planning on any error. LLM narration never certifies a finding.
- **Workers.** Bounded by `worker_count`; each intent calls the vector engine, captures
  evidence, stores facts, and produces a finding only when the vector's oracle passes.
- **Control.** Pause/resume/cancel with event-log notices; fork clones a run's goal/config;
  budgets cap steps and tokens; autonomy policy is recorded per run (full by default for the
  isolated testnet; the operator's environment has approval prompts disabled).
- **Dual graph.** Asset nodes (testnet → node, contract → instance) and exploration nodes
  (goal → intent → fact/finding) are linked and rendered in the SVG graph.
- **Findings.** Stable vector codes (`FDA-C-01`, `FDA-R-01`, ...), deduplicated per vector+instance,
  linked to content-addressed evidence, with root cause, steps, observations, remediation,
  severity and confidence. Host advisories use `FDA-H-*` and live in `docs/ADVISORIES.md`.

### Autonomous agent runs (subagent-net runtime)

`POST /api/runs` (or `run start --mode autonomous`) starts a run on the vendored **subagent-net**
runtime instead of the deterministic planner:

- **Sidecar.** A managed `subnet dev` (hub + node + SQLite `data/subnet/hub.db`, loopback, admin
  token) is started at server boot (`src/subnet/`); the workbench generates `data/subnet/cluster.hcl`
  from settings, `prompts/agent/*.md` and two stdio MCP bridges (`freenet-loophole agent-mcp
  --role control|tools`) that forward to the workbench `/api/agent/tools*` endpoints.
- **Agents.** `loophole-goals` (mixture `goals`) decomposes the operator goal into a verifiable
  goal tree + explicit constraints; `loophole-planner` (mixture `planner`, spawns `worker` and
  `reverse`) plans intents, spawns workers, binds them with `intent_assign`, waits
  for reports, manages assets/retests and calls `goal_prove`/`goal_abandon`; `loophole-worker`
  (mixture `worker`) and `loophole-reverse` (mixture `reverse`) run the tool loop;
  `loophole-retester` (mixture `retester`) is spawned only by the workbench retest runner with
  the tenant `retest:<retest_id>` and has a restricted tool allowlist. MCP `_meta`
  (`subnet/agent|parent|tenant`) resolves run/intent (and `retest:` tenants to the retest's
  prepared lab target); writes are role- and binding-checked. The supervisor
  (`src/subnet/supervisor.rs`) mirrors hub state into the workbench DB/SSE and enforces run
  budgets, re-prompts, approvals and controls.
- **Sandbox.** Every tool call runs in a fresh **bubblewrap** sandbox from the pinned **Nix FHS
  toolbox** (`nix/toolbox`, `src/sandbox/`): read-only rootfs/toolbox, rw per-run `/workspace`,
  ro `/skills`, `/freenet-src` and `/crate-src` (`CRATE_SRC=/crate-src`), tmpfs `/tmp`, minimal
  `/dev`, env scrub (no LLM keys/tokens), timeout/kill, output caps, no host home/etc/loopback.
  `/proc` is mounted only for `allow_nix` runs (needed by nix); normal sandboxes omit it (which
  also lets Docker/CapRover run the sandbox with just the seccomp profile). Testnet access goes
  through a per-run Unix-socket relay; web access through an allowlisted CONNECT proxy; nix via
  the host daemon with a pinned nixpkgs registry (disabled in the Docker image, which has no
  Nix daemon).
- **Operator target first.** The planner/goals prompts treat the operator goal as the only source
  of target scope: when it names an external target (repository/URL/app/contract/asset) that is
  not in the built-in catalog, the first wave is target intake — a `reverse`/`worker` agent
  fetches/clones it in the sandbox (`sandbox_exec` network `web`, allowlist incl. GitHub),
  identifies its Freenet contracts/WASM/source, registers assets/versions and imports a lab
  instance — before any oracle-vector work. Pre-existing testnet instances are labelled as
  earlier lab fixtures, and the Calliope/Radica catalog vectors/skills are not substituted for a
  different operator target. The New Run form defaults to **Autonomous agents** when an LLM is
  configured; a **Vector pipeline** run with an external-target goal and no pinned vectors is
  rejected with guidance to use autonomous mode (vector mode only sweeps the built-in
  Calliope/Radica oracle catalog).
- **Target provisioning (custom vectors + authoring tools).** New targets are provisioned entirely
  by agents through MCP tools: `asset_register`/`asset_version_add` (with **`workspace_path`** for
  WASM cloned or fetched into the run's sandbox `/workspace`, mapped host-side to
  `<data>/runs/<run>/workspace`; a relative or `/workspace/...` `wasm_path` in agent calls is
  mapped the same way)/`asset_link`/`asset_import`, `lab_instance_state` for bounded
  lab state snapshots, `evidence_write` for probe/state evidence, and **custom oracle vectors**:
  `vector_create`/`vector_update`/`vector_get`/`vector_validate`/`vector_resource_write`/
  `vector_delete`. A custom vector is a Python/Node/Bash script that runs in a fresh bubblewrap
  sandbox (`network=lab`, fixtures mounted at `/vector`, relay env + `/workspace/testnet.json`)
  and writes a JSON verdict to `$LOOPHOLE_RESULT_PATH`; the workbench turns it into evidence,
  facts and (only when `proven=true`) a `confirmed` finding with the vector's code, usable by
  `vector_run`, `POST /api/vectors/:id/run`, `goal_prove`, retests and the Attack Lab/UI (shown
  with a `custom` badge).
  The vector sandbox `/workspace` is fresh and empty, so target contract WASM/fixtures must be
  bundled as `/vector` resources (`vector_resource_write`) or fetched in-script;
  `vector_validate` warns about `/workspace/...` paths and unbundled `.wasm` references. A
  verdict that cannot run must set `"aborted": true` — aborted oracles (missing resource, stopped
  target testnet, script/relay error, legacy `"oracle aborted: …"`) surface as **errors** in
  `vector_run`/`POST /api/vectors/:id/run` instead of a silent `proven=false`, and cosmetic
  verdict slips (`observations` as an object, invalid severity/confidence, a malformed evidence
  item) are coerced/skipped with visible notes rather than discarding a proven finding.
  **Re-pin a run to a live testnet:** `POST /api/runs/:id/retarget {testnet_id}` moves an active
  run's sandbox/vector target to a running lab testnet when its pinned one is stopped/removed or
  failed to restore. Persisted running testnets now auto-restore on boot under the same ids/names
  and `serve --testnet` reuses/restarts the persisted `primary`, so re-pinning is a recovery path
  rather than the expected post-restart step — re-provision target assets/instances on the new
  testnet afterwards. Agent-authored **skills** (`skill_create`/`skill_update`/
  `skill_resource_write`/`skill_delete`) let an agent record the target map, provisioning steps
  and oracle templates; bundled/operator skills are protected by a `.agent-created` marker and
  stay read-only. The bundled **`target-provisioning`** skill + `resources/vector-template.py`
  document the full route (intake → assets → lab import → oracle → retest → skill → report).
- **Sharing code between agents (code artifacts).** `artifact_create` / `artifact_version_add`
  publish workbench-wide code bundles (text or base64, or **`workspace_path`** to upload files
  already written in the run's `/workspace`), `artifact_get`/`artifact_list` inspect manifests
  and bounded file slices, `artifact_materialize` copies a version into the run workspace for
  execution, and `artifact_update` manages metadata/asset/finding links. `run_context` includes
  a compact `code_artifacts` summary (asset/finding-linked artifacts first, up to 10) so
  planners/workers/reverse agents discover shared code without extra prompting. Versions are
  immutable with run/agent/role provenance; artifacts are workbench-wide and persist across
  sessions. Clean-room retesters cannot call artifact tools or see the library; the read-only
  goals agent can list/read but not mutate.
- **Proof gates.** `propose_finding` only creates `open` candidates (`source=agent`); `goal_prove`
  is server-validated; `vector_run` is the only path to `confirmed` findings. Reports add goals/
  constraints/proof basis, agent tree, tool-call appendix, approvals and reproducibility metadata.
- **Freenet source.** `scripts/fetch-freenet-source.sh` keeps a shallow checkout of
  `freenet/freenet-core@main` in `data/freenet-source`; it is mounted read-only at `/freenet-src`
  and reported by `get_freenet_source_path` (sandbox path, commit/date/branch, source version,
  installed binary version/commit, dirty flag).
- **Controls.** Pause (safe/quick/hard), resume, cancel, steer, fork (v1: new run copying
  goals/constraints/open facts/workspace with a fresh planner), approval decisions. Steering is
  a native composer below the transcript on the run page: choose the recipient (planner by
  default, or a specific run agent), type a message and press **Enter** or **Send** (Shift+Enter
  adds a newline); the message is delivered to that agent's inbox and appears in its transcript
  as a user message. The header **Steer** button jumps to the composer and focuses it. The
  composer is disabled with a “run has finished” hint on terminal runs and hidden for
  non-autonomous runs. The run detail UI shows the goal tree, agent tree, recent tool calls,
  pending approvals and the live transcript.
- **Budgets (user-settable, with unlimited).** Two layers, both editable in **Settings → Agent
  budgets** (persisted; also via `PUT /api/settings` or `freenet-loophole settings set <key> <n|unlimited>`):
  - *Agent-type token budgets* in the generated cluster HCL: `agent_goals_token_budget`
    (default 1M), `agent_planner_token_budget` (8M), `agent_worker_token_budget` and
    `agent_reverse_token_budget` (**unlimited = no per-type cap** by default),
    `agent_retester_token_budget` (2M). `unlimited` (or `0`) omits `max_tokens`. Worker/reverse
    budget bounding is a **per-run** choice (default **unbounded**): by default each spawned
    worker/reverse gets its type's `max_tokens` cap (unlimited unless set here) and reserves
    nothing from the planner tree, so it may use up to all tokens available to the run; a finite
    worker/reverse value caps each agent in both modes. With `worker_budget_unbounded: false`
    (bounded mode) subagent-net grants each spawned child at most half of the planner's
    remaining tree budget (reserved from the tree, min with any finite per-type cap; a child
    below a tenth of its type cap is refused). In both modes the supervisor tops the planner
    tree up to at least the run's token budget when that budget is finite (the run budget stays
    the hard aggregate cap), so a 20M/35M run does not leave workers stuck at a fixed 2M/3M cap.
    The run context and prompts state the active mode and rule.
  - *Default run budgets* for new autonomous runs: `agent_default_token_budget` (9M),
    `agent_default_max_wall_secs` (3600), `agent_default_max_rounds` (12).
  - **No subagent-spawn limit and no tool-call limit.** The planner's `max_children` is always
    unlimited, autonomous runs store `worker_count = max_agents = max_tool_calls = 0`, and the
    former `agent_planner_max_children`, `agent_default_max_tool_calls` and
    `agent_default_max_agents` settings were removed. Legacy request fields are accepted but
    ignored; the UI/API no longer expose these caps. Every agent type also has subagent-net's
    built-in `search_history(pattern, page?)` enabled (regex search over its whole conversation,
    including compacted-away history).
  - *Per-run overrides* on `POST /api/runs`, the run form in the UI, and `run start`:
    `token_budget`, `max_wall_secs`, `max_rounds` — **`0` means unlimited** (e.g.
    `freenet-loophole run start "..." --mode autonomous --token-budget 0 --max-wall-secs 0`) —
    and `worker_budget_unbounded` (boolean, default **`true`** = disable worker budget
    bounding; set `--worker-budget-unbounded false` or untick the New Run form's **Disable
    worker budget bounding** toggle to bound each child to half of the planner's remaining tree
    budget). Unlimited runs keep going until every goal is closed, a failure occurs, or the
    operator cancels. `worker_count` remains the parallel-worker setting for vector runs (1–16).
    The **New agent run** form has a **Max** button beside each numeric limit that sets it to the
    largest value allowed at creation: **20,000,000 tokens**, **28,800 wall seconds (8h)**,
    **50 re-prompts**, **16 worker agents** (vector) and **512 steps**.
    **Add tokens** on an active or frozen autonomous run (`POST /api/runs/:id/tokens`) also tops
    up and resumes any current-tree goals/planner/worker/reverse agents that failed only from
    token-budget exhaustion (same grant amount each; their state/transcript is kept; the run
    token budget stays the hard cap). The response lists resumed agents in `resumed_agents`; when
    the run is operator-paused they are topped up but listed in `deferred_agents` and resume
    after Resume. A **frozen** run (token/wall overrun — see the freeze bullet below) unfreezes
    and resumes the same agents automatically once every overrun is clear (unless paused); a
    legacy failed run still resumes with a fresh planner tree.
  - Target testnets are identified in prompts/context/UI by **cluster name + id** (e.g.
    `primary` / `tn_…`), never just the id.
  - Changing LLM or agent budget settings regenerates the cluster HCL; the sidecar is restarted
    automatically when no autonomous run is active (otherwise the change applies when it finishes,
    or use `freenet-loophole subnet restart [--force]` / `POST /api/subnet/restart`).
    `subnet status` / `GET /api/subnet/status` shows the running cluster hash, agents and active runs.
- **Freeze on token/wall overrun (auto-resume).** When an autonomous run exceeds its run-level
  token budget or wall-clock budget (`elapsed > max_wall_secs`; exactly at the cap is not an
  overrun), or its current leading goals/planner agent exhausts its own token budget, the
  supervisor **freezes** the agent tree: live agents are paused with hub pause mode `quick`
  (in-flight work may finish) — **not cancelled** — and `run.frozen`, `run.freeze_reason` and
  `run.frozen_at` are set (also exposed in `run_context.run`). The run status stays active
  (`planning`/`running`, or `paused` if the operator also paused it), `error`/`finished_at` stay
  null, intents stay open and the same current planner/subagents are kept. Only the run's
  **current tree** participates: the current planner root (live, else the terminal planner root
  adopted while frozen) or the goals root when there is no planner, plus its non-superseded
  descendants; historical cancelled/superseded planners and dead-tree agents from legacy revives
  are ignored. When **Add tokens** / **Extend wall clock** lift every overrun (and the run is not
  operator-paused), the supervisor resumes the same paused agents automatically and clears the
  frozen fields — no fresh planner and no manual Resume. If only one limit is raised while the
  other is still overrun, the run stays frozen (`stays_frozen: true`) with the updated reason and
  the grant response warns (`...; add tokens to unfreeze the run` / `...; extend the wall clock
  to unfreeze the run`); an active run over the other limit gets `...; the run will freeze unless
  ...` instead. Grants while the run is operator-paused raise budgets and top up token-limited
  agents but do **not** unfreeze or resume them (`paused: true`, `stays_frozen: true`,
  `deferred_agents`); Resume unfreezes once both limits are green (`resume requested; frozen run
  unfreezes and resumes the frozen agents automatically`) or keeps it frozen with a fresh reason
  (`resume requested; run remains frozen until its budget/wall is green (…)`). Outdated failed
  current roots (goals or planner) are upgraded before top-up/resume so a frozen run after a
  prompt/tool/budget change can recover on grant. Frozen state persists across workbench restarts
  (the supervisor reattaches, adopts a terminal non-superseded planner/goals root when frozen,
  keeps the tree paused and unfreezes when the overrun clears); a frozen run with no adoptable
  roots fails cleanly instead of spawning a fresh tree. Token/wall/budget overruns never wrap up
  or fail the tree — hard goals/planner failures and sidecar death still fail the run, and
  `max_rounds` exhaustion still sends a wrap-up and fails it (a wrap-up already in its grace
  window finishes instead of freezing). Legacy failed runs that stopped on token/wall (old data)
  are still revived by a grant with a fresh planner. SSE/feed/toasts report `Run frozen` / `Run
  unfrozen` (`run` actions `frozen`/`unfrozen`), and the run header/list show a **Frozen** pill
  with a banner explaining auto-resume (or grant-then-Resume when operator-paused).
- **Add tokens to a run.** The run detail header (and the **Run frozen** banner) has an **Add
  tokens** button with presets **+5M / +10M / +15M** and an **Enter amount** field (in millions,
  e.g. `7.5` → 7,500,000 tokens; `POST /api/runs/:id/tokens`). The grant is added to the run-level
  token cap from `max(token_budget, tokens_used)` (a capped `token_budget`; an unlimited cap stays
  unlimited) and, for autonomous runs, to the agent-tree token budget: a running or frozen run's
  planner is topped up in place (the sidecar hub gets an event-sourced `add_budget`). A **frozen**
  run unfreezes and resumes the same paused agents automatically once the token overrun (and any
  wall-clock overrun) is clear — no fresh planner and no manual Resume when the run is not
  operator-paused; if the wall clock is also exhausted the run stays frozen with a warning until
  **Extend wall clock** is used. If the run is operator-paused, the grant raises budgets and tops
  up token-limited agents but does not resume them: they are listed in `deferred_agents` (not
  `resumed_agents`), a warning says they will resume when the run is resumed, and the message
  says `the run is paused — Resume it to unfreeze and resume the frozen agents`. Outdated current
  trees (including a terminal failed goals/planner root of a frozen run) are upgraded before the
  top-up. A **legacy
  failed run** that failed on its token budget is resumed with a fresh planner carrying the grant
  — existing goals, facts, findings, assets and workspace are kept, while open intents from the
  cancelled attempt are closed (`skipped`/`failed` with a "re-plan if still needed" reason)
  because their workers are gone; the old failed/cancelled agents are not reused.
  Completed/cancelled runs and runs that failed on another limit (max rounds, etc.) are left alone
  and the API explains why; legacy runs that failed on their **wall clock** are resumed by
  **Extend wall clock** instead (next bullet). Grants while the run is operator-paused raise the
  budget only; the response reports `frozen_before`/`frozen`/`stays_frozen`/`paused`,
  `deferred_agents`/`deferred_agent_count`, and `warnings` (e.g. `the run will freeze unless...`
  on an active run over the wall clock). The new budget is shown on the run header
  (`tokens used / budget`).
- **Outdated agents are upgraded when needed.** Agent types are versioned by prompt + tools, so
  changing prompts/tools/budgets (a workbench upgrade or a hot cluster change) makes existing
  agents `outdated` — subagent-net never resumes or places them until they are moved onto the
  current cluster version. The workbench upgrades the run's **current** tree (live planner or,
  while frozen, the adopted terminal planner root; a live goals agent or, with no planner tree
  and frozen, the current terminal goals root, plus non-superseded descendants) automatically on
  restart recovery, on token/wall grants for active/frozen runs (including a terminal failed
  goals/planner root of a frozen run) and when resuming a run that has no live supervisor (e.g.
  paused across a restart; a supervised paused run is upgraded via `POST /api/runs/:id/upgrade`);
  the hub copies the whole tree's history into
  new agents on the current cluster (new ids, budgets/tenant kept, old agents superseded; the
  old agents' mirror rows stay as history with their names and the upgraded copies get fresh
  names), and the workbench remaps the run's rows (planner id, intents, tool calls, facts,
  approvals, events, code artifacts) to the new ids so the run continues seamlessly. A manual
  **Upgrade agents**
  button in the run Overview's Agent tree header (shown on active runs whose current tree is
  outdated, with amber `outdated` pills on those agents) calls `POST /api/runs/:id/upgrade` for
  hot changes. Historical agents from earlier attempts keep an `outdated` pill as history but are
  never upgraded; a tree cancelled by a failed/stopped run cannot be revived by an upgrade, so a
  legacy failed run that is resumed by a grant still starts with a fresh planner (frozen runs keep
  their tree: a non-paused frozen run auto-resumes once limits are green, while a paused+frozen
  run unfreezes and resumes after Resume).
- **Extend wall clock.** A **frozen** run on its wall clock shows **Extend wall** in the run header
  and in the **Run frozen** banner; a legacy run that stopped with `wall-clock budget exhausted
  (Ns > Ms)` shows **Extend wall clock** in the run error banner. The modal offers presets
  **+1h / +2h / +4h** or a custom number of hours and calls `POST /api/runs/:id/wall {seconds}`
  (single extension ≤ 7 days; total capped at 366 days). The new cap is
  `max(max_wall_secs, elapsed) + added` — elapsed is measured from the original run start, so an
  extension is always its full amount of **new headroom from now**; the start time is not reset.
  The wall overrun boundary is strictly `elapsed > max_wall_secs` (exactly at the cap is not an
  overrun and no warning fires at equality).
  Extending a **frozen** run unfreezes and resumes the same planner/subagents automatically once
  the wall overrun (and any token overrun) is clear; if the token budget (or the current leading
  agent's token budget) is also exhausted, add tokens too or the run stays frozen
  (`stays_frozen: true`) with a warning. If the run is operator-paused, the grant raises the
  budget only and Resume unfreezes once both limits are green (`the run is paused — Resume it to
  unfreeze and resume the frozen agents`). Outdated current trees (including a terminal failed
  goals/planner root of a frozen run) are upgraded first. A **legacy** wall-stopped autonomous run is
  resumed with a fresh planner (old agents were cancelled; open intents closed with a "re-plan if
  still needed" note; existing goals/facts/findings/assets/workspace kept), while an active run
  keeps running with the larger budget. A `wall_extended` SSE event updates the feed, and the
  supervisor emits `frozen`/`unfrozen` when a freeze starts or clears. Runs that are
  completed/cancelled, failed for a non-wall reason, non-autonomous, or have an unlimited wall
  budget return `400` with the reason.

## Interfaces

- **Web UI:** `http://127.0.0.1:8787/` — pages: Dashboard, Runs, Run detail, Testnet,
  Contracts, Attack Lab, **Browser** (shared Chromium live view + testnet quick-open), **Assets**,
  Findings (with assets + retests + Markdown/ZIP export), **Code artifacts**, Evidence, Graph,
  Skills, Reports, Settings.
- **REST/SSE:** `docs/API.md`. `GET /api/events` streams all run/testnet/finding/evidence
  events; `GET /api/runs/:id/events?after=<id>` replays agent events; `/api/browser/*` drives the
  shared browser (status, session, navigate, history, input, close, and the live `stream` SSE).
- **MCP:** `POST /mcp` (JSON-RPC 2.0; `initialize`, `tools/list`, `tools/call`) with
  `list_vectors`, `list_findings`, `get_finding`, `start_run`, `run_status`, `run_vector`,
  `export_report`. `GET /mcp` describes the endpoint.
- **CLI:** `serve`, `demo`, `init`, `archive`, `testnet`, `vector`, `run`, `findings`
  (`findings retest <id> --mode fix|clean_room ...`), `assets` (`list|show|register|capture|import`),
  `retests` (`list|show|cancel|start`), `report`, `skills`, `contracts`, `tools`, `sandbox`.

```bash
# start a live testnet and UI
freenet-loophole serve --testnet --peers 2
# restart a persisted testnet under the same id/name (re-provisions nodes, restores instance state)
freenet-loophole testnet restart <testnet-id>
# stop nodes but keep the record (restart later); hard-delete a stopped record
freenet-loophole testnet stop <testnet-id>
freenet-loophole testnet remove <testnet-id>
# resize a running testnet after creation (peers only, or --gateways too)
freenet-loophole testnet resize <testnet-id> --peers 3
# run one vector through the agent pipeline
freenet-loophole vector run calliope.thread-cap-eviction --testnet <testnet-id>
# start a full audit run
freenet-loophole run start "audit Calliope and Radica" --testnet <testnet-id>
# export the report
freenet-loophole report generate --run <run-id> --format md
# optional: show / import the historical audit archive (not loaded by default)
freenet-loophole archive status
freenet-loophole archive import
# contract assets + retests
freenet-loophole assets list --kind app
freenet-loophole assets show <asset-id>
freenet-loophole findings retest <finding-id> --mode clean_room
freenet-loophole retests list --finding <finding-id>
```

### Startup, recovery and testnet persistence

- **Testnets persist.** Testnet records live in SQLite and imported-instance state snapshots under
  `data/states/`. On `serve` boot, any testnet whose persisted status is `running`/`starting` is
  re-provisioned automatically under the same id/name/configuration (same gateways/peers/binary,
  fresh nodes/run root/ports); imported instances are re-materialized from the persisted state
  snapshots (falling back to artifact defaults). The `testnet` SSE `restarting`/`restarted` events
  carry `automatic: true`; a client connecting while the restore is in flight has the
  `restarting` event replayed so it sees the in-progress state and only one completion toast.
  `stopped`/`failed` testnets stay that way until restarted.
- **Graceful shutdown** (SIGINT/SIGTERM) snapshots live testnets' instance state before the node
  processes stop and leaves their statuses as `running`, so the next boot restores the same
  networks and state. The snapshot wait is bounded and open SSE streams are closed so UI tabs do
  not block exit. Snapshots are also saved on `stop`, `resize`, `restart`, `import` and
  `manual_update`; if live replicas disagree and one matches the persisted snapshot (a manual
  update applied to one node), the persisted state is restored onto every node on the next
  resize/restart. After a hard crash the last persisted snapshots are the restore source.
- **`serve --testnet` ensures `primary`.** It reuses a live persisted `primary`, restarts an
  existing persisted stopped/failed/stale `primary` under the same id/name (preserving instances
  and state; `--gateways`/`--peers` only apply when creating a fresh one), or creates a new
  `primary` when none exists — never a duplicate.
- **Explicit lifecycle.** `freenet-loophole testnet stop <id>` (or `POST /api/testnets/:id/stop`)
  terminates nodes and keeps the record as `stopped`; `testnet restart <id>` (or
  `POST /api/testnets/:id/restart`, or the UI **Restart** button) brings a running/stopped/failed
  testnet back under the same id/name, restoring instances from live state or saved
  snapshots/artifact defaults; `testnet remove <id>` (`DELETE /api/testnets/:id`) hard-deletes the
  record. Explicit duplicate testnet names are rejected (`409`), omitted names get `lab-<6hex>`.
  Existing databases are migrated on open: legacy names are trimmed/backfilled and duplicate
  legacy rows are renamed deterministically (`<name>-<id suffix>`) before the case-insensitive
  unique index is applied.
- **Runs** are recovered independently from their event logs on boot; see the Agent pipeline
  section. A run pinned to a testnet that was stopped/removed or failed to restore can be re-pinned
  with `POST /api/runs/:id/retarget` (see above).

## Skills

`skills/<name>/SKILL.md` uses ARTeX-compatible YAML frontmatter (`name`, `description`) plus
`category`, `tags`, `vector_ids`, `version`, `updated_at`. A skill directory may also ship
reference files under `resources/` (listed in `GET /api/skills/:id` and read by agents via
`skill_resource` or `GET /api/skills/:id/resources/:path`, bounded and path-confined). The planner
matches goal text and vector ids to skills, the UI renders them, and 33 skills are installed —
including the Calliope reverse bundle (`calliope-reverse` + 117 resources),
`contract-reverse-engineering`, `rust-crate-sources`, `contract-assets-and-retests`,
`target-provisioning` (with `resources/vector-template.py`) and the new `web-app-pentesting`
browser playbook. See `docs/SKILLS.md` for the index
and how to add one (bundled skills are edited on disk; autonomous agents author new ones with
`skill_create`/`skill_update`/`skill_resource_write`).

## Safety and scope

- Default targets are **private loopback testnets** spawned by the tool. It does not touch the
  public Freenet network or the operator's live node on `127.0.0.1:7509` unless an external
  node is explicitly configured.
- **Disclosed incident during research:** one early `fdev execute put` in the Radica audit omitted
  `--port` and published one **empty, inert** feed contract to the live node (instance
  `CDgn8P42EvMqVnBaA96jDCknHmzS9qceGpLWa2nw1gap`, 0-byte state, throwaway key discarded). No
  existing contract, identity or state was modified; all subsequent runs were pinned to private
  ports. Full detail is in `research/radica/FINDINGS.md` and `docs/FINDINGS.md`.
- All contract fixtures are real, but attacks run on fresh lab parameters (`loophole-lab` keys)
  or cloned real state on an isolated testnet. No public contract is modified.
- Findings are only recorded as `confirmed` when the vector's oracle observes the claim on
  captured evidence. No findings or evidence are pre-seeded; negative controls and disproven
  leads are recorded explicitly.
- Fixtures are **pinned vulnerable snapshots**: the contract WASM/states under `assets/contracts`
  + `assets/states` and the Radica client modules under `assets/radica-client` are frozen at the
  audited revisions so demos stay reproducible after upstream fixes. Do not refresh them in place;
  add a separate patched snapshot for regression vectors.
- The HTTP UI/API binds to loopback by default and has no authentication; do not expose it to
  untrusted networks.

## Repository layout

```
src/
  model.rs db.rs state.rs config.rs keys.rs presets.rs vectors.rs   core domain + SQLite
  freenet/   testnet lifecycle, WS node clients, contract codecs, state/signature builders
  attacks/   vector implementations, oracles, findings/evidence creation
  agents/ pipeline/ llm.rs skills.rs report.rs demo.rs              vector pipeline (deterministic/LLM)
  agent_mcp/ stdio MCP bridge + agent tools API/handlers            autonomous-run tool boundary
  browser/   shared Chromium manager (chromiumoxide), egress proxy, navigation policy,
             operator /api/browser/* API + SSE frames, agent browser tools
  subnet/    subagent-net sidecar, generated HCL, hub client, supervisor, policy hook
  sandbox/   bwrap runner, Nix toolbox, testnet relay, web egress, Freenet source reference
  server/    Axum REST + SSE + MCP + embedded UI
  main.rs    CLI
web/         dependency-free SPA (embedded into the binary)
.env.example template for the optional gitignored `.env` (LLM key/model/base URL, runtime settings)
skills/      32 SKILL.md playbooks
prompts/agent/ goals, planner and worker system prompts embedded in the generated cluster HCL
flake.nix    Nix flake: release package, `nix develop` devshell, NixOS module (services.loophole),
             pinned freenet/fdev + Nix FHS toolbox + Docker image outputs
nix/         package/subnet/devshell/module/freenet/docker-image definitions; nix/toolbox/ is the
             Nix FHS toolbox definition; nix/tests/ holds the mock LLM, full-run driver and NixOS
             Docker sandbox test
seccomp/     Docker seccomp profile + flags needed for bubblewrap inside the Nix-built image
scripts/     fetch-freenet-source.sh, build-toolbox.sh, build-subnet.sh
vendor/subagent-net/ vendored agent runtime snapshot (MIT; see NOTICE.md)
assets/      real Calliope/Radica WASM + captured states, pinned Radica client snapshot,
             optional audit-archive JSON (research fixtures; see assets/README.md)
research/    per-target audit reports, scripts and raw evidence
docs/        API.md, ADVISORIES.md, ARCHITECTURE.md, FINDINGS.md, NIX.md, SKILLS.md, UI.md
```

> Research reports and scripts under `research/` were produced against local audit checkouts
> (Calliope, Radica, `freenet-core` and prior analysis); the committed evidence JSON and reports
> are the portable record. Builds and demos need none of those checkouts — only the fixtures in
> `assets/` and the `freenet` binary.

## Credits and provenance

- **subagent-net** (MIT): vendored snapshot (`vendor/subagent-net`) is the autonomous-run agent
  runtime — agent loop, LLM client, MCP tool calling, subagents, hooks, approvals, pause/fork,
  budgets, transcripts, hub/node — and inspired the event-sourced agent state machine and
  agent-event concepts used by the vector pipeline.
- **ARTeX** ([BaaRai/ARTEX](https://github.com/BaaRai/ARTEX), AGPL-3.0): planner → intent → worker
  → evidence-bound finding pipeline and skill/playbook workflow concepts; no Go code or AGPL
  prose was copied.
- **Freenet** (`freenet-core`, `freenet-stdlib`, `freenet-test-network`): protocol, test
  network and client API.
- **Calliope / Radica**: real contracts, captured states and the pinned vulnerable Radica client
  modules (`assets/radica-client/`, MIT, @ `1f02a0d1`), used strictly as offline security research
  fixtures; see `assets/README.md`.

## License

Project code and docs are MIT (see `LICENSE`). `freenet-stdlib` and `freenet-test-network` are
LGPL-3.0-only; third-party WASM and Radica client fixtures retain their upstream provenance
(`assets/README.md`, `assets/radica-client/README.md`) — do not redistribute them without checking
their license. ARTeX is AGPL-3.0 and was used as design inspiration only. Issues and pull requests:
<https://github.com/free-network/loophole>.
