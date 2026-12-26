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
already set in the process environment are never overwritten. Keys are never logged or emitted in
events; `GET /api/settings` returns them masked. Without a key the planner stays deterministic; with a
key, `planner=llm` / `auto` (or the Settings page) can use the LLM. Settings saved in the UI/API
persist as SQLite overrides and take precedence over environment defaults.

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

| Test network | Graph explorer |
| --- | --- |
| ![Testnet](docs/screenshots/testnet.png) | ![Graph](docs/screenshots/graph.png) |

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
data/states/           default states
data/evidence/         content-addressed blobs (blake3)
data/reports/          generated markdown / JSON / CSV reports
```

## What it does

- **Multi-node test network.** `freenet-test-network` starts a loopback gateway + N peers.
  Contracts are imported on **every** node with a real `Put` and verified with `Get`; the node
  cards show WS URLs, ports, data dirs, hosted instances and logs. A running testnet can be
  **resized after creation** (`PATCH /api/testnets/:id`, `testnet resize`, or the **Resize**
  button): the old nodes are stopped, a fresh topology starts with the requested gateways/peers,
  and imported instances are re-materialized with the state captured from the old nodes.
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
  and disproven leads are recorded instead of hidden.
- **Web UI.** Dense, monospace-first console with flat enterprise styling, light and dark
  themes (top-bar toggle, persisted), live SSE, run timeline, transcripts, attack lab, findings
  browser, evidence viewer, SVG graph, skills browser and report export. The overview replaces
  the old hero with a status strip, KPIs, a static coverage radar and data tables.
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

## Interfaces

- **Web UI:** `http://127.0.0.1:8787/` — pages: Dashboard, Runs, Run detail, Testnet,
  Contracts, Attack Lab, Findings, Evidence, Graph, Skills, Reports, Settings.
- **REST/SSE:** `docs/API.md`. `GET /api/events` streams all run/testnet/finding/evidence
  events; `GET /api/runs/:id/events?after=<id>` replays agent events.
- **MCP:** `POST /mcp` (JSON-RPC 2.0; `initialize`, `tools/list`, `tools/call`) with
  `list_vectors`, `list_findings`, `get_finding`, `start_run`, `run_status`, `run_vector`,
  `export_report`. `GET /mcp` describes the endpoint.
- **CLI:** `serve`, `demo`, `init`, `archive`, `testnet`, `vector`, `run`, `findings`, `report`,
  `skills`, `contracts`.

```bash
# start a live testnet and UI
freenet-loophole serve --testnet --peers 2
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
```

## Skills

`skills/<name>/SKILL.md` uses ARTeX-compatible YAML frontmatter (`name`, `description`) plus
`category`, `tags`, `vector_ids`, `version`, `updated_at`. The planner matches goal text and
vector ids to skills, and the UI renders them. See `docs/SKILLS.md` for the index and how to
add one.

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
  agents/ pipeline/ llm.rs skills.rs report.rs demo.rs              event-sourced agent pipeline
  server/    Axum REST + SSE + MCP + embedded UI
  main.rs    CLI
web/         dependency-free SPA (embedded into the binary)
.env.example template for the optional gitignored `.env` (LLM key/model/base URL, runtime settings)
skills/      25 SKILL.md playbooks
assets/      real Calliope/Radica WASM + captured states, pinned Radica client snapshot,
             optional audit-archive JSON (research fixtures; see assets/README.md)
research/    per-target audit reports, scripts and raw evidence
docs/        API.md, ADVISORIES.md, ARCHITECTURE.md, FINDINGS.md, SKILLS.md, UI.md
```

> Research reports and scripts under `research/` were produced against local audit checkouts
> (Calliope, Radica, `freenet-core` and prior analysis); the committed evidence JSON and reports
> are the portable record. Builds and demos need none of those checkouts — only the fixtures in
> `assets/` and the `freenet` binary.

## Credits and provenance

- **subagent-net** (MIT): event-sourced agent state machine, pause/resume/fork shape and
  agent-event concepts.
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
