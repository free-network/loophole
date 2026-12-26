# freenet-artex

**Offensive security workbench for Freenet contracts — with receipts.**

`freenet-artex` boots an isolated multi-node Freenet test network, imports real Calliope and
Radica contracts, executes an evidence-bound attack catalog against the real WASM on those
nodes, and drives the whole thing through an ARTeX-style agent pipeline (planner → intents →
workers → facts → findings) built in Rust with subagent-net's event-sourced agent model.
Every claim links to the request, response and before/after state that prove it.

```
                 ┌────────────────────────── browser ──────────────────────────┐
                 │  dashboard · testnet · contracts · attack lab · runs · graph │
                 │  findings · evidence · skills · reports · settings           │
                 └───────────────▲──────────────────────┬─────────────────────┘
                                 │ REST + SSE + MCP     │
┌────────────────────────────────┴──────────────────────▼─────────────────────┐
│ freenet-artex (single Rust binary, Axum, SQLite, embedded SPA)              │
│  planner (deterministic | OpenAI-compatible) → intents → workers            │
│  vector registry + oracles → evidence CAS → findings → reports              │
│  freenet-test-network (1 gateway + N peers) + WS node clients               │
└──────────────────────────────┬──────────────────────────────────────────────┘
                               │ loopback
                 ┌─────────────▼─────────────┐
                 │ freenet 1.0.0 test peers  │  real Calliope/Radica WASM
                 └───────────────────────────┘
```

## Quick start

Requirements: Linux, Rust 1.85+, `freenet` 1.0.0 on `PATH` (or `FREENET_BIN`), Node.js optional
(only for the cross-check of the JavaScript handles fold). This repository includes the real
Calliope and Radica WASM/state fixtures under `assets/`; it does **not** need the public Freenet
network.

```bash
cd freenet-artex
cargo build --release
./target/release/freenet-artex init          # presets + seed data
./target/release/freenet-artex demo          # start testnet, run all vectors, write report
./target/release/freenet-artex serve --testnet   # live UI at http://127.0.0.1:8787
```

One-command demo + live UI:

```bash
./target/release/freenet-artex demo --serve --no-report
# in another terminal: ./target/release/freenet-artex run start "audit all contracts" --testnet demo
```

> **Build note.** The OpenSSL 3.5 runtime used by libssh2 (pulled in by `freenet-test-network`)
> is provided by the Nix store paths in `.cargo/config.toml` on this machine. On another host,
> remove the `[env]` OpenSSL paths and the rpath from `.cargo/config.toml` and let
> `openssl-sys` find your system OpenSSL.

Data lives in `./data/` by default (`--data-dir` / `ARTEX_DATA_DIR`):

```
data/artex.db          SQLite: artifacts, instances, testnets, runs, intents, agents, events,
                       findings, evidence metadata, graph, settings, reports
data/artifacts/        imported WASM modules
data/states/           default states
data/evidence/         content-addressed blobs (blake3)
data/reports/          generated markdown / JSON / CSV reports
```

## What it does

- **Multi-node test network.** `freenet-test-network` starts a loopback gateway + N peers.
  Contracts are imported on **every** node with a real `Put` and verified with `Get`; the node
  cards show WS URLs, ports, data dirs, hosted instances and logs.
- **Real-WASM attack catalog.** 20 vectors across backdating, stale state, signature spoofing,
  order execution, authorization, availability, host trust and negative controls. Attacks run
  against real contracts on real nodes, not mocks. Unknown vectors remain catalogued with
  preconditions and skills so operators can extend the engine.
- **Agent pipeline.** An event-sourced planner/worker loop modelled on subagent-net
  (`apply(event) → effects`, replayable agent logs) and ARTeX (goal → intent → worker → fact →
  finding, dual asset/exploration graph, budgets, pause/resume/cancel/fork). The deterministic
  planner works with **no LLM key**; an OpenAI-compatible model can plan and narrate, but only
  vector oracles can certify a finding.
- **Evidence-bound findings.** Every finding carries the exact request/response, before/after
  states, hashes, node and testnet, plus root cause, steps and remediation. Negative controls
  and disproven leads are recorded instead of hidden.
- **Web UI.** Mission-control SPA with live SSE, run timeline, transcripts, attack lab, findings
  browser, evidence viewer, SVG graph, skills browser and report export.
- **Skills.** 20+ `SKILL.md` playbooks (ARTeX-compatible frontmatter) loaded by the agent
  pipeline and readable in the UI. They cover each attack, the testnet harness, state
  engineering, evidence quality, reporting, MCP/API usage and the pipeline itself.
- **Interfaces.** REST + SSE, a minimal Streamable-HTTP MCP endpoint, and a CLI that serves the
  app, runs the demo, or drives a running server.

## Findings at a glance

The full evidence-backed write-up is in [docs/FINDINGS.md](docs/FINDINGS.md); per-target deep
dives and raw probe output are under `research/`.

| Code | Severity | Vector class | Target | Finding |
| --- | --- | --- | --- | --- |
| FDA-C-01 | Critical | Authorization / deletion | `calliope_thread` | Unauthenticated 300-post delta at `seq=max+256` evicts all existing posts via the cap. |
| FDA-C-02 | High | Availability | `calliope_board` | 150 unauthenticated threads at `bump=2^40` wipe real threads, clear real tombstones/pins and freeze the board. |
| FDA-C-03 | High | Signature spoofing | `calliope_board` / `calliope_thread` | `validate_state` ignores removal/pin signatures; fresh PUT can seed forged tombstones. |
| FDA-C-04 | High | Order execution | `calliope_board` | Equal-bump metadata merge is order-dependent; identical summaries + empty delta hide the split. |
| FDA-C-06 | Medium | Authorization | `calliope_board` | Unauthenticated metadata hijack; `bump=2^40` + `replies=u32::MAX` pins a thread permanently. |
| FDA-C-07 | Low | Order execution | `calliope_thread` | Fresh-install seq=2^32 freeze (first-PUT only). |
| FDA-R-01 | High | Backdating | `radica_log` + handles oracle | Four oracle bypasses: bootstrap ts=1, in-window backdate, equal-ts key grind, stale-tie key grind. |
| FDA-R-02 | High | Stale state | `radica_log` | Future-dated first PUT is retained while updates drop it → replica divergence. |
| FDA-R-03 | High | Availability | `radica_log` | 10k free legacy entries fill a shared log (3.6 MB); claims/attestations fail `log is full`. |
| FDA-R-04 | Medium | PoW bypass | `radica_feed` | New comments/likes can use legacy `v=None` and skip the 12-bit PoW. |
| FDA-R-05 | Medium | Signature spoofing | `radica_feed` | Legacy comment signatures omit the feed owner → cross-feed replay (node-confirmed). |
| FDA-R-06 | Medium | Authorization | `radica_log` | DM/room logs accept entries from non-participants (TASK-066). |
| FDA-H-01 | High | Host trust | Freenet host | First-install asymmetry: fresh PUT/GET-cache validates only; later writes merge. |
| FDA-H-02 | Medium | Host trust | Freenet host | `UpdateData::StateAndDelta` silently drops the delta. |
| FDA-H-03 | Medium | Order / lost update | Freenet host | Identical concurrent UPDATEs coalesce; second write lost but ACKed. |
| FDA-H-04 | Medium | Stale state | Freenet host | Dedup/anti-entropy assume an idempotent truthful semilattice; lossy summaries hide divergence. |
| FDA-H-05 | Medium | Host trust | Freenet host | Related-contract state reaches `update_state` unvalidated. |
| FDA-H-06 | Low | Host trust | Freenet host | `__frnt__update_validates` opt-in skips host validation; no target opts in. |
| FDA-H-07 | Low | Host trust | Freenet host | Init queue ACK-before-apply (latent). |
| FDA-H-08 | Medium | Order execution | Freenet host | Client UPDATE forwards post-merge full state fire-and-forget; cross-node order is contract-dependent. |
| FDA-H-09 | Info | Host trust | Web container | Auth/CSP/Origin boundary hardened; residual design risks only. |
| FDA-N-01..05 | Info | Controls | — | Disproven leads: thread State-replacement, board pin replay, Radica profile enc_pub; negative controls: blob immutability, web signature/version. |

Exact proof status, evidence hashes and reproduction commands live in `docs/FINDINGS.md` and
`research/*/FINDINGS.md`. The demo run creates each finding from live evidence on the testnet.

## The attack catalog

Vector IDs, codes and skills live in `src/vectors.rs`; each is runnable from the UI Attack Lab,
the API (`POST /api/vectors/:id/run`), the CLI (`freenet-artex vector run <id>`) or a run.

| Class | Vectors |
| --- | --- |
| Authorization / destruction | `calliope.thread-cap-eviction`, `calliope.board-metadata-spoof`, `radica.log-dm-acl` |
| Availability | `calliope.board-cap-freeze`, `radica.log-shared-fill` |
| Signature spoofing | `calliope.board-fake-tombstone`, `radica.feed-legacy-encpub`, `radica.feed-legacy-comment-replay` |
| Order execution | `calliope.board-equal-bump-order`, `calliope.thread-first-put-seq-freeze`, `host.concurrent-order-race` |
| Stale state | `calliope.board-pin-replay`, `radica.log-future-divergence`, `host.put-vs-update-asymmetry` |
| Backdating | `radica.handle-backdate` |
| Host trust | `host.update-validates-trust`, `host.web-container-boundary` |
| Negative controls | `control.blob-immutability`, `control.thread-state-merge-parity`, `control.web-signature` |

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
- **Findings.** Stable vector codes (`FDA-C-001`, ...), deduplicated per vector+instance,
  linked to content-addressed evidence, with root cause, steps, observations, remediation,
  severity and confidence.

## Interfaces

- **Web UI:** `http://127.0.0.1:8787/` — pages: Dashboard, Runs, Run detail, Testnet,
  Contracts, Attack Lab, Findings, Evidence, Graph, Skills, Reports, Settings.
- **REST/SSE:** `docs/API.md`. `GET /api/events` streams all run/testnet/finding/evidence
  events; `GET /api/runs/:id/events?after=<id>` replays agent events.
- **MCP:** `POST /mcp` (JSON-RPC 2.0; `initialize`, `tools/list`, `tools/call`) with
  `list_vectors`, `list_findings`, `get_finding`, `start_run`, `run_status`, `run_vector`,
  `export_report`. `GET /mcp` describes the endpoint.
- **CLI:** `serve`, `demo`, `init`, `testnet`, `vector`, `run`, `findings`, `report`, `skills`,
  `contracts`.

```bash
# start a live testnet and UI
freenet-artex serve --testnet --peers 2
# run one vector through the agent pipeline
freenet-artex vector run calliope.thread-cap-eviction --testnet <testnet-id>
# start a full audit run
freenet-artex run start "audit Calliope and Radica" --testnet <testnet-id>
# export the report
freenet-artex report generate --run <run-id> --format md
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
- All contract fixtures are real, but attacks run on fresh lab parameters (`artex-lab` keys)
  or cloned real state on an isolated testnet. No public contract is modified.
- Findings are only recorded as `confirmed` when the vector's oracle observes the claim on
  captured evidence. Negative controls and disproven leads are recorded explicitly.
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
skills/      20+ SKILL.md playbooks
assets/      real Calliope/Radica WASM + captured states (research fixtures)
research/    per-target audit reports, scripts and raw evidence
docs/        API.md, ARCHITECTURE.md, FINDINGS.md, SKILLS.md, UI.md
```

## Credits and provenance

- **subagent-net** (`~/plan-ai/subagent-net`, MIT): event-sourced agent state machine,
  pause/resume/fork shape and agent-event concepts.
- **ARTeX** (`./artex`, AGPL-3.0): planner → intent → worker → evidence-bound finding pipeline
  and skill/playbook workflow concepts; no Go code was copied.
- **Freenet** (`freenet-core`, `freenet-stdlib`, `freenet-test-network`): protocol, test
  network and client API.
- **Calliope / Radica**: real contracts and captured states, used strictly as offline security
  research fixtures; see `assets/README.md`.

Project code and docs: MIT (see `LICENSE`). Fixtures retain their upstream provenance; do not
redistribute third-party WASM without checking its license.
