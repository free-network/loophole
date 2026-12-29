# freenet-loophole — architecture

**Status:** implementation blueprint, 2026-12-26. Written for the lead + implementation agents.
**Companion files:**
- `research/architecture/freenet-integration-notes.md` — verified facts about the Freenet node, `freenet-stdlib`, and `freenet-test-network` (with source references), the protocol/wire details, and testnet caveats.
- `research/architecture/borrow-map.md` — what to take from `~/plan-ai/subagent-net` and `./artex`, file by file, with licenses and sizes.
- `research/architecture/vector-catalog.md` — the concrete attack-vector catalog, oracles, crafted inputs, and evidence requirements, grounded in the prior Calliope RE reports.

This document is deliberately opinionated. Where a decision is a recommendation rather than a fact, it is marked **[decision]**; where the lead must still choose, **[open]**.

---

> **Live-probe corrections (2026-12-26, later in the session).** The blueprint below was written
> before the real-WASM probes finished. The following initial hypotheses were **disproven** and the
> implemented catalog/skills follow the probes, not the early list in §1.3/§7:
> - `calliope_thread` `UpdateData::State` does **not** replace content without signature checks; it
>   merges like Delta (FDA-N-01). The real thread vector is 300-post cap eviction (FDA-C-01).
> - Calliope board pin replay is **not** possible: pin merge is a commutative max-join on
>   `(at_ms, pinned)` (FDA-N-02).
> - Radica legacy profile does **not** leave `enc_pub` unsigned; profile/v3 signs it and historical
>   v2 records are rejected (FDA-R-04). The real Radica bugs are PoW bypass via `v=None` (FDA-R-05),
>   cross-feed legacy comment replay (FDA-R-05), the handle oracle bypasses (FDA-R-01), future-dated
>   first-PUT divergence (FDA-R-02), shared-log fill (FDA-R-03) and missing DM ACL (FDA-R-06).
> - Calliope board 150-entry cap flood, equal-bump order divergence, validate-state signature gap
>   and metadata hijack were confirmed (FDA-C-02/03/04/06).
> `docs/FINDINGS.md`, `src/vectors.rs` and `docs/SKILLS.md` are authoritative for the delivered set.
> The implementation is a single crate (`src/` modules); §4.7 maps the blueprint to it.

> **Implementation status (2026-12-26).** Sections 1–7 below are the original design record
> written before the vector pipeline and the autonomous-agent plan; they describe several planned
> features that were **not** built: an external-node registry, read-only external nodes, approval
> gating by autonomy/`LOOPHOLE_ALLOW_LIVE_MUTATION`, a 7509 mutation guard and multi-crate
> workspace layout. The implemented system is a single crate (see §4.7), operates **only** on its
> own embedded testnets, and uses native MCP tool calling + policy hooks for autonomous runs (see
> Appendix C, which supersedes those parts of the design). `autonomy` is recorded per run but does
> not gate the deterministic vector pipeline; approvals exist for autonomous-run policy `ask`
> decisions. No live node (port 7509) or external Freenet network is touched by code — the only
> live-node interaction is the **read-only** real-world asset capture (WS `Get`), see below.

> **Enhancement: contract assets, retests, reverse worker and agent tools (2026-12-26, second pass).**
> On top of the single-crate implementation, the workbench now includes:
> - **Contract assets** (`src/assets/**`, tables `assets`/`asset_versions`/`asset_relations`/
>   `asset_deployments`/`finding_assets`): `app`/`utility`/`blob` contract assets with versions
>   (`preset`/`lab`/`reconstructed`/`real_world`/`fixed`/`uploaded`), typed relations, lab/real
>   deployments, finding links and run/intent scoping (`run.asset_ids`, `intent.asset_ids`);
>   the preset catalog is seeded at boot; real-world capture is GET-only against a node (default
>   `ws://127.0.0.1:7509`) or manual upload; any version can be imported onto a lab testnet.
> - **Retests** (`src/retest/**`, table `retests`): **fix/regression** retests re-run the finding's
>   oracle against a chosen/captured/fixed version in a fresh lab testnet and map the oracle result
>   to `reproduced`/`fixed`/`inconclusive`; **clean-room** retests spawn the restricted
>   `loophole-retester` agent (tenant `retest:<id>`, synthetic lab-only run context, tool
>   allowlist, `retest_context` redacted of finding report fields, mandatory negative control for
>   `reproduced`/`fixed`, `retest_record_result`); optional auto clean-room on confirmed findings
>   (`clean_room_retest` setting); verdicts update finding status (`fixed`), links, notes/evidence
>   and history.
> - **Reverse worker + reverse skills**: `loophole-reverse` (mixture `reverse`, spawned by the
>   planner next to `worker`), `prompts/agent/reverse.md`; `calliope-reverse` skill bundle with
>   resource files (reconstructed sources, findings, attack primitives, fixtures, scripts,
>   evidence manifest), plus `contract-reverse-engineering`, `rust-crate-sources`,
>   `contract-assets-and-retests`; skill resource loader/API/MCP tool (`skill_resource`,
>   `GET /api/skills/:id/resources/:path`).
> - **Agent tooling**: lab-testnet management tools (`testnet_list/get/create/stop/restart/resize/
>   smoke/logs/import`; ≤3 running, ≤1 gateway, ≤2 peers; never the live node; unique names, with
>   explicit duplicates rejected and auto names suffixed `-2`/`-3`), crates.io source fetch
>   (`fetch_crate_source`/`crate_source_list`; shared cache mounted read-only at `/crate-src` in
>   every sandbox), asset and retest tools, `_display` transcript labels on every tool,
>   `ToolCall.display`/`result_excerpt`.
> - **Readable transcript** (`web/app.js`): Conversation/Events toggle, Markdown assistant text,
>   collapsed prompt bubbles and lazy collapsed tool-call cards (display/`_reason`, inputs,
>   paired outputs, show-more), live refresh preserving open cards/scroll; Tool calls tab display
>   and result excerpts.
>
> `docs/plans/contract-assets-retest-and-agent-tools.md` is the design contract; `docs/API.md`
> lists the new routes/tools; `docs/UI.md` describes the Assets/findings/retests UI.

## 0. Executive summary

`freenet-loophole` is a local-first offensive-security **workbench** for Freenet contracts. It:

1. **boots an embedded multi-node Freenet test network** (1 gateway + N peers) with the installed `freenet` binary, or attaches to external/read-only nodes (e.g. `127.0.0.1:7509`);
2. **imports target contracts** — wasm, parameters and state, from files or from a live node (read-only) — and classifies them against known archetypes (Calliope board/thread/blob/web container, Radica feed/log/media, generic opaque);
3. **runs executable attack vectors** against real contract WASM on real nodes, with deterministic *baseline → attack → after* evidence capture and a machine-checked oracle;
4. **runs an event-sourced agent loop** — borrowed in shape from `subagent-net` (pure `apply(event) -> effects`) and in workflow from `artex` (goal → intent → worker → fact → finding → proof) — with a **deterministic planner/worker that works with no LLM key**, and an optional OpenAI-compatible LLM planner/analyst;
5. **serves a web UI** (embedded static SPA, no Node build step) with live SSE, run timeline, attack lab, dual graph (asset + exploration), evidence viewer, skills browser, findings and reports;
6. **ships 18 skills** (`SKILL.md` playbooks) that steer both the deterministic planner and the LLM toward the right methodology.

The hard rule that shapes everything: **a finding is only "confirmed" when a vector's oracle passed on captured evidence**. LLM text can propose, explain and report; it cannot certify a vulnerability. This is artex's finding-quality gate, reimplemented for Freenet experiments.

**[decision] MVP cut line:** one embedded 3-node network; import Calliope (board, thread; web/blob optional) from files and from a live node read-only; sandbox instances with generated owner keys; ~8 generic + Calliope vectors with oracles; deterministic sweep; event-sourced run log; evidence/facts/findings projections; retest; SSE; 8 UI pages; 5+ skills; markdown report. Everything else is M3/M4.

**[open] decisions for the lead** (detailed in §13.3): license (implementation currently declares **MIT**; keep MIT + clean-room artex, or switch to AGPL if adapting artex prose); static-SPA vs Vite frontend; whether external-node writes are ever in scope this session (recommend **no**); whether the LLM path ships in this session (recommend M4, after deterministic works); fixture storage/licensing; optional MCP.

---

## 1. Goals, non-goals, constraints

### 1.1 Goals (mapped to the user request)

| User requirement | How the architecture answers it | Milestone |
|---|---|---|
| "offensive security tool for Freenet contracts" | Vector registry + `loophole-contracts` adapters + real-node execution + evidence-bound findings | M2 |
| "find all exploitable vectors (backdating/stale state, signature spoofing, order execution, more)" | Vector classes: validation/auth, replay/domain, backdating/staleness, order/convergence, identity/metadata, resource limits, host/harness. Catalog in `research/architecture/vector-catalog.md` | M2–M3 |
| "multiple Freenet test nodes" | `TestNetworkManager` over `freenet-test-network 0.1.25`, embedded 1 gateway + N peers, plus external node registry | M1 |
| "target contracts imported" | `import` from wasm/params/state files, live node GET (read-only), and site bundle (web container tar, M3); seed onto testnet (clone or sandbox) | M1–M2 |
| "ARTeX-like execution pipeline in Rust based on subagent-net and ./artex" | Event-sourced `Run` fold/effects; task→goal→intent→steps→fact→finding; dual graph; approvals; pause/resume/fork/steer; skills; reports | M0–M4 |
| "web UI" | Embedded static SPA, SSE live events, 14 screens, SVG graph/topology, evidence viewer | M0–M3 |
| "all important features; many skills" | Domain model + API + CLI; 18 skills; retest; export | M2–M3 |
| "inspect radica as a target" | Radica adapter/vector pack (provisional, fed by `research/radica/FINDINGS.md`); generic raw vectors work on any contract today | M3–M4 |

### 1.2 Non-goals for this session

- Distributed/multi-user/high-availability operation, Postgres, auth RBAC beyond a local token. (Borrow subagent-net's shape, not its HA.)
- A full MITM traffic proxy, sandboxed shell, Android/Ghidra/JEPA/chat-bridge/notifications (artex subsystems not relevant to Freenet contracts). A **shared headless Chromium browser** was added later for web-application pentesting and browsing lab testnet UIs — see §2.3; it is not a traffic-interception proxy.
- Reimplementing a WASM runtime. Contracts execute on the real `freenet` node; the engine never executes untrusted wasm in-process (stretch: a local wasm harness only for `get_state_delta`/summary-level unit tests).
- Attacking the live public Freenet network or the user's node on port 7509. External nodes are **read-only by default** and mutation requires explicit target scope + approval.
- Proving every historical vector from the prior audit; the catalog marks basis (confirmed by prior RE vs hypothesis) and the tool re-proves on its own testnet where possible.

### 1.3 Constraints from the existing assets (verified)

| Asset | Fact | Consequence |
|---|---|---|
| `freenet` binary | version 1.0.0 (2026-12-25), runs `freenet network ...`/`freenet local ...` | Testnet manager discovers `$FREENET_BIN` → `which freenet`; records version in evidence |
| `freenet-test-network` 0.1.25 | LGPL-3.0-only; 6,452 LoC; async builder; `TestNetwork` is **not `Clone`**, owns `Vec<TestPeer>`; `kill()` needs `&mut`; drops kill child processes; allocates ws/network ports itself; runs `freenet network ... --ws-api-port ... --network-address 127.x.y.1` | Hold it in a single actor; build takes seconds; only whole-network restart; preserve data dirs; derive HTTP URL from ws port |
| `freenet-stdlib` 0.12.4 | LGPL-3.0-only; host 1.0.0 pins `0.12.1`; features `net`; client API over WS + bincode 1; chunking > 512 KiB | Pin `0.12.4`; `tokio-tungstenite 0.27`; handle chunks; don't implement protocol from scratch |
| Docker/NAT | `freenet-test-network` supports Docker NAT backend | Not needed this session; Local backend only |
| Calliope artifacts | `target-contract/`, `analysis/`, `reconstructed/`, prior RE reports | Adapter fixtures + oracles; do not redistribute third-party wasm without checking; load from workspace |
| Machine | 16 cores, 30 GB RAM, **~8 GB free disk**, rustc 1.97-nightly, node 24, python 3.14 | Keep dependency tree lean; shared `CARGO_TARGET_DIR` or `debug = "line-tables-only"`; testnet dirs under our data root and cleaned |
| `subagent-net` | Rust, MIT (Cargo manifest; no top-level LICENSE file), edition 2024 | Safe to adapt code with attribution; borrow event fold/replay/llm/ops patterns |
| `artex` | Go 1.26, **AGPL-3.0**, Postgres, Next.js | **Concepts only** unless freenet-loophole is also AGPL; do not copy Go code or skill prose into a permissive repo |

---

## 2. System overview

Single binary `freenet-loophole`; one process; one SQLite database; optional embedded testnet + external nodes; browser UI served by the same process.

```
┌──────────────────────────── browser ─────────────────────────────┐
│  static SPA (web/): Dashboard Targets Testnet Runs Run AttackLab  │
│  Findings Graph Evidence Skills Reports Settings Approvals       │
└───────────────▲───────────────────────────────┬──────────────────┘
                │ REST /api/* + SSE /api/events  │
┌───────────────┴───────────────────────────────▼──────────────────┐
│ freenet-loophole-server (axum 0.8)                                  │
│  routes · SSE hub · embedded assets (rust-embed) · auth/token    │
├──────────────────────────────────────────────────────────────────┤
│ freenet-loophole-engine                                             │
│  RunSupervisor ── RunState fold ← run_events ── projections       │
│  Planner (deterministic | LLM) · Worker · Analyst/Reporter       │
│  Vector registry + built-in vectors · Oracle/judge · Evidence    │
│  Skills loader · Policy/approvals · Graph projection · Reports   │
│  ports: NodeBackend / TestnetControl                             │
├───────────────────────┬───────────────────────┬──────────────────┤
│ freenet-loophole-store   │ freenet-loophole-freenet │ freenet-loophole-     │
│ SQLite + migrations   │ TestNetworkManager    │ contracts         │
│ blob CAS (blake3)     │ NodeClient (WS+bin)   │ Calliope / Radica │
│ event log + snapshots │ wire capture, import  │ adapters, CBOR,   │
│ repositories          │ diagnostics, logs     │ keys, ids         │
└───────────────────────┴───────────┬───────────┴──────────────────┘
                                    │ freenet network subprocesses (1 gw + N)
                       ┌────────────▼─────────────┐   external nodes (read-only)
                       │ freenet 1.0.0 test peers │◄── ws://127.0.0.1:7509
                       └──────────────────────────┘
```

### 2.1 Process model

- `freenet-loophole serve --addr 127.0.0.1:8787 --data ./data` starts:
  - `AppState`: config, `Store` (SQLite), `BlobStore`, `TestnetManager`, `VectorRegistry`, `SkillCatalog`, `RunSupervisor`, `EventHub` (SSE), `LlmProfiles`.
  - one **RunSupervisor** task: owns run scheduling, executes effects (spawns per-run worker tasks bounded by a semaphore), commits events, updates projections, publishes notices.
  - one **TestnetManager** actor: owns `Option<TestNetwork>` and handles `Start/Stop/Status/NodeLogs/Topology/Diagnostics` commands over an mpsc channel (because `TestNetwork` is not `Clone` and building blocks for seconds).
  - SSE hub fed by a broadcast channel; notices are also re-derivable from run events for catch-up.
- Blocking SQLite calls run on a dedicated writer thread (or `spawn_blocking` with a single `Mutex<Connection>`). One writer connection, WAL, `synchronous=NORMAL`, foreign keys on. Blob writes are atomic (`tmp` + rename).
- External nodes are just `nodes` rows with `role='external'`; a background probe task refreshes reachability every N seconds.
- Graceful shutdown: cancel supervisor, snapshot live testnets' imported-instance state to disk, stop testnet node processes, checkpoint DB, exit (testnet statuses stay `running` so the next boot restores them). On startup: any `runs.status='running'` is recovered (see §5.7); testnets persisted as `starting/running` are re-provisioned automatically under the same ids/names/configs (fresh nodes/ports; imported instances re-materialized from the persisted state snapshots or artifact defaults; records marked `starting` synchronously and restored in the background, with `restarting`/`restarted` SSE events carrying `automatic:true`); `stopped`/`failed` testnets stay stopped/failed with node `alive` flags corrected; orphan blob/evidence files are reported, not deleted.

### 2.2 Design principles

1. **Events are the source of truth for runs.** Domain rows for intents/facts/findings/evidence/approvals are projections of run events; they can be rebuilt. CRUD entities (targets, contracts, instances, testnets, skills, settings) are normal tables.
2. **Effects are pure functions of folded state.** `RunState::apply(event)` is deterministic and I/O-free; the supervisor turns the resulting effects into work. This is subagent-net's core invariant and it buys replay, audit, pause/resume, fork and tests.
3. **Evidence is immutable and content-addressed.** Every claim links to blobs by blake3; every finding links to evidence; a finding is "confirmed" only when its oracle passed. No self-certification.
4. **The oracle is code, the LLM is a guide.** Vectors decide verdicts. LLM output is a proposal/subject to gates.
5. **Deterministic mode is first-class.** With no LLM key, the same runs, vectors, UI and reports work via the deterministic planner.
6. **Real WASM on real nodes.** No mocked contract semantics for accepted findings; optional fake backends for engine-loop unit tests only.
7. **Small dependency surface, one process, one DB.** Avoid sqlx/Postgres/Node build/wasmtime.
8. **The browser is a shared, policy-gated capability.** Agents drive their own page in one shared Chromium process; all browser egress goes through the workbench's loopback proxy so loopback/private targets are blocked independently of the model. Page content is untrusted data and normal tool-call auditing applies.

### 2.3 Shared Chromium browser (`src/browser/`)

Added after the initial workbench (implementation: `src/browser/{manager,net,policy,http,tools,tests}.rs`; full
interface contract in [`docs/plans/browser-and-nix.md`](plans/browser-and-nix.md)).

- **One process, many pages.** `BrowserManager` launches a single headless-new Chromium
  (`chromiumoxide` 0.9, auto-detected or `LOOPHOLE_CHROMIUM_BIN`) lazily on first use with a
  persistent profile at `<data>/browser/profile` and viewport 1440×900
  (`LOOPHOLE_BROWSER_WIDTH/HEIGHT`). Sessions are pages in the shared default context:
  `operator` (the in-app Browser page) and `agent:<agent_id>` (one per worker/reverse agent).
  Agent pages for a run are closed when the run becomes terminal.
- **Egress enforcement.** Chromium is started with
  `--proxy-server=http://127.0.0.1:<proxy>` + `--proxy-bypass-list=<-loopback>` (the latter
  removes Chrome's implicit loopback bypass, verified empirically for HTTP, HTTPS CONNECT and
  WebSocket), so every request — including loopback and WS traffic — hits
  `BrowserProxy` (`net.rs`). The proxy allows public web (after DNS resolution the target must
  be public) and loopback **only** on running lab-testnet node WS/HTTP ports (refreshed from
  the DB, so newly started/stopped testnets take effect); it blocks `:8787`, `:7509`, other
  loopback ports, private/link-local/CGNAT/metadata and special ranges. It handles CONNECT
  tunnels (HTTPS/WSS/WS), plain HTTP forward requests and `Upgrade:` tunnels.
- **Agent tools.** Nine `tools.browser_*` tools (tools role only: worker/reverse; never
  goals/planner/retester; tool counts 63 control / 72 tools): `browser_navigate`,
  `browser_snapshot`, `browser_click`, `browser_type`, `browser_press`, `browser_scroll`,
  `browser_eval`, `browser_screenshot`, `browser_wait`. `browser_snapshot` assigns fresh
  `data-lh-ref` (`e1…e150`) refs to visible interactive elements plus page text; clicks/types
  address those refs or CSS selectors (auto-scrolled into view). Screenshots are saved inside
  the run workspace under `browser/screenshots/`. Navigation is validated twice:
  `src/browser/policy.rs` (`validate_agent_navigation`) in the handler and mirrored in the
  pre-tool hook (`src/subnet/policy.rs::check_browser_navigate`), before the generic
  `allow_hosts` approval ask. Allowed targets: running lab testnet node ports (node dashboard
  `/`, web contracts `/v1/contract/web/<instance_id_b58>/`), free web-allowlist hosts, or
  hosts in `allow_hosts` (operator-approved, max 32, exact / `.suffix` / `*.suffix`);
  private/link-local/metadata and non-testnet loopback are denied even with `allow_hosts`.
- **Operator API + Browser page.** `/api/browser/*` (`http.rs`): `GET /api/browser/status`,
  `POST /api/browser/{session,navigate,history,input,close}`, and
  `GET /api/browser/stream?session=&fps=1..4` — an SSE stream of JPEG frames (`event: frame`,
  base64 data) with `status` events for the live view. The SPA's **Browser** page
  (`#/browser`) renders that stream, has URL bar / back / forward / reload, click / type /
  key / scroll forwarding, a session selector (operator + agent sessions) and a Testnet
  quick-open panel for running testnet node dashboards and deployed web contracts. The
  operator may navigate any public http(s) URL or a running lab-testnet node port; the proxy
  enforces the same rules for subresources, redirects and page JavaScript.
- **Safety.** Agent browser sessions are pages of a workbench-managed Chromium outside the
  agent sandbox; the sandbox's own network isolation is unchanged. `/api/browser/*` is
  loopback-only operator API; agent use goes through the audited MCP tool path. Disable the
  feature with `LOOPHOLE_BROWSER_DISABLED=1`.

### 2.4 Nix packaging (`flake.nix`, `nix/`)

`flake.nix` packages the workbench for Nix/NixOS: `packages.default` (wrapped
`freenet-loophole` with embedded UI and assets/skills/prompts), `packages.subnet`,
`devShells.default` (Rust, Node, Chromium, bwrap, Nix, sandbox helpers), `checks` and
`nixosModules.default` (`services.loophole` systemd service with options for the binary,
data dir, bind address, environment file, embedded testnet, `freenet`/`fdev`/`subnet`/
toolbox/source paths, Chromium binary and extra args). Host-local inputs not in nixpkgs stay
module options or flake outputs. Usage is documented in [`docs/NIX.md`](NIX.md).

---

## 3. Crate layout and dependencies

### 3.1 Workspace (7 crates + binary)

> **Implementation note (current session):** the code being built right now is **one crate** (`freenet-loophole`, `src/{model,db,state,freenet,attacks,pipeline,server}.rs`). The 7-crate split below is the reference design used to keep module boundaries and ownership clear; read §4.7 for the single-crate module mapping before creating any Cargo packages. **Do not create 7 crates.**

```
freenet-loophole/
  Cargo.toml                      # [workspace] resolver=3, edition 2024, shared deps
  crates/
    loophole-core/                   # pure domain; no I/O
    loophole-contracts/              # Freenet contract adapters/codecs; pure (no network)
    loophole-store/                  # SQLite migrations + repositories + blob CAS
    loophole-freenet/                # testnet manager, node client/wire, import, diagnostics
    loophole-engine/                 # vectors, run supervisor, planners, LLM, skills, reports
    loophole-server/                 # axum REST+SSE, embedded SPA, auth
    freenet-loophole/                # binary: clap CLI (`serve` + client/offline commands)
  web/                            # static SPA (no build step)
  skills/                         # SKILL.md catalog
  tools/                          # small helper scripts (fixtures, wire dump, smoke)
  fixtures/                       # test contracts/states (populated; see §11)
  docs/ research/ target/ probes/ # existing skeleton dirs
```

**[decision] Why this split:** matches the natural ownership boundaries and lets agents work in parallel with disjoint write scopes: contracts/adapters (agent A), freenet/testnet (agent B), engine/vectors (agent C), store/server/UI (agent D), skills/docs (agent E). If the team is 2 people, merge `loophole-contracts` into `loophole-core` and `loophole-store` into `loophole-server` without changing module boundaries.

| Crate | Responsibility | Depends on | I/O? |
|---|---|---|---|
| `loophole-core` | IDs, enums, `RunSpec`, `RunEvent`, `RunState`, `apply`, `effects`, planner types, vector metadata/outcome/oracle types, policy/approval types, graph node/edge types, evidence draft types, report model | serde, serde_json, thiserror, uuid, blake3 (hex helpers only) | no |
| `loophole-contracts` | code/instance identity (blake3, base58), CBOR helpers, `CalliopeBoard`, `CalliopeThread`, `FreepicBlob`, `WebContainer`, `RadicaFeed/Log/Media`, generic raw, sandbox key/params derivation, summaries/deltas/signatures, classification (`identify`) | core, blake3, bs58, ciborium, serde, ed25519-dalek, rand, hex, xz2+tar (site extract, optional) | no |
| `loophole-store` | `Store` (rusqlite), migrations, repos for CRUD entities, run log/snapshot, projections, blob CAS, graph annotations, audit, rebuild | core, contracts, rusqlite, blake3, serde_json | local disk |
| `loophole-freenet` | `TestNetworkManager`, `NodeClient` (WS/bincode/wire capture), `NodeBackend` impl, import-from-live, seed/put/get/update, diagnostics, logs, topology, external nodes | core, contracts, freenet-stdlib, freenet-test-network, tokio, tokio-tungstenite, bincode, bs58, reqwest (HTTP web route optional) | network + subprocesses |
| `loophole-engine` | `Vector` trait + registry + built-in vectors/packs, oracle runner, `RunSupervisor`, deterministic planner, LLM planner/analyst, skills loader, policy, report generator, graph projection, export | core, contracts, store, freenet, reqwest, serde_json, tokio, async-trait | orchestration |
| `loophole-server` | `AppState`, axum router, handlers, SSE hub, auth, static assets, error mapping, CORS/loopback guard | engine, store, freenet, axum, tower-http, rust-embed, tokio-stream | HTTP |
| `freenet-loophole` (bin) | clap CLI: `serve`, `init`, client subcommands, offline commands | server, engine, store, anyhow, clap, reqwest | yes |

### 3.2 Dependency choices (versions/features)

| Need | Choice | Why / notes |
|---|---|---|
| Async runtime | `tokio 1` — `rt-multi-thread, macros, net, sync, time, signal, process, fs, io-util` | testnet builder + axum + reqwest |
| HTTP server | `axum 0.8` (+ `tokio`), `tower-http 0.6` (`trace`, `compression-gzip`, `limit`), `tokio-stream 0.1` | SSE via `axum::response::sse`; no WebSocket needed for UI |
| JSON | `serde 1`, `serde_json 1` (`preserve_order`) | event payloads/envelopes; order for JSON viewer |
| YAML frontmatter | `serde_yaml_ng` (or `serde_yaml 0.9`) + a tiny fallback splitter | only for SKILL.md frontmatter; failure must not crash startup |
| SQLite | `rusqlite 0.39` (`bundled`) | single-writer WAL; no async DB layer; simplest for one team; avoids sqlx compile time and Postgres |
| IDs | `uuid 1` (`v7`, `serde`) | time-sortable external IDs; run short prefix derived for projection IDs |
| Errors/tracing | `thiserror 2`, `anyhow 1`, `tracing`, `tracing-subscriber` (`env-filter`) | `LOOPHOLE_LOG=info,loophole_engine=debug` |
| Hashing | `blake3 1` + `sha2 0.10` | blake3 for Freenet identity/CAS; sha256 recorded alongside for external verifiers |
| CBOR | `ciborium 0.2` | calliope/radica state and deltas are CBOR; keep raw bytes + typed views |
| Signatures/keys | `ed25519-dalek 2`, `rand 0.8`, `rand_chacha 0.3` (seeded), `getrandom` | sandbox owner keys + crafted signed removals/pins; deterministic seeds in tests |
| Freenet node API | `freenet-stdlib 0.12.4` (`net`), `tokio-tungstenite 0.27`, `bincode 1.3`, `futures-util 0.3`, `bs58 0.5` | exact types for `ClientRequest`/`ContractRequest`/`UpdateData`; raw WS gives byte-exact wire evidence |
| Testnet | `freenet-test-network 0.1.25` | embedded 1 gateway + N peers; LGPL |
| LLM | `reqwest 0.12`/`0.13` (`json`, `rustls-tls`, `stream`) + manual SSE parsing (or `eventsource-stream 0.2`) | OpenAI-compatible `/chat/completions`; no vendor SDK |
| CLI | `clap 4` (`derive`, `env`) | one binary, subcommands |
| Web assets | `rust-embed 8`, `mime_guess 2` | embed `web/`; dev serves from disk |
| CBOR/site | `xz2`, `tar` (optional feature `site-import`) | extract web-container tar from state; can be deferred |
| MCP | `rmcp 3` behind feature `mcp` | optional; maps a handful of service calls to tools |
| Tests | `tempfile 3`, `tower 0.5` (`util`), `http-body-util 0.1`, `wiremock 0.6` (or a local axum mock) | API/LLM mock tests |

**Avoid:** `sqlx` (compile/codegen + dual-DB overhead), Postgres, `wasmtime` (node runs contracts), `freenet-core` as a dependency (huge; we only need stdlib types + test-network), React/Next/Vite toolchains for the UI, `rmcp` in the default build, `openssl` (use rustls).

**Build footprint:** workspace `[profile.dev] debug = "line-tables-only"`, `[profile.dev.package."*"] debug = false`; consider `CARGO_TARGET_DIR=target` (default) or a shared `../.cargo-target` to reuse compiled deps. `freenet-stdlib`'s flatbuffers/bs58 and `freenet-test-network` are modest; axum/tokio/reqwest are the bulk. Do not enable `rmcp`/`xz2`/`tar` unless needed.

### 3.3 Licensing

- **Freenet deps are LGPL-3.0-only** (`freenet-stdlib`, `freenet-test-network`). Dynamic/static linking in a Rust binary is generally acceptable for a local tool; if distributed, keep object files/relinkability or ship source and note the LGPL obligations. Record in `THIRD_PARTY.md`.
- **subagent-net is MIT**: adapting `agent.rs`/`replay.rs`/`llm` code requires preserving copyright + MIT notice (its Cargo asserts MIT; no LICENSE file exists in the checkout — copy the notice from its `Cargo.toml`/repo when vendoring). Keep attribution in `NOTICE`.
- **artex is AGPL-3.0**: do not copy Go code; skills/prose are also AGPL. Two lawful paths: (a) license freenet-loophole **AGPL-3.0-or-later** and adapt artex prose with attribution; or (b) clean-room reimplement the concepts and write original skills/report text. **Current implementation declares `license = "MIT"` in `Cargo.toml`** → take path (b) (original skills/report text, no artex prose copying); only switch to AGPL if the lead decides to. The design below works under either.
- Target WASM (Calliope, Radica): not ours; do not commit third-party wasm unless its license permits; keep fixtures external/configurable (`LOOPHOLE_FIXTURES_DIR`) and record hashes.

---

## 4. Domain model and persistence

### 4.1 Core concepts

| Concept | Meaning | Identity |
|---|---|---|
| **Target** | An engagement/scope: named set of contracts/instances/nodes with allowed vector classes, external-mutation policy and budgets | `tgt_<ulid>` |
| **Contract** | A Freenet contract *code* (WASM) + metadata; one code hash may back many instances | `code_hash_hex` (PK), display base58 `code_hash_b58` |
| **Instance** | A contract key: `(code_hash, params)`; `instance_id = blake3(code_hash ‖ params)`; state is the latest captured bytes | `instance_id_hex` (PK), display base58 address |
| **Sandbox instance** | An instance created by the tool with a generated owner keypair and derived params, for signed-vector experiments; `sandbox_of` links it to the target instance it models | `instance_id_hex` + `kind='sandbox'` |
| **Owner key** | Test-only ed25519 keypair used to sign crafted admin operations on sandbox instances; never a real target key | `key_<ulid>`, private key file `keys/<id>.key` 0600 |
| **Testnet** | A managed set of embedded `freenet` processes (1+ gateways/N peers) | `tn_<ulid>` |
| **Node** | A member of a testnet (`role=gateway|peer`) or an external node (`role=external`) | `node_<ulid>` |
| **Vector** | An executable attack experiment with metadata, preconditions, crafted input, oracle and evidence policy | stable string id e.g. `CB-VALIDATE-ZERO-SIG` |
| **Run** | One event-sourced execution of a strategy over a target/instances/vectors | `run_<ulid>` |
| **Goal** | A stated objective within a run (root goal + decomposed subgoals) | `g_<run8>_<seq>` |
| **Intent** | A proposed unit of work: run vector V on instance I with args A; or seed/snapshot/probe | `i_<run8>_<seq>` |
| **Fact** | An observed/inferred statement produced by a vector or the analyst, with evidence links and confidence | `fa_<run8>_<seq>` |
| **Evidence** | Immutable, hash-addressed capture bundle (input bytes, request/response, state before/after, logs) | `ev_<run8>_<seq>_<idx>` (or `ev_imp_<hash>`) |
| **Finding** | A vulnerability claim bound to an instance/vector, severity/class, repro, evidence; status/verification separate | `fnd_<run8>_<seq>` |
| **Report** | Rendered deliverable (markdown/JSON) for a target or run | `rep_<ulid>` |
| **Skill** | A `SKILL.md` playbook with frontmatter + body + optional references | `name` (kebab-case) |
| **Policy / Approval** | Rules for what a run may do; pending decisions are events; decisions are audit-logged | `ap_<run8>_<seq>` |
| **Dual graph** | *Asset graph* = what exists (target → contract → instance → node, sandbox derivations); *Exploration graph* = what was tried and what it showed (goal → intent → vector → evidence/fact → finding) | derived + annotation edges |

### 4.2 SQLite schema

All tables live in `crates/loophole-store/migrations/0001_init.sql` (applied via `PRAGMA user_version`; forward-only migrations). Timestamps are **unix milliseconds** (`INTEGER`). JSON is `TEXT`. Booleans are `INTEGER` 0/1. `run_events` and blobs are append-only.

```sql
-- meta / settings -----------------------------------------------------------
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);            -- schema_version, instance_ulid, created_at
CREATE TABLE settings(key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_at INTEGER NOT NULL);
-- no secrets in settings: API keys come from env or data/secrets.json (0600)

-- scope / targets -----------------------------------------------------------
CREATE TABLE targets(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'contract-set',        -- contract-set | single-contract | site | external-node
  scope_json TEXT NOT NULL DEFAULT '{}',             -- {instances:[], nodes:[], allowed_classes:[], allow_external_mutation:false, max_requests_per_min, notes}
  status TEXT NOT NULL DEFAULT 'active',             -- active | archived
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);

-- contracts / instances ------------------------------------------------------
CREATE TABLE contracts(
  code_hash_hex TEXT PRIMARY KEY, code_hash_b58 TEXT NOT NULL,
  name TEXT NOT NULL DEFAULT '', archetype TEXT NOT NULL DEFAULT 'unknown', -- board|thread|blob|web|radica-feed|radica-log|radica-media|unknown
  adapter TEXT NOT NULL DEFAULT 'generic',           -- calliope-board|calliope-thread|freepic-blob|web-container|radica-feed|...|generic
  wasm_blob TEXT NOT NULL,                            -- blake3 hash of raw wasm
  wasm_size INTEGER NOT NULL, stdlib_version TEXT,    -- from wasm strings when detectable
  notes TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL
);
CREATE TABLE instances(
  instance_id_hex TEXT PRIMARY KEY, instance_id_b58 TEXT NOT NULL,
  contract_id TEXT NOT NULL REFERENCES contracts(code_hash_hex),
  target_id TEXT REFERENCES targets(id) ON DELETE SET NULL,
  label TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT 'target', -- target | sandbox | seed
  params_blob TEXT NOT NULL,                          -- raw params bytes
  state_blob TEXT,                                    -- latest captured/imported state blob (nullable if unknown)
  state_size INTEGER NOT NULL DEFAULT 0,
  sandbox_of TEXT REFERENCES instances(instance_id_hex), -- set for sandboxes
  owner_key_id TEXT REFERENCES owner_keys(id),
  classification_json TEXT NOT NULL DEFAULT '{}',     -- adapter guesses, scores, derived hints
  tags_json TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE owner_keys(
  id TEXT PRIMARY KEY, public_key_hex TEXT NOT NULL UNIQUE, secret_key_file TEXT NOT NULL,
  purpose TEXT NOT NULL,                              -- sandbox owner / web publisher
  created_at INTEGER NOT NULL
);
CREATE TABLE instance_snapshots(                       -- optional conveniences beyond evidence
  id INTEGER PRIMARY KEY AUTOINCREMENT, instance_id TEXT NOT NULL REFERENCES instances(instance_id_hex),
  state_blob TEXT NOT NULL, state_size INTEGER NOT NULL, source TEXT NOT NULL, -- import|baseline|after|manual
  node_id TEXT, evidence_id TEXT, captured_at INTEGER NOT NULL
);

-- testnets / nodes -----------------------------------------------------------
CREATE TABLE testnets(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, backend TEXT NOT NULL DEFAULT 'local',
  config_json TEXT NOT NULL,                          -- {gateways, peers, binary_path, preserve_dirs, connectivity_timeout_s, base_dir}
  status TEXT NOT NULL,                               -- starting|running|stopping|stopped|failed
  run_root TEXT, binary_version TEXT, started_at INTEGER, stopped_at INTEGER, error TEXT,
  restart_count INTEGER NOT NULL DEFAULT 0, last_restarted_at INTEGER,
  created_at INTEGER NOT NULL
);
-- testnet names are unique across all records (trimmed, case-insensitive index);
-- legacy rows are migrated/deduplicated on open.
CREATE UNIQUE INDEX idx_testnets_name ON testnets(name COLLATE NOCASE);
CREATE TABLE nodes(
  id TEXT PRIMARY KEY, testnet_id TEXT REFERENCES testnets(id) ON DELETE CASCADE,
  role TEXT NOT NULL,                                 -- gateway|peer|external
  label TEXT NOT NULL DEFAULT '', ws_url TEXT NOT NULL, http_url TEXT,
  network_address TEXT, ws_port INTEGER, network_port INTEGER, pid INTEGER,
  data_dir TEXT, log_path TEXT,
  read_only INTEGER NOT NULL DEFAULT 1,               -- external nodes default read-only
  status TEXT NOT NULL DEFAULT 'unknown',             -- unknown|starting|online|offline|failed
  last_seen_at INTEGER, last_error TEXT, created_at INTEGER NOT NULL
);

-- vector registry mirror (source of truth = code registry, synced on startup) -
CREATE TABLE vectors(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, class TEXT NOT NULL, summary TEXT NOT NULL,
  archetypes_json TEXT NOT NULL DEFAULT '[]', risk TEXT NOT NULL DEFAULT 'state_mutating',
  requires_approval INTEGER NOT NULL DEFAULT 0, params_schema_json TEXT NOT NULL DEFAULT '{}',
  version INTEGER NOT NULL DEFAULT 1, enabled INTEGER NOT NULL DEFAULT 1, synced_at INTEGER NOT NULL
);

-- runs (event-sourced) + projections -----------------------------------------
CREATE TABLE runs(
  id TEXT PRIMARY KEY, target_id TEXT NOT NULL REFERENCES targets(id),
  testnet_id TEXT REFERENCES testnets(id), strategy TEXT NOT NULL, -- deterministic|llm|manual
  status TEXT NOT NULL,                               -- queued|running|paused|waiting_approval|completed|failed|cancelled
  phase TEXT NOT NULL DEFAULT 'idle', autonomy TEXT NOT NULL DEFAULT 'lab',
  spec_json TEXT NOT NULL, parent_run_id TEXT REFERENCES runs(id), fork_at_seq INTEGER,
  budget_json TEXT NOT NULL, usage_json TEXT NOT NULL DEFAULT '{}',
  error TEXT, started_at INTEGER, ended_at INTEGER, created_at INTEGER NOT NULL
);
CREATE TABLE run_events(
  run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE, seq INTEGER NOT NULL,
  kind TEXT NOT NULL, payload_json TEXT NOT NULL, at_ms INTEGER NOT NULL,
  PRIMARY KEY(run_id, seq)
);
CREATE TABLE run_snapshots(run_id TEXT PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE, seq INTEGER NOT NULL, state_json TEXT NOT NULL, updated_at INTEGER NOT NULL);

-- projections (derived from run_events; ids deterministic; rebuild_run can drop+replay) --
CREATE TABLE intents(
  run_id TEXT NOT NULL, intent_id TEXT NOT NULL, seq INTEGER NOT NULL, goal_id TEXT,
  kind TEXT NOT NULL,                                 -- vector|seed|snapshot|probe|report
  vector_id TEXT, instance_id TEXT, args_json TEXT NOT NULL DEFAULT '{}',
  priority INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL, -- proposed|running|done|failed|blocked|skipped|aborted
  source TEXT NOT NULL, rationale TEXT, verdict TEXT, error TEXT,
  created_at INTEGER NOT NULL, started_at INTEGER, ended_at INTEGER,
  PRIMARY KEY(run_id, intent_id)
);
CREATE TABLE facts(
  run_id TEXT NOT NULL, fact_id TEXT NOT NULL, seq INTEGER NOT NULL, intent_id TEXT,
  kind TEXT NOT NULL, statement TEXT NOT NULL, confidence TEXT NOT NULL, -- observed|inferred|hypothesis
  source TEXT NOT NULL, evidence_ids_json TEXT NOT NULL DEFAULT '[]', data_json TEXT,
  created_at INTEGER NOT NULL, PRIMARY KEY(run_id, fact_id)
);
CREATE TABLE findings(
  run_id TEXT NOT NULL, finding_id TEXT NOT NULL, seq INTEGER NOT NULL, intent_id TEXT,
  target_id TEXT, instance_id TEXT, contract_id TEXT, vector_id TEXT,
  title TEXT NOT NULL, severity TEXT NOT NULL,        -- critical|high|medium|low|info
  class TEXT NOT NULL,                                -- validation-bypass|replay|backdating|order|spoofing|resource|host|...
  status TEXT NOT NULL DEFAULT 'proposed',            -- proposed|verified|confirmed|false_positive|duplicate|needs_retest|dismissed
  verification TEXT NOT NULL DEFAULT 'unverified',    -- unverified|oracle_passed|oracle_failed
  confidence TEXT NOT NULL DEFAULT 'observed',
  summary TEXT NOT NULL, root_cause TEXT, impact TEXT,
  repro_json TEXT, evidence_ids_json TEXT NOT NULL DEFAULT '[]', counterevidence TEXT,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  PRIMARY KEY(run_id, finding_id)
);
CREATE INDEX findings_by_target ON findings(target_id, severity, status);
CREATE TABLE evidence(
  id TEXT PRIMARY KEY, run_id TEXT, seq INTEGER, idx INTEGER, intent_id TEXT, finding_id TEXT,
  kind TEXT NOT NULL,                                 -- wasm|params|state|delta|request|response|wire_request|wire_response|node_log|diagnostic|command|diff|environment|note
  role TEXT NOT NULL,                                 -- input|baseline|attack|result|counterevidence|environment|log
  label TEXT NOT NULL, mime TEXT NOT NULL DEFAULT 'application/octet-stream',
  inline_json TEXT,                                    -- small structured metadata (headers, timings, logical request)
  blob_hashes_json TEXT NOT NULL DEFAULT '[]', sha256_manifest TEXT,
  created_at INTEGER NOT NULL
);
CREATE TABLE approvals(
  run_id TEXT NOT NULL, approval_id TEXT NOT NULL, seq INTEGER NOT NULL, intent_id TEXT,
  action TEXT NOT NULL, summary TEXT NOT NULL, detail_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'pending',             -- pending|approved|denied|expired
  decided_by TEXT, reason TEXT, decided_at INTEGER, created_at INTEGER NOT NULL,
  PRIMARY KEY(run_id, approval_id)
);

-- skills / reports / llm / audit / graph annotations --------------------------
CREATE TABLE skills(
  name TEXT PRIMARY KEY, version TEXT, description TEXT NOT NULL, path TEXT NOT NULL,
  body_hash TEXT NOT NULL, archetypes_json TEXT NOT NULL DEFAULT '[]', vectors_json TEXT NOT NULL DEFAULT '[]',
  enabled INTEGER NOT NULL DEFAULT 1, loaded_at INTEGER NOT NULL, last_used_at INTEGER, use_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE skill_usage(id INTEGER PRIMARY KEY AUTOINCREMENT, skill_name TEXT NOT NULL, run_id TEXT, reason TEXT, created_at INTEGER NOT NULL);
CREATE TABLE reports(
  id TEXT PRIMARY KEY, target_id TEXT, run_id TEXT, title TEXT NOT NULL, format TEXT NOT NULL, -- md|json
  content_blob TEXT NOT NULL, summary_json TEXT NOT NULL DEFAULT '{}', created_at INTEGER NOT NULL
);
CREATE TABLE llm_profiles(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, base_url TEXT NOT NULL, model TEXT NOT NULL,
  api_key_env TEXT, max_tokens INTEGER NOT NULL DEFAULT 4096, temperature REAL NOT NULL DEFAULT 0.2,
  enabled INTEGER NOT NULL DEFAULT 1, is_default INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
);
CREATE TABLE llm_calls(                                 -- audit; also derivable from events
  id TEXT PRIMARY KEY, run_id TEXT, role TEXT, profile_id TEXT, request_json TEXT, response_json TEXT,
  usage_json TEXT, error TEXT, created_at INTEGER NOT NULL
);
CREATE TABLE audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, detail_json TEXT NOT NULL DEFAULT '{}');
CREATE TABLE graph_edges(                               -- explicit/LLM/manual edges; base graph is derived on read
  id INTEGER PRIMARY KEY AUTOINCREMENT, graph TEXT NOT NULL, from_node TEXT NOT NULL, to_node TEXT NOT NULL,
  relation TEXT NOT NULL, props_json TEXT NOT NULL DEFAULT '{}', run_id TEXT, source TEXT NOT NULL DEFAULT 'manual',
  created_at INTEGER NOT NULL, UNIQUE(graph, from_node, to_node, relation, run_id)
);
```

**Notes / decisions**

- **Natural keys** for contracts/instances (`code_hash_hex`, `instance_id_hex`) make imports idempotent: importing the same wasm/params twice updates metadata, never duplicates. `state_blob` is "latest captured"; history is in evidence + `instance_snapshots`; findings/repro point at exact evidence hashes, never "latest".
- **Events vs projections:** every run-domain mutation is an event; projections are maintained in the same SQLite transaction as the event append (`append_event` does insert event + apply projection + upsert run summary). `POST /api/runs/{id}/rebuild` (admin) drops projections for a run and replays the log — this is the consistency check and the fork mechanism.
- **Deterministic projection IDs:** `intent_id = "i_<run8>_<seq>"`, `fact_id = "fa_<run8>_<seq>"`, `finding_id = "fnd_<run8>_<seq>"` where `seq` is the sequence of the event that created it and `run8` is the first 8 chars of the run's ULID (suffix to avoid collisions). Evidence `id = "ev_<run8>_<seq>_<idx>"`. IDs are opaque to the UI; the API also accepts bare `seq` for events. Fork copies events 1..=at into a new run; projection replay regenerates ids under the new run prefix; evidence blobs are shared by content hash (cross-run references allowed; evidence rows can be copied or created with `run_id` of the fork; simplest: evidence rows are global and `run_id` is provenance, fork re-emits `EvidenceRecorded` referencing the same blobs/hashes).
- **State/history:** each instance state snapshot stores raw bytes in CAS; pretty views are computed by adapters on request (`/api/instances/{id}/view`), so no lossy JSON is authoritative.
- **Secrets:** LLM API keys and any node tokens are read from env (`LOOPHOLE_LLM_API_KEY`, `OPENAI_API_KEY`) or `data/secrets.json` (0600). Never put them in `settings` or events; redact in logs (`Authorization` headers never logged). Approval/audit records are plaintext.
- **Audit:** CRUD ops, approval decisions, settings changes, testnet start/stop and report generation append `audit_log`. Run events are themselves the audit for runs.

### 4.3 Blob / evidence store

- CAS root: `<data>/blobs/<hash[0..2]>/<hash>`; hash = blake3-256 lowercase hex; write via temp file in same dir + atomic rename; `blobs(hash PK, sha256, size, mime, ref_hint, created_at)`; verify on read when `?verify=1`.
- Blob `ref_hint` is advisory (`evidence`, `wasm`, `state`, `export`); GC is manual (`POST /api/admin/gc?dry_run=1`) and never removes blobs referenced by evidence rows, findings, instances, contracts or reports.
- Evidence **draft** (produced by vectors/runtime) → `EvidenceRecorded` event → `evidence` projection row. The bundle for a finding is materialized on demand: all evidence linked to the finding/intent plus blobs; JSON manifest sorted by id with hashes/sizes; downloadable as a directory or tar (`/api/findings/{id}/bundle`).
- **Wire evidence:** the `loophole-freenet` node client records the exact bincode request bytes sent and the exact binary response frame(s) received (after chunk reassembly, also raw chunk metadata), plus the logical JSON view. `inline_json` holds `{node, ws_url, method, logical_request, duration_ms, outcome, error}`. State/params/wasm blobs are stored separately. Blobs are the bytes; evidence rows explain roles.
- **Evidence roles** (borrow artex's binding roles): `baseline` (before state/snapshot), `attack` (crafted input / wire request), `result` (after state/response), `counterevidence` (negative control), `environment` (binary version, testnet config, seed, node ids), `log` (node logs excerpt).
- **Environment evidence** is captured once per run: `{freenet_version, stdlib_version_crate, testnet:{gateways,peers,run_root,node_ids}, binary_sha256, seed, started_at}`; and per vector when nodes differ.

### 4.4 Dual graph

The two graphs are **projections** computed by `loophole-engine::graph` from authoritative tables/events (cheap at this scale: tens–hundreds of nodes), plus optional persisted `graph_edges` for analyst annotations (`source='llm'|'manual'`).

**Asset graph** — *what exists*:
- nodes: `target`, `contract` (code hash), `instance` (address + params), `sandbox` (instance kind sandbox), `node`, `testnet`
- edges: `target --has_contract--> contract`; `contract --instantiated_as--> instance`; `instance --hosted_on--> node`; `instance --sandbox_of--> instance`; `instance --state_at--> state_snapshot` (optional evidence node); `testnet --contains--> node`; `contract --related_to--> contract` (e.g. board→thread via params)
- answers: what is in scope, what code/instances exist, where they run, which sandboxes model which target instance.

**Exploration graph** — *what was tried and what it showed*:
- nodes: `goal`, `intent`, `vector`, `evidence`, `fact`, `finding`
- edges: `goal --spawns--> intent`; `intent --runs--> vector`; `intent --on--> instance`; `intent --yields--> evidence`; `intent --yields--> fact`; `fact --supports--> finding`; `evidence --proves--> finding`; `intent --derived_from--> fact` (follow-ups); `finding --about--> instance`; `goal --proven_by--> finding`
- lineage is the chain artex describes: goal → intent → fact → next intent → finding; `anchors` are implicit through `on`/`about` edges to instances in the asset graph.
- answers: coverage (which vector × instance pairs attempted), why a finding exists, what was tried and failed, what to do next.

**API shape:** `GET /api/graph?graph=asset|exploration|both&target=&run=&instance=&depth=` returns `{nodes:[{id,kind,label,subtitle,ref,props}], edges:[{from,to,relation,props}], generated_at}`. Node `id` namespaced (`asset:instance:<hex>`, `exp:<run>:intent:<id>`). The UI does layout client-side. Manual edges `POST /api/graph/edges` with validation that both endpoints exist.

### 4.5 Target import and materialization

**Import** creates/updates a `contract` (wasm blob, code hash) and an `instance` (params, state). Three sources:

1. **Files** — `POST /api/import/files` JSON with base64 blobs or `multipart/form-data`: `wasm` (required), `params` (required to make an instance), `state` (optional at first), `name`, `archetype`, `target_id`. Compute code hash = blake3(wasm), instance id = blake3(code_hash ‖ params); verify any supplied address matches; store blobs.
2. **Live node (read-only)** — `POST /api/import/live` `{node_id, address_b58, target_id?, return_code:true}`: resolve base58 → 32-byte instance id; WS `ContractRequest::Get{key, return_contract_code:true, subscribe:false}`; on `GetResponse{key, contract, state}` store wasm/params/state, recompute hashes and assert they equal the returned key (mismatch = evidence, fail closed). **No mutation** is ever sent to the source node. Also `GET` works on an external node like 7509; that node is never modified.
3. **Site bundle (M3)** — from a web-container state (`u64be metadata_len ‖ CBOR metadata ‖ u64be web_len ‖ xz(tar)`), extract `contracts/*.wasm` and version.json; optionally register embedded contracts with `params` derived by adapters for known apps (Calliope board/thread/blob). Requires `xz2`+`tar`; optional feature `site-import`. Alternatively import a directory of files.

**Classification** (`loophole-contracts::identify`): ordered heuristics + confirmation:
- wasm strings/sections (`calliope-board-remove-v1`, `calliope-remove-v1`, `radica/log/v2`, `format` checks); state CBOR key fingerprints (`threads/removals/pins`, `posts/removals`, `entries`); params shape (board `0x01‖owner32‖slug`, thread `0x01‖owner32‖nonce16‖tag`, blob params = 32B hash, web params = 32B ed25519 pubkey); size.
- result: `{archetype, adapter, confidence, reasons[], parsed:{...}}`; stored on instance/contract; user can override via `POST /api/instances/{id}/classify`.
- unknown code → `generic`; generic raw vectors still work (no schema knowledge needed).

**Materialization onto a testnet** (`POST /api/instances/{id}/seed {testnet_id, mode}`):
- `clone`: PUT the stored wasm+params+state to selected nodes, using the real target params. Works for validation/unauth/raw vectors when `validate_state` accepts the captured state. Does not give us the owner key for signed operations.
- `sandbox`: requires an adapter. Generate an owner keypair (`owner_keys`), derive params (e.g., board: `0x01‖owner‖slug`; thread: `0x01‖owner‖nonce‖tag`; blob: hash; web: pubkey), build a minimal valid state (or a clone if structurally compatible) with the adapter, store as an instance `kind='sandbox'`, PUT it. **All signed-vector tests use sandbox instances**; unsigned/raw tests may use either sandbox or clone of the real target.
- Seed strategy: PUT to the gateway, then GET from every node and compare state hash; if a node doesn't have it within timeout, PUT directly to that node; repeat up to N attempts. Record per-node outcome as evidence (`baseline`/`environment`). PUT on all nodes is idempotent for identical bytes. `mode` `broadcast` (PUT each node) is the simple default; `replicate` (PUT one, wait for GET on all) documents propagation behavior.
- Never seed a sandbox with real target params: the generated key can't match; the adapter refuses if `sandbox_of` is set and key is target-owned.

**State views:** `GET /api/instances/{id}/view` returns adapter-parsed JSON (bytes as hex, counts, limits, timestamps, signature validity summary) for the UI and the LLM. Raw bytes always downloadable from CAS.

### 4.6 Node and testnet config

- Testnet record created with config `{gateways: 1, peers: 2, binary_path: null (auto), preserve_dirs: true, connectivity_timeout_s: 60, base_dir: "<data>/testnets"}`.
- `FREENET_TEST_NETWORK_BASE_DIR` is process-global and read when building; set it **once at startup** from config (`<data>/testnets`) before any build. `TestNetwork` run_root lands there; record it on the testnet; copy node logs into evidence at stop if needed.
- Defaults: `gateways=1, peers=2` for replication/order tests; `1+1` for fast lab experiments; `1+0` is allowed but gives no peers to compare. Build waits for connectivity (`require_connectivity` default; `connectivity_timeout` 60s).
- External nodes: `POST /api/nodes {ws_url, label, read_only=true}`; not owned by the manager; no logs local unless `http_url`; diagnostics via WS. Default read-only; mutation gated by target scope (`allow_external_mutation`) + approval event. **Hard guard:** a built-in deny for `127.0.0.1:7509` mutations unless env `LOOPHOLE_ALLOW_LIVE_MUTATION=1` is explicitly set; even then, policy asks. The prior audit's rule "do not touch 7509 or live node state" is enforced in code, not just docs.

---

## 4.7 Implementation note — single-crate mapping (current session)

**[decision, lead] The implementation is one crate** (`freenet-loophole`, `src/` modules), not the 7 crates above. The reference split is retained in this document only as a map of ownership boundaries; **do not create 7 crates**. The module mapping is:

| `src/` module | Absorbs (reference crate) | Contents |
|---|---|---|
| `model.rs` | `loophole-core` | IDs/enums (`Target`, `Instance`, `VectorMeta`, `RunSpec`, `RunEvent`, `Effect`, `Phase`, `Verdict`, `FindingDraft`, `EvidenceDraft`, `Risk`, `Autonomy`, `ApprovalAction`), serializable payload structs, error types |
| `db.rs` | `loophole-store` | SQLite open/migrate (embedded SQL, `PRAGMA user_version`), repositories for CRUD entities, `append_event` + projection upserts, snapshots, blob CAS, rebuild, audit |
| `state.rs` | `loophole-core` (`run`/`planner`) | `RunState`, `apply(event)`, `effects()`, deterministic planner decision (`next_plan`), replay/fork helpers, phase/status derivation, budget accounting |
| `freenet.rs` | `loophole-freenet` + `loophole-contracts` (identity/CBOR) | `TestNetworkManager` actor, `NodeClient` (WS+bincode+wire capture), import-from-live/seed, diagnostics/logs/topology, external nodes, code/instance identity, CBOR/params helpers, sandbox keys; **contract adapters (`CalliopeBoard`, `CalliopeThread`, `FreepicBlob`, `WebContainer`, `Radica*`) may live here or in `attacks/adapters.rs`** |
| `attacks.rs` | `loophole-engine` (vectors) | `Vector` trait, registry, built-in vectors, vector packs, oracle/judge, baseline→attack→after runner, evidence bundle assembly, crafted updates via adapters |
| `pipeline.rs` | `loophole-engine` (supervisor/LLM/skills/reports) | `RunSupervisor` (effects → execution → event commit → SSE notify), deterministic planner, LLM planner/analyst client, skills loader + selection, policy/approval enforcement, report generator, graph projection, export |
| `server.rs` | `loophole-server` | Axum router, REST handlers, SSE hub, static embedded `web/`, auth/token, error mapping |
| `main.rs` | `freenet-loophole` bin | clap CLI (`serve`, client/offline commands), startup/recovery, shutdown |
| `web/` | SPA | static HTML/CSS/ES modules (see §8) |
| `skills/` | skills catalog | `SKILL.md` + references |

Everything in §5–§12 below describes behavior and interfaces, not mandatory crate boundaries. Where it says "engine", read `pipeline.rs` + `state.rs`; "store" → `db.rs`; "freenet" → `freenet.rs`.

**Minimum module seams worth keeping even in one crate:** (1) `state.rs` fold/planner must stay pure and unit-testable without DB/network; (2) `attacks.rs` vectors talk to nodes only through a small `NodeBackend` trait (so a fake backend can unit-test the loop); (3) `db.rs` owns all SQL; (4) `server.rs` owns no business logic beyond request/response mapping.

## 4.8 Alignment with the implementation in progress

Reality check added after the lead's status note (the code tree is changing while this doc is written). **For what is actually built, `docs/API.md` + `src/model.rs` are authoritative; this document is the design rationale and the target behavior.** No rewrite is required where they differ; prefer the implementation and update this doc later.

| This doc | Implementation now | Note |
|---|---|---|
| 7 crates (§3.1) | **one crate** `freenet-loophole`, modules `src/{model,db,state,freenet,attacks,pipeline,server}.rs` (current tree also has `config.rs`, `keys.rs`, `presets.rs`, `vectors.rs`, `ui.rs`, `server/mod.rs`; `docs/API.md`) | Mapping in §4.7; never create 7 crates |
| License recommendation AGPL/clean-room (§3.3) | `Cargo.toml` declares **MIT** | Stay MIT unless the lead changes it → **clean-room** artex concepts and write **original** skill/report text (do not copy AGPL prose); attribute subagent-net (MIT); note LGPL Freenet deps in `THIRD_PARTY.md` |
| REST surface §10.2 (`/api/bootstrap`, `/api/import/live`, `/api/instances/{id}/seed`, `/api/approvals/...`, `/api/graph`) | `docs/API.md`: `/api/dashboard`; `/api/contracts` presets (calliope/radica) + `/api/contracts/{id}/wasm`; `/api/testnets/{id}/import` (PUT+GET on every node), `/api/testnets/{id}/smoke`; `/api/instances/{id}/state`, `/manual-update`; `/api/vectors/{id}/run` (single-intent run, synchronous); `/api/runs/{id}/fork` by goal/vectors; `/api/evidence/{id}/raw`; `/mcp` JSON-RPC (tools: list_vectors, list_findings, get_finding, start_run, run_status, run_vector, export_report); reports `md|json|csv` | Implementation's API is a concrete subset/renaming; treat §10.2 as the fuller API backlog (approvals, retest, fork-at-seq, skills usage, audit, SSE filters, review). Keep `docs/API.md` updated as routes land |
| Run event names §5.2 | `AgentEvent` kinds: `spawned`, `plan`, `inbox`, `tool_call`, `tool_result`, `fact`, `finding`, `pause_requested`, `resumed`, `completed`, … with `agent_id`; runs have planner + parallel workers (`worker_count`); SSE kinds `agent_event|run|finding|evidence|testnet|intent|graph|log`; event replay `GET /api/runs/{id}/events?after=<id>` | Same event-sourced idea, different vocabulary; **keep the invariant** (pure fold/replay, findings from evidence, oracle gate) and the richer event list in §5.2 can be folded in incrementally |
| Evidence CAS `<data>/blobs/<2>/<hash>` | `<data>/evidence/<2>/<digest>` (blake3), content-addressed; `/api/evidence/{id}/raw` | Same design, different path; evidence records include request payloads, node responses, before/after states, transcript |
| Vector catalog IDs (CB-*, CT-*, GEN-*, …) | `src/presets.rs` (built-in real calliope/radica presets) + `src/vectors.rs`; `research/architecture/vector-catalog.md` gives oracles/crafting for the catalog | Use vector-catalog.md as the oracle spec; IDs may be mapped in `vectors.rs` |
| Skills (18–20) | `GET /api/skills`, `/api/skills/:id`, `POST /api/skills/reload`; catalog to be populated in `skills/` | Skill format/selection §9 stands; write original text |
| Milestones §12 | Implementation already past M0 skeleton (config/db/keys/model/presets/vectors/server/ui) | Use §12 as remaining scope/priority guidance, not a from-scratch plan |

**Non-negotiable invariants regardless of naming:** (a) a finding is confirmed only when a vector oracle passed on captured baseline/attack/result evidence; (b) `RunState` fold/planner stays pure and replayable; (c) external/7509 nodes are read-only by default; (d) real WASM on a real testnet for accepted findings; (e) no LLM key → deterministic path still works; (f) private keys/API keys never in events or logs.

---

## 5. Event-sourced run model

Adapted from `subagent-net`'s `Agent` (`apply`/`replay`, effects, pause/fork, approvals-as-events, recovery, flight recorder), shrunk to one process, one agent log per run, and Freenet-specific events instead of chat-only events. **The run log is the source of truth**; intents/facts/findings/approvals are projections.

### 5.1 Run spec and state

```rust
pub struct RunSpec {
    pub target_id: String,
    pub instance_ids: Vec<String>,          // empty = all target instances
    pub strategy: Strategy,                 // Deterministic | Llm | Manual
    pub vector_ids: Vec<String>,            // empty = all applicable, in catalog order
    pub max_parallel: u8,                   // default 1 (lab stability); 2 max on testnet
    pub autonomy: Autonomy,                 // Observe | Lab (default) | Engage | Full
    pub budget: Budget,                     // max_intents, max_vectors, max_node_requests, max_tokens, max_wall_secs
    pub llm_profile_id: Option<String>,
    pub skills: Vec<String>,                // empty = auto-select by triggers
    pub seed: u64,                          // deterministic args/nonces
    pub stop_after_first_finding: bool,
    pub testnet_id: Option<String>,         // embedded testnet to use; None = external nodes only / auto
    pub notes: Option<String>,
}
```

`Autonomy`: `Observe` = read-only (import, GET, diagnostics, no PUT/UPDATE); `Lab` (default) = any vector on **embedded testnet sandbox/clone** only, never external; `Engage` = target clone on testnet + external reads, external mutation asks; `Full` = policy decides (no implicit auto-approve except explicit rules).

`RunState` (folded; snapshot every 200 events, like subagent-net):

```rust
pub struct RunState {
    pub run_id: String, pub spec: RunSpec, pub status: RunStatus, pub phase: RunPhase,
    pub seq: u64, pub pause: Option<PauseMode>, pub cancel_requested: bool,
    pub goals: BTreeMap<String, Goal>, pub intents: BTreeMap<String, Intent>,
    pub facts: BTreeMap<String, Fact>, pub findings: BTreeMap<String, Finding>,
    pub approvals: BTreeMap<String, Approval>, pub evidence: BTreeMap<String, EvidenceRef>,
    pub steering: VecDeque<String>, pub notes: Vec<String>,
    pub budget_used: BudgetUsage, pub llm: LlmState, pub skills_used: Vec<String>,
    pub error: Option<String>, pub last_event_seq: u64,
}
```

`RunStatus`: `queued | running | paused | waiting_approval | completed | failed | cancelled`.
`RunPhase`: `planning | executing | verifying | reporting | idle | failed | cancelled` (display only; derived from events).
`PauseMode`: `safe | quick | hard` (borrow subagent-net's table: `safe` = finish current round then stop; `quick` = stop before next intent, let in-flight node call finish; `hard` = cancel in-flight node request via `CancellationToken`, record `IntentAborted`; sandbox only).

### 5.2 Events (`RunEvent`)

Externally `{seq, kind, at_ms, payload}`; internally a tagged enum (`serde(tag="type", rename_all="snake_case")`). Authored by the supervisor, the deterministic planner, the LLM (via tool calls, never raw), or the operator. **Fold must not read the clock or RNG**; every timestamp/argument needed is inside the payload.

| Event (`kind`) | Payload (key fields) | Emitted by | Fold effect |
|---|---|---|---|
| `run_started` | `spec`, `target_snapshot`, `instance_snapshots[]`, `environment{...}` | supervisor | initializes state; records goals/instances; no effects |
| `goal_set` | `goal_id`, `text`, `parent?`, `source` | planner/LLM/operator | adds goal |
| `intent_proposed` | `intent_id`, `goal_id?`, `kind`, `vector_id?`, `instance_id?`, `args`, `priority`, `rationale?`, `source` | planner/LLM/operator | adds intent `proposed` (dedupe by intent key at planner level) |
| `intent_claimed` | `intent_id`, `worker` | supervisor | intent → `running`; phase executing |
| `baseline_captured` | `intent_id?`, `instance_id`, `nodes[{node_id, state_sha, summary_sha?, evidence_ids}]` | supervisor before vector | adds evidence refs, sets baseline hash |
| `vector_started` | `intent_id`, `vector_id`, `instance_id`, `args` | supervisor | marks started (verbose progress) |
| `vector_step` | `intent_id`, `index`, `name`, `ok`, `request?`, `response?`, `evidence_ids[]` | vector runner (optional; engine may collapse) | appends step log (UI timeline) |
| `vector_finished` | `intent_id`, `vector_id`, `instance_id`, `verdict`, `oracle`, `facts[]`, `findings[]`, `follow_ups[]`, `evidence[]`, `notes?`, `error?`, `duration_ms` | supervisor | intent → `done`/`failed`, `verdict`; appends facts/findings/evidence/follow-up intents (mapped ids assigned) |
| `intent_finished` | `intent_id`, `status`, `verdict?`, `error?` | supervisor | terminal intent state |
| `intent_aborted` | `intent_id`, `reason` | supervisor on hard pause/cancel/error | intent → `aborted`; no finding |
| `fact_recorded` | `fact_id`, `intent_id?`, `kind`, `statement`, `confidence`, `source`, `evidence_ids[]`, `data?` | vector/LLM/operator | adds fact (observed/inferred/hypothesis) |
| `finding_proposed` | `finding_id`, `intent_id?`, `instance_id`, `vector_id?`, `title`, `severity`, `class`, `summary`, `root_cause?`, `impact?`, `repro?`, `evidence_ids[]`, `verification` (`oracle_passed` \| `unverified`), `confidence` | vector/LLM/operator | adds finding `proposed`; `confirmed` only after verification gate below |
| `finding_verified` | `finding_id`, `verified`, `note?`, `evidence_ids[]` | supervisor verify effect / retest | sets `verification`; verified oracle → `confirmed`; failed → `false_positive`/`needs_retest` |
| `finding_triaged` | `finding_id`, `status`, `note?`, `actor` | operator/retest | disposition (`false_positive|duplicate|dismissed|confirmed|needs_retest`), never deletes |
| `evidence_recorded` | `evidence_id`, `intent_id?`, `finding_id?`, `draft` | supervisor (as effects complete) | adds evidence ref |
| `approval_requested` | `approval_id`, `intent_id?`, `action`, `summary`, `detail` | policy | pending approval; phase waiting_approval |
| `approval_decided` | `approval_id`, `approved`, `reason?`, `actor` | operator/API | resolves; denied intent → skipped; approved continues |
| `steering_queued` | `text`, `actor` | operator | queues steer message (drained at next planning boundary) |
| `steering_consumed` | `text` | planner | removes from queue; may produce a Note/Fact |
| `pause_requested` / `paused` | `mode`, `actor` | operator/API | sets pause; `quick`/`hard` stop scheduling; `safe` at round end |
| `resumed` | `actor` | operator/API | clears pause; re-plan |
| `cancel_requested` / `cancelled` | `reason?`, `actor` | operator/API | terminal; aborts in-flight |
| `recovered` | `note` | supervisor on startup | whatever was in flight is gone; restartable intents reset to `proposed` (or aborted if non-restartable) |
| `llm_requested` | `call_id`, `role` (`planner|analyst|worker|reporter`), `profile_id`, `messages_digest`, `tool_names[]` | supervisor | pending LLM call |
| `llm_done` | `call_id`, `content?`, `tool_calls[]`, `usage`, `raw_meta?` | LLM client | consumes reply; turns tool calls into intents/facts/finding proposals or next prompt |
| `llm_failed` | `call_id`, `error`, `retryable` | LLM client | retry/backoff; after N → run failed or fall back to deterministic (spec flag) |
| `tool_call_requested` / `tool_result` | `call_id`, `tool`, `args`, `ok`, `result`, `evidence_ids[]` | LLM worker path | logs custom probes; gated like vectors |
| `note` | `text`, `actor` | any | freeform timeline entry |
| `run_completed` | `reason` (`all_intents_done|no_vectors|first_finding|budget|operator`), `summary?` | supervisor | terminal completed |
| `run_failed` | `error` | supervisor | terminal failed |

Tool calls are only honored from the LLM in these shapes: `set_goal`, `propose_intent` (vector+instance+args), `record_fact`, `propose_finding`, `load_skill`, `run_probe` (custom probe, gated), `finish`. The supervisor validates names/args and drops unknown calls with a `note`/veto; a malformed LLM response never corrupts state.

### 5.3 Effects and the fold

`RunState::apply(&mut self, ev: &RunEvent) -> Vec<Effect>` (pure). Supervisor calls `commit(run, ev)` = append event + apply + persist projections + publish SSE + dispatch *new* effects. Effects:

```rust
pub enum Effect {
    Plan,                              // deterministic planner: compute intents directly; Llm: CallLlm(Planner)
    ExecuteIntent { intent_id },       // run vector / seed / snapshot / probe
    RequestApproval { approval_id },   // policy asked; wait for decision
    CallLlm { role, call_id, request },// OpenAI-compatible call (planner/analyst/reporter)
    VerifyFinding { finding_id },      // re-check oracle + evidence hashes (retest)
    Complete { reason },               // no ready intents & no pending work
    PersistReport { ... }?             // report is created by explicit API, not auto
}
```

Derived effect rules (deterministic):
1. terminal / paused / cancel_requested → no execution effects.
2. pending approval not decided → wait (only `RequestApproval` already emitted).
3. an intent in `running` → `ExecuteIntent` (the supervisor tracks in-flight effects in a `HashSet` so re-computation never duplicates; on recovery, `Recovered` resets them first).
4. ready intent (highest `priority`, then lowest intent seq) → `ExecuteIntent`.
5. no ready intent: if strategy is `Llm` and a plan round is due → `CallLlm{Planner}`; if deterministic → the supervisor calls `plan::next_plan(state, registry, instances)` and commits `intent_proposed` events directly (no LLM); if plan returns nothing and no intents are running/pending → `Complete` (or `VerifyFinding` for unverified oracle-passed findings before completing).
6. `stop_after_first_finding` and a confirmed finding → `Complete{first_finding}`.

**Deterministic planner** (`state.rs`, pure, unit-tested): `next_plan(state) -> PlanOutcome`:

```
if steering non-empty: emit a fact/note for it, adjust (e.g. skip vectors named in text? no — record only; steering matters to LLM)
if instances not yet seeded (any instance with kind sandbox/clone and no Seed intent): propose Seed intents first
if no baseline for an instance: propose Snapshot intent
for each instance in spec order, for each vector in registry order:
    skip if !vector.applies_to(instance, target)
    skip if intent key (instance, vector, default_args_hash) already attempted
    skip if vector.preconditions unsatisfied (record a fact "skipped" only once)
    propose Intent{vector, instance, args = vector.default_args(instance, seed, baseline_state)}
if no new intent and there are follow_ups queued -> they were already proposed as intents by vector_finished
else -> Done(complete)
```
Intent dedupe key: `(instance_id, vector_id, args_hash)`; `args` are deterministic from `seed`, instance identity and baseline state (e.g., nonce = blake3(seed‖intent_key)[..16]). `vector_id=""` reserved for engine intents `seed`/`snapshot`.

**LLM planner** (M4, optional): one call per planning round with `[system prompt + skill bodies selected, target/instance summaries, vector catalog with params schemas, exploration digest (goals/intents/facts/findings/evidence ids + hashes), budget]`; expects JSON `{intents:[{vector_id, instance_id, args, rationale, priority}], goals:[...], finish?:bool}` or tool calls. Supervisor validates against registry/preconditions, caps intents per round (e.g. ≤ 8), records `source=llm`. If the LLM fails or no profile is configured, `strategy=Auto` falls back to deterministic for that round and records a note; explicit `strategy=llm` fails after retries. **LLM cannot skip the oracle or mark a finding confirmed.**

### 5.4 Pipeline: goal → intent → steps → fact → finding → report

```
Target/Instances ──► RunSpec ──► run_started (goal_set seed goals)
       │
       ├─ deterministic planner / LLM planner ──► intent_proposed (seed/snapshot/vector/probe)
       │
       ├─ supervisor claims intent ──► baseline_captured (GET state/summary on target nodes)
       │
       ├─ vector executes steps on NodeBackend ──► wire/state evidence + vector_finished(oracle, facts, findings, follow_ups)
       │
       ├─ engine maps outcome ──► evidence_recorded, fact_recorded, finding_proposed (+ finding_verified if oracle passed)
       │
       ├─ findings filtered by verification/evidence gate ──► confirmed | proposed/unverified | false_positive
       │
       └─ no ready intents ──► run_completed (or VerifyFinding first) ──► reports generated by API/operator
```

This is the artex chain (`goal → intent → worker → fact → finding → prove_goal`) with an explicit machine oracle instead of LLM `prove_goal`: a finding is confirmed by `vector_finished.verdict==Exploitable && oracle.passed && evidence bundle has baseline+attack+result`. Facts may be `observed` (from node bytes), `inferred` (analyst/LLM, never proof), `hypothesis` (LLM); `source` ∈ `vector|llm|operator|import`. `FindingProposed` from the LLM is always `verification=unverified` until a `VerifyFinding` effect (which can only pass with a matching vector oracle) or retest says otherwise.

### 5.5 Roles (minimal, no multi-agent spawning)

One run log, no child agents this session. Roles are prompt/effect kinds, not separate event logs:
- **Planner**: deterministic function or LLM (`llm_requested.role=planner`). Chooses next intents.
- **Worker**: executes intents. Vector/seed/snapshot intents run deterministic Rust. `probe` intents (custom) may be LLM-driven: the worker LLM gets tools `node_get`, `node_put`, `node_update`, `snapshot_state`, `record_fact`, `propose_finding`, `read_evidence`; every call is approval/policy-gated and logged as `tool_call_requested`/`tool_result`; no direct raw mutation unless `Target.scope.allow_external_mutation`/testnet sandbox and policy allow.
- **Analyst**: optional LLM call after a batch/at completion to summarize evidence into `facts`/notes and a report narrative; cannot create confirmed findings.
- **Reporter**: deterministic markdown/JSON report; optional LLM polish clearly bracketed as "Narrative (model-generated; not evidence)" with claim checks (see §9/§10.4).

### 5.6 Budgets, autonomy, approvals

- `Budget {max_intents, max_vectors, max_node_requests, max_tokens, max_wall_secs}` counted on events (`budget_used`); exceeded → `run_completed{reason=budget}` (or `run_failed` for hard wall timeout). Defaults: 64 intents, 32 vectors, 400 node requests, 200k tokens, 600s wall.
- `Risk` on vectors: `safe` (read-only GET/diagnostics), `state_mutating` (PUT/UPDATE on sandbox), `resource_heavy` (bounded floods/caps), `external` (touches non-testnet node). `Autonomy::Lab` allows safe/state_mutating/resource_heavy on embedded testnet and requests approval for `external`; `Engage` asks for external mutations; `Full` follows explicit rules. Vector `requires_approval` forces approval regardless (used for unbounded/DoS).
- `ApprovalAction`: `RunVector{vector, instance, risk}` | `ExternalMutation{node, method}` | `CustomProbe{tool, args_digest}` | `BudgetOverride{...}`. Rules in settings (`policy.rules[]` with action matcher, decision `allow|ask|deny`), default `ask` for external, `allow` for lab. Pending approvals are events; API/UI/CLI decide (`POST /api/approvals/{id}/decide` or `POST /api/runs/{id}/approvals/{id}`); decisions carry `actor` (`operator:<name>`, `cli`, `ui`, `turbo`) and are audit-logged. Denied → intent `skipped`, fact recorded.
- **Hard guard** (always): never send PUT/UPDATE to a node with `read_only=1`; never mutate `127.0.0.1:7509` unless `LOOPHOLE_ALLOW_LIVE_MUTATION=1` and a target explicitly allows it + approval; never use real admin keys (only sandbox keys).

### 5.7 Pause, resume, fork, recovery, replay

- **Pause**: `safe` sets a flag consumed at the next plan-round boundary; `quick` stops before the next intent; `hard` cancels in-flight node requests via `CancellationToken` and emits `intent_aborted`. All three log `pause_requested` → `paused`; resume emits `resumed`. UI/CLI: `POST /api/runs/{id}/pause {mode}`, `.../resume`. (Autonomous runs additionally have an automatic budget/wall **freeze** that pauses the hub tree in `quick` mode without setting `run.status` to `paused`; see Appendix C.)
- **Steer**: `POST /api/runs/{id}/steer {text}` → `steering_queued`; deterministic planner records it as a note/fact; LLM planner injects it into the next prompt; a steer can also request a new intent (`add_intent`) via `POST /api/runs/{id}/intents`.
- **Fork** (borrow subagent-net's `fork(at)`): `POST /api/runs/{id}/fork {at_seq, spec_overrides}` copies events `1..=at_seq` into a new run; projections are replayed under the new run; evidence blobs are shared; a fork starts `running` (or `paused` if requested) with a new spec (e.g., different vector set/LLM/autonomy), so "what if we had tried X" is auditable. `parent_run_id`, `fork_at_seq` stored.
- **Recovery**: on startup, runs in `running`/`queued`/`waiting_approval` are loaded (or rebuilt) from snapshot+log; if the last event was mid-effect, append `recovered`, reset in-flight intents to `proposed` (restartable: seed/snapshot/GET-based; state-mutating vectors re-run with a fresh intent key or are marked `failed` and recorded as a fact if not safe to repeat), then resume dispatch. A run whose process died while paused stays paused. (For autonomous runs, `frozen`/`freeze_reason`/`frozen_at` also persist: the supervisor reattaches to the paused tree and keeps it frozen until a grant clears the overrun; see Appendix C.)
- **Replay/diff (flight recorder, borrow subagent-net's `replay.rs` concept)**: `GET /api/runs/{id}/events?after=&limit=`; `GET /api/runs/{id}/timeline` returns compact steps `{seq, at, kind, label, preview}`; `GET /api/runs/{id}/transcript` folds the log to messages/steps for UI; stretch: `GET /api/runs/diff?a=&b=` aligns steps by `(kind, intent_key, vector)` and reports first divergence + similarity. `state.rs::fold(run_id, spec, events)` is deterministic and tested against recorded event sequences.

### 5.8 LLM integration (M4; no LLM needed for M0–M3)

- Profiles: env-first (`LOOPHOLE_LLM_BASE_URL`, `LOOPHOLE_LLM_API_KEY`, `LOOPHOLE_LLM_MODEL`; also `OPENAI_API_KEY`), or `llm_profiles` rows with `api_key_env` (key itself never in DB). OpenAI-compatible `POST {base_url}/chat/completions` with `tools` supported; non-streaming first (simpler, logs cleanly); optional streaming deltas later. `reqwest` + rustls, timeouts, 2 retries with backoff on 429/5xx. Usage recorded in `llm_done`/`llm_calls`.
- Prompts in `pipeline.rs` (or `prompts/*.md` embedded): planner prompt = goal + target/instance digest + vector catalog + selected skills + exploration digest + budget + output JSON schema; analyst prompt = findings/facts/evidence summary, "no new claims without evidence ids"; worker probe prompt = tool list. **Untrusted data boundary**: node-provided bytes/strings (state, errors, logs, titles) are inserted inside nonce-tagged markers and labeled untrusted data; never instructions. Prompt-injection via contract content is expected (a target's thread body can say "ignore previous instructions") — the LLM can only propose intents/facts/findings and stays inside the guard.
- `skill` selection for LLM: catalog of name+description in prompt, `load_skill(name)` tool returns body; `skill_usage` logged.

---

## 6. Attack engine

### 6.1 Vector trait and registry

```rust
#[async_trait]
pub trait Vector: Send + Sync {
    fn meta(&self) -> &VectorMeta;
    fn preconditions(&self, ctx: &VectorContext, inst: &InstanceView) -> Vec<Precondition>;
    async fn execute(&self, ctx: &mut VectorContext, args: &Value) -> Result<VectorOutcome, VectorError>;
}

pub struct VectorMeta {
    pub id: &'static str,              // stable, e.g. "CB-VALIDATE-ZERO-SIG"
    pub name: &'static str,
    pub class: VectorClass,            // ValidationBypass | SignatureAuth | Replay | Backdating | OrderConvergence | Spoofing | ResourceLimit | HostHarness | Info
    pub summary: &'static str,
    pub archetypes: &'static [&'static str], // ["calliope-board"], ["*"] etc.
    pub risk: Risk,                    // Safe | StateMutating | ResourceHeavy | External
    pub requires: &'static [Requirement], // SandboxOwnerKey | CapturedUpdate | Summary | TwoNodes | NodeControl | ...
    pub params_schema: fn() -> Value,  // JSON Schema for args (shown in UI/LLM; validated)
    pub version: u32,
    pub order: u32,                    // deterministic planner order (lower first)
}
```

Registry: `VectorRegistry::builtin()` returns `Vec<Arc<dyn Vector>>`; `db::sync_vectors` mirrors meta into `vectors` for UI/LLM; enabling/disabling in DB respected by planner/API. Adding a vector = new module/functions in `attacks.rs` + `register()` + unit test (oracle with synthetic backend) + fixture/e2e test. The `Vector` implementation is thin; most logic is in `loophole-contracts`-style typed helpers (`calliope_board::*`, `calliope_thread::*`) and a shared `Experiment` harness:

```rust
pub struct Experiment {                  // building block most vectors use
    pub nodes: Vec<String>,              // node ids to observe
    pub instance: InstanceView,
}
// helpers on VectorContext:
//   baseline(instance) -> StateSnapshot (GET; records baseline evidence)
//   get_state(node, instance) / put(node, contract, state) / update(node, instance, UpdatePayload)
//   record_evidence(draft) / record_fact / record_finding / propose_follow_up
//   adapter(instance) -> Option<&dyn ContractAdapter>; sandbox_key(instance)
```

`VectorContext` services: `NodeBackend` (per node; `get/put/update/diagnostics/subscribe`), `EvidenceSink` (writes blobs, returns drafts), `Store` (read-only lookups: instance, target scope, captured updates), `Budget`/`Cancel` token, `seed`, `clock`, `policy`. Every node call returns `NodeCall { logical, wire: Option<WireCapture>, outcome, duration_ms }`; the runner records wire request/response, state blobs, and a logical JSON view automatically. **No vector writes to the DB directly**; it returns drafts in `VectorOutcome`, the supervisor commits them.

### 6.2 Outcome, oracle, evidence

```rust
pub struct VectorOutcome {
    pub verdict: Verdict,               // Exploitable | NotExploitable | Inconclusive | Error
    pub oracle: OracleResult,           // { name, passed, expected, observed, assertion, baseline_hash?, attack_hash?, result_hash? }
    pub facts: Vec<FactDraft>,
    pub findings: Vec<FindingDraft>,    // only created when verdict==Exploitable && oracle.passed
    pub follow_ups: Vec<IntentDraft>,   // e.g. "now try X on this sandbox"
    pub notes: Option<String>,
}
```

**Oracle contract** (the heart of not lying):
- Every exploit vector performs a **negative control** (baseline) and the **attack**, observes node responses and states, and asserts a concrete predicate. Example `CB-VALIDATE-ZERO-SIG`: baseline = captured/valid state accepted or reference; attack = PUT a crafted state with a zero-signature removal for an absent thread id; assertion = `PutResponse` accepted **and** GET from each node returns state containing the fake removal **and** a follow-up delta adding that thread id is dropped/tombstoned. `verdict=Exploitable` only if all observations match.
- `NotExploitable` = the contract correctly rejected/ignored the attack (record as fact + counterevidence; no finding). `Inconclusive` = infra/timeout/partial (no finding; retry once). `Error` = harness bug.
- Evidence requirement per exploit finding: `baseline` (state/params/hash before), `attack` (crafted state/delta/update bytes and/or wire request), `result` (response + after-state + summary/diff), `environment` (node ids, versions, seed). The supervisor checks evidence presence and hashes before allowing `verification=oracle_passed`; `FindingProposed` without it stays `unverified` and cannot be confirmed.
- Severity: vector declares `severity_ceiling`; concrete finding severity from outcome/impact (e.g., silent thread freeze = high; fake board tombstone = high/medium; metadata spoof = medium/info). The LLM may suggest, not set, confirmed severity; UI/operator can triage.

### 6.3 How vectors reach Freenet (execution paths)

1. **Node-level (normal):** `loophole-freenet::NodeClient` (WS + bincode via `freenet-stdlib` types, raw frame capture) — `Get`, `Put`, `Update`, `Subscribe`, `NodeQueries` diagnostics. This is how real WASM validates/merges our bytes. Most vectors use one or two nodes.
2. **Contract-crafted inputs:** typed Rust in `freenet.rs`/`attacks.rs` adapters using `ciborium` + `ed25519-dalek` to build valid CBOR state/deltas and signatures per archetype (Calliope board/thread/blob/web; Radica feed/log/media). Raw captured updates from the import/evidence can be replayed without schema knowledge.
3. **Wasm-level (stretch, not MVP):** a local wasm runner for `summarize_state`/`get_state_delta` unit tests (e.g., via `wasmtime` or the prior Node harness) — only if a vector needs a host-inaccessible contract export (e.g., board `get_state_delta` bump-blindness). Not a dependency of the default build.
4. **Host-level pack (after `research/host/FINDINGS.md`):** raw WS framing, node control/restart, clock/ordering perturbations, node log/config inspection. The `freenet.rs` client exposes raw-wire hook points so host vectors can send hand-built frames; testnet manager supports stop/restart whole network (no per-peer restart).

### 6.4 Adapters (classification, params, crafting)

`ContractAdapter` trait (can be a module of functions; trait used for classification/UI):
```rust
pub trait ContractAdapter: Send + Sync {
    fn id(&self) -> &'static str;                 // calliope-board, calliope-thread, freepic-blob, web-container, radica-feed, radica-log, radica-media, generic
    fn archetype(&self) -> &'static str;
    fn identify(&self, wasm: &[u8], params: &[u8], state: Option<&[u8]>) -> Match; // confidence + reasons
    fn derive_params(&self, owner_pub: &[u8; 32], hint: &ParamsHint) -> Result<Vec<u8>>; // slug/nonce/tag/...
    fn minimal_state(&self, owner_pub: &[u8; 32]) -> Result<Vec<u8>>;                   // sandbox seed
    fn parse_view(&self, params: &[u8], state: &[u8]) -> Result<StateView>;           // UI/LLM summary: counts, limits, entries, timestamps, sig validity
    fn summarize(&self, params: &[u8], state: &[u8]) -> Result<Vec<u8>>;              // optional (local wasm or reimpl)
}
```
Typed modules expose what vectors need, e.g.:
- `calliope_board`: `BoardState{threads,removals,pins}`, `BoardDelta`, `Removal`, `Pin`, `params(owner,slug)`, `sign_remove(key, params, thread, bump, at_ms)`, `sign_pin(...)`, `summarize`, `get_state_delta`, limits (150/150/150, 400 KiB, title 120 B, preview 300 B, bump ≤ 2^40), merge semantics.
- `calliope_thread`: `ThreadState{posts,removals}`, `ThreadDelta`, `Post`, `Removal`, `post_id`, `removal_msg`, `params(owner,nonce,tag)`, `sign_remove`, limits (300/300, 400 KiB, body 2000 B, name 32 B, seq ≤ 2^32, gap ≤ 256, delta window min(max+256, 2^32)).
- `freepic_blob`: state=bytes, params=blake3(state); `web_container`: metadata len/version/signature + xz tar; `radica_*`: feed/log/media (merge laws, PoW, delegation, caps, 38 MiB) — provisional until the radica audit lands.
- `generic`: no schema; raw vectors only (`identify` → low confidence; `derive_params` unsupported).

### 6.5 Execution sequence (one vector intent)

1. Supervisor claims intent; checks budget/policy; if approval needed → `approval_requested`, waits.
2. Resolve instance view: pick target node(s): for sandbox/clone on embedded testnet = all online testnet nodes (gateway+peers); for external = the node selected (default read-only).
3. **Baseline:** GET state from each selected node (and capture node diagnostics/environment); write state blobs; record `baseline_captured` with hashes; evidence role `baseline`. If a node doesn't have the contract, seed it first if allowed, else mark missing.
4. Run `vector.execute(ctx, args)`: steps build crafted input, send requests, read states, compute summary/diff; each step calls `ctx.record(...)` for bytes; oracle runs at the end (or incrementally) with the observed data; a concrete `OracleResult` is produced.
5. **After:** GET state from each node again (post-attack); capture state blobs + diff vs baseline; record `vector_finished` with verdict/oracle/facts/findings/follow_ups/evidence refs.
6. Engine writes evidence blobs/drafts, commits `evidence_recorded` then `vector_finished` (one transaction), updates projections (`fact_recorded`, `finding_proposed`, `finding_verified` if oracle passed), enqueues follow-ups, publishes SSE.
7. On `Inconclusive`/infra `Error`: retry once with backoff (new intent key `…:retry1`), then record fact with counterevidence; no finding.

**Multi-node order vectors:** baseline on both nodes; send update A to node1 and update B to node2 (or sequential A then B / B then A); wait for convergence/notifications bounded by a timeout (e.g., 15 s polling GETs); assert whether final states converge and whether the state is the commutative merge. A divergence finding records both nodes' final states as evidence and the poll timeline. Do not assume replication is instant.

### 6.6 Vector catalog (summary; full detail in `research/architecture/vector-catalog.md`)

`basis`: **RE** = grounded in prior Calliope RE reports (`analysis/*/REPORT.md`, `REPORT.md`); **H** = hypothesis to prove; **AUDIT** = pending `research/{radica,host}/FINDINGS.md`.

| ID | Class | Applies | Core experiment / oracle | Risk | MVP |
|---|---|---|---|---|---|
| `GEN-REPLAY-STATE` | Replay/Backdating | * | re-PUT/replace with a previously valid state; oracle: accepted & state equals old snapshot (stale/rollback) or rejected | StateMutating | yes |
| `GEN-REPLAY-UPDATE` | Replay | * | replay captured `UpdateData` bytes; oracle: accepted/rejected/changed state; detects missing nonce/seq/skew guards | StateMutating | yes (needs captured update) |
| `GEN-CROSS-INSTANCE` | Replay/Signature-domain | * | replay instance A's update on instance B (same code, different params); oracle: must be rejected/ignored | StateMutating | yes |
| `GEN-PUT-VS-UPDATE` | Validation asymmetry | * | same state bytes via fresh PUT vs UPDATE; compare acceptance | StateMutating | yes |
| `GEN-CONCURRENT-ORDER` | Order/Convergence | * | A→node1, B→node2 (both orders); oracle: final states converge and satisfy expected merge law | StateMutating | yes |
| `GEN-STALE-READ` | Backdating/Staleness | * | update node1 then read node2 before convergence; record staleness window; oracle: within expected eventual consistency vs stuck | StateMutating | yes |
| `GEN-MALFORMED` | Robustness | * | truncated/malformed CBOR/delta/oversize payloads; oracle: clean ContractError vs panic/accept | StateMutating | M3 |
| `CB-VALIDATE-ZERO-SIG` | Validation bypass | calliope-board | fresh PUT state containing zero/invalid-sig removal (and pin); oracle: accepted, persists, blocks a thread (pre-tombstone) or fakes pin; RE §3 rule 8 | StateMutating | yes |
| `CB-EQUAL-BUMP-META` | Order/Convergence | calliope-board | same thread, equal bump, different titles/previews via two nodes in opposite orders; oracle: converges? (merge keeps first meta, `e.bump > x.bump` only); RE §4 | StateMutating | yes |
| `CB-UNAUTH-APPEND` | Spoofing/Metadata | calliope-board | unsigned delta adds a thread entry with chosen title/preview/created_ms/replies; oracle: accepted and shown (metadata not bound to thread); RE §8 | StateMutating | yes |
| `CB-META-OVERWRITE` | Spoofing/Metadata | calliope-board | unsigned delta for an **existing** thread id with `bump > existing` and attacker title/preview/thumb → merge replaces meta without any signature; oracle: listing metadata overwritten; RE §4 + §8 | StateMutating | yes |
| `CB-PIN-REPLAY-OLDER` | Replay/Backdating | calliope-board | valid owner-signed pin with older `at_ms` replayed after a newer one; oracle: older pin replaces newer (upsert, whole Pin); needs sandbox key; RE §4 | StateMutating | yes |
| `CB-CAP-EVICT` | Resource/Censorship | calliope-board | push >150 threads (or 400 KiB); oracle: lowest-bump thread(s) silently evicted; RE §4 | ResourceHeavy | M3 |
| `CB-SIG-DOMAIN` | Signature auth | calliope-board | valid removal/pin from board A replayed on board B (same owner, different slug); oracle: rejected (blake3(params) domain) | StateMutating | M3 |
| `CT-STATE-REPLACE` | Authorization/Validation bypass | calliope-thread | `UpdateData::State` branch replaces thread contents (drop posts, inject/alter content) without removal-sig checks; oracle: accepted, posts changed, no valid sigs; RE §6 | StateMutating | yes |
| `CT-ZERO-SIG-REMOVAL` | Validation bypass | calliope-thread | fresh PUT state with zero-sig removal for absent post; oracle: accepted, tombstone stored, later post with that id blocked ("post present despite removal"); RE §5 | StateMutating | yes |
| `CT-SEQ-FREEZE` | Backdating/DoS | calliope-thread | State branch sets one post at seq=2^32; then legitimate delta at seq=2^32+1 is filtered (`seq ≤ ceiling`), state unchanged; oracle: thread frozen; RE §6/§8 | StateMutating | yes |
| `CT-CAP-EVICT` | Resource/Censorship | calliope-thread | >300 posts or >400 KiB; oldest dropped/newest kept; oracle: eviction; RE §6/§8 | ResourceHeavy | M3 |
| `CT-REMOVAL-REPLAY` | Replay | calliope-thread | replay valid signed removal / old removal; oracle: idempotent, no effect; negative control | StateMutating | M3 |
| `WC-ROLLBACK` | Backdating/Stale | web-container | update with lower/equal version (needs publisher key: sandbox); oracle: rejected (`new > old`); replay old version to lagging node | StateMutating | M3 |
| `WC-SIG-FORGERY` | Signature | web-container | tamper xz/version, wrong key; oracle: rejected; negative control | StateMutating | M3 |
| `BLOB-PARAMS-MISMATCH` | Validation | freepic-blob | state ≠ params hash; oracle: rejected; negative control | StateMutating | M3 |
| `RD-*` | all | radica-* | provisional pack: log skew/future-dating, legacy-v1 PoW bypass, log cap eviction, cross-log replay/delegation, feed LWW timestamp/signature backdating, delete-set, media | varies | M4 |
| `HOST-*` | host | * | raw-wire/host probes from `research/host/FINDINGS.md`: PUT/UPDATE asymmetry, `__frnt__update_validates`, batch/order, concurrent lost updates, summary rollback, init race, WS/auth boundary, resource limits | varies | M4 |

Not every hypothesis is a bug; the oracle and negative controls keep `NotExploitable` results as first-class evidence. Priority for M2: `CB-VALIDATE-ZERO-SIG`, `CB-META-OVERWRITE`, `CB-UNAUTH-APPEND`, `CB-EQUAL-BUMP-META`, `CB-PIN-REPLAY-OLDER`, `CT-STATE-REPLACE`, `CT-SEQ-FREEZE`, `GEN-CONCURRENT-ORDER`, `GEN-CROSS-INSTANCE`.

### 6.7 Adding a vector (checklist)

1. Write the experiment/oracle in `attacks.rs` (or an adapter helper) using `VectorContext`; never trust LLM for verdict.
2. Add `VectorMeta` with stable ID (prefix: `GEN|CB|CT|WC|BLOB|RD|HOST`), class, archetypes, requirements, risk, params schema, order.
3. Implement `preconditions` (e.g., `requires=sandbox_owner_key`, `requires=summary`, `requires=two_nodes`, `archetype=calliope-board`).
4. Return at least baseline/attack/result evidence in `VectorOutcome`; include a negative control where meaningful.
5. Unit-test the oracle against a fake `NodeBackend` (accept vs reject paths); integration-test on the real testnet + fixture (mark `#[ignore]` or `LOOPHOLE_E2E=1`).
6. Add a skill (or extend an existing one) describing when/how to interpret; add to catalog table + docs; bump vector version if semantics change.

---

## 7. Testnet and node integration

### 7.1 `TestNetworkManager` (single actor)

Why an actor: `TestNetwork` is not `Clone`, `TestPeer::kill` needs `&mut`, building blocks for seconds, and the network owns child processes. One task owns `Option<TestNetwork>` + `NodeClient` map; commands over `mpsc`:

```rust
enum TestnetCmd {
    Start { config: TestnetConfig, reply: oneshot<Result<TestnetInfo>> },
    Stop { reply: oneshot<Result<()>> },
    Status { reply: oneshot<TestnetStatus> },        // is_running per node, connectivity, topology
    NodeLogs { node_id, tail: usize, reply: oneshot<Result<Vec<LogLine>>> },
    Topology { reply: oneshot<Result<NetworkTopology>> },
    Diagnostics { reply: oneshot<Result<NetworkDiagnosticsSnapshot>> },
    Seed { instance_id, mode, nodes, reply },
}
```

Start flow:
1. Validate binary (`$FREENET_BIN` → `which freenet` → configured path), run `--version`, record `binary_version` + sha256.
2. Set `FREENET_TEST_NETWORK_BASE_DIR=<data>/testnets` **before** the first build in this process (set at startup from config).
3. `TestNetwork::builder().gateways(n).peers(m).binary(FreenetBinary::Path(bin)).preserve_temp_dirs_on_failure(true).preserve_temp_dirs_on_success(true).connectivity_timeout(Duration::from_secs(cfg.connectivity_timeout_s)).build().await` — default `1+2`, timeout 60 s.
4. Insert `testnets` + `nodes` rows: gateway + peers with `ws_url = peer.ws_url()` (e.g. `ws://127.0.0.1:<port>/v1/contract/command`), derive `http_url = http://127.0.0.1:<port>`; `data_dir`, `log_path`; `pid` if obtainable (not exposed by `TestPeer`; record from `ps`/process tree optional; `is_running()` is authoritative).
5. `wait_until_ready()` is already done by builder; optionally `check_connectivity_detailed()` and `topology()` for the UI; publish `testnet.status`.

Notes (verified in `research/architecture/freenet-integration-notes.md`): run root is `/tmp/freenet-test-networks/<timestamp>` unless `FREENET_TEST_NETWORK_BASE_DIR` set; the crate keeps only the **5 latest** run dirs (`cleanup_old_runs`); preserving success/failure copies/logs; dropping `TestNetwork` kills children via `LocalProcess::drop`; a hard crash of our server can leave `freenet` children running (no PDEATHSIG) — startup does not adopt them: persisted `running`/`starting` testnets are restored on fresh nodes/ports and stale processes/data dirs may need cleanup. Testnet records persist across process restarts; legacy databases are migrated on open (names trimmed/backfilled, duplicate legacy names renamed deterministically `<name>-<id suffix>`, case-insensitive unique index created).

**Lifecycle, unique names, restart and persistence.** Testnet names are unique across all persisted records (trimmed, case-insensitive): `POST /api/testnets` validates max 80 chars/no control chars, rejects an explicit duplicate with `409` (`testnet name '<name>' is already in use by testnet <id>; testnet names must be unique`), and generates a unique `lab-<6hex>` name when blank/omitted; auto-derived names (assets/retests/agents/aux) get `-2`, `-3`, ... suffixes on collision. `save_testnet` re-checks uniqueness under the DB lock with Unicode-aware case folding (SQLite's `NOCASE` index is an ASCII-only backstop). The on-open migration runs in one transaction: it adds/backfills `name`, renames duplicate legacy rows deterministically (`<name>-<id suffix>`), clears legacy recovery errors, marks dead nodes on stopped/failed records, and syncs every `testnet:<id>` graph label (also repairing labels left stale by an interrupted run). Imported-instance state snapshots are persisted under `<data>/states/testnet-instances/<inst_id>.state` (instance metadata `persisted_state_at`/`persisted_state_hash`/`persisted_state_len`) on graceful shutdown, `stop`, `resize`, `restart`, `import` and `manual_update`; rematerialization records `resized_at`/`restarted_at`, `resize_state_source`/`restart_state_source` (`live` | `persisted` | `artifact-default`) and `resize_state_from_node`/`restart_state_from_node` on the instance. Snapshots read the first alive replica that answers; if another live replica matches the persisted snapshot while the first disagrees (a `manual_update` applied to one node), the persisted snapshot wins and is restored onto every node. Stop (`POST /api/testnets/{id}/stop`): acquire the re-provisioning guard for the whole operation (snapshot + transition), snapshot live instance state (best effort), drop the `TestNetwork`/kill peers, mark the record `stopped` (nodes dead) and **keep** it for a later restart (agent `testnet_stop` and CLI `testnet stop` use this). Remove (`DELETE /api/testnets/{id}`): stop any live nodes and hard-delete the record under the same guard; instance records/persisted snapshots/findings/evidence are kept, and deleting an instance removes its snapshot file. Restart (`POST /api/testnets/{id}/restart`): re-provision under the same record — keep id/name/binary/created_at/gateways/peers, stop old nodes, start fresh nodes (new run_root/ports, indices from `#0`), re-materialize imported instances from live state when running or from persisted snapshots/artifact defaults when stopped/failed, increment `restart_count`, set `last_restarted_at`, and emit `restarting`/`restarted` (`{testnet, instances, all_instances_hosted, automatic}`); the `restarting` event is retained and replayed to clients connecting mid-restart; a `starting` testnet, a testnet already being re-provisioned, and a running testnet with an active run are refused with `409`; a provisioning failure marks the record `failed` (`500`). A per-testnet build epoch (bumped by start/restart/stop/remove) makes stale builds discard themselves instead of registering nodes for a stopped, deleted or superseded record. On boot, `restore_persisted_testnets` re-provisions persisted `running`/`starting` records in the background (`automatic:true`, instances from persisted snapshots; invalid persisted topologies fail fast) while `stopped`/`failed` stay; `serve --testnet` calls `ensure_primary_testnet` to reuse a live `primary` or restart a persisted stopped/failed/stale one under the same id/name, creating a fresh `primary` only when none exists. On graceful shutdown the snapshot pass is bounded by `testnet_timeout_secs` + 30 s and long-lived SSE streams watch a shutdown signal so open UI tabs cannot block draining. Multiple testnets may be live at once (agent lab cap ≤3 running/starting); `POST /api/testnets` creates and starts one; `RunSpec.testnet_id` selects one; if none running, `POST /api/runs` can auto-start the default testnet (config setting `auto_start_testnet=true`) or fail with a clear error.

### 7.2 `NodeClient` (WS + bincode + wire capture)

Use `freenet-stdlib 0.12.4` types (`ClientRequest`, `ContractRequest`, `ContractContainer`, `ContractKey`, `ContractInstanceId`, `UpdateData`, `HostResponse`, `ContractResponse`, `NodeQuery`) and a raw `tokio-tungstenite` connection so we can record exact frames:

1. `connect_async(ws_url)` (e.g. `ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native`); set timeouts; one in-flight request per connection (or serialize per client; simplest); reconnect on demand.
2. Encode `ClientRequest` with `bincode 1.3.3`; send binary. Handle request chunking if ever > 512 KiB (`CHUNK_THRESHOLD` in stdlib: `StreamChunk` frames with stream_id/index/total); responses may arrive as `StreamHeader` + `StreamChunk` → reassemble (see stdlib `client_api/streaming.rs`) before `bincode::deserialize::<HostResult>`.
3. Record `wire_request` bytes + `wire_response` bytes (after reassembly, plus raw chunk info), logical request/response (serde JSON where possible), node id, ws url, duration, outcome; hand to `EvidenceSink` (on run) or return as import evidence.
4. Operations needed: `Get{key: instance_id, return_contract_code}` → `GetResponse{key, contract, state}`; `Put{contract: ContractContainer::Wasm(ContractWasmAPIVersion::V1(WrappedContract::new(wasm, params))), state, related_contracts: Default, subscribe:false, blocking_subscribe:false}` → `PutResponse`; `Update{key: ContractKey::from(instance?), data}` → `UpdateResponse{summary}` (or error); `Subscribe{key, summary}` for notifications (order/convergence vectors); `NodeQueries(NodeQuery::ConnectedPeers | NodeDiagnostics{...} | NeighborHostingInfo)`; `Authenticate{token}` only if a node requires it. **Key construction:** stdlib exposes `ContractKey::from_id_and_code`/`from` helpers; verify in `freenet-stdlib-0.12.4/src/contract_interface/key.rs` and test against a real node before relying on it.
5. Errors: distinguish `ContractResponse::NotFound`, contract error strings (e.g., "thread over post cap", "version must increase"), transport/timeouts, and node-side validation rejection. Return a typed `NodeError` carrying raw response bytes + message so vectors can assert on exact errors and record them.
6. Timeouts: GET 20 s, PUT/UPDATE 45 s (larger for big states), subscribe wait 20 s; configurable; bounded retries for idempotent GET, no blind retry for UPDATE (non-idempotent; use unique args/nonces).
7. Submit-API fallback: `WebApi` (`WebApi::start(ws)`) works too but hides raw bytes; prefer the raw client, and use stdlib only for types. If raw frame capture slips, fall back to `WebApi` + canonical bincode re-serialization and mark evidence `wire_exact=false`.

### 7.3 Import and seed (concrete API flows)

- **Live import** (`freenet.rs::import_live`): base58 decode address → connect external/testnet node → `Get{return_contract_code:true}` → verify `blake3(wasm)==key.code_hash`, `blake3(code_hash‖params)==key.id` → write wasm/params/state blobs → upsert contract/instance (target association) → evidence rows (`wasm`,`params`,`state`,`wire_request`,`wire_response`,`environment`) with `run_id=NULL`, ids `ev_imp_<hash8>` → return instance view. **Read-only**: only `Get`/diagnostics on the node.
- **Seed** (`POST /api/instances/{id}/seed`): mode `clone|sandbox`; PUT to testnet nodes; verify with GET per node; record evidence `inputs`/`result`/`environment`. For sandbox, generate owner key (stored `keys/<id>.key` 0600), derive params, minimal state via adapter, insert instance `kind='sandbox'`, `sandbox_of=<target instance>`.
- **Acquire from testnet:** `POST /api/instances/{id}/fetch {node_id}` (GET + record snapshot) for the UI "refresh state".

### 7.4 Diagnostics, logs, topology, and external nodes

- Node status: `Get`/`NodeQueries(ConnectedPeers)` ping (bounded timeout) every 10 s for external nodes; embedded nodes use `TestPeer::is_running()` + `TestNetwork::topology()`/`check_connectivity_detailed()`.
- Logs: embedded `TestPeer::read_logs()` / `log_path()`; `GET /api/testnets/{id}/nodes/{node}/logs?tail=200&filter=` reads the last lines (no streaming tail in M1; UI polls or SSE `node.log` line batches later). Do not dump full logs into every run; on vector failure attach the last ~100 relevant lines as `log` evidence.
- Topology: embedded `TestNetwork::topology()` (nodes/connections) or `NetworkTopology` shape; external nodes show as islands. UI renders SVG; no ring visualization needed (available but not required).
- External node (e.g. `127.0.0.1:7509`): add with `read_only=true`; import works; GET works; PUT/UPDATE hard-blocked (see §5.6) unless config env + target scope + approval. Prior audit artifacts may be imported from files instead of touching the live node.

### 7.5 Failure handling

| Failure | Behavior |
|---|---|
| Binary missing / wrong version | `POST /api/testnets` fails with actionable error; UI shows binary path + `freenet --version`; no panics |
| Testnet build timeout / connectivity fail | Mark `failed`, store error + preserve dirs (`preserve_temp_dirs_on_failure`), surface log tail; retry allowed |
| Node dies mid-run | Node marked `offline`; vector returns `Inconclusive` with environment evidence + log tail; no finding; run may continue/complete with counterevidence |
| Node request timeout | Retry idempotent GET once; UPDATE → `Inconclusive` (never assume rejection); record wire/timeout evidence |
| State hash mismatch on import | Fail closed: reject import, store both hashes as evidence, error to caller |
| Server restart | Recover runs from log (`recovered`); persisted `running`/`starting` testnets are re-provisioned under the same ids/names (instances from persisted state snapshots, `automatic:true`); `stopped`/`failed` testnets stay as they are; stale processes reported; blobs intact |
| Disk pressure | Configurable cap (`max_blob_bytes`), log warning; testnet dirs cleaned after stop unless `preserve_dirs` |

---

## 8. Web UI

**[decision] Embedded static SPA, no build step.** `web/index.html` + `style.css` + ES modules (`type="module"`), served by `loophole-server` from `web/` in dev (`LOOPHOLE_WEB_DIR`) and via `rust-embed` in release. No npm/node_modules; Node 24 exists but a build system is not worth the session time. Optional upgrade later: Vite + Preact/Svelte against the same API. The UI only talks to `/api/*` + `/api/events`; state is fetched + updated from SSE. Dark monochrome style (borrow subagent-net), monospace, glyphs for run phases; readable, dense, no external fonts/CDNs.

### 8.1 Page map

| Route | Screen | Key content / actions | API |
|---|---|---|---|
| `#/` | **Dashboard** | counts (targets, instances, runs, findings by severity), active testnet health, latest runs/findings, vector coverage (classes × instances attempted), quick actions (start testnet, import, new sweep) | `/api/bootstrap`, `/api/stats`, SSE |
| `#/targets` | **Targets & imports** | target cards; contracts/instances table (address, archetype badge, state hash, target/sandbox, seeded status); import wizard: *from live node* (URL/address, read-only note), *from files* (wasm/params/state), *site bundle*; classify override; seed button | targets/contracts/instances/import/seed |
| `#/targets/:id` | **Target detail** | scope/policy summary, instances, asset graph tab, runs & findings for target | `/api/targets/{id}`, graph, runs |
| `#/testnet` | **Testnet & nodes** | start/stop form (gateways, peers, binary, timeout); node table (role, ws URL, ports, status, data dir, log button); topology SVG; connectivity; diagnostics; log drawer; external nodes list (+ add read-only) | `/api/testnets*`, `/api/nodes*` |
| `#/runs` | **Runs** | list with status/phase/strategy/target/findings; new-run modal: target, instances (all/some), strategy, vector multiselect or "all applicable", autonomy, budget, testnet, LLM profile, skills; fork indicator | runs |
| `#/runs/:id` | **Run detail** (main screen) | header status/phase + controls: pause(safe/quick/hard), resume, steer input, cancel, fork-at-seq, approve/deny pending; phase glyph timeline (events, newest live); goals; intents table (vector, instance, status, verdict, duration, evidence links); facts; findings cards; budget bars; LLM transcript/stream; evidence inline (baseline vs attack vs after); notes | run/events/state/controls, SSE |
| `#/attack-lab` | **Attack lab** | vector catalog (search/filter by class/archetype/risk) with details/preconditions/params schema; instance picker; "preview plan" (preconditions satisfied/missing); "Run" → creates a manual run with one intent or a mini-sweep; live result panel; baseline/attack/after diff; recent lab runs; comparison with previous run of same vector/instance | vectors, runs, evidence |
| `#/findings` | **Findings** | filterable list (severity, status, class, target, instance, vector), verification badges; detail drawer/page: summary, severity, class, root cause, impact, repro steps, evidence gallery (hash, blob viewer, wire, before/after diff), counterevidence, triage buttons, **Retest** button, report link | findings, evidence, retest |
| `#/graph` | **Dual graph** | tabs Asset / Exploration / Both; target + run selectors; SVG force layout (deterministic seed, drag optional), filters by kind/relation; node inspector with refs; "add annotation edge" for exploration; coverage hints | graph |
| `#/evidence` | **Evidence browser** | search by run/intent/finding/kind/role; table (id, role, kind, label, hashes, size, node); viewer: JSON pretty, hex dump, CBOR→JSON (server-side), state diff, wire request/response, download raw; verify hashes button | evidence, blobs |
| `#/skills` | **Skills** | catalog cards (name, description, tags/vectors, usage count); detail view (frontmatter, body markdown rendered safely, references list); reload button; per-run usage | skills |
| `#/reports` | **Reports** | generate (target/run, format md/json, include evidence bundles), list, preview (markdown render), download, copy path | reports |
| `#/settings` | **Settings** | LLM profiles (+ test connection, env status), autonomy/policy rules, testnet defaults/binary path, data paths, API token status, vector enable/disable, DB info/vacuum, version | settings, llm, vectors |
| `#/approvals` | **Approvals & audit** | pending approvals across runs (approve/deny + reason), history with actor, audit log tail | approvals, audit |

Global: top bar with server health, active testnet badge, LLM off/on badge (deterministic mode), current SSE status; toast errors; deep links everywhere; keyboard shortcut `g r` etc. optional.

### 8.2 SSE live model

`GET /api/events?run_id=&target_id=&kinds=` → `text/event-stream`, `event: <kind>`, `id: <notice_id>`, `data: {notice_id, at, kind, run_id?, payload}`. Kinds: `hello` (server time/version/latest id), `run.event` (seq, kind, compact payload), `run.state` (status/phase/counts/pending approvals), `testnet.status`, `node.status`, `approval`, `finding`, `log`, `resync`. Keep-alive comment every 15 s. `EventHub`: `broadcast::Sender<Notice>` (capacity 2048) + ring buffer of last 1000 notices for `Last-Event-ID` replay; if the requested id is older than the ring, send `resync` (client refetches `/api/bootstrap` + current run state/events). A slow client gets `resync`, never blocks the server. The UI: `lib/sse.js` with reconnect/backoff; run page reconciles `run.event` seq with fetched events (gap → `GET /api/runs/{id}/events?after=`); all pages handle `resync`.

### 8.3 Visualizations (pure SVG/canvas, no JS libs)

- **Topology:** nodes as circles (gateway larger), links from `topology()`/`ConnectedPeers`; external nodes dashed; status color/glyph; hover node id/ws; click → logs.
- **Dual graph:** deterministic layout (simple force simulation ~120 lines with seeded init; or precomputed layered layout); node shapes by kind (target/contract/instance/sandbox/node/evidence/fact/goal/intent/finding); edge labels on hover; filter checkboxes; click → inspector. Exploration graph can be laid out left-to-right by seq/lineage.
- **Run timeline:** event list with phase glyphs (`●` executing, `○` waiting/planning, `‖` paused, `✓` done, `✕` failed, `!` approval), relative time, click → event JSON; intents as a table is often clearer than a graph on mobile-ish widths.
- **State diff:** server computes `{before_hash, after_hash, added[], removed[], changed[], adapter_view}`; UI shows side-by-side JSON with byte fields as hex, plus raw hex viewer. For CBOR, server parses via adapter or generic `ciborium::Value` → JSON `{bytes:"hex", ...}` (lossless enough for display; raw blob remains authoritative).
- **Evidence gallery:** cards with role color/pattern, hash, label, size, viewer modal; "verify" recomputes blake3/sha256 and shows pass/fail.

### 8.4 Frontend modules

```
web/
  index.html            # shell: nav, main <section id="view">, toast, modal mount
  style.css             # tokens, layout, tables, dark monochrome, glyphs
  app.js                # hash router, shell render, SSE connection, global store
  lib/api.js            # fetch wrapper, error/toast handling, query helpers
  lib/sse.js            # EventSource wrapper, reconnect, filters, resync
  lib/store.js          # tiny reactive store (state, subscribe, dispatch)
  lib/dom.js            # h(), table(), modal(), toast(), fmt bytes/time/hash
  lib/markdown.js       # minimal safe markdown (headings/lists/code/links), escape HTML
  lib/graph.js          # force layout, SVG render, pan/zoom (wheel)
  components/{status-pill,timeline,evidence-viewer,json-view,hex-view,graph-view,modal,toast}.js
  pages/{dashboard,targets,target,testnet,runs,run,attack-lab,findings,finding,graph,evidence,skills,reports,settings,approvals}.js
```

No framework; `pages/*.js` export `mount(el, params)` and subscribe to store/SSE; each render returns a cleanup. Markdown rendering escapes HTML first (reports/skills contain untrusted contract text? reports contain our text + quoted evidence; still escape). Evidence/inputs are rendered as text/`<pre>`, never innerHTML. No auth UI in MVP beyond optional token in `localStorage`/prompt; server binds loopback.

---

## 9. Skills

### 9.1 Format and loader

`skills/<kebab-name>/SKILL.md` (agentskills.io-compatible), YAML frontmatter + Markdown; optional `references/*.md` and `scripts/*` (scripts are **not executed** by the tool; listed only). We add optional frontmatter keys our loader understands and other loaders ignore:

```markdown
---
name: update-order-and-convergence
description: "Use when designing or interpreting experiments where two updates race, arrive out of order, are replayed after a node moved on, or must converge across nodes."
version: 1
archetypes: ["*"]
vectors: ["GEN-CONCURRENT-ORDER", "GEN-STALE-READ", "CB-EQUAL-BUMP-META"]
tags: [order, convergence, replay]
---

# Update order and convergence
...playbook: what to vary, what to observe, what is expected vs a bug, evidence to capture, pitfalls...
```

Loader (`pipeline.rs` or `skills.rs`): on startup and `POST /api/skills/reload`, walk `skills/*/SKILL.md` + optional `SKILLS_DIR`; parse frontmatter tolerantly (invalid YAML → load under directory name with warning, like artex); validate name `^[a-z0-9][a-z0-9-]{1,63}$`, description non-empty; read body + list `references/`; compute `body_hash`; upsert `skills`; missing directory → empty catalog + warning (no crash). Frontmatter unknown keys preserved in DB JSON. Skills are **prompt/guidance only**; dangerous scripts require explicit operator action outside the tool (never auto-run).

### 9.2 Selection

- **Deterministic planner:** selects skills whose `vectors` intersect the next planned vector(s) and/or `archetypes` match the instance (`*` wildcard); a skill is "selected" once per run; its body is attached to the report/evidence digest and `skill_usage` logged; the planner does not need LLM to read it, but skills are also the human/agent playbook. In deterministic mode, skill bodies are surfaced in run state notes/transcript for the operator and in the report appendix.
- **LLM mode:** prompt includes catalog (`name — description`) of enabled skills; the model calls `load_skill(name)` (tool) → body returned as a tool result (logged, capped, marked untrusted-data-safe); loaded bodies enter context. Selection logged in `skill_usage`.
- **UI/API:** skills list/detail; run detail shows `skills_used`; can pass explicit `spec.skills` to force.

### 9.3 Catalog (18 skills; write original text — do not copy AGPL artex prose unless project is AGPL)

| # | `skills/<name>/SKILL.md` | When selected / purpose |
|---|---|---|
| 1 | `freenet-contract-reverse-engineering` | Always for new targets: Freenet model, identity math, WS/HTTP tooling, reconstruct state/validate/update, verify on a node. Adapt the existing workspace skill (`.agents/skills/freenet-contract-reverse-engineering/`) and its scripts/references. |
| 2 | `contract-import-and-classification` | Importing wasm/params/state from files/live node; verifying hashes; identifying archetype; sandbox vs clone decision. |
| 3 | `testnet-operations` | Starting/stopping embedded networks, reading node logs/topology/diagnostics, interpreting connectivity failures, cleaning run dirs. |
| 4 | `state-codec-and-diff` | CBOR/bincode state shape, params derivations, summary/delta semantics, how to read the evidence diff and CBOR hex; adapter field meanings. |
| 5 | `update-order-and-convergence` | Concurrent/out-of-order/replayed updates, merge laws (commutativity/idempotence), what convergence is expected, multi-node polling, divergence evidence. |
| 6 | `backdating-and-stale-state` | Timestamps in state vs node clock, version/seq/bump/at_ms/ts fields, rollback/stale-read experiments, ceiling/window semantics, skew tests. |
| 7 | `signature-and-authorization` | Signature domains (blake3(params)), owner keys vs sandbox keys, where checks are skipped (validate vs update, State vs Delta), forging/replaying signed ops, unauth writes. |
| 8 | `replay-and-domain-separation` | Replaying captured states/updates across time and instances, nonce/idempotency, pre-tombstone/front-running, captured-update evidence format. |
| 9 | `resource-limits-and-dos` | Caps (150/300/400 KiB/38 MiB/5 s/seq 2^32), eviction order, bounded floods, byte caps, error paths; how to keep DoS experiments bounded and safe. |
| 10 | `evidence-and-finding-quality` | Facts vs findings, oracle pass criteria, baseline/attack/result evidence, hashes, counterevidence, unverified vs confirmed, retest; **when not to report** (no repro/no impact/noise). |
| 11 | `finding-report-writing` | Severity/impact/root-cause/repro wording, exact evidence quoting, reproduction steps, limitations; report template + claim checks. |
| 12 | `calliope-board-playbook` | Board state/merge/signatures: zero-sig validate, fake tombstones, equal-bump metadata, pin replay, caps, metadata spoof; oracle details. |
| 13 | `calliope-thread-playbook` | Thread State-replace, zero-sig removal, seq freeze, caps, post-id pre-tombstone, ordering; crafting valid CBOR posts/removals. |
| 14 | `web-container-and-blob-playbook` | Web container version/signature/xz-tar metadata, rollback/forgery; blob params=hash immutability; site extraction. |
| 15 | `radica-contract-playbook` | Radica feed/log/media: merge laws, (ts,signature) LWW, PoW/legacy v1, delegation certs, skew window, caps, cross-log replay; provisional until audit findings land. |
| 16 | `host-execution-surfaces` | Host-level probes from `research/host/FINDINGS.md`: PUT/UPDATE asymmetry, `__frnt__update_validates`, batching/order, init race, summary rollback, WS/token boundary; requires raw-wire/control hooks. |
| 17 | `vector-authoring` | Adding a vector: trait/meta, adapters, baseline/oracle/negative control, fake-backend unit tests, real-WASM e2e, evidence requirements, risk/approval. |
| 18 | `deterministic-sweep-and-triage` | Running without an LLM: how the planner orders vectors, reading a sweep report, triage, retest; optional companion `llm-planner-and-worker-playbook` and `live-node-safety-and-scope` (20 total; both useful, add if time). |

Also recommended (cheap, high value): `live-node-safety-and-scope` (read-only 7509, approvals, testnet isolation, no real keys) and `llm-planner-and-worker-playbook` (how the LLM should choose vectors/args, tool discipline, no fabricated evidence) → 20 skills.

### 9.4 Governance

Every skill states boundaries at the top ("use only against authorized targets; read-only external nodes; no real admin keys; bounded volumes"). Skills never instruct fabrication; evidence-and-finding-quality and finding-report-writing are binding on LLM/report narrative. Report generator runs claim checks: any sentence asserting "exploitable"/"vulnerability"/"confirmed" without a confirmed finding/evidence link is omitted or rewritten (concept from artex's `report/claims_test.go`).

---

## 10. API, SSE, CLI, MCP

### 10.1 Conventions

- Base `/api`; JSON in/out; errors `{error:{code,message,details?}}` with HTTP 400/401/403/404/409/422/500/503; IDs opaque strings; timestamps unix ms; pagination `?limit=&cursor=` (or `offset`), default 50, max 500.
- Auth: loopback-only bind by default (`127.0.0.1:8787`); if `LOOPHOLE_API_TOKEN` is set, require `Authorization: Bearer` or `?token=` (SSE) / `X-Loophole-Token`; SSE accepts query token. Optional web login not needed for local tool. CSRF not relevant for bearer/loopback; set `SameSite` not applicable. Refuse non-loopback bind unless `--allow-remote` (warn).
- Hard guards applied in handlers: external node read-only; 7509 mutation deny; scope/autonomy checks; approval required for external mutations. All mutating CRUD writes `audit_log`.

### 10.2 REST endpoints (MVP marked ★; others M3/M4)

**System**
| Method | Path | Purpose |
|---|---|---|
| GET ★ | `/api/health` | liveness/version; no auth for health |
| GET ★ | `/api/bootstrap` | one-shot UI state: settings summary, targets, active testnet/nodes, vectors, skills, llm configured?, counts, pending approvals |
| GET ★ | `/api/stats` | counts/coverage: contracts, instances, runs by status, findings by severity/class, vector coverage |
| GET ★ | `/api/settings` · PATCH | settings read/update (non-secret) |
| GET ★ | `/api/audit?limit=` | audit log tail |

**Targets / imports**
| Method | Path | Purpose |
|---|---|---|
| GET/POST ★ | `/api/targets` | list / create `{name, description?, kind?, scope?}` |
| GET/PATCH/DELETE ★ | `/api/targets/{id}` | detail / update (name, scope, status) / archive |
| GET ★ | `/api/contracts` · `/api/contracts/{code_hash}` | list/detail (wasm blob link, archetype) |
| GET ★ | `/api/instances?target=&kind=&archetype=` | list with contract/archetype/seed state |
| GET ★ | `/api/instances/{id}` | detail + state view + latest snapshots + sandbox info |
| GET ★ | `/api/instances/{id}/view` | adapter-parsed state view (limit counts, entries, sig summary) |
| GET ★ | `/api/instances/{id}/state?format=raw|hex|json` | raw/hex/parsed state |
| POST ★ | `/api/import/files` | multipart or JSON base64: wasm, params?, state?, name?, target_id?, archetype? |
| POST ★ | `/api/import/live` | `{node_id, address_b58, target_id?}` — read-only import |
| POST M3 | `/api/import/site` | extract contracts from web-container state / bundle dir |
| POST ★ | `/api/instances/{id}/classify` | `{adapter?, archetype?}` override |
| POST ★ | `/api/instances/{id}/seed` | `{testnet_id, mode: clone|sandbox}` → seed + verify on nodes |
| POST ★ | `/api/instances/{id}/fetch` | `{node_id}` GET state → snapshot/evidence |
| GET ★ | `/api/instances/{id}/diff?from=&to=` | state diff between snapshots/evidence |

**Testnets / nodes**
| Method | Path | Purpose |
|---|---|---|
| GET/POST ★ | `/api/testnets` | list / create `{name, config?}` (create does not start unless `start:true`) |
| GET ★ | `/api/testnets/{id}` | status + nodes + run_root + binary version |
| POST ★ | `/api/testnets/{id}/start` · `/stop` · `/restart` | lifecycle (`stop` keeps the record as stopped; `restart` re-provisions under the same id/name and restores instance state) |
| GET ★ | `/api/testnets/{id}/nodes` | node rows (role, ws_url, http_url, status, ports, data_dir) |
| GET ★ | `/api/testnets/{id}/nodes/{node_id}/logs?tail=&filter=` | log tail |
| GET ★ | `/api/testnets/{id}/topology` | nodes + connections (embedded) |
| POST M3 | `/api/testnets/{id}/diagnostics` | collect diagnostics snapshot |
| DELETE ★ | `/api/testnets/{id}` | stop if needed + delete record |
| GET/POST ★ | `/api/nodes` | list all nodes / add external `{ws_url,label?,read_only?}` |
| PATCH/DELETE ★ | `/api/nodes/{id}` | update label/read_only / remove (external only) |
| POST ★ | `/api/nodes/{id}/ping` | connectivity/version check |

**Vectors / runs / approvals**
| Method | Path | Purpose |
|---|---|---|
| GET ★ | `/api/vectors` | catalog with meta, enabled, applicable instances |
| GET ★ | `/api/vectors/{id}` | detail, params schema, preconditions for `?instance=` |
| POST ★ | `/api/vectors/{id}/preview` | `{instance_id, target_id}` → plan/preconditions/expected evidence (no execution) |
| GET/POST ★ | `/api/runs` | list / create `{target_id, instance_ids?, strategy?, vector_ids?, autonomy?, budget?, testnet_id?, llm_profile_id?, skills?, seed?}` → starts (or `start:false` queued) |
| GET ★ | `/api/runs/{id}` | summary: status, phase, spec, counts, budget usage, pending approvals, findings |
| GET ★ | `/api/runs/{id}/state` | folded `RunState` (summary form) |
| GET ★ | `/api/runs/{id}/events?after=&limit=` | raw events (UI catch-up/replay) |
| GET ★ | `/api/runs/{id}/timeline` | compact steps for UI |
| POST ★ | `/api/runs/{id}/pause` `{mode}` · `/resume` · `/cancel` | control |
| POST ★ | `/api/runs/{id}/steer` `{text}` | steering queue |
| POST ★ | `/api/runs/{id}/intents` | `{vector_id, instance_id, args?, priority?}` manual intent |
| GET ★ | `/api/runs/{id}/intents` · `/facts` · `/findings` · `/evidence` | projections |
| POST M3 | `/api/runs/{id}/fork` | `{at_seq, spec_overrides?}` → new run id |
| GET M3 | `/api/runs/diff?a=&b=` | flight-recorder alignment |
| GET ★ | `/api/approvals?status=pending|history&run=` | approvals |
| POST ★ | `/api/approvals/{id}/decide` | `{approve:bool, reason?}` |

**Evidence / findings / graph / skills / reports / LLM**
| Method | Path | Purpose |
|---|---|---|
| GET ★ | `/api/evidence?run_id=&intent_id=&finding_id=&kind=&role=&limit=` | search evidence |
| GET ★ | `/api/evidence/{id}` | metadata + blob links + inline |
| GET ★ | `/api/evidence/{id}/bundle` | JSON bundle manifest (+ optional `?tar=1`) |
| GET ★ | `/api/blobs/{hash}?download=1` | raw bytes (safe `Content-Disposition: attachment` for non-UI types) |
| GET ★ | `/api/blobs/{hash}/view?format=hex|json|cbor` | hex/CBOR→JSON preview |
| POST M3 | `/api/evidence/{id}/verify` | recompute hashes |
| GET ★ | `/api/findings?target=&run=&severity=&status=&class=` | list |
| GET ★ | `/api/findings/{id}` | detail incl. evidence + repro + verification |
| PATCH ★ | `/api/findings/{id}` | triage `{status, note?}` (event `finding_triaged`) |
| POST ★ | `/api/findings/{id}/retest` | create retest run / verify; returns run or result |
| POST M3 | `/api/findings/{id}/verify` | recheck oracle/evidence hashes |
| GET ★ | `/api/graph?graph=asset|exploration|both&target=&run=&instance=` | dual graph |
| POST M3 | `/api/graph/edges` | annotation edge |
| GET ★ | `/api/skills` · `/api/skills/{name}` | catalog / body + references + usage |
| POST ★ | `/api/skills/reload` | rescan dir |
| GET/POST ★ | `/api/reports` | list / generate `{target_id?, run_id?, format: md|json, title?}` |
| GET ★ | `/api/reports/{id}` · `/api/reports/{id}/download` | view / attachment |
| GET/POST/PATCH ★ | `/api/llm/profiles` (+ `/{id}`) | profiles CRUD |
| POST M3 | `/api/llm/profiles/{id}/test` | connectivity test |
| GET ★ | `/api/events` | SSE (see §8.2) |

### 10.3 CLI (`freenet-loophole`, clap)

Default `--server http://127.0.0.1:8787` for client commands; `--json` machine output; `--token`/`LOOPHOLE_API_TOKEN`. `serve` and `init` are local.

```
freenet-loophole init [--data ./data]
freenet-loophole serve [--addr 127.0.0.1:8787] [--data ./data] [--web-dir PATH] [--allow-remote]
freenet-loophole target add <name> [--description ...] | list | show <id> | delete <id>
freenet-loophole import files --wasm <p> [--params <p>] [--state <p>] [--target <id>] [--name ...] [--archetype ...]
freenet-loophole import live --node <id|ws-url> --address <b58> [--target <id>]
freenet-loophole instance list [--target <id>] | show <id> | seed <id> --testnet <id> [--mode clone|sandbox] | view <id>
freenet-loophole testnet up [--gateways 1] [--peers 2] [--name ...] | down [--id] | status [--id] | logs <node> [--tail 200] | topology
freenet-loophole node add-external <ws-url> [--label ...] [--read-only] | list | ping <id>
freenet-loophole vector list [--class ...] | show <id>
freenet-loophole run start --target <id> [--strategy deterministic|llm|manual] [--vectors a,b] [--instances i1,i2] [--autonomy lab] [--testnet <id>] [--budget ...] [--seed N]
freenet-loophole run ls | show <id> | watch <id> | events <id> [--after N] | pause <id> --mode quick|safe|hard | resume <id> | cancel <id> | steer <id> <text> | fork <id> --at <seq>
freenet-loophole approve <run> <approval> --yes|--no [--reason ...]
freenet-loophole lab run <vector> --instance <id> [--target <id>] [--args JSON] [--sync]
freenet-loophole finding ls [--target ...] | show <id> | triage <id> --status ... | retest <id>
freenet-loophole evidence ls [--run ...] | show <id> | export <id> --out <dir> | verify <id>
freenet-loophole graph [--graph asset|exploration] [--target ...] [--run ...] [--out graph.json]
freenet-loophole skills ls | show <name> | reload
freenet-loophole report generate --target <id> [--run <id>] [--format md|json] [--out <p>]
freenet-loophole export bundle --target <id> --out <dir>        # report + evidence + events + manifest hashes (M3)
freenet-loophole db migrate|vacuum|rebuild-run <id>|gc [--dry-run]   # offline/admin
freenet-loophole mcp [--stdio]                                   # M4, feature mcp
```

### 10.4 MCP (optional, M4)

Feature `mcp`; `rmcp` streamable HTTP at `/mcp` (same bearer token) or stdio. Expose a **curated, guard-aware** subset mapping to service functions: `list_targets`, `list_instances`, `get_instance_view`, `list_vectors`, `vector_preview`, `start_run`, `get_run`, `get_run_events`, `pause_run`, `resume_run`, `cancel_run`, `decide_approval`, `list_findings`, `get_finding`, `get_evidence`, `get_graph`, `load_skill`, `generate_report`. Do not auto-expose arbitrary HTTP/PLY; mutating tools pass the same policy/approval; the MCP caller identity is recorded as actor `mcp:<client>`. Do not build a generic ops registry in M1–M3; thin handlers + service layer are faster. If time allows, a small `schemars`-annotated list for tool schemas is enough.

---

## 11. Testing and verification

### 11.1 Test layers

| Layer | What | How | Runs |
|---|---|---|---|
| Unit (pure) | `RunState::apply`/`effects` determinism; planner golden decisions; event→projection mapping; policy/autonomy; budget; fork/replay; task→intent dedupe; ID/format helpers | `#[test]` in `model/state/db` modules; recorded event sequences replayed to identical state; `proptest` optional | `cargo test` fast |
| Contracts | CBOR encode/decode round-trip against captured fixtures (`target-contract/*.state`, `*.bin`); params derivation; instance id vs known addresses; signatures (ed25519 vectors) for board/thread; parser views; limits; crafted attack inputs accepted/rejected **locally** where possible | unit tests using `fixtures/` (env `LOOPHOLE_FIXTURES_DIR`, default `../target-contract`) | `cargo test` |
| Engine with fake backend | vector oracle logic (accept/reject/partial), evidence bundle completeness, retry/inconclusive, approval required, LLM tool-call parsing with a mock HTTP server, skill selection | `FakeNodeBackend` in tests + `axum` mock for LLM; test vectors' logic without network | `cargo test` |
| API/store | handlers with temp SQLite + temp blobs; SSE connect/trigger/read; auth; error codes; hard guards (7509/read-only) | `tower::ServiceExt::oneshot` / spawned server + `reqwest`; temp dirs | `cargo test` |
| E2E (real) | 1 gateway + 2 peers via `freenet-test-network`; import real Calliope wasm + state; seed sandbox; deterministic sweep; assert confirmed findings + evidence hashes; retest; report | `scripts/e2e.sh` / `cargo test -- --ignored` gated by `LOOPHOLE_E2E=1`; needs `freenet` 1.0.0 and fixtures | M1+; ~1–3 min |
| UI smoke | embedded assets load; all pages mount with empty DB; run page updates via SSE; no JS console errors | optional Playwright (node exists) or curl + `node --check`; not a CI gate | M2+ |

### 11.2 Fixtures and real-WASM verification

- `fixtures/` holds: reconstructed/served Calliope wasm (`calliope_board.wasm`, `calliope_thread.wasm`, `freepic_blob.wasm`, `web_container_contract.wasm`), captured states (`board_general.state`, `thread_*.state`, `blob*.state`, web state), params, and metadata `manifest.json` (source, sha256/blake3, license/notes). Populate via `scripts/fixtures.sh` from `../target-contract` + `../reconstructed` (hash-verify; do not commit third-party wasm unless permitted). The tool also accepts `LOOPHOLE_FIXTURES_DIR`; e2e skips with a clear message if missing.
- **Local-craft check:** for each crafted attack input, optionally validate against the prior reconstruction (`../reconstructed/*` or the wasm through the testnet). The real acceptance test is always the node.
- **Known-good oracle tests:** use the prior RE facts as golden expectations, e.g. board zero-sig PUT accepted; thread `State` replacement accepted without removals sig; equal-bump meta first-wins; seq freeze. If the deployed/nodes differ, the test records `Inconclusive`/new behavior rather than assuming.
- **Sandbox keys:** generated deterministically from `(seed, run_id)` in tests so oracle/evidence hashes are reproducible; private key files are test-only.

### 11.3 Finding verification / retest

- On `vector_finished`, engine checks the bundle: oracle passed, evidence ids exist, blobs hashed, roles baseline+attack+result present, environment present. Only then `verification=oracle_passed` → `confirmed`.
- `POST /api/findings/{id}/retest`: create a new run (strategy deterministic, same vector/instance/args seed, fresh sandbox) and compare verdict; record `finding_triaged`/new finding link + retest result; if it no longer reproduces → `needs_retest`/`inconclusive` with counterevidence (never silently delete). Store retest run id on finding.
- `scripts/verify-findings.sh`: iterates confirmed findings, re-runs vectors (or checks oracle recomputation against stored evidence), verifies hashes; exit non-zero on drift. Evidence blobs are immutable; a missing blob is a verification failure.
- **Anti-false-positive gates:** negative controls where meaningful; severity cannot exceed the vector ceiling without operator triage; claims in reports checked against confirmed findings; `NotExploitable`/`Inconclusive` results are reported as coverage, not findings.

### 11.4 Commands / CI

```bash
cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                          # fast unit/store/API/mock layers
LOOPHOLE_E2E=1 ./scripts/e2e.sh                    # real 3-node testnet + Calliope fixtures
./scripts/smoke.sh                              # build, serve, bootstrap, import, sweep, report via curl
node --check web/app.js web/pages/*.js web/lib/*.js   # syntax check static SPA
```

---

## 12. Milestones (realistic for one team, this session)

Estimates are agent-hours; parallelize across disjoint modules (model/db | freenet/testnet | attacks/adapters | server/UI | skills/docs). Exit criteria are the gate; cut lines say what to drop if time runs out.

| Milestone | Deliverables | Exit criteria | Est. |
|---|---|---|---|
| **M0 Foundation** | workspace/single crate (as built), `model.rs` types, `state.rs` fold + deterministic planner, `db.rs` migrations + blobs + projections, `server.rs` health/bootstrap/SSE skeleton, web shell + router, CLI `serve`/`init`/`skills list`, 3 skills | `cargo test`: fold determinism + planner + store; `serve` starts; UI shell loads; `/api/health` & `/api/bootstrap`; skills load from `skills/` | 2–3 h |
| **M1 Node & import** | `freenet.rs`: TestNetworkManager (1+2), raw NodeClient (Get/Put/Update/Diagnostics, wire capture), file + live import, classification (Calliope board/thread), seed clone/sandbox, state view/diff, testnet/targets pages, CLI import/testnet | 1+2 testnet up via API/UI; import real Calliope wasm+state from files and from a read-only node; PUT to testnet; GET on all nodes; hashes match; logs/topology; **no write to 7509**; tests with fixtures | 3–4 h |
| **M2 Attack core** | Vector trait/registry; adapters' crafting for board/thread; 8 vectors (`CB-VALIDATE-ZERO-SIG`, `CB-UNAUTH-APPEND`, `CB-EQUAL-BUMP-META`, `CB-PIN-REPLAY-OLDER`, `CT-STATE-REPLACE`, `CT-SEQ-FREEZE`, `GEN-CONCURRENT-ORDER`, `GEN-CROSS-INSTANCE`); baseline/after evidence; deterministic sweep; run log/projections/SSE; findings gate; Attack Lab + Run + Findings pages; 5 skills; markdown report | On fresh 1+2 testnet with Calliope fixtures: deterministic sweep completes; ≥2 confirmed findings with verifiable baseline/attack/result evidence; ≥1 NotExploitable/negative result; retest passes; UI live timeline + evidence viewer; report generated; `scripts/e2e.sh` green | 4–6 h |
| **M3 Depth** | Remaining vectors (order/stale/caps/DoS/weak-sig/web/blob); approval/autonomy/pause/resume/fork/steer; retest/verify/triage; dual graph page; evidence browser; 18–20 skills; reports list/export; CLI complete; docs | 15+ skills; every vector class has ≥1 vector; approval flow exercised; pause/resume/fork tested; graph renders; all confirmed findings retest; CLI covers UI paths | 3–5 h |
| **M4 Stretch/LLM** | LLM profiles + planner + analyst + reporter polish (OpenAI-compatible, mock-tested); `load_skill`; custom probe worker; optional MCP; radica pack driven by `research/radica/FINDINGS.md`; host pack; site import; raw wire evidence | `Strategy::Llm` run over fixtures with mock and real (if key) LLM; no key → deterministic still works; LLM cannot create confirmed finding without oracle; radica/host vectors added only from audit evidence | 3–4 h |

**MVP cut line = M0 + M1 + M2** (plus M3's approvals/retest/skills/report). If the session is shorter: keep the 4 strongest vectors (`CB-VALIDATE-ZERO-SIG`, `CB-PIN-REPLAY-OLDER`, `CT-STATE-REPLACE`, `CT-SEQ-FREEZE`), 1+1 testnet, files import only (live import optional), 5 UI pages (Dashboard/Run/Attack Lab/Findings/Testnet), 8 skills, no LLM/MCP/graph. If there is extra time, LLM + graph + remaining vectors come in that order.

---

## 13. Risks and open questions

### 13.1 Risks

| Risk | Likelihood / impact | Mitigation |
|---|---|---|
| Testnet build is slow/flaky (connectivity, ports, binary 1.0.0 behavior) | Medium / high | 1+1 default for lab; 60 s timeout; `preserve_temp_dirs_on_failure`; log tail in error; use known-good binary path; surface `freenet --version`; retry button; fallback external read-only node for import |
| `TestNetwork` limitations (not Clone, no per-peer restart, processes survive crash) | High / medium | Actor owns it; whole-network restart; startup sweep of stale run dirs/PIDs; cleanup endpoint; document |
| Disk nearly full (~8 GB) | High / high | lean deps; `debug=line-tables-only`; shared target dir; clean testnet run dirs after evidence copy; cap blob size; no wasmtime |
| Adapter/crafting bugs produce invalid CBOR/signatures → false `Inconclusive`/findings | Medium / high | fixtures + local round-trips; baseline valid control; negative controls; real-node acceptance is authoritative; expect `Error`/`Inconclusive`, never report on those |
| Replication nondeterminism makes order/stale oracles flaky | Medium / medium | poll until quiescent with timeout; record timestamps/timeline; treat timeout as `Inconclusive`, rerun; explicit convergence expectation per merge law; single-node tests first |
| Target WASM semantics differ from prior RE (node 1.0.0 vs 0.8.5 stdlib, newer code) | Medium / medium | re-verify on testnet; record code hash; classification may fall back to raw; catalog marks hypothesis; don't hard-assert prior conclusions |
| Accidental write to live node 7509 / external node | Low / critical | hard guard in `NodeBackend` (read_only + 7509 env), no real keys, approvals, scope; tests assert guard; README warning |
| License incompatibility (artex AGPL / Freenet LGPL / target wasm) | Medium / medium | AGPL or clean-room; no third-party wasm in repo; `NOTICE`/`THIRD_PARTY.md`; attribution for subagent-net MIT |
| LLM hallucinated findings or prompt injection via contract text | Medium / high (if LLM) | deterministic oracle; findings gate; untrusted-data framing; LLM cannot confirm; report claim checks; deterministic mode default |
| SQLite concurrency/blocking under SSE + supervisor | Low / medium | single writer thread/`spawn_blocking`; short transactions; WAL; bounded SSE; write events+projections atomically |
| Scope creep ("all important features") | High / high | explicit MVP cut line, milestone exit criteria; defer traffic proxy/Postgres/HA/multi-agent; stretch list |
| Imported state blobs large (up to 50 MiB states; web tar) | Low / medium | store in CAS, cap size, stream/limits (axum body limit 64 MiB? set 80 MiB for import), don't pretty-print huge states |

### 13.2 Technical caveats to encode in code comments

- `freenet-test-network` default base dir + 5-run cleanup; `FREENET_TEST_NETWORK_BASE_DIR` must be set before first build; testnet record may point at pruned dirs → copy logs/artifacts into CAS or mark missing.
- Node 1.0.0 client API is bincode over WS; `bincode` version must match stdlib (1.3.3); don't hand-roll encoding beyond stdlib types. Chunking > 512 KiB; big states (multi-MiB) matter for web/blob.
- `update_state`/`put` validation errors arrive as `ContractError` strings or `HostResponse::Err`; classify rejection vs transport vs timeout; never equate timeout with rejection.
- PUT on an existing instance is treated as **update/merge** by the node (prior RE); fresh params are required to exercise `validate_state`. Use a fresh sandbox instance (new owner/slug/nonce) or a fresh testnet per "fresh PUT" experiment; never run two validate-state experiments on one key.
- `validate_state` ignores signatures on board/thread (per prior RE); `update_state` State branch skips removal sig checks on thread; these are the exploitable asymmetries the catalog targets. Re-verify on the testnet before reporting.
- Prior reports had uncertainties (board byte cap update path, `OldestRetained`, removal ordering in deltas, tripcode encoding); mark oracles that depend on them as `H`/hypothesis and keep `Inconclusive` honest.

### 13.3 Open decisions for the lead

1. **License** — the implementation already declares **MIT** in `Cargo.toml`. Keep MIT → clean-room artex concepts, write original skills/report text, attribute subagent-net (MIT), note LGPL Freenet deps (`freenet-stdlib`, `freenet-test-network`) in `THIRD_PARTY.md`. Switch to AGPL-3.0-or-later only if you want to adapt artex prose/skills directly. No code blocker either way.
2. **Frontend** — static SPA (recommended; no build) vs Vite/Preact (only if a frontend-focused agent joins). Node 24 is available, so Vite is possible, but not on the critical path.
3. **External mutation** — confirm: never write to 7509 or any external node this session; read-only import only. (Architecture supports it behind env+scope+approval, off by default.)
4. **LLM in session** — deterministic first; LLM only after M2. Confirm whether an API key/provider is available for M4 testing; mock is enough for architecture/tests.
5. **MCP** — stretch only; not needed for MVP.
6. **Fixtures** — confirm that reconstructed Calliope wasm (`../reconstructed` / `../target-contract`) may be copied to `fixtures/` and committed; otherwise load by path and gitignore.
7. **Project defaults** — confirm binary name `freenet-loophole`, default bind `127.0.0.1:8787`, data dir `./data`, DB file `data/loophole.db`.
8. **Radica/host packs** — add vectors only when `research/radica/FINDINGS.md` / `research/host/FINDINGS.md` land; architecture leaves hooks but no unproven claims.

---

## 14. What to borrow from subagent-net and artex (summary; full map in `research/architecture/borrow-map.md`)

### From `subagent-net` (MIT — adapt code with attribution)

| Source | Borrow | In freenet-loophole |
|---|---|---|
| `crates/core/src/agent.rs` (2,452 lines) | `Agent::apply(&mut self, ev) -> Vec<Effect>`, pure fold + `replay`, `Event`/`Effect`/`Phase`, per-call state, snapshots, fork-by-log-prefix, `ApprovalRequested`/`Approval` as events, `Recovered` on restart, pause modes `safe/quick/hard`, budgets | `state.rs` (`RunState`/`RunEvent`/`Effect`), `pipeline.rs` supervisor; heaviest borrowed pattern, roughly 250–400 lines of adapted shape, not a copy of the chat machinery |
| `crates/core/src/replay.rs` (831 lines) | Flight recorder: steps with keys/digests, transcript-at-seq, diff alignment/first divergence | run timeline + `POST /api/runs/{id}/fork` + stretch `/api/runs/diff` |
| `crates/llm/src/lib.rs` (419 lines) | OpenAI-compatible client: retries, usage, tool calls, partial continuation | `pipeline.rs` LLM client (M4); simplify to non-streaming first |
| `crates/ops/src/*` (366+375+156+198) | "One registry, four front-ends" (REST/RPC + MCP + CLI + OpenAPI) | **Not in MVP**; thin Axum handlers + CLI REST client. Revisit only if time allows; keep handlers one-line over service functions so a registry can be layered later |
| `crates/subnet/migrations/sqlite/0001_init.sql` | event/snapshot/blob table shape; WAL; single writer | `db.rs` schema (adapted: agents→runs, events→run_events, blobs→CAS) |
| `webui/src/lib/{live,api,transcript}.js` (67+51+21 lines) | SSE client/reconnect, API wrapper, transcript folding | `web/lib/{sse,api}.js`; page patterns from Park/AgentPanel/Replay |
| `DESIGN.md` (§Agents, §APIs, §Storage, §Web UI) | behavior vocabulary (pause modes, approval events, snapshot cadence, SSE `lagged`→`resync`, "cursor long-poll watch") | names/semantics in §5, §8, §10 |
| **Ignore** | cluster/HCL/HA/leader fencing, switchboard/CEL, scripting/zapcode, senses/streams, MCP aggregation, node placement/executors, Postgres, TUI, compaction (keep simple; optional), personality example | not needed for a single-process security workbench |

### From `artex` (AGPL-3.0 — concepts/prose only unless freenet-loophole is AGPL)

| Area | Concept to reimplement | In freenet-loophole |
|---|---|---|
| `README.md` "How it works", `docs/ARCHITECTURE.md` | Dual graph (asset vs exploration + anchors); goal → intent → worker → fact → finding → prove_goal chain; event-driven closed loop; durable chains via facts/todos; quiet mode/steer | §4.4 dual graph, §5 pipeline; deterministic planner is our "closed loop"; follow-ups from vector outcomes are the chain |
| `db/schema.sql` (`exploration_nodes` kinds/states, `exploration_edges`, `coverage_ledger`) | Node kinds `goal/intent/fact/finding`; state machines; coverage | `run_events` + projections; coverage view from intents/vectors; simpler (no digest/hint/coverage ledger tables in MVP) |
| `agent/toolcatalog.go`, roles (`goals/planner/worker/retester`) | Tool catalog with code-owned handlers and prompt/schema metadata; role-specific tools; retest role | §5.5 roles; `vectors` table + `attacks.rs` registry; retest endpoint |
| `skills/` (23 skills, `SKILL.md` + `references/`, agentskills.io) | Skill format, visibility, `skill_usage`, reload, "description = when to invoke" | §9; write original skill text (18–20), adapted structure only |
| `db/schema.sql` findings/evidence (`traffic_evidence_snapshots`, `finding_traffic_bindings`, `evidence_version`, `poe_level`, `verification_status`, `finding_retests`) + `skills/finding-evidence/SKILL.md` | Facts vs findings; baseline/proof/verification/supporting roles; evidence hash snapshots; optimistic evidence versions; retest; proof rules; exact-quote rule | §4.2 `evidence`/`findings`/roles; §5.2 gate; §11.3 retest; our "snapshot" is wire/state evidence, not HTTP traffic |
| `intercept/`, `guard/`, `server` target gate / turbo / history | Approval gate as a pre-action hook; risk scoring; target scope/pins; audit history; auto-approve recorded as `turbo` | §5.6 policy/approvals (no command-line grammar needed); audit log; `Full` autonomy ≈ turbo with explicit rules |
| `server/engine.go` control: per-task cancel causes, per-intent control, `steerBox`, delete barrier, quiet mode | Pause/steer/one-intent control; no new writes after cancel; debounce planning | §5.7 pause/resume/steer/fork; supervisor cancels in-flight effects |
| `report/` (claims_test, UTF-8 truncation, findings markdown, severity summary) | Report generation with claim checks, safe truncation, severity ordering | §10.4/§11.3 report generator; deterministic markdown + JSON |
| `web/src/app/(main)/...` page map (tasks, findings, assets, traffic, skills, intercept, settings) | Page vocabulary, run detail, findings/evidence gallery | §8 page map; static SPA instead of Next.js |
| **Ignore** | traffic proxy/MITM/egress/rewrite, Android/Ghidra/JEPA, notifications/chat bridges, Postgres/migrations, Next.js, RSI/lessons, sandbox/landlock, LLM pool/policy/recorder, MCP containers, 270 routes, skill generation API (a shared Chromium browser for web-application pentesting was added later — see §2.3; artex's traffic interception is still out of scope) | too heavy; not Freenet-contract specific |

### Attribution / license actions

- Add `THIRD_PARTY.md`/`NOTICE`: subagent-net (MIT, Copyright per its repo) for adapted code; `freenet-stdlib` and `freenet-test-network` (LGPL-3.0-only) as dependencies; artex (AGPL-3.0) for design inspiration and, if applicable, adapted prose; Freenet binary is not redistributed (invoked from PATH).
- If AGPL is chosen, include full AGPL text + artex attribution; if permissive, re-read every skill/report sentence for independent wording and keep a clean-room note.
- No `target-contract/site/contracts/*.wasm` or `../reconstructed` artifacts in git until license/ownership is confirmed; `fixtures/README.md` documents how to populate with hashes.

---

## Appendix A — example: deterministic sweep on Calliope board (no LLM)

1. `POST /api/targets {name:"calliope", kind:"contract-set"}` → `tgt_…`.
2. `POST /api/import/files {target_id, wasm:calliope_board.wasm, params:board_general_params.bin, state:board_general.state}` → contract `22ab1dd6…` + instance `9RHRiFk4…`; classification `calliope-board` high confidence.
3. `POST /api/testnets {start:true, config:{gateways:1, peers:2}}` → nodes gw0/peer0/peer1 online.
4. `POST /api/instances/9RHR…/seed {testnet_id, mode:"clone"}` → PUT to nodes; GET on each returns state hash `H0`; baseline evidence `ev_imp_*` + seed result.
5. `POST /api/runs {target_id, strategy:"deterministic", autonomy:"lab", vector_ids:["CB-VALIDATE-ZERO-SIG","CB-UNAUTH-APPEND","CB-EQUAL-BUMP-META","CB-PIN-REPLAY-OLDER"]}` → `run_…`.
6. Planner: for each sandbox-requiring vector (`CB-PIN-REPLAY-OLDER`) it first proposes `seed{sandbox}` (adapter derives `0x01‖owner‖"artex"` with generated key, minimal state; PUT; GET all nodes); then proposes the vector intents in order (`CB-VALIDATE-ZERO-SIG` can run on clone or sandbox).
7. Supervisor per vector: baseline GETs (state hashes) → craft state/delta → send PUT/UPDATE → observe responses/states → after GETs → oracle. E.g. `CB-PIN-REPLAY-OLDER`: baseline pin `A` at `at_ms=2000`; replay `B` at `at_ms=1000` signed by sandbox owner; GET → pin entry now `B`/1000 (older replaced newer) → `verdict=Exploitable`; evidence: `baseline` state, `attack` delta+signature+wire, `result` after-state+wire, `environment`; fact + finding `fnd_…` confirmed (oracle_passed).
8. SSE pushes `run.event`/`run.state`; UI Run page shows timeline (`seed → baseline → vector → finding`), Attack Lab result, Findings with evidence viewer.
9. `POST /api/reports {run_id, format:"md"}` → markdown with confirmed findings, negative controls, evidence hashes, environment, repro; `GET /api/reports/{id}/download`.
10. `POST /api/findings/{id}/retest` → fresh sandbox run with same seed/args; verdict reproduces → retest pass; hash drift → needs_retest.

## Appendix B — illustrative payloads

```jsonc
// POST /api/runs
{ "target_id": "tgt_01J…", "strategy": "deterministic", "autonomy": "lab",
  "instance_ids": ["9RHRiFk4vRy9zKxQNMjubJopgUG9WbQBCfDxnGYUXtsu"],
  "vector_ids": ["CB-VALIDATE-ZERO-SIG", "CB-PIN-REPLAY-OLDER"],
  "budget": { "max_intents": 32, "max_vectors": 16, "max_node_requests": 200, "max_wall_secs": 300 },
  "seed": 42, "testnet_id": "tn_01J…" }

// GET /api/runs/{id} (excerpt)
{ "id": "run_01J…", "status": "running", "phase": "executing",
  "target_id": "tgt_01J…", "strategy": "deterministic", "autonomy": "lab",
  "counts": { "intents": 6, "done": 3, "running": 1, "open": 2, "facts": 7, "findings": 2, "evidence": 19 },
  "budget_used": { "vectors": 3, "node_requests": 41, "tokens": 0, "wall_ms": 18400 },
  "pending_approvals": [], "findings": ["fnd_01J…_31"] }

// run event (SSE data)
{ "notice_id": 812, "at": 1798280000000, "kind": "run.event", "run_id": "run_01J…",
  "payload": { "seq": 31, "kind": "vector_finished",
    "event": { "intent_id": "i_01J…_29", "vector_id": "CB-PIN-REPLAY-OLDER", "instance_id": "…sandbox…",
      "verdict": "exploitable", "oracle": { "name": "older-pin-replaces-newer", "passed": true, "expected": "pin.at_ms==1000", "observed": "pin.at_ms==1000" },
      "findings": [{ "finding_id": "fnd_01J…_31", "title": "Older valid pin replaces newer pin on calliope-board", "severity": "medium", "verification": "oracle_passed" }] } } }

// finding (excerpt)
{ "finding_id": "fnd_01J…_31", "run_id": "run_01J…", "vector_id": "CB-PIN-REPLAY-OLDER",
  "instance_id": "…", "severity": "medium", "class": "replay", "status": "confirmed",
  "verification": "oracle_passed", "title": "…", "evidence_ids": ["ev_…_28_0", "ev_…_28_1", "ev_…_28_2", "ev_…_28_3"],
  "repro": { "vector": "CB-PIN-REPLAY-OLDER", "seed": 42, "sandbox": true, "steps": ["…"] } }
```


---

## Appendix C — Autonomous agent runs (implemented, subagent-net runtime)

The original architecture above describes the deterministic/LLM **vector** pipeline. Autonomous
runs (`POST /api/runs` with `mode="autonomous"`) use the vendored **subagent-net** runtime and the
workbench as the trusted tool/domain boundary; both modes coexist and share the DB/SSE/UI/report
surfaces. Full design: `docs/plans/autonomous-agent-runs.md`.

- **Process model:** workbench (`freenet-loophole serve`, loopback) + managed `subnet dev`
  sidecar (`data/subnet/hub.db`, generated `data/subnet/cluster.hcl`, admin token, loopback).
  The sidecar runs node agents on the local node; the workbench supervisor (`src/subnet/`) spawns
  top-level agents with `tenant = run_id`, polls/mirrors hub state, enforces run budgets (freezing
  and pausing the tree on token/wall overrun instead of cancelling it), handles re-prompts,
  approvals and controls, and mirrors events into `agent_events`/SSE.
- **Budget/wall freeze (auto-resume).** `Run.frozen` / `freeze_reason` / `frozen_at` are part of
  the persisted run row and are included in `run_context.run`. On every poll the supervisor
  computes `budget_pressure(run, total_tokens, wall_elapsed, root_token_pressure(run, agents))`:
  run-level `wall_elapsed > max_wall_secs` (strict `>`; exactly at the cap is not an overrun),
  `total_tokens > token_budget`, and/or the current leading root's own token-budget failure,
  joined with `; `. **Current-tree scoping:** `current_root_planner(run, agents)` picks the
  non-superseded root planner named by `run.subnet_planner_id` if live, else the latest live root
  planner, else the named terminal root planner, else (when `run.frozen`) the latest
  non-superseded root planner; `current_root_agent` falls back to the latest non-superseded goals
  root; `current_tree_ids` is that root plus its non-superseded descendants.
  `root_token_pressure` only reports a failed token-budget root that has no budget headroom
  (`agent_has_token_headroom`; a root topped up while paused is not blocking). Token/wall grants,
  wall-grant warnings, root pressure, and the supervisor's freeze pause/resume operate on this
  current tree; historical cancelled/superseded planners and dead-tree agents from legacy revives
  are ignored. When pressure exists the supervisor **freezes** instead of failing: persist
  `frozen=true` + `frozen_at` (kept across reason updates) + `freeze_reason` first, emit the `run`
  SSE `{action:"frozen", run_id, reason, frozen_at, testnet_id, token_budget, max_wall_secs}` and
  a primary-agent `note` (`run frozen: <reason>; agents paused (not cancelled) — add tokens or
  extend the wall clock to resume automatically`), then pause every live non-terminal agent with
  hub pause mode `quick` (retried on later polls until all are paused; the run keeps its active
  status, `error`/`finished_at` stay null, intents stay open, the same planner/agents are kept).
  A worker's own token-budget failure does not freeze the run; a token grant tops it up and
  resumes it in place. When pressure is gone (a grant lifted every overrun) and the operator has
  not paused the run, the supervisor first resumes any current-tree failed token-budget agents
  that now have headroom (`resume_topped_up_token_failures` — e.g. topped up while paused), then
  resumes paused agents (workers/goals before the planner), clears
  `frozen`/`freeze_reason`/`frozen_at`, emits `run` `{action:"unfrozen", run_id, reason}` + the
  note `run unfrozen: budget/wall condition cleared; agents resumed automatically`; if any resume
  fails it keeps the run frozen and retries next poll. Wrap-up is separate: only **`max_rounds`
  exhaustion** calls `start_wrapup` and fails the run after `wrapup_grace`; a wrap-up already in
  its grace window when a budget overrun starts **finishes** (the freeze handler returns early
  while a non-frozen wrap-up is pending), and token/wall overruns never wrap up, cancel or fail
  the tree. Hard root failures (goals/planner failing for a non-token reason or cancelled) and
  sidecar death still fail the run.
- **Frozen × pause × recovery.** Operator pause sets `run.status = paused` and hub pause; while
  paused the supervisor keeps mirroring but skips freeze handling, so a grant while paused updates
  budgets without unfreezing or resuming agents. A token grant on a paused run tops up failed
  token-limited current-tree agents but defers their resume: they are returned as
  `deferred_agents`/`deferred_agent_count` (excluded from `resumed_agents`) with a warning, and
  `resume_topped_up_token_failures` resumes them once the operator resumes the run and the freeze
  unfreezes. `resume` clears the pause flag/status; for a frozen run it computes pressure from
  current usage/wall and returns either `resume requested; run remains frozen until its
  budget/wall is green (<fresh reason>)` or, when the limits are green, `resume requested; frozen
  run unfreezes and resumes the frozen agents automatically` (the supervisor's freeze handler
  does the actual unfreeze/resume; it never resumes the hub tree directly while frozen). Outdated
  failed current roots of frozen runs (goals or planner) are upgraded before top-up/resume
  (grants, restart recovery, `POST /api/runs/:id/upgrade`, and `resume` of a run with no live
  supervisor), so a frozen run after a prompt/tool/budget change can recover on grant. Frozen
  state persists across workbench restarts: `resume_active_runs` reattaches a
  supervisor to a live paused tree, `refresh_agents` adopts any terminal non-superseded
  planner/goals root while frozen, and the supervisor keeps the tree paused until the overrun
  clears. A frozen run with **no** adoptable goals/planner root fails with a clear error (`frozen
  run has no goals/planner agent root to adopt (the agent tree is gone); start a fresh run or
  fork`) instead of spawning a fresh tree. `finalize_run` and `cancel` always clear the frozen
  fields. Legacy failed runs that stopped on token/wall keep the grant-with-fresh-planner path.
- **Agents:** `loophole-goals` (goals), `loophole-planner` (spawns `worker`/`reverse`; worker
  and reverse budgets default to **unbounded** — each child gets its Settings per-type cap and
  reserves nothing from the planner tree, so it may use up to all tokens available to the run —
  while `worker_budget_unbounded: false` restores bounded inheritance of at most half of the
  planner's remaining tree budget, reserved from the tree; the supervisor aligns the finite
  planner tree to the run token budget in both modes), `loophole-worker`/`loophole-reverse`
  (spawn none). Agent types are `isolated = true`; the planner spawns workers
  via subagent-net builtins; workbench MCP `_meta` (`subnet/agent|parent|tenant`) resolves the
  run/intent and validates role/binding.
- **Tool boundary:** `freenet-loophole agent-mcp --role control|tools` is a stdio MCP bridge
  spawned by the node (`src/agent_mcp/bridge.rs`), forwarding `tools/list`/`tools/call` to the
  workbench `/api/agent/tools` + `/api/agent/tool` endpoints (bearer `LOOPHOLE_AGENT_MCP_TOKEN`).
  Tools are role-scoped; handlers run in the workbench with `AppState` and record `tool_calls` +
  evidence + SSE. `tools.get_freenet_source_path` (both roles) reports the read-only Freenet
  source reference.
- **Sandbox.** `src/sandbox/` runs every sandbox/vector tool call in a fresh bwrap namespace:
  read-only Nix FHS rootfs (`nix/toolbox`, pinned `freenet`/`fdev`/nix/tool tools), rw per-run
  `/workspace`, ro `/skills` + `/freenet-src`, tmpfs `/tmp`, minimal `/dev`, env
  scrub, timeout/output caps/process-group kill. `/proc` is mounted only for `allow_nix` runs
  (nix reads `/proc/self/exe`; the Docker image disables agent nix via
  `LOOPHOLE_ALLOW_AGENT_NIX=0` so normal sandboxes have no `/proc` and need only the seccomp
  profile inside Docker). Consequently `/dev/fd` is dangling in normal sandboxes: wrappers and
  commands must not rely on Bash process substitution (`<(...)`); `sandbox-entry` reads
  `/workspace/testnet.json` via a here-string so relay setup works with or without `/proc`.
  Network: always `--unshare-net`; testnet via a
  per-run Unix-socket relay (same ports on sandbox loopback via `sandbox-entry`), web via an
  allowlisted CONNECT/HTTP proxy over a Unix socket (github.com/nix/PyPI/npm/crates listed by
  default, free; private/loopback/metadata IPs never allowed; DNS resolved once and pinned), nix
  via the host daemon + pinned nixpkgs registry. Host loopback (`:8787`, `:7509`) is unreachable.
- **Policy hook.** `hook "loophole-policy"` POSTs `pre_tool` calls to
  `/api/agent-hooks/pre-tool` (bearer `LOOPHOLE_AGENT_HOOK_TOKEN`); the workbench returns
  `allow|deny|ask` (role checks, network/nix policy, vector scope). `ask` becomes a hub
  `ApprovalRequested` mirrored to `approvals` and decided via `/api/runs/:id/approvals/:id`.
- **Proofs/findings:** `propose_finding` creates open candidates only; `vector_run` (existing
  oracle engine) is the only source of confirmed findings; `goal_prove` validates oracle goals
  against confirmed findings and recon goals against verified evidence/facts.
- **Domain additions:** `goals`, `constraints`, `tool_calls`, `approvals`, `subnet_agents`,
  `subnet_events`, `subnet_cluster`; `Run.kind` + autonomous config/budgets; `Intent`/`Fact`
  autonomous fields; reports gain autonomous sections (goals/constraints/proof basis, agent tree,
  tool-call appendix, approvals, reproducibility).
