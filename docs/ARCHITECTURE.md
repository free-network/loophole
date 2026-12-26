# freenet-artex — architecture

**Status:** implementation blueprint, 2026-12-26. Written for the lead + implementation agents.
**Companion files:**
- `research/architecture/freenet-integration-notes.md` — verified facts about the Freenet node, `freenet-stdlib`, and `freenet-test-network` (with source references), the protocol/wire details, and testnet caveats.
- `research/architecture/borrow-map.md` — what to take from `~/plan-ai/subagent-net` and `./artex`, file by file, with licenses and sizes.
- `research/architecture/vector-catalog.md` — the concrete attack-vector catalog, oracles, crafted inputs, and evidence requirements, grounded in the prior Calliope RE reports.

This document is deliberately opinionated. Where a decision is a recommendation rather than a fact, it is marked **[decision]**; where the lead must still choose, **[open]**.

---

## 0. Executive summary

`freenet-artex` is a local-first offensive-security **workbench** for Freenet contracts. It:

1. **boots an embedded multi-node Freenet test network** (1 gateway + N peers) with the installed `freenet` binary, or attaches to external/read-only nodes (e.g. `127.0.0.1:7509`);
2. **imports target contracts** — wasm, parameters and state, from files or from a live node (read-only) — and classifies them against known archetypes (Calliope board/thread/blob/web container, Radica feed/log/media, generic opaque);
3. **runs executable attack vectors** against real contract WASM on real nodes, with deterministic *baseline → attack → after* evidence capture and a machine-checked oracle;
4. **runs an event-sourced agent loop** — borrowed in shape from `subagent-net` (pure `apply(event) -> effects`) and in workflow from `artex` (goal → intent → worker → fact → finding → proof) — with a **deterministic planner/worker that works with no LLM key**, and an optional OpenAI-compatible LLM planner/analyst;
5. **serves a web UI** (embedded static SPA, no Node build step) with live SSE, run timeline, attack lab, dual graph (asset + exploration), evidence viewer, skills browser, findings and reports;
6. **ships 18 skills** (`SKILL.md` playbooks) that steer both the deterministic planner and the LLM toward the right methodology.

The hard rule that shapes everything: **a finding is only "confirmed" when a vector's oracle passed on captured evidence**. LLM text can propose, explain and report; it cannot certify a vulnerability. This is artex's finding-quality gate, reimplemented for Freenet experiments.

**[decision] MVP cut line:** one embedded 3-node network; import Calliope (board, thread; web/blob optional) from files and from a live node read-only; sandbox instances with generated owner keys; ~8 generic + Calliope vectors with oracles; deterministic sweep; event-sourced run log; evidence/facts/findings projections; retest; SSE; 8 UI pages; 5+ skills; markdown report. Everything else is M3/M4.

**[open] decisions for the lead** (detailed in §13.3): license (recommend `AGPL-3.0-or-later` if any artex prose/skills are adapted; otherwise clean-room and MIT/Apache-2.0); static-SPA vs Vite frontend; whether external-node writes are ever in scope this session (recommend **no**); whether the LLM path ships in this session (recommend M4, after deterministic works); fixture storage/licensing; optional MCP.

---

## 1. Goals, non-goals, constraints

### 1.1 Goals (mapped to the user request)

| User requirement | How the architecture answers it | Milestone |
|---|---|---|
| "offensive security tool for Freenet contracts" | Vector registry + `artex-contracts` adapters + real-node execution + evidence-bound findings | M2 |
| "find all exploitable vectors (backdating/stale state, signature spoofing, order execution, more)" | Vector classes: validation/auth, replay/domain, backdating/staleness, order/convergence, identity/metadata, resource limits, host/harness. Catalog in `research/architecture/vector-catalog.md` | M2–M3 |
| "multiple Freenet test nodes" | `TestNetworkManager` over `freenet-test-network 0.1.25`, embedded 1 gateway + N peers, plus external node registry | M1 |
| "target contracts imported" | `import` from wasm/params/state files, live node GET (read-only), and site bundle (web container tar, M3); seed onto testnet (clone or sandbox) | M1–M2 |
| "ARTeX-like execution pipeline in Rust based on subagent-net and ./artex" | Event-sourced `Run` fold/effects; task→goal→intent→steps→fact→finding; dual graph; approvals; pause/resume/fork/steer; skills; reports | M0–M4 |
| "web UI" | Embedded static SPA, SSE live events, 14 screens, SVG graph/topology, evidence viewer | M0–M3 |
| "all important features; many skills" | Domain model + API + CLI; 18 skills; retest; export | M2–M3 |
| "inspect radica as a target" | Radica adapter/vector pack (provisional, fed by `research/radica/FINDINGS.md`); generic raw vectors work on any contract today | M3–M4 |

### 1.2 Non-goals for this session

- Distributed/multi-user/high-availability operation, Postgres, auth RBAC beyond a local token. (Borrow subagent-net's shape, not its HA.)
- A full MITM traffic proxy, browser automation, sandboxed shell, Android/Ghidra/JEPA/chat-bridge/notifications (artex subsystems not relevant to Freenet contracts).
- Reimplementing a WASM runtime. Contracts execute on the real `freenet` node; the engine never executes untrusted wasm in-process (stretch: a local wasm harness only for `get_state_delta`/summary-level unit tests).
- Attacking the live public Freenet network or the user's node on port 7509. External nodes are **read-only by default** and mutation requires explicit target scope + approval.
- Proving every historical vector from the prior audit; the catalog marks basis (confirmed by prior RE vs hypothesis) and the tool re-proves on its own testnet where possible.

### 1.3 Constraints from the existing assets (verified)

| Asset | Fact | Consequence |
|---|---|---|
| `freenet` binary | `/home/maciej/.local/bin/freenet`, version 1.0.0 (2026-12-25), runs `freenet network ...`/`freenet local ...` | Testnet manager discovers `$FREENET_BIN` → `which freenet`; records version in evidence |
| `freenet-test-network` 0.1.25 | LGPL-3.0-only; 6,452 LoC; async builder; `TestNetwork` is **not `Clone`**, owns `Vec<TestPeer>`; `kill()` needs `&mut`; drops kill child processes; allocates ws/network ports itself; runs `freenet network ... --ws-api-port ... --network-address 127.x.y.1` | Hold it in a single actor; build takes seconds; only whole-network restart; preserve data dirs; derive HTTP URL from ws port |
| `freenet-stdlib` 0.12.4 | LGPL-3.0-only; host 1.0.0 pins `0.12.1`; features `net`; client API over WS + bincode 1; chunking > 512 KiB | Pin `0.12.4`; `tokio-tungstenite 0.27`; handle chunks; don't implement protocol from scratch |
| Docker/NAT | `freenet-test-network` supports Docker NAT backend | Not needed this session; Local backend only |
| Calliope artifacts | `target-contract/`, `analysis/`, `reconstructed/`, prior RE reports | Adapter fixtures + oracles; do not redistribute third-party wasm without checking; load from workspace |
| Machine | 16 cores, 30 GB RAM, **~8 GB free disk**, rustc 1.97-nightly, node 24, python 3.14 | Keep dependency tree lean; shared `CARGO_TARGET_DIR` or `debug = "line-tables-only"`; testnet dirs under our data root and cleaned |
| `subagent-net` | Rust, MIT (Cargo manifest; no top-level LICENSE file), edition 2024 | Safe to adapt code with attribution; borrow event fold/replay/llm/ops patterns |
| `artex` | Go 1.26, **AGPL-3.0**, Postgres, Next.js | **Concepts only** unless freenet-artex is also AGPL; do not copy Go code or skill prose into a permissive repo |

---

## 2. System overview

Single binary `freenet-artex`; one process; one SQLite database; optional embedded testnet + external nodes; browser UI served by the same process.

```
┌──────────────────────────── browser ─────────────────────────────┐
│  static SPA (web/): Dashboard Targets Testnet Runs Run AttackLab  │
│  Findings Graph Evidence Skills Reports Settings Approvals       │
└───────────────▲───────────────────────────────┬──────────────────┘
                │ REST /api/* + SSE /api/events  │
┌───────────────┴───────────────────────────────▼──────────────────┐
│ freenet-artex-server (axum 0.8)                                  │
│  routes · SSE hub · embedded assets (rust-embed) · auth/token    │
├──────────────────────────────────────────────────────────────────┤
│ freenet-artex-engine                                             │
│  RunSupervisor ── RunState fold ← run_events ── projections       │
│  Planner (deterministic | LLM) · Worker · Analyst/Reporter       │
│  Vector registry + built-in vectors · Oracle/judge · Evidence    │
│  Skills loader · Policy/approvals · Graph projection · Reports   │
│  ports: NodeBackend / TestnetControl                             │
├───────────────────────┬───────────────────────┬──────────────────┤
│ freenet-artex-store   │ freenet-artex-freenet │ freenet-artex-     │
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

- `freenet-artex serve --addr 127.0.0.1:8787 --data ./data` starts:
  - `AppState`: config, `Store` (SQLite), `BlobStore`, `TestnetManager`, `VectorRegistry`, `SkillCatalog`, `RunSupervisor`, `EventHub` (SSE), `LlmProfiles`.
  - one **RunSupervisor** task: owns run scheduling, executes effects (spawns per-run worker tasks bounded by a semaphore), commits events, updates projections, publishes notices.
  - one **TestnetManager** actor: owns `Option<TestNetwork>` and handles `Start/Stop/Status/NodeLogs/Topology/Diagnostics` commands over an mpsc channel (because `TestNetwork` is not `Clone` and building blocks for seconds).
  - SSE hub fed by a broadcast channel; notices are also re-derivable from run events for catch-up.
- Blocking SQLite calls run on a dedicated writer thread (or `spawn_blocking` with a single `Mutex<Connection>`). One writer connection, WAL, `synchronous=NORMAL`, foreign keys on. Blob writes are atomic (`tmp` + rename).
- External nodes are just `nodes` rows with `role='external'`; a background probe task refreshes reachability every N seconds.
- Graceful shutdown: cancel supervisor, stop testnet (kill children), checkpoint DB, exit. On startup: any `runs.status='running'` is recovered (see §5.7); testnets marked `starting/running` become `stopped` (processes died with the parent) and nodes are marked `offline`; orphan blob/evidence files are reported, not deleted.

### 2.2 Design principles

1. **Events are the source of truth for runs.** Domain rows for intents/facts/findings/evidence/approvals are projections of run events; they can be rebuilt. CRUD entities (targets, contracts, instances, testnets, skills, settings) are normal tables.
2. **Effects are pure functions of folded state.** `RunState::apply(event)` is deterministic and I/O-free; the supervisor turns the resulting effects into work. This is subagent-net's core invariant and it buys replay, audit, pause/resume, fork and tests.
3. **Evidence is immutable and content-addressed.** Every claim links to blobs by blake3; every finding links to evidence; a finding is "confirmed" only when its oracle passed. No self-certification.
4. **The oracle is code, the LLM is a guide.** Vectors decide verdicts. LLM output is a proposal/subject to gates.
5. **Deterministic mode is first-class.** With no LLM key, the same runs, vectors, UI and reports work via the deterministic planner.
6. **Real WASM on real nodes.** No mocked contract semantics for accepted findings; optional fake backends for engine-loop unit tests only.
7. **Small dependency surface, one process, one DB.** Avoid sqlx/Postgres/Node build/wasmtime.

---

## 3. Crate layout and dependencies

### 3.1 Workspace (7 crates + binary)

```
freenet-artex/
  Cargo.toml                      # [workspace] resolver=3, edition 2024, shared deps
  crates/
    artex-core/                   # pure domain; no I/O
    artex-contracts/              # Freenet contract adapters/codecs; pure (no network)
    artex-store/                  # SQLite migrations + repositories + blob CAS
    artex-freenet/                # testnet manager, node client/wire, import, diagnostics
    artex-engine/                 # vectors, run supervisor, planners, LLM, skills, reports
    artex-server/                 # axum REST+SSE, embedded SPA, auth
    freenet-artex/                # binary: clap CLI (`serve` + client/offline commands)
  web/                            # static SPA (no build step)
  skills/                         # SKILL.md catalog
  tools/                          # small helper scripts (fixtures, wire dump, smoke)
  fixtures/                       # test contracts/states (populated; see §11)
  docs/ research/ target/ probes/ # existing skeleton dirs
```

**[decision] Why this split:** matches the natural ownership boundaries and lets agents work in parallel with disjoint write scopes: contracts/adapters (agent A), freenet/testnet (agent B), engine/vectors (agent C), store/server/UI (agent D), skills/docs (agent E). If the team is 2 people, merge `artex-contracts` into `artex-core` and `artex-store` into `artex-server` without changing module boundaries.

| Crate | Responsibility | Depends on | I/O? |
|---|---|---|---|
| `artex-core` | IDs, enums, `RunSpec`, `RunEvent`, `RunState`, `apply`, `effects`, planner types, vector metadata/outcome/oracle types, policy/approval types, graph node/edge types, evidence draft types, report model | serde, serde_json, thiserror, uuid, blake3 (hex helpers only) | no |
| `artex-contracts` | code/instance identity (blake3, base58), CBOR helpers, `CalliopeBoard`, `CalliopeThread`, `FreepicBlob`, `WebContainer`, `RadicaFeed/Log/Media`, generic raw, sandbox key/params derivation, summaries/deltas/signatures, classification (`identify`) | core, blake3, bs58, ciborium, serde, ed25519-dalek, rand, hex, xz2+tar (site extract, optional) | no |
| `artex-store` | `Store` (rusqlite), migrations, repos for CRUD entities, run log/snapshot, projections, blob CAS, graph annotations, audit, rebuild | core, contracts, rusqlite, blake3, serde_json | local disk |
| `artex-freenet` | `TestNetworkManager`, `NodeClient` (WS/bincode/wire capture), `NodeBackend` impl, import-from-live, seed/put/get/update, diagnostics, logs, topology, external nodes | core, contracts, freenet-stdlib, freenet-test-network, tokio, tokio-tungstenite, bincode, bs58, reqwest (HTTP web route optional) | network + subprocesses |
| `artex-engine` | `Vector` trait + registry + built-in vectors/packs, oracle runner, `RunSupervisor`, deterministic planner, LLM planner/analyst, skills loader, policy, report generator, graph projection, export | core, contracts, store, freenet, reqwest, serde_json, tokio, async-trait | orchestration |
| `artex-server` | `AppState`, axum router, handlers, SSE hub, auth, static assets, error mapping, CORS/loopback guard | engine, store, freenet, axum, tower-http, rust-embed, tokio-stream | HTTP |
| `freenet-artex` (bin) | clap CLI: `serve`, `init`, client subcommands, offline commands | server, engine, store, anyhow, clap, reqwest | yes |

### 3.2 Dependency choices (versions/features)

| Need | Choice | Why / notes |
|---|---|---|
| Async runtime | `tokio 1` — `rt-multi-thread, macros, net, sync, time, signal, process, fs, io-util` | testnet builder + axum + reqwest |
| HTTP server | `axum 0.8` (+ `tokio`), `tower-http 0.6` (`trace`, `compression-gzip`, `limit`), `tokio-stream 0.1` | SSE via `axum::response::sse`; no WebSocket needed for UI |
| JSON | `serde 1`, `serde_json 1` (`preserve_order`) | event payloads/envelopes; order for JSON viewer |
| YAML frontmatter | `serde_yaml_ng` (or `serde_yaml 0.9`) + a tiny fallback splitter | only for SKILL.md frontmatter; failure must not crash startup |
| SQLite | `rusqlite 0.39` (`bundled`) | single-writer WAL; no async DB layer; simplest for one team; avoids sqlx compile time and Postgres |
| IDs | `uuid 1` (`v7`, `serde`) | time-sortable external IDs; run short prefix derived for projection IDs |
| Errors/tracing | `thiserror 2`, `anyhow 1`, `tracing`, `tracing-subscriber` (`env-filter`) | `ARTEX_LOG=info,artex_engine=debug` |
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

**Build footprint:** workspace `[profile.dev] debug = "line-tables-only"`, `[profile.dev.package."*"] debug = false`; consider `CARGO_TARGET_DIR=/home/maciej/freenet-rev/freenet-artex/target` (already present) or shared `../.cargo-target` to reuse compiled deps. `freenet-stdlib`'s flatbuffers/bs58 and `freenet-test-network` are modest; axum/tokio/reqwest are the bulk. Do not enable `rmcp`/`xz2`/`tar` unless needed.

### 3.3 Licensing

- **Freenet deps are LGPL-3.0-only** (`freenet-stdlib`, `freenet-test-network`). Dynamic/static linking in a Rust binary is generally acceptable for a local tool; if distributed, keep object files/relinkability or ship source and note the LGPL obligations. Record in `THIRD_PARTY.md`.
- **subagent-net is MIT**: adapting `agent.rs`/`replay.rs`/`llm` code requires preserving copyright + MIT notice (its Cargo asserts MIT; no LICENSE file exists in the checkout — copy the notice from its `Cargo.toml`/repo when vendoring). Keep attribution in `NOTICE`.
- **artex is AGPL-3.0**: do not copy Go code; skills/prose are also AGPL. Two lawful paths: (a) license freenet-artex **AGPL-3.0-or-later** and adapt artex prose with attribution; or (b) clean-room reimplement the concepts and write original skills/report text. **[open]** — recommend (a) for speed, since the project is a security tool and shares artex's lineage; the design below works under either.
- Target WASM (Calliope, Radica): not ours; do not commit third-party wasm unless its license permits; keep fixtures external/configurable (`ARTEX_FIXTURES_DIR`) and record hashes.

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

All tables live in `crates/artex-store/migrations/0001_init.sql` (applied via `PRAGMA user_version`; forward-only migrations). Timestamps are **unix milliseconds** (`INTEGER`). JSON is `TEXT`. Booleans are `INTEGER` 0/1. `run_events` and blobs are append-only.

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
  created_at INTEGER NOT NULL
);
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
- **Secrets:** LLM API keys and any node tokens are read from env (`ARTEX_LLM_API_KEY`, `OPENAI_API_KEY`) or `data/secrets.json` (0600). Never put them in `settings` or events; redact in logs (`Authorization` headers never logged). Approval/audit records are plaintext.
- **Audit:** CRUD ops, approval decisions, settings changes, testnet start/stop and report generation append `audit_log`. Run events are themselves the audit for runs.

### 4.3 Blob / evidence store

- CAS root: `<data>/blobs/<hash[0..2]>/<hash>`; hash = blake3-256 lowercase hex; write via temp file in same dir + atomic rename; `blobs(hash PK, sha256, size, mime, ref_hint, created_at)`; verify on read when `?verify=1`.
- Blob `ref_hint` is advisory (`evidence`, `wasm`, `state`, `export`); GC is manual (`POST /api/admin/gc?dry_run=1`) and never removes blobs referenced by evidence rows, findings, instances, contracts or reports.
- Evidence **draft** (produced by vectors/runtime) → `EvidenceRecorded` event → `evidence` projection row. The bundle for a finding is materialized on demand: all evidence linked to the finding/intent plus blobs; JSON manifest sorted by id with hashes/sizes; downloadable as a directory or tar (`/api/findings/{id}/bundle`).
- **Wire evidence:** the `artex-freenet` node client records the exact bincode request bytes sent and the exact binary response frame(s) received (after chunk reassembly, also raw chunk metadata), plus the logical JSON view. `inline_json` holds `{node, ws_url, method, logical_request, duration_ms, outcome, error}`. State/params/wasm blobs are stored separately. Blobs are the bytes; evidence rows explain roles.
- **Evidence roles** (borrow artex's binding roles): `baseline` (before state/snapshot), `attack` (crafted input / wire request), `result` (after state/response), `counterevidence` (negative control), `environment` (binary version, testnet config, seed, node ids), `log` (node logs excerpt).
- **Environment evidence** is captured once per run: `{freenet_version, stdlib_version_crate, testnet:{gateways,peers,run_root,node_ids}, binary_sha256, seed, started_at}`; and per vector when nodes differ.

### 4.4 Dual graph

The two graphs are **projections** computed by `artex-engine::graph` from authoritative tables/events (cheap at this scale: tens–hundreds of nodes), plus optional persisted `graph_edges` for analyst annotations (`source='llm'|'manual'`).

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

**Classification** (`artex-contracts::identify`): ordered heuristics + confirmation:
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
- External nodes: `POST /api/nodes {ws_url, label, read_only=true}`; not owned by the manager; no logs local unless `http_url`; diagnostics via WS. Default read-only; mutation gated by target scope (`allow_external_mutation`) + approval event. **Hard guard:** a built-in deny for `127.0.0.1:7509` mutations unless env `ARTEX_ALLOW_LIVE_MUTATION=1` is explicitly set; even then, policy asks. The prior audit's rule "do not touch 7509 or live node state" is enforced in code, not just docs.
