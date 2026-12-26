# Plan: autonomous tool-using agent runs on subagent-net + bwrap/Nix toolbox

Status: **implemented and verified end-to-end (live testnet + DeepSeek autonomous run completed, all goals proven, reports generated)**. Date: 2026-12-26.
Scope: freenet-loophole on Linux (x86_64), NixOS-style host with Nix + bubblewrap.
**This revision replaces the earlier custom-loop plan: autonomous runs are built on
`~/plan-ai/subagent-net` (its agent runtime, LLM client, subagents, tools, hooks, approvals,
pause/fork) instead of a bespoke planner/worker/tool loop.** ArTeX remains the workflow
reference for goals → intents → facts → findings → proof (ArTeX itself is Docker-based and built on
Norma; we do not run ArTeX or Docker).

## 0. Implementation progress (2026-12-26)

Tracked in git on `main` (stage commits, all green at each commit):

| Stage | Commit | State |
| --- | --- | --- |
| Sandbox foundation: plan, vendored subagent-net, Nix toolbox, bwrap runner, relay + free web egress, Freenet source fetch, **ro `/freenet-src`** mount, doctor | `f12f2f9` | **done** — `cargo test --lib`: 74 passed / 7 ignored; real-bwrap tests (`doctor`, `exec` isolation/limits/nix, `relay_and_egress`) pass via `LOOPHOLE_SANDBOX_TESTS=1 … --ignored`. `proxy_github=200`, plain HTTP 301, example.com blocked, direct 8787 000. Freenet source `20b0f978` (2026-12-26, v1.0.0) readable + EROFS; installed binary `1.0.0 (7907b3fc)`. |
| Domain foundation: model/DB tables (goals, constraints, tool_calls, approvals, subnet_agents/events/cluster), config tokens/prompts, agent prompts, integration seams | `25f46c9` | **done** |
| M3 product surface: autonomous run creation/dispatch, run detail, API routes (steer, goals/constraints, tool-calls, workspace, transcript, sandbox check, subnet status, tools), CLI, reports, UI, docs, `agent-toolbox` skill, NOTICE | `a43022d` | **done (wiring to M2 functions)** |
| Stale docs/skills fixes + autonomous tests (creation, root goal, report sections) | `639a067` | **done** — 76 passed / 7 ignored |
| M1b: `agent-mcp` stdio bridge + `/api/agent/tools*` + tool handlers (`get_freenet_source_path`, `sandbox_exec`, domain, `vector_run`) | `228213b` | **done** — 21 unit tests + ignored real-sandbox test; real-node bridge/gateway test passes; tool lists control 20 / tools 17; stdout JSON-RPC purity fix (`b616227`); per-call cancel endpoint |
| M2: generated HCL, `subnet dev` sidecar, hub client, supervisor, policy hook, approvals, mirroring | `7c5d027` | **done** — 34 subnet tests (real sidecar + mock-LLM full loop, pause/resume/steer/cancel, recovery, fork, policy, HCL); real-bridge gated test passes |
| User-settable budgets + unlimited option (agent token budgets, planner children, run budgets; Settings/API/CLI/UI; auto-apply/restart) | `7686636`, `33c2248` | **done** — `unlimited`/`0` semantics; tests for settings parsing, HCL unlimited (`max_tokens` omitted, `max_children = 4294967295`), create_run defaults/overrides; verified live: `settings set agent_* unlimited` regenerates HCL + restarts sidecar, unlimited run caps accepted |
| Run detail UI decluttered with tabs (Overview / Plan / Findings / Tool calls + workspace / Transcript / Graph) | `521bb18` (+polish) | **done** — tool-call inspector (args, status, exit, duration, evidence, sandbox metadata) + read-only workspace browser; verified with Playwright (tabs switch, 94 tool cards, 38 workspace files, no page errors) |
| Live E2E (real testnet + DeepSeek) + hardening + final clean instance | — | **done** — see below. Final green run `run_c14d98d5ec50` (scoped goal: Calliope board vectors FDA-C-02/03/04/06) with **unlimited agent token budgets and unlimited run caps**: status **completed**; **7/7 goals proven** (operator root + recon + 4 oracle goals + report goal); **4 oracle-confirmed findings** (`FDA-C-02` critical, `FDA-C-03` medium, `FDA-C-04` high, `FDA-C-06` high; 0 open candidates); 22 facts; 179 tool calls; 6 intents all done; 5.18M tokens; 3 workers; agent-written report in `/workspace/report/calliope_board_report.md` (+ `.json`) and recon note; generated workbench report (`rep_6a8be0909c44`, 97 KB) with goals/proofs/agent tree/tool appendix; no approvals needed; `lab+web` sandbox + `/freenet-src` + `get_freenet_source_path` exercised; report/conversation verified. Earlier runs exercised goals decomposition (7 goals), Radica/thread/control vectors (up to 9 confirmed findings), cancel, steer-free operation, and exposed the budget defaults now tuned and user-settable. |

Locked decisions (from §10): `subnet dev` sidecar; vendored snapshot (MIT, `NOTICE.md`); separate
goals/planner/worker mixtures; role-scoped control/tools stdio MCP bridges; oracle-only confirmed
findings; `web` free by default with github.com in the fixed allowlist; pinned-nixpkgs nix free;
approvals only for allowlist expansion, `direct` egress and scope/budget changes; fork v1 = new run
with copied goals/constraints/open facts/workspace + fresh planner; planner `max_children` 2
(default) / shared per-run workspace; Freenet source reference exposed read-only at `/freenet-src`
and via `get_freenet_source_path`.

## 1. Goal and non-goals

**Goal.** Add an **autonomous agent run** to the workbench:

1. Operator gives a goal. Subagent-net agents decompose it into goals/subgoals + constraints,
   then a planner agent autonomously creates intents and spawns worker sub-agents.
2. Workers run a **tool-calling LLM loop** (recon, Freenet/fdev operations, WASM analysis,
   scripts, existing vector oracles) and record facts/evidence/candidate findings back into the
   workbench.
3. Every tool call is executed by the **workbench's MCP tool server** inside a per-call **bwrap
   sandbox** built from a pinned **Nix FHS toolbox** (freenet, preconfigured fdev, recon/exploit
   tools, `nix` + `agent-toolbox` skill). Tools can reach **github.com** (and nix/PyPI/npm hosts)
   by default through a **free, allowlisted `web` egress profile** — no approval needed for the
   default allowlist; testnet access is via the relay; host loopback/`7509`/`:8787` stay blocked.
5. The **latest Freenet source** (`freenet/freenet-core`, fetched by
   `scripts/fetch-freenet-source.sh`) is exposed **read-only at `/freenet-src`** in every tool
   sandbox and discoverable through its own tool **`get_freenet_source_path`** (reports sandbox
   path, commit/date/branch, source version, installed `freenet` binary version/commit, dirty
   flag, and read-only usage notes).
4. Everything is auditable and controllable: goals/intents/facts/findings/evidence/tool calls in
   the workbench DB; agent state/transcripts/tool calls in subagent-net; pause/resume/cancel/fork/
   steer; approvals via subagent-net hooks; budgets; streaming in the UI; reports.
5. Invariant kept: **only vector oracles produce `confirmed` findings**; agents and tools produce
   facts, evidence and `open` candidate findings. `goal_prove` is server-validated, not LLM-trusted.

**Non-goals (v1).** Public Freenet network or live node `:7509`; external/remote Freenet nodes;
multi-tenant auth for the workbench; VM-grade isolation; Docker; replacing the oracle gate;
Windows/macOS hosts; ArTeX's full tool/asset/coverage feature set.

## 2. Lineage and what is reused

### 2.1 subagent-net (the agent runtime — now a real dependency)

Source: `/home/maciej/plan-ai/subagent-net` (MIT per workspace `Cargo.toml`; no top-level LICENSE
file → add `NOTICE`/`THIRD_PARTY` attribution). Local HEAD at research time: `410d98f`, working
tree **dirty** (`DESIGN.md`, `crates/core/src/agent.rs`, `scripting*`) — pin a committed revision
or vendor a snapshot before implementing (M0).

- **Crates:** `subnet-core` (agent state machine), `subnet-llm` (OpenAI-compatible streaming client
  with tool calls), `subnet-ops` (typed op registry → REST/MCP/CLI), `subnet-cluster` (HCL),
  `subnet-switchboard`, `subnet-script`, `subnet` (hub + node + CLI).
- **Agent model (`subnet-core`):** every agent is a pure fold over an event log (`Agent::apply` →
  `Vec<Effect>`, `replay`, pause modes `safe|quick|hard`, fork, recovery, compaction, retries,
  approval events, child spawn/report, budgets). The runtime performs effects (`CallLlm`, `CallTool`,
  `RequestApproval`, `AskClient`, `RunHook`, `Report`, …); the hub runs hooks/reports.
- **LLM client (`subnet-llm`):** OpenAI-compatible `{model, messages, tools, stream}`; streaming,
  tool-call assembly, retries/backoff, usage. Verified `deepseek-flash` supports native tool calls
  (API test returned `tool_calls`), so the configured `.env` model works with this loop.
- **Runtime (`subnet`):** `subnet dev cluster.hcl --db sqlite://… --listen 127.0.0.1:<port>`
  starts hub + all nodes in one process; SQLite hub is supported (`sqlite://` URLs; migrations in
  `crates/subnet/migrations/sqlite`), so Postgres is not required. Default features `webui` and
  `router` (fastembed) are not needed; `cargo check -p subnet --no-default-features --locked`
  **passed here in 1m37s**, and `cargo build -p subnet --no-default-features --locked` produced a
  working debug binary in **1m59s** (no webui/node_modules). **`subnet dev` smoke verified:**
  SQLite hub started (`leading (sqlite)`), cluster applied, node `local` connected/ready,
  `GET /v1/agents` returns `[]` with `Authorization: Bearer <admin token>` and `401` without it.
- **Agents & subagents:** `spawn_agent` (returns child id immediately), `send_message`, `wait_for`
  (block until children report), `list_agents`, `pause/resume/cancel` descendants; agent types
  define `spawns`, `budget {max_tokens, max_depth, max_children}`, `isolated`, `approve`, `hooks`,
  `compact`, `grep_results`, `call_reasons`. Child reports come back as messages; agents are
  resumable.
- **Tools:** MCP servers (stdio or streamable HTTP) declared per cluster; a **mixture** binds an
  agent type to MCP servers (`mcp = ["control"]`), tools appear as `<mcp>.<tool>` (wire names
  `<mcp>__<tool>`), `lazy = false` offers full schemas immediately, `idempotent` controls crash
  retry. MCP calls carry caller context in `_meta`: `subnet/agent`, `subnet/parent`,
  `subnet/tenant` (also when routed through the hub). Clients/drivers may also declare
  `client_tool`s answered by the driver.
- **Hooks:** `pre_tool`/`post_tool`/`on_message`/`pre_model`/`on_turn_end`/`on_report`/`pre_compact`;
  `pre_tool` can `allow|deny|ask|rewrite` (URL, MCP, or spawned agent); `ask` becomes an operator
  approval (`ApprovalRequested`/`Approve`); `on_lost` (default `deny`), timeouts, credentials.
- **Control/API:** hub ops over HTTP (`POST /v1/agents`, `GET /v1/agents/{id}`,
  `.../pause|resume|cancel|approve|fork|answer`, `POST /v1/messages`, `GET /v1/inbox`,
  `GET /v1/agents/{id}/watch`, `GET /v1/agents/{id}/events`, `PUT /v1/cluster`, …), SSE/WS
  `/v1/events`, and an external MCP endpoint at `/mcp`; admin token/caller roles; hub loopback.
- **Isolation knob:** `Op::Spawn { ty, prompt, tenant }`; descendants inherit `tenant`; agent type
  `isolated = true` limits messaging/list to the same tenant. Use `tenant = run_id` for each
  autonomous run.
- **Two gaps subagent-net does not fill (we supply):** (a) goals/intents/facts/findings/evidence,
  oracle certification and reports; (b) the sandboxed tool execution environment. These stay in
  the workbench.

### 2.2 freenet-loophole today

- Standalone Rust crate, single process, SQLite; existing vector runs use its own event-sourced
  `Agent`/pipeline (`src/agents/mod.rs` adapted from subagent-net's MIT fold, `src/pipeline/*`,
  deterministic + LLM planner, one `execute_vector` tool). Those **remain unchanged** for
  `mode=vector`; the autonomous mode uses subagent-net. The prior plan's custom autonomous
  planner/worker/tool loop is dropped.
- Domain: `Run` (`goal`, `planner`, `autonomy`, `max_steps`, `token_budget`, `worker_count`),
  `Intent`, `Fact`, `Finding` (`confirmed` only via oracle), `Evidence` (CAS), `Report`; 21
  executable vectors; 7 external MCP tools; unauthenticated loopback HTTP/MCP; `.env` loader
  (DeepSeek key + `deepseek-flash` model configured); 47 routes.
- Docs/skills stale claims to fix while implementing: `skills/freenet-testnet-harness/SKILL.md`
  and `skills/mcp-and-api-driving/SKILL.md` claim a 7509/`LOOPHOLE_ALLOW_LIVE_MUTATION` guard that
  does not exist in `src/`; README external-node wording; `docs/ARCHITECTURE.md` aspirational
  approvals/external nodes; `docs/API.md` "custom LLM-proposed intents";
  `skills/loophole-pipeline-usage` wrong binary/env names; `autonomy=ask` skips all intents today.

### 2.3 ArTeX workflow reference (concepts only; AGPL — no code/prose copied)

Goals are decomposed from the operator's goal + explicit constraints; the planner is the
autonomous intent generator; workers run tool loops and write back facts; `prove_goal` requires
server-side proof; tool output is untrusted; approvals/scope gate tools; budgets/wrap-up; traces
and findings keep receipts. We port this *workflow* on top of subagent-net + our MCP tools.
ArTeX's Docker sandbox and its 70+ tool surface are not used.

### 2.4 Verified feasibility (this host, 2026-12-26)

| Check | Result |
| --- | --- |
| `subnet` build/run | check 1m37s + debug binary 1m59s (`--no-default-features --locked`; no webui/fastembed); `subnet dev` with `--db sqlite://… --listen 127.0.0.1:… --admin-token …` starts hub+node, applies cluster, node ready; `/v1/agents` `[]` with bearer, 401 without |
| DeepSeek tool calls | `deepseek-flash` returns native `tool_calls` (HTTP 200, `finish_reason: tool_calls`) — compatible with `subnet-llm`; plain chat also works |
| Tenancy / spawn | `SpawnArgs {type, prompt, tenant}`; `Op::Spawn` carries tenant; children inherit; `isolated` field exists |
| MCP tool context | DESIGN documents `_meta` `subnet/agent` / `subnet/parent` / `subnet/tenant`; MCP URL servers with credential header; `lazy=false`; hooks/approve apply |
| bwrap / netns | `bwrap 0.12.0`; `--unshare-all` works unprivileged; `--unshare-net` fresh loopback; host `:7509` and `:8787` unreachable (`000`) while host listeners exist |
| Testnet relay | host `socat` Unix socket → live testnet WS; ro-bound socket + in-sandbox `socat` same port; `fdev query` with `WS_API_PORT` works end-to-end |
| FHS env | `pkgs.buildFHSEnv` builds; `env.passthru.fhsenv` rootfs runs under our own bwrap; stock FHS wrapper auto-binds host dirs → not used as a sandbox |
| Nix in sandbox | `/nix` rw + daemon socket + controlled `/etc/nix` + pinned registry; `nix eval/build nixpkgs#hello` works inside `--unshare-net`; daemon does fetching; needs `experimental-features = nix-command flakes` |
| Host internet | github.com 200, api.github.com 200, cache.nixos.org 200, DeepSeek reachable; sandbox direct = 000 |
| Freenet source | `scripts/fetch-freenet-source.sh` → `data/freenet-source` @ `20b0f978` (2026-12-26, version 1.0.0, 78 MB shallow); installed binary 1.0.0 (`7907b3fc`, 2026-12-25); local `../freenet-core` stale (`3e3f24cb4`, Dec 8); host `/etc/ssl` symlinks into `/etc/static` (CA bundle comes from the rootfs Nix cacert instead) |
| Egress proxy | host allowlisted CONNECT proxy over Unix socket + in-sandbox `socat`: github.com 200, non-allowlisted blocked, direct 8787 000; **github.com is in the default allowlist and `web` is free (no approval)** |
| `freenet`/`fdev` | static-pie ELF; fdev has `-p/--port`, `--address`, `--node-url`, env `WS_API_PORT`; default 7509 → wrappers override |
| slirp/pasta | `slirp4netns 1.3.8` / `passt` in nixpkgs; `/dev/net/tun` exists; optional `direct` egress profile (not yet tested) |

Not yet tested (M0): full `subnet dev` hub+node+HCL+MCP end-to-end, HCL cluster generation,
stdio MCP bridge ↔ rmcp node compatibility, workbench↔hub ops/SSE, approval/hook round trip.

## 3. Target architecture

```
 workbench (trusted panel: SQLite domain DB, LLM key in env, API/UI/CLI, policy)
   ├─ Supervisor (run lifecycle ↔ hub ops/SSE, goals/intents/proofs, budgets, mirroring)
   ├─ Agent tools API: /api/agent/tools + /api/agent/tool (bearer token, loopback)
   │      └─ stdio MCP bridges (agent-mcp --role control|tools) spawned by subnet node
   │      └─ _meta {agent,parent,tenant} → run/intent; exec policy; records tool_calls/evidence
   ├─ SandboxRunner: bwrap per call + Nix FHS rootfs + workspace + relay + egress proxy
   ├─ LabRelay (testnet WS over Unix sockets)  +  WebEgressProxy (allowlist)  +  Nix daemon
   └─ subnet dev sidecar (hub+node+SQLite hub.db, loopback, admin token)
          ├─ agents "loophole-goals" (mixture goals)      ── MCP control
          ├─ agent  "loophole-planner" (mixture planner)  ── MCP control + builtins spawn/wait/send
          └─ agents "loophole-worker" (mixture worker)    ── MCP tools + builtins
```

- **subagent-net** owns agent state, LLM streaming/tool calls, subagents/reports, hooks,
  approvals, pause/resume/cancel/fork, compaction/retries, budgets, transcripts, hub ops/SSE.
- **Workbench** owns domain truth (goals/intents/constraints/facts/findings/evidence/reports),
  tool execution (sandbox/relay/egress/toolbox/oracle), policy/approvals UX, and the UI/API.
- **MCP** is the tool boundary: subagent-net nodes call workbench MCP tools; the workbench
  resolves caller context from `_meta` and runs everything in the sandbox or oracle engine.

### 3.1 Run lifecycle

1. `POST /api/runs` with `mode="autonomous"`, goal, target testnet (pinned; live), optional
   `goal_mode` (`decompose` default | `operator` | `autonomous`), budgets, `allow_nix`,
   `network_default` (default `lab+web`), `worker_count`. Workbench creates the run, workspace
   (`data/runs/<run_id>/workspace`), root goal, constraints, and `subnet_agents` mapping.
2. Ensure the `subnet dev` sidecar is running with the applied cluster HCL (start at workbench
   boot; generated from settings/prompts; SQLite `data/subnet/hub.db`; loopback; admin token).
   Fail closed for autonomous runs if the sidecar/toolbox/bwrap is unavailable; vector runs
   unaffected.
3. Spawn the `goals` agent (if decomposing) with `tenant = run_id`, prompt = operator goal +
   context; wait for its report; validate goals/constraints exist; then spawn the `planner` agent
   with `tenant = run_id`, prompt = goal tree/constraints/testnet/skills/tool briefing. Planner
   reports are routed to the supervisor (hub inbox / SSE).
4. Supervisor drives the ArTeX-style loop: on planner idle/report while open goals remain, either
   accept completion or send a bounded `continue` message; planner spawns worker agents for
   intents (`spawn_agent`), binds them (`control.intent_assign(intent_id, agent_id)`), waits
   (`wait_for`), reads facts, adds more intents, proves/abandons goals, repeats.
5. Workers run their tool loop through `tools.*`; record facts/candidate findings; call
   `tools.intent_complete`; their final report returns to the planner.
6. Completion: all goals proven/abandoned, no open intents/in-flight children, supervisor stops
   (wraps up and fetches transcripts/report). Failure: sidecar/LLM/budget error, planner failed,
   operator cancel. Pause/resume/cancel/steer/fork map to hub ops (§3.10).
7. Recovery: hub SQLite persists agents; workbench mirrors mapping/events. On restart, supervisor
   reattaches if the sidecar/DB is intact, else marks runs interrupted (v1 rule); in-flight
   workbench sandboxes are killed (`--die-with-parent`), tool calls marked interrupted; the
   workspace/transcripts remain. Exact recovery policy is a decision (§10).

### 3.2 Goals, constraints and intents (workbench domain, MCP `control`)

- **Root goal** = operator goal (immutable, `source=operator`). The `goals` agent (or planner in
  `autonomous` mode) proposes deliverables via `control.goal_add` and constraints via
  `control.constraint_add` (explicit only; deny is the conservative default; constraints are
  injected into prompts and enforced server-side). Tool/target output can never add/change goals.
- **Goal:** `id, run_id, parent_id?, title, description, acceptance, status
  (open|in_progress|proven|exhausted|abandoned), priority, source, created_at, updated_at,
  closed_at, closing_intent_id?, finding_id?, evidence_ids[]`.
- **Constraint:** `id, run_id, kind(allow|deny), text, source, created_at`.
- **Intent:** existing intent table extended: `goal_id`, `kind` (`tool` for autonomous; `vector`
  remains for vector runs), `summary`, `details`, `success_criteria`, `priority`, `status`,
  `assigned_agent_id` (subnet agent id), `created_by`, `sequence`, `outcome`, timestamps.
  Planner creates via `control.intent_add`; after `spawn_agent` returns the child id it calls
  `control.intent_assign`; completion via `tools.intent_complete` (worker) or planner fallback;
  duplicate/open-intent guards server-side.
- **Proof validation (`control.goal_prove`):** accepted only when acceptance is met — oracle goals
  require a `confirmed` finding/vector evidence linked to the goal; recon goals require the
  specified facts/evidence with verified tool results/hashes; otherwise the call is rejected and
  the goal goes to operator approval/triage. No `goal_met` bypass; the LLM cannot certify a goal.
- **Operator tools/API:** add/edit/waive goals, add constraints, steer (`send` to planner),
  approve/deny, cancel.

### 3.3 Planner (subagent-net `loophole-planner` agent)

- One top-level planner agent per run (`tenant=run_id`), mixture `planner` with MCP `control`.
  Builtin subagent tools available (`spawn_agent`, `wait_for`, `send_message`, `list_agents`,
  `pause/resume/cancel` descendants); `spawns = ["worker"]`, `budget` (tokens, max_depth=1,
  max_children=worker_count), `isolated = true`, `hooks = ["loophole-policy"]`,
  `call_reasons = true`, `grep_results`, `compact`.
- Tools: `control.goal_list/add/update`, `control.constraint_list/add`,
  `control.intent_add/assign/list/complete`, `control.goal_prove/abandon`,
  `control.facts_list/findings_list/evidence_read`, `control.vectors_list`, `control.skills_*`,
  `control.testnet_info`, `control.run_context`. It does not need sandbox tools
  (`sandbox_exec` is in `tools`, not offered to the planner); it may spawn a worker to run a
  vector or probe.
- Loop: read state → add intents → `spawn_agent(type="worker", prompt="Intent <id>: …")` →
  `intent_assign` → `wait_for` → read new facts/goals → repeat; prove/abandon goals; final report.
  Supervisor re-prompts if the agent stops with open goals (bounded rounds/quiet mode); operator
  steering arrives as messages (hub `send`).
- Token accounting from hub agent summaries; workbench enforces run token/wall/tool budgets and
  cancels the tree on overrun. Planner prompt includes the goal tree, constraints, testnet info,
  vector catalog summary, skills catalog, tool briefing, budgets, and untrusted-output rules.

### 3.4 Workers (subagent-net `loophole-worker` agents)

- Spawned per intent by the planner (`mixture worker`, MCP `tools`); `spawns = []`,
  `isolated = true`, `budget` per-intent tokens, `hooks = ["loophole-policy"]`,
  `call_reasons = true`, `grep_results`, `compact`.
- subagent-net's own loop handles tool schemas, native tool calls, streaming, retries, compaction,
  approvals, pause/cancel; **no custom LLM/tool loop code in the workbench**.
- Tools: `tools.run_context(intent_id)` (returns goal/acceptance/constraints/testnet/workspace/
  skills), `tools.sandbox_exec`, `tools.workspace_*`, `tools.record_fact`,
  `tools.propose_finding`, `tools.intent_complete`, `tools.vector_run`, `tools.testnet_info`,
  `tools.vectors_list`, `tools.skills_list/read`, `tools.evidence_read`.
- Flow: `run_context` → recon/probe/exploit via `sandbox_exec`/`vector_run` → `record_fact`
  (with evidence refs, confidence, source) → optionally `propose_finding` (open candidate only) →
  `intent_complete` with summary/outcome → final report to the planner.
- Wrap-up: budget approaching → supervisor/hook message or subagent-net's budget exhaustion;
  worker records facts and remaining work (checkpoint in facts/workspace). Workers cannot spawn or
  create goals; `intent_assign` + `_meta.subnet/agent` checks bind writes to the right worker.
- Vector intents: a worker calls `tools.vector_run` for oracle verification (existing attack
  engine, evidence/finding creation unchanged). Existing `mode=vector` runs keep the old
  deterministic worker path.

### 3.5 Tools and MCP boundary

- **Transport:** the node spawns our **stdio MCP bridge** as the `mcp` server command:
  `freenet-loophole agent-mcp --role control|tools` (no HTTP MCP server needed; stdio is
  subagent-net's native `command` transport). The bridge speaks newline-delimited MCP JSON-RPC
  (`initialize`, `tools/list`, `tools/call`, `ping`) and forwards `tools/list` / `tools/call` over
  loopback to the workbench (`GET /api/agent/tools`, `POST /api/agent/tool`) with a per-workbench
  bearer token (`LOOPHOLE_AGENT_MCP_TOKEN`, passed via the mcp block's `env`). Tool schemas are
  defined once in the workbench; `_meta` from the MCP call is forwarded unchanged. Each role has a
  small, explicit tool list (no lazy loading: `lazy = false`), idempotent flags for read-only
  tools, and JSON schemas; handlers run in the workbench with `AppState`.
- **Caller context:** read `_meta["subnet/agent"]`, `["subnet/parent"]`, `["subnet/tenant"]` from
  each MCP call; resolve run via `tenant` (fallback `subnet_agents.agent_id → run`); validate the
  agent belongs to the run, its role/mixture match, and for `tools.*` writes that
  `intent.assigned_agent_id == agent` (or the agent is the planner for control tools). Missing or
  spoofed context → deny. Internal token prevents other local processes from calling these
  endpoints; agent IDs are never trusted from tool arguments alone.
- **Tool surface (v1):**
  - `control`: goal/constraint/intent read+write, `goal_prove`/`abandon`, facts/findings/evidence
    read, vectors/skills/testnet info, `run_context`.
  - `tools`: `sandbox_exec`, workspace `list/read/write`, `record_fact`, `propose_finding`,
    `intent_complete`, `vector_run`, `evidence_read`, `testnet_info`, `vectors_list`,
    `skills_list/read`, `run_context`, **`get_freenet_source_path`**.
  - `get_freenet_source_path`: idempotent/read-only, in both `control` and `tools` roles. Returns
    JSON `{path:"/freenet-src", env:"FREENET_SRC", commit, commit_date, subject, branch,
    version, dirty, installed_version, installed_commit, version_matches_installed, note}` from
    the fetched reference checkout (host path never exposed to the model; workbench `tool_calls`
    records it). The sandbox mount is `--ro-bind <freenet-src-dir> /freenet-src` with
    `FREENET_SRC=/freenet-src`; agents inspect it with `cat`/`rg`/`git log`/`git show`, and
    writes fail with `EROFS`.
  - subagent-net builtins (`spawn_agent`, `wait_for`, `send_message`, `list_agents`,
    `pause/resume/cancel`, `mailbox_*`, `blob_get`) are offered by the runtime per agent type;
    planner spawns workers, workers' `spawns=[]` prevents descendants.
  - `sandbox_exec` args: `command` (argv array preferred; optional shell string), `cwd` (within
    `/workspace`), `timeout_secs`, `network` (`none|lab|web|lab+web`, **default `lab+web`**),
    optional `stdin`, `env` allowlist overrides, `description`/`_reason`; returns
    exit/signal/duration/stdout/stderr (bounded) + evidence ids + artifacts + sandbox metadata.
    `web` (GitHub/nix/PyPI/npm allowlist) and `lab` are **free**; `vector_run`: `vector_id`,
    optional `instance_id`/`params`/`node_index`.
- Tool results are wrapped with untrusted-data markers and length caps before reaching the model;
  full outputs are in evidence/workspace; `grep_results`/`evidence_read` let it inspect more.
- Model/tool names: subagent-net prefixes MCP tools by server (`control.intent_add`,
  `tools.sandbox_exec`); wire names `control__intent_add` etc. `call_reasons = true` gives optional
  `_reason` for policy/audit. The existing external `/mcp` (7 tools) remains for external clients.

### 3.6 Sandbox runtime (workbench tool executor)

Unchanged from the prior design; executed only by workbench MCP handlers:

- New `src/sandbox/`: `bwrap.rs` (argv/mounts/env), `relay.rs` (testnet Unix-socket relay),
  `egress.rs` (allowlisted CONNECT proxy over Unix socket), `toolbox.rs` (Nix manifest),
  `exec.rs` (spawn/capture/timeout/kill/cancel), `evidence.rs`.
- **Per tool call:** fresh mount/PID/IPC/UTS/cgroup/net namespaces (`--unshare-all`,
  `--die-with-parent`, `--new-session`); ro FHS rootfs entries + ro `/nix/store` (or `/nix` rw +
  daemon socket only for nix); per-run `/workspace` rw; ro `/skills`, ro `/freenet-src` (latest
  Freenet source) and ro `/run/loophole/relay`; tmpfs `/tmp`; minimal `/dev` + fresh `/proc`;
  **no host home/etc/var/run/docker socket**;
  `env_clear` + allowlist (never `LOOPHOLE_LLM_API_KEY`/`DEEPSEEK_*`/`OPENAI_API_KEY`/`.env`);
  timeout (default 120s, cap 600s), output caps (1 MiB/stream), rlimits, workspace quota; kill the
  PID namespace on timeout/cancel (MCP `notifications/cancelled` and run cancel also kill active
  tool calls). Optional Landlock defense-in-depth (kernel 6.18 LSM present; test ABI).
- Tool call identity: workbench `tool_calls` row keyed by `(run_id, call_id)` + subnet agent/intent
  from `_meta`; args redacted, digest, sandbox/toolbox hash, network profile, relay targets,
  exit/signal/duration, evidence ids, artifacts, truncation flags. MCP handler emits workbench SSE
  and links facts/findings; subnet transcript holds the model-facing result.
- fdev/freenet preconfiguration via relay/env (`WS_API_PORT`, `fdev-node` wrappers,
  `/workspace/testnet.json`) exactly as verified; `freenet local` allowed, `freenet network`
  blocked (no internet); no host `:7509` path.
- **Freenet source reference:** `data/freenet-source` (or `LOOPHOLE_FREENET_SRC`, or sibling
  `../freenet-core`) is bound read-only at `/freenet-src` with `FREENET_SRC=/freenet-src`; the
  checkout is fetched/updated by `scripts/fetch-freenet-source.sh` (shallow clone of
  `freenet/freenet-core@main`; `git` included in the toolbox). `sandbox doctor` verifies the
  checkout is present/clean, the mount is readable and read-only, and reports the commit vs the
  installed `freenet` binary. **Verified:** fetched `20b0f978` (2026-12-26, version 1.0.0) while
  the installed binary is `1.0.0 (7907b3fc)` (2026-12-25); mount readable + EROFS verified.

### 3.7 Network model (testnet relay + egress profiles)

- Always `--unshare-net`; host `127.0.0.1` (`:8787`, `:7509`, DB) is unreachable.
- **Testnet relay (lab):** `LabRelay` per run/testnet → per-node Unix sockets → in-sandbox
  `socat` on the same port; `fdev`/`freenet`/scripts work unmodified; verified with `fdev query`.
- **Egress profiles** (`sandbox_exec.network`) — **`web` is free by default, and `github.com` is
  always in its default allowlist**:

  | Profile | Reachable | Approval |
  | --- | --- | --- |
  | `none` | nothing | free |
  | `lab` | testnet WS relay only | free |
  | `web` | allowlisted internet: **github.com**, api.github.com, raw.githubusercontent.com, codeload.github.com, objects.githubusercontent.com, release-assets.githubusercontent.com, gist.githubusercontent.com, cache.nixos.org, channels.nixos.org, pypi.org, files.pythonhosted.org, registry.npmjs.org | **free** (no prompt) |
  | `lab+web` | relay **and** allowlisted internet | **free — default for autonomous tools** |
  | `direct` | public internet incl. SSH/raw sockets (host loopback blocked) | approval; later, not v1 |

  Mechanism: host allowlisted HTTP CONNECT proxy over a Unix socket + in-sandbox `socat`, env
  `HTTPS_PROXY/HTTP_PROXY/ALL_PROXY`; proxy resolves DNS, enforces the allowlist + never-list
  (loopback/RFC1918/ULA/link-local/metadata/host addresses), logs every connection (host, port,
  allow/deny, bytes) and attaches it to the tool call. Raw sockets/SSH/UDP are impossible in
  `web`/`lab+web` (no default route). Verified: github.com 200, non-allowlisted blocked, direct
  8787 000.
- **Approval boundary:** allowlisted `web`/`lab`/`lab+web` calls are **not** gated; approval is
  required to *expand* the allowlist (new hosts), to use `direct`, or to change budgets/goal
  scope. Tool output can never widen the allowlist; operator allowlist edits are audited and
  recorded per run (default allowlist is fixed in code/config).
- `direct` (optional later): slirp4netns/pasta netns with `--disable-host-loopback` for SSH/raw
  internet; available in nixpkgs + `/dev/net/tun`; not in v1.
- **Nix fetch** goes through the host daemon (client in sandbox; no internet needed); daemon
  egress is host-trusted and audited at the nix-wrapper/tool-call level. Pinned-`nixpkgs`/cache
  nix calls are allowed by default like `web` (the nix wrapper rejects arbitrary flake URLs; store
  paths are recorded); tell me if you want them approval-gated instead (decision §10 #7).

### 3.8 Nix toolbox + subagent-net binary

- `nix/toolbox/`: pinned flake/flake.lock; `buildFHSEnv` rootfs (`env.passthru.fhsenv`), tool
  targets, freenet/fdev pinned static binaries, wrappers (`fdev-lab`, `fdev-node`,
  `sandbox-entry`, `nix-policy`), manifest/hashes. Initial tools: bash/coreutils, curl/wget/jq,
  openssl, socat, netcat, iproute2, python3 (+cbor/websockets/requests), nodejs, git, ripgrep,
  file/binutils, wasm-tools/wabt/binaryen, nix, freenet, fdev; optional recon extras via nix.
- `nix/subnet.nix` (or vendored snapshot): build `subnet` from pinned subagent-net source with
  `--no-default-features` (no webui/fastembed/tool-router; SQLite hub), install
  `$out/bin/subnet`; or `SUBNET_BIN` points to a prebuilt/pinned binary. Version/commit recorded
  in run metadata; `NOTICE`/`THIRD_PARTY` for MIT attribution; pin after committing the dirty
  subagent-net changes or vendor the needed workspace crates.
- `sandbox check`/doctor: bwrap+userns, tool rootfs, freenet/fdev versions/hashes, nix,
  relay+fdev self-test, egress proxy github/deny self-test, **subnet binary/version + hub health +
  MCP auth self-test**; fail closed.

### 3.9 Evidence, findings, reports

- Workbench MCP handlers store `tool_calls` + evidence (stdout/stderr/artifacts, bounded; full
  copies in CAS), facts, candidate findings, and tool metadata; subnet stores the agent transcript
  and tool results. `propose_finding` creates `FindingStatus::Open`, `source="agent"`, requires
  evidence ids; never `confirmed`. `vector_run` keeps the oracle path (`Confirmed` only here);
  `goal_prove` validates against oracle/evidence/facts. Operator triage can promote/dismiss.
- Mirror subnet events/notices (`subnet_events`/`agent_events`, `subnet_agents`) and fetch full
  transcripts (`GET /v1/agents/{id}?full`) for the UI/report. Reports add: goals/constraints +
  proof basis; agent tree & planner rounds; tool-call appendix (sandbox/toolbox hash, argv, exit,
  duration, network, evidence links, nix store paths, egress allow/deny log); workspace artifact
  manifest; approvals/denies; **oracle-confirmed findings** vs **open agent candidates**;
  reproducibility (subagent-net rev, cluster hash, prompt hashes, model, toolbox hash).
- Existing deterministic planner/vectors/report formats remain for vector runs.

### 3.10 Controls, approvals, hooks, mirroring

- **Hooks:** `hook "loophole-policy" { on = "pre_tool"; tools = ["control.*","tools.*"]; run { url =
  "http://127.0.0.1:8787/api/agent-hooks/pre-tool"; credential = { header="Authorization",
  env="LOOPHOLE_AGENT_HOOK_TOKEN", prefix="Bearer " } }; timeout = "10s"; on_lost = "deny" }`.
  Workbench policy sees `agent {id,type,tenant}`, tool, args, reason → `allow|deny|ask|rewrite`
  (role checks, egress/nix policy, vector/testnet scoping, argument sanity). Default decisions:
  allow `lab`/`web`/`lab+web` (fixed allowlist incl. github.com), pinned-nixpkgs nix, vector/testnet
  tools, reads and records; deny unknown/out-of-role tools and arbitrary flake URLs; `ask` only for
  allowlist expansion, `direct`, budget/goal-scope changes and other sensitive actions. `ask` → hub
  `ApprovalRequested`; operator approves/denies in workbench UI/API → hub `approve`; every decision
  recorded (workbench + subnet events). `approve = [...]` in HCL can force approval for specific
  tools as a second layer; default `approve` empty + policy hook.
- **Pause/resume/cancel:** workbench buttons → hub `pause` (safe/quick/hard), `resume`, `cancel`
  (tree); cancel also kills active workbench sandboxes/tool calls; status mirrored; hard pause
  cancels in-flight MCP calls (handle `notifications/cancelled`).
- **Steer:** operator message → hub `send` to planner (or a worker); recorded in workbench; the
  agent reads it as inbox on its next call. Supervisor re-prompt `continue` uses the same path
  (internal, audited).
- **Fork:** v1 = new run copying goals/constraints/open facts/workspace with a fresh planner tree
  (simplest, matches existing fork semantics); hub `fork` of the planner tree (copying agent
  history, remapping tenant/agent ids) can be added in M4 — decision §10.
- **SSE:** workbench subscribes to hub `/v1/events` (SSE) and mirrors/forwards to its own
  `/api/events` (`agent`, `agent_event`, `tool_call`, `tool_result`, `goal`, `constraint`,
  `approval`, `plan`, `finding`, `fact`, …); transcript/watch fetch supplies incremental text;
  UI shows streaming partials where feasible.
- **Budgets:** subnet budget per agent (`max_tokens`, `max_depth`, `max_children`); workbench run
  budgets (`max_tool_calls`, `max_tool_secs`, `max_wall_secs`, `max_output_bytes`, `max_rounds`,
  `token_budget`) enforced by the supervisor (re-prompt/stop/cancel tree), plus MCP handler caps.
  Wrap-up reserve: before budget exhaustion, supervisor sends a wrap-up message; then stops.
- **Sidecar lifecycle:** workbench spawns `subnet dev` (pinned binary, loopback random port,
  SQLite `data/subnet/hub.db`, generated cluster HCL, admin token, logs `data/subnet/subnet.log`,
  `--no-default-features` build); health check; restart/cleanup; `.env`/resolved settings passed in
  spawn env (trusted sidecar; sandbox never inherits); cluster re-applied when model/prompts/tools
  change (agent types are versioned; old agents become outdated), so apply at startup and when no
  active autonomous run or explicitly upgrade running agents.

### 3.11 Isolation and run mapping

- `tenant = run_id` for the top-level spawn; all descendants inherit; agent types
  `isolated = true`; workbench resolves calls by `_meta` tenant/agent and validates agent→run; a
  run's agents cannot address another run's agents (isolated) or tools (token/endpoint); workspace
  per run; relay only for the run's testnet; egress proxy per run; sandbox env scrubbed.
- `subnet_agents` table maps subnet agent id → (run_id, parent_agent_id, type, role, mixture,
  status, budget/usage, transcript cursor); top-level planner id stored on `Run`; children are
  discovered from spawn events/`_meta` and bound to intents via `intent_assign`.
- `worker_count` = planner `max_children` (default 2, cap 8); `max_depth = 1` (no worker children);
  concurrency shares the run workspace (v1); subagent-net handles agent scheduling on the local
  node; workspace writes are per-tool-call sandboxed; per-intent subdirs optional later.

## 4. Generated cluster HCL (workbench-managed)

Generated at `data/subnet/cluster.hcl` from settings/prompts (hashed into run metadata):

```hcl
node "local" { capacity = 8 }
user "operator" { role = "operator" }          # or open/dev token; admin token for workbench

mcp "control" {
  command = ["<workbench-bin>", "agent-mcp", "--role", "control"]
  env = { LOOPHOLE_WORKBENCH_URL = "http://127.0.0.1:<workbench-port>",
          LOOPHOLE_AGENT_MCP_TOKEN = "$LOOPHOLE_AGENT_MCP_TOKEN" }
  nodes = ["local"]; lazy = false
  idempotent = ["goal_list","intent_list","facts_list","findings_list","vectors_list","skills_list","testnet_info","run_context"]
}
mcp "tools" {
  command = ["<workbench-bin>", "agent-mcp", "--role", "tools"]
  env = { LOOPHOLE_WORKBENCH_URL = "http://127.0.0.1:<workbench-port>",
          LOOPHOLE_AGENT_MCP_TOKEN = "$LOOPHOLE_AGENT_MCP_TOKEN" }
  nodes = ["local"]; lazy = false
  idempotent = ["run_context","testnet_info","vectors_list","skills_list","skills_read","evidence_read","workspace_list","workspace_read"]
}

agent "loophole-goals" {
  description = "Decomposes the operator goal into verifiable goals and explicit constraints."
  credential { env = "LOOPHOLE_LLM_API_KEY"; base_url = "<settings llm_base_url>" }
  model = "<settings llm_model>"; params = { temperature = 0.2 }
  system_prompt = "<prompts/agent/goals.md>"
  nodes = ["local"]; spawns = []; isolated = true
  budget = { max_tokens = 60000, max_depth = 0, max_children = 0 }
  call_reasons = true; hooks = ["loophole-policy"]; compact = { at_tokens = 48000, keep = 8 }
}
agent "loophole-planner" {
  description = "Plans intents, spawns workers, waits for reports, updates/proves goals."
  credential { env = "LOOPHOLE_LLM_API_KEY"; base_url = "<settings llm_base_url>" }
  model = "<settings llm_model>"; params = { temperature = 0.2 }
  system_prompt = "<prompts/agent/planner.md>"
  nodes = ["local"]; spawns = ["worker"]; isolated = true
  budget = { max_tokens = <planner tokens>, max_depth = 1, max_children = <worker_count> }
  call_reasons = true; hooks = ["loophole-policy"]; grep_results = 16000
  compact = { at_tokens = 96000, keep = 8 }
}
agent "loophole-worker" {
  description = "Executes one intent with sandboxed tools and records facts/evidence."
  credential { env = "LOOPHOLE_LLM_API_KEY"; base_url = "<settings llm_base_url>" }
  model = "<settings llm_model>"; params = { temperature = 0.2 }
  system_prompt = "<prompts/agent/worker.md>"
  nodes = ["local"]; spawns = []; isolated = true
  budget = { max_tokens = <per-worker tokens>, max_depth = 0, max_children = 0 }
  call_reasons = true; hooks = ["loophole-policy"]; grep_results = 16000
  compact = { at_tokens = 64000, keep = 8 }
}

mixture "goals"   { agent = "loophole-goals";   mcp = ["control"] }
mixture "planner" { agent = "loophole-planner"; mcp = ["control"] }
mixture "worker"  { agent = "loophole-worker";  mcp = ["tools"] }

hook "loophole-policy" {
  on = "pre_tool"; tools = ["control.*", "tools.*"]
  run { url = "http://127.0.0.1:<workbench-port>/api/agent-hooks/pre-tool" }
  credential = { header = "Authorization", env = "LOOPHOLE_AGENT_HOOK_TOKEN", prefix = "Bearer " }
  timeout = "10s"; on_lost = "deny"
}
```

- Prompts live in `prompts/agent/{goals,planner,worker}.md` (versioned/hashed; include tool
  briefing, goals/constraints, untrusted-data rules, write-back rules, budget discipline, nix/
  egress conventions, "no sandbox -> no result", no fabricated findings). Workbench appends run
  context via the first message (`goals`/`planner` spawn prompt) and `run_context` tool.
- Exact HCL field syntax validated in M0 against the pinned subagent-net revision (agent
  `isolated`, `spawns` naming mixtures, `hook` credential, `mcp` credential, `budget`).
- Model/config changes: re-generate cluster; agent types are content-addressed versions; apply at
  startup / when idle; upgrade running agents via hub `upgrade` if allowed.
- Admin token + MCP/hook tokens are generated per workbench instance, stored in `data/subnet/`
  (0600) or env, never in HCL/transcripts; hub and MCP endpoints bind loopback.

## 5. Data model (workbench DB; subnet DB stays separate)

- **New/changed tables (additive, serde defaults):**
  - `goals` (as §3.2), `constraints`.
  - `intents`: add `goal_id`, `kind`, `summary`, `details`, `success_criteria`,
    `assigned_agent_id`, `created_by`, `outcome`; existing fields stay.
  - `tool_calls`: `id, run_id, intent_id?, subnet_agent_id, call_id, tool, args (redacted), args_digest,
    network, repo cwd, status (running|ok|error|timeout|cancelled|denied), exit_code, signal,
    duration_ms, stdout_evidence_id?, stderr_evidence_id?, artifact_ids[], truncated, timeout,
    sandbox (toolbox_hash, mounts, relay targets, nix paths, egress events), error, timestamps`.
  - `approvals`: `id, run_id, subnet_agent_id, call_id, tool, args_digest, reason, status
    (pending|approved|denied|expired), decided_by, decision_note, created_at, decided_at`.
  - `subnet_agents`: `agent_id PK, run_id, parent_agent_id?, type, role, mixture, status, pause,
    budget_json, usage_json, last_seen_at, transcript_cursor, report`; `subnet_events`: optional
    raw mirror (`run_id, agent_id, seq, event_json, at`) for replay/report; `subnet_cluster`:
    `version, hash, hcl_path, applied_at, model, prompts_hash`.
  - `runs`: add `kind` (`vector|autonomous`), `subnet_planner_id?`, `subnet_tenant?`,
    `subnet_db?`, `goal_mode`, `allow_nix`, `network_default`, `tool_profile`, `max_tool_calls`,
    `max_wall_secs`, `max_rounds`, `max_agents`; `facts` gain `goal_id?`, `confidence?`,
    `evidence_ids[]`; `findings` already has `source`; agent-created ones are `open` + `source=agent`.
  - Existing `agents`/`agent_events` remain for vector runs; autonomous mirror can also emit
    mapped `agent_event` rows/SSE for the existing UI transcript, while raw subnet events live in
    `subnet_events`/hub.
- **Subnet hub DB:** `data/subnet/hub.db` (SQLite) — agents, events, blobs, cluster versions,
  tokens, mail, etc.; subagent-net migrates it. Backups include both DBs; reports reference
  agent ids/seq. Cross-DB integrity: run_id ↔ tenant; agent ids in `subnet_agents` verified via
  hub summaries; tool call/evidence rows carry both agent id and call id.
- **IDs:** goals `goal_…`, intents `int_…` (or existing), tool calls `call_id` from MCP/subnet;
  findings/evidence unchanged. Mapping:
  `run.tenant = run.id`; top-level `goals`/`planner` agent → `subnet_agents`; worker agent →
  intent via `intent_assign`; `_meta.subnet/agent` is authoritative for tool writes.
- **Recovery/mirroring:** on startup, load active autonomous runs; attach to sidecar; fetch agent
  summaries/transcripts; reconcile tool call rows (running → interrupted unless hub re-runs
  idempotent); recover pending approvals; if sidecar/DB unavailable → mark run failed with clear
  error (v1), keep workspace. Decide full auto-resume in M4.

## 6. API, CLI, UI, MCP, reports

- **Workspace API:**
  - `POST /api/runs` extend: `mode`, `goal_mode`, `goals?`, `allow_nix`, `network_default`
    (default `lab+web`), `tool_profile`, budgets, `model?` (defaults settings).
  - `GET /api/runs/{id}` includes goals, constraints, intents, facts, findings, tool_calls
    (summary), approvals, `subnet_agents` (tree), status mapping, budgets/usage.
  - `POST /api/runs/{id}/{pause|resume|cancel|fork}` (map to hub; `pause` mode `safe|quick|hard`);
    `POST /api/runs/{id}/steer` (`send` to planner/agent); `GET/POST /api/runs/{id}/goals` (add/
    edit/waive); `POST /api/runs/{id}/approvals/{id}` (approve/deny → hub); `GET
    /api/runs/{id}/agents/{agent_id}/transcript` (proxy hub or mirror); `GET
    /api/runs/{id}/tool-calls/{call_id}`; `GET /api/runs/{id}/workspace[/{path}]`;
    `GET /api/tools`, `POST /api/sandbox/check`; `POST /api/agent-hooks/pre-tool` (internal,
    token-authenticated).
  - SSE add: `agent`, `agent_event`, `plan`, `goal`, `constraint`, `tool_call`, `tool_result`,
    `approval`, `subnet_status`; keep existing kinds.
- **CLI:** `run start --mode autonomous --goal … [--goal-mode] [--worker-count] [--allow-nix]`,
  `run agents <id>`, `run transcript <id> <agent>`, `run steer/approve/pause/resume/cancel/fork`,
  `tools list`, `sandbox check`, `subnet status/check`; existing vector commands unchanged.
- **MCP (external `/mcp`):** keep 7 tools; `start_run` accepts mode/goals; `run_status` includes
  goals/agents/approvals; add `list_tools`; approvals require operator/UI by default (external
  MCP must not self-approve); agent tool API `/api/agent/tools*` + stdio bridge are internal
  (bearer token, loopback).
- **UI:** Run-create modal: mode (vector/autonomous), goal decomposition option, budgets,
  worker count, allow-nix/network; Run detail: goal tree + constraints, agent tree (goals →
  planner → workers; from `subnet_agents`), planner rounds, transcript/messages + tool-call cards
  (command, sandbox badge, network, exit, duration, stdout/stderr, artifacts, evidence, approval
  state), workspace browser, approvals inbox, budget meters, pause/resume/cancel/steer/fork;
  Run list mode badge; Evidence viewer supports tool output/artifacts; reports page; keep vector
  run views unchanged.
- **Reports:** extend `md/json/csv` with goals/proof basis, agent tree, tool-call appendix,
  approvals/egress/nix logs, confirmed vs agent-candidate separation, reproducibility metadata,
  evidence manifest; existing oracle reports remain valid.

## 7. Security model and threat matrix

| Boundary | Control |
| --- | --- |
| Operator → workbench | Loopback HTTP/MCP (unauthenticated today; document/optionally token); autonomous runs operator-initiated; generated tokens for internal endpoints |
| workbench → subnet sidecar | Trusted child process, loopback hub, admin token, SQLite; inherits resolved LLM key in env (never written to HCL/DB/transcript); cluster HCL contains no secrets |
| LLM → tools | Only MCP tools offered by the agent's mixture + subagent-net builtins; role-scoped servers; JSON-schema validation; `_meta` caller identity verified; tool args policy-checked; no host shell outside sandbox |
| Tool output → model | Untrusted-data framing, length caps; hooks/policy are server-side; tool/target content cannot add goals/constraints/scope/approvals or widen egress; findings require oracle/evidence |
| MCP endpoint → host | stdio bridge ↔ workbench `/api/agent/tools*` with bearer token + loopback; `_meta` validated against `subnet_agents`/tenant/run; spoofed/missing context denied; only registered tools run; handlers use AppState/sandbox, never arbitrary host paths |
| Hub → host | Loopback bind, admin token, SQLite file under data dir (0600); hub ops require roles; only workbench calls it; not exposed to sandbox or network |
| Sandbox → host | bwrap namespaces, ro rootfs/skills, rw workspace only, tmpfs /tmp, minimal /dev/proc, no host home/etc/var/run/docker socket; env_clear; optional Landlock; per-call kill |
| Sandbox → network | `--unshare-net`; host 8787/7509/DB unreachable (tested); default `lab+web` = relay + **free allowlisted CONNECT proxy** (github.com/nix/PyPI/npm; never-list loopback/private/metadata; audited); `direct` off; only allowlist expansion/`direct` need approval |
| Secrets | LLM key only in workbench/subnet process env; `env_clear` in sandbox; `.env` not mounted; no key in HCL, events, transcripts, evidence; redact args/outputs; MCP/hook/admin tokens per instance |
| Approvals/autonomy | pre_tool policy hook (allow/deny/ask/rewrite; `on_lost=deny`), optional `approve` list; `web`/`lab+web` (github.com allowlist) and pinned nix are free; approvals gate allowlist expansion, `direct`, budget/goal-scope changes; operator decisions via UI/API→hub, audited; no self-approval from model/tool output |
| Subagents | planner `spawns=["worker"]`, workers `spawns=[]`; max_depth/children; `isolated=true` + tenant=run_id; pause/cancel tree; child reports only to parent |
| Findings | oracle-only `confirmed`; MCP `propose_finding` → `open` candidate with evidence; `goal_prove` server-validated; operator triage; reports separate |
| Nix | pinned nixpkgs/flake.lock + substituters + registry; `nix` wrapper rejects arbitrary flake URLs; pinned-nixpkgs calls allowed by default (or approval if configured); store paths audited; daemon host-trusted (document; future per-run store); `/nix` rw only in nix profiles |
| Cleanup/recovery | PID ns + die-with-parent; MCP cancel/run cancel kills sandbox; hub SQLite + workbench reconciliation; fail closed if sidecar/toolbox/bwrap check fails; workspaces/evidence quotas |

Residual risks: shared kernel (bwrap not a VM); host Nix daemon can fetch/build arbitrary
requests; `/nix/store` broad exposure; prompt injection can still steer allowed tools within
policy; autonomous loops/cost; sidecar/DB dual-state drift (mirroring/reconciliation needed);
subagent-net dirty checkout/build provenance; DeepSeek provider receives goal/tool outputs.

## 8. Testing and acceptance

- **Unit (CI):** workbench tool handlers/arg validation/policy; `_meta` resolution; goal/intent/
  proof validation; evidence truncation/hash; HCL generation + snapshot; report sections; mapping
  state machine; mock hub client.
- **Subagent-net integration (mock LLM + real sidecar; CI-able without network):** start `subnet
  dev` with SQLite + generated HCL + workbench MCP server + a local OpenAI-compatible mock that
  emits tool calls; verify: spawn goals/planner/worker, MCP `_meta` context, `intent_assign`/
  worker write checks, `wait_for`/child reports, facts/candidate findings, oracle `vector_run`,
  `goal_prove` validation, hooks allow/deny/ask, approval flow, pause/resume/cancel/fork/steer,
  budgets/compaction, transcript/events mirror, worker spawn denial, tenant isolation, restart
  recovery.
- **Sandbox integration (ignored, env-gated `LOOPHOLE_SANDBOX_TESTS=1`):** bwrap/userns, host
  8787/7509 unreachable, env scrub, ro rootfs/workspace, PID isolation/timeout/kill, relay + fdev,
  web egress allow/deny/audit (github.com free/default, non-allowlisted denied, direct 8787 000),
  nix via daemon, FHS tool inventory, artifacts, `/freenet-src` readable/read-only with
  `get_freenet_source_path` metadata (commit/version).
- **Already verified (M1a, this host):** `sandbox doctor` green (toolbox, bwrap, loopback blocked,
  env scrubbed, FHS tools, freenet source + ro mount); real sandbox test covers env scrub,
  workspace, output cap, timeout kill, nix-offline, `/freenet-src` ro; relay + free web egress
  test covers relay-ok, `proxy_github=200`, plain HTTP 301, example.com blocked, direct 8787 000.
- **E2E (ignored, real testnet + DeepSeek):** autonomous run with `deepseek-flash`: goal
  decomposition → planner intents → worker recon (fdev/curl/WASM analysis, GitHub fetch via web
  proxy) → facts → vector oracle confirmation → report; verify no secrets in sandbox, no host
  network, cleanup. Live `subnet dev` smoke with mock first, then real model.
- **Acceptance:** `cargo test --lib` green; `sandbox check`/`subnet check` pass; every tool call
  has evidence+sandbox metadata; no confirmed finding without oracle; no host loopback/secrets in
  sandbox; controls/budgets kill all agents+sandboxes; reports distinguish confirmed vs candidates;
  vector mode unchanged; no unstaged secrets.

## 9. Phases and effort (rough)

| Phase | Deliverable | Effort |
| --- | --- | --- |
| **M0 spike (done, except mock-loop)** | vendored subagent-net snapshot built (`scripts/build-subnet.sh`, `--no-default-features`, SQLite, `subnet` binary verified); `subnet dev` smoke passes (SQLite hub, cluster apply, node ready, bearer `/v1/agents`); Nix FHS toolbox built + bwrap sandbox/relay/egress implemented and tested; Freenet source fetch + ro `/freenet-src` mount implemented; remaining: mock LLM/MCP `_meta`+hook/approve round trip; decisions §10 locked | 1–2 d |
| **M1 workbench foundation** | `src/subnet/*` client/sidecar/HCL; MCP stdio bridge + `/api/agent/tools*` + `_meta`/auth; goal/constraint/intent/fact/tool_call/approval/subnet_agents tables + evidence; `sandbox_exec`/`vector_run`/`get_freenet_source_path` handlers; `src/sandbox/*` (bwrap/relay/egress/toolbox/source) + `nix/toolbox` + `scripts/fetch-freenet-source.sh` + `scripts/build-subnet.sh`; `sandbox check`; unit/ignored tests | 4–5 d |
| **M2 agent wiring** | prompts (`goals`/`planner`/`worker`), generated HCL, agent types/mixtures, supervisor (spawn/wait/re-prompt/complete), `intent_assign`/writes/proofs, policy hook/approvals, pause/resume/cancel/steer, budgets/wrap-up, mirror/transcripts, recovery v1; mock-LLM integration tests; real DeepSeek smoke | 4–5 d |
| **M3 UX/API/report** | REST/CLI extensions, SSE bridge, Run detail goals/agent tree/tool cards/workspace/approvals/controls, Run list/create, reports, external MCP updates, docs | 3–4 d |
| **M4 toolbox/hardening** | full toolset + `agent-toolbox` skill, fdev wrappers/testnet manifest, nix/egress policy, cancellation/kill, recovery/fork improvements, sandbox self-tests/escape tests, quotas/cleanup, docs/skills cleanup | 3–5 d |

Total ≈ 2.5–3.5 weeks for one engineer; M1/M2 can overlap after M0 (MCP/sandbox vs HCL/prompts).

## 10. Decisions to confirm before implementation

1. **Runtime integration:** managed **`subnet dev` sidecar** (recommended; full hub+node+MCP/hooks/
   streaming/subagents, no heavy deps in workbench) vs embed the full `subnet` library in-process
   vs only `subnet-core`+`subnet-llm` with our own effect runtime.
2. **subagent-net source/revision:** pin a committed revision or vendor the needed crates; the
   local checkout is dirty (`410d98f` + uncommitted changes) — commit/freeze first. Build
   `--no-default-features` (no webui/fastembed/router), SQLite hub. Do we add it as a Nix-built
   binary (`nix/subnet.nix`) and/or git dependency?
3. **Agent roles:** `goals` decomposer + `planner` + `worker` mixtures (recommended; ArTeX-like)
   vs planner handles decomposition. `goal_mode` default `decompose`; `autonomous` (planner may
   add/amend non-root subgoals) opt-in?
4. **Domain ownership:** workbench MCP tools are authoritative for goals/intents/facts/findings
   (recommended) vs storing them in subnet agent memory only. `intent_assign` + `_meta` validation
   (recommended).
5. **MCP tool surface:** locked: role-scoped `control`/`tools` stdio bridges
   (`freenet-loophole agent-mcp --role …`) forwarding to workbench `/api/agent/tools*`; tools
   `sandbox_exec`/`vector_run` + domain tools; `lazy=false`; keep the tool list small.
6. **Findings:** oracle-only `confirmed` + `open` agent candidates + verification intents
   (recommended; matches earlier rule) vs allowing agent findings at low confidence.
7. **Approvals & egress (locked by your input):** **`web` is on by default and free**, with
   **github.com in the default allowlist**; autonomous tools default to `lab+web`. No approval for
   allowlisted web/testnet calls. Approval only for: adding hosts to the allowlist, `direct`
   (SSH/raw internet), budget/goal-scope changes. Confirm: are pinned-nixpkgs `nix` fetches also
   free by default (recommended), or approval-gated?
8. **Fork/recovery:** v1 fork = fresh run with copied goals/facts/workspace (recommended) vs hub
   `fork` agent-tree mapping; v1 restart = reattach if hub DB intact (recommended) vs mark
   interrupted.
9. **Concurrency/workspace:** planner `max_children` default 2, shared per-run `/workspace`
   (recommended) vs per-intent workspaces; `max_depth=1`.
10. **Network/testnet:** pinned live testnet; default `lab+web` (relay + free allowlisted web with
    github.com); `direct` later; agent cannot start/resize testnets (workbench only).

## 11. Documentation/skills cleanup in the same effort

Fix stale claims found during research: 7509/`LOOPHOLE_ALLOW_LIVE_MUTATION` guard claims in
testnet and MCP/API skills; README external-node wording; `docs/ARCHITECTURE.md` aspirational
approvals/external nodes; `docs/API.md` "custom LLM-proposed intents"; `skills/loophole-pipeline-usage`
wrong binary/env names; `autonomy=ask` semantics. Document subagent-net usage/attribution
(NOTICE/THIRD_PARTY), sidecar config, MCP agent endpoints, prompts/skills (`agent-toolbox`),
network profiles, approvals, and the oracle-only confirmed-findings rule in README/API/UI/skills.

## Appendix A — feasibility evidence (2026-12-26, this host)

- **subagent-net:** local HEAD `410d98f` (dirty: `DESIGN.md`, `crates/core/src/agent.rs`,
  `scripting*`); MIT; `cargo check` 1m37s + debug `subnet` binary 1m59s with
  `--no-default-features --locked` (`CARGO_TARGET_DIR=/tmp/subnet-target`); SQLite hub supported
  (`hub/db.rs` + migrations/sqlite); **`subnet dev` smoke:** `--db sqlite:///tmp/…/hub.db --listen
  127.0.0.1:17700 --admin-token smoke-token` → `hub listening`, `leading (sqlite)`, `cluster
  applied version=1`, `node connected name=local`, `node ready`; `GET /v1/agents` with bearer →
  `[]`, without token → `401`; hub ops/SSE/MCP routes read in `api.rs`/`hub/http.rs`; `SpawnArgs`
  has `tenant`; `isolated` exists; `Budget` has max_tokens/max_depth/max_children;
  hook/approve/mixture/mcp HCL read in `cluster/src/lib.rs` + DESIGN. Not yet tested: full
  agent+tool+subagent loop against a mock LLM/MCP server (M0).
- **DeepSeek:** `deepseek-flash` returned `tool_calls` for an `add` tool (HTTP 200,
  `finish_reason: tool_calls`); plain chat also 200.
- **bwrap/relay:** bwrap 0.12.0; `--unshare-all` works; host 7509/8787 unreachable (`000`) while
  host listeners exist; relay: host `socat` Unix socket → testnet WS, ro-bound socket + in-sandbox
  `socat` same port; `fdev query` with `WS_API_PORT` prints Connected Peers.
- **FHS/Nix:** `buildFHSEnv` builds; `env.passthru.fhsenv` rootfs runs under our own bwrap; stock
  wrapper auto-binds host dirs → not used; nix inside bwrap works with `/nix` rw + daemon socket +
  controlled `/etc/nix` + pinned registry (`nix eval/build nixpkgs#hello` succeeded in
  `--unshare-net`); needs experimental features.
- **Host network:** github.com/api.github.com/cache.nixos.org 200; DeepSeek reachable; sandbox
  direct 000; allowlisted CONNECT proxy gives github 200 / blocks non-allowlisted / direct 8787 000.
- **Binaries:** freenet/fdev static-pie; fdev `-p/--port`, `--address`, `--node-url`, env
  `WS_API_PORT`; default 7509 → wrappers override.
- **slirp/pasta:** `slirp4netns 1.3.8`, `passt` in nixpkgs; `/dev/net/tun` present; not tested.


## Appendix B — E2E evidence highlights (2026-12-26)

- **Final green run:** `run_c14d98d5ec50` on testnet `tn_1b3f99c563ba` (1 gateway + 2 peers, live), goal
  "Prove the Calliope board oracle vectors…" → goals agent proposed 7 goals + constraints; planner
  planned 6 intents and spawned 3 workers; workers ran `sandbox_exec` (network `lab+web`, `/freenet-src`
  readable, Freenet source check via `get_freenet_source_path`), `vector_run` (FDA-C-02/03/04/06),
  `record_fact` (22 facts), `workspace_write` (reports/recon), wrote `report/calliope_board_report.md`
  (20,931 B) and `report/calliope_board_report.json`; planner proved all 7 goals (oracle goals via
  confirmed findings, recon/report goals via verified evidence + facts); supervisor marked run
  **completed** with summary. Report `rep_6a8be0909c44` generated (97 KB, all sections incl.
  `5.1`–`5.5`).
- **Controls verified live:** `settings set agent_*_token_budget unlimited` → HCL omits `max_tokens`
  (`budget = { max_depth = 0, max_children = 0 }` / `{ max_depth = 1, max_children = 3 }`) and the
  sidecar restarts automatically; `POST /api/runs` with `token_budget/max_tool_calls/max_wall_secs/
  max_rounds/max_agents = 0` (unlimited) accepted; operator `cancel` returned `cancelled` and stopped
  the tree; earlier runs confirmed `FDA-C-02/C-03/C-04/C-06`, `FDA-R-01/R-07`, and controls
  `N-01/N-02/N-03` through the oracle.
- **Budget defaults from measurements:** goals 150k / planner 8M / worker 2M tokens; run defaults 9M
  tokens, 500 tool calls, 3600 s wall, 12 re-prompts, 12 agents — all overridable per run (API/CLI/UI)
  or in Settings, with `0`/`unlimited` meaning no cap.
