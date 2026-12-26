# freenet-loophole HTTP API

Base URL: `http://127.0.0.1:8787` (default; `LOOPHOLE_ADDR` overrides).
All endpoints are JSON except SSE, evidence raw bytes and report downloads.
No authentication by default (bind to localhost); see `LOOPHOLE_BIND` guidance in the README.

The domain types are defined in `src/model.rs`. Successful responses return the object
directly (no envelope). Errors return `{"error": "..."}` with a non-2xx status.

## Health / dashboard / settings

| Method | Path | Body | Response |
| --- | --- | --- | --- |
| GET | `/api/health` | — | `Health` |
| GET | `/api/dashboard` | — | `Dashboard` |
| GET | `/api/settings` | — | `{ settings: ResolvedSettings (api_key masked), raw: [...] }` |
| PUT | `/api/settings` | `{ key: string, value: string }` (also accepts `{ llm_base_url?, llm_api_key?, llm_model?, autonomy?, default_peers?, default_gateways?, default_workers?, default_max_steps?, freenet_binary? }`) | `{ ok: true, settings: ... }` |
| GET | `/api/events` | query `run_id?` | SSE stream (`text/event-stream`) of `ServerEvent`; also `GET /api/runs/:id/events?after=<id>` for replay via `AgentEvent` JSON. |

SSE event format:

```
event: agent_event | run | finding | evidence | testnet | intent | graph | log
data: {"seq":17,"kind":"agent_event","run_id":"run_...","agent_id":"agent_...","data":{...},"created_at":"..."}
```

## Test networks

| Method | Path | Body | Response |
| --- | --- | --- | --- |
| GET | `/api/testnets` | — | `Testnet[]` |
| POST | `/api/testnets` | `StartTestnetRequest` | `Testnet` (status `starting`; poll until `running`/`failed`) |
| GET | `/api/testnets/:id` | — | `Testnet` |
| PATCH | `/api/testnets/:id` | `ResizeTestnetRequest` (`{gateways?, peers?}`) | `Testnet` — synchronous resize of a running testnet |
| POST | `/api/testnets/:id/resize` | same as `PATCH` | alias of `PATCH /api/testnets/:id` |
| DELETE | `/api/testnets/:id` | — | `{ ok: true, stopped: true }` |
| GET | `/api/testnets/:id/logs?node=<index>&lines=<n>` | — | `{ node, path, lines: string[], tail: string }` |
| POST | `/api/testnets/:id/smoke` | — | `{ ok, nodes: [{index, ws_url, connected, hosted: string[]}], detail }` |
| POST | `/api/testnets/:id/import` | `ImportContractRequest` | `ContractInstance` |
| GET | `/api/testnets/:id/instances` | — | `ContractInstance[]` |

Starting a testnet spawns `freenet network` processes via `freenet-test-network`: one gateway
plus `peers` regular peers, all loopback, isolated data dirs. Import connects to **every** node
over WebSocket, PUTs the contract WASM + params + initial state, then GETs it back to verify
hosting. `gateways` is limited to 1–8 and `peers` to 0–16; a network with more than one gateway
needs at least one peer to connect the gateways (a `POST /api/testnets` request with
`gateways > 1, peers = 0` is rejected with `400`).

### Changing network size after creation

`PATCH /api/testnets/:id` (or `POST /api/testnets/:id/resize`) changes the size of a **running**
testnet. The vendored test network's gateway/peer topology is fixed when its node processes are
launched, so the server re-provisions the network under the same `Testnet` record:

- The testnet keeps its `id`, `name`, `binary` and `created_at`; `gateways`/`peers` change and
  `nodes`/`run_root`/`started_at` are replaced with the fresh topology (node indices restart at
  `#0`). A missing field keeps its current value.
- Before stopping the old nodes, the server GETs the current state of every imported instance
  (preferring a node recorded as hosting it). Records that no node serves fall back to the
  artifact's initial state (`resize_state_source: "artifact-default"`).
- After the new network is up, each instance is PUT with the captured state on **every** new node
  and verified with GET. Existing `inst_*` records keep their ids and `state_hash`/`state_len`, and
  gain `resized_at`, `resize_state_source`, `resize_state_from_node` (when live) and refreshed
  `per_node`/`hosted_nodes`/`imported_nodes` metadata. `NodeInfo.hosted`, graph edges and events
  (`testnet` `resizing`/`resized`, `instance` `rematerialized`) are updated.
- Runs, findings and evidence are untouched; a run active on the testnet blocks the resize.

| Status | Meaning |
| --- | --- |
| `200` | Resized and already `running`; response body is the updated `Testnet` |
| `400` | No fields, same size, out-of-range value, or invalid topology |
| `404` | Unknown testnet |
| `409` | Testnet is not running (starting/stopped/failed), is already being resized, or an active run targets it |
| `500` | The fresh network could not be provisioned; the record is marked `failed` |

Provisioning retries once with fresh ports on a startup failure (a node that exits during startup,
e.g. a port collision, fails fast instead of waiting for the connectivity timeout). A stopped or
failed testnet cannot be resized — spawn a new network instead.

## Contracts / instances

| Method | Path | Body | Response |
| --- | --- | --- | --- |
| GET | `/api/contracts` | — | `ContractArtifact[]` (built-in real calliope/radica presets + user-registered) |
| POST | `/api/contracts` | `RegisterContractRequest` | `ContractArtifact` |
| GET | `/api/contracts/:id` | — | `ContractArtifact` |
| GET | `/api/instances` | — | `ContractInstance[]` |
| GET | `/api/instances/:id` | — | `ContractInstance` |
| GET | `/api/instances/:id/state?node=<index>` | — | `{ instance_id, node, state_b64, state_hex_prefix, state_len, state_hash, summary_hex? }` |
| POST | `/api/instances/:id/manual-update` | `ManualUpdateRequest` | `{ ok, node, response, state_hash?, state_len? }` |
| DELETE | `/api/instances/:id` | — | `{ ok: true }` |

The initial-state and raw-WASM endpoints are intentionally omitted from the list response to
keep the UI light; `/api/contracts` includes `default_state_hex` only for small states and
`default_state_path` otherwise. `GET /api/contracts/:id/wasm` streams raw WASM bytes.

## Vector catalog / attack lab

| Method | Path | Body | Response |
| --- | --- | --- | --- |
| GET | `/api/vectors` | — | `VectorView[]` (catalog + proven/findings/runs counts) |
| GET | `/api/vectors/:id` | — | `VectorView` |
| POST | `/api/vectors/:id/run` | `AttackRequest` | `RunDetail` + `{finding, result}`; creates a single-intent run, executes it, and returns when done |
| GET | `/api/vectors/:id/runs` | — | `Run[]` |

`AttackRequest.testnet_id` defaults to the first running testnet. `instance_id` selects an
existing imported instance; when omitted the vector creates a fresh instance of the matching
preset (real WASM) with lab parameters as needed, imports it on all nodes, attacks it, and
records evidence. `params` is a vector-specific options object.

## Runs / agents / graph

| Method | Path | Body | Response |
| --- | --- | --- | --- |
| GET | `/api/runs?limit=50` | — | `Run[]` |
| POST | `/api/runs` | `CreateRunRequest` | `Run` (starts asynchronously) |
| GET | `/api/runs/:id` | — | `RunDetail` (run, intents, agents, facts, findings, events) |
| POST | `/api/runs/:id/pause` | `?mode=safe\|quick\|hard` (autonomous) | `RunActionResponse` |
| POST | `/api/runs/:id/resume` | — | `RunActionResponse` |
| POST | `/api/runs/:id/cancel` | — | `RunActionResponse` |
| POST | `/api/runs/:id/fork` | `{ goal?, vector_ids?, target_testnet_id?, target_instance_id?, start? }` | new `Run` |
| POST | `/api/runs/:id/steer` | `{ message, agent_id? }` (autonomous) | `RunActionResponse` |
| GET | `/api/runs/:id/events?after=<agent_event_id>` | — | `AgentEvent[]` |
| GET | `/api/runs/:id/transcript` | — | `{ run, agents: [{ agent, events }] }` |
| GET | `/api/runs/:id/goals` | — | `{ run_id, goals, constraints }` |
| POST | `/api/runs/:id/goals` | `{ title, description?, acceptance?, parent_id?, priority? }` | `Goal` |
| PATCH | `/api/runs/:id/goals/:goal_id` | `{ title?, description?, acceptance?, priority?, status?, reason? }` | `Goal` |
| GET | `/api/runs/:id/constraints` | — | `{ run_id, constraints }` |
| POST | `/api/runs/:id/constraints` | `{ kind: "allow"\|"deny", text }` | `Constraint` |
| GET | `/api/runs/:id/tool-calls` | — | `ToolCall[]` |
| GET | `/api/runs/:id/tool-calls/:call_id` | — | `ToolCall` |
| GET | `/api/runs/:id/agents/:agent_id/transcript` | — | hub transcript (subnet agent) |
| GET | `/api/runs/:id/approvals` | — | `Approval[]` (router provided by `src/subnet/http.rs`) |
| POST | `/api/runs/:id/approvals/:approval_id` | `{ approved, note? }` | `Approval` |
| GET | `/api/runs/:id/workspace` | — | `{ run_id, workspace, entries[], total }` |
| GET | `/api/runs/:id/workspace/:path` | — | `{ path, size, truncated, encoding, content }` |
| POST | `/api/sandbox/check` | — | sandbox doctor JSON (`ok`, `checks`, `network`) |
| GET | `/api/subnet/status` | — | sidecar status (running, port, cluster hash/version, agents) |
| POST | `/api/subnet/restart?force=1` | — | restart the sidecar to apply regenerated HCL (refused while autonomous runs are active unless `force=1`) |
| GET | `/api/tools` | — | agent tool catalog per role (`control`, `tools`) |
| POST | `/api/agent-hooks/pre-tool` | subagent-net hook body (bearer `LOOPHOLE_AGENT_HOOK_TOKEN`) | policy `Outcome` |
| GET | `/api/agent/tools?role=control\|tools` | bearer `LOOPHOLE_AGENT_MCP_TOKEN` | `{ role, tools }` |
| POST | `/api/agent/tool` | `{ role, name, arguments, meta }` (bearer MCP token) | MCP tool result |

Runs execute asynchronously. `CreateRunRequest` accepts `mode` (`vector` default, or
`autonomous`), `goal_mode` (`decompose` default | `operator` | `autonomous`), `allow_nix`,
`network_default` (`lab+web` default | `lab` | `web` | `none`), `tool_profile`, and budgets
(`worker_count`, `max_tool_calls`, `max_wall_secs`, `max_rounds`, `max_agents`, `token_budget`).
For autonomous runs **`0` means unlimited** for every budget (and `worker_count: 0` = unlimited
workers, bounded only by the cluster's planner `max_children` and `max_agents`); omitted budgets
come from the persisted Settings (`agent_default_*`). `max_rounds` bounds the supervisor's
`continue` re-prompts; `0` = keep re-prompting while goals/intents remain open (bounded by the
other budgets / operator cancel).

- **Vector runs** use the deterministic/LLM planner: intents (one per vector, or custom
  LLM-proposed intents) are executed by workers in parallel (`worker_count`), emitting agent
  events (`spawned`, `plan`, `inbox`, `tool_call`, `tool_result`, `fact`, `finding`,
  `pause_requested`, `resumed`, `completed`, ...).
- **Autonomous runs** (`run.kind = "autonomous"`) run on the vendored subagent-net sidecar: a
  goals agent decomposes the operator goal into a goal tree/constraints; a planner adds intents,
  spawns workers (`spawn_agent`), binds them (`intent_assign`), waits and calls `goal_prove` /
  `goal_abandon`; workers call `tools.*` handled by the workbench (sandbox_exec, workspace,
  record_fact, propose_finding, vector_run, intent_complete, get_freenet_source_path, ...).
  `RunDetail` adds `goals`, `constraints`, `tool_calls`, `approvals`, `subnet_agents` and
  `cluster`. Only oracle `vector_run` results produce `confirmed` findings; agent
  `propose_finding` creates `open` candidates (`source: "agent"`). `goal_prove` is
  server-validated (oracle-worded goals need a confirmed finding; recon goals need verified
  evidence + facts). Approvals are only requested for allowlist expansion, `direct` egress and
  scope/budget changes (allowlisted `web` + `lab` are free). Pause (`?mode=safe|quick|hard`),
  resume, cancel, steer and fork map to hub ops. The managed sidecar (`subnet dev`, SQLite
  `data/subnet/hub.db`, loopback) is started at boot; autonomous runs fail closed if it, bwrap or
  the toolbox is unavailable. See `docs/plans/autonomous-agent-runs.md`.

### Settings (budgets, LLM, defaults)

`GET /api/settings` returns resolved settings + persisted overrides; `PUT /api/settings` accepts a
flat object of keys or `{key, value}`. Secrets are masked. Budget settings accept a whole number or
`"unlimited"` (for run defaults, `"0"` also means unlimited):

| Key | Default | Meaning |
| --- | --- | --- |
| `agent_goals_token_budget` | `150000` | Goals-agent token budget in the cluster HCL (`unlimited` omits `max_tokens`) |
| `agent_planner_token_budget` | `8000000` | Planner tree token budget (workers' budgets are carved out of it) |
| `agent_worker_token_budget` | `2000000` | Worker token budget |
| `agent_planner_max_children` | `default_workers` | Planner concurrency limit (`unlimited` → `max_children = 4294967295`) |
| `agent_default_token_budget` | `9000000` | Default run token budget for new autonomous runs (`0`/`unlimited` = no cap) |
| `agent_default_max_tool_calls` | `500` | Default executed tool-call cap |
| `agent_default_max_wall_secs` | `3600` | Default wall-clock cap (pause time included) |
| `agent_default_max_rounds` | `12` | Default supervisor re-prompt cap (`unlimited` = keep re-prompting) |
| `agent_default_max_agents` | `12` | Default total agents incl. goals + planner (`unlimited` = no cap) |

When a request changes LLM or `agent_*` settings, the workbench regenerates `data/subnet/cluster.hcl`
and returns an `apply` object (`{restarted, applies, reason?, note?}`); the sidecar is restarted
automatically when no autonomous run is active. `POST /api/subnet/restart` (or `?force=1`) forces it.
`cli`: `freenet-loophole settings show`, `settings set <key> <value>`, `subnet status|restart`.

## Findings / evidence

| Method | Path | Body | Response |
| --- | --- | --- | --- |
| GET | `/api/findings?severity=&class=&status=&run_id=&vector_id=` | — | `Finding[]` |
| POST | `/api/findings` | `Finding` (manual import; id optional) | `Finding` |
| GET | `/api/findings/:id` | — | `Finding` + `{ evidence: Evidence[] }` |
| PATCH | `/api/findings/:id` | `{ status?, severity?, summary?, remediation? }` | `Finding` |
| GET | `/api/evidence` | — | `Evidence[]` |
| GET | `/api/evidence/:id` | — | `Evidence` |
| GET | `/api/evidence/:id/raw` | — | raw bytes with stored content-type |

Evidence is content-addressed (`blake3` of bytes) under `<data>/evidence/<2>/<digest>`. Each
attack records request payloads (contract key, params, state/delta hex, node), node responses,
before/after states, and the transcript of what was proven.

## Skills / reports / MCP

| Method | Path | Body | Response |
| --- | --- | --- | --- |
| GET | `/api/skills` | — | `SkillInfo[]` (no bodies) |
| GET | `/api/skills/:id` | — | `SkillInfo` with markdown `body` |
| POST | `/api/skills/reload` | — | `{ ok, count }` |
| GET | `/api/reports` | — | `ReportInfo[]` |
| POST | `/api/reports` | `{ run_id?, title?, format?: "md" \| "json" \| "csv" }` | `ReportInfo` |
| GET | `/api/reports/:id` | — | `ReportInfo` |
| GET | `/api/reports/:id/download` | — | file bytes |
| POST | `/mcp` | JSON-RPC 2.0 MCP request | JSON-RPC response |
| GET | `/mcp` | — | `{ name, version, tools: string[] }` |

MCP tools: `list_vectors`, `list_findings`, `get_finding`, `start_run`, `run_status`,
`run_vector`, `export_report`. The MCP endpoint is a minimal Streamable-HTTP JSON-RPC surface
(initialize, tools/list, tools/call) so an external agent can drive the pipeline.

## Static UI

`GET /` serves the embedded SPA (`web/index.html`, `web/style.css`, `web/app.js`). Routes are
hash-based: `#/`, `#/runs`, `#/runs/:id`, `#/testnet`, `#/contracts`, `#/vectors`,
`#/findings`, `#/evidence`, `#/graph`, `#/skills`, `#/reports`, `#/settings`.
