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
| DELETE | `/api/testnets/:id` | — | `{ ok: true, stopped: true }` |
| GET | `/api/testnets/:id/logs?node=<index>&lines=<n>` | — | `{ node, path, lines: string[], tail: string }` |
| POST | `/api/testnets/:id/smoke` | — | `{ ok, nodes: [{index, ws_url, connected, hosted: string[]}], detail }` |
| POST | `/api/testnets/:id/import` | `ImportContractRequest` | `ContractInstance` |
| GET | `/api/testnets/:id/instances` | — | `ContractInstance[]` |

Starting a testnet spawns `freenet network` processes via `freenet-test-network`: one gateway
plus `peers` regular peers, all loopback, isolated data dirs. Import connects to **every** node
over WebSocket, PUTs the contract WASM + params + initial state, then GETs it back to verify
hosting.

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
| POST | `/api/runs/:id/pause` | — | `RunActionResponse` |
| POST | `/api/runs/:id/resume` | — | `RunActionResponse` |
| POST | `/api/runs/:id/cancel` | — | `RunActionResponse` |
| POST | `/api/runs/:id/fork` | `{ goal?, vector_ids?, target_testnet_id?, target_instance_id? }` | new `Run` |
| GET | `/api/runs/:id/events?after=<agent_event_id>` | — | `AgentEvent[]` |
| GET | `/api/runs/:id/transcript` | — | `{ run, agents: [{ agent, events }] }` |
| GET | `/api/graph?run_id=` | — | `GraphView` |

Runs execute asynchronously. The planner (deterministic or OpenAI-compatible LLM) maps the goal
to intents (one per vector, or custom LLM-proposed intents); workers execute intents in
parallel (`worker_count`), emitting agent events (`spawned`, `plan`, `inbox`, `tool_call`,
`tool_result`, `fact`, `finding`, `pause_requested`, `resumed`, `completed`, ...). A run and
its agents can be paused/resumed/cancelled. The planner and workers are event-sourced; replaying
the event log reconstructs their state.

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
