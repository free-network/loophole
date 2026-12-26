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
