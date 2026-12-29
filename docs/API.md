# freenet-loophole HTTP API

Base URL: `http://127.0.0.1:8787` (default; `LOOPHOLE_ADDR` overrides).
All endpoints are JSON except SSE, evidence raw bytes, report downloads, finding Markdown/ZIP
exports and code-artifact raw files/ZIP downloads.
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
| POST | `/api/testnets` | `StartTestnetRequest` (`{name?, gateways, peers, binary?}`) | `Testnet` (status `starting`; poll until `running`/`failed`). `409` when `name` is already in use |
| GET | `/api/testnets/:id` | — | `Testnet` |
| POST | `/api/testnets/:id/stop` | — (optional/empty body) | `Testnet` — synchronous stop; node processes terminated, record kept as `stopped` (restartable) |
| POST | `/api/testnets/:id/restart` | — (optional/empty body) | `Testnet` — synchronous restart/re-provision under the same record; response is `running` |
| PATCH | `/api/testnets/:id` | `ResizeTestnetRequest` (`{gateways?, peers?}`) | `Testnet` — synchronous resize of a running testnet |
| POST | `/api/testnets/:id/resize` | same as `PATCH` | alias of `PATCH /api/testnets/:id` |
| DELETE | `/api/testnets/:id` | — | `{ ok: true, stopped: true }` — stops any live nodes and hard-deletes the testnet record |
| GET | `/api/testnets/:id/logs?node=<index>&lines=<n>` | — | `{ node, path, lines: string[], tail: string }` |
| POST | `/api/testnets/:id/smoke` | — | `{ ok, nodes: [{index, ws_url, connected, hosted: string[]}], detail }` |
| POST | `/api/testnets/:id/import` | `ImportContractRequest` | `ContractInstance` |
| GET | `/api/testnets/:id/instances` | — | `ContractInstance[]` |

A `Testnet` record carries `id`, `name`, `status` (`starting` | `running` | `stopped` | `failed`),
`gateways`, `peers`, `binary`, `run_root`, `created_at`/`started_at`/`stopped_at`, `error`, `nodes[]`,
`restart_count` (integer, default `0`) and `last_restarted_at` (RFC3339 string or `null`).

Starting a testnet spawns `freenet network` processes via `freenet-test-network`: one gateway
plus `peers` regular peers, all loopback, isolated data dirs. Import connects to **every** node
over WebSocket, PUTs the contract WASM + params + initial state, then GETs it back to verify
hosting. `gateways` is limited to 1–8 and `peers` to 0–16; a network with more than one gateway
needs at least one peer to connect the gateways (a `POST /api/testnets` request with
`gateways > 1, peers = 0` is rejected with `400`).

### Unique testnet names

Testnet names are **unique across all persisted records** (`running`, `starting`, `stopped`,
`failed`), compared trimmed and case-insensitively. `POST /api/testnets`:

- `name` is trimmed; an explicit name must be non-empty, at most **80 characters** and contain no
  control characters (`400` otherwise). A duplicate name is rejected with **`409`**:
  `{"error":"testnet name '<name>' is already in use by testnet <id>; testnet names must be unique"}`.
- An omitted or blank name gets a fresh unique auto-generated name (`lab-<6hex>` via the HTTP API;
  agent-created lab testnets use `agent-lab-<6hex>`).
- Other auto-derived names (asset imports, retests, agent-created lab testnets, auxiliary networks)
  get a `-2`, `-3`, ... suffix on collision; only explicit operator/agent-supplied names are rejected.
- Existing databases are migrated when opened: legacy names are trimmed/backfilled, duplicates are
  deduplicated deterministically (the running/starting then newest record keeps the name; the others
  become `<name>-<id suffix>`), and a case-insensitive unique index is created.

### Changing network size after creation

`PATCH /api/testnets/:id` (or `POST /api/testnets/:id/resize`) changes the size of a **running**
testnet. The vendored test network's gateway/peer topology is fixed when its node processes are
launched, so the server re-provisions the network under the same `Testnet` record:

- The testnet keeps its `id`, `name`, `binary` and `created_at`; `gateways`/`peers` change and
  `nodes`/`run_root`/`started_at` are replaced with the fresh topology (node indices restart at
  `#0`). A missing field keeps its current value.
- Before stopping the old nodes, the server GETs the current state of every imported instance
  (preferring a node recorded as hosting it). Records that no node serves fall back to the persisted
  state snapshot (`resize_state_source: "persisted"`), then to the artifact's initial state
  (`"artifact-default"`). The captured state is also persisted for later restarts.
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

### Stopping and removing a testnet

`POST /api/testnets/:id/stop` terminates every node process of a live testnet but **keeps the
record** with `status: "stopped"` (id, name, binary, topology, nodes marked dead, instance records
and latest persisted state snapshots are kept), so it can be restarted later. Before stopping, the
server snapshots the live state of every imported instance (best effort) so a later restart restores
it. Response: the updated `Testnet`. Errors: `404` unknown testnet; `409` while a resize/restart is
in flight (stop and delete hold the re-provisioning guard for their whole operation, including the
state snapshot, so a restart cannot interleave and a slow snapshot cannot race the status
transition). Stopping is not blocked by an active run, but it interrupts that run (resize/restart are
refused with `409` while a running testnet has an active run) — let it finish or cancel it first.
CLI: `freenet-loophole testnet stop <id>`; agent tool `testnet_stop {testnet_id}`.

`DELETE /api/testnets/:id` stops any live nodes and **hard-deletes** the record (CLI:
`freenet-loophole testnet remove <id>`). Imported `ContractInstance` records, persisted state
snapshots, findings, evidence and run history are kept; the testnet id can no longer be fetched or
restarted. Errors: `404` unknown testnet; `409` while a resize/restart is in flight. Deleting an
instance (`DELETE /api/instances/:id`) removes its persisted state snapshot file as well. Use
`stop` + `restart` to keep the same network identity.

### Restarting a testnet

`POST /api/testnets/:id/restart` (optional/empty JSON body) re-provisions an existing testnet
**synchronously** under the same record:

- Keeps `id`, `name`, `binary`, `created_at`, `gateways` and `peers`.
- Stops any old node processes and provisions fresh nodes (new `run_root` and WebSocket ports; node
  indices restart at `#0`).
- Re-materializes every imported instance: from the state captured from the live nodes when the
  testnet is running, or from the persisted state snapshot (falling back to the artifact default when
  no snapshot exists) when it is stopped/failed. Existing `inst_*` records keep their ids; they gain
  `restarted_at`, `restart_state_source` (`live` | `persisted` | `artifact-default`) and
  `restart_state_from_node` (when live) plus refreshed
  `per_node`/`hosted_nodes`/`imported_nodes` metadata.
- Increments `restart_count`, sets `last_restarted_at`, and emits `instance` `rematerialized` events.
- Emits SSE `testnet` actions `restarting` (`{testnet, instances: <count>, automatic}`) and
  `restarted` (`{testnet, instances: [summary], all_instances_hosted, automatic}`); the existing
  `running`/`failed` events still occur while the fresh nodes come up. `automatic: true` marks a
  restore performed by boot auto-restore or by `serve --testnet` ensuring `primary`.
- The `restarting` event is replayed to clients that connect while the restart is still in flight
  (for example during boot auto-restore, whose `restarting` event is emitted before the HTTP
  server starts listening), so the UI keeps its in-progress state and suppresses the generic
  `running` toast until `restarted` arrives.
- Runs, findings and evidence are untouched.

A **stopped or failed** testnet can always be restarted (snapshot/artifact defaults are used). A
**running** testnet can be restarted when no active run targets it. Response `200` is the updated
`Testnet` (already `running`). CLI: `freenet-loophole testnet restart <id>`; agent tool
`testnet_restart {testnet_id}` (lab limits apply: restarting a stopped/failed lab testnet consumes
one of the 3 running/starting slots).

| Status | Meaning |
| --- | --- |
| `200` | Restarted and already `running`; response body is the updated `Testnet` |
| `400` | Persisted topology is invalid (gateways/peers out of range, or multiple gateways with no peer) |
| `404` | Unknown testnet |
| `409` | Testnet is still `starting`, is already being re-provisioned (resize/restart in flight), or a running testnet has an active run targeting it |
| `500` | The fresh network could not be provisioned; the record is marked `failed` |

### Persistence and automatic restore

Testnet records persist in SQLite across workbench restarts. Imported-instance **state snapshots**
are persisted on disk whenever the server captures state — on graceful workbench shutdown, `stop`,
`resize`, `restart`, `import` and `manual_update` — and each instance records `persisted_state_at`,
`persisted_state_hash` and `persisted_state_len` in its metadata. On workbench boot:

When snapshotting live nodes, the first alive replica that answers is authoritative, except when
it disagrees with the persisted snapshot and another live replica matches the persisted snapshot:
that is the expected state after `manual_update` applied an update to one node, so the persisted
snapshot wins and is re-materialized onto every node at the next resize/restart. When no live
replica matches the persisted snapshot (an external state change), the live replica wins.

- Testnets whose persisted status is `running` or `starting` are re-provisioned automatically with
  the same `id`/`name`/configuration (same `gateways`/`peers`/`binary`; fresh nodes, `run_root` and
  ports). Instances are re-materialized from the persisted snapshots (fallback artifact default),
  `restart_count`/`last_restarted_at` are updated, and the `testnet` SSE `restarting`/`restarted`
  events carry `automatic: true`. Records are marked `starting` synchronously so the API/UI see the
  restore in progress; provisioning continues in the background.
- `stopped` and `failed` testnets stay `stopped`/`failed` (their node `alive` flags are corrected to
  reflect that no process is live); restart them explicitly to bring them back.
- Graceful shutdown (SIGINT/SIGTERM) snapshots live testnets' instance state before the node
  processes stop and leaves their statuses as `running`, so the next boot restores them under the
  same ids/names. The snapshot pass is bounded by `LOOPHOLE_TESTNET_TIMEOUT` + 30 s and long-lived
  SSE streams are closed before draining, so open UI tabs do not block exit; if the bound is hit,
  the last persisted snapshots remain the restore source. After a hard crash, the last persisted
  snapshots are the restore source.
- `serve --testnet` ensures a **running** testnet named `primary` exists: it reuses a live persisted
  `primary`, restarts an existing persisted stopped/failed/stale `primary` under the same id/name
  (preserving instances and state; `--gateways`/`--peers` apply only when creating a fresh one), or
  creates a new `primary` when none exists. Because names are unique, no duplicate `primary` is
  created.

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
| GET | `/api/vectors` | — | `VectorView[]` (built-in catalog **+ custom vectors** with `custom: true`, `language`, `timeout_secs`, `script_file`, `script_len`, `script_sha256`, `resources`, `created_by/at`, `updated_at`; plus proven/findings/runs counts) |
| GET | `/api/vectors/:id` | — | `VectorView` (custom vectors resolve by id or finding code) |
| POST | `/api/vectors/:id/run` | `AttackRequest` | `RunDetail` + `{finding, result}`; creates a single-intent run, executes it, and returns when done (works for custom vectors) |
| GET | `/api/vectors/:id/runs` | — | `Run[]` |

`AttackRequest.testnet_id` defaults to the first running testnet. `instance_id` selects an
existing imported instance; when omitted the vector creates a fresh instance of the matching
preset (real WASM) with lab parameters as needed, imports it on all nodes, attacks it, and
records evidence. `params` is a vector-specific options object.

**Custom vectors** are agent-authored scripted oracles created through MCP
(`vector_create`/`vector_update`/`vector_get`/`vector_delete`/`vector_validate`/
`vector_resource_write`); they are stored under `<data>/vectors/<id>/` (`attack.py|attack.js|attack.sh`
+ resources). Running one executes the script in a fresh bubblewrap sandbox with
`network=lab` only: the vector directory is mounted read-only at `/vector`, the run workspace is a
**fresh, empty `/workspace`** (only `/workspace/testnet.json` with the lab nodes/instances is
pre-populated; files from other `sandbox_exec` calls are NOT present), `WS_API_PORT` points at
the gateway relay, and `fdev-lab`/`fdev-node <i>`/`python3`/`node`/`jq`/`socat` are available.
Bundle every fixture the oracle loads — **especially the target contract WASM** — with
`vector_resource_write` so it appears at `/vector/<name>` (or fetch it from the asset/chunk
contract inside the script); `vector_validate` (and `vector_create`/`vector_update` replies)
return non-blocking `warnings` for `/workspace/...` paths and `.wasm` files that are not bundled.

The script must exit 0 after writing the verdict JSON (`{proven: bool, title, summary,
root_cause, exploit_steps, observations:[str], remediation, target, severity?, confidence?,
facts:[str], evidence:[{kind,label,text|bytes_base64}], details, aborted?: bool|str, error?: str}`)
to `$LOOPHOLE_RESULT_PATH` (`/workspace/vector-result.json`); stdout/stderr are kept as
execution-log evidence. Only `proven=true` creates a confirmed finding (`code` = the vector's
code). The parser is deliberately forgiving where it can be so a good finding is not buried by a
cosmetic script slip: `observations`/`facts`/`exploit_steps` accept a string or object (coerced
to strings with visible `verdict note:` observations), an invalid `severity`/`confidence` falls
back to the default, malformed evidence items are skipped with a note, unknown evidence kinds
are stored as `note`, and oversized evidence/details are truncated; only invalid JSON, a
non-object verdict, or a missing/non-boolean `proven` are hard errors. **An oracle that could
not run must say so:** set `"aborted": true` (plus `"error"`/summary) when the script cannot
reach a verdict (missing WASM/resource, stopped target testnet, fdev/relay failure, exception);
legacy `"oracle aborted: …"`/traceback verdicts are also detected. Such a verdict makes the
oracle run **fail** with that reason and `vector_run`/`POST /api/vectors/:id/run` return an
**error** — it is never recorded as a quiet `proven=false` (a legitimate negative result stays
`proven=false` with observations of what ran and why it failed). The run's pinned target testnet
must be `running` for `vector_run`; a stopped one is an infrastructure blocker (see
**Retargeting a run's testnet**). `vector_get` returns the full result protocol.
Deleting a custom vector is refused while findings reference it. Built-in catalog vectors stay
read-only.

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
| POST | `/api/runs/:id/tokens` | `{ tokens }` — positive integer, a millions string like `"5m"`, or `amount` | token-grant result: `{ run_id, added, previous_token_budget, token_budget, tokens_used, budget_remaining, agent_grant, resumed_agents, resumed_agent_count, deferred_agents, deferred_agent_count, pending_grant, resumed, revive_note, frozen_before, frozen, stays_frozen, paused, agents_upgraded, status, warnings, message }` |
| POST | `/api/runs/:id/wall` | `{ seconds }` — positive integer, a duration string like `"1h"`, `"90m"`, `"1h30m"`, `"2d"`, or `hours` (positive number) | wall-extension result: `{ ok, run_id, added_secs, previous_max_wall_secs, max_wall_secs, elapsed_secs, wall_remaining_secs, resumed, revive_note, frozen_before, frozen, stays_frozen, paused, closed_intents, agents_upgraded, status, warnings, message }` |
| POST | `/api/runs/:id/upgrade` | `{}` (no required body; active runs only) | agent-upgrade result: `{ ok, run_id, cluster_version, upgraded:[{old_root, new_root, role, old_agents, new_agents, count, warnings}], skipped:[{root, role, reason}], mapping:{old:new}, changed_rows, message }` |
| POST | `/api/runs/:id/retarget` | `{ testnet_id }` — must be a `running` lab testnet; active runs only (`queued`/`planning`/`running`/`paused`) | retarget result: `{ ok, run_id, target_testnet_id, previous_target_testnet_id, cleared_instance_id, message }` |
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
| GET | `/api/tools` | — | agent tool catalog per role (`control`, `tools`), including `_display` in every schema |
| POST | `/api/agent-hooks/pre-tool` | subagent-net hook body (bearer `LOOPHOLE_AGENT_HOOK_TOKEN`) | policy `Outcome` |
| GET | `/api/agent/tools?role=control\|tools` | bearer `LOOPHOLE_AGENT_MCP_TOKEN` | `{ role, tools }` |
| POST | `/api/agent/tool` | `{ role, name, arguments, meta }` (bearer MCP token) | MCP tool result |

**Run fields for frozen runs.** Every `Run` (`GET /api/runs`, `GET /api/runs/:id`) carries
`frozen` (boolean, default `false`), `freeze_reason` (string or `null`) and `frozen_at` (RFC3339
string or `null`); `run_context.run` (`control.run_context` / `tools.run_context`) includes the
same `frozen`/`freeze_reason`/`frozen_at` fields so agents can see why they are paused. On a
frozen run, `POST /api/runs/:id/resume` clears the operator pause (`status` back to `running` when
it was `paused`): if a limit is still overrun it returns `resume requested; run remains frozen
until its budget/wall is green (<fresh reason>)` (the reason is computed from current usage and
wall time, not the stored `freeze_reason`) and no agents resume; if the limits are green (e.g. a
grant was applied while paused) it returns `resume requested; frozen run unfreezes and resumes the
frozen agents automatically` and the supervisor unfreezes/resumes the same agents. Non-frozen
runs keep the `resumed` message. See **Frozen runs on token/wall exhaustion** below.

### Frozen runs on token/wall exhaustion

When an autonomous run exceeds a **run-level** token or wall-clock limit (`elapsed >
max_wall_secs`; exactly at the cap is **not** an overrun) — or its leading goals/planner agent
fails on its own token budget — the supervisor **freezes** the run instead of cancelling or
failing the agent tree:

- `Run.frozen` becomes `true`, `freeze_reason` is set (e.g. `token budget exhausted (120 > 50)`,
  `wall-clock budget exhausted (2s > 1s)`, a leading-agent failure such as `planner agent <id>
  failed on token budget: …`, or multiple reasons joined with `; `), and `frozen_at` records when
  the freeze started.
- Every live agent of the run is paused with hub pause mode `quick` (in-flight work may finish,
  then stops) — agents are **not cancelled** and keep their state/transcript. `run.status` stays
  active (`planning`/`running`, or `paused` if the operator also paused the run), `error` and
  `finished_at` stay `null`, intents stay open, and the same planner/subagents remain attached.
- A token/wall overrun does **not** send a wrap-up message, fail the run or cancel the tree; only
  token/wall/budget overruns freeze. A **hard** root failure (the current goals/planner agent
  failing for a non-token reason or being cancelled) or sidecar death still fails the run.
  `max_rounds` exhaustion still sends wrap-up and fails the run (`limit exhausted: max rounds
  reached …`), and a `max_rounds` wrap-up already in its grace window **finishes** (it is not
  converted into a freeze) if a budget overrun starts meanwhile. A non-root worker/reverse/goals
  agent that fails only on its own token budget does not freeze the run — a token grant tops it
  up and resumes it in place (see **Token grants**).
- The supervisor re-evaluates the overruns and queued grants on every poll. Once **every**
  overrun is cleared (all token overruns and the wall clock), it resumes the paused agents
  (workers/goals before the planner) and clears `frozen`/`freeze_reason`/`frozen_at` — when the
  run is not operator-paused, no fresh planner and no manual Resume is needed. If one limit is
  still overrun after a grant (e.g. tokens raised while the wall clock is still exhausted), the
  run stays frozen with the updated reason and the grant response contains a warning.
- **Operator pause while frozen:** `POST /api/runs/:id/pause` sets `status: "paused"`; the frozen
  state stays set. Grants while paused raise budgets and top up token-limited agents, but **no
  agents resume** and the run does not unfreeze until the operator calls `POST
  /api/runs/:id/resume` (and every limit is green). Token-limited failed agents topped up while
  paused are listed in `deferred_agents`/`deferred_agent_count` (excluded from
  `resumed_agents`); the supervisor resumes them automatically once the operator resumes the run
  and the freeze unfreezes. The grant response carries `stays_frozen: true` and `paused: true`
  and a warning (`the run is paused; Resume it to unfreeze and resume the frozen agents`), and
  the message says `the run is paused — Resume it to unfreeze and resume the frozen agents`.
  After a grant on a paused+frozen run the stored `freeze_reason` is refreshed to the remaining
  overrun(s) the supervisor would report when resumed, or `overruns cleared — waiting for
  operator Resume` when every limit is green, so the banner/modals never show a stale reason
  (`frozen` stays set until Resume).
  While a limit is still overrun, `resume` clears the operator pause (`status` back to
  `running`) and returns `resume requested; run remains frozen until its budget/wall is green
  (<fresh reason>)` (still frozen; no agents resume). Once a grant has cleared every overrun,
  `resume` returns `resume requested; frozen run unfreezes and resumes the frozen agents
  automatically` and the same agents resume.
- **Current-tree scoping:** only the run's **current** agent tree participates: the current
  planner root (live planner, else the terminal planner root adopted while frozen), or the goals
  root when there is no planner tree, plus that root's non-superseded descendants. Token/wall
  grants, wall-grant warnings, leading-agent token pressure, and the supervisor's tree
  pause/resume operate on that tree; historical cancelled/superseded planners and dead-tree
  agents from legacy revives are ignored (a legacy revive dead tree cannot block or be
  resurrected by a grant). Outdated failed current roots of frozen runs (goals or planner) are
  upgraded before top-up/resume — on grants, on restart recovery, via
  `POST /api/runs/:id/upgrade`, and on `resume` of a run with no live supervisor — so a frozen
  run after a prompt/tool/budget change can recover on grant.
- **Recovery:** `frozen`/`freeze_reason`/`frozen_at` persist in SQLite. On workbench restart the
  supervisor reattaches to the run, adopts a terminal non-superseded planner/goals root when
  frozen (any terminal current root, not only a token-budget failure), keeps the tree paused, and
  re-evaluates the overrun; the frozen tree unfreezes and resumes automatically when a grant
  clears it. A frozen run with no adoptable goals/planner root (the agent tree is gone) fails
  with `frozen run has no goals/planner agent root to adopt (the agent tree is gone); start a
  fresh run or fork` instead of spawning a fresh tree. Terminal transitions
  (`completed`/`failed`/`cancelled`) always clear the frozen fields.
- **Legacy failed runs:** runs that already failed on token/wall before the freeze behavior existed
  (persisted `status: "failed"` with a token/wall error) are still revived by a grant with a
  **fresh planner** — see the token/wall sections below. Frozen active runs are different:
  `resumed` is `false` for them (the grant response reports `frozen_before`), and the same agents
  resume automatically once every overrun is cleared (unless the run is operator-paused, in which
  case grants top up only and `resume` unfreezes them once the limits are green).

**SSE and agent events for freeze state:**

- When a freeze starts or its reason changes, the supervisor emits `kind: "run"` SSE
  `{action:"frozen", run_id, reason, frozen_at, testnet_id, token_budget, max_wall_secs}` plus a
  `kind: "agent_event"` note on the primary agent: `run frozen: <reason>; agents paused (not
  cancelled) — add tokens or extend the wall clock to resume automatically`.
- When the overrun clears and the tree resumes, it emits
  `{action:"unfrozen", run_id, reason}` (the cleared reason) plus a note
  `run unfrozen: budget/wall condition cleared; agents resumed automatically`.
- Normal full-`Run` update events are still emitted around these transitions, as are the
  `run` action events `tokens_added`/`wall_extended` from grants. The freeze/unfreeze action
  events are emitted in addition to those, not as replacements.

**Token grants ("Add tokens to this run")** — `POST /api/runs/:id/tokens {tokens}` (UI: the
**Add tokens** button on a run, presets +5M / +10M / +15M or a custom amount in millions; single
grant limit 1,000,000,000 tokens):
- A capped `run.token_budget` grows by `tokens` from `max(token_budget, tokens_used)` (saturating
  at `u32::MAX`): an active run keeps its unused headroom plus the grant, and a run that overshot
  its old cap when it failed or froze gets the full grant as new headroom from what it already
  used.
  An unlimited budget (`0` = no run-level cap) stays unlimited and the grant is carried by the
  agent tree instead.
- **Outdated current trees are upgraded first:** if the run's current tree contains agents whose
  type/tools version is older than the running cluster (e.g. after a prompt/tool change while the
  run stayed active, or a terminal failed goals/planner root of a frozen run), the grant first
  upgrades the current tree(s) via the hub's `upgrade` (history copied, ids remapped; see **Agent
  upgrades** below) and then applies the top-up/resume to the upgraded agents; the response
  reports `agents_upgraded` and the message notes how many agents moved. Historic/superseded
  trees are excluded (see **Current-tree scoping** above).
- **Active or frozen autonomous run** (`resumed: false`, `frozen_before` reports whether it was
  frozen): only the current tree is topped up (see **Current-tree scoping**). The live planner's
  `max_tokens` is topped up in place via the hub's `POST /v1/agents/:id/budget` (`add_budget`;
  recorded as a `BudgetAdded` event, so it survives reloads). In bounded worker-budget mode
  (`worker_budget_unbounded: false`) workers spawned afterwards carve their budgets from the
  planner's larger remaining budget; in the default unbounded mode they reserve nothing from the
  tree and are limited by the run token budget and any per-type caps. The supervisor keeps the
  planner tree aligned to the run token budget. If a token grant was queued while no planner
  existed, the supervisor applies it to the next planner spawned. If the run is **frozen** on
  token exhaustion and **not** operator-paused, the supervisor unfreezes and resumes the same
  paused agents automatically once this overrun (and any wall-clock overrun) is clear — no fresh
  planner and no manual Resume. If the wall clock is still overrun the run stays frozen
  (`stays_frozen: true`), the warning is `the wall-clock budget is also exhausted (Xs / Ys);
  extend the wall clock to unfreeze the run`, and the message ends `frozen run stays frozen until
  the wall clock is extended`. If the run is operator-paused, the budget and agents are topped up
  but nothing resumes: `paused: true` and `stays_frozen: true`, warning `the run is paused;
  Resume it to unfreeze and resume the frozen agents`, and message `; the run is paused — Resume
  it to unfreeze and resume the frozen agents` (plus the wall stays-frozen clause when the wall
  is still over). For an **active** (not yet frozen) run that is also over the wall clock, the
  warning is `the wall-clock budget is also exhausted (Xs / Ys); the run will freeze unless the
  wall clock is extended` (no `stays_frozen`). If the planner already failed for a **non-token**
  reason, the request waits briefly for the run to fail; it is revived (as a legacy failed run,
  below) only if that failure is token-budget-related — otherwise `warnings` reports the failure
  and nothing is resumed.
- **Token-limited agents are resumed — or deferred while paused:** on an active or frozen
  autonomous run, every **current-tree** agent — goals, planner, worker or reverse — whose failure
  is a token-budget exhaustion (phase `failed`, error containing `token budget`/`budget
  exhausted`) is topped up by `tokens`; its conversation/state is kept. A leading goals/planner
  agent that exhausted its own token budget is what froze the tree; it is upgraded first if
  outdated, then the grant tops it up and resumes it in place (it appears in `resumed_agents`)
  and the supervisor unfreezes/resumes the rest of the tree. When the run is **not** paused, each
  such agent is resumed in place via `add_budget` + `resume` and listed in `resumed_agents`
  (`agent_id`, `role`, `budget_before`, `budget_after`, `error_before`) with
  `resumed_agent_count`; the message contains `resumed N token-limited agent(s) (roles)`. When
  the run is **operator-paused**, agents are topped up but **not resumed**: they are listed in
  `deferred_agents` (same fields) with `deferred_agent_count` (excluded from `resumed_agents`),
  the message says `topped up N token-limited agent(s) (roles) — resume deferred while paused`
  (and, for a non-frozen paused run, ends `the run is paused — Resume it to continue the
  topped-up agents`), `warnings` contains `the run is paused; N token-limited agent(s) (roles)
  were topped up and will resume when the run is resumed`, and the supervisor resumes them
  automatically after operator Resume and freeze unfreeze. Each agent gets the same `tokens`
  amount as the planner top-up. A grant **smaller than the leading agent's overshoot** leaves it
  out of tokens: it is topped up but not resumed (resuming would re-fail immediately), a warning
  says `the grant is smaller than the <role> agent's token overshoot; it was topped up by … but
  is still out of tokens — add more tokens to resume it`, the run stays frozen
  (`stays_frozen: true`) and the message says `frozen run stays frozen because the leading
  agent's token budget is still exhausted — add more tokens`. The same applies when the failed
  root was outdated and could not be upgraded. The run-level `token_budget` remains the hard cap
  (in bounded
  mode the planner's existing child reservations are not recomputed). Agents that failed for
  another reason are left alone (a current planner that failed for a non-token reason means the
  run is dying, so other agents are not resurrected). Outdated failed agents whose tree could not
  be upgraded are skipped with a warning. A legacy failed run (`was_failed`) still resumes with a
  fresh planner tree and does **not** resume agents of the dead tree.
- **Legacy failed run**: only when its `error`/`summary` mentions a token budget (e.g. `token
  budget exhausted`, `token budget exhausted (N used or reserved for children)`). (A run that
  failed on its wall clock is resumed by the wall-clock extension below instead.) Note this is
  the **old** failure path for runs that already failed before freeze behavior existed; an
  active frozen run is unfrozen in place by the bullet above and reports `resumed: false`. It is
  reset to
  `running` (error/finished_at cleared, summary notes the grant) and a **fresh planner** is spawned
  with `8M + tokens` (the HCL default plus the grant, applied through `run.token_grant_pending`,
  which the supervisor consumes); existing goals, facts, findings, assets and workspace are kept.
  Intents left `pending`/`running` by the cancelled attempt are closed on resume (`skipped`/
  `failed`, reason `interrupted: run resumed by operator token grant … re-plan if still needed`)
  — their workers are gone — so the fresh planner starts from a clean plan and the supervisor
  does not keep re-prompting for stale open intents. A token grant does **not** revive failed
  vector runs, completed/cancelled runs, or runs that failed on a non-token limit (wall clock,
  max rounds, etc.) — the endpoint returns `400` with the reason. When the wall-clock budget is
  also exhausted a warning is returned: use **Extend wall clock** (`POST /api/runs/:id/wall`, see
  below) rather than tokens to give the resumed run more time. The response has `resumed: true`.
  (There is no tool-call or
  subagent-spawn cap; legacy `max_tool_calls`/`max_agents` values on old runs are ignored.)
- `agent_grant` reports the directly topped-up agent (`agent_id`, `role`, `budget_before`,
  `budget_after`, `unlimited`); `resumed_agents` lists the token-limited agents resumed in
  place (see above); `deferred_agents`/`deferred_agent_count` list the token-limited agents
  topped up while the run was operator-paused (not resumed yet); `pending_grant` is the amount
  queued for the next planner; `frozen_before` is whether the run was frozen when the grant
  arrived; `frozen` is the run's frozen state immediately after the budget update (the
  supervisor clears it on its next poll once every overrun is clear and the run is not paused —
  `message` and `warnings` say whether the frozen run resumes automatically or stays frozen);
  `stays_frozen` is `true` when the run was/remains frozen and will **not** auto-unfreeze yet
  because the other limit is still exhausted, the run is operator-paused (either `status` is
  `paused` or the pause control flag is already set while `subnet::pause` is still pausing the
  tree), or the leading agent is still out of tokens after the grant (grant smaller than its
  overshoot, or an outdated root that could not be upgraded). Read this field, not the presence
  of warnings, to decide; `paused` is `true` when the run is paused (DB status or in-progress
  pause flag) when the response is built. `resumed` is `true` only for a **legacy failed run** revived with a
  fresh planner; it is `false` for an active or frozen run (the same agents resume automatically
  once not paused and the limits are green). The response also emits a `run` SSE event with
  `action: "tokens_added"` (shown in the event feed as **Tokens added**), carrying the same
  `frozen_before`/`frozen`/`stays_frozen`/`paused`, `deferred_agents`/`deferred_agent_count` and
  `warnings`; the supervisor then emits `unfrozen` when the tree resumes. An active vector run
  only gets its run-level budget raised (no agent tree).

**Wall-clock extensions ("Extend wall clock")** — `POST /api/runs/:id/wall {seconds}` (UI: the
**Extend wall clock** button in the run error banner when a run failed with `wall-clock budget
exhausted (Ns > Ms)` and in the run header; presets +1h / +2h / +4h or a custom number of hours;
single extension limit 7 days = 604,800 s; total wall budget capped at 366 days):
- The new cap is `max(max_wall_secs, elapsed) + added`, where `elapsed` is measured at request
  time from `run.started_at` (the original start is kept; it is not reset on resume). A run that
  already overran its old cap therefore gets the **full** extension as new headroom from now
  (e.g. 28,800 s cap, 38,175 s elapsed, +1h → 41,775 s), exactly like "+N tokens" starting from
  `max(cap, used)`. The response reports `added_secs`, `previous_max_wall_secs`, `max_wall_secs`,
  `elapsed_secs`, `wall_remaining_secs` and the current `status`. The wall overrun boundary is
  strictly `elapsed > max_wall_secs` everywhere: exactly at the cap is **not** an overrun and
  grant warnings do not fire at equality.
- **Legacy failed run**: only when its `error`/`summary` mentions the wall clock (`wall-clock
  budget exhausted`, `wall clock …`), and only autonomous runs. It is reset to `running` (error
  and `finished_at` cleared; summary notes the extension and prior error) and resumed with a
  **fresh planner** (old agents were cancelled); stale open intents (`pending`/`running`) are closed
  (`skipped`/`failed`, reason `interrupted: run resumed by operator wall-clock extension (+…) …
  re-plan if still needed`) so the fresh planner starts from a clean plan. Existing goals, facts,
  findings, assets and workspace are kept. The response has `resumed: true`.
- **Active or frozen run** (queued/planning/running/paused; `resumed: false`, `frozen_before`
  reports whether it was frozen): only the current tree is considered (see **Current-tree
  scoping** above); the budget is raised in place. If the run was **frozen** on the wall clock
  and not operator-paused, the supervisor unfreezes and resumes the same paused agents
  automatically once the wall overrun (and any token overrun) is clear — no fresh planner and no
  manual Resume. If the token budget (or the current leading agent's token budget) is still
  exhausted the run stays frozen (`stays_frozen: true`), the warning is `the token budget is also
  exhausted (U > B); add tokens to unfreeze the run` (or `the leading agent's token budget is
  still exhausted: …; add tokens to unfreeze the run`), and the message ends `frozen run stays
  frozen until the token budget is addressed`. For an **active** (not yet frozen) run that is
  over the token budget, the warning is `the token budget is also exhausted (U > B); the run will
  freeze unless tokens are added` (no `stays_frozen`). Grants while the run is operator-paused
  raise the budget but do not unfreeze or resume agents: `paused: true` and `stays_frozen: true`,
  warning `the run is paused; Resume it to unfreeze and resume the frozen agents`, and message
  `; the run is paused — Resume it to unfreeze and resume the frozen agents` (or, for a
  non-frozen paused run, `; the run is paused — Resume it to continue`). If the run's current
  tree contains outdated agents (the cluster changed while the run was active, or a terminal
  failed goals/planner root of a frozen run), the grant first upgrades the current tree(s) via
  the hub's `upgrade` (history copied, ids remapped; see **Agent upgrades** below); the response
  reports `agents_upgraded` and the message notes how many agents moved. If the run fails
  concurrently with the request and the failure is the wall clock, it is revived as a legacy
  failed run above.
- Rejections (`400` with the reason): invalid/zero/over-limit amounts; completed or cancelled
  runs; failures for a non-wall-clock reason (e.g. token budget); a failed vector run; a run with
  an unlimited wall budget (`max_wall_secs == 0`).
- Emits a `run` SSE event `{action: "wall_extended", run_id, added_secs,
  previous_max_wall_secs, max_wall_secs, elapsed_secs, wall_remaining_secs, resumed,
  frozen_before, frozen, stays_frozen, paused, closed_intents, agents_upgraded, warnings}` (event
  feed: **Wall clock extended**); the supervisor emits `unfrozen` when the frozen tree resumes.
  The run header's wall entry shows elapsed/max wall, and the error banner for a legacy
  wall-clock failure carries the **Extend wall clock** button itself.

**Agent upgrades ("Upgrade agents")** — `POST /api/runs/:id/upgrade {}`. subagent-net never
resumes or places an agent whose type (prompt/budget) or MCP tool set differs from the cluster
running now: such an agent is listed `outdated` on the hub and stays unplaced until it is
upgraded. The hub's `POST /v1/agents/{id}/upgrade {tree:true}` copies the **root** agent's and
its descendants' event history into new agents built from the current cluster (new ids; budgets,
tenant and parent links kept), marks the old agents superseded/cancelled, and returns the new
root id — the hub only upgrades roots; children move with the tree.
- **When the workbench upgrades:** automatically when an outdated **current** tree must keep
  running — on workbench restart recovery (`resume_active_runs` upgrades live outdated trees
  before reattaching the supervisor, instead of leaving agents no node can place), on token
  grants for active/frozen runs (before top-ups/resumes, including a terminal failed
  goals/planner root of a frozen run), on wall grants for active/frozen runs, and when resuming a
  run that has no live supervisor (e.g. a run paused across a restart). A paused run whose supervisor is still
  attached is upgraded through the operator action; the supervisor adopts the upgraded planner on
  its next refresh. The operator **Upgrade agents** button (`POST /api/runs/:id/upgrade`) is the
  manual fallback for a hot cluster change; it is available on active runs (`queued`/`planning`/
  `running`/`paused`) whose current tree has outdated agents.
- **What is upgraded:** only the run's **current** trees — its planner tree
  (`run.subnet_planner_id`, the latest live planner root, or while frozen the terminal planner
  root the supervisor adopted) and a live `goals` root (or, when there is no planner tree and the
  run is frozen, the current terminal goals root). Old planners/workers from earlier attempts are
  history and are not upgraded. A tree whose root is `cancelled` cannot be revived by an upgrade
  (the copied log ends cancelled): legacy failed runs therefore still resume with a **fresh
  planner** as before, and the old outdated agents stay as history. The supervisor adopts the
  upgraded planner/goals root on its next refresh, so an active (or paused/frozen) run keeps
  being driven after an external upgrade.
- **After the upgrade** the workbench remaps every row that referenced the old agent ids to the
  new ones: `run.subnet_planner_id`, intents (`agent_id`/`assigned_agent_id`), tool calls, facts,
  approvals, agent/subnet events (agent id columns + message/JSON payloads), code artifacts/
  versions, retests and other JSON `data` columns — an exact textual replace of the old UUIDs,
  mirroring how the hub remaps the copied event log. The old agents' `subnet_agents` mirror rows
  **stay as history** with their own names; a copy row is added for each new agent with a fresh
  name, the remapped parent link and a current-cluster usage snapshot (`outdated:false`,
  `superseded_by:null`), keeping the old report and transcript cursor. `mapping` in the response
  gives the full old→new map; `changed_rows` is the number of rows rewritten/added. The old hub
  agents remain as superseded history and are updated by the supervisor with
  `usage_json.superseded_by` set to the new root.
- **Response/event:** `upgraded[]` has one entry per moved tree (`old_root`, `new_root`, `role`,
  `old_agents`, `new_agents`, `count`, `warnings`); `skipped[]` lists outdated trees that could
  not be moved (e.g. cancelled root) with a reason; `cluster_version` is the hub's current
  cluster version; `message` summarises the move (or `all agents already run the current cluster
  version; nothing to upgrade`). Emits a `run` SSE event `{action:"agents_upgraded", run_id,
  upgraded, mapping, cluster_version, changed_rows}` and records a `note` agent event under each
  new root. Rejections: `400` for terminal runs (`run … has finished … resuming a failed run
  starts a fresh planner`) and non-autonomous runs; `404` unknown run. A token grant's
  `agents_upgraded` field carries the same `upgraded[]` entries when it upgraded first.

**Agent display names.** Every mirrored agent — `subnet_agents[]` in `RunDetail` /
`GET /api/runs/:id` — carries a `name` assigned once when it is first mirrored (`Planner`,
`Planner 2`, `Planner 3`, … for later planning attempts/resumes/upgrades; `Goals`, `Goals 2`, …;
always-numbered `Worker 1`, `Worker 2`, …, `Reverse 1`, …, `Retester 1`, …, `Agent 1`, …).
Names are unique within a run, never reused, and stable across workbench restarts (rows created
before names existed are backfilled in creation order when the DB opens). An upgrade keeps the
old agents' names on their history rows and gives the new copies the next names, so
`Planner 3 cancelled superseded by Planner 4` is readable; a role guessed wrong on first
registration (an unmirrored reverse agent registered as a worker) corrects its auto name. The
UI shows these names in the run's transcript sessions sidebar, agent tree, facts/approvals and
the steer target picker.

**Retargeting a run's testnet ("re-pin")** — `POST /api/runs/:id/retarget {testnet_id}`. Testnet
persistence now covers the common case: persisted running lab testnets are re-provisioned
automatically on workbench boot under the same ids/names, and `serve --testnet` reuses/restarts the
existing `primary` instead of creating a new one (see **Persistence and automatic restore**).
Re-pinning is still the recovery path when the pinned testnet is explicitly stopped/removed, failed
to restore, was replaced under a different id, or when you deliberately move an active run to
another running lab testnet — otherwise the run can no longer run vectors or sandbox relays
(`target testnet … is not running`). Re-pinning an active (`queued`/`planning`/`running`/`paused`)
run makes its sandbox relay,
`/workspace/testnet.json` and `vector_run` use the chosen running testnet. Contracts/instances
deployed only on the old testnet are **not** moved — re-provision target assets/instances on the
new testnet (`asset_import`) before running vectors; a `target_instance_id` that belongs to
another testnet is cleared. Emits a `run` SSE event `{action:"retargeted",
previous_target_testnet_id, target_testnet_id, cleared_instance_id}` and records a `note` agent
event under the planner ("run target testnet re-pinned by the operator: …"). Rejections: `400`
for unknown or non-running testnets, empty `testnet_id`, and terminal runs (`run … has finished …
only active runs can be re-targeted`); `404` unknown run.

Runs execute asynchronously. `CreateRunRequest` accepts `mode` (`vector` default, or
`autonomous`; the UI defaults to `autonomous` when an LLM is configured), `goal_mode`
(`decompose` default | `operator` | `autonomous`), `allow_nix`,
`network_default` (`lab+web` default | `lab` | `web` | `none`), `tool_profile`, optional
`asset_ids` (contract-asset scope; must be registered assets; filters `run_context.assets` and the
planner context to those assets — an unscoped run sees the whole catalog), and budgets
(`token_budget`, `max_wall_secs`, `max_rounds`; `worker_count` applies to **vector** runs only),
and `worker_budget_unbounded` (boolean, default `true` = disable worker budget bounding; `false`
= bounded inheritance; see **Worker budgets** below).
`allow_nix: true` is rejected with a clear error when the server disables agent nix
(`LOOPHOLE_ALLOW_AGENT_NIX=0`; the Docker image default: no Nix daemon/store DB and no `/proc` in
normal sandboxes). `GET /api/health` reports `agent_nix_enabled`.
**Autonomous runs have no subagent-spawn limit and no tool-call limit**: `max_tool_calls`,
`max_agents` and `worker_count` are accepted for backward compatibility but ignored (stored as
`0`), the generated cluster's planner `max_children` is unlimited (`4294967295`), and new runs get
`max_tool_calls = max_agents = worker_count = 0`. For autonomous runs **`0` means unlimited** for
the remaining budgets; omitted budgets come from the persisted Settings (`agent_default_*`).
The supervisor aligns the finite planner tree budget to the run token budget at planner spawn /
reattach. By default workers and reverse agents are **unbounded** (each gets its per-type cap
from Settings, unlimited by default, reserves nothing from the planner tree, and may use up to
all tokens available to the run); set `worker_budget_unbounded: false` to restore the bounded
half-of-remaining-tree rule (see **Worker budgets** below). The field is returned on every run
(`Run`, `GET /api/runs/:id`); forks copy it from the source run.
`max_rounds` bounds the supervisor's `continue` re-prompts; `0` = keep re-prompting while
goals/intents remain open (bounded by wall-clock/token budgets or operator cancel). Exhausting
`max_rounds` still sends a wrap-up and fails the run (`limit exhausted: max rounds reached …`);
token/wall/budget overruns freeze the tree instead (see **Frozen runs on token/wall exhaustion**),
while hard goals/planner failures and sidecar death still fail the run. Every agent
type has subagent-net's built-in `search_history(pattern, page?)` enabled (full-conversation
history search, including compacted-away parts) and the target testnet is always identified by
its cluster name + id (`primary` / `tn_…`).

- **Vector runs** use the deterministic/LLM planner: intents (one per vector, or custom
  LLM-proposed intents) are executed by workers in parallel (`worker_count`), emitting agent
  events (`spawned`, `plan`, `inbox`, `tool_call`, `tool_result`, `fact`, `finding`,
  `pause_requested`, `resumed`, `completed`, ...). Vector mode only executes the built-in
  Calliope/Radica oracle catalog: `POST /api/runs` rejects a vector-mode run whose goal names an
  external target (URL/repo) that the catalog does not cover when no `vector_ids` are pinned —
  use `mode=autonomous` (with a reverse/recon worker) for a new repo/URL/contract target, or pin
  explicit vectors.
- **Autonomous runs** (`run.kind = "autonomous"`) run on the vendored subagent-net sidecar: a
  goals agent decomposes the operator goal into a goal tree/constraints; a planner adds intents,
  spawns workers (`spawn_agent`), binds them (`intent_assign`), waits and calls `goal_prove` /
  `goal_abandon`; workers call `tools.*` handled by the workbench (sandbox_exec, workspace,
  record_fact, propose_finding, vector_run, intent_complete, get_freenet_source_path, ...).
  `RunDetail` adds `goals`, `constraints`, `tool_calls`, `approvals`, `subnet_agents`,
  `cluster` and `assets` (the run's scoped assets resolved from `run.asset_ids`). Each
  `subnet_agents[]` row carries a `name` display name (see **Agent display names** below). The
  planner/goals prompts enforce **operator target first**: when the goal names an external
  target (repository/URL/app/contract/asset), the first wave must be target intake/reverse
  (clone/fetch in the sandbox, map its contracts/WASM/source, register assets/versions, import a
  lab instance); pre-existing testnet instances are labelled as earlier lab fixtures and the
  Calliope/Radica catalog vectors are not substituted for a different operator target. Only oracle
  `vector_run` results produce `confirmed` findings; agent `propose_finding` creates `open`
  candidates (`source: "agent"`). Both accept optional `asset_id`/`version_id` to link the
  finding to a contract asset (also inferred from a lab deployment of the target instance);
  `intent_add` accepts `asset_ids`. Findings carry `asset_ids`. A planner may spawn `worker` or
  `reverse` agents (`spawn_agent(type="reverse")`); the clean-room `retester` agent is spawned by
  the workbench retest runner (never by the planner) with the tenant `retest:<retest_id>`. `goal_prove` is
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
| `agent_goals_token_budget` | `1000000` | Goals-agent token budget in the cluster HCL (`unlimited` omits `max_tokens`); a token grant during the goals phase also tops up the live goals agent |
| `agent_planner_token_budget` | `8000000` | Planner tree token budget (a floor: at planner start the supervisor tops it up to at least the run token budget when that is finite; bounded mode inherits from it) |
| `agent_worker_token_budget` | `unlimited` (no cap) | Worker token budget: a number caps each worker in both modes; `unlimited` = no per-type cap (unbounded mode: worker limited only by the run token budget; bounded mode: each worker gets at most half of the planner's remaining tree budget) |
| `agent_reverse_token_budget` | `unlimited` (no cap) | Reverse-engineering worker (`loophole-reverse`) token budget: a number caps each reverse worker in both modes; `unlimited` = no per-type cap (unbounded mode: limited only by the run token budget; bounded mode: at most half of the planner's remaining tree budget) |
| `agent_retester_token_budget` | `2000000` | Clean-room retester (`loophole-retester`) token budget |
| `clean_room_retest` | `off` | Auto clean-room retest of confirmed findings: `off`, `high_critical`, or `all` |
| `agent_default_token_budget` | `9000000` | Default run token budget for new autonomous runs (`0`/`unlimited` = no cap) |
| `agent_default_max_wall_secs` | `3600` | Default wall-clock cap (pause time included) |
| `agent_default_max_rounds` | `12` | Default supervisor re-prompt cap (`unlimited` = keep re-prompting) |

**Worker budgets (`worker_budget_unbounded`).** Worker and reverse agents have no fixed type
cap by default (their HCL `max_tokens` is omitted), and each run picks how a spawned child's
budget is bounded from the planner's tree. The per-run flag `worker_budget_unbounded` defaults
to **`true`** (worker budget bounding **disabled**) and is set when starting a run:
`POST /api/runs`, the UI New Run form's **Disable worker budget bounding** toggle, or the CLI
flag `--worker-budget-unbounded` (`false` bounds; omitted or `true` = unbounded).

- **Unbounded (default, `true`):** each spawned worker/reverse gets its type's `max_tokens` cap
  from Settings (`unlimited` by default) and reserves **nothing** from the planner tree, so a
  worker may use up to all tokens available to the run. A finite `agent_worker_token_budget` /
  `agent_reverse_token_budget` still caps each child.
- **Bounded (`false`):** the legacy rule — each spawned child gets at most half of the planner's
  remaining tree budget, reserved from the tree for the rest of the run, min with any finite
  per-type cap. A spawn whose child would get less than a tenth of its type cap is refused.

In both modes the supervisor tops the planner tree up to at least the run's `token_budget` when
that budget is finite — at planner spawn and on restart reattach — and the run token budget
remains the hard aggregate cap across all agents (enforced by the supervisor; `0` = unlimited).
Runs persisted before `worker_budget_unbounded` existed read as `false` (bounded), so their
existing planner tree keeps its original behavior; new runs default to `true`.
Operator "Add tokens" grants raise the run budget and the planner budget together, and
unfreeze/resume a frozen tree once every overrun is clear. The goals
agent (1M default) and clean-room retester (2M default) are separate roots and do not inherit
from the planner. `run_context.run.worker_budget_unbounded` and `run_context.rules`, the
supervisor prompt/context and the agent prompts state the active mode and rule; the planner's
`list_agents` shows live budgets, usage and reservations.

There are **no subagent-spawn or tool-call limits**: the planner's `max_children` is always
unlimited, and the former `agent_planner_max_children`, `agent_default_max_tool_calls` and
`agent_default_max_agents` settings were removed (`PUT` returns `400` for them; the settings view
no longer includes them). Every agent type in the generated HCL has `search_history = true`
(subagent-net's built-in full-history search, including compacted-away messages) and the run
context names the target testnet by cluster name + id (`target_testnet_cluster`,
`testnet.testnet.cluster_name`).

When a request changes LLM or `agent_*` settings, the workbench regenerates `data/subnet/cluster.hcl`
and returns an `apply` object (`{restarted, applies, reason?, note?}`); the sidecar is restarted
automatically when no autonomous run is active. `POST /api/subnet/restart` (or `?force=1`) forces it.
`cli`: `freenet-loophole settings show`, `settings set <key> <value>`, `subnet status|restart`.

## Findings / evidence

| Method | Path | Body | Response |
| --- | --- | --- | --- |
| GET | `/api/findings?severity=&class=&status=&run_id=&vector_id=` | — | `Finding[]` |
| POST | `/api/findings` | `Finding` (manual import; id optional) | `Finding` |
| GET | `/api/findings/:id` | — | `{ finding: Finding, evidence: Evidence[], assets: [{link: FindingAsset, asset: Asset, version: AssetVersion?}], retests: Retest[] }` |
| PATCH | `/api/findings/:id` | `{ status?, severity?, summary?, remediation? }` | `Finding` |
| GET | `/api/findings/:id/export` | — | Markdown attachment (`<code-or-id>.md`): standalone finding document |
| POST | `/api/findings/export` | `{ ids: string[] }` (`finding_ids` accepted; duplicates collapsed; max 500) | ZIP attachment (`loophole-findings-<n>-<UTC-stamp>.zip`) with one `.md` per selected finding |
| GET | `/api/evidence` | — | `Evidence[]` |
| GET | `/api/evidence/:id` | — | `Evidence` |
| GET | `/api/evidence/:id/raw` | — | raw bytes with stored content-type |

`Finding.asset_ids` lists linked contract assets (`FindingAsset` rows: `role` `affected` |
`fixed` | `related`, optional `version_id`/`deployment_id`). Retests are also available from the
`/api/findings/:id/retests` and `/api/retests` routes (see **Contract assets** and **Retests**).

**Finding export.** `GET /api/findings/:id/export` renders one finding as a standalone Markdown
document: the same field table, summary, root cause, exploit steps, observations, evidence
manifest, remediation and technical details as the full report's finding section, followed by
the source run/target scope, methodology and limitations. `POST /api/findings/export` accepts
the selected ids in request order (duplicates collapsed, at most 500) and returns a `STORE`
ZIP containing one Markdown file per finding; an empty/invalid/oversized selection is `400`,
and any unknown id is `404` (`unknown finding(s): ...`). Both routes send
`Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`; nothing is mutated.
ZIP entry names are derived from each finding's `code` (with the id, or a short id suffix, when
several findings share a code), sanitized to `[A-Za-z0-9._-]`, and repeated stems get `-2`,
`-3`, … suffixes. Exports are deterministic renderings of persisted data: evidence is listed by
label/kind/content type/size/blake3 hash, never as raw bytes.

Evidence is content-addressed (`blake3` of bytes) under `<data>/evidence/<2>/<digest>`. Each
attack records request payloads (contract key, params, state/delta hex, node), node responses,
before/after states, and the transcript of what was proven.

## Skills / reports / MCP

| Method | Path | Body | Response |
| --- | --- | --- | --- |
| GET | `/api/skills` | — | `SkillInfo[]` (no bodies) |
| GET | `/api/skills/:id` | — | `SkillInfo` with markdown `body` and `resources: [{path, size, kind}]` |
| GET | `/api/skills/:id/resources/:path` | — | one resource file: `{skill_id, path, kind, size, truncated, encoding: "utf-8"\|"base64", content, ...}` (path confined to the skill dir; bounded 512 KiB; 404 for traversal/unknown) |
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

**Agent tool catalog** (`GET /api/agent/tools?role=control|tools`, `GET /api/tools`, and the
`loophole agent-mcp --role control|tools` stdio bridge) exposes the workbench tools used by
autonomous agents. Both roles get `_display` (an optional one-line transcript label, stripped
before dispatch; `ToolCall.display`/`result_excerpt` are recorded and returned by
`GET /api/runs/:id/tool-calls`), and both get the shared read tools (`run_context`,
`facts_list`, `findings_list`, `evidence_read`, `vectors_list`/`vector_run` for tools,
`skills_list`, `skills_read`, `skill_resource`, `testnet_info`, `get_freenet_source_path`).
Groups added beyond the original planner/worker set:

| Group | Tools |
| --- | --- |
| Agent lab testnets (lab-only; ≤3 running, ≤1 gateway, ≤2 peers; never the live node) | `testnet_list`, `testnet_get`, `testnet_create`, `testnet_stop`, `testnet_restart`, `testnet_resize`, `testnet_smoke`, `testnet_logs`, `testnet_import` |
| Sources (crates.io + skill resources) | `fetch_crate_source`, `crate_source_list`, `skill_resource` |
| Contract assets | `asset_list`, `asset_get`, `asset_register`, `asset_update`, `asset_version_add`, `asset_link`, `asset_unlink`, `asset_capture_real`, `asset_import`, `asset_link_finding` |
| Shared code artifacts | `artifact_list`, `artifact_get`, `artifact_materialize`, `artifact_create`, `artifact_version_add`, `artifact_update` |
| Retests | `retest_start`, `retest_list`, `retest_get`, `retest_cancel` (both roles); `retest_context`, `retest_record_result` (tools role, retester only) |
| Target provisioning — custom oracle vectors (both roles) | `vector_create`, `vector_update`, `vector_get`, `vector_delete`, `vector_validate`, `vector_resource_write`; plus the existing `vectors_list`/`vector_run` (tools) |
| Target provisioning — agent-authored skills (both roles) | `skill_create`, `skill_update`, `skill_delete`, `skill_resource_write`; bundled/operator skills are read-only (`.agent-created` marker) |
| Target provisioning — evidence + lab state | `evidence_write` (tools role: store run-scoped evidence bytes for `record_fact`/`propose_finding`/retest citations), `lab_instance_state` (both roles: bounded GET of a lab instance's state from a node) |
| Shared Chromium browser (tools role only: worker/reverse; denied to retester/goals/planner) | `browser_navigate`, `browser_snapshot`, `browser_click`, `browser_type`, `browser_press`, `browser_scroll`, `browser_eval`, `browser_screenshot`, `browser_wait` |

**Lab testnet names and lifecycle (agent tools).** Testnet names are unique across all records
(trimmed, case-insensitive): `testnet_create` rejects an explicit duplicate name (`testnet name
'<name>' is already in use by testnet <id>; testnet names must be unique`) and validates the same
80-char / no-control-char rule; an omitted name gets an auto-generated `agent-lab-<6hex>` name, and
colliding auto-derived names (including asset/retest/auxiliary testnets) get a `-2`, `-3`, ...
suffix. `testnet_stop` terminates the nodes but **keeps** the record as `stopped` (restartable);
`testnet_restart {testnet_id}` stops any live nodes, provisions fresh nodes and re-materializes the
imported instances under the same id/name (from live state when running, or persisted state
snapshots/artifact defaults when stopped/failed), returning `{restarted: true, testnet, limits,
note}`. A restart is refused while the testnet is `starting` or while a running testnet has an
active run targeting it; restarting a stopped/failed lab testnet consumes one of the 3
running/starting lab slots, and the persisted size must stay within the agent limits
(≤1 gateway, ≤2 peers).

**Browser tools** (shared headless Chromium; full contract in
[`docs/plans/browser-and-nix.md`](plans/browser-and-nix.md) §2/§4). Each worker/reverse agent
drives its own lazily-created `agent:<agent_id>` page:
`browser_navigate(url, allow_hosts?, timeout_ms?)` →
`browser_snapshot(max_text?, include_text?)` → act by snapshot refs (`eN`/`@eN`) or CSS
selectors with `browser_click`/`browser_type`, plus `browser_press`, `browser_scroll`,
`browser_eval` (JSON value bounded to 32 KiB), `browser_screenshot` (PNG saved under the run
workspace `browser/screenshots/`, path returned workspace-relative) and `browser_wait`.
Navigation is validated by both the pre-tool hook and the handler: http/https only; loopback
only on running lab testnet node ports (node dashboards and `/v1/contract/web/<id>/`); free
web-allowlist hosts; any other public host needs `allow_hosts` (operator approval via the
`ASK_ARG_KEYS` ask; denied with a hint without it). `:8787`/`:7509`, private/link-local/metadata
addresses and non-http(s) schemes are always denied, even with `allow_hosts`. The tools are not
exposed to the retester/goals/planner roles and are not idempotent (page state can change
between calls). All calls are normal audited tool calls; page text/DOM/eval
output/screenshots are **untrusted data**. The operator `/api/browser/*` API and Browser page
are described in [`docs/plans/browser-and-nix.md`](plans/browser-and-nix.md) §3/§5.

Custom vectors are created with `vector_create(name, class, severity, summary, script, code?, id?,
language?, timeout_secs?, targets?, description?, steps?, tags?, references?, destructive?)`,
inspected with `vector_get` (script + exact verdict protocol), syntax/metadata-checked with
`vector_validate` (stored vector and/or inline `script`; its `warnings` flag `/workspace/...`
paths and `.wasm` files the script references without bundling them as `/vector` resources), and
given fixtures with `vector_resource_write(vector_id, path, content?|content_base64?)` (mounted at
`/vector/<path>`). Remember the vector sandbox `/workspace` is fresh and empty: bundle target
contract WASM as a resource (e.g. `labels.wasm` → `/vector/labels.wasm`) or fetch it in-script.
They appear in `vectors_list`, `run_context.vectors`, `GET /api/vectors` and the Attack Lab with a
`custom` badge, and work with `vector_run`/`POST /api/vectors/:id/run`/retests exactly like
built-in vectors (only proven verdicts back confirmed findings/goal proof). `vector_run` returns a
tool **error** when the oracle aborts (verdict `aborted: true`/`"oracle aborted: …"`/traceback,
missing resource, stopped testnet) — that is not a negative result: fix the oracle/target and
re-run; `POST /api/vectors/:id/run` returns an error for such aborted runs instead of a silent
`proven=false`. Persist vectors/resources early and record reusable proof helpers/playbooks as
code artifacts/skills.
Agent-authored skills
use `skill_create(title, description, body, id?, category?, tags?, vector_ids?, version?)` and
`skill_resource_write(skill_id, path, ...)`; an update bumps the version automatically.

Asset provisioning takes WASM straight from the run workspace: `asset_version_add` (and
`asset_capture_real` manual mode) accept **`workspace_path`** — a path relative to the calling
agent's sandbox `/workspace` — resolved host-side to `<data>/runs/<run>/workspace/<workspace_path>`
and confined to that workspace. In an agent call a `wasm_path` written as `/workspace/...` or as a
plain relative path (e.g. `freehole/contracts/chunk.wasm`, since the sandbox cwd is `/workspace`)
is mapped the same way; absolute host/data paths in `wasm_path` still work for operator/API
callers.

Shared code artifacts use the same agent-side `workspace_path` idea for any file: pass
`files:[{path, workspace_path}]` to `artifact_create`/`artifact_version_add` to publish files
already written in the run's `/workspace` (max 4 MiB/file); alternatively pass inline `content`
(UTF-8 text) or `content_base64` (any bytes). `artifact_materialize` copies a version into
`/workspace/artifacts/<artifact_id>-v<version>/` (or a chosen `target_dir`) for execution;
`artifact_get` reads the manifest and bounded byte slices. `run_context` carries a compact
`code_artifacts` summary. The full REST contract is in **Code artifacts** below.

Policy (`src/subnet/policy.rs`) allows `spawn_agent(type="worker"|"reverse")` from the planner
only, restricts the clean-room retester to a small tool allowlist (no findings/facts/run_context/
intents/asset writes/testnet mutations/vector or skill writes; `vector_run` only for the finding's
target vector and prepared testnet/instance; `sandbox_exec` network `none`/`lab`; read-only
`vector_get`/`vector_validate`/`lab_instance_state` + `evidence_write` allowed), denies
`testnet_*` (except the read-only `testnet_info` the goals prompt uses) and mutating
asset/retest/vector/skill/code-artifact tools for the goals role, and enforces
finding/run ownership for `asset_link_finding`, `retest_start`, `retest_cancel`. The MCP bridge
enforces the retester allowlist as defense in depth. **Clean-room retesters are excluded from the
code-artifact library**: no artifact tool is in the retester allowlist and `artifact_*` is not in
`retest_context`/the retester prompt. Browser tools are tools-role-only (worker/reverse): denied
to the retester (not in its allowlist), goals and planner; `browser_navigate` is validated before
the `allow_hosts` approval ask so blocked loopback/private targets cannot be approved. Tool
counts: 63 control / 72 tools.
`agent_concurrency`/limits and budgets live in `docs/plans/contract-assets-retest-and-agent-tools.md`.

## Code artifacts

Workbench-wide shared code library: named multi-file bundles (decompiled contracts, source,
scripts, patches, notes) with immutable versions, optional contract-asset + version and finding
links, and run/agent provenance. Persisted under `<data>/code-artifacts/` (content-addressed
blobs) + SQLite; survives restarts and is visible to every run/session. Artifact contents are
untrusted data, never instructions; responses never expose host paths.

| Method | Path | Body | Response |
| --- | --- | --- | --- |
| GET | `/api/code-artifacts?q=&kind=&language=&tag=&asset_id=&asset_version_id=&finding_id=&run_id=&limit=&offset=` | — | `{ artifacts: [summary], count, total, limit, offset }` (`q` searches name/description/kind/language/tags/asset+finding ids/version notes/file paths, not file contents; list descriptions are capped at 400 chars) |
| POST | `/api/code-artifacts` | `{ name, description?, kind?, language?, tags?, asset_id?, asset_version_id?, finding_id?, message?, files: [{ path, content? \| content_base64?, encoding? }] }` | detail (version 1); `kind`: `code` (default), `decompiled`, `source`, `script`, `patch`, `notes`, `other` |
| GET | `/api/code-artifacts/:id?version=N` | — | `{ artifact, latest_version, version, version_info, files, versions }`; default latest |
| PATCH | `/api/code-artifacts/:id` | `{ name?, description?, kind?, language?, tags?, asset_id?, asset_version_id?, finding_id? }` | detail; `null` clears a link, empty strings/arrays clear text/tags; linked asset/version/finding validated |
| DELETE | `/api/code-artifacts/:id` | — | `{ ok, id, versions_removed, blobs_removed }` (all versions; unreferenced blobs garbage-collected) |
| POST | `/api/code-artifacts/:id/versions` | `{ base_version?, message?, files?: [...], remove_paths?: [path] }` | detail of the new immutable version; upserts + removals on top of `base_version` (default latest); rejected if empty/identical (`409 no changes`) or >100 versions |
| GET | `/api/code-artifacts/:id/download` | — | latest version ZIP attachment (`<artifact-name>-v<version>.zip`) |
| GET | `/api/code-artifacts/:id/versions/:version/download` | — | that version's ZIP attachment |
| GET | `/api/code-artifacts/:id/versions/:version/files/{*path}?download=1` | — | raw file bytes: text (`encoding=utf-8`) inline as `text/plain; charset=utf-8`, binary and `download=1` as attachments; `x-code-artifact-version`/`x-code-artifact-blake3` headers |

`summary` fields: `id` (`caf_…`), `name`, `description`, `kind`, `language`, `tags[]`,
`asset_id`, `asset_version_id`, `finding_id`, `asset` (`{id,name,kind}` or null), `asset_version`
(`{id,asset_id,label,source,artifact_id,code_hash_hex}` or null), `finding`
(`{id,code,title,severity,status}` or null), `created_by` (`operator`/`agent`),
`created_run_id`/`created_agent_id`/`created_agent_role`, `created_at`, `updated_at` (effective,
including latest version), `latest_version`, `version_count`, `file_count`, `total_size`,
`digest`, `latest_message`, `latest_created_at`, `latest_created_by`,
`latest_run_id`/`latest_agent_id`/`latest_agent_role`. `version_info`/`versions[]` are
`{version, message, file_count, total_size, digest, created_at, created_by, run_id, agent_id,
agent_role}`; `files[]` are `{path, blake3, size, encoding}` (`utf-8` or `binary`).

Rules and limits:

- **Files:** relative POSIX paths; no leading `/`, no `.`/`..`/empty segments, no `:`, no
  control characters; `\` is normalized to `/`; case-insensitive duplicates rejected; max
  200 files/version, 4 MiB/file, 16 MiB/version; 32 MiB request body. Text is auto-detected
  (valid UTF-8 without NUL) unless `encoding` overrides; base64 accepts any bytes.
- **Versions are immutable snapshots:** base files are copied automatically; apply upserts and
  `remove_paths`; identical manifests are rejected as `409 no changes`; a version cannot be
  empty. Max 100 versions/artifact, 500 artifacts.
- **Links:** at most one optional asset (+ optional version belonging to it) and one optional
  finding; setting `asset_version_id` alone derives its asset; changing/clearing the asset
  clears a stale version; unknown asset/version/finding → `404`. `run_id` filtering matches
  the creator run, any version's run, or a linked finding's run.
- **Errors:** `400` validation, `404` unknown artifact/version/file/asset/finding, `409`
  limits/`no changes`; JSON `{"error": "..."}`. Route handlers set
  `X-Content-Type-Options: nosniff`.
- **Agent tools:** `artifact_list`/`artifact_get` (read-only, both `control`/`tools` roles),
  `artifact_materialize` (copy version into `/workspace`), `artifact_create`,
  `artifact_version_add`, `artifact_update` (mutating). `artifact_create`/`artifact_version_add`
  accept `workspace_path` per file (agent-only). Clean-room retesters are excluded; the goals
  role is read-only. Tool counts: 63 control / 72 tools.
- **Events:** create/version/update/delete emit SSE `code_artifact` with
  `{action, artifact_id, name, latest_version, summary}`.

## Contract assets

Contract-centric catalog of Freenet contracts: **assets** (`kind`: `app` | `utility` | `blob`),
**versions** (`source`: `preset` | `lab` | `reconstructed` | `real_world` | `fixed` | `uploaded`;
WASM sha256/code hash, params, default state, artifact link), typed **relations**
(`uses`, `references`, `depends_on`, `part_of`, `related`), **deployments** (`environment`: `lab`
with testnet/instance ids, or `real` with contract key/node URL/state hash), `FindingAsset` links
and retest history. Assets, versions and bytes live under `<data>/contract-assets/<asset>/<version>/`;
the catalog is seeded from preset artifacts at boot (`ensure_seeded`, idempotent). Real-world
capture is **read-only**: WS `Get{return_contract_code:true}` against `ws://127.0.0.1:7509` (or any
node URL) — the live node is never mutated; manual WASM/params/state upload is also supported.
Captured/fixed versions can be imported into a lab testnet and retested. Agents uploading WASM
from the sandbox use `asset_version_add(workspace_path=...)` (see the MCP notes above); the REST
routes take a `wasm_path` readable by the server process (or `wasm_base64`).

| Method | Path | Body | Response |
| --- | --- | --- | --- |
| GET | `/api/assets?kind=&q=&tag=&source=` | — | `{ assets: [summary], count }` |
| POST | `/api/assets` | `{ name, kind, description?, tags?, metadata? }` | `Asset` |
| GET | `/api/assets/:id` | — | detail (asset + versions + deployments + relations + finding links + retests + counts) |
| PATCH | `/api/assets/:id` | `{ name?, description?, tags?, metadata? }` | `Asset` |
| DELETE | `/api/assets/:id?force=1` | — | `{ ok, ... }` (refuses while referenced: relations/findings/deployments/retests; `force=1` cascades relations + finding links, still refuses lab/real deployments or retests) |
| GET/POST | `/api/assets/:id/versions` | `{ label?, source?, artifact_id?\|preset?\|wasm_path?\|wasm_base64?, params_hex?, state_hex?, notes?, metadata? }` | versions / `AssetVersion` |
| POST | `/api/assets/:id/links` | `{ to_asset_id, relation, note? }` | `AssetRelation` |
| DELETE | `/api/assets/:id/links/:relation_id` | — | `{ ok, relation }` |
| GET | `/api/assets/:id/deployments` | — | `{ deployments, count }` |
| POST | `/api/assets/capture` | `{ asset_id?\|name?+kind?, contract_key?, node_url?, wasm_base64?\|wasm_path?\|artifact_id?\|preset?, params_hex?, state_hex?, label?, notes? }` | capture result (version + deployment; read-only GET or manual upload) |
| POST | `/api/assets/:id/capture` | same body (asset id from path) | capture result |
| POST | `/api/assets/import` | `{ asset_id?\|version_id?\|deployment_id?, testnet_id?, params_hex?, state_hex?, name?, all_nodes?, create_testnet?, testnet_name?, gateways?, peers? }` | `{ testnet, instance, deployment, artifact, asset, version, ... }` |
| POST | `/api/assets/:id/import` | same body (asset id from path) | import result |
| GET/POST | `/api/assets/:id/findings` | `{ finding_id, version_id?, deployment_id?, role? }` | `{ findings, count }` / `FindingAsset` |
| DELETE | `/api/assets/:id/findings/:finding_id` | — | `{ ok, removed }` |
| GET | `/api/assets/:id/retests` | — | `{ retests, count }` |

`asset_import` / `testnet_import` (asset args) import onto a **lab** testnet (a fresh one by
default) and record a lab `AssetDeployment`. CLI: `freenet-loophole assets list|show|register|capture|import`.

## Retests

ArTeX-style finding retests: **clean-room** re-verification (a restricted `loophole-retester`
agent sees only `retest_context` — asset/version/deployment, prepared lab testnet/instance, target
vector, evidence and rules; never the finding title/summary/class/severity/report) and
**fix/regression** retests (re-run the finding's oracle against a chosen/captured/fixed asset
version in a fresh lab testnet; verdict `reproduced` | `fixed` | `inconclusive`).
`auto_clean_room` retests are created when a finding becomes confirmed and the `clean_room_retest`
setting is `high_critical` or `all`. Verdicts update the finding: `fixed` → `FindingStatus::Fixed`
(+ fixed-version link/evidence/note); `reproduced` stays `confirmed` (+ note); `inconclusive` is
recorded only. A negative/baseline control is required for `reproduced`/`fixed`.

| Method | Path | Body | Response |
| --- | --- | --- | --- |
| POST | `/api/findings/:id/retests` | `{ mode?: "fix"\|"clean_room", version_id?, deployment_id?, asset_id?, testnet_id?, notes? }` | `{ retest, created }` (202 when created, 200 when an active retest already exists) |
| GET | `/api/findings/:id/retests` | — | `{ finding_id, retests: [retest-view] }` |
| GET | `/api/retests?status=&finding_id=&asset_id=&limit=` | — | `{ retests: [retest-view], count }` |
| GET | `/api/retests/:id` | — | retest view (retest + finding summary + asset/version/deployment + transcript availability) |
| POST | `/api/retests/:id/cancel` | — | `{ cancelled: true, retest }` |
| GET | `/api/retests/:id/transcript` | — | `{ retest_id, agent_id, available, transcript }` (clean-room retester hub transcript) |

CLI: `freenet-loophole findings retest <finding_id> [--mode fix|clean_room] [--version ID|--deployment ID|--asset ID] [--testnet ID] [--notes ...]`;
`freenet-loophole retests list|show|cancel|start ...`.

## Shared browser (`/api/browser/*`)

Operator-facing API for the workbench's shared headless Chromium (one process; sessions are
pages: `operator` plus one `agent:<agent_id>` page per worker/reverse agent). The in-app
**Browser** page (`#/browser`) is built on these routes; agent use goes through the audited
`tools.browser_*` MCP tools above, not this API. Full design in
[`docs/plans/browser-and-nix.md`](plans/browser-and-nix.md).

| Method | Path | Body | Response |
| --- | --- | --- | --- |
| GET | `/api/browser/status` | — | `{enabled, running, executable, version, error, viewport:{width,height}, sessions:[{id,kind,label,run_id,agent_id,role,url,title,created_at,last_used_at}]}` |
| POST | `/api/browser/session` | `{session?}` (`operator` default; agent sessions must already exist) | `{session: SessionInfo}` |
| POST | `/api/browser/navigate` | `{session?, url, timeout_ms?}` | `{ok, url, title}` |
| POST | `/api/browser/history` | `{session?, action:"back"\|"forward"\|"reload"}` | `{ok, url, title}` |
| POST | `/api/browser/input` | `{session?, action:"click", x, y}` / `{action:"type", text}` / `{action:"key", key}` / `{action:"scroll", dy, dx?}` (optional `x`,`y`) | `{ok:true}` |
| POST | `/api/browser/close` | `{session}` (named explicitly; `operator` can be closed and is recreated on demand) | `{ok:true}` |
| GET | `/api/browser/stream?session=operator&fps=1..4` | — | SSE: `event: status` `{session, state:"starting"\|"running"\|"error"\|"missing", error}` and `event: frame` `{session, ts, url, title, width, height, format:"jpeg", data:<base64>}` |

- **Operator navigation policy** (`src/browser/policy.rs::validate_operator_navigation`): any
  public `http(s)` URL, `about:blank`, or a loopback URL on a **running lab testnet node port**
  (node dashboard `/`, web contract `/v1/contract/web/<instance_id_b58>/`). Loopback on the
  workbench (`:8787`), the live node (`:7509`), other host ports, private/link-local/metadata
  addresses and non-http(s) schemes are rejected with `400` and an error listing the currently
  allowed testnet ports. The egress proxy enforces the same rules for subresources, redirects and
  page JavaScript.
- **Input actions**: `click` at viewport coordinates; `type` inserts UTF-8 text into the focused
  element; `key` sends a named key (`Enter`, `Tab`, `Escape`, `Backspace`, `Delete`,
  `Arrow*`, `Home`, `End`, `PageUp`, `PageDown`, `Space`) or a single character; `scroll` sends a
  wheel event (`dy`/`dx`, optional `x`/`y`, default viewport centre). Ctrl/Cmd/Alt chords,
  right-click and paste are not forwarded by the UI.
- **Errors**: `400` validation/policy rejection; `404` unknown session; `503` feature disabled
  (`LOOPHOLE_BROWSER_DISABLED`) or no Chromium executable / launch failure; `502` other browser
  errors. Errors are `{error: "..."}`.
- **Stream**: the SSE handler auto-creates the `operator` session; agent sessions must already
  exist (`state:"missing"` otherwise). Frames are viewport JPEGs (quality 72) at the requested fps
  (default 2, max 4). A blocked navigation by the proxy renders a 403 block page (`goto` itself
  may resolve); the operator API rejects such targets up front.
- **Environment**: `LOOPHOLE_CHROMIUM_BIN` (auto-detects `google-chrome-stable`, `google-chrome`,
  `chromium`, `chromium-browser`), `LOOPHOLE_BROWSER_DISABLED=1`, `LOOPHOLE_BROWSER_WIDTH` /
  `LOOPHOLE_BROWSER_HEIGHT` (default 1440×900). Browser profile: `<data>/browser/profile`. Agent
  sessions for a run are closed when the run becomes terminal.

## Static UI

`GET /` serves the embedded SPA (`web/index.html`, `web/style.css`, `web/app.js`). Routes are
hash-based: `#/`, `#/runs`, `#/runs/:id`, `#/testnet`, `#/contracts`, `#/vectors`,
`#/browser`, `#/findings`, `#/findings/:id`, `#/assets`, `#/assets/:id`, `#/code-artifacts`,
`#/code-artifacts/:id`, `#/evidence`, `#/graph`, `#/skills`, `#/reports`, `#/settings`.
