---
name: mcp-and-api-driving
description: "Invoke this skill when driving freenet-loophole from another agent, script or CLI over its REST/SSE API or its MCP JSON-RPC endpoint: health and testnet checks, starting runs or single vectors, polling events, reading findings and exporting reports."
category: workflow
tags: [mcp, api, json-rpc, sse, curl, automation, external-agent]
vector_ids: []
version: "1.0.0"
updated_at: 2026-12-26
---

# MCP and API Driving

freenet-loophole is a local workbench: a REST/SSE server plus a minimal Streamable-HTTP MCP endpoint at the
same address. This skill is the external-agent contract for driving it without the UI.

## When to use

- An external agent/tool should list vectors, run a vector, check a run, read a finding, or export a report.
- You are scripting a regression sweep or wiring freenet-loophole into another orchestrator.
- A curl call returned an error or an unexpected JSON shape.

## Endpoint and safety

- Base URL: `http://127.0.0.1:8787` (`LOOPHOLE_ADDR` overrides). No authentication by default; bind to
  localhost only. **Never expose the API on a routable interface** — every endpoint can start testnets and
  run destructive contracts.
- Errors are non-2xx with body `{"error": "..."}`; successful responses return the object directly (no
  envelope), except SSE, raw evidence bytes and report downloads.
- Port 7509 is the live network node and is out of scope. There is no `LOOPHOLE_ALLOW_LIVE_MUTATION`
  guard in this codebase and no external-node registry: the workbench only talks to testnets it owns,
  and the agent sandbox blocks host loopback. Simply never target 7509 from scripts or API calls.
- Internal agent endpoints are bearer-token protected: `/api/agent/tools` and `/api/agent/tool`
  (`LOOPHOLE_AGENT_MCP_TOKEN`, generated under `data/subnet/`) and `/api/agent-hooks/pre-tool`
  (`LOOPHOLE_AGENT_HOOK_TOKEN`). Do not expose them; the rest of the API is unauthenticated on
  loopback.
- The API is a thin layer over the same state as the CLI: `freenet-loophole --server <url> <subcommand>`
  passes `LOOPHOLE_URL`. Note `freenet-loophole skills list|show` reads the local data dir, not the server; use
  `GET /api/skills` / `GET /api/skills/:id` for the running server's catalog.

## REST quick reference

| Goal | Call |
|---|---|
| health / counts | `GET /api/health`, `GET /api/dashboard` |
| testnets | `GET /api/testnets`; `POST /api/testnets`; `GET /api/testnets/:id`; `POST /api/testnets/:id/{stop,restart,resize,smoke,import}`; `PATCH /api/testnets/:id` (resize); `DELETE /api/testnets/:id` (hard delete; `stop` keeps the record for restart); `GET /api/testnets/:id/logs` |
| import | `POST /api/testnets/:id/import` (`ImportContractRequest`) |
| state | `GET /api/instances/:id/state?node=<n>` |
| vectors | `GET /api/vectors`; `GET /api/vectors/:id`; `POST /api/vectors/:id/run`; `GET /api/vectors/:id/runs` |
| runs | `POST /api/runs`; `GET /api/runs/:id`; `POST /api/runs/:id/{pause,resume,cancel,fork}`; `GET /api/runs/:id/events?after=<n>`; `GET /api/runs/:id/transcript` |
| findings/evidence | `GET /api/findings?...`; `GET /api/findings/:id`; `PATCH /api/findings/:id`; `GET /api/evidence/:id/raw` |
| skills | `GET /api/skills`; `GET /api/skills/:id`; `POST /api/skills/reload` |
| reports | `GET /api/reports`; `POST /api/reports`; `GET /api/reports/:id/download` |
| graph | `GET /api/graph?run_id=<id>` |
| live events | `GET /api/events?run_id=<id>` (SSE, `text/event-stream`) |

Full request/response models are in `docs/API.md` and `src/model.rs`.

## MCP driving

`GET /mcp` returns `{name, version, tools[]}`. `POST /mcp` accepts JSON-RPC 2.0 (`initialize`,
`tools/list`, `tools/call`). Tools: `list_vectors`, `list_findings`, `get_finding`, `start_run`,
`run_status`, `run_vector`, `export_report`.

```bash
BASE=http://127.0.0.1:8787
# discover tools and exact argument schemas
curl -s $BASE/mcp | jq
curl -s -X POST $BASE/mcp -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' | jq
# call a tool (arguments are the tool's input schema from tools/list)
curl -s -X POST $BASE/mcp -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_vectors","arguments":{}}}' | jq
curl -s -X POST $BASE/mcp -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_vector","arguments":{"vector_id":"calliope.thread-cap-eviction","testnet_id":"'"$TN"'"}}}' | jq
```

Treat `tools/list` as authoritative for parameter names; if a call fails, read the JSON-RPC error and the
tool schema before retrying. `run_vector` is synchronous (returns when the vector completes), while
`start_run` starts an async run whose status you poll with `run_status`. `export_report` returns the
generated report metadata (use REST `/api/reports/:id/download` for the bytes).

## Event-driven loop

```bash
# async run
RUN=$(curl -s -X POST $BASE/api/runs -H 'content-type: application/json' \
  -d '{"goal":"sweep","vector_ids":["calliope.thread-cap-eviction"],"planner":"deterministic"}' | jq -r .id)
# catch-up (deterministic) then live
curl -s "$BASE/api/runs/$RUN/events?after=0" | jq -r '.[] | [.seq,.kind,.agent_id,.message] | @tsv'
curl -sN "$BASE/api/events?run_id=$RUN" | head -40
# terminal check
curl -s "$BASE/api/runs/$RUN" | jq '{status:.run.status,error:.run.error,steps:.run.steps_used}'
```

SSE frames are `event: <kind>` + `data: <ServerEvent JSON>`. Reconnect using `?after=<last seq or event
id>` on the REST events endpoint rather than relying on SSE replay. Poll at ~1 s, not in a tight loop.

## Expected outputs / failure handling

- `POST /api/vectors/:id/run` returns `RunDetail` plus `{finding, result}`; check `result.proven` and the
  finding's `status`/`confidence`, not just HTTP 200.
- `POST /api/runs` returns a `Run` in `queued`/`planning`; it is not done. Poll or stream until terminal.
- Vector/run errors surface in `finding.error` / `run.error` / HTTP `{"error"}`. A vector that needs an
  unsupported contract or a missing testnet should report that clearly; do not convert it into a finding.
- Editing a `skills/<name>/SKILL.md` requires `POST /api/skills/reload` before the running server serves
  the new body (`GET /api/skills/:id`).

## Evidence checklist

- [ ] Base URL/server id, request payloads, response bodies for each API/MCP call that matters.
- [ ] Run ids, vector ids, testnet ids and report ids/hashes produced.
- [ ] `tools/list` schema snapshot when driving via MCP.
- [ ] Confirmation that only loopback was exposed and 7509 was untouched.

## Pitfalls

- **Async vs sync:** `start_run` and `POST /api/runs` are async; `run_vector`/`POST /api/vectors/:id/run`
  are synchronous. Mixing them up yields "running" status read as failure or premature success.
- **JSON-RPC ids:** keep request `id` type/value matched; some clients require `initialize` before
  `tools/call`.
- **Long HTTP calls:** the CLI client uses a 600 s timeout; large sweeps should be async runs, not one
  blocking request.
- **No auth by default:** any local process can call the API; don't bind beyond localhost or expose MCP.
- **Stale skill cache:** after editing skill files, reload; `GET /api/skills` without bodies is not proof
  the new body loaded — fetch `GET /api/skills/:id`.
- **MCP is minimal:** it exposes seven tools, not every REST route; fall back to REST for evidence raw
  bytes, manual updates or graph queries.

## Related

`loophole-pipeline-usage`, `freenet-testnet-harness`, `freenet-vector-catalog`, `evidence-and-findings`,
`exploit-report-authoring`.
