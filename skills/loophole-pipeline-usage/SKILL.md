---
name: loophole-pipeline-usage
description: "Invoke this skill when planning and operating freenet-loophole agentic runs: choosing deterministic or LLM planning, scoping vector_ids and a testnet, watching intents and agent events, and using pause/resume/cancel/fork and budgets safely."
category: workflow
tags: [pipeline, runs, agents, intents, events, planner, orchestration]
vector_ids: []
version: "1.0.0"
updated_at: 2026-12-26
---

# Loophole Pipeline Usage

freenet-loophole follows the ARTeX execution-pipeline idea: a goal is planned into intents, workers execute intents
(usually one attack vector on one instance), and every step emits an event. Findings, facts and the dual
graph are projections of those events and of the evidence store.

## When to use

- You want to sweep several vectors in one run instead of calling `POST /api/vectors/:id/run` per vector.
- You need to pause, resume, fork or cancel an in-flight investigation, or inspect why a run stopped.
- You are driving the pipeline from the API/MCP/UI rather than the CLI demo.

## Concepts

`Run = {id, goal, status, planner, target_testnet_id?, target_instance_id?, vector_ids[], autonomy,
max_steps, steps_used, token_budget, tokens_used, worker_count, scope[], parent_run_id?, model?,
frozen?, freeze_reason?, frozen_at?}`.
`Intent` is a proposed unit of work linked to a vector; `Agent` is a planner or worker (`role`,
`current_intent_id`, `parent_agent_id`); `AgentEvent` kinds include `spawned`, `plan`, `inbox`,
`tool_call`, `tool_result`, `fact`, `finding`, `pause_requested`, `resumed`, `note`, `completed`, `failed`,
`cancelled`. Agent state is event-sourced; replaying the event log reconstructs it.

`autonomy` is `full | destructive_only | ask`; destructive vectors may be gated by policy. `planner` is
`auto | deterministic | llm`; deterministic maps the goal to intents (one per selected vector) and is the
right choice for reproducible sweeps. LLM mode requires an OpenAI-compatible endpoint configured through
settings (`LOOPHOLE_LLM_BASE_URL`, `LOOPHOLE_LLM_API_KEY`, `LOOPHOLE_LLM_MODEL`; DeepSeek aliases accepted) or the Settings page.


## Autonomous runs (subagent-net runtime)

`POST /api/runs` with `"mode": "autonomous"` switches the run from the deterministic/LLM vector
pipeline to the vendored **subagent-net** runtime: a goals agent decomposes the goal, a planner
adds intents/spawns workers, workers call sandboxed `tools.*` (see `agent-toolbox`), and
`goal_prove`/`goal_abandon` close goals. `RunDetail` then also carries `goals`, `constraints`,
`tool_calls`, `approvals`, `subnet_agents` and `cluster`. Extra controls: `POST .../steer`,
`POST .../approvals/:approval_id`, `?mode=safe|quick|hard` on pause, `/workspace` views. The
sidecar (`subnet dev`, SQLite `data/subnet/hub.db`) starts automatically; autonomous runs fail
closed if the sidecar, bwrap or the Nix toolbox is unavailable. Build prerequisites:
`scripts/build-subnet.sh`, `scripts/build-toolbox.sh`, `scripts/fetch-freenet-source.sh`
(see README). Only `vector_run`/oracle execution produces `confirmed` findings; agent
`propose_finding` creates `open` candidates.

## End-to-end run

```bash
BASE=http://127.0.0.1:8787
# 1. healthy testnet + imported/existing instance (see freenet-testnet-harness)
TN=$(curl -s $BASE/api/testnets | jq -r '.[] | select(.status=="running") | .id' | head -1)
# 2. create the run (async)
curl -s -X POST $BASE/api/runs -H 'content-type: application/json' -d '{
  "goal":"Prove Calliope thread cap eviction and board metadata hijack on an isolated testnet",
  "target_testnet_id":"'$TN'",
  "vector_ids":["calliope.thread-cap-eviction","calliope.board-metadata-spoof"],
  "planner":"deterministic","autonomy":"full","worker_count":2,"max_steps":32
}' | jq '.id'
RUN=run_...   # from the response

# CLI equivalent
freenet-loophole run start "Prove Calliope thread cap eviction" --testnet "$TN" \
  --vectors calliope.thread-cap-eviction,calliope.board-metadata-spoof \
  --planner deterministic --workers 2 --max-steps 32

# 3. watch
curl -s $BASE/api/runs/$RUN | jq '{run:.run.status, intents:[.intents[]|{id,vector_id,status,error}],
  findings:[.findings[]|{code,title,status,confidence}], events:(.events|length)}'
curl -s "$BASE/api/runs/$RUN/events?after=0" | jq '.[] | {seq,kind,agent_id,message}'
curl -sN "$BASE/api/events?run_id=$RUN"            # live SSE stream
curl -s $BASE/api/runs/$RUN/transcript | jq        # per-agent event transcript

# 4. control (as needed)
curl -s -X POST $BASE/api/runs/$RUN/pause
curl -s -X POST $BASE/api/runs/$RUN/resume
curl -s -X POST $BASE/api/runs/$RUN/cancel
curl -s -X POST $BASE/api/runs/$RUN/fork -H 'content-type: application/json' \
  -d '{"vector_ids":["radica.handle-backdate"],"target_testnet_id":"'$TN'"}'
# CLI: freenet-loophole run pause|resume|cancel|fork $RUN

# 5. results -> triage -> report
curl -s "$BASE/api/findings?run_id=$RUN" | jq -r '.[] | [.code,.severity,.status,.confidence,.title] | @tsv'
curl -s -X POST $BASE/api/reports -H 'content-type: application/json' \
  -d '{"run_id":"'$RUN'","format":"md","title":"Freenet vector sweep"}' | jq
```

Single-vector synchronous runs are simpler for one-off proofs: `POST /api/vectors/<id>/run` (or
`freenet-loophole vector run <id>`) creates a single-intent run, executes it, and returns `RunDetail` plus
`{finding, result}`. `freenet-loophole demo --gateways 1 --peers 2 [--vectors ...]` starts a testnet, runs all
implemented non-control vectors, prints findings and writes a report; `--serve` keeps the server up.

## Expected outcomes and failure modes

- A completed sweep shows intents `done` with results, findings linked to evidence, and `run.status`
  `completed`. `failed` carries `run.error`; `cancelled` leaves partial projections.
- A goal with no matching vectors or an unknown `vector_ids` entry should be rejected or produce no
  intents — inspect the plan event before assuming coverage.
- **Autonomous run budgets:** a run-level token or wall-clock overrun (the wall boundary is
  strictly `elapsed > max_wall_secs`; equality is not an overrun), or the current leading
  goals/planner agent exhausting its own token budget, **freezes** the tree — `run.frozen: true`,
  `freeze_reason`/`frozen_at` set (also visible in `run_context.run`), status stays
  `planning`/`running` (or `paused` if the operator also paused), live agents paused (not
  cancelled), intents stay open and the same planner/subagents are kept. Freezing, grants and
  Resume only look at the **current tree** (the live planner, else the adopted terminal planner
  root, else the goals root and its non-superseded descendants): historic/superseded/dead-tree
  agents are ignored, and outdated failed goals/planner roots are upgraded first.
  `POST /api/runs/:id/tokens` / `.../wall` lift the overrun and, when the run is not paused, the
  **same** agents resume automatically (`run` SSE actions `frozen`/`unfrozen`; no fresh planner, no
  manual Resume). The grant response's `stays_frozen` says whether another limit is still over or
  the run is paused; `paused` reports operator pause. If the operator also paused the run, grants
  raise budgets and top up token-limited failed agents only — those agents are listed in
  `deferred_agents` and not resumed — and `POST /api/runs/:id/resume` unfreezes and resumes them
  once both limits are green (`resume requested; frozen run unfreezes and resumes the frozen
  agents automatically`); if a limit is still over, Resume keeps the run frozen and returns
  `resume requested; run remains frozen until its budget/wall is green (<fresh reason>)`.
  `run.status: failed` is for hard failures (a non-token goals/planner failure, sidecar death),
  `max_rounds` exhaustion (wrap-up) or legacy data; a frozen run with no adoptable goals/planner
  root fails with `frozen run has no goals/planner agent root to adopt (the agent tree is gone);
  start a fresh run or fork`. Legacy failed token/wall runs still revive with a fresh planner.
  Vector runs: `max_steps` / `token_budget` exhaustion can leave intents `pending`/`skipped`;
  raise the budget or run the remaining vectors individually.
- A worker failure on one vector does not invalidate the others; check each intent's status and error.

## Evidence checklist

- [ ] Run id, creation request (`goal`, `vector_ids`, `planner`, `autonomy`, budgets), testnet id.
- [ ] Plan intents and per-intent vector/instance binding; event log (`GET /api/runs/<id>/events`).
- [ ] Findings and evidence ids produced by the run; any skipped/failed intents with reasons.
- [ ] For forks: parent run id and what changed (`goal`/`vector_ids`/target).
- [ ] Report id/hash when generated from the run.

## Pitfalls

- **No running testnet:** runs need a target; start (or restart) one first. Persisted running
  testnets auto-restore after a workbench restart; a stopped/failed testnet can be brought back
  under the same id/name with `testnet_restart` / `POST /api/testnets/:id/restart` (or the UI
  **Restart** button). Don't create a run against a stopped testnet and read failures as vector
  results.
- **Destructive vectors share state:** a board cap flood destroys the board state that a metadata or
  equal-bump vector needs. Run those on separate instances (or restore from a snapshot) rather than
  assuming per-vector isolation inside one instance.
- **Cancel is not rollback:** contracts already updated on the testnet stay updated; start a fresh testnet
  or instance for a clean rerun.
- **Pause is cooperative:** in-flight work can finish; wait for the pause event/status before assuming
  quiescence.
- **Frozen ≠ failed:** `run.frozen` is an automatic pause on a token/wall overrun, not a failure;
  **Add tokens** / **Extend wall clock** unfreeze the same agents (both limits must be green if
  both were overrun), unless the operator also paused the run: then grants raise budgets/top up
  token-limited agents (`deferred_agents`) without resuming them, `stays_frozen` stays `true`, and
  **Resume** unfreezes once the limits are green. Check `run.frozen`/`freeze_reason` (and
  `run_context.run`) plus the SSE `frozen`/`unfrozen` actions; don't re-pin, restart or replace a
  frozen run just because agents are paused.
- **LLM planner drift:** for audit reproducibility prefer `deterministic`; record `model` and planner when
  LLM mode is used.
- **Stale run views:** findings/evidence are projections; refresh `GET /api/runs/:id` after the run
  reaches a terminal status.

## Related

`mcp-and-api-driving`, `freenet-testnet-harness`, `freenet-vector-catalog`, `evidence-and-findings`,
`exploit-report-authoring`.
