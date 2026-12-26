#!/usr/bin/env bash
# End-to-end smoke for autonomous agent runs against a running workbench.
#
# Usage:
#   scripts/e2e-autonomous.sh [goal] [--no-testnet] [--timeout SECS] [--workers N] [--keep]
#
# Environment:
#   LOOPHOLE_URL   workbench base URL (default http://127.0.0.1:8787)
#   LOOPHOLE_LLM_API_KEY / base_url / model must be configured on the server (.env or settings).
#
# The script (re)uses a running testnet (starts a 1-gateway/2-peer one when none is running),
# launches an autonomous run, polls until it reaches a terminal status, and prints goals,
# agents, tool calls, facts, findings and any approvals. Exit code 0 only on `completed`.
set -euo pipefail
BASE="${LOOPHOLE_URL:-http://127.0.0.1:8787}"
BASE="${BASE%/}"
GOAL="Audit the deployed Calliope/Radica contracts: map the targets, confirm exploitable issues with oracle vectors where possible, and record evidence-backed facts and candidate findings."
USE_TESTNET=1
TIMEOUT=900
WORKERS=2
ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --no-testnet) USE_TESTNET=0 ;;
    --timeout) TIMEOUT="${2:?}"; shift ;;
    --workers) WORKERS="${2:?}"; shift ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    -*) echo "unknown option $1" >&2; exit 2 ;;
    *) ARGS+=("$1") ;;
  esac
  shift
done
if [ "${#ARGS[@]}" -gt 0 ]; then GOAL="${ARGS[*]}"; fi

say() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }
fail() { printf '\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

health="$(curl -fsS -m 10 "$BASE/api/health")" || fail "workbench not reachable at $BASE"
echo "$health" | jq -c '{ok,version,llm_configured,llm_model,active_testnets,data_dir}'
[ "$(echo "$health" | jq -r .ok)" = "true" ] || fail "health not ok"
[ "$(echo "$health" | jq -r .llm_configured)" = "true" ] || fail "LLM not configured on the server (set LOOPHOLE_LLM_API_KEY in .env/settings)"

say "testnet"
TN="$(curl -fsS "$BASE/api/testnets" | jq -r '[.[] | select(.status=="running")][0].id // empty')"
if [ -z "$TN" ]; then
  if [ "$USE_TESTNET" = "0" ]; then
    fail "no running testnet and --no-testnet was given"
  fi
  echo "starting a 1-gateway + 2-peer testnet…"
  TN="$(curl -fsS -X POST "$BASE/api/testnets" -H 'content-type: application/json' \
    -d '{"name":"e2e-autonomous","gateways":1,"peers":2}' | jq -r .id)"
  for _ in $(seq 1 60); do
    st="$(curl -fsS "$BASE/api/testnets/$TN" | jq -r .status)"
    [ "$st" = "running" ] && break
    [ "$st" = "failed" ] && fail "testnet $TN failed to start"
    sleep 2
  done
  [ "$(curl -fsS "$BASE/api/testnets/$TN" | jq -r .status)" = "running" ] || fail "testnet $TN did not become running"
fi
echo "testnet: $TN"

say "create autonomous run"
body="$(jq -nc --arg goal "$GOAL" --arg tn "$TN" --argjson workers "$WORKERS" '{
  goal: $goal,
  mode: "autonomous",
  goal_mode: "decompose",
  target_testnet_id: $tn,
  worker_count: $workers,
  allow_nix: false,
  network_default: "lab+web",
  max_tool_calls: 200,
  max_wall_secs: 900,
  max_rounds: 8,
  max_agents: ($workers + 3),
  token_budget: 1200000
}')"
RUN="$(curl -fsS -X POST "$BASE/api/runs" -H 'content-type: application/json' -d "$body" | jq -r .id)"
echo "run: $RUN"
echo "hint: watch it in the UI at $BASE/#/runs/$RUN"

say "wait for completion (timeout ${TIMEOUT}s)"
start=$(date +%s)
while :; do
  now=$(date +%s); elapsed=$((now - start))
  detail="$(curl -fsS "$BASE/api/runs/$RUN")"
  st="$(echo "$detail" | jq -r .run.status)"
  goals="$(echo "$detail" | jq -r '.goals | length')"
  closed="$(echo "$detail" | jq -r '[.goals[] | select(.status=="proven" or .status=="abandoned" or .status=="exhausted")] | length')"
  agents="$(echo "$detail" | jq -r '.subnet_agents | length')"
  calls="$(echo "$detail" | jq -r '.tool_calls | length')"
  facts="$(echo "$detail" | jq -r '.facts | length')"
  findings="$(echo "$detail" | jq -r '.findings | length')"
  pending="$(echo "$detail" | jq -r '[.approvals[] | select(.status=="pending")] | length')"
  printf '[%4ds] status=%s goals=%s/%s closed agents=%s tool_calls=%s facts=%s findings=%s pending_approvals=%s\n' \
    "$elapsed" "$st" "$closed" "$goals" "$agents" "$calls" "$facts" "$findings" "$pending"
  case "$st" in
    completed|failed|cancelled) break ;;
  esac
  if [ "$elapsed" -ge "$TIMEOUT" ]; then
    echo "timed out after ${TIMEOUT}s; cancelling run"
    curl -fsS -X POST "$BASE/api/runs/$RUN/cancel" -H 'content-type: application/json' -d '{}' >/dev/null || true
    fail "run did not finish within ${TIMEOUT}s"
  fi
  sleep 5
done

say "run summary"
curl -fsS "$BASE/api/runs/$RUN" | jq '{
  run: (.run | {id, status, kind, goal_mode, planner, model, worker_count, error, summary, started_at, finished_at, tokens_used, token_budget}),
  goals: [.goals[] | {id, title, status, source, acceptance, finding_id, evidence_ids, close_reason}],
  constraints: [.constraints[] | {kind, text, source}],
  subnet_agents: [.subnet_agents[] | {agent_id, parent_agent_id, type, role, status, report}],
  tool_calls: [.tool_calls[] | {tool, status, exit_code, duration_ms, network, error}],
  approvals: [.approvals[] | {tool, status, reason, decided_by}],
  facts: [.facts[] | {id, goal_id, intent_id, text, source, confidence, evidence_ids}],
  findings: [.findings[] | {id, code, title, severity, status, source, vector_id, evidence_ids}],
  intents: [.intents[] | {id, title, status, assigned_agent_id, result_summary, outcome}]
}'

# Show a few tool call outputs (most recent sandbox calls) for human verification.
say "sample tool calls"
for cid in $(curl -fsS "$BASE/api/runs/$RUN/tool-calls" | jq -r '[.[] | select(.tool|test("sandbox_exec|get_freenet_source"))] | .[-3:] | .[].call_id'); do
  curl -fsS "$BASE/api/runs/$RUN/tool-calls/$cid" | jq -c '{tool, status, exit_code, duration_ms, network, args_digest, sandbox: (.sandbox | keys)}'
done

st="$(curl -fsS "$BASE/api/runs/$RUN" | jq -r .run.status)"
if [ "$st" != "completed" ]; then
  fail "run $RUN ended with status $st"
fi

say "generate report"
curl -fsS -X POST "$BASE/api/reports" -H 'content-type: application/json' \
  -d "{\"run_id\":\"$RUN\",\"format\":\"md\",\"title\":\"Autonomous run E2E\"}" | jq -c '{id, title, format, path, sha256, size}'

say "OK — autonomous run $RUN completed"
echo "workspace: $BASE/api/runs/$RUN/workspace"
echo "report list: $BASE/api/reports"
echo "note: the testnet, run, workspace and report were left in place (inspect them in the UI)."
