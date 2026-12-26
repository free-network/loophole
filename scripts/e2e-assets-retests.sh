#!/usr/bin/env bash
# End-to-end smoke for contract assets + retests against a running workbench.
#
# Usage:
#   scripts/e2e-assets-retests.sh [--keep] [--skip-capture] [--timeout SECS] [--fixed-wasm PATH]
#
# Environment:
#   LOOPHOLE_URL        workbench base URL (default http://127.0.0.1:8787)
#   LOOPHOLE_NODE_WS    live Freenet node WS URL (default ws://127.0.0.1:7509/v1/contract/command)
#   LOOPHOLE_CAPTURE_KEY  real Calliope web contract key (default DPZS3nmaS8XRqLufy3cq4t2DWkfG8k22gi8jcbykRzAH)
#   LOOPHOLE_FIXED_WASM   reference-fixed calliope thread WASM (default /tmp/calliope-fixed-thread.wasm,
#                         built from docs/reports/fixtures/calliope-thread-fix.patch; see docs/reports)
#
# What it does (all targets are LAB testnets; the live node is only read with WS GET):
#   1. verifies the seeded contract-asset catalog (Calliope/Radica presets);
#   2. captures the real Calliope web contract read-only from ws://127.0.0.1:7509;
#   3. uploads a "fixed" reference version of calliope_thread (eviction guard patch) and
#      imports the affected (preset rooms) version into a fresh lab testnet;
#   4. runs the calliope.thread-cap-eviction oracle against the affected instance to create
#      a confirmed finding, with clean_room_retest=high_critical enabled first so the
#      workbench auto-creates a clean-room retest (restricted loophole-retester agent);
#   5. waits for the clean-room verdict (expected: reproduced) and the retester transcript;
#   6. starts a fix/regression retest against the fixed version (expected: fixed, finding
#      status becomes fixed, fixed version linked);
#   7. resets clean_room_retest=off and stops the lab testnets it created.
# Exit code 0 only when every expectation holds.
set -euo pipefail
BASE="${LOOPHOLE_URL:-http://127.0.0.1:8787}"
BASE="${BASE%/}"
NODE_WS="${LOOPHOLE_NODE_WS:-ws://127.0.0.1:7509/v1/contract/command}"
CAPTURE_KEY="${LOOPHOLE_CAPTURE_KEY:-DPZS3nmaS8XRqLufy3cq4t2DWkfG8k22gi8jcbykRzAH}"
FIXED_WASM="${LOOPHOLE_FIXED_WASM:-/tmp/calliope-fixed-thread.wasm}"
KEEP=0
SKIP_CAPTURE=0
TIMEOUT=900
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) KEEP=1 ;;
    --skip-capture) SKIP_CAPTURE=1 ;;
    --timeout) TIMEOUT="${2:?}"; shift ;;
    --fixed-wasm) FIXED_WASM="${2:?}"; shift ;;
    -h|--help) sed -n '2,33p' "$0"; exit 0 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
  shift
done

say() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }
fail() { printf '\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "missing command: $1"; }
jget() { jq -r "$1"; }

need curl
need jq
need xxd
need base64

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[ -f "$FIXED_WASM" ] || fail "reference-fixed thread wasm not found at $FIXED_WASM (build it from docs/reports/fixtures/calliope-thread-fix.patch; see docs/reports/assets-retests-e2e-report.md)"
[ -f "$REPO/assets/states/calliope_thread_3rS9sW.params" ] || fail "missing assets/states/calliope_thread_3rS9sW.params"

CREATED_TESTNETS=()
cleanup() {
  if [ "$KEEP" = "1" ]; then
    echo "kept testnets: ${CREATED_TESTNETS[*]:-none}"
    return
  fi
  for tn in "${CREATED_TESTNETS[@]:-}"; do
    [ -n "$tn" ] || continue
    curl -fsS -X DELETE "$BASE/api/testnets/$tn" >/dev/null 2>&1 || true
  done
}
trap cleanup EXIT

poll_retest() { # $1 = retest id, $2 = expected final verdict (or empty), $3 = label
  local rid="$1" want="$2" label="$3" deadline=$(( $(date +%s) + TIMEOUT ))
  local row status verdict
  while :; do
    row="$(curl -fsS "$BASE/api/retests/$rid")" || fail "GET /api/retests/$rid failed"
    status="$(echo "$row" | jq -r '.status // empty')"
    verdict="$(echo "$row" | jq -r '.verdict // empty')"
    echo "  [$label] status=$status verdict=${verdict:-—}"
    case "$status" in
      completed|failed|cancelled) break ;;
    esac
    if [ "$(date +%s)" -ge "$deadline" ]; then
      fail "$label retest $rid did not finish within ${TIMEOUT}s (status=$status)"
    fi
    sleep 4
  done
  [ "$status" = "completed" ] || fail "$label retest $rid ended $status (error: $(echo "$row" | jq -r '.error // "—"'))"
  if [ -n "$want" ] && [ "$verdict" != "$want" ]; then
    fail "$label retest $rid verdict is '${verdict:-—}', expected '$want'"
  fi
}

say "workbench health"
health="$(curl -fsS -m 10 "$BASE/api/health")" || fail "workbench not reachable at $BASE"
echo "$health" | jq -c '{ok,version,llm_configured,llm_model,active_testnets,data_dir}'
[ "$(echo "$health" | jq -r .ok)" = "true" ] || fail "health not ok"
LLM_OK="$(echo "$health" | jq -r .llm_configured)"

say "1. seeded contract assets"
assets="$(curl -fsS "$BASE/api/assets")" || fail "GET /api/assets failed"
echo "$assets" | jq -c '{count, kinds: (.assets // [] | group_by(.kind) | map({(.[0].kind): length}) | add), names: (.assets // [] | map(.name) | .[0:10])}'
WEB_ID="$(echo "$assets" | jq -r '.assets[] | select(.name | test("web"; "i")) | .id' | head -1)"
THREAD_ID="$(echo "$assets" | jq -r '.assets[] | select(.name | test("thread"; "i")) | .id' | head -1)"
[ -n "$WEB_ID" ] || fail "no calliope web asset seeded"
[ -n "$THREAD_ID" ] || fail "no calliope thread asset seeded"
echo "web asset: $WEB_ID"
echo "thread asset: $THREAD_ID"
curl -fsS "$BASE/api/assets/$THREAD_ID" | jq -c '{name: .asset.name, versions: [.versions[] | {id, label, source, artifact_id}]}'

say "2. real-world capture (read-only WS GET from the live node)"
if [ "$SKIP_CAPTURE" = "1" ]; then
  echo "skipped (--skip-capture)"
else
  cap="$(curl -fsS -X POST "$BASE/api/assets/$WEB_ID/capture" -H 'content-type: application/json' \
    -d "{\"contract_key\":\"$CAPTURE_KEY\",\"node_url\":\"$NODE_WS\",\"label\":\"live 7509 read-only capture\",\"notes\":\"scripts/e2e-assets-retests.sh\"}")" \
    || fail "read-only capture failed (is the live node reachable at $NODE_WS?)"
  echo "$cap" | jq -c '{verification: (.verification | {mode, key_match, wasm_len, state_hash, state_len}), version: {id: .version.id, source: .version.source, label: .version.label}, deployment: {id: .deployment.id, environment: .deployment.environment, contract_key: .deployment.contract_key}, created, warnings}'
  [ "$(echo "$cap" | jq -r '.verification.key_match')" = "true" ] || fail "capture key verification failed"
  [ "$(echo "$cap" | jq -r '.version.source')" = "real_world" ] || fail "captured version is not source=real_world"
  [ "$(echo "$cap" | jq -r '.deployment.environment')" = "real" ] || fail "captured deployment is not environment=real"
  REAL_WEB_VER="$(echo "$cap" | jq -r '.version.id')"
  echo "captured real_world web version: $REAL_WEB_VER"
fi

say "3. upload a fixed reference version of calliope_thread + import the affected version"
# Large payloads (WASM base64 ~0.5 MB, state hex ~0.4 MB) exceed the per-argument
# kernel limit, so build the JSON body from files instead of --arg.
TMPD="$(mktemp -d)"
trap 'rm -rf "$TMPD"; cleanup' EXIT
xxd -p "$REPO/assets/states/calliope_thread_3rS9sW.params" | tr -d '\n' > "$TMPD/params.txt"
xxd -p "$REPO/assets/states/calliope_thread_3rS9sW.state" | tr -d '\n' > "$TMPD/state.txt"
base64 -w0 "$FIXED_WASM" > "$TMPD/wasm.b64"
jq -n --rawfile wasm "$TMPD/wasm.b64" --rawfile params "$TMPD/params.txt" --rawfile state "$TMPD/state.txt" \
  '{label: "reference-fix (eviction guard)", source: "fixed", wasm_base64: $wasm, params_hex: $params, state_hex: $state, notes: "Reference fix for FDA-C-01 (reject updates that would evict existing posts); built from reconstructed/calliope-thread with docs/reports/fixtures/calliope-thread-fix.patch."}' > "$TMPD/fixed-version.json"
FIXED_VER="$(curl -fsS -X POST "$BASE/api/assets/$THREAD_ID/versions" -H 'content-type: application/json' --data-binary @"$TMPD/fixed-version.json" | jq -r '.id // .version.id')" \
  || fail "upload fixed version failed"
[ -n "$FIXED_VER" ] && [ "$FIXED_VER" != "null" ] || fail "upload fixed version returned no id"
echo "fixed version: $FIXED_VER"

AFF_VER="$(curl -fsS "$BASE/api/assets/$THREAD_ID" | jq -r '.versions[] | select(.artifact_id == "preset-calliope-thread-rooms") | .id' | head -1)"
if [ -z "$AFF_VER" ]; then
  AFF_VER="$(curl -fsS "$BASE/api/assets/$THREAD_ID" | jq -r '.versions[] | select(.source == "preset") | .id' | head -1)"
fi
[ -n "$AFF_VER" ] || fail "no affected (preset) thread version found"
echo "affected version: $AFF_VER"

imp="$(curl -fsS -X POST "$BASE/api/assets/$THREAD_ID/import" -H 'content-type: application/json' \
  -d "{\"version_id\":\"$AFF_VER\",\"name\":\"e2e affected thread\",\"create_testnet\":true,\"testnet_name\":\"e2e-assets-retests\"}")" \
  || fail "asset import to lab testnet failed"
echo "$imp" | jq -c '{testnet: {id: .testnet.id, name: .testnet.name, status: .testnet.status}, instance: {id: .instance.id, instance_id_b58: .instance.instance_id_b58}, deployment: .deployment.id, artifact: .artifact.id}'
TN_AFF="$(echo "$imp" | jq -r '.testnet.id')"
INST_AFF="$(echo "$imp" | jq -r '.instance.id')"
CREATED_TESTNETS+=("$TN_AFF")

say "4. oracle run against the affected lab instance (creates a confirmed finding)"
# Enable automatic clean-room retests for high/critical confirmed findings BEFORE the oracle runs.
curl -fsS -X PUT "$BASE/api/settings" -H 'content-type: application/json' \
  -d '{"key":"clean_room_retest","value":"high_critical"}' | jq -c '{ok, clean_room_retest: .settings.clean_room_retest, apply: (.apply // null)}'
reset_clean_room_setting() {
  curl -fsS -X PUT "$BASE/api/settings" -H "content-type: application/json" -d '{"key":"clean_room_retest","value":"off"}' >/dev/null 2>&1 || true
}
trap 'reset_clean_room_setting; rm -rf "$TMPD"; cleanup' EXIT

vr="$(curl -fsS -X POST "$BASE/api/vectors/calliope.thread-cap-eviction/run" -H 'content-type: application/json' \
  -d "{\"testnet_id\":\"$TN_AFF\",\"instance_id\":\"$INST_AFF\"}")" || fail "oracle vector run failed"
echo "$vr" | jq -c '{run: .run.id, status: .run.status, findings: [.findings[] | {id, code, status, severity, title}]}'
FID="$(echo "$vr" | jq -r '.findings[0].id // empty')"
[ -n "$FID" ] || fail "oracle run produced no finding"
[ "$(curl -fsS "$BASE/api/findings/$FID" | jq -r '.finding.status')" = "confirmed" ] || fail "finding $FID is not confirmed"
# The import testnet is no longer needed: stop it so the clean-room/fix retests have lab
# slots (the lab limit is 3 running/starting testnets, and a server may already run a primary).
curl -fsS -X DELETE "$BASE/api/testnets/$TN_AFF" >/dev/null 2>&1 || true
echo "stopped import testnet $TN_AFF (frees a lab testnet slot)"

say "5. auto clean-room retest (restricted loophole-retester agent)"
CR_ID=""
deadline=$(( $(date +%s) + 60 ))
while [ -z "$CR_ID" ] && [ "$(date +%s)" -lt "$deadline" ]; do
  CR_ID="$(curl -fsS "$BASE/api/findings/$FID/retests" | jq -r '.retests[] | select(.mode == "auto_clean_room" or .mode == "clean_room") | .id' | head -1)"
  [ -n "$CR_ID" ] || sleep 3
done
if [ -z "$CR_ID" ]; then
  if [ "$LLM_OK" = "true" ]; then
    fail "auto clean-room retest was not created for confirmed finding $FID"
  fi
  echo "no LLM configured on the server: skipping the clean-room retest E2E (needs the DeepSeek key for the retester agent)"
else
  echo "clean-room retest: $CR_ID"
  poll_retest "$CR_ID" "reproduced" "clean-room"
  curl -fsS "$BASE/api/retests/$CR_ID" | jq -c '{id, mode, status, verdict, negative_control: (.negative_control // "" | .[0:160]), summary: (.summary // "" | .[0:200]), agent_id, testnet_id, instance_id, transcript_available: .transcript.available}'
  AGENT_ID="$(curl -fsS "$BASE/api/retests/$CR_ID" | jq -r '.agent_id // empty')"
  [ -n "$AGENT_ID" ] || fail "clean-room retest has no retester agent id"
  curl -fsS "$BASE/api/retests/$CR_ID/transcript" | jq -c '{retest_id, agent_id, available, messages: ((.transcript.messages // []) | length)}'
  CR_TN="$(curl -fsS "$BASE/api/retests/$CR_ID" | jq -r '.testnet_id // empty')"
  if [ -n "$CR_TN" ]; then
    # Free the clean-room testnet slot for the fix retest (history keeps the stopped id).
    curl -fsS -X DELETE "$BASE/api/testnets/$CR_TN" >/dev/null 2>&1 || true
    echo "stopped clean-room testnet $CR_TN (frees a lab testnet slot)"
  fi
fi

say "6. fix/regression retest against the fixed reference version"
r1="$(curl -fsS -X POST "$BASE/api/findings/$FID/retests" -H 'content-type: application/json' \
  -d "{\"mode\":\"fix\",\"version_id\":\"$FIXED_VER\",\"notes\":\"e2e: verify the eviction-guard reference fix\"}")" \
  || fail "fix retest start failed"
echo "$r1" | jq -c '{created, retest: {id: .retest.id, mode: .retest.mode, status: .retest.status, version_id: .retest.version_id}}'
FIX_ID="$(echo "$r1" | jq -r '.retest.id')"
poll_retest "$FIX_ID" "fixed" "fix"
curl -fsS "$BASE/api/retests/$FIX_ID" | jq -c '{id, mode, status, verdict, version_id, testnet_id, instance_id, summary: (.summary // "" | .[0:240]), finding: .finding}'
FIX_TN="$(curl -fsS "$BASE/api/retests/$FIX_ID" | jq -r '.testnet_id // empty')"
[ -n "$FIX_TN" ] && CREATED_TESTNETS+=("$FIX_TN")

say "7. finding + assets + retests after the fix retest"
curl -fsS "$BASE/api/findings/$FID" | jq -c '{finding: {id: .finding.id, status: .finding.status, asset_ids: .finding.asset_ids}, assets: [.assets[] | {asset: .asset.name, role: .link.role, version_id: .link.version_id}], retests: [.retests[] | {id, mode, status, verdict, negative_control: (.negative_control != null)}]}'
[ "$(curl -fsS "$BASE/api/findings/$FID" | jq -r '.finding.status')" = "fixed" ] || fail "finding $FID status did not become fixed"
[ "$(curl -fsS "$BASE/api/findings/$FID" | jq '[.assets[] | select(.link.role == "fixed")] | length')" -ge 1 ] || fail "fixed version was not linked to the finding"
curl -fsS "$BASE/api/retests?finding_id=$FID" | jq -c '{count, retests: [.retests[] | {id, mode, status, verdict}]}'
curl -fsS "$BASE/api/assets/$THREAD_ID" | jq -c '{asset: .asset.name, counts, retests: [.retests[] | {id, mode, status, verdict}]}'

say "OK — assets + retests E2E passed"
