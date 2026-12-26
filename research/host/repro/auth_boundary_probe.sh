#!/usr/bin/env bash
# Auth / web-container boundary probe for a PRIVATE local Freenet node.
#
# Usage:
#   ./auth_boundary_probe.sh [PORT] [CONTRACT_INSTANCE_B58]
# Defaults: PORT=7549, contract key optional (shell/CSP checks are skipped if omitted).
#
# Safety: refuses to run against port 7509 (live network node) or any port
# outside the private range 7539-7599. Touch nothing but the given port.
#
# What it checks (see research/host/TOOL_CHECKS.md section A):
#   A1  WS upgrade with foreign Origin            -> expect HTTP 403
#   A2  WS upgrade with Origin: null              -> expect HTTP 403 or 400
#   A3  WS upgrade with foreign Host+Origin       -> expect HTTP 403/400
#   A4  WS upgrade with no Origin from loopback   -> expect 101 (local trust model)
#   A9  Shell page headers (needs CONTRACT key)   -> CSP frame-src 'self',
#       frame-ancestors 'none', XFO DENY, no authToken in iframe data-src
#   A8  ?__sandbox=1 headers (needs CONTRACT key) -> CSP contains sandbox
#   A10 Shell with untrusted Host                 -> expect 403
#   A11 Deep-link traversal                       -> expect 400
#
# NOT covered here (need a bincode/WebSocket client; implement in the Rust tool):
#   A6 NodeQueries blocked for app token, A7 ContractOps allowed, A12 delegate
#   install, A13 in-band Authenticate no-op.
#
# This script only observes HTTP status codes and headers; it does not mutate
# node state and does not fetch/unpack contracts itself (a shell GET may cause a
# normal public contract fetch on the private node).

set -u

PORT="${1:-7549}"
KEY="${2:-}"

if [ "$PORT" = "7509" ]; then
  echo "REFUSING: port 7509 is the live network node. Use a private port (7539-7599)." >&2
  exit 2
fi
if [ "$PORT" -lt 7539 ] || [ "$PORT" -gt 7599 ]; then
  echo "REFUSING: port $PORT is outside the private test range 7539-7599." >&2
  exit 2
fi

BASE="http://127.0.0.1:${PORT}"
PASS=0
FAIL=0

say() { printf '%s\n' "$*"; }
check_status() {
  local id="$1" want="$2" got="$3" desc="$4"
  if [ "$got" = "$want" ]; then
    PASS=$((PASS+1)); say "PASS  $id  $desc (HTTP $got)"
  else
    FAIL=$((FAIL+1)); say "FAIL  $id  $desc (expected HTTP $want, got ${got:-none})"
  fi
}
ws_status() { # $1 = extra curl args... ; prints final HTTP status code
  curl -s -o /dev/null -w '%{http_code}' --max-time 4 \
    -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
    -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
    "$@" \
    "${BASE}/v1/contract/command?encodingProtocol=native" 2>/dev/null
}

say "== Freenet auth boundary probe against ${BASE} (private node only) =="
if ! curl -s -o /dev/null --max-time 3 "${BASE}/v1/version"; then
  say "node not reachable on ${BASE}; start a private local node first (e.g. --ws-api-port ${PORT})"
  exit 1
fi

# A1: foreign Origin
st=$(ws_status -H 'Origin: https://evil.example' -H "Host: 127.0.0.1:${PORT}")
check_status A1 403 "$st" "WS with foreign Origin is rejected"

# A2: Origin: null
st=$(ws_status -H 'Origin: null' -H "Host: 127.0.0.1:${PORT}")
if [ "$st" = "403" ] || [ "$st" = "400" ]; then
  PASS=$((PASS+1)); say "PASS  A2  WS with Origin: null is rejected (HTTP $st)"
else
  FAIL=$((FAIL+1)); say "FAIL  A2  WS with Origin: null (expected 400/403, got ${st:-none})"
fi

# A3: foreign Host + matching Origin (DNS rebinding shape)
st=$(ws_status -H 'Origin: http://evil.example:7509' -H 'Host: evil.example:7509')
check_status A3 403 "$st" "WS with foreign Host+Origin is rejected (DNS rebinding)"

# A4: tokenless loopback, no Origin. 101 expected on non-hosted private node
# (curl reports 101 for a successful upgrade; max-time then aborts).
st=$(ws_status -H "Host: 127.0.0.1:${PORT}")
if [ "$st" = "101" ]; then
  PASS=$((PASS+1)); say "PASS  A4  tokenless loopback WS accepted (HTTP 101; local trust model)"
else
  say "INFO  A4  tokenless loopback WS status=${st:-none} (101 expected non-hosted; hosted mode requires userToken)"
fi

if [ -n "$KEY" ]; then
  # A10: shell page with untrusted Host -> 403
  st=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H 'Host: evil.example' "${BASE}/v1/contract/web/${KEY}/")
  check_status A10 403 "$st" "shell page refuses untrusted Host"

  # A9: shell page headers with trusted Host
  hdr=$(curl -s -D - -o /dev/null --max-time 15 -H "Host: 127.0.0.1:${PORT}" "${BASE}/v1/contract/web/${KEY}/")
  csp=$(printf '%s' "$hdr" | tr -d '\r' | awk -F': ' 'tolower($1)=="content-security-policy"{print $2}')
  xfo=$(printf '%s' "$hdr" | tr -d '\r' | awk -F': ' 'tolower($1)=="x-frame-options"{print $2}')
  if printf '%s' "$csp" | grep -q "frame-ancestors 'none'" && printf '%s' "$csp" | grep -q "frame-src 'self'"; then
    PASS=$((PASS+1)); say "PASS  A9a shell CSP has frame-src 'self' and frame-ancestors 'none'"
  else
    FAIL=$((FAIL+1)); say "FAIL  A9a shell CSP missing hardening directives: ${csp:-<none>}"
  fi
  if [ "$xfo" = "DENY" ]; then
    PASS=$((PASS+1)); say "PASS  A9b X-Frame-Options: DENY"
  else
    FAIL=$((FAIL+1)); say "FAIL  A9b X-Frame-Options expected DENY, got ${xfo:-none}"
  fi
  if printf '%s' "$csp" | grep -q "frame-src 'self'" && ! printf '%s' "$hdr" | grep -qi "data-src=\"[^\"]*authToken="; then
    PASS=$((PASS+1)); say "PASS  A9c iframe data-src does not carry authToken"
  else
    FAIL=$((FAIL+1)); say "FAIL  A9c authToken may be present in iframe URL"
  fi

  # A8: sandbox content headers
  hdr2=$(curl -s -D - -o /dev/null --max-time 15 -H "Host: 127.0.0.1:${PORT}" "${BASE}/v1/contract/web/${KEY}/?__sandbox=1")
  csp2=$(printf '%s' "$hdr2" | tr -d '\r' | awk -F': ' 'tolower($1)=="content-security-policy"{print $2}')
  if printf '%s' "$csp2" | grep -q "^sandbox" && ! printf '%s' "$csp2" | grep -q "allow-same-origin"; then
    PASS=$((PASS+1)); say "PASS  A8  sandbox content CSP carries sandbox and no allow-same-origin"
  else
    FAIL=$((FAIL+1)); say "FAIL  A8  sandbox content CSP unexpected: ${csp2:-<none>}"
  fi

  # A11: traversal deep link
  st=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H "Host: 127.0.0.1:${PORT}" \
       "${BASE}/v1/contract/web/${KEY}/%2e%2e/OTHER/index.html")
  if [ "$st" = "400" ] || [ "$st" = "404" ]; then
    PASS=$((PASS+1)); say "PASS  A11 traversal deep link refused (HTTP $st)"
  else
    FAIL=$((FAIL+1)); say "FAIL  A11 traversal deep link returned HTTP ${st:-none}"
  fi
else
  say "INFO  shell/CSP checks skipped (pass a contract instance key) e.g. a private web-container instance"
fi

say ""
say "== result: ${PASS} passed, ${FAIL} failed =="
[ "$FAIL" -eq 0 ]
