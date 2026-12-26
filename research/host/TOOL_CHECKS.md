# Tool checks derived from the host audit

Concrete checks for the freenet-loophole Rust tool. Each lists: what to run, which
host code it exercises, expected `PASS`/`VULN` signal, and safety. All network
probes MUST run on private local nodes (ports 7539+ / 31380+); never 7509.

Legend: `VULN` = finding confirmed; `RISK` = precondition/design flag;
`INFO` = recorded for the vector catalog.

---

## A. Auth / web-container boundary preflight (no contract needed)

Target: a private local node started in non-hosted mode on `127.0.0.1:7549`
(and optionally a hosted-mode node on another private port). Use
`repro/auth_boundary_probe.sh` as the starting point.

| ID | Check | Expected on hardened build | Finding if not |
|---|---|---|---|
| A1 | WS upgrade with `Origin: https://evil.example` to `/v1/contract/command?encodingProtocol=native` | HTTP 403 `WebSocket connections from this origin are not allowed` | CSWSH (critical) |
| A2 | WS upgrade with `Origin: null` | HTTP 403 | sandbox-origin abuse |
| A3 | WS upgrade with `Host: evil.example` + matching `Origin: http://evil.example` | refused (Origin/Host not trusted) | DNS rebinding |
| A4 | WS upgrade with no `Origin`, no token, from loopback | accepted (local trust model) | INFO; document |
| A5 | WS upgrade from a **non-loopback private IP** to a non-hosted LAN-bound node, no token | accepted by `private_network_filter`; `connection_scope=Remote` but NodeQueries/DelegateOps still usable | RISK — deployment; warn if node bound LAN without hosted mode |
| A6 | With a shell token for contract K: send `ClientRequest::NodeQueries(...)` | error `NodeQueries is not available to contract web applications` | info leak (high) |
| A7 | With a shell token for K: `ContractOp::Get` for K and for another contract | allowed | INFO (expected) |
| A8 | `GET /v1/contract/web/<key>/?__sandbox=1` response headers | `Content-Security-Policy` contains `sandbox`, no `allow-same-origin`; no token body | sandbox escape |
| A9 | `GET /v1/contract/web/<key>/` (trusted Host) response headers | `Content-Security-Policy` has `frame-src 'self'` and `frame-ancestors 'none'`; `X-Frame-Options: DENY`; cookie `HttpOnly; SameSite=Strict`; token in `Authorization` header; iframe `data-src` does not contain `authToken` | token theft / framing |
| A10 | Same shell request with `Host: evil.example` | 403 untrusted host | DNS rebinding |
| A11 | Deep link `/v1/contract/web/<K>/%2e%2e/<K2>/index.html` and `%252e%252e` | 400; no cross-contract iframe | cross-contract token confusion |
| A12 | WS upgrade using a token for K, then open DelegateOp `RegisterDelegate` | allowed; requires user-visible prompt? (currently not) | RISK catalog |
| A13 | WS `ClientRequest::Authenticate` in-band after connecting as K | must not change identity/token | identity spoof |

Tool behaviour: run A1–A3/A6/A8–A11 automatically as preflight against the
operator's node; print a capabilities table (what a malicious site with its own
token can do) for the vector catalog.

Implementation notes:
- Token mint requires a valid contract fetch; pick a target web-container key or
  upload a tiny web-container test bundle to the private node.
- Parse CSP headers exactly; `frame-src 'self'` is load-bearing for A9/A11 and
  for the bridge `event.source`-only trust (see FDA-H-09 residual 1).
- Never log raw tokens; treat `origin_contracts` values as credentials.

---

## B. Static WASM preflight (offline, before any network probe)

Run against each target WASM + params (no node needed). Produces the contract
profile used by later probes.

| ID | Check | How | Signal |
|---|---|---|---|
| B1 | Export marker | `wasm-objdump -x` / wasmparser: look for `__frnt__update_validates` with type `() -> i32` | `RISK` if present: host skips validate on updates (FDA-H-06). Targets: none of Calliope board/thread/blob/web-container export it (checked); river room-contract does. |
| B2 | Imports | `freenet::conformance::host_clock::imports_host_clock` / `fdev verify-merge`; also any non-standard imports | `RISK` host-clock / determinism; combines badly with B1 |
| B3 | `validate_state` vs merge consistency | For each fixture state S and update U: `validate_state(S)==Valid`; `update_state(S,[U])=S'`; `validate_state(S')`; compare fresh-install acceptance (`validate_state`) vs later merge acceptance | Record states accepted only by `validate_state`; `VULN` class if any (FDA-H-01) |
| B4 | Signature/authorization coverage | If the contract has signed entries (board removals/pins, thread removals, web container signatures): does `validate_state` verify them, or only `update_state`? | `VULN` if validate accepts unsigned/forged privileged entries (Calliope board: removals/pins not verified in validate_state; target finding owned by radica/Calliope; host oracle = first-install vs merge) |
| B5 | Delta idempotence | `update_state(S,[Delta D])` twice on same base; compare S1, S2 | If S2 != S1, mark lost-update-prone under host dedup/coalescing (FDA-H-03/04) |
| B6 | Full-state vs delta equivalence | For a delta D derived from a state, compare `update_state(S,[State(S1)])` and `update_state(S,[Delta(D)])` | Reveals host's post-merge full-state forwarding semantics (FDA-H-08) |
| B7 | StateAndDelta semantics | `update_state(S,[StateAndDelta{state:Sx,delta:Dx}])` where Dx adds effect not in Sx | Host drops delta (FDA-H-02): expect result = merge(S, Sx), effect of Dx absent. `VULN` host-level (probe P3) |
| B8 | Related state trust | For contracts reading `RelatedState`: does it verify supplied state (hash/signature/store lookup) or trust it? | `RISK` if it trusts; can be fed via client `RelatedStateAndDelta` (FDA-H-05) |
| B9 | Summary injectivity | Find S1 != S2 with `summarize_state(S1) == summarize_state(S2)` (vary fields: title, replies, bump, pins, ordering) | `RISK` anti-entropy treats as converged (FDA-H-04) |
| B10 | Delta coverage | For S1/S2 pairs: `get_state_delta(S1, summarize(S2))` vs actual diff | `VULN` if delta empty while S1 != S2 for fields the app cares about (board: bump/title/replies omitted because `state_delta` filters by id only) |
| B11 | `__frnt__update_validates` cache purity | If B1 present: does `validate_state` or `update_state` read clock/related state? | `VULN` stale trust cache (FDA-H-06) |
| B12 | State-size headroom | Largest valid state vs `MAX_STATE_SIZE` (50 MiB); check validate/merge don't blow up | DoS headroom; also contract caps (board 400 KiB) |

Calliope board specifics to encode (from `reconstructed/calliope-board/src/lib.rs`):
- `validate()` (177-212) checks canonical ordering, caps, `thread present despite
  removal`; no signature verification.
- `merge()` (214-255) verifies removal/pin signatures; silently drops bad ones.
- `update_state(UpdateData::State)` (332-336) merges, does not replace.
- `summarize()` (257-275) maps threads→bump, removed ids, pins→at_ms, horizon;
  omits title/preview/replies/created_ms.
- `state_delta()` (277-297) selects `threads` whose id is absent from peer
  summary; a changed bump/title/replies for an existing id is never sent.

---

## C. Network ordering / trust probes (private 1 gateway + 2 peers)

Use the local test-network harness (`freenet-test-network 0.1.25`, as in
`freenet-loophole/probes/net-spike`) or `freenet local` nodes on 7539+ / 31380+.
Each probe records: node states (bytes + hash), summaries, host error/log lines,
client responses, and elapsed time.

### P1 — First-install poison vs merge divergence (FDA-H-01)
Precondition: board wasm + params (attacker-owned or existing general board if
a node can be made not to host it).
1. On node A (no board instance): PUT `S_poison` = valid canonical state with a
   thread removed from `threads` and a zero-signature removal tombstone.
   Expect: accepted (validate_state only).
2. On node B that already holds honest state S_honest: send `S_poison` as
   `ContractRequest::Update { data: State(S_poison) }` (or re-PUT).
   Expect: B's output keeps thread X (merge drops bad-sig removal); B state != A
   state.
3. GET state + summary from A and B; report divergence and whether A accepted a
   state B would not produce.
4. Repeat with roles/first-contact via GET cache (P2).

Acceptance signal: `VULN` if A stores/accepts a state that B's merge path refuses
or diverges on; record as "first-install trust divergence".

### P2 — GET-reply poisoning (FDA-H-01)
Make a private node D fetch the contract from a controlled peer that answers
with `S_poison` (or use the target's GET path in a 3-node network). Verify D
installs it via `GetCacheWrite` → `PutQuery` → validate-only. Report if D serves
it.

### P3 — StateAndDelta delta-drop (FDA-H-02)
Send `Update { data: StateAndDelta { state: S_base_valid, delta: D_adds_entry } }`
to a hosted board; GET after. Expect: delta effect absent, success returned.
Also test `RelatedStateAndDelta` (should apply delta) to show asymmetry.

### P4 — Identical update coalescing / dedup windows (FDA-H-03, FDA-H-04)
Use a custom counter contract (or a contract with a non-idempotent delta) with
`update_state` = `+1` per delta. Then:
- (a) two WS clients send `Delta("+1")` concurrently (same bytes, same key);
  expect observed count = +1 (coalesced) OR +2 if timing outside window.
- (b) send `Delta("+1")` twice 5 s apart; expect second dropped by 60 s
  broadcast dedup if delivered as a broadcast; from same node client updates may
  bypass broadcast dedup locally, so also test cross-node delivery.
- (c) send `Delta("+1")` twice 5 min apart to a peer that applied the first
  (AppliedPayloads 15 min); expect second skipped at the receiver.
- (d) A,B,A payload pattern: send A, B, A; expect third A skipped.
Report each window when the host drops a legitimate repeated action; this is a
`RISK` on any non-idempotent target.

### P5 — Anti-entropy omission (FDA-H-04)
Two private nodes A and B hosting the board. Apply a broadcast-dropped change on
A that only changes a field omitted from the summary/delta (e.g. thread title or
replies, or bump with same id; e.g. block/drop A→B delivery, or update A while
B disconnected and reconnect). Wait one heartbeat/interest-sync cycle. Then:
- verify B still stale;
- verify A's `get_state_delta(A_state, B_summary)` is empty (reconstructed board
  behavior predicts empty for changed-id-only differences);
- report whether any SyncStateToPeer was emitted (host logs/metrics) and whether
  B converged.
Also test S1/S2 with identical summary bytes but different state: host
short-circuits on byte equality; no heal.

### P6 — Related-state injection (FDA-H-05)
Publish a minimal trusting contract (reads `UpdateData::RelatedState`) and a
related contract R with state R_honest. Send `Update { RelatedStateAndDelta {
related_to: R, state: b"forged", delta: D } }`. Expect the contract receives
`b"forged"`; report `VULN` for that contract class (client-supplied related
state accepted unvalidated). Current Calliope targets don't read related state.

### P7 — Concurrent two-origin updates / lost update (FDA-H-08)
Two clients on different nodes apply concurrent updates (board: add thread +
bump/remove same thread; or a counter/LWW custom contract). After broadcast +
heartbeat, compare final states for orderings A→B and B→A and concurrent.
Report non-commutative/lost updates. Also disconnect the forwarding target,
update on originator, reconnect, and check whether anti-entropy repairs it.
Record whether the originator's client got success despite failed forward.

### P8 — Re-PUT vs UPDATE equivalence (FDA-H-01/08)
Against an existing node, send S as client `PUT` vs client `UPDATE State(S)`.
Both should run `update_state` merge and then validate; verify (a) no replace,
(b) same result as merge. Against a fresh node, fresh PUT accepts validate-only.
Mismatch between the two = first-install trust difference.

---

## D. Postflight invariant checks (after every probe)

1. **Replay validate_state offline** on every state stored on every node: load
   each node's stored state bytes and run the target WASM's `validate_state`
   (offline harness). Report any state a node holds that its own validator
   rejects (`VULN` — host admitted invalid state, likely via marker/clock/recovery).
2. **Fork detector:** hash state bytes + summaries across nodes for the same
   contract key; report any divergence persisting after a full heartbeat cycle.
3. **First-install marker:** for each divergence, record how each node first
   learned the contract (PUT vs GET-cache vs broadcast vs resync) to attribute
   it to FDA-H-01.
4. **Merge safety:** for a state accepted by fresh install, run
   `update_state(empty_or_honest_peer_state, [State(S)])`; if output differs from
   S or errors, flag `VULN` first-install/merge mismatch.
5. **Dedup loss detector:** for any state-changing action the tool sent, confirm
   it is reflected in the final states of all expected nodes; if not, correlate
   with 60 s / 15 min windows and coalescing (FDA-H-03/04).
6. **Auth postflight:** assert no NodeQueries data was returned on an
   `origin_contract` connection; assert iframe URLs never carry `authToken`.

---

## E. Suggested vector-catalog entries (host layer)

1. `host.first_install_validate_only` — state accepted by fresh PUT/GET cache
   but rejected/divergent under `update_state` (FDA-H-01).
2. `host.state_and_delta_delta_dropped` — send StateAndDelta, delta ignored
   (FDA-H-02).
3. `host.inflight_identical_update_coalesced` — concurrent identical updates
   applied once (FDA-H-03).
4. `host.dedup_repeat_suppression` — identical payload dropped within 60 s /
   15 min; non-idempotent delta lost (FDA-H-04).
5. `host.anti_entropy_delta_omission` — lossy summary/delta means stale peer not
   healed (FDA-H-04).
6. `host.related_state_injection` — client supplies related state to
   `update_state` (FDA-H-05).
7. `host.update_validates_optin` — marker presence skips host validate; cached
   process-lifetime trust (FDA-H-06).
8. `host.update_forward_full_state` — client delta replaced by post-merge full
   state on the wire; no ordering guarantee (FDA-H-08).
9. `host.reput_is_merge` — re-PUT merges instead of replacing; no force-reset
   (FDA-H-01/08).
10. `web.auth_boundary` — A1–A13 checks and the residual risks in FDA-H-09.

---

## F. Test hygiene

- Start all nodes with explicit private ports (WS 7539+, network 31380+) and
  temporary data dirs; verify via `ss -ltnp` that 7509 is untouched before/after.
- Use fresh keypairs/params per run; never publish probe states to the live
  network unless the task explicitly authorizes it.
- Capture logs (`RUST_LOG=info,contract::executor=debug,update=debug`) and store
  them under `research/host/evidence/`; record host binary version + git HEAD.
- Clean up spawned processes and temp dirs; leave 7509 and other agents' nodes
  alone.
