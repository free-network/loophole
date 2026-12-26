# Host-layer audit — Freenet 1.0.0 (`freenet-core`)

Task: task-3 — audit host execution/order/trust surfaces for the freenet-loophole
contract-vector tool.

- Scope owner: host-auditor.
- Workspace: `/home/maciej/freenet-rev/freenet-core` (HEAD `3e3f24cb4`), installed
  binary `freenet 1.0.0` (not restarted or probed on 7509).
- Write scope honoured: only `freenet-loophole/research/host/**` was written.
- **No live network node (7509) was touched.** No local test network was started
  during this pass (disk was at ENOSPC for part of the window; time-boxed).
  Evidence classes are labelled explicitly below:
  - **CODE-PROVEN** — control flow is unambiguous in the cited source (and, where
    noted, covered by an existing in-tree unit test).
  - **PROVEN-BY-TARGET-EVIDENCE** — target/WASM behaviour established by the
    lead's local-node probes (`analysis/lead-probes.md`) or the reconstructed
    target contracts (`reconstructed/`), not re-run by me.
  - **EXECUTED** — I ran the check myself (e.g. `wasm-objdump` export scan).
  - **PLAUSIBLE / DESIGN-RISK** — mechanism is real but end-to-end exploit was
    not executed; assumptions and required conditions are stated.

Artifacts in this directory:
- `FINDINGS.md` — this file (findings + host trust model).
- `TOOL_CHECKS.md` — concrete checks/probes the Rust tool should implement.
- `repro/auth_boundary_probe.sh` — host/origin/auth-boundary probe against a
  **private** local node (default `http://127.0.0.1:7549`; refuses 7509).

---

## TL;DR — findings table

| ID | Title | Severity | Status | Affected code |
|----|-------|----------|--------|---------------|
| FDA-H-01 | First-install trust asymmetry: fresh PUT / GET-cache install runs `validate_state` only; existing writes run `update_state` (+ `validate_state`). Enables poisoned first install and node-vs-node fork divergence. | High | CODE-PROVEN + TARGET-EVIDENCE | `executor_impl.rs:737-900,970-1100`; `contract_ops.rs:427-560`; `get/op_ctx_task.rs:2745-2860` |
| FDA-H-02 | `UpdateData::StateAndDelta` silently drops the delta; host applies only the full state. | Medium | CODE-PROVEN | `contract.rs:7770-7815`; `update.rs:1038-1125` |
| FDA-H-03 | In-flight `RequestRouter` coalesces byte-identical concurrent client UPDATEs; second update is never applied but both clients get success. | Medium-High | CODE-PROVEN + in-tree unit test | `request_router.rs:122-195,354-470`; `client_events.rs:1150-1245` |
| FDA-H-04 | 60 s broadcast dedup + 15 min `AppliedPayloads` + summary-delta anti-entropy trust assume idempotent, truth-telling semilattice contracts; non-idempotent deltas are dropped (lost updates) and lossy `summarize_state`/`get_state_delta` silently disable healing. | Medium-High | CODE-PROVEN / DESIGN-RISK | `update.rs:64`; `update/op_ctx_task.rs:2180,2223,3527,3560`; `applied_payloads.rs:1-110`; `interest.rs:1350-1380,5013-5160`; `node.rs:4475-4800` |
| FDA-H-05 | Client/relay-supplied related-contract state is passed to `update_state` unvalidated (`RelatedStateAndDelta`, PUT `related_contracts`), while `validate_state` never sees it. | Medium (catalog) | CODE-PROVEN; target impact none today | `contract.rs:7795-7815,3903`; `executor_impl.rs:1040-1060,3178-3260` |
| FDA-H-06 | `__frnt__update_validates` is detected by export presence only; process-lifetime verified-state cache lets a marker contract skip both incoming and output host validation. No target opts in. | Low-Medium | CODE-PROVEN; target opt-in checked EXECUTED | `wasmtime_engine.rs:2389-2401`; `wasm_runtime/contract.rs:368-378`; `executor_impl.rs:660-680,1013-1060,1436-1510,1953-2010` |
| FDA-H-07 | Init queue: queued UPDATEs are ACKed as `NoChange` before apply and can be silently dropped on init failure/stale cleanup/replay; but the queue is effectively unreachable from the single serial contract loop. | Low | CODE-PROVEN; reachability PLAUSIBLE | `init_tracker.rs:37-41,148-200`; `executor_impl.rs:290-305,430-455,2819-2960`; `p2p_impl.rs:1152` |
| FDA-H-08 | Cross-node ordering/lost-update model: client UPDATE applies locally then forwards the post-merge full state (not the delta); fire-and-forget (no retry, no cross-node order). | Medium | CODE-PROVEN / DESIGN-RISK | `update/op_ctx_task.rs:1-10,416-560`; `update.rs:920-1070` |
| FDA-H-09 | Web-container auth/sandbox boundary assessment: largely hardened; residual design risks (bridge trusts `event.source` only, localhost-origin trust, app token can install/talk to delegates). | Informational / Low residual | CODE-PROVEN review | `server/client_api.rs`; `websocket.rs`; `permission_prompts.rs`; `path_handlers.rs`; `assets/shell_bridge.js` |

Target contract opt-in check (`EXECUTED`): `wasm-objdump -x` on
`target-contract/board_raw.wasm`, `web_container_contract.wasm`, and the three
`target-contract/site/contracts/*.wasm` shows 9 exports each and **no**
`__frnt__update_validates`; `strings` over `pkg_board.wasm`, `pkg_thread.wasm`,
`pkg_blob.wasm`, `pkg_web.wasm` likewise finds no marker. The only opt-in in
this workspace is the reference app `river/contracts/room-contract`
(`#[contract(update_validates)]`, `src/lib.rs:216-222`).

---

## 1. Host trust model (use this to design attacks and the vector catalog)

Freenet 1.0.0's host is a **semi-trusted data plane**: it enforces key identity,
resource bounds and ordered local application of opaque state transitions, but
**does not enforce state semantics**. All validation and merge logic is the
contract's WASM. Several host invariants are *assumptions about contract code*
(idempotence, commutativity, truthful summaries/deltas, validate/update
consistency) rather than checked properties.

### 1.1 Identity and admission

- `code_hash = blake3(raw_wasm)`; `instance_id = blake3(code_hash ‖ params)`;
  `ContractKey = (code_hash, params)`. `store_contract` verifies key derivation
  (`ContractStore::verify_contract_identity`; comment in `executor_impl.rs:612-645`).
  An attacker cannot make a state update run under another contract's code hash
  without a hash collision.
- Fresh PUT must supply code + params + state. `is_new_contract` is decided by
  `state_store.get(&key)` (`executor_impl.rs:490-500`). Params come from the code
  container or the existing state store (`executor_impl.rs:466-480`).
- Client can PUT any key/code/params, GET/SUBSCRIBE any key, UPDATE any hosted
  key (subject to token/local-origin rules below). There is no global name
  registry and no ownership check at the host layer: a contract instance is
  "owned" only by whatever its code/params validation says.

### 1.2 Write / validation state machine (network mode)

Everything client-facing in network mode funnels through
`ContractHandlerEvent::{PutQuery,UpdateQuery}` (`contract.rs:7701,7770`) into
`maybe_defer_upsert` → `bridged_upsert_contract_state_inner`
(`executor_impl.rs:331+`). GET-cache writes also use `PutQuery`
(`PutOrigin::GetCacheWrite`, `get/op_ctx_task.rs:2755,2845`).

| Situation | What host runs | Code |
|---|---|---|
| Fresh contract, full state (PUT or GET cache) | size check → **`validate_state` only** → persist state+params → fan-out. **`update_state` is never called.** | `executor_impl.rs:737-900` |
| Existing contract, incoming `State` (UPDATE or re-PUT) | size check → `validate_state(incoming)` → `update_state(current, [State(incoming)])` → `validate_state(result)` → commit. Full-state PUT is a **merge**, not a replace. | `executor_impl.rs:763-790,970-1010,1050-1510` |
| Existing contract, incoming `Delta` | size check → `update_state(current, [Delta])` → `validate_state(result)` → commit. Delta cannot initialize a missing contract. | `executor_impl.rs:504-515,970-990,1440-1510` |
| Fresh contract, delta | rejected `MissingContract` | `executor_impl.rs:504-515` |
| Corrupted-state recovery | local state fails `validate_state` → merge failed → replace with validated incoming full state | `executor_impl.rs:1269-1400` |
| Resume/anti-entropy `ResyncResponse` | **always** `UpdateQuery` full-state merge (never direct store); correlated to an outstanding request | `node.rs:5972-6070` |
| Deferred related fetch | off-loaded GET; on resume re-enters upsert; re-reads related state from store | `contract.rs` `maybe_defer_upsert`; `executor_impl.rs:1161-1240` |
| `__frnt__update_validates` marker | if stored state verified once this process: skip incoming `validate_state` and output `validate_state`; otherwise full path | `executor_impl.rs:660-680,1013-1060,1436-1510,1953-2010` |
| Init queue (if reachable) | second op during init returns `Ok(NoChange)`; replayed after install; invalid/missing-related replays dropped | `init_tracker.rs`; `executor_impl.rs:430-455,2819-2960` |

Consequences of the table:

1. **First contact is validated only by `validate_state`.** On a node that has
   never held the contract, a state is accepted iff `validate_state(state)` is
   `Valid` (plus size/key/disk gates). No host check that the state is reachable
   from any "genesis" or that `update_state` would produce/accept it.
2. **Every later write is governed by `update_state`**, and only the *output* is
   re-checked with `validate_state` (except marker contracts). Two nodes that
   first learn the contract by different routes can hold different state:
   node A via fresh PUT/GET-cache (validate only), node B via an UPDATE/heal
   (update_state merge).
3. **GET-cache install is a first-contact path too.** Any node on a GET return
   path may cache the reply via `PutQuery`; its provenance is whichever peer
   answered. There is no quorum/cross-check of a GET reply at the host layer.
4. **Re-PUT cannot force a replace** on an existing holder: it is a
   `update_state(State)` merge. There is no host-side "reset to this state"
   operation (only corrupted-state recovery, gated on the local state failing
   `validate_state`).
5. **Ordering is local to one process.** The `contract_handling` loop is a
   single serial task (`p2p_impl.rs:1152`), so writes on one node apply one at a
   time. Across nodes there is no ordering, clock, vector or retry: UPDATE is
   fire-and-forget (`update/op_ctx_task.rs:1-10`) and convergence is delegated to
   contract merge laws + anti-entropy.

### 1.3 Merge / ordering / dedup / anti-entropy assumptions

- **Merge laws assumed, not enforced:** `update_state` is expected to be
  commutative, associative, idempotent (semilattice) — see docs in
  `applied_payloads.rs:1-45` and `docs/architecture/contracts/README.md`
  ("merge laws"). The host only heuristically *diagnoses* non-idempotence
  (`probe_identical_input_idempotency` for full-state re-push, sampled re-apply
  probe) and per-contract merge budgets; it does not reject or repair it.
- **Inbound dedup before merge:** every inbound broadcast delta/full-state is
  checked against a 60 s `BroadcastDedupCache` and a 15 min `AppliedPayloads`
  set **before** `update_state` runs (`update/op_ctx_task.rs:2180,2223` and
  apply path). A payload that changed state is recorded as absorbed (hashed by
  `(is_delta, payload bytes)`), and identical bytes are skipped for up to 15 min
  even if state has changed since; records reset on initial install, corrupted
  recovery, eviction, or expiry. `ResyncResponse` is exempt from
  `AppliedPayloads` (it was requested because states differ).
- **Client-side coalescing:** identical concurrent client UPDATE requests are
  coalesced by `RequestRouter` (key + exact update bytes), so one apply serves
  both clients (`request_router.rs`).
- **Anti-entropy trusts summaries and the contract's delta as the convergence
  oracle:** `Summaries` compares our summary vs peer's; if bytes differ, host
  asks the contract `get_state_delta(our_state, their_summary)` and treats the
  peer as converged if that delta is empty (`interest.rs:1350-1380`), then heals
  stale peers with a targeted `SyncStateToPeer` (full state) capped per message
  (`node.rs:4120-4230,4475-4800`). If `summarize_state`/`get_state_delta` omit
  changed data, the host never heals it.
- **Broken/poison contracts:** merge-failure backoff, delta-incompat memo,
  per-contract merge budget, resync rate limits and futile-repair quarantine
  bound amplification, but do not fix semantic divergence.

### 1.4 Client API / web-container auth boundary

Browser threat model implemented by `freenet-core`:

- A node on loopback (default bind; `config::resolve_ws_api_address`) exposes a
  WebSocket client API (default port 7509) and HTTP routes. **No auth token is
  required for a local connection** unless the node is in hosted mode.
- A **shell page** for `/v{1,2}/contract/web/<key>/` is the only place an
  app-identity token is minted:
  - Host must be trusted (`request_host_trusted` / allowed host, localhost, or
    private-IP literal; `client_api.rs:705-830, 885-955`).
  - Only after the contract is fetched/unpacked is `token → {contract_id}` put
    in `origin_contracts` (24 h TTL, 10k cap; `server.rs:1018-1095`,
    `client_api.rs:780-800`).
  - Token returned in `Authorization: Bearer` response header + `HttpOnly`,
    `SameSite=Strict` cookie scoped to the contract path, and injected into the
    shell page body (not the iframe URL; `contract_home` → `shell_page_for`,
    `path_handlers.rs:3181-3400`).
- **Shell bridge** (`assets/shell_bridge.js`): the sandboxed iframe talks to the
  node only through the shell's postMessage bridge. The bridge opens a WebSocket
  to `LOCAL_API_ORIGIN` only, deletes caller-supplied `authToken`/`userToken`,
  then injects the shell's token and proxies bytes. It never exposes the token
  to the iframe.
- **Iframe isolation:** sandbox attribute omits `allow-same-origin`
  (`allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox
  allow-downloads allow-modals`); contract content responses carry
  `Content-Security-Policy: sandbox ...; default-src {origin} ...; connect-src
  {origin} ...`; shell page carries `frame-src 'self'`, `frame-ancestors 'none'`,
  X-Frame-Options DENY, X-Content-Type-Options nosniff (`client_api.rs:25-130,705-830`).
  Raw top-level contract HTML gets a stricter `sandbox` only CSP.
- **App token scope:** `origin_contract` is bound at WS upgrade from a valid
  token (never from a client message; `websocket.rs:1637-1715,2970-3000`).
  - `ClientRequest::NodeQueries` is **blocked** for origin-contract connections
    (`websocket.rs:2939-2975`).
  - `origin_contract` is used for delegate app identity (`MessageOrigin::WebApp`)
    only on loopback-classified connections; remote connections get no attested
    origin (`delegates.rs:260-300,617-650`).
  - Tokenless local connections (no `origin_contract`) are Local scope and may
    use NodeQueries and delegate admin.
- **Origin/Host checks:** WS upgrades reject untrusted `Origin` (localhost any
  port, same-IP private literal, or allowed host; `null` rejected)
  (`websocket.rs:1305-1365`; `permission_prompts.rs:1196-1256`). DNS rebinding
  is refused by Host allowlist/private-IP-literal rules + Origin/Host authority
  equality.
- **Directly exposed app capabilities:** a malicious Freenet site, once opened
  by the user, is a loopback client with an app-identity token for its own
  contract. It can do ContractOps and DelegateOps, including
  `RegisterDelegate` (installs a persistent delegate WASM) and
  `ApplicationMessages` to any installed delegate, claiming
  `WebApp(its-own-contract)`. It cannot do NodeQueries or claim another
  contract's identity. Delegates must treat `MessageOrigin::WebApp` as
  untrusted input.
- **Non-hosted LAN exposure:** if an operator binds the API to a LAN address,
  `private_network_filter` admits any private-range source
  (`server.rs:997-1020`) with no token; remote clients get no attested app
  origin but can use contract ops, NodeQueries and delegate admin unless hosted
  mode/auth is configured. This is a deployment risk, not the default
  (loopback).

### 1.5 Attacker capability summary (what a remote/contract actor controls)

| Capability | Available? | Notes |
|---|---|---|
| Publish arbitrary code+params under a new key | Yes | key bind is hashed; new instance is fresh-install (`validate_state` only) |
| Choose initial state that passes `validate_state` | Yes | no genesis/reachability check (FDA-H-01) |
| Serve arbitrary state on GET replies it answers | Yes | node caches via `PutQuery` (`GetCacheWrite`) → validate-only if new |
| Send UPDATE deltas/full states to a hosted contract | Yes (as peer/client) | dedup + backoff may drop; ordering not guaranteed |
| Force an existing node to accept a full-state replacement | No | full state is merged via `update_state`; re-PUT is a merge |
| Claim another contract's app identity | No | attested at WS upgrade from token; token minted per shell load |
| Use NodeQueries as a web app | No | blocked for `origin_contract` |
| Call NodeQueries as a local tokenless client | Yes | local-scope trust model |
| Read host clock inside a contract | Yes today | deprecated, planned trap; relevant to marker cache (FDA-H-06) |
| Inject related-contract state into `update_state` | Yes | via `RelatedStateAndDelta` or existing-contract PUT `related_contracts` (FDA-H-05) |
| Control dedup/order of its own updates | Partly | replay identical bytes → skipped by 60 s/15 min dedup; concurrent identical updates coalesced (FDA-H-03/04) |

---

## 2. Findings

### FDA-H-01 — First-install trust asymmetry (validate_state-only admission)

**Severity:** High (host trust model / fork + poisoning enabler)
**Status:** CODE-PROVEN for the host path; PROVEN-BY-TARGET-EVIDENCE for the
Calliope board mismatch.

**Affected code**
- `crates/core/src/contract/executor/runtime/executor_impl.rs:490-520`
  (`is_new_contract`), `:737-900` (fresh path: `validate_state`, no
  `update_state`, store), `:970-1100` (existing path: build
  `UpdateData::State`/`Delta` then merge), `:1048-1056` (related states appended),
  `:1013-1060` (trust only for marker contracts).
- `crates/core/src/contract/executor/runtime/contract_ops.rs:427-560`
  (`verify_and_store_contract`: validate then `state_store.store`).
- `crates/core/src/operations/get/op_ctx_task.rs:2745-2860`
  (`cache_contract_locally` → `PutQuery { origin: GetCacheWrite }`).
- `crates/core/src/contract.rs:7701` (`PutQuery` → `maybe_defer_upsert`).
- Target evidence: `reconstructed/calliope-board/src/lib.rs:177-212,306-320`
  (`validate()` checks ordering/caps/removal-present only; `validate_state` never
  verifies signatures) vs `:214-255` (`merge()` verifies removal/pin signatures)
  and `:332-336` (`UpdateData::State` is merged, not replaced).
  `analysis/lead-probes.md` records on the real wasm: fresh PUT of a removal
  with an all-zero signature is **accepted**; UPDATE delta with invalid removal
  signature is **silently skipped**; UPDATE `--as-state` merges (old entries
  kept).

**Behaviour**
A node's first copy of a contract is admitted solely by `validate_state` +
size/key/disk gates. `update_state` is not invoked, so the host never checks
that the state is reachable from any canonical state, nor that a subsequent
full-state merge would produce/accept it. Existing holders, however, process
the same bytes as `update_state(current, State(incoming))` and re-validate the
merged result. Any contract whose `validate_state` is weaker than its
`update_state` merge therefore admits two different state classes:

- nodes that first learn it via PUT or a GET reply it answers (validate-only);
- nodes that learn it by UPDATE/broadcast/resync/re-PUT (merge).

**Exploit scenario (with target Calliope board)**
1. Attacker fetches the honest board state S (public), edits it to add a forged
   removal tombstone for thread X (signed with zeros) while removing X from
   `threads`, so `validate()` passes; encodes canonical board state S_poison.
2. Attacker causes a fresh node (one not yet hosting the board, or after
   eviction) to first learn the contract with S_poison: either a fresh PUT
   racing the honest state (the DHT routes PUTs to peers lacking/close to the
   key), or by being the peer that answers that node's GET/auto-fetch.
   `validate_state` accepts S_poison (no signature check); no `update_state`
   runs.
3. On a node that already holds the honest state, the same S_poison (sent as a
   full-state UPDATE or re-PUT) is merged by the board's `update_state`, which
   verifies signatures and drops the forged removal (existing X remains). That
   node stays honest.
4. Result: the poisoned node serves a state in which thread X is removed; honest
   nodes keep it. Sending an honest full state to the poisoned node does not
   repair it: the forged tombstone is already in the poisoned node's stored
   state and survives `validate_state`; its merge only adds missing entries.
   Anti-entropy compares summaries; the forged summary includes X as removed, but
   the honest node's state (X present) still differs; whether the heal reconciles
   depends on the contract's merge. On Calliope board the poisoned node keeps the
   tombstone (bad-sig removals only get dropped when *incoming* removals are
   merged, not when the existing stored state is merged into).
5. Scope: this is not limited to the existing general board. Any new board/thread
   instance (attacker-chosen params), or any migrated/evicted instance, can be
   seeded this way; for the existing general board it needs first-contact/eviction
   race or a malicious GET answerer.

**Why this is a host finding, not just a contract bug**
The host chooses "validate_state only" for first install and "merge with
update_state" for later writes. It could instead (a) run `update_state` against a
canonical/empty baseline on fresh install, (b) require both validators to agree
for states accepted by one, or (c) cross-check first-install state with a second
peer/quorum. None is done. The tool must treat "accepted on fresh PUT" and
"accepted on UPDATE" as different oracles — exactly the vector catalog's most
important fork class.

**Fix (host options)**
- Contract-side (preferred for Calliope): make `validate_state` verify signatures
  for removals/pins (currently only merge does) and ensure merge state is
  validate-clean; then fresh and existing paths agree.
- Host-side: define a genesis/canonical baseline and require
  `validate_state` to be equivalent to "reachable from baseline"; or verify
  first-install state with a sampled second peer before persisting; surface a
  "state accepted only via first install" diagnostic.
- For tooling: always probe fresh-install vs update-merge on both target WASM and
  a second node.

**Confidence:** High on the mechanism and target observations. End-to-end
poisoned first-install on a live network was not executed here; local test:
packaged board wasm + state, run a private node, PUT S_poison on a node that does
not hold the board, then compare with a node that merged it (see
`TOOL_CHECKS.md` probes P1/P2).

---

### FDA-H-02 — `UpdateData::StateAndDelta` silently discards the delta

**Severity:** Medium (API semantic loss / vector for mis-ordered updates)
**Status:** CODE-PROVEN.

**Affected code**
- `crates/core/src/contract.rs:7770-7794`: in `UpdateQuery`,
  `UpdateData::StateAndDelta { state, .. }` → `Either::Left(WrappedState(state))`;
  delta is dropped. Comment asserts the full state is "a strict superset of the
  delta's effect" — not true in general for arbitrary contract ABIs.
- Client API accepts `StateAndDelta` from a client and passes it through:
  `client_events.rs:1057-1105`; `request_router.rs:275-300` hashes all variants.
- No-change fallback extracts only a full state from variants
  (`operations/update.rs:1038-1125`).

**Exploit / failure scenario**
A client sends a `ContractRequest::Update` with `StateAndDelta { state, delta }`
expecting both applied (e.g. a full state plus an action delta, or a state that
omits fields the delta carries). The host validates/merges only `state`; the
delta is never shown to the contract. For a contract that interprets the delta
as a state transition (e.g. Calliope board delta adding a thread or removal),
the observable result is exactly `update_state(current, [State(state)])`. If the
base state is non-empty and the delta was meant to carry new items, those items
are lost, yet the client gets success (`UpdateResponse`).

The same shape matters for ordering probes: `StateAndDelta` is not "state then
delta" or "delta then state" — it is "state only". `RelatedStateAndDelta` *does*
apply the delta and injects related state (see FDA-H-05), so the two variants
have asymmetric semantics.

**Evidence / test**
Probe with board (or a minimal state+deltas WASM): send
`StateAndDelta { state: S_valid, delta: D_extra }` where `D_extra` adds a thread;
GET after update and show the thread is absent. Compare with sending `Delta(D_extra)`
which adds it (if base state S supports it). Static code is unambiguous.

**Fix**
Reject `StateAndDelta` from clients until both parts are applied in a defined
order, or change the host to apply the delta with the same merge call
(`updates = [State, Delta]` — note failure semantics), or document + surface
error. Tool should include a "StateAndDelta delta-drop" preflight probe.

**Confidence:** High (code). Target impact: requires a client to send this
variant; the Calliope SPA sends `Delta`, so not used by the app itself, but the
ABI is public and any tool/attacker can.

---

### FDA-H-03 — Identical concurrent client UPDATEs are coalesced; second update is lost

**Severity:** Medium-High (lost update / replay suppression at client API)
**Status:** CODE-PROVEN by control flow and existing test
`request_router::tests::test_update_request_deduplication` (~`request_router.rs:877-913`).

**Affected code**
- `crates/core/src/node/request_router.rs:122-195` (`RequestResource::Update`
  hashes key + related keys + exact `UpdateData` bytes), `:354-470`
  (`route_request`: same resource → reuse existing transaction,
  `should_start_operation=false`).
- `crates/core/src/client_events.rs:1150-1245`: when router returns an existing
  transaction, the second client is only registered as a waiter; the update
  operation is not started again.
- `RequestRouter` is constructed and installed in production always:
  `client_events.rs:457-461`; cleaned up in `op_state_manager.rs:2291,3376,3419`
  after the driver completes.

**Exploit / failure scenario**
1. Two clients (or one client clicking twice, or a retry loop) submit two
   byte-identical `ContractRequest::Update` requests while the first is still
   in flight (router entry present until driver completion). The second is
   coalesced into the first transaction; both clients receive the same
   `UpdateResponse` summary as success; `update_state` runs **once**.
2. For any contract whose delta is not idempotent (e.g. `delta` = "increment
   counter by 1", "append this event", or a board/thread action whose effect is
   per-occurrence rather than set-valued), one legitimate action is lost.
   For semilattice contracts where identical deltas merge to the same state,
   coalescing is harmless (except both callers get a summary that may not
   reflect two applies — which is correct for idempotent deltas).
3. The host cannot tell whether the contract's delta is idempotent; it dedups
   purely on bytes. A retry of a timed-out-but-actually-applied update is the
   intended benefit; the same mechanism silently drops a deliberate second
   identical action inside the window.

**Concrete checks**
- Code-level: send two identical deltas concurrently from two WS connections
  (or with an artificial delay while first is merging) and count resulting
  state transitions (e.g. custom counter contract: expect +2, observe +1).
- Tool preflight: classify delta idempotency by running
  `update_state(S, [Delta D])` twice on a scratch state; if `D` changes state on
  the second application, mark the contract as lost-update-prone under host
  coalescing and 60 s/15 min dedup (FDA-H-04).
- Runtime ordering probe: "same delta twice" back-to-back and with >60 s gap;
  monitor whether both are applied.

**Fix options**
- Host: include a per-request nonce / client id / arrival sequence in the dedup
  key so only retries by the same logical request coalesce; or don't coalesce
  updates whose contract is not proven idempotent; or delay dedup until after
  first apply commits (window still exists).
- Contract: make deltas set-valued/idempotent, or carry a client nonce/sequence
  so duplicates are rejected/deduped by the contract (Calliope deltas carry
  entries keyed by IDs; board entries are max-merged, so identical board delta is
  mostly idempotent; **removals are keyed by thread and sig**, also idempotent;
  thread post delta with identical post bytes is idempotent by content id — but
  a bump-only or reply-count-only delta may not be).

**Confidence:** High for coalescing; impact depends on contract delta semantics.

---

### FDA-H-04 — Dedup + summary/delta anti-entropy assume an idempotent, truthful semilattice; silent update loss and silent non-healing

**Severity:** Medium-High (host assumption; target board exhibits lossy delta)
**Status:** CODE-PROVEN for the mechanisms; DESIGN-RISK for exploitability;
target delta lossiness PROVEN-BY-TARGET-EVIDENCE (reconstructed board).

**Affected code**
- 60 s `BroadcastDedupCache`: `operations/update.rs:64` (`DEDUP_TTL`), checked
  before merge at `update/op_ctx_task.rs:2180` (inline) and `:3527`
  (streaming).
- 15 min `AppliedPayloads`: module contract in `ring/applied_payloads.rs:1-110`
  (check-before-merge at `update/op_ctx_task.rs:2223,3560`; recorded only at
  executor commit points `executor_impl.rs:1077,1505`; reset on initial
  install/corrupted recovery/eviction; `record` on every changed merge, keyed by
  `(is_delta, payload_bytes)`).
- Anti-entropy: `ring/interest.rs:1350-1380` (`summary_indicates_stale_peer`),
  `:5013-5160` (`compute_delta`, `gate_delta_size`), `:5182-5270`
  (`peer_summary_has_pending_state`); `node.rs:4120-4230`
  (`emit_stale_peer_syncs`), `:4475-4800` (`Summaries` arm).
- Target evidence: `reconstructed/calliope-board/src/lib.rs:277-297`
  (`state_delta` selects threads whose **id is absent** from the peer summary;
  a changed bump/title/replies for an existing id is omitted); `:300-303`
  (summary carries `threads: id→bump`, `removed`, `pins: id→at_ms`).

**Mechanisms**

A. **Repeated identical payload suppression.** A delta whose bytes are identical
   to an earlier one is dropped if received within 60 s of the last broadcast, or
   within 15 min of the last *changed* merge recorded in `AppliedPayloads`. This
   is sound only if `update_state` is idempotent for deltas. The host does not
   enforce idempotence for deltas (the deterministic probe only covers re-pushing
   the current *full state*; sampled re-apply probes target full-state
   associativity and are diagnostic). For a non-idempotent delta ("+1", "append",
   "bump by 1"), legitimate repeated actions are lost while the network dedups
   them. Conversely, a payload merged as a silent partial refusal is recorded if
   state changed, so a later delivery (when the prerequisite exists) is skipped
   for up to 15 min (documented in `applied_payloads.rs:15-45`).

B. **Anti-entropy omission via contract summaries/deltas.** When peer summaries
   differ byte-wise, the host trusts `get_state_delta(our_state, their_summary)`
   as the stale/not-stale decision. If the contract's delta is lossy (only
   reports items missing by ID, not changed items — Calliope board) or if
   `summarize_state` collides for different states, then:
   - `get_state_delta` returns empty for a peer whose thread bump/title/replies
     is stale → host treats peer as **converged** (`summary_indicates_stale_peer`
     false) → no `SyncStateToPeer`; stale replica persists;
   - a heartbeat heal that does run sends our full state; the peer's merge may
     keep its stale entry if the contract merges by ID with max semantics (board)
     — the peer's state may or may not converge depending on contract logic.
   - Summary bytes identical + states different (e.g. board replies count not in
     summary; pin flipped at same `at_ms` impossible but title/replies/canonical
     order not fully captured): host short-circuits "not stale" on byte equality
     before ever asking the contract (`interest.rs:1350-1362`).
   The 60 s/15 min dedup can also suppress the resend of an identical heal
   payload at a peer, though `ResyncResponse` is exempt.

**Exploit / failure scenarios**
- **Lost legitimate repeated action:** contract with a counter/nonce delta
  (e.g. "bump thread" delta that increments replies; delta bytes may be
  identical across two bumps if only threads list with same fields). Two clients
  increment twice; the second arrives within 60 s and is dropped by dedup, or
  within 15 min at a node that already merged the first. Evidence path is the
  code's unconditional skip; no target board probe executed to confirm the app
  emits identical bytes for two distinct actions (board's `bump`/`replies` are
  in the entry, so two different bumps produce different bytes; an identical
  rebroadcast is idempotent). Generic vector; tool should detect.
- **Stale replica not healed:** two private nodes A and B; A's board has thread T
  with bump=100, B has same thread ids with bump=50/title old (A's bump update
  broadcast was dropped for B). Heartbeat: B sends summary (T→50); A's summary
  (T→100) differs; A runs `get_state_delta(A_state, B_summary)` → empty (T id
  present) → A considers B converged and never heals. B stays stale indefinitely
  unless a full state arrives via another path. This is directly testable on a
  2-peer private network with the real board wasm (or reconstructed contract).
  Note: the host's earlier full-state or update broadcast may have reached B
  during normal operation; the failure requires a missed/dropped broadcast
  followed only by anti-entropy, which the host explicitly relies on
  (`BroadcastStateChange` best-effort, no retry; `executor_impl.rs` `broadcast_state_change`
  comment "Missed broadcasts heal via ... summary-mismatch SyncStateToPeer").
- **Onion of A,B,A updates:** Contract where payload A must apply again after B
  (non-semilattice). A merged and recorded; B merged; A re-sent for a third
  state change is skipped for 15 min by `AppliedPayloads`, and within 60 s by
  the broadcast cache. The age bound only limits the delay; it does not re-send.

**Fix / direction**
- Host: do not dedup payloads for contracts not proven idempotent; treat
  "empty contract delta with differing summaries" as unknown (fall back to full
  state) rather than converged; cap or retry missed broadcasts more actively;
  include a state hash/version in summary verification if the ABI allows.
- Contract: make summaries injective enough (calliope board summary omits
  title/replies; `get_state_delta` should include entries whose bump differs, not
  just ids); make deltas idempotent or carry nonces.
- Tool: preflight probes for idempotence, delta coverage, summary collision;
  postflight "stale-but-same-ids" convergence check on two nodes.

**Confidence:** High on host logic; target board lossiness high (reconstructed +
lead's `state_delta`-style probes not specifically run for changed bump, so
marked reconstructed/needs confirmation). Severity Medium-High because it defeats
the host's stated convergence fallback and can suppress repeated actions.

---

### FDA-H-05 — Untrusted related-contract state reaches `update_state`

**Severity:** Medium for the vector catalog; low for current Calliope targets.
**Status:** CODE-PROVEN for the injection path; target impact none observed
(lead probes show board/thread/blob/web-container ignore Related*; reconstructed
board ignores `_ => {}`).

**Affected code**
- `crates/core/src/contract.rs:7795-7815`: client
  `UpdateData::RelatedStateAndDelta { related_to, state, delta }` →
  `inject_related_state(&mut related_contracts, related_to, state)` then
  `Either::Right(delta)`. `inject_related_state` is at `contract.rs:3903`.
- `crates/core/src/contract/executor/runtime/executor_impl.rs:1048-1056`: every
  entry in `related_contracts.states()` is appended to the `updates` slice as
  `UpdateData::RelatedState { related_to, state }` before
  `attempt_state_update`.
- Client PUT passes its `related_contracts` field into the upsert
  (`client_events.rs:1057-1070`; `contract.rs:7755`), so for an existing
  contract a client can supply related states too.
- Contrast: validation path always calls `validate_state` with an empty
  `RelatedContracts` first and resolves `RequestRelated` only from the local
  state store / its own fetch (`executor_impl.rs:3178-3260,3262-3310`); client
  `related_contracts` are **not** used for validation. `update_state`'s
  `requires()` fetch re-reads store/network (`:1161-1240`), also not client map.

**Exploit scenario**
For a contract whose `update_state` reads `UpdateData::RelatedState { related_to, state }`
and trusts it as the current state of another contract (e.g. authorization, a
"parent" contract, a registry, a price/feed), an attacker can send
`ContractRequest::Update` with `RelatedStateAndDelta { related_to: victim_id,
state: forged_state, delta: our_delta }`. The contract receives the forged
related state and may accept an update it would reject with the true related
state. The host never verifies the supplied related state against the named
contract's stored state or `validate_state`.

**Caveats**
- A contract *should* verify any related state it receives (e.g. by hash/signature/
  Merkle proof against a trusted root) because `update_state` is also invoked
  over the network with related state provided by the host. The host comment
  (`executor_impl.rs:3178`) explicitly says validation related states come only
  from store/own fetch; it does not make that claim for `update_state`.
- Calliope board/thread/blob/web-container do not use related contracts (lead
  probes; reconstructed board's wildcard ignores them), so no current target
  exploit; still a generic contract-class vector and a target-selection criterion.
- If the contract's update_state is *written* assuming related state is
  store-backed, this is a genuine contract/host mismatch. Host should either
  strip client-supplied related state for `update_state` (resolve from store, as
  validation does) or validate it before handing it over.

**Test**: craft a minimal WASM contract whose `update_state` accepts a state if
`RelatedState{related_to:R}.state == b"magic"` and returns it; publish R with a
different state; send `RelatedStateAndDelta` from a WS client; observe host passes
the forged bytes. Code path is unambiguous; no target wasm affected today.

**Confidence:** High on path; exploitability conditional on contract design.

---

### FDA-H-06 — `__frnt__update_validates` marker: presence-only opt-in and process-lifetime trust cache

**Severity:** Low-Medium (only contracts opting in; no target does)
**Status:** CODE-PROVEN; target opt-in checked EXECUTED (none of the 5 target
WASMs export the marker; only `river/contracts/room-contract`).

**Affected code**
- Marker detection: `crates/core/src/wasm_runtime/engine/wasmtime_engine.rs:2389-2401`
  (`module.get_export` has type `() -> i32`; **the host never calls it**).
  `ContractRuntimeInterface::update_validates` at
  `crates/core/src/wasm_runtime/contract.rs:368-378`.
- Trust cache: `executor_impl.rs:1953-2010` (`verified_stored_state_hash`):
  calls `validate_state(key, params, &stored, &RelatedContracts::default())`
  once per (key, stored-state hash) per process; only `Valid` is recorded.
- Skip: `:660-680` (`incoming_validation_skipped = verified_hash.is_some()`),
  `:1013-1060` (`trusted_stored` re-hash against `current_state`, otherwise full
  validation), `:737-790` (skip incoming `validate_state` for State),
  `:1436-1510` (skip output `validate_state` when `trusted_stored &&
  !recovery_performed`; record hash of `updated_state` on the trusted path).
- Clock caveat: docs `docs/architecture/contracts/README.md:278-364` — contracts
  may still call `freenet_time::__frnt__time__utc_now` today (deprecated, future
  trap); a clock-reading `validate_state` breaks the purity assumption of the
  cache.

**Analysis**
For a marker contract, once the stored state passes one `validate_state` (with
empty related), the host skips validating both the incoming update state and
the merged output; the only check is that `update_state` returned `Ok` with a
non-empty state. The output's hash is then recorded as verified for the process.
The guest's own update logic is trusted to enforce validity. Because the marker
is decided by export presence and never called, a module that merely exports the
symbol (returning anything) opts in. However, the key commits to the code hash,
so an attacker cannot add the marker to a different contract's module; it is an
opt-in an honest contract author makes. Real risks are honest-contract bugs and
purity violations:
- If `validate_state` reads the host clock or related state, a cached "verified"
  verdict can be stale relative to another peer or to a later related-state change.
- If `update_state` returns a state that violates the contract's own invariants
  without erroring, the host skips its last line of defense and caches that bad
  state as verified.
- There is no periodic re-verification or TTL; cache lives for the process.
No target contract among Calliope board/thread/blob/web-container opts in, so the
targets always take the full validate path; river's room contract is the only
opt-in in this workspace.

**Checks**
- Preflight: scan exports for `__frnt__update_validates`; if present, mark
  "host-skipped validation" and require manual audit of `update_state`/`validate_state`.
- Preflight: scan imports for host clock (already done by `fdev verify-merge`'s
  `host_clock_import` diagnostic / `freenet::conformance::host_clock`); any
  marker+clock combination is high-risk.
- Postflight: after each update, independently run `validate_state` against the
  stored state (offline WASM harness) to detect invalid states the host accepted.
- Test the cache timing: verify state hash changes invalidate trust; check
  related-state changes are not covered by the cache (cache keyed only by state
  hash, so a related-dependent contract's cached verdict can become stale).

**Fix**: call the export and require return 1, or remove the opt-in; bound the
trust cache TTL / invalidate on related-state changes; trap host clock.

**Confidence:** High (code), low current target relevance.

---

### FDA-H-07 — Init queue: ACK-before-apply and silent drop; effectively unreachable in production topology

**Severity:** Low
**Status:** CODE-PROVEN for semantics; reachability PLAUSIBLE (analysis below).

**Affected code**
- `crates/core/src/contract/executor/init_tracker.rs:33-41` (30 s stale,
  max 100 queued/contract, max 50 concurrent inits), `:148-200`
  (`check_and_maybe_queue`: has-code → `PutDuringInit`, else queue; queue full →
  `QueueFull`).
- `executor_impl.rs:408-455`: queued UPDATE returns `Ok(UpsertResult::NoChange)`
  immediately; the client is told success (or "no change") before anything is
  applied.
- `executor_impl.rs:719-730` (start init on new contract), `:2819-2960`
  (`replay_queued_ops`: validates each replayed op with store-only related
  resolution; drops oversize, invalid, related-missing, update-error ops with
  `continue` and warn; does not record applied payloads), `:290-305`
  (`fail_initialization` drops all queued ops on failure; stale cleanup drops
  them at top of next upsert).
- Rollback/reachability: deferrable PUT rolls back partial work (including the
  init slot) before returning `DeferRelated` (`executor_impl.rs:322-330` doc;
  `:240-305`). The only production `contract_handling` loop is a single serial
  task (`p2p_impl.rs:1152`); upsert runs to completion inside the loop.
- Race window: the init slot is armed at `:719` and cleared at
  `complete_initialization` (`:873`) inside the same awaited upsert future.
  While awaiting, the serial loop does not process another event, so
  `check_and_maybe_queue` cannot see the contract as initializing from normal
  network traffic. Off-loop deferred related-fetch work rolls the slot back on
  error before control returns to the loop.

**If reached (e.g. direct/re-entrant executor use, future parallel loops, local
harness)**:
- queued update is reported `NoChange`/OK before apply;
- on init failure or 30 s stale cleanup, queued ops are silently dropped
  (warn log only);
- replay drops ops needing related contracts not held locally, or whose output
  fails validation, with no client-visible failure;
- replay does not record applied payloads, so the operation may be re-delivered
  later (or not).
This is an ACK-integrity gap but appears latent in the current topology.
Also the comment in `init_tracker.rs:1-15` implies concurrency that the single
serial loop does not exhibit; the queue tests do not cover production wiring.

**Checks**
- Code-level/source pin: verify single `contract_handling` spawn and serial
  dispatch; assert init slot cannot span a yield in production. If a future
  parallel contract-handling loop is introduced, this becomes live.
- If reachable, test: during a slow init (large state / slow validation), send
  UPDATE; observe immediate success vs. applied later; force init failure and
  observe dropped op with client success.

**Fix**: do not return success before apply (return a pending/queued result or
block per-contract until init done); make replay failures visible; or remove the
queue path after proving unreachability. **Confidence:** semantics high;
unreachability moderate (not instrumented at runtime).

---

### FDA-H-08 — Cross-node ordering / lost-update model (client UPDATE forwards post-merge full state)

**Severity:** Medium
**Status:** CODE-PROVEN; DESIGN-RISK for lost updates.

**Affected code**
- `crates/core/src/operations/update/op_ctx_task.rs:1-10`: UPDATE is
  fire-and-forget; originator applies locally, optionally forwards one
  `RequestUpdate` to a remote peer, delivers result to client immediately; no
  response awaited, no retry loop.
- Remote-target branch: `update_contract(... update_data.clone() ...)` locally,
  then builds `UpdateMsg::RequestUpdate { value: updated_value, ... }` — the
  **post-merge full state**, not the client's delta (search the
  `Some(target)` branch; comment "Build the wire message with the UPDATED value
  (post-merge), not the original").
- `operations/update.rs:920-1070` (`update_contract`: GetQuery previous state,
  UpdateQuery merge, fan-out on change).
- Receivers run `update_state(current, State(incoming))`
  (`update/op_ctx_task.rs:2337-2345`); `ResyncResponse` also full-state merge.
- `update.rs:1038-1125`: NoChange fallback returns extracted/current state, no
  summary derived from state.

**Behavior / failure modes**
- Two origins A and B apply different deltas against their own current states
  and each forward the resulting full state. Receivers merge whichever full
  state arrives (via `update_state`), and anti-entropy may deliver the other.
  If the contract's merge is not commutative/associative (e.g. last-writer-wins
  by an embedded timestamp, or a counter), one update is lost or double-applied.
  Calliope board merges full states by taking max bump per thread and appending
  entries, so most fields converge; a stale full state can still reintroduce
  entries only if merge allows, and a delta that was *not* reflected in the
  forwarded full state is lost.
- Because the remote target receives a full state rather than the delta, an
  originator's local base differences are baked into the forwarded state; a
  client delta that depends on applying to the target's base (e.g. "remove item
  X if present", additive deltas) may not be applied as a delta at the target at
  all. For Calliope, a delta removing thread X: originator applies removal
  locally, forwards post-merge state; receiver merges full state (removal
  verified) — usually ends up consistent, but ordering with concurrent adds can
  differ.
- The originator's client gets `UpdateResponse` after local apply even if the
  forward fails; propagation is best-effort and repaired only by future
  broadcasts/anti-entropy (see H-04 lossy delta paths).

**Test**
Two private nodes A/B both host a contract. A client on A and a client on B
apply conflicting/ordered updates concurrently (e.g. board bump with different
bumps, or thread add/remove); after broadcasts and a heartbeat, compare
states/summaries. For non-commutative test WASM, show order-dependent final
states. Also: disconnect A from B, update on A (forward fails), reconnect, verify
whether anti-entropy repairs it; for board, change only replies/title (summary
lossy) and show it may not heal.

**Tool implications**
- Ordering probes must cover: local-only, forwarded, concurrent-at-two-origins,
  reordered delivery, duplicate delivery, dropped-forward + heal.
- Contract classification should test commutativity and associativity of
  `update_state` with full-state and delta inputs, not just host API shape.

**Confidence:** High on mechanics; contract-specific loss depends on merge laws.

---

### FDA-H-09 — Web-container / auth boundary assessment (hardened; residual risks)

**Severity:** Informational (no exploitable defect found in this pass; residual
design risks listed)
**Status:** CODE-PROVEN review. Browser-level attack tests were NOT re-run here
(in-tree JS/HTTP tests and code comments record prior fixes, e.g.
GHSA-824h-7x5x-wfmf).

**What is enforced (evidence)**
- Token mint only after trusted Host and successful contract fetch; registered
  token→contract map with 24 h TTL / 10k cap (`client_api.rs:696-830`,
  `server.rs:1018-1095`).
- Token delivered in response header + `HttpOnly`/`SameSite=Strict` cookie;
  query stripping of `authToken*`/`__sandbox*` (`path_handlers.rs:3181-3260`;
  `is_sensitive_query_param`).
- Sandboxed iframe (no `allow-same-origin`), shell CSP `frame-src 'self'`,
  `frame-ancestors 'none'`, XFO DENY; contract content CSP carries `sandbox`
  directive; top-level raw HTML gets `sandbox` only (`client_api.rs:25-130,
  705-830`; `path_handlers.rs`).
- Deep-link sub-path sanitization rejects `..`, `%`, `?`, `#`, whitespace,
  control chars (`path_handlers.rs:2975-3064`).
- WS upgrade checks `Origin` (localhost any port / same-IP private literal /
  allowed host; `null` refused), and `Host` trust for shell/dashboard
  (`websocket.rs:1305-1365`; `client_api.rs` `request_host_trusted`).
  DNS rebinding needs a Host/Origin that is not allowed.
- NodeQueries blocked for `origin_contract` (`websocket.rs:2939-2975`);
  app/delegate origin attested at connection establishment and only for
  loopback-classified connections (`websocket.rs:1490-1515`;
  `delegates.rs:260-300,617-650`); `RegisterDelegate`/`DelegateRequest` reject
  node-only inbound messages from clients (`contract.rs:1901,1915`;
  `delegates.rs:190-240`).
- Bridge strips caller `authToken`/`userToken`, injects its own, restricts WS
  target to `LOCAL_API_ORIGIN` (`shell_bridge.js:1650-1715`); no
  iframe-initiated reload (prevents token-minting loops), close code 4401 only
  from server (`shell_bridge.js:736-790,1740-1760`).

**Residual risks / design observations**
1. **Bridge message authentication is source-only.**
   `shell_bridge.js:1217-1219` accepts a message iff
   `event.source === iframe.contentWindow`; there is no `event.origin ===
   'null'` check and no per-load nonce. Security therefore depends on the shell
   CSP `frame-src 'self'` keeping the app frame on node-controlled content, and
   on every node-origin HTML route being non-embeddable (XFO/frame-ancestors)
   or sandboxed. I checked the main routes: shell page has XFO DENY +
   frame-ancestors none; top-level contract raw HTML gets `sandbox` only CSP;
   HTML subpaths without `Sec-Fetch-Dest` can fall through to raw content but
   the top-level CSP `sandbox` strips scripts. No bypass found. As defence in
   depth, add an `event.origin === 'null'` check (or per-load nonce) and keep a
   regression test that any new same-origin HTML route cannot be framed. A
   contract redirecting its own frame to a non-node origin should be blocked by
   `frame-src 'self'`; do not relax that directive without adding the origin
   check.
2. **Localhost-origin trust is broad.** `is_localhost_origin` accepts any port
   on loopback and non-browser clients send no Origin, so any local process or
   localhost page can use the full local API without a token (non-hosted). This
   is the documented local trust model; in hosted mode a `userToken` is
   required for every client-API connection. Note for tool: a malicious contract
   web app is also a local app (its own origin token), so "web app" ≠ sandboxed
   from the node's public API.
3. **Non-hosted LAN bind is unauthenticated.** `private_network_filter` permits
   any private-range source (`server.rs:997-1020`) when bound off-loopback;
   such clients get no attested app origin but can use ContractOps, NodeQueries
   and delegate admin unless hosted mode is configured. Default bind is
   loopback (`resolve_ws_api_address`). Deployments must not expose the API on a
   LAN without hosted mode / token. Tool should detect and warn.
4. **App token can install/talk to delegates.** `RegisterDelegate` is not
   blocked for `origin_contract`; a malicious site can install a persistent
   delegate (disk/WASM) and send ApplicationMessages to any installed delegate
   with `MessageOrigin::WebApp(its contract)`. User consent is not required at
   install time. Delegates must treat origin as untrusted and rely on
   `RequestUserInput` prompts / their own policy. This is by design for
   app-installed delegates but worth cataloging as "malicious site can install
   delegate + write delegate state"; the node's own secrets are isolated per
   user/token and delegates need native grants for host capabilities.
5. **`RegisterDelegate` first-writer origin record:** verified the origin is
   gated on `connection_scope.is_local()` before being recorded
   (`delegates.rs:260-300`) and closed over the GHSA; no issue found in this
   pass.

**Recommended tool checks** (see `TOOL_CHECKS.md` A-section): verify WS handshake
with foreign Origin → 403; with `Origin: null` → rejected; tokenless localhost
WS → works in non-hosted mode; app token → NodeQueries error, ContractOps
allowed; `/v1/contract/web/<key>/?__sandbox=1` headers contain CSP `sandbox`
and no `allow-same-origin`; HTML routes carry XFO/frame-ancestors; wrong Host
header refused on shell/dashboard; check `authToken` absent from iframe `src`.

**Confidence:** High that no obvious sandbox escape/token theft exists in the
reviewed paths; medium that no subtle browser bug exists (no browser testing
performed here). All residual items are design-level, not proven exploits.

---

## 3. Resource / DoS surface (audit summary, no single critical finding)

- **State cap:** `MAX_STATE_SIZE = 50 MiB` (`wasm_runtime/state_store.rs:40`).
  Enforced pre-WASM on incoming full state and delta
  (`executor_impl.rs:740-760,970-985`), at `commit_state_update` post-merge
  (`:2518-2535`), and in state-store admission/rehydration; relay payload and
  sender summary also capped before dedup/WASM
  (`update/op_ctx_task.rs:2150-2165`). Output size overflow is rejected with a
  typed error (not silently truncated).
- **Execution bounds:** per contract call epoch deadline from
  `max_execution_seconds` (default 5 s; `wasm_runtime/native_api.rs:1076`),
  WASM memory cap 256 MiB (docs), related-contract fetch timeout 10 s
  (`executor/runtime.rs:32`), set/related caps (10 related/request,
  `executor/runtime.rs:29`), 100 queued ops/contract and 50 concurrent inits
  (`init_tracker.rs:37-41`).
- **Fan-out / subscriptions:** 256 subscribers/contract and 500
  subscriptions/client (`executor.rs:70,102`); broadcast fan-out targets
  subscribers only; update rate limiter / merge budget / merge-failure backoff /
  resync rate limiter / futile-repair quarantine bound amplification
  (`ring/update_rate_limit.rs`, `contract_merge_budget.rs`,
  `merge_backoff.rs`, `resync_rate_limit.rs`, `futile_repair.rs`).
- **Disk budget:** fresh PUT code/state admission and growth-only UPDATE
  admission (`admit_wasm_write`/`admit_state_write`/`admit_state_update`,
  `executor_impl.rs:560-590,800-830,2535-2565`), plus hosting/eviction budgets.
- **Residual:** each inbound broadcast can trigger a WASM merge up to 5 s of CPU;
  an attacker who can enqueue many distinct payloads across many contracts can
  consume CPU under the fairness queues. Backoff/quarantine/rate limits mitigate
  but the per-call budget remains. No single-request amplification (no unbounded
  related fan-out, no recursive validation beyond depth 1, no inline network GET
  on the serial loop for deferrable production path). No stress test was run.
  Also validation always runs at least one full WASM call per new state and a
  second validation call per merge output — cost is proportional to distinct
  states, not deduped.

---

## 4. What was NOT verified here (open items)

1. No private local test network run in this pass (ENOSPC hit during the window;
   lead asked to finish). Therefore:
   - FDA-H-01 poisoned first-install divergence is proven from host code +
     target contract evidence, not from a live 2-node replay.
   - FDA-H-03 coalescing is proven by code + in-tree unit test, not by timing a
     real two-client concurrent delta.
   - FDA-H-04 board anti-entropy omission is derived from the reconstructed
     board `state_delta` (ID-only filter); needs a 2-peer test with real wasm to
     confirm on the deployed binary.
   - FDA-H-08 concurrent two-origin updates need a 2-node test.
2. Browser-level tests of the shell/iframe/bridge were not re-run; conclusions
   are code-review based.
3. `__frnt__update_validates` behaviour with river room-contract was not run;
   cache semantics are from code.
4. I did not test the installed 1.0.0 binary against a local port; all code
   citations are from `/home/maciej/freenet-rev/freenet-core` at
   `3e3f24cb4` (the lead should confirm the binary matches this HEAD; 1.0.0 tag).

## 5. How to verify cheaply (next 30–60 min, private ports only)

Use ports `7539+` / `31380+`, never 7509. A 1 gateway + 2 peers test network can
be started from `freenet-loophole/probes/net-spike` (or a copy under
`research/host/`); target wasm packaging helper exists in
`target-contract/` (`pkg_board.wasm` + params/state fixtures, `fdev`). Probes
and expected observations are in `TOOL_CHECKS.md`.

1. **P1 first-install poison (board):** on node A (no board), PUT S_poison
   (forged zero-sig removal, thread absent); expect accepted. On node B holding
   honest board, send S_poison as full-state UPDATE; expect thread still present
   (merge dropped bad removal). Compare summaries/states → divergence.
2. **P2 GET source poisoning:** with node C answering GET for the board, serve
   S_poison to fresh node D; expect D stores S_poison via validate-only.
3. **P3 StateAndDelta:** send `Update { StateAndDelta { state: valid_S, delta:
   D_adding_entry } }`; expect only S applied (entry missing) and success.
4. **P4 identical delta concurrency:** two WS clients send same non-idempotent
   delta concurrently; expect one apply (or 60 s/15 min dedup skip when spaced).
5. **P5 anti-entropy omission (board):** two peers, drop A→B broadcast for a
   bump/title/replies change; wait heartbeat; expect B stale and A not healing
   (get_state_delta empty due to ID-only delta).
6. **P6 related-state injection:** minimal trusting WASM; send
   RelatedStateAndDelta with forged related state; expect accepted.
7. **A-section** auth boundary curl/WS checks from `repro/auth_boundary_probe.sh`
   against a private local node (`--ws-api-port 7549`).
