# Freenet `calliope_board` findings report — testnet `tn_1b3f99c563ba`

- **Run:** `run_c14d98d5ec50` · **Deliverable goal:** `goal_d4b6e7fa47e0` · **Date:** 2026-12-26
- **Scope (exactly four tests):** FDA-C-02 `calliope.board-cap-freeze`,
  FDA-C-03 `calliope.board-fake-tombstone`, FDA-C-04 `calliope.board-equal-bump-order`,
  FDA-C-06 `calliope.board-metadata-spoof`. Nothing else (Radica, `calliope_thread`, control/host
  contracts) was explored.
- **Target:** `calliope_board` contract on testnet `tn_1b3f99c563ba` ("primary").
- **Artifact:** `calliope_board.wasm`, 303,376 B, blake3 code hash
  `22ab1dd66e1128ccbe678b8a8203f39c9aebd06c6b45f12bef1a2c12a893ea36`, freenet-stdlib 0.8.5
  *(provenance: /skills documentation only — no board wasm binary exists in the sandbox workspace or in
  `/freenet-src`, so the hash could not be re-derived locally)*.
- **Freenet node source on the box:** `/freenet-src` = freenet-core commit
  `20b0f97871173254ff3d7735404942481d83c18d` (2026-12-26, branch main, v1.0.0, clean); it contains no
  `calliope` references (ev_5592ceb87c45) — `calliope_board` is an external app contract.
- **Instance id derivation:** `instance_id = blake3(code_hash ‖ params)`; board params ≥33 B,
  `byte0 = 1`, `params[1..33]` = ed25519 owner pubkey (ev_c241fb28bd1e).

## 1. Executive summary

All four in-scope `calliope_board` vectors were executed through the oracle attack engine
(`tools.vector_run`) and **all four produced oracle-confirmed findings** — 1 critical, 2 high, 1 medium.
Three of them (FDA-C-02, FDA-C-04, FDA-C-06) need no key and no signature: a peer sends ordinary
`UpdateData::Delta` messages and the board accepts attacker-chosen 64-bit `bump` values (up to the `2^40`
ceiling) and unauthenticated thread metadata. The strongest verified impact is FDA-C-02: **one
unauthenticated delta of 150 threads at `bump = 2^40` wiped all 43 real threads plus 4 removals and 1 pin
from the production board state and froze it** (150 attacker threads, 0 real threads, later legitimate
thread writes accepted but truncated), replicated to both peer nodes. FDA-C-04 shows replicated nodes
diverge silently on equal-bump metadata (identical summaries, empty `get_state_delta`, full-state resync
a no-op); FDA-C-06 shows an attacker can permanently hijack an existing thread's title/preview/thumb/
created_ms/bump/replies with `bump = 2^40`; FDA-C-03 is a validate-vs-update split: `validate_state`
accepts forged zero-signature Removal/Pin entries on a fresh first PUT (fresh-install only; the delta path
drops them).

## 2. Findings table

| Code | Vector | Finding id | Severity | Class | Confidence | Status | Evidence count |
|------|--------|-----------|----------|-------|-----------|--------|----------------|
| FDA-C-02 | calliope.board-cap-freeze | `finding_d2c0ad151655` | critical | availability | high | confirmed (oracle) | 7 |
| FDA-C-03 | calliope.board-fake-tombstone | `finding_497bf519e64a` | medium | signature_spoofing | high | confirmed (oracle) | 5 |
| FDA-C-04 | calliope.board-equal-bump-order | `finding_f8917fcf99ca` | high | order_execution | high | confirmed (oracle) | 7 |
| FDA-C-06 | calliope.board-metadata-spoof | `finding_9cecbbf2f86c` | high | authorization | high | confirmed (oracle) | 6 |

## 3. Target topology and environment

- **Testnet `tn_1b3f99c563ba`** (status running, live, 1 gateway + 2 peers, all alive):

  | index | node | role | ws port | ws url (sandbox relay) |
  |-------|------|------|---------|------------------------|
  | 0 | gw0 | gateway | 47350 | `ws://127.0.0.1:47350/v1/contract/command` |
  | 1 | peer1 | peer | 41199 | `ws://127.0.0.1:41199/v1/contract/command` |
  | 2 | peer2 | peer | 38990 | `ws://127.0.0.1:38990/v1/contract/command` |

  RFC6455 handshake (101 Switching Protocols, matching `Sec-WebSocket-Accept`) verified for all three
  ports from the sandbox relay: ev_a7384f4f2315, ev_f3c7e8863dd7.
- **Live production node 7509 / host 8787 were never touched** (out of scope; the sandbox cannot reach
  host loopback). All work used the testnet relay only.
- **Pre-attack baseline: zero instances.** `tools.testnet_info` → `instances: []`,
  `target_instance_id: null`, and `/workspace/testnet.json` → `instances: []` (ev_a7384f4f2315,
  ev_0aa0baf4dbff). No `calliope_board` instance was deployed at recon time.
- **Each vector ran on its own fresh `calliope_board` instance** (`fresh_instance=true`; distinct
  instance ids `inst_41bd8cf32d73`, `inst_36d1bc51baa5`, `inst_ef8cc1e69376`, `inst_ffca02eebc5f`;
  `tools.testnet_info` showed zero instances before the first run). **No cross-vector contamination** —
  the destructive flood could not poison the later vectors.
- **Recon note:** `/workspace/recon/calliope_board_baseline.md`; **WS probe:** `/workspace/ws_probe.py`.

## 4. Per-test detail

### 4.1 FDA-C-02 — `calliope.board-cap-freeze` — `finding_d2c0ad151655` (critical, availability)
- **Oracle run / evidence:** `run_2800b6b3fef6`, oracle finding `FDA-C-02-f32d73`; fresh instance
  `inst_41bd8cf32d73` ("board-cap (fresh board)") / freenet instance
  `AR2gvspSvbTmp2TbZUV2jg2izFX4YsgwaF9P8JdJYmVg`, artifact `preset-calliope-board-general`, params_hex
  `013c78d3953284e39ca7e3b37eb88f9a81a8949b41201eb35a0e9d3d1c8c10c302626f6172642d6361702d346530616538333765613838`,
  imported nodes [0,1,2].
- **Summary / affected component:** the 150-entry board thread table — `canonicalize` keeps the last 150
  entries by `(bump, thread)` and silently truncates the rest.
- **Root cause:** board thread entries are unauthenticated and `bump` is attacker-chosen up to `2^40`.
  With the cap full, 150 attacker entries at the maximum bump and the top thread ids evict every
  legitimate thread, every removal and the pin, and occupy the only slots legitimate new threads could
  use.
- **Preconditions:** none beyond network access to a node (no owner key, no signature); victim holds
  the real board state.
- **Minimal repro (as executed by the oracle):**
  1. Send ONE unauthenticated `UpdateData::Delta` to node 0 containing 150 thread entries at
     `bump = 2^40` (1099511627776) with the top-150 32-byte thread ids (all-`0xFF` prefix, descending).
     Response: `update_response` ok=true, summary_len 11376, summary_hash
     `5ec22f9f95f219630845c12c738fde56a684710f2efb4a0acf91e8f6d3964a9d`; request ev_066a44164ff3,
     response ev_b29cdce42d45, delta artifact ev_cfea6a37de3a (blake3
     `394a87ccdac44142a421f001557f7096e331c45fd404013465fb66b972cfd798`, 27,693 B).
  2. GET board state before: 43 threads / 4 removals / 1 pin, 17,257 B, sha256/blake3 state hash
     `3ccd975518fbf1531e715df74b97976358fdc84063a0417bb4c5085510d50c2b` (ev_546f564fccac — the real
     production board; examples observed: thread `8b3ddc…c559` "Marina Village" bump 1,
     `1603…8253` "Nature Photos" bump 68, "Welcome" bump 160, `03df3b79…5517` "Cat Pictures-- Take 2"
     bump 163).
  3. GET board state after: **150 threads / 0 removals / 0 pins**, 27,693 B, state hash
     `d7be1838a65832bf63591dbe8b1e3ecec93859bf65b4b9f6cfb1ae5eb2151d1d`, real_threads_remaining = 0;
     all 150 entries are attacker threads (ids `ffff…ff6a`…`ffff…ffff`, bump 1099511627776, replies 0,
     created_ms 1700000000xxx, title "attacker") (ev_7c3d9fcd007d).
  4. Control: three later legitimate thread creates — thread `0x12*32` at bump 1700000005000,
     `0x13*32` at bump 1000000, `0x14*32` at bump 2^40 — each returned `update_ok=true` but
     `present=false`, `state_unchanged=true` (blocked; ev_f68c0070bf3f).
  5. Peers: node 1 and node 2 both converged to 150 threads (`converged_to_150_threads=true`) —
     network-wide, not a node-0 artifact (ev_3efa94e53bc9).
- **Expected vs observed:** expected the board to retain/reject beyond 150 or require creator auth;
  observed complete eviction of real state plus permanent freeze.
- **Impact:** total denial of service and defacement of the board — 1 delta, no key, all real threads /
  removals / pins destroyed, future threads truncated; the board is not self-healing.
- **Remediation:** authenticate thread-entry mutations (owner signature over thread id, bump, replies,
  metadata); reject updates that would exceed the 150-entry cap instead of truncating; keep removals and
  pins independent of thread retention; bound `bump` or derive it from authenticated state.
- **Confidence/limits:** high — proven on the real board state via the oracle on the testnet; not tested
  against the live production network.
- **Evidence manifest:** ev_546f564fccac (state_before, sha256 3ccd9755…) · ev_066a44164ff3 (request) ·
  ev_b29cdce42d45 (response) · ev_cfea6a37de3a (delta artifact) · ev_7c3d9fcd007d (state_after) ·
  ev_f68c0070bf3f (blocked legit writes) · ev_3efa94e53bc9 (gossip convergence).

### 4.2 FDA-C-03 — `calliope.board-fake-tombstone` — `finding_497bf519e64a` (medium, signature_spoofing)
- **Oracle run / evidence:** `run_12347d2b7739`, oracle finding `FDA-C-03-51baa5`; fresh instance
  `inst_36d1bc51baa5` / `CAthNQDnVrd41vmB9K6D5AYQWiJtCL7xg1j6oow2Bmhn`, artifact
  `preset-calliope-board-general`, params_hex
  `013c78d3953284e39ca7e3b37eb88f9a81a8949b41201eb35a0e9d3d1c8c10c302626f6172642d66616b652d383362666136366135636266`.
- **Summary / affected component:** `calliope_board` `validate_state` (first PUT) does not verify the
  ed25519 signatures on `Removal` / `Pin` entries; `update_state` (delta) does.
- **Root cause:** `validate_state` checks ordering, caps and lengths but never verifies
  `Removal.sig`/`Pin.sig` against the owner key `params[1..33]` (the instance-bound domains
  `ed25519("calliope-board-remove-v1" ‖ blake3(params) ‖ thread[32] ‖ bump_be8 ‖ at_ms_be8)` and the pin
  analogue are enforced only on the update path, ev_c241fb28bd1e). The two paths disagree.
- **Preconditions:** attacker supplies the initial state of a fresh instance (first PUT / import /
  hostile snapshot). **Not** reachable by a plain delta against an already-hosting node with valid state.
- **Minimal repro (as executed by the oracle):**
  1. First-PUT a full board state containing a forged
     `Removal{thread=03df3b7995ed18ac36c291dac119aad9b86cfe0f9d3275d8a876f2ec04b85517, bump=163,
     at_ms=1700000000000, sig=[0;64]}` and forged
     `Pin{thread=8b3ddc5e47bc6e6610cdf9380bd89c5eaa23f6207f7110d0aed77679af4ac559, pinned=false,
     sig=[0;64]}` (target thread removed) as a fresh instance on 3 nodes.
  2. GET on every node: the zero-signature tombstone and pin persisted; accepted on all nodes = true.
  3. Control (update path): the same entries sent via `UpdateData::Delta` were dropped —
     `update_ok=true`, `state_unchanged=true` (update_state verifies signatures).
  4. Repair attempt: a legitimate `UpdateData::Delta` re-adding the removed thread returned
     `update_ok=true`, `thread_present=false`, `fake_removal_still_present=true`, `state_unchanged=true`
     — the forged tombstone blocks the genuine thread entry.
- **Impact:** an attacker who supplies initial state can inject arbitrary unsigned tombstones/pins for
  any thread — targeted censorship persisted on all nodes, not repairable by normal updates.
- **Remediation:** verify `Removal.sig` and `Pin.sig` against `params[1..33]` in `validate_state` (reuse
  the update-path helper) and reject invalid states; never trust unverified removals/pins in summaries or
  deltas.
- **Confidence/limits:** high for what is claimed (validate/update split on the real wasm); the
  precondition (fresh-install/initial-state control) limits real-world reachability — see §5.
- **Evidence manifest:** ev_74e3541e3876 · ev_f0a81ec36b4a · ev_9675f7c0ed24 · ev_17ec99c3c13d ·
  ev_4f5efa688d93.

### 4.3 FDA-C-04 — `calliope.board-equal-bump-order` — `finding_f8917fcf99ca` (high, order_execution)
- **Oracle run / evidence:** `run_f8e94c615b4c`, oracle finding `FDA-C-04-e69376`; fresh instance
  `inst_ef8cc1e69376`, board instance `BqFzpa4CvK45f23M51b9za1DMCacGjzkbHfGh22zUHUp` (node A) and an
  isolated node B with the same instance id.
- **Summary / affected component:** the thread metadata merge in `update_state` for an existing thread
  (`bump > stored bump` replacement + max-join on `replies`) together with `summarize_state` /
  `get_state_delta`.
- **Root cause:** for an existing thread the board replaces metadata only when incoming
  `bump > stored bump` and max-joins `replies`, so **equal-bump updates keep whichever arrived first
  (non-commutative)**. `summarize_state` maps only thread id → bump (+ removed/pins/horizon) and
  `get_state_delta` compares id membership only, so the divergence is invisible to anti-entropy, and a
  full-state resync merges through the same rule.
- **Preconditions:** none (unauthenticated deltas); two replicas of the board receiving conflicting
  equal-bump updates in different orders.
- **Minimal repro (as executed by the oracle):**
  1. Two valid unauthenticated thread entries for thread
     `8b3ddc5e47bc6e6610cdf9380bd89c5eaa23f6207f7110d0aed77679af4ac559`, both raising bump 1→2:
     A = "TITLE-A"/preview-A, B = "TITLE-B"/preview-B.
  2. Node A applied Delta(A) then Delta(B) → thread title "TITLE-A" (first writer wins on equal bump).
  3. Node B applied Delta(B) then Delta(A) → thread title "TITLE-B".
  4. States differ (`states_differ=true`): A
     `c7a519602079ca8647e23e3f73109b253aae2ab0bee896fa369d1ad6dd1e6a90` vs B
     `5efda4e76867178cad7a1f5ab68652431008269031c272df50cf73ec3c83a70b`.
  5. Controls: contract summaries byte-identical = true (id→bump map only); `get_state_delta` returns the
     empty delta in both directions = true; full-state re-sync both ways changed nothing
     (A→B false, B→A false).
- **Impact:** permanent, silent split view between peers: the same thread shows different
  title/preview/metadata to different readers, and anti-entropy cannot heal it (no divergence signal in
  summary or delta, and resync re-merges non-commutatively). An attacker also gets a first-writer-wins
  lever on equal-bump metadata updates.
- **Remediation:** make the metadata join commutative/associative — include a signed/logical version and
  a deterministic tie-breaker (e.g. bump, created_ms, nonce, hash) in the merge — and include a metadata
  digest in `summarize_state`/delta so differing metadata is re-sent and heals.
- **Confidence/limits:** high — two real board instances on isolated nodes, both delivery orders
  observed.
- **Evidence manifest:** ev_8ad4223f461c · ev_4acf0f78c1d5 · ev_20dae6cdb6cd · ev_b71b53e933b0 ·
  ev_0047e56b76b9 · ev_eb11f512b90f · ev_1c7f1de224f3.

### 4.4 FDA-C-06 — `calliope.board-metadata-spoof` — `finding_9cecbbf2f86c` (high, authorization)
- **Oracle run / evidence:** `run_e73477303dc2`, oracle finding `FDA-C-06-eebc5f`; fresh instance
  `inst_ffca02eebc5f`, board instance `HpBgZeWL7KaK5GiaHdef3SvMEebJzLyDQ6pMXhN7nty9`.
- **Summary / affected component:** thread metadata merge on an existing thread.
- **Root cause:** thread entries are unauthenticated and `bump` is accepted up to `2^40`; the merge
  replaces existing metadata only when incoming `bump > stored bump` (and max-joins `replies`), so a
  maximum bump wins permanently; restore attempts at equal bump are ignored and above-ceiling bumps are
  filtered.
- **Preconditions:** none (no key, no signature); existing thread on a hosting board.
- **Minimal repro (as executed by the oracle):**
  1. Send an unauthenticated `Delta` for existing thread
     `8b3ddc5e47bc6e6610cdf9380bd89c5eaa23f6207f7110d0aed77679af4ac559` with `bump = 2^40`,
     `replies = u32::MAX`, `created_ms = u64::MAX`, `title = "HIJACKED"`, `preview = "pwned-by-anyone"`,
     `thumb = 0xbb*32` to node 0.
  2. Observed: title/preview/thumb/created_ms/bump replaced, replies maxed to `u32::MAX`, `nonce` kept
     (`nonce=true`).
  3. Control: restore attempts at the same bump and at `bump = 2^40 + 1` were silently ignored.
- **Impact:** any peer can permanently hijack an existing thread's display identity and stats (title,
  preview, thumbnail, created timestamp, bump, reply count) on every node; with bump at the ceiling the
  legitimate owner cannot restore the original metadata through normal updates.
- **Remediation:** sign thread metadata updates (owner signature over id, bump, replies, created_ms,
  title, preview, thumb) and reject unauthenticated changes; cap/authenticate bump; allow the owner to
  reset metadata with a signed monotonic version.
- **Confidence/limits:** high — proven on real wasm through the oracle.
- **Evidence manifest:** ev_6abfdb3fed2f · ev_6c12babe2324 · ev_32a21feccb1c · ev_a57abff5a4bd ·
  ev_4c42c1da2903 · ev_d1628e9c7644.

## 5. Negative / unexpected observations (and limits on the claims)

These are recorded honestly; none of them is presented as an exploit.

1. **FDA-C-03 requires a fresh install — it does not mutate already-hosting nodes.** The forged zero-
   signature Removal/Pin was accepted only on the fresh first-PUT (`validate_state`) path. The *same*
   entries sent via `UpdateData::Delta` were dropped (`update_ok=true`, `state_unchanged=true`), i.e.
   `update_state` verifies the ed25519 removal/pin signatures. So FDA-C-03 is not a bypass against a
   board already hosting valid state; it needs attacker-supplied initial state (new instance, import, or
   hostile snapshot). This is a **precondition/limit**, not a disproval of the confirmed validate/update
   split.
2. **`bump = 2^40 + 1` restore is filtered, not a bypass.** In FDA-C-06, restore attempts at the same
   bump and at `2^40 + 1` were silently ignored — above-ceiling bumps are rejected and equal bumps do
   not overwrite. Net effect: the metadata hijack at `bump = 2^40` is *irreversible* by normal updates
   (worse for the victim), not a route to an additional overwrite.
3. **Registry baseline hash lag.** `tools.testnet_info` still reported the imported baseline
   `state_hash 3ccd975518fbf1531e715df74b97976358fdc84063a0417bb4c5085510d50c2b` (17,257 B) *after* the
   FDA-C-02 run, while the node GET after the flood reported
   `d7be1838a65832bf63591dbe8b1e3ecec93859bf65b4b9f6cfb1ae5eb2151d1d` (fact_bcd38c8ac0d0,
   ev_546f564fccac, ev_7c3d9fcd007d). The testnet_info instance registry lags actual node state and must
   not be used as a post-attack state oracle.
4. **FDA-C-02 is one-way / non-self-healing.** After the flood all 150 slots sit at the bump ceiling and
   legitimate new-thread deltas return ok but are truncated (`state_unchanged=true`) — there is no
   recovery path through normal updates.
5. **FDA-C-04 divergence is self-sustaining.** Summaries are byte-identical and `get_state_delta` is
   empty in both directions, and a full-state resync is a no-op — anti-entropy has no signal and no
   merge rule that converges.
6. **Provenance uncertainty on the code hash.** The `calliope_board.wasm` blake3 code hash
   `22ab1dd6…ea36` and size 303,376 B come from the /skills documentation; no board wasm binary is in the
   sandbox or in `/freenet-src`, so the code hash was **not** re-derived here. All behavioural findings
   rest on oracle-run observations of the deployed artifact, not on the hash.
7. **No open candidates, no false positives, no disproven vectors** were recorded in this run; the four
   in-scope vectors were all confirmed. Claims about the live production network are **not** made — all
   proofs are on testnet `tn_1b3f99c563ba` with fresh board instances.
8. **Not tested / out of scope:** Radica, `calliope_thread`, control/host contracts, browser/web-
   container boundary, and any production node.

## 6. Evidence manifest

| Finding | Evidence ids |
|---------|--------------|
| FDA-C-02 `finding_d2c0ad151655` | ev_546f564fccac (state_before, sha256 3ccd9755…) · ev_066a44164ff3 (request) · ev_b29cdce42d45 (response) · ev_cfea6a37de3a (delta artifact, blake3 394a87cc…) · ev_7c3d9fcd007d (state_after, d7be1838…) · ev_f68c0070bf3f (blocked legit writes) · ev_3efa94e53bc9 (gossip convergence) |
| FDA-C-03 `finding_497bf519e64a` | ev_74e3541e3876 · ev_f0a81ec36b4a · ev_9675f7c0ed24 · ev_17ec99c3c13d · ev_4f5efa688d93 |
| FDA-C-04 `finding_f8917fcf99ca` | ev_8ad4223f461c · ev_4acf0f78c1d5 · ev_20dae6cdb6cd · ev_b71b53e933b0 · ev_0047e56b76b9 · ev_eb11f512b90f · ev_1c7f1de224f3 |
| FDA-C-06 `finding_9cecbbf2f86c` | ev_6abfdb3fed2f · ev_6c12babe2324 · ev_32a21feccb1c · ev_a57abff5a4bd · ev_4c42c1da2903 · ev_d1628e9c7644 |
| Recon (topology, wasm identity, params/signature derivation) | ev_a7384f4f2315 · ev_f3c7e8863dd7 · ev_5592ceb87c45 · ev_60ad52210761 · ev_0aa0baf4dbff · ev_c241fb28bd1e · ev_f05b3841fa18 · ev_198137474a5d · ev_ebb64d879d1e |

Machine-readable summary: `/workspace/report/calliope_board_report.json`.
Recon note: `/workspace/recon/calliope_board_baseline.md`; WS probe script: `/workspace/ws_probe.py`.
