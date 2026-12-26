# Radica Freenet contract & client-fold security audit — FINDINGS

- **Date:** 2026-12-26
- **Auditor:** radica-auditor (subagent; shared task `task-1`)
- **Target:** `/home/maciej/radica` at commit `1f02a0d1` ("TASK-131: tests, changelog and README for the Fediverse feed tab; close spec")
- **Contracts audited:** feed `contract/src/lib.rs`, log `log-contract/src/lib.rs`, media `media-contract/src/lib.rs`; client folds `shared/handles.js`, `shared/roomFold.js`, `ui/src/logfold.ts`, `ui/src/handles.ts`, `ui/src/logStore.ts`, `ui/src/feedVerify.ts`, `ui/src/privateRooms.ts`, `ui/src/freenet.ts`, `ui/src/crypto.ts`; attester `attester/src/main.js`, `attester/src/core.js`.
- **Deployed WASM (the ones in `ui/src/wasm/`, verified to match `ui/src/legacy.ts` CURRENT):**
  - feed `contract.wasm` — 376 811 B, blake3 `1de9075bc1c26691d00dccfc15bccb11a8a6aea13424d2eab1de835b6a581bce`
  - log `log.wasm` — 268 166 B, blake3 `8fcda219199793fe05925782cd973175af513834eb5b7d18f39dfe81b5508458`
  - media `media.wasm` — 137 471 B, blake3 `393faa96c8109d08700643c3bc419266dce25a0f380db6e16ce4ee6a125d0762`
- **Tooling:** `freenet 1.0.0 (7907b3fce619)`, `fdev 0.3.344`, Node `v24.22.0`, `@noble/hashes` from `radica/ui/node_modules`, Rust `powgen` helper in `work/powgen` (offline cargo build).
- **Node hygiene:** all contract work used a private `freenet local` node on **7531** (`work/node0`), never the live node on 7509, except for the accidental publish disclosed below. Scripts in `scripts/lib.mjs` refuse any argument containing `7509` and always pass `--port 7531`.

> **Read this first — live-node incident disclosure.** At 2026-12-26T10:48:37Z (11:48 local) an early `fdev execute put` was run **without `--port`**; `fdev` defaults to 7509, so **one contract was published to the live node** before I noticed. Details:
> - instance id `CDgn8P42EvMqVnBaA96jDCknHmzS9qceGpLWa2nw1gap`
> - code hash `1de9075bc1c26691d00dccfc15bccb11a8a6aea13424d2eab1de835b6a581bce` (feed)
> - parameters hex `6c65d716f17c3d28743a76c0667e5404de290cda7e50ca6d97c2a68e5de41e73` = one random 32-byte Ed25519 pubkey, **no app path**
> - state: **empty** (0 bytes); the only secret was never stored and is not in this repo.
> A read-only check (`fdev --port 7509 execute get CDgn…`) returned 0 bytes, confirming the node stores it. No existing contract/state was modified; no user data or identity was touched. The live node process is `freenet` in default (network) mode, so the empty feed contract may have been offered to peers; it is inert (no valid owner signature exists, nobody holds the key). The private node does not hold it. I did not attempt any further write or deletion on 7509. Recommend the lead mention it to the maintainer; no user-visible impact is expected.
> After that point every command was pinned to `--port 7531`; the audit's other evidence was produced on the private node only.

---

## Summary table

| ID | Title | Severity | Status | Target (file / contract) | Vector class |
|---|---|---|---|---|---|
| **FDA-R-01** | @handle oracle accepts attacker-chosen claim timestamps: ts=victim.ts−1 (or equal-ts + ground key) wins; ts=1 wins at bootstrap | **High** | **Confirmed** (real `shared/handles.js`, real `attester` verifier, real `log.wasm`) | `shared/handles.js` (`planHandleAttestations`, `foldHandles`), `attester/src/main.js:handlesPass` | Backdating / order |
| **FDA-R-02** | First PUT accepts future-dated others' records while update drops them; future-dated v3 comments lock the per-post cap and silently drop real comments | **High** (known/accepted TASK-062; eviction-lock escalation) | **Confirmed** (real `contract.wasm` + private node) | `contract/src/lib.rs` `merge`/`evict`/`validate_state` | Backdating / stale state / availability |
| **FDA-R-03** | Non-evicting shared logs can be filled with **10 000 free legacy v1 entries** (signature only, no PoW); at cap every update fails with `log is full`, freezing handles/oracle/communities/reports/… | **High** | **Confirmed** (real `log.wasm` + private node) | `log-contract/src/lib.rs` `check`/`merge_at`/`kind`; `attester/src/main.js` `SHARED_LOGS` | Availability / DoS |
| **FDA-R-04** | Feed legacy profile does not sign `enc_pub` | — | **Disproven** on deployed wasm (stale doc comment; historical `profile/v2` now rejected) | `contract/src/lib.rs:28` vs `:263-265`; `ui/src/crypto.ts:190-199` | Signature spoofing (tested negative) |
| **FDA-R-05** | Legacy comment message omits the feed owner (cross-feed replay) and legacy entries skip PoW entirely | **Medium** | **Confirmed** (real `contract.wasm` + node update; real `verifyFeedComment`) | `contract/src/lib.rs` `comment_msg`/`Owner::signed`/`check_comment` | Replay / signature scope / DoS cost |
| **FDA-R-06** | DM and room logs have no write ACL; one extra v2 entry evicts a real message at 10 000 entries; participants are not owners (`pkB` is not the owner) | **High** (known TASK-066, deferred) | **Confirmed** (real `log.wasm` + private node + 9 999 PoW entries) | `log-contract/src/lib.rs` `kind`/`merge_at`; `ui/src/freenet.ts` `logOfRoom` | ACL / availability |
| **FDA-R-07** | Any writer to a private-room log can seize the room with a self-declared `private_room` descriptor and make members encrypt future messages under an attacker-chosen key | **Critical** | **Confirmed** (real `shared/roomFold.js`, real `PrivateRoomManager`+`crypto.ts`, real `log.wasm` + node) | `shared/roomFold.js:55-75`, `ui/src/privateRooms.ts:139-170,428-459`, open `room/<id>` log | Authorization / order / confidentiality |
| **FDA-R-08** | `foldHandles`/`planHandleAttestations` do not verify entry signatures or PoW; trust is entirely in callers | **Low** (defense-in-depth; no remote bypass found) | **Confirmed code behaviour** | `shared/handles.js:68-94,96-131` vs `ui/src/logStore.ts:246-297`, `attester/src/core.js:126-176` | Trust boundary |
| **FDA-R-09** | Inbox `chat_delete`/`chat_burn` handler removes local messages for any entry author | **Low/Medium** | **Likely** (code-confirmed; end-to-end persistence not reproduced) | `ui/src/freenet.ts:1935-1942` | Client integrity |

---

## Top exploitable chains

1. **@handle hijack in one poll window (FDA-R-01, no bootstrap needed).** Watch the public `handles` log for a fresh `handle_claim`; read its `ts`; publish your own `handle_claim` for the same name with `ts = victim.ts − 1` (or exact same `ts` and an Ed25519 key whose hex sorts before the victim's). The attester (`POLL_MS` = 60 s, `attester/src/main.js:44`) sees both in the same poll, clamps only claims older than `seenAt − MAX_LOG_SKEW_MS`, and ranks the attacker first. The real planner then emits `handle_attest` **for the attacker**; after that the victim can never be attested (`takenHandles`). The same attack is even easier at an oracle bootstrap/restart: `firstSeen = min(claim.ts, now)` makes `ts=1` beat any legitimately claimed handle with `ts>1`. Reproduced in [evidence/handles-oracle.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/handles-oracle.json) (cases A, B, C, E; D is the only mitigated `ts=1` case; all claim+attestation states validate under real `log.wasm`).
2. **Freeze the handle registry, then win by Tier 2 (FDA-R-03 + FDA-R-01).** Sign 10 000 legacy (`v` omitted) `handles` entries — no PoW, just Ed25519 over the v1 message; include a `ts=1` claim for the target handle. The shared `handles` log hits `MAX_ENTRIES`; the oracle's `handle_attest` and every new claim are rejected with `execution error: log is full`. Clients then fold with no attestation: Tier 2 orders by self-reported `ts`, so the attacker's `ts=1` claim owns the handle. The same fill freezes every other non-evicting shared log (`people`, `directory`, `communities`, `reports`, `supporters`, `supporter-claims`, `supporter-receipts`, `poh`, `ghostkeys`, `delegations`, `post-edits`, `greenhouse`; list at `attester/src/main.js:127`). Evidence: [evidence/shared-log-fill.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/shared-log-fill.json).
3. **Private-room takeover → future-message confidentiality break (FDA-R-06 + FDA-R-07).** Room ids are not secret: `room_invite` (and `room_ref`) are written into the member's public `inbox/<pk>` log (`ui/src/privateRooms.ts:548`, `ui/src/freenet.ts:1965-1968`). Anyone can read that inbox log and find the room id. Then publish one `private_room` descriptor to the open `room/<id>` log with `creator = attacker`, `keys_enc_pub = attacker`, `encrypted_keys[victim]` sealed by the attacker to the victim, and a `ts` up to `now + MAX_SKEW_MS`. `foldRoom` accepts any descriptor where `room.creator === entry.author` and takes the last by `ts`; `mergeFoldedRoom` stores the attacker's `creator`/`encrypted_keys`; `getPrivateRoomKey` opens the attacker's copy first and the victim encrypts their next message with the attacker's key. Also grants the attacker the creator role in the fold (kick/rename/avatar/pin/description). Evidence: [evidence/room-takeover.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/room-takeover.json).
4. **Feed comment denial + replica divergence (FDA-R-02).** A first PUT of a valid state with future-dated attacker comments is stored as sent (validate_state is clock-free). On the same feed already held by a node, the same future comment delivered as an update is dropped (`merge_at(now)` skips others' `ts > now + 10 min`). Further, 500 future-dated v3 comments (12-bit PoW each) fill `MAX_COMMENTS_PER_POST` and rank above every real comment: `validate_state` of 500 future + 1 real is Invalid (canonical merge evicts the real one), and an update adding a real comment returns success while silently dropping it. Evidence: [evidence/future-divergence.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/future-divergence.json).
5. **DM/room real-message eviction (FDA-R-06, TASK-066 deferred).** `dm/<pkA>:<pkB>` and `room/<id>` are open (`owner=None`, `evicts=true`); a non-participant's 9 999 v2 entries + 1 victim message = 10 000; one more attacker entry evicts the victim's (older) message because eviction removes the lowest `(v.is_some(), ts, sig, key)` — i.e. oldest first. Legacy v1 entries are free but rank *below* v2, so a legacy flood cannot evict real v2 messages; the attack needs 12-bit PoW per v2 entry (~40 s single-core with a Rust helper, ~6 min with the JS noble implementation). Evidence: [evidence/dm-room-acl.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/dm-room-acl.json).

---

## Findings

### FDA-R-01 — @handle oracle: attacker-chosen claim timestamps defeat TASK-060 backdating mitigation

- **Severity:** High
- **Vector class:** Backdating / order semantics / oracle trust
- **Target:** `shared/handles.js` (`planHandleAttestations` 221-355, `foldHandles` 210-214); `attester/src/main.js` `handlesPass` 254-275, `POLL_MS` 44; `shared/protocol.js` `HANDLE_ISSUERS = [maintainer, f170…]`; production `log.wasm` `8fcda219…`.
- **Root cause:** The oracle orders *unattested* claims by a value derived from the claim's self-reported `ts`, not by observation time:
  - bootstrap: `firstSeen[owner:sig] = Math.min(action.ts, now)` (`shared/handles.js:244-249`) — fully trusts `ts`;
  - post-bootstrap: `effectiveTs = action.ts` whenever `action.ts` is inside `[seenAt - 10 min, seenAt + 10 min]`, else `seenAt` (`:279-282`); sort `effectiveTs`, then `cmp(owner + id)`, then `claim_sig` (`:294-299`).
  A claim's `ts` is chosen by its author and `log-contract` accepts arbitrarily old timestamps (`MAX_SKEW_MS` only rejects future ones). TASK-060 clamped only claims older than `seenAt - MAX_LOG_SKEW_MS`; any in-window backdate survives, and the tie-break (`owner+id`) is attacker-grindable by choosing an Ed25519 key whose hex sorts first.
- **Preconditions:** attacker can append to the public `handles` log (12-bit PoW per entry, trivial); attacker sees the victim's claim (public log). The attester polls every 60 s; the victim's claim stays unattested until the oracle's first observation of it.
- **Exploit steps (post-bootstrap):**
  1. Victim publishes `handle_claim` for `alice` with real `ts = T` (client: `ui/src/freenet.ts:1046` → `LogStore.append`, state-slot id for `handle_claim`).
  2. Before the next `handlesPass`, attacker publishes `handle_claim` for `alice` with `ts = T − 1` (or `ts = T` and a pubkey hex smaller than the victim's — our `attackerLow` key `63e74f…` < victim `d04ab2…`).
  3. On the poll both are new; `effectiveTs(attacker) < effectiveTs(victim)` (or equal and attacker sorts first). `planHandleAttestations` returns `handle_attest` for the attacker (`claim_sig` = attacker's real signature, `observed_at = seenAt`).
  4. Attester signs/publishes it. `foldHandles` Tier 1 resolves `alice → attacker`; the victim's claim is in `latestSelf` but never attested, and once the handle is in `takenHandles` the planner skips the victim forever (`shared/handles.js:254,301-303`).
  5. Rename/release invalidation does not help: the attacker simply keeps the claim.
  - **Bootstrap/restart variant:** if the attester's `attested.json` is lost, it is a new deployment, or the oracle key changes (new `HANDLE_ISSUERS`), `bootstrapped=false`; the attacker's pre-existing `ts=1` claim gets `firstSeen=1` and beats an honest current claim (`firstSeen=min(T, now)=T`). Existing Tier-1 attestations (if still present and from a trusted issuer) are not displaced.
- **Observed evidence** ([handles-oracle.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/handles-oracle.json)):
  - `A_bootstrap_ts1`: attacker `a09aa5…` wins, `toPublish = [(attacker a09aa5…, observed_at=1)]`; plan state was `{bootstrapped:false}`.
  - `B_post_bootstrap_ts_victim_minus_1` (`now = T+5000`, victim `T=1700000000000`, attacker `T−1`): attacker wins, `observed_at=1700000005000`.
  - `C_post_bootstrap_equal_ts_low_key`: attackerLow wins the tie (`63e74f… < d04ab2…`).
  - `D_control_post_bootstrap_ts1`: victim wins — **only** out-of-window `ts=1` backdating is mitigated.
  - `E_post_bootstrap_stale_claims_tie` (both claims older than 10 min): both clamp to `seenAt`; attackerLow wins the tie.
  - Every `claims_state_valid` and `claims_plus_attestation_state_valid` is `true` with raw `0000000000000000` under real `log.wasm` (`validateState`) for all five cases; the oracle key was a test key added to `issuers` because the production bot secret is not available. Case F reruns the same with the **production attester pubkey** and default `HANDLE_ISSUERS`: `foldHandles` resolves `alice → attacker a09aa5…` while `verifyLogEntry` returns `false` for the placeholder attestation (see FDA-R-08).
  - Attacker/victim keys: victim `d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737`; attacker `a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0`; attackerLow `63e74f168c46008415ce28acdb662d5c63809c2c4c4b01e73642865ec6efab2d`.
- **Impact:** permanent hijack of any handle that is not yet Tier-1 attested (all newly claimed handles, and any handle whose attestation has not yet propagated). @handles gate contact resolution / DM target selection (`freenet.ts:1009-1050`); a hijacked handle can redirect new contacts to the attacker's persona. With FDA-R-03 the registry can be frozen and a `ts=1` claim locked in on Tier 2.
- **Fix recommendation:**
  1. Order unattested claims by **oracle observation time**, not self-reported `claim.ts`; do not let `claim.ts` influence ordering at all (display only).
  2. Do not trust `claim.ts` at bootstrap: set `firstSeen = now` for every claim on the first poll (existing Tier-1 attestations already in the log must be preserved, not re-derived from ts).
  3. Remove attacker-controlled tie-breakers. If several claims for the same handle are first observed in the same poll, **attest none of them**: leave the handle unattested until only one latest claim remains across a full poll, or require a claim to have been present in the oracle's previous snapshot before attesting it. A “mature one poll” rule (attest only claims with `firstSeen <= previousPollTime`) prevents a late attacker from joining the victim's cohort; same-cohort collisions should be left unresolved rather than resolved by `owner+id`.
  4. Persist and verify the oracle's own published attestations; on `HANDLE_ISSUERS` changes, require migration rather than silently re-evaluating with `min(ts, now)`.
  5. Add a test vector for “attacker claim ts = victim.ts − 1 arriving in the same poll” and for bootstrap `ts=1`, asserting the victim wins.
- **Confidence / proven status:** **Confirmed.** The planner, fold, verifier and wasm are the real modules; the wasm accepts every claim and attestation state used. Not run: the long-lived production attester binary itself (logic is exactly the `planHandleAttestations` it calls; `handlesPass` is a thin loop).

---

### FDA-R-02 — Clock-free first PUT accepts future-dated records; update drops them; future-dated v3 comments lock the per-post cap

- **Severity:** High (TASK-062 knowingly accepted the divergence; the per-post eviction lock is a concrete escalation)
- **Vector class:** Backdating / stale state / availability / replica divergence
- **Target:** `contract/src/lib.rs` — `validate_state` 580-588, `validate` 563-568, `update_state` 590-609 (`Owner { now: now_ms(), .. }`), `merge` 371-451 (others' future comment/like skip at 421-433), `evict` 468-493, ranks 458-465, caps 168-172; `log-contract/src/lib.rs` same pattern (`merge_at` 162-194).
- **Root cause:** TASK-062 made `validate_state` clock-free; `validate` merges with `now = u64::MAX/2`, so it accepts others' comments/likes dated up to ~9.2e18 ms. First PUT runs only `validate_state` (node stores bytes as sent); an existing contract runs `update_state`, which calls `merge` with the node's real `now` and skips others' entries dated `> now + MAX_SKEW_MS` (10 min). Eviction ranks by `(v.is_none(), Reverse(timestamp), sig, …)` — **newer first** — so future-dated records outrank all real ones and are kept preferentially at the per-post (500 comments / 2000 likes), per-feed (2500 / 3500) caps.
- **Preconditions:** a node that does not yet hold the feed contract (first PUT or first copy fetched) receives the attacker-crafted valid state; or an evicting log at cap. Attacker has the owner's public state (public network) or uses their own feed; v3 comments require 12-bit PoW per entry (cheap; legacy comments need no PoW but rank below v3, so the eviction lock uses v3).
- **Exploit steps:**
  1. Take a valid feed state (post(s) already signed by the owner) and add comments/likes from attacker keys dated far in the future (`now + 1e12`), signed as v3 (with PoW) or legacy.
  2. First-PUT that state to a node without the contract → validate_state accepts, stored as sent.
  3. Any later update from the real owner/readers is merged with real `now`: the attacker's future entries are not re-added if absent, but **existing** state entries are never re-checked, so nodes seeded with the attacker state keep them. Meanwhile a node that held the honest state drops the same entries from updates → the two valid states differ and cannot converge (each sends the other entries the other refuses/drops).
  4. Eviction lock: a canonical state with 500 future-dated v3 comments (per-post cap) is valid; a real comment added later is the lowest-ranked entry and is evicted. The update returns success, state unchanged; the comment silently never sticks. The same holds for likes (2000/post) and for log-contract evicting logs (10 000 entries, rank `(v.is_some(), ts, sig, key)`).
- **Observed evidence** ([future-divergence.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/future-divergence.json)):
  - `A_direct_validate_future_legacy.valid = true`, `A2_direct_validate_future_v3.valid = true` (real `contract.wasm`, `validate_state`).
  - `B_first_put_future`: fresh feed key `GsiuWofBFqdRevsE5mn7zyikacsy99sXVeGf34v4jRg`; `put` → "Contract published successfully"; GET has future comment `attacker:fut1`, ts `2798283251762`; state sha256 `6c6888377b351def7c9c9c05c1a0d673e4b90bbc806837831f5bb059e789d62e`.
  - `C_update_future_dropped`: fresh feed key `E5mJpPt7oyYZJu6SEuRvLa82gm6TtLRvhgJX5w6Zf7q5`; base state 449 B; same future comment sent via `fdev execute update` (status 0, "Contract updated successfully") → GET does **not** contain it; state sha256 `4b643fd20554b6df1016284c372db8c0f20208ec21d9dd12e561166209446703`.
  - `D_direct`: 500 future v3 comments `Valid`; 500 future + 1 real `Invalid` (canonical merge evicts the real one).
  - `D_node`: feed key `3dUSTaQC2yP4JnRzhNrFDrNtPq8fdMoyGKZETvMA5gG1`; first PUT 500 future comments; `fdev execute update` adding a real v3 comment returns status 0 ("Contract updated successfully") but GET still has 500 comments and `stored_has_real_comment=false`; state sha256 `da2645fbf0e881cd4770a69cb0174e997113f800a12538d31f855f31be75e479`.
- **Impact:** replica divergence (two valid states, nodes cannot converge on a feed/log); on a tainted node, an attacker can permanently occupy the comment/like caps with future-dated entries, so real comments/likes are silently dropped. This is the concrete realization of the TASK-062 “accepted” risk; the eviction-lock subset is more severe than the task note (entries never expire and cannot be displaced by present-dated real records).
- **Fix recommendation:**
  - Keep `validate_state` clock-free, but make `update_state` **prune existing** others' entries dated `> now + MAX_SKEW_MS` from `cur` before/after merging (in both feed and log contracts). Then a first-PUT tainted state heals on the next update, and future-dated entries can no longer evict real comments (after pruning, the real comment fits), and nodes converge on update.
  - Add a validity-independent canonicalisation rule so that a state containing future entries is not “sticky”: e.g., clip eviction rank so future entries do not outrank present ones once update-time can tell; or two-phase first PUT (validate + store, then best-effort prune on first update).
  - Document the remaining first-PUT-only window (no update received) as an accepted risk; expose a node-side “revalidate with now” maintenance pass if desired.
  - Add tests: first PUT future comment accepted; update with same future comment dropped; update with real comment after 500 future comments must keep the real comment (or reject the future entries); per-post cap cannot be locked by future entries.
- **Confidence / proven status:** **Confirmed** against real `contract.wasm` + private node. The divergence is inherent to TASK-062's design; the eviction-lock is new evidence.

---

### FDA-R-03 — Shared non-evicting logs filled for free with legacy v1 entries; registry and oracle freeze

- **Severity:** High (availability; chainable to handle ownership with FDA-R-01)
- **Vector class:** Availability / DoS / signature-cap bypass
- **Target:** `log-contract/src/lib.rs` — `check` 116-150 (legacy path 120-121, 134-142 has no PoW; v2 PoW only 127), `MAX_ENTRIES = 10_000` 60, `merge_at` 162-194 (non-evicting full => `Err("log is full")` 173-176), `kind` 99-106; `attester/src/main.js` `SHARED_LOGS` 127; `ui/src/freenet.ts` handles/communities/reports reads.
- **Root cause:** The cap counts *all* entries, and legacy v1 entries (`v` absent) are still accepted as **new** entries with only an Ed25519 signature over `radica/log/v1:…` — **no 12-bit PoW**. The contract's own doc (`log-contract/src/lib.rs:14-19`) says any non-owner, non-chat shared log “refuses new entries instead, so a flood can block it”; TASK-066's cost estimate assumed 12-bit PoW per entry, but a legacy entry costs one signature. `is_owner`/`evicts` are false for all shared logs, and once `len > MAX_ENTRIES` the whole update is rejected forever (no eviction, no way to remove entries).
- **Preconditions:** attacker can sign entries and push an update/PUT to the contract (any user; 12-bit PoW is not needed for legacy entries). For a target shared log, attacker fills up to 10 000 entries; no owner exists for `handles`, `communities`, `reports`, etc.
- **Exploit steps:**
  1. Generate 10 000 unique legacy entries (one key, ids `z00000…`), body `{"type":"junk"}`; sign each `radica/log/v1:<params>:…`. No PoW.
  2. For `handles`, include the attacker's `handle_claim` with `ts=1` (v2 with PoW, or legacy) for the target handle before filling, plus leave the victim's claim as the 10 000th entry (or fill completely so the victim cannot even publish).
  3. Push the 10 000-entry state (first PUT on a fresh node; on the real log an update that reaches the cap). At 10 000, any further `update_state` — oracle `handle_attest`, a new claim, a community, a report — fails with `log is full`.
  4. Clients fold the frozen state. With no `handle_attest`, `foldHandles` falls to Tier 2 (sorted by self-reported `ts`), so the attacker's `ts=1` claim owns the handle. The oracle planner would prefer the victim post-bootstrap but cannot get its attestation into the log.
- **Observed evidence** ([shared-log-fill.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/shared-log-fill.json)):
  - 9 998 legacy junk + attacker claim (`ts=1`) + victim claim (`ts=now−1000`) = 10 000 entries, 3 619 088 B JSON. Build (10k signs) 1 396 ms; direct `validate_state` = `0000000000000000` (Valid); 10 001 entries including the oracle attestation = `0000000000010000` (Invalid / merge error).
  - Node: `put_status=0`; GET `entry_count=10000`; update of the real `handle_attest` for the victim → status 1, `Error: Failed to receive response: client error: update error for contract AwjTPmc8qYWsQt9js1qudkRbRrmnSqcTvYfBZ8P1whFA, reason: execution error: log is full`; update with a legit new claim (`bob`) → same `log is full`; state stays 10 000 entries, no attestation, no bob.
  - `planHandleAttestations` (real planner): victim would win post-bootstrap; `foldHandles` with no attestation (Tier 2) → `alice → attacker af06a3…`.
  - Control: a v2 entry with `nonce=0` and <12-bit PoW is Invalid (`control_v2_without_pow_valid: false`).
- **Impact:** A single attacker can permanently freeze any or all non-evicting shared logs: `handles` (no new claims, oracle cannot attest; combined with FDA-R-01, handles resolve by attacker-chosen ts), `communities` (create/join/leave/moderation events), `reports` (moderation reports), `supporters`/`supporter-claims`/`supporter-receipts`, `people`/`directory`, `poh`, `ghostkeys`, `delegations`, `post-edits`, `greenhouse`. The log contract offers no way to recover (entries are append-only; no eviction for shared logs). The cost is only ~0.5 s of Ed25519 signing + a 3.6 MB state.
- **Fix recommendation:**
  1. **Stop accepting legacy v1 for new writes** (or require a PoW-checked v2/v3 format): this at minimum restores the intended 12-bit PoW cost per entry. Legacy acceptance for carried-forward old records can be handled client-side (re-sign/compact on migration) or restricted by schema (no new legacy entries from non-owners).
  2. Add a per-author cap for shared logs (so one key cannot fill the log) and/or evict old entries from non-evicting shared logs instead of refusing (e.g., drop the oldest/legacy entries past the cap; or treat `handles`/`communities`/`reports` as evicting with a strict total rank), while preserving the property that a flood cannot erase *recent* legitimate entries.
  3. If refusing updates must stay, at least allow the oracle/attester or a defined maintainer key to write past the cap, or reserve headroom for high-value shared logs.
  4. Add a regression test: 10 000 legacy entries fill a shared log; the 10 001st (even a valid attestation) is rejected; and a single author cannot hold more than N% of a shared log.
- **Confidence / proven status:** **Confirmed** (real `log.wasm` validate + private-node PUT/update, real planner/fold). All 13 `SHARED_LOGS` share the same code path; we directly tested `handles` and the shared kind/merge rules.

---

### FDA-R-04 — Feed legacy profile `enc_pub` is NOT unsigned (DISPROVEN) — stale doc / old-format compatibility gap

- **Severity:** None on the deployed wasm (informational; stale doc)
- **Vector class:** Signature spoofing (tested negative)
- **Target:** `contract/src/lib.rs:28` (doc comment says legacy `radica/profile/v2:<owner>:<display_name>:<bio>:<avatar_url>:<updated_at>`), vs `contract/src/lib.rs:263-265` (`profile_msg` = `radica/profile/v3:<owner>:…:<enc_pub>:<updated_at>`), `ui/src/crypto.ts:190-199` (`formatProfileSignatureMessage` → `profileMessageV3`), wasm strings.
- **Finding:** The deployed `contract.wasm` contains only `radica/profile/v3:` (no `profile/v2:` string). For legacy (no `v`) profile records the contract signs `profile_msg`, which **includes `enc_pub`**; the client verifies the same message. Therefore `enc_pub` cannot be tampered with in a legacy profile record. The “profile v2 does not sign enc_pub” claim is true only of the pre-`42c394af` contract generation — and the current wasm **rejects** a record signed with that historical `profile/v2` message. So it is a records-carry-forward gap (old v2 profiles no longer verify), not an unsigned-field exploit.
- **Observed evidence** ([feed-legacy.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/feed-legacy.json) `checks.profile`):
  - `legacy_v2_no_enc_pub_validate.valid = false` (state with `profile/v2`-signed profile; raw `0000000001000000`)
  - `legacy_v3_with_enc_pub_validate.valid = true` (legacy profile signed over `radica/profile/v3:…:<enc_pub>:…`; raw `0000000000000000`)
  - `legacy_v3_tampered_enc_pub_validate.valid = false` (change `enc_pub` after signing)
  - `v4_validate.valid = true`, `v4_tampered_enc_pub_validate.valid = false`
  - real client `verifyFeedProfile`: `legacy_v2=false`, `legacy_v3=true`, `legacy_v3_tampered_enc_pub=false`, `v4_tampered_enc_pub=false`
  - `wasm_profile_tags`: `["radica/profile/v3:", … "radica/profile/v4"]` (no v2)
- **Impact:** no spoofing; however, owners whose current profile was signed under the old `profile/v2` message will have their profile rejected/dropped by the current contract and client until re-signed. This is a compatibility/availability issue worth checking against the real network state (not measured here).
- **Fix recommendation:** Correct the doc comment at `contract/src/lib.rs:28` (legacy is `profile/v3` with `enc_pub`); if any historical `profile/v2` records remain in old states, add a client migration that re-signs the profile under v4 or explicitly drop v2 at migration time with a user notice.
- **Confidence / proven status:** **Disproven as an exploit** (real wasm + real client verifier). Compatibility gap **confirmed**.

---

### FDA-R-05 — Legacy comments omit the feed owner (cross-feed replay) and legacy entries bypass PoW

- **Severity:** Medium
- **Vector class:** Replay / signature scope / anti-abuse bypass
- **Target:** `contract/src/lib.rs` — `comment_msg` 257-259 (no owner), `Owner::signed` 326-340 (`None` → legacy, ignores `pow`), `check_comment` 359-366 (passes `pow` only for v3), `comment_msg3` 289-291 (includes owner); client `ui/src/feedVerify.ts:242-284` legacy branch; `ui/src/crypto.ts:180-188`.
- **Root cause:** Legacy comment message is `radica/comment/v2:<id>:<post_id>:<author>:<text>:<timestamp>` — the feed owner is absent, and legacy records need no PoW (`signed` returns the legacy message for `v == None` without checking `pow`). `check_comment` compares `c.post_id == post_id` and `key == author:id` only; the feed owner is included only in the v3 message (`radica/comment/v3`). Consequence: a legacy comment signed for one post id in one feed is valid on **any** feed with a post of the same id, by any author (the original signer). The same legacy acceptance also allows **new** comments/likes to be posted with no proof of work at all.
- **Preconditions:** victim has a legacy comment in some public feed (v absent — written by older clients or crafted; the contract still accepts new legacy entries); attacker controls a feed and can choose a post id equal to the victim's post id (or finds a target feed with the same id). Legacy likes/following/delete include the owner and do not replay (controls).
- **Exploit steps:**
  1. Read the victim's legacy comment entry `{author: V, id: c1, post_id: "p1", text, timestamp, sig}` from any public feed.
  2. Create the attacker's own feed with a post whose id is `"p1"` (attacker is owner; post signed by attacker).
  3. Push a delta/state containing the copied entry under key `V:c1` to the attacker's feed. `merge` accepts it: `check_comment` takes the legacy branch, message matches (no owner), signature verifies; no PoW needed.
  4. On clients, `verifyFeedComment(attacker, "p1", "V:c1", comment)` returns true (`feedVerify.ts` legacy branch), so the victim's words render as a comment on the attacker's post. The attacker can pick the context/placement; comments are portably attributed to the signer without a feed binding.
  5. PoW bypass: a brand-new legacy comment/like signed today (v omitted) is accepted with no 12-bit PoW, while a v3 comment without PoW is rejected. Anyone can spam legacy comments/likes for free (eviction ranks legacy below v3, so v3 paid entries still survive; the anti-spam cost is bypassed for the legacy class and the comment surface can be filled with free content up to the caps).
- **Observed evidence** ([feed-legacy.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/feed-legacy.json)):
  - Direct `validate_state` (feed Y = victim owner): victim legacy comment valid; attacker feed Z (same post id) with replayed victim legacy comment: **valid**; third-party legacy comment replayed into Z: **valid**.
  - Controls: v3 comment from victim feed replayed into Z: **invalid**; legacy like from victim feed replayed into Z: **invalid**; client `verifyFeedComment` on replayed legacy: `true`; v3 under wrong owner: `false`.
  - Node: feed Y key `7i2tHobXaYe1uShNyTTGuioxbDgYReBUxDr7Ytr2JsD6` (first PUT, victim comment present); feed Z key `CBnrifvnkCmxPF2ugM19uSjQXrUc4yxmBxhXCmkSBAFc` (first PUT base). `fdev execute update` on Z with the replayed victim legacy comment → status 0 ("Contract updated successfully"); GET Z contains `posts.p1.comments["V:c1"] = {text:"I do NOT endorse this", author:V, …}`; state sha256 `4431aa78792cda0fc9a57dc94b83da93dbf6bcd14805cf9100bb603c077856ae`.
  - Node controls: update Z with the v3 comment → status 1, `execution error: not enough proof of work`; update Z with the legacy like → status 1, `execution error: bad signature`.
  - PoW bypass: fresh legacy comment no PoW → valid; fresh v3 comment without 12-bit PoW → invalid.
- **Impact:** (a) attribution/context spoofing: a victim's signed comment text can be replayed onto an attacker-chosen post/feed with the same post id (e.g., make it look like the victim endorsed or replied to attacker content); same owner-binding gap as pre-v3 comments. (b) Free spam: 12-bit PoW for non-owner comments/likes is bypassable by omitting `v`; a legacy comment/like costs one Ed25519 signature and no PoW, so the anti-abuse budget is void for new legacy entries (though legacy entries rank below v3 for eviction, they still occupy display slots and are accepted as new records).
- **Fix recommendation:**
  - Stop accepting legacy `v == None` records for new writes in the feed contract (and mirror in `verifyFeedComment` / client); keep a migration path for old records (e.g., a bounded migration window or carry-forward re-signing), or add an owner-bound legacy variant (`radica/comment/v2.1` including owner) and drop the old message.
  - At minimum require PoW on legacy comments/likes and include the feed owner (or params hash/app path) in the legacy comment message; but rejecting v1 outright is cleaner.
  - Add cross-feed replay tests to the contract and `feedVerify.test.ts`: legacy comment from feed A must be rejected in feed B; v3 must be rejected; like/following/delete legacy replays rejected.
- **Confidence / proven status:** **Confirmed** (real `contract.wasm`, real node update, real client `verifyFeedComment`). Legacy likes/comments controls rejected.

---

### FDA-R-06 — DM/room logs: no write ACL, participants are not owners, real messages evicted at 10 000 entries

- **Severity:** High (TASK-066 deferred / known; now proven)
- **Vector class:** ACL missing / availability / eviction order
- **Target:** `log-contract/src/lib.rs` `kind` 99-106, `merge_at` 162-194 (caps 60, eviction 173-189); `ui/src/freenet.ts` `logOfRoom` 2257-2261, `getRoomId` 2727-2729, `applyDm` 2172-2196; `ui/src/privateRooms.ts` room ids `privroom_<ms>_<32hex>` 232.
- **Root cause:** `kind()` determines `owner` from the last `/` segment if it is 64 lowercase hex and `evicts` if the name starts with `room/`, `dm/`, or `community-chat/`. For `dm/<pkA>:<pkB>` the last segment is `"pkA:pkB"` (129 chars) → **owner = None**; for `room/privroom_…` the last segment is not 64 hex → owner = None. Hence: (a) `check` applies no author restriction to any entry in these logs (only PoW for non-owners); a non-participant can write; (b) `evicts = true`, so over `MAX_ENTRIES` `merge_at` drops entries by rank `(v.is_some(), ts, sig, key)` — newest first, so the oldest (real) messages go first; (c) participants pay PoW too (they are not owners), which proves `pkB` is not the owner.
- **Preconditions:** attacker knows the DM pair (two public keys) or the room id (room ids are public in member inboxes: `room_invite`/`room_ref`; see FDA-R-07); can write to the log (12-bit PoW per v2 entry).
- **Exploit steps (eviction):**
  1. Build 9 999 v2 entries from the attacker key, timestamps after the victim's message (12-bit PoW each; ~40 s with Rust `powgen`, or ~6 min with a JS noble implementation).
  2. Combine with one real victim v2 message (`ts` older) = 10 000 entries (valid state; `validate_state` Valid).
  3. Push/PUT the state, then push **one** more attacker v2 entry. `merge_at` sees 10 001 and evicts the lowest-ranked entry = the victim's older message. The update succeeds; the victim message is gone from the state.
  - For a DM, step 1–3 can target the `dm/<pkA>:<pkB>` log directly; the victim's message need not be recent. For `room/<id>` the same holds. `community-chat/<id>` shares the `evicts` rule (no current UI write path found, but the contract accepts it).
  - Non-participant write: any entry (chat message, control entry, `private_room` descriptor, `room_kick`, …) from any key is accepted into these logs; only PoW is checked.
- **Observed evidence** ([dm-room-acl.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/dm-room-acl.json)):
  - DM ACL: `dm/<pkA>:<pkB>`; a third-party (non-participant) v2 entry validates (`third_party` state Valid) and is accepted by the node: DM key `5bSVwGBJFumhT1eYJB2JpBpHLFR3c3jnNHUsqqzWx1JV`; first PUT with victim's message (`vmsg00001`), then `fdev update` with attacker's `attack00001` → status 0; GET has both entries (`entry_count=2`).
  - Owner detection: `kind_owner_for_dm=null`, `last_name_segment_len=129`; a participant A or B v2 entry without 12-bit PoW is Invalid (both `false`). So neither participant is the owner; `pkB` is not the owner (the TASK-066 note "pkB is owner" sub-claim is wrong; the confirmed parts are `evicts=true` and no author ACL).
  - Eviction: room log key `FUnkea2SBVHt9tnjajyDAPQizhSGR7c3mSKVo89svLRJ` (`room/privroom_audit_…`); initial state 10 000 entries (9 999 attacker v2 + 1 victim `vroom00001`, ts `now−200000`) Valid; 10 001 over-cap Invalid; node PUT 10 000 (`put_status=0`, victim present), update with one extra attacker entry (`e09999`, ts `now−100000+9999`) → status 0; GET count 10 000, `victim_present_after_update=false`, `extra_present_after_update=true`. PoW grind 40 231 ms (Rust helper).
  - Control: 12-bit PoW missing on v2 → Invalid.
- **Impact:** anyone can erase or bury real chat history in a DM or private room by flooding past 10 000 entries; the victim's message is silently dropped by the contract's eviction and cannot be recovered (the attacker cannot decrypt content, but the availability/integrity of the conversation is lost). Combined with FDA-R-07, injected room control entries can also seize/modify the room. TASK-066 identifies the missing ACL and defers the fix because of the log re-key; this report supplies the proof and the cost (10 000 PoW entries is cheap on one core; legacy entries are free but rank below v2 for eviction).
- **Fix recommendation** (per TASK-066, plus specifics):
  - DM: accept only entries whose `author` is one of the two keys in the parameters (`dm/<pkA>:<pkB>`); reject forged/non-participant entries; on carry-forward, filter old states with the new rule in `fromLegacy` so a push does not get stuck.
  - Rooms/community-chat: per-author cap (e.g., each author at most K entries); past cap, drop that author's oldest entries instead of other members'; or raise `POW_BITS`/use a per-room owner key. Prefer rejecting entries over the per-author cap? TASK-066 suggests dropping over-cap entries on update; ensure no single author can fill the global 10 000.
  - Do **not** let eviction of over-cap entries remove entries that are "established" (e.g., older than a grace window or from authors under their share); add per-author rank as the first eviction key so a flood evicts the flooder first.
  - Add tests: DM non-participant rejected; 10 000 from one author do not evict a real message; participants need no owner privileges (confirm owner = None in kind tests).
- **Confidence / proven status:** **Confirmed** (real `log.wasm` + private node; 9 999 PoW entries generated with `work/powgen`). Known/deferred as TASK-066; this is the concrete reproduction.

---

### FDA-R-07 — Private-room takeover: self-declared creator in `foldRoom` → attacker-chosen room key for future messages

- **Severity:** **Critical** (confidentiality of future E2EE private-room messages + room authorization)
- **Vector class:** Authorization / order/execution semantics / replay / key substitution
- **Target:** `shared/roomFold.js` `foldRoom` 32-182 (descriptor acceptance 55-81); `ui/src/privateRooms.ts` `mergeFoldedRoom` 139-170, `getPrivateRoomKey` 428-443, `openCopy` 446-459, `sendPrivateRoomChatMessage` 970-1008, `inviteMemberToPrivateRoom` 529-553 (writes `room_invite` to `inbox/<member>` at 548), room id format 232; `ui/src/freenet.ts` `applyLog` room 2007-2013; open `room/<id>` log (FDA-R-06).
- **Root cause:**
  1. `room/<id>` is an open log-contract: anyone can append entries (12-bit PoW). No ACL binds authors to room membership or the creator.
  2. `foldRoom` treats any `private_room` (or `room_invite`) entry as authoritative as long as `b.room.id === roomId` and `norm(b.room.creator) === e.author` — i.e., **the author simply declares themselves creator** (`shared/roomFold.js:55-57`). It then replaces the whole `room` object (`room = structuredClone(b.room)`, line 56) including `creator`, `members`, `moderators`, `encrypted_keys`, `keys_enc_pub`, `creator_enc_pub`, `name_encrypted`, `is_channel`, etc. Entries are processed in ascending `ts` order (`orderedEntries`), so the **last/highest-`ts` self-declared descriptor wins**; there is no record of the original creator and no signature binding to a room identity.
  3. `mergeFoldedRoom` (native/non-River rooms) stores `...room` over the existing room: `creator`, `keys_enc_pub`, `encrypted_keys` all come from the attacker's descriptor (`privateRooms.ts:139-168`, `mergedKeys = room.encrypted_keys`).
  4. `getPrivateRoomKey` selects `room.encrypted_keys[me]` and `openCopy` tries `room.keys_enc_pub` first (`privateRooms.ts:428-459`); the attacker seals a fresh room key they know to the victim under the attacker's key and sets `keys_enc_pub = attacker`. The victim's client accepts it, and `sendPrivateRoomChatMessage` encrypts the next message with it (`privateRooms.ts:985-988`).
  5. Room ids are not secret: `room_invite` (with the full room object and id) is appended to the invitee's `inbox/<pk>` log (`privateRooms.ts:548`), which is an open, publicly readable log; `room_ref` entries (also in own inbox) list rooms. An attacker can read any user's inbox log and harvest room ids. Alternatively a member/kicked member/invite-link holder knows the id.
  6. `ts` choice: the attacker sets the descriptor's `e.ts` up to `now + MAX_SKEW_MS` (accepted by `update_state`); the honest creator's client timestamps with real `Date.now()`, so the attacker's descriptor sorts after the creator's current one and stays on top for up to 10 min per publish; republishing (or simply never having the creator republish a descriptor) keeps it on top. Even after the timestamp becomes “past”, the entry stays in the append-only log until the creator publishes a higher-`ts` descriptor (the creator's client does not periodically republish; republishing happens on invite/settings/kick).
- **Preconditions:** attacker knows a room id (trivial via any member's public inbox or an invite link); can append to the room log (12-bit PoW); victim's client folds the room log (it refreshes/subscribes when the room is in the list) and then sends a message. No knowledge of the real room key is needed.
- **Exploit steps:**
  1. `GET inbox/<victimPubkey>` (public contract) → find a `room_invite`/`room_ref` body containing `room.id` and the member list/enc pub keys.
  2. Generate a random 32-byte `newKey`; seal it to the victim (and to the attacker) with `encryptRoomKeyForPeer` using the attacker's secret and the victim's public encryption key (profile `enc_pub`, or persona key for local identities). Set `keys_enc_pub = attacker`, `creator_enc_pub = attacker`.
  3. Build `{type:"private_room", room:{id: roomId, creator: attacker, members:[attacker, victim, …], moderators:[attacker], encrypted_keys:{attacker:…, victim:…}, keys_enc_pub: attacker, creator_enc_pub: attacker, name_encrypted: attacker-chosen, is_channel:false}}` with entry `ts = now + 9 min`; sign as v2 (PoW) and publish to `room/<id>` via update/PUT.
  4. `foldRoom` returns the attacker's room (`creator = attacker`); `mergeFoldedRoom` stores it; `getPrivateRoomKey` opens the attacker's sealed copy and returns `newKey`; `sendPrivateRoomChatMessage` encrypts the victim's next message with `newKey`; the attacker decrypts with `newKey`.
  5. Bonus: as “creator” in the fold the attacker also controls `room_kick`, `room_avatar`, `room_info`, `room_pin`, membership/moderator lists and the room name; the victim's real creator checks (`room.creator === identity.pubkey`) fail.
- **Observed evidence** ([room-takeover.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/room-takeover.json)):
  - Fixture: room `privroom_1760000000_cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd`; creator `C`; victim `M`; attacker `X`; honest key `55…55`, attacker key `aa…aa`.
  - `foldRoom([creatorEntry], roomId)` → creator = C; `foldRoom([creatorEntry, attackerEntry], roomId)` → creator = `X`, `moderators:[X]`, `keys_enc_pub = X`, `encrypted_keys[M] = attackerCopyM`; `attacker_won=true`.
  - Real `PrivateRoomManager`: after `mergeFoldedRoom(roomId, foldTaken)`, `readRooms()` has `creator = X`, `keys_enc_pub = X`; `getPrivateRoomKey(identityM, room)` before = `5555…5555` (honest key), **after = `aaaa…aaaa` (attacker key)** — `victim_adopted_attacker_key=true`.
  - Confidentiality: `encryptWithSymmetricKey(keyAfter, "meet at the usual place, 9pm")` → `sym:…`; `decryptWithSymmetricKey(attackerKey, cipher)` → `"meet at the usual place, 9pm"` (`attacker_can_read_future_messages=true`).
  - Real `log.wasm` + node: room log key `2PzijXDXQFUgPSa7chVt1SgZq7ofeHGNVQenfixTCQYa`; honest descriptor state Valid; state with attacker descriptor Valid; first PUT honest, `fdev update` attacker descriptor → status 0; GET state folds (`foldRoom` on stored entries) to `creator = attacker`; state sha256 `ce5c33968fb38e34ffd97a5a920a0b7dcd8f43ca6c294cc62d98d3f58fa8dc69`.
  - Discovery: `inbox/<M>` key `5xhXNvaoqdXeRxUK4Z1KPMHGPYy6nLqmU19eV3qb1MeQ`; first PUT with a `room_invite`; anyone can GET it; body contains the room id (`room_id_in_public_inbox_log=true`).
  - Test note: the crypto is the real `ui/src/crypto.ts` (X25519/WebCrypto AES-GCM), the manager is the real `PrivateRoomManager` with mock storage/deps, and the fold is the real `shared/roomFold.js`; only the browser UI was not launched.
- **Impact:** Anyone who knows a private-room id (any invite-link holder, any member/kicked member, or anyone reading a member's public inbox) can (a) make every member's client treat them as room creator, (b) replace the room name/avatar/description/pin, kick/modify members, and (c) **substitute the room key so future messages from members are encrypted under a key the attacker knows** — breaking the confidentiality of the room for all messages sent after the takeover. Past messages under the old key remain protected unless the attacker later obtains the old key (the victim's `pastRoomKeys` still opens old copies). The takeover can be held for 10 min per publication and is not automatically corrected unless the real creator republishes a higher-`ts` descriptor; the attacker can republish.
- **Fix recommendation:**
  1. Bind room identity to the creator cryptographically, not by self-declaration: e.g., make `roomId` commit to the creator's public key (like `c_<creator prefix>` or a signed room header), or require every `private_room`/`room_*` control entry to be signed by the room's *original* creator key; in `foldRoom`, record the first creator (or a room-creation anchor signed by the creator) and ignore descriptors whose `room.creator` differs from that anchor. Reject `private_room` descriptors from a non-creator once a room is anchored.
  2. Do not let an arbitrary `keys_enc_pub`/`encrypted_keys` from an untrusted descriptor replace key material: bind the room key to the creator's key / epoch, and verify that each `encrypted_keys[me]` copy is sealed by the creator or an authorized key-rotator (the current `openCopy` tries whatever sealer the descriptor names). Ideally sign the key-rotation record with the creator key (or MAC it with the room key) and check it.
  3. `mergeFoldedRoom`/`mergeRemotePrivateRooms` should never overwrite `creator`, `keys_enc_pub`, `creator_enc_pub`, or `encrypted_keys` from a `room_invite` or a non-creator descriptor; only the anchored creator can change creator-controlled fields.
  4. Add an ACL to `room/<id>` (owner = creator key derived from the room id, or per-epoch writer set) so only members can append; `room_join` should require the join proof to be verified at fold time (or accept only link-joiners with `key_proof`) — the current open log also allows non-member chat/reaction injection.
  5. Consider not putting the room id (and full room descriptor) in the public `inbox/<pk>` in cleartext; at minimum, don't treat room-id knowledge as capability.
  6. Regression tests: attacker descriptor with higher `ts` must not change `foldRoom().creator`; a victim's `getPrivateRoomKey` must not adopt an attacker-sealed key; `mergeRemotePrivateRooms` must not accept a foreign creator for an existing room.
- **Confidence / proven status:** **Confirmed** against real `shared/roomFold.js`, real `PrivateRoomManager`/`crypto.ts`, and real `log.wasm` + private node. Not reproduced: full browser session (the fold and key-selection code exercised are exactly the functions the UI calls).

---

### FDA-R-08 — `foldHandles` / `planHandleAttestations` trust unverified entries (defense-in-depth)

- **Severity:** Low (no remote bypass found on shipped paths)
- **Vector class:** Trust boundary / defense-in-depth
- **Target:** `shared/handles.js` `prepareEntries` 68-94, `analyzeEntries` 96-131, `foldHandles` 210-214, `planHandleAttestations` 221-355; callers `ui/src/logStore.ts` `take` 246-297 (remote verification at 270), `ui/src/stateBackup.ts` `verifiedEntries` 119-135; `attester/src/core.js` `verifyLogEntry` 126-176.
- **Finding:** `foldHandles` and `planHandleAttestations` never verify signatures, PoW, key parity, or author validity; they trust `e.author`, `e.sig`, and the `handle_attest` author field. Our case F shows: with the production attester pubkey and default `HANDLE_ISSUERS`, a forged `handle_attest` entry (placeholder signature, `nonce=0`) with `claim_sig` equal to a real attacker claim signature makes `foldHandles` resolve `alice → attacker`. `verifyLogEntry` rejects that forged entry (`false`), and `log-contract` would too. We found no shipped path that feeds unverified entries to the fold:
  - client handles: `getHandlesFold` reads `LogStore.memo("handles", …)`; remote entries pass `LogStore.take`'s `verify` (`logStore.ts:262-273`), local entries are verified too (`:254-260`); state backup import verifies via `verifiedEntries` and filters shared-log entries to `author === me` (`stateBackup.ts:168-172`), so an attacker backup cannot inject a trusted-issuer attestation.
  - attester: `handlesPass` filters every entry through `verifyLogEntry` before calling the planner (`attester/src/main.js:258-260`).
- **Why it matters:** the two-tier handle protection relies on an invariant enforced far from the fold. Any new caller (CLI, future backup/merge path, tests, an attacker-influenced cache) that passes raw entries would immediately allow handle takeover by forging a trusted `handle_attest` whose `claim_sig` is copied from the public `handles` log (or by changing the attestation `observed_at`/`claim_ts`). Also `foldHandles` does not filter future `ts` (`prepareEntries` `maxTs` undefined; the planner passes `now + MAX_SKEW`, the client fold does not), so a first-PUT `handles` state with future-dated claims/attestations is folded by clients; the Tier-1 binding limits practical impact, but it is another asymmetry.
- **Observed evidence:** [handles-oracle.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/handles-oracle.json) `caseF_default_issuers_unverified`: `fold_byHandle_with_unverifiable_attestation = {"alice": attacker}`, `verifyLogEntry_accepts_attestation = false`.
- **Fix recommendation:** Move verification into the fold/planner (accept a `verified` marker or verify signature/PoW/key-format/issuer itself); assert `handle_attest.author ∈ HANDLE_ISSUERS` and `claim_sig` is a valid signature over the exact claim entry by `owner`; filter future timestamps in `foldHandles` consistently with the planner; add a property test that forged attestations/claims are ignored by `foldHandles`.
- **Confidence / proven status:** **Confirmed** as code behaviour; **no remote exploit** found.

---

### FDA-R-09 — Inbox `chat_delete` / `chat_burn` handler deletes local chat cache for any author (code-confirmed; likely)

- **Severity:** Low–Medium (uncertain persistence)
- **Vector class:** Client integrity / order/execution semantics
- **Target:** `ui/src/freenet.ts:1935-1942` (inbox `applyLog` branch)
- **Finding:** When folding `inbox/<me>`, any entry with `type` `chat_delete` or `chat_burn` and string `roomId`/`messageId` removes messages with that id from `freenet_chat_<roomId>` in localStorage:
  ```ts
  } else if ((b.type === "chat_delete" || b.type === "chat_burn") && typeof b.roomId === "string" && typeof b.messageId === "string") {
    const roomKey = `freenet_chat_${b.roomId}`;
    const raw = localStorage.getItem(roomKey);
    if (raw) { const messages = JSON.parse(raw); localStorage.setItem(roomKey, JSON.stringify(messages.filter((m) => m.id !== b.messageId))); }
  }
  ```
  There is no check that `e.author` is the victim, the message sender, or a room moderator (unlike `foldChat`'s `canDelete` and `applyDm`'s author filter). `inbox/<pk>` is an open log (others may append with 12-bit PoW), and DM/room message ids are public in the `dm/`/`room/` logs. So an attacker can append one entry to a victim's inbox and make the victim's local cache drop a message from a conversation/room whose id and message id they know. The message is re-created from the `dm/`/`room/` log on the next fold (`writeChat` merges from log), so persistence depends on whether that log is refreshed before the user views the chat (and messages not yet in the log, e.g., pending/failed local sends, may not reappear). `chat_burn` also feeds the same local deletion path, though `writeChat` filters burned ids via `radica_secret_burned_`.
- **Status:** code path confirmed by reading; not reproduced end-to-end (would need a browser/UI harness). Related but distinct from FDA-R-07 (room takeover).
- **Fix recommendation:** check `e.author === this.me || e.author === message.sender || isRoomMod(e.author)` (and for DM, only participants), or ignore delete/burn entries from the inbox entirely for modern DMs/rooms (they live in their own logs); require burn/delete to be in the room/dm log with the same author checks as `foldChat`.
- **Confidence:** **Likely** (code-confirmed; impact scope not measured).

---

## Disproven / negative tests

| Lead / hypothesis | Result | Evidence |
|---|---|---|
| Legacy feed profile does not sign `enc_pub` (tamper enc_pub of legacy profile) | **Disproven** on deployed `contract.wasm`: legacy message is `radica/profile/v3:…:<enc_pub>:…`; tampered enc_pub invalid; client verifier false. Historical `profile/v2` (no enc_pub) records are rejected by the current wasm (compat gap only). | [feed-legacy.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/feed-legacy.json) `checks.profile`; wasm tags |
| Legacy like cross-feed replay (owner omitted) | **Rejected** — `like_msg` includes the feed owner; node update error `bad signature`. | feed-legacy.json controls |
| v3 comment cross-feed replay | **Rejected** — v3 message includes owner and PoW over that message; node error `not enough proof of work`; client verifier false. | feed-legacy.json controls |
| Unsigned `FeedState.owner` can spoof a feed | **Not exploitable.** `validate_state` accepts any `owner` (contract `validate` line 566), and first PUT can store arbitrary `owner` bytes, but the feed key is derived from parameters (owner pubkey‖app); `merge` sets `state.owner` from params; the client drops a mismatched `owner` and rebuilds it from the requested pubkey (`ui/src/feedVerify.ts:330-331,447-448`). No auth uses `state.owner`. | code inspection; `feed-legacy.json` states use the param key |
| DM owner is `pkB` (or `pkA`) | **Disproven.** `kind()` takes the last `/` segment `"pkA:pkB"` (129 chars), so owner=None; participants' v2 entries without PoW are rejected (both false). Confirmed part: `evicts=true` and non-participant writes accepted. | [dm-room-acl.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/dm-room-acl.json) `B_owner_detection` |
| `foldHandles` forges handles from crafted entries | **No remote bypass found.** `foldHandles` does not verify (FDA-R-08) but `LogStore.take` verifies remote+local entries (`logStore.ts:254-273`), the attester filters via `verifyLogEntry` (`main.js:258-260`), and state backup import verifies and filters shared logs to `author === me`. A forged attestation fails `verifyLogEntry` and the contract. | handles-oracle.json case F; logStore/core code |
| Media contract allows replacing/forging an image | **No finding.** `valid(params,state)` requires `params.len()==32`, `0 < state.len() <= 768 KiB`, and `blake3(state)==params`; `update_state` keeps a valid state or adopts a valid candidate from `State`/`Delta`/`StateAndDelta`, else `InvalidUpdate`; `validate_state` and `summarize_state` are consistent. Content-addressed, no merge/ordering surface. | `media-contract/src/lib.rs` 13-53 |
| Legacy `contract.wasm`/`log.wasm` match source | **Verified** hashes equal `ui/src/legacy.ts` CURRENT and deployed wasm strings/behaviour match `contract/src/lib.rs`/`log-contract/src/lib.rs`; tests above exercise the deployed binaries. | hashes at top; wasm-objdump/strings |
| `handles` log is safe from fill because 12-bit PoW costs | **Disproven** — legacy v1 entries need no PoW; 10 000 filled in ~1.4 s of signing. | shared-log-fill.json |

---

## Additional leads (code-level, not counted as confirmed findings)

- **Weak/small-order keys on the delegated (Viso `cert`) path.** `whoiam_delegation::verify` uses `VerifyingKey::verify` (non-strict, ed25519-dalek 2.2) while direct feed/log signatures use `verify_strict`. `verify` still rejects non-canonical `S`/`R` and computes `R` exactly, so no scalar/point malleability; the remaining difference is that a small-order `author`/`app_key` key can sign arbitrary messages without a secret. Such a key is not any real user's key, and role checks use real (valid, non-small-order) keys, so no impersonation of a real identity found. Could be hardened by using `verify_strict` in `verify_by`/`check` for the delegated branch too. (`whoiam_delegation` `src/lib.rs` `verify`; `contract/src/lib.rs:214-223`; `log-contract/src/lib.rs:143-148`.)
- **`foldHandles` accepts future-dated claims** (`prepareEntries` maxTs undefined; `planHandleAttestations` filters `now + MAX_SKEW`, clients don't). A first-PUT `handles` state with future claims/attestations is folded; Tier-1 binding limits impact, but it is inconsistent with the planner. (See FDA-R-08.)
- **`planHandleAttestations` `seenKey` pruning / release-reclaim.** `nextFirstSeen` keeps only current claims; if a claim/release/re-claim happens within the same millisecond with the same body/ts the signature repeats and an old attestation can become live again. Requires the same signer and same-ms re-claim; low.
- **Feed `comment` replacement is `sig > old.sig` without timestamp** (`contract/src/lib.rs:425`); this is by design for editing, but any future change that allows non-canonical/delegated-signature malleability would make edits/renames lockable. Not currently exploitable (strict/canonical signatures verified).
- **Inbox `chat_read` entries by arbitrary authors** call `savePeerReadUpto(b.room, e.author, b.upto)` (`freenet.ts:1943-1944`); author is the key, so an attacker can only set their own read mark; low.
- **`room_join` adds any author to `room.members` without verifying `key_proof` in `foldRoom`** (`roomFold.js:82-85`); the proof is checked only for key rotation (`roomJoinProofs`), so non-holders can appear as members/kick targets; part of FDA-R-07/06 room ACL weakness.
- **`mergeRemotePrivateRooms` (`privateRooms.ts:172-203`) merges `room_invite` bodies from public inboxes over existing rooms (`...existing, ...room`)**; an attacker can overwrite `creator`/name/members/keys fields of a stored room by writing a `room_invite` to the victim's inbox, without even writing the room log (the stored state is later re-folded if the room log is refreshed). This is an alternate vector for FDA-R-07; not separately reproduced.
- **TASK-060 oracle bootstrap vs new deployment:** the current `HANDLE_ISSUERS` is hardcoded to maintainer + `f170…`; rotating the attester key requires a release, and during any gap where the old attestations are no longer trusted but new ones are not yet issued, all handles fall back to Tier 2 (attacker-chosen `ts`). Covered under FDA-R-01.

---

## Reproduction

**Private node** (safe; never 7509):
```bash
cd /home/maciej/freenet-rev/freenet-loophole/research/radica
freenet local --ws-api-port 7531 --network-port 31371 \
  --data-dir work/node0/data --log-dir work/node0/logs --config-dir work/node0/config \
  --disable-auto-update --skip-load-from-network --log-level warn &
```
Scripts require Node 24 and the private node on 7531; `scripts/lib.mjs` hard-refuses `7509`. For **clean first-PUT evidence**, run on a fresh node data dir (the node was wiped before the final runs; feed/log instance keys are deterministic from params, so a rerun on a dirty node turns the first PUT into an update; the scripts still run, but `B_first_put_future` / fill/"first PUT" evidence assumes a fresh key). The fill script's `handles` instance key is fixed (`radica/handles|<app>`), so rerun on a fresh node for the first-PUT path.
```bash
# 1. @handle oracle (no node needed; real shared/handles.js + real log.wasm validate)
node scripts/repro_handles_oracle.mjs
# 2. feed legacy: profile enc_pub (disproof), comment replay, PoW bypass, node update
node --experimental-strip-types scripts/repro_feed_legacy.mjs
# 3. shared-log fill (10 000 free legacy entries; oracle/claim freeze)
node scripts/repro_shared_log_fill.mjs
# 4. future-dated first PUT vs update + comment-cap eviction lock
node scripts/repro_future_divergence.mjs
# 5. DM/room ACL + real-message eviction (needs Rust powgen; ~50 s)
node scripts/repro_dm_room_acl.mjs
# 6. private-room takeover (real fold + PrivateRoomManager + crypto + node)
node --experimental-strip-types scripts/repro_room_takeover.mjs
```
`work/powgen` is a standalone Rust helper (offline build) used only for the 9 999-entry eviction case:
```bash
cd work/powgen && CARGO_NET_OFFLINE=true cargo build --release --offline
```
**Artifacts:**
- scripts: [lib.mjs](/home/maciej/freenet-rev/freenet-loophole/research/radica/scripts/lib.mjs), [feed_helpers.mjs](/home/maciej/freenet-rev/freenet-loophole/research/radica/scripts/feed_helpers.mjs), [repro_handles_oracle.mjs](/home/maciej/freenet-rev/freenet-loophole/research/radica/scripts/repro_handles_oracle.mjs), [repro_feed_legacy.mjs](/home/maciej/freenet-rev/freenet-loophole/research/radica/scripts/repro_feed_legacy.mjs), [repro_shared_log_fill.mjs](/home/maciej/freenet-rev/freenet-loophole/research/radica/scripts/repro_shared_log_fill.mjs), [repro_future_divergence.mjs](/home/maciej/freenet-rev/freenet-loophole/research/radica/scripts/repro_future_divergence.mjs), [repro_dm_room_acl.mjs](/home/maciej/freenet-rev/freenet-loophole/research/radica/scripts/repro_dm_room_acl.mjs), [repro_room_takeover.mjs](/home/maciej/freenet-rev/freenet-loophole/research/radica/scripts/repro_room_takeover.mjs), [wasm_harness.mjs](/home/maciej/freenet-rev/freenet-loophole/research/radica/scripts/wasm_harness.mjs), [run_all.sh](/home/maciej/freenet-rev/freenet-loophole/research/radica/scripts/run_all.sh)
- evidence: [handles-oracle.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/handles-oracle.json), [feed-legacy.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/feed-legacy.json), [shared-log-fill.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/shared-log-fill.json), [future-divergence.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/future-divergence.json), [dm-room-acl.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/dm-room-acl.json), [room-takeover.json](/home/maciej/freenet-rev/freenet-loophole/research/radica/evidence/room-takeover.json)

---

## Integration notes for the Rust exploit engine

The engine in `freenet-loophole` needs only these primitives; they are all implemented in `scripts/lib.mjs` and `scripts/feed_helpers.mjs`:

1. **Keys / IDs.**
   - `code_hash = blake3(raw_wasm_bytes)`; `instance_id = blake3(code_hash ‖ params)`; base58 (Bitcoin alphabet) of the 32-byte instance_id is the key used by `fdev execute get/update` and node WS requests.
   - Feed params: `owner_pubkey(32 raw bytes) ‖ app_path_utf8` (client: `/v1/contract/web/Ex88TLL48HQPA6CuYQuhc2zKFjcEdUeHbreNBrfVL2Sw/`; params without app path disable Viso certs).
   - Log params: UTF-8 `radica/<log name>|<app path>`; e.g. `radica/handles|/v1/contract/web/Ex88…/`, `radica/dm/<pkA>:<pkB>|…`, `radica/room/<id>|…`.
   - Media params: 32-byte `blake3(image)`; state = raw image bytes (≤ 768 KiB).
2. **State encodings.**
   - Feed state: JSON object `{owner, profile?, posts:{id:Post}, following:[], following_updated_at, following_sig, deleted:{id:Deletion}, …}`. `Post` requires `{id,author,category,caption,is_nsfw,timestamp,sig}` plus optional `media_uri`, `community_id`, `location`, `event_date`, `v`, `cert`, `likes`, `comments`. Comment: `{id,post_id,author,text,timestamp,sig, v?, nonce?, cert?}`; Like: `{liked,ts,sig,v?,nonce?,cert?}`. `validate_state` compares against the canonical merge; omit default fields or emit exact shapes (see `scripts/feed_helpers.mjs`).
   - Log state: `{"entries":{"<author>:<id>":Entry}}`, `Entry = {author,id,ts,body,sig, v?, nonce?, cert?}`; `body` is a JSON string. Key parity `author:id`, `id` 1..100 bytes, `body` ≤ 64 KiB.
   - Media state: raw bytes.
3. **Signed messages / PoW.**
   - Log v2: `lp("radica/log/v2", [params_hex, author, id, ts, blake3hex(body), nonce])`, lowercase 64-hex author, nonce ground until BLAKE3(message) has 12 leading zero bits, except when the log's last name segment is the author's 64-hex key (owned logs) — `kind`/`isOwner`. Legacy v1: `radica/log/v1:<params_hex>:<author>:<id>:<ts>:<body>` (no PoW; do not use for new entries in a fixed build).
   - Feed v3: `radica/post/v3`, `radica/comment/v3` (owner in fields), `radica/like/v3` (owner), `radica/profile/v4`, `radica/following/v3`, `radica/delete/v3` — length-prefixed `lp`; comments/likes by non-owners need 12-bit PoW over the message (`nonce` field). Legacy forms in `contract/src/lib.rs:250-305`; legacy comments have no owner and no PoW.
   - Certificates (Viso): `{base,challenge,ts,sig}`; `challenge = wd1.<app_pk>.<nonce>`; `connect_message` as in `shared/protocol.js`; cert bound to the app path.
4. **Update submission.** To exercise first-PUT semantics, target a key the node does not hold (`fdev execute put --code … --parameters … contract --state state.json` / WS `Put`), or use the direct `validate_state` harness for validity only. To exercise `update_state`, target an existing key with `fdev execute update <key> delta.json` (default `UpdateData::Delta`) or `--as-state`; contract `update_state` applies `merge` with node clock. A direct wasm harness for `update_state` additionally needs a real `chrono::DateTime<Utc>` written by the `freenet_time.__frnt__time__utc_now` import (we used the node for all update-path evidence).
5. **Exploit state builders needed.**
   - *Handles oracle*: 2 `handle_claim` v2 entries (victim `ts=T`, attacker `ts=1` or `T−1`/equal + lower key) signed + 12-bit PoW, state-slot id `stateSlot("handle_claim","")`; then run `planHandleAttestations` with `{bootstrapped:true, firstSeen:{}}` and `now` > victim ts; publish the returned `handle_attest` body signed by an issuer key (the production key is `ATTESTER_PK`; for a local test add a test key to `issuers`). Fold with `foldHandles(entries, issuers)`.
   - *Shared-log fill*: 9 998 legacy entries + attacker claim + victim claim (10 000); serialize as LogState; PUT to the fresh `handles` key; further `handle_attest`/new claim updates fail `log is full`. Any shared log name works (`kind` non-evicting); use `SHARED_LOGS` from `attester/src/main.js`.
   - *Future/eviction*: feed state with post(s) + future comments; first PUT vs update; eviction-lock state = 500 future v3 comments per post (12-bit PoW each) + later real comment.
   - *DM/room*: `dm/<sorted pkA:pkB>` or `room/<id>`; 9 999 v2 entries + victim message (`ts` older), PUT then one extra entry; or just a third-party entry into an existing DM/room log to prove ACL.
   - *Room takeover*: `private_room` v2 entry (12-bit PoW) in `room/<id>`; room object with `id`, `creator:<attacker>`, `members`, `moderators`, `keys_enc_pub:<attacker>`, `creator_enc_pub:<attacker>`, `encrypted_keys:{victim: encryptRoomKeyForPeer(attackerSecret, victimEncPub, newKey), …}`; `ts = now + ≤600000`; fold with `foldRoom`, then `PrivateRoomManager.mergeFoldedRoom` + `getPrivateRoomKey`; encrypt/decrypt with real crypto to assert.
6. **Evidence fields to assert in engine tests:** `validate_state` raw `0000000000000000` (Ok/Valid) vs `0000000000000001000000` (Ok/Invalid); node update status 0 vs 1 with error text (`log is full`, `not enough proof of work`, `bad signature`); fold `byHandle`/`creator`; key hex before/after; state sha256 before/after. The scripts print these and save JSON under `evidence/`.
7. **Nodes/ports:** private node `127.0.0.1:7531`; node data in `work/node0`; `work/powgen` only for bulk PoW (forward-compatible 12-bit log v2 entries). Never default `fdev` to 7509.

---

## Environment & hash reference

| Artifact | blake3 |
|---|---|
| `ui/src/wasm/contract.wasm` (feed, 376 811 B) | `1de9075bc1c26691d00dccfc15bccb11a8a6aea13424d2eab1de835b6a581bce` |
| `ui/src/wasm/log.wasm` (log, 268 166 B) | `8fcda219199793fe05925782cd973175af513834eb5b7d18f39dfe81b5508458` |
| `ui/src/wasm/media.wasm` (media, 137 471 B) | `393faa96c8109d08700643c3bc419266dce25a0f380db6e16ce4ee6a125d0762` |

Confirmed instance keys used in evidence: `handles` log `AwjTPmc8qYWsQt9js1qudkRbMrmnSqcTvYfBZ8P1whFA`; feed (future/eviction) `GsiuWofBFqdRevsE5mn7zyikacsy99sXVeGf34v4jRg`, `E5mJpPt7oyYZJu6SEuRvLa82gm6TtLRvhgJX5w6Zf7q5`, `3dUSTaQC2yP4JnRzhNrFDrNtPq8fdMoyGKZETvMA5gG1`; DM `5bSVwGBJFumhT1eYJB2JpBpHLFR3c3jnNHUsqqzWx1JV`; room (eviction) `FUnkea2SBVHt9tnjajyDAPQizhSGR7c3mSKVo89svLRJ`; private-room takeover `2PzijXDXQFUgPSa7chVt1SgZq7ofeHGNVQenfixTCQYa`; inbox `5xhXNvaoqdXeRxUK4Z1KPMHGPYy6nLqmU19eV3qb1MeQ`.

---

*End of report.*
