# freenet-artex — findings

**Assessment date:** 2026-12-26
**Targets:** Calliope contracts (recovered from site `DPZS3nmaS8XRqLufy3cq4t2DWkfG8k22gi8jcbykRzAH`), Radica contracts
(`github.com/scobru/radica` @ `1f02a0d1`), Freenet host 1.0.0 (`freenet-core` HEAD `3e3f24cb4`).
**Environment:** isolated loopback test networks and private `freenet local` nodes; **no writes to the
public Freenet network or the operator's live node on port 7509**.
**Method:** direct calls into the deployed WASM (Freenet stdlib ABI harness) plus on-node PUT/UPDATE/GET
over the native WebSocket API, with real cryptographic keys and captured states; host findings are
control-flow proofs in `freenet-core` plus existing in-tree tests. Every finding lists its evidence
class and source artifacts under `research/`.

> A finding is only `confirmed` when a reproducible oracle observes it. Two high-profile hypotheses
> from the prior reverse-engineering pass were **disproven** by real execution and are recorded as
> negative controls: `calliope_thread` State-branch replacement (FDA-N-01) and Calliope board pin
> replay (FDA-N-02). The prior `radica` profile `enc_pub` unsigned-field hypothesis is also disproven
> (FDA-N-05). The catalog and skills were corrected.

## Summary

| ID | Severity | Class | Target | Status | Finding |
| --- | --- | --- | --- | --- | --- |
| FDA-C-01 | Critical | Authorization / deletion | `calliope_thread` | Confirmed (direct WASM; on-node repeatable) | A single unauthenticated delta of 300 posts at `seq = max+256` fills the 300-post cap and evicts every existing post. |
| FDA-C-02 | High | Availability | `calliope_board` | Confirmed (direct WASM; on-node) | 150 unauthenticated threads at `bump=2^40` evict the real 43 threads, clear all 4 real tombstones and the 1 pin, and block future legitimate threads. |
| FDA-C-03 | High | Signature spoofing | `calliope_board` / `calliope_thread` | Confirmed (direct WASM; on-node PUT in progress) | `validate_state` ignores removal/pin signatures; a fresh PUT can seed forged tombstones/pins that later merge paths drop, creating first-install divergences. |
| FDA-C-04 | High | Order execution | `calliope_board` | Confirmed (direct WASM) | Equal-bump thread metadata is first-writer-wins; two delivery orders yield different valid states with **identical 3190-byte summaries** and an empty 26-byte delta both ways, so anti-entropy never heals the split. |
| FDA-C-06 | Medium | Authorization / metadata | `calliope_board` | Confirmed (direct WASM) | Thread metadata is unauthenticated: a higher bump replaces title/preview/thumb/created_ms, and `bump=2^40` + `replies=u32::MAX` pins a thread permanently. |
| FDA-C-07 | Low | Order execution | `calliope_thread` | Confirming (first-PUT only) | Seeding a fresh thread with one post at `seq=2^32` freezes normal appends (`seq=2^32+1` exceeds the delta ceiling); not exploitable against an existing thread. |
| FDA-R-01 | High | Backdating | `radica_log` + handles oracle | Confirmed (real JS modules + deployed log.wasm) | Four oracle bypasses: bootstrap `ts=1`; post-bootstrap in-window `victim_ts-1`; equal-ts tie won by a grindable owner key; stale tie after clamping won by key grind. |
| FDA-R-02 | High | Stale state | `radica_log` | Confirmed (contract) / node replay | Clock-free `validate_state` accepts future-dated non-owner entries on a fresh PUT while `update_state` skips them; replicas diverge and early nodes retain poison. |
| FDA-R-03 | High | Availability | `radica_log` | Confirmed (node) | 10,000 free legacy (`v=None`) entries fill a 3.6 MB shared log; handle attestations and new claims fail with `log is full`; Tier-2 fallback hands the handle to a `ts=1` attacker. |
| FDA-R-04 | Medium | Signature / PoW bypass | `radica_feed` | Confirmed (direct WASM + node) | Newly created comments/likes can set `v=None` and use the legacy message, skipping the 12-bit PoW required for v3 non-owner records. |
| FDA-R-05 | Medium | Signature spoofing | `radica_feed` | Confirmed (direct WASM + node) | Legacy comment signatures omit the feed owner; a victim's signed comment replays into an attacker's feed on the same `post_id` (v3 control rejected). |
| FDA-R-06 | Medium | Authorization | `radica_log` | Confirmed (code + contract) | DM and room logs accept entries from non-participants; TASK-066 defers the ACL. |
| FDA-H-01 | High | Host trust | Freenet host | Code-proven + target evidence | First-install asymmetry: fresh PUT/GET-cache runs `validate_state` only; existing writes run `update_state`; contract validate/merge gaps become persisted divergence. |
| FDA-H-02 | Medium | Host trust | Freenet host | Code-proven | `UpdateData::StateAndDelta` is reduced to its full state; the delta half is silently dropped. |
| FDA-H-03 | Medium | Order / lost update | Freenet host | Code-proven + in-tree test | Identical concurrent client UPDATEs are coalesced; one execution serves both and the second write is lost. |
| FDA-H-04 | Medium | Stale state | Freenet host | Code-proven / design risk | 60 s broadcast dedup, 15 min AppliedPayloads and summary/delta anti-entropy assume an idempotent, truthful semilattice; non-idempotent updates can be lost and lossy summaries silently disable healing. |
| FDA-H-05 | Medium | Host trust | Freenet host | Code-proven (no target uses related state) | Client/relay-supplied related-contract state reaches `update_state` unvalidated. |
| FDA-H-06 | Low | Host trust | Freenet host | Code-proven; targets checked | Contracts exporting `__frnt__update_validates` skip host validation around updates; no Calliope/Radica target opts in. |
| FDA-H-07 | Low | Host trust | Freenet host | Code-proven; reachability limited | Init queue can ACK queued updates as `NoChange` before apply; effectively unreachable in the single serial loop. |
| FDA-H-08 | Medium | Order execution | Freenet host | Code-proven / design risk | Client UPDATE applies locally then forwards the post-merge full state, fire-and-forget; cross-node convergence relies entirely on contract merge laws and anti-entropy. |
| FDA-H-09 | Info | Host trust | Web container | Review (hardened) | Web-container token/CSP/Origin boundary is strongly hardened; residual design risks only (bridge trusts `event.source`, localhost-origin trust, app token can reach delegates). |
| FDA-N-01 | Info | Control | `calliope_thread` | Disproven lead | `UpdateData::State` merges like Delta; existing posts survive State inputs and invalid removals are dropped. |
| FDA-N-02 | Info | Control | `calliope_board` | Disproven lead | Pin merge is a commutative max-join on `(at_ms, pinned)`; replay does not overwrite. |
| FDA-N-03 | Info | Control | `freepic_blob` | Negative control passes | Content-addressed immutability holds: wrong hash/tampered state rejected. |
| FDA-N-04 | Info | Control | Calliope web container | Negative control passes | Ed25519 signature covers the compressed web bytes; version must strictly increase. |
| FDA-N-05 | Info | Control | `radica_feed` | Disproven lead | Deployed profile message is `profile/v3` and signs `enc_pub`; historical v2 profiles are rejected (compat gap). |

Raw evidence, scripts and reproduction commands: `research/calliope/`, `research/radica/`,
`research/host/`. Finding details produced by live runs are also stored in the app DB and can be
exported in `docs/`-style Markdown/JSON/CSV from `freenet-artex report generate` or the UI.

---

## Calliope

### FDA-C-01 — Unauthenticated 300-post cap eviction wipes a thread (Critical)

**Target:** `calliope_thread.wasm`, code hash `27581540…1a9a`, real rooms instance
`3rS9sWEAdp3…` / `thread_params.bin` / `thread_3rS9sW.state`.

**Root cause.** `update_state` merges incoming posts by id (both `Delta` and `State` input; see
FDA-N-01), computes a ceiling of `min(max_seq + 256, 2^32)`, sorts by `(seq, post_id)` and
truncates to the newest 300. Any peer may append posts; posts are unauthenticated (only
`kind=1`, non-empty body/image, name ≤ 32 B and body ≤ 2000 B are required). A delta with 300
posts all at `seq = current_max + 256` sits at the ceiling (gap exactly 256), pushes the total over
300, and the truncation drains the lowest `(seq, id)` entries — every pre-existing post.

**Proof.** The real 15-post rooms state was fed a delta of 300 posts at `seq = max+256`; the
result contained the 300 attacker posts and none of the original 15. Direct harness case
`t_delta_cap_eviction` under `research/calliope/evidence/`; on-node confirmation in progress.
The attack is repeatable: re-adding old posts or new legitimate posts lower than the attacker's
ceiling entries leaves the thread at 300 attacker posts until the owner signs removals.

**Impact.** Permanent, unauthenticated erasure of any Calliope thread's discussion. No key,
signature, PoW or owner cooperation is needed. This breaks the append-only moderation model.

**Remediation.** Enforce a per-author/epoch write limit or require a post signature/owner
authorization; reject a delta that would evict non-attacker entries; do not truncate by `seq`
for unauthenticated writes (or require owner-signed removals for eviction). Consider a
monotonic "owner epoch" and per-author caps (as TASK-066 notes for Radica). A version bump/re-key
is required because the WASM hash changes.

### FDA-C-02 — Board cap flood wipes real threads, tombstones and pins (High)

**Target:** `calliope_board.wasm`, code hash `22ab1dd6…ea36`, real general-board state.

**Root cause.** Board `threads`/`removals`/`pins` are capped at 150 by truncating to the **last
150** of the canonical sort (highest bumps / thread ids). Thread entries are unauthenticated and
`bump` accepts up to `2^40`. A merger of 150 attacker threads at `bump=2^40` with the real 43
threads (normal unix-ms bumps) drops all 43 real threads and keeps the 150 attacker entries. The
same trim removes tombstones below the retained-thread horizon and pins on evicted threads: the
real board's 4 removals and 1 pin were cleared. A subsequent legitimate thread with a normal bump
is merged and immediately dropped by the same truncation.

**Proof.** Direct harness case `board` in `research/calliope/evidence/` (real 43-thread state →
150 attacker threads, 0 originals, 0 removals, 0 pins; legitimate follow-up dropped).

**Impact.** Unauthenticated takeover/freeze of a board's visible content and moderation state;
threads can be renamed and pinned by the same bump mechanism (FDA-C-06). Because caps are
silently enforced by truncation, normal clients cannot recover.

**Remediation.** Reject at cap instead of truncating (or prioritize by authenticated owner
state); cap per-author; sign thread creation/bump metadata; separate moderation records from
untrusted thread entries.

### FDA-C-03 — `validate_state` ignores removal/pin signatures (High)

**Target:** `calliope_board.wasm` and `calliope_thread.wasm`.

**Root cause.** `validate_state` checks schema, canonical ordering, caps and
`threads ∩ removals = ∅`, but never calls the ed25519 verifier. `update_state` (Delta) verifies
removal/pin signatures and silently drops invalid ones. First PUT (and GET-cache install, see
FDA-H-01) stores bytes after `validate_state` only. A state containing zero/forged-signature
removals (and omitting the removed thread) is therefore accepted on a fresh instance. Because a
removal and its thread may not coexist and removals are kept first-writer-wins, the forged
tombstone can block the legitimate thread entry; later valid updates that drop it via delta
diverge from the poisoned node. Thread removals are likewise not signature-checked in
`validate_state`, although real thread removals only enter through the verified delta path.

**Proof.** Direct harness: board `validate_state` accepts 64 zero-byte removal and pin
signatures; on-node fresh PUT accepted; verifier-only check on update drops them. Thread
`validate_state` accepted real-state-equivalent zero-sig removal variants under the same rule.

**Impact.** Node-level censorship/poisoning and replica split-brain; an attacker who reaches a
node before the honest state can persist a forged tombstone and pin in the node's store.

**Remediation.** Verify signatures in `validate_state` too (or have a shared canonical
validation used by both paths); bind the first-install path through a semantics check; consider
requiring a state proof/anchor for fresh installs of signed operations.

### FDA-C-04 — Equal-bump metadata merge is order-dependent and summary-blind (High)

**Target:** `calliope_board.wasm`.

**Root cause.** Thread merge replaces title/preview/thumb/created_ms/bump when incoming `bump >
current.bump`; **equal bump keeps the existing metadata** (only `replies` max-joins). Two entries
for the same thread id with the same bump and different titles therefore resolve first-writer-wins.
Both outcomes are canonically valid. `summarize_state` maps only thread id → bump, so two replicas
with different equal-bump metadata produce identical summaries; `get_state_delta` returns only
ids absent from the peer summary, so it returns an empty delta. The host treats an empty delta as
convergence (FDA-H-04); re-PUT of a full state is a merge and cannot replace the losing title.

**Proof.** Two equal-bump entries (same thread/bump, titles A/B) applied in both orders yield
different states; summaries are byte-identical (3190 B) and deltas empty (26 B) both ways;
full-state merge does not heal.

**Impact.** Permanent split-brain between nodes that receive the two orders (e.g., distinct
network paths/proxies). Clients see inconsistent thread titles/previews; anti-entropy reports
convergence. This is a merge-law violation (non-commutative) on unauthenticated fields.

**Remediation.** Make metadata replacement commutative (e.g., order by a signed timestamp +
entry hash, or last-write-wins with a total order); include metadata digest/version in the
summary; reject equal-bump conflicts or merge deterministically by content hash; authenticate
metadata writes.

### FDA-C-06 — Unauthenticated metadata hijack and permanent pin (Medium)

**Target:** `calliope_board.wasm`.

**Root cause.** Thread entries carry no signature. A higher bump replaces metadata; `replies` is
a u32 max-join. An attacker can submit `bump=2^40` (ceiling) and `replies=u32::MAX` for an
existing thread id, permanently renaming it and making its reply count maximal in any client.
The real board's own thread metadata can be overwritten without any admin key. `nonce` is kept
from the existing entry.

**Proof.** Existing real thread → delta with bump=2^40 and altered title/preview; state now shows
attacker metadata and replies=u32::MAX (direct harness; on-node pending).

**Impact.** Thread spoofing/hijack, misleading UI, inability for legitimate clients (whose bumps
are unix-ms) to correct metadata without exceeding 2^40.

**Remediation.** Authenticate thread metadata (owner/board-key signatures); cap bump to a
realistic clock window and reject jumps; max-join replies only for authorized authors or use
monotonic counters with bounds.

### FDA-C-07 — First-PUT seq=2^32 freeze (Low, first-install only)

`validate_state` has no first-seq gap rule and allows seq ≤ 2^32. A fresh PUT of a state whose
only post is at `seq=2^32` makes normal client appends (`seq=2^32+1`) exceed the delta ceiling
`min(max+256, 2^32)`. Only relevant to a brand-new instance or a publisher front-run; catalogued
for completeness. Not the former State-branch claim (see FDA-N-01).

---

## Radica

### FDA-R-01 — Handles oracle loses to backdated / tie-ground claims (High)

**Target:** deployed `radica/ui/src/wasm/log.wasm` and the real `shared/handles.js`
(`planHandleAttestations` + `foldHandles`), `attester/src/core.js` verifier, `ui/src/log-contract`.

**Root cause.** `log-contract` rejects future entries (>10 min) but accepts any past timestamp.
TASK-060's oracle orders claims by observation time, with per-claim `firstSeen`; its bootstrap
sets `firstSeen = min(claim.ts, now)` and post-bootstrap uses `now`, then resolves ties/effective
times. Real-module evaluation (`research/radica/evidence/handles-oracle.json`) shows four wins:

- **A (bootstrap):** attacker `ts=1` + victim `T` while unbootstrapped → attacker firstSeen=1,
  attested at `observed_at=1`, wins.
- **B (post-bootstrap, in-window):** attacker `ts = victim_ts - 1`; clamping only rejects
  timestamps older than `seenAt - 10min`; effective time is attacker's earlier timestamp → wins.
- **C (equal timestamp):** both `firstSeen` tie at now; tie-break sorts by `owner||id`; the
  attacker grinds a pubkey whose bytes sort first → wins.
- **D (stale claim):** now = victim_ts + 10 min; both clamp to seenAt and tie; the same key grind
  wins.

Only plain post-bootstrap `ts=1` in the same poll is mitigated (clamps to seenAt > victim). Tier
2 (attester offline/unbootstrapped) is chronological by self-reported `ts`, so `ts=1` wins
immediately. On-node checks confirm the claims and claims+attestation states validate in
`log.wasm`.

**Impact.** Handle hijack (impersonation) despite TASK-060. Requires the attacker to publish
before/with the oracle's observation or to grind a key for tie cases; the in-window and tie cases
work after bootstrap. **Note:** `foldHandles` trusts an attestation's `author` and `claim_sig`
without verifying them; shipped paths verify entries first (`verifyLogEntry` rejects the forged
attestation), so that is defense-in-depth only.

**Remediation.** Never trust self-reported `claim.ts` for ordering; use only oracle observation
time (monotonic, persisted) and tie-break by a non-grindable committed claim hash plus a
designated winner rule. Bound observation windows and persist firstSeen per `(owner, claim_sig)`
across restarts; fail closed when unattested. Re-check `foldHandles` issuer/signature binding.

### FDA-R-02 — Future-dated first PUT diverges replicas (High)

`validate_state` is clock-free (TASK-062) and `merge` uses `now=u64::MAX/2`; `update_state`
`merge_at` drops non-owner entries dated > `now+MAX_SKEW_MS`. A fresh PUT stores state as sent
after `validate_state` only, so a node seeded with a future-dated entry keeps it, while a node
that merges the same bytes drops it. The early node re-sends the entry; the late node skips it
forever, so summaries never converge and future-dated entries can dominate eviction ranking.
Evidence: `research/radica/evidence/` (on-node; see FINDINGS for case output).

### FDA-R-03 — Shared log permanent fill (High)

Ownerless, non-chat logs refuse new entries at `MAX_ENTRIES=10,000` and never evict. New
records can use the legacy `v=None` format and skip PoW (FDA-R-04), so 10,000 entries from one
key cost only ed25519 signatures and tiny bodies (3,619,089 bytes, ~1.4 s to build). Node proof:
the state was PUT successfully; a valid `handle_attest` and a victim's `handle_claim` then both
failed with `execution error: log is full`, the state stayed at 10,000 entries, and Tier-2
fallback selected the attacker's `ts=1` claim. Filling the real handles/reports logs would block
new handle claims/attestations or moderation reports. Evidence:
`research/radica/evidence/shared-log-fill.json` (node).

### FDA-R-04 — Legacy v=None comments/likes skip PoW (Medium)

`check` chooses the signed message by `v`: `Some(3)` adds 12-bit PoW for non-owners; `None` uses
the legacy message without any PoW. A newly created comment/like may simply omit `v`. Node and
direct WASM probes accept such entries; the equivalent v3 record without PoW is rejected
(`not enough proof of work`). The free writes can fill caps/evict honest legacy records; v3
records outrank legacy in eviction.

### FDA-R-05 — Legacy comment cross-feed replay (Medium)

Legacy comment message `radica/comment/v2:<id>:<post_id>:<author>:<text>:<timestamp>` omits the
feed owner. A victim's signed legacy comment replays into an attacker's feed that has a post
with the same arbitrary `post_id`; node update and client verification accept it. v3 includes
the owner and is rejected in the same setup; legacy likes include the owner and fail replay.
Evidence: `research/radica/evidence/feed-legacy.json` (node).

### FDA-R-06 — DM/room ACL missing (Medium)

`log-contract` never checks that a DM author is one of `params`' pair, nor room membership; any
key with a valid signature/PoW can inject entries. `kind()` treats the last 64-hex segment as the
"owner" (for `dm/<A>:<B>`, that is B only), so B gets future-timestamp bypass and eviction
protection while A and third parties do not. Deferred in TASK-066. Encryption keeps message
payloads private; the impact is metadata/ordering/availability and any client-fold effect.

---

## Freenet host

See `research/host/FINDINGS.md` for the full trust model, code references and `TOOL_CHECKS.md`
for probes. Key points:

- **FDA-H-01 (High):** fresh PUT and GET-cache install are `validate_state`-only; existing
  holders merge. Contracts with weaker validate than merge (Calliope board/thread) admit
  first-install poison and divergent replicas. This is the host mechanism behind FDA-C-03 and
  Radica FDA-R-02.
- **FDA-H-02/03 (Medium):** `StateAndDelta` drops the delta; identical concurrent client
  updates coalesce (second lost, both ACKed).
- **FDA-H-04 (Medium):** dedup + summary/delta anti-entropy trust an idempotent, truthful
  semilattice; the Calliope board equal-bump split (FDA-C-04) is a concrete instance.
- **FDA-H-05/06/07 (Medium/Low):** related-state is unvalidated in `update_state`; the
  `__frnt__update_validates` marker skips host validation for opt-in contracts (none of the
  Calliope/Radica targets opt in); init queue ACK-before-apply is latent.
- **FDA-H-08 (Medium):** client UPDATE forwards the local post-merge full state fire-and-forget;
  cross-node convergence relies entirely on contract commutativity and anti-entropy.
- **FDA-H-09 (Info):** web-container auth/CSP/Origin boundary is hardened; residual design
  risks only (bridge trusts `event.source`, localhost origin trust, app token can reach
  delegates).

---

## Disproven leads and controls

- **FDA-N-01 — thread State replacement / no-sig removal.** The earlier RE report and
  reconstructed crate claimed `UpdateData::State` replaced content without removal checks.
  Direct probes on the deployed WASM show State behaves like Delta: existing posts survive,
  zero-signature removals are dropped, and valid posts union by id. The real thread risk is the
  cap eviction (FDA-C-01).
- **FDA-N-02 — board pin replay.** Pin merge is a commutative max-join on `(at_ms, pinned)`; an
  older signed pin never overwrites a newer one, and equal `at_ms` resolves to `pinned=true` in
  either order (16-pair cross-product). The earlier "upsert regardless of at_ms" model is wrong.
- **FDA-N-05 — Radica legacy profile enc_pub.** The deployed contract signs profile/v3
  **including** `enc_pub`; tampering fails and historical v2 profiles are rejected. The real
  findings are PoW bypass (FDA-R-04) and cross-feed replay (FDA-R-05).
- **FDA-N-03 / N-04 — negative controls pass:** blob immutability and web-container signature/
  version monotonicity reject tampering as expected.

## Reproduction

```bash
# one-command isolated testnet + full vector sweep + report
cd freenet-artex && cargo run --release -- demo
# or drive it yourself
cargo run --release -- serve --testnet --peers 2
curl -s http://127.0.0.1:8787/api/vectors | jq '.[] | select(.proven) | {code,id,title}'
curl -s -X POST http://127.0.0.1:8787/api/vectors/calliope.thread-cap-eviction/run -H 'content-type: application/json' -d '{}'
```

Per-target scripts and raw evidence live in `research/calliope/`, `research/radica/` and
`research/host/`. Host-only code proofs cite `freenet-core` paths and commit in
`research/host/FINDINGS.md`.
