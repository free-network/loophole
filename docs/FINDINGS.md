# freenet-loophole — findings

**Assessment date:** 2026-12-26
**Targets:** Calliope contracts (recovered from site `DPZS3nmaS8XRqLufy3cq4t2DWkfG8k22gi8jcbykRzAH`), Radica contracts
(`github.com/scobru/radica` @ `1f02a0d1`), Freenet host 1.0.0 (`freenet-core` HEAD `3e3f24cb4`).
**Environment:** isolated loopback test networks and private `freenet local` nodes; **no writes to the
public Freenet network or the operator's live node on port 7509**.
**Method:** direct calls into the deployed WASM (Freenet stdlib ABI harness) plus on-node PUT/UPDATE/GET
over the native WebSocket API, with real cryptographic keys and captured states; the three Radica
client-fold vectors run the real vulnerable client modules vendored under `assets/radica-client/`
(Radica @ `1f02a0d1`). Findings are produced only by executable vectors against pinned vulnerable
snapshots. The nine host-layer items from the audit are published separately as versioned
**advisories** in [`docs/ADVISORIES.md`](ADVISORIES.md) (`research/host/FINDINGS.md` has the full
trust model) and are not loaded into findings. A fresh data directory starts with no findings and no
evidence; the historical audit snapshot is opt-in via `freenet-loophole archive import`.

> A finding is only `confirmed` when a reproducible oracle observes it. Two high-profile hypotheses
> from the prior reverse-engineering pass were **disproven** by real execution and are recorded as
> negative controls: `calliope_thread` State-branch replacement (FDA-N-01) and Calliope board pin
> replay (FDA-N-02). The prior `radica` profile `enc_pub` unsigned-field hypothesis is also disproven
> (FDA-R-04). The catalog and skills were corrected.
>
> **Scope:** 21 oracle-backed findings — 15 attack findings plus 6 negative-control/info findings —
> produced by the 21 executable vectors (Calliope 6 + controls, Radica 6 + 3 client-fold + control,
> Calliope negative controls, blob/web controls). Host advisories `FDA-H-01..H-09` are **not**
> findings: see [`docs/ADVISORIES.md`](ADVISORIES.md).

> **Live-node incident disclosure (Radica audit).** At 2026-12-26T10:48:37Z an early
> `fdev execute put` omitted `--port`, so fdev defaulted to 7509 and published **one inert empty
> feed contract** to the operator's live node: instance
> `CDgn8P42EvMqVnBaA96jDCknHmzS9qceGpLWa2nw1gap`, feed code hash `1de9075b…`, params = one random
> throwaway 32-byte pubkey (no app path), state 0 bytes. No existing contract/state/identity was
> modified; the secret key was discarded and nobody holds it. A read-only check confirmed the node
> stores the empty state. The node is in default network mode, so the empty contract may have been
> offered to peers; it is inert. Every later command was pinned to `--port 7531`; the audit's other
> evidence is from the private node only. Recommend mentioning it to the Freenet maintainer; see
> `research/radica/FINDINGS.md`.

## Summary

| ID | Severity | Class | Target | Status | Finding |
| --- | --- | --- | --- | --- | --- |
| FDA-C-01 | High | Authorization / deletion | `calliope_thread` | Confirmed (direct WASM + private node) | A single unauthenticated delta of 300 posts at `seq = max+256` fills the 300-post cap and evicts every existing post. |
| FDA-C-02 | Critical | Availability | `calliope_board` | Confirmed (direct WASM + private node) | 150 unauthenticated threads at `bump=2^40` evict the real 43 threads, clear all 4 real tombstones and the 1 pin, and block future legitimate threads. |
| FDA-C-03 | Medium | Signature spoofing | `calliope_board` / `calliope_thread` | Confirmed (direct WASM + node, incl. real board instance) | `validate_state` ignores removal/pin signatures; a fresh PUT can seed forged tombstones/pins that later merge paths drop, creating first-install divergences. |
| FDA-C-04 | High | Order execution | `calliope_board` | Confirmed (direct WASM + two-node) | Equal-bump thread metadata is first-writer-wins; two delivery orders yield different valid states with **identical 3190-byte summaries** and an empty 26-byte delta both ways, so anti-entropy never heals the split. |
| FDA-C-06 | High | Authorization / metadata | `calliope_board` | Confirmed (direct WASM + node) | Thread metadata is unauthenticated: a higher bump replaces title/preview/thumb/created_ms, and `bump=2^40` + `replies=u32::MAX` pins a thread permanently. |
| FDA-C-07 | Low | Order execution | `calliope_thread` | Confirmed (fresh-install only) | Seeding a fresh thread with one post at `seq=2^32` freezes normal appends (`seq=2^32+1` exceeds the delta ceiling); not exploitable against an existing thread. |
| FDA-R-01 | High | Backdating | `radica_log` + handles oracle | Confirmed (real JS modules + deployed log.wasm) | Four oracle bypasses: bootstrap `ts=1`; post-bootstrap in-window `victim_ts-1`; equal-ts tie won by a grindable owner key; stale tie after clamping won by key grind. |
| FDA-R-02 | High | Stale state | `radica_feed` | Confirmed (node) | Clock-free `validate_state` accepts future-dated non-owner comments on a fresh PUT while `update_state` skips them; replicas diverge and 500 future comments lock a post cap so a real comment is accepted but evicted. |
| FDA-R-03 | High | Availability | `radica_log` | Confirmed (node) | 10,000 free legacy (`v=None`) entries fill a 3.6 MB shared log; handle attestations and new claims fail with `log is full`; Tier-2 fallback hands the handle to a `ts=1` attacker. |
| FDA-R-04 | — | Control (disproven lead) | `radica_feed` | Disproven (direct WASM + node) | Legacy profile `enc_pub` is signed by deployed `profile/v3`; tampering rejected; historical `profile/v2` records rejected (compat gap). |
| FDA-R-05 | Medium | PoW bypass + replay | `radica_feed` | Confirmed (direct WASM + node) | Legacy `v=None` comments/likes skip the 12-bit PoW; the legacy comment message omits the feed owner, so a victim's signed comment replays into an attacker's feed on the same `post_id` (v3 control rejected). Vector split: `FDA-R-05` (PoW) and `FDA-R-05B` (replay). |
| FDA-R-06 | High | Authorization / availability | `radica_log` | Confirmed (node) | DM/room logs accept non-participant entries; DM `owner=None` (both participants need PoW); 10k cap lets one entry evict a victim's older entry. TASK-066 defers the ACL. |
| FDA-R-07 | Critical | Authorization / client fold | `radica_log` + room fold | Confirmed (executable vector: real vendored `roomFold`/`privateRooms`/crypto + node PUT/UPDATE) | Attacker room descriptor becomes creator; victim adopts attacker room key and encrypts future messages to the attacker. |
| FDA-R-08 | Low | Trust boundary | `radica` handles fold | Confirmed (executable vector: real `foldHandles` + forged attestation; defense-in-depth) | `foldHandles` trusts attestation author/`claim_sig` without verifying; shipped callers verify first. |
| FDA-R-09 | Low | Client integrity | Radica inbox | Confirmed (executable vector: exact handler branch from vendored `freenet.ts`; handler-level, full UI not booted) | `chat_delete`/`chat_burn` handler removes local messages for any entry author. |
| FDA-N-01 | Info | Control | `calliope_thread` | Disproven lead | `UpdateData::State` merges like Delta; existing posts survive State inputs and invalid removals are dropped. |
| FDA-N-03 | Info | Control | `calliope_thread` | Disproven lead | `seq=2^32` is filtered by the ceiling on State/Delta updates; only a fresh install can freeze. |
| FDA-N-02 | Info | Control | `calliope_board` | Disproven lead | Pin merge is a commutative max-join on `(at_ms, pinned)`; replay does not overwrite. |
| FDA-N-04 | Info | Control | `freepic_blob` | Negative control passes | Content-addressed immutability holds: wrong hash/tampered state rejected. |
| FDA-N-05 | Info | Control | Calliope web container | Negative control passes | Ed25519 signature covers the compressed web bytes; version must strictly increase. |

**Host advisories** (`FDA-H-01..H-09`) are tracked separately in [`docs/ADVISORIES.md`](ADVISORIES.md);
they are code-audit advisories for Freenet host 1.0.0, not workbench findings, and are not loaded
into the findings database by default.

Raw evidence, scripts and reproduction commands: `research/calliope/`, `research/radica/`,
`research/host/`. Finding details produced by live runs are also stored in the app DB and can be
exported in `docs/`-style Markdown/JSON/CSV from `freenet-loophole report generate` or the UI.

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

**Proof.** On the real 15-post rooms state, one delta of 300 posts at `seq = max+256` (25,662 B)
replaced all 15 real posts (output blake3 `b744809a…`). Stronger: 300 posts at `seq=2^32`
truncate away the old posts first and are then ceiling-filtered, leaving the 18-byte empty state
(`ec2185ef…`); 299 over-ceiling posts leave one old post, proving truncate-before-filter. Cap trim
also drops tombstones below the retained post floor. On a private node the 300-post delta wiped
the real thread to the 18 B empty state and fdev reported `Contract updated successfully`
(`research/calliope/evidence/thread|node/`). The attack is repeatable: re-adding old/new posts
lower than the attacker entries leaves the thread at the attacker's 300 until the owner signs
removals.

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

**Proof.** On the real general board (43 threads / 4 removals / 1 pin), one 27,693 B delta of 150
top-id threads at `bump=2^40` produced 150 attacker threads / 0 originals / 0 removals / 0 pins
(output blake3 `d7be1838…`, `validate Ok(Valid)`). A follow-up legitimate thread at either a low
bump or `2^40` was silently dropped (state unchanged). On a private node, the flood applied to
the real state; the trim rule (removals sorted before the first retained thread are dropped; pins
on evicted threads are dropped) was confirmed separately. Evidence:
`research/calliope/evidence/board/`, `evidence/node/`.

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
different states (`TITLE-A` vs `TITLE-B`); summaries are byte-identical (3,190 B, blake3
`8bcbd232…`) and deltas empty (26 B: `threads/removals/pins` all empty) both ways; a full-state
PUT/merge in either direction is a no-op and does not adopt the other title. Confirmed across two
private nodes (instance `Afjcjbs2…`). The different-bump control converges to `TITLE-B`.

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

**Proof.** On real params/state, a delta for a real thread with `bump=2^40`, `title=HIJACKED`,
`preview=pwned-by-anyone`, `thumb=bbbb…`, `created_ms=u64::MAX` and `replies=u32::MAX` produced a
valid state (blake3 `cb92c198…`): title/preview/thumb/created_ms replaced, nonce kept, replies
u32::MAX. A restore attempt at the same bump is ignored; `bump=2^40+1` is filtered. Confirmed on a
private node.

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

### FDA-R-02 — Future-dated first PUT diverges feed replicas and locks comment caps (High)

**Target:** `radica_feed.wasm` (`contract/src/lib.rs`). **Evidence:** `research/radica/evidence/future-divergence.json` (direct WASM + node).

`validate_state` is clock-free (`merge` uses `now=u64::MAX/2`) while `update_state` `merge_at` drops
non-owner comments dated > `now+MAX_SKEW_MS`. On-node results:

1. A feed first-PUT containing a non-owner comment dated now+24 h stored it (`stored_has_future_comment: true`).
2. The same state delivered as an Update to a feed that already held the post returned success but
   dropped the future comment (state unchanged): the two replicas diverge, and the first-put node
   keeps re-sending an entry the merge node always skips.
3. 500 future-dated comments on one post pass `validate_state` and fill `MAX_COMMENTS_PER_POST`.
   With the newest-first eviction ranking, a subsequent legitimate (older) comment is accepted by
   `update_state` but immediately evicted: the count stays 500, the real comment never appears, and
   the update returns success. The attacker can lock any post's comment capacity this way.

This is the same class as TASK-062's accepted first-PUT window, now with a concrete
persistent-cap-lock impact. Remediation: make `validate_state` reject non-owner records beyond the
skew window (or make first-install use the same merge semantics as updates); do not let
future-dated records outrank present ones in eviction.

### FDA-R-03 — Shared log permanent fill (High)

Ownerless, non-chat logs refuse new entries at `MAX_ENTRIES=10,000` and never evict. New
records can use the legacy `v=None` format and skip PoW (FDA-R-05), so 10,000 entries from one
key cost only ed25519 signatures and tiny bodies (3,619,089 bytes, ~1.4 s to build). Node proof:
the state was PUT successfully; a valid `handle_attest` and a victim's `handle_claim` then both
failed with `execution error: log is full`, the state stayed at 10,000 entries, and Tier-2
fallback selected the attacker's `ts=1` claim. Filling the real handles/reports logs would block
new handle claims/attestations or moderation reports. Evidence:
`research/radica/evidence/shared-log-fill.json` (node).

### FDA-R-04 — Disproven: legacy profile `enc_pub` unsigned (Control)

The deployed `contract.wasm` and the client use `radica/profile/v3` **with** `enc_pub` even when
`v` is absent. Signing `profile/v2` without `enc_pub` fails validation; tampering `enc_pub` on a
v3-signed profile fails; only the genuine key validates. Historical `profile/v2` records are
rejected by the deployed wasm (a compatibility gap, not an exploit). Evidence:
`research/radica/evidence/feed-legacy.json`.

### FDA-R-05 — Legacy v=None comments/likes: PoW bypass and cross-feed replay (Medium)

Two related issues in `radica_feed` (vectors `FDA-R-05` and `FDA-R-05B`):

- **PoW bypass.** `check` selects the signed message by `v`. `Some(3)` requires 12-bit BLAKE3 PoW
  for non-owner comments/likes; `None` uses the legacy message with no PoW check. A newly created
  comment/like may omit `v`, so free writes are possible. The equivalent v3 record without PoW is
  rejected (`not enough proof of work`).
- **Cross-feed replay.** The legacy comment message
  `radica/comment/v2:<id>:<post_id>:<author>:<text>:<timestamp>` omits the feed owner. A victim's
  signed legacy comment replays into an attacker's feed on any post with the same arbitrary
  `post_id`; node update and the real client verifier accept it. v3 comments include the owner and
  are rejected in the same setup; legacy likes include the owner and fail replay.

Evidence: `research/radica/evidence/feed-legacy.json` (node + direct WASM). Impact: free comment/
like spam (anti-spam bypass) and signature-context confusion (victim appears to endorse content
in an unrelated feed). Remediation: require v3 for new records (bound the version and reject
legacy writes after a migration window), bind the feed owner into all record messages, and apply
PoW uniformly.

### FDA-R-06 — DM/room ACL missing and cap eviction (High)

`log-contract` never checks that a DM author is one of `params`' pair, nor room membership; any
key with a valid signature/PoW can inject entries. For `dm/<A>:<B>` the last name segment is
`A:B` (129 chars), so `kind()` yields `owner=None`; both participants need PoW and neither is
protected. Room logs are chats (evicting), and at 10k entries a single newer attacker entry
evicts the oldest-ranked victim entry. Node proof: a third-party key's DM entry was stored; 9,999
attacker v2 entries + 1 victim message = 10,000, and one more entry evicted the victim on node
(`research/radica/evidence/dm-room-acl.json`). Legacy entries cannot evict v2 (lower rank).
Deferred in TASK-066. Encryption keeps payloads private unless chained with FDA-R-07.

### FDA-R-07 — Private-room takeover and future-message decryption (Critical)

**Target:** `radica` room log + `shared/roomFold.js`, `ui/src/privateRooms.ts`, `ui/src/crypto.ts`;
executable vector `radica.room-takeover` (real vendored client modules under `assets/radica-client/`,
Radica @ `1f02a0d1`, plus a fresh room log + victim inbox log on the testnet); research evidence
`research/radica/evidence/room-takeover.json`.

Room creator metadata is unauthenticated and the client fold accepts a later self-declared creator
descriptor. The executable vector runs the real vendored `roomFold.js`, `PrivateRoomManager` and
`crypto.ts` in Node, publishes the honest creator descriptor as the first PUT and the attacker
descriptor as `UpdateData::Delta` on a fresh `room/<id>` log, and publishes the `room_invite` to the
victim's public `inbox/<pk>` log. It observes:

1. An honest room has creator C with `keys_enc_pub=C` and an encrypted room key for the victim.
2. An attacker entry inside the skew window, with a later timestamp and attacker-chosen
   `keys_enc_pub`, becomes creator in `foldRoom` (`attacker_won=true`).
3. The victim client's stored room switches creator and `keys_enc_pub` to the attacker;
   `getPrivateRoomKey` opens the attacker's `encrypted_keys[me]`, so the victim derives the
   attacker's room key.
4. A message encrypted by the victim (real client crypto) is decrypted by the attacker
   (`"meet at the usual place, 9pm"`).

The room id is discoverable: `room_invite` entries (with the room id) are written to
`inbox/<member>`, an open log anyone can read. The node accepted and stored the attacker descriptor
(2 entries, stored entries identical to the oracle entries; fold picks attacker as creator). This
breaks private-room confidentiality for all messages sent after the victim refreshes. Root cause
spans the open log contract (no room ACL, FDA-R-06) and the client fold trusting self-declared
creator metadata/order. Remediation:
sign room descriptors with the room's identity key, bind the creator to the room id, reject
creator/keys changes unless authenticated by the existing creator or a roster transition, pin
room keys per epoch, and require invite confidentiality (sealed room id) rather than a public
inbox entry.

### FDA-R-08 — handles fold trusts attestation fields without verification (Low, defense-in-depth; executable)

**Vector:** `radica.handles-fold-trust` (real vendored `shared/handles.js` @ `1f02a0d1`).

`shared/handles.js` `foldHandles`/`planHandleAttestations` accept a `handle_attest` whose author is
in the trusted issuer set and whose `claim_sig` equals the owner's latest claim, without verifying
the entry signature/PoW. The executable vector builds a victim claim at `T`, an attacker claim at
`T+1` (so the victim wins Tier 2 on chronology), and a forged attestation authored by the
production attester pubkey with an all-zero signature and `nonce = 0`; the real vendored
`foldHandles` gives the handle to the attacker. Without the forged attestation the victim owns the
handle. The forged entry fails Ed25519 verification and 12-bit PoW (`6` bits in this run). Shipped
`LogStore.take` and `attester` verify entries first and `log-contract` rejects forged entries, so no
remote bypass was found; any new client/tool that folds log entries without verification would be
vulnerable. This is a client-fold-only vector (no node interaction). Remediation: verify inside the
fold or expose a guarded loader only.

### FDA-R-09 — inbox chat_delete/chat_burn honors any author (Low, handler-level reproduction)

**Vector:** `radica.chat-delete-local` (extracted handler from vendored `ui/src/freenet.ts:1935-1942`
@ `1f02a0d1`, `sha256 39f9f046…`).

The inbox `chat_delete`/`chat_burn` handler removes local messages for a matching entry from any
author rather than only the original sender. The executable vector extracts that exact branch from
the vendored `freenet.ts` at run time (only the TypeScript annotation `: ChatMessage[]` is stripped)
and executes it against a localStorage stub: an attacker-authored `chat_delete` removes the
victim's local message, an attacker-authored `chat_burn` removes another, a `chat_read` control
keeps them, and the handler source contains no entry-author reference. **Limitation:** handler-level
reproduction only — the full browser UI runtime (IndexedDB/logStore persistence) is not booted, so
the finding is scoped to the handler logic and rated Low. Remediation: require
`entry.author == message.sender` (or an authorized moderator) before deleting local state.

---

## Host advisories (not findings)

The host-layer audit items `FDA-H-01..H-09` are **advisories**, not oracle-backed findings, and are
not loaded into the workbench findings database. They are code-audit results against Freenet host
1.0.0 (`freenet-core` HEAD `3e3f24cb4`) rather than executable targets on the isolated testnet; any
host version may already differ or be patched. See [`docs/ADVISORIES.md`](ADVISORIES.md) for the
table, revalidation checklist and reporting notes, and [`research/host/FINDINGS.md`](../research/host/FINDINGS.md)
plus [`research/host/TOOL_CHECKS.md`](../research/host/TOOL_CHECKS.md) for the full trust model,
code citations and probe designs.

The host advisories are the mechanism side of executed contract findings such as first-install
asymmetry (`FDA-H-01` → `FDA-C-03`, `FDA-R-02`), update coalescing/ordering (`FDA-H-03/04/08` →
`FDA-C-04`, `FDA-R-03`); those contract findings are produced live by the attack engine.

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
- **FDA-R-04 — Radica legacy profile enc_pub.** The deployed contract signs profile/v3
  **including** `enc_pub`; tampering fails and historical v2 profiles are rejected. The real
  findings are the legacy PoW bypass (`FDA-R-05`) and cross-feed comment replay (`FDA-R-05B`).
- **FDA-N-04 / N-05 — negative controls pass:** blob immutability and web-container signature/
  version monotonicity reject tampering as expected.

## Live verification (2026-12-26)

- **End-to-end demo:** `freenet-loophole demo --serve --peers 2` (release binary 18,888,344 bytes,
  fresh empty data directory) ran **21/21 executable vectors** through the agent pipeline as run
  `run_65fc6d237e66`: 21 intents done, 0 failed, 21 proven findings, 103 evidence blobs, 30 facts,
  161 events, and a **203,159-byte** Markdown report (`docs/reports/demo-report.md`; original under
  `data/reports/`). An aggregate report over all 21 findings was also generated
  (`docs/reports/full-findings-report.md`, 185,242 bytes; `rep_11041d736fdd`). The daemon then served
  the UI with the live 3-node testnet (`tn_3dcde7b47276`); the smoke test confirmed **3/3 nodes
  connected and 23 instances hosted on all 3 nodes**.
- **Findings breakdown:** 21 `confirmed` findings — 2 critical (FDA-C-02, FDA-R-07), 7 high, 3 medium,
  3 low, 6 info — all produced by executable vectors (15 attacks + 6 controls). No host advisories or
  archive entries are stored: a fresh data directory starts with **0 findings and 0 evidence**.
  FDA-R-07/08/09 ran the pinned vendored Radica client modules (`assets/radica-client/`, Radica
  @ `1f02a0d1`) in Node; FDA-R-09 is handler-level (the full browser runtime is not booted).
- **UI:** headless Chromium loaded the overview, findings, attack lab, run, testnet, graph, evidence,
  skills, reports, settings and contracts pages in **both light and dark themes** (1600x1100), with
  **zero console/page errors**, no old-brand text and no horizontal overflow. The findings page shows
  **21 of 21 findings** (no host rows); the attack lab still lists all 30 catalog vectors with 21
  implemented and the host entries as catalog-only/planned. The theme toggle persisted
  `loophole.theme` across reload; mobile 390x844 had no overflow on overview, findings, run, testnet
  and settings. `/api/findings` is 297,980 bytes (~3 ms) and `/api/dashboard` 180,732 bytes (~9 ms).
- **MCP:** `tools/list` returned all 7 tools; `tools/call list_findings(severity=critical)` returned
  FDA-R-07 and FDA-C-02.
- **Tests:** `cargo test --lib` → 64 passed, 0 failed, 4 ignored (including `.env` parser and
  existing-environment-wins tests); the full attack runner sweep
  (`attacks::runner::run_attacks -- --ignored`) produced **21/21 proven**, 0 not proven, 0 errors in
  48.4 s; the ignored testnet resize roundtrip (`freenet::testnet::tests::resize_roundtrip`) grows,
  reshapes and shrinks a real network while preserving an imported instance's state hash.

## Reproduction

```bash
# one-command isolated testnet + full vector sweep + report (21/21 executable vectors)
cd loophole && cargo run --release -- demo
# or drive it yourself
cargo run --release -- serve --testnet --peers 2
curl -s http://127.0.0.1:8787/api/vectors | jq '.[] | select(.proven) | {code,id,title}'
curl -s -X POST http://127.0.0.1:8787/api/vectors/calliope.thread-cap-eviction/run -H 'content-type: application/json' -d '{}'
# optional historical snapshot (12 research entries; never loaded on normal startup)
freenet-loophole archive import
```

The three Radica client-fold vectors (FDA-R-07/08/09) execute the vendored modules under
`assets/radica-client/` with Node.js 22+ (`--experimental-strip-types`); the other vectors need only
the Rust binary and `freenet`. A fresh start produces no findings until a vector or run creates them.

Per-target scripts and raw evidence live in `research/calliope/`, `research/radica/` and
`research/host/`. Host-only code proofs cite `freenet-core` paths and commit in
`research/host/FINDINGS.md`.
