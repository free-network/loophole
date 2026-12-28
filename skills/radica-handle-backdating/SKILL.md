---
name: radica-handle-backdating
description: "Invoke this skill when proving or triaging FDA-R-01 (attacker-chosen backdated/tie-ground @handle claims defeating Radica's TASK-060 handle_attest oracle: bootstrap ts=1, in-window victim_ts-1, equal-ts key grind, stale-claim tie, Tier-2 fallback) and FDA-R-08 (foldHandles/planHandleAttestations trust unverified entries — defense-in-depth, no remote bypass)."
category: radica
tags: [radica, handles, backdating, oracle, attestation, tie-break, pow, log, defense-in-depth]
vector_ids: [radica.handle-backdate, radica.handles-fold-trust]
version: "1.0.0"
updated_at: 2026-12-26
---

# Radica Handle Backdating (FDA-R-01)

Radica's shared `handles` log accepts arbitrarily old timestamps, and the TASK-060 trust-layer oracle
(`handle_attest`) still lets an attacker win a handle in four cases. This skill proves them with the real
`log.wasm` and the real `shared/handles.js` code.

## When to use

- You are assessing `@handle` ownership / identity on Radica, or retesting TASK-060.
- A vector run reports `radica.handle-backdate`; you need to reproduce and classify the case.
- You need to distinguish the mitigated plain `ts=1` case from the still-winning cases before writing a
  finding.

## Root cause

`log-contract/src/lib.rs` (`merge_at`, lines 162-194) only rejects entries dated more than `MAX_SKEW_MS`
(10 min, line 63) in the **future**; there is no past floor, so a signed v2 `handle_claim` at `ts=1` is a
valid log entry.

TASK-060 moved ownership decisions to `shared/handles.js`:

- `planHandleAttestations` (line 221) computes per-claim `firstSeen`: during bootstrap
  (`state.bootstrapped === false`) it sets `Math.min(claim.ts, now)`, and afterwards `now` unless a
  previous value exists. It then ranks unattested candidates by `effectiveTs`, clamping only claims
  outside `seenAt ± MAX_LOG_SKEW_MS`.
- `foldHandles` (line 210) / `foldFromAnalyzed` use Tier 1 (oracle attestations, sorted by `observed_at`,
  `claim_ts`, then `cmp(owner, issuer, entryId, entrySig)`) and a Tier 2 chronological fallback sorted by
  `ts`, `author+id`, `sig`. Tier 2 never displaces Tier 1.

Four winning paths (all on the real deployed `log.wasm` plus the real planner/fold):

- **A. Bootstrap `ts=1`:** attacker and victim claims are both first observed while the attester is
  unbootstrapped; `firstSeen` = `min(claim.ts, now)` gives attacker 1 and victim `now`, so the attacker is
  attested and wins.
- **B. Post-bootstrap in-window backdate:** inside `seenAt - 10 min`, `effectiveTs` uses the claim's own
  timestamp; attacker `ts = victim_ts - 1` sorts first and wins. In practice an attacker can watch the
  public handles log and race a fresh victim claim (attester `POLL_MS` = 60 s) without waiting for a
  restart; the attester sees both in one poll and ranks the attacker first, then keeps the attacker
  attested (`takenHandles`), so the victim is never attested.
- **C. Equal timestamps:** both firstSeen tie at `now`; the tie-break `cmp(owner + id)` is grindable. An
  attacker generates keys until their pubkey sorts before the victim's.
- **D. Stale claims:** both timestamps clamp to `seenAt` and tie; the same key grind wins.
- **Control:** plain post-bootstrap `ts=1` in the same poll is mitigated — it clamps to `seenAt >
  victim.ts`, so the victim wins. Tier-2 only (attester offline / no attestation) is purely chronological,
  so the `ts=1` attacker wins there.

**FDA-R-08 (defense-in-depth, Low; executable vector `radica.handles-fold-trust`):** `foldHandles` /
`planHandleAttestations` never verify signatures,
PoW, key parity, or author validity; they trust `e.author`, `e.sig`, and the `handle_attest` author field.
Case F (`caseF_default_issuers_unverified`) shows a forged `handle_attest` from the production attester
pubkey (placeholder signature, nonce 0, `claim_sig` copied from a real attacker claim) makes the fold
resolve `alice → attacker`, while `verifyLogEntry` rejects the entry. No shipped path feeds unverified
entries to the fold (`LogStore.take`, state-backup `verifiedEntries`, attester `handlesPass` all verify),
so this is **not a remote bypass** — record it as hardening. `foldHandles` also does not filter future
`ts` (`prepareEntries` gets no `maxTs`; the planner passes `now + MAX_SKEW`), so a first-PUT handles state
with future claims/attestations is folded by clients (Tier-1 binding limits impact).

## Proof playbook

Run the real-code reproducer (Node + the real wasm; no node needed for the fold/planner cases):

```bash
cd /home/maciej/freenet-rev/freenet-loophole
node research/radica/scripts/repro_handles_oracle.mjs
jq -r '.summary' research/radica/evidence/handles-oracle.json
jq -r '.cases[] | [.name, .verdict.expected, (.handleOwnerAfterAttestation//"")] | @tsv' \
  research/radica/evidence/handles-oracle.json
```

Expected evidence (`research/radica/evidence/handles-oracle.json`): case names
`A_bootstrap_ts1`, `B_post_bootstrap_ts_victim_minus_1`, `C_post_bootstrap_equal_ts_low_key`,
`D_control_post_bootstrap_ts1`, `E_post_bootstrap_stale_claims_tie`; summary booleans
`bootstrap_ts1_still_exploitable: true`, `post_bootstrap_in_window_backdate: true`,
`post_bootstrap_equal_ts_tie: true`, `post_bootstrap_stale_tie: true`, and
`post_bootstrap_ts1_same_poll: "mitigated (victim wins)"`. A/B/C/E return the attacker (or `attackerLow`)
key in `handleOwnerAfterAttestation`; D returns the victim.

Workbench path (catalog vector, `implemented: true`):

```bash
BASE=http://127.0.0.1:8787
# Testnet names are unique (trimmed, case-insensitive); omit "name" for a fresh lab-<6hex>,
# or pass a unique name. Poll GET /api/testnets/$TN until status=="running" before running the vector.
TN=$(curl -s -X POST $BASE/api/testnets -H 'content-type: application/json' -d '{"gateways":1,"peers":2}' | jq -r .id)
curl -s -X POST $BASE/api/vectors/radica.handle-backdate/run \
  -H 'content-type: application/json' -d '{"testnet_id":"'"$TN"'"}' | jq
# CLI: freenet-loophole vector run radica.handle-backdate
```

FDA-R-08 is also executable: run `vector run radica.handles-fold-trust` (real vendored `foldHandles`, forged
attestation authored by the production attester with an all-zero signature/nonce 0; attacker wins with it,
victim wins without it; signature and PoW checks fail; see `assets/radica-client/oracle/handles_fold_trust.mjs`).
For the research case run `jq -c '.caseF_default_issuers_unverified' research/radica/evidence/handles-oracle.json`:
expected `fold_byHandle_with_unverifiable_attestation = {"alice": attacker}` and
`verifyLogEntry_accepts_attestation = false`.

Success: a finding for `radica.handle-backdate` (and optionally `radica.handles-fold-trust`) whose evidence contains the fold/planner output showing
the attacker owner for the cited case(s), plus the case's `wasm` validation result. Failure: only the
post-bootstrap plain `ts=1` control reproduces (that is the mitigated path) — do not report that as a win.
For on-node confirmation, import `preset-radica-log-handles` and push claim/attestation states; the
contract accepts them (see `handles-oracle.json` `real_modules`/`wasm` and FINDINGS).

## Evidence checklist

- [ ] Case names and per-case verdicts + `handleOwnerAfterAttestation` (A/B/C/E attacker, D victim).
- [ ] `state_before` (`bootstrapped`, `firstSeen`), `now`, claim entries (`ts`, `sig`, `nonce`/PoW), keys.
- [ ] Planner `toPublish` (`observed_at`) and `tier2_before_attestation` owner.
- [ ] Real module paths + wasm hash (deployed `log.wasm`), and on-node validation if run.
- [ ] Explicit separation of the mitigated control and the defense-in-depth fold note.

## False positives / pitfalls

- **Plain post-bootstrap `ts=1` is mitigated**; only bootstrap, in-window backdate and tie-grind cases win.
- **Tie-grind requires key generation** until `owner+id` sorts before the victim — verify the actual
  comparator, don't assume `ts` alone decides.
- **`firstSeen` is per `owner:claimSig`**, not per handle; a re-claim gets a new key and can be attested
  again. Record the exact `claim_sig` used.
- **Reserved handles** and invalid normalized handles are filtered before this logic; use `alice`-style
  valid handles.
- **Tier 2 ≠ Tier 1**: a folded attacker owner without attestations is the offline fallback, a weaker
  claim than "the oracle attested the attacker".
- **Don't cite the unverified-attestation fold path as a remote exploit**; upstream verification blocks it.

## Impact

An attacker can take over a victim's `@handle` (or a target handle) on the public handles log, making
clients attribute the handle and its associated trust/contact context to the attacker. Bootstrap
hijacking works before the oracle has seen the honest claim; the in-window and tie-grind cases work even
after bootstrap. The shared log is the production trust root for handle resolution.

## Remediation

- Contract: impose a past floor for `handle_claim` timestamps (e.g. reject claims older than an allowed
  window, or bind ownership to an on-chain/attested sequence), so self-reported `ts` cannot be chosen
  arbitrarily; consider monotonic claim counters per handle/owner.
- Oracle/client: never derive `firstSeen` from `Math.min(claim.ts, now)` during bootstrap; use observation
  order only, or a trusted checkpoint/epoch. For post-bootstrap claims, reject/clamp timestamps older than
  the observation window instead of using them as `effectiveTs`. Break ties with an attested,
  non-grindable value (e.g. first observed slot + issuer signature), not raw `owner+id`. Verify
  `handle_attest` signatures/claim_sig inside the fold as defense in depth, and treat Tier-2 fallback as
  unauthenticated when a handle is contested.

## Related

`radica-shared-log-fill` (blocking attestations forces Tier 2), `radica-future-dated-divergence`,
`radica-feed-legacy-pow`, `freenet-host-trust` (first-install asymmetry), `evidence-and-findings`.
