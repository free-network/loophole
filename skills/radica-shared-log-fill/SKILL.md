---
name: radica-shared-log-fill
description: "Invoke this skill when proving or triaging FDA-R-03: permanently filling an ownerless shared Radica log (handles, reports, communities) with 10,000 free legacy v=None entries, blocking claims, attestations and reports with 'log is full' and forcing clients into the Tier-2 handle fallback."
category: radica
tags: [radica, log, dos, availability, legacy, handles, eviction, cap]
vector_ids: [radica.log-shared-fill]
version: "1.0.0"
updated_at: 2026-12-26
---

# Radica Shared-Log Fill (FDA-R-03)

Ownerless non-chat Radica logs refuse new entries once they hold `MAX_ENTRIES = 10,000`, and they never
evict. Legacy `v=None` entries skip the 12-bit PoW, so filling a shared log costs only ed25519
signatures. The filled log then rejects every legitimate write and breaks the handles oracle.

## When to use

- You are proving `radica.log-shared-fill` or assessing TASK-066 (deferred write ACLs).
- A handles/reports/communities log rejects updates with `log is full`; you need the reproducer and
  impact chain.
- You need to distinguish shared-log refusal from owned/chat-log eviction.

## Root cause

`log-contract/src/lib.rs`:

- `MAX_ENTRIES = 10_000` (line 60), `MAX_STATE_BYTES = 38 MiB` (line 61).
- `kind` (lines 99-106) parses the log name from `radica/<name>|...`: a 64-hex last name segment makes an
  owner, and `room/`, `dm/`, `community-chat/` plus owned logs set `evicts = true`. Any other shared log
  (`handles`, `reports`, `communities`, ...) has `evicts = false`.
- `merge_at` (lines 162-194): after merging entries, if `len > MAX_ENTRIES` and `!k.evicts`, it returns
  `Err("log is full")`; the whole update fails. There is no deletion, no per-author quota, and no
  owner-signed removal path for shared logs.
- `check` (lines 116-150): for `v == None` it uses the legacy `entry_msg` and imposes **no proof of work**;
  only `v == Some(2)` checks `pow_bits(msg) >= 12` for non-owners. New entries may simply omit `v`.
- So 10,000 distinct `(author, id)` entries with tiny bodies from one key are valid, ~3.6 MB, and under
  the size cap.

The handles impact chain: with the log full, the attester cannot publish `handle_attest` and a victim
cannot publish a new `handle_claim` (both fail `log is full`). Clients then fold the handles log without
attestations; `foldHandles` Tier 2 is chronological `ts`, so an attacker claim at `ts=1` already in the
filled state wins the handle (TASK-060's oracle cannot help).

## Proof playbook

Run the node + direct-WASM reproducer:

```bash
cd /home/maciej/freenet-rev/freenet-loophole
node research/radica/scripts/repro_shared_log_fill.mjs
jq -c '.summary' research/radica/evidence/shared-log-fill.json
jq -c '.direct_wasm | {entries,state_bytes,validate_10000_valid,validate_10001_with_attestation,control_v2_without_pow_valid,build_ms}' \
  research/radica/evidence/shared-log-fill.json
```

Expected (`research/radica/evidence/shared-log-fill.json`):

- `N: 10000`, `direct_wasm.entries: 10000`, `state_bytes: 3619089` (~3.6 MB), `build_ms` ≈ 1400;
  `validate_10000_valid: true`, `validate_10001_with_attestation: false`,
  `control_v2_without_pow_valid: false`.
- Node: `PUT` to a fresh shared "handles"-shaped log succeeds (`AwjTPmc8qYWsQt9js1qudkRbMrmnSqcTvYfBZ8P1whFA`);
  GET returns 10,000 entries / 3,619,089 bytes. A valid `handle_attest` update and a new victim
  `handle_claim` both fail with `execution error: log is full`; `state_after_updates` still has 10,000
  entries, no attestation, no victim claim.
- `planner.fold_without_attestation.winner` is the attacker key built from a `ts=1` claim, while
  `planner.planner_toPublish` would attest the victim at `observed_at = now` — but cannot publish it.

Workbench path (`implemented: true`):

```bash
BASE=http://127.0.0.1:8787
TN=$(curl -s $BASE/api/testnets | jq -r '.[]|select(.status=="running")|.id'|head -1)
curl -s -X POST $BASE/api/vectors/radica.log-shared-fill/run \
  -H 'content-type: application/json' -d '{"testnet_id":"'"$TN"'"}' | jq
```

Success: the 10,000-entry state validates and is accepted, the follow-up legitimate write returns
`log is full`, and the handles-oracle/F Tier-2 chain shows the attacker owner. Failure: using an
owned/chat log (it evicts instead of refusing), filling to only 9,999 entries, or using v2 entries
without PoW (they are rejected).

## Evidence checklist

- [ ] Build parameters: entry count, body size, state bytes/hash, build time, key and entry format
      (legacy v=None), target log params.
- [ ] Direct-WASM results: 10,000 valid, 10,001/attestation invalid, v2-without-PoW control invalid.
- [ ] Node: PUT request/response, GET bytes/entry count, update attempts with exact `log is full` error,
      state hash after updates, absence of attestation/victim claim.
- [ ] Handles chain: `ts=1` attacker claim, planner output, Tier-2 fold winner, and the reason attestation
      could not be published.
- [ ] Confirmation the target log is ownerless/non-chat and does not evict.

## False positives / pitfalls

- **Shared vs owned/chat:** owned logs and `room/`, `dm/`, `community-chat/` evict others' oldest entries
  instead of returning `log is full`. A fill on those is a different vector (availability/eviction) and
  must not be reported as "permanent fill".
- **10,000 is the boundary:** exactly 10,000 is valid; adding one more fails. A state with 10,001 entries
  fails validation and is not a fill.
- **PoW cost depends on format:** the cheap fill relies on legacy `v=None` (FDA-R-05). Using v2 requires
  12-bit PoW per entry and is dramatically slower.
- **Node acceptance ≠ global propagation:** the node test PUTs to a private node; production impact
  requires the attacker to race the first PUT / be the peer serving the state for the real handles params.
  Cite the production-params test as scoped to an isolated testnet, not a claim of live fill.
- **Tier-2 attacker win depends on an existing `ts=1` claim** in the state; without it the fallback may
  pick another key. Reproduce the exact claim set.
- **"Log is full" is an update error, not a state-invalid result:** the stored 10,000-entry state remains
  valid; subsequent writes fail.

## Impact

Permanent denial of writes on a shared log: new handle claims and attester records (handles), moderation
reports (reports), or community records (communities) are rejected forever until the contract generation
is re-keyed. On handles, blocking attestations forces clients to the Tier-2 fallback, where a pre-seeded
`ts=1` attacker claim wins the handle — availability of the oracle becomes an identity-takeover vector.
The state is small and valid, so it does not trip size limits.

## Remediation

- Contract (TASK-066): add per-author quotas or a write ACL for shared logs so one key cannot occupy the
  whole cap; require PoW on all new entries regardless of `v` (reject or upgrade legacy `v=None` for new
  writes); allow an owner/attester-signed purge or an eviction policy for non-moderation entries; raise
  the cap only with a PoW/cost increase. Any change re-keys `log.wasm` and needs carry-forward.
- Client: treat a full log as degraded authority for handles (do not let Tier 2 silently decide contested
  handles); filter/reject legacy `v=None` for new claims; bound/verify attestation coverage.
- Operations: monitor log entry counts and update failures; be ready to migrate to a new log generation.

## Related

`radica-handle-backdating` (the Tier-2 winner and oracle failure), `radica-feed-legacy-pow` (FDA-R-05: why legacy is
free), `radica-future-dated-divergence`, `radica-log-dm-acl` (the other deferred ACL).
