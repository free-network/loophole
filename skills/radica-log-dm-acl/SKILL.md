---
name: radica-log-dm-acl
description: "Invoke this skill when proving or triaging FDA-R-06: Radica dm/<pkA>:<pkB> and room/ logs have no write ACL, so any key can inject signed entries and, past the 10,000-entry cap, evict participants' real messages; also corrects the earlier 'pkB is the log owner' claim."
category: radica
tags: [radica, log, dm, room, acl, authorization, eviction, availability, pow]
vector_ids: [radica.log-dm-acl]
version: "1.0.0"
updated_at: 2026-12-26
---

# Radica DM/Room Log Write ACL (FDA-R-06)

Radica's `log-contract` authenticates each entry by its own author only. For `dm/<pkA>:<pkB>` and
`room/<id>` logs there is no check that the author is a participant/member, so any key can write valid
entries; and because chat logs evict at the 10,000-entry cap, an outsider can push real messages out.
TASK-066 records the ACL as deferred.

## When to use

- You are proving `radica.log-dm-acl` (catalog `implemented: true`; runnable via `vector run radica.log-dm-acl` or the script/manual path).
  `FINDINGS.md` and the catalog both rate it **High** (known/deferred TASK-066).
- You are assessing the availability or integrity of DM/room message logs, or retesting TASK-066.
- You saw a catalog/description claim that `pkB` is the owned-log owner — verify it against `kind()`.

## Root cause

`log-contract/src/lib.rs`:

- `check` (lines 116-150) validates only the entry key (`<author>:<id>`), size limits, format/signature
  (ed25519 by `author`) and, for v2 non-owners, 12-bit PoW. It never compares `author` with any key in the
  params, and there is no roster/membership state for rooms.
- `kind` (lines 99-106): `name` is the log name before `|`; `owner` is set only when `name.contains('/')`
  and the **last** `/` segment is 64 lowercase hex characters. For `dm/<pkA>:<pkB>`, the last segment is
  `"<pkA>:<pkB>"` (129 chars), so `owner = None`; the `dm/`/`room/`/`community-chat/` prefixes set
  `evicts = true`. **Therefore participants are not owners** — both pay PoW like anyone else, and there is
  no eviction/future-skew protection for either participant. (The earlier "pkB is the owner" reading of
  `kind()` is wrong; the evidence records `kind_owner_for_dm: null`.)
- `merge_at` (lines 162-194): past `MAX_ENTRIES = 10,000`, `evicts` logs drop entries ranked by
  `(e.v.is_some(), e.ts, e.sig, key)` ascending (legacy first, then oldest timestamp) until back at the
  cap; `excess` entries are removed. All entries are "others" when `owner = None`, so one extra entry past
  the cap evicts the lowest-ranked entry — with attacker timestamps newer than the victim's, the victim's
  message.

## Proof playbook

Run the DM/room reproducer (real `log.wasm` + private node):

```bash
cd /home/maciej/freenet-rev/freenet-loophole
node research/radica/scripts/repro_dm_room_acl.mjs
jq -c '.summary' research/radica/evidence/dm-room-acl.json
jq -c '{A:.A_dm_acl, B:.B_owner_detection, C:.C_eviction, Cn:.C_node}' \
  research/radica/evidence/dm-room-acl.json
```

Expected (`research/radica/evidence/dm-room-acl.json`):

- **A (ACL):** `dm_log` = `dm/<pkA>:<pkB>`; a third-party author's entry validates
  (`validate_dm_with_third_party_entry.valid: true`), just like a participant-only state.
- **B (owner detection):** `kind_owner_for_dm: null`, `last_name_segment` is the 129-char pair; a
  participant's v2 entry without 12-bit PoW validates `false` (both participants need PoW).
- **C (eviction):** room log `room/privroom_audit_...`; 9,999 attacker v2 entries + 1 victim entry =
  10,000 entries (`validate_initial_10000.valid: true`); adding one more attacker entry yields a
  canonical 10001-entry state that is Invalid (the victim's oldest-ranked entry is evicted); pushing that
  entry to the node returns success, `count_after_update: 10000`, `victim_present_after_update: false`,
  `extra_present_after_update: true`.
- Building the 9,999 v2 PoW entries takes tens of seconds (`pow_grind_ms` ≈ 41,800); legacy v=None entries
  skip PoW if you need a faster/larger flood (see FDA-R-05). **However**, legacy entries rank below v2 in
  eviction (`(v.is_some(), ts, …)`), so a legacy-only flood cannot evict real v2 messages — the eviction
  proof needs v2 entries (or targets legacy messages).

The vector is runnable (`vector run radica.log-dm-acl`, Attack Lab, or `demo`); the manual workbench flow below is an alternative: import `preset-radica-log-dm`
(`radica/dm/<peerA>:<peerB>|/v1/contract/web/radica/`), read the state, inject a signed attacker entry via
`POST /api/instances/:id/manual-update` or the vector runner when enabled, and compare state/entry counts
per node. Use `research/radica/scripts/lib.mjs` (`logParams`, `makeLogEntryV2`, `stateSlot`) for params
and message construction.

Success: the unrelated author's entry is accepted; at the cap, one extra entry removes a real message from
the stored state. Failure: using an owned log (`inbox/<pk>` / `devices/<pk>`), where the owner is exempt
and others' entries are evicted differently.

## Evidence checklist

- [ ] DM/room params (log name + app path), participant and attacker pubkeys, entry JSON and signature/PoW.
- [ ] Direct validate: third-party entry accepted; participant-without-PoW control rejected.
- [ ] `kind()` owner/evicts result (owner null, evicts true) and the last-segment length.
- [ ] Eviction: initial 10,000 state hash, victim entry key/ts, attacker ts range, one-extra-entry update
      response, resulting count/victim-present flags and state hash before/after.
- [ ] Note on any client-side filtering you tested (see pitfalls).

## False positives / pitfalls

- **"pkB is the owner" is wrong.** Do not claim participant protection; `owner = None` for the colon pair
  and participants pay PoW.
- **Encryption is intact.** Injected entries are plaintext/log entries; the attacker cannot read encrypted
  DM payloads. The confirmed impact is unauthorized writes in the replicated log and message eviction, not
  confidentiality loss.
- **Client folds may filter by author** (e.g. DM message handling only considers the two participants).
  An injected entry being in the log is not automatically rendered; distinguish "log accepts" from "UI
  displays". Room/membership/moderation folds need separate review before claiming client-side effects.
- **Owned-log comparison:** `inbox/<pk>` and `devices/<pk>` have an owner and behave differently; the DM
  pair is not an owned log despite the `/`.
- **PoW cost / rank:** v2 entries need 12 bits; the 9,999-entry eviction fixture takes ~40 s. Legacy
  v=None entries skip PoW (cheaper) but are evicted before v2 ones, so a legacy flood cannot evict real v2
  messages; pick timestamps/formats consistent with your eviction claim.
- **Related critical chain:** the same open room log enables private-room takeover via a self-declared
  `private_room` descriptor (FDA-R-07, `radica-room-takeover`). Access control on `room/<id>` is the shared
  root cause; cite both appropriately (R-06 = write ACL/eviction; R-07 = client-fold takeover).
- **Catalog vector is implemented:** `vector run radica.log-dm-acl` executes the on-node injection and
  evidence capture; the script/manual repro remains useful for independent reproduction.

## Impact

Any key can write entries into DM/room logs (log pollution, fake metadata/moderation/read-state entries
folded by clients, uncertain UI impact) and can evict real messages past the cap: with 9,999 attacker
entries + 1 real message, one more attacker entry removes the real message; an attacker can target
multiple real messages by adding more entries. Participants have no owner protection (pay PoW, no
future-skew exemption). This is an availability and log-integrity issue; encryption protects message
content.

## Remediation

- Contract (TASK-066): for `dm/<pkA>:<pkB>`, accept only entries whose `author` is `pkA` or `pkB` (both
  are already in params; no new state needed). For `room/` and `community-chat/`, add a per-author cap so
  one key fills only its own share, or raise PoW for chat logs; consider an owner-signed roster/anchor
  (see `radica-room-takeover`). If the contract changes, re-key `log.wasm` and carry old states forward
  carefully (filter old non-participant entries on push in the client; in `update_state` drop over-cap
  entries instead of rejecting the whole update, so carry-forward cannot get stuck).
- Client: defensively filter DM entries to the two participants; validate room membership/moderation
  before folding; surface unknown/foreign authors.
- Operations: monitor per-log author diversity and cap pressure; plan a log generation migration.

## Related

`radica-shared-log-fill` (same cap/eviction class on shared logs), `radica-feed-legacy-pow` (FDA-R-05 legacy
no-PoW writes), `radica-handle-backdating`, `freenet-contract-state-engineering`.
