---
name: calliope-board-metadata-spoof
description: "Invoke this skill when proving or triaging FDA-C-06: any key can overwrite a Calliope board thread's title/preview/thumb/created_ms with a higher bump (up to 2^40), set replies=u32::MAX to freeze it at the top forever, or pin attacker threads above legitimate low-bump entries."
category: calliope
tags: [calliope, board, unauthenticated-write, metadata, bump, replies, freeze, dos]
vector_ids: [calliope.board-metadata-spoof]
version: "1.0.0"
updated_at: 2026-12-26
---

# Calliope Board Metadata Spoof and Replies Freeze (FDA-C-06)

Board thread entries are unauthenticated and carry a self-chosen `bump` up to `2^40`. Submitting the same
thread id with a higher bump replaces its metadata; `replies` is a u32 max-join. An attacker can rename,
re-preview, swap the thumbnail and creation time of any thread, or set `bump=2^40` + `replies=u32::MAX`
to pin a thread at the top of the canonical order, where no legitimate update can displace it.

## When to use

- You are proving `calliope.board-metadata-spoof` or investigating a renamed/re-pinned board thread
  (`research/calliope/FINDINGS.md` rates it High; the catalog marks it Medium — reconcile before
  reporting).
- You need the exact merge fields: what a higher bump replaces, what is max-joined, what is kept, and the
  bump ceiling.
- You need to separate metadata hijack (this vector) from the 150-entry cap flood (FDA-C-02) and the
  equal-bump order bug (FDA-C-04).

## Root cause

`calliope_board.wasm` (303,376 B, code hash `22ab1dd6…ea36`):

- `update_state` implementation **func 103**: threads merge by id; `replies = max(current, incoming)`
  (u32); if `incoming.bump > current.bump`, it replaces `bump/title/preview/thumb/created_ms` while
  **keeping `nonce`**; a lower/equal bump keeps metadata (replies still max-joined).
- Per-entry filter: `bump ≤ 2^40`, title ≤120 B, preview ≤300 B; `validate_state` **func 149**/per-entry
  **func 134** rejects `bump > 2^40` and non-canonical state, but there is no signature on thread entries
  and no constraint tying `bump`/`replies`/metadata to the thread's author.
- Canonical order is `(bump, thread)` and the 150-entry cap keeps the **last** 150, so `bump=2^40` entries
  sit at the top and are retained over normal Unix-ms bumps.

## Proof playbook

Direct-WASM probe on the real general board (43 threads, 1 pin):

```bash
cd /home/maciej/freenet-rev/freenet-loophole
python3 research/calliope/scripts/probe_board.py
jq -c '{target:.fda_c06_target, hijack:.fda_c06_metadata_hijack_check, restore:.fda_c06_restore_attempt_check,
        above:.fda_c06_bump_above_ceiling_check, maxjoin:.fda_c06_replies_max_equal_bump_check}' \
  research/calliope/evidence/board/results.json
```

Expected (`research/calliope/evidence/board/results.json`):

- Target: real thread `8b3ddc5e…c559`, `base_bump: 1`, `base_title: "Marina Village"`,
  `base_replies: 0`, `base_nonce: e1449196…f37`.
- Hijack delta (`evidence/board/fda_c06_metadata_hijack.update.cbor`, 294 B): thread id, `nonce:
  0xaa*16`, `bump: 2^40`, `replies: 4294967295`, `created_ms: u64::MAX`, `title: "HIJACKED"`,
  `preview: "pwned-by-anyone"`, `thumb: 0xbb*32` (the nonce is kept, not overwritten).
- `fda_c06_metadata_hijack_check`: `Ok(new_state 17283 bytes)`, `threads: 43`,
  `entry_bump: 1099511627776` (2^40), `title: "HIJACKED"`, `preview: "pwned-by-anyone"`,
  `replies: 4294967295`, `created_ms: 18446744073709551615` (u64::MAX), `thumb: bb…bb`,
  `nonce_kept: true`, state blake3 `cb92c198…6af3`, `validate: Ok(Valid)`.
- `fda_c06_restore_attempt_check` (`fda_c06_restore_attempt_same_bump`): a `title:"RESTORED"` entry at
  the same bump is a no-op (`unchanged: true`); `fda_c06_bump_above_ceiling_attempt` (`bump=2^40+1`) is
  filtered by `entry_ok`, state unchanged.
- `fda_c06_replies_max_equal_bump_check`: at equal bump, a delta with `replies: 4294967295` and
  `title:"ignored-title"` yields `replies: 4294967295` while title/bump stay original (`Marina Village`,
  bump 1). `replies` is **u32** (the deserializer rejects 2^32: `expected u32`), max 4,294,967,295.

On-node (`node_probes.py`): `node_board_hijack` shows 43 threads, title `HIJACKED`, bump `2^40`, replies
`u32::MAX`, created_ms `u64::MAX`, nonce kept, same `cb92…` state hash; `node_board_flood` (FDA-C-02) then
wipes the board to 150 attacker entries.

Workbench path (`implemented: true`, destructive):

```bash
BASE=http://127.0.0.1:8787
TN=$(curl -s $BASE/api/testnets | jq -r '.[]|select(.status=="running")|.id'|head -1)
curl -s -X POST $BASE/api/vectors/calliope.board-metadata-spoof/run \
  -H 'content-type: application/json' -d '{"testnet_id":"'"$TN"'"}' | jq
```

Success: a single delta for an existing thread id with `bump=2^40` replaces metadata and replies in both
direct and on-node state; an attempt to restore at `bump ≤ 2^40` changes nothing. Failure: `bump > 2^40`
(filtered), a lower/equal bump (keeps old metadata), or a body over the title/preview limits (dropped).

## Evidence checklist

- [ ] Target thread id, base bump/title/preview/thumb/replies/nonce, base state hash.
- [ ] Hijack entry: bump `2^40`, title, preview, thumb, created_ms, replies; update response and new state
      hash; fields observed changed vs kept (`nonce_kept`).
- [ ] Restore/equal-bump and above-ceiling controls (unchanged).
- [ ] On-node confirmation if claimed; note no signature was used.
- [ ] If claiming starvation/top-pinning: the ordering (`(bump, thread)`) and cap behavior, cross-referenced
      to FDA-C-02.

## False positives / pitfalls

- **Bump 2^40+1 is filtered, not accepted.** Use exactly `2^40`; do not report a ceiling bypass.
- **A same-bump "restore" is expected to fail** (metadata is replaced only on strictly higher bump), and
  no higher legal bump exists; that is the freeze. Do not report the restore no-op as the exploit itself.
- **`nonce` is kept**, not replaced by the hijack; don't claim nonce overwrite.
- **`replies` max-joins at any bump** (u32 `4294967295`); this is separate from metadata replacement and
  can freeze a reply count even at equal bump. Do not claim title replacement at equal bump.
- **No signature is involved:** this is not an admin-key/signature spoof; board metadata packed into
  `preview` is not checked by the contract, but that is not needed here.
- **Starvation via the 150 cap is FDA-C-02:** here the high-bump entry causes its own thread to sit on top
  and permanently occupy a slot; the full wipe of real threads is C-02. Attribute accordingly.
- **Equal-bump split-brain is FDA-C-04:** if two entries share the same bump with different metadata, the
  result depends on order; with `bump=2^40` the attacker entry is the only one at that bump after it
  lands (legitimate entries have lower bumps), so the hijack is deterministic.

## Impact

High: anyone can permanently deface any thread on any Calliope board (title, preview, thumbnail, created
timestamp) and permanently inflate `replies` to 4,294,967,295 (UI sorting/activity manipulation). Because
`bump` cannot exceed `2^40` and equal bumps are ignored, there is **no in-band way to restore the
metadata**: only an owner-signed removal (deleting the thread id permanently, since tombstones block
re-adding) can remove it. If the owner key is unavailable, the defacement is permanent. Combined with the
unauthenticated bump field, this enables thread impersonation/phishing titles and permanent top-of-board
control; with FDA-C-02 it is a complete board takeover.

## Remediation

- Contract: authenticate thread metadata updates (owner signature over the entry fields and a
  replay-resistant version/counter), or at minimum disallow unauthenticated entries from changing
  existing threads' metadata and from setting arbitrary `bump`/`replies`. Bound or event-authenticate
  `replies` increments (count signed reply-event ids rather than a max-joined u32); prefer a deterministic,
  signed monotonic version for metadata. Do not accept a self-chosen `2^40` bump.
- Make equal-bump metadata resolution deterministic/order-independent (FDA-C-04) and include metadata
  digests in the summary so changed entries are reconciled (FDA-H-04).
- Give the board owner a signed moderation path that can remove/replace hijacked entries; client should
  snapshot and warn on sudden metadata/bump jumps. Any change re-keys the board WASM.

## Related

`calliope-board-cap-freeze`, `calliope-board-order-divergence`, `calliope-board-forged-validate`,
`freenet-host-trust` (first-install / anti-entropy), `freenet-contract-state-engineering`.
