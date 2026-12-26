---
name: radica-room-takeover
description: "Invoke this skill when proving or triaging FDA-R-07: any writer to a private room's open room/<id> log can publish a self-declared private_room descriptor (later timestamp, own keys_enc_pub) that foldRoom/PrivateRoomManager adopt as creator, making members encrypt future messages under an attacker-chosen key."
category: radica
tags: [radica, room, private-room, client-fold, authorization, confidentiality, key-substitution, critical]
vector_ids: [radica.room-takeover]
version: "1.0.0"
updated_at: 2026-12-26
---

# Radica Private-Room Takeover (FDA-R-07)

A private room's state is an open `room/<roomId>` log; anyone can append entries. `foldRoom` accepts any
`private_room` descriptor whose `room.creator` equals the entry author and keeps the one with the highest
`ts`. An attacker who knows the room id declares themselves creator with a later timestamp and their own
`keys_enc_pub`; the victim's client stores the attacker as creator and key holder, derives an
attacker-known room key, and encrypts future messages to the attacker. **Critical** confidentiality and
authorization finding (catalog `implemented: true`; executable vector using the vendored client modules + testnet; destructive false).

## When to use

- You are proving `radica.room-takeover` (FDA-R-07) or assessing private-room confidentiality/authorization.
- You need the client-fold + key-selection chain that sits on top of the missing room-log ACL (FDA-R-06).
- You must distinguish future-message compromise from past-message protection and from plain message eviction.

## Root cause

- **Open room log (FDA-R-06):** `log-contract/src/lib.rs` `check` accepts any author; `room/<id>` has
  `owner = None`, `evicts = true`. 12-bit PoW is the only write cost. No entry is bound to room membership
  or the creator.
- **Self-declared creator in the fold:** `shared/roomFold.js` `foldRoom` (32-182; descriptor acceptance
  55-81) accepts a `private_room`/`room_invite` entry when `b.room.id === roomId` and
  `norm(b.room.creator) === e.author`, then replaces the whole room object with
  `structuredClone(b.room)` (creator, members, moderators, `encrypted_keys`, `keys_enc_pub`,
  `creator_enc_pub`, name, channel flag, …). Entries are processed in ascending `ts`, so the
  **last/highest-`ts` self-declared descriptor wins**; there is no original-creator anchor or signature
  binding to room identity.
- **Key adoption:** `ui/src/privateRooms.ts` `mergeFoldedRoom` (139-170) overwrites the stored room's
  `creator`, `keys_enc_pub`, and `encrypted_keys` for native (non-River) rooms. `getPrivateRoomKey`
  (428-443) + `openCopy` (446-459) try `room.keys_enc_pub` first, so the attacker's sealed
  `encrypted_keys[victim]` copy is opened. `sendPrivateRoomChatMessage` (970-1008) then encrypts the next
  message with that key (`crypto.ts` X25519/AES-GCM).
- **Room id is public:** `inviteMemberToPrivateRoom` (529-553; line 548) writes a `room_invite` with the
  full room object to the invitee's `inbox/<pk>` log, which is an open log readable by anyone; `room_ref`
  entries list rooms too. Any invite-link holder/member can also know the id.
- **Timestamp freshness:** the attacker sets `e.ts` up to `now + MAX_SKEW_MS` (10 min), which
  `update_state` still accepts. The honest creator's descriptor uses real `Date.now()`; the attacker's
  sorts after it and stays on top until the creator publishes a higher-`ts` descriptor (the creator client
  does not periodically republish; republish happens on invite/settings/kick). The attacker can republish.

## Proof playbook

Run the client-chain + real-`log.wasm` reproducer (`research/radica/scripts/repro_room_takeover.mjs`;
real `shared/roomFold.js`, real `PrivateRoomManager`/`crypto.ts`, real `log.wasm` + private node 7531):

```bash
cd /home/maciej/freenet-rev/freenet-loophole
node research/radica/scripts/repro_room_takeover.mjs
jq -c '.summary' research/radica/evidence/room-takeover.json
jq -c '{fold:.fold.after_attacker_descriptor.creator, actor:.setup.attacker,
        keys:.client, conf:.confidentiality, discovery:.discovery, node:.node}' \
  research/radica/evidence/room-takeover.json
```

Expected (`research/radica/evidence/room-takeover.json`; `FINDINGS.md` §FDA-R-07):

- `summary`: `attacker_becomes_creator_in_fold`, `victim_client_stores_attacker_creator`,
  `victim_uses_attacker_key`, `attacker_reads_victim_future_message`,
  `room_log_accepts_attacker_descriptor`, `room_id_leaks_via_public_inbox` — all `true`.
- Fixture: room `privroom_1760000000_cdcd…` (log `room/privroom_1760000000_cdcd…`); creator `8ca6…`, victim
  `c6d0…`, attacker `11fd…`; honest key `55…55`, attacker key `aa…aa`; attacker entry `ts` 1798283812887,
  inside the skew window. `fold.after_attacker_descriptor`: `creator = attacker`,
  `keys_enc_pub = attacker`, `encrypted_keys_for_victim = e2e:…`; `fold.honest` has creator `8ca6…` and
  honest key.
- `client`: before → creator `8ca6…`, victim key `5555…` (honest); after `mergeFoldedRoom` → creator
  `11fd…`, `keys_enc_pub` attacker, victim key `aaaa…` (`victim_adopted_attacker_key: true`).
- `confidentiality`: victim's next message `meet at the usual place, 9pm` is encrypted under the adopted
  attacker key; the attacker decrypts the same plaintext (`attacker_can_read_future_messages: true`).
- `discovery`: `room_invite` in `inbox/c6d0…` (key `5xhXNvaoqdXeRxUK4Z1KPMHGPYy6nLqmU19eV3qb1MeQ`) exposes
  the room id publicly (`room_id_in_public_inbox_log: true`).
- `node`: room log key `2PzijXDXQFUgPSa7chVt1SgZq7ofeHGNVQenfixTCQYa`; honest and attacker states
  validate; first PUT honest then `fdev update` attacker descriptor → status 0; stored 2 entries;
  `node_fold_creator = attacker`; state sha256 `ce5c3396…8dc69`.

Workbench: `radica.room-takeover` is an **executable vector** (`vector run radica.room-takeover`, Attack Lab or
`demo`). It runs the real vendored client modules (`assets/radica-client/`, Radica @ `1f02a0d1`) in Node
(Node 22+ required) and performs the honest creator PUT, attacker descriptor UPDATE and public inbox invite
on a fresh testnet. The original research script/evidence remains under `research/radica/`; no full browser
session is launched (the exercised fold/manager/crypto functions are the ones the UI calls).

## Evidence checklist

- [ ] Room id, honest/attacker keys, honest and attacker descriptor entries (`ts`, `keys_enc_pub`,
      `encrypted_keys[victim]`, creator), room log + inbox log ids.
- [ ] Fold before/after: creator, members/moderators, `keys_enc_pub`, victim key copy.
- [ ] `PrivateRoomManager` state before/after and `getPrivateRoomKey` before/after.
- [ ] Confidentiality proof: plaintext, ciphertext, attacker decryption under the adopted key.
- [ ] Room-id discovery: public `inbox/<victim>` GET and the `room_invite` body.
- [ ] Node: valid states, PUT/update responses, stored entries, folded creator, state hash.
- [ ] Explicit scope: future messages only; last-write-wins timeout; real modules; no browser run.

## False positives / pitfalls

- **Past messages stay protected** under the old room key unless the attacker later obtains it; the finding
  is confidentiality of messages sent **after** the takeover. Don't claim retroactive decryption.
- **The attacker still needs the room id and a fold/send by the victim.** If the victim never refreshes
  the room or sends nothing, no message leaks; the descriptor can be republished within the skew window.
- **Timestamp expiry is not a fix:** after 10 min the attacker's descriptor remains in the append-only log
  and is still latest unless the real creator republishes a higher `ts`; the attacker can republish.
- **Don't conflate with FDA-R-06 eviction** (message flooding) or with `chat_delete` (FDA-R-09); the chain
  here is descriptor acceptance + key substitution.
- **Native/non-River rooms:** the key-swap path exercised is the native `mergeFoldedRoom` logic; River
  migration rooms use a different path and were not the target. Don't overgeneralize without testing.
- **Contract vs client:** the contract accepts the descriptor (no ACL); the confidentiality break requires
  the client fold/key-selection bug. Cite both; a contract-only fix (ACL) or a client-only fix (anchor +
  signature) does not cover the other.
- **No browser test:** crypto/manager/fold are real, storage/deps mocked; UI rendering was not exercised.
- **Not a direct key theft:** the attacker chooses a new room key and persuades the victim's client to
  adopt it; the honest key material is not extracted.

## Impact

Critical: anyone who knows a private-room id (any member, kicked member, invite-link holder, or anyone
reading a member's public inbox) can make every member's client treat them as creator, replace the room
name/avatar/description/pin, kick/modify members, and **substitute the room key so future messages are
encrypted under a key the attacker knows** (attacker decrypts them). The takeover lasts 10 min per
publication and is not automatically corrected unless the real creator republishes; the attacker can
republish. Past messages under the old key remain protected.

## Remediation

- Bind room identity cryptographically: make the room id commit to the creator's public key (or use a
  signed room header), and in `foldRoom` record the first/anchored creator and ignore descriptors whose
  `room.creator` differs; reject `private_room` control entries from non-creators once anchored.
- Do not let an untrusted descriptor replace key material: bind `keys_enc_pub`/`encrypted_keys` to the
  creator/epoch and verify each `encrypted_keys[me]` copy is sealed by the creator or an authorized
  rotator; sign/MAC key-rotation records and check them in `openCopy`/`getPrivateRoomKey`.
- `mergeFoldedRoom`/`mergeRemotePrivateRooms` must never overwrite `creator`, `keys_enc_pub`,
  `creator_enc_pub`, or `encrypted_keys` from a `room_invite` or non-creator descriptor.
- Add an ACL to `room/<id>` (owner = creator key derived from the room id, or a per-epoch writer set) so
  only members append and join proofs are verified at fold time; consider not placing the room id/full
  descriptor in the public `inbox/<pk>` cleartext.
- Regression tests: higher-`ts` attacker descriptor must not change `foldRoom().creator`; a victim's
  `getPrivateRoomKey` must not adopt an attacker-sealed key; foreign creators must not be accepted for
  existing rooms. Any log-contract change re-keys `log.wasm` and needs carry-forward.

## Related

`radica-log-dm-acl` (open room/DM logs, eviction), `radica-shared-log-fill`, `radica-handle-backdating`,
`freenet-contract-state-engineering`, `evidence-and-findings`, `exploit-report-authoring`.
