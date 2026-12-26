---
name: radica-client-integrity
description: "Invoke this skill when reviewing FDA-R-09 (radica.chat-delete-local): the Radica web client's inbox fold honors chat_delete/chat_burn entries from any author and removes matching messages from the local chat cache, letting an attacker who knows a room/message id hide a victim's cached message; code-confirmed, not reproduced end-to-end."
category: radica
tags: [radica, client-integrity, inbox, chat-delete, chat-burn, local-cache, authorization, low]
vector_ids: [radica.chat-delete-local]
version: "1.0.0"
updated_at: 2026-12-26
---

# Radica Inbox chat_delete/chat_burn Local Deletion (FDA-R-09)

A code-level client-integrity finding: when folding the public `inbox/<pk>` log, the Radica web client
removes locally cached messages for any `chat_delete`/`chat_burn` entry, without checking that the entry's
author is the victim, the message sender, or a room moderator. **Status: handler-level reproduction by the
executable vector `radica.chat-delete-local`** — it extracts the exact branch from the vendored
`ui/src/freenet.ts:1935-1942` and executes it against a localStorage stub; the full browser/UI persistence
path is not booted. Severity Low. Findings `FDA-R-09`.

## When to use

- You are triaging a report of a message disappearing from a user's local chat view, or reviewing
  `ui/src/freenet.ts` inbox handling.
- You need to distinguish this local-cache effect from private-room takeover (FDA-R-07) and from
  log-level message eviction (FDA-R-06).
- You are deciding whether this is worth a finding in a report (it is a handler-level, code-confirmed item,
  not a full end-to-end bot exploit chain).

## Root cause

- `ui/src/freenet.ts:1935-1942` (inbox `applyLog` branch): for entries with
  `type === "chat_delete" || type === "chat_burn"` and string `roomId`/`messageId`, it reads
  `localStorage.getItem("freenet_chat_<roomId>")`, filters out messages with that id, and writes the list
  back. There is **no author check** — unlike `foldChat`'s `canDelete` and `applyDm`'s author filter.
- `inbox/<pk>` is an open log-contract entry: `log-contract/src/lib.rs` `check` accepts any author with
  12-bit PoW (legacy v1 entries even skip PoW — FDA-R-05), and `inbox/<pk>` is readable/writable by
  anyone who knows the public key. The victim's public key is not secret.
- Message ids and room ids are public in the `dm/<roomId>` / `room/<roomId>` logs (the same open logs as
  FDA-R-06), so an attacker can learn a target `(roomId, messageId)` pair from the replicated logs.
- Attacker appends one `chat_delete` (or `chat_burn`) entry with the victim's target `roomId` and
  `messageId` to `inbox/<victim>`. When the victim's client folds its inbox, the matching cached messages
  are removed from `freenet_chat_<roomId>` in `localStorage`.
- Persistence is uncertain: `writeChat` merges messages back from the `dm/`/`room/` log on the next fold,
  so the message is re-created if/when that log is refreshed before the user views the chat. Messages not
  yet in the log (pending/failed local sends) may not reappear. `chat_burn` also feeds the same local
  deletion path (with `radica_secret_burned_` filtering).

## Proof playbook

The executable vector `radica.chat-delete-local` runs the exact extracted handler branch from the vendored
`assets/radica-client/ui/src/freenet.ts:1935-1942` against a localStorage stub (`assets/radica-client/oracle/chat_delete.mjs`):
an attacker-authored `chat_delete` removes the victim's local message, `chat_burn` removes another, a
`chat_read` control keeps them, and the handler references no author. Document it as a handler-level
reproduction, not as a full browser/IndexedDB end-to-end proof.

```bash
cd /home/maciej/radica
sed -n '1900,1960p' ui/src/freenet.ts          # inbox applyLog branch; the 1935-1942 block
rg -n 'chat_delete|chat_burn|canDelete' ui/src/freenet.ts ui/src/*.ts | head -30
# contrast: foldChat's canDelete author check and applyDm's participant filter
```

What to verify if you build a UI/browser harness:

1. Create a DM or room log state with a message (know its `roomId`/`messageId`) and a localStorage
   `freenet_chat_<roomId>` containing it.
2. Build an attacker-authored `chat_delete` entry for that `roomId`/`messageId`, sign with 12-bit PoW (or
   use legacy `v=None`, no PoW), append to `inbox/<victim>` (or deliver as a delta on the log).
3. Fold the victim inbox with the real client path; check whether `freenet_chat_<roomId>` no longer has
   the message.
4. Refresh/merge the `dm`/`room` log and re-fold; check whether the message reappears. Record the order
   (inbox fold vs log refresh) and whether the message was log-backed or a pending local send.

Success (for the finding): a single attacker inbox entry removes a real cached message from the victim's
local chat view, at least transiently. Failure: if a log refresh always restores it before display, impact
is limited to the window/pending messages — say so.

## Evidence checklist

- [ ] Source lines (file:line) for the unchecked handler and the contrasted author checks; commit `1f02a0d1`.
- [ ] The victim/room/message identifiers and how the attacker learned them (public `dm/`/`room/` logs).
- [ ] The exact attacker inbox entry (author, id, body, ts, v/PoW, sig) and how it was appended.
- [ ] Local-cache state before/after folding; whether a log refresh restores the message and when.
- [ ] Explicit status: handler-level reproduction (exact branch executed); full UI persistence not booted; no node/browser artifact claimed.

## False positives / pitfalls

- **Do not present this as a full end-to-end/browser proof.** The finding is scoped to the handler logic
  (handler-level reproduction; full UI persistence not reproduced). The message is re-created from the `dm/`/`room/` log on the
  next fold, so the lasting impact is uncertain; scope it honestly (transient hiding / pending local
  messages).
- **Not a log/contract bug:** `dm/`/`room/` logs and inbox are open by design (FDA-R-06); the defect is the
  client honoring delete/burn entries from arbitrary authors for its local cache.
- **Don't conflate with FDA-R-07** (room takeover, key substitution, future-message confidentiality) or
  with FDA-R-06 eviction. R-07 changes encryption keys; R-09 only edits localStorage filtering.
- **`chat_burn` is filtered** by `writeChat` (`radica_secret_burned_`); test delete vs burn separately.
- **`inbox/<pk>` is public:** the attack does not require reading encrypted content; room/message ids come
  from public logs.
- **Low severity:** no confidentiality loss, no server-side state change; a UI reload/refresh may recover.

## Impact

Low: an attacker can cause a victim's local chat cache to drop a specific message (whose id they know) by
appending one entry to the victim's open inbox log. Persistence depends on whether the `dm/`/`room/` log is
re-folded before the user views the conversation; pending/failed local messages may be lost. No remote
state change to replicated logs, no key compromise; primarily a client-integrity/denial-of-display issue.

## Remediation

- Client: check the entry author before local deletion — `e.author === this.me || e.author ===
  message.sender || isRoomMod(e.author)` (and for DMs, only the two participants), matching `foldChat`'s
  `canDelete`/`applyDm`; or ignore `chat_delete`/`chat_burn` from the inbox for modern DMs/rooms and
  require them in the `room`/`dm` log with author checks. `chat_burn` should require the sender/owner.
- Harden against related issues: add author checks and tests for all inbox-driven cache mutations; keep
  the local cache rebuildable from logs; consider a tombstone/verify pass rather than trusting inbox
  delete entries.
- Note: a contract-side inbox ACL is not needed for this fix; a client change is sufficient and does not
  re-key `log.wasm`.

## Related

`radica-room-takeover` (FDA-R-07), `radica-log-dm-acl` (FDA-R-06 open logs), `radica-feed-legacy-pow`
(FDA-R-05 free legacy entries), `evidence-and-findings` (how to record a code-confirmed/likely finding),
`exploit-report-authoring`.
