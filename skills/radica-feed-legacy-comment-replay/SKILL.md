---
name: radica-feed-legacy-comment-replay
description: "Invoke this skill when proving or triaging FDA-R-05B: a victim's signed legacy (v=None) Radica feed comment can be replayed into an attacker's feed on any post with the matching post_id, where the contract validates it and attributes it to the victim, while v3 comments and legacy likes/posts do not replay."
category: radica
tags: [radica, feed, legacy, replay, signature-spoofing, comments, context-confusion]
vector_ids: [radica.feed-legacy-comment-replay]
version: "1.0.0"
updated_at: 2026-12-26
---

# Radica Legacy Comment Cross-Feed Replay (FDA-R-05B)

Legacy (`v=None`) Radica feed comments are signed over `radica/comment/v2:<id>:<post_id>:<author>:<text>:<timestamp>`
— no feed owner and no proof of work. Because post ids are arbitrary client-chosen strings, a comment
signed for one feed validates unchanged in any other feed that has a post with the same `post_id`,
attributed to the original author.

## When to use

- You are proving `radica.feed-legacy-comment-replay` (code FDA-R-05B; `FINDINGS.md` groups it with the legacy PoW bypass in FDA-R-05), or reviewing a suspicious comment attributed to a
  key in a feed where it does not belong.
- You need to contrast the legacy comment path with v3 comments and legacy likes/posts/deletes.
- You are assessing how legacy records should be migrated or hidden.

## Root cause

`contract/src/lib.rs`:

- `comment_msg` (lines 257-259): `format!("radica/comment/v2:{}:{}:{}:{}:{}", c.id, c.post_id, c.author,
  c.text, c.timestamp)` — no feed owner, no chain/context binding.
- `check_comment` (lines 359-368): checks `c.post_id == post_id`, `key == <author>:<id>`, limits, then
  `o.signed(&c.author, c.v, &comment_msg3(&o.hex, c), || comment_msg(c), c.author != o.hex, ...)`. For
  `v=None`, `Owner::signed` (lines 325-340) verifies the legacy message against the **comment author's**
  key; the feed owner never enters the message. For `v=Some(3)`, `comment_msg3` includes `&o.hex`, so a
  comment signed for another feed fails.
- `merge` inserts comments keyed `<author>:<id>` after `check_comment`; it never checks that the comment
  was originally signed for this feed (the signature cannot tell).
- Post ids are arbitrary: `check_post` (lines 343-356) requires only `p.id == id && p.author == owner`;
  there is no derivation linking an id to the feed. An attacker creating their own feed can therefore
  choose `post_id = P` for a post.
- Legacy comments also skip the 12-bit PoW (FDA-R-05); the comment author key may be any third party,
  not just the feed owner.

## Proof playbook

Run the legacy-feed reproducer (real `contract.wasm`, client verifier, and fdev node checks):

```bash
cd /home/maciej/freenet-rev/freenet-loophole
node research/radica/scripts/repro_feed_legacy.mjs
jq -c '.checks.cross_feed' research/radica/evidence/feed-legacy.json
jq -c '.checks.node | {feedY_key,feedZ_key,y_has_victim_comment,update_replay_legacy,z_after_replay_has_victim_comment,z_after_replay_comment,update_replay_v3_control,update_replay_legacy_like_control}' \
  research/radica/evidence/feed-legacy.json
```

Expected (`research/radica/evidence/feed-legacy.json`):

- Direct validate: victim feed with the victim's legacy comment `valid: true`; **attacker feed with the
  replayed victim legacy comment `valid: true`**; attacker feed with a third-party legacy comment
  `valid: true`; attacker feed with the victim-feed v3 comment `valid: false`; the same v3 comment on its
  own feed `valid: true`; attacker feed with the victim-feed legacy like `valid: false`.
- Client: `verifyFeedComment` returns true for the replayed legacy comment, false for the v3 comment under
  the wrong owner — the client check shares the same message format and cannot tell the difference.
- Node: feed Y `7i2tHob...` holds the victim's legacy comment; feed Z `CBnrifv...` is the attacker's feed
  with post id `p1`; pushing the replayed legacy comment succeeds (`update_replay_legacy.status: 0`),
  `z_after_replay_has_victim_comment: true` with `author` = victim key; the v3 control fails (`not enough
  proof of work` / invalid), the legacy like control fails (`bad signature`).

Workbench path (`implemented: true`):

```bash
BASE=http://127.0.0.1:8787
TN=$(curl -s $BASE/api/testnets | jq -r '.[]|select(.status=="running")|.id'|head -1)
curl -s -X POST $BASE/api/vectors/radica.feed-legacy-comment-replay/run \
  -H 'content-type: application/json' -d '{"testnet_id":"'"$TN"'"}' | jq
```

Success: the replayed legacy comment validates and is stored in the attacker's feed, attributed to the
victim, while v3 and legacy-like controls are rejected. Failure: using a v3 comment (owner bound), a like
(owner bound), or a post whose id differs from the comment's `post_id`.

## Evidence checklist

- [ ] Victim legacy comment JSON (author, id, post_id, text, timestamp, sig, `v` absent) and signed message.
- [ ] Victim feed state (comment present) and attacker feed state with a post whose id equals `post_id`.
- [ ] Direct validate result for the replayed comment on the attacker feed, plus v3/like controls.
- [ ] Node: both feed instance ids, update request/response, resulting state hash and comment author.
- [ ] Client verifier output for replayed legacy vs v3 wrong-owner.

## False positives / pitfalls

- **Only legacy comments replay.** v3 comments include the feed owner (`comment_msg3`); posts, deletes and
  likes include the owner in their messages too. A "replay" of those is a different bug/impossible.
- **The attacker does not forge the victim's signature.** They reuse a genuine legacy comment; the claim
  is context confusion (victim appears in a feed they never interacted with), not key compromise.
- **post_id must match.** The attacker must choose a post id equal to the victim comment's `post_id` in
  their own feed; arbitrary ids make this free. If the victim's mention/post differs, adjust the fixture.
- **Map key collision:** comments are keyed `<author>:<id>`; if the attacker's feed already has a comment
  from the same author with the same id, the larger signature wins. Use a fresh id/post.
- **The node's v3 control error may read `not enough proof of work`** rather than `bad signature` because
  the PoW check runs before signature verification for `v:3`; the direct validate result is the cleaner
  control evidence.
- **Legacy profile is a different story** — see `radica-feed-legacy-profile` (enc_pub is signed).

## Impact

Attribution/context-confusion: a victim's signed legacy comment appears in an attacker-controlled feed on
a post the victim never saw, with no PoW cost for the author. This can fabricate endorsements or
harassment attributed to the victim, pollute moderation/triage views, and reuse one comment across many
feeds. It is a signature-replay primitive, not a key compromise; the victim's own feed is unaffected.

## Remediation

- Contract: require `v: 3` comments (owner-bound, PoW for non-owners) for new writes; accept legacy
  comments only for carry-forward of existing states (migration window / state version), not for new
  entries; add the feed owner to the legacy message or require re-signing. Any change re-keys the feed
  contract.
- Client: verify comments with the feed owner in the message; treat legacy comments as untrusted/legacy in
  contexts where attribution matters, and surface a "legacy comment" indicator; migration tooling to
  re-sign or hide them.
- Ecosystem: because legacy comments are free (FDA-R-05), combine this with the PoW fix; a hard cutoff
  plus re-signing is safer than permanently accepting legacy.

## Related

`radica-feed-legacy-pow` (FDA-R-05: free legacy records), `radica-feed-legacy-profile` (control, code FDA-R-04: enc_pub disproven),
`radica-future-dated-divergence`, `freenet-contract-state-engineering`.
