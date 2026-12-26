---
name: radica-feed-legacy-profile
description: "Invoke this skill when reviewing the FDA-R-04 control / disproven profile enc_pub hypothesis: legacy Radica feed profile signatures do NOT omit enc_pub (the deployed wasm signs radica/profile/v3 including enc_pub even for v=None), historical profile/v2 records are rejected, and any enc_pub tamper fails. Use it to avoid filing a false finding and to document the real compatibility gap."
category: control
tags: [control, radica, feed, profile, enc_pub, disproven-lead, compatibility, signature]
vector_ids: [control.feed-legacy-profile]
version: "1.0.0"
updated_at: 2026-12-26
---

# Radica Legacy Profile enc_pub — Negative Control (code FDA-R-04)

An earlier hypothesis claimed legacy (`v=None`) Radica profiles sign
`radica/profile/v2:<owner>:<display_name>:<bio>:<avatar_url>:<updated_at>` without `enc_pub`, letting an
attacker tamper `enc_pub` and poison DM encryption keys. **That is disproven on the deployed wasm.** This
skill preserves the correction and explains the real (compatibility) issue.

## When to use

- A finding, draft vector, or teammate claims `enc_pub` poisoning via a legacy profile, or
  `control.feed-legacy-profile` (control, code FDA-R-04) runs.
- You need to explain the difference between the stale doc comment and the deployed contract behavior.
- You are triaging legacy profile validation failures after a feed-contract upgrade.

## What was believed vs what the real wasm does

**Believed (from `contract/src/lib.rs` line 28 doc comment):** legacy messages are
`radica/profile/v2:<owner>:<display_name>:<bio>:<avatar_url>:<updated_at>`; `check` still accepts legacy
v2 records; a tampered profile with attacker `enc_pub` validates; `merge` compares `(updated_at, sig)`, so
the genuine record with the same timestamp/signature cannot replace it.

**Actual (`contract/src/lib.rs` code + deployed `ui/src/wasm/contract.wasm`, blake3 `1de9075b…`):**

- `profile_msg` (lines 263-265) builds `radica/profile/v3:<owner>:<display_name>:<bio>:<avatar_url>:<enc_pub>:<updated_at>`
  — `enc_pub` is inside the signed message. `profile_msg4` (lines 295-297) is the length-prefixed v4
  message, also including `enc_pub`.
- In `merge` (lines 371-447) the profile is accepted only if `(p.updated_at, &p.sig)` is strictly greater,
  then verified via `o.signed(&owner, p.v, &profile_msg4(&owner, &p), || profile_msg(&owner, &p), ...)`:
  `v=None` verifies `profile_msg` (v3), `v=Some(3)` verifies `profile_msg4` (v4). There is no v2 branch.
- The deployed wasm contains only `radica/profile/v3:` (plus v4) — no `radica/profile/v2:` string.
- A historical pre-`42c394af` `radica/profile/v2` record (no `enc_pub`) is therefore **rejected** by the
  deployed wasm; this is a record-compatibility gap, not an unsigned-field exploit.
- The unsigned `FeedState.owner` field is also not a poisoning vector: `merge` sets
  `state.owner = owner.clone()` from params.

## Proof playbook

Run the profile section of the legacy-feed reproducer and inspect the deployed wasm:

```bash
cd /home/maciej/freenet-rev/freenet-loophole
node research/radica/scripts/repro_feed_legacy.mjs
jq -c '.checks.profile' research/radica/evidence/feed-legacy.json

# wasm and source cross-checks
strings -n 8 /home/maciej/radica/ui/src/wasm/contract.wasm | grep -o 'radica/profile/v[0-9]:' | sort -u
rg -n 'radica/profile/v[234]|fn profile_msg|profile_msg4' /home/maciej/radica/contract/src/lib.rs
```

Expected (`research/radica/evidence/feed-legacy.json`, `.checks.profile`):

- `legacy_v2_no_enc_pub_validate`: `{valid: false}` — historical v2 message rejected.
- `legacy_v3_with_enc_pub_validate`: `{valid: true}` — the real legacy (`v=None`) record path signs v3
  with `enc_pub`.
- `legacy_v3_tampered_enc_pub_validate`: `{valid: false}` — tampering `enc_pub` breaks the signature.
- `v4_validate`: `{valid: true}`; `v4_tampered_enc_pub_validate`: `{valid: false}`.
- Client `verifyFeedProfile`: `legacy_v2: false`, `legacy_v3: true`, `legacy_v3_tampered_enc_pub: false`,
  `v4_tampered_enc_pub: false`; `wasm_profile_tags` includes `radica/profile/v3:` (no `v2:` tag).

There is no automated attack runner for this control (`implemented: false`); the script + direct
`validateState` + `strings`/source checks are the evidence.

## Success / failure criteria

- **Control passes (expected):** v2 rejected, v3-with-enc_pub accepted, any enc_pub tamper rejected by
  both the contract and the client verifier; the wasm has no v2 profile tag.
- **If a v3-with-tampered-enc_pub were accepted** by a different code hash, re-open the hypothesis for
  *that* artifact and avoid claiming it for the current deployment.

## Evidence checklist

- [ ] Deployed feed wasm path + blake3 hash; `strings` output for profile tags.
- [ ] Source lines for `profile_msg`/`profile_msg4` and the `merge` verification branch.
- [ ] Direct validate results for the four profile variants; client verifier results.
- [ ] Statement that no tamper was accepted and that the earlier claim came from the stale doc comment
      (contract/src/lib.rs:28).
- [ ] If reporting the compat gap: which historical records fail and the client/state impact.

## False positives / pitfalls

- **Do not cite the doc comment as behavior.** `contract/src/lib.rs:28` still describes `profile/v2`
  without `enc_pub`; the code and deployed wasm say otherwise. Verify the artifact hash before making any
  claim.
- **Distinguish deployments.** A pre-`42c394af` contract generation (or a different wasm hash) that
  actually verified `radica/profile/v2` would be a different story; the current deployment does not.
- **The merge LWW rule `(updated_at, sig)` is real**, but it cannot be exploited by replacing `enc_pub`
  because that changes the signed message. Do not extrapolate from the merge rule alone.
- **Legacy comment replay (FDA-R-05) and legacy PoW bypass (FDA-R-04) are separate and real** — this
  control only covers the profile/`enc_pub` path. Do not dismiss those.
- **The finding code was reassigned during the audit:** `FDA-R-04` now denotes this DISPROVEN profile
  `enc_pub` hypothesis (negative control `control.feed-legacy-profile`, skill `radica-feed-legacy-profile`);
  the legacy PoW bypass moved to FDA-R-05 and the comment replay to FDA-R-05B. The earlier
  `radica.feed-legacy-encpub` positive vector no longer exists — cite the current id.
- **State-level `owner` field:** re-derived from params in `merge`; not attacker-controlled.

## Impact

No exploitable impact on the current deployment. The practical issue is a compatibility gap: historical
`profile/v2` records signed by the old generation no longer validate under the deployed wasm, which can
affect carry-forward/rendering of old profiles. The stale doc comment risks future false findings and
incorrect remediation.

## Remediation

- Fix the misleading comment in `contract/src/lib.rs:28` to describe the v3 legacy path and mark v2 as
  historical/rejected (or document the intended migration).
- If historical v2 profiles must survive, provide an explicit migration path (re-sign on read or accept v2
  only in a bounded migration generation with clear rules); otherwise document that they are dropped.
- Keep the four profile-variant cases in the contract test suite and in this control so regressions are
  caught; record the deployed wasm hash with the finding.

## Related

`radica-feed-legacy-pow`, `radica-feed-legacy-comment-replay`, `freenet-contract-recon`,
`radica-future-dated-divergence`.
