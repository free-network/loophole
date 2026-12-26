---
name: freenet-contract-state-engineering
description: "Invoke this skill when constructing, encoding, signing or manually injecting Freenet contract state and deltas for Calliope or Radica (params derivation, canonical CBOR/JSON layouts, post ids, removal/pin signatures, PoW) and when using the direct WASM harnesses or manual-update API."
category: workflow
tags: [state, cbor, json, signing, params, post-id, pow, manual-update, harness]
vector_ids: []
version: "1.0.0"
updated_at: 2026-12-26
---

# Freenet Contract State Engineering

Every vector in this library is an input bytes problem: build a state or delta the real WASM accepts, then
observe what it does. This skill is the encoding/signing reference. Use the contracts' own outputs or the
shipped harnesses rather than re-implementing canonicalization by hand.

## When to use

- You must craft a state/delta for a new case, a manual probe, or a vector that the runner does not cover.
- You need params hex, post ids, owner keys or signatures for an operation.
- A hand-built update is silently dropped or rejected and you need to find which canonical rule you broke.

## Key model and parameters

`code_hash = blake3(wasm)`; `instance_id = blake3(code_hash ‖ params)`; addresses are base58. The code hash
is over the raw WASM (the workbench unwraps the packaged form). Params are opaque to the host, but contracts
use these layouts (all hex-encoded on the wire):

| Contract | Params | State encoding | Caps/notes |
|---|---|---|---|
| Calliope board | `0x01 ‖ owner32 ‖ utf8(slug)` | CBOR `{threads, removals, pins}` | 150/150/150; title ≤120 B, preview ≤300 B, bump ≤2^40; state ≤409600 B |
| Calliope thread | `0x01 ‖ owner32 ‖ nonce16 ‖ utf8(tag)` (`@chat` for rooms) | CBOR `{posts, removals}` | 300 posts, 300 removals, body ≤2000 B, name ≤32 B, kind=1, seq ≤2^32, gap ≤256, ≤409600 B |
| FreePic blob | `blake3(state)` (32 raw bytes) | raw bytes | ≤491520 B; immutable |
| Web container | 32-byte ed25519 verifying key | `u64be meta_len ‖ CBOR{version:u32,signature:[64]} ‖ u64be web_len ‖ xz(tar)` | sig over `version_be4 ‖ xz_bytes`; update strictly higher version, full State only |
| Radica feed | `owner32` (optional `‖ app_path` UTF-8) | **JSON** `FeedState` | signed records; see below |
| Radica log | UTF-8 `radica/<name>|<app path>` | **JSON** `{"entries":{"<author>:<id>": Entry}}` | 10000 entries, 38 MiB, PoW 12 bits, skew 10 min |
| Radica media | `blake3(state)` | raw bytes | immutable |

Lab presets derive params from deterministic keys in `src/keys.rs` (`LAB_OWNER_LABEL`, `VICTIM_LABEL`,
`PEER_A_LABEL`, `PEER_B_LABEL`): `preset-calliope-board-lab` (slug `loophole-lab`), `preset-calliope-thread-lab`
(tag `@loophole-lab`), `preset-radica-feed` (victim pubkey), `preset-radica-log-handles`/`-reports`
(`/v1/contract/web/radica/` app path), `preset-radica-log-dm` (`radica/dm/<peerA>:<peerB>|...`). Never use
production owner keys in a lab; you do not have them.

## Calliope board

CBOR is ciborium/serde; byte fields are CBOR **arrays of u8** (not bstr) in canonical states, `thumb` is
`null` or array(32). Orders: threads strictly ascending by `(bump, thread)`, removals by `(bump, thread)`,
pins by `thread`; removals ∩ threads = ∅; duplicate ids invalid. Delta requires `threads`; `removals`/`pins`
default empty. `UpdateData::State` is merged exactly like a Delta on the deployed wasm.

- Merge: threads match by id; `replies = max` (u32); incoming higher `bump` replaces
  `bump/title/preview/thumb/created_ms` while `nonce` is kept; equal/lower bump keeps old metadata.
- Removals: only valid signatures are applied; first per thread is kept; a removal also drops that thread
  and its pin. Pins: only for an existing resulting thread; max-join on `(at_ms, pinned)` (equal `at_ms`
  keeps `pinned=true`, order-independent).
- Caps truncate to the last 150 by `(bump, thread)` / `thread` — never reject.

Signatures (ed25519, digest = raw message passed to verify, `h = blake3(params)`):

```text
remove = ed25519("calliope-board-remove-v1" ‖ h ‖ thread[32] ‖ bump_be8 ‖ at_ms_be8)
pin    = ed25519("calliope-board-pin-v1"    ‖ h ‖ thread[32] ‖ pinned(1B) ‖ at_ms_be8)
```

## Calliope thread

Posts are CBOR objects `{seq, nonce(8), kind, name, trip, body, image, created_ms}`; removals
`{post(16), seq, at_ms, sig(64)}`, ordered by `(seq, post_id)` / `(seq, post)`. `post_id = blake3(lean
post bytes)[..16]` where lean bytes are `seq_be8 ‖ nonce8 ‖ kind1 ‖ name_len_be4 ‖ name ‖ trip(0x00 |
0x01‖9B) ‖ body_len_be4 ‖ body ‖ image(0x00 | 0x01‖thumb32‖full32‖width_be2‖height_be2‖bytes_be4) ‖
created_ms_be8`. The image struct has five fields; `chunked` is ignored and dropped on re-encode. Removal
signature: `ed25519("calliope-remove-v1" ‖ blake3(params) ‖ post_id16 ‖ seq_be8 ‖ at_ms_be8)`.

Merge: posts union by id (dedupe), entries failing per-post rules skipped, delta `seq > min(max+256, 2^32)`
filtered; removals whose signature verifies (params ≥33 bytes, byte0=1 and params[1..33] = owner) delete
the post and stay as tombstones; invalid removals silently dropped. State vs Delta behave the same on the
deployed wasm (FDA-N-01 control). After merge: sort, truncate to newest 300, validate.

## Radica feed

`validate_state` re-derives `FeedState` via `merge` with `now = u64::MAX/2` (clock-free), accepting
future-dated records; `update_state` uses `merge_at(now)` and skips others' comments/likes dated
`> now + 10 min`. Profiles and likes are LWW by `(timestamp, sig)`; comments keyed `<author>:<id>` with
replace when `sig` greater; deletions are grow-only. Message forms: legacy (no `v`) vs `v:3` with PoW for
non-owner comments/likes; note the legacy profile path signs `radica/profile/v3` **including** `enc_pub`,
while `profile/v4` is length-prefixed (`lp`). Comment/like/post ids are arbitrary strings; the post id is
whatever the owner signs.

## Radica log

Entry `{author, id, ts, body, sig, cert?, v?, nonce?}` keyed `<author>:<id>`. v1 message:
`radica/log/v1:<params_hex>:<author>:<id>:<ts>:<body>`; v2 message:
`lp("radica/log/v2", [params_hex, author, id, ts, blake3_hex(body), nonce])` with 12 leading zero bits of
`blake3(message)` for non-owners (owners exempt). `check()` emits `bad signature`, `not enough proof of
work`, `bad entry key or size`; update merge uses `now`, validate does not. `kind()` derives `owner` from a
64-hex last name segment and `evicts` for `room/`, `dm/`, `community-chat/` or owned logs; other shared
logs return `log is full` past the cap.

## Tooling and operator flow

- Direct WASM: `analysis/board/tests/harness.mjs` (stdlib 0.8.5 ABI; `node harness.mjs batch cases.json`);
  `research/radica/scripts/wasm_harness.mjs` for 0.8.x; `research/radica/scripts/lib.mjs` and
  `feed_helpers.mjs` (keypairs, `validateState`, message builders, `nodePut`/`nodeUpdate`/`nodeGet`).
- Calliope probes: `research/calliope/scripts/probe_lib.py` (CBOR via `tools/cbor.py`, blake3 via
  `scripts/b3cli-bin`, openssl ed25519) and the per-contract probe scripts.
- Canonical encoders: the `reconstructed/` crates (calliope-board, calliope-thread, freepic-blob,
  web-container) match deployed outputs; use them instead of hand-rolling CBOR.
- Workbench path: import with `params_hex`/`state_hex` (`POST /api/testnets/:id/import`), read state per
  node (`GET /api/instances/:id/state?node=<n>`), inject raw updates with
  `POST /api/instances/:id/manual-update` (`{kind, data_hex, node_index}`, where `kind` selects the update
  variant — check the server's accepted values). The raw bytes are the same ones the harness takes.

## Pitfalls

- **CBOR byte encoding:** canonical board/thread states use arrays of integers; some parsers also accept
  bstr, but mixing can change hashes or fail strict rules. Re-encode with the contract/reconstruction.
- **Ordering is validated:** unsorted or duplicate entries make `validate_state` return `Invalid` (board)
  or a rule error (thread), even when the data is otherwise correct.
- **Instance-bound signatures:** board/thread signatures include `blake3(params)`; a signature copied from
  another slug/thread params is dropped. Use the same params bytes you imported.
- **Hand-editing JSON/CBOR:** deleting a field or changing a sort tie-break changes byte identity; compare
  logical views *and* state hashes.
- **First PUT vs merge:** on a fresh node only `validate_state` runs; on an existing node `update_state`
  merges. Same bytes can be accepted first-install and filtered on update (see `freenet-host-trust`).
- **Real-params traps:** importing `preset-calliope-board-general` gives production state but no admin key;
  a removal/pin signed with a lab key is silently dropped.
- **Radica log PoW cost:** grinding 12 bits for 10k entries is minutes; reuse the evidence/scripts instead
  of regenerating casually.

## Evidence checklist

- [ ] Artifact id, wasm hash, params hex, instance id and state hash before/after.
- [ ] Exact crafted bytes (file path or hex) + encoder/script + node/request kind.
- [ ] Signature inputs and verifying key for signed operations; whether the update was State or Delta.
- [ ] For harness runs: case name, output state/summary bytes and validation/update result.

## Related

All vector skills, `freenet-testnet-harness`, `freenet-contract-recon`, `freenet-host-trust`,
`evidence-and-findings`.
