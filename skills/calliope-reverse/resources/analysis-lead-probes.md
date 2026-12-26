# Lead probe log (independent verification, 2026-12-01)

All against an isolated local node (`freenet local --ws-api-port 7510`) with the
real deployed wasm packaged as `target-contract/pkg_*.wasm`. Own ed25519 key
generated with openssl (`probe_key.pem`, pub `a10b01cf…d85c`) so signed
privileged operations could be forged for probe instances.

## Web container (instance DPZS…)

| probe | result |
|---|---|
| PUT state with wrong params (own pubkey) | `execution error: Signature verification failed: signature error` |
| PUT state with one flipped web byte | same signature error |
| PUT metadata version 0 | `execution error: trying to read an invalid state` |
| PUT valid state/params | published (instance DPZS…), code hash 7EBvjNgT… |
| UPDATE same state as Delta | `execution error: invalid contract update` (contract accepts only `UpdateData::State`) |
| UPDATE same state as State | `invalid contract update, reason: New state version 1792255472 must be higher than current version 1792255472` |

## Board (fresh params = `0x01‖mypub‖slug`)

| probe | result |
|---|---|
| PUT removal with all-zero sig (fresh instance) | accepted → validate_state does not verify sigs |
| UPDATE delta with valid removal sig | applied |
| UPDATE delta with invalid removal sig | silently skipped, update ok |
| UPDATE delta pin for unknown thread (valid sig) | skipped |
| add thread entry, then same pin | applied → pins require the thread to exist |
| UPDATE delta missing `threads` field | `de/serialization error: delta: Semantic(None, "missing field \`threads\`")` |
| UPDATE `--as-state` with a 1-entry state | merged into existing state (old entries kept) — not a replacement |
| PUT unsorted / duplicate / removed-present state (fresh) | `put error … reason: not valid` (generic InvalidState) |
| delta with title 130 B / bump > 2^40 | accepted but entry ignored (summary unchanged) |

Signature messages confirmed (acceptance proves the byte layout):
- removal: `"calliope-board-remove-v1" ‖ blake3(params) ‖ thread32 ‖ bump_be8 ‖ at_ms_be8`
- pin: `"calliope-board-pin-v1" ‖ blake3(params) ‖ thread32 ‖ pinned(1) ‖ at_ms_be8`
- canonical CBOR stores byte fields as arrays of u8 (`Vec<u8>`).

Board summary: `{threads:{id→bump}, removed:[id], pins:{id→at_ms}, horizon:"Open"}`.

## Thread (fresh params = `0x01‖mypub‖nonce16‖"probe"`, id H8zcUvhy…)

- post id = `blake3(canonical_post_bytes)[..16]` confirmed: removal signed for the
  computed id removed that post.
- removal message: `"calliope-remove-v1" ‖ blake3(params) ‖ post_id16 ‖ seq_be8 ‖ at_ms_be8`
  (ed25519) — valid sig applied; removal of a non-existent post id is also kept
  as a tombstone.
- after a valid removal, the post disappears from `posts`, the entry stays in
  `removals`; state = `{posts, removals}`.
- thread summary: `{post_ids:[16B…], removed:[16B…], horizon:"Open"}`.

## Blob (instance DH9gq2kk…)

| probe | result |
|---|---|
| PUT state with correct params (= blake3(state)) | published |
| PUT state with wrong 32-byte params | `put error … reason: not valid` |
| UPDATE same state (Delta or State) | ok (no-op) |
| UPDATE modified state | `execution error: trying to read an invalid state` |
| UPDATE CBOR delta | same error (contract only understands the blob bytes) |
| summary | `StateSummary([1])` (single byte 0x01) |

## Key derivations verified against live instances

- board `general` id = blake3(board_code_hash ‖ 0x01‖owner‖"general") =
  `9RHRiFk4vRy9zKxQNMjubJopgUG9WbQBCfDxnGYUXtsu` (fetched 17 KB state).
- rooms board = `458oGZf6…`; rooms thread = `3rS9sWEAdp3…`;
  normal thread = `ANYP3Liv77m1…`; blob = `DH9gq2kkbDv…`.
- code hashes = blake3(raw wasm): web 5c8706ce…, board 22ab1dd6…,
  thread 27581540…, blob 00f3920a… (matches the arrays embedded in app.js).
