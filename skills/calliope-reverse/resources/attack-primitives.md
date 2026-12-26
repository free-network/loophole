# Calliope attack primitives (from FINDINGS §7, expanded into build recipes)

All six attack primitives were verified against the deployed WASM (and most on
private nodes). None needs the admin secret, a signature, or the owner key. The
last two are **disproven** — do not implement them.

Quick mapping to oracle vectors (`src/vectors.rs`) and skills:

| Primitive | Finding | Vector id | Skill |
|---|---|---|---|
| 1. `thread_cap_wipe` / `thread_flood` | FDA-C-01 | `calliope.thread-cap-eviction` | `calliope-thread-cap-eviction` |
| 2. `board_flood_150` | FDA-C-02 | `calliope.board-cap-freeze` | `calliope-board-cap-freeze` |
| 3. `board_metadata_hijack` | FDA-C-06 | `calliope.board-metadata-spoof` | `calliope-board-metadata-spoof` |
| 4. `board_equal_bump_race` | FDA-C-04 | `calliope.board-equal-bump-order` | `calliope-board-order-divergence` |
| 5. `validate_forge_state` | FDA-C-03 | `calliope.board-fake-tombstone` | `calliope-board-forged-validate` |
| 6. `thread_fresh_seq_freeze` | FDA-C-07 | `calliope.thread-first-put-seq-freeze` | `calliope-thread-seq-freeze` |
| 7. ~~`thread_state_replace`~~ | N-01 (disproven) | `control.thread-state-merge-parity` | `freenet-contract-recon` |
| 8. ~~`pin_replay`~~ | N-02 (disproven) | `control.board-pin-join` | `calliope-board-pin-join` |

The oracle is the only confirmation path (`vector_run`). These recipes are for
understanding, direct-WASM reproduction and fixture building; a candidate
finding stays `open` until the oracle proves it.

## Common encodings

- Board state/delta CBOR (`ciborium`/serde): `{threads: [...], removals: [...], pins: [...]}`;
  byte arrays are CBOR **arrays of integers** (`thread [u8;32]`, `nonce [u8;16]`,
  `thumb null | [u8;32]`, `sig [u8;64]`), not bstr, in the canonical form emitted
  by the contract. `threads` is **required** in a Delta; missing it is a
  deserialization error (`missing field 'threads'`). `removals`/`pins` default empty.
- Thread state/delta CBOR: `{posts: [...], removals: [...]}`;
  `post {seq u64, nonce [u8;8], kind u8, name tstr, trip null|tstr(9), body tstr,
  image null|{thumb [u8;32], full [u8;32], width u16, height u16, bytes u32},
  created_ms u64}`; `removal {post [u8;16], seq u64, at_ms u64, sig [u8;64]}`.
  `kind` must be `1`, `body ≤ 2000 B`, `name ≤ 32 B`, `body` or `image` non-empty.
- Post id = `blake3(canonical_post_bytes)[0..16]`; canonical bytes are big-endian
  and described in `reconstructed/calliope-thread/lib.rs` (`canonical_post_bytes`)
  and `research/calliope/scripts/probe_lib.py` (`canon_post`).
- Direct harness update payload = `u64 count=1 ‖ u32 variant (0=State, 1=Delta)
  ‖ u64 len ‖ CBOR`. `probe_lib.py` builds this; `fdev execute update` wraps a
  CBOR Delta or takes `--as-state` for a State.
- Post/thread ids must be **unique** inside one delta (duplicate post ids are
  deduped; duplicate thread ids are deduped/ordered).

## 1. `thread_cap_wipe` / `thread_flood` (FDA-C-01) — High

Inputs: target thread params/instance, current state (or known `max_seq`).

Build one `UpdateData::Delta` with **300 posts**. Two modes:

- **in-ceiling:** `seq = min(max_seq + 256, 2^32)` for every post. The merge's
  `(seq, post_id)` sort puts all attacker posts after existing ones; the
  newest-300 truncation drains every original post and every tombstone below the
  new horizon.
- **over-ceiling:** `seq = 2^32` (or any `seq > max_seq + 256`). The 300-post
  truncation runs **before** the seq ceiling filter: existing posts are drained,
  then all 300 attacker posts are filtered out, yielding the **empty** thread
  state `{posts: [], removals: []}` (18 bytes, `validate_state = Valid`). This is
  the strongest single-delta form and does not need an accurate `max_seq` (any
  seq above the ceiling works; use `2^32`). 299 over-ceiling posts leave exactly
  one original post — the truncate-before-filter proof.

Post shape used in the proven delta (25,662 B for in-ceiling, 27,462 B for
over-ceiling):

```
{seq: 270 (or 2^32), nonce: be64(i), kind: 1, name: "att",
 trip: null, body: "spam i" (or "spam" etc.), image: null,
 created_ms: 1700000000000 + i}  for i in 0..299
```

Expected on the real 15-post state (`thread_3rS9sW.state`, max seq 14, ceiling
270): in-ceiling → 300 attacker posts, 0/15 original, output blake3
`b744809a…`; over-ceiling → 18-byte empty state, blake3 `ec2185ef…`. A later
legitimate append (`seq=271` or `271+`) is accepted then erased by a second
flood at `seq=527`. The attack is repeatable; deleting the attacker posts requires
owner-signed removals (admin key).

Success criteria for the oracle: state accepted (`Ok`), 300 posts, real posts
gone (or empty state for over-ceiling), `validate_state = Valid`; a legitimate
append after the flood is silently lost (300-cap).

Pitfalls: `seq` must be unique per post? No — post ids include nonce/body; two
posts with identical content and same seq would dedupe. Use distinct `nonce`/body.
The pre-update ceiling is computed once from the current state; do not expect to
jump from a max seq far below 2^32 to 2^32 via repeated updates (N-03). The
retention horizon also drops tombstones below the retained minimum seq.

## 2. `board_flood_150` (FDA-C-02) — Critical

Inputs: target board params/instance (real general board: 43 threads / 4
removals / 1 pin).

One Delta with **150 `ThreadEntry`** at `bump = 2^40` (1,099,511,627,776) and
thread ids = the **top 150 32-byte values**: `0xff*32`, `0xff*31||0xfe`,
`0xff*30||0xfd||0xff`, … descending. Short titles/previews; `nonce` distinct
16-byte values; `replies: 0`; `created_ms: 1700000000000+i`; `thumb: null`.
`removals: []`, `pins: []` need not be present.

Proven delta: 27,693 B, blake3
`394a87ccdac44142a421f001557f7096e331c45fd404013465fb66b972cfd798`.
Result: `Ok(new_state 27693 bytes)`, 150 attacker threads, 0 of 43 originals,
0 removals, 0 pins, `validate_state = Valid`, output blake3
`d7be1838a65832bf63591dbe8b1e3ecec93859bf65b4b9f6cfb1ae5eb2151d1d`.

Why it is permanent: every legitimate thread has a lower bump (Unix-ms) or an
equal `2^40` bump with a lower id, so it sorts before the attacker entries and is
truncated. Future legitimate threads are added then dropped (update returns `Ok`
with the state unchanged). The trim also applies the retention horizon to
removals (the 4 real tombstones sort before the retained threads and are dropped)
and drops pins on evicted threads (the 1 real pin).

Cleanup variant (operator incident, not an attack): 150 owner-signed removals for
the attacker ids — requires the admin key, which the attacker lacks. The evicted
real thread entries are not recoverable from the state; the top-150 ids stay
occupied, so recovery needs signed removals for the attacker ids (then legitimate
content could be re-added if clients still hold it).

Success criteria: 150 threads, 0 originals, 0 removals, 0 pins, valid state;
a follow-up legitimate thread is a no-op with unchanged state.

Pitfalls: `bump` must be exactly `2^40` (2^40+1 is filtered); fewer than 150
entries leave room for legit threads; without the highest ids a later 2^40 entry
with a higher id could displace the attacker. Use the exact 150 top ids for the
permanent freeze. `removals`/`pins` omitted vs empty is equivalent.

## 3. `board_metadata_hijack` (FDA-C-06) — High

Inputs: board params/instance, target thread id (e.g. `8b3ddc5e…` "Marina
Village", base bump 1), chosen `bump = 2^40`, `replies = 4294967295`,
`created_ms = 18446744073709551615`, title/preview/thumb.

One Delta (294 B, blake3 `5a693260d30920a3…`):

```
{thread: 8b3ddc5e…, nonce: 0xaa*16, bump: 1099511627776,
 replies: 4294967295, created_ms: 18446744073709551615,
 title: "HIJACKED", preview: "pwned-by-anyone", thumb: 0xbb*32}
```

Result: target entry becomes bump `2^40`, `title=HIJACKED`, preview
`pwned-by-anyone`, thumb `bbbb…`, `created_ms=u64::MAX`, `replies=u32::MAX`;
`nonce` is **kept** (`e1449196…`, not replaced); validate `Valid`; output blake3
`cb92c198a80b593c90eac94f1b1c38f8cff0f302168e6a9c4cd7633550876af3`.

No in-band restore: an equal-bump delta with `title:"RESTORED", replies:0`
leaves the state unchanged; `bump=2^40+1` is filtered by `entry_ok`; equal-bump
`replies=u32::MAX` is max-joined even without bumping the thread (title/preview
ignored). Only an owner-signed removal (deleting the thread id permanently)
removes the entry.

Success criteria: target metadata/replies replaced as above, valid state;
same-bump restore fails; ceiling+1 filtered.

Pitfalls: `replies` is `u32` — encoding `2^32` is a deserialization error
(`expected u32`); use `u32::MAX = 4294967295`. `nonce` is kept. The attacker can
also simply race an equal bump (primitive 4) but `2^40` is the deterministic win.

## 4. `board_equal_bump_race` (FDA-C-04) — High

Inputs: target thread id, current bump `b`, two metadata payloads with
`bump = b+1`:

```
A = {thread: 8b3ddc5e…, nonce: 0x0a*16, bump: b+1, title: "TITLE-A",
     preview: "preview-A", created_ms: 1700000000001}
B = {thread: 8b3ddc5e…, nonce: 0x0b*16, bump: b+1, title: "TITLE-B",
     preview: "preview-B", created_ms: 1700000000002}
```

Deliver in different orders to different nodes/clients. For an existing entry,
the merge does `replies = max` and replaces metadata **only on a strictly higher
bump** (`e.bump > x.bump`); at equal bump the first applied wins.

Proven on the real board: A then B → `TITLE-A` (state blake3 `c7a51960…`), B
then A → `TITLE-B` (state blake3 `5efda4e7…`), both `Valid`; summaries are
byte-identical (3,190 B, blake3 `8bcbd2321b06eef76ad601e223e3ebe7cee7b5df3703fd6a563ea41cf0627a90`)
because they map `thread id → bump` only; `get_state_delta` both ways is the
26-byte empty delta `{threads:{},removals:[],pins:{}}`; full-state merge both
ways is a no-op. On two nodes (own params `eqbump`, instance
`Afjcjbs2FZctv7B9jq3Z8DW2iD5fhNxMZRZzpTw3DrnN`) the split persists and no heal
occurs. Control: bumps 3 and 4 converge to the higher-bump title in both orders.

This is a partition/race primitive (permanent, summary-invisible divergence); it
is not a single-shot deterministic hijack. For that use primitive 3.

Success criteria: two valid states differing only in metadata; identical
summaries; empty delta both ways; full-state merge no-op; different-bump control
converges.

## 5. `validate_forge_state` (FDA-C-03) — Medium

Inputs: real params (+ instance id if you want to target an unhosted instance).

- Board: build a full `BoardState` where removals/pins carry `sig: [0;64]` (and
  a removed thread is absent, or a pin targets an existing thread). Example:
  real board state with thread `03df3b79…` removed from `threads`, a fake
  `Removal{thread: 03df3b79…, bump: 163, at_ms: 1700000000000, sig: [0;64]}` and
  a fake `Pin{thread: 8b3ddc5e…, pinned: false, at_ms: 1700000000001, sig:
  [0;64]}`. 17,238 B, blake3 `465d4aa25063c1bfa77bd12bd533cb30f627f1b2fbee810f601a98c22d88b7e8`;
  `validate_state = Ok(Valid)` (42 threads / 5 removals / 2 pins). A minimal
  fake removal+pin state also validates.
- Thread: `{posts: [], removals: [15 × {post: real post id, seq, at_ms,
  sig: [0;64]}]}` (1,932 B, blake3
  `deb9e07965d24bba06f36c2c4c11681cc5d01c37ba067239016805f3d0279ef0`);
  `validate_state = Ok(Valid)`.

Deliver via **fresh PUT / install / any validate-only path** to a node that does
not already host the contract. On an already-hosting node, the update merge path
(`validate_state` not involved for the merge) verifies signatures and silently
drops forged removals/pins (control: same removal via Delta and State leaves the
state unchanged; a state keeping the removed thread present is `Ok(Invalid)`).
On node 2 the forged board state was accepted at the **real** production
instance `9RHR…` with real params; a later PUT of the real state (merged via
`update_state(State)`) left the forged tombstone and pin in place. Forged
entries already in the stored state are never re-verified.

Success criteria: forged full state validates `Valid`; fresh install accepts and
serves it; the update path drops the same forged items (control); a state with
the removed thread still present is `Invalid`.

Pitfalls: not a one-shot remote wipe of already-hosting nodes; it is a
first-install/state-poisoning primitive (fake tombstones/pins, poisoned summaries
and removed lists). Also enables seeding C-07 or arbitrary stale full states.
`validate_state` returns only `Valid`/`Invalid` (generic "not valid" on the node);
rule strings surface only through update/summary/delta paths.

## 6. `thread_fresh_seq_freeze` (FDA-C-07) — Low

Inputs: fresh contract params (`0x01 ‖ owner ‖ nonce16 ‖ tag`) and a thread
state with one post at `seq = 2^32` (the first post's seq is unconstrained;
`validate_thread` only checks gaps between consecutive posts and rejects
`max_seq > 2^32`). Example state 132 B, blake3
`a1d50ee8a08841d4c786920f3bd4d7fe0f55a64e9063b172cae14fd3ab7616eb`:

```
{posts: [{seq: 4294967296, nonce: 0x33*8, kind: 1, name: "attacker",
          trip: null, body: "seq ceiling freeze", image: null,
          created_ms: 1700000003000}], removals: []}
```

`validate_state = Ok(Valid)`; a single post at `seq=5000` also validates;
`seq=2^32+1` is `Ok(Invalid)`. Install via a **fresh PUT** at a new instance
(on-node: `BZkZHsbqDjAR1ib2KLKBgWhtrdxJmNPzRgbyeZSPUPsg` accepted). Every later
append at `seq = 2^32+1` is filtered by the update ceiling
`min(max+256, 2^32)`; a same-seq (`2^32`) post is accepted (2 posts).

Not reachable via update on an existing thread (N-03): on the real 15-post
state, a State with `seq=2^32` is filtered and the state is unchanged
(`8015cd3e…`); reaching `2^32` by updates would need ~16.7M increments of ≤256.
Fresh-install only (or a node seeded with the state via primitive 5).

Pitfalls: do not report "update installs seq=2^32"; the preconditions are
fresh install/validate path. Same validation hole also accepts first seq 5000,
which sets the horizon arbitrarily (must then rise by ≤256 per update).

## Do NOT implement

7. **`thread_state_replace` (N-01)** — disproven. `UpdateData::State` on the
   deployed thread **merges like Delta** and **verifies removal signatures**
   (one shared verify site in `func81`); `StateAndDelta` applies only the state
   part in this build; `Related*` → `Err(InvalidUpdate)`. The reconstructed
   `calliope-thread/src/lib.rs` State branch is wrong. The board State branch
   also merges (N-04). Do not build an exploit on a State-replacement path.

8. **`pin_replay` (N-02)** — disproven. Board pin merge is a commutative
   **max-join on `(at_ms, pinned)`**; equal `at_ms` resolves to `pinned=true` in
   either order; an older replay never overwrites a newer decision; zero-sig
   pins are dropped on update. The reconstructed `calliope-board/src/lib.rs` pin
   upsert branch is wrong. If the local engine model still implements
   State-replacement or pin-upsert semantics, fix it to match the real WASM.

## Evidence and operational caveats

- Evidence hashes and case names: `evidence-manifest.md`; direct test: run
  `scripts/probe_board.py` / `scripts/probe_thread.py` (see `fixtures.md`).
- **Applied-payload dedup:** freenet-core remembers payloads merged into the
  current state for up to 15 minutes (`ring/applied_payloads.rs`,
  `APPLIED_PAYLOAD_MAX_AGE`); re-sending the *exact* same bytes may be skipped.
  Vary a field (nonce/body/at_ms/bump) to make a new payload. Not an obstacle to
  a first-time attack.
- **Network propagation not measured:** on-node work used two isolated local-only
  nodes; every peer applying the deterministic delta truncates identically, so
  network-wide convergence is expected but was not measured here.
- **Severity calibration:** `research/calliope/FINDINGS.md` rates C-02 Critical
  and C-01 High; `docs/FINDINGS.md` swaps those; `src/vectors.rs` currently has
  C-01 High and C-02 Critical. Reconcile against the catalog before reporting.
- **Live node untouched:** never send any of these updates to `:7509`; use lab
  testnets or private nodes, or `asset_import`/`testnet_import` onto a lab
  testnet.
