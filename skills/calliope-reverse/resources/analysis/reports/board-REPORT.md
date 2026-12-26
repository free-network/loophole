# Calliope board contract (`calliope_board.wasm`) — reverse-engineering report

Target: `target-contract/site/contracts/calliope_board.wasm` (303 376 B, code hash `22ab1dd6…`,
freenet-stdlib **0.8.5**, ciborium 0.2.2, ed25519-dalek 2.2.0, blake3 1.8.5, no name section).
All probes below were run **against the real wasm** through a Node harness
(`analysis/board/tests/harness.mjs`) that implements the stdlib 0.8.5 FFI ABI
(`i64` args are `*mut BufferBuilder` streaming buffers, return value is a pointer to
`ContractInterfaceResult{ptr:i64, kind:i32, size:u32}` holding a **bincode** `Result<_,ContractError>`),
plus a local node (`freenet local --ws-api-port 7513 --network-port 31341`) for on-node cross-checks.

## 1. Parameters

`Parameters` = `0x01 ‖ owner_pubkey[32] ‖ utf8(slug)` (not hashed; 40 B for slug `_general`,
`target-contract/board_general_params.bin`).

* `params[1..33]` is the **only** ed25519 verifying key used (proved: a delta signed by our own key
  was accepted when we used params `0x01‖our_pub‖"sigprobe"`, and the *same* removal signed by a
  second key was silently dropped).
* `blake3(params)` is mixed into every signature domain (see §5), so signatures are instance-bound.

## 2. State schema (CBOR map, ciborium/serde)

```text
BoardState { threads: Vec<ThreadEntry>, removals: Vec<Removal>, pins: Vec<Pin> }
ThreadEntry { thread:[u8;32], nonce:[u8;16], bump:u64, replies:u64, created_ms:u64,
              title:String, preview:String, thumb:Option<[u8;32]> }
Removal     { thread:[u8;32], bump:u64, at_ms:u64, sig:[u8;64] }
Pin         { thread:[u8;32], pinned:bool, at_ms:u64, sig:[u8;64] }
```
Byte fields are **plain serde arrays of u8**, i.e. canonical CBOR is `array(32)` of integers, *not*
`bstr` (confirmed: `tools/cbor.py decode target-contract/board_general.state` shows
`"thread": [139,61,…]`, `"sig": [93,55,…]`). `thumb`/`Option` → `null` (0xf6).
The field-name string blob lives at `0x1018ba..0x101975` (`thread pinned at_ms sig bump threads
removals pins nonce replies created_ms title preview thumb removed horizon RetentionHorizon Open
OldestRetained`).

## 3. `validate_state` — rules (all return `Ok(ValidateResult::Invalid)`, never a `ContractError`)

`validate_state` (export 503 → `inner_validate_state` func 208) deserializes the state and calls the
contract impl **func 149**; per-entry checks are in **func 134**. Every failure is
`Ok(Invalid)` — the exact strings below are constructed in the wasm but only used internally /
for `update_state` paths. Error-string addresses and referencing functions:

| rule (string in wasm) | string addr | func |
|---|---|---|
| `threads not canonically ordered` | 0x101840 | 149 |
| `duplicate thread entry` | 0x10185f | 149 |
| `board over thread cap` | 0x101875 | 149 |
| `preview too long` / `title too long` / `bump above ceiling` | 0x10188a / 0x10189a / 0x1018a8 | **134** |
| `removals not canonically ordered` / `duplicate removal` / `board over removal cap` | 0x1017f9 / 0x101819 / 0x10182a | 149 |
| `pins not canonically ordered` / `duplicate pin` / `board over pin cap` | 0x1017be / 0x1017da / 0x1017e7 | 149 |
| `thread present despite its removal` | 0x10179c | 149 |
| `board would exceed its byte cap` | 0x10169d | 103 (+409600 const in 149) |
| `calliope-board-pin-v1` / `calliope-board-remove-v1` | 0x10194c / 0x101961 | 103 |

Verified rules (probe → `Ok(Valid|Invalid)`, see `tests/run.sh`):

1. `threads` strictly ascending by `(bump, thread-bytes)`; equal bumps ordered by thread bytes
   (ascending thread = valid). Any inversion → Invalid. Duplicate `thread` id → Invalid.
2. `title` ≤ **120 bytes** UTF-8 (`['é']*60` = 120 B valid, 61 → invalid), `preview` ≤ **300 bytes**,
   `bump` ≤ **2^40** (`2^40` valid, `2^40+1` invalid).
3. `removals` sorted ascending by `(bump, thread)`; no two removals for the same `thread`
   (different bumps still Invalid → dedupe key is `thread`); cap **150**.
4. `pins` sorted ascending by `thread`; unique `thread`; cap **150**. A pin may reference a thread
   that is *not* in `threads` (a state with only pins is Valid).
5. `removals ∩ threads = ∅` (a present thread may not have a tombstone).
6. caps **150 threads / 150 removals / 150 pins** (150 Valid, 151 Invalid — all three).
7. encoded state ≤ **409 600 B** (400 KiB; `i32.const 409600` in func 149).
8. **Signatures are NOT verified by `validate_state`** — a state carrying 64 zero-byte removal and
   pin signatures validates. Same on-node: a fresh-instance PUT with a zero-sig removal succeeded.

## 4. Delta schema and `update_state` merge semantics

Export 502 → `inner_update_state` (func 204) → contract impl **func 103**.
`UpdateData` is a `Vec` (the host passes one element); the client sends `UpdateData::Delta`.
Delta CBOR:

```text
BoardDelta { threads: Vec<ThreadEntry>, removals: Vec<Removal>, pins: Vec<Pin> }
```
`threads` is **required**; missing it →
`Err(de/serialization error: delta: Semantic(None, "missing field \`threads\`"))`.
`removals`/`pins` are `#[serde(default)]` (a delta with only `threads` was accepted).
**`UpdateData::State` is not a replacement**: a full-state update is merged exactly like a delta
(observed both here and on-node).

Merge algorithm (all cases probed; `state` is the current state, `delta` the incoming one):

```
threads: for each incoming entry e that passes the per-entry filter (bump ≤ 2^40,
         title ≤ 120 B, preview ≤ 300 B; failing entries are dropped, no error):
           match existing entry x with x.thread == e.thread:
             none  -> push e
             some  -> x.replies = max(x.replies, e.replies)
                      if e.bump > x.bump { x.bump=e.bump; x.title=e.title;
                                           x.preview=e.preview; x.thumb=e.thumb;
                                           x.created_ms=e.created_ms; x.nonce=e.nonce* }
                      (a lower/equal bump keeps the old meta; replies still maxed)
removals: for each incoming r with a VALID signature (see §5):
             if no existing removal with the same thread -> push r
             (re-applying, a higher bump, or a lower bump all leave the stored one untouched)
          then for each removal in the result: drop every thread with that id AND every pin with
          that id (a tombstone also clears the pin; a removed thread is never re-added by a later
          `threads` delta — the tombstone wins)
pins:     for each incoming p with a VALID signature:
             only if a thread entry with that id exists in the *resulting* threads;
             upsert by thread id (whole Pin replaced, even with an older at_ms)
          pins are NOT restricted to `pinned:true`: `pinned:false` is stored as its own entry
          (it un-pins in the UI sense; both true and false entries appear in the summary map, see §6)
sort:     threads/removals by (bump, thread-asc), pins by thread-asc
caps:     truncate to the LAST 150 elements (i.e. keep the highest bumps / highest thread ids);
          proved: 150-thread state + a new lowest-bump thread -> new thread kept, lowest bump dropped
output:   a FULL re-serialized BoardState (UpdateModification::valid), never a delta; even an
          empty delta returns the canonical state, so re-application is idempotent
```
Note ordering: signature verification uses the params owner key and instance-bound message; an
invalid/forged signature makes the item a **silent no-op** (`update_state` returns Ok, state
unchanged) — the update is never rejected for a bad signature, an over-limit title, an over-limit
bump, duplicate ids, or non-canonical input ordering.

The only errors ever produced by `update_state` are CBOR-level:
`ContractError::Deser("delta: Semantic(None, \"…\")")` (malformed/non-CBOR delta, missing `threads`)
and the byte-cap string above on the final encode (§3.7; path not exercised — marked uncertain).

## 5. Signatures (func 103, ed25519-dalek over blake3)

```
h = blake3(params)                       // 32 B
remove_msg = "calliope-board-remove-v1" ‖ h ‖ thread[32] ‖ bump_be8   ‖ at_ms_be8
pin_msg    = "calliope-board-pin-v1"    ‖ h ‖ thread[32] ‖ pinned(1B: 01/00) ‖ at_ms_be8
sig = ed25519_sign(admin_secret, msg)    // 64 B, admin_pub = params[1..33]
```
Verified with our own key: valid sig → applied; same sig under a *different* params (different slug)
→ dropped; sig by another key → dropped; pin for an unknown thread → dropped until the thread entry
is merged in; removal for an unknown thread → accepted (tombstone); removal with a valid sig
deletes the thread entry and its pin.

## 6. `summarize_state` / `get_state_delta`

Export 501 returns a bincode `Result<StateSummary>`; the payload is CBOR:

```text
Summary { threads: map<[u8;32], u64 /*bump*/>, removed: Vec<[u8;32]>,
          pins: map<[u8;32], u64 /*at_ms*/>, horizon: RetentionHorizon }
RetentionHorizon = "Open" | "OldestRetained"      // unit variants, serde string form
```
Observed for the real general board: 43 entries in `threads`, 4 `removed`, 1 `pins`,
`horizon = "Open"` (empty board → `{threads:{},removed:[],pins:{},horizon:"Open"}`).
Maps are key-sorted (BTreeMap-like). We never observed `OldestRetained`; the variant exists only in
the serde impls (funcs 198/231) — **uncertain when it is emitted** (likely a retention/GC mode of a
newer writer; the current wasm always writes `Open`).

`get_state_delta` (export 500) takes `(params, state, summary)` and returns a CBOR `BoardDelta`:
`threads` = entries of `state` whose id is **not a key** of `summary.threads` (bump values in the
summary are ignored — editing one bump in the summary did not re-send that entry), `removals` =
removals whose thread id is not in `summary.removed`, `pins` = pins whose id is not in
`summary.pins`. With the matching summary the delta is `{threads:[],removals:[],pins:[]}` (26 B);
with an empty summary it is the whole board (43/4/1).

## 7. Test matrix (evidence)

`analysis/board/tests/run.sh` (no node needed) and `analysis/board/tests/probe.py`,
`sigprobe.py` (openssl ed25519 + b3sum). Selected raw results:

```
real board_general.state        -> Ok(Valid)
empty / 150 threads / 2 sorted  -> Ok(Valid)
unsorted, dup thread, 151       -> Ok(Invalid)
title 120 -> Valid ; 121/122    -> Invalid   preview 300 -> Valid ; 301 -> Invalid
bump 2^40 -> Valid ; 2^40+1     -> Invalid
removal of present thread       -> Invalid   removals unsorted / dup -> Invalid
pins unsorted / dup             -> Invalid   pins only (no threads)  -> Valid
zero-signature state            -> Ok(Valid) (no sig check in validate_state)
update delta add thread         -> Ok(new_state, 1 thread)
update delta title>120/bump>2^40-> Ok, entry filtered (state unchanged)
update delta removal bad sig    -> Ok, no-op
update valid removal, absent    -> Ok, tombstone stored
update valid removal, present   -> Ok, thread + pin dropped, tombstone stored
update valid pin, absent thread -> Ok, no-op ; pin after entry exists -> stored
update pin true -> false        -> Ok, pin entry replaced (pinned:false)
update 150 threads + 1 new      -> Ok, 150 entries, lowest bump dropped
get_state_delta(empty summary)  -> full delta ; (own summary) -> empty delta
summarize(empty)                -> {threads:{},removed:[],pins:{},horizon:"Open"}
```

## 8. Uncertainties

* `OldestRetained` is never produced by this build; its trigger is unknown.
* Exact byte-cap behaviour on `update_state` (trim vs error) not exercised — only the validate-side
  400 KiB reject was confirmed; the constant is 409600.
* Whether `nonce` is replaced on a bump (JS `Ut` does not copy it) — merged meta replacement of
  `nonce` is inferred from the store order, marked uncertain in `src/lib.rs`.
* Whether `Vec<u8>`/`[u8;N]` decode accepts CBOR `bstr` (lead reports yes for some fields); our
  canonical encoding uses integer arrays.
* Removal/pin processing order inside one delta (we model removals before pins); a delta carrying
  both for the same thread was not probed.
