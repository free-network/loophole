# Calliope **thread** contract — reverse-engineering report

Target: `target-contract/site/contracts/calliope_thread.wasm` (287497 B;
blake3 code hash `27581540…`; rustc `e408947b…`; **freenet-stdlib 0.8.5**,
ciborium 0.2.2, blake3 1.8.5, ed25519-dalek 2.2.0, curve25519-dalek 4.1.3;
**no name section**). Exports 379–382 (`get_state_delta`, `summarize_state`,
`update_state`, `validate_state`) → wasm_interface glue `func153/154/147/151` →
contract logic `func123/126/81/120`. Per-post rule function `func111`; post-id
encoder `func4`; comparators `func225`/`func230`; removal-signature verifier
`func419`.

Authoritative client: `target-contract/site/app.pretty.js` (`ct`, `sn`, `co`,
`su`, `on`, `Gs`, `zd`, `ph`, `$2`, `ru`, `eu`, `G2`, `hg`).

Tooling written for this report: `tests/wa.py` (data-segment / disassembly /
call-graph / string‑to‑function mapper) and `tests/verify_ids.py`
(post-id cross-check on real states).

---

## 1. Parameters

Thread params are opaque to this contract **except** for two things:

* `update_state` only verifies removal signatures when
  `params.len() >= 33 && params[0] == 1` (wasm compares the length to 33 and
  byte 0 to 1 before the ed25519 branch; otherwise every delta removal is
  silently dropped, not an error).
* `blake3(params)` is the per-instance domain separator in the removal
  signature. Nothing else in the contract reads params; `validate_state`
  ignores them entirely.

Derivation (from the client): `0x01 ‖ owner(32) ‖ nonce(16) ‖ utf8(tag)` where
tag is `"@chat"` for rooms threads / the board slug otherwise
(`thread_params.bin` is 54 bytes for the rooms thread). Instance id =
`blake3(code_hash ‖ params)`.

---

## 2. State schema (CBOR map, ciborium)

Interned field names in the data section, in declaration order:
`seq nonce kind name trip body image created_ms` (posts) —
`post at_ms sig` + `seq` (removals) — `thumb full width height bytes` (image) —
`posts removals` (state/delta) — `post_ids removed horizon`
+ `Retention Horizon Open OldestRetained` (summary).

```
ThreadState = {
  "posts": [
    { "seq": u64, "nonce": bstr(8), "kind": u8, "name": tstr,
      "trip": null | tstr(9), "body": tstr,
      "image": null | { "thumb": bstr(32), "full": bstr(32),
                        "width": u16, "height": u16, "bytes": u32 },
      "created_ms": u64 } ],
  "removals": [
    { "post": bstr(16), "seq": u64, "at_ms": u64, "sig": bstr(64) } ]
}
```

* **No `chunked` field** (the image struct interns exactly five names; `func4`
  encodes exactly thumb/full/width/height/bytes). The earlier `chunked?` guess
  is wrong for this wasm.
* Posts and removals are sorted arrays (see §4); the contract re-sorts and
  re-encodes on every update, so the canonical CBOR form is produced by the
  contract, not accepted verbatim.
* `kind` is `1` — the only accepted value (JS `lg = 1`).
* `trip` is an optional **fixed 9-byte** value (`func4` appends `0x01` then
  exactly 9 bytes, `Option` tag at post+124; JS `Vd = 9`). All real states have
  `trip: null`. *Uncertainty:* the CBOR form of a non-null trip is a 9-byte
  tstr per the client; the in-memory slot is `[u8;9]`.

Real state sizes seen: `thread_3rS9sW.state` 2243 B (15 posts, 0 removals),
`thread_general1.state` 277 B (1 post), `thread_D63Jhz.state` 2682 B
(13 posts), `thread_EEUNNH.state` 2965 B.

---

## 3. Post id and canonical post bytes (`func4`)

`post_id = blake3(canonical_post_bytes)[0..16]`, where
`canonical_post_bytes` is a **lean custom encoding, not CBOR**, with all
integers big-endian:

| field | bytes |
|---|---|
| seq | u64 BE |
| nonce | 8 raw |
| kind | 1 byte |
| name | u32 BE length ‖ UTF-8 |
| trip | `0x00`, or `0x01 ‖ 9 bytes` |
| body | u32 BE length ‖ UTF-8 |
| image | `0x00`, or `0x01 ‖ thumb32 ‖ full32 ‖ width u16 BE ‖ height u16 BE ‖ bytes u32 BE` |
| created_ms | u64 BE |

Evidence: `func111` reads body len at post+120 (>2000 check), name len at
post+108 (>32), kind at post+134, image option tag at post+24, body ptr at
post+116; `func4` appends exactly the sequence above (byte-swapped u64 for
seq/created_ms, u32 BE for lengths/bytes, 0x01/0x00 tags at data addresses
`0x101a1a`/`0x101695`), finalizes blake3, then copies 16 digest bytes with a
`copy_from_slice` assert (`assertion failed: src.len() == dst.len()` at
`0x101a1c`). The JS `ct()` produces byte-identical input and returns
`dt(...).slice(0,16)`.

Cross-check (`tests/verify_ids.py` on the real rooms thread): posts seq 5
(duplicate seq pair) have computed ids `7f340f0f…` and `8ee1c39c…`, i.e.
ascending in the stored order — consistent with id as the tie-break key
(§4). Full id equality is indirectly confirmed by the node accepting the real
state (ids are only compared internally, so order is the observable).

---

## 4. Canonical ordering (comparators `func225` / `func230`)

* **Posts: strictly ascending by `(seq, post_id16)`.**
* **Removals: strictly ascending by `(seq, post_id16)`.**

The wrapper built by `func6` stores `{id16, seq:u64}`; `func225` compares the
u64 at +16 first, then `func230`/`func752` compares the 16 id bytes. This is
*not* "CBOR bytes order" — an earlier guess. It matches the JS exactly:
`hg(a,b)` compares `seq` then `qn(ct(a), ct(b))`; `G2` compares `seq` then
`t.post`.

`func121` (= "not strictly less") is used as `if (!not_less(prev,cur)) continue;
else error`, i.e. an adjacent pair that is equal or descending fails with
`posts not canonically ordered` / `removals not canonically ordered`.

Duplicate detection is separate and set-based:
`dup post id` = two posts with the same 16-byte id (`BTreeSet::insert`
returning false); `duplicate removal` = two removals with the same `post`
id (keyed on the 16 id bytes only, not on seq).

---

## 5. Validation rules (`validate_state`, `func120`)

Order of checks as compiled (each branch target is one of the 14 rule strings;
all confirmed by exact (ptr,len) pairs into the data section):

| # | check | error string |
|---|---|---|
| 0 | raw state length > 409600 (400 KiB) | (no string; `ValidateResult::Invalid`) |
| 1 | posts.len() > 300 | `thread over post cap` |
| 2 | per post: body bytes > 2000 | `post body too long` |
| 3 | per post: name bytes > 32 | `post name too long` |
| 4 | per post: kind != 1 | `unknown post kind` |
| 5 | per post: body empty **and** image none | `post must have a body or an image` |
| 6 | consecutive `seq` gap > 256 (no constraint on the first seq) | `sequence gap too large` |
| 7 | max seq > 2^32 (2^32 itself allowed) | `sequence number above ceiling` |
| 8 | posts not strictly ascending by (seq,id) | `posts not canonically ordered` |
| 9 | duplicate post id | `duplicate post id` |
| 10 | removals.len() > 300 | `thread over removal cap` |
| 11 | duplicate removal (same post id) | `duplicate removal` |
| 12 | removals not strictly ascending by (seq,id) | `removals not canonically ordered` |
| 13 | a post id present in removals | `post present despite its removal` |

`func111` is the per-post checker (called from both `validate_state` and
`update_state`): body → name → kind → "body or image". The strings are
built in `validate_state`, but the exported result is `ValidateResult::Invalid`
(the node reports a generic invalid-state error). They *do* surface verbatim
through `ContractError` in the update/summary/delta paths.

Note the exact immediates: `2000`, `32`, `1`, `300`, `300`, `256`,
`4294967296`, `409600`, all present as `i32.const`/`i64.const` in `func120`.

---

## 6. `update_state` (`func81`) — delta merge semantics

Decode state (CBOR). Compute `ceiling = min(max_post_seq + 256, 2^32)`
(saturating add, then clamp). Then for each `UpdateData` in the bincode vec
(variant 0=State, 1=Delta, 2=StateAndDelta, 3–5=Related*; the contract has a
branch for each and ignores `related_to`):

* **State(s)**: decode `s` as a thread state; sort posts and removals; use it
  as the working contents. No ed25519 removal verification in this branch
  (`calliope-remove-v1` is referenced only from the delta branch).
* **Delta(d)**: decode `d` as `{posts?, removals?}`.
  * posts: union by id against the current posts (`BTreeSet` of ids); entries
    failing `validate_post` are skipped; entries already present are skipped
    (idempotency); entries with `seq > ceiling` are filtered out.
  * removals: verified first — if `params.len() < 33` or `params[0] != 1`, or
    the 64-byte ed25519 signature does not verify, the removal is **silently
    dropped** (no error, update continues). Dedupe key = the 16-byte post id.
* **StateAndDelta / RelatedStateAndDelta**: state branch then delta branch.

After each update element: sort posts/removals; truncate to the **newest** 300
posts and 300 removals (`drain(0..len-300)`); run the full §5 validation
(errors surface as `ContractError::Other(<rule string>)`); re-encode CBOR; if
the encoded state exceeds 409600 bytes → `thread would exceed its byte cap`.
Finally returns `UpdateModification::valid(encoded_state)`.

Idempotency: re-applying the same delta is a no-op (id set membership), which
matches the JS `sn()` (dedupe by `C(ct(post))`, then sort, then keep last 300,
then `seq <= min(max+256, 2^32)`).

**Deletion semantics (uncertain):** posts are never removed by a removal in
this path (the merged post list is built before removals are applied and there
is no second filter). Since the final validation rejects "post present despite
its removal", a delta whose removal targets a still-present post can only
succeed if the update also supplies a state without that post (or the update is
rejected with `post present despite its removal`). This is flagged UNCERTAIN
because a valid-signature probe was not run (it needs the params owner key).

### Removal signature

```
sig = ed25519_sign( blake3( b"calliope-remove-v1" ‖ blake3(params)
                            ‖ post_id(16) ‖ seq_be8 ‖ at_ms_be8 ) )
```
Evidence: buffer pre-sized to 82 = 18+32+16+8+8 (`func115` with 82), append
`"calliope-remove-v1"` (18 bytes at 0x101a2c), `func810` = blake3(params),
append id16, append byte-swapped seq u64, append byte-swapped at_ms u64,
`func419` = ed25519 verify; sig length asserted 64. Identical to JS
`ph({postId,seq,params,atMs})` = `as.sign(hr(iS, dt(e), n, hi(t), hi(r)), key)`.
The verifying key is params[1..33] (the board/thread owner key) — the wasm's
verify call takes only signature+digest, so this is inferred from the params
layout and the client's single-key model (marked UNCERTAIN).

---

## 7. `summarize_state` (`func126`) and `get_state_delta` (`func123`)

Summary = CBOR map with exactly 3 keys, in this order (encoder
`func165` map(3), then `func180("post_ids")`, `func180("removed")`,
`func167("horizon")`):

```
{ "post_ids": [bstr16…],   // ids of all posts, in state order
  "removed":  [bstr16…],   // post ids of all removals, in state order
  "horizon":  "Open" }     // or {"OldestRetained": n}
```

Confirmed against a live node (lead's probe): a real thread's summary is
`{post_ids:[…], removed:[…], horizon:"Open"}`. `Retention` is an enum with a
unit variant `Open` and a payload variant `OldestRetained` (strings
`Retention`, `Horizon`, `Open`, `OldestRetained`; `func181` writes `"Open"` for
tag != 1 and the tagged `OldestRetained` for tag == 1). *Uncertain:* the trigger
for `OldestRetained` — most plausibly post-cap pruning (oldest seq retained);
never observed.

`get_state_delta`: decodes the state and the summary, then emits
`{posts: [p | post_id(p) ∉ summary.post_ids], removals: [r | r.post ∉ summary.removed]}`
(`func123` builds two filtered iterators via `func79`/`func75`, validates, and
CBOR-encodes a `{posts, removals}` delta). The client's `Xd()` performs the same
membership test on `summary.post_ids`.

Error formatting: encode/decode failures are `ContractError::Other("encode: …")`
/ `Deserialize("delta: …")` (string table has `state: `, `encode: `, `delta: `).

---

## 8. Limits summary

| limit | value | where |
|---|---|---|
| posts/thread | 300 | validate + update truncation (keep newest) |
| removals/thread | 300 | validate + update truncation |
| post body | 2000 bytes UTF-8 | `func111` |
| post name | 32 bytes UTF-8 | `func111` |
| post kind | 1 only | `func111` |
| seq ceiling | 2^32 (reject `> 2^32`) | validate |
| seq gap | 256 between consecutive posts | validate |
| delta seq window | `seq ≤ min(max+256, 2^32)` | update filter |
| state size | 400 KiB (409600 B), coded + raw | validate + update |
| trip width | 9 bytes | `func4`, JS `Vd=9` |
| removal sig | 64 bytes ed25519 | `func81` |

---

## 9. Evidence index (wasm offsets / function ids)

| item | location |
|---|---|
| exports | func379–382; glue func147/151/153/154 |
| validate_state | func120 (rule strings at 0x101844…0x10190d) |
| per-post validation | func111 (0x1019c4, 0x1019e5, 0x1019f6, 0x101a08) |
| update_state | func81 ("thread would exceed its byte cap" 0x101714; "calliope-remove-v1" 0x101a2c) |
| summarize_state | func126; summary encoder func127/func165/func167/func180/func181 |
| get_state_delta | func123 |
| post id encoder | func4 (blake3 + 16-byte copy) |
| comparators | func6, func225, func230, func121, func122 |
| removal sig | func891(copy assert), func753(append), func810(blake3), func419(ed25519 verify) |
| decode helpers | func82 (state CBOR), func124 (summary CBOR), func105 (String from &str) |

---

## 10. Test matrix (probes)

`tests/run.sh` automates these against a private node (ws 7514 / net 31342),
fresh params = real threads params with a random nonce (new instance id).

| # | probe | expectation | status |
|---|---|---|---|
| P0 | PUT real `thread_3rS9sW.state` under fresh params | accepted, state served canonical | ready (script) |
| P1 | GET state after P0 | byte-identical to canonical re-encode | ready |
| P2 | DELTA duplicate post (same bytes) | accepted, no change (idempotent) | ready |
| P3 | DELTA out-of-order posts | accepted after sort, state sorted | ready |
| P4 | DELTA seq gap 257 | filtered by ceiling / rule error | ready |
| P5 | DELTA seq 2^32+1 | filtered ("above ceiling") | ready |
| P6 | DELTA invalid removal sig | silently dropped (state unchanged, success) | ready |
| P7 | DELTA removal of nonexistent post with bad sig | dropped (no effect) | ready |
| P8 | DELTA post with empty body and no image | silently skipped (validate_post), success | ready |
| P9 | DELTA post kind 2 | silently skipped, success | ready |
| P10 | DELTA post body 2001 B | silently skipped, success | ready |
| P11 | PUT state with 301 posts | rejected by validate (generic invalid) | ready |
| P12 | PUT state 400 KiB+ | rejected ("thread would exceed its byte cap" / invalid) | ready |
| P13 | re-apply P2 delta twice | same state hash | ready |

### Live probe results (private node 7514, fresh params, instance `JAmmX3uF…cjV9`)

| # | probe | observed |
|---|---|---|
| P0 | PUT real `thread_3rS9sW.state` (15 posts) on fresh instance | **accepted** (`Contract published successfully`) — proves the post-id/order rules admit real data |
| P2 | DELTA = duplicate of post seq 1 | **accepted**, state unchanged (summary `post_ids` still 15 entries) — idempotent dedupe by post id |
| P5 | DELTA = empty-body/new post seq 16 then seq 16 body "ok body" | **accepted**, `post must have a body…` entry silently skipped; valid one appended and state sorted (`seqs …14,16`) |
| P6 | DELTA = removal of post id `2585e022…` seq 1, sig = 64 zero bytes | **accepted**, `removals` stays 0 — invalid signature silently dropped, no error |
| — | malformed delta bytes | `de/serialization error: delta: Io(Error { kind: UnexpectedEof … })`; wrong CBOR types → `delta: Semantic(None, "invalid type: string, expected array")` — live confirmation of the `delta: ` prefix |

Also, the update response carries the real summary bytes:
`a3 68 "post_ids" 8f … 67 "removed" 80 67 "horizon" 64 "Open"` — a CBOR map
with exactly the three keys in the order `post_ids, removed, horizon` and
`horizon = "Open"`, confirming §7.

Consistent with lead's probes on the shared node: invalid deltas are
filtered/sorted and accepted as no-ops; PUT against an existing instance is
treated as an update/merge by the node, so fresh params are required to
exercise `validate_state`.

Uncertainties (all flagged in code): `trip` CBOR form; `OldestRetained`
trigger; whether a valid-signature removal deletes/rejects a present post;
verifying key = params[1..33]; summary `post_ids` ordering (state order).
