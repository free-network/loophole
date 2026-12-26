# DISCOVERY — calliope thread (≤20 lines)

- wasm `calliope_thread.wasm` 287497 B, hash `27581540…`, stdlib 0.8.5, no names.
- state = CBOR `{posts[], removals[]}`; post = `{seq,nonce8,kind,name,trip,body,image,created_ms}`; image = `{thumb32,full32,width u16,height u16,bytes u32}` — **no `chunked`**.
- removal = `{post:bstr16, seq, at_ms, sig:bstr64}`.
- post id = `blake3(lean BE encoding of post)[0..16]` (`func4`): seq u64BE ‖ nonce8 ‖ kind u8 ‖ name len u32BE+bytes ‖ trip 0x00|0x01+9B ‖ body len u32BE+bytes ‖ image 0x00|0x01+thumb32+full32+width2BE+height2BE+bytes4BE ‖ created_ms u64BE.
- order: posts strictly ascending `(seq, post_id)`; removals strictly ascending `(seq, post_id)` (not CBOR bytes).
- validate_state strings/order: raw len>409600 invalid; >300 posts "thread over post cap"; per-post body>2000 "post body too long", name>32 "post name too long", kind≠1 "unknown post kind", empty body+no image "post must have a body or an image"; gap>256 "sequence gap too large"; seq>2^32 "sequence number above ceiling"; order "posts not canonically ordered"; dup id "duplicate post id"; >300 removals "thread over removal cap"; dup removal "duplicate removal"; order "removals not canonically ordered"; post∧removal "post present despite its removal".
- validate returns `ValidateResult::Invalid` (generic node error); the strings surface via ContractError from update/summary/delta paths.
- update_state: per UpdateData element merge → sort → keep newest 300 posts/300 removals → validate → re-encode; encoded len>400 KiB ⇒ "thread would exceed its byte cap".
- delta merge: posts union by id (skip already present → idempotent; skip entries failing post rules; skip seq > min(max_seq+256,2^32)); removals verified then unioned, duplicates/bad sigs silently dropped (no error).
- removal sig: ed25519 over `blake3("calliope-remove-v1" ‖ blake3(params) ‖ id16 ‖ seq_be8 ‖ at_ms_be8)`; only when params.len≥33 && params[0]==1, else all delta removals dropped.
- summary = CBOR `{post_ids:[id16…], removed:[id16…], horizon:"Open"|{"OldestRetained":n}}` (3 keys only; live node confirms "Open").
- get_state_delta = posts whose id ∉ post_ids plus removals whose post ∉ removed.
- reconstruction: `reconstructed/calliope-thread/` (serde+ciborium+blake3+ed25519-dalek); tools `analysis/thread/tests/{wa.py,verify_ids.py,run.sh}`.
- uncertainties: trip CBOR form (in-memory `[u8;9]`); `OldestRetained` trigger; whether a valid-sig removal of a present post deletes/rejects (no owner key to probe); verifying key = params[1..33]; summary id ordering.
- live probes (own node 7514, fresh params, instance JAmmX3uF…cjV9): PUT real 15-post state accepted; duplicate delta accepted & state unchanged (idempotent); empty-body post delta accepted (entry silently skipped); seq-16 post appended and state re-sorted; invalid-sig removal accepted with 0 removals (silently dropped); malformed delta → "de/serialization error: delta: Semantic(None, …)".
- live summary bytes: `a3 68"post_ids" 8f… 67"removed" 80 67"horizon" 64"Open"` → exactly {post_ids, removed, horizon:"Open"}.
