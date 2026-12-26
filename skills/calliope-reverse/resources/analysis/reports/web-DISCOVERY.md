# DISCOVERY — web-container contract (DPZS3nmaS8XRqLufy3cq4t2DWkfG8k22gi8jcbykRzAH)

* wasm `web_container_contract.wasm`: `freenet_website_contract`, stdlib 0.4.0, 351 fns, full `name` section.
  Project fns: f40 `validate_state`, f37 `update_state`, f38 **`parse_version`** (new), f49 `summarize_state`, f48 `get_state_delta`; exports f54-57.
* State = `[u64BE meta_len][CBOR meta][u64BE web_len][web]`; meta = `{"version": u32, "signature": ed25519 Signature}`
  (serde = CBOR array of 64 ints; `bstr(64)` also accepted). Live: version 1792255472, web 209060 B XZ-tar.
* Limits: meta ≤ **1024**, web ≤ **104857600** (100 MiB). Same as river. `version==0` ⇒ `InvalidState`.
* Signature: `verify_strict(version.to_be_bytes() ‖ web)` against params (raw 32-byte ed25519 key).
  Proven: live state verifies, msg = 209064 B (`tests/mktool verify`). No domain string, no `blake3(params)`.
* `validate_state`: params len 32 → key parse → meta framing → version!=0 → web framing → signature. Exact strings recovered
  ("Parameters must be 32 bytes", "Metadata size {} exceeds maximum allowed size of {} bytes", "Signature verification failed: {}"…).
* `parse_version` = meta-only parser shared by update/summarize/delta ⇒ 1 KiB cap now applies there too (river lacked it).
* `update_state`: only `UpdateData::State`; current = 0 if empty; requires `new_version > current`; **no crypto, no web check**;
  reason string "New state version {} must be higher than current version {}". Host re-runs validate_state on the result.
* `summarize_state` = CBOR(version). `get_state_delta` = full state if `current > summary_u64` else empty (`deserialize_u64`, river used u32).
* Node serves the site by XZ-decompressing `web` and untarring it (`freenet-core/crates/core/src/server/app_packaging.rs`, same caps).
* Live tests (own node ws 7512): T1 real state accepted (id DPZS…), T2/T5 bad sig → "Signature verification failed: signature error",
  T3 31-byte params rejected, T4 version 0 → "trying to read an invalid state", U1/U2 equal/lower version rejected, U3 higher accepted,
  U4 higher-but-wrong-key rejected (host revalidates), M4 meta 1026 cap, M6 web 104857601 cap, M7 update ignores web framing.
* Reconstruction (stdlib 0.8.5, compiles): `reconstructed/web-container/`. Full detail: `analysis/web/REPORT.md`.
