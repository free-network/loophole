# Freenet web-container contract — reverse engineering report

Target: wasm `target-contract/web_container_contract.wasm` (219525 B, blake3
`7EBvjNgTAteeJBKE3TRHq9vSiDPi8Ex7aKWZfhwtf13r`), live instance
`DPZS3nmaS8XRqLufy3cq4t2DWkfG8k22gi8jcbykRzAH`, params
`ba30a13e9e726f313d4f43e9a55dc53845bd9a9247eaa9695bd89089da22bebeb` (32 B ed25519
verifying key), state `target-contract/state.bin` (209220 B).

Reconstruction: `reconstructed/web-container/` (compiles against freenet-stdlib
0.8.5 — `cargo build --offline` OK). Test vectors + scripts: `analysis/web/tests/`.

## 1. Architecture / identity

* Rust `cdylib` contract built with **freenet-stdlib 0.4.0**
  (`/home/ian/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/freenet-stdlib-0.4.0/src/contract_interface/wasm_interface.rs`
  is in the data section), crate `freenet_website_contract`, module name
  `freenet_website_contract.wasm`, struct `WebsiteContainerContract`.
* Dependency fingerprints in the data section: `ciborium-0.2.2`, `ciborium-ll-0.2.2`,
  `curve25519-dalek-4.1.3`, `serde_with-3.18.0` (transitive), `serde_core`,
  `bincode` (host ABI only), `dlmalloc-0.2.11`, rustc `254b5960`.
* Module has **351 functions, 1 import** (`freenet_contract_io.__frnt__fill_buffer`),
  and a full `"name"` custom section, so all project symbols are readable:
  * `func[37]` `_ZN135_$LT$freenet_website_contract..WebsiteContainerContract$u20$as$u20$freenet_stdlib..contract_interface..trait_def..ContractInterface$GT$12update_state17h2a7d05caddc2fbcbE` (990 B)
  * `func[38]` `_ZN24freenet_website_contract13parse_version17h28ea8e066609cc4aE` (1407 B) ← **new helper, not in `river`**
  * `func[40]` `...$GT$14validate_state17h5779577397dc7daaE` (2938 B)
  * `func[48]` `...$GT$15get_state_delta17ha256f2e6c533122fE` (965 B)
  * `func[49]` `...$GT$15summarize_state17h0959f6bab80b79ecE` (662 B)
  * `func[54..57]` exported trampolines `get_state_delta`, `summarize_state`,
    `update_state`, `validate_state` (calling stdlib `inner_*`, funcs 19/23/24/25).
* Everything else in the module is monomorphised dependency code (serde/ciborium
  de, ed25519/curve25519, byteorder, bincode, alloc/fmt).
* Callee sets (from `wasm-objdump -d`) are the strongest structural evidence:
  * `validate_state` → `CompressedEdwardsY::decompress`, `ciborium deserialize_map`,
    `ReadBytesExt::read_u64`, `u8::from_elem`, `<[u8]>::to_vec`, `Vec::spec_extend`,
    `VerifyingKey::verify_strict`, `alloc::fmt::format`.
  * `parse_version` → `ciborium deserialize_map`, `format` only (no web access).
  * `update_state` → `parse_version` ×2 + `format` + drops. **No** `verify_strict`,
    **no** serializer ⇒ update never checks signatures or the web section.
  * `summarize_state` → `parse_version` + `ciborium_ll::hdr::Header/Title` byte
    emission (version encoded directly, no generic serializer call).
  * `get_state_delta` → `parse_version` + `ciborium deserialize_u64`.

## 2. State format

```
[u64 BE metadata_len][metadata: CBOR][u64 BE web_len][web bytes]
```

* `metadata_len` must be ≤ **1024** (`i64.const 1024` compare in f38/f40).
* `metadata` = CBOR map `{"version": u32, "signature": 64×u8}`; field names appear
  concatenated in rodata at `0x1005d5`: `"versionsignature"`.
  Decoded live metadata (`target-contract/meta.bin`, 144 B):
  `a2 67 "version" 1a 6ad3a5f0 69 "signature" 98 40 18 1b 18 d8 …` →
  `{"version": 1792255472, "signature": [27, 216, 28, ……64 ints]}`.
  The signature is `ed25519_dalek::Signature`; ed25519 2.x `src/serde.rs`
  serialises it as a **tuple of 64 u8** (⇒ CBOR array `0x98 0x40`) and
  deserialises with `deserialize_tuple(64, …)` (expecting-string
  `"bytestring of length 64"` is in the wasm at `0x2b0b9`, next to
  `"signature error"`). ciborium also feeds a CBOR `bstr(64)` into that
  `visit_seq`, so both encodings are accepted (live test M1).
* `web_len` must be ≤ **104857600** (100 MiB, `i64.const 104857600`).
* `web` = **XZ-compressed tar** of the site (`index.html` at archive root). The
  contract treats it as an opaque blob; the node's HTTP layer decompresses it:
  `freenet-core/crates/core/src/server/app_packaging.rs` `WebApp::pack/unpack`
  uses the identical framing and the identical `MAX_METADATA_SIZE = 1024`,
  `MAX_WEB_SIZE = 1024*1024*100` caps, then `XzDecoder` + `tar::Archive`.
  Live site payload: `state.bin[8+144+8..]` = `web.xz` (209060 B) → tar with
  `index.html`, `app.js`, `version.json`, `contracts/*.wasm`.
* `version` = a u32 used purely as a monotonic counter; the live value
  1792255472 looks like a unix timestamp (2026-10-17).

## 3. Signature message

`message = version.to_be_bytes() [4 B] ‖ web_bytes`, then
`VerifyingKey::verify_strict(&message, &signature)`.

Evidence: in `validate_state`, after reading `web`, the code executes
`u32::to_be_bytes` (byteswap: `(k<<24 | (k&65280)<<8) | ((k>>8&65280) | k>>24)`),
`<[u8]>::to_vec`, then `Vec::spec_extend` over the web slice, then
`verify_strict` with the 64 signature bytes copied to a stack slot.
Verified on the live state with `analysis/web/tests/mktool verify`:

```
version=1792255472 web_len=209060 msg_len=209064
SIGNATURE OK (message = version_be4 || web)
```

Note `params` first 32 bytes are the raw verifying key; `blake3(params)` is *not*
mixed into the message (unlike the Calliope board/thread contracts, which sign
`blake3(domain ‖ blake3(params) ‖ fields)`).

## 4. Function semantics

### `validate_state` (f40)
1. `parameters.len() != 32` → `Other("Parameters must be 32 bytes")` (27-char literal, `0x1a`-len static at vaddr 0x100cc0).
2. `VerifyingKey::from_bytes` fail → `Other("Invalid public key: {e}")`.
3. read `metadata_len` (u64 BE) → `Other("Failed to read metadata size: {io}")` on short state.
4. `metadata_len > 1024` → `Other("Metadata size {n} exceeds maximum allowed size of 1024 bytes")`.
5. `read_exact(metadata)` fail → `Other("Failed to read metadata: {io}")`.
6. CBOR decode fail → `Deser(e.to_string())`.
7. `version == 0` → `ContractError::InvalidState` (host surfaces "trying to read an invalid state").
8. read `web_len` → `Other("Failed to read web size: {io}")`.
9. `web_len > 104857600` → `Other("Web size {n} exceeds maximum allowed size of 104857600 bytes")`.
10. `read_exact(web)` fail → `Other("Failed to read web bytes: {io}")`.
11. signature check → `Other("Signature verification failed: {e}")` (`e` = dalek "signature error").
12. `Ok(ValidateResult::Valid)`. Trailing bytes after `web` are ignored.

All format-string statics resolved to their exact literals (vaddrs → file offsets
via `file = 0x29b19 + (vaddr-0x100000)`; script: `analysis/web/tools_fmt.py`):
`1049260→"Invalid public key: "`, `1049467→"Failed to read metadata size: "`,
`1049560→"Failed to read metadata: "`, `1049439→"Failed to read web size: "`,
`1049397→"Failed to read web bytes: "`, `1049500→"Signature verification failed: "`,
`1050962→"Metadata size {} exceeds maximum allowed size of {} bytes"`,
`1050908→"Web size {} exceeds maximum allowed size of {} bytes"`,
`1048925→"New state version {} must be higher than current version {}"`.

### `parse_version` (f38) — new in this version
Reads only `[metadata_len][metadata]` from a state slice and returns
`metadata.version`. Steps 3–6 of the list above, same strings; it never touches
`web_len`/`web`. Introduced to de-duplicate the parsing that `river` repeats in
`update_state`/`summarize_state`/`get_state_delta` (and it adds the 1 KiB cap in
those paths, which `river` did not have).

### `update_state` (f37)
1. `current_version = if state.is_empty() { 0 } else { parse_version(state)? }`.
2. Only `data.into_iter().next()` is inspected; must be `UpdateData::State(new)`
   — `Delta`, `StateAndDelta`, `Related*`, or empty ⇒ `ContractError::InvalidUpdate`
   (the match is on the enum's niche discriminant, only one arm reaches the body).
3. `new_version = parse_version(new)?`.
4. `new_version <= current_version` ⇒
   `InvalidUpdateWithInfo{ reason: "New state version {new} must be higher than current version {cur}" }`.
5. `Ok(UpdateModification::valid(new))` — full-state replacement, **no merge**,
   **no signature check**, **no web framing check** (live test M7 proves the
   truncated `web` section goes unnoticed: the version check is what fires).
6. The node re-runs `validate_state` on the returned state (live test U4:
   a higher-version state signed by the wrong key is rejected with
   "Signature verification failed: signature error").

### `summarize_state` (f49)
Empty state ⇒ empty summary. Otherwise `summary = CBOR(version)` (a bare CBOR
unsigned integer; for 1792255472: `1a 6a d3 a5 f0`), generated through
`ciborium_ll` header emission. Errors from `parse_version` propagate.

### `get_state_delta` (f48)
Empty state ⇒ empty delta. `current = parse_version(state)?`;
`summary_version: u64 = ciborium::from_reader(summary)` (deserialize_u64; a
non-integer summary ⇒ `Deser`). If `current > summary_version` the delta is the
**entire state** (`StateDelta::from(state.to_vec())`), else empty. There is no
incremental delta: syncing a web site always ships the whole 200 KB state.

## 5. Differences from `river/contracts/web-container-contract`

| aspect | river (older) | this contract |
|---|---|---|
| parsing | inline `Cursor` + `read_u64` + `from_reader` duplicated in 4 fns | shared `parse_version` helper |
| metadata cap in update/summarize/delta | none (only `validate_state` checked 1 KiB) | **1 KiB enforced everywhere** via `parse_version` |
| metadata CBOR type | same `{version: u32, signature: Signature}` | same (verified byte-for-byte against live state) |
| `MAX_METADATA_SIZE` / `MAX_WEB_SIZE` | 1024 / 100 MiB | **identical** (1024 / 104857600) |
| signature message | `version.to_be_bytes() ‖ web` | **identical** (verified) |
| `verify_strict` | yes | yes (same dalek call) |
| `version == 0` | `ContractError::InvalidState` | same |
| `update_state` accepted variants | `UpdateData::State` only | same, but now also caps metadata size and reports `Deser` from `parse_version` |
| `get_state_delta` summary type | `u32` | `u64` (`deserialize_u64`) |
| `update_state` reason string | "New state version {} must be higher than current version {}" | identical |
| error strings | "Parameters must be 32 bytes", "Invalid public key: ", "Failed to read …", "… exceeds maximum allowed size of … bytes", "Signature verification failed: " | all identical |
| `summarize_state` | `into_writer(&version, …)` | same bytes, emitted via ciborium_ll header path |
| `trace` logging | large `#[cfg(feature="trace")]` blocks | **absent** (no `log::info` strings in the wasm at all) |

So the contract is a cleaned-up, hardened descendant of the river one: same wire
format and crypto, added metadata-size enforcement on all paths, one shared
parser, and no trace logging.

## 6. How the site is served

1. Client fetches the contract state for `DPZS…` (`fdev execute get`, or the node
   HTTP gateway at `/v1/contract/…`).
2. The node verifies it with `validate_state` (sig over `version‖web` with the
   params key) and stores it.
3. For an HTTP request `/<path>` the server (`app_packaging.rs`) parses
   `[len][meta][len][web]`, XZ-decompresses `web`, opens the tar, and returns the
   requested file (`index.html` at root for `/`), caching unpacked webapps under
   `~/.cache/freenet/webapp_cache` (LRU, 512 MiB bound).
4. Updates: the publisher (`fdev website publish/update`, or `fdev execute put
   contract --webapp-archive … --webapp-metadata …`) signs `version‖web` with the
   site key, bumps `version`, and sends a full `UpdateData::State`. Only a
   strictly higher `version` is accepted, so the version doubles as a replay
   counter; the node revalidates the signature afterwards.

## 7. Live test results (own node, ws 7512 / network 31340, data under `analysis/web/node`)

Contract code used for every probe: `target-contract/pkg_web.wasm`. The probe
harness is `analysis/web/tests/run.sh` (`FRESH=1 bash analysis/web/tests/run.sh`);
run it against a freshly wiped node dir — PUT of an already-known key is served by
`update_state`, so the expected error changes on a second run. Every string below
was observed individually while developing the harness (each probe ran the same
`fdev` command the script runs).

| # | probe | observed |
|---|---|---|
| T1 | real state + real params | `Contract published successfully, response_key: DPZS3nmaS8XRqLufy3cq4t2DWkfG8k22gi8jcbykRzAH` |
| T2 | real state + test-key params (wrong key) | `Signature verification failed: signature error` |
| T3 | 31-byte params | `Parameters must be 32 bytes` |
| T4 | metadata version 0 (fresh instance) | `trying to read an invalid state` (= `ContractError::InvalidState`) |
| T5 | tampered web byte (post-signing) | `Signature verification failed: signature error` |
| T6 | valid v1 state, test key seed 7 | published `EdnQMiyqVNipZKQ1PUgV9mAyhkFoL9KjZYoKDFEMpSSZ` |
| U1 | update to equal version 1 | `invalid contract update, reason: New state version 1 must be higher than current version 1` |
| U2 | update to lower version 0 | `invalid contract update, reason: New state version 0 must be higher than current version 1` |
| U3 | update to version 2 (correct key) | accepted (`successfully`) |
| U4 | update to version 3, signed by wrong key | `Signature verification failed: signature error` ⇒ host revalidates |
| M1 | signature encoded as CBOR `bstr(64)` instead of array | **accepted** |
| M2 | metadata without `signature` field | `de/serialization error: Semantic(None, "missing field \`signature\`")` |
| M3 | metadata with an extra unknown field | accepted at deserialisation (next error is the version check) |
| M4 | claimed metadata size 1026 | `Metadata size 1026 exceeds maximum allowed size of 1024 bytes` |
| M5 | state truncated to 4 bytes | `Failed to read metadata size: failed to fill whole buffer` |
| M6 | `web_len` = 104857601 | `Web size 104857601 exceeds maximum allowed size of 104857600 bytes` |
| M7 | `web_len` = 1000 but only 9 web bytes present, version equal | only the version check fired (`New state version 1 must be higher than current version 2`) ⇒ update path never reads `web` |

(Tests M2–M5, M7 hit the *update* path because the instance already existed from
an earlier PUT of the same key — which is itself informative: PUT of an existing
key is served by `update_state`, and its errors surface as `update error`.)

## 8. Uncertainties

* `ContractError` variant discriminants (`Other`=5, `Deser`=0, `InvalidState`=3
  and the "success" niche value 6) are rustc layout details of stdlib 0.4.0; they
  do not affect behaviour but the mapping was inferred from tag stores, not from
  0.4.0 source (not available offline).
* `metadata_len` is used as `usize` without a second `usize::MAX` guard; on
  wasm32 the 1 KiB cap makes that moot.
* Whether a `bstr(64)` signature was ever produced by a real publisher is
  unknown; the live state uses the 64-int array form (that is what
  `ed25519_dalek::Signature`'s serde impl emits).
* `summarize_state`'s exact byte path (ciborium_ll header vs generic serializer)
  was inferred from inlined code; the emitted bytes are the canonical CBOR int,
  which `get_state_delta` decodes as `u64`.
