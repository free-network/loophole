# freepic blob contract — reverse-engineering report

Artifact: `target-contract/site/contracts/freepic_blob.wasm`
- 113 740 bytes, code hash (blake3) `00f3920a73aa993aa2a8d3d7032836f9b170ba396236e3c386070611b0ce7654`
- freenet-stdlib **0.8.5**, blake3 1.8.5, bincode 1.3.3, serde_with 3.21.0 (paths in data section)
- no name section; exported functions are `get_state_delta`=func31, `summarize_state`=func32,
  `update_state`=func33, `validate_state`=func34 (plus `__frnt__initiate_buffer`=241,
  `__frnt_set_id`=242, memory, `__data_end`, `__heap_base`).
- only one import: `freenet_contract_io.__frnt__fill_buffer` (0.8.5 streaming-buffer ABI).

Real instance: `DH9gq2kkbDvm9nupTkE8iyxftNU2sGeszcjcejtBQtTh`
(`blake3(code_hash_bytes ‖ params)`; params = `blake3(blob1.state)` =
`0d34321a075df9bf5e1a86b51021a69440d34b3f125f3af152957a78430dcc6b`, state = 81 558-byte GIF).

Reconstruction: `reconstructed/freepic-blob/` (Cargo.toml + src/lib.rs, freenet-stdlib 0.8.5).

---

## 1. Schema

| item | value |
|---|---|
| `parameters` | **exactly 32 raw bytes**: `BLAKE3(state)`. No domain-separation prefix, no encoding. |
| `state` | opaque bytes; no parser in the wasm (no CBOR/flate/image code — the only data strings are `parameters must be a …`, `Invalid size` (bincode), std/core fmt strings, and blake3 table constants). |
| instance id | `blake3(blake3(wasm) ‖ parameters)` → base58. Verified against `DH9gq2…` in Python. |
| size cap | **491 520 bytes = 480 KiB** (wasm immediate `i32.const 491520`). |

The state is *whatever the app put there*: a raw image file (GIF/WebP/PNG/JPEG/AVIF/MP4),
a thumbnail, a WebApp-framed image (see §4), or a `CMM1` chunk manifest. The contract
never looks inside; `params = blake3(state)` is the entire identity.

## 2. Validation rules (validate_state)

Wrapper chain: export func34 → `inner_validate_state` (func19) → contract logic (func7 `f_h`),
called as `f_h(out, params_ptr, params_len, state_ptr, state_len)`.

Decompiled logic (func7):

```text
if params_len != 32        -> Err(parameters must be a 32-byte BLAKE3 digest, got {params_len})
if state_len > 491_520     -> Invalid
digest = blake3::hash(state)            // func331, blake3 1.8.5 portable/neon code
if digest != params[..32]  -> Invalid
else                       -> Valid
```

The formatted message is stored in the data section as three format pieces:
`"parameters must be a "` (21) + `"-byte BLAKE3 digest, got "` (25) + `""`, with the
literal argument `32` — data at linear address `0x10010d`, referenced by func7.
There is **no** "state hash mismatch" or "immutable" string: those paths return
`ValidateResult::Invalid`, not a custom `ContractError`.

No magic-byte/format check: PUT of 100 arbitrary bytes succeeded (probe P3), and there
are no image-format constants anywhere in the wasm.

### Live probe evidence (own node, ws 7515 / network 31343, `fdev --port 7515`)

| # | PUT | result |
|---|---|---|
| P0 | `pkg_blob.wasm` + params=`blake3(blob1.state)` + `blob1.state` | **success**, key `DH9gq2kkbDvm9nupTkE8iyxftNU2sGeszcjcejtBQtTh` |
| P1 | params = first 31 bytes of the digest, state `blob1.state` | error `put error … reason: not valid` |
| P2 | params = 32 zero bytes, state `blob1.state` | error `put error … reason: not valid` |
| P3 | state = 100 arbitrary bytes, params = `blake3(it)` | **success** (`1joVgtAUhNGv3LrF7egcNszj1v57YmT2Rhnp5aW44GG`) |
| P4 | state = 491 520 bytes (exact cap), params = hash | **success** (`4uPn4FxVDLrZnsbMTCq7MEXkEAw3a1jS79omfZHrLzae`) |
| P5 | state = 491 521 bytes, params = hash | error `… reason: not valid` |

Note: the node collapses `ValidateResult::Invalid` into `ContractError::Put{cause:"not valid"}`
(`freenet-core/.../contract/executor/runtime/contract_ops.rs`, "if result != Valid"). The
params-length message is therefore not observable through `fdev` on a stock node, but is
present in the artifact; the reconstruction returns it as `ContractError::Other`.

## 3. Update semantics — immutable, no-op only

`update_state` (export func33) deserializes `Vec<UpdateData>`, then the contract compares
the proposed payload bytes with the stored state.

| probe | command | result |
|---|---|---|
| U1 | `update <inst> blob1.state --as-state` (State == current) | **success**, `summary: StateSummary([1])` |
| U2 | `update <inst> s100.bin --as-state` (different state) | error `update error … execution error: trying to read an invalid state` |
| U3 | `update <inst> blob1_tampered.state --as-state` (1 byte flipped) | same `… trying to read an invalid state` |
| U4 | `update <inst> blob1.state` (Delta whose payload == current state) | **success**, `summary: StateSummary([1])` |
| U5 | `update <inst> hello` (Delta != state) | same `… trying to read an invalid state` |

`trying to read an invalid state` is the `Display` of freenet-stdlib
`ContractError::InvalidState`. So the contract accepts *any* update variant whose payload
is byte-identical to the current state (a no-op) and rejects everything else with
`InvalidState`. It is effectively immutable; a content change requires a new
`params`/instance (which is exactly how the app uses it: each blob is its own contract).

## 4. Chunking scheme (client side, `app.pretty.js`)

The wasm knows nothing about chunking; the app builds it on top of the byte-container:

* Constants: `Tt = 480*1024` (single-contract cap), `_o = Tt` (chunk length),
  manifest header `Xs = 32`, hash size `vr = 32`, `CMM1`/version 1 (`Mg = "CMM1"`, `Ug = 1`),
  max single image ≈ 15 MiB (`maxBytes: 15728640`).
* **Per-contract blob**: `putContract("blob", {params: blake3(bytes), state: bytes})`
  (`aT`, `g_`), i.e. one blob contract per chunk.
* **Chunked media** (`iT`/`f_`/`kg`): file split into `k = ceil(len/chunkLen)` data chunks
  of 480 KiB; a striped 11-data/3-parity erasure layout (`d_`: chunks of 11 data indices
  plus 3 parity indices, `ff(n)=ceil(n/11)*3` parity chunks). Every chunk (data + parity)
  is `blake3`-hashed and uploaded as its **own blob contract** with params = that hash.
* **Manifest** (`CMM1`, `kg`): 32-byte header + 32 bytes per chunk hash:
  `magic "CMM1"` (4) ‖ version u8=1 ‖ kind u8 ‖ mime u8 ‖ flags u8 (bit0=progressive) ‖
  totalLen u64be ‖ chunkLen u32be ‖ width u16be ‖ height u16be ‖ durationMs u32be ‖
  k u16be ‖ m u16be, then `k+m` 32-byte hashes. Total ≤ `Tt` (~15 350 chunks).
  The manifest itself is PUT as a normal blob: state = manifest bytes, params = blake3(manifest).
  A chunked *post* stores `full = params(manifest)`, `chunked = true`.
* Small/framed images (`gl`, `Ty`, `Ay`): state = `u64be metaLen ‖ metadata ‖ u64be webLen ‖ xz-webapp`,
  metadata starts with `FPC1` + mime + width + height; the xz tar contains `index.html`
  plus the image. That framed state is again just bytes in the blob contract.
  `Cy` decodes it; `Yo` is the raw/thumbnail path. Both are ≤ 480 KiB by client check.
* Contract-side enforcement of chunking: **none** — the cap (480 KiB) is the only rule, and
  the client enforces it too (`over the ${Tt}-byte contract cap`).

## 5. Summarize / delta

* `summarize_state` (func32 → func22 → func13): allocates exactly **1 byte** =
  `state_len != 0`. Live confirmation: U1/U4 responses printed `summary: StateSummary([1])`
  for the non-empty GIF.
* `get_state_delta` (func31 → func21 → func11), decompiled:
  ```text
  if summary non-empty && summary[0] != 0  -> empty StateDelta   // peer already has it
  else if state non-empty                  -> StateDelta = full state bytes
  else                                     -> empty StateDelta
  ```
  i.e. one-shot full-state sync for peers that report no state, nothing otherwise
  (immutable contract; no incremental deltas). Not directly observable via `fdev`; derived
  from the wasm and consistent with the 1-byte summary.

## 6. Error strings (exhaustive, from wasm data + live probes)

| source | string |
|---|---|
| contract (format!) | `parameters must be a {}-byte BLAKE3 digest, got {}` (args 32, len) |
| contract (update) | stdlib `ContractError::InvalidState` → `trying to read an invalid state` |
| host wrapper | `put error for contract <id>, reason: not valid` (host mapping of Invalid) |
| bincode (not contract) | `Invalid size {}: sizes must fit in a usize (0 to {})` |

## 7. Uncertainties

* Params-length failure: the wasm clearly builds the formatted `ContractError`, but the
  stock node reports `not valid` (the Invalid path). Either the host masks validation
  errors (`ValidateResult::Invalid`) or the error is turned into Invalid inside the
  wrapper; the reconstruction returns `ContractError::Other(msg)` per the artifact, and
  the observable accept/reject decisions are identical.
* `get_state_delta` branch order is from decompilation only (no node-level way to pass an
  arbitrary summary through `fdev`); the summary→delta contract is the only use.
* The exact `UpdateData` matching (whether all updates in the Vec are checked or only the
  first) was not distinguished; single-update probes only.

## 8. Tooling / artifacts

- `analysis/blob/tests/blob.dis` (wasm-objdump -d), `blob.dcmp` (wasm-decompile),
  `blob.wat`, `blob.sections.txt`, `data.bin` (decoded data segment), `vectors/` (probe files).
- `analysis/blob/tests/run.sh` — reproduces P0–P5 and U1–U5 against a fresh local node.
- Decompile landmarks: validate logic `function f_h` (func7); size/hash constants
  `491520`; blake3 hash `func331` (`f_tl`); memcmp `func493`; summarize `func13`;
  delta `func11`; wrappers func19/15/21/22.
