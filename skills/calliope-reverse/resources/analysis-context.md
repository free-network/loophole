# Freenet contract reverse-engineering — shared context

Working dir: `/home/maciej/freenet-rev` (workspace-write; keep temp files inside it).
Read this whole file before starting.

## The target

Freenet site/contract instance id: `DPZS3nmaS8XRqLufy3cq4t2DWkfG8k22gi8jcbykRzAH`.
This is the **web-container** contract instance of the "Calliope" web app
(`https://freenet.org`-style site published by user "ian", bundle version
`2026-10-17-ff7703d`). Its state contains an XZ-compressed tar of the site:

```
target-contract/site/
  index.html   (Calliope SPA)
  app.js       (minified bundle; beautified copy: site/app.pretty.js)
  version.json {"version":"2026-10-17-ff7703d"}
  contracts/calliope_board.wasm    (303376 bytes)
  contracts/calliope_thread.wasm   (287497 bytes)
  contracts/freepic_blob.wasm      (113740 bytes)
```

So there are **four contract types** to reverse:

| kind | wasm | code hash (blake3 of raw wasm, base58) | stdlib | notes |
|---|---|---|---|---|
| web container | `target-contract/web_container_contract.wasm` | `7EBvjNgTAteeJBKE3TRHq9vSiDPi8Ex7aKWZfhwtf13r` | freenet-stdlib 0.4.0 | module `freenet_website_contract.wasm`, struct `WebsiteContainerContract`, has a `name` custom section (full function names) |
| board | `target-contract/site/contracts/calliope_board.wasm` | `22ab1dd6…` (bytes in app.js) | 0.8.5 | no name section, CBOR state |
| thread | `…/calliope_thread.wasm` | `27581540…` | 0.8.5 | no name section, CBOR state |
| blob | `…/freepic_blob.wasm` | `00f3920a…` | 0.8.5 | state = raw image bytes; params = blake3(state) |

The web container's params (32-byte ed25519 verifying key):
`ba30a13e9e726f313d4f43e9a55dc53845bd9a9247eaa9695bd89089da22bebeb`
and instance id = blake3(code_hash || params) = `DPZS…`.

## What Freenet is (short)

From `/home/maciej/freenet-core` (repo) and `/home/maciej/river` (example app):

- Freenet is a P2P network of nodes that host small "contracts". A contract is a
  WASM module with 4 exported functions (`validate_state`, `update_state`,
  `summarize_state`, `get_state_delta`) operating on opaque byte strings
  (`Parameters`, `State`, `StateDelta`, `StateSummary`, `UpdateData`,
  `RelatedContracts`). The host executes them in a sandbox.
- Contract key = `(code_hash, parameters)`; instance id = `blake3(code_hash ‖ parameters)`.
  Base58 (bitcoin alphabet) of that 32-byte digest is the address used everywhere.
- `ContractInterface` trait (see `~/.cargo/registry/src/index.crates.io-*/freenet-stdlib-0.8.5/src/contract_interface/trait_def.rs`
  and `.../0.12.2/...` for the current host API).
- `update_state` receives `UpdateData`: `State(new_state)` (full replacement),
  `Delta(delta)`, `StateAndDelta{..}`, related variants. The app client sends
  **`Delta`** for board and thread updates.
- `validate_state` returns `ValidateResult::Valid`; `ContractError::Other(msg)` /
  `InvalidUpdateWithInfo{reason}` produce the error strings that appear in the
  wasm data sections (very useful for RE).
- The host serializes client API messages with bincode 1.x. Node WS endpoint:
  `ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native`.
- `fdev execute get <instance-b58> -o state.bin` downloads state, but **discards
  the contract code** even with `--return-code`. `target-contract/tools/ws_get.py`
  speaks the bincode protocol directly and recovers code + params + code hash.

## Instance ids / params derivations (from app.js)

`app.pretty.js` is the authoritative JS client. Constants:

- owner/admin public key `jt` = `1bd0be8881d887d02fd56c3c800e736b8fb18e6faf8987fafbc4677fea785b5f`
  (32 bytes; `vo` is the same as hex). It is the board admin key.
- blake3 function in JS is `dt`; concat is `hr`; base58 is `Zt`; instance id is
  `Oi(codeHash, params) = blake3(codeHash ‖ params)`.
- board params: `$n(owner, slug) = 0x01 ‖ owner(32) ‖ utf8(slug)` (no hashing!)
- thread params:
  - rooms board: `io(owner, "@chat", nonce16) = 0x01 ‖ owner(32) ‖ nonce16 ‖ "@chat"`
  - normal board: `io(owner, slug, nonce16) = 0x01 ‖ owner(32) ‖ nonce16 ‖ utf8(slug)`
- board entry `thread` field for **rooms** = `oR(nonce) = blake3("calliope-room-registry-v1:" ‖ hex(nonce))[0..32]`.
  For normal boards the JS uses the thread **instance id** (`putContract` return)
  for new entries, but old entries may use another derivation — treat it as an
  opaque 32-byte key.
- blob params = the 32-byte `full`/`thumb` hash stored in thread posts, and
  `blake3(blob_state) == params` (verified on a real GIF state).

Known instance ids (verified by fetching real states):
- general board: `9RHRiFk4vRy9zKxQNMjubJopgUG9WbQBCfDxnGYUXtsu` (state `target-contract/board_general.state`, 17 KB)
- rooms board (`@rooms`): `458oGZf6SMmaV7GWsX5PKYymvpz7cMc4NVEvBzajcoQT` (state `board_rooms.state`)
- a rooms thread: `3rS9sWEAdp3YfHMTw6kuygU9zwcLeHdoARosTuDufmeY` (state `thread_3rS9sW.state`)
- a normal thread: `ANYP3Liv77m13oTa4TDrL8oLboxrZYqn9K97jK8X5rAC` (state `thread_general1.state`)
- a blob: `DH9gq2kkbDvm9nupTkE8iyxftNU2sGeszcjcejtBQtTh` (state `blob1.state`, raw GIF, 81558 B)

## Observed state schemas (decoded with `tools/cbor.py decode`)

Board (`calliope_board`), CBOR map:
```
{ "threads": [ { "thread": bstr32, "nonce": bstr16, "bump": u64, "replies": u64,
                 "created_ms": u64, "title": tstr, "preview": tstr,
                 "thumb": null | bstr32 } ],
  "removals": [ { "thread": bstr32, "bump": u64, "at_ms": u64, "sig": bstr64 } ],
  "pins":     [ { "thread": bstr32, "pinned": bool, "at_ms": u64, "sig": bstr64 } ] }
```
Threads are stored sorted ascending by `(bump, thread bytes)`; pins sorted by
`thread`; removals sorted by `(bump, thread)`.

Thread (`calliope_thread`), CBOR map:
```
{ "posts": [ { "seq": u64, "nonce": bstr8, "kind": u8, "name": tstr,
               "trip": null | tstr, "body": tstr, "created_ms": u64,
               "image": null | { "thumb": bstr32, "full": bstr32,
                                 "width": u16, "height": u16,
                                 "chunked": bool?, "bytes": u32/u64 } } ],
  "removals": [ { "post": bstr16, "seq": u64, "at_ms": u64, "sig": bstr64 } ] }
```
Posts sorted by `(seq, canonical-cbor-bytes(post))`, removals by `(seq, post id)`.

Blob (`freepic_blob`): state = raw bytes, params = blake3(state), immutable.

## Signature domains (app.js)

`sign(blake3(domain ‖ blake3(params) ‖ fields...))` with ed25519:
- board entry meta: `"calliope-board-meta-v1"` — `{slug, label, description, nsfw, bump}` (signature embedded in `preview` field as `label ␟ description ␟ nsfw ␟ sig`; `␟` = 0x1f)
- board remove: `"calliope-board-remove-v1"` — `thread ‖ bump_be8 ‖ at_ms_be8`
- board pin: `"calliope-board-pin-v1"` — `thread ‖ pinned(0/1) ‖ at_ms_be8`
- post remove: `"calliope-remove-v1"` — `post_id16 ‖ seq_be8 ‖ at_ms_be8`
(`blake3(params)` binds each signature to the specific contract instance.)

## Limits and canonical ordering (app.js)

- post body ≤ 2000 bytes, post name ≤ 32? (contract: "post name too long"), title ≤ 120 bytes, preview ≤ 300 bytes
- max 300 posts/thread, max 150 board entries, bump ceiling 2^40, seq max 2^32
- max 400 KiB per contract state (thread) / blob size cap (blob)
- `thread would exceed its byte cap`, `sequence gap too large` (256), etc.

## Tooling available

- `fdev` / `freenet` in PATH (fdev 0.3.332, freenet 0.2.170); live network node on WS port 7509.
- wabt: `wasm-objdump`, `wasm2wat`, `wasm-decompile` in PATH.
- Rust/cargo nightly in PATH (cargo registry has freenet-stdlib 0.8.5, 0.12.2, freenet-scaffold 0.2.2, ciborium, bincode, ed25519-dalek, blake3 sources).
- `tools/bin/b3sum` (symlink to nix store) — blake3 of files; `b3sum` works only via this path/PATH.
- `tools/cbor.py decode|encode` — CBOR <-> JSON (bytes as `{"$bytes": hex}`; null/ints/str/bool supported).
- `tools/ws_get.py <instance-b58> <out.bin>` — pull code+state straight from the node.
- nix is available (`nix shell nixpkgs#<pkg> -c …`), but set
  `XDG_CACHE_HOME=/home/maciej/freenet-rev/.cache` or nix fails on a read-only cache DB.
- `target-contract/pkg_*.wasm` are packaged (8-byte version 0 + 32-byte code hash + raw wasm) — the form `fdev execute put --code` needs.
- Parameters files: `target-contract/params.bin` (web), `board_general_params.bin`, `thread_params.bin`, etc.

## How to execute a contract (testing)

`fdev execute put` and `fdev execute update` run against a **running node**:

```bash
# isolated local node (background; data under workspace)
freenet local --ws-api-port 7511 --data-dir <dir>/data --config-dir <dir>/config \
  --log-dir <dir>/log --network-port 31339 &
# put (validates state: invalid state => PUT error)
fdev --port 7511 execute put --code pkg_board.wasm --parameters board_general_params.bin \
  contract --state board_general.state
# update: file is bincode(UpdateData::Delta(bytes))? No — fdev wraps the file bytes
# as UpdateData::Delta; pass the raw CBOR delta file:
fdev --port 7511 execute update <instance-b58> delta.bin
# full-state replacement:
fdev --port 7511 execute update <instance-b58> state.bin --as-state
```
Errors print the contract's `ContractError` string — the fastest way to map
rules. Keep stdout/stderr filtered (`| grep -E "Error|successfully"`) because
the summary dump is enormous.

The shared local node on **port 7510** is already running and has the general
board PUT (`9RHR…`). If you need to mutate contracts concurrently, start your
own node on a different port/network-port and data dir.

## Reverse-engineering method that works here

1. `strings -n 8 <wasm>` → error messages, CBOR field names, domain strings,
   panic paths, dependency versions. This gives the rule vocabulary.
2. `wasm-objdump -x` → exports/imports/function indices; `-d` disassembly.
   The exported functions are at known indices (web: 54-57; board: 500-503;
   thread: 379-382; blob: 31-34). Their callees are Rust monomorphizations of
   ciborium/serde/bincode/blake3/ed25519.
3. Trace the exported functions' call graph with a small script (parse
   `wasm-objdump -d` "call N" lines) and inspect the reachable functions only.
4. Cross-check semantics against `app.pretty.js` encoders/decoders and by
   feeding crafted states/deltas to a local node.
5. For each contract produce: state schema, exact validation rules (with error
   strings), update/merge semantics, summarize/delta semantics, params
   requirements, and a Rust reconstruction.

## Deliverables per contract type

Under `analysis/<kind>/`:
- `REPORT.md` — everything above, with evidence (function indices, strings,
  probe commands and outputs).
- `src/lib.rs` (and Cargo.toml) — reconstructed Rust contract logic that would
  compile against freenet-stdlib 0.8.5 (web: 0.4.0 API is close enough; note
  differences). Put it in `reconstructed/<kind>/`.
- `tests/` — crafted states/deltas + a `run.sh` that demonstrates accept/reject
  parity with the original wasm via a local node.
Under `analysis/DISCOVERY_<kind>.md` write a 20-line summary that the root agent
can merge into the final report and skill.
