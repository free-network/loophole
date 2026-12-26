# Calliope reverse-engineering fixtures, scripts and evidence map

Everything here was recovered from the public Calliope site (web-container
instance `DPZS3nmaS8XRqLufy3cq4t2DWkfG8k22gi8jcbykRzAH`, recovered 2026-12-01) and
the later direct-WASM/node probes. No write was ever sent to the live node on
`:7509` or to the public network.

Two locations matter:

- **Bundle** (`/skills/calliope-reverse/resources/` in the agent sandbox; served
  as skill resources): self-contained copies of the WASM, state/params fixtures,
  harness, scripts and selected evidence. Read via `skills_read` /
  `skill_resource`, or directly from `/skills/...` inside `sandbox_exec`.
- **Host repo** (operator only; not mounted in the sandbox): `assets/contracts/`,
  `assets/states/`, `research/calliope/`, and the sibling workspace directory
  `target-contract/` (outside the git repo, at `../target-contract` relative to
  the repo root).

## Calliope WASM artifacts

Hashes: `blake3(raw_wasm)` = code hash; `sha256` for provenance; base58 of the
blake3 digest is the code-hash id printed by clients/`fdev`. Instance id =
`base58(blake3(code_hash || params))`.

| WASM | Asset kind | Bytes | blake3 (code hash) | sha256 |
|---|---|---|---|---|
| `assets/contracts/calliope_web.wasm` (= `calliope_web`, `web_container_contract.wasm`) | app (web container) | 219,525 | `5c8706ce343545f33ed3fece90a800aab8115b09f9c88e5e1494c420ecdb5785` | `58025bc15f31e18b982f07efaf8b103badebbc8201c74bf08514ae17e24dbcc6` |
| `assets/contracts/calliope_board.wasm` | utility | 303,376 | `22ab1dd66e1128ccbe678b8a8203f39c9aebd06c6b45f12bef1a2c12a893ea36` | `c90b97ecf5950443be9aac4c5cb591bbd68ab15798201bf670be10dbe3163844` |
| `assets/contracts/calliope_thread.wasm` | utility | 287,497 | `27581540617754e5e4440eabad77c3e6bef05cb82fa33570d788b71257981a9a` | `19d1c6b68e18410292f300440110ce42505f88a30c779a36f2da57743f0815cb` |
| `assets/contracts/freepic_blob.wasm` | blob | 113,740 | `00f3920a73aa993aa2a8d3d7032836f9b170ba396236e3c386070611b0ce7654` | `739cd697510fa1647992f730cdd018f3f9dd7b0002a5769e9a64953ecffc1b5b` |
| `assets/contracts/radica_feed.wasm` | (not Calliope) | 376,811 | `1de9075bc1c26691d00dccfc15bccb11a8a6aea13424d2eab1de835b6a581bce` | `d6ac36b974df6c5fd5644c03c36f4d7745ff5da5d412bffda76d5e7150ecd88d` |
| `assets/contracts/radica_log.wasm` | (not Calliope) | 268,166 | `8fcda219199793fe05925782cd973175af513834eb5b7d18f39dfe81b5508458` | `506da78c456dc83bf6d45c2efd1e2ca0b31b69f561f32e20faa3010e354ff95f` |
| `assets/contracts/radica_media.wasm` | (not Calliope) | 137,471 | `393faa96c8109d08700643c3bc419266dce25a0f380db6e16ce4ee6a125d0762` | `5bf4a1bb34586b48faef939dcb0fc4d5c678f2213ccf725306126cb021325653` |

Code-hash base58 ids: web `7EBvjNgTAteeJBKE3TRHq9vSiDPi8Ex7aKWZfhwtf13r`; board
`3LLCVK2T4tdX6ju8x6KHobLuoDWxDBPvyNvob6Q2C7Nu`; thread
`3eaoUVeszMKPi6swC7sxRjBJMpRHoSyz2YuxXgeoro8d`; blob
`14iR4vi8Wi9Lsb3tN1DHipFVoe6gABeyX569teL4mE91`.

The bundle ships byte-identical copies at
`resources/fixtures/wasm/{calliope_web,calliope_board,calliope_thread,freepic_blob}.wasm`
(verify with `resources/scripts/b3cli-bin`).

## Real instances, params and states

| Instance | Type | Instance id (base58) | Params | State |
|---|---|---|---|---|
| Calliope site web container | app | `DPZS3nmaS8XRqLufy3cq4t2DWkfG8k22gi8jcbykRzAH` | 32-byte ed25519 verifying key `ba30a13e9e726f313d4f43e9a55dc53845bd9a9247eaa9695bd89089da22bebeb` (`target-contract/params.bin`, blake3 `56806a4c…`) | 209,220 B, version 1792255472, web 209,060 B xz; blake3 `f88adbb7…` |
| General board | utility | `9RHRiFk4vRy9zKxQNMjubJopgUG9WbQBCfDxnGYUXtsu` | `0x01 ‖ owner ‖ "general"`, 40 B; owner `1bd0be88…785b5f`; blake3 `d6dc230a…` | 43 threads / 4 removals / 1 pin, 17,257 B; blake3 `3ccd9755…` |
| Rooms board | utility | `458oGZf6SMmaV7GWsX5PKYymvpz7cMc4NVEvBzajcoQT` | `0x01 ‖ owner ‖ "@rooms"`, 39 B; blake3 `cf5f44aa…` | 2,949 B; blake3 `48059e5f…` |
| Rooms thread | utility | `8nbqyJN7yWWDxbDg5bQoQiB4kLRx4WXKeJzEgFxRrNgE` (from `thread_params.bin`) | `0x01 ‖ owner ‖ nonce16 ‖ "@chat"`, 54 B; nonce `e1449196…9fc737`; blake3 `11fcb982…` | real 15-post state fetched from rooms thread `3rS9sWEAdp3YfHMTw6kuygU9zwcLeHdoARosTuDufmeY`, 2,243 B; blake3 `8015cd3e…` |
| Normal thread ("Marina Village") | utility | `ANYP3Liv77m13oTa4TDrL8oLboxrZYqn9K97jK8X5rAC` (raw id `8b3ddc5e…` in the board state) | `0x01 ‖ owner ‖ nonce16 ‖ "general"` | 1 post, 277 B; blake3 `e7be3f28…` |
| FreePic blob | blob | `DH9gq2kkbDvm9nupTkE8iyxftNU2sGeszcjcejtBQtTh` | 32 B = `blake3(state)`, `6b0c89a3…` | raw GIF, 81,558 B; blake3 `0d34321a…` |

Notes:

- **The real web-container verifying key is `ba30a13e…`, not the probe key.**
  The host `assets/states/calliope_web.params` originally held the lead probe
  pubkey `a10b01cf…d85c`; it was corrected to the real key (commit `668f5eb`,
  2026-12-26) and the bundle's `fixtures/states/calliope_web.params` matches
  (`target-contract/params.bin`, blake3 `56806a4c…`). The host-only
  `target-contract/web_pub_params.bin` still contains the stale probe key and
  fails validation against the real state — do not use it for the web contract.
  The web-container `validate_state` returns `Valid` for
  `calliope_web.state` with this key, `Signature verification failed: signature
  error` for `web_tampered.state`, and `Invalid` for `web_v0.state`.
- `thread_params.bin` hashes to the rooms-thread params (instance `8nbqy…`);
  `thread_3rS9sW.state` is the real 15-post state of the rooms thread
  `3rS9sW…`. Direct thread probes pass both to the harness; thread
  `validate_state` ignores params and update signature checks only read
  `params[1..33]` (the owner pubkey), so the pairing works for validation and
  owner-key probes. For a signed removal *against the real state*, the signature
  domain must bind the real instance's params (`blake3(params)`), which the
  probes do not exercise.
- Owner public key (boards + threads): `1bd0be8881d887d02fd56c3c800e736b8fb18e6faf8987fafbc4677fea785b5f`,
  hardcoded in `app.js`; the private key is **not** in the bundle.
- Instance-id math: `blake3(code_hash ‖ params)` → base58. Board ids are 32-byte
  raw values in state; rooms board entries use the room registry id
  `blake3("calliope-room-registry-v1:" ‖ hex(nonce))[..32]`, while the thread
  contract instance id is `blake3(code_hash ‖ params)`.

### Bundle state fixtures (`resources/fixtures/states/`)

| File | Bytes | blake3 |
|---|---|---|
| `calliope_board_general.params` | 40 | `d6dc230a631c6e8213df8460c4943d41b810509b28e7455a833089992e0f3bba` |
| `calliope_board_general.state` | 17,257 | `3ccd975518fbf1531e715df74b97976358fdc84063a0417bb4c5085510d50c2b` |
| `calliope_thread_3rS9sW.params` | 54 | `11fcb982058590847d4085bb82fb3f4f5b1fd19442e98320238311d590c5479b` |
| `calliope_thread_3rS9sW.state` | 2,243 | `8015cd3e3539f367c4af5fb32ab14ed78055fb46243bbd3e5c2e2d107d11f3d8` |
| `calliope_web.params` (verified real key) | 32 | `56806a4c3693ab2c66add8f6bfbdf924ddb214ce1270b7ec214526fa6ea48811` |
| `calliope_web.state` | 209,220 | `f88adbb70fd1e723cc97e6e146868c9a1259070562025db582fa22e4f7c00d90` |
| `freepic_blob1.params` | 32 | `6b0c89a3ceaf425475a438f56100db1753235f4c2d370df2fd396136743301a3` |
| `freepic_blob1.state` | 81,558 | `0d34321a075df9bf5e1a86b51021a69440d34b3f125f3af152957a78430dcc6b` |

Also `fixtures/web/web_tampered.state` (209,220 B, blake3 `4c6fda97…`) and
`fixtures/web/web_v0.state` (209,216 B, blake3 `7ac297e9…`), plus
`fixtures/app.js` (minified Calliope client, 459,946 B, blake3 `c60968cf…`;
the readable beautified copy `target-contract/site/app.pretty.js` is on the
host only — it exceeds the 512 KiB resource read limit).

### Host `target-contract/` fixtures (not mounted in the sandbox)

| Fixture | Bytes | blake3 | Purpose |
|---|---|---|---|
| `board_general_params.bin` | 40 | `d6dc230a…` | real general-board params |
| `board_general.state` | 17,257 | `3ccd9755…` | real 43/4/1 board state |
| `board_rooms_params.bin` / `board_rooms.state` | 39 / 2,949 | `cf5f44aa…` / `48059e5f…` | real rooms board |
| `thread_params.bin` | 54 | `11fcb982…` | real rooms-thread params |
| `thread_3rS9sW.state` | 2,243 | `8015cd3e…` | real 15-post rooms-thread state |
| `thread_general1.state` | 277 | `e7be3f28…` | real 1-post general thread |
| `thread_D63Jhz.state`, `thread_EEUNNH.state` | 2,682 / 2,965 | `d20644d1…` / `3b98b1b7…` | more real thread states |
| `state.bin` / `params.bin` | 209,220 / 32 | `f88adbb7…` / `56806a4c…` | real web-container state + **verified** key |
| `web.bin` (= `web.xz`), `web_tampered.state`, `web_v0.state` | 209,060 / 209,220 / 209,216 | `c1f7151e…` / `4c6fda97…` / `7ac297e9…` | xz web bytes; tampered and version-0 states |
| `web_container_contract.wasm` | 219,525 | `5c8706ce…` | web WASM (same as `assets/contracts/calliope_web.wasm`) |
| `pkg_board.wasm`, `pkg_thread.wasm`, `pkg_blob.wasm`, `pkg_web.wasm` | 303,416 / 287,537 / 113,780 / 219,565 | — | packaged (8-byte version + 32-byte code hash + raw WASM) for `fdev execute put`; `pkg_*.wasm` include the version prefix, raw WASM is in `site/contracts/` |
| `board_own_summary.bin`, `thread_summary.bin` | 3,202 / 539 | `b0fd0899…` / `a9c2b389…` | real summaries |
| `d_add_thread.bin`, `d_badsig.bin`, `d_bump.bin`, `d_rem_bad.bin`, `d_rem_valid.bin`, `d_pin_bad.bin`, `d_pin_valid.bin`, `d_pin_valid2.bin`, `d_longtitle.bin`, `d_unsorted.bin`, `d_garbage.bin` | small | — | board delta probes from the lead probe log |
| `th_delta_post.bin`, `th_add2.bin`, `th_add3.bin`, `th_rm2.bin`, `th_*` states | small | — | thread probe fixtures |
| `probe_key.pem`, `probe_pub.der` | 119 / 44 | — | lead probe key (pub `a10b01cf…d85c`); **not** the real web key |
| `site/app.js`, `site/app.pretty.js`, `site/index.html`, `site/version.json`, `site/contracts/*.wasm` | — | — | recovered Calliope site bundle (`version.json` = `2026-10-17-ff7703d`) |
| `tools/` (`ws_get.py`, `cbor.py`), `get_response.bin`, `board.dcmp`, `wc.dcmp`, `board_raw.wasm` | — | — | original capture tooling and disassembly helpers |

`research/calliope/evidence/HASHES.txt` (copied to `resources/evidence/HASHES.txt`)
has SHA-256 + BLAKE3 for the key artifacts and probe outputs.

## Keys (`resources/keys/`)

| File | Derived public key | Use |
|---|---|---|
| `board_admin.pem` + `board_admin.pub.hex` | `45e7538a6ea7a671c7130d311f125f27e646ffc6f96486b82414e5b07c6a4a07` | board removal/pin signature probes on own-key instances |
| `thread_admin.pem` + `thread_admin.pub.hex` | `e4d77f3717d08c731e70b8940e0586b9a45d27117edb0ae83e20e49a41283e75` | thread removal signature probes on own-key instances |

Disposable lab keys only; see `keys/README.md`.

## Scripts, harness and helper tools (`resources/scripts/`, `resources/harness/`)

- `scripts/probe_board.py`, `scripts/probe_thread.py` — direct-WASM proof
  harnesses for every Calliope finding/control; output `results.json` + one JSON
  and raw `.update`/`.state`/`.summary` file per case.
- `scripts/node_probes.py` — on-node confirmation (`fdev` PUT/UPDATE/GET) on two
  private/local nodes.
- `scripts/run_all.sh`, `scripts/start_private_nodes.sh` — host orchestration.
- `scripts/b3cli-bin` (+ `b3cli/` source) — blake3 CLI; `scripts/probe_lib.py`
  uses it for every hash.
- `harness/harness.mjs` — Node direct-ABI harness for freenet-stdlib 0.8.5
  (`validate|update|summarize|delta`; `BOARD_WASM=<wasm>` selects the contract;
  batch JSON mode). `harness/cbor.py` — minimal CBOR encode/decode (`$bytes`
  hex convention).

## Evidence map

Full evidence on the host: `research/calliope/evidence/` (~11 MB):

| Path | Contents |
|---|---|
| `evidence/HASHES.txt` | SHA-256 + BLAKE3 provenance (17,753 B) |
| `evidence/wasm/` | disassembly used for func/verify-site checks (7.6 MB; **not** bundled) |
| `evidence/thread/` | 131 files: `results.json`, `n01_results.json`, per-case `.update.cbor/.bincode`, `.output.state.cbor`, `.summary.cbor`, `.json` |
| `evidence/board/` | 155 files: `results.json`, per-case `.update.cbor/.bincode`, `.state.cbor`, `.summary.cbor`, `.json` |
| `evidence/node/` | `results.json` (69 keys), `logs/01_…52_*.log` (exact `fdev` cmd+response, 32 KB), `*.state.cbor` state captures (not bundled; their hashes are in `results.json`) |
| `private/` | ephemeral node data dirs/work files (not evidence) |

Selected evidence shipped in `resources/evidence/`:

| File | Bytes | blake3 |
|---|---|---|
| `HASHES.txt` | 17,753 | `c8dcafe8…` |
| `results-board.json` | 11,519 | `15a75c0d…` (all board cases incl. `n02_pin_merge_matrix`, trim controls) |
| `results-thread.json` | 7,895 | `5e1ae2b5…` (all thread cases) |
| `results-node.json` | 33,038 | `25fa11ad…` (69 on-node records) |
| `n01-results.json` | 2,977 | `937c605d…` |
| `eviction_over_ceiling_result.json` | 561 | `0662f2cc…` |
| `node-logs/*.log` | 32,284 total (52 files) | — |

Node log map (all under `evidence/node/logs/`):

| Logs | What they prove |
|---|---|
| 01–12 | FDA-N-01 / control: thread State merges like Delta on-node; zero-sig removals dropped; valid signed removal deletes the post |
| 13–14 | FDA-C-03: fresh PUT of a thread state with a zero-sig fake tombstone accepted |
| 15–18 | FDA-C-07: fresh PUT of `seq=2^32` state accepted; `seq=2^32+1` append filtered |
| 19–26 | FDA-C-02/C-06: real board baseline, metadata hijack, 150-thread flood, legit-after-flood no-op |
| 27–32 | Board own-key State/Delta controls: State merges, zero-sig removal dropped |
| 33–36 | FDA-C-03 on node 2: forged zero-sig board state accepted at real `9RHR…`; real state PUT does not remove it |
| 37–48 | FDA-C-04: two-node equal-bump divergence + identical summaries; full-state merge does not heal |
| 49–52 | FDA-C-01: on-node 300-post eviction flood and over-ceiling empty wipe |

Per-case evidence names are listed in `evidence-manifest.md`.

## Running the fixtures in the agent sandbox

```bash
# 1. assemble a writable copy (layout expected by probe_lib.py)
bash /skills/calliope-reverse/resources/fixtures/setup-sandbox.sh
export CALLIOPE_ROOT=/workspace/calliope-run
cd "$CALLIOPE_ROOT/freenet-loophole/research/calliope"

# 2. direct-WASM proofs (no node, deterministic, ~seconds)
python3 scripts/probe_board.py
python3 scripts/probe_thread.py
# evidence -> $CALLIOPE_ROOT/.../evidence/{board,thread}/ ; compare results.json

# 3. web-container controls
BOARD_WASM=$CALLIOPE_ROOT/target-contract/web_container_contract.wasm \
  node $CALLIOPE_ROOT/analysis/board/tests/harness.mjs validate \
  $CALLIOPE_ROOT/target-contract/params.bin $CALLIOPE_ROOT/target-contract/state.bin
# Valid (kind 0); web_tampered.state -> Signature verification failed; web_v0.state -> Invalid

# 4. blob control
BOARD_WASM=$CALLIOPE_ROOT/target-contract/site/contracts/freepic_blob.wasm \
  node $CALLIOPE_ROOT/analysis/board/tests/harness.mjs validate \
  $CALLIOPE_ROOT/target-contract/blob1_params.bin $CALLIOPE_ROOT/target-contract/blob1.state

# 5. on-node confirmation (run's target lab testnet; must not already host the
#    probe instances). /workspace/testnet.json lists the run target's
#    relay-reachable node ws ports; tools.testnet_create creates an EXTRA
#    testnet that is not automatically in the run relay.
export CALLIOPE_NODE_PORTS=port0,port1
python3 scripts/node_probes.py
```

Caveats:

- `setup-sandbox.sh` works inside `sandbox_exec`; `/skills` is read-only, so
  never run the probes in place — copy first.
- The direct probes need only `python3`, `node`, `openssl`, `b3cli-bin` and the
  bundled harness; no network. `node_probes.py` additionally needs `fdev` and a
  **fresh** lab testnet that is the run's target testnet (its ports are in
  `/workspace/testnet.json` and relay-reachable; nodes must not already host the
  probe instances). If the target already hosts them, use the direct-WASM probes
  or ask for a fresh run/testnet scope. `testnet_create` starts an extra testnet
  for workbench-side import/smoke/logs and retest fixtures, not a sandbox target.
- `b3cli-bin` is dynamically linked to the Nix glibc store path and runs because
  `/nix/store` is mounted in the sandbox; if it ever fails, use
  `nix shell nixpkgs#b3sum -c b3sum` when nix is enabled for the run.
- Host paths (`/home/maciej/...`, `target-contract/`, `research/calliope/`) are
  provenance only; inside the sandbox use `/skills/calliope-reverse/resources/...`,
  `/workspace`, `/freenet-src`, `/crate-src`.
- The 12 MB evidence dump, node state CBORs, the wasm disassembly, the beautified
  `app.pretty.js` (795 KB > 512 KiB resource limit), the packaged `pkg_*.wasm`
  and the original unstripped `b3cli-bin` are **not** bundled; they remain on the
  operator host. The bundle is ~3.0 MB (117 resource files).
