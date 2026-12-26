# Radica audit repros (`research/radica`)

Reproducible evidence for [FINDINGS.md](./FINDINGS.md): Radica Freenet contracts (`/home/maciej/radica`) and client folds, tested against the real WASM and the real JS modules.

## Layout

- `FINDINGS.md` — full report: summary table, chains, per-finding root cause/steps/evidence/fixes, negatives, Rust-engine integration notes, live-node incident disclosure.
- `scripts/lib.mjs` — Ed25519 (Node crypto), BLAKE3 (`radica/ui/node_modules`), message builders (feed v2/v3, log v1/v2), direct real-WASM `validate_state` runner, contract key derivation, `fdev` wrappers pinned to port **7531** (refuse 7509).
- `scripts/feed_helpers.mjs` — canonical feed state/record builders.
- `scripts/repro_*.mjs` — one script per finding; each writes `evidence/<name>.json` and prints a summary.
- `evidence/*.json` — captured outputs, hashes, exact node keys / error strings from the final run on a fresh private node.
- `work/` — private node data (`node0`), temp files, `powgen` Rust helper. Not needed for reading the findings; needed to re-run the 9 999-PoW eviction repro.
- `scripts/run_all.sh` — runs all repros in order.

## Requirements

- Node 24 (built-in `WebAssembly`, `node:crypto`, `--experimental-strip-types` for importing the real `ui/src/*.ts` modules).
- `/home/maciej/radica` checkout with `ui/node_modules` (`@noble/hashes`) and `ui/src/wasm/{contract,log,media}.wasm`.
- A **private** Freenet node on port **7531** (data under `work/node0`). Never point any script at 7509; `lib.mjs` hard-fails if `7509` appears in fdev args.
- Optional: Rust (offline cargo cache) to rebuild `work/powgen` (only `repro_dm_room_acl.mjs` needs it).

## Start a private node

```bash
cd /home/maciej/freenet-rev/freenet-loophole/research/radica
freenet local --ws-api-port 7531 --network-port 31371 \
  --data-dir work/node0/data --log-dir work/node0/logs --config-dir work/node0/config \
  --disable-auto-update --skip-load-from-network --log-level warn &
```

For clean "first PUT" evidence, use a **fresh** `work/node0/data` (the final evidence was generated that way). Rerunning on a dirty node still works, but a PUT for an already-held fixed key goes through `update_state` (e.g. the `handles` log key `AwjTPmc8…`, feed keys from fixed seeds).

## Run

```bash
# build the bulk-PoW helper once (only needed for repro_dm_room_acl.mjs)
(cd work/powgen && CARGO_NET_OFFLINE=true cargo build --release --offline)

./scripts/run_all.sh
```

or individually:

| Script | Finding | Runtime |
|---|---|---|
| `node scripts/repro_handles_oracle.mjs` | FDA-R-01 (+ FDA-R-08) | ~2 s (no node) |
| `node --experimental-strip-types scripts/repro_feed_legacy.mjs` | FDA-R-04 (disproof), FDA-R-05 | ~5 s |
| `node scripts/repro_shared_log_fill.mjs` | FDA-R-03 | ~12 s |
| `node scripts/repro_future_divergence.mjs` | FDA-R-02 | ~10 s |
| `node scripts/repro_dm_room_acl.mjs` | FDA-R-06 | ~50 s (40 s grinding) |
| `node --experimental-strip-types scripts/repro_room_takeover.mjs` | FDA-R-07 | ~5 s |

`repro_handles_oracle.mjs` and `repro_feed_legacy.mjs` import the real `/home/maciej/radica/shared/handles.js`, `/home/maciej/radica/attester/src/core.js`, `/home/maciej/radica/ui/src/feedVerify.ts`; `repro_room_takeover.mjs` imports the real `shared/roomFold.js`, `ui/src/privateRooms.ts`, `ui/src/crypto.ts`. No forked logic is used for the security-relevant checks; the scripts only build signed inputs and call the shipped functions/WASM.

## Notes

- Direct `validate_state` uses the real wasm with only the two host imports stubbed (`freenet_time.__frnt__time__utc_now` is a no-op because `validate_state` reads no clock; `freenet_contract_io.__frnt__fill_buffer` returns EOF). All update-path evidence goes through the real private node (`fdev execute update`) because `update_state` needs real time.
- `fdev execute put` on a key the node lacks is the first-PUT path (`validate_state` only); `fdev execute update` is the merge path (`update_state`). Evidence distinguishes them.
- `work/powgen` prints a `LogState` JSON for `count` v2 entries with 12-bit PoW; it is deterministic for given args. 10k v2 entries take ~35–40 s single-core.
- **Live-node incident:** see the top of `FINDINGS.md`; one empty feed contract was accidentally published to 7509 before `--port 7531` was pinned. Do not repeat; check `--port` on every `fdev` call.
