# Calliope probe scripts (sandbox-adapted copies)

These are copies of `research/calliope/scripts/*` on the operator host, with a
small path/port adaptation so they can run inside an agent sandbox from the
read-only skill bundle. The canonical originals live in the repo at
`research/calliope/scripts/`; the evidence they produced is under
`research/calliope/evidence/` (selected in `../evidence/`).

## Files

| File | Purpose |
|---|---|
| `probe_lib.py` | Shared helpers: blake3 (`b3cli-bin`), CBOR (`tools/cbor.py`), ed25519 via `openssl`, bincode decode, harness driver, builders, evidence writer |
| `probe_thread.py` | Direct-WASM probes for FDA-C-01, C-03, C-07, N-01, N-03 on the real `calliope_thread.wasm` |
| `probe_board.py` | Direct-WASM probes for FDA-C-02, C-03, C-04, C-06, N-02, N-04 on the real `calliope_board.wasm` |
| `node_probes.py` | On-node confirmation (PUT/UPDATE/GET via `fdev`) on two nodes — **fresh lab testnet only** |
| `start_private_nodes.sh` | Host-only: starts two local-only `freenet local` nodes on ws 7535/7536. **Do not use inside the sandbox** — create a lab testnet with `tools.testnet_create` instead |
| `run_all.sh` | Runs thread + board probes, then node probes if `CALLIOPE_NODE_PORTS` is set or host nodes 7535/7536 answer |
| `b3cli-bin` | Stripped Rust `blake3` CLI (built offline from `b3cli/`; 436 KB so it is below the 512 KiB skill-resource read limit) |
| `b3.sh` | Shell wrapper around `b3cli-bin` |
| `b3cli/` | Tiny Rust source for the blake3 CLI (`Cargo.toml`, `Cargo.lock`, `src/main.rs`) |

## What was adapted

1. `probe_lib.py`: `ROOT`/`BASE`/`EVID`/`KEYS`/`B3`/`HARNESS`/`TC` now honour
   `CALLIOPE_ROOT`, `CALLIOPE_BASE`, `CALLIOPE_EVID`, `CALLIOPE_KEYS`,
   `CALLIOPE_B3`, `CALLIOPE_HARNESS`, `CALLIOPE_TC`. Defaults are the host layout
   (`/home/maciej/freenet-rev`), so the same file still works on the host.
2. `node_probes.py`: node WS ports come from `CALLIOPE_NODE_PORTS=port0,port1`
   (default 7535,7536).
3. `run_all.sh`: runs node probes when `CALLIOPE_NODE_PORTS` is set (the sandbox
   relay is WS, so the host HTTP readiness curl is not used there).

Nothing else in the probe logic was changed.

## Running in the sandbox

The bundle is read-only at `/skills/calliope-reverse/resources/`. Copy a
writable run tree and assemble the expected layout with:

```bash
bash /skills/calliope-reverse/resources/fixtures/setup-sandbox.sh
export CALLIOPE_ROOT=/workspace/calliope-run
cd "$CALLIOPE_ROOT/freenet-loophole/research/calliope"
python3 scripts/probe_board.py
python3 scripts/probe_thread.py
```

Evidence is written to
`$CALLIOPE_ROOT/freenet-loophole/research/calliope/evidence/{board,thread}/`
(freshly generated; the reference results are in `../evidence/`).

On-node probes need **two lab nodes that do not already host the probe
instances**. `sandbox_exec`'s lab relay only reaches the run's **target
testnet**; `/workspace/testnet.json` lists its relay-reachable node WS ports.
`tools.testnet_create` starts an *additional* testnet for workbench-side
import/smoke/logs and retest fixtures, not a new sandbox target. Use the target
if it is fresh enough, or ask the planner/operator for a fresh run/testnet scope:

```bash
export CALLIOPE_NODE_PORTS=port0,port1
python3 scripts/node_probes.py
```

`node_probes.py` PUTs the real general-board state at `9RHR…`, own-key thread
and board instances, then sends State/Delta updates with `fdev --port`. If the
testnet already has a preset imported at the same instance id, the first PUT
merges instead of freshly installing and the baseline differs. If a port is not
reachable via the relay, check `/workspace/testnet.json` and `tools.testnet_get`;
do not expect an agent-created testnet to appear there.

## Requirements inside the sandbox

- `python3`, `node` (for `analysis/board/tests/harness.mjs`), `openssl`, `fdev`.
- `scripts/b3cli-bin` (bundled, 436 KB) — or use `nix shell nixpkgs#b3sum -c b3sum`
  when nix is enabled for the run.
- The bundled `harness/harness.mjs` + `harness/cbor.py` are copied into the run
  tree by `setup-sandbox.sh`; `harness.mjs` uses `BOARD_WASM` (set by
  `probe_lib.py`) and implements the freenet-stdlib 0.8.5 FFI ABI.

## Host (operator) usage

On the host the originals remain unchanged:

```bash
cd research/calliope
python3 scripts/probe_thread.py
python3 scripts/probe_board.py
bash scripts/start_private_nodes.sh   # 2 private local-only nodes, ws 7535/7536
python3 scripts/node_probes.py
```

Never point these at the live node `:7509`; the scripts only use explicit
private/lab ports.
