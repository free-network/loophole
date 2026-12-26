---
name: freenet-testnet-harness
description: "Invoke this skill when starting, verifying, importing into, or tearing down an isolated multi-node Freenet testnet for freenet-loophole attack runs, or when a testnet/import/smoke step fails."
category: workflow
tags: [testnet, harness, freenet, import, operations, isolation, disk]
vector_ids: []
version: "1.0.0"
updated_at: 2026-12-26
---

# Freenet Testnet Harness

This is the operator guide for the disposable Freenet network every vector runs on. The workbench owns
`freenet-test-network` processes on loopback with isolated data directories; it never mutates a live
network node. Start here before any attack skill.

## When to use

- You need a clean 1-gateway + 2-peer network to prove or retest a vector.
- You must import a Calliope or Radica artifact and verify every node hosts it.
- A testnet is stuck in `starting`/`failed`, a node is dead, or an import response looks wrong.
- You are about to run a destructive vector and need to confirm isolation, disk headroom and node counts.

## Safety and preconditions

1. **Never target the live node on port 7509.** The workbench denies mutations to `127.0.0.1:7509` unless
   `LOOPHOLE_ALLOW_LIVE_MUTATION=1` is deliberately set. Do not set it for lab work.
2. **Check disk first.** The previous skills pass aborted on ENOSPC. Run `df -h .` and keep at least
   ~3 GB free; testnet data dirs, evidence and reports all grow under `LOOPHOLE_DATA_DIR`.
3. **One server per address.** The default API is `http://127.0.0.1:8787` (`LOOPHOLE_ADDR`). Do not start a
   second server on the same port; restart the existing one instead.
4. **Default topology is 1 gateway + 2 peers.** Use at least 1+2 for order/split-brain vectors; 1+1 is
   fine for fast single-node probes; 1+0 gives no peer to compare against.
5. Environment knobs: `LOOPHOLE_DATA_DIR` (default `./data`), `LOOPHOLE_URL` for CLI client commands,
   `FREENET_BIN` (default `stdio` = look up `freenet` on `PATH`), `LOOPHOLE_TESTNET_TIMEOUT` (default 90 s),
   `LOOPHOLE_GATEWAYS`/`LOOPHOLE_PEERS`.

Binaries in this workspace: `freenet` 1.0.0 (`/home/maciej/.local/bin/freenet`) and `fdev`.

## Start / verify / stop

Start a server with an embedded testnet, or start one through the API/CLI against a running server:

```bash
# option A: server + testnet on boot (1 gateway + 2 peers)
LOOPHOLE_DATA_DIR=./data freenet-loophole serve --testnet --gateways 1 --peers 2 &

# option B: server already running, then via CLI
LOOPHOLE_URL=http://127.0.0.1:8787 freenet-loophole testnet start --name lab --gateways 1 --peers 2
# or raw HTTP
BASE=http://127.0.0.1:8787
curl -s -X POST $BASE/api/testnets -H 'content-type: application/json' \
  -d '{"name":"lab","gateways":1,"peers":2}'
```

The POST returns a `Testnet` with `status: "starting"`; poll `GET /api/testnets/<id>` until `running` or
`failed`. Read `nodes[]`: `index`, `role` (`gateway`/`peer`), `ws_url`, `network_port`, `data_dir`,
`log_path`, `alive`. Once running, run the smoke check and keep its JSON as environment evidence:

```bash
TN=$(curl -s $BASE/api/testnets | jq -r '.[0].id')
curl -s $BASE/api/testnets/$TN | jq '{id,status,error,nodes:[.nodes[]|{index,role,ws_url,alive}]}'
curl -s -X POST $BASE/api/testnets/$TN/smoke | jq
# expected: {"ok": true, "nodes":[{"index":0,"ws_url":"...","connected":true,"hosted":[...]}, ...], "detail": "..."}
```

`ok: false` or a `connected: false` node means the network is not usable: inspect
`GET /api/testnets/<id>/logs?node=<index>&lines=200` (response `{node, path, lines, tail}`) and node status
before attacking.

## Import and inspect contracts

`POST /api/testnets/<id>/import` takes `ImportContractRequest`:

```bash
curl -s -X POST $BASE/api/testnets/$TN/import -H 'content-type: application/json' \
  -d '{"artifact_id":"preset-calliope-thread-rooms","name":"rooms-thread"}' | jq
# -> ContractInstance {id, artifact_id, testnet_id, kind, instance_id_b58, params_hex, imported_nodes, state_hash}
```

- Use a **lab preset** whenever the vector needs an owner key (`preset-calliope-board-lab`,
  `preset-calliope-thread-lab`); lab presets derive params from the workbench's test key.
- Use a **real preset** (`preset-calliope-board-general`, `preset-calliope-thread-rooms`,
  `preset-calliope-web`, `preset-freepic-blob`, `preset-radica-feed`, `preset-radica-log-handles`,
  `preset-radica-log-reports`, `preset-radica-log-dm`) to mirror production state and params.
- Override `params_hex` / `state_hex` to create a fresh controlled instance; `all_nodes` defaults to
  `true` and must stay true for multi-node vectors (the importer PUTs every node and GETs back).
- A wrong `params_hex` with a fixed `state_hex` yields a different `instance_id` (or a validation reject
  for content-addressed contracts such as blobs). Treat an unexpected `instance_id_b58` as a failure.

Inspect state per node: `GET /api/instances/<id>/state?node=<index>` returns
`{state_b64, state_hex_prefix, state_len, state_hash, summary_hex?}`. Compare `state_hash` across nodes to
detect divergence. Manual writes use `POST /api/instances/<id>/manual-update` with
`{kind, data_hex, node_index}` when a vector does not provide a high-level runner.

## Expected outputs and failure handling

- `running` + smoke `ok: true` + every node `hosted` containing the imported instance = ready.
- `status: failed` (with `error`): usually a missing/bad binary, port collision, or connectivity timeout.
  Check `which freenet` / `FREENET_BIN`, the node logs, and free ports before retrying.
- Import failing on a node: inspect that node's logs and `GET /api/instances`; do not proceed with a
  partial import for a divergence vector, because "missing on one node" is not the finding.
- A dead node after start must be recorded and the testnet replaced; never reinterpret a transport
  failure as a successful exploit.

## Evidence checklist

- [ ] `freenet --version`, binary path, testnet request/response, `run_root`, node list (`ws_url`,
      `data_dir`, `log_path`), gateway/peer counts.
- [ ] smoke JSON and per-node log excerpts for the active cases.
- [ ] imported artifact id, params hex, instance id, `imported_nodes`, per-node `state_hash` before the
      attack.
- [ ] `df -h` snapshots before and after, and confirmation that port 7509 was untouched.

## Pitfalls

- **Disk full / partial writes:** a full disk can truncate evidence or DB files. Stop the testnet, free
  space, and rerun; never trust artifacts written during ENOSPC.
- **Reusing a real artifact for a signed vector:** you do not have the production owner key. Use a lab
  preset and fresh params; a real-params test cannot forge admin pins/removals.
- **Stale testnets from a crash** hold ports and disk; list, stop, and clean `data/testnets/` before retry.
- **Compose vs literal state:** re-serializing CBOR yourself can change bytes. Prefer the contract's own
  output or canonical encoders (see `freenet-contract-state-engineering`).
- **Don't cite a testnet timeout as a vector failure.** Re-run on a healthy network.

## Related

`freenet-vector-catalog`, `freenet-contract-state-engineering`, `evidence-and-findings`,
`loophole-pipeline-usage`, and the per-contract skills (`calliope-*`, `radica-*`).
