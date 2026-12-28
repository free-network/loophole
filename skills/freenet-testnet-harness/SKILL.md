---
name: freenet-testnet-harness
description: "Invoke this skill when starting, verifying, importing into, restarting, or tearing down an isolated multi-node Freenet testnet for freenet-loophole attack runs, or when a testnet/import/smoke/restart step fails."
category: workflow
tags: [testnet, harness, freenet, import, restart, persistence, operations, isolation, disk]
vector_ids: []
version: "1.2.0"
updated_at: 2026-12-28
---

# Freenet Testnet Harness

This is the operator guide for the disposable Freenet network every vector runs on. The workbench owns
`freenet-test-network` processes on loopback with isolated data directories; it never mutates a live
network node. Start here before any attack skill.

## When to use

- You need a clean 1-gateway + 2-peer network to prove or retest a vector.
- You must import a Calliope or Radica artifact and verify every node hosts it.
- You need to change an existing testnet's size (add/remove peers or reshape gateways) after creation.
- You need to bring a `stopped`/`failed` testnet back online, or re-provision a running one, under the
  same id/name (`restart`), or stop nodes while keeping the record for later.
- A testnet is stuck in `starting`/`failed`, a node is dead, an import response looks wrong, or a
  create/restart is rejected because the name is already in use or a run targets the testnet.
- You are about to run a destructive vector and need to confirm isolation, disk headroom and node counts.

## Safety and preconditions

1. **Never target the live node on port 7509 — and never point tools at it.** There is no
   `LOOPHOLE_ALLOW_LIVE_MUTATION` switch in this codebase: the workbench only operates on its own
   embedded testnets (it has no external-node registry), and the agent sandbox never mounts host
   loopback, so `127.0.0.1:7509` is unreachable from tool runs. Do not set `FREENET_BIN` or custom
   scripts up to mutate a node outside the lab; use a testnet created by the workbench.
2. **Check disk first.** The previous skills pass aborted on ENOSPC. Run `df -h .` and keep at least
   ~3 GB free; testnet data dirs, evidence and reports all grow under `LOOPHOLE_DATA_DIR`.
3. **One server per address.** The default API is `http://127.0.0.1:8787` (`LOOPHOLE_ADDR`). Do not start a
   second server on the same port; restart the existing one instead.
4. **Default topology is 1 gateway + 2 peers.** Use at least 1+2 for order/split-brain vectors; 1+1 is
   fine for fast single-node probes; 1+0 gives no peer to compare against.
5. Environment knobs: `LOOPHOLE_DATA_DIR` (default `./data`), `LOOPHOLE_URL` for CLI client commands,
   `FREENET_BIN` (default `stdio` = look up `freenet` on `PATH`), `LOOPHOLE_TESTNET_TIMEOUT` (default 90 s),
   `LOOPHOLE_GATEWAYS`/`LOOPHOLE_PEERS`.
6. **Testnet names are unique** across all persisted records (trimmed, case-insensitive), max 80
   chars, no control characters. Explicit duplicate names are rejected (`409`; agent tools return the
   server message); blank/omitted names get an auto `lab-<6hex>` (agent-created default
   `agent-lab-<6hex>`), and auto-derived names get `-2`, `-3`, ... on collision. Do not try to create
   a second network with an existing name — reuse it or give the new one a distinct name.
7. **Testnets persist across workbench restarts.** Records are kept; a testnet whose persisted status
   is `running`/`starting` is re-provisioned automatically on boot under the same id/name/config
   (instances restored from persisted state snapshots). A `stopped`/`failed` testnet stays
   `stopped`/`failed` until restarted. Prefer **stop** + **restart** over creating a replacement: the
   id/name/instances are preserved and runs pinned to that testnet stay valid.

Binaries in this workspace: `freenet` 1.0.0 (`/home/maciej/.local/bin/freenet`) and `fdev`.

## Start / verify / stop

Start a server with an embedded testnet, or start one through the API/CLI against a running server:

```bash
# option A: server + testnet on boot (1 gateway + 2 peers)
# `serve --testnet` ensures a running testnet named `primary`: it reuses/restarts a persisted
# `primary` under the same id/name instead of creating a duplicate, and other persisted running
# testnets are auto-restored on boot.
LOOPHOLE_DATA_DIR=./data freenet-loophole serve --testnet --gateways 1 --peers 2 &

# option B: server already running, then via CLI
LOOPHOLE_URL=http://127.0.0.1:8787 freenet-loophole testnet start --name lab-verify --gateways 1 --peers 2
# or raw HTTP
BASE=http://127.0.0.1:8787
curl -s -X POST $BASE/api/testnets -H 'content-type: application/json' \
  -d '{"name":"lab-verify","gateways":1,"peers":2}'
```

The POST returns a `Testnet` with `status: "starting"`; poll `GET /api/testnets/<id>` until `running` or
`failed`. A duplicate explicit name returns `409` with
`testnet name '<name>' is already in use by testnet <id>; testnet names must be unique` — pick
another name or reuse the existing testnet. Names are trimmed, case-insensitive, max 80 chars and
must not contain control characters; blank/omitted names get an auto `lab-<6hex>`. Read `nodes[]`:
`index`, `role` (`gateway`/`peer`), `ws_url`, `network_port`, `data_dir`, `log_path`, `alive`, plus
`restart_count` and `last_restarted_at` on the record. Once running, run the smoke check and keep its
JSON as environment evidence:

```bash
TN=$(curl -s $BASE/api/testnets | jq -r '.[0].id')
curl -s $BASE/api/testnets/$TN | jq '{id,status,error,nodes:[.nodes[]|{index,role,ws_url,alive}]}'
curl -s -X POST $BASE/api/testnets/$TN/smoke | jq
# expected: {"ok": true, "nodes":[{"index":0,"ws_url":"...","connected":true,"hosted":[...]}, ...], "detail": "..."}
```

`ok: false` or a `connected: false` node means the network is not usable: inspect
`GET /api/testnets/<id>/logs?node=<index>&lines=200` (response `{node, path, lines, tail}`) and node status
before attacking.

## Persistence, stop, remove and restart

Testnet records **persist across workbench restarts** (`data/loophole.db`), and imported-instance
state snapshots are saved under `data/states/` on graceful shutdown, stop, resize, restart and
import and `manual_update`. On boot, testnets whose persisted status is `running`/`starting` are re-provisioned
automatically under the same id/name/config (fresh nodes/ports; instances re-materialized from the
persisted snapshots, falling back to artifact defaults) and emit `testnet` SSE `restarting` /
`restarted` with `automatic: true`; a client connecting while the restore is still running has
`restarting` replayed, so it sees the in-progress state and one completion toast. `stopped`/`failed` testnets stay as they are. `serve --testnet`
ensures a running `primary` (reuses a live persisted one, restarts a persisted
stopped/failed/stale one under the same id/name, or creates one only when none exists — never a
duplicate).

Snapshots read the first live replica that answers; if another live replica matches the persisted
snapshot while the first disagrees (after `manual_update` on one node), the persisted state wins
and is restored onto every node at the next stop/restart/resize. Graceful shutdown bounds the
snapshot wait and closes SSE streams so open UI tabs do not block exit.

Stop keeps the record (restartable later); Remove hard-deletes it:

```bash
# stop nodes, keep the record as status=stopped (instances/state snapshots kept)
curl -s -X POST $BASE/api/testnets/$TN/stop | jq '{id,name,status,restart_count,last_restarted_at}'
LOOPHOLE_URL=$BASE freenet-loophole testnet stop $TN

# restart under the same id/name (running, stopped or failed): fresh nodes, instances restored
curl -s -X POST $BASE/api/testnets/$TN/restart -H 'content-type: application/json' -d '{}' \
  | jq '{id,name,status,nodes:[.nodes[]|{index,role,ws_url,alive}],restart_count,last_restarted_at}'
LOOPHOLE_URL=$BASE freenet-loophole testnet restart $TN

# hard-delete the record (stops any live nodes; instances/findings/evidence kept)
curl -s -X DELETE $BASE/api/testnets/$TN
LOOPHOLE_URL=$BASE freenet-loophole testnet remove $TN
```

Restart keeps `id`, `name`, `binary`, `created_at`, `gateways` and `peers`; it stops the old node
processes, provisions fresh nodes (new `run_root`/ports, node indices from `#0`) and re-materializes
every imported instance: from the state captured from the live nodes when the testnet is running,
or from the persisted state snapshot (fallback artifact default) when it is stopped/failed. The
response is the updated `Testnet` (already `running`); `restart_count` is incremented and
`last_restarted_at` is set. SSE: `testnet` `restarting` (`{testnet, instances, automatic}`) and
`restarted` (`{testnet, instances, all_instances_hosted, automatic}`), plus `instance`
`rematerialized` events. Agent tools: `testnet_stop` keeps the record; `testnet_restart
{testnet_id}` restarts (same agent lab limits; restarting a stopped/failed lab testnet consumes one
of the 3 running/starting slots); `testnet_create` rejects an explicit duplicate name and suffixes
auto-derived names.

Rules and failure modes:

- `404` unknown testnet; `409` when the testnet is still `starting`, is already being re-provisioned
  (resize/restart in flight), or is running with an active run targeting it; `500` when the fresh
  network cannot be provisioned (the record is marked `failed`).
- `POST .../stop` and `DELETE` → `409` while a resize/restart is in flight (the UI replaces Stop
  with a disabled "Restarting…" button during a re-provisioning). `DELETE` is a hard delete: the id can
  no longer be fetched or restarted; instance records, persisted snapshots, findings and evidence
  are kept.
- A running testnet with an active run cannot be restarted/resized (`409`) while the run targets it;
  stopping is not blocked by the API but interrupts the run. Let the run finish or cancel it first.
  A stopped/failed testnet can always be restarted; because it keeps its id/name, runs pinned to it
  can continue once it is running again.
- Resizing is still only for running testnets; `restart` is the recovery path for stopped/failed
  ones.

## Resize after creation

A Freenet test network's topology is fixed when its node processes launch, so the workbench
resizes by **re-provisioning the same `Testnet` record** (id, name, binary and `created_at` kept)
with the requested size:

```bash
# add a peer to a running testnet (missing fields keep their current value)
curl -s -X PATCH $BASE/api/testnets/$TN -H 'content-type: application/json' -d '{"peers":3}'
# alias + CLI
curl -s -X POST $BASE/api/testnets/$TN/resize -H 'content-type: application/json' -d '{"gateways":2,"peers":2}'
LOOPHOLE_URL=$BASE freenet-loophole testnet resize $TN --peers 3
```

What happens: the server snapshots the current state of every imported instance from the old nodes
(GET, preferring nodes recorded as hosting it; stale records fall back to the persisted state
snapshot, then the artifact initial state), stops the old processes, builds a fresh network with the new gateway/peer counts (new
`run_root` and ports, node indices restart at `#0`), and re-materializes each instance with the
captured state via PUT + GET on **every** new node. `inst_*` ids and `state_hash`/`state_len` are
preserved; records gain `resized_at`, `resize_state_source`/`resize_state_from_node` metadata and
fresh `per_node`/`hosted_nodes`/`imported_nodes`; the captured state is also persisted so a later
stop/restart/restore can re-materialize it. Runs, findings and evidence are untouched. The
response is the updated `Testnet` (already `running`); the UI Resize modal shows a live size preview
and never submits an unchanged or invalid topology.

Rules and failure modes:

- Only a **running** testnet can be resized. Starting/stopped/failed → `409`; unknown id → `404`;
  no-op, out-of-range or invalid topology → `400`.
- `gateways` 1–8 (UI 1–5), `peers` 0–16 (UI 0–12). **A network with more than one gateway needs at
  least one peer** to connect the gateways (the builder gives gateways no peer list; with 0 peers
  they never connect). This is enforced for creation too.
- An **active run** targeting the testnet blocks resize (`409`); let it finish or cancel it.
- A testnet already being resized/restarted rejects concurrent resize/restart/stop (`409`); the
  guard is released when the request finishes.
- Provisioning retries once automatically with fresh ports if the build fails; a node that exits
  during startup fails fast with the node id and the logs in `peer.log`/`data/testnets/` instead of
  burning the connectivity timeout.
- If the rebuild itself fails, the record is marked `failed` and the old nodes are already gone;
  restart it (`POST .../restart`) or spawn a new testnet. A stopped/failed testnet cannot be
  resized.

Verify after resize: `GET /api/testnets/$TN` shows the new size and node roles, `POST .../smoke`
returns `ok: true` with every imported instance hosted on all nodes, and `GET /api/instances` shows
`imported_nodes` covering the new node indices plus the resize metadata.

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
  Check `which freenet` / `FREENET_BIN`, the node logs, and free ports before retrying. Provisioning
  retries once automatically; a node that exits during startup (e.g. "Port ... already in use") now
  fails fast with its node id.
- Resize failing with `409`: the testnet is starting/stopped, an active run targets it, or another
  resize/stop is in flight. Resize failing with `500`: the fresh network could not be built — inspect
  the testnet's `error`, logs and `data/testnets/`, then restart the failed record or spawn a new
  network.
- Restart failing with `409`: the testnet is still `starting`, a resize/restart is in flight, or a
  running testnet has an active run targeting it. Restart failing with `500`: the fresh network
  could not be built (record marked `failed`) — inspect `error`/logs, fix the cause, then
  `restart` again. `stop` failing with `409` means a resize/restart is in flight; `404` means the
  id is unknown or was removed.
- Create failing with `409`: the name is already in use by another testnet record (running,
  stopped or failed); pick a different name or reuse the existing testnet. `400`: name longer than
  80 chars / control characters, or invalid gateways/peers topology.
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
- [ ] when a testnet was stopped/restarted/auto-restored: `restart_count`, `last_restarted_at`,
      `restart_state_source` per instance and smoke JSON after the restart.
- [ ] `df -h` snapshots before and after, and confirmation that no node outside the testnet (e.g. 7509) was contacted.

## Pitfalls

- **Disk full / partial writes:** a full disk can truncate evidence or DB files. Stop the testnet, free
  space, and rerun; never trust artifacts written during ENOSPC.
- **Reusing a real artifact for a signed vector:** you do not have the production owner key. Use a lab
  preset and fresh params; a real-params test cannot forge admin pins/removals.
- **Persisted testnets auto-restore on boot**: if you want a clean slate, `stop` or `remove` testnets
  you no longer need (a `stopped`/`failed` record stays down; a `running` one comes back). Stale run
  dirs/processes from a hard crash can hold ports and disk — list testnets, stop/remove the ones you
  do not want restored, and clean `data/testnets/` before retry.
- **Compose vs literal state:** re-serializing CBOR yourself can change bytes. Prefer the contract's own
  output or canonical encoders (see `freenet-contract-state-engineering`).
- **Don't cite a testnet timeout as a vector failure.** Re-run on a healthy network.

## Related

`freenet-vector-catalog`, `freenet-contract-state-engineering`, `evidence-and-findings`,
`loophole-pipeline-usage`, and the per-contract skills (`calliope-*`, `radica-*`).
