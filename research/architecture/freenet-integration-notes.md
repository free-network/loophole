# Freenet integration notes (verified from sources, 2026-12-26)

These are the facts implementation agents should rely on for `freenet.rs`. Sources are local registry checkouts and the repo; line numbers approximate but files are named.

## 1. Environment

| Item | Value | Source |
|---|---|---|
| Node binary | `/home/maciej/.local/bin/freenet`, **1.0.0 (7907b3fce619)**, build 2026-12-25 | `freenet --version` |
| Node mode | `freenet network` / `freenet local`; WS/HTTP API default port 7509 loopback (`::1` + `127.0.0.1`); flags `--ws-api-port`, `--ws-api-address`, `--network-port`, `--data-dir`, `--config-dir`, `--is-gateway`, `--transport-keypair`, `--skip-load-from-network` | `freenet local --help`; `freenet-test-network` builder args |
| Node client API | WS at `/v1/contract/command?encodingProtocol=native` (and v2 path); binary frames = **bincode 1.x** of `ClientRequest` / `HostResult`; responses may be streamed for >512 KiB | `freenet-stdlib-0.12.4/src/client_api/regular.rs`, `streaming.rs`; `freenet-core/crates/core/src/client_events/websocket.rs:824` |
| Node web serving | `GET /v1/contract/web/{key}/` and `/{*path}` (v1), `/v2/contract/web/...` | `freenet-core/crates/core/src/server/client_api/v1.rs:26-32` |
| Host stdlib | `freenet-stdlib = "0.12.1"` (workspace), features `net`; latest in registry 0.12.4 | `freenet-core/Cargo.toml:250`, `crates/core/Cargo.toml:268` |
| Test network crate | `freenet-test-network 0.1.25` (0.1.24 also cached), LGPL-3.0-only; depends on `freenet-stdlib 0.1.29` (ContractKey only) and `tokio-tungstenite 0.27` | crate `Cargo.toml.orig`; `probes/net-spike/Cargo.lock` |
| Skeleton probe | `probes/net-spike` already builds/runs: 1 gateway + 2 peers with `FreenetBinary::Path`, prints ws/data dirs, sleeps | `probes/net-spike/src/main.rs` |

`freenet-test-network`'s stdlib 0.1.40 in the lockfile is fine (only `ContractKey` re-export); our client should depend on **freenet-stdlib 0.12.4** and `tokio-tungstenite = "0.27"` to match the host. Check `cargo tree` if duplicate `freenet-stdlib` versions cause type mismatch (use `freenet_test_network::ContractKey` only if needed; avoid mixing 0.1.x types with 0.12.x client types — they are different crates in the graph; keep contract identity math in our own code/blake3).

## 2. `freenet-test-network` API (what we can/can't do)

From `~/.cargo/registry/src/index.crates.io-*/freenet-test-network-0.1.25/src/`:

- `TestNetwork::builder() -> NetworkBuilder` (full path `freenet_test_network::TestNetwork`; `FreenetBinary::Path(PathBuf)`):
  - `.gateways(n)` `.peers(n)` `.binary(FreenetBinary)` `.backend(Backend::Local|DockerNat(...))`
  - `.preserve_temp_dirs_on_failure(bool)` `.preserve_temp_dirs_on_success(bool)`
  - `.require_connectivity(f64)` `.connectivity_timeout(Duration)` `.min_connections(n)` `.max_connections(n)` `.start_stagger(Duration)`
  - `.gateway_extra_args(i, args)` / `.peer_extra_args(i, args)` / `.extra_args_all(args)` (hooks for host-level experiments)
  - `.build().await -> Result<TestNetwork>` (also `build_sync`)
- `TestNetwork` (`network.rs:49`): fields `gateways: Vec<TestPeer>`, `peers: Vec<TestPeer>`, `min_connectivity`, `run_root`, optional docker backend. Methods:
  - `gateway(i) -> &TestPeer`, `peer(i) -> &TestPeer`, `gateway_ws_urls()`, `peer_ws_urls()`
  - `wait_until_ready()`, `wait_until_ready_with_timeout(Duration)`
  - `check_connectivity_detailed() -> ConnectivityStatus`
  - `topology() -> Result<NetworkTopology>`, `export_for_viz()`, `collect_diagnostics() -> NetworkDiagnosticsSnapshot`, `ring_snapshot()`, `write_ring_visualization*`
  - `dump_logs(filter)`, `dump_connection_logs()`, `run_root() -> &Path`
  - **No `Clone`, no `Drop` impl of its own, no per-peer restart/spawn, no `&mut` accessor in the public API except through `TestPeer` fields being private** — `TestPeer::kill(&mut self)` exists, but `TestNetwork` gives only `&TestPeer`, so in practice stop = drop the whole `TestNetwork`.
- `TestPeer` (`peer.rs`): `ws_url() -> "ws://127.0.0.1:{ws_port}/v1/contract/command"`, `id()` (`gw0`, `peer0`, …), `is_gateway()`, `network_address()`, `network_port()`, `socket_address()`, `data_dir_path()`, `log_path() -> data_dir/peer.log`, `read_logs() -> Result<Vec<LogEntry>>`, `is_running()`, `kill(&mut)`, `location()`. ws port is private; derive HTTP base from `ws_url()` by parsing port, or from `socket_address`/ws URL.
- Process spawn (`builder.rs:690-790`, `process.rs`): runs `freenet network --data-dir <dir> --config-dir <dir> --ws-api-port <p> --network-address 127.<a>.<b>.1 --network-port <p> --public-network-address ... --public-network-port ... --skip-load-from-network [--is-gateway] --transport-keypair <dir>/keypair.pem`; per-peer `gateways.toml` with gateway addresses/public keys; `FREENET_TELEMETRY_ENABLED=false`; stdout/stderr to `peer.log`; `RUST_LOG` inherited from our process (default `info`).
- **Base/run dirs** (`builder.rs:1047-1095`): `FREENET_TEST_NETWORK_BASE_DIR` env or `/tmp/freenet-test-networks`; `cleanup_old_runs(base, 5)` keeps the 5 newest run dirs; `run_root` has `<peer data dirs>`, `peer.log`, `run_status.txt`; on success/failure with preserve=true it calls `preserve_network_state` (copies to `/tmp/freenet-test-network-<timestamp>/` per README) — **preserve behavior can duplicate dirs; set `FREENET_TEST_NETWORK_BASE_DIR=<data>/testnets` and inspect what exists**. If preserve=false, check whether run dir is deleted at the end of `build`/guard (source `RunStatusGuard`/`TempDir` at 1213+); safest: keep `preserve_dirs=true` and clean ourselves.
- **Process lifetime:** `LocalProcess::drop` kills + waits the child (`process.rs:57`); `TestNetwork` owns `TestPeer`s → dropping the `TestNetwork` kills L1 children. A SIGKILL/crash of our server does **not** run Drop → orphan `freenet` processes can survive (no parent-death signal). Record `run_root`/node ports; on startup, probe recorded ws ports and offer cleanup; `pkill` only if matching our run_root (careful).
- **Ports** are allocated by binding UDP port 0; ws and network ports are separate; loopback IPs deterministic per index (`127.a.b.1`); no conflict handling beyond OS.
- `release`/`build` default: `Networks` builder waits for connectivity (default ratio/timeout in `builder.rs`; we pass `connectivity_timeout(60s)`). Startup cost ~seconds; 1+2 worked in `probes/net-spike` (15 s sleep after READY).

**Local vs network:** test-network runs `freenet network` with `--skip-load-from-network`, so it's a private network (gateway + peers), no public network traffic. Good for isolation.

## 3. `freenet-stdlib 0.12.4` client types

`src/client_api/regular.rs`:
- `WebApi::start(connection: WebSocketStream<MaybeTlsStream<TcpStream>>) -> WebApi`; `send(ClientRequest<'static>)`, `recv() -> HostResult` (transparently reassembles streams), `recv_stream()`, `disconnect`. No `connect()` helper — dial with `tokio_tungstenite::connect_async(url)` and pass the stream.
- `WebApi` encodes each request with `bincode::serialize(&req)` (line ~384); if `msg.len() > CHUNK_THRESHOLD` (512 KiB, `streaming.rs:17`) it sends `ClientRequest::StreamChunk{stream_id,index,total,data}` frames; response payloads may arrive as `StreamHeader` + `StreamChunk`; `MAX_TOTAL_CHUNKS=256` (64 MiB), `MAX_CONCURRENT_STREAMS=8`.

`src/client_api/client_events.rs`:
```rust
pub enum ClientRequest<'a> {
    DelegateOp(DelegateRequest<'a>),
    ContractOp(ContractRequest<'a>),
    Disconnect { cause: Option<Cow<'static, str>> },
    Authenticate { token: String },
    NodeQueries(NodeQuery),
    Close,
    StreamChunk { stream_id: u32, index: u32, total: u32, data: Bytes },
}
pub enum ContractRequest<'a> {
    Put { contract: ContractContainer, state: WrappedState, related_contracts: RelatedContracts<'a>, subscribe: bool, blocking_subscribe: bool },
    Update { key: ContractKey, data: UpdateData<'a> },
    Get { key: ContractInstanceId, return_contract_code: bool, subscribe: bool, blocking_subscribe: bool },
    Subscribe { key: ContractInstanceId, summary: Option<StateSummary<'a>> },
    Unsubscribe { key: ContractInstanceId },
}
pub enum ContractResponse<T = WrappedState> {
    GetResponse { key: ContractKey, contract: Option<ContractContainer>, state: T },
    PutResponse { key: ContractKey },
    UpdateNotification { key: ContractKey, update: UpdateData<'static> },
    UpdateResponse { key: ContractKey, summary: StateSummary<'static> },
    SubscribeResponse { key: ContractKey, subscribed: bool },
    NotFound { instance_id: ContractInstanceId },
    UnsubscribeResponse { instance_id: ContractInstanceId, was_subscribed: bool },
}
pub enum NodeQuery { ConnectedPeers, SubscriptionInfo, NodeDiagnostics { config: NodeDiagnosticsConfig }, NeighborHostingInfo }
```
`src/contract_interface/update.rs`: `UpdateData::{State, Delta, StateAndDelta{state,delta}, RelatedState{related_to,state}, RelatedDelta{...}, RelatedStateAndDelta{...}}` — this is what we send to exercise merge paths (`State` branch etc.). `State`/`StateDelta` are byte wrappers (`From<Vec<u8>>`/`into_bytes`).

`src/versioning.rs:217`: `ContractContainer::Wasm(ContractWasmAPIVersion::V1(WrappedContract))`; methods `key()`, `id()`, `params()`, `data()` (raw wasm); `TryFrom<(&Path, Parameters)>` loads versioned path. `WrappedContract::new(Arc<ContractCode>, params)`; `ContractCode` from raw wasm (`ContractCode::from(Vec<u8>)` / `load_versioned_from_path` — inspect `contract_interface` for exact constructors before coding). Do **not** pass the `pkg_*.wasm` packaged form (`u64le 0 ‖ code_hash ‖ raw_wasm`) unless `ContractCode` strips it; `target-contract/site/contracts/*.wasm` are raw wasm and blake3(raw)=code hash (verified in prior RE). If you use `ContractContainer::try_from((path, params))`, test whether it expects the packaged/versioned form; prefer constructing from raw bytes explicitly and assert `key().code_hash() == blake3(raw)`.

`NodeQuery::NodeDiagnostics{config}` / `ConnectedPeers` are reachable over WS; `TestNetwork` diagnostics cover embedded nodes. `Get` with `return_contract_code:true` yields the wasm (`contract: Some(ContractContainer)`) and state — used for live import.

Contract identity math (consistent across prior RE; confirm on node):
- `code_hash = blake3(raw_wasm)`; `instance_id = blake3(code_hash_be_bytes ‖ params_bytes)`; base58 (Bitcoin alphabet) of the 32-byte instance id is the user address; full `ContractKey` = code hash + params.
- Calliope params: board `0x01‖owner32‖slug`; thread `0x01‖owner32‖nonce16‖tag`; blob = 32-byte blake3(state); web container = 32-byte ed25519 pubkey.
- Web container state: `u64be meta_len ‖ CBOR{version:u32,signature:64} ‖ u64be web_len ‖ xz(tar)`; sig over `version_be4 ‖ xz_bytes`.

## 4. Wire-capture recommendation

1. **Primary:** own `NodeClient` on `tokio-tungstenite` + `bincode 1.3.3` + stdlib types. Send/receive binary frames; record request bytes and reassembled response bytes (plus chunk metadata); decode with `bincode::deserialize::<HostResult>`. Handle stream chunking per `client_api/streaming.rs` (or at least detect `StreamHeader` and reassemble; test with a >512 KiB state, e.g. a web container state of ~209 KiB is below threshold; board/thread are <400 KiB; a blob can be larger, so test chunking before relying on it).
2. **Fallback:** `WebApi` for typed ops; capture logical request/response by re-serializing with `bincode::serialize` and storing `wire_exact=false`. Do not block M1 on chunk handling if large states are not needed; implement chunk reassembly in M2.
3. **Node error shape:** `HostResult = Result<HostResponse, ClientError>` (bincode); contract validation/update errors arrive as `HostResponse::ContractResponse` errors or `ClientError` with the contract's `ContractError` message; capture the exact string (`"thread over post cap"`, `"posts not canonically ordered"`, `"version must increase"`, `"post present despite its removal"`, etc. — see prior RE reports). Timeout ≠ rejection.
4. **PUT vs UPDATE semantics (prior RE):** PUT to an existing instance is treated as merge/update; fresh params are needed to exercise `validate_state`. For fresh-PUT experiments create a new sandbox instance (fresh owner/slug/nonce) or a fresh testnet; never reuse a key for two validate-state tests.
5. **Seed across nodes:** in a private testnet, `Put` on gateway then `Get` on each peer (wait/poll) is the realistic propagation path; `Put` directly to each node with identical canonical bytes is the deterministic seeding path. Record both attempts; if a node lacks the contract after timeout, retry PUT to that node (bounded). Use `Subscribe` if you need update notifications for order/convergence vectors.

## 5. Testnet lifecycle caveats (encode in code/comments)

- Set env `FREENET_TEST_NETWORK_BASE_DIR` **at process startup** (before any `build()`); it is read when building. Our data root: `<data>/testnets`.
- Keep `preserve_temp_dirs_on_failure(true)` and `preserve_temp_dirs_on_success(true)`; record `run_root`; copy needed `peer.log` excerpts into evidence before stopping/cleaning.
- `cleanup_old_runs` keeps only the 5 newest run roots in the base dir — after 6 testnets, older evidence dirs may vanish; never rely on run_root for evidence (copy blobs/logs into CAS).
- `TestNetwork` is not `Clone`; build takes seconds; stop = drop; whole-network restart only. Map `POST /api/testnets/{id}/stop` to dropping/actor reset and marking nodes offline.
- Orphan processes after a crash: no PDEATHSIG; on startup, read previous testnets/nodes (ports/data dirs) and check `is_running` via WS ping; mark stopped; optional cleanup by matching `freenet` processes whose `--data-dir` is under our recorded `run_root` (never blanket `pkill freenet` — a user's 7509 node may be running).
- External node guard: `read_only` default true for `role='external'`; `NodeBackend` refuses PUT/UPDATE on read-only nodes; hard deny for ws port 7509 unless `LOOPHOLE_ALLOW_LIVE_MUTATION=1` + scope + approval. Never send `Authenticate`/tokens to unknown nodes.
- Node 1.0.0's `--network-address`/`--network-port`/`--public-network-*` args and `--skip-load-from-network` are handled by the crate; don't duplicate them. Use `.extra_args_all()`/`.peer_extra_args()` only for host-level experiments.
- Node logs: `TestPeer::read_logs()` returns `Vec<LogEntry>`; `log_path()` is `data_dir/peer.log`; read directly/tail for the UI.

## 6. Things to verify early (spike checklist before M1 coding)

1. Build/run `probes/net-spike` (already present): confirm 1+2 network comes up and ws URLs respond in this environment (it was the prior successful probe).
2. With a tiny Rust test or `python3 tools/ws_probe`: open WS to `net.gateway(0).ws_url()`, send bincode `ClientRequest::NodeQueries(ConnectedPeers)` and `Get` on a known test contract; confirm decoding with `freenet-stdlib 0.12.4` types and `bincode 1.3.3`.
3. Construct a sandbox PUT: `ContractContainer::Wasm(ContractWasmAPIVersion::V1(WrappedContract::new(ContractCode::from(raw_wasm), params)))`, state = minimal valid CBOR; `Put`; confirm `PutResponse`; `Get{return_contract_code:true}` returns same code hash; `GET` on peers.
4. Send an `Update` with `UpdateData::State(bytes)` and a `Delta(bytes)`; capture exact `UpdateResponse`/error strings.
5. Confirm `code_hash = blake3(raw wasm)` and `instance = blake3(code_hash_32 ‖ params)` against `target-contract` known values (board general `9RHRiFk4…`; thread `ANYP3Liv…`, `3rS9sWEAdp3…`).
6. Measure startup time and stop behavior; confirm child processes are killed on drop and check for orphans.
7. Test a >512 KiB state PUT/GET (e.g., a padded blob/state) to validate chunk handling before relying on web-container/large states.
