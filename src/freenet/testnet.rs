//! Multi-node Freenet testnet lifecycle.
//!
//! A testnet is one gateway plus `peers` regular peers, all loopback and isolated, started
//! through `freenet_test_network::TestNetwork` with a random-port allocator and a separate data
//! directory per node. Owning the `TestNetwork` in [`crate::state::LiveTestnet`] keeps the child
//! `freenet` processes alive; dropping it stops them.

use crate::freenet::contracts;
use crate::freenet::ws::WsClient;
use crate::model::*;
use crate::state::{AppState, LiveTestnet};
use anyhow::{anyhow, Result};
use freenet_test_network::{FreenetBinary, TestNetwork};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Hard limits for a testnet topology. `create_testnet_record` clamps to these and resize
/// rejects values outside them so an existing network is never silently changed to a different
/// size than requested.
pub const MIN_GATEWAYS: usize = 1;
pub const MAX_GATEWAYS: usize = 8;
pub const MAX_PEERS: usize = 16;
/// Maximum length of a testnet name in Unicode scalar values.
pub const MAX_TESTNET_NAME_CHARS: usize = 80;

/// Why a requested testnet name was rejected.
#[derive(Debug, thiserror::Error)]
pub enum TestnetNameError {
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Duplicate(String),
}

fn validate_testnet_name(raw: &str) -> std::result::Result<String, TestnetNameError> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(TestnetNameError::Invalid(
            "testnet name must not be empty".into(),
        ));
    }
    let n = name.chars().count();
    if n > MAX_TESTNET_NAME_CHARS {
        return Err(TestnetNameError::Invalid(format!(
            "testnet name is too long ({n} chars; max {MAX_TESTNET_NAME_CHARS})"
        )));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(TestnetNameError::Invalid(
            "testnet name must not contain control characters".into(),
        ));
    }
    Ok(name.to_string())
}

fn name_taken_by(state: &AppState, name: &str, except_id: Option<&str>) -> Result<Option<String>> {
    let key = name.trim().to_lowercase();
    Ok(state
        .db
        .list_testnets()?
        .into_iter()
        .find(|t| Some(t.id.as_str()) != except_id && t.name.trim().to_lowercase() == key)
        .map(|t| t.id))
}

/// Look up one testnet by its unique name (trimmed, case-insensitive).
pub fn find_testnet_by_name(state: &AppState, name: &str) -> Result<Option<Testnet>> {
    state.db.get_testnet_by_name(name.trim())
}

/// Resolve the name for a new testnet: an explicit name is validated and must be
/// unique (case-insensitive across all persisted testnet records); an omitted or
/// blank name gets a fresh unique `lab-<6hex>`.
pub fn resolve_new_testnet_name(
    state: &AppState,
    raw: Option<&str>,
) -> std::result::Result<String, TestnetNameError> {
    if let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) {
        let name = validate_testnet_name(raw)?;
        if let Some(existing) = name_taken_by(state, &name, None)
            .map_err(|e| TestnetNameError::Invalid(format!("{e:#}")))?
        {
            return Err(TestnetNameError::Duplicate(format!(
                "testnet name '{name}' is already in use by testnet {existing}; testnet names must be unique"
            )));
        }
        return Ok(name);
    }
    for _ in 0..64 {
        let candidate = format!(
            "lab-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..6]
        );
        if name_taken_by(state, &candidate, None)
            .map_err(|e| TestnetNameError::Invalid(format!("{e:#}")))?
            .is_none()
        {
            return Ok(candidate);
        }
    }
    Err(TestnetNameError::Invalid(
        "could not generate a unique testnet name".into(),
    ))
}

/// Make an auto-derived testnet name unique by appending `-2`, `-3`, ... when
/// needed (used for asset/retest/auxiliary/agent-derived names). Explicit
/// operator/agent-supplied names use [`resolve_new_testnet_name`] and are
/// rejected when already in use.
pub fn unique_testnet_name(state: &AppState, desired: &str) -> Result<String> {
    let base = validate_testnet_name(desired).map_err(|e| anyhow!("{e}"))?;
    if name_taken_by(state, &base, None)?.is_none() {
        return Ok(base);
    }
    let mut n = 2u32;
    loop {
        let suffix = format!("-{n}");
        let max_base = MAX_TESTNET_NAME_CHARS.saturating_sub(suffix.chars().count());
        let truncated: String = base.chars().take(max_base).collect();
        let candidate = format!("{}{}", truncated.trim_end(), suffix);
        if name_taken_by(state, &candidate, None)?.is_none() {
            return Ok(candidate);
        }
        n += 1;
    }
}

fn live_node_from_peer(peer: &freenet_test_network::TestPeer, index: usize) -> NodeInfo {
    NodeInfo {
        index,
        role: if peer.is_gateway() { "gateway".into() } else { "peer".into() },
        id: peer.id().to_string(),
        ws_url: peer.ws_url(),
        network_port: peer.network_port(),
        data_dir: peer.data_dir_path().display().to_string(),
        log_path: peer.log_path().display().to_string(),
        alive: true,
        hosted: vec![],
    }
}

/// Wait until every node's WebSocket listener accepts TCP connections. A 0-peer auxiliary
/// network reports 0% connectivity and `wait_until_ready` returns before the WS listener is up,
/// so without this probe the first import can race the still-starting process.
async fn wait_ws_ready(nodes: &[NodeInfo], timeout: Duration) -> Result<()> {
    fn addr_of(ws: &str) -> Option<std::net::SocketAddr> {
        let rest = ws.strip_prefix("ws://").or_else(|| ws.strip_prefix("wss://"))?;
        let hostport = rest.split('/').next()?;
        hostport.parse().ok()
    }
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let mut all_ok = true;
        for n in nodes {
            let Some(addr) = addr_of(&n.ws_url) else {
                all_ok = false;
                break;
            };
            match tokio::time::timeout(Duration::from_millis(500), tokio::net::TcpStream::connect(addr)).await {
                Ok(Ok(_)) => {}
                _ => {
                    all_ok = false;
                    break;
                }
            }
        }
        if all_ok {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(anyhow!("testnet node WebSocket listeners did not become reachable within {}s", timeout.as_secs()));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Validate a topology before any process is spawned. Multiple gateways are only connected
/// through peers (gateways are not given each other's addresses at boot), so a network with
/// more than one gateway needs at least one peer; otherwise it can never reach full connectivity.
pub fn validate_topology(gateways: usize, peers: usize) -> Result<()> {
    if !(MIN_GATEWAYS..=MAX_GATEWAYS).contains(&gateways) {
        return Err(anyhow!(
            "gateways must be between {MIN_GATEWAYS} and {MAX_GATEWAYS} (requested {gateways})"
        ));
    }
    if peers > MAX_PEERS {
        return Err(anyhow!(
            "peers must be between 0 and {MAX_PEERS} (requested {peers})"
        ));
    }
    if gateways > 1 && peers == 0 {
        return Err(anyhow!(
            "a network with {gateways} gateways needs at least one peer to connect them; set peers to at least 1 or use a single gateway"
        ));
    }
    Ok(())
}

/// Create the DB record in `starting` state and return it. No process is spawned yet.
pub fn create_testnet_record(state: &AppState, req: &StartTestnetRequest) -> Result<Testnet> {
    let settings = state.settings();
    let gateways = req.gateways.unwrap_or(settings.default_gateways).clamp(MIN_GATEWAYS, MAX_GATEWAYS);
    let peers = req.peers.unwrap_or(settings.default_peers).min(MAX_PEERS);
    validate_topology(gateways, peers)?;
    let requested = req.binary.clone().unwrap_or(settings.freenet_binary.clone());
    let binary = state.config.resolve_binary(Some(&requested));
    let id = new_id("tn");
    let name = resolve_new_testnet_name(state, req.name.as_deref()).map_err(|e| anyhow!("{e}"))?;
    Ok(Testnet {
        id,
        name,
        status: TestnetStatus::Starting,
        gateways,
        peers,
        binary,
        run_root: None,
        created_at: now_iso(),
        started_at: None,
        stopped_at: None,
        error: None,
        nodes: vec![],
        restart_count: 0,
        last_restarted_at: None,
    })
}

/// Resolve the requested size for an existing testnet. Missing fields keep the current value;
/// out-of-range values and no-op resizes are rejected instead of being silently clamped.
pub fn resolve_resize_size(current: &Testnet, req: &ResizeTestnetRequest) -> Result<(usize, usize)> {
    if req.gateways.is_none() && req.peers.is_none() {
        return Err(anyhow!(
            "resize needs at least one of `gateways` or `peers` (current: {} gateway(s), {} peer(s))",
            current.gateways,
            current.peers
        ));
    }
    let gateways = req.gateways.unwrap_or(current.gateways);
    let peers = req.peers.unwrap_or(current.peers);
    validate_topology(gateways, peers)?;
    if gateways == current.gateways && peers == current.peers {
        return Err(anyhow!(
            "testnet already has {gateways} gateway(s) and {peers} peer(s); choose a different size"
        ));
    }
    Ok((gateways, peers))
}

/// Why a resize request was rejected. Client errors are distinguishable from provisioning
/// failures so the HTTP layer can answer 4xx for request/state problems and 5xx for a network
/// that could not be rebuilt.
#[derive(Debug, thiserror::Error)]
pub enum ResizeError {
    #[error("unknown testnet {0}")]
    NotFound(String),
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0:#}")]
    Internal(anyhow::Error),
}

impl From<anyhow::Error> for ResizeError {
    fn from(e: anyhow::Error) -> Self {
        Self::Internal(e)
    }
}

/// RAII guard marking one testnet as being re-provisioned (resize/restart), so
/// concurrent resize/restart/stop requests fail fast. Owns an `Arc<AppState>`
/// so automatic boot restores can hold it while they run in a background task.
struct ResizeGuard {
    state: Arc<AppState>,
    id: String,
}

impl ResizeGuard {
    fn acquire(state: &Arc<AppState>, id: &str) -> Result<Self> {
        let mut resizing = state.resizing.lock().unwrap_or_else(|e| e.into_inner());
        if resizing.contains(id) {
            return Err(anyhow!(
                "testnet {id} is already being re-provisioned (resize/restart)"
            ));
        }
        resizing.insert(id.to_string());
        Ok(Self {
            state: state.clone(),
            id: id.to_string(),
        })
    }
}

impl Drop for ResizeGuard {
    fn drop(&mut self) {
        let mut resizing = self.state.resizing.lock().unwrap_or_else(|e| e.into_inner());
        resizing.remove(&self.id);
    }
}

fn is_resizing(state: &AppState, id: &str) -> bool {
    state
        .resizing
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(id)
}

/// Removes a testnet's in-flight restart notice (and its replayable SSE event) when the
/// restart finishes, fails or is superseded.
struct RestartNoticeGuard {
    state: Arc<AppState>,
    id: String,
}

impl Drop for RestartNoticeGuard {
    fn drop(&mut self) {
        let mut map = self.state.restarting.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&self.id);
    }
}

fn set_testnet_base_dir(state: &AppState) {
    // Node data directories are large-ish and /tmp is frequently under pressure on the lab
    // host; keep them under the loophole data dir unless the operator chose a location.
    if std::env::var_os("FREENET_TEST_NETWORK_BASE_DIR").is_none() {
        let base = state.config.data_dir.join("testnets");
        let _ = std::fs::create_dir_all(&base);
        std::env::set_var("FREENET_TEST_NETWORK_BASE_DIR", &base);
    }
}

/// Build the network (blocking) and register it in `AppState.testnets` + the DB.
pub async fn build_and_register(state: &Arc<AppState>, record: Testnet, epoch: u64) -> Result<Testnet> {
    build_and_register_attempt(state, record, true, epoch).await
}

/// One provisioning attempt. `report_failure` controls whether a failed build marks the testnet
/// failed and emits a `failed` event, so a retry can be attempted without surfacing a transient
/// failure to the UI. `epoch` is the build generation captured when this build started; if the
/// record was stopped, removed or superseded while the nodes were starting, the freshly built
/// network is discarded instead of being registered.
async fn build_and_register_attempt(
    state: &Arc<AppState>,
    record: Testnet,
    report_failure: bool,
    epoch: u64,
) -> Result<Testnet> {
    let id = record.id.clone();
    set_testnet_base_dir(state);
    let binary_path = PathBuf::from(&record.binary);
    if !binary_path.exists() {
        let msg = format!(
            "freenet binary not found at '{}' (set FREENET_BIN or the freenet_binary setting)",
            record.binary
        );
        if report_failure && state.testnet_epoch(&id) == epoch {
            fail_testnet(state, &id, &msg).await;
        }
        return Err(anyhow!(msg));
    }
    // `TestNetwork` is Send but not Sync, and the builder future is not Send. Build it on a
    // blocking thread with its own runtime so the caller's future stays Send for `tokio::spawn`.
    let gateways = record.gateways;
    let peers = record.peers;
    let timeout = Duration::from_secs(state.config.testnet_timeout_secs.max(30));
    let network_res = tokio::task::spawn_blocking(move || {
        // A lone gateway has no peer to connect to; the 100% connectivity gate would never pass.
        let min_connectivity = if gateways == 1 && peers == 0 { 0.0 } else { 1.0 };
        TestNetwork::builder()
            .gateways(gateways)
            .peers(peers)
            .require_connectivity(min_connectivity)
            .binary(FreenetBinary::Path(binary_path))
            .connectivity_timeout(timeout)
            .preserve_temp_dirs_on_failure(true)
            .build_sync()
    })
    .await;
    let network = match network_res {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => {
            let msg = format!("testnet build failed: {e:#}");
            if report_failure && state.testnet_epoch(&id) == epoch {
                fail_testnet(state, &id, &msg).await;
            }
            return Err(anyhow!(msg));
        }
        Err(e) => {
            let msg = format!("testnet build task failed: {e}");
            if report_failure && state.testnet_epoch(&id) == epoch {
                fail_testnet(state, &id, &msg).await;
            }
            return Err(anyhow!(msg));
        }
    };

    let mut nodes = Vec::new();
    let mut idx = 0usize;
    for i in 0..network.gateway_ws_urls().len() {
        nodes.push(live_node_from_peer(network.gateway(i), idx));
        idx += 1;
    }
    for i in 0..network.peer_ws_urls().len() {
        nodes.push(live_node_from_peer(network.peer(i), idx));
        idx += 1;
    }
    if let Err(e) = wait_ws_ready(&nodes, Duration::from_secs(20)).await {
        let msg = format!("testnet nodes did not become reachable: {e:#}");
        drop(network);
        if report_failure && state.testnet_epoch(&id) == epoch {
            fail_testnet(state, &id, &msg).await;
        }
        return Err(anyhow!(msg));
    }
    // If the operator stopped/removed the testnet (or a newer build generation started) while
    // this build was running, discard the freshly built network instead of leaking child
    // processes behind a stopped record or resurrecting a deleted one.
    match state.db.get_testnet(&id) {
        Ok(Some(t)) if matches!(t.status, TestnetStatus::Stopped | TestnetStatus::Failed) => {
            let msg = format!("testnet {id} was stopped/failed while starting; discarding built network");
            drop(network);
            return Err(anyhow!(msg));
        }
        Ok(None) => {
            let msg = format!("testnet {id} was removed while starting; discarding built network");
            drop(network);
            return Err(anyhow!(msg));
        }
        Ok(Some(_)) => {}
        Err(e) => {
            let msg = format!("could not re-read testnet {id} while starting: {e:#}");
            drop(network);
            return Err(anyhow!(msg));
        }
    }
    if state.testnet_epoch(&id) != epoch {
        let msg = format!(
            "testnet {id} was stopped or re-provisioned while starting; discarding built network"
        );
        drop(network);
        return Err(anyhow!(msg));
    }
    let run_root = network.run_root().display().to_string();
    let started_at = now_iso();
    let ws_urls = network.gateway_ws_urls().into_iter().chain(network.peer_ws_urls()).collect::<Vec<_>>();
    let alive_nodes = nodes.len();

    state.testnets.lock().await.insert(
        id.clone(),
        LiveTestnet {
            testnet_id: id.clone(),
            network,
        },
    );

    let mut testnet = record;
    testnet.status = TestnetStatus::Running;
    testnet.started_at = Some(started_at);
    testnet.run_root = Some(run_root);
    testnet.nodes = nodes;
    testnet.error = None;
    state.db.save_testnet(&testnet)?;
    if let Err(e) = state.sync_asset_graph() {
        tracing::warn!(error = %e, "sync_asset_graph after testnet start failed");
    }
    state.emit(
        "testnet",
        None,
        None,
        json!({"action": "running", "testnet": testnet, "ws_urls": ws_urls, "alive_nodes": alive_nodes}),
    );
    tracing::info!(testnet = %id, nodes = alive_nodes, run_root = ?testnet.run_root, "testnet running");
    Ok(testnet)
}

/// Build with one automatic retry. Random port allocation can occasionally collide with a port
/// already used on TCP/TIME_WAIT; the failed attempt is discarded silently and a fresh build gets
/// new ports. A testnet that was stopped while the first attempt ran is not retried.
async fn build_and_register_with_retry(
    state: &Arc<AppState>,
    record: Testnet,
    epoch: u64,
) -> Result<Testnet> {
    let id = record.id.clone();
    match build_and_register_attempt(state, record.clone(), false, epoch).await {
        Ok(t) => Ok(t),
        Err(first) => {
            // Only retry a genuine build failure for the current generation while the record is
            // still starting; a stopped/removed/superseded record must not be retried.
            let retryable = matches!(
                state.db.get_testnet(&id),
                Ok(Some(t)) if t.status == TestnetStatus::Starting
            ) && state.testnet_epoch(&id) == epoch;
            if !retryable {
                return Err(first);
            }
            tracing::warn!(testnet = %id, error = %first, "testnet build failed; retrying once with fresh ports");
            let mut retry = record;
            retry.status = TestnetStatus::Starting;
            retry.error = None;
            retry.nodes.clear();
            retry.run_root = None;
            retry.started_at = None;
            retry.stopped_at = None;
            state.db.save_testnet(&retry)?;
            state.emit(
                "testnet",
                None,
                None,
                json!({"action": "starting", "testnet": &retry, "retry": true}),
            );
            build_and_register(state, retry, epoch).await
        }
    }
}

async fn fail_testnet(state: &Arc<AppState>, id: &str, msg: &str) {
    if let Ok(Some(mut t)) = state.db.get_testnet(id) {
        t.status = TestnetStatus::Failed;
        t.error = Some(msg.to_string());
        t.stopped_at = Some(now_iso());
        for n in &mut t.nodes {
            n.alive = false;
        }
        let _ = state.db.save_testnet(&t);
        state.emit("testnet", None, None, json!({"action": "failed", "testnet": t}));
    }
}

/// Start a testnet in the background and return immediately with status `starting`.
pub async fn start_testnet(state: &Arc<AppState>, req: StartTestnetRequest) -> Result<Testnet> {
    let record = create_testnet_record(state, &req)?;
    state.db.save_testnet(&record)?;
    let epoch = state.bump_testnet_epoch(&record.id);
    state.emit("testnet", None, None, json!({"action": "starting", "testnet": &record}));
    let st = state.clone();
    let rec = record.clone();
    let rec_id = rec.id.clone();
    tokio::spawn(async move {
        if let Err(e) = build_and_register_with_retry(&st, rec, epoch).await {
            tracing::error!(testnet = %rec_id, error = %e, "background testnet start failed");
        }
    });
    Ok(record)
}

/// Start a testnet and wait until it is running (used by CLI/demo and by attack vectors that
/// need a private isolated node).
pub async fn start_testnet_blocking(state: &Arc<AppState>, req: StartTestnetRequest) -> Result<Testnet> {
    let record = create_testnet_record(state, &req)?;
    state.db.save_testnet(&record)?;
    let epoch = state.bump_testnet_epoch(&record.id);
    state.emit("testnet", None, None, json!({"action": "starting", "testnet": &record}));
    build_and_register_with_retry(state, record, epoch).await
}

/// Stop a testnet: drop the `TestNetwork` (killing its child processes) and mark it stopped.
///
/// Holds the re-provisioning guard for the whole operation (snapshot + transition) so a
/// concurrent restart/resize cannot interleave with it; an in-flight initial start is
/// invalidated via the build epoch.
pub async fn stop_testnet(state: &Arc<AppState>, id: &str) -> Result<()> {
    if state.db.get_testnet(id)?.is_none() {
        return Err(anyhow!("unknown testnet {id}"));
    }
    let _guard = ResizeGuard::acquire(state, id)?;
    let existing = state
        .db
        .get_testnet(id)?
        .ok_or_else(|| anyhow!("unknown testnet {id}"))?;
    stop_testnet_locked(state, id, existing).await
}

/// Stop a testnet while the caller already holds its [`ResizeGuard`].
async fn stop_testnet_locked(state: &Arc<AppState>, id: &str, existing: Testnet) -> Result<()> {
    // Invalidate any in-flight build (e.g. an initial start) for this record.
    state.bump_testnet_epoch(id);
    // Persist the latest instance state before stopping so a later restart can
    // re-materialize the same state (best effort: never block stopping on a
    // snapshot failure).
    let live = state.testnets.lock().await.contains_key(id);
    if live {
        if let Err(e) = crate::freenet::contracts::snapshot_testnet_instances(state, id).await {
            tracing::warn!(
                testnet = %id,
                error = %format!("{e:#}"),
                "could not snapshot instance state before stopping testnet"
            );
        }
    }
    let removed = state.testnets.lock().await.remove(id);
    if existing.status != TestnetStatus::Stopped {
        let mut t = existing;
        t.status = TestnetStatus::Stopped;
        t.stopped_at = Some(now_iso());
        for n in &mut t.nodes {
            n.alive = false;
        }
        state.db.save_testnet(&t)?;
        state.emit("testnet", None, None, json!({"action": "stopped", "testnet": t}));
    }
    // Dropping `removed` here kills the child processes.
    drop(removed);
    Ok(())
}

/// Hard-delete a testnet record: stop any live nodes (snapshotting state best effort) and
/// remove the record, all while holding the re-provisioning guard. Imported instance records
/// and persisted state snapshots are kept (matching `DELETE /api/testnets/:id` semantics).
pub async fn delete_testnet(
    state: &Arc<AppState>,
    id: &str,
) -> std::result::Result<(), ResizeError> {
    state
        .db
        .get_testnet(id)
        .map_err(ResizeError::from)?
        .ok_or_else(|| ResizeError::NotFound(id.to_string()))?;
    let _guard =
        ResizeGuard::acquire(state, id).map_err(|e| ResizeError::Conflict(format!("{e:#}")))?;
    let existing = state
        .db
        .get_testnet(id)
        .map_err(ResizeError::from)?
        .ok_or_else(|| ResizeError::NotFound(id.to_string()))?;
    stop_testnet_locked(state, id, existing)
        .await
        .map_err(ResizeError::from)?;
    state.db.delete_testnet(id).map_err(ResizeError::from)?;
    Ok(())
}

fn active_run_for_testnet(state: &AppState, id: &str) -> Result<Option<Run>> {
    Ok(state
        .db
        .list_runs(500)?
        .into_iter()
        .find(|r| r.target_testnet_id.as_deref() == Some(id) && !r.status.is_terminal()))
}

#[derive(Debug, Clone, Copy)]
struct RestartMode {
    automatic: bool,
    allow_active_run: bool,
    allow_starting: bool,
}

/// Restart a persisted lab testnet under its existing record (same `id`, `name`,
/// `binary`, `created_at` and `gateways`/`peers`): stop any live nodes, provision
/// fresh nodes and re-materialize the imported instances from their latest state
/// (live snapshot when running, persisted state snapshot otherwise).
///
/// Restarting a running testnet that has an active run targeting it is refused
/// (409) so a live run is not disrupted; stopped/failed testnets can always be
/// restarted (this is how a run pinned to a stopped testnet is recovered).
pub async fn restart_testnet(
    state: &Arc<AppState>,
    id: &str,
) -> std::result::Result<Testnet, ResizeError> {
    restart_testnet_inner(
        state,
        id,
        RestartMode {
            automatic: false,
            allow_active_run: false,
            allow_starting: false,
        },
    )
    .await
}

async fn restart_testnet_inner(
    state: &Arc<AppState>,
    id: &str,
    mode: RestartMode,
) -> std::result::Result<Testnet, ResizeError> {
    let existing = state
        .db
        .get_testnet(id)
        .map_err(ResizeError::from)?
        .ok_or_else(|| ResizeError::NotFound(id.to_string()))?;
    let guard =
        ResizeGuard::acquire(state, id).map_err(|e| ResizeError::Conflict(format!("{e:#}")))?;
    // Re-read after taking the guard in case another operation just finished.
    let existing = state
        .db
        .get_testnet(id)
        .map_err(ResizeError::from)?
        .unwrap_or(existing);
    if existing.status == TestnetStatus::Starting && !mode.allow_starting {
        return Err(ResizeError::Conflict(format!(
            "testnet {id} is still starting; wait for it to finish (or fail) before restarting it"
        )));
    }
    validate_topology(existing.gateways, existing.peers)
        .map_err(|e| ResizeError::Invalid(format!("{e:#}")))?;
    let live = state.testnets.lock().await.contains_key(id);
    if live && existing.status == TestnetStatus::Running && !mode.allow_active_run {
        if let Some(run) = active_run_for_testnet(state, id).map_err(ResizeError::from)? {
            return Err(ResizeError::Conflict(format!(
                "run {} is {} against this testnet; let it finish or cancel it before restarting",
                run.id, run.status
            )));
        }
    }
    let snapshots = if live {
        contracts::snapshot_testnet_instances(state, id)
            .await
            .map_err(ResizeError::from)?
    } else {
        contracts::persisted_testnet_instances(state, id)
            .await
            .map_err(ResizeError::from)?
    };
    // Stop the old node processes before re-provisioning under the same record.
    let removed = state.testnets.lock().await.remove(id);
    drop(removed);
    let (record, notice) = mark_restarting(state, &existing, mode.automatic, snapshots.len())
        .map_err(ResizeError::from)?;
    finish_restart(state, id, record, snapshots, mode.automatic, guard, notice).await
}

fn mark_restarting(
    state: &Arc<AppState>,
    existing: &Testnet,
    automatic: bool,
    instance_count: usize,
) -> Result<(Testnet, RestartNoticeGuard)> {
    let mut record = existing.clone();
    record.status = TestnetStatus::Starting;
    record.nodes.clear();
    record.run_root = None;
    record.started_at = None;
    record.stopped_at = None;
    record.error = None;
    state.db.save_testnet(&record)?;
    state.bump_testnet_epoch(&record.id);
    let event = state.emit(
        "testnet",
        None,
        None,
        json!({
            "action": "restarting",
            "testnet": &record,
            "instances": instance_count,
            "automatic": automatic,
        }),
    );
    state
        .restarting
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(record.id.clone(), event);
    tracing::info!(testnet = %record.id, instances = instance_count, automatic, "restarting testnet");
    let notice = RestartNoticeGuard {
        state: state.clone(),
        id: record.id.clone(),
    };
    Ok((record, notice))
}

async fn finish_restart(
    state: &Arc<AppState>,
    id: &str,
    record: Testnet,
    snapshots: Vec<contracts::InstanceSnapshot>,
    automatic: bool,
    _guard: ResizeGuard,
    notice: RestartNoticeGuard,
) -> std::result::Result<Testnet, ResizeError> {
    let instance_count = snapshots.len();
    let epoch = state.testnet_epoch(id);
    let running = match build_and_register_with_retry(state, record, epoch).await {
        Ok(r) => r,
        Err(e) => {
            // `fail_testnet` (when the epoch is current) already emitted `failed`.
            drop(notice);
            return Err(ResizeError::from(e));
        }
    };
    let summary = match contracts::rematerialize_instances_for(state, &running, snapshots, "restart")
        .await
    {
        Ok(s) => s,
        Err(e) => {
            // The fresh nodes came up but instance restoration failed: stop them and
            // mark the record failed so it is clear the restart did not complete.
            drop(notice);
            let removed = state.testnets.lock().await.remove(id);
            drop(removed);
            fail_testnet(
                state,
                id,
                &format!("restart failed while re-materializing instances: {e:#}"),
            )
            .await;
            return Err(ResizeError::Internal(e));
        }
    };
    if let Err(e) = state.sync_asset_graph() {
        tracing::warn!(error = %e, "sync_asset_graph after testnet restart failed");
    }
    let mut final_testnet = state.require_testnet(id).map_err(ResizeError::from)?;
    final_testnet.restart_count = final_testnet.restart_count.saturating_add(1);
    final_testnet.last_restarted_at = Some(now_iso());
    state
        .db
        .save_testnet(&final_testnet)
        .map_err(ResizeError::from)?;
    let all_instances_hosted = summary
        .iter()
        .all(|s| s.get("all_nodes_hosted").and_then(Value::as_bool).unwrap_or(false));
    // Clear the in-flight indicator before announcing completion so a client connecting
    // right after the `restarted` event is not replayed a stale `restarting` event.
    drop(notice);
    state.emit(
        "testnet",
        None,
        None,
        json!({
            "action": "restarted",
            "testnet": &final_testnet,
            "instances": summary,
            "all_instances_hosted": all_instances_hosted,
            "automatic": automatic,
        }),
    );
    tracing::info!(
        testnet = %id,
        nodes = final_testnet.nodes.len(),
        instances = instance_count,
        all_instances_hosted,
        automatic,
        "testnet restarted"
    );
    Ok(final_testnet)
}

/// Persist the on-chain state of every imported instance of every live testnet.
/// Called on graceful workbench shutdown before the node processes stop; testnet
/// statuses are left as `running` so the next boot restores them.
pub async fn persist_live_testnets(state: &Arc<AppState>) -> usize {
    let ids: Vec<String> = {
        let map = state.testnets.lock().await;
        map.keys().cloned().collect()
    };
    let mut persisted = 0usize;
    for id in ids {
        match contracts::snapshot_testnet_instances(state, &id).await {
            Ok(snaps) => {
                persisted += 1;
                tracing::info!(
                    testnet = %id,
                    instances = snaps.len(),
                    "persisted testnet instance state before shutdown"
                );
            }
            Err(e) => tracing::warn!(
                testnet = %id,
                error = %format!("{e:#}"),
                "could not persist testnet instance state before shutdown"
            ),
        }
    }
    persisted
}

/// Re-provision testnets that were running/starting before this workbench
/// process started. Runs in the background; records are marked `starting`
/// synchronously so the API/UI see the restore in progress.
pub async fn restore_persisted_testnets(state: &Arc<AppState>) {
    let testnets = match state.db.list_testnets() {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "could not list persisted testnets for restore");
            return;
        }
    };
    for testnet in testnets {
        match testnet.status {
            TestnetStatus::Running | TestnetStatus::Starting => {
                if state.testnets.lock().await.contains_key(&testnet.id) {
                    continue;
                }
                if let Err(e) = validate_topology(testnet.gateways, testnet.peers) {
                    let msg = format!("persisted topology is invalid: {e:#}");
                    tracing::warn!(testnet = %testnet.id, error = %msg, "cannot restore persisted testnet");
                    fail_testnet(state, &testnet.id, &msg).await;
                    continue;
                }
                let guard = match ResizeGuard::acquire(state, &testnet.id) {
                    Ok(g) => g,
                    Err(e) => {
                        tracing::warn!(testnet = %testnet.id, error = %format!("{e:#}"), "skipping persisted testnet restore");
                        continue;
                    }
                };
                let instance_count = state
                    .db
                    .list_instances_for_testnet(&testnet.id)
                    .map(|v| v.len())
                    .unwrap_or(0);
                let (record, notice) = match mark_restarting(state, &testnet, true, instance_count) {
                    Ok(r) => r,
                    Err(e) => {
                        tracing::warn!(testnet = %testnet.id, error = %format!("{e:#}"), "could not mark persisted testnet as starting");
                        continue;
                    }
                };
                let st = state.clone();
                let id = testnet.id.clone();
                tokio::spawn(async move {
                    let guard = guard;
                    let snapshots = match contracts::persisted_testnet_instances(&st, &id).await {
                        Ok(s) => s,
                        Err(e) => {
                            let msg = format!("restore testnet state failed: {e:#}");
                            tracing::error!(testnet = %id, error = %msg, "restoring persisted testnet failed");
                            drop(notice);
                            fail_testnet(&st, &id, &msg).await;
                            drop(guard);
                            return;
                        }
                    };
                    if let Err(e) = finish_restart(&st, &id, record, snapshots, true, guard, notice).await {
                        tracing::error!(testnet = %id, error = %format!("{e:#}"), "restoring persisted testnet failed");
                        if let Ok(Some(cur)) = st.db.get_testnet(&id) {
                            if cur.status == TestnetStatus::Starting {
                                fail_testnet(&st, &id, &format!("{e:#}")).await;
                            }
                        }
                    }
                });
            }
            _ => {
                // Stopped/failed records stay stopped/failed; make their stale node
                // snapshots reflect that no process is live.
                let mut t = testnet;
                let mut changed = false;
                for n in &mut t.nodes {
                    if n.alive {
                        n.alive = false;
                        changed = true;
                    }
                }
                if changed {
                    let _ = state.db.save_testnet(&t);
                }
            }
        }
    }
    // Also fix stale "alive" flags on stopped/failed records even when no live
    // testnet was restored (handled above per-record).
}

/// Ensure a running testnet named `primary` exists for `serve --testnet`: reuse a
/// live persisted one, restart an existing stopped/failed/stale `primary` under
/// its own id/name (preserving instances/state), or create a fresh one when none
/// exists.
pub async fn ensure_primary_testnet(
    state: &Arc<AppState>,
    gateways: usize,
    peers: usize,
) -> Result<Testnet> {
    const PRIMARY: &str = "primary";
    if let Some(existing) = find_testnet_by_name(state, PRIMARY)? {
        // An automatic restore/restart is already bringing it up: wait for it.
        if is_resizing(state, &existing.id) {
            let deadline = tokio::time::Instant::now()
                + Duration::from_secs(state.config.testnet_timeout_secs.max(30) + 120);
            loop {
                if let Some(t) = state.db.get_testnet(&existing.id)? {
                    if !is_resizing(state, &t.id) {
                        if t.status == TestnetStatus::Running
                            && state.testnets.lock().await.contains_key(&t.id)
                        {
                            return Ok(t);
                        }
                        return Err(anyhow!(
                            "testnet '{PRIMARY}' ({}) failed to start: {}",
                            t.id,
                            t.error.unwrap_or_else(|| format!("status {}", t.status))
                        ));
                    }
                }
                if tokio::time::Instant::now() >= deadline {
                    return Err(anyhow!(
                        "timed out waiting for testnet '{PRIMARY}' ({}) to start",
                        existing.id
                    ));
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
        if existing.status == TestnetStatus::Running
            && state.testnets.lock().await.contains_key(&existing.id)
        {
            return Ok(existing);
        }
        // Persisted/stale primary: bring it back under the same record.
        return restart_testnet_inner(
            state,
            &existing.id,
            RestartMode {
                automatic: true,
                allow_active_run: true,
                allow_starting: true,
            },
        )
        .await
        .map_err(|e| anyhow!("restart testnet '{PRIMARY}' ({}): {e}", existing.id));
    }
    // No persisted primary: create a fresh one with the requested topology.
    start_testnet_blocking(
        state,
        StartTestnetRequest {
            name: Some(PRIMARY.into()),
            gateways: Some(gateways),
            peers: Some(peers),
            binary: None,
        },
    )
    .await
}

/// Change the size of a running testnet after creation.
///
/// A Freenet test network's gateway/peer topology is fixed when its node processes are launched,
/// so resizing re-provisions the network: the current nodes are stopped, a fresh network is
/// started with the requested `gateways` + `peers`, and every imported instance is re-materialized
/// with the state captured from the old nodes. The testnet record keeps its id, name, binary and
/// `created_at`; runs, findings and evidence that reference the testnet are untouched.
pub async fn resize_testnet(
    state: &Arc<AppState>,
    id: &str,
    req: ResizeTestnetRequest,
) -> std::result::Result<Testnet, ResizeError> {
    let existing = state
        .db
        .get_testnet(id)
        .map_err(ResizeError::from)?
        .ok_or_else(|| ResizeError::NotFound(id.to_string()))?;
    let _guard = ResizeGuard::acquire(state, id).map_err(|e| ResizeError::Conflict(format!("{e:#}")))?;
    if existing.status != TestnetStatus::Running || !state.testnets.lock().await.contains_key(id) {
        return Err(ResizeError::Conflict(format!(
            "testnet {id} is not running (status {}); only a running testnet can be resized",
            existing.status
        )));
    }
    let (gateways, peers) =
        resolve_resize_size(&existing, &req).map_err(|e| ResizeError::Invalid(format!("{e:#}")))?;
    // Do not replace the nodes under an active run: its vectors hold live node URLs and state.
    if let Some(run) = state
        .db
        .list_runs(500)
        .map_err(ResizeError::from)?
        .into_iter()
        .find(|r| r.target_testnet_id.as_deref() == Some(id) && !r.status.is_terminal())
    {
        return Err(ResizeError::Conflict(format!(
            "run {} is {} against this testnet; let it finish or cancel it before resizing",
            run.id,
            run.status
        )));
    }

    let old_gateways = existing.gateways;
    let old_peers = existing.peers;
    // Capture the current on-chain state of every imported instance before the old nodes stop.
    // A stale instance that no node serves falls back to the artifact's initial state.
    let snapshots =
        crate::freenet::contracts::snapshot_testnet_instances(state, id).await?;
    let instance_count = snapshots.len();

    // Stop the old node processes: dropping the owning TestNetwork kills its children.
    let removed = state.testnets.lock().await.remove(id);
    drop(removed);

    // Keep the identity of the testnet; replace size, topology and run root.
    let mut record = existing;
    record.gateways = gateways;
    record.peers = peers;
    record.status = TestnetStatus::Starting;
    record.nodes = Vec::new();
    record.run_root = None;
    record.started_at = None;
    record.stopped_at = None;
    record.error = None;
    state.db.save_testnet(&record)?;
    let epoch = state.bump_testnet_epoch(id);
    state.emit(
        "testnet",
        None,
        None,
        json!({
            "action": "resizing",
            "testnet": &record,
            "from": {"gateways": old_gateways, "peers": old_peers},
            "to": {"gateways": gateways, "peers": peers},
            "instances": instance_count,
        }),
    );
    tracing::info!(
        testnet = %id,
        from_gateways = old_gateways,
        from_peers = old_peers,
        to_gateways = gateways,
        to_peers = peers,
        instances = instance_count,
        "resizing testnet"
    );

    // Re-provision with the new topology. On failure the record is marked failed by
    // `build_and_register`; the old nodes are already gone, so surface the error to the caller.
    let running = build_and_register_with_retry(state, record, epoch).await?;

    // Re-materialize every imported instance onto the new nodes with the captured state.
    let summary =
        crate::freenet::contracts::rematerialize_instances(state, &running, snapshots).await?;
    if let Err(e) = state.sync_asset_graph() {
        tracing::warn!(error = %e, "sync_asset_graph after testnet resize failed");
    }
    let final_testnet = state.require_testnet(id)?;
    let all_instances_hosted = summary
        .iter()
        .all(|s| s.get("all_nodes_hosted").and_then(Value::as_bool).unwrap_or(false));
    state.emit(
        "testnet",
        None,
        None,
        json!({
            "action": "resized",
            "testnet": final_testnet,
            "instances": summary,
            "all_instances_hosted": all_instances_hosted,
        }),
    );
    tracing::info!(
        testnet = %id,
        nodes = final_testnet.nodes.len(),
        instances = instance_count,
        all_instances_hosted,
        "testnet resized"
    );
    Ok(final_testnet)
}

/// Connect to every node, and GET each imported instance on each node. Returns
/// `{ok, nodes: [{index, ws_url, connected, hosted, error?}], detail}`.
pub async fn smoke_test(state: &Arc<AppState>, testnet_id: &str) -> Result<Value> {
    let testnet = state.require_testnet(testnet_id)?;
    let instances = state.db.list_instances_for_testnet(testnet_id)?;
    let mut node_views = Vec::new();
    let mut all_connected = true;
    let mut all_hosted = true;
    for n in &testnet.nodes {
        let mut connected = false;
        let mut hosted = Vec::new();
        let mut error: Option<String> = None;
        match WsClient::connect(&n.ws_url).await {
            Ok(mut client) => {
                connected = true;
                for inst in &instances {
                    match client
                        .get_by_instance(&inst.instance_id_b58, Duration::from_secs(20))
                        .await
                    {
                        reply if reply.is_get_ok() => hosted.push(inst.id.clone()),
                        reply if reply.is_not_found() => {}
                        reply => {
                            error = Some(format!("{}: {}", inst.instance_id_b58, reply.error_text()));
                        }
                    }
                }
            }
            Err(e) => error = Some(format!("{e:#}")),
        }
        if !connected {
            all_connected = false;
        }
        if instances.len() != hosted.len() {
            all_hosted = false;
        }
        node_views.push(json!({
            "index": n.index,
            "role": n.role,
            "id": n.id,
            "ws_url": n.ws_url,
            "connected": connected,
            "hosted": hosted,
            "error": error,
        }));
    }
    let ok = all_connected && all_hosted;
    let detail = format!(
        "{}/{} nodes connected, {} instances hosted on all {} nodes",
        node_views.iter().filter(|v| v["connected"] == json!(true)).count(),
        node_views.len(),
        hosted_count(&node_views, all_hosted, instances.len()),
        node_views.len()
    );
    Ok(json!({
        "testnet_id": testnet_id,
        "ok": ok,
        "nodes": node_views,
        "detail": detail,
    }))
}

fn hosted_count(node_views: &[Value], all_hosted: bool, n_instances: usize) -> usize {
    if all_hosted {
        n_instances
    } else {
        node_views
            .iter()
            .map(|v| v["hosted"].as_array().map(|a| a.len()).unwrap_or(0))
            .min()
            .unwrap_or(0)
    }
}

/// Read the tail of a node's log. Prefers the live `TestNetwork` log path, falling back to the
/// path recorded at start time.
pub async fn list_node_logs(
    state: &Arc<AppState>,
    testnet_id: &str,
    node_index: usize,
    lines: usize,
) -> Result<Value> {
    let testnet = state.require_testnet(testnet_id)?;
    let info = testnet
        .nodes
        .iter()
        .find(|n| n.index == node_index)
        .ok_or_else(|| anyhow!("testnet {testnet_id} has no node {node_index}"))?;
    let mut path = PathBuf::from(&info.log_path);
    let mut data_dir = PathBuf::from(&info.data_dir);
    {
        let map = state.testnets.lock().await;
        if let Some(live) = map.get(testnet_id) {
            let net = &live.network;
            let gw = net.gateway_ws_urls().len();
            let peer = if node_index < gw {
                Some(net.gateway(node_index))
            } else if node_index - gw < net.peer_ws_urls().len() {
                Some(net.peer(node_index - gw))
            } else {
                None
            };
            if let Some(p) = peer {
                path = p.log_path();
                data_dir = p.data_dir_path().to_path_buf();
            }
        }
    }
    // `freenet network` writes its structured logs under <data_dir>/logs/*.log while the
    // test-network's peer.log (stdout capture) is usually empty. Prefer the peer.log when it
    // has content, otherwise fall back to the newest freenet log file.
    let mut content = std::fs::read_to_string(&path).unwrap_or_default();
    let mut chosen = path.clone();
    if content.trim().is_empty() {
        let logs_dir = data_dir.join("logs");
        if let Ok(rd) = std::fs::read_dir(&logs_dir) {
            let mut candidates: Vec<(std::time::SystemTime, PathBuf)> = rd
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.is_file() && p.extension().map(|x| x == "log").unwrap_or(false))
                .map(|p| {
                    let t = std::fs::metadata(&p).and_then(|m| m.modified()).unwrap_or(std::time::UNIX_EPOCH);
                    (t, p)
                })
                .collect();
            candidates.sort_by(|a, b| b.0.cmp(&a.0));
            // Prefer the main (non-error) log, then any log.
            let pick = candidates
                .iter()
                .find(|(_, p)| {
                    let n = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    n.starts_with("freenet.") && !n.starts_with("freenet.error")
                })
                .or_else(|| candidates.first());
            if let Some((_, p)) = pick {
                let c = std::fs::read_to_string(p).unwrap_or_default();
                if !c.trim().is_empty() {
                    content = c;
                    chosen = p.clone();
                }
            }
        }
    }
    let lines = lines.clamp(1, 5000);
    let all: Vec<&str> = content.lines().collect();
    let start = all.len().saturating_sub(lines);
    let tail_lines: Vec<String> = all[start..].iter().map(|s| s.to_string()).collect();
    let tail = tail_lines.join("\n");
    Ok(json!({
        "testnet_id": testnet_id,
        "node": node_index,
        "path": chosen.display().to_string(),
        "exists": chosen.exists(),
        "lines": tail_lines,
        "tail": tail,
    }))
}

/// Helper used by attacks: fetch the ws URLs (and node count) of a live testnet.
pub async fn live_ws_urls(state: &Arc<AppState>, testnet_id: &str) -> Result<Vec<String>> {
    let testnet = state.require_testnet(testnet_id)?;
    if !state.testnets.lock().await.contains_key(testnet_id) {
        return Err(anyhow!(
            "testnet {testnet_id} is not live in this process (status {}); start it first",
            testnet.status
        ));
    }
    if testnet.nodes.is_empty() {
        return Err(anyhow!("testnet {testnet_id} has no nodes"));
    }
    Ok(testnet.all_ws_urls())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn testnet(gateways: usize, peers: usize) -> Testnet {
        Testnet {
            id: "tn_test".into(),
            name: "test".into(),
            status: TestnetStatus::Running,
            gateways,
            peers,
            binary: "freenet".into(),
            ..Default::default()
        }
    }

    #[test]
    fn resolve_resize_size_keeps_unspecified_fields_and_accepts_growth_or_shrink() {
        let t = testnet(1, 2);
        assert_eq!(
            resolve_resize_size(&t, &ResizeTestnetRequest { gateways: None, peers: Some(5) }).unwrap(),
            (1, 5)
        );
        assert_eq!(
            resolve_resize_size(&t, &ResizeTestnetRequest { gateways: Some(2), peers: None }).unwrap(),
            (2, 2)
        );
        assert_eq!(
            resolve_resize_size(&t, &ResizeTestnetRequest { gateways: Some(3), peers: Some(1) }).unwrap(),
            (3, 1)
        );
        assert_eq!(
            resolve_resize_size(&t, &ResizeTestnetRequest { gateways: Some(8), peers: Some(16) }).unwrap(),
            (8, 16)
        );
    }

    /// End-to-end resize check against a real testnet (slow; ignored by default).
    ///
    /// ```text
    /// LOOPHOLE_TEST_DATA_DIR=/tmp/loophole-resize-it cargo test --lib \
    ///   freenet::testnet::tests::resize_roundtrip -- --ignored --nocapture
    /// ```
    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    #[ignore]
    async fn resize_roundtrip_preserves_identity_and_instances() {
        use crate::config::Config;
        use crate::presets;

        let data_dir = std::env::var("LOOPHOLE_TEST_DATA_DIR").unwrap_or_else(|_| {
            format!(
                "{}/target/resize-test-{}",
                env!("CARGO_MANIFEST_DIR"),
                std::process::id()
            )
        });
        let _ = std::fs::remove_dir_all(&data_dir);
        std::fs::create_dir_all(&data_dir).unwrap();
        std::env::set_var("LOOPHOLE_DATA_DIR", &data_dir);
        std::env::remove_var("FREENET_TEST_NETWORK_BASE_DIR");
        let state = AppState::new(Config::from_env()).expect("state");
        presets::seed(&state).expect("seed presets");

        let tn = start_testnet_blocking(
            &state,
            StartTestnetRequest {
                name: Some("resize-roundtrip".into()),
                gateways: Some(1),
                peers: Some(1),
                binary: None,
            },
        )
        .await
        .expect("start testnet");
        assert_eq!(tn.nodes.len(), 2);
        let testnet_id = tn.id.clone();
        let created_at = tn.created_at.clone();
        let old_root = tn.run_root.clone();

        let inst = crate::freenet::import_instance(
            &state,
            &testnet_id,
            ImportContractRequest {
                artifact_id: "preset-calliope-thread-rooms".into(),
                name: Some("resize-roundtrip-thread".into()),
                params_hex: None,
                state_hex: None,
                all_nodes: true,
            },
        )
        .await
        .expect("import instance");
        let state_hash = inst.state_hash.clone();
        let state_len = inst.state_len;
        assert_eq!(inst.imported_nodes, vec![0, 1]);
        assert!(state_hash.is_some());

        // No-op / out-of-range requests are rejected before the network is touched.
        let err = resize_testnet(
            &state,
            &testnet_id,
            ResizeTestnetRequest { gateways: Some(1), peers: Some(1) },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("already has"), "unexpected error: {err}");
        let err = resize_testnet(
            &state,
            &testnet_id,
            ResizeTestnetRequest { gateways: None, peers: Some(99) },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("peers must be between"), "unexpected error: {err}");

        // Grow peers: 1 gateway + 1 peer -> 1 gateway + 2 peers.
        let grown = resize_testnet(
            &state,
            &testnet_id,
            ResizeTestnetRequest { gateways: None, peers: Some(2) },
        )
        .await
        .expect("grow peers");
        assert_eq!((grown.gateways, grown.peers), (1, 2));
        assert_eq!(grown.nodes.len(), 3);
        assert_eq!(grown.id, testnet_id);
        assert_eq!(grown.name, "resize-roundtrip");
        assert_eq!(grown.created_at, created_at);
        assert_ne!(grown.run_root, old_root, "resize must use a fresh run root");
        assert_eq!(grown.status, TestnetStatus::Running);
        let after = state.db.get_instance(&inst.id).unwrap().unwrap();
        assert_eq!(after.imported_nodes, vec![0, 1, 2]);
        assert_eq!(after.state_hash, state_hash);
        assert_eq!(after.state_len, state_len);
        assert!(after.metadata["resized_at"].is_string(), "resize timestamp recorded");
        assert_eq!(after.metadata["resize_state_source"], json!("live"));
        assert_eq!(
            grown.nodes.iter().filter(|n| n.hosted.contains(&inst.id)).count(),
            3
        );
        let smoke = smoke_test(&state, &testnet_id).await.expect("smoke after grow");
        assert_eq!(smoke["ok"], json!(true), "smoke after grow: {smoke}");

        // Change gateways: 2 gateways + 1 peer (the peer connects both gateways).
        let reshaped = resize_testnet(
            &state,
            &testnet_id,
            ResizeTestnetRequest { gateways: Some(2), peers: Some(1) },
        )
        .await
        .expect("gateway change");
        assert_eq!((reshaped.gateways, reshaped.peers), (2, 1));
        assert_eq!(reshaped.nodes.len(), 3);
        assert_eq!(reshaped.nodes.iter().filter(|n| n.role == "gateway").count(), 2);
        let after = state.db.get_instance(&inst.id).unwrap().unwrap();
        assert_eq!(after.imported_nodes, vec![0, 1, 2]);
        assert_eq!(after.state_hash, state_hash);
        let smoke = smoke_test(&state, &testnet_id).await.expect("smoke after gateway change");
        assert_eq!(smoke["ok"], json!(true), "smoke after reshape: {smoke}");

        // Shrink to a lone gateway.
        let solo = resize_testnet(
            &state,
            &testnet_id,
            ResizeTestnetRequest { gateways: Some(1), peers: Some(0) },
        )
        .await
        .expect("shrink");
        assert_eq!((solo.gateways, solo.peers), (1, 0));
        assert_eq!(solo.nodes.len(), 1);
        let after = state.db.get_instance(&inst.id).unwrap().unwrap();
        assert_eq!(after.imported_nodes, vec![0]);
        let smoke = smoke_test(&state, &testnet_id).await.expect("smoke after shrink");
        assert_eq!(smoke["ok"], json!(true), "smoke after shrink: {smoke}");

        // Stopped testnets cannot be resized; identity and created_at survived all resizes.
        stop_testnet(&state, &testnet_id).await.expect("stop");
        let final_tn = state.db.get_testnet(&testnet_id).unwrap().unwrap();
        assert_eq!(final_tn.created_at, created_at);
        assert_eq!(final_tn.name, "resize-roundtrip");
        let err = resize_testnet(
            &state,
            &testnet_id,
            ResizeTestnetRequest { gateways: None, peers: Some(1) },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("not running"), "unexpected error: {err}");

        if std::env::var("LOOPHOLE_TEST_KEEP").is_err() {
            let _ = std::fs::remove_dir_all(&data_dir);
        }
    }

    /// End-to-end restart + persistence check against real testnets (slow; ignored by default).
    ///
    /// ```text
    /// LOOPHOLE_TEST_DATA_DIR=/tmp/loophole-restart-it cargo test --lib \
    ///   freenet::testnet::tests::restart_and_workbench_restore_roundtrip -- --ignored --nocapture
    /// ```
    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    #[ignore]
    async fn restart_and_workbench_restore_roundtrip() {
        use crate::config::Config;
        use crate::presets;

        let data_dir = std::env::var("LOOPHOLE_TEST_DATA_DIR").unwrap_or_else(|_| {
            format!(
                "{}/target/restart-test-{}",
                env!("CARGO_MANIFEST_DIR"),
                std::process::id()
            )
        });
        let _ = std::fs::remove_dir_all(&data_dir);
        std::fs::create_dir_all(&data_dir).unwrap();
        std::env::set_var("LOOPHOLE_DATA_DIR", &data_dir);
        std::env::remove_var("FREENET_TEST_NETWORK_BASE_DIR");

        let state = AppState::new(Config::from_env()).expect("state");
        presets::seed(&state).expect("seed presets");
        let tn = start_testnet_blocking(
            &state,
            StartTestnetRequest {
                name: Some("restart-roundtrip".into()),
                gateways: Some(1),
                peers: Some(1),
                binary: None,
            },
        )
        .await
        .expect("start testnet");
        let testnet_id = tn.id.clone();
        let created_at = tn.created_at.clone();
        let old_root = tn.run_root.clone();

        let inst = crate::freenet::import_instance(
            &state,
            &testnet_id,
            ImportContractRequest {
                artifact_id: "preset-calliope-thread-rooms".into(),
                name: Some("restart-roundtrip-thread".into()),
                params_hex: None,
                state_hex: None,
                all_nodes: true,
            },
        )
        .await
        .expect("import instance");
        let state_hash = inst.state_hash.clone();
        let state_len = inst.state_len;
        let persisted_state = crate::freenet::contracts::load_persisted_instance_state(&state, &inst.id);
        assert!(persisted_state.is_some(), "import persists a state snapshot");

        // 1. Restart a running testnet: live state snapshot, same identity, fresh nodes.
        let restarted = restart_testnet(&state, &testnet_id).await.expect("restart running");
        assert_eq!(restarted.id, testnet_id);
        assert_eq!(restarted.name, "restart-roundtrip");
        assert_eq!(restarted.created_at, created_at);
        assert_eq!((restarted.gateways, restarted.peers), (1, 1));
        assert_eq!(restarted.status, TestnetStatus::Running);
        assert_ne!(restarted.run_root, old_root, "restart re-provisions fresh nodes");
        assert_eq!(restarted.restart_count, 1);
        assert!(restarted.last_restarted_at.is_some());
        let after = state.db.get_instance(&inst.id).unwrap().unwrap();
        assert_eq!(after.state_hash, state_hash);
        assert_eq!(after.state_len, state_len);
        assert_eq!(after.imported_nodes, vec![0, 1]);
        assert!(after.metadata["restarted_at"].is_string(), "restart timestamp recorded");
        assert_eq!(after.metadata["restart_state_source"], json!("live"));
        let smoke = smoke_test(&state, &testnet_id).await.expect("smoke after restart");
        assert_eq!(smoke["ok"], json!(true), "smoke after restart: {smoke}");

        // 2. Stop keeps the record (and snapshots state); restarting a stopped testnet uses the
        // persisted snapshot (no live nodes to read from).
        stop_testnet(&state, &testnet_id).await.expect("stop");
        let stopped = state.db.get_testnet(&testnet_id).unwrap().unwrap();
        assert_eq!(stopped.status, TestnetStatus::Stopped);
        assert!(crate::freenet::contracts::load_persisted_instance_state(&state, &inst.id).is_some());
        let revived = restart_testnet(&state, &testnet_id).await.expect("restart stopped");
        assert_eq!(revived.id, testnet_id);
        assert_eq!(revived.status, TestnetStatus::Running);
        assert_eq!(revived.restart_count, 2);
        let after = state.db.get_instance(&inst.id).unwrap().unwrap();
        assert_eq!(after.state_hash, state_hash);
        assert_eq!(after.imported_nodes, vec![0, 1]);
        assert_eq!(after.metadata["restart_state_source"], json!("persisted"));

        // 3. Simulate a workbench restart: snapshot live state, drop the live network/state
        // without marking the record stopped (status stays Running), then open a fresh state on
        // the same data dir and run the boot restore.
        assert_eq!(persist_live_testnets(&state).await, 1);
        {
            let removed = state.testnets.lock().await.remove(&testnet_id);
            drop(removed);
        }
        drop(state);

        let state2 = AppState::new(Config::from_env()).expect("state2");
        presets::seed(&state2).expect("seed presets");
        restore_persisted_testnets(&state2).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
        loop {
            let cur = state2.db.get_testnet(&testnet_id).unwrap().unwrap();
            let live = state2.testnets.lock().await.contains_key(&testnet_id);
            if cur.status == TestnetStatus::Running && live && !is_resizing(&state2, &testnet_id) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "boot restore did not bring the testnet back: status={:?} live={live} error={:?}",
                cur.status, cur.error
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let restored = state2.db.get_testnet(&testnet_id).unwrap().unwrap();
        assert_eq!(restored.id, testnet_id);
        assert_eq!(restored.name, "restart-roundtrip");
        assert_eq!(restored.created_at, created_at);
        assert_eq!(restored.status, TestnetStatus::Running);
        assert!(restored.restart_count >= 3, "boot restore counts as a restart: {}", restored.restart_count);
        let after = state2.db.get_instance(&inst.id).unwrap().unwrap();
        assert_eq!(after.state_hash, state_hash);
        assert_eq!(after.state_len, state_len);
        assert_eq!(after.imported_nodes, vec![0, 1]);
        assert_eq!(after.metadata["restart_state_source"], json!("persisted"));
        let smoke = smoke_test(&state2, &testnet_id).await.expect("smoke after restore");
        assert_eq!(smoke["ok"], json!(true), "smoke after boot restore: {smoke}");

        stop_testnet(&state2, &testnet_id).await.expect("stop restored");
        if std::env::var("LOOPHOLE_TEST_KEEP").is_err() {
            let _ = std::fs::remove_dir_all(&data_dir);
        }
    }

    #[test]
    fn resolve_resize_size_rejects_empty_noop_and_out_of_range_requests() {
        let t = testnet(1, 2);
        let err = resolve_resize_size(&t, &ResizeTestnetRequest::default()).unwrap_err().to_string();
        assert!(err.contains("at least one"), "unexpected error: {err}");
        let err = resolve_resize_size(
            &t,
            &ResizeTestnetRequest { gateways: Some(1), peers: Some(2) },
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("already has"), "unexpected error: {err}");
        let err = resolve_resize_size(
            &t,
            &ResizeTestnetRequest { gateways: Some(0), peers: None },
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("gateways must be between"), "unexpected error: {err}");
        let err = resolve_resize_size(
            &t,
            &ResizeTestnetRequest { gateways: Some(9), peers: None },
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("gateways must be between"), "unexpected error: {err}");
        let err = resolve_resize_size(
            &t,
            &ResizeTestnetRequest { gateways: None, peers: Some(17) },
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("peers must be between"), "unexpected error: {err}");
        // A multi-gateway topology without any peer is disconnected at boot.
        let err = resolve_resize_size(
            &t,
            &ResizeTestnetRequest { gateways: Some(2), peers: Some(0) },
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("needs at least one peer"), "unexpected error: {err}");
        assert!(validate_topology(2, 1).is_ok());
        assert!(validate_topology(1, 0).is_ok());
        assert!(validate_topology(2, 0).is_err());
    }

    fn temp_state(tag: &str) -> (Arc<AppState>, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "loophole-testnet-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() % 1_000_000_000)
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = crate::config::Config::from_env();
        cfg.data_dir = dir.clone();
        cfg.assets_dir = dir.join("assets");
        cfg.skills_dir = dir.join("skills");
        (AppState::new(cfg).unwrap(), dir)
    }

    fn named(id: &str, name: &str, status: TestnetStatus) -> Testnet {
        Testnet {
            id: id.into(),
            name: name.into(),
            status,
            gateways: 1,
            peers: 2,
            binary: "freenet".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            ..Default::default()
        }
    }

    #[test]
    fn testnet_names_are_unique_and_auto_names_avoid_collisions() {
        let (state, dir) = temp_state("names");
        state
            .db
            .save_testnet(&named("tn_primary", "primary", TestnetStatus::Stopped))
            .unwrap();

        // Explicit names are trimmed and unique case-insensitively across all records.
        for raw in ["primary", "PRIMARY", "  primary  "] {
            let err = resolve_new_testnet_name(&state, Some(raw)).unwrap_err().to_string();
            assert!(
                err.contains("already in use by testnet tn_primary"),
                "duplicate {raw:?}: {err}"
            );
            assert!(err.contains("names must be unique"), "{err}");
        }
        // Invalid names.
        for raw in ["x".repeat(81).as_str(), "bad\nname"] {
            let err = resolve_new_testnet_name(&state, Some(raw)).unwrap_err().to_string();
            assert!(err.contains("testnet name"), "{err}");
        }
        // Omitted/blank names generate a fresh unique `lab-<6hex>`.
        for raw in [None, Some(""), Some("   ")] {
            let name = resolve_new_testnet_name(&state, raw).unwrap();
            assert!(name.starts_with("lab-") && name.len() == 10, "auto name: {name}");
        }

        // Auto-derived names get a numeric suffix instead of colliding.
        assert_eq!(unique_testnet_name(&state, "asset-abc123").unwrap(), "asset-abc123");
        state
            .db
            .save_testnet(&named("tn_auto1", "asset-abc123", TestnetStatus::Stopped))
            .unwrap();
        assert_eq!(unique_testnet_name(&state, "asset-abc123").unwrap(), "asset-abc123-2");
        state
            .db
            .save_testnet(&named("tn_auto2", "asset-abc123-2", TestnetStatus::Stopped))
            .unwrap();
        assert_eq!(unique_testnet_name(&state, "asset-abc123").unwrap(), "asset-abc123-3");

        // create_testnet_record rejects duplicate explicit names before any process is spawned.
        let before = state.db.list_testnets().unwrap().len();
        let err = create_testnet_record(
            &state,
            &StartTestnetRequest {
                name: Some("PRIMARY".into()),
                gateways: Some(1),
                peers: Some(2),
                binary: None,
            },
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("already in use by testnet tn_primary"), "{err}");
        assert_eq!(state.db.list_testnets().unwrap().len(), before, "nothing persisted");

        let fresh = create_testnet_record(
            &state,
            &StartTestnetRequest {
                name: Some("  fresh-lab  ".into()),
                gateways: Some(1),
                peers: Some(2),
                binary: None,
            },
        )
        .unwrap();
        assert_eq!(fresh.name, "fresh-lab");
        assert_eq!(fresh.restart_count, 0);
        assert!(fresh.last_restarted_at.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn restart_rejects_unknown_and_starting_testnets() {
        let (state, dir) = temp_state("restart-errors");
        state
            .db
            .save_testnet(&named("tn_starting", "starting-lab", TestnetStatus::Starting))
            .unwrap();

        let err = restart_testnet(&state, "tn_missing").await.unwrap_err().to_string();
        assert!(err.contains("unknown testnet tn_missing"), "{err}");
        let err = restart_testnet(&state, "tn_starting").await.unwrap_err().to_string();
        assert!(err.contains("still starting"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn sample_node(alive: bool) -> NodeInfo {
        NodeInfo {
            index: 0,
            role: "gateway".into(),
            id: "gw0".into(),
            ws_url: "ws://127.0.0.1:1/v1/contract/command".into(),
            network_port: 1,
            data_dir: "/tmp/loophole-nonexistent-node".into(),
            log_path: "/tmp/loophole-nonexistent-node/peer.log".into(),
            alive,
            hosted: vec![],
        }
    }

    #[tokio::test]
    async fn stop_and_delete_respect_reprovision_guard_and_unknown_ids() {
        let (state, dir) = temp_state("guard");
        state
            .db
            .save_testnet(&named("tn_guard", "guard-lab", TestnetStatus::Running))
            .unwrap();
        let guard = ResizeGuard::acquire(&state, "tn_guard").unwrap();
        let err = stop_testnet(&state, "tn_guard").await.unwrap_err().to_string();
        assert!(err.contains("being re-provisioned"), "{err}");
        let err = delete_testnet(&state, "tn_guard").await.unwrap_err();
        assert!(
            matches!(err, ResizeError::Conflict(_)),
            "delete while re-provisioning must conflict: {err}"
        );
        assert!(state.db.get_testnet("tn_guard").unwrap().is_some(), "record kept");
        drop(guard);

        // Clearing the guard lets delete stop (no live nodes to snapshot) and remove the record.
        delete_testnet(&state, "tn_guard").await.unwrap();
        assert!(state.db.get_testnet("tn_guard").unwrap().is_none());
        let err = stop_testnet(&state, "tn_missing").await.unwrap_err().to_string();
        assert!(err.contains("unknown testnet tn_missing"), "{err}");
        let err = delete_testnet(&state, "tn_missing").await.unwrap_err();
        assert!(
            matches!(err, ResizeError::NotFound(_)),
            "delete unknown must be not found: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mark_restarting_records_replayable_event_and_clears_on_drop() {
        let (state, dir) = temp_state("replay");
        let t = named("tn_replay", "replay-lab", TestnetStatus::Running);
        state.db.save_testnet(&t).unwrap();
        let before = state.testnet_epoch(&t.id);

        let (record, notice) = mark_restarting(&state, &t, true, 2).unwrap();
        assert_eq!(record.status, TestnetStatus::Starting);
        assert!(state.testnet_epoch(&t.id) > before, "restart starts a new build generation");
        {
            let map = state.restarting.lock().unwrap();
            let ev = map.get(&t.id).expect("restarting event stored for replay");
            assert_eq!(ev.kind, "testnet");
            assert_eq!(ev.data["action"], json!("restarting"));
            assert_eq!(ev.data["automatic"], json!(true));
            assert_eq!(ev.data["instances"], json!(2));
            assert_eq!(ev.data["testnet"]["name"], json!("replay-lab"));
        }
        drop(notice);
        assert!(state.restarting.lock().unwrap().is_empty(), "notice cleared on drop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn restore_keeps_stopped_failed_records_and_rejects_invalid_topology() {
        let (state, dir) = temp_state("restore-stopped");
        let mut stopped = named("tn_stopped", "stopped-lab", TestnetStatus::Stopped);
        stopped.nodes = vec![sample_node(true)];
        state.db.save_testnet(&stopped).unwrap();
        let mut failed = named("tn_failed", "failed-lab", TestnetStatus::Failed);
        failed.error = Some("boom".into());
        failed.nodes = vec![sample_node(true)];
        state.db.save_testnet(&failed).unwrap();
        let mut invalid = named("tn_invalid", "invalid-lab", TestnetStatus::Running);
        invalid.gateways = 2;
        invalid.peers = 0;
        state.db.save_testnet(&invalid).unwrap();

        restore_persisted_testnets(&state).await;

        let s = state.db.get_testnet("tn_stopped").unwrap().unwrap();
        assert_eq!(s.status, TestnetStatus::Stopped);
        assert!(s.nodes.iter().all(|n| !n.alive), "stale alive flags corrected");
        let f = state.db.get_testnet("tn_failed").unwrap().unwrap();
        assert_eq!(f.status, TestnetStatus::Failed);
        assert_eq!(f.error.as_deref(), Some("boom"));
        assert!(f.nodes.iter().all(|n| !n.alive));
        let inv = state.db.get_testnet("tn_invalid").unwrap().unwrap();
        assert_eq!(inv.status, TestnetStatus::Failed, "invalid persisted topology is not built");
        assert!(inv.error.as_deref().unwrap_or("").contains("gateways"), "{:?}", inv.error);
        assert!(!state.testnets.lock().await.contains_key("tn_invalid"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ensure_primary_rejects_invalid_persisted_topology_without_creating_duplicate() {
        let (state, dir) = temp_state("primary-invalid");
        let mut primary = named("tn_primary", "primary", TestnetStatus::Running);
        primary.gateways = 2;
        primary.peers = 0;
        state.db.save_testnet(&primary).unwrap();

        let err = ensure_primary_testnet(&state, 1, 2).await.unwrap_err().to_string();
        assert!(err.contains("testnet 'primary'"), "{err}");
        let all = state.db.list_testnets().unwrap();
        assert_eq!(all.len(), 1, "existing primary record is reused, no duplicate created");
        assert_eq!(all[0].id, "tn_primary");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
