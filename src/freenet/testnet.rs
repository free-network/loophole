//! Multi-node Freenet testnet lifecycle.
//!
//! A testnet is one gateway plus `peers` regular peers, all loopback and isolated, started
//! through `freenet_test_network::TestNetwork` with a random-port allocator and a separate data
//! directory per node. Owning the `TestNetwork` in [`crate::state::LiveTestnet`] keeps the child
//! `freenet` processes alive; dropping it stops them.

use crate::freenet::ws::WsClient;
use crate::model::*;
use crate::state::{AppState, LiveTestnet};
use anyhow::{anyhow, Result};
use freenet_test_network::{FreenetBinary, TestNetwork};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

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

/// Create the DB record in `starting` state and return it. No process is spawned yet.
pub fn create_testnet_record(state: &AppState, req: &StartTestnetRequest) -> Testnet {
    let settings = state.settings();
    let gateways = req.gateways.unwrap_or(settings.default_gateways).clamp(1, 8);
    let peers = req.peers.unwrap_or(settings.default_peers).min(16);
    let requested = req.binary.clone().unwrap_or(settings.freenet_binary.clone());
    let binary = state.config.resolve_binary(Some(&requested));
    let id = new_id("tn");
    let name = req.name.clone().filter(|n| !n.trim().is_empty()).unwrap_or_else(|| {
        format!("lab-{}", uuid::Uuid::new_v4().simple().to_string().chars().take(6).collect::<String>())
    });
    Testnet {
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
pub async fn build_and_register(state: &Arc<AppState>, record: Testnet) -> Result<Testnet> {
    let id = record.id.clone();
    set_testnet_base_dir(state);
    let binary_path = PathBuf::from(&record.binary);
    if !binary_path.exists() {
        let msg = format!(
            "freenet binary not found at '{}' (set FREENET_BIN or the freenet_binary setting)",
            record.binary
        );
        fail_testnet(state, &id, &msg).await;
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
            fail_testnet(state, &id, &msg).await;
            return Err(anyhow!(msg));
        }
        Err(e) => {
            let msg = format!("testnet build task failed: {e}");
            fail_testnet(state, &id, &msg).await;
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
    wait_ws_ready(&nodes, Duration::from_secs(20)).await?;
    // If the operator stopped the testnet while it was still starting, do not register the
    // freshly built network (that would leak child processes behind a "stopped" record).
    if let Ok(Some(t)) = state.db.get_testnet(&id) {
        if matches!(t.status, TestnetStatus::Stopped | TestnetStatus::Failed) {
            let msg = format!("testnet {id} was stopped/failed while starting; discarding built network");
            drop(network);
            return Err(anyhow!(msg));
        }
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

async fn fail_testnet(state: &Arc<AppState>, id: &str, msg: &str) {
    if let Ok(Some(mut t)) = state.db.get_testnet(id) {
        t.status = TestnetStatus::Failed;
        t.error = Some(msg.to_string());
        t.stopped_at = Some(now_iso());
        let _ = state.db.save_testnet(&t);
        state.emit("testnet", None, None, json!({"action": "failed", "testnet": t}));
    }
}

/// Start a testnet in the background and return immediately with status `starting`.
pub async fn start_testnet(state: &Arc<AppState>, req: StartTestnetRequest) -> Result<Testnet> {
    let record = create_testnet_record(state, &req);
    state.db.save_testnet(&record)?;
    state.emit("testnet", None, None, json!({"action": "starting", "testnet": &record}));
    let st = state.clone();
    let rec = record.clone();
    let rec_id = rec.id.clone();
    tokio::spawn(async move {
        if let Err(e) = build_and_register(&st, rec).await {
            tracing::error!(testnet = %rec_id, error = %e, "background testnet start failed");
        }
    });
    Ok(record)
}

/// Start a testnet and wait until it is running (used by CLI/demo and by attack vectors that
/// need a private isolated node).
pub async fn start_testnet_blocking(state: &Arc<AppState>, req: StartTestnetRequest) -> Result<Testnet> {
    let record = create_testnet_record(state, &req);
    state.db.save_testnet(&record)?;
    state.emit("testnet", None, None, json!({"action": "starting", "testnet": &record}));
    build_and_register(state, record).await
}

/// Stop a testnet: drop the `TestNetwork` (killing its child processes) and mark it stopped.
pub async fn stop_testnet(state: &Arc<AppState>, id: &str) -> Result<()> {
    let removed = state.testnets.lock().await.remove(id);
    let existing = state.db.get_testnet(id)?;
    if removed.is_none() && existing.is_none() {
        return Err(anyhow!("unknown testnet {id}"));
    }
    if let Some(t) = existing {
        if t.status != TestnetStatus::Stopped {
            let mut t = t;
            t.status = TestnetStatus::Stopped;
            t.stopped_at = Some(now_iso());
            for n in &mut t.nodes {
                n.alive = false;
            }
            state.db.save_testnet(&t)?;
            state.emit("testnet", None, None, json!({"action": "stopped", "testnet": t}));
        }
    }
    // Dropping `removed` here kills the child processes.
    drop(removed);
    Ok(())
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
