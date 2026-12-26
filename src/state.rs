//! Shared application state: database, live test networks, run control, evidence
//! storage, graph writes and the SSE event bus.

use crate::config::Config;
use crate::db::Db;
use crate::model::*;
use anyhow::{anyhow, Context, Result};
use freenet_test_network::TestNetwork;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::{broadcast, Mutex as TokioMutex, Notify};

pub struct LiveTestnet {
    pub testnet_id: String,
    /// Owning the TestNetwork keeps the child `freenet` processes alive; dropping
    /// it stops them.
    pub network: TestNetwork,
}

pub struct RunControl {
    pub pause: AtomicBool,
    pub cancel: AtomicBool,
    pub wake: Notify,
}

impl RunControl {
    pub fn new() -> Self {
        Self {
            pause: AtomicBool::new(false),
            cancel: AtomicBool::new(false),
            wake: Notify::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedSettings {
    pub llm_base_url: String,
    pub llm_api_key: String,
    pub llm_model: String,
    pub autonomy: Autonomy,
    pub default_gateways: usize,
    pub default_peers: usize,
    pub default_workers: u32,
    pub default_max_steps: u32,
    pub default_token_budget: u32,
    pub freenet_binary: String,
}

pub struct AppState {
    pub db: Db,
    pub config: Config,
    pub events: broadcast::Sender<ServerEvent>,
    seq: AtomicU64,
    pub started_at: Instant,
    pub testnets: TokioMutex<HashMap<String, LiveTestnet>>,
    /// Testnet ids currently being re-provisioned by a resize; stop/resize requests for them are
    /// rejected while the resize is in flight.
    pub resizing: Mutex<HashSet<String>>,
    pub controls: Mutex<HashMap<String, Arc<RunControl>>>,
    pub http: reqwest::Client,
    /// Guards one-time bootstrap (preset artifacts + demo findings).
    pub bootstrap_lock: TokioMutex<()>,
    /// Managed subagent-net `subnet dev` sidecar (hub + node + SQLite hub.db).
    pub subnet: TokioMutex<Option<crate::subnet::Sidecar>>,
    /// Active sandbox tool calls: key -> host PID, so run cancel can kill them.
    pub active_sandboxes: Mutex<HashMap<String, u32>>,
}

impl AppState {
    pub fn new(config: Config) -> Result<Arc<Self>> {
        config.ensure_dirs()?;
        let db = Db::open(&config.db_path())?;
        let (events, _) = broadcast::channel(2048);
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .context("build http client")?;
        let state = Arc::new(Self {
            db,
            config,
            events,
            seq: AtomicU64::new(0),
            started_at: Instant::now(),
            testnets: TokioMutex::new(HashMap::new()),
            resizing: Mutex::new(HashSet::new()),
            controls: Mutex::new(HashMap::new()),
            http,
            bootstrap_lock: TokioMutex::new(()),
            subnet: TokioMutex::new(None),
            active_sandboxes: Mutex::new(HashMap::new()),
        });
        Ok(state)
    }

    pub fn emit(
        &self,
        kind: &str,
        run_id: Option<&str>,
        agent_id: Option<&str>,
        data: serde_json::Value,
    ) -> ServerEvent {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let ev = ServerEvent {
            seq,
            kind: kind.to_string(),
            run_id: run_id.map(ToString::to_string),
            agent_id: agent_id.map(ToString::to_string),
            data,
            created_at: now_iso(),
        };
        let _ = self.events.send(ev.clone());
        ev
    }

    pub fn agent_event(
        &self,
        agent_id: &str,
        run_id: &str,
        kind: &str,
        message: &str,
        data: serde_json::Value,
    ) -> Result<AgentEvent> {
        let ev = self.db.append_event(agent_id, run_id, kind, message, data)?;
        if let Some(mut agent) = self.db.get_agent(agent_id)? {
            agent.event_count += 1;
            agent.updated_at = now_iso();
            self.db.save_agent(&agent)?;
        }
        self.emit(
            "agent_event",
            Some(run_id),
            Some(agent_id),
            serde_json::to_value(&ev).unwrap_or(serde_json::Value::Null),
        );
        Ok(ev)
    }

    /// Resolve mutable settings from the DB with environment/default fallbacks.
    pub fn settings(&self) -> ResolvedSettings {
        let get = |k: &str| self.db.get_setting(k).ok().flatten().filter(|v| !v.is_empty());
        ResolvedSettings {
            llm_base_url: get("llm_base_url").unwrap_or_else(|| self.config.llm_base_url.clone()),
            llm_api_key: get("llm_api_key").unwrap_or_else(|| self.config.llm_api_key.clone()),
            llm_model: get("llm_model").unwrap_or_else(|| self.config.llm_model.clone()),
            autonomy: get("autonomy")
                .and_then(|s| s.parse().ok())
                .unwrap_or(self.config.autonomy),
            default_gateways: get("default_gateways")
                .and_then(|s| s.parse().ok())
                .unwrap_or(self.config.default_gateways),
            default_peers: get("default_peers")
                .and_then(|s| s.parse().ok())
                .unwrap_or(self.config.default_peers),
            default_workers: get("default_workers")
                .and_then(|s| s.parse().ok())
                .unwrap_or(self.config.default_workers),
            default_max_steps: get("default_max_steps")
                .and_then(|s| s.parse().ok())
                .unwrap_or(self.config.default_max_steps),
            default_token_budget: get("default_token_budget")
                .and_then(|s| s.parse().ok())
                .unwrap_or(self.config.default_token_budget),
            freenet_binary: get("freenet_binary").unwrap_or_else(|| self.config.freenet_binary.clone()),
        }
    }

    pub fn control_for(&self, run_id: &str) -> Arc<RunControl> {
        let mut map = self.controls.lock().unwrap();
        map.entry(run_id.to_string())
            .or_insert_with(|| Arc::new(RunControl::new()))
            .clone()
    }

    pub fn pause_run(&self, run_id: &str) -> bool {
        let c = self.control_for(run_id);
        c.pause.store(true, Ordering::SeqCst);
        c.wake.notify_waiters();
        true
    }

    pub fn resume_run(&self, run_id: &str) -> bool {
        let c = self.control_for(run_id);
        c.pause.store(false, Ordering::SeqCst);
        c.wake.notify_waiters();
        true
    }

    pub fn cancel_run(&self, run_id: &str) -> bool {
        let c = self.control_for(run_id);
        c.cancel.store(true, Ordering::SeqCst);
        c.pause.store(false, Ordering::SeqCst);
        c.wake.notify_waiters();
        true
    }

    pub fn forget_run_control(&self, run_id: &str) {
        if let Some(c) = self.controls.lock().unwrap().remove(run_id) {
            c.cancel.store(true, Ordering::SeqCst);
            c.pause.store(false, Ordering::SeqCst);
            c.wake.notify_waiters();
        }
    }

    // ---- evidence --------------------------------------------------------

    /// Store bytes in the content-addressed evidence store and return the row.
    pub fn store_evidence(
        &self,
        run_id: Option<&str>,
        intent_id: Option<&str>,
        draft: &EvidenceDraft,
    ) -> Result<Evidence> {
        let sha256 = blake3::hash(&draft.bytes).to_hex().to_string();
        let rel = format!("{}/{}", &sha256[..2], sha256);
        let path = self.config.evidence_dir().join(&rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, &draft.bytes).with_context(|| format!("write evidence {}", path.display()))?;
        let ev = Evidence {
            id: new_id("ev"),
            run_id: run_id.map(ToString::to_string),
            intent_id: intent_id.map(ToString::to_string),
            finding_id: None,
            kind: draft.kind,
            label: draft.label.clone(),
            content_type: draft.content_type.clone(),
            sha256,
            size: draft.bytes.len(),
            path: rel,
            created_at: now_iso(),
            metadata: draft.metadata.clone(),
        };
        self.db.save_evidence(&ev)?;
        self.emit(
            "evidence",
            run_id,
            None,
            serde_json::to_value(&ev).unwrap_or(serde_json::Value::Null),
        );
        Ok(ev)
    }

    pub fn read_evidence(&self, ev: &Evidence) -> Result<Vec<u8>> {
        let path = self.config.evidence_dir().join(&ev.path);
        std::fs::read(&path).with_context(|| format!("read evidence {}", path.display()))
    }

    // ---- graph -----------------------------------------------------------

    pub fn ensure_graph_node(&self, id: &str, run_id: Option<&str>, kind: &str, label: &str, data: serde_json::Value) -> Result<()> {
        if let Ok(g) = self.db.list_graph(run_id) {
            if g.nodes.iter().any(|n| n.id == id) {
                return Ok(());
            }
        }
        self.db.save_graph_node(&GraphNode {
            id: id.to_string(),
            run_id: run_id.map(ToString::to_string),
            kind: kind.to_string(),
            label: label.to_string(),
            data,
            created_at: now_iso(),
        })
    }

    pub fn add_graph_edge(&self, run_id: Option<&str>, from: &str, to: &str, relation: &str) -> Result<()> {
        let id = format!("edge:{}:{}:{}", from, relation, to);
        self.db.save_graph_edge(&GraphEdge {
            id,
            run_id: run_id.map(ToString::to_string),
            from: from.to_string(),
            to: to.to_string(),
            relation: relation.to_string(),
            created_at: now_iso(),
        })
    }

    pub fn sync_asset_graph(&self) -> Result<()> {
        for t in self.db.list_testnets()? {
            let tid = format!("testnet:{}", t.id);
            self.ensure_graph_node(&tid, None, "testnet", &t.name, serde_json::json!({"status": t.status, "gateways": t.gateways, "peers": t.peers}))?;
            for n in &t.nodes {
                let nid = format!("node:{}:{}", t.id, n.index);
                self.ensure_graph_node(&nid, None, "node", &format!("{} ({})", n.id, n.role), serde_json::json!({"ws_url": n.ws_url, "alive": n.alive}))?;
                self.add_graph_edge(None, &tid, &nid, "has_node")?;
            }
        }
        for a in self.db.list_artifacts()? {
            let aid = format!("artifact:{}", a.id);
            self.ensure_graph_node(&aid, None, "contract", &a.name, serde_json::json!({"kind": a.kind, "params_len": a.params_len}))?;
        }
        for i in self.db.list_instances()? {
            let iid = format!("instance:{}", i.id);
            self.ensure_graph_node(&iid, None, "instance", &i.name, serde_json::json!({"instance": i.instance_id_b58, "kind": i.kind}))?;
            self.add_graph_edge(None, &format!("artifact:{}", i.artifact_id), &iid, "instantiated_as")?;
            self.add_graph_edge(None, &format!("testnet:{}", i.testnet_id), &iid, "hosts")?;
        }
        Ok(())
    }

    // ---- run helpers -----------------------------------------------------

    pub fn update_run<F: FnOnce(&mut Run)>(&self, run_id: &str, f: F) -> Result<Option<Run>> {
        let mut run = match self.db.get_run(run_id)? {
            Some(r) => r,
            None => return Ok(None),
        };
        f(&mut run);
        self.db.save_run(&run)?;
        self.emit("run", Some(run_id), None, serde_json::to_value(&run).unwrap_or(serde_json::Value::Null));
        Ok(Some(run))
    }

    pub async fn wait_for_live_testnet(&self, testnet_id: &str) -> Option<()> {
        let map = self.testnets.lock().await;
        if map.contains_key(testnet_id) {
            Some(())
        } else {
            None
        }
    }

    pub fn require_testnet(&self, testnet_id: &str) -> Result<Testnet> {
        self.db
            .get_testnet(testnet_id)?
            .ok_or_else(|| anyhow!("unknown testnet {testnet_id}"))
    }
}
