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
use tokio::sync::{broadcast, watch, Mutex as TokioMutex, Notify};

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

/// Default token budgets for the autonomous-run agent types (override in Settings;
/// `"unlimited"` omits the limit in the generated cluster HCL).
/// The goals agent reads the context/skills and writes a full goal tree +
/// constraints in one pass; 150k was repeatedly exhausted just before it could
/// finish on larger targets, so the default leaves real headroom (grants made
/// during the goals phase also top it up live).
pub const AGENT_GOALS_TOKENS_DEFAULT: u64 = 1_000_000;
pub const AGENT_PLANNER_TOKENS_DEFAULT: u64 = 8_000_000;
/// Worker/reverse default to **no per-type cap** (`None` = omit `max_tokens` in
/// HCL). With worker budget bounding disabled (the default for new runs,
/// `run.worker_budget_unbounded=true`) a spawned worker/reverse reserves nothing
/// from the planner tree and may spend up to all tokens available to the run
/// (the run token budget is the hard aggregate cap). With bounding enabled
/// (`worker_budget_unbounded=false`) subagent-net gives each child at most half
/// of the planner's remaining tree budget (reserved from the planner). Set a
/// number to impose an explicit per-worker cap in both modes. The supervisor
/// tops the planner tree up to the run token budget when it is finite.
pub const AGENT_WORKER_TOKENS_DEFAULT: Option<u64> = None;
pub const AGENT_REVERSE_TOKENS_DEFAULT: Option<u64> = None;
pub const AGENT_RETESTER_TOKENS_DEFAULT: u64 = 2_000_000;
/// Default run-level budgets for autonomous runs (override in Settings or per run;
/// 0 / None = unlimited).
pub const AGENT_RUN_TOKENS_DEFAULT: u64 = 9_000_000;
pub const AGENT_RUN_WALL_SECS_DEFAULT: u64 = 3600;
pub const AGENT_RUN_ROUNDS_DEFAULT: u32 = 12;

/// Parse a budget setting: `"unlimited"` (or `none`/`inf`) → `None`, otherwise a
/// non-negative integer; unset/unparseable falls back to `default`.
pub fn parse_budget_setting(raw: Option<String>, default: Option<u64>) -> Option<u64> {
    match raw {
        None => default,
        Some(v) => {
            let v = v.trim().to_ascii_lowercase();
            if matches!(v.as_str(), "unlimited" | "none" | "inf" | "infinite" | "∞") {
                None
            } else {
                v.parse::<u64>().ok().or(default)
            }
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
    /// Autonomous agent-type token budgets (`None` = unlimited).
    pub agent_goals_token_budget: Option<u64>,
    pub agent_planner_token_budget: Option<u64>,
    pub agent_worker_token_budget: Option<u64>,
    pub agent_reverse_token_budget: Option<u64>,
    pub agent_retester_token_budget: Option<u64>,
    /// Defaults for new autonomous runs (`None` = unlimited; 0 when applied to a Run).
    pub agent_default_token_budget: Option<u64>,
    pub agent_default_max_wall_secs: Option<u64>,
    pub agent_default_max_rounds: Option<u32>,
    /// Automatic clean-room retest of confirmed findings: off | high_critical | all.
    pub clean_room_retest: String,
}

pub struct AppState {
    pub db: Db,
    pub config: Config,
    pub events: broadcast::Sender<ServerEvent>,
    seq: AtomicU64,
    pub started_at: Instant,
    pub testnets: TokioMutex<HashMap<String, LiveTestnet>>,
    /// Testnet ids currently being re-provisioned by a resize or restart; stop/resize/restart
    /// requests for them are rejected while re-provisioning is in flight.
    pub resizing: Mutex<HashSet<String>>,
    /// Testnets currently in a restart (manual or automatic boot restore). The value is the
    /// original `restarting` SSE event, replayed to clients that connect while the restart is
    /// still running so the UI can show the in-progress state and suppress the generic
    /// "online" toast.
    pub restarting: Mutex<HashMap<String, ServerEvent>>,
    /// Build generation per testnet. Bumped when a build/restart starts and when a testnet is
    /// stopped/removed; an in-flight build whose generation is stale discards itself instead of
    /// registering nodes for a stopped, deleted or newer generation of the same record.
    pub testnet_epochs: Mutex<HashMap<String, u64>>,
    /// Signaled on graceful shutdown; long-lived SSE streams watch it and end so the HTTP
    /// server can drain without waiting for browsers to disconnect.
    pub shutdown: watch::Sender<bool>,
    pub controls: Mutex<HashMap<String, Arc<RunControl>>>,
    pub http: reqwest::Client,
    /// Guards one-time bootstrap (preset artifacts + demo findings).
    pub bootstrap_lock: TokioMutex<()>,
    /// Managed subagent-net `subnet dev` sidecar (hub + node + SQLite hub.db).
    pub subnet: TokioMutex<Option<crate::subnet::Sidecar>>,
    /// Active sandbox tool calls: key -> host PID, so run cancel can kill them.
    pub active_sandboxes: Mutex<HashMap<String, u32>>,
    /// Shared Chromium browser (chromiumoxide) for agents and the operator Browser page.
    pub browser: Arc<crate::browser::BrowserManager>,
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
        let browser = crate::browser::BrowserManager::new(&config)?;
        let state = Arc::new(Self {
            db,
            config,
            events,
            seq: AtomicU64::new(0),
            started_at: Instant::now(),
            testnets: TokioMutex::new(HashMap::new()),
            resizing: Mutex::new(HashSet::new()),
            restarting: Mutex::new(HashMap::new()),
            testnet_epochs: Mutex::new(HashMap::new()),
            shutdown: watch::channel(false).0,
            controls: Mutex::new(HashMap::new()),
            http,
            bootstrap_lock: TokioMutex::new(()),
            subnet: TokioMutex::new(None),
            active_sandboxes: Mutex::new(HashMap::new()),
            browser,
        });
        state.browser.attach_state(&state);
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

    /// Current build generation for a testnet (0 when none has been bumped yet).
    pub fn testnet_epoch(&self, id: &str) -> u64 {
        self.testnet_epochs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .copied()
            .unwrap_or(0)
    }

    /// Start a new build generation for a testnet and return it.
    pub fn bump_testnet_epoch(&self, id: &str) -> u64 {
        let mut epochs = self.testnet_epochs.lock().unwrap_or_else(|e| e.into_inner());
        let epoch = epochs.entry(id.to_string()).or_insert(0);
        *epoch = epoch.wrapping_add(1);
        *epoch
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
            agent_goals_token_budget: parse_budget_setting(
                get("agent_goals_token_budget"),
                Some(AGENT_GOALS_TOKENS_DEFAULT),
            )
            .and_then(|v| if v == 0 { None } else { Some(v) }),
            agent_planner_token_budget: parse_budget_setting(
                get("agent_planner_token_budget"),
                Some(AGENT_PLANNER_TOKENS_DEFAULT),
            )
            .and_then(|v| if v == 0 { None } else { Some(v) }),
            agent_worker_token_budget: parse_budget_setting(
                get("agent_worker_token_budget"),
                AGENT_WORKER_TOKENS_DEFAULT,
            )
            .and_then(|v| if v == 0 { None } else { Some(v) }),
            agent_reverse_token_budget: parse_budget_setting(
                get("agent_reverse_token_budget"),
                AGENT_REVERSE_TOKENS_DEFAULT,
            )
            .and_then(|v| if v == 0 { None } else { Some(v) }),
            agent_retester_token_budget: parse_budget_setting(
                get("agent_retester_token_budget"),
                Some(AGENT_RETESTER_TOKENS_DEFAULT),
            )
            .and_then(|v| if v == 0 { None } else { Some(v) }),
            agent_default_token_budget: parse_budget_setting(
                get("agent_default_token_budget"),
                Some(AGENT_RUN_TOKENS_DEFAULT),
            ),
            agent_default_max_wall_secs: parse_budget_setting(
                get("agent_default_max_wall_secs"),
                Some(AGENT_RUN_WALL_SECS_DEFAULT),
            ),
            agent_default_max_rounds: parse_budget_setting(
                get("agent_default_max_rounds"),
                Some(AGENT_RUN_ROUNDS_DEFAULT as u64),
            )
            .map(|v| v.min(u32::MAX as u64) as u32),
            clean_room_retest: {
                let v = get("clean_room_retest").unwrap_or_default().trim().to_ascii_lowercase();
                match v.as_str() {
                    "high_critical" | "high-critical" | "highcritical" => "high_critical".to_string(),
                    "all" => "all".to_string(),
                    "" | "off" | "none" | "false" | "0" => "off".to_string(),
                    other => other.to_string(),
                }
            },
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

    /// Clear the transport-level pause/cancel flags for a run. `cancel_run_sandboxes`
    /// sets them when a run finishes (failed/cancelled), so a run that is resumed by an
    /// operator token grant must clear them before its new supervisor starts.
    pub fn reset_run_control(&self, run_id: &str) {
        let c = self.control_for(run_id);
        c.cancel.store(false, Ordering::SeqCst);
        c.pause.store(false, Ordering::SeqCst);
        c.wake.notify_waiters();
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
        // Contract-asset graph projection (asset nodes, relation/deployment/finding edges).
        crate::assets::sync_asset_graph(self)?;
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
        // When a run reaches a terminal state, close the agent browser pages it left open so
        // Chromium memory does not accumulate across runs. The operator page is kept. This is
        // best-effort and only spawned when a Tokio runtime is available (sync unit tests).
        if run.status.is_terminal() && !run.id.is_empty() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let browser = self.browser.clone();
                let run_id = run.id.clone();
                handle.spawn(async move {
                    let n = browser.close_run_sessions(&run_id).await;
                    if n > 0 {
                        tracing::debug!(run = %run_id, closed = n, "closed agent browser sessions for finished run");
                    }
                });
            }
        }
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


#[cfg(test)]
mod tests {
    use super::*;

    fn temp_state(tag: &str) -> (Arc<AppState>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "loophole-state-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() % 1_000_000_000)
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = Config::from_env();
        cfg.data_dir = dir.clone();
        cfg.assets_dir = dir.join("assets");
        cfg.skills_dir = dir.join("skills");
        let state = AppState::new(cfg).unwrap();
        (state, dir)
    }

    #[test]
    fn parse_budget_setting_handles_unlimited_zero_and_garbage() {
        assert_eq!(parse_budget_setting(None, Some(5)), Some(5));
        assert_eq!(parse_budget_setting(None, None), None);
        for word in ["unlimited", "UNLIMITED", " none ", "inf", "infinite", "∞"] {
            assert_eq!(parse_budget_setting(Some(word.into()), Some(5)), None, "{word}");
        }
        assert_eq!(parse_budget_setting(Some("0".into()), Some(5)), Some(0));
        assert_eq!(parse_budget_setting(Some("42".into()), Some(5)), Some(42));
        assert_eq!(parse_budget_setting(Some("abc".into()), Some(5)), Some(5));
    }

    #[test]
    fn agent_budget_settings_defaults_and_unlimited_overrides() {
        let (state, dir) = temp_state("budgets");
        let s = state.settings();
        assert_eq!(s.agent_goals_token_budget, Some(AGENT_GOALS_TOKENS_DEFAULT));
        assert_eq!(s.agent_planner_token_budget, Some(AGENT_PLANNER_TOKENS_DEFAULT));
        assert_eq!(
            s.agent_worker_token_budget, None,
            "workers have no per-type cap by default (no fixed 2M cap)"
        );
        assert_eq!(
            s.agent_reverse_token_budget, None,
            "reverse workers have no per-type cap by default"
        );
        assert_eq!(s.agent_retester_token_budget, Some(AGENT_RETESTER_TOKENS_DEFAULT));
        assert_eq!(s.clean_room_retest, "off");
        assert_eq!(s.agent_default_token_budget, Some(AGENT_RUN_TOKENS_DEFAULT));
        assert_eq!(s.agent_default_max_wall_secs, Some(AGENT_RUN_WALL_SECS_DEFAULT));
        assert_eq!(s.agent_default_max_rounds, Some(AGENT_RUN_ROUNDS_DEFAULT));

        // Numeric overrides (0 also means unlimited for token settings).
        state.db.set_setting("agent_goals_token_budget", "250000").unwrap();
        state.db.set_setting("agent_planner_token_budget", "0").unwrap();
        state.db.set_setting("agent_worker_token_budget", "unlimited").unwrap();
        state.db.set_setting("agent_default_token_budget", "unlimited").unwrap();
        state.db.set_setting("agent_default_max_wall_secs", "3600").unwrap();
        state.db.set_setting("agent_default_max_rounds", "unlimited").unwrap();
        let s = state.settings();
        assert_eq!(s.agent_goals_token_budget, Some(250_000));
        assert_eq!(s.agent_planner_token_budget, None, "0 token budget = unlimited");
        assert_eq!(s.agent_worker_token_budget, None, "unlimited word");
        assert_eq!(s.agent_default_token_budget, None);
        assert_eq!(s.agent_default_max_wall_secs, Some(3600));
        assert_eq!(s.agent_default_max_rounds, None);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
