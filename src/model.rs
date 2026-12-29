//! Shared API/domain types for freenet-loophole.
//!
//! The data model follows two ideas borrowed from subagent-net and ARTeX:
//! * every run is an event-sourced agent execution (`Run` -> `Agent` -> `AgentEvent`), and
//! * every offensive result is an evidence-backed graph (`Intent` -> `Fact`/`Finding` -> `Evidence`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

pub fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

pub fn new_id(prefix: &str) -> String {
    let raw = uuid::Uuid::new_v4().simple().to_string();
    format!("{prefix}_{}", &raw[..12])
}

fn default_true() -> bool {
    true
}

// ---------------------------------------------------------------------------
// Enums
// ---------------------------------------------------------------------------

macro_rules! string_enum {
    ($name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
        #[serde(rename_all = "snake_case")]
        pub enum $name {
            #[default]
            $($variant),+
        }

        impl $name {
            pub fn as_str(&self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) }
        }

        impl std::str::FromStr for $name {
            type Err = String;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s { $($text => Ok(Self::$variant),)+ other => Err(format!("unknown {}: {other}", stringify!($name))) }
            }
        }
    };
}

string_enum!(Severity {
    Critical => "critical",
    High => "high",
    Medium => "medium",
    Low => "low",
    Info => "info",
});

impl Severity {
    pub fn rank(&self) -> u8 {
        match self {
            Severity::Critical => 5,
            Severity::High => 4,
            Severity::Medium => 3,
            Severity::Low => 2,
            Severity::Info => 1,
        }
    }
}

string_enum!(VectorClass {
    Backdating => "backdating",
    StaleState => "stale_state",
    SignatureSpoofing => "signature_spoofing",
    OrderExecution => "order_execution",
    Authorization => "authorization",
    Availability => "availability",
    DataIntegrity => "data_integrity",
    HostTrust => "host_trust",
    Control => "control",
});

impl VectorClass {
    pub fn label(&self) -> &'static str {
        match self {
            VectorClass::Backdating => "Backdating",
            VectorClass::StaleState => "Stale state",
            VectorClass::SignatureSpoofing => "Signature spoofing",
            VectorClass::OrderExecution => "Order execution",
            VectorClass::Authorization => "Authorization",
            VectorClass::Availability => "Availability / DoS",
            VectorClass::DataIntegrity => "Data integrity",
            VectorClass::HostTrust => "Host trust boundary",
            VectorClass::Control => "Negative control",
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            VectorClass::Backdating => "B",
            VectorClass::StaleState => "S",
            VectorClass::SignatureSpoofing => "G",
            VectorClass::OrderExecution => "O",
            VectorClass::Authorization => "A",
            VectorClass::Availability => "D",
            VectorClass::DataIntegrity => "I",
            VectorClass::HostTrust => "H",
            VectorClass::Control => "N",
        }
    }
}

string_enum!(RunStatus {
    Queued => "queued",
    Planning => "planning",
    Running => "running",
    Paused => "paused",
    Completed => "completed",
    Failed => "failed",
    Cancelled => "cancelled",
});

impl RunStatus {
    pub fn is_terminal(&self) -> bool {
        matches!(self, RunStatus::Completed | RunStatus::Failed | RunStatus::Cancelled)
    }
}

string_enum!(AgentStatus {
    Idle => "idle",
    Running => "running",
    Paused => "paused",
    Completed => "completed",
    Failed => "failed",
    Cancelled => "cancelled",
});

string_enum!(IntentStatus {
    Pending => "pending",
    Running => "running",
    Done => "done",
    Failed => "failed",
    Skipped => "skipped",
});

string_enum!(TestnetStatus {
    Starting => "starting",
    Running => "running",
    Stopped => "stopped",
    Failed => "failed",
});

string_enum!(FindingStatus {
    Open => "open",
    Confirmed => "confirmed",
    Fixed => "fixed",
    FalsePositive => "false_positive",
});

string_enum!(EvidenceKind {
    Request => "request",
    Response => "response",
    StateBefore => "state_before",
    StateAfter => "state_after",
    Wasm => "wasm",
    Log => "log",
    Note => "note",
    Artifact => "artifact",
});

string_enum!(Confidence {
    High => "high",
    Medium => "medium",
    Low => "low",
});

string_enum!(Autonomy {
    Full => "full",
    DestructiveOnly => "destructive_only",
    Ask => "ask",
});

string_enum!(RunKind {
    Vector => "vector",
    Autonomous => "autonomous",
});

string_enum!(GoalStatus {
    Open => "open",
    InProgress => "in_progress",
    Proven => "proven",
    Exhausted => "exhausted",
    Abandoned => "abandoned",
});

impl GoalStatus {
    pub fn is_closed(&self) -> bool {
        matches!(
            self,
            GoalStatus::Proven | GoalStatus::Exhausted | GoalStatus::Abandoned
        )
    }
}

string_enum!(ToolCallStatus {
    Running => "running",
    Ok => "ok",
    Error => "error",
    Timeout => "timeout",
    Cancelled => "cancelled",
    Denied => "denied",
});

string_enum!(ApprovalStatus {
    Pending => "pending",
    Approved => "approved",
    Denied => "denied",
    Expired => "expired",
});

// ---------------------------------------------------------------------------
// Contract-centric asset system (app / utility / blob contracts) + retests
// ---------------------------------------------------------------------------

string_enum!(AssetKind {
    App => "app",
    Utility => "utility",
    Blob => "blob",
});

string_enum!(RetestMode {
    CleanRoom => "clean_room",
    Fix => "fix",
    AutoCleanRoom => "auto_clean_room",
});

string_enum!(RetestStatus {
    Pending => "pending",
    Running => "running",
    Completed => "completed",
    Failed => "failed",
    Cancelled => "cancelled",
});

string_enum!(RetestVerdict {
    Reproduced => "reproduced",
    Fixed => "fixed",
    Inconclusive => "inconclusive",
});

impl RetestStatus {
    pub fn is_terminal(&self) -> bool {
        matches!(self, RetestStatus::Completed | RetestStatus::Failed | RetestStatus::Cancelled)
    }
}

// ---------------------------------------------------------------------------
// Test network / contracts
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NodeInfo {
    pub index: usize,
    pub role: String,
    pub id: String,
    pub ws_url: String,
    pub network_port: u16,
    pub data_dir: String,
    pub log_path: String,
    pub alive: bool,
    /// Contract instance ids observed as hosted on this node after an import/query.
    #[serde(default)]
    pub hosted: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Testnet {
    pub id: String,
    pub name: String,
    pub status: TestnetStatus,
    pub gateways: usize,
    pub peers: usize,
    pub binary: String,
    pub run_root: Option<String>,
    pub created_at: String,
    pub started_at: Option<String>,
    pub stopped_at: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub nodes: Vec<NodeInfo>,
    /// Number of times this testnet record has been re-provisioned by a restart
    /// (manual restart or automatic restore after a workbench restart).
    #[serde(default)]
    pub restart_count: u32,
    /// When this testnet was last restarted/re-provisioned (keeps `created_at`).
    #[serde(default)]
    pub last_restarted_at: Option<String>,
}

impl Testnet {
    pub fn all_ws_urls(&self) -> Vec<String> {
        self.nodes.iter().map(|n| n.ws_url.clone()).collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ContractArtifact {
    pub id: String,
    pub name: String,
    /// Logical contract family: calliope_board, calliope_thread, calliope_web,
    /// freepic_blob, radica_feed, radica_log, radica_media, lab, ...
    pub kind: String,
    pub description: String,
    /// Absolute or data-dir-relative path to the raw WASM module.
    pub wasm_path: String,
    pub wasm_sha256: String,
    pub wasm_len: usize,
    pub code_hash_hex: String,
    pub code_hash_b58: String,
    /// Raw parameters as hex; parameters are opaque bytes to the host.
    pub params_hex: String,
    pub params_len: usize,
    pub instance_id_b58: String,
    pub instance_id_hex: String,
    /// Hex-encoded default initial state (empty string means zero bytes).
    #[serde(default)]
    pub default_state_hex: String,
    /// Path to the default initial state bytes, when one is stored on disk.
    #[serde(default)]
    pub default_state_path: String,
    #[serde(default)]
    pub default_state_len: usize,
    pub source: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ContractInstance {
    pub id: String,
    pub artifact_id: String,
    pub testnet_id: String,
    pub name: String,
    pub kind: String,
    pub instance_id_b58: String,
    pub code_hash_hex: String,
    pub params_hex: String,
    #[serde(default)]
    pub imported_nodes: Vec<usize>,
    #[serde(default)]
    pub state_hash: Option<String>,
    #[serde(default)]
    pub state_len: Option<usize>,
    pub created_at: String,
    #[serde(default)]
    pub metadata: Value,
}

// ---------------------------------------------------------------------------
// Vector catalog
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VectorDef {
    pub id: String,
    /// Human-facing finding code, e.g. FDA-C-001.
    pub code: String,
    pub name: String,
    #[serde(rename = "class")]
    pub class: VectorClass,
    pub severity: Severity,
    pub summary: String,
    pub description: String,
    /// Contract kinds this vector targets ("any", "host", ...).
    pub targets: Vec<String>,
    pub preconditions: Vec<String>,
    pub steps: Vec<String>,
    pub skill: String,
    pub tags: Vec<String>,
    pub implemented: bool,
    /// Requires a destructive action / full-state write. The autonomy policy can gate it.
    pub destructive: bool,
    pub references: Vec<String>,
}

/// Agent-authored scripted oracle vector. The definition lives in the DB; the script and any
/// resource fixtures live under `<data>/vectors/<id>/` (`attack.py|attack.js|attack.sh`,
/// `resources/...`). Converted to a `VectorDef` at runtime and executed inside the sandbox by the
/// attack engine (see `src/custom_vectors.rs`).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CustomVector {
    pub id: String,
    /// Human-facing finding code, e.g. `FH-01` or `CUSTOM-01` (unique across vectors).
    pub code: String,
    pub name: String,
    #[serde(rename = "class")]
    pub class: VectorClass,
    pub severity: Severity,
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub steps: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub references: Vec<String>,
    /// Script language: `python` | `node` | `bash`.
    #[serde(default = "default_custom_vector_language")]
    pub language: String,
    /// Execution timeout (10..=900 s).
    #[serde(default = "default_custom_vector_timeout")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub destructive: bool,
    /// Filename of the script inside the vector directory (e.g. `attack.py`).
    #[serde(default)]
    pub script_file: String,
    #[serde(default)]
    pub script_sha256: String,
    #[serde(default)]
    pub script_len: usize,
    /// Extra read-only fixture files mounted with the vector at `/vector/<path>`.
    #[serde(default)]
    pub resources: Vec<CustomVectorResource>,
    #[serde(default)]
    pub created_by: Option<String>,
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CustomVectorResource {
    /// Relative path inside the vector directory (e.g. `fixtures/target.wasm`).
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

pub fn default_custom_vector_language() -> String {
    "python".to_string()
}

pub fn default_custom_vector_timeout() -> u64 {
    180
}


#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VectorView {
    #[serde(flatten)]
    pub def: VectorDef,
    pub proven: bool,
    pub findings: usize,
    pub runs: usize,
    #[serde(default)]
    pub last_run: Option<String>,
    // Custom (agent-authored) vector metadata; omitted for built-in catalog vectors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_len: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Vec<CustomVectorResource>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

// ---------------------------------------------------------------------------
// Runs, agents, intents, events
// ---------------------------------------------------------------------------

/// A Freenet contract asset: a logical contract type (app / utility / blob).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Asset {
    pub id: String,
    pub name: String,
    pub kind: AssetKind,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub metadata: Value,
    pub created_at: String,
    pub updated_at: String,
}

/// One version (WASM/code) of an asset: lab preset, reconstructed, real-world, fixed, uploaded.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AssetVersion {
    pub id: String,
    pub asset_id: String,
    #[serde(default)]
    pub label: String,
    /// preset | lab | reconstructed | real_world | fixed | uploaded
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub artifact_id: Option<String>,
    #[serde(default)]
    pub wasm_sha256: String,
    #[serde(default)]
    pub code_hash_hex: String,
    #[serde(default)]
    pub code_hash_b58: String,
    #[serde(default)]
    pub wasm_len: usize,
    #[serde(default)]
    pub params_hex: Option<String>,
    #[serde(default)]
    pub default_state_hex: Option<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub metadata: Value,
    pub created_at: String,
}

/// Typed relation between two assets (app uses utility / utility references blob / related).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AssetRelation {
    pub id: String,
    pub from_asset_id: String,
    pub to_asset_id: String,
    /// uses | references | depends_on | part_of | related
    pub relation: String,
    #[serde(default)]
    pub note: String,
    pub created_at: String,
}

/// A deployment of an asset version: a lab testnet instance or a real-world contract capture.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AssetDeployment {
    pub id: String,
    pub asset_id: String,
    #[serde(default)]
    pub version_id: Option<String>,
    /// lab | real
    pub environment: String,
    #[serde(default)]
    pub testnet_id: Option<String>,
    /// Lab ContractInstance db id.
    #[serde(default)]
    pub instance_id: Option<String>,
    /// Real-world contract key / base58 instance id.
    #[serde(default)]
    pub contract_key: Option<String>,
    #[serde(default)]
    pub params_hex: Option<String>,
    #[serde(default)]
    pub state_hash: Option<String>,
    #[serde(default)]
    pub state_len: Option<usize>,
    #[serde(default)]
    pub node_url: Option<String>,
    #[serde(default)]
    pub notes: String,
    pub created_at: String,
}

/// Link between a finding and an asset/version/deployment.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FindingAsset {
    #[serde(default)]
    pub id: String,
    pub finding_id: String,
    pub asset_id: String,
    #[serde(default)]
    pub version_id: Option<String>,
    #[serde(default)]
    pub deployment_id: Option<String>,
    /// affected | fixed | related
    #[serde(default)]
    pub role: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CodeArtifactFile {
    /// Relative path inside the artifact (POSIX separators, no `..`, no leading `/`).
    pub path: String,
    /// blake3 digest of the exact bytes (hex).
    pub blake3: String,
    pub size: usize,
    /// `utf-8` (viewable/editable text) or `binary` (download only).
    #[serde(default)]
    pub encoding: String,
}

/// A shared code bundle: metadata + optional contract-asset/finding links + provenance.
/// Version contents live in [`CodeArtifactVersion`] (immutable revisions, latest derived).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CodeArtifact {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// code | decompiled | source | script | patch | notes | other
    #[serde(default)]
    pub kind: String,
    /// Free-form language label (e.g. JavaScript, WAT, Rust, Python, JSON).
    #[serde(default)]
    pub language: String,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Optional contract-asset link (and optional version of that asset).
    #[serde(default)]
    pub asset_id: Option<String>,
    #[serde(default)]
    pub asset_version_id: Option<String>,
    /// Optional finding link (provenance / "decompiled while proving this finding").
    #[serde(default)]
    pub finding_id: Option<String>,
    /// operator | agent
    #[serde(default)]
    pub created_by: String,
    #[serde(default)]
    pub created_run_id: Option<String>,
    #[serde(default)]
    pub created_agent_id: Option<String>,
    #[serde(default)]
    pub created_agent_role: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// One immutable revision of a code artifact: a full manifest snapshot (files are stored
/// content-addressed in the workbench data dir) plus provenance.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CodeArtifactVersion {
    pub artifact_id: String,
    pub version: u32,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub files: Vec<CodeArtifactFile>,
    #[serde(default)]
    pub total_size: usize,
    /// blake3 digest of the canonical manifest (path + content digest + size).
    #[serde(default)]
    pub digest: String,
    pub created_at: String,
    /// operator | agent
    #[serde(default)]
    pub created_by: String,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub agent_role: Option<String>,
}

/// One execution of a finding retest: clean-room re-verification or fix/regression retest.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Retest {
    pub id: String,
    pub finding_id: String,
    pub mode: RetestMode,
    pub status: RetestStatus,
    #[serde(default)]
    pub verdict: Option<RetestVerdict>,
    #[serde(default)]
    pub asset_id: Option<String>,
    #[serde(default)]
    pub version_id: Option<String>,
    #[serde(default)]
    pub deployment_id: Option<String>,
    #[serde(default)]
    pub testnet_id: Option<String>,
    #[serde(default)]
    pub instance_id: Option<String>,
    /// Clean-room agent id (clean-room/auto modes).
    #[serde(default)]
    pub agent_id: Option<String>,
    /// Oracle run id (fix mode) or retest agent's oracle run.
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub negative_control: Option<String>,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    /// Snapshot before the retest (finding, status, report/evidence ids).
    #[serde(default)]
    pub before: Value,
    /// Outcome details (oracle run/findings/evidence, states, verdict basis).
    #[serde(default)]
    pub after: Value,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub created_by: Option<String>,
    pub created_at: String,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub finished_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Run {
    pub id: String,
    pub goal: String,
    pub status: RunStatus,
    pub planner: String,
    pub target_testnet_id: Option<String>,
    pub target_instance_id: Option<String>,
    #[serde(default)]
    pub vector_ids: Vec<String>,
    pub autonomy: Autonomy,
    pub max_steps: u32,
    pub steps_used: u32,
    pub token_budget: u32,
    pub tokens_used: u32,
    pub worker_count: u32,
    #[serde(default)]
    pub scope: Vec<String>,
    pub created_at: String,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub finished_at: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub parent_run_id: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    /// `vector` (deterministic/vector pipeline) or `autonomous` (subagent-net agents).
    #[serde(default)]
    pub kind: RunKind,
    /// Top-level subnet-net agent id (autonomous runs).
    #[serde(default)]
    pub subnet_planner_id: Option<String>,
    /// Tenant used for the run's subnet agents (the run id).
    #[serde(default)]
    pub subnet_tenant: Option<String>,
    /// Hub SQLite path used by the sidecar (diagnostics).
    #[serde(default)]
    pub subnet_db: Option<String>,
    /// decompose | operator | autonomous
    #[serde(default)]
    pub goal_mode: Option<String>,
    #[serde(default)]
    pub allow_nix: bool,
    #[serde(default)]
    pub network_default: Option<String>,
    #[serde(default)]
    pub tool_profile: Option<String>,
    /// Run budgets enforced by the supervisor (autonomous runs).
    #[serde(default)]
    pub max_tool_calls: u32,
    #[serde(default)]
    pub max_wall_secs: u64,
    #[serde(default)]
    pub max_rounds: u32,
    #[serde(default)]
    pub max_agents: u32,
    /// Disable worker budget bounding for this run (default `true`): spawned
    /// workers/reverse workers get their per-type cap from Settings (unlimited
    /// by default) and reserve nothing from the planner tree, so a worker may
    /// spend up to all tokens available to the run (the run token budget stays
    /// the hard aggregate cap). `false` restores bounded mode: each child gets
    /// at most half of the planner's remaining tree budget, reserved from the
    /// planner. New runs are created unbounded by default; runs persisted before
    /// this field existed deserialize as `false` (they keep their bounded behavior).
    #[serde(default)]
    pub worker_budget_unbounded: bool,
    /// Asset ids this run is scoped to (empty = unscoped: whole catalog).
    #[serde(default)]
    pub asset_ids: Vec<String>,
    /// Operator token grant ("Add tokens to this run") waiting to be applied to the next
    /// planner spawned after a resume; consumed by the supervisor. 0 = none. Not a cap.
    #[serde(default)]
    pub token_grant_pending: u64,
    /// True while the supervisor has frozen the agent tree because a run-level token or
    /// wall-clock limit is exceeded (or a leading goals/planner agent exhausted its own token
    /// budget). Frozen is pause-like but automatic: live agents are paused (not cancelled),
    /// the same tree/state is kept, and the supervisor resumes it automatically as soon as
    /// the overrun is cleared (operator Add tokens / Extend wall clock).
    #[serde(default)]
    pub frozen: bool,
    /// Why the run is currently frozen (e.g. `token budget exhausted (120 > 50)`,
    /// `wall-clock budget exhausted (2s > 1s)`, or multiple reasons joined with `; `).
    #[serde(default)]
    pub freeze_reason: Option<String>,
    /// RFC3339 timestamp when the current freeze started.
    #[serde(default)]
    pub frozen_at: Option<String>,
}

/// A goal/subgoal of an autonomous run (ArTeX-style goals → intents → facts/findings).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Goal {
    pub id: String,
    pub run_id: String,
    #[serde(default)]
    pub parent_id: Option<String>,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub acceptance: String,
    pub status: GoalStatus,
    #[serde(default)]
    pub priority: i32,
    /// operator | agent | planner
    pub source: String,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub closed_at: Option<String>,
    #[serde(default)]
    pub closing_intent_id: Option<String>,
    #[serde(default)]
    pub finding_id: Option<String>,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    /// Why a goal was abandoned/exhausted (set on close).
    #[serde(default)]
    pub close_reason: Option<String>,
}

/// An explicit allow/deny constraint on an autonomous run (injected into prompts + enforced).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Constraint {
    pub id: String,
    pub run_id: String,
    /// allow | deny
    pub kind: String,
    pub text: String,
    pub source: String,
    pub created_at: String,
}

/// One agent tool invocation executed by the workbench (sandbox or domain/oracle).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ToolCall {
    pub id: String,
    pub run_id: String,
    #[serde(default)]
    pub intent_id: Option<String>,
    #[serde(default)]
    pub subnet_agent_id: String,
    /// Tool call id from the MCP request / subagent-net.
    #[serde(default)]
    pub call_id: String,
    pub tool: String,
    #[serde(default)]
    pub args: Value,
    #[serde(default)]
    pub args_digest: String,
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub cwd: Option<String>,
    pub status: ToolCallStatus,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub signal: Option<String>,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub stdout_evidence_id: Option<String>,
    #[serde(default)]
    pub stderr_evidence_id: Option<String>,
    #[serde(default)]
    pub artifact_ids: Vec<String>,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub timed_out: bool,
    /// Sandbox metadata: toolbox hash, mounts, relay targets, nix paths, egress events.
    #[serde(default)]
    pub sandbox: Value,
    #[serde(default)]
    pub error: Option<String>,
    /// Optional one-line display label (`_display` tool argument), shown in the UI/transcript.
    #[serde(default)]
    pub display: Option<String>,
    /// Short excerpt of the tool's result/output for the collapsed tool-call card.
    #[serde(default)]
    pub result_excerpt: Option<String>,
    pub created_at: String,
    #[serde(default)]
    pub finished_at: Option<String>,
}

/// An approval request (operator decision on a sensitive agent action).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Approval {
    pub id: String,
    pub run_id: String,
    #[serde(default)]
    pub subnet_agent_id: Option<String>,
    #[serde(default)]
    pub call_id: Option<String>,
    #[serde(default)]
    pub tool: Option<String>,
    #[serde(default)]
    pub args_digest: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    pub status: ApprovalStatus,
    #[serde(default)]
    pub decided_by: Option<String>,
    #[serde(default)]
    pub decision_note: Option<String>,
    pub created_at: String,
    #[serde(default)]
    pub decided_at: Option<String>,
}

/// Mirror of a subagent-net agent belonging to a run (planner, worker, goals).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SubnetAgent {
    /// Subnet agent id (authoritative caller identity in `_meta`).
    #[serde(rename = "agent_id")]
    pub agent_id: String,
    pub run_id: String,
    #[serde(default)]
    pub parent_agent_id: Option<String>,
    #[serde(rename = "type", default)]
    pub type_name: String,
    /// goals | planner | worker
    pub role: String,
    /// Human-readable display name assigned once when the agent is first mirrored:
    /// `Planner`, `Planner 2`, …, `Goals`, `Worker 1`, `Reverse 1`, `Retester 1`, `Agent 1`.
    /// Unique within the run; preserved across updates and counts the agent's history.
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub mixture: Option<String>,
    /// idle | thinking | tools | failed | cancelled | …
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub pause: Option<String>,
    #[serde(default)]
    pub budget_json: Value,
    #[serde(default)]
    pub usage_json: Value,
    #[serde(default)]
    pub last_seen_at: Option<String>,
    #[serde(default)]
    pub transcript_cursor: i64,
    #[serde(default)]
    pub report: Option<String>,
    #[serde(default)]
    pub created_at: String,
}

/// Mirrored hub notice/event for replay/reporting.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SubnetEvent {
    pub run_id: String,
    #[serde(default)]
    pub agent_id: Option<String>,
    pub seq: i64,
    pub event_json: Value,
    pub at: String,
}

/// Record of the applied subnet cluster HCL (version, hash, model, prompts).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SubnetCluster {
    #[serde(default)]
    pub version: Option<i64>,
    pub hash: String,
    pub hcl_path: String,
    pub applied_at: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub prompts_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Intent {
    pub id: String,
    pub run_id: String,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub vector_id: Option<String>,
    pub title: String,
    pub description: String,
    pub status: IntentStatus,
    pub priority: i32,
    pub sequence: u32,
    #[serde(default)]
    pub result_summary: Option<String>,
    #[serde(default)]
    pub finding_id: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    pub created_at: String,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub finished_at: Option<String>,
    /// Goal this intent serves (autonomous runs).
    #[serde(default)]
    pub goal_id: Option<String>,
    /// tool (autonomous) | vector
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub details: Option<Value>,
    #[serde(default)]
    pub success_criteria: Option<String>,
    /// Subnet agent bound to this intent (`intent_assign`).
    #[serde(default)]
    pub assigned_agent_id: Option<String>,
    #[serde(default)]
    pub created_by: Option<String>,
    #[serde(default)]
    pub outcome: Option<String>,
    /// Assets scoped to this intent (contract-centric asset system).
    #[serde(default)]
    pub asset_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Agent {
    pub id: String,
    pub run_id: String,
    /// "planner" or "worker".
    pub role: String,
    pub name: String,
    pub status: AgentStatus,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub current_intent_id: Option<String>,
    #[serde(default)]
    pub parent_agent_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub event_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgentEvent {
    pub id: i64,
    pub agent_id: String,
    pub run_id: String,
    pub seq: i64,
    /// spawned, inbox, plan, tool_call, tool_result, llm_delta, llm_done, fact,
    /// finding, pause_requested, resumed, note, completed, failed, cancelled
    pub kind: String,
    pub message: String,
    #[serde(default)]
    pub data: Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Fact {
    pub id: String,
    pub run_id: String,
    #[serde(default)]
    pub intent_id: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    pub text: String,
    #[serde(default)]
    pub source: Option<String>,
    pub created_at: String,
    #[serde(default)]
    pub goal_id: Option<String>,
    #[serde(default)]
    pub confidence: Option<String>,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Finding {
    pub id: String,
    #[serde(default)]
    pub vector_id: Option<String>,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub instance_id: Option<String>,
    pub title: String,
    pub severity: Severity,
    #[serde(rename = "class")]
    pub class: VectorClass,
    pub confidence: Confidence,
    pub status: FindingStatus,
    pub target: String,
    pub summary: String,
    pub root_cause: String,
    #[serde(default)]
    pub exploit_steps: Vec<String>,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    #[serde(default)]
    pub remediation: String,
    #[serde(default)]
    pub details: Value,
    #[serde(default)]
    pub tags: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub source: Option<String>,
    /// Assets this finding is linked to (kept in sync with `finding_assets`).
    #[serde(default)]
    pub asset_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Evidence {
    pub id: String,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub intent_id: Option<String>,
    #[serde(default)]
    pub finding_id: Option<String>,
    pub kind: EvidenceKind,
    pub label: String,
    pub content_type: String,
    pub sha256: String,
    pub size: usize,
    /// Relative path under the data dir's evidence directory.
    pub path: String,
    pub created_at: String,
    #[serde(default)]
    pub metadata: Value,
}

// ---------------------------------------------------------------------------
// Graph
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GraphNode {
    pub id: String,
    #[serde(default)]
    pub run_id: Option<String>,
    /// goal, intent, fact, finding, testnet, node, contract, instance, vector, evidence
    pub kind: String,
    pub label: String,
    #[serde(default)]
    pub data: Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GraphEdge {
    pub id: String,
    #[serde(default)]
    pub run_id: Option<String>,
    pub from: String,
    pub to: String,
    pub relation: String,
    pub created_at: String,
}

// ---------------------------------------------------------------------------
// Skills, reports, settings
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SkillInfo {
    pub id: String,
    pub name: String,
    pub title: String,
    pub description: String,
    pub category: String,
    pub tags: Vec<String>,
    pub vector_ids: Vec<String>,
    pub path: String,
    pub version: String,
    #[serde(default)]
    pub body: String,
    pub updated_at: String,
    /// Reference files shipped alongside SKILL.md (bounded metadata; bodies via
    /// `skills_read(skill_id, resource)` / `GET /api/skills/:id/resources/:path`).
    #[serde(default)]
    pub resources: Vec<SkillResourceInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SkillResourceInfo {
    /// Path relative to the skill directory, `/`-separated.
    pub path: String,
    pub size: u64,
    /// text | markdown | rust | wasm | binary | ...
    #[serde(default)]
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ReportInfo {
    pub id: String,
    #[serde(default)]
    pub run_id: Option<String>,
    pub title: String,
    pub format: String,
    pub filename: String,
    pub path: String,
    pub sha256: String,
    pub size: usize,
    pub created_at: String,
    #[serde(default)]
    pub summary: String,
}

// ---------------------------------------------------------------------------
// Attack engine contracts
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AttackContext {
    pub run_id: Option<String>,
    pub intent_id: Option<String>,
    pub testnet_id: String,
    pub instance_id: String,
    #[serde(default)]
    pub node_index: Option<usize>,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EvidenceDraft {
    pub kind: EvidenceKind,
    pub label: String,
    pub content_type: String,
    pub bytes: Vec<u8>,
    #[serde(default)]
    pub metadata: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AttackResult {
    pub vector_id: String,
    pub proven: bool,
    pub confidence: Confidence,
    pub severity: Severity,
    pub title: String,
    pub summary: String,
    pub root_cause: String,
    #[serde(default)]
    pub exploit_steps: Vec<String>,
    #[serde(default)]
    pub observations: Vec<String>,
    #[serde(default)]
    pub remediation: String,
    pub target: String,
    #[serde(default)]
    pub facts: Vec<String>,
    #[serde(default)]
    pub evidence: Vec<EvidenceDraft>,
    #[serde(default)]
    pub details: Value,
}

// ---------------------------------------------------------------------------
// API views
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServerEvent {
    pub seq: u64,
    pub kind: String,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    pub data: Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Dashboard {
    pub health: Health,
    pub counts: DashboardCounts,
    pub severity: Vec<SeverityCount>,
    pub classes: Vec<ClassCount>,
    pub recent_runs: Vec<Run>,
    pub recent_findings: Vec<Finding>,
    pub testnets: Vec<Testnet>,
    pub vector_coverage: Vec<VectorCoverage>,
    pub recent_events: Vec<ServerEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Health {
    pub ok: bool,
    pub version: String,
    pub uptime_secs: u64,
    pub llm_configured: bool,
    pub llm_model: Option<String>,
    pub active_testnets: usize,
    pub freenet_binary: String,
    pub data_dir: String,
    pub autonomy: Autonomy,
    /// Whether autonomous runs may opt into agent `nix` self-serve tooling
    /// (`LOOPHOLE_ALLOW_AGENT_NIX`; false in the Docker image).
    pub agent_nix_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DashboardCounts {
    pub testnets: usize,
    pub running_testnets: usize,
    pub contracts: usize,
    pub instances: usize,
    pub vectors: usize,
    pub implemented_vectors: usize,
    pub proven_vectors: usize,
    pub runs: usize,
    pub active_runs: usize,
    pub findings: usize,
    pub confirmed_findings: usize,
    pub critical_findings: usize,
    pub evidence: usize,
    pub skills: usize,
    pub reports: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SeverityCount {
    pub severity: Severity,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClassCount {
    pub class: VectorClass,
    pub label: String,
    pub vectors: usize,
    pub proven: usize,
    pub findings: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VectorCoverage {
    pub class: VectorClass,
    pub label: String,
    pub total: usize,
    pub proven: usize,
    pub implemented: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RunDetail {
    pub run: Run,
    #[serde(default)]
    pub intents: Vec<Intent>,
    #[serde(default)]
    pub agents: Vec<Agent>,
    #[serde(default)]
    pub facts: Vec<Fact>,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub events: Vec<AgentEvent>,
    #[serde(default)]
    pub goals: Vec<Goal>,
    #[serde(default)]
    pub constraints: Vec<Constraint>,
    #[serde(default)]
    pub tool_calls: Vec<ToolCall>,
    #[serde(default)]
    pub approvals: Vec<Approval>,
    #[serde(default)]
    pub subnet_agents: Vec<SubnetAgent>,
    #[serde(default)]
    pub cluster: Option<SubnetCluster>,
    /// Assets scoped to this run (resolved from run.asset_ids).
    #[serde(default)]
    pub assets: Vec<Asset>,
}

// ---------------------------------------------------------------------------
// Request payloads
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StartTestnetRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub gateways: Option<usize>,
    #[serde(default)]
    pub peers: Option<usize>,
    #[serde(default)]
    pub binary: Option<String>,
}

/// Change the size of an existing testnet. The testnet record (id, name) is kept; the network is
/// re-provisioned with the requested gateways/peers and imported instances are re-materialized.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResizeTestnetRequest {
    #[serde(default)]
    pub gateways: Option<usize>,
    #[serde(default)]
    pub peers: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ImportContractRequest {
    pub artifact_id: String,
    #[serde(default)]
    pub name: Option<String>,
    /// Hex parameters override. When absent the artifact's default params are used.
    /// Lab vectors use this to create controlled instances of a real contract WASM.
    #[serde(default)]
    pub params_hex: Option<String>,
    /// Hex initial state; when absent use the artifact default.
    #[serde(default)]
    pub state_hex: Option<String>,
    /// Import on every node (default true).
    #[serde(default = "default_true")]
    pub all_nodes: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RegisterContractRequest {
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub description: String,
    /// One of: wasm_path, wasm_base64, preset.
    #[serde(default)]
    pub wasm_path: Option<String>,
    #[serde(default)]
    pub wasm_base64: Option<String>,
    #[serde(default)]
    pub preset: Option<String>,
    /// Hex parameters; optional for presets.
    #[serde(default)]
    pub params_hex: Option<String>,
    /// Hex initial state; optional.
    #[serde(default)]
    pub state_hex: Option<String>,
    #[serde(default)]
    pub default_state_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CreateRunRequest {
    pub goal: String,
    #[serde(default)]
    pub target_testnet_id: Option<String>,
    #[serde(default)]
    pub target_instance_id: Option<String>,
    #[serde(default)]
    pub vector_ids: Vec<String>,
    /// "auto" | "deterministic" | "llm"
    #[serde(default)]
    pub planner: Option<String>,
    #[serde(default)]
    pub autonomy: Option<Autonomy>,
    #[serde(default)]
    pub max_steps: Option<u32>,
    #[serde(default)]
    pub worker_count: Option<u32>,
    #[serde(default)]
    pub token_budget: Option<u32>,
    #[serde(default)]
    pub model: Option<String>,
    /// "vector" (default) or "autonomous".
    #[serde(default)]
    pub mode: Option<String>,
    /// decompose (default) | operator | autonomous
    #[serde(default)]
    pub goal_mode: Option<String>,
    #[serde(default)]
    pub allow_nix: Option<bool>,
    #[serde(default)]
    pub network_default: Option<String>,
    #[serde(default)]
    pub tool_profile: Option<String>,
    #[serde(default)]
    pub max_tool_calls: Option<u32>,
    #[serde(default)]
    pub max_wall_secs: Option<u64>,
    #[serde(default)]
    pub max_rounds: Option<u32>,
    #[serde(default)]
    pub max_agents: Option<u32>,
    /// Disable worker budget bounding for this autonomous run (default `true`):
    /// workers may use up to all tokens available to the run. `false` bounds
    /// each child to at most half of the planner's remaining tree budget.
    #[serde(default)]
    pub worker_budget_unbounded: Option<bool>,
    /// Optional contract-asset scope for the run (asset ids).
    #[serde(default)]
    pub asset_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RunActionResponse {
    pub run_id: String,
    pub status: RunStatus,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AttackRequest {
    #[serde(default)]
    pub testnet_id: Option<String>,
    #[serde(default)]
    pub instance_id: Option<String>,
    #[serde(default)]
    pub node_index: Option<usize>,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ManualUpdateRequest {
    pub kind: String,
    pub data_hex: String,
    #[serde(default)]
    pub node_index: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GraphView {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}
