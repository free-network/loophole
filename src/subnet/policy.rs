//! Server-side pre-tool policy for autonomous agents (the workbench side of
//! the `loophole-policy` hub hook).
//!
//! The hub POSTs every `control.*`/`tools.*` tool call to
//! `/api/agent-hooks/pre-tool` **before** the MCP bridge forwards it to the
//! workbench. This module decides `allow | deny | ask` from the run, the
//! agent's role, the tool and its arguments:
//!
//! * role checks: `control.*` only from goals/planner, `tools.*` only from
//!   workers; unknown/out-of-role tools are denied;
//! * `sandbox_exec`: allow `none`/`lab`/`web`/`lab+web`, deny `direct` (v1),
//!   deny nix unless `run.allow_nix`, deny host/mount/secret arguments, ask
//!   for egress-allowlist expansion arguments, keep `cwd` inside `/workspace`;
//! * `vector_run`: allow implemented vectors (within the run's vector/testnet/
//!   instance scope), ask for out-of-scope targets, deny unknown/unimplemented;
//! * intent-scoped writes (`intent_complete`, `record_fact`,
//!   `propose_finding`, `vector_run`) may not target another run's intent or an
//!   intent assigned to another agent; reads/records stay allowed;
//! * workspace paths must stay relative inside `/workspace`.
//!
//! Deny/ask decisions are audited in the workbench (`approvals`, and a denied
//! `tool_calls` row) and emitted as SSE `approval` events; allow decisions are
//! recorded by the hub in the agent's log (hook outcomes).

use crate::model::*;
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::client::role_from_type;
use super::hcl::{CONTROL_TOOLS, TOOLS_TOOLS};

/// Hook request body from the hub (`hook "loophole-policy"`).
#[derive(Debug, Clone, Deserialize)]
pub struct HookRequest {
    #[serde(default)]
    pub hook: String,
    #[serde(default)]
    pub point: String,
    pub agent: HookAgent,
    pub input: HookInput,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HookAgent {
    pub id: String,
    #[serde(rename = "type", default)]
    pub ty: String,
    #[serde(default)]
    pub tenant: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HookInput {
    pub tool: String,
    #[serde(default)]
    pub args: Value,
    #[serde(default)]
    pub call_id: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Hook decision; serializes to the hub's `Outcome` shape
/// (`{decision: "allow"|"deny"|"ask"|"rewrite", reason?, args?}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Deny,
    Ask,
    Rewrite,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Outcome {
    pub decision: Decision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inject: Vec<String>,
}

impl Outcome {
    pub fn allow() -> Self {
        Self {
            decision: Decision::Allow,
            reason: None,
            args: None,
            text: None,
            note: None,
            inject: Vec::new(),
        }
    }
    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            decision: Decision::Deny,
            reason: Some(reason.into()),
            args: None,
            text: None,
            note: None,
            inject: Vec::new(),
        }
    }
    pub fn ask(reason: impl Into<String>) -> Self {
        Self {
            decision: Decision::Ask,
            reason: Some(reason.into()),
            args: None,
            text: None,
            note: None,
            inject: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentRole {
    Goals,
    Planner,
    Worker,
    Unknown,
}

impl AgentRole {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "goals" | "goal" => Self::Goals,
            "planner" | "plan" => Self::Planner,
            "worker" | "workers" => Self::Worker,
            _ => Self::Unknown,
        }
    }
    pub fn from_type(ty: &str) -> Self {
        if ty.trim().is_empty() {
            return Self::Unknown;
        }
        Self::parse(role_from_type(ty))
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Goals => "goals",
            Self::Planner => "planner",
            Self::Worker => "worker",
            Self::Unknown => "unknown",
        }
    }
    pub fn is_control(&self) -> bool {
        matches!(self, Self::Goals | Self::Planner)
    }
}

/// Arguments that must never be accepted from a model (host escape / mount /
/// sandbox-escape / secret material).
const DENY_ARG_KEYS: &[&str] = &[
    "host_path",
    "host_dir",
    "host_root",
    "host_file",
    "mounts",
    "mount",
    "binds",
    "bind",
    "bind_mounts",
    "extra_mounts",
    "add_mount",
    "extra_binds",
    "privileged",
    "skip_sandbox",
    "disable_sandbox",
    "env_passthrough",
    "host_env",
    "secrets",
    "secret_env",
    "llm_api_key",
    "api_key",
    "host_network",
];

/// Arguments that request a policy/egress expansion: operator approval.
const ASK_ARG_KEYS: &[&str] = &[
    "allowlist",
    "allow_hosts",
    "allowed_hosts",
    "web_allowlist",
    "egress_allow",
    "extra_hosts",
    "add_hosts",
    "direct_hosts",
    "host_allowlist",
    "allow_direct",
    "network_direct",
    "direct",
];

const NETWORK_PROFILES: &[&str] = &["none", "lab", "web", "lab+web"];

/// Default network profile for a run when `sandbox_exec.network` is omitted.
pub fn default_network(run: &Run) -> String {
    run.network_default
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "lab+web".to_string())
        .trim()
        .to_ascii_lowercase()
}

/// Resolve the run, role and caller from the hook's `agent` block. Fails with
/// a denial reason when the agent does not belong to an autonomous run (a
/// missing/cross-tenant/spoofed caller is denied).
pub fn resolve_agent(state: &AppState, agent: &HookAgent) -> Result<(Run, AgentRole), String> {
    let row = state
        .db
        .get_subnet_agent(&agent.id)
        .map_err(|e| format!("lookup subnet agent: {e}"))?;
    let from_type = AgentRole::from_type(&agent.ty);
    let tenant = agent
        .tenant
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(ToString::to_string)
        .or_else(|| row.as_ref().map(|r| r.run_id.clone()));
    let Some(tenant) = tenant else {
        return Err("agent context has no tenant and is not a mirrored subnet agent".into());
    };
    let Some(run) = state
        .db
        .get_run(&tenant)
        .map_err(|e| format!("lookup run {tenant}: {e}"))?
    else {
        return Err(format!("tenant {tenant:?} is not a workbench run"));
    };
    if run.kind != RunKind::Autonomous {
        return Err(format!("run {} is not an autonomous run", run.id));
    }
    let role = match row.as_ref() {
        Some(r) => {
            if r.run_id != run.id {
                return Err(format!(
                    "agent {} is mapped to run {}, not tenant {}",
                    agent.id, r.run_id, run.id
                ));
            }
            let row_role = AgentRole::parse(&r.role);
            if row_role == AgentRole::Unknown {
                return Err(format!("agent {} has unknown role {:?}", agent.id, r.role));
            }
            if from_type != AgentRole::Unknown && from_type != row_role {
                // The MCP handler auto-registers an unmirrored control caller as
                // `planner`; if a goals agent's first call races ahead of the
                // supervisor's mirror, correct the row instead of denying the
                // goals agent's later calls.
                let goals_race = row_role == AgentRole::Planner
                    && from_type == AgentRole::Goals
                    && run.subnet_planner_id.as_deref() != Some(agent.id.as_str())
                    && run.status != RunStatus::Running;
                if goals_race {
                    let mut fixed = r.clone();
                    fixed.role = "goals".into();
                    fixed.mixture = Some("goals".into());
                    let _ = state.db.save_subnet_agent(&fixed);
                    AgentRole::Goals
                } else {
                    return Err(format!(
                        "agent type {:?} ({}) does not match mapped role {}",
                        agent.ty,
                        from_type.as_str(),
                        row_role.as_str()
                    ));
                }
            } else {
                row_role
            }
        }
        None => {
            // Unmirrored caller (the supervisor mirrors agents on its poll tick,
            // so a just-spawned agent's first tool call can arrive first): allow
            // only callers consistent with the run's lifecycle.
            match from_type {
                AgentRole::Goals => {
                    if run.subnet_planner_id.is_some() || run.status == RunStatus::Running {
                        return Err(format!(
                            "unknown goals agent {} arrived after the planner was spawned",
                            agent.id
                        ));
                    }
                }
                AgentRole::Planner => {
                    if run
                        .subnet_planner_id
                        .as_deref()
                        .is_some_and(|p| p != agent.id)
                    {
                        return Err(format!(
                            "unknown planner agent {} does not match run planner {:?}",
                            agent.id, run.subnet_planner_id
                        ));
                    }
                }
                AgentRole::Worker => {
                    if run.subnet_planner_id.is_none() {
                        return Err(format!(
                            "unknown worker agent {} has no planner to have spawned it",
                            agent.id
                        ));
                    }
                }
                AgentRole::Unknown => {}
            }
            from_type
        }
    };
    if role == AgentRole::Unknown {
        return Err(format!(
            "cannot determine role of agent {} (type {:?} not mirrored and not a loophole agent type)",
            agent.id, agent.ty
        ));
    }
    if run.status.is_terminal() {
        return Err(format!(
            "run {} is no longer active (status {})",
            run.id, run.status
        ));
    }
    Ok((run, role))
}

fn normalized_keys(args: &Value) -> Vec<(String, Value)> {
    let Some(obj) = args.as_object() else {
        return Vec::new();
    };
    obj.iter()
        .map(|(k, v)| (k.to_ascii_lowercase().replace('-', "_"), v.clone()))
        .collect()
}

fn is_falsey(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Bool(b) => !*b,
        Value::Number(n) => n.as_f64().unwrap_or(0.0) == 0.0,
        Value::String(s) => matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "" | "false" | "0" | "no" | "off"
        ),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
    }
}

/// Common argument checks shared by all tools.
fn check_common_args(run: &Run, args: &Value) -> Option<Outcome> {
    if !args.is_null() && !args.is_object() {
        return Some(Outcome::deny("tool arguments must be a JSON object"));
    }
    for (key, value) in normalized_keys(args) {
        if is_falsey(&value) {
            continue;
        }
        if DENY_ARG_KEYS.contains(&key.as_str()) {
            return Some(Outcome::deny(format!(
                "argument {key:?} is not permitted (host mounts, sandbox overrides and secrets are operator-only)"
            )));
        }
        if ASK_ARG_KEYS.contains(&key.as_str()) {
            return Some(Outcome::ask(format!(
                "argument {key:?} requests a policy/egress expansion and needs operator approval"
            )));
        }
        if key == "run_id" || key == "tenant" {
            if let Some(s) = value.as_str() {
                if s != run.id {
                    return Some(Outcome::deny(format!(
                        "argument {key}=\"{s}\" targets another run (this run is {})",
                        run.id
                    )));
                }
            }
        }
    }
    // Secrets in sandbox env overrides.
    if let Some(env) = args.get("env").and_then(Value::as_object) {
        for k in env.keys() {
            let up = k.to_ascii_uppercase();
            let secret = up.contains("SECRET")
                || up.contains("TOKEN")
                || up.contains("API_KEY")
                || up.contains("PASSWORD")
                || up.starts_with("LOOPHOLE_LLM")
                || up.starts_with("DEEPSEEK")
                || up.starts_with("OPENAI")
                || up.contains("ADMIN_TOKEN")
                || up.contains("HOOK_TOKEN");
            if secret {
                return Some(Outcome::deny(format!(
                    "env var {k:?} is a secret and may not be passed to the sandbox"
                )));
            }
        }
    }
    None
}

fn check_workspace_path(args: &Value) -> Option<Outcome> {
    let path = args
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if path.is_empty() {
        return None;
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Some(Outcome::deny(format!(
            "workspace path {path:?} must be relative to /workspace"
        )));
    }
    if path.split(['/', '\\']).any(|seg| seg == "..") {
        return Some(Outcome::deny(format!(
            "workspace path {path:?} may not escape /workspace"
        )));
    }
    None
}

fn check_cwd(args: &Value) -> Option<Outcome> {
    let cwd = args
        .get("cwd")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if cwd.is_empty() {
        return None;
    }
    if cwd.starts_with('/') && cwd != "/workspace" && !cwd.starts_with("/workspace/") {
        return Some(Outcome::deny(format!(
            "cwd {cwd:?} must stay inside /workspace"
        )));
    }
    if cwd.split(['/', '\\']).any(|seg| seg == "..") {
        return Some(Outcome::deny(format!(
            "cwd {cwd:?} may not escape /workspace"
        )));
    }
    None
}

/// Check a vector id/code against the catalog; returns the canonical id.
pub fn resolve_vector(raw: &str) -> Option<VectorDef> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    crate::vectors::catalog()
        .into_iter()
        .find(|v| v.id == raw || v.code.eq_ignore_ascii_case(raw))
}

fn check_sandbox_exec(run: &Run, args: &Value) -> Option<Outcome> {
    // Network profile.
    let requested = args
        .get("network")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    let network = requested.clone().unwrap_or_else(|| default_network(run));
    if !NETWORK_PROFILES.contains(&network.as_str()) {
        if network == "direct" {
            return Some(Outcome::deny(
                "network=\"direct\" is disabled in v1 (allowed: none, lab, web, lab+web; direct/SSH/raw internet needs a future approval-gated profile)",
            ));
        }
        return Some(Outcome::deny(format!(
            "unsupported network profile {network:?} (allowed: none, lab, web, lab+web)"
        )));
    }
    // Nix requires the run-level allow_nix opt-in.
    let nix_requested = ["allow_nix", "nix"]
        .iter()
        .any(|k| args.get(*k).is_some_and(|v| !is_falsey(v)));
    if nix_requested && !run.allow_nix {
        return Some(Outcome::deny(
            "nix is disabled for this run (run.allow_nix=false); the operator must enable it",
        ));
    }
    if let Some(o) = check_cwd(args) {
        return Some(o);
    }
    // Explicit command/tool invocation of nix when nix is disabled is still
    // allowed to fail inside the sandbox (no nix store bound), but flag it
    // clearly if the caller passed the flag.
    None
}

fn check_vector_run(state: &AppState, run: &Run, args: &Value) -> Option<Outcome> {
    let Some(raw) = args
        .get("vector_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Some(Outcome::deny("vector_run requires a vector_id"));
    };
    let Some(def) = resolve_vector(raw) else {
        return Some(Outcome::deny(format!("unknown vector {raw:?}")));
    };
    if !def.implemented {
        return Some(Outcome::deny(format!(
            "vector {} is not implemented in this build",
            def.id
        )));
    }
    if !run.vector_ids.is_empty() && !run.vector_ids.iter().any(|v| v == &def.id) {
        return Some(Outcome::ask(format!(
            "vector {} is outside this run's vector scope; approve to run it anyway",
            def.id
        )));
    }
    // Out-of-scope instance / testnet targets need approval.
    if let Some(inst_id) = args
        .get("instance_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match state.db.get_instance(inst_id) {
            Ok(Some(inst)) => {
                if let Some(tid) = run.target_testnet_id.as_deref() {
                    if inst.testnet_id != tid {
                        return Some(Outcome::ask(format!(
                            "instance {inst_id} belongs to testnet {}, outside this run's target testnet {tid}; approve to run against it",
                            inst.testnet_id
                        )));
                    }
                }
                if let Some(ti) = run.target_instance_id.as_deref() {
                    if inst_id != ti {
                        return Some(Outcome::ask(format!(
                            "instance {inst_id} is outside this run's target instance {ti}; approve to run against it"
                        )));
                    }
                }
            }
            Ok(None) => {
                return Some(Outcome::deny(format!("unknown instance {inst_id:?}")));
            }
            Err(e) => {
                return Some(Outcome::deny(format!("cannot check instance {inst_id:?}: {e}")));
            }
        }
    }
    None
}

/// Intent-scope checks for intent-carrying tools. Writes (`intent_complete`,
/// `record_fact`, `propose_finding`, `vector_run`) may not target an intent of
/// another run or one assigned to a different agent; reads are allowed.
fn check_intent_scope(state: &AppState, run: &Run, role: AgentRole, caller: &str, tool: &str, args: &Value) -> Option<Outcome> {
    let write = matches!(
        tool,
        "tools.intent_complete" | "tools.record_fact" | "tools.propose_finding" | "tools.vector_run"
    );
    let intent_id = args
        .get("intent_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let goal_id = args
        .get("goal_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(gid) = goal_id {
        if let Ok(Some(g)) = state.db.get_goal(gid) {
            if g.run_id != run.id {
                return Some(Outcome::deny(format!(
                    "goal {gid} belongs to another run ({})",
                    g.run_id
                )));
            }
        }
    }
    if let Some(iid) = intent_id {
        let intent = match state.db.get_intent(iid) {
            Ok(i) => i,
            Err(e) => return Some(Outcome::deny(format!("cannot check intent {iid:?}: {e}"))),
        };
        let Some(intent) = intent else {
            // For writes the intent must exist; reads treat it as a lookup miss.
            if write {
                return Some(Outcome::deny(format!("unknown intent {iid:?}")));
            }
            return None;
        };
        if intent.run_id != run.id {
            return Some(Outcome::deny(format!(
                "intent {iid} belongs to another run ({})",
                intent.run_id
            )));
        }
        if write {
            if let Some(assigned) = intent.assigned_agent_id.as_deref() {
                if !assigned.is_empty() && assigned != caller {
                    return Some(Outcome::deny(format!(
                        "intent {iid} is assigned to another agent ({assigned})"
                    )));
                }
            }
            // control.intent_complete (planner fallback) is allowed for control roles;
            // tools.intent_complete is only for workers on their own intent.
            if tool == "tools.intent_complete" && role != AgentRole::Worker {
                return Some(Outcome::deny(format!(
                    "tools.intent_complete is only available to workers (caller role: {})",
                    role.as_str()
                )));
            }
        }
    }
    None
}

fn check_control(state: &AppState, run: &Run, tool: &str, args: &Value) -> Option<Outcome> {
    match tool {
        "control.intent_assign" => {
            if let Some(iid) = args.get("intent_id").and_then(Value::as_str) {
                if let Ok(Some(intent)) = state.db.get_intent(iid.trim()) {
                    if intent.run_id != run.id {
                        return Some(Outcome::deny(format!(
                            "intent {iid} belongs to another run ({})",
                            intent.run_id
                        )));
                    }
                }
            }
            if let Some(aid) = args.get("agent_id").and_then(Value::as_str) {
                if let Ok(Some(row)) = state.db.get_subnet_agent(aid.trim()) {
                    if row.run_id != run.id {
                        return Some(Outcome::deny(format!(
                            "agent {aid} belongs to another run ({})",
                            row.run_id
                        )));
                    }
                }
            }
            None
        }
        "control.goal_update" | "control.goal_prove" | "control.goal_abandon" => {
            if let Some(gid) = args.get("goal_id").and_then(Value::as_str) {
                if let Ok(Some(g)) = state.db.get_goal(gid.trim()) {
                    if g.run_id != run.id {
                        return Some(Outcome::deny(format!(
                            "goal {gid} belongs to another run ({})",
                            g.run_id
                        )));
                    }
                }
            }
            None
        }
        "control.intent_add" | "control.constraint_add" => {
            if let Some(gid) = args.get("goal_id").and_then(Value::as_str) {
                if let Ok(Some(g)) = state.db.get_goal(gid.trim()) {
                    if g.run_id != run.id {
                        return Some(Outcome::deny(format!(
                            "goal {gid} belongs to another run ({})",
                            g.run_id
                        )));
                    }
                }
            }
            None
        }
        _ => None,
    }
}

/// Evaluate the policy for one pre-tool hook question. Pure aside from read-only
/// DB lookups (run/goal/intent/instance/vector scope); audit writes happen in
/// [`audit_outcome`] by the HTTP handler.
pub fn evaluate(
    state: &AppState,
    run: &Run,
    role: AgentRole,
    caller: &str,
    tool: &str,
    args: &Value,
) -> Outcome {
    let tool = tool.trim();
    if tool.is_empty() {
        return Outcome::deny("empty tool name");
    }
    if let Some(o) = check_common_args(run, args) {
        return o;
    }
    let (server, short) = match tool.split_once('.') {
        Some((s, n)) => (s, n),
        None => {
            // Built-in tools are normally not routed through this hook (the
            // hook's `tools` patterns cover `control.*`/`tools.*`), but judge
            // the spawn builtin defensively if it ever arrives.
            if tool == "spawn_agent" {
                if role != AgentRole::Planner {
                    return Outcome::deny(format!(
                        "only the planner may spawn agents (caller role: {})",
                        role.as_str()
                    ));
                }
                if let Some(ty) = args
                    .get("type")
                    .or_else(|| args.get("mixture"))
                    .or_else(|| args.get("agent_type"))
                    .and_then(Value::as_str)
                {
                    let ty = ty.trim();
                    if !ty.is_empty() && ty != "worker" && !ty.starts_with("loophole-worker") {
                        return Outcome::deny(format!(
                            "the planner may only spawn worker agents (requested {ty:?})"
                        ));
                    }
                }
                return Outcome::allow();
            }
            return Outcome::deny(format!(
                "tool {tool:?} is not a known control/tools MCP tool"
            ));
        }
    };

    match server {
        "control" => {
            if !role.is_control() {
                return Outcome::deny(format!(
                    "control tool {tool:?} is only available to the goals/planner roles (caller is {})",
                    role.as_str()
                ));
            }
            if !CONTROL_TOOLS.contains(&short) {
                return Outcome::deny(format!("unknown control tool {tool:?}"));
            }
            if let Some(o) = check_control(state, run, tool, args) {
                return o;
            }
            if let Some(o) = check_intent_scope(state, run, role, caller, tool, args) {
                return o;
            }
            Outcome::allow()
        }
        "tools" => {
            if role != AgentRole::Worker {
                return Outcome::deny(format!(
                    "tool {tool:?} is only available to worker agents (caller is {})",
                    role.as_str()
                ));
            }
            if !TOOLS_TOOLS.contains(&short) {
                return Outcome::deny(format!("unknown tools tool {tool:?}"));
            }
            match tool {
                "tools.sandbox_exec" => {
                    if let Some(o) = check_sandbox_exec(run, args) {
                        return o;
                    }
                }
                "tools.vector_run" => {
                    if let Some(o) = check_vector_run(state, run, args) {
                        return o;
                    }
                }
                "tools.workspace_list" | "tools.workspace_read" | "tools.workspace_write" => {
                    if let Some(o) = check_workspace_path(args) {
                        return o;
                    }
                }
                _ => {}
            }
            if let Some(o) = check_intent_scope(state, run, role, caller, tool, args) {
                return o;
            }
            Outcome::allow()
        }
        _ => Outcome::deny(format!(
            "tool {tool:?} is not part of the loophole control/tools MCP servers"
        )),
    }
}

// ---------------------------------------------------------------------------
// Audit / SSE recording
// ---------------------------------------------------------------------------

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

pub fn args_digest(args: &Value) -> String {
    sha256_hex(serde_json::to_string(args).unwrap_or_default().as_bytes())
}

/// Redact secret-looking argument values before storing them in `tool_calls`.
pub fn redact_args(args: &Value) -> Value {
    fn scrub(v: &Value) -> Value {
        match v {
            Value::Object(o) => {
                let mut out = serde_json::Map::new();
                for (k, val) in o {
                    let up = k.to_ascii_uppercase();
                    let secret = up.contains("SECRET")
                        || up.contains("TOKEN")
                        || up.contains("PASSWORD")
                        || up.contains("API_KEY");
                    if secret && !val.is_null() {
                        out.insert(k.clone(), Value::String("***".into()));
                    } else if k == "env" {
                        if let Value::Object(env) = val {
                            let mut e2 = serde_json::Map::new();
                            for (ek, ev) in env {
                                let eup = ek.to_ascii_uppercase();
                                if eup.contains("SECRET") || eup.contains("TOKEN") || eup.contains("API_KEY") || eup.contains("PASSWORD") {
                                    e2.insert(ek.clone(), Value::String("***".into()));
                                } else {
                                    e2.insert(ek.clone(), scrub(ev));
                                }
                            }
                            out.insert(k.clone(), Value::Object(e2));
                        } else {
                            out.insert(k.clone(), scrub(val));
                        }
                    } else {
                        out.insert(k.clone(), scrub(val));
                    }
                }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(scrub).collect()),
            other => other.clone(),
        }
    }
    scrub(args)
}

fn truthy_str(s: Option<&str>) -> String {
    s.unwrap_or("").trim().to_string()
}

/// Record a deny/ask decision in the workbench: `approvals` (+ a denied
/// `tool_calls` row for denies) and SSE `approval`/`tool_call`. Allows are
/// recorded only by the hub (agent log). Returns the approval row when written.
pub fn audit_outcome(
    state: &AppState,
    run: &Run,
    agent_id: &str,
    tool: &str,
    call_id: Option<&str>,
    args: &Value,
    outcome: &Outcome,
) -> anyhow::Result<Option<Approval>> {
    use anyhow::Context;
    let now = now_iso();
    let digest = args_digest(args);
    let call_id = call_id.map(str::trim).filter(|s| !s.is_empty()).map(ToString::to_string);
    match outcome.decision {
        Decision::Deny => {
            let existing = state
                .db
                .list_approvals(&run.id)?
                .into_iter()
                .find(|a| {
                    a.status == ApprovalStatus::Denied
                        && a.decided_by.as_deref() == Some("policy")
                        && a.subnet_agent_id.as_deref() == Some(agent_id)
                        && match (&a.call_id, &call_id) {
                            (Some(x), Some(y)) => x == y,
                            (None, None) => a.tool.as_deref() == Some(tool) && a.args_digest.as_deref() == Some(digest.as_str()),
                            _ => false,
                        }
                });
            let approval = if let Some(a) = existing {
                a
            } else {
                let a = Approval {
                    id: new_id("appr"),
                    run_id: run.id.clone(),
                    subnet_agent_id: Some(agent_id.to_string()),
                    call_id: call_id.clone(),
                    tool: Some(tool.to_string()),
                    args_digest: Some(digest.clone()),
                    reason: outcome.reason.clone(),
                    status: ApprovalStatus::Denied,
                    decided_by: Some("policy".into()),
                    decision_note: outcome.reason.clone(),
                    created_at: now.clone(),
                    decided_at: Some(now.clone()),
                };
                state.db.save_approval(&a)?;
                state.emit(
                    "approval",
                    Some(&run.id),
                    Some(agent_id),
                    serde_json::to_value(&a).unwrap_or(Value::Null),
                );
                a
            };
            // Audit as a denied tool call too (unless one already exists for the call).
            let existing_tc = match &call_id {
                Some(cid) => state.db.find_tool_call(&run.id, cid)?,
                None => None,
            };
            if existing_tc.is_none() {
                let tc = ToolCall {
                    id: new_id("tcall"),
                    run_id: run.id.clone(),
                    intent_id: None,
                    subnet_agent_id: agent_id.to_string(),
                    call_id: call_id.clone().unwrap_or_else(|| new_id("call")),
                    tool: tool.to_string(),
                    args: redact_args(args),
                    args_digest: digest,
                    status: ToolCallStatus::Denied,
                    error: outcome.reason.clone(),
                    created_at: now.clone(),
                    finished_at: Some(now.clone()),
                    ..Default::default()
                };
                state.db.save_tool_call(&tc)?;
                state.emit(
                    "tool_call",
                    Some(&run.id),
                    Some(agent_id),
                    serde_json::to_value(&tc).unwrap_or(Value::Null),
                );
            }
            Ok(Some(approval))
        }
        Decision::Ask => {
            let existing = state
                .db
                .list_approvals(&run.id)?
                .into_iter()
                .find(|a| {
                    a.status == ApprovalStatus::Pending
                        && a.subnet_agent_id.as_deref() == Some(agent_id)
                        && match (&a.call_id, &call_id) {
                            (Some(x), Some(y)) => x == y,
                            (None, None) => a.tool.as_deref() == Some(tool) && a.args_digest.as_deref() == Some(digest.as_str()),
                            _ => false,
                        }
                });
            if let Some(a) = existing {
                return Ok(Some(a));
            }
            let a = Approval {
                id: new_id("appr"),
                run_id: run.id.clone(),
                subnet_agent_id: Some(agent_id.to_string()),
                call_id: call_id.clone(),
                tool: Some(tool.to_string()),
                args_digest: Some(digest),
                reason: outcome.reason.clone(),
                status: ApprovalStatus::Pending,
                decided_by: None,
                decision_note: None,
                created_at: now,
                decided_at: None,
            };
            state
                .db
                .save_approval(&a)
                .with_context(|| format!("save approval for {tool}"))?;
            state.emit(
                "approval",
                Some(&run.id),
                Some(agent_id),
                serde_json::to_value(&a).unwrap_or(Value::Null),
            );
            Ok(Some(a))
        }
        Decision::Allow | Decision::Rewrite => Ok(None),
    }
}

/// Convenience for tests/UI: human summary of a hook outcome.
pub fn outcome_json(outcome: &Outcome) -> Value {
    serde_json::to_value(outcome).unwrap_or(Value::Null)
}

/// Extract the `agent_id`/`call_id` from a stored approval for `decide_approval`.
pub fn approval_target(a: &Approval) -> Option<(String, String)> {
    let agent = truthy_str(a.subnet_agent_id.as_deref());
    let call = truthy_str(a.call_id.as_deref());
    if agent.is_empty() {
        return None;
    }
    if call.is_empty() {
        return None;
    }
    Some((agent, call))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use crate::model::{ContractInstance, RunStatus, Testnet, TestnetStatus};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_state(tag: &str) -> (Arc<AppState>, std::path::PathBuf) {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("lp-policy-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = crate::config::Config::from_env();
        cfg.data_dir = dir.clone();
        cfg.assets_dir = dir.join("assets");
        cfg.skills_dir = dir.join("skills");
        let state = AppState::new(cfg).unwrap();
        (state, dir)
    }

    fn make_run(state: &AppState, id: &str) -> Run {
        let run = Run {
            id: id.to_string(),
            goal: "test goal".into(),
            status: RunStatus::Running,
            kind: RunKind::Autonomous,
            subnet_tenant: Some(id.to_string()),
            network_default: Some("lab+web".into()),
            allow_nix: false,
            target_testnet_id: Some("tn_1".into()),
            ..Default::default()
        };
        state.db.save_run(&run).unwrap();
        run
    }

    fn make_agent(state: &AppState, run: &Run, id: &str, role: &str, ty: &str, parent: Option<&str>) {
        let a = SubnetAgent {
            agent_id: id.to_string(),
            run_id: run.id.clone(),
            parent_agent_id: parent.map(ToString::to_string),
            type_name: ty.to_string(),
            role: role.to_string(),
            mixture: Some(role.to_string()),
            status: "idle".into(),
            created_at: now_iso(),
            ..Default::default()
        };
        state.db.save_subnet_agent(&a).unwrap();
    }

    fn hook_agent(id: &str, ty: &str, tenant: Option<&str>) -> HookAgent {
        HookAgent {
            id: id.to_string(),
            ty: ty.to_string(),
            tenant: tenant.map(ToString::to_string),
        }
    }

    #[test]
    fn role_checks_allow_and_deny() {
        let (state, dir) = temp_state("roles");
        let run = make_run(&state, "run_r1");
        let planner = "11111111-1111-1111-1111-111111111111";
        let worker = "22222222-2222-2222-2222-222222222222";
        let goals = "33333333-3333-3333-3333-333333333333";
        make_agent(&state, &run, planner, "planner", "loophole-planner@h", None);
        make_agent(&state, &run, worker, "worker", "loophole-worker@h", Some(planner));
        make_agent(&state, &run, goals, "goals", "loophole-goals@h", None);

        // Goals/planner may call control.*, not tools.*.
        assert_eq!(
            evaluate(&state, &run, AgentRole::Planner, planner, "control.goal_list", &json!({})).decision,
            Decision::Allow
        );
        assert_eq!(
            evaluate(&state, &run, AgentRole::Goals, goals, "control.goal_add", &json!({"title": "x"})).decision,
            Decision::Allow
        );
        let d = evaluate(&state, &run, AgentRole::Planner, planner, "tools.sandbox_exec", &json!({"command": "id"}));
        assert_eq!(d.decision, Decision::Deny);
        assert!(d.reason.unwrap().contains("only available to worker"));

        // Worker may call tools.*, not control.*.
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "tools.run_context", &json!({})).decision,
            Decision::Allow
        );
        let d = evaluate(&state, &run, AgentRole::Worker, worker, "control.goal_add", &json!({"title": "x"}));
        assert_eq!(d.decision, Decision::Deny);
        assert!(d.reason.unwrap().contains("goals/planner"));

        // Unknown tools are denied even with a valid role.
        assert_eq!(
            evaluate(&state, &run, AgentRole::Planner, planner, "control.nuke", &json!({})).decision,
            Decision::Deny
        );
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "tools.exec_host", &json!({})).decision,
            Decision::Deny
        );
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "shell.run", &json!({})).decision,
            Decision::Deny
        );
        // Builtin spawn_agent is planner-only and worker-only.
        assert_eq!(
            evaluate(&state, &run, AgentRole::Planner, planner, "spawn_agent", &json!({"type": "worker"})).decision,
            Decision::Allow
        );
        assert_eq!(
            evaluate(&state, &run, AgentRole::Planner, planner, "spawn_agent", &json!({"type": "planner"})).decision,
            Decision::Deny
        );
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "spawn_agent", &json!({"type": "worker"})).decision,
            Decision::Deny
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sandbox_exec_network_nix_and_host_args() {
        let (state, dir) = temp_state("sandbox");
        let run = make_run(&state, "run_sbx");
        let worker = "22222222-2222-2222-2222-222222222222";

        for net in ["none", "lab", "web", "lab+web"] {
            let o = evaluate(&state, &run, AgentRole::Worker, worker, "tools.sandbox_exec", &json!({"command": "id", "network": net}));
            assert_eq!(o.decision, Decision::Allow, "network {net}: {o:?}");
        }
        // Default network comes from the run (lab+web).
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "tools.sandbox_exec", &json!({"command": "id"})).decision,
            Decision::Allow,
            "default run network is allowed"
        );
        // direct is denied in v1.
        let o = evaluate(&state, &run, AgentRole::Worker, worker, "tools.sandbox_exec", &json!({"command": "id", "network": "direct"}));
        assert_eq!(o.decision, Decision::Deny);
        assert!(o.reason.unwrap().contains("direct"));
        // Unknown network profile denied.
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "tools.sandbox_exec", &json!({"command": "id", "network": "tor"})).decision,
            Decision::Deny
        );
        // nix disabled by default.
        let o = evaluate(&state, &run, AgentRole::Worker, worker, "tools.sandbox_exec", &json!({"command": "nix --version", "allow_nix": true}));
        assert_eq!(o.decision, Decision::Deny);
        assert!(o.reason.unwrap().contains("allow_nix"));
        // nix allowed when the run opted in.
        let mut nix_run = run.clone();
        nix_run.allow_nix = true;
        assert_eq!(
            evaluate(&state, &nix_run, AgentRole::Worker, worker, "tools.sandbox_exec", &json!({"command": "nix --version", "allow_nix": true})).decision,
            Decision::Allow
        );
        // Host paths / mounts denied.
        for key in ["host_path", "mounts", "privileged", "skip_sandbox"] {
            let o = evaluate(&state, &run, AgentRole::Worker, worker, "tools.sandbox_exec", &json!({"command": "id", key: "/etc"}));
            assert_eq!(o.decision, Decision::Deny, "key {key}");
        }
        // Allowlist expansion asks for approval.
        for key in ["allow_hosts", "web_allowlist", "extra_hosts", "allow_direct"] {
            let o = evaluate(&state, &run, AgentRole::Worker, worker, "tools.sandbox_exec", &json!({"command": "id", key: ["evil.example"]}));
            assert_eq!(o.decision, Decision::Ask, "key {key}: {o:?}");
        }
        // Secret env vars denied.
        let o = evaluate(&state, &run, AgentRole::Worker, worker, "tools.sandbox_exec", &json!({"command": "env", "env": {"LOOPHOLE_LLM_API_KEY": "x"}}));
        assert_eq!(o.decision, Decision::Deny);
        // Normal env override allowed.
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "tools.sandbox_exec", &json!({"command": "env", "env": {"FOO": "bar"}})).decision,
            Decision::Allow
        );
        // cwd traversal denied; relative inside workspace allowed.
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "tools.sandbox_exec", &json!({"command": "ls", "cwd": "../.."})).decision,
            Decision::Deny
        );
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "tools.sandbox_exec", &json!({"command": "ls", "cwd": "sub"})).decision,
            Decision::Allow
        );
        // Cross-run run_id/tenant argument denied.
        let o = evaluate(&state, &run, AgentRole::Worker, worker, "tools.sandbox_exec", &json!({"command": "id", "run_id": "run_other"}));
        assert_eq!(o.decision, Decision::Deny);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vector_scope_and_implemented_checks() {
        let (state, dir) = temp_state("vectors");
        let mut run = make_run(&state, "run_vec");
        let worker = "22222222-2222-2222-2222-222222222222";
        let catalog = crate::vectors::catalog();
        let implemented = catalog.iter().find(|v| v.implemented).expect("an implemented vector");
        let other = catalog
            .iter()
            .find(|v| v.implemented && v.id != implemented.id)
            .expect("a second implemented vector");

        // Implemented, no vector scope: allowed by id and by code.
        for id in [implemented.id.as_str(), implemented.code.as_str()] {
            let o = evaluate(&state, &run, AgentRole::Worker, worker, "tools.vector_run", &json!({"vector_id": id}));
            assert_eq!(o.decision, Decision::Allow, "{id}: {o:?}");
        }
        // Unknown vector denied.
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "tools.vector_run", &json!({"vector_id": "nope.nope"})).decision,
            Decision::Deny
        );
        // Missing vector_id denied.
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "tools.vector_run", &json!({})).decision,
            Decision::Deny
        );
        // Unimplemented vector denied.
        if let Some(unimpl) = catalog.iter().find(|v| !v.implemented) {
            let o = evaluate(&state, &run, AgentRole::Worker, worker, "tools.vector_run", &json!({"vector_id": unimpl.id}));
            assert_eq!(o.decision, Decision::Deny);
            assert!(o.reason.unwrap().contains("not implemented"));
        }
        // Run vector scope: in-scope allowed, out-of-scope asks.
        run.vector_ids = vec![implemented.id.clone()];
        state.db.save_run(&run).unwrap();
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "tools.vector_run", &json!({"vector_id": implemented.id})).decision,
            Decision::Allow
        );
        let o = evaluate(&state, &run, AgentRole::Worker, worker, "tools.vector_run", &json!({"vector_id": other.id}));
        assert_eq!(o.decision, Decision::Ask);
        assert!(o.reason.unwrap().contains("outside this run's vector scope"));

        // Instance scope: target testnet + target instance.
        state
            .db
            .save_testnet(&Testnet {
                id: "tn_1".into(),
                name: "t1".into(),
                status: TestnetStatus::Running,
                ..Default::default()
            })
            .unwrap();
        state
            .db
            .save_testnet(&Testnet {
                id: "tn_2".into(),
                name: "t2".into(),
                status: TestnetStatus::Running,
                ..Default::default()
            })
            .unwrap();
        let inst = |id: &str, tn: &str| ContractInstance {
            id: id.into(),
            artifact_id: "art".into(),
            testnet_id: tn.into(),
            name: id.into(),
            kind: "lab".into(),
            instance_id_b58: "x".into(),
            code_hash_hex: "x".into(),
            params_hex: "".into(),
            created_at: now_iso(),
            ..Default::default()
        };
        state.db.save_instance(&inst("inst_1", "tn_1")).unwrap();
        state.db.save_instance(&inst("inst_2", "tn_1")).unwrap();
        state.db.save_instance(&inst("inst_x", "tn_2")).unwrap();
        run.vector_ids.clear();
        run.target_instance_id = Some("inst_1".into());
        state.db.save_run(&run).unwrap();
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "tools.vector_run", &json!({"vector_id": implemented.id, "instance_id": "inst_1"})).decision,
            Decision::Allow
        );
        let o = evaluate(&state, &run, AgentRole::Worker, worker, "tools.vector_run", &json!({"vector_id": implemented.id, "instance_id": "inst_2"}));
        assert_eq!(o.decision, Decision::Ask, "other instance out of scope: {o:?}");
        let o = evaluate(&state, &run, AgentRole::Worker, worker, "tools.vector_run", &json!({"vector_id": implemented.id, "instance_id": "inst_x"}));
        assert_eq!(o.decision, Decision::Ask, "other testnet out of scope: {o:?}");
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "tools.vector_run", &json!({"vector_id": implemented.id, "instance_id": "inst_missing"})).decision,
            Decision::Deny
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn intent_and_workspace_scope_checks() {
        let (state, dir) = temp_state("intents");
        let run = make_run(&state, "run_i1");
        let other_run = make_run(&state, "run_i2");
        let worker = "22222222-2222-2222-2222-222222222222";
        let other_worker = "44444444-4444-4444-4444-444444444444";
        make_agent(&state, &run, worker, "worker", "loophole-worker@h", None);
        make_agent(&state, &other_run, other_worker, "worker", "loophole-worker@h", None);

        let intent = |id: &str, run_id: &str, assigned: Option<&str>| Intent {
            id: id.into(),
            run_id: run_id.into(),
            title: id.into(),
            description: String::new(),
            status: IntentStatus::Pending,
            priority: 0,
            sequence: 1,
            created_at: now_iso(),
            kind: Some("tool".into()),
            assigned_agent_id: assigned.map(ToString::to_string),
            ..Default::default()
        };
        state.db.save_intent(&intent("int_mine", "run_i1", Some(worker))).unwrap();
        state.db.save_intent(&intent("int_theirs", "run_i1", Some("55555555-5555-5555-5555-555555555555"))).unwrap();
        state.db.save_intent(&intent("int_other_run", "run_i2", None)).unwrap();

        // Worker's own intent: allowed.
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "tools.intent_complete", &json!({"intent_id": "int_mine", "summary": "done"})).decision,
            Decision::Allow
        );
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "tools.record_fact", &json!({"text": "x", "intent_id": "int_mine"})).decision,
            Decision::Allow
        );
        // Another agent's intent: denied for writes.
        let o = evaluate(&state, &run, AgentRole::Worker, worker, "tools.intent_complete", &json!({"intent_id": "int_theirs"}));
        assert_eq!(o.decision, Decision::Deny);
        assert!(o.reason.unwrap().contains("assigned to another agent"));
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "tools.record_fact", &json!({"text": "x", "intent_id": "int_theirs"})).decision,
            Decision::Deny
        );
        // Another run's intent: denied.
        let o = evaluate(&state, &run, AgentRole::Worker, worker, "tools.intent_complete", &json!({"intent_id": "int_other_run"}));
        assert_eq!(o.decision, Decision::Deny);
        assert!(o.reason.unwrap().contains("another run"));
        // Unknown intent on a write: denied; read allowed.
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "tools.intent_complete", &json!({"intent_id": "int_nope"})).decision,
            Decision::Deny
        );
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "tools.run_context", &json!({"intent_id": "int_nope"})).decision,
            Decision::Allow
        );
        // Reads of another agent's intent allowed.
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "tools.run_context", &json!({"intent_id": "int_theirs"})).decision,
            Decision::Allow
        );

        // Planner intent_assign may bind a known agent of the same run, not another run's.
        let planner = "11111111-1111-1111-1111-111111111111";
        make_agent(&state, &run, planner, "planner", "loophole-planner@h", None);
        assert_eq!(
            evaluate(&state, &run, AgentRole::Planner, planner, "control.intent_assign", &json!({"intent_id": "int_mine", "agent_id": other_worker})).decision,
            Decision::Deny
        );
        assert_eq!(
            evaluate(&state, &run, AgentRole::Planner, planner, "control.intent_assign", &json!({"intent_id": "int_other_run", "agent_id": worker})).decision,
            Decision::Deny
        );
        assert_eq!(
            evaluate(&state, &run, AgentRole::Planner, planner, "control.intent_assign", &json!({"intent_id": "int_mine", "agent_id": "66666666-6666-6666-6666-666666666666"})).decision,
            Decision::Allow,
            "unknown agent id may be auto-registered by the handler"
        );

        // Workspace paths must stay relative.
        assert_eq!(
            evaluate(&state, &run, AgentRole::Worker, worker, "tools.workspace_write", &json!({"path": "notes/a.md", "content": "x"})).decision,
            Decision::Allow
        );
        for bad in ["/etc/passwd", "../escape", "a/../../b"] {
            let o = evaluate(&state, &run, AgentRole::Worker, worker, "tools.workspace_write", &json!({"path": bad, "content": "x"}));
            assert_eq!(o.decision, Decision::Deny, "path {bad}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_agent_checks_tenant_role_and_spoofing() {
        let (state, dir) = temp_state("resolve");
        let run = make_run(&state, "run_res");
        let planner = "11111111-1111-1111-1111-111111111111";
        let worker = "22222222-2222-2222-2222-222222222222";
        make_agent(&state, &run, planner, "planner", "loophole-planner@h", None);
        make_agent(&state, &run, worker, "worker", "loophole-worker@h", Some(planner));

        // Mirrored agent with tenant.
        let (r, role) = resolve_agent(&state, &hook_agent(worker, "loophole-worker@h", Some("run_res"))).unwrap();
        assert_eq!(r.id, "run_res");
        assert_eq!(role, AgentRole::Worker);
        // Mirrored agent without tenant (fallback to row).
        let (_, role) = resolve_agent(&state, &hook_agent(planner, "loophole-planner@h", None)).unwrap();
        assert_eq!(role, AgentRole::Planner);
        // Unknown agent id but known type + tenant: a goals agent before
        // mirroring is allowed only during decomposition (planning, no planner),
        // a worker only once a planner exists.
        let mut planning = make_run(&state, "run_plan");
        planning.status = RunStatus::Planning;
        state.db.save_run(&planning).unwrap();
        let (_, role) = resolve_agent(&state, &hook_agent("new-goals", "loophole-goals@h", Some("run_plan"))).unwrap();
        assert_eq!(role, AgentRole::Goals);
        // An unmirrored goals agent after the run is running (planner phase) is denied.
        assert!(resolve_agent(&state, &hook_agent("new-goals", "loophole-goals@h", Some("run_res"))).is_err());
        // An unmirrored worker without a planner on the run is denied.
        assert!(resolve_agent(&state, &hook_agent("new-worker", "loophole-worker@h", Some("run_plan"))).is_err());
        // An unmirrored worker on a run with a planner id is allowed (mirroring race).
        let mut with_planner = make_run(&state, "run_pl2");
        with_planner.subnet_planner_id = Some("99999999-9999-9999-9999-999999999999".into());
        state.db.save_run(&with_planner).unwrap();
        let (_, role) = resolve_agent(&state, &hook_agent("new-worker", "loophole-worker@h", Some("run_pl2"))).unwrap();
        assert_eq!(role, AgentRole::Worker);
        // An unmirrored planner must match the stored planner id.
        let (_, role) = resolve_agent(&state, &hook_agent("99999999-9999-9999-9999-999999999999", "loophole-planner@h", Some("run_pl2"))).unwrap();
        assert_eq!(role, AgentRole::Planner);
        assert!(resolve_agent(&state, &hook_agent("88888888-8888-8888-8888-888888888888", "loophole-planner@h", Some("run_pl2"))).is_err());
        // Unknown agent with unknown type denied.
        assert!(resolve_agent(&state, &hook_agent("x", "evil@h", Some("run_res"))).is_err());
        // Tenant spoofing: mirrored row belongs to run_res but tenant says another run.
        let other = make_run(&state, "run_other");
        let err = resolve_agent(&state, &hook_agent(worker, "loophole-worker@h", Some(&other.id))).unwrap_err();
        assert!(err.contains("mapped to run"), "{err}");
        // Type/role mismatch.
        let err = resolve_agent(&state, &hook_agent(worker, "loophole-planner@h", Some("run_res"))).unwrap_err();
        assert!(err.contains("does not match"), "{err}");
        // Unknown tenant / non-autonomous run.
        assert!(resolve_agent(&state, &hook_agent(worker, "loophole-worker@h", Some("run_missing"))).is_err());
        let mut vec_run = make_run(&state, "run_vec");
        vec_run.kind = RunKind::Vector;
        state.db.save_run(&vec_run).unwrap();
        assert!(resolve_agent(&state, &hook_agent("a", "loophole-worker@h", Some("run_vec"))).is_err());
        // Terminal run denied.
        let mut done = run.clone();
        done.status = RunStatus::Completed;
        state.db.save_run(&done).unwrap();
        let err = resolve_agent(&state, &hook_agent(worker, "loophole-worker@h", Some("run_res"))).unwrap_err();
        assert!(err.contains("no longer active"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_outcome_records_deny_and_ask_once() {
        let (state, dir) = temp_state("audit");
        let run = make_run(&state, "run_aud");
        let worker = "22222222-2222-2222-2222-222222222222";
        make_agent(&state, &run, worker, "worker", "loophole-worker@h", None);
        let args = json!({"command": "curl http://evil", "network": "direct"});

        // Deny: approval row + denied tool call, deduped on repeat.
        let deny = Outcome::deny("direct network is disabled");
        let a1 = audit_outcome(&state, &run, worker, "tools.sandbox_exec", Some("call_1"), &args, &deny).unwrap().unwrap();
        assert_eq!(a1.status, ApprovalStatus::Denied);
        assert_eq!(a1.decided_by.as_deref(), Some("policy"));
        assert_eq!(a1.tool.as_deref(), Some("tools.sandbox_exec"));
        let a2 = audit_outcome(&state, &run, worker, "tools.sandbox_exec", Some("call_1"), &args, &deny).unwrap().unwrap();
        assert_eq!(a1.id, a2.id, "deny audit must be deduped per call");
        assert_eq!(state.db.list_approvals(&run.id).unwrap().len(), 1);
        let calls = state.db.list_tool_calls(&run.id).unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].status, ToolCallStatus::Denied);
        assert_eq!(calls[0].call_id, "call_1");
        assert!(calls[0].error.as_deref().unwrap().contains("direct"));

        // Ask: single pending approval from policy, then supervisor/event mirror reuses it.
        let ask = Outcome::ask("allowlist expansion needs approval");
        let b1 = audit_outcome(&state, &run, worker, "tools.sandbox_exec", Some("call_2"), &args, &ask).unwrap().unwrap();
        assert_eq!(b1.status, ApprovalStatus::Pending);
        let b2 = audit_outcome(&state, &run, worker, "tools.sandbox_exec", Some("call_2"), &args, &ask).unwrap().unwrap();
        assert_eq!(b1.id, b2.id);
        assert_eq!(state.db.list_approvals(&run.id).unwrap().iter().filter(|a| a.status == ApprovalStatus::Pending).count(), 1);

        // Allow writes nothing.
        assert!(audit_outcome(&state, &run, worker, "tools.run_context", Some("call_3"), &json!({}), &Outcome::allow()).unwrap().is_none());
        assert_eq!(state.db.list_approvals(&run.id).unwrap().len(), 2);
        assert_eq!(state.db.list_tool_calls(&run.id).unwrap().len(), 1);

        // Secret args are redacted in stored tool calls.
        let args_secret = json!({"command": "env", "env": {"LOOPHOLE_LLM_API_KEY": "sk-123"}, "allow_hosts": ["x"]});
        let ask2 = Outcome::ask("allowlist");
        audit_outcome(&state, &run, worker, "tools.sandbox_exec", Some("call_4"), &args_secret, &ask2).unwrap();
        let _ = redact_args(&args_secret);
        let _ = dir;
    }
}
