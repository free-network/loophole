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
//! * browser tools (`tools.browser_*`): only worker/reverse agents (denied to the
//!   retester, goals and planner); `browser_navigate` is validated like the
//!   handler / `src/browser/policy.rs` (http/https; loopback only on running lab
//!   testnet node ports; private/link-local/metadata addresses denied even via
//!   `allow_hosts`; other public hosts need the free allowlist or `allow_hosts`,
//!   which the generic `ASK_ARG_KEYS` check routes to operator approval);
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
    /// Reverse-engineering worker spawned by the planner alongside `worker`.
    Reverse,
    /// Clean-room retester spawned by the retest runner (`tenant = "retest:<id>"`).
    Retester,
    Unknown,
}

impl AgentRole {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "goals" | "goal" => Self::Goals,
            "planner" | "plan" => Self::Planner,
            "worker" | "workers" => Self::Worker,
            "reverse" | "reverser" | "reverse-worker" | "reverse_worker" => Self::Reverse,
            "retester" | "retest" | "clean-room" | "clean_room" | "cleanroom" => Self::Retester,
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
            Self::Reverse => "reverse",
            Self::Retester => "retester",
            Self::Unknown => "unknown",
        }
    }
    pub fn is_control(&self) -> bool {
        matches!(self, Self::Goals | Self::Planner)
    }
    /// Roles that act on intents and hold the regular `tools.*` toolset.
    pub fn is_worker_like(&self) -> bool {
        matches!(self, Self::Worker | Self::Reverse)
    }
    pub fn is_retester(&self) -> bool {
        matches!(self, Self::Retester)
    }
    /// Roles allowed to call the `tools.*` MCP server at all.
    pub fn can_use_tools(&self) -> bool {
        matches!(self, Self::Worker | Self::Reverse | Self::Retester)
    }
    /// Agent types the planner may spawn: worker and reverse (the retester is
    /// spawned by the workbench retest runner, never by the planner).
    pub fn spawnable_by_planner(&self) -> bool {
        matches!(self, Self::Worker | Self::Reverse)
    }
}

/// Tools the `goals` role may never call (it only decomposes the goal).
const GOALS_DENIED_TOOLS: &[&str] = &[
    "asset_register",
    "asset_update",
    "asset_version_add",
    "asset_link",
    "asset_unlink",
    "asset_capture_real",
    "asset_import",
    "asset_link_finding",
    "retest_start",
    "retest_cancel",
    "fetch_crate_source",
    // target provisioning mutators: the goals agent only decomposes the operator goal
    "vector_create",
    "vector_update",
    "vector_delete",
    "vector_resource_write",
    "skill_create",
    "skill_update",
    "skill_delete",
    "skill_resource_write",
    // shared code artifacts: the goals agent is read-only (artifact_list /
    // artifact_get stay allowed)
    "artifact_create",
    "artifact_version_add",
    "artifact_update",
    "artifact_materialize",
];

/// Restricted toolset for the clean-room retester: it must work only from
/// `retest_context`, execute the prepared vector / sandbox probes, run a
/// negative control and record a verdict. No run findings/facts/reports,
/// no intent/goal writes, no asset writes, no testnet mutations.
const RETESTER_TOOLS: &[&str] = &[
    "retest_context",
    "retest_record_result",
    "sandbox_exec",
    "workspace_list",
    "workspace_read",
    "workspace_write",
    "vector_run",
    "vectors_list",
    "skills_list",
    "skills_read",
    "skill_resource",
    "testnet_list",
    "testnet_get",
    "testnet_smoke",
    "testnet_logs",
    "testnet_info",
    "get_freenet_source_path",
    "fetch_crate_source",
    "crate_source_list",
    // read-only custom-vector inspection + evidence capture for the verdict
    "vector_get",
    "vector_validate",
    "lab_instance_state",
    "evidence_write",
];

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
    // Clean-room retester agents are spawned by the retest runner with the
    // tenant `retest:<retest_id>` (not a workbench run). Resolve them to a
    // synthetic read-only run context; audit rows attach to the finding's run.
    if let Some(rid) = tenant.strip_prefix("retest:") {
        let rid = rid.trim();
        if rid.is_empty() {
            return Err("retest tenant has no retest id".into());
        }
        let retest = state
            .db
            .get_retest(rid)
            .map_err(|e| format!("lookup retest {rid}: {e}"))?
            .ok_or_else(|| format!("tenant {tenant:?} names unknown retest {rid:?}"))?;
        if from_type != AgentRole::Unknown && from_type != AgentRole::Retester {
            return Err(format!(
                "agent type {:?} is not a clean-room retester (tenant {tenant:?})",
                agent.ty
            ));
        }
        if let Some(r) = row.as_ref() {
            let row_role = AgentRole::parse(&r.role);
            if row_role != AgentRole::Retester {
                return Err(format!(
                    "agent {} is mapped to role {:?}, not retester",
                    agent.id, r.role
                ));
            }
        }
        if retest.status.is_terminal() {
            return Err(format!(
                "retest {} is no longer active (status {})",
                retest.id, retest.status
            ));
        }
        let run = retest_run(state, &retest)?;
        return Ok((run, AgentRole::Retester));
    }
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
                let worker_race = row_role.is_worker_like() && from_type.is_worker_like();
                let goals_race = row_role == AgentRole::Planner
                    && from_type == AgentRole::Goals
                    && run.subnet_planner_id.as_deref() != Some(agent.id.as_str())
                    && run.status != RunStatus::Running;
                if worker_race {
                    // An unmirrored reverse agent's first call may be registered
                    // as a plain worker by the MCP handler; the hub's agent type
                    // is authoritative and both roles have the same privileges.
                    if row_role != from_type {
                        let mut fixed = r.clone();
                        fixed.role = from_type.as_str().into();
                        fixed.mixture = Some(from_type.as_str().into());
                        let _ = state.db.save_subnet_agent(&fixed);
                    }
                    from_type
                } else if goals_race {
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
                AgentRole::Worker | AgentRole::Reverse => {
                    if run.subnet_planner_id.is_none() {
                        return Err(format!(
                            "unknown {} agent {} has no planner to have spawned it",
                            from_type.as_str(),
                            agent.id
                        ));
                    }
                }
                AgentRole::Retester => {
                    return Err(format!(
                        "retester agent {} must carry a retest:<id> tenant",
                        agent.id
                    ));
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

/// Synthetic run context for a clean-room retester. Reuses the finding's run id
/// for audit rows, scopes the vector/testnet/instance to the prepared retest and
/// pins the network profile to `lab` (never the live node).
pub fn retest_run(state: &AppState, retest: &Retest) -> Result<Run, String> {
    let finding = state
        .db
        .get_finding(&retest.finding_id)
        .map_err(|e| format!("lookup finding {}: {e}", retest.finding_id))?;
    let vector_id = finding.as_ref().and_then(|f| f.vector_id.clone());
    let finding_run = finding
        .as_ref()
        .and_then(|f| f.run_id.clone())
        .filter(|s| !s.is_empty());
    Ok(Run {
        id: finding_run.unwrap_or_else(|| retest.id.clone()),
        goal: format!("clean-room retest {}", retest.id),
        status: RunStatus::Running,
        kind: RunKind::Autonomous,
        target_testnet_id: retest.testnet_id.clone(),
        target_instance_id: retest.instance_id.clone(),
        vector_ids: vector_id.into_iter().collect(),
        asset_ids: retest.asset_id.iter().cloned().collect(),
        network_default: Some("lab".into()),
        subnet_tenant: Some(format!("retest:{}", retest.id)),
        ..Default::default()
    })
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

/// Check a vector id/code against the built-in catalog; returns the canonical vector.
/// Kept pure for callers without an `AppState`; use [`resolve_vector_for`] when custom
/// agent-authored vectors should also resolve.
pub fn resolve_vector(raw: &str) -> Option<VectorDef> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    crate::vectors::catalog()
        .into_iter()
        .find(|v| v.id == raw || v.code.eq_ignore_ascii_case(raw))
}

/// Resolve a vector id/code against the built-in catalog merged with custom vectors.
pub fn resolve_vector_for(state: &AppState, raw: &str) -> Option<VectorDef> {
    crate::custom_vectors::find_def(state, raw)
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

/// Validate `tools.browser_navigate` in the pre-tool hook, mirroring the handler and
/// `src/browser/policy.rs::validate_agent_navigation`:
/// * http/https only;
/// * loopback is reachable only on running lab testnet node ports (never the workbench
///   `:8787`, the live node `:7509` or other host services);
/// * private/link-local/metadata addresses are never allowed, even via `allow_hosts`;
/// * other public hosts must be in the free web allowlist or listed in `allow_hosts`
///   (the generic `ASK_ARG_KEYS` check then asks the operator to approve `allow_hosts`).
///
/// Returns `None` when the URL is valid and further checks may run (e.g. the `allow_hosts`
/// approval ask); returns a deny for blocked/malformed targets and for unapproved hosts
/// (with the hint to pass `allow_hosts`).
fn check_browser_navigate(
    state: &AppState,
    run: &Run,
    role: AgentRole,
    args: &Value,
) -> Option<Outcome> {
    let _ = run;
    if !role.can_use_tools() || role.is_retester() {
        return Some(Outcome::deny(format!(
            "browser tools are only available to worker and reverse agents (caller is {})",
            role.as_str()
        )));
    }
    if !args.is_object() {
        return Some(Outcome::deny("tool arguments must be a JSON object"));
    }
    let url = match args.get("url").and_then(Value::as_str) {
        Some(u) if !u.trim().is_empty() => u,
        _ => return Some(Outcome::deny("browser_navigate requires a non-empty 'url' string")),
    };
    if url.len() > 8192 {
        return Some(Outcome::deny("browser_navigate url is too long (max 8192 bytes)"));
    }
    let allow_hosts = match crate::browser::policy::allow_hosts_from_args(args) {
        Ok(v) => v,
        Err(e) => return Some(Outcome::deny(format!("browser_navigate: {e}"))),
    };
    let ports = crate::browser::policy::testnet_loopback_ports(state);
    match crate::browser::policy::validate_agent_navigation(url, &allow_hosts, &ports) {
        Ok(_) => None,
        Err(e) => Some(Outcome::deny(format!("browser_navigate denied: {e}"))),
    }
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
    let Some(def) = resolve_vector_for(state, raw) else {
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
            // tools.intent_complete is only for worker/reverse agents on their own intent.
            if tool == "tools.intent_complete" && !role.is_worker_like() {
                return Some(Outcome::deny(format!(
                    "tools.intent_complete is only available to worker or reverse agents (caller role: {})",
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
        "control.asset_link_finding" => {
            if let Some(o) = check_finding_owned(state, run, tool, args) {
                return Some(o);
            }
            None
        }
        "control.retest_start" => check_retest_start(state, run, args),
        "control.retest_cancel" => check_retest_cancel(state, run, tool, args),
        _ => None,
    }
}

/// `retest_cancel` may only cancel retests whose finding belongs to this run.
fn check_retest_cancel(state: &AppState, run: &Run, tool: &str, args: &Value) -> Option<Outcome> {
    let rid = args
        .get("retest_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    match state.db.get_retest(rid) {
        Ok(Some(r)) => check_finding_owned(
            state,
            run,
            tool,
            &serde_json::json!({"finding_id": r.finding_id}),
        ),
        Ok(None) => Some(Outcome::deny(format!("unknown retest {rid:?}"))),
        Err(e) => Some(Outcome::deny(format!("cannot check retest {rid:?}: {e}"))),
    }
}

/// `asset_link_finding` / `retest_start` may only reference findings of this run
/// (or unscoped manual findings). Findings of another run are denied.
fn check_finding_owned(state: &AppState, run: &Run, tool: &str, args: &Value) -> Option<Outcome> {
    let fid = args
        .get("finding_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    match state.db.get_finding(fid) {
        Ok(Some(f)) => {
            if let Some(rid) = f.run_id.as_deref() {
                if !rid.is_empty() && rid != run.id {
                    return Some(Outcome::deny(format!(
                        "finding {fid} belongs to another run ({rid}); {tool} only touches findings of this run"
                    )));
                }
            }
            None
        }
        Ok(None) => Some(Outcome::deny(format!("unknown finding {fid:?}"))),
        Err(e) => Some(Outcome::deny(format!("cannot check finding {fid:?}: {e}"))),
    }
}

/// `retest_start` requires an existing finding (owned by this run), and agents
/// may only request `fix` or `clean_room`; `auto_clean_room` is system-triggered.
fn check_retest_start(state: &AppState, run: &Run, args: &Value) -> Option<Outcome> {
    if let Some(o) = check_finding_owned(state, run, "retest_start", args) {
        return Some(o);
    }
    if let Some(mode) = args
        .get("mode")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match mode.to_ascii_lowercase().as_str() {
            "fix" | "clean_room" | "clean-room" => {}
            "auto_clean_room" | "auto" => {
                return Some(Outcome::deny(
                    "auto clean-room retests are created automatically by the workbench when the clean_room_retest setting applies; use mode=clean_room or mode=fix",
                ))
            }
            other => {
                return Some(Outcome::deny(format!(
                    "unknown retest mode {other:?} (allowed: fix, clean_room)"
                )))
            }
        }
    }
    None
}

/// Extra restrictions for the clean-room retester: only its own retest id, only
/// the finding's target vector, only its prepared testnet/instance and lab-only
/// network for sandbox probes.
fn check_retester_targets(state: &AppState, run: &Run, short: &str, args: &Value) -> Option<Outcome> {
    let retest_id = run
        .subnet_tenant
        .as_deref()
        .and_then(|t| t.strip_prefix("retest:"))
        .unwrap_or("");
    match short {
        "retest_context" | "retest_record_result" => {
            let claimed = args
                .get("retest_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match claimed {
                None => {
                    return Some(Outcome::deny(format!(
                        "{short} requires the retest_id from your context ({retest_id})"
                    )))
                }
                Some(id) if id != retest_id => {
                    return Some(Outcome::deny(format!(
                        "retest {id} is not this clean-room retester's retest ({retest_id})"
                    )))
                }
                _ => {}
            }
        }
        "vector_run" => {
            if let Some(raw) = args
                .get("vector_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let canonical = resolve_vector_for(state, raw).map(|d| d.id);
                let matches = canonical
                    .as_deref()
                    .map(|c| run.vector_ids.iter().any(|v| v == c))
                    .unwrap_or(false);
                if !run.vector_ids.is_empty() && !matches {
                    return Some(Outcome::deny(format!(
                        "clean-room retester may only run the finding's target vector ({})",
                        run.vector_ids.join(", ")
                    )));
                }
            }
            for (key, target) in [
                ("testnet_id", run.target_testnet_id.as_deref()),
                ("instance_id", run.target_instance_id.as_deref()),
            ] {
                if let (Some(v), Some(t)) = (
                    args.get(key)
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    target,
                ) {
                    if v != t {
                        return Some(Outcome::deny(format!(
                            "clean-room retester may only target its prepared {key} {t} (requested {v})"
                        )));
                    }
                }
            }
        }
        "sandbox_exec" => {
            if let Some(n) = args
                .get("network")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
            {
                if n != "none" && n != "lab" {
                    return Some(Outcome::deny(format!(
                        "clean-room retester may only use network none or lab (requested {n:?})"
                    )));
                }
            }
        }
        _ => {}
    }
    None
}

/// Whether a clean-room retester may call the named `tools.*` tool (the same
/// allowlist the hook policy enforces; also used by the MCP bridge handler as
/// defense in depth).
pub fn retester_tool_allowed(short: &str) -> bool {
    RETESTER_TOOLS.contains(&short)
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
    // Browser tools are gated before the generic argument checks so that:
    //  * non-worker/reverse roles are denied regardless of arguments (a retester passing
    //    `allow_hosts` must not turn a role denial into an approval ask), and
    //  * `browser_navigate` URLs are validated before `ASK_ARG_KEYS` sees `allow_hosts`, so
    //    blocked loopback/private addresses are denied even when listed in `allow_hosts`.
    if let Some(short) = tool.strip_prefix("tools.") {
        if short.starts_with("browser_") {
            if !role.can_use_tools() || role.is_retester() {
                return Outcome::deny(format!(
                    "browser tool {tool:?} is only available to worker and reverse agents (caller is {})",
                    role.as_str()
                ));
            }
            if short == "browser_navigate" {
                if let Some(o) = check_browser_navigate(state, run, role, args) {
                    return o;
                }
            }
        }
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
                    if !ty.is_empty() && !AgentRole::from_type(ty).spawnable_by_planner() {
                        return Outcome::deny(format!(
                            "the planner may only spawn worker or reverse agents (requested {ty:?})"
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
            // The goals agent is read-only: deny testnet mutations and all other mutating
            // provisioning/asset/retest tools, but allow the read-only `testnet_info` (the
            // goals prompt tells it to call that for the run context).
            if role == AgentRole::Goals
                && ((short.starts_with("testnet_") && short != "testnet_info")
                    || GOALS_DENIED_TOOLS.contains(&short))
            {
                return Outcome::deny(format!(
                    "goals agents are read-only: {tool:?} is not allowed for the goals role"
                ));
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
            if !role.can_use_tools() {
                return Outcome::deny(format!(
                    "tool {tool:?} is only available to worker, reverse or retester agents (caller is {})",
                    role.as_str()
                ));
            }
            if !TOOLS_TOOLS.contains(&short) {
                return Outcome::deny(format!("unknown tools tool {tool:?}"));
            }
            if role == AgentRole::Retester {
                if !RETESTER_TOOLS.contains(&short) {
                    return Outcome::deny(format!(
                        "clean-room retesters may not call {tool:?}; use retest_context, vector_run, sandbox_exec, workspace/skills tools and retest_record_result"
                    ));
                }
                if let Some(o) = check_retester_targets(state, run, short, args) {
                    return o;
                }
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
                "tools.asset_link_finding" => {
                    if let Some(o) = check_finding_owned(state, run, tool, args) {
                        return o;
                    }
                }
                "tools.retest_start" => {
                    if let Some(o) = check_retest_start(state, run, args) {
                        return o;
                    }
                }
                "tools.retest_cancel" => {
                    if let Some(o) = check_retest_cancel(state, run, tool, args) {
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

/// Digest of the effective tool arguments. UI-only metadata (`_display`) is
/// stripped so the hook digest matches the workbench `ToolCall.args_digest`
/// (which is computed over effective args after `_display` is removed).
pub fn args_digest(args: &Value) -> String {
    let effective = match args {
        Value::Object(o) => {
            let mut m = o.clone();
            m.remove("_display");
            Value::Object(m)
        }
        other => other.clone(),
    };
    sha256_hex(serde_json::to_string(&effective).unwrap_or_default().as_bytes())
}

/// Redact secret-looking argument values before storing them in `tool_calls`.
pub fn redact_args(args: &Value) -> Value {
    fn scrub(v: &Value) -> Value {
        match v {
            Value::Object(o) => {
                let mut out = serde_json::Map::new();
                for (k, val) in o {
                    // UI-only transcript label: stored separately on the tool call.
                    if k == "_display" {
                        continue;
                    }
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

    fn confirmed_finding(run_id: &str, vector: &str) -> Finding {
        Finding {
            id: "find_retest".into(),
            vector_id: Some(vector.into()),
            code: "T-1".into(),
            run_id: Some(run_id.into()),
            title: "t".into(),
            severity: Severity::High,
            class: VectorClass::OrderExecution,
            confidence: Confidence::High,
            status: FindingStatus::Confirmed,
            target: "calliope_board".into(),
            summary: String::new(),
            root_cause: String::new(),
            created_at: now_iso(),
            updated_at: now_iso(),
            ..Default::default()
        }
    }

    #[test]
    fn reverse_and_retester_roles() {
        assert_eq!(AgentRole::from_type("loophole-reverse@host"), AgentRole::Reverse);
        assert_eq!(AgentRole::from_type("reverse"), AgentRole::Reverse);
        assert_eq!(AgentRole::from_type("loophole-retester@host"), AgentRole::Retester);
        assert_eq!(AgentRole::from_type("retester"), AgentRole::Retester);
        assert_eq!(AgentRole::parse("worker"), AgentRole::Worker);
        assert!(AgentRole::Reverse.is_worker_like());
        assert!(AgentRole::Reverse.can_use_tools());
        assert!(!AgentRole::Worker.is_retester());
        assert!(!AgentRole::Retester.is_control());
        assert!(AgentRole::Worker.spawnable_by_planner());
        assert!(AgentRole::Reverse.spawnable_by_planner());
        assert!(!AgentRole::Retester.spawnable_by_planner());
        assert!(!AgentRole::Goals.spawnable_by_planner());
    }

    #[test]
    fn reverse_worker_gets_worker_tools_and_spawn_rules() {
        let (state, dir) = temp_state("reverse");
        let run = make_run(&state, "run_rev");
        let planner = "11111111-1111-1111-1111-111111111111";
        let rev = "66666666-6666-6666-6666-666666666666";
        make_agent(&state, &run, planner, "planner", "loophole-planner@h", None);
        make_agent(&state, &run, rev, "reverse", "loophole-reverse@h", Some(planner));

        // Resolves reverse role from the mirrored row.
        let (r, role) = resolve_agent(
            &state,
            &hook_agent(rev, "loophole-reverse@h", Some("run_rev")),
        )
        .unwrap();
        assert_eq!(r.id, "run_rev");
        assert_eq!(role, AgentRole::Reverse);

        // Reverse worker is worker-like: tools allowed, control denied.
        assert_eq!(
            evaluate(&state, &run, AgentRole::Reverse, rev, "tools.run_context", &json!({})).decision,
            Decision::Allow
        );
        assert_eq!(
            evaluate(&state, &run, AgentRole::Reverse, rev, "tools.skills_read", &json!({"skill_id": "x"})).decision,
            Decision::Allow
        );
        assert_eq!(
            evaluate(&state, &run, AgentRole::Reverse, rev, "control.goal_add", &json!({"title": "x"})).decision,
            Decision::Deny
        );
        // intent_complete accepted for reverse workers on their own intent.
        let intent = Intent {
            id: "int_rev".into(),
            run_id: "run_rev".into(),
            title: "reverse".into(),
            status: IntentStatus::Pending,
            sequence: 1,
            created_at: now_iso(),
            assigned_agent_id: Some(rev.into()),
            ..Default::default()
        };
        state.db.save_intent(&intent).unwrap();
        assert_eq!(
            evaluate(&state, &run, AgentRole::Reverse, rev, "tools.intent_complete", &json!({"intent_id": "int_rev", "summary": "ok"})).decision,
            Decision::Allow
        );

        // Planner may spawn worker/reverse; not retester/goals/planner/unknown.
        for ty in ["worker", "reverse", "loophole-worker@h", "loophole-reverse@h"] {
            assert_eq!(
                evaluate(&state, &run, AgentRole::Planner, planner, "spawn_agent", &json!({"type": ty})).decision,
                Decision::Allow,
                "spawn {ty}"
            );
        }
        for ty in ["retester", "loophole-retester@h", "goals", "planner", "admin"] {
            let o = evaluate(&state, &run, AgentRole::Planner, planner, "spawn_agent", &json!({"type": ty}));
            assert_eq!(o.decision, Decision::Deny, "spawn {ty}");
            assert!(o.reason.unwrap().contains("worker or reverse"), "spawn {ty}");
        }
        assert_eq!(
            evaluate(&state, &run, AgentRole::Reverse, rev, "spawn_agent", &json!({"type": "worker"})).decision,
            Decision::Deny
        );

        // Goals are read-only: testnet_* and mutating asset/retest tools denied.
        for tool in [
            "control.testnet_list",
            "control.testnet_create",
            "control.testnet_restart",
            "control.asset_register",
            "control.asset_capture_real",
            "control.retest_start",
            "control.fetch_crate_source",
        ] {
            let o = evaluate(&state, &run, AgentRole::Goals, planner, tool, &json!({}));
            assert_eq!(o.decision, Decision::Deny, "{tool}");
            assert!(o.reason.unwrap().contains("read-only"), "{tool}");
        }
        // Goals may still read assets/skills.
        for tool in ["control.asset_list", "control.asset_get", "control.skills_list", "control.skill_resource"] {
            assert_eq!(
                evaluate(&state, &run, AgentRole::Goals, planner, tool, &json!({})).decision,
                Decision::Allow,
                "{tool}"
            );
        }

        // Planner may use the new asset/testnet/retest control tools.
        for tool in [
            "control.testnet_list",
            "control.testnet_restart",
            "control.asset_register",
            "control.skill_resource",
        ] {
            assert_eq!(
                evaluate(&state, &run, AgentRole::Planner, planner, tool, &json!({})).decision,
                Decision::Allow,
                "{tool}"
            );
        }
        // retest_start for an unknown finding is denied even for the planner.
        let o = evaluate(&state, &run, AgentRole::Planner, planner, "control.retest_start", &json!({"finding_id": "find_missing", "mode": "clean_room"}));
        assert_eq!(o.decision, Decision::Deny);
        assert!(o.reason.unwrap().contains("unknown finding"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clean_room_retester_context_and_restrictions() {
        let (state, dir) = temp_state("retester");
        let run = make_run(&state, "run_cr");
        let rev = "66666666-6666-6666-6666-666666666666";
        make_agent(&state, &run, rev, "reverse", "loophole-reverse@h", Some("11111111-1111-1111-1111-111111111111"));
        let vector = crate::vectors::catalog()
            .into_iter()
            .find(|v| v.implemented)
            .expect("implemented vector");
        let finding = confirmed_finding("run_cr", &vector.id);
        state.db.save_finding(&finding).unwrap();
        let retest = Retest {
            id: "retest_cr1".into(),
            finding_id: finding.id.clone(),
            mode: RetestMode::CleanRoom,
            status: RetestStatus::Running,
            asset_id: Some("asset_1".into()),
            testnet_id: Some("tn_retest".into()),
            instance_id: Some("inst_retest".into()),
            created_at: now_iso(),
            started_at: Some(now_iso()),
            ..Default::default()
        };
        state.db.save_retest(&retest).unwrap();
        state
            .db
            .save_testnet(&Testnet {
                id: "tn_retest".into(),
                name: "retest-lab".into(),
                status: TestnetStatus::Running,
                ..Default::default()
            })
            .unwrap();
        state
            .db
            .save_instance(&ContractInstance {
                id: "inst_retest".into(),
                artifact_id: "art".into(),
                testnet_id: "tn_retest".into(),
                name: "retest-inst".into(),
                kind: "lab".into(),
                instance_id_b58: "x".into(),
                code_hash_hex: "x".into(),
                created_at: now_iso(),
                ..Default::default()
            })
            .unwrap();

        let agent_id = "99999999-9999-9999-9999-999999999999";
        let ha = hook_agent(agent_id, "loophole-retester@h", Some("retest:retest_cr1"));
        let (srun, role) = resolve_agent(&state, &ha).unwrap();
        assert_eq!(role, AgentRole::Retester);
        assert_eq!(srun.id, "run_cr", "audit attaches to the finding's run");
        assert_eq!(srun.subnet_tenant.as_deref(), Some("retest:retest_cr1"));
        assert_eq!(srun.target_testnet_id.as_deref(), Some("tn_retest"));
        assert_eq!(srun.target_instance_id.as_deref(), Some("inst_retest"));
        assert_eq!(srun.network_default.as_deref(), Some("lab"));

        // Unknown retest / wrong agent type / terminal retest are rejected.
        assert!(resolve_agent(&state, &hook_agent(agent_id, "loophole-retester@h", Some("retest:nope"))).is_err());
        assert!(resolve_agent(&state, &hook_agent(agent_id, "loophole-worker@h", Some("retest:retest_cr1"))).is_err());
        let mut done = retest.clone();
        done.status = RetestStatus::Completed;
        state.db.save_retest(&done).unwrap();
        let err = resolve_agent(&state, &ha).unwrap_err();
        assert!(err.contains("no longer active"), "{err}");
        state.db.save_retest(&retest).unwrap();

        // Restricted toolset: context/record + sandbox/vector/skills/testnet-read.
        for tool in [
            "tools.retest_context",
            "tools.retest_record_result",
            "tools.sandbox_exec",
            "tools.workspace_read",
            "tools.vector_run",
            "tools.vectors_list",
            "tools.skills_read",
            "tools.skill_resource",
            "tools.testnet_list",
            "tools.testnet_get",
            "tools.testnet_smoke",
            "tools.testnet_logs",
            "tools.get_freenet_source_path",
            "tools.fetch_crate_source",
        ] {
            let args = match tool {
                "tools.retest_context" | "tools.retest_record_result" => {
                    json!({"retest_id": "retest_cr1", "verdict": "reproduced", "summary": "s", "negative_control": "n"})
                }
                "tools.vector_run" => json!({"vector_id": vector.id, "testnet_id": "tn_retest", "instance_id": "inst_retest"}),
                "tools.sandbox_exec" => json!({"command": "true", "network": "lab"}),
                _ => json!({}),
            };
            let o = evaluate(&state, &srun, AgentRole::Retester, agent_id, tool, &args);
            assert_eq!(o.decision, Decision::Allow, "{tool}: {o:?}");
        }
        // Denied: findings/facts/run context/evidence_read/goals/intents/writes/asset/testnet mutations.
        for tool in [
            "tools.run_context",
            "tools.findings_list",
            "tools.facts_list",
            "tools.evidence_read",
            "tools.propose_finding",
            "tools.record_fact",
            "tools.intent_complete",
            "tools.testnet_create",
            "tools.testnet_stop",
            "tools.testnet_resize",
            "tools.testnet_restart",
            "tools.testnet_import",
            "tools.asset_list",
            "tools.asset_register",
            "tools.asset_capture_real",
            "tools.asset_link_finding",
            "tools.retest_start",
            "tools.retest_list",
            "tools.retest_cancel",
            "tools.browser_navigate",
            "tools.browser_snapshot",
            "tools.browser_click",
            "tools.browser_type",
            "tools.browser_press",
            "tools.browser_scroll",
            "tools.browser_eval",
            "tools.browser_screenshot",
            "tools.browser_wait",
            "control.goal_list",
            "control.goal_add",
            "control.intent_assign",
            "control.findings_list",
        ] {
            let o = evaluate(&state, &srun, AgentRole::Retester, agent_id, tool, &json!({}));
            assert_eq!(o.decision, Decision::Deny, "{tool}: {o:?}");
        }
        // Browser tools stay denied for the retester even with an allow_hosts argument
        // (the role denial must win over the allow_hosts approval ask).
        let o = evaluate(
            &state,
            &srun,
            AgentRole::Retester,
            agent_id,
            "tools.browser_navigate",
            &json!({"url": "https://app.example.com/login", "allow_hosts": ["app.example.com"]}),
        );
        assert_eq!(o.decision, Decision::Deny, "{o:?}");
        // retest_context must name its own retest id.
        let o = evaluate(&state, &srun, AgentRole::Retester, agent_id, "tools.retest_context", &json!({"retest_id": "retest_other"}));
        assert_eq!(o.decision, Decision::Deny);
        assert!(o.reason.unwrap().contains("not this clean-room retester"));
        let o = evaluate(&state, &srun, AgentRole::Retester, agent_id, "tools.retest_context", &json!({}));
        assert_eq!(o.decision, Decision::Deny);
        // vector_run only for the finding's target vector and prepared target.
        let other = crate::vectors::catalog()
            .into_iter()
            .find(|v| v.implemented && v.id != vector.id)
            .expect("second implemented vector");
        let o = evaluate(&state, &srun, AgentRole::Retester, agent_id, "tools.vector_run", &json!({"vector_id": other.id}));
        assert_eq!(o.decision, Decision::Deny);
        assert!(o.reason.unwrap().contains("target vector"));
        let o = evaluate(&state, &srun, AgentRole::Retester, agent_id, "tools.vector_run", &json!({"vector_id": vector.id, "instance_id": "inst_other"}));
        assert_eq!(o.decision, Decision::Deny);
        assert!(o.reason.unwrap().contains("prepared instance_id"));
        // sandbox_exec lab-only.
        let o = evaluate(&state, &srun, AgentRole::Retester, agent_id, "tools.sandbox_exec", &json!({"command": "id", "network": "lab+web"}));
        assert_eq!(o.decision, Decision::Deny);
        assert!(o.reason.unwrap().contains("none or lab"));
        assert_eq!(
            evaluate(&state, &srun, AgentRole::Retester, agent_id, "tools.sandbox_exec", &json!({"command": "id", "network": "none"})).decision,
            Decision::Allow
        );

        // A retester tenant cannot become a normal worker: worker type with retest tenant denied above.
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn seed_browser_testnet(state: &AppState, id: &str, ports: &[u16]) {
        let nodes = ports
            .iter()
            .enumerate()
            .map(|(i, p)| NodeInfo {
                index: i,
                role: if i == 0 { "gateway".into() } else { "peer".into() },
                id: format!("browser-node-{i}"),
                ws_url: format!("ws://127.0.0.1:{p}/v1/contract/command"),
                network_port: 0,
                data_dir: String::new(),
                log_path: String::new(),
                alive: true,
                hosted: vec![],
            })
            .collect();
        state
            .db
            .save_testnet(&Testnet {
                id: id.into(),
                name: "browser-lab".into(),
                status: TestnetStatus::Running,
                gateways: 1,
                peers: ports.len().saturating_sub(1),
                binary: "freenet".into(),
                created_at: now_iso(),
                nodes,
                ..Default::default()
            })
            .unwrap();
    }

    #[test]
    fn browser_tools_role_gating_and_navigation_policy() {
        let (state, dir) = temp_state("browser");
        let run = make_run(&state, "run_br");
        let planner = "11111111-1111-1111-1111-111111111111";
        let worker = "22222222-2222-2222-2222-222222222222";
        let goals = "33333333-3333-3333-3333-333333333333";
        let reverse = "66666666-6666-6666-6666-666666666666";
        let retester = "99999999-9999-9999-9999-999999999999";
        make_agent(&state, &run, planner, "planner", "loophole-planner@h", None);
        make_agent(&state, &run, worker, "worker", "loophole-worker@h", Some(planner));
        make_agent(&state, &run, reverse, "reverse", "loophole-reverse@h", Some(planner));
        make_agent(&state, &run, goals, "goals", "loophole-goals@h", None);
        seed_browser_testnet(&state, "tn_browser", &[54225, 51924]);

        let browser_tools = crate::browser::tools::TOOL_NAMES;
        // Worker and reverse may call all 9 browser tools (navigate to a running lab
        // testnet port is allowed without approval).
        for (role, caller) in [(AgentRole::Worker, worker), (AgentRole::Reverse, reverse)] {
            for name in browser_tools {
                let tool = format!("tools.{name}");
                let args = if *name == "browser_navigate" {
                    json!({"url": "http://127.0.0.1:54225/v1/contract/web/abc/"})
                } else {
                    json!({})
                };
                let o = evaluate(&state, &run, role, caller, &tool, &args);
                assert_eq!(o.decision, Decision::Allow, "{tool}: {o:?}");
            }
        }
        // Goals/planner never get tools.* (browser included); retester is denied before
        // any allow_hosts ask.
        for (role, caller) in [
            (AgentRole::Planner, planner),
            (AgentRole::Goals, goals),
            (AgentRole::Retester, retester),
        ] {
            for name in browser_tools {
                let tool = format!("tools.{name}");
                let o = evaluate(&state, &run, role, caller, &tool, &json!({}));
                assert_eq!(o.decision, Decision::Deny, "{tool} for {}", role.as_str());
                assert!(o.reason.unwrap().contains("worker"), "{tool}");
            }
            let o = evaluate(
                &state,
                &run,
                role,
                caller,
                "tools.browser_navigate",
                &json!({"url": "http://127.0.0.1:54225/", "allow_hosts": ["127.0.0.1"]}),
            );
            assert_eq!(o.decision, Decision::Deny, "role {} with allow_hosts", role.as_str());
        }
        assert!(!retester_tool_allowed("browser_navigate"));

        // Navigation policy: testnet loopback ports (127.0.0.1/localhost) allowed.
        for url in [
            "http://127.0.0.1:54225/",
            "http://127.0.0.1:51924/v1/contract/web/abc/",
            "http://localhost:54225/",
        ] {
            let o = evaluate(&state, &run, AgentRole::Worker, worker, "tools.browser_navigate", &json!({"url": url}));
            assert_eq!(o.decision, Decision::Allow, "{url}: {o:?}");
        }
        // Free allowlist host allowed without allow_hosts.
        let o = evaluate(
            &state,
            &run,
            AgentRole::Worker,
            worker,
            "tools.browser_navigate",
            &json!({"url": "https://github.com/freenet/freenet-core"}),
        );
        assert_eq!(o.decision, Decision::Allow, "{o:?}");
        // Unapproved public host: denied with hint when no allow_hosts...
        let o = evaluate(
            &state,
            &run,
            AgentRole::Worker,
            worker,
            "tools.browser_navigate",
            &json!({"url": "https://app.example.com/login"}),
        );
        assert_eq!(o.decision, Decision::Deny, "{o:?}");
        let reason = o.reason.unwrap();
        assert!(reason.contains("allow_hosts"), "{reason}");
        assert!(reason.contains("app.example.com"), "{reason}");
        // ...and an approval ask when allow_hosts names it (generic ASK_ARG_KEYS check).
        let o = evaluate(
            &state,
            &run,
            AgentRole::Worker,
            worker,
            "tools.browser_navigate",
            &json!({"url": "https://app.example.com/login", "allow_hosts": ["app.example.com"]}),
        );
        assert_eq!(o.decision, Decision::Ask, "{o:?}");
        assert!(o.reason.unwrap().contains("allow_hosts"));
        // allow_hosts that does not cover the URL host is still denied.
        let o = evaluate(
            &state,
            &run,
            AgentRole::Worker,
            worker,
            "tools.browser_navigate",
            &json!({"url": "https://app.example.com/login", "allow_hosts": ["other.example"]}),
        );
        assert_eq!(o.decision, Decision::Deny, "{o:?}");
        // Suffix rule in allow_hosts works and asks.
        let o = evaluate(
            &state,
            &run,
            AgentRole::Worker,
            worker,
            "tools.browser_navigate",
            &json!({"url": "https://sub.example.com/", "allow_hosts": ["*.example.com"]}),
        );
        assert_eq!(o.decision, Decision::Ask, "{o:?}");

        // Non-testnet loopback and private/link-local/metadata addresses are denied even
        // when listed in allow_hosts; schemes other than http/https are denied.
        for url in [
            "http://127.0.0.1:8787/",
            "http://localhost:8787/api/health",
            "http://127.0.0.1:7509/",
            "http://[::1]:8787/",
            "http://10.0.0.1/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1/",
            "file:///etc/passwd",
            "chrome://settings",
        ] {
            let o = evaluate(&state, &run, AgentRole::Worker, worker, "tools.browser_navigate", &json!({"url": url}));
            assert_eq!(o.decision, Decision::Deny, "{url} without allow_hosts: {o:?}");
            // Even with allow_hosts naming the host (or a wildcard), the target stays denied.
            let o = evaluate(
                &state,
                &run,
                AgentRole::Worker,
                worker,
                "tools.browser_navigate",
                &json!({
                    "url": url,
                    "allow_hosts": ["127.0.0.1", "localhost", "10.0.0.1", "192.168.1.1", "169.254.169.254", "*.example.com"]
                }),
            );
            assert_eq!(o.decision, Decision::Deny, "{url} with allow_hosts: {o:?}");
        }
        // Missing/invalid URL and malformed allow_hosts are denied (not asked).
        for args in [
            json!({}),
            json!({"url": ""}),
            json!({"url": "https://app.example.com/", "allow_hosts": "app.example.com"}),
        ] {
            let o = evaluate(&state, &run, AgentRole::Worker, worker, "tools.browser_navigate", &args);
            assert_eq!(o.decision, Decision::Deny, "{args}: {o:?}");
        }
        // Unknown browser_* names stay denied as unknown tools tools.
        let o = evaluate(&state, &run, AgentRole::Worker, worker, "tools.browser_nuke", &json!({}));
        assert_eq!(o.decision, Decision::Deny, "{o:?}");
        assert!(o.reason.unwrap().contains("unknown tools tool"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn asset_link_finding_and_retest_start_ownership() {
        let (state, dir) = temp_state("ownership");
        let run = make_run(&state, "run_own");
        let other = make_run(&state, "run_other");
        let planner = "11111111-1111-1111-1111-111111111111";
        let worker = "22222222-2222-2222-2222-222222222222";
        make_agent(&state, &run, planner, "planner", "loophole-planner@h", None);
        make_agent(&state, &run, worker, "worker", "loophole-worker@h", Some(planner));
        let mine = confirmed_finding("run_own", "calliope.board-equal-bump-order");
        let theirs = Finding {
            id: "find_other".into(),
            run_id: Some("run_other".into()),
            ..mine.clone()
        };
        let unscoped = Finding {
            id: "find_manual".into(),
            run_id: None,
            ..mine.clone()
        };
        state.db.save_finding(&mine).unwrap();
        state.db.save_finding(&theirs).unwrap();
        state.db.save_finding(&unscoped).unwrap();

        for (role, caller, server) in [
            (AgentRole::Planner, planner, "control"),
            (AgentRole::Worker, worker, "tools"),
        ] {
            for tool_name in ["asset_link_finding", "retest_start"] {
                let tool = format!("{server}.{tool_name}");
                let args = if tool_name == "retest_start" {
                    json!({"finding_id": "find_retest", "mode": "fix"})
                } else {
                    json!({"finding_id": "find_retest", "asset_id": "asset_1"})
                };
                assert_eq!(evaluate(&state, &run, role, caller, &tool, &args).decision, Decision::Allow, "{tool} own");
                let args_other = if tool_name == "retest_start" {
                    json!({"finding_id": "find_other", "mode": "fix"})
                } else {
                    json!({"finding_id": "find_other", "asset_id": "asset_1"})
                };
                let o = evaluate(&state, &run, role, caller, &tool, &args_other);
                assert_eq!(o.decision, Decision::Deny, "{tool} other run");
                assert!(o.reason.unwrap().contains("another run"), "{tool}");
                let args_manual = if tool_name == "retest_start" {
                    json!({"finding_id": "find_manual", "mode": "fix"})
                } else {
                    json!({"finding_id": "find_manual", "asset_id": "asset_1"})
                };
                assert_eq!(evaluate(&state, &run, role, caller, &tool, &args_manual).decision, Decision::Allow, "{tool} unscoped");
            }
        }
        // auto_clean_room is system-only; unknown mode denied.
        for mode in ["auto_clean_room", "auto", "bogus"] {
            let o = evaluate(&state, &run, AgentRole::Planner, planner, "control.retest_start", &json!({"finding_id": "find_retest", "mode": mode}));
            assert_eq!(o.decision, Decision::Deny, "mode {mode}");
        }
        assert_eq!(
            evaluate(&state, &run, AgentRole::Planner, planner, "control.retest_start", &json!({"finding_id": "find_retest"})).decision,
            Decision::Allow
        );
        assert_eq!(
            evaluate(&state, &run, AgentRole::Planner, planner, "control.retest_start", &json!({"finding_id": "find_retest", "mode": "clean_room"})).decision,
            Decision::Allow
        );
        // retest_cancel is scoped by the retest's finding.
        let r = Retest {
            id: "retest_own".into(),
            finding_id: "find_retest".into(),
            mode: RetestMode::CleanRoom,
            status: RetestStatus::Running,
            created_at: now_iso(),
            ..Default::default()
        };
        state.db.save_retest(&r).unwrap();
        let r_other = Retest {
            id: "retest_other".into(),
            finding_id: "find_other".into(),
            mode: RetestMode::CleanRoom,
            status: RetestStatus::Running,
            created_at: now_iso(),
            ..Default::default()
        };
        state.db.save_retest(&r_other).unwrap();
        assert_eq!(
            evaluate(&state, &run, AgentRole::Planner, planner, "control.retest_cancel", &json!({"retest_id": "retest_own"})).decision,
            Decision::Allow
        );
        let o = evaluate(&state, &run, AgentRole::Planner, planner, "control.retest_cancel", &json!({"retest_id": "retest_other"}));
        assert_eq!(o.decision, Decision::Deny);
        assert!(o.reason.unwrap().contains("another run"));
        let _ = other;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn args_digest_and_audit_strip_display_metadata() {
        let plain = json!({"title": "T", "intent_id": "i1"});
        let with_display = json!({"title": "T", "intent_id": "i1", "_display": "Add goal T"});
        assert_eq!(args_digest(&plain), args_digest(&with_display), "_display must not change the digest");
        assert_ne!(args_digest(&plain), args_digest(&json!({"title": "T2", "intent_id": "i1"})));
        let red = redact_args(&json!({"command": "ls", "_display": "List files", "token": "s"}));
        assert!(red.get("_display").is_none(), "_display is not persisted in audit args");
        assert_eq!(red["token"], "***");
        assert_eq!(red["command"], "ls");
    }
    #[test]
    fn provisioning_tools_role_gating() {
        let (state, dir) = temp_state("prov-tools");
        let run = make_run(&state, "run_prov");
        let planner = "11111111-1111-1111-1111-111111111111";
        let worker = "22222222-2222-2222-2222-222222222222";
        let goals = "33333333-3333-3333-3333-333333333333";
        let retester = "44444444-4444-4444-4444-444444444444";
        make_agent(&state, &run, planner, "planner", "loophole-planner@h", None);
        make_agent(&state, &run, worker, "worker", "loophole-worker@h", Some(planner));
        make_agent(&state, &run, goals, "goals", "loophole-goals@h", None);
        make_agent(&state, &run, retester, "retester", "loophole-retester@h", None);
        let ev = |role, caller: &str, tool: &str, args: serde_json::Value| {
            evaluate(&state, &run, role, caller, tool, &args).decision
        };

        // Planner (control) may author custom vectors/skills and read lab state.
        for tool in [
            "vector_create",
            "vector_update",
            "vector_get",
            "vector_delete",
            "vector_validate",
            "vector_resource_write",
            "skill_create",
            "skill_update",
            "skill_delete",
            "skill_resource_write",
            "lab_instance_state",
            "artifact_list",
            "artifact_get",
            "artifact_materialize",
            "artifact_create",
            "artifact_version_add",
            "artifact_update",
            "testnet_restart",
        ] {
            assert_eq!(
                ev(AgentRole::Planner, planner, &format!("control.{tool}"), json!({})),
                Decision::Allow,
                "planner should be allowed control.{tool}"
            );
        }
        // Planner has no tools.* server.
        assert_eq!(
            ev(AgentRole::Planner, planner, "tools.evidence_write", json!({"label": "x"})),
            Decision::Deny
        );

        // Worker (tools) may author vectors/skills and write evidence.
        for tool in [
            "vector_create",
            "vector_update",
            "vector_get",
            "vector_delete",
            "vector_validate",
            "vector_resource_write",
            "skill_create",
            "skill_update",
            "skill_delete",
            "skill_resource_write",
            "evidence_write",
            "lab_instance_state",
            "artifact_list",
            "artifact_get",
            "artifact_materialize",
            "artifact_create",
            "artifact_version_add",
            "artifact_update",
            "testnet_restart",
        ] {
            assert_eq!(
                ev(AgentRole::Worker, worker, &format!("tools.{tool}"), json!({})),
                Decision::Allow,
                "worker should be allowed tools.{tool}"
            );
        }

        // Goals is read-only: mutating provisioning tools are denied, reads allowed.
        for tool in [
            "vector_create",
            "vector_update",
            "vector_delete",
            "vector_resource_write",
            "skill_create",
            "skill_update",
            "skill_delete",
            "skill_resource_write",
            "artifact_create",
            "artifact_version_add",
            "artifact_update",
            "artifact_materialize",
            "testnet_restart",
        ] {
            let d = evaluate(&state, &run, AgentRole::Goals, goals, &format!("control.{tool}"), &json!({}));
            assert_eq!(d.decision, Decision::Deny, "goals must be denied control.{tool}");
            assert!(d.reason.unwrap().contains("read-only"));
        }
        for tool in [
            "vector_get",
            "vector_validate",
            "lab_instance_state",
            "artifact_list",
            "artifact_get",
        ] {
            assert_eq!(
                ev(AgentRole::Goals, goals, &format!("control.{tool}"), json!({})),
                Decision::Allow,
                "goals should be allowed control.{tool}"
            );
        }
        // evidence_write is tools-server only.
        assert_eq!(
            ev(AgentRole::Goals, goals, "control.evidence_write", json!({"label": "x"})),
            Decision::Deny
        );
        // goals may read the run testnet view (the goals prompt instructs it to call testnet_info)
        // but never mutate testnets.
        assert_eq!(
            ev(AgentRole::Goals, goals, "control.testnet_info", json!({})),
            Decision::Allow
        );
        let d = evaluate(&state, &run, AgentRole::Goals, goals, "control.testnet_create", &json!({}));
        assert_eq!(d.decision, Decision::Deny);
        assert!(d.reason.unwrap().contains("read-only"));

        // Clean-room retester: read-only vector inspection + evidence capture allowed;
        // any vector/skill mutation denied.
        for tool in ["vector_get", "vector_validate", "lab_instance_state", "evidence_write"] {
            assert_eq!(
                ev(AgentRole::Retester, retester, &format!("tools.{tool}"), json!({})),
                Decision::Allow,
                "retester should be allowed tools.{tool}"
            );
        }
        for tool in [
            "vector_create",
            "vector_update",
            "vector_delete",
            "vector_resource_write",
            "skill_create",
            "skill_update",
            "skill_delete",
            "skill_resource_write",
            "artifact_list",
            "artifact_get",
            "artifact_materialize",
            "artifact_create",
            "artifact_version_add",
            "artifact_update",
        ] {
            let d = evaluate(&state, &run, AgentRole::Retester, retester, &format!("tools.{tool}"), &json!({}));
            assert_eq!(d.decision, Decision::Deny, "retester must be denied tools.{tool}");
        }
        assert!(retester_tool_allowed("evidence_write"));
        assert!(retester_tool_allowed("lab_instance_state"));
        assert!(!retester_tool_allowed("vector_create"));
        assert!(!retester_tool_allowed("skill_create"));
        for tool in [
            "artifact_list",
            "artifact_get",
            "artifact_materialize",
            "artifact_create",
            "artifact_version_add",
            "artifact_update",
        ] {
            assert!(!retester_tool_allowed(tool), "retester must not be allowlisted for {tool}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
