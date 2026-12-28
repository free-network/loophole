//! Generated subagent-net cluster HCL.
//!
//! The workbench owns the cluster definition: node, MCP stdio bridges
//! (`freenet-loophole agent-mcp --role control|tools`), the three agent types
//! (`loophole-goals`, `loophole-planner`, `loophole-worker`), their mixtures
//! (`goals`, `planner`, `worker`), and the `loophole-policy` pre-tool hook.
//!
//! Everything is written to `<subnet_dir>/cluster.hcl` (0600) and its content
//! hash (prompts + model + tool definitions + HCL) is stored in the
//! `subnet_cluster` table for run reproducibility.

use crate::model::{now_iso, SubnetCluster};
use crate::state::AppState;
use anyhow::{anyhow, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Agent type names in the generated cluster.
pub const GOALS_AGENT: &str = "loophole-goals";
pub const PLANNER_AGENT: &str = "loophole-planner";
pub const WORKER_AGENT: &str = "loophole-worker";
pub const REVERSE_AGENT: &str = "loophole-reverse";
pub const RETESTER_AGENT: &str = "loophole-retester";
/// Mixture names (the `type` passed to hub `spawn`).
pub const GOALS_MIXTURE: &str = "goals";
pub const PLANNER_MIXTURE: &str = "planner";
pub const WORKER_MIXTURE: &str = "worker";
pub const REVERSE_MIXTURE: &str = "reverse";
pub const RETESTER_MIXTURE: &str = "retester";
/// MCP server names; wire tool names are `control.<tool>` / `tools.<tool>`.
pub const CONTROL_MCP: &str = "control";
pub const TOOLS_MCP: &str = "tools";
/// Pre-tool policy hook name.
pub const POLICY_HOOK: &str = "loophole-policy";
/// Node name the single `subnet dev` node runs under.
pub const LOCAL_NODE: &str = "local";

/// Tool names offered by each role-scoped MCP server (kept in sync with
/// `src/agent_mcp/tools.rs`; used for the MCP `idempotent` lists).
pub const CONTROL_TOOLS: &[&str] = &[
    "run_context",
    "goal_list",
    "goal_add",
    "goal_update",
    "goal_prove",
    "goal_abandon",
    "constraint_list",
    "constraint_add",
    "intent_add",
    "intent_assign",
    "intent_list",
    "intent_complete",
    "facts_list",
    "findings_list",
    "evidence_read",
    "vectors_list",
    "skills_list",
    "skills_read",
    "testnet_info",
    "get_freenet_source_path",
    // agent lab-testnet management
    "testnet_list",
    "testnet_get",
    "testnet_create",
    "testnet_stop",
    "testnet_resize",
    "testnet_restart",
    "testnet_smoke",
    "testnet_logs",
    "testnet_import",
    // crate + skill sources
    "fetch_crate_source",
    "crate_source_list",
    "skill_resource",
    // contract-centric assets
    "asset_list",
    "asset_get",
    "asset_register",
    "asset_update",
    "asset_version_add",
    "asset_link",
    "asset_unlink",
    "asset_capture_real",
    "asset_import",
    "asset_link_finding",
    // retests
    "retest_start",
    "retest_list",
    "retest_get",
    "retest_cancel",
    // target provisioning: custom vectors, skills, lab state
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
    // shared code artifacts (workbench-wide code library; read + author)
    "artifact_list",
    "artifact_get",
    "artifact_materialize",
    "artifact_create",
    "artifact_version_add",
    "artifact_update",
];

pub const TOOLS_TOOLS: &[&str] = &[
    "run_context",
    "sandbox_exec",
    "workspace_list",
    "workspace_read",
    "workspace_write",
    "record_fact",
    "propose_finding",
    "intent_complete",
    "vector_run",
    "evidence_read",
    "testnet_info",
    "vectors_list",
    "skills_list",
    "skills_read",
    "facts_list",
    "findings_list",
    "get_freenet_source_path",
    // agent lab-testnet management
    "testnet_list",
    "testnet_get",
    "testnet_create",
    "testnet_stop",
    "testnet_resize",
    "testnet_restart",
    "testnet_smoke",
    "testnet_logs",
    "testnet_import",
    // crate + skill sources
    "fetch_crate_source",
    "crate_source_list",
    "skill_resource",
    // contract-centric assets
    "asset_list",
    "asset_get",
    "asset_register",
    "asset_update",
    "asset_version_add",
    "asset_link",
    "asset_unlink",
    "asset_capture_real",
    "asset_import",
    "asset_link_finding",
    // retests (context/record_result are retester-only, still in the tools server)
    "retest_start",
    "retest_list",
    "retest_get",
    "retest_cancel",
    "retest_context",
    "retest_record_result",
    // target provisioning: custom vectors, skills, evidence, lab state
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
    // shared code artifacts (workbench-wide code library; read + author)
    "artifact_list",
    "artifact_get",
    "artifact_materialize",
    "artifact_create",
    "artifact_version_add",
    "artifact_update",
    // shared Chromium browser (tools role only: worker/reverse; denied to the
    // retester, goals and planner by policy; see src/browser/tools.rs)
    "browser_navigate",
    "browser_snapshot",
    "browser_click",
    "browser_type",
    "browser_press",
    "browser_scroll",
    "browser_eval",
    "browser_screenshot",
    "browser_wait",
];

/// Read-only / idempotent tools: safe to re-run after a crash interrupted them.
pub const CONTROL_IDEMPOTENT: &[&str] = &[
    "run_context",
    "goal_list",
    "constraint_list",
    "intent_list",
    "facts_list",
    "findings_list",
    "evidence_read",
    "vectors_list",
    "skills_list",
    "skills_read",
    "testnet_info",
    "get_freenet_source_path",
    "testnet_list",
    "testnet_get",
    "testnet_logs",
    "fetch_crate_source",
    "crate_source_list",
    "skill_resource",
    "asset_list",
    "asset_get",
    "retest_list",
    "retest_get",
    "vector_get",
    "vector_validate",
    "lab_instance_state",
    "artifact_list",
    "artifact_get",
];

pub const TOOLS_IDEMPOTENT: &[&str] = &[
    "run_context",
    "workspace_list",
    "workspace_read",
    "evidence_read",
    "testnet_info",
    "vectors_list",
    "skills_list",
    "skills_read",
    "facts_list",
    "findings_list",
    "get_freenet_source_path",
    "testnet_list",
    "testnet_get",
    "testnet_logs",
    "fetch_crate_source",
    "crate_source_list",
    "skill_resource",
    "asset_list",
    "asset_get",
    "retest_list",
    "retest_get",
    "retest_context",
    "vector_get",
    "vector_validate",
    "lab_instance_state",
    "artifact_list",
    "artifact_get",
];

// Token budgets (per agent type; the workbench's run token budget is enforced
// separately by the supervisor). The planner budget must be large enough to
// reserve its workers' budgets out of it.
pub const GOALS_MAX_TOKENS: u64 = 1_000_000;
pub const PLANNER_MAX_TOKENS: u64 = 8_000_000;
pub const WORKER_MAX_TOKENS: u64 = 2_000_000;
pub const REVERSE_MAX_TOKENS: u64 = 3_000_000;
pub const RETESTER_MAX_TOKENS: u64 = 2_000_000;

pub const GOALS_COMPACT_AT: u64 = 48_000;
pub const PLANNER_COMPACT_AT: u64 = 96_000;
pub const WORKER_COMPACT_AT: u64 = 64_000;
pub const COMPACT_KEEP: usize = 8;
pub const GREP_RESULTS_OVER: u64 = 16_000;
pub const HOOK_TIMEOUT: &str = "10s";

/// The five prompt files read from `prompts_dir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptSet {
    pub goals: String,
    pub planner: String,
    pub worker: String,
    pub reverse: String,
    pub retester: String,
}

impl PromptSet {
    pub fn load(dir: &Path) -> Result<Self> {
        let read = |name: &str| -> Result<String> {
            let path = dir.join(name);
            std::fs::read_to_string(&path)
                .with_context(|| format!("read agent prompt {}", path.display()))
        };
        let goals = read("goals.md").map_err(|e| anyhow!("missing goals prompt: {e:#}"))?;
        let planner = read("planner.md").map_err(|e| anyhow!("missing planner prompt: {e:#}"))?;
        let worker = read("worker.md").map_err(|e| anyhow!("missing worker prompt: {e:#}"))?;
        let reverse = read("reverse.md").map_err(|e| anyhow!("missing reverse prompt: {e:#}"))?;
        let retester = read("retester.md").map_err(|e| anyhow!("missing retester prompt: {e:#}"))?;
        for (name, p) in [
            ("goals.md", &goals),
            ("planner.md", &planner),
            ("worker.md", &worker),
            ("reverse.md", &reverse),
            ("retester.md", &retester),
        ] {
            if p.trim().is_empty() {
                return Err(anyhow!("agent prompt {name} is empty"));
            }
        }
        Ok(Self { goals, planner, worker, reverse, retester })
    }

    /// Hash of the prompt contents (order-stable), recorded with the cluster.
    pub fn hash(&self) -> String {
        let mut h = Sha256::new();
        for (name, text) in [
            ("goals.md", &self.goals),
            ("planner.md", &self.planner),
            ("worker.md", &self.worker),
            ("reverse.md", &self.reverse),
            ("retester.md", &self.retester),
        ] {
            h.update(name.as_bytes());
            h.update([0u8]);
            h.update(text.as_bytes());
            h.update([0u8]);
        }
        hex::encode(h.finalize())
    }
}

/// Inputs for generating the cluster HCL. [`HclOptions::from_state`] resolves
/// the production values; tests may override the MCP commands / hook URL /
/// prompt contents to run against fixtures.
#[derive(Debug, Clone)]
pub struct HclOptions {
    /// Workbench executable that runs `agent-mcp --role …`.
    pub exe: String,
    /// Loopback URL of the workbench (for MCP bridge + policy hook).
    pub workbench_url: String,
    pub llm_base_url: String,
    pub llm_model: String,
    pub prompts_dir: PathBuf,
    /// Planner `max_children` (global cluster setting; see docs in supervisor).
    /// Planner `max_children` (`u32::MAX` = unlimited).
    pub worker_count: u32,
    /// Agent token budgets (`None` = unlimited; max_tokens omitted in HCL).
    pub goals_max_tokens: Option<u64>,
    pub planner_max_tokens: Option<u64>,
    pub worker_max_tokens: Option<u64>,
    pub reverse_max_tokens: Option<u64>,
    pub retester_max_tokens: Option<u64>,
    pub hook_timeout: String,
    /// Test override: MCP stdio commands for `control` / `tools`.
    pub mcp_command_control: Option<Vec<String>>,
    pub mcp_command_tools: Option<Vec<String>>,
    /// Test override: extra/overriding env entries for the MCP bridge processes.
    pub mcp_env_extra: BTreeMap<String, String>,
    /// Test override: policy hook URL (default `<workbench_url>/api/agent-hooks/pre-tool`).
    pub hook_url_override: Option<String>,
    /// Test override: prompt contents instead of reading `prompts_dir`.
    pub prompts_override: Option<PromptSet>,
}

impl HclOptions {
    pub fn from_state(state: &AppState) -> Self {
        let settings = state.settings();
        let exe = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| state.config.bind.clone());
        // Agent token budgets come from the persisted Settings (user-editable;
        // "unlimited" omits the limit in HCL). There is no subagent-spawn limit:
        // `max_children` is always unlimited (u32::MAX). Per-run token/wall/re-prompt
        // caps are enforced by the supervisor.
        let planner_max_children = u32::MAX;
        Self {
            exe,
            workbench_url: state.config.workbench_url(),
            llm_base_url: settings.llm_base_url,
            llm_model: settings.llm_model,
            prompts_dir: state.config.prompts_dir.clone(),
            worker_count: planner_max_children,
            goals_max_tokens: settings.agent_goals_token_budget,
            planner_max_tokens: settings.agent_planner_token_budget,
            worker_max_tokens: settings.agent_worker_token_budget,
            reverse_max_tokens: settings.agent_reverse_token_budget,
            retester_max_tokens: settings.agent_retester_token_budget,
            hook_timeout: HOOK_TIMEOUT.to_string(),
            mcp_command_control: None,
            mcp_command_tools: None,
            mcp_env_extra: BTreeMap::new(),
            hook_url_override: None,
            prompts_override: None,
        }
    }

    pub fn mcp_control_command(&self) -> Vec<String> {
        self.mcp_command_control
            .clone()
            .unwrap_or_else(|| vec![self.exe.clone(), "agent-mcp".into(), "--role".into(), CONTROL_MCP.into()])
    }

    pub fn mcp_tools_command(&self) -> Vec<String> {
        self.mcp_command_tools
            .clone()
            .unwrap_or_else(|| vec![self.exe.clone(), "agent-mcp".into(), "--role".into(), TOOLS_MCP.into()])
    }

    pub fn hook_url(&self) -> String {
        self.hook_url_override
            .clone()
            .unwrap_or_else(|| format!("{}/api/agent-hooks/pre-tool", self.workbench_url.trim_end_matches('/')))
    }
}

/// Result of generating (and optionally writing) the cluster HCL.
#[derive(Debug, Clone)]
pub struct GeneratedCluster {
    pub hcl: String,
    /// Content hash covering HCL (prompts + model + hook + MCP definitions),
    /// role-scoped tool definitions and the prompt hash.
    pub hash: String,
    pub prompts_hash: String,
    pub model: String,
    pub worker_count: u32,
    pub hcl_path: PathBuf,
}

/// Render a Rust string as an HCL quoted string. Newlines and other control
/// characters are `\n`/`\uXXXX`-escaped (a quoted HCL string cannot contain
/// literal newlines), and HCL interpolation starts (`${`, `%{`) are doubled.
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '$' if chars.peek() == Some(&'{') => {
                out.push_str("$${");
                chars.next();
            }
            '%' if chars.peek() == Some(&'{') => {
                out.push_str("%%{");
                chars.next();
            }
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn list_literal(items: &[&str]) -> String {
    let parts: Vec<String> = items.iter().map(|s| quote(s)).collect();
    format!("[{}]", parts.join(", "))
}

fn command_literal(cmd: &[String]) -> String {
    let parts: Vec<String> = cmd.iter().map(|s| quote(s)).collect();
    format!("[{}]", parts.join(", "))
}

fn env_block(opts: &HclOptions) -> String {
    let mut env: BTreeMap<String, String> = BTreeMap::new();
    env.insert(
        "LOOPHOLE_WORKBENCH_URL".to_string(),
        opts.workbench_url.clone(),
    );
    env.insert(
        "LOOPHOLE_AGENT_MCP_TOKEN".to_string(),
        "$LOOPHOLE_AGENT_MCP_TOKEN".to_string(),
    );
    // The stdio bridge must keep stdout pure JSON-RPC: silence tracing logs
    // (the workbench binary logs to stdout before dispatching `agent-mcp`).
    env.insert("RUST_LOG".to_string(), "off".to_string());
    // Test overrides win over the defaults (same key replaces).
    for (k, v) in &opts.mcp_env_extra {
        env.insert(k.clone(), v.clone());
    }
    let mut out = String::new();
    out.push_str("  env = {\n");
    for (k, v) in &env {
        // Env values may be `$VAR` references or literals; quote them literally.
        out.push_str(&format!("    {} = {}\n", k, quote(v)));
    }
    out.push_str("  }\n");
    out
}

fn mcp_block(name: &str, description: &str, command: &[String], idempotent: &[&str], opts: &HclOptions) -> String {
    format!(
        "mcp {name} {{\n  description = {desc}\n  command = {cmd}\n{env}  nodes = [\"local\"]\n  lazy = false\n  idempotent = {idem}\n}}\n",
        name = quote(name),
        desc = quote(description),
        cmd = command_literal(command),
        env = env_block(opts),
        idem = list_literal(idempotent),
    )
}

fn agent_block(
    name: &str,
    description: &str,
    system_prompt: &str,
    opts: &HclOptions,
    max_tokens: Option<u64>,
    max_depth: u32,
    max_children: u32,
    spawns: &[&str],
    compact_at: u64,
    grep_results: bool,
) -> String {
    let mut out = String::new();
    out.push_str(&format!("agent {} {{\n", quote(name)));
    out.push_str(&format!("  description = {}\n", quote(description)));
    out.push_str("  credential {\n");
    out.push_str("    env = \"LOOPHOLE_LLM_API_KEY\"\n");
    out.push_str(&format!("    base_url = {}\n", quote(&opts.llm_base_url)));
    out.push_str("  }\n");
    out.push_str(&format!("  model = {}\n", quote(&opts.llm_model)));
    out.push_str("  params = { temperature = 0.2 }\n");
    out.push_str(&format!("  system_prompt = {}\n", quote(system_prompt)));
    out.push_str("  nodes = [\"local\"]\n");
    out.push_str(&format!("  spawns = {}\n", list_literal(spawns)));
    out.push_str("  isolated = true\n");
    match max_tokens {
        // Omitted `max_tokens` = unlimited in subagent-net's Budget.
        Some(t) => out.push_str(&format!(
            "  budget = {{ max_tokens = {}, max_depth = {}, max_children = {} }}\n",
            t, max_depth, max_children
        )),
        None => out.push_str(&format!(
            "  budget = {{ max_depth = {}, max_children = {} }}\n",
            max_depth, max_children
        )),
    }
    out.push_str("  call_reasons = true\n");
    out.push_str(&format!("  hooks = [{}]\n", quote(POLICY_HOOK)));
    // Full-conversation history search (including compacted-away parts): the
    // built-in `search_history(pattern, page?)` tool. Enabled for every agent type.
    out.push_str("  search_history = true\n");
    if grep_results {
        out.push_str(&format!("  grep_results = {}\n", GREP_RESULTS_OVER));
    }
    out.push_str(&format!(
        "  compact = {{ at_tokens = {}, keep = {} }}\n",
        compact_at, COMPACT_KEEP
    ));
    out.push_str("}\n");
    out
}

fn mixture_block(name: &str, description: &str, agent: &str, mcp: &[&str]) -> String {
    format!(
        "mixture {name} {{\n  description = {desc}\n  agent = {agent}\n  mcp = {mcp}\n}}\n",
        name = quote(name),
        desc = quote(description),
        agent = quote(agent),
        mcp = list_literal(mcp),
    )
}

fn hook_block(url: &str, timeout: &str) -> String {
    // `credential` is a top-level field of the hook block; the env var is read
    // from the hub's (sidecar's) environment, never written in the HCL.
    format!(
        "hook {name} {{\n  on = \"pre_tool\"\n  tools = [\"control.*\", \"tools.*\"]\n  run {{\n    url = {url}\n  }}\n  credential = {{ header = \"Authorization\", env = \"LOOPHOLE_AGENT_HOOK_TOKEN\", prefix = \"Bearer \" }}\n  timeout = {timeout}\n  on_lost = \"deny\"\n}}\n",
        name = quote(POLICY_HOOK),
        url = quote(url),
        timeout = quote(timeout),
    )
}

/// Render the complete cluster HCL (pure; deterministic for the same options).
pub fn render(opts: &HclOptions, prompts: &PromptSet) -> String {
    let mut out = String::new();
    out.push_str("# Generated by freenet-loophole — workbench-managed cluster; do not edit by hand.\n");
    let worker_label = if opts.worker_count == u32::MAX {
        "unlimited".to_string()
    } else {
        opts.worker_count.to_string()
    };
    out.push_str(&format!(
        "# prompts_hash={} model={} worker_count={}\n",
        prompts.hash(),
        opts.llm_model,
        worker_label
    ));
    out.push('\n');
    out.push_str(&format!(
        "node \"local\" {{\n  capacity = 8\n}}\n\n"
    ));

    out.push_str(&mcp_block(
        CONTROL_MCP,
        "Loophole control tools: goals, constraints, intents, facts, findings, vectors, skills and testnet context.",
        &opts.mcp_control_command(),
        CONTROL_IDEMPOTENT,
        opts,
    ));
    out.push('\n');
    out.push_str(&mcp_block(
        TOOLS_MCP,
        "Loophole worker tools: sandbox execution, workspace, facts/findings, oracle vectors and evidence.",
        &opts.mcp_tools_command(),
        TOOLS_IDEMPOTENT,
        opts,
    ));
    out.push('\n');

    out.push_str(&agent_block(
        GOALS_AGENT,
        "Decomposes the operator goal into verifiable goals and explicit constraints.",
        &prompts.goals,
        opts,
        opts.goals_max_tokens,
        0,
        0,
        &[],
        GOALS_COMPACT_AT,
        false,
    ));
    out.push('\n');
    out.push_str(&agent_block(
        PLANNER_AGENT,
        "Plans intents, spawns workers, waits for reports, updates/proves goals.",
        &prompts.planner,
        opts,
        opts.planner_max_tokens,
        1,
        opts.worker_count,
        &[WORKER_MIXTURE, REVERSE_MIXTURE],
        PLANNER_COMPACT_AT,
        true,
    ));
    out.push('\n');
    out.push_str(&agent_block(
        WORKER_AGENT,
        "Executes one intent with sandboxed tools and records facts/evidence.",
        &prompts.worker,
        opts,
        opts.worker_max_tokens,
        0,
        0,
        &[],
        WORKER_COMPACT_AT,
        true,
    ));
    out.push('\n');
    out.push_str(&agent_block(
        REVERSE_AGENT,
        "Reverse-engineers Freenet contracts: WASM/source analysis, crate+node source, assets, lab probes and retest fixtures.",
        &prompts.reverse,
        opts,
        opts.reverse_max_tokens,
        0,
        0,
        &[],
        WORKER_COMPACT_AT,
        true,
    ));
    out.push('\n');
    out.push_str(&agent_block(
        RETESTER_AGENT,
        "Clean-room retester: independently re-verifies one finding from evidence/contract context and records a verdict with a negative control.",
        &prompts.retester,
        opts,
        opts.retester_max_tokens,
        0,
        0,
        &[],
        WORKER_COMPACT_AT,
        true,
    ));
    out.push('\n');

    out.push_str(&mixture_block(
        GOALS_MIXTURE,
        "Goal decomposition agent.",
        GOALS_AGENT,
        &[CONTROL_MCP],
    ));
    out.push_str(&mixture_block(
        PLANNER_MIXTURE,
        "Run planner agent.",
        PLANNER_AGENT,
        &[CONTROL_MCP],
    ));
    out.push_str(&mixture_block(
        WORKER_MIXTURE,
        "Intent worker agent.",
        WORKER_AGENT,
        &[TOOLS_MCP],
    ));
    out.push('\n');
    out.push_str(&mixture_block(
        REVERSE_MIXTURE,
        "Reverse-engineering worker agent (contract WASM/source analysis, assets, retest fixtures).",
        REVERSE_AGENT,
        &[TOOLS_MCP],
    ));
    out.push('\n');
    out.push_str(&mixture_block(
        RETESTER_MIXTURE,
        "Clean-room retester agent for finding re-verification.",
        RETESTER_AGENT,
        &[TOOLS_MCP],
    ));
    out.push('\n');
    out.push_str(&hook_block(&opts.hook_url(), &opts.hook_timeout));
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Hash of the generated cluster: HCL text + role-scoped tool definitions +
/// prompt hash. Tool definitions live in the workbench (not in the HCL), so
/// they are folded in explicitly.
pub fn cluster_hash(hcl: &str, prompts_hash: &str) -> String {
    let mut input = String::new();
    input.push_str(hcl);
    input.push_str("\n--prompts--\n");
    input.push_str(prompts_hash);
    input.push_str("\n--tools--\n");
    for role in [CONTROL_MCP, TOOLS_MCP] {
        let defs = crate::agent_mcp::tools::tool_defs(role);
        input.push_str(role);
        input.push(':');
        input.push_str(&serde_json::to_string(&defs).unwrap_or_default());
        input.push('\n');
    }
    sha256_hex(input.as_bytes())
}

/// Generate the cluster in memory (no files written).
pub fn generate(opts: &HclOptions) -> Result<GeneratedCluster> {
    let prompts = match &opts.prompts_override {
        Some(p) => p.clone(),
        None => PromptSet::load(&opts.prompts_dir)?,
    };
    let hcl = render(opts, &prompts);
    let prompts_hash = prompts.hash();
    let hash = cluster_hash(&hcl, &prompts_hash);
    Ok(GeneratedCluster {
        hcl,
        hash,
        prompts_hash,
        model: opts.llm_model.clone(),
        worker_count: opts.worker_count,
        hcl_path: PathBuf::new(),
    })
}

/// Write `cluster.hcl` (0600) under the subnet dir (0700) and record the
/// cluster in `subnet_cluster` (preserving a known applied version when the
/// hash is unchanged).
pub fn write_cluster(state: &AppState, opts: &HclOptions) -> Result<GeneratedCluster> {
    let mut gen = generate(opts)?;
    let dir = state.config.subnet_dir.clone();
    ensure_private_dir(&dir)?;
    let path = dir.join("cluster.hcl");
    write_private_file(&path, gen.hcl.as_bytes())?;
    gen.hcl_path = path.clone();
    let prev = state.db.get_subnet_cluster().ok().flatten();
    let version = prev.filter(|p| p.hash == gen.hash).and_then(|p| p.version);
    let record = SubnetCluster {
        version,
        hash: gen.hash.clone(),
        hcl_path: path.display().to_string(),
        applied_at: now_iso(),
        model: gen.model.clone(),
        prompts_hash: gen.prompts_hash.clone(),
    };
    state.db.save_subnet_cluster(&record)?;
    Ok(gen)
}

/// Set the cluster version reported by the hub after it applied the HCL.
pub fn record_version(state: &AppState, version: i64) -> Result<()> {
    let mut record = state
        .db
        .get_subnet_cluster()?
        .unwrap_or_default();
    record.version = Some(version);
    if record.applied_at.is_empty() {
        record.applied_at = now_iso();
    }
    state.db.save_subnet_cluster(&record)?;
    Ok(())
}

/// Create a directory with 0700 permissions (on Unix).
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path).with_context(|| format!("create dir {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Write a file with 0600 permissions (on Unix).
pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("write {}", path.display()))?;
    f.write_all(bytes)
        .with_context(|| format!("write {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_opts() -> (HclOptions, PromptSet) {
        let prompts = PromptSet {
            goals: "GOALS PROMPT\nline two with \"quotes\" and \\ backslash\n".into(),
            planner: "PLANNER PROMPT: `${not_interp}` and %{not_percent}".into(),
            worker: "WORKER PROMPT\n\tTabbed line\n".into(),
            reverse: "REVERSE PROMPT\nreconstruct + probe\n".into(),
            retester: "RETESTER PROMPT\nclean-room rules\n".into(),
        };
        let opts = HclOptions {
            exe: "/opt/loophole/freenet-loophole".into(),
            workbench_url: "http://127.0.0.1:8787".into(),
            llm_base_url: "https://api.deepseek.com/v1".into(),
            llm_model: "deepseek-chat".into(),
            prompts_dir: PathBuf::from("/nonexistent"),
            worker_count: 3,
            goals_max_tokens: Some(GOALS_MAX_TOKENS),
            planner_max_tokens: Some(PLANNER_MAX_TOKENS),
            worker_max_tokens: Some(WORKER_MAX_TOKENS),
            reverse_max_tokens: Some(REVERSE_MAX_TOKENS),
            retester_max_tokens: Some(RETESTER_MAX_TOKENS),
            hook_timeout: HOOK_TIMEOUT.into(),
            mcp_command_control: None,
            mcp_command_tools: None,
            mcp_env_extra: BTreeMap::new(),
            hook_url_override: None,
            prompts_override: Some(prompts.clone()),
        };
        (opts, prompts)
    }

    #[test]
    fn renders_all_blocks_and_prompts() {
        let (opts, prompts) = sample_opts();
        let gen = generate(&opts).unwrap();
        let hcl = &gen.hcl;
        for needle in [
            "node \"local\"",
            "capacity = 8",
            "mcp \"control\"",
            "mcp \"tools\"",
            "agent-mcp",
            "\"--role\", \"control\"",
            "\"--role\", \"tools\"",
            "LOOPHOLE_WORKBENCH_URL = \"http://127.0.0.1:8787\"",
            "LOOPHOLE_AGENT_MCP_TOKEN = \"$LOOPHOLE_AGENT_MCP_TOKEN\"",
            "RUST_LOG = \"off\"",
            "agent \"loophole-goals\"",
            "agent \"loophole-planner\"",
            "agent \"loophole-worker\"",
            "agent \"loophole-reverse\"",
            "agent \"loophole-retester\"",
            "mixture \"goals\"",
            "mixture \"planner\"",
            "mixture \"worker\"",
            "mixture \"reverse\"",
            "mixture \"retester\"",
            "hook \"loophole-policy\"",
            "on = \"pre_tool\"",
            "tools = [\"control.*\", \"tools.*\"]",
            "url = \"http://127.0.0.1:8787/api/agent-hooks/pre-tool\"",
            "env = \"LOOPHOLE_AGENT_HOOK_TOKEN\"",
            "prefix = \"Bearer \"",
            "timeout = \"10s\"",
            "on_lost = \"deny\"",
            "spawns = [\"worker\", \"reverse\"]",
            "isolated = true",
            "call_reasons = true",
            "grep_results = 16000",
            "max_children = 3",
            "max_depth = 1",
            &format!(
                "budget = {{ max_tokens = {}, max_depth = 1, max_children = 3 }}",
                PLANNER_MAX_TOKENS
            ),
            "credential {",
            "env = \"LOOPHOLE_LLM_API_KEY\"",
            "base_url = \"https://api.deepseek.com/v1\"",
            "model = \"deepseek-chat\"",
            "lazy = false",
        ] {
            assert!(hcl.contains(needle), "missing {needle:?} in:\n{hcl}");
        }
        assert_eq!(gen.model, "deepseek-chat");
        assert_eq!(gen.worker_count, 3);
        assert_eq!(gen.prompts_hash, prompts.hash());
        // Prompt content is embedded (escaped) in system_prompt.
        assert!(hcl.contains("GOALS PROMPT\\nline two with \\\"quotes\\\" and \\\\ backslash\\n"));
        // HCL interpolation sequences in prompts are doubled.
        assert!(hcl.contains("`$${not_interp}`"));
        assert!(hcl.contains("%%{not_percent}"));
        assert!(!hcl.contains("nested ${"));
    }

    #[test]
    fn unlimited_budgets_omit_max_tokens_and_allow_unlimited_children() {
        let (mut opts, _) = sample_opts();
        opts.goals_max_tokens = None;
        opts.planner_max_tokens = None;
        opts.worker_max_tokens = None;
        opts.reverse_max_tokens = None;
        opts.retester_max_tokens = None;
        opts.worker_count = u32::MAX;
        let gen = generate(&opts).unwrap();
        let hcl = &gen.hcl;
        assert!(!hcl.contains("max_tokens ="), "unlimited budgets must omit max_tokens:\n{hcl}");
        assert!(hcl.contains("budget = { max_depth = 0, max_children = 0 }"));
        assert!(hcl.contains("budget = { max_depth = 1, max_children = 4294967295 }"));
        assert!(hcl.contains("worker_count=unlimited"), "header should show unlimited");
        // Finite budgets still render max_tokens and hash differently.
        let (finite, _) = sample_opts();
        let f = generate(&finite).unwrap();
        assert!(f.hcl.contains("budget = { max_tokens = 8000000, max_depth = 1, max_children = 3 }"));
        assert_ne!(gen.hash, f.hash);
    }

    #[test]
    fn from_state_uses_persisted_agent_budget_settings() {
        let dir = std::env::temp_dir().join(format!(
            "loophole-hcl-settings-{}-{}",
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
        let state = crate::state::AppState::new(cfg).unwrap();

        // Defaults.
        let o = HclOptions::from_state(&state);
        assert_eq!(o.goals_max_tokens, Some(GOALS_MAX_TOKENS));
        assert_eq!(o.planner_max_tokens, Some(PLANNER_MAX_TOKENS));
        assert_eq!(
            o.worker_max_tokens, None,
            "workers have no per-type cap by default (max_tokens omitted, no 2M cap)"
        );
        assert_eq!(
            o.reverse_max_tokens, None,
            "reverse workers have no per-type cap by default (no 3M cap)"
        );
        assert_eq!(o.retester_max_tokens, Some(RETESTER_MAX_TOKENS));
        assert_eq!(o.worker_count, u32::MAX, "no subagent-spawn limit by default");
        // The generated HCL: worker/reverse budgets omit max_tokens (no per-type
        // cap; in bounded mode subagent-net derives their share from the planner
        // tree), while the planner keeps its finite tree budget (the supervisor
        // tops it up to the run token budget at spawn when that is larger).
        let mut default_opts = o.clone();
        let (_, prompts) = sample_opts();
        default_opts.prompts_override = Some(prompts);
        let default_hcl = generate(&default_opts).unwrap().hcl;
        assert!(
            default_hcl.contains(&format!(
                "budget = {{ max_tokens = {}, max_depth = 1, max_children = 4294967295 }}",
                PLANNER_MAX_TOKENS
            )),
            "planner keeps its finite tree budget"
        );
        assert!(
            default_hcl.matches("budget = { max_depth = 0, max_children = 0 }").count() == 2,
            "worker and reverse omit max_tokens (no per-type cap) by default:\n{default_hcl}"
        );

        // Custom finite token budgets; max_children stays unlimited (no spawn cap).
        state.db.set_setting("agent_goals_token_budget", "111000").unwrap();
        state.db.set_setting("agent_planner_token_budget", "2220000").unwrap();
        state.db.set_setting("agent_worker_token_budget", "333000").unwrap();
        let o = HclOptions::from_state(&state);
        assert_eq!(o.goals_max_tokens, Some(111_000));
        assert_eq!(o.planner_max_tokens, Some(2_220_000));
        assert_eq!(o.worker_max_tokens, Some(333_000));
        assert_eq!(o.worker_count, u32::MAX);

        // Unlimited.
        state.db.set_setting("agent_goals_token_budget", "unlimited").unwrap();
        state.db.set_setting("agent_planner_token_budget", "unlimited").unwrap();
        state.db.set_setting("agent_worker_token_budget", "unlimited").unwrap();
        state.db.set_setting("agent_reverse_token_budget", "unlimited").unwrap();
        state.db.set_setting("agent_retester_token_budget", "unlimited").unwrap();
        let mut o = HclOptions::from_state(&state);
        assert_eq!(o.goals_max_tokens, None);
        assert_eq!(o.planner_max_tokens, None);
        assert_eq!(o.worker_max_tokens, None);
        assert_eq!(o.reverse_max_tokens, None);
        assert_eq!(o.retester_max_tokens, None);
        assert_eq!(o.worker_count, u32::MAX);
        // Tests must not depend on the repo prompt files being present.
        let (_, prompts) = sample_opts();
        o.prompts_override = Some(prompts);
        let hcl = generate(&o).unwrap().hcl;
        assert!(!hcl.contains("max_tokens ="));
        assert!(hcl.contains("max_children = 4294967295"));
        assert_eq!(
            hcl.matches("search_history = true").count(),
            5,
            "search_history must be enabled on every agent type"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quote_escapes_and_interpolation() {
        assert_eq!(quote("plain"), "\"plain\"");
        assert_eq!(quote("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(quote("line1\nline2"), "\"line1\\nline2\"");
        assert_eq!(quote("${x} %{y}"), "\"$${x} %%{y}\"");
        assert_eq!(quote("\u{0001}"), "\"\\u0001\"");
        // A literal `$` not followed by `{` stays as-is.
        assert_eq!(quote("$VAR"), "\"$VAR\"");
    }

    #[test]
    fn hash_is_stable_and_sensitive_to_prompts_model_and_tools() {
        let (opts, prompts) = sample_opts();
        let a = generate(&opts).unwrap();
        let b = generate(&opts).unwrap();
        assert_eq!(a.hash, b.hash, "hash must be deterministic");
        assert_eq!(a.hcl, b.hcl, "HCL rendering must be deterministic");
        assert_eq!(a.hash.len(), 64);

        let mut changed = opts.clone();
        changed.llm_model = "deepseek-reasoner".into();
        let c = generate(&changed).unwrap();
        assert_ne!(a.hash, c.hash);

        let mut changed_prompts = opts.clone();
        changed_prompts.prompts_override = Some(PromptSet {
            worker: prompts.worker.clone() + "extra\n",
            ..prompts.clone()
        });
        let d = generate(&changed_prompts).unwrap();
        assert_ne!(a.hash, d.hash);
        assert_ne!(a.prompts_hash, d.prompts_hash);

        // A model change changes the system prompts' embedded model and hash.
        let mut mcp_changed = opts.clone();
        mcp_changed.mcp_env_extra.insert("EXTRA".into(), "1".into());
        let e = generate(&mcp_changed).unwrap();
        assert_ne!(a.hash, e.hash);

        // Directly changing the tools folded into the hash changes it.
        let h1 = cluster_hash("same-hcl", "same-prompts");
        let h2 = cluster_hash("same-hcl", "same-prompts");
        assert_eq!(h1, h2);
        let h3 = cluster_hash("other-hcl", "same-prompts");
        assert_ne!(h1, h3);
    }

    #[test]
    fn test_overrides_replace_mcp_commands_env_and_hook_url() {
        let (mut opts, _) = sample_opts();
        opts.mcp_command_control = Some(vec!["/usr/bin/python3".into(), "/tmp/mock_mcp.py".into(), "--role".into(), "control".into()]);
        opts.mcp_command_tools = Some(vec!["/usr/bin/python3".into(), "/tmp/mock_mcp.py".into(), "--role".into(), "tools".into()]);
        opts.mcp_env_extra.insert("LOOPHOLE_WORKBENCH_URL".into(), "http://127.0.0.1:9999".into());
        opts.mcp_env_extra.insert("LOOPHOLE_MOCK_TOOL_URL".into(), "http://127.0.0.1:9999/__mock".into());
        opts.hook_url_override = Some("http://127.0.0.1:9999/hook".into());
        let hcl = generate(&opts).unwrap().hcl;
        assert!(hcl.contains("[\"/usr/bin/python3\", \"/tmp/mock_mcp.py\", \"--role\", \"control\"]"));
        assert!(hcl.contains("LOOPHOLE_MOCK_TOOL_URL = \"http://127.0.0.1:9999/__mock\""));
        assert!(hcl.contains("url = \"http://127.0.0.1:9999/hook\""));
        // No duplicate env key: the override replaces the default.
        assert_eq!(hcl.matches("LOOPHOLE_WORKBENCH_URL =").count(), 2, "one per mcp block");
        assert!(hcl.contains("LOOPHOLE_WORKBENCH_URL = \"http://127.0.0.1:9999\""));
        assert!(!hcl.contains("http://127.0.0.1:8787"));
    }

    #[test]
    fn registry_and_policy_tool_lists_match() {
        use crate::agent_mcp::tools::tool_defs;
        use std::collections::BTreeSet;
        let names = |role: &str| -> BTreeSet<String> {
            tool_defs(role)
                .iter()
                .filter_map(|t| t["name"].as_str().map(ToString::to_string))
                .collect()
        };
        let control = names("control");
        let tools = names("tools");
        let hcl_control: BTreeSet<String> = CONTROL_TOOLS.iter().map(|s| s.to_string()).collect();
        let hcl_tools: BTreeSet<String> = TOOLS_TOOLS.iter().map(|s| s.to_string()).collect();
        assert_eq!(control, hcl_control, "CONTROL_TOOLS must equal the control tool registry");
        assert_eq!(tools, hcl_tools, "TOOLS_TOOLS must equal the tools tool registry");
        for name in CONTROL_IDEMPOTENT {
            assert!(hcl_control.contains(*name), "CONTROL_IDEMPOTENT has unknown tool {name}");
        }
        for name in TOOLS_IDEMPOTENT {
            assert!(hcl_tools.contains(*name), "TOOLS_IDEMPOTENT has unknown tool {name}");
        }
        for name in [
            "testnet_create",
            "testnet_restart",
            "fetch_crate_source",
            "crate_source_list",
            "skill_resource",
            "asset_capture_real",
            "asset_import",
            "retest_start",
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
        ] {
            assert!(hcl_control.contains(name), "control must allow {name}");
            assert!(hcl_tools.contains(name), "tools must allow {name}");
        }
        for name in ["retest_context", "retest_record_result", "evidence_write"] {
            assert!(!hcl_control.contains(name), "control must not expose {name}");
            assert!(hcl_tools.contains(name), "tools must expose {name}");
        }
        // Shared Chromium browser tools: tools role only (worker/reverse), never control
        // (goals/planner) and never idempotent (page state can change between calls).
        for name in crate::browser::tools::TOOL_NAMES {
            assert!(!hcl_control.contains(*name), "control must not expose {name}");
            assert!(hcl_tools.contains(*name), "tools must expose {name}");
            assert!(
                !CONTROL_IDEMPOTENT.contains(name),
                "control idempotent must not include browser tool {name}"
            );
            assert!(
                !TOOLS_IDEMPOTENT.contains(name),
                "tools idempotent must not include browser tool {name}"
            );
        }
        assert_eq!(hcl_control.len(), 63, "control tool count");
        assert_eq!(hcl_tools.len(), 72, "tools tool count");
        // Restarting replaces nodes and the run root, so it is never idempotent.
        for name in [
            "testnet_create",
            "testnet_stop",
            "testnet_resize",
            "testnet_restart",
            "testnet_import",
        ] {
            assert!(!CONTROL_IDEMPOTENT.contains(&name), "mutating {name} must not be idempotent");
            assert!(!TOOLS_IDEMPOTENT.contains(&name), "mutating {name} must not be idempotent");
        }
        // Shared code-artifact tools are exposed on both servers (planner/worker/
        // reverse); the policy + dispatch retester allowlist gates the clean-room
        // retester (see subnet::policy::tests).
        for name in [
            "artifact_list",
            "artifact_get",
            "artifact_materialize",
            "artifact_create",
            "artifact_version_add",
            "artifact_update",
        ] {
            assert!(hcl_control.contains(name), "control must expose {name}");
            assert!(hcl_tools.contains(name), "tools must expose {name}");
        }
        assert!(CONTROL_IDEMPOTENT.contains(&"skill_resource"));
        assert!(TOOLS_IDEMPOTENT.contains(&"retest_context"));
        for name in ["vector_get", "vector_validate", "lab_instance_state"] {
            assert!(CONTROL_IDEMPOTENT.contains(&name), "control idempotent must include {name}");
            assert!(TOOLS_IDEMPOTENT.contains(&name), "tools idempotent must include {name}");
        }
        for name in ["artifact_list", "artifact_get"] {
            assert!(CONTROL_IDEMPOTENT.contains(&name), "control idempotent must include {name}");
            assert!(TOOLS_IDEMPOTENT.contains(&name), "tools idempotent must include {name}");
        }
        for name in ["artifact_materialize", "artifact_create", "artifact_version_add", "artifact_update"] {
            assert!(!CONTROL_IDEMPOTENT.contains(&name), "mutating {name} must not be idempotent");
            assert!(!TOOLS_IDEMPOTENT.contains(&name), "mutating {name} must not be idempotent");
        }
    }

    #[test]
    fn prompt_set_loads_from_dir_and_rejects_missing() {
        let dir = std::env::temp_dir().join(format!("lp-hcl-prompts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("goals.md"), "g").unwrap();
        std::fs::write(dir.join("planner.md"), "p").unwrap();
        std::fs::write(dir.join("worker.md"), "w").unwrap();
        std::fs::write(dir.join("reverse.md"), "r").unwrap();
        std::fs::write(dir.join("retester.md"), "t").unwrap();
        let p = PromptSet::load(&dir).unwrap();
        assert_eq!(
            (p.goals.as_str(), p.planner.as_str(), p.worker.as_str(), p.reverse.as_str(), p.retester.as_str()),
            ("g", "p", "w", "r", "t")
        );
        std::fs::remove_file(dir.join("worker.md")).unwrap();
        assert!(PromptSet::load(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
