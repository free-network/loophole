//! MCP-ready `retest_*` tools.
//!
//! The lead's agent tool registry (`src/agent_mcp/tools.rs`) appends [`tool_specs`] to the
//! registry (retest_context/retest_record_result are tools-role-only, the rest both roles)
//! and routes calls to [`dispatch`] from the MCP bridge:
//!
//! ```ignore
//! let out = crate::retest::tools::dispatch(
//!     &state, &caller.run_id, &caller.agent_id, &caller.agent_role,
//!     caller.run.subnet_tenant.as_deref(), name, &args,
//! ).await;
//! ```
//!
//! Security:
//! * run-scoped callers (`caller_run_id` non-empty) may only start/get/cancel retests whose
//!   finding belongs to that run (`finding.run_id` is `None` or equal to the caller's run) and
//!   only list retests of their own run's findings;
//! * a clean-room retester (`caller_role == "retester"`, tenant `retest:<id>`) may only call
//!   `retest_context` / `retest_record_result`, only for its own retest id, and only with its
//!   assigned agent id (when one is recorded); management tools reject retester callers;
//! * `retest_start` rejects `auto_clean_room` for agents (auto retests are created by
//!   [`super::runner::maybe_auto_clean_room`]);
//! * `retest_record_result` requires a negative/baseline control description for `reproduced`
//!   and `fixed`, and validates every cited evidence id; finished retests are immutable;
//! * `retest_context` returns only the redacted context built in
//!   [`super::runner::build_retest_context`] — never finding writeup fields.
//!
//! `_display` / `_reason` arguments are stripped by the registry before dispatch; this module
//! ignores unknown arguments. Errors are human-readable strings with the workbench data
//! directory replaced by `<data>`.

use super::runner::{
    apply_retest_verdict, build_retest_context, cancel_retest, emit_retest, list_retests_view,
    parse_mode, retest_view, start_retest_created, RetestFilters, StartRetestRequest,
};
use super::{MAX_EVIDENCE_IDS, MAX_NEGATIVE_CONTROL_CHARS, MAX_SUMMARY_CHARS};
use crate::model::*;
use crate::state::AppState;
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::sync::Arc;

const TOOL_NAMES: &[&str] = &[
    "retest_start",
    "retest_list",
    "retest_get",
    "retest_cancel",
    "retest_context",
    "retest_record_result",
];

/// Names of the MCP retest tools (in registry order).
pub fn tool_names() -> &'static [&'static str] {
    TOOL_NAMES
}

// ---------------------------------------------------------------------------
// Schema helpers (self-contained so this module does not depend on agent_mcp)
// ---------------------------------------------------------------------------

fn s(desc: &str) -> Value {
    json!({"type": "string", "description": desc})
}
fn sa(desc: &str) -> Value {
    json!({"type": "array", "items": {"type": "string"}, "description": desc})
}
fn obj(properties: Value, required: &[&str]) -> Value {
    let mut m = Map::new();
    m.insert("type".into(), json!("object"));
    m.insert("properties".into(), properties);
    if !required.is_empty() {
        m.insert("required".into(), json!(required));
    }
    m.insert("additionalProperties".into(), json!(false));
    Value::Object(m)
}

const START_MODE_VALUES: &[&str] = &["fix", "clean_room"];
const VERDICT_VALUES: &[&str] = &["reproduced", "fixed", "inconclusive"];

/// `(name, description, inputSchema)` entries for the lead's registry. The registry injects
/// `_display`; it is intentionally not part of these schemas.
pub fn tool_specs() -> Vec<(String, String, Value)> {
    let mut specs: Vec<(String, String, Value)> = Vec::new();

    specs.push((
        "retest_start".into(),
        "Start a retest of a confirmed finding. mode=fix (default) re-runs the finding's oracle vector against a chosen asset version/deployment imported into a fresh lab testnet — pick a fixed/uploaded/real-world version to verify a fix, or the affected version to reproduce; the verdict is applied to the finding automatically. mode=clean_room prepares a dedicated lab testnet + fresh instance and spawns an independent restricted clean-room retester agent that records its own verdict via retest_context/retest_record_result. Auto clean-room retests are created automatically by the workbench when the clean_room_retest setting applies; agents cannot request mode=auto_clean_room. An active retest for the same finding+mode is returned instead of starting a duplicate. Returns the retest row (view); poll retest_get for status/verdict. Lab-only: never touches the live node on :7509.".into(),
        obj(
            json!({
                "finding_id": s("Finding id to retest (e.g. finding_… / FDA-…; a finding of this run, or an unscoped manual finding)."),
                "mode": {
                    "type": "string",
                    "enum": START_MODE_VALUES,
                    "default": "fix",
                    "description": "Retest mode: 'fix' = oracle re-run against a chosen/fixed asset version in a fresh lab testnet (regression verification); 'clean_room' = independent restricted retester agent that only sees a redacted context and records its own verdict. Default 'fix'."
                },
                "version_id": s("Asset version to import and test (optional; e.g. a fixed or uploaded version). Defaults to the finding's affected/linked version, its instance deployment, or the vector target's seeded asset."),
                "deployment_id": s("Asset deployment to import and test (optional; mutually consistent with version_id). Use a real-world capture or lab deployment."),
                "asset_id": s("Asset to retest (optional; when the asset has exactly one version or the finding links a version of it)."),
                "testnet_id": s("Existing LIVE lab testnet to import the fresh instance into (optional). Omit to create a fresh lab testnet for this retest (preferred)."),
                "notes": s("Optional operator/agent notes recorded on the retest (max 4000 chars).")
            }),
            &["finding_id"],
        ),
    ));

    specs.push((
        "retest_list".into(),
        "List retests (newest first) with mode, status, verdict, target asset/version and linked finding summary. Filter by finding_id and/or asset_id; limit defaults to 20 (max 100). Run-scoped agents only see retests of their own run's findings (or unscoped findings); clean-room retesters cannot call this.".into(),
        obj(
            json!({
                "finding_id": s("Only retests of this finding."),
                "asset_id": s("Only retests targeting this asset."),
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "default": 20,
                    "description": "Maximum number of retests to return (default 20, max 100)."
                }
            }),
            &[],
        ),
    ));

    specs.push((
        "retest_get".into(),
        "Get one retest's full view: mode, status, verdict, target asset/version/deployment/testnet/instance, agent id, summary, negative control, evidence ids, before/after snapshots, error, linked finding summary (id, code, title, status, severity, run_id) and transcript availability. Run-scoped agents may only read retests of their own run's findings. Read-only.".into(),
        obj(
            json!({
                "retest_id": s("Retest id (retest_…).")
            }),
            &["retest_id"],
        ),
    ));

    specs.push((
        "retest_cancel".into(),
        "Cancel an active (pending/running) retest. Terminal retests cannot be cancelled (history is immutable). Cancelling a clean-room retest also stops its retester agent tree (best effort). Run-scoped agents may only cancel retests of their own run's findings.".into(),
        obj(
            json!({
                "retest_id": s("Retest id (retest_…).")
            }),
            &["retest_id"],
        ),
    ));

    specs.push((
        "retest_context".into(),
        "Clean-room retester only — call this FIRST and use it as your only task context. Returns the prepared lab retest context: asset/version/deployment (params, code hashes, state hash — no notes/metadata), the prepared lab testnet cluster (id + cluster name, node ws URLs/ports, sandbox reachability) and instance, the target vector id and catalog entry, bounded evidence previews (text or hex, no metadata), constraints and verdict rules. It intentionally does NOT contain the finding title, summary, class, severity, root cause, remediation, exploit steps, notes, report, before/after snapshots or any other finding writeup.".into(),
        obj(
            json!({
                "retest_id": s("Your retest id (the one in your retest:<id> tenant / task prompt). Required; only your own retest id is accepted.")
            }),
            &["retest_id"],
        ),
    ));

    specs.push((
        "retest_record_result".into(),
        "Clean-room retester only — record your verdict for your retest, ONCE, when the execution is complete. verdict=reproduced (the target vector still proves the issue on the prepared target), fixed (the oracle ran and did not prove it, and the baseline control passes) or inconclusive (you cannot determine; explain what blocked you). reproduced/fixed require a negative_control description of the baseline/control you actually executed. evidence_ids must exist and belong to this retest/finding (e.g. ids returned by your own vector_run/sandbox_exec); summary states target, what you ran, observations, control result and verdict rationale. Applies the verdict to the finding (fixed ⇒ finding status fixed + fixed-version link + evidence; reproduced ⇒ note/evidence; inconclusive ⇒ note only). Finished retests are immutable.".into(),
        obj(
            json!({
                "retest_id": s("Your retest id."),
                "verdict": {
                    "type": "string",
                    "enum": VERDICT_VALUES,
                    "description": "reproduced | fixed | inconclusive."
                },
                "summary": s("Non-empty factual account of what you ran and observed (target/version/instance, commands/vector, state hashes/counts, control and result, verdict rationale); max 8000 chars."),
                "evidence_ids": sa("Evidence ids from your own vector_run/sandbox_exec runs (or the finding's evidence); each must exist and belong to this retest/finding. Optional, but cite your evidence."),
                "negative_control": s("Description of the negative/baseline control you actually ran and its result (required and non-empty for verdict 'reproduced' or 'fixed'; optional for 'inconclusive').")
            }),
            &["retest_id", "verdict", "summary"],
        ),
    ));

    specs
}

// ---------------------------------------------------------------------------
// Argument helpers
// ---------------------------------------------------------------------------

fn req_string(args: &Value, key: &str) -> Result<String, String> {
    match args.get(key) {
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                Err(format!("argument '{key}' must not be empty"))
            } else {
                Ok(t.to_string())
            }
        }
        Some(_) => Err(format!("argument '{key}' must be a string")),
        None => Err(format!("missing required argument '{key}'")),
    }
}

fn opt_string(args: &Value, key: &str) -> Result<Option<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let t = s.trim();
            Ok(if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            })
        }
        Some(_) => Err(format!("argument '{key}' must be a string")),
    }
}

fn opt_usize(args: &Value, key: &str) -> Result<Option<usize>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(|n| Some(n as usize))
            .ok_or_else(|| format!("argument '{key}' must be a non-negative integer")),
    }
}

fn opt_string_array(args: &Value, key: &str) -> Result<Option<Vec<String>>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            let mut out: Vec<String> = Vec::new();
            for (i, item) in items.iter().enumerate() {
                let raw = item
                    .as_str()
                    .ok_or_else(|| format!("argument '{key}[{i}]' must be a string"))?
                    .trim();
                if raw.is_empty() {
                    return Err(format!("argument '{key}[{i}]' must not be empty"));
                }
                if !out.iter().any(|x| x == raw) {
                    out.push(raw.to_string());
                }
            }
            Ok(Some(out))
        }
        Some(_) => Err(format!("argument '{key}' must be an array of strings")),
    }
}

fn err_str(e: anyhow::Error) -> String {
    format!("{e:#}")
}

fn is_retester_caller(role: &str, tenant: Option<&str>) -> bool {
    role == "retester" || tenant.is_some_and(|t| t.starts_with("retest:"))
}

// ---------------------------------------------------------------------------
// Ownership / retester guards
// ---------------------------------------------------------------------------

/// Run-scoped callers may only touch findings of their own run (or unscoped manual
/// findings). Operator/HTTP callers pass an empty `caller_run_id`.
fn ensure_finding_owned(finding: &Finding, caller_run: &str, tool: &str) -> Result<(), String> {
    if caller_run.is_empty() {
        return Ok(());
    }
    match finding
        .run_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(run) if run != caller_run => Err(format!(
            "finding '{}' belongs to another run ({run}); {tool} only touches findings of this run",
            finding.id
        )),
        _ => Ok(()),
    }
}

fn ensure_retest_owned(
    state: &AppState,
    retest: &Retest,
    caller_run: &str,
    tool: &str,
) -> Result<(), String> {
    if caller_run.is_empty() {
        return Ok(());
    }
    match state.db.get_finding(&retest.finding_id) {
        Ok(Some(f)) => ensure_finding_owned(&f, caller_run, tool),
        Ok(None) => Err(format!(
            "cannot verify ownership of retest '{}': its finding '{}' was not found",
            retest.id, retest.finding_id
        )),
        Err(e) => Err(format!(
            "cannot verify ownership of retest '{}': {e:#}",
            retest.id
        )),
    }
}

/// Clean-room retester ownership: the call must come from the retester role, carry a matching
/// `retest:<id>` tenant (or an agent id matching the assigned retester), and — when the retest
/// row has an assigned agent — from that exact agent.
fn verify_retester_ownership(
    retest: &Retest,
    caller_agent: &str,
    tenant: Option<&str>,
    tool: &str,
) -> Result<(), String> {
    let assigned = retest
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match tenant {
        Some(t) if !t.starts_with("retest:") => {
            return Err(format!(
                "{tool} requires the clean-room retester's retest:<id> tenant context (got tenant '{t}')"
            ));
        }
        Some(t) => {
            let rid = t.trim_start_matches("retest:").trim();
            if rid != retest.id {
                return Err(format!(
                    "retest '{}' is not this clean-room retester's retest (tenant '{t}')",
                    retest.id
                ));
            }
        }
        None => {
            if assigned.is_none() {
                return Err(format!(
                    "{tool} requires the clean-room retester's retest:<id> tenant context"
                ));
            }
        }
    }
    if let Some(expected) = assigned {
        if caller_agent != expected {
            return Err(format!(
                "agent '{}' is not the retester assigned to retest '{}'",
                caller_agent, retest.id
            ));
        }
    } else if caller_agent.is_empty() {
        return Err(format!(
            "{tool} could not verify the calling retester (missing agent id)"
        ));
    }
    Ok(())
}

/// Accepted evidence for a clean-room verdict: linked to the retest/finding, produced by the
/// retester's own probes/oracle runs, attached to the finding's oracle finding
/// (`details["oracle_finding_id"]`) or to findings of the same vector in the finding's run.
/// Unrelated evidence (another finding/run) is rejected.
fn evidence_accessible_for_retest(
    state: &AppState,
    finding: &Finding,
    retest: &Retest,
    caller_agent: &str,
    ev: &Evidence,
) -> Result<bool, String> {
    if retest.evidence_ids.iter().any(|x| x == &ev.id) {
        return Ok(true);
    }
    if finding.evidence_ids.iter().any(|x| x == &ev.id) {
        return Ok(true);
    }
    if ev.finding_id.as_deref() == Some(finding.id.as_str()) {
        return Ok(true);
    }
    if ev.run_id.as_deref() == Some(retest.id.as_str()) {
        return Ok(true);
    }
    let run_id = finding
        .run_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(retest.id.as_str())
        .to_string();
    let agent = !caller_agent.is_empty();
    if agent && ev.metadata.get("agent_id").and_then(Value::as_str) == Some(caller_agent) {
        return Ok(true);
    }
    let oracle_finding_id = finding
        .details
        .get("oracle_finding_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut oracle_run_ids: HashSet<String> = HashSet::new();
    if let Some(rid) = finding
        .details
        .get("oracle_run_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        oracle_run_ids.insert(rid.to_string());
    }
    if agent {
        if let Ok(calls) = state.db.list_tool_calls(&run_id) {
            for t in calls {
                if t.subnet_agent_id != caller_agent {
                    continue;
                }
                let hit = t.stdout_evidence_id.as_deref() == Some(ev.id.as_str())
                    || t.stderr_evidence_id.as_deref() == Some(ev.id.as_str())
                    || t.artifact_ids.iter().any(|x| x == &ev.id)
                    || t.sandbox
                        .get("evidence_ids")
                        .and_then(Value::as_array)
                        .map(|a| a.iter().any(|x| x.as_str() == Some(ev.id.as_str())))
                        .unwrap_or(false);
                if hit {
                    return Ok(true);
                }
            }
        }
    }
    // Oracle runs referenced by the finding or its run's vector_run calls for the same vector.
    if let Ok(calls) = state.db.list_tool_calls(&run_id) {
        for t in calls {
            let vector_hit = finding.vector_id.as_deref().is_some_and(|vid| {
                t.args.get("vector_id").and_then(Value::as_str) == Some(vid)
                    || t.sandbox.get("vector_id").and_then(Value::as_str) == Some(vid)
            });
            if !vector_hit {
                continue;
            }
            if let Some(rid) = t
                .sandbox
                .get("oracle_run_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                oracle_run_ids.insert(rid.to_string());
            }
        }
    }
    if let Some(fid) = ev.finding_id.as_deref() {
        if let Some(owner) = state.db.get_finding(fid).map_err(err_str)? {
            if owner.run_id.as_deref() == Some(retest.id.as_str()) {
                return Ok(true);
            }
            if agent && owner.details.get("agent_id").and_then(Value::as_str) == Some(caller_agent) {
                return Ok(true);
            }
            if oracle_finding_id.as_deref() == Some(owner.id.as_str()) {
                return Ok(true);
            }
            if let Some(rid) = owner
                .details
                .get("oracle_run_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                oracle_run_ids.insert(rid.to_string());
            }
            // Evidence of a finding for the same vector in the same run is related oracle
            // evidence (e.g. the raw finding a `vector_run` confirmed).
            let same_vector = finding.vector_id.is_some()
                && owner.vector_id.as_deref() == finding.vector_id.as_deref();
            let same_run = owner
                .run_id
                .as_deref()
                .map(|r| r == run_id.as_str() || r == retest.id.as_str())
                .unwrap_or(false);
            if same_vector && same_run {
                return Ok(true);
            }
        }
    }
    if let Some(oid) = oracle_finding_id.as_deref() {
        if let Some(oracle) = state.db.get_finding(oid).map_err(err_str)? {
            if oracle.evidence_ids.iter().any(|x| x == &ev.id) {
                return Ok(true);
            }
            if let Some(rid) = oracle
                .details
                .get("oracle_run_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                oracle_run_ids.insert(rid.to_string());
            }
        }
    }
    for f in state.db.list_findings_for_run(&run_id).map_err(err_str)? {
        if !f.evidence_ids.iter().any(|x| x == &ev.id) {
            continue;
        }
        let own = f.run_id.as_deref() == Some(retest.id.as_str())
            || (agent && f.details.get("agent_id").and_then(Value::as_str) == Some(caller_agent));
        if own {
            return Ok(true);
        }
    }
    if let Some(rid) = ev.run_id.as_deref() {
        if oracle_run_ids.contains(rid) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Best-effort extraction of the oracle run id behind a recorded clean-room verdict.
fn find_oracle_run_id(
    state: &AppState,
    finding: &Finding,
    retest: &Retest,
    caller_agent: &str,
    evidence_ids: &[String],
) -> Option<String> {
    for id in evidence_ids {
        if let Ok(Some(ev)) = state.db.get_evidence(id) {
            if let Some(rid) = ev
                .metadata
                .get("oracle_run_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                return Some(rid.to_string());
            }
        }
    }
    let run_id = finding
        .run_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(retest.id.as_str())
        .to_string();
    if let Ok(calls) = state.db.list_tool_calls(&run_id) {
        for t in calls {
            if !caller_agent.is_empty() && t.subnet_agent_id == caller_agent {
                if let Some(rid) = t
                    .sandbox
                    .get("oracle_run_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    let hit = t
                        .sandbox
                        .get("evidence_ids")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter().any(|x| {
                                x.as_str()
                                    .map(|s| evidence_ids.iter().any(|e| e == s))
                                    .unwrap_or(false)
                            })
                        })
                        .unwrap_or(false);
                    if hit {
                        return Some(rid.to_string());
                    }
                }
            }
        }
    }
    if let Ok(fs) = state.db.list_findings_for_run(&run_id) {
        for f in fs {
            if !caller_agent.is_empty()
                && f.details.get("agent_id").and_then(Value::as_str) != Some(caller_agent)
            {
                continue;
            }
            if f.evidence_ids.iter().any(|e| evidence_ids.contains(e)) {
                if let Some(rid) = f
                    .details
                    .get("oracle_run_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    return Some(rid.to_string());
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

/// Execute one `retest_*` tool.
///
/// `caller_run_id` is the calling run's id (empty for operator/HTTP callers);
/// `caller_agent_id` is the subnet agent id; `caller_role` is the agent role
/// (`planner` | `worker` | `reverse` | `retester` | `goals` | `operator`); `tenant` is the
/// subnet tenant (`retest:<id>` for clean-room retesters). Errors are redacted of host data
/// paths.
pub async fn dispatch(
    state: &Arc<AppState>,
    caller_run_id: &str,
    caller_agent_id: &str,
    caller_role: &str,
    tenant: Option<&str>,
    name: &str,
    args: &Value,
) -> Result<Value, String> {
    let result = dispatch_inner(
        state,
        caller_run_id,
        caller_agent_id,
        caller_role,
        tenant,
        name,
        args,
    )
    .await;
    result.map_err(|e| super::sanitize_error(state, &e))
}

async fn dispatch_inner(
    state: &Arc<AppState>,
    caller_run_id: &str,
    caller_agent_id: &str,
    caller_role: &str,
    tenant: Option<&str>,
    name: &str,
    args: &Value,
) -> Result<Value, String> {
    if !args.is_object() {
        return Err("arguments must be a JSON object".into());
    }
    let caller_run = caller_run_id.trim();
    let caller_agent = caller_agent_id.trim();
    let role = caller_role.trim().to_ascii_lowercase();
    let tenant = tenant.map(str::trim).filter(|s| !s.is_empty());
    let is_retester = is_retester_caller(&role, tenant);

    match name {
        "retest_start" => {
            if is_retester {
                return Err(
                    "clean-room retesters may not call 'retest_start'; use retest_context and retest_record_result".into(),
                );
            }
            let finding_id = req_string(args, "finding_id")?;
            let mode = match opt_string(args, "mode")? {
                Some(raw) => parse_mode(&raw).map_err(|e| format!("{e:#}"))?,
                None => RetestMode::Fix,
            };
            if mode == RetestMode::AutoCleanRoom && role != "operator" {
                return Err(
                    "auto clean-room retests are created automatically by the workbench when the clean_room_retest setting applies; use mode=fix or mode=clean_room".into(),
                );
            }
            let finding = state
                .db
                .get_finding(&finding_id)
                .map_err(err_str)?
                .ok_or_else(|| format!("unknown finding '{finding_id}'"))?;
            ensure_finding_owned(&finding, caller_run, "retest_start")?;
            let created_by = if caller_run.is_empty() && role == "operator" {
                "operator:tool".to_string()
            } else if caller_agent.is_empty() {
                format!("agent:{role}")
            } else {
                format!("agent:{caller_agent}")
            };
            let req = StartRetestRequest {
                finding_id: finding.id.clone(),
                mode,
                version_id: opt_string(args, "version_id")?,
                deployment_id: opt_string(args, "deployment_id")?,
                asset_id: opt_string(args, "asset_id")?,
                testnet_id: opt_string(args, "testnet_id")?,
                notes: opt_string(args, "notes")?,
                created_by: Some(created_by),
            };
            let (retest, created) = start_retest_created(state, req)
                .await
                .map_err(err_str)?;
            let view = retest_view(state, &retest).map_err(err_str)?;
            Ok(json!({"retest": view, "created": created}))
        }
        "retest_list" => {
            if is_retester {
                return Err(
                    "clean-room retesters may not call 'retest_list'; use retest_context and retest_record_result".into(),
                );
            }
            let finding_id = opt_string(args, "finding_id")?;
            let asset_id = opt_string(args, "asset_id")?;
            let limit = match opt_usize(args, "limit")? {
                None => 20usize,
                Some(0) => return Err("argument 'limit' must be between 1 and 100".into()),
                Some(n) if n > 100 => {
                    return Err(format!("argument 'limit' must be at most 100 (got {n})"))
                }
                Some(n) => n,
            };
            if !caller_run.is_empty() {
                if let Some(fid) = &finding_id {
                    let f = state
                        .db
                        .get_finding(fid)
                        .map_err(err_str)?
                        .ok_or_else(|| format!("unknown finding '{fid}'"))?;
                    ensure_finding_owned(&f, caller_run, "retest_list")?;
                }
            }
            let filters = RetestFilters {
                finding_id: finding_id.clone(),
                asset_id: asset_id.clone(),
                status: None,
                limit: None,
            };
            let mut views = list_retests_view(state, &filters).map_err(err_str)?;
            if !caller_run.is_empty() {
                views.retain(|v| {
                    let r = v
                        .get("finding")
                        .and_then(|f| f.get("run_id"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    r.is_none() || r == Some(caller_run)
                });
            }
            views.truncate(limit);
            let count = views.len();
            Ok(json!({"retests": views, "count": count}))
        }
        "retest_get" => {
            if is_retester {
                return Err(
                    "clean-room retesters may not call 'retest_get'; use retest_context and retest_record_result".into(),
                );
            }
            let retest_id = req_string(args, "retest_id")?;
            let retest = state
                .db
                .get_retest(&retest_id)
                .map_err(err_str)?
                .ok_or_else(|| format!("unknown retest '{retest_id}'"))?;
            ensure_retest_owned(state, &retest, caller_run, "retest_get")?;
            retest_view(state, &retest).map_err(err_str)
        }
        "retest_cancel" => {
            if is_retester {
                return Err(
                    "clean-room retesters may not call 'retest_cancel'; use retest_context and retest_record_result".into(),
                );
            }
            let retest_id = req_string(args, "retest_id")?;
            let retest = state
                .db
                .get_retest(&retest_id)
                .map_err(err_str)?
                .ok_or_else(|| format!("unknown retest '{retest_id}'"))?;
            ensure_retest_owned(state, &retest, caller_run, "retest_cancel")?;
            let cancelled = cancel_retest(state, &retest.id).await.map_err(err_str)?;
            let view = retest_view(state, &cancelled).map_err(err_str)?;
            Ok(json!({"cancelled": true, "retest": view}))
        }
        "retest_context" => {
            if role != "retester" {
                return Err(
                    "retest_context is only available to the clean-room retester agent assigned to the retest".into(),
                );
            }
            let retest_id = req_string(args, "retest_id")?;
            let retest = state
                .db
                .get_retest(&retest_id)
                .map_err(err_str)?
                .ok_or_else(|| format!("unknown retest '{retest_id}'"))?;
            verify_retester_ownership(&retest, caller_agent, tenant, "retest_context")?;
            if !matches!(
                retest.mode,
                RetestMode::CleanRoom | RetestMode::AutoCleanRoom
            ) {
                return Err(format!(
                    "retest '{}' is a {} retest, not a clean-room retest; retest_context is only for clean-room retests",
                    retest.id,
                    retest.mode.as_str()
                ));
            }
            if retest.status.is_terminal() {
                return Err(format!(
                    "retest '{}' is no longer active (status {})",
                    retest.id, retest.status
                ));
            }
            build_retest_context(state, &retest).await.map_err(err_str)
        }
        "retest_record_result" => {
            if role != "retester" {
                return Err(
                    "retest_record_result is only available to the clean-room retester agent assigned to the retest".into(),
                );
            }
            let retest_id = req_string(args, "retest_id")?;
            let retest = state
                .db
                .get_retest(&retest_id)
                .map_err(err_str)?
                .ok_or_else(|| format!("unknown retest '{retest_id}'"))?;
            verify_retester_ownership(
                &retest,
                caller_agent,
                tenant,
                "retest_record_result",
            )?;
            if !matches!(
                retest.mode,
                RetestMode::CleanRoom | RetestMode::AutoCleanRoom
            ) {
                return Err(format!(
                    "retest '{}' is a {} retest; retest_record_result is only for clean-room retests (fix/regression retests are verified by the oracle runner)",
                    retest.id,
                    retest.mode.as_str()
                ));
            }
            if retest.status.is_terminal() {
                return Err(format!(
                    "retest '{}' is not active (status {}); finished retest history is immutable",
                    retest.id, retest.status
                ));
            }
            let finding = state
                .db
                .get_finding(&retest.finding_id)
                .map_err(err_str)?
                .ok_or_else(|| {
                    format!(
                        "finding for retest '{}' was not found",
                        retest.id
                    )
                })?;

            // ---- verdict / summary / negative control -----------------------
            let verdict_raw = req_string(args, "verdict")?;
            let verdict = match verdict_raw.to_ascii_lowercase().as_str() {
                "reproduced" | "reproduce" => RetestVerdict::Reproduced,
                "fixed" | "fix" => RetestVerdict::Fixed,
                "inconclusive" => RetestVerdict::Inconclusive,
                other => {
                    return Err(format!(
                        "invalid verdict '{other}' (expected reproduced, fixed or inconclusive)"
                    ))
                }
            };
            let summary = req_string(args, "summary")?;
            if summary.chars().count() > MAX_SUMMARY_CHARS {
                return Err(format!(
                    "summary is too long ({} chars; max {MAX_SUMMARY_CHARS})",
                    summary.chars().count()
                ));
            }
            let negative_control = match args.get("negative_control") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => {
                    let t = s.trim();
                    if t.is_empty() {
                        None
                    } else {
                        Some(t.to_string())
                    }
                }
                Some(_) => {
                    return Err("argument 'negative_control' must be a string".into());
                }
            };
            if let Some(nc) = &negative_control {
                if nc.chars().count() > MAX_NEGATIVE_CONTROL_CHARS {
                    return Err(format!(
                        "negative_control is too long ({} chars; max {MAX_NEGATIVE_CONTROL_CHARS})",
                        nc.chars().count()
                    ));
                }
            }
            if matches!(verdict, RetestVerdict::Reproduced | RetestVerdict::Fixed)
                && negative_control.is_none()
            {
                return Err(format!(
                    "a negative/baseline control description is required for verdict '{}'",
                    verdict.as_str()
                ));
            }

            // ---- evidence ids -------------------------------------------------
            let evidence_arg = opt_string_array(args, "evidence_ids")?.unwrap_or_default();
            if evidence_arg.len() > MAX_EVIDENCE_IDS {
                return Err(format!(
                    "too many evidence_ids ({}; max {MAX_EVIDENCE_IDS})",
                    evidence_arg.len()
                ));
            }
            let mut bad: Vec<String> = Vec::new();
            for id in &evidence_arg {
                match state.db.get_evidence(id).map_err(err_str)? {
                    None => bad.push(format!("{id} (unknown)")),
                    Some(ev) => {
                        if !evidence_accessible_for_retest(
                            state,
                            &finding,
                            &retest,
                            caller_agent,
                            &ev,
                        )? {
                            bad.push(format!(
                                "{id} (not part of this finding/retest or its oracle runs)"
                            ));
                        }
                    }
                }
            }
            if !bad.is_empty() {
                return Err(format!("invalid evidence_ids: {}", bad.join(", ")));
            }

            // ---- persist the verdict -----------------------------------------
            let now = now_iso();
            let mut merged = retest.evidence_ids.clone();
            for id in &evidence_arg {
                if !merged.iter().any(|x| x == id) {
                    merged.push(id.clone());
                }
            }
            let mut updated = retest.clone();
            updated.status = RetestStatus::Completed;
            updated.verdict = Some(verdict);
            updated.summary = summary;
            updated.negative_control = negative_control.clone();
            updated.evidence_ids = merged.clone();
            updated.finished_at = Some(now.clone());
            if updated.started_at.is_none() {
                updated.started_at = Some(now.clone());
            }
            updated.error = None;
            if updated.run_id.is_none() {
                updated.run_id =
                    find_oracle_run_id(state, &finding, &retest, caller_agent, &merged);
            }
            let mut after = if updated.after.is_object() {
                updated.after.clone()
            } else {
                json!({})
            };
            after["recorded_by"] = json!(caller_agent);
            after["agent_id"] = json!(caller_agent);
            after["at"] = json!(now);
            after["evidence_ids"] = json!(merged);
            after["verdict"] = json!(verdict.as_str());
            after["negative_control"] = json!(negative_control);
            updated.after = after;
            state.db.save_retest(&updated).map_err(err_str)?;
            emit_retest(state, "recorded", &updated);

            // Apply the verdict to the finding (fixed status/link/evidence, notes).
            let finding_out = match apply_retest_verdict(state, &updated) {
                Ok(f) => f,
                Err(e) => {
                    let msg = err_str(e);
                    tracing::warn!(
                        retest = %updated.id,
                        error = %super::sanitize_error(state, &msg),
                        "verdict recorded but updating the finding failed"
                    );
                    updated.error = Some(format!(
                        "verdict recorded but updating the finding failed: {}",
                        super::sanitize_error(state, &msg)
                    ));
                    let _ = state.db.save_retest(&updated);
                    state
                        .db
                        .get_finding(&updated.finding_id)
                        .map_err(err_str)?
                        .unwrap_or(finding)
                }
            };

            let view = retest_view(state, &updated).map_err(err_str)?;
            Ok(json!({
                "retest": view,
                "finding": {
                    "id": finding_out.id,
                    "status": finding_out.status,
                    "verdict": verdict.as_str(),
                },
            }))
        }
        other => Err(format!("unknown retest tool '{other}'")),
    }
}
