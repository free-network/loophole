//! Retest orchestration, runners, verdict application and views.
//!
//! Two execution modes share one row type (`Retest`) and one target-resolution path:
//! * **fix / regression** (`RetestMode::Fix`) — re-run the finding's oracle vector
//!   (`crate::attacks::execute_vector`) against a fresh lab instance of a chosen asset
//!   version/deployment. Confirmed again ⇒ `reproduced` (finding stays confirmed); oracle ran
//!   and did not confirm ⇒ `fixed` (finding becomes `fixed`, the tested version is linked with
//!   role `fixed`, evidence is attached); import/oracle error ⇒ `failed` + `inconclusive`.
//! * **clean-room** (`CleanRoom` / `AutoCleanRoom`) — prepare a dedicated lab testnet +
//!   fresh instance, then spawn the restricted `loophole-retester` agent (`tenant =
//!   "retest:<id>"`) with a writeup-free prompt. The agent fetches only `retest_context`,
//!   executes probes/`vector_run`, runs a baseline control and records its verdict once with
//!   `retest_record_result`, which calls [`apply_retest_verdict`]. A poll task stops the agent
//!   tree on completion/timeout/cancel; no verdict within the timeout ⇒ `failed`.
//!
//! All persistence goes through the shared DB models; events are emitted as `retest` (a
//! retest view + `action`/`message`) and the shared verdict path emits `finding`.

use super::{
    CONTEXT_EVIDENCE_PREVIEW_BYTES, CONTEXT_EVIDENCE_TOTAL_BYTES, MAX_CONTEXT_EVIDENCE,
    MAX_NOTES_CHARS,
};
use crate::assets::{self, ImportToTestnetRequest};
use crate::model::*;
use crate::state::AppState;
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::Read;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Default wall-clock limit for a clean-room retester to record a verdict.
pub const CLEAN_ROOM_TIMEOUT_SECS: u64 = 600;
/// Default poll interval while waiting for a clean-room retester verdict.
pub const CLEAN_ROOM_POLL_SECS: u64 = 5;
/// Upper bound for the in-memory retest scan used by unfiltered list queries.
pub const RETEST_LIST_SCAN_LIMIT: usize = 10_000;

const TIMEOUT_ENV: &str = "LOOPHOLE_RETEST_TIMEOUT_SECS";
const POLL_ENV: &str = "LOOPHOLE_RETEST_POLL_MS";

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
}

fn clean_room_timeout() -> Duration {
    let secs = env_u64(TIMEOUT_ENV)
        .unwrap_or(CLEAN_ROOM_TIMEOUT_SECS)
        .max(1);
    Duration::from_secs(secs)
}

fn clean_room_poll_interval() -> Duration {
    let ms = env_u64(POLL_ENV)
        .unwrap_or(CLEAN_ROOM_POLL_SECS * 1000)
        .clamp(100, 60_000);
    Duration::from_millis(ms)
}

// ---------------------------------------------------------------------------
// Mode parsing + start request
// ---------------------------------------------------------------------------

fn default_retest_mode() -> RetestMode {
    RetestMode::Fix
}

/// Lenient retest-mode parsing (tool/HTTP/CLI friendly).
///
/// `fix | regression` ⇒ `Fix`; `clean_room | clean-room | cleanroom` ⇒ `CleanRoom`;
/// `auto_clean_room | auto` ⇒ `AutoCleanRoom` (case-insensitive, trimmed).
pub fn parse_mode(raw: &str) -> Result<RetestMode> {
    let s = raw.trim().to_ascii_lowercase();
    match s.as_str() {
        "fix" | "regression" | "fix_regression" | "fix-regression" => Ok(RetestMode::Fix),
        "clean_room" | "clean-room" | "cleanroom" | "clean" => Ok(RetestMode::CleanRoom),
        "auto_clean_room" | "auto-clean-room" | "autocleanroom" | "auto" => {
            Ok(RetestMode::AutoCleanRoom)
        }
        "" => bail!("retest mode is required (fix, clean_room or auto_clean_room)"),
        other => bail!(
            "unknown retest mode '{other}' (expected fix, clean_room or auto_clean_room)"
        ),
    }
}

fn de_retest_mode<'de, D>(deserializer: D) -> std::result::Result<RetestMode, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer).map_err(serde::de::Error::custom)?;
    match raw {
        None => Ok(RetestMode::Fix),
        Some(s) => parse_mode(&s).map_err(serde::de::Error::custom),
    }
}

/// `POST /api/findings/{id}/retests` body (also accepted by [`start_retest`]).
///
/// `mode` defaults to `fix` and accepts lenient spellings via [`parse_mode`]
/// (`fix`, `regression`, `clean_room`, `clean-room`, `cleanroom`, `auto_clean_room`, `auto`).
#[derive(Debug, Clone, Deserialize)]
pub struct StartRetestRequest {
    #[serde(default)]
    pub finding_id: String,
    #[serde(default = "default_retest_mode", deserialize_with = "de_retest_mode")]
    pub mode: RetestMode,
    #[serde(default)]
    pub version_id: Option<String>,
    #[serde(default)]
    pub deployment_id: Option<String>,
    #[serde(default)]
    pub asset_id: Option<String>,
    #[serde(default)]
    pub testnet_id: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub created_by: Option<String>,
}

impl Default for StartRetestRequest {
    fn default() -> Self {
        Self {
            finding_id: String::new(),
            mode: RetestMode::Fix,
            version_id: None,
            deployment_id: None,
            asset_id: None,
            testnet_id: None,
            notes: None,
            created_by: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn trim_opt(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect()
    }
}

fn validate_notes(notes: Option<&str>) -> Result<String> {
    let notes = notes.unwrap_or("").trim();
    if notes.chars().count() > MAX_NOTES_CHARS {
        bail!(
            "notes are too long ({} chars; max {MAX_NOTES_CHARS})",
            notes.chars().count()
        );
    }
    Ok(notes.to_string())
}

fn start_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

// ---------------------------------------------------------------------------
// Orchestration API
// ---------------------------------------------------------------------------

/// Return the active (pending/running) retest for `finding_id` + `mode`, if any.
pub fn active_retest_for_finding(
    state: &AppState,
    finding_id: &str,
    mode: RetestMode,
) -> Result<Option<Retest>> {
    let fid = finding_id.trim();
    if fid.is_empty() {
        bail!("finding_id is required");
    }
    Ok(state
        .db
        .list_retests_for_finding(fid)?
        .into_iter()
        .find(|r| r.mode == mode && !r.status.is_terminal()))
}

/// Start a retest for a finding (deduplicating an active retest of the same finding+mode).
///
/// Validates the finding exists, creates the `Pending` row with its `before` snapshot and
/// explicit target hints, spawns the background runner and returns the row re-read from the
/// DB. When an active retest for the same finding+mode already exists, that row is returned
/// and no second runner is spawned (`start_retest_created` tells the caller which happened).
pub async fn start_retest(state: &Arc<AppState>, req: StartRetestRequest) -> Result<Retest> {
    Ok(start_retest_created(state, req).await?.0)
}

/// Like [`start_retest`] but also reports whether a new retest row was created
/// (`false` = an active retest for the same finding+mode was returned).
pub async fn start_retest_created(
    state: &Arc<AppState>,
    req: StartRetestRequest,
) -> Result<(Retest, bool)> {
    let _guard = start_lock().lock().await;
    create_retest_locked(state, req).await
}

/// Create + save + spawn the runner. The caller must hold [`start_lock`].
async fn create_retest_locked(
    state: &Arc<AppState>,
    req: StartRetestRequest,
) -> Result<(Retest, bool)> {
    let finding_id = req.finding_id.trim();
    if finding_id.is_empty() {
        bail!("finding_id is required");
    }
    let finding = state
        .db
        .get_finding(finding_id)?
        .ok_or_else(|| anyhow!("unknown finding '{finding_id}'"))?;
    let mode = req.mode;
    if let Some(existing) = active_retest_for_finding(state, &finding.id, mode)? {
        return Ok((existing, false));
    }
    let notes = validate_notes(req.notes.as_deref())?;
    let links = state.db.list_finding_assets(&finding.id)?;
    let before = before_snapshot(&finding, &links, mode == RetestMode::Fix);
    let now = now_iso();
    let retest_id = new_id("retest");
    let retest = Retest {
        id: retest_id.clone(),
        finding_id: finding.id.clone(),
        mode,
        status: RetestStatus::Pending,
        verdict: None,
        // Explicit target hints only; the runner resolves the effective target (link /
        // instance deployment / vector target) when these are absent.
        asset_id: trim_opt(req.asset_id.as_deref()),
        version_id: trim_opt(req.version_id.as_deref()),
        deployment_id: trim_opt(req.deployment_id.as_deref()),
        testnet_id: trim_opt(req.testnet_id.as_deref()),
        instance_id: None,
        agent_id: None,
        run_id: None,
        summary: String::new(),
        notes,
        negative_control: None,
        evidence_ids: Vec::new(),
        before,
        after: json!({}),
        error: None,
        created_by: trim_opt(req.created_by.as_deref()),
        created_at: now,
        started_at: None,
        finished_at: None,
    };
    state.db.save_retest(&retest)?;
    emit_retest(state, "created", &retest);
    let runner_state = state.clone();
    let runner_id = retest_id.clone();
    tokio::spawn(async move {
        run_retest(runner_state, runner_id).await;
    });
    let current = state.db.get_retest(&retest_id)?.unwrap_or(retest);
    Ok((current, true))
}

/// Cancel an active retest. Terminal rows are refused (`retest <id> already finished
/// (<status>)`). Sets `cancelled` + `finished_at` + error note `cancelled by operator/agent`,
/// emits `retest`, best-effort cancels the clean-room agent tree; the runner poll loop notices
/// the terminal status and stops without overwriting it.
pub async fn cancel_retest(state: &Arc<AppState>, id: &str) -> Result<Retest> {
    let id = id.trim();
    if id.is_empty() {
        bail!("retest_id is required");
    }
    let mut retest = state
        .db
        .get_retest(id)?
        .ok_or_else(|| anyhow!("unknown retest '{id}'"))?;
    if retest.status.is_terminal() {
        bail!("retest {id} already finished ({})", retest.status);
    }
    retest.status = RetestStatus::Cancelled;
    retest.finished_at = Some(now_iso());
    retest.error = Some("cancelled by operator/agent".to_string());
    state.db.save_retest(&retest)?;
    emit_retest(state, "cancelled", &retest);
    if let Some(agent_id) = trim_opt(retest.agent_id.as_deref()) {
        match crate::subnet::sidecar::client(state).await {
            Ok(client) => {
                if let Err(e) = client.cancel(&agent_id).await {
                    tracing::warn!(
                        retest = %retest.id,
                        agent = %agent_id,
                        error = %format!("{e:#}"),
                        "retest agent cancel failed (best effort)"
                    );
                }
            }
            Err(e) => {
                tracing::warn!(
                    retest = %retest.id,
                    agent = %agent_id,
                    error = %format!("{e:#}"),
                    "subnet hub unavailable while cancelling retest agent (best effort); the runner stops on the terminal status"
                );
            }
        }
    }
    Ok(state.db.get_retest(id)?.unwrap_or(retest))
}

/// Optional automatic clean-room retest for a newly confirmed finding.
///
/// Reads `state.settings().clean_room_retest` (`off` default | `high_critical` | `all`):
/// * `off` ⇒ `None`;
/// * `high_critical` ⇒ only `High` / `Critical` findings;
/// * `all` ⇒ any confirmed finding.
///
/// Only acts when the finding exists and its status is `Confirmed`; an active clean-room or
/// auto clean-room retest for the finding is reused (deduped). Otherwise creates a
/// `mode=AutoCleanRoom` retest through [`start_retest`] with `created_by` normalised to an
/// `auto:` tag (`created_by` empty ⇒ `auto:clean_room_retest`; a value without `auto:` gets
/// prefixed, e.g. `attack_engine` ⇒ `auto:attack_engine`).
///
/// Never panics or blocks callers: errors are logged with `tracing::warn!` and yield `None`.
pub async fn maybe_auto_clean_room(
    state: &Arc<AppState>,
    finding_id: &str,
    created_by: &str,
) -> Option<Retest> {
    match maybe_auto_clean_room_inner(state, finding_id, created_by).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                finding_id = %finding_id,
                error = %super::sanitize_error(state, &format!("{e:#}")),
                "auto clean-room retest skipped"
            );
            None
        }
    }
}

async fn maybe_auto_clean_room_inner(
    state: &Arc<AppState>,
    finding_id: &str,
    created_by: &str,
) -> Result<Option<Retest>> {
    let setting = state
        .settings()
        .clean_room_retest
        .trim()
        .to_ascii_lowercase();
    match setting.as_str() {
        "off" | "" => return Ok(None),
        "high_critical" | "all" => {}
        other => {
            tracing::warn!(
                setting = %other,
                "unknown clean_room_retest setting (expected off, high_critical or all); treating as off"
            );
            return Ok(None);
        }
    }
    let fid = finding_id.trim();
    if fid.is_empty() {
        return Ok(None);
    }
    let Some(finding) = state.db.get_finding(fid)? else {
        return Ok(None);
    };
    if finding.status != FindingStatus::Confirmed {
        return Ok(None);
    }
    if setting == "high_critical"
        && !matches!(finding.severity, Severity::High | Severity::Critical)
    {
        return Ok(None);
    }
    // Never auto-trigger on findings produced by a retest's own oracle run on its prepared
    // target: an active retest prepared/owns that instance (a clean-room retester's
    // `vector_run` or a fix/regression oracle run). Without this guard, a clean-room
    // retester's vector_run would confirm a finding and spawn another clean-room retest,
    // recursively until the lab testnet limit is hit.
    if let Some(iid) = finding
        .instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let active = state.db.list_active_retests()?;
        for r in &active {
            if r.instance_id.as_deref() == Some(iid) && r.finding_id != finding.id {
                return Ok(None);
            }
        }
    }

    // Serialize auto creation (and manual starts) so two concurrent triggers cannot both
    // decide that no clean-room retest is active.
    let _guard = start_lock().lock().await;
    // Dedupe across active clean-room/auto retests for the same defect:
    //   (a) an active one for this finding;
    //   (b) an active one for another finding with the same `(vector_id, instance_id)`
    //       (e.g. the oracle finding created by a fix retest and the copy in a run);
    //   (c) when this finding is an agent `vector_run` copy, an active one for the oracle
    //       finding it was copied from (`details["oracle_finding_id"]`).
    // Cheap: one `list_active_retests` scan + a few `get_finding` lookups. Only pending /
    // running rows are returned by `list_active_retests`.
    let oracle_finding_id = finding
        .details
        .get("oracle_finding_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let my_vector = finding
        .vector_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let my_instance = finding
        .instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    for r in state.db.list_active_retests()?.into_iter().filter(|r| {
        matches!(r.mode, RetestMode::CleanRoom | RetestMode::AutoCleanRoom)
    }) {
        if r.finding_id == finding.id {
            return Ok(Some(r));
        }
        if oracle_finding_id.as_deref() == Some(r.finding_id.as_str()) {
            return Ok(Some(r));
        }
        if my_vector.is_some() && my_instance.is_some() {
            if let Some(other) = state.db.get_finding(&r.finding_id)? {
                let other_vector = other
                    .vector_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let other_instance = other
                    .instance_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if other_vector == my_vector && other_instance == my_instance {
                    return Ok(Some(r));
                }
            }
        }
    }
    let by = {
        let raw = created_by.trim();
        if raw.is_empty() {
            "auto:clean_room_retest".to_string()
        } else if raw.starts_with("auto:") {
            raw.to_string()
        } else {
            format!("auto:{raw}")
        }
    };
    let req = StartRetestRequest {
        finding_id: finding.id.clone(),
        mode: RetestMode::AutoCleanRoom,
        created_by: Some(by),
        ..Default::default()
    };
    let (retest, _created) = create_retest_locked(state, req).await?;
    Ok(Some(retest))
}

/// Build the internal `before` snapshot for a retest row.
///
/// For clean-room/auto modes (`include_writeup = false`) only non-writeup finding fields are
/// recorded (id, code, status, severity, asset_ids, evidence_ids, run_id, vector_id + links);
/// the finding title/target/class are only included for operator-facing fix/regression
/// snapshots.
pub fn before_snapshot(finding: &Finding, links: &[FindingAsset], include_writeup: bool) -> Value {
    let mut f = json!({
        "id": finding.id,
        "code": finding.code,
        "status": finding.status,
        "severity": finding.severity,
        "asset_ids": finding.asset_ids,
        "evidence_ids": finding.evidence_ids,
        "run_id": finding.run_id,
        "vector_id": finding.vector_id,
    });
    if include_writeup {
        f["title"] = json!(finding.title);
        f["target"] = json!(finding.target);
        f["class"] = json!(finding.class);
    }
    let link_views: Vec<Value> = links
        .iter()
        .map(|l| {
            json!({
                "id": l.id,
                "asset_id": l.asset_id,
                "version_id": l.version_id,
                "deployment_id": l.deployment_id,
                "role": l.role,
            })
        })
        .collect();
    json!({
        "captured_at": now_iso(),
        "finding": f,
        "links": link_views,
    })
}

// ---------------------------------------------------------------------------
// Views
// ---------------------------------------------------------------------------

/// Asset summary used in `retest_view` and `retest_context` (never includes metadata).
pub fn asset_brief(asset: &Asset) -> Value {
    json!({
        "id": asset.id,
        "name": asset.name,
        "kind": asset.kind,
        "description": asset.description,
    })
}

/// Version summary for operator views (notes/metadata intentionally excluded).
pub fn version_brief(v: &AssetVersion) -> Value {
    json!({
        "id": v.id,
        "label": v.label,
        "source": v.source,
        "artifact_id": v.artifact_id,
        "code_hash_hex": v.code_hash_hex,
        "code_hash_b58": v.code_hash_b58,
        "wasm_len": v.wasm_len,
        "created_at": v.created_at,
    })
}

/// Deployment summary for operator views (notes excluded).
pub fn deployment_brief(d: &AssetDeployment) -> Value {
    json!({
        "id": d.id,
        "asset_id": d.asset_id,
        "version_id": d.version_id,
        "environment": d.environment,
        "testnet_id": d.testnet_id,
        "instance_id": d.instance_id,
        "contract_key": d.contract_key,
        "params_hex": d.params_hex,
        "state_hash": d.state_hash,
        "state_len": d.state_len,
        "created_at": d.created_at,
    })
}

/// Retest view: the flat `Retest` row plus nested `finding` summary, `asset`/`version`/
/// `deployment` briefs and `transcript` info (`agent_id`, `available`, `url`).
pub fn retest_view(state: &AppState, retest: &Retest) -> Result<Value> {
    let mut v = serde_json::to_value(retest)?;
    let map = v
        .as_object_mut()
        .ok_or_else(|| anyhow!("retest did not serialize to a JSON object"))?;
    let finding = state.db.get_finding(&retest.finding_id)?;
    map.insert(
        "finding".into(),
        match finding {
            Some(f) => json!({
                "id": f.id,
                "code": f.code,
                "title": f.title,
                "status": f.status,
                "severity": f.severity,
                "run_id": f.run_id,
            }),
            None => Value::Null,
        },
    );
    let asset = match retest.asset_id.as_deref() {
        Some(id) => state.db.get_asset(id)?,
        None => None,
    };
    let version = match retest.version_id.as_deref() {
        Some(id) => state.db.get_asset_version(id)?,
        None => None,
    };
    let deployment = match retest.deployment_id.as_deref() {
        Some(id) => state.db.get_asset_deployment(id)?,
        None => None,
    };
    map.insert(
        "asset".into(),
        asset.as_ref().map(asset_brief).unwrap_or(Value::Null),
    );
    map.insert(
        "version".into(),
        version.as_ref().map(version_brief).unwrap_or(Value::Null),
    );
    map.insert(
        "deployment".into(),
        deployment
            .as_ref()
            .map(deployment_brief)
            .unwrap_or(Value::Null),
    );
    let agent_id = trim_opt(retest.agent_id.as_deref());
    let available = agent_id.is_some();
    map.insert(
        "transcript".into(),
        json!({
            "agent_id": agent_id,
            "available": available,
            "url": if available { Some(format!("/api/retests/{}/transcript", retest.id)) } else { None },
        }),
    );
    Ok(v)
}

/// Filters for [`list_retests_view`].
#[derive(Debug, Clone, Default)]
pub struct RetestFilters {
    pub finding_id: Option<String>,
    pub asset_id: Option<String>,
    pub status: Option<RetestStatus>,
    /// `None` = no truncation (bounded only by the scan limit for unfiltered queries).
    pub limit: Option<usize>,
}

/// List retest views newest-first, filtered by finding/asset/status and truncated to `limit`.
///
/// Finding/asset queries use the indexed DB lookups; unfiltered/status-only queries scan up to
/// [`RETEST_LIST_SCAN_LIMIT`] retests and filter in memory.
pub fn list_retests_view(state: &AppState, filters: &RetestFilters) -> Result<Vec<Value>> {
    let finding_id = trim_opt(filters.finding_id.as_deref());
    let asset_id = trim_opt(filters.asset_id.as_deref());
    let mut rows: Vec<Retest> = match (&finding_id, &asset_id) {
        (Some(fid), _) => state.db.list_retests_for_finding(fid)?,
        (None, Some(aid)) => state.db.list_retests_for_asset(aid)?,
        (None, None) => state.db.list_retests(RETEST_LIST_SCAN_LIMIT)?,
    };
    rows.retain(|r| {
        if let Some(fid) = &finding_id {
            if &r.finding_id != fid {
                return false;
            }
        }
        if let Some(aid) = &asset_id {
            if r.asset_id.as_deref() != Some(aid.as_str()) {
                return false;
            }
        }
        if let Some(st) = filters.status {
            if r.status != st {
                return false;
            }
        }
        true
    });
    if let Some(limit) = filters.limit {
        rows.truncate(limit);
    }
    rows.iter().map(|r| retest_view(state, r)).collect()
}

/// Emit a `retest` SSE event carrying the retest view plus `action` and a short `message`.
pub(crate) fn emit_retest(state: &AppState, action: &str, retest: &Retest) {
    let run_id = state
        .db
        .get_finding(&retest.finding_id)
        .ok()
        .flatten()
        .and_then(|f| f.run_id);
    let mut data = retest_view(state, retest)
        .unwrap_or_else(|_| serde_json::to_value(retest).unwrap_or(Value::Null));
    if let Value::Object(map) = &mut data {
        map.insert("action".into(), json!(action));
        map.insert(
            "message".into(),
            json!(format!(
                "retest {} · {} · {}{}",
                retest.id,
                retest.mode.as_str(),
                retest.status.as_str(),
                retest
                    .verdict
                    .map(|v| format!(" · {}", v.as_str()))
                    .unwrap_or_default()
            )),
        );
    }
    state.emit(
        "retest",
        run_id.as_deref(),
        retest.agent_id.as_deref(),
        data,
    );
}

// ---------------------------------------------------------------------------
// Target resolution
// ---------------------------------------------------------------------------

/// Resolved retest target (which asset version/deployment to import into the lab).
#[derive(Debug, Clone, Default)]
pub struct ResolvedTarget {
    pub asset: Option<Asset>,
    pub version: Option<AssetVersion>,
    pub deployment: Option<AssetDeployment>,
    /// How the target was chosen: `explicit` | `link` | `instance` | `finding_asset` |
    /// `vector_target`.
    pub source: &'static str,
}

fn preferred_link(links: &[FindingAsset]) -> Option<&FindingAsset> {
    links.iter().max_by_key(|l| {
        let role = match l.role.as_str() {
            "affected" => 3u8,
            "related" => 2,
            "fixed" => 1,
            _ => 0,
        };
        let has_target = (l.version_id.is_some() || l.deployment_id.is_some()) as u8;
        role * 2 + has_target
    })
}

fn version_matches_targets(
    state: &AppState,
    version: &AssetVersion,
    targets: &[String],
) -> bool {
    if targets.is_empty() {
        return false;
    }
    if let Some(art_id) = version.artifact_id.as_deref() {
        if let Ok(Some(art)) = state.db.get_artifact(art_id) {
            if targets.iter().any(|t| t.eq_ignore_ascii_case(&art.kind)) {
                return true;
            }
        }
    }
    false
}

fn asset_matches_target(asset: &Asset, targets: &[String]) -> bool {
    asset
        .metadata
        .get("artifact_kinds")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .any(|k| targets.iter().any(|t| t.eq_ignore_ascii_case(k)))
        })
        .unwrap_or(false)
}

/// Pick the most relevant version of an asset for a target set: target-matching artifact
/// first, then the only version, then a `preset` version, then the first version.
fn pick_version_for_asset(
    state: &AppState,
    asset: &Asset,
    targets: &[String],
) -> Result<Option<AssetVersion>> {
    let versions = state.db.list_asset_versions(&asset.id)?;
    if versions.is_empty() {
        return Ok(None);
    }
    if let Some(v) = versions
        .iter()
        .find(|v| version_matches_targets(state, v, targets))
    {
        return Ok(Some(v.clone()));
    }
    if versions.len() == 1 {
        return Ok(versions.into_iter().next());
    }
    if let Some(v) = versions.iter().find(|v| v.source == "preset") {
        return Ok(Some(v.clone()));
    }
    Ok(versions.into_iter().next())
}

/// Resolve which asset/version/deployment a retest targets.
///
/// Order:
/// 1. explicit `version_id` (with optional `deployment_id`/`asset_id` consistency checks);
/// 2. explicit `deployment_id` (with optional `asset_id`);
/// 3. explicit `asset_id` (finding-link version for that asset, else the only version, else a
///    target-matching version; ambiguous multi-version assets need `version_id`);
/// 4. the finding's linked assets (`finding_assets`), preferring `affected` links that carry
///    a version/deployment, then `related`, then `fixed`;
/// 5. the deployment of the finding's original instance (`find_deployment_by_instance`);
/// 6. `finding.asset_ids`;
/// 7. the finding's vector target names (`calliope_board`, `radica_log`, …) mapped to the
///    seeded `asset_<target>` (assets are seeded best-effort) or to a stored version whose
///    artifact kind matches the target.
///
/// Nothing resolves ⇒ a clear error telling the caller to pass `version_id`, `deployment_id`
/// or `asset_id`.
pub fn resolve_target(
    state: &AppState,
    finding: &Finding,
    req: &StartRetestRequest,
) -> Result<ResolvedTarget> {
    let targets: Vec<String> = finding
        .vector_id
        .as_deref()
        .and_then(|v| crate::custom_vectors::find_def(state, v))
        .map(|v| v.targets)
        .unwrap_or_default();
    let version_arg = trim_opt(req.version_id.as_deref());
    let deployment_arg = trim_opt(req.deployment_id.as_deref());
    let asset_arg = trim_opt(req.asset_id.as_deref());

    // 1. Explicit version.
    if let Some(vid) = version_arg.as_deref() {
        let version = state
            .db
            .get_asset_version(vid)?
            .ok_or_else(|| anyhow!("unknown asset version '{vid}'"))?;
        let asset = state
            .db
            .get_asset(&version.asset_id)?
            .ok_or_else(|| anyhow!("unknown asset '{}' (version '{vid}')", version.asset_id))?;
        if let Some(aid) = asset_arg.as_deref() {
            if aid != asset.id {
                bail!(
                    "version '{vid}' belongs to asset '{}', not '{aid}'",
                    asset.id
                );
            }
        }
        let deployment = match deployment_arg.as_deref() {
            Some(did) => {
                let d = state
                    .db
                    .get_asset_deployment(did)?
                    .ok_or_else(|| anyhow!("unknown asset deployment '{did}'"))?;
                if d.asset_id != asset.id {
                    bail!(
                        "deployment '{did}' belongs to asset '{}', not '{}'",
                        d.asset_id,
                        asset.id
                    );
                }
                if let Some(dv) = d.version_id.as_deref() {
                    if dv != version.id {
                        bail!(
                            "deployment '{did}' is for version '{dv}', not '{}'",
                            version.id
                        );
                    }
                }
                Some(d)
            }
            None => None,
        };
        return Ok(ResolvedTarget {
            asset: Some(asset),
            version: Some(version),
            deployment,
            source: "explicit",
        });
    }

    // 2. Explicit deployment.
    if let Some(did) = deployment_arg.as_deref() {
        let deployment = state
            .db
            .get_asset_deployment(did)?
            .ok_or_else(|| anyhow!("unknown asset deployment '{did}'"))?;
        let asset = state
            .db
            .get_asset(&deployment.asset_id)?
            .ok_or_else(|| anyhow!("unknown asset '{}' (deployment '{did}')", deployment.asset_id))?;
        if let Some(aid) = asset_arg.as_deref() {
            if aid != asset.id {
                bail!(
                    "deployment '{did}' belongs to asset '{}', not '{aid}'",
                    asset.id
                );
            }
        }
        let version = match deployment.version_id.as_deref() {
            Some(vid) => Some(state.db.get_asset_version(vid)?.ok_or_else(|| {
                anyhow!("deployment '{did}' references missing version '{vid}'")
            })?),
            None => pick_version_for_asset(state, &asset, &targets)?,
        };
        return Ok(ResolvedTarget {
            asset: Some(asset),
            version,
            deployment: Some(deployment),
            source: "explicit",
        });
    }

    // 3. Explicit asset.
    if let Some(aid) = asset_arg.as_deref() {
        let asset = state
            .db
            .get_asset(aid)?
            .ok_or_else(|| anyhow!("unknown asset '{aid}'"))?;
        let links = state.db.list_finding_assets(&finding.id)?;
        let linked_version = links
            .iter()
            .find(|l| l.asset_id == asset.id && l.version_id.is_some())
            .and_then(|l| l.version_id.clone());
        let version = match linked_version {
            Some(vid) => Some(state.db.get_asset_version(&vid)?.ok_or_else(|| {
                anyhow!("unknown asset version '{vid}' (linked to finding)")
            })?),
            None => {
                let versions = state.db.list_asset_versions(&asset.id)?;
                match versions.len() {
                    0 => bail!(
                        "asset '{}' has no versions to retest; add a version first or pass version_id/deployment_id",
                        asset.id
                    ),
                    1 => versions.into_iter().next(),
                    n => {
                        let matching: Vec<AssetVersion> = versions
                            .iter()
                            .filter(|v| version_matches_targets(state, v, &targets))
                            .cloned()
                            .collect();
                        if matching.len() == 1 {
                            matching.into_iter().next()
                        } else {
                            bail!(
                                "asset '{}' has {n} versions; pass version_id (or deployment_id) to choose which version to retest",
                                asset.id
                            )
                        }
                    }
                }
            }
        };
        return Ok(ResolvedTarget {
            asset: Some(asset),
            version,
            deployment: None,
            source: "explicit",
        });
    }

    // 4. Finding links (prefer affected links with a version/deployment).
    let links = state.db.list_finding_assets(&finding.id)?;
    if let Some(link) = preferred_link(&links) {
        if let Some(asset) = state.db.get_asset(&link.asset_id)? {
            let deployment = match link.deployment_id.as_deref() {
                Some(did) => state.db.get_asset_deployment(did)?,
                None => None,
            };
            let version = match link.version_id.as_deref() {
                Some(vid) => state.db.get_asset_version(vid)?,
                None => match deployment.as_ref().and_then(|d| d.version_id.as_deref()) {
                    Some(vid) => state.db.get_asset_version(vid)?,
                    None => pick_version_for_asset(state, &asset, &targets)?,
                },
            };
            if version.is_some() || deployment.is_some() {
                return Ok(ResolvedTarget {
                    asset: Some(asset),
                    version,
                    deployment,
                    source: "link",
                });
            }
        }
    }

    // 5. The finding's original lab instance deployment.
    if let Some(iid) = trim_opt(finding.instance_id.as_deref()) {
        if let Some(deployment) = state.db.find_deployment_by_instance(&iid)? {
            if let Some(asset) = state.db.get_asset(&deployment.asset_id)? {
                let version = match deployment.version_id.as_deref() {
                    Some(vid) => state.db.get_asset_version(vid)?,
                    None => pick_version_for_asset(state, &asset, &targets)?,
                };
                return Ok(ResolvedTarget {
                    asset: Some(asset),
                    version,
                    deployment: Some(deployment),
                    source: "instance",
                });
            }
        }
    }

    // 6. Finding.asset_ids fallback (for rows whose links were not materialised).
    for aid in &finding.asset_ids {
        if let Some(asset) = state.db.get_asset(aid)? {
            if let Some(version) = pick_version_for_asset(state, &asset, &targets)? {
                return Ok(ResolvedTarget {
                    asset: Some(asset),
                    version: Some(version),
                    deployment: None,
                    source: "finding_asset",
                });
            }
        }
    }

    // 7. Vector target name → seeded asset / artifact-matching asset version.
    if let Some(vid) = trim_opt(finding.vector_id.as_deref()) {
        let def = crate::custom_vectors::find_def(state, &vid)
            .ok_or_else(|| anyhow!("finding references unknown vector '{vid}'"))?;
        let mut ensured_seeded = false;
        let mut candidates: Vec<Asset> = Vec::new();
        for t in &def.targets {
            if t.eq_ignore_ascii_case("host")
                || t.eq_ignore_ascii_case("any")
                || t.eq_ignore_ascii_case("all")
            {
                continue;
            }
            let aid = format!("asset_{}", t.to_ascii_lowercase());
            let mut asset = state.db.get_asset(&aid)?;
            if asset.is_none() && !ensured_seeded {
                // Seeding is idempotent and DB-only; it materialises the preset assets when
                // the workbench has preset artifacts but `ensure_seeded` has not run yet.
                let _ = assets::ensure_seeded(state);
                ensured_seeded = true;
                asset = state.db.get_asset(&aid)?;
            }
            if let Some(a) = asset {
                if !candidates.iter().any(|c| c.id == a.id) {
                    candidates.push(a);
                }
            }
        }
        // Also consider assets whose seeded metadata names the target artifact kind.
        if !def.targets.is_empty() {
            if let Ok(all_assets) = state.db.list_assets() {
                for a in all_assets {
                    if asset_matches_target(&a, &def.targets)
                        && !candidates.iter().any(|c| c.id == a.id)
                    {
                        candidates.push(a);
                    }
                }
            }
        }
        let mut fallback_asset: Option<Asset> = None;
        for asset in candidates {
            match pick_version_for_asset(state, &asset, &def.targets)? {
                Some(version) => {
                    return Ok(ResolvedTarget {
                        asset: Some(asset),
                        version: Some(version),
                        deployment: None,
                        source: "vector_target",
                    });
                }
                None => {
                    if fallback_asset.is_none() {
                        fallback_asset = Some(asset);
                    }
                }
            }
        }
        // Artifact-kind matching for custom assets (an artifact's kind == vector target).
        let artifacts = state.db.list_artifacts()?;
        let all_versions = state.db.list_all_asset_versions()?;
        for t in &def.targets {
            for art in artifacts.iter().filter(|a| a.kind.eq_ignore_ascii_case(t)) {
                if let Some(v) = all_versions
                    .iter()
                    .find(|v| v.artifact_id.as_deref() == Some(art.id.as_str()))
                {
                    if let Some(asset) = state.db.get_asset(&v.asset_id)? {
                        return Ok(ResolvedTarget {
                            asset: Some(asset),
                            version: Some(v.clone()),
                            deployment: None,
                            source: "vector_target",
                        });
                    }
                }
            }
        }
        if let Some(asset) = fallback_asset {
            bail!(
                "asset '{}' (for vector target {}) has no versions to retest; add a version (e.g. a fixed/uploaded WASM) or pass version_id/deployment_id/asset_id",
                asset.id,
                def.id
            );
        }
    }

    bail!(
        "cannot resolve a target asset/version for finding {} ({}); pass version_id, deployment_id or asset_id",
        finding.code,
        finding.id
    )
}

// ---------------------------------------------------------------------------
// Lab target preparation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct PreparedLabTarget {
    asset_id: Option<String>,
    version_id: Option<String>,
    deployment_id: Option<String>,
    testnet_id: String,
    instance_id: String,
    instance_id_b58: String,
    state_hash: Option<String>,
    state_len: Option<usize>,
    created_testnet: bool,
}

fn retest_label(finding: &Finding, retest: &Retest) -> String {
    let short: String = retest
        .id
        .trim_start_matches("retest_")
        .chars()
        .take(12)
        .collect();
    truncate_chars(&format!("retest {} {}", finding.code, short), 72)
}

/// Import the resolved target into a lab testnet (a fresh one unless `testnet_id` was
/// explicitly requested) and create a fresh instance. Never touches the live node.
async fn prepare_lab_target(
    state: &Arc<AppState>,
    finding: &Finding,
    retest: &Retest,
    target: &ResolvedTarget,
    req: &StartRetestRequest,
) -> Result<PreparedLabTarget> {
    let label = retest_label(finding, retest);
    let explicit_testnet = trim_opt(req.testnet_id.as_deref());
    let fresh_testnet_name = if explicit_testnet.is_none() {
        Some(crate::freenet::testnet::unique_testnet_name(state, &label)?)
    } else {
        None
    };
    let import_req = ImportToTestnetRequest {
        asset_id: target.asset.as_ref().map(|a| a.id.clone()),
        version_id: target.version.as_ref().map(|v| v.id.clone()),
        deployment_id: trim_opt(req.deployment_id.as_deref()),
        testnet_id: explicit_testnet.clone(),
        params_hex: None,
        state_hex: None,
        name: Some(label.clone()),
        all_nodes: Some(true),
        create_testnet: Some(explicit_testnet.is_none()),
        testnet_name: fresh_testnet_name,
        gateways: None,
        peers: None,
    };
    let out = assets::import_to_testnet(state, import_req)
        .await
        .map_err(|e| anyhow!("prepare lab testnet/instance for the retest: {e:#}"))?;
    let testnet_id = out
        .pointer("/testnet/id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("import result is missing testnet.id"))?
        .to_string();
    let inst = out
        .get("instance")
        .ok_or_else(|| anyhow!("import result is missing instance"))?;
    let instance_id = inst
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("import result is missing instance.id"))?
        .to_string();
    Ok(PreparedLabTarget {
        asset_id: out
            .pointer("/asset/id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| target.asset.as_ref().map(|a| a.id.clone())),
        version_id: out
            .pointer("/version/id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| target.version.as_ref().map(|v| v.id.clone())),
        deployment_id: out
            .pointer("/deployment/id")
            .and_then(Value::as_str)
            .map(str::to_string),
        testnet_id,
        instance_id,
        instance_id_b58: inst
            .get("instance_id_b58")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        state_hash: inst
            .get("state_hash")
            .and_then(Value::as_str)
            .map(str::to_string),
        state_len: inst
            .get("state_len")
            .and_then(Value::as_u64)
            .map(|n| n as usize),
        created_testnet: out
            .get("created_testnet")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

/// Fallback for clean-room preparation failures: the finding's original lab instance, only
/// when its testnet is still live.
async fn fallback_lab_target(state: &Arc<AppState>, finding: &Finding) -> Option<PreparedLabTarget> {
    let iid = trim_opt(finding.instance_id.as_deref())?;
    let inst = state.db.get_instance(&iid).ok().flatten()?;
    let live = state.testnets.lock().await.contains_key(&inst.testnet_id);
    if !live {
        return None;
    }
    let dep = state.db.find_deployment_by_instance(&inst.id).ok().flatten();
    let version_id = match dep.as_ref().and_then(|d| d.version_id.clone()) {
        Some(v) => Some(v),
        None => state
            .db
            .list_all_asset_versions()
            .ok()
            .and_then(|vs| {
                vs.into_iter()
                    .find(|v| v.artifact_id.as_deref() == Some(inst.artifact_id.as_str()))
                    .map(|v| v.id)
            }),
    };
    let asset_id = dep.as_ref().map(|d| d.asset_id.clone()).or_else(|| {
        version_id
            .as_deref()
            .and_then(|vid| state.db.get_asset_version(vid).ok().flatten())
            .map(|v| v.asset_id)
    });
    Some(PreparedLabTarget {
        asset_id,
        version_id,
        deployment_id: dep.as_ref().map(|d| d.id.clone()),
        testnet_id: inst.testnet_id.clone(),
        instance_id: inst.id.clone(),
        instance_id_b58: inst.instance_id_b58.clone(),
        state_hash: inst.state_hash.clone(),
        state_len: inst.state_len,
        created_testnet: false,
    })
}

// ---------------------------------------------------------------------------
// Verdict application (shared by fix runner and record_result)
// ---------------------------------------------------------------------------

/// Apply a retest's recorded verdict to its finding and persist both the finding note and the
/// asset/evidence links.
///
/// * `fixed` ⇒ `FindingStatus::Fixed`, link the targeted asset/version/deployment with
///   `FindingAsset.role = "fixed"` (deduped via `assets::attach_finding`), append/link the
///   evidence;
/// * `reproduced` ⇒ status becomes `Confirmed`, note + evidence recorded, no `fixed` link;
/// * `inconclusive` ⇒ status unchanged, note (+ any evidence) recorded.
///
/// Notes live in `finding.details["retests"]` (array of `{retest_id, mode, verdict, summary,
/// at, negative_control, version_id, deployment_id, agent_id}`; an existing entry for the same
/// retest id is replaced, so the helper is idempotent) and `finding.details["last_retest"]`.
/// Evidence already owned by another finding keeps its owner (`finding_id`); the id is still
/// appended to the finding's `evidence_ids`. Emits `finding`.
pub fn apply_retest_verdict(state: &AppState, retest: &Retest) -> Result<Finding> {
    let verdict = retest
        .verdict
        .ok_or_else(|| anyhow!("retest '{}' has no verdict to apply", retest.id))?;
    let mut finding = state
        .db
        .get_finding(&retest.finding_id)?
        .ok_or_else(|| anyhow!("unknown finding '{}' (retest '{}')", retest.finding_id, retest.id))?;
    let now = now_iso();
    let at = retest
        .finished_at
        .clone()
        .unwrap_or_else(|| now.clone());

    // 1. Note in details["retests"] + details["last_retest"].
    let note = json!({
        "retest_id": retest.id,
        "mode": retest.mode,
        "verdict": verdict,
        "summary": truncate_chars(&retest.summary, 2000),
        "at": at,
        "negative_control": retest.negative_control,
        "version_id": retest.version_id,
        "deployment_id": retest.deployment_id,
        "agent_id": retest.agent_id,
    });
    if !finding.details.is_object() {
        finding.details = json!({});
    }
    let has_array = finding
        .details
        .get("retests")
        .map(Value::is_array)
        .unwrap_or(false);
    if !has_array {
        finding.details["retests"] = json!([]);
    }
    if let Some(arr) = finding.details.get_mut("retests").and_then(Value::as_array_mut) {
        if let Some(existing) = arr.iter_mut().find(|x| {
            x.get("retest_id").and_then(Value::as_str) == Some(retest.id.as_str())
        }) {
            *existing = note.clone();
        } else {
            arr.push(note.clone());
        }
    }
    finding.details["last_retest"] = note;

    // 2. Status mapping.
    match verdict {
        RetestVerdict::Fixed => finding.status = FindingStatus::Fixed,
        RetestVerdict::Reproduced => finding.status = FindingStatus::Confirmed,
        RetestVerdict::Inconclusive => {}
    }

    // 3. Evidence: append existing ids; relink only evidence nobody else owns.
    let mut to_link: Vec<String> = Vec::new();
    for raw in &retest.evidence_ids {
        let id = raw.trim();
        if id.is_empty() {
            continue;
        }
        let Some(ev) = state.db.get_evidence(id)? else {
            continue;
        };
        if !finding.evidence_ids.iter().any(|x| x == id) {
            finding.evidence_ids.push(id.to_string());
        }
        if ev.finding_id.is_none() || ev.finding_id.as_deref() == Some(finding.id.as_str()) {
            to_link.push(id.to_string());
        }
    }
    if !to_link.is_empty() {
        state.db.link_evidence_to_finding(&to_link, &finding.id)?;
    }

    // 4. `fixed` link (attach_finding also syncs finding_assets → finding.asset_ids and emits
    // an `asset` event). Skip stale ids rather than failing the whole verdict.
    let mut linked_asset: Option<String> = None;
    if verdict == RetestVerdict::Fixed {
        let asset_id = match retest.asset_id.clone() {
            Some(a) => Some(a),
            None => match retest.version_id.as_deref() {
                Some(vid) => state.db.get_asset_version(vid)?.map(|v| v.asset_id),
                None => None,
            },
        };
        if let Some(asset_id) = asset_id {
            if state.db.get_asset(&asset_id)?.is_some() {
                let version_id = match retest.version_id.as_deref() {
                    Some(vid) => match state.db.get_asset_version(vid)? {
                        Some(v) if v.asset_id == asset_id => Some(vid.to_string()),
                        _ => None,
                    },
                    None => None,
                };
                let deployment_id = match retest.deployment_id.as_deref() {
                    Some(did) => match state.db.get_asset_deployment(did)? {
                        Some(d) if d.asset_id == asset_id => Some(did.to_string()),
                        _ => None,
                    },
                    None => None,
                };
                match assets::attach_finding(
                    state,
                    &finding.id,
                    &asset_id,
                    version_id.as_deref(),
                    deployment_id.as_deref(),
                    Some("fixed"),
                ) {
                    Ok(link) => linked_asset = Some(link.asset_id),
                    Err(e) => tracing::warn!(
                        finding = %finding.id,
                        retest = %retest.id,
                        error = %format!("{e:#}"),
                        "could not link the fixed asset version to the finding"
                    ),
                }
            }
        }
    }
    if let Some(aid) = linked_asset {
        if !finding.asset_ids.contains(&aid) {
            finding.asset_ids.push(aid);
        }
    }

    finding.updated_at = now;
    state.db.save_finding(&finding)?;
    state.emit(
        "finding",
        finding.run_id.as_deref(),
        None,
        serde_json::to_value(&finding).unwrap_or(Value::Null),
    );
    Ok(finding)
}

// ---------------------------------------------------------------------------
// Clean-room context (retester-only, redacted)
// ---------------------------------------------------------------------------

/// Build the redacted clean-room retest context for [`super::tools`].
///
/// Contains only: retest id/mode/status, asset brief (id/name/kind/description), version
/// brief (id/label/source/artifact_id/params/code hashes/wasm_len — no notes/metadata),
/// deployment brief (no notes), prepared lab testnet + nodes, prepared instance, target
/// ids/ports, the finding's vector catalog entry (id/code/name/class/severity/summary/targets),
/// bounded evidence previews (no metadata/paths), constraints and instructions. It never
/// includes the finding title/summary/class/severity/root_cause/remediation/exploit_steps/
/// details/notes/report/target, nor `retest.before`/`after`/`notes`/`summary`.
pub(crate) async fn build_retest_context(state: &AppState, retest: &Retest) -> Result<Value> {
    let finding = state
        .db
        .get_finding(&retest.finding_id)?
        .ok_or_else(|| anyhow!("finding for retest '{}' was not found", retest.id))?;
    let mut asset = match retest.asset_id.as_deref() {
        Some(id) => state.db.get_asset(id)?,
        None => None,
    };
    let mut version = match retest.version_id.as_deref() {
        Some(id) => state.db.get_asset_version(id)?,
        None => None,
    };
    let deployment = match retest.deployment_id.as_deref() {
        Some(id) => state.db.get_asset_deployment(id)?,
        None => None,
    };
    if version.is_none() {
        if let Some(vid) = deployment.as_ref().and_then(|d| d.version_id.as_deref()) {
            version = state.db.get_asset_version(vid)?;
        }
    }
    if asset.is_none() {
        if let Some(v) = version.as_ref() {
            asset = state.db.get_asset(&v.asset_id)?;
        }
    }
    let testnet_id = retest
        .testnet_id
        .clone()
        .ok_or_else(|| anyhow!("retest '{}' has no prepared testnet yet; retry shortly", retest.id))?;
    let instance_id = retest
        .instance_id
        .clone()
        .ok_or_else(|| anyhow!("retest '{}' has no prepared instance yet; retry shortly", retest.id))?;
    let instance = state.db.get_instance(&instance_id)?.ok_or_else(|| {
        anyhow!(
            "prepared instance '{instance_id}' for retest '{}' was not found",
            retest.id
        )
    })?;
    let testnet = state.db.get_testnet(&testnet_id)?.ok_or_else(|| {
        anyhow!(
            "prepared testnet '{testnet_id}' for retest '{}' was not found",
            retest.id
        )
    })?;
    let live = state.testnets.lock().await.contains_key(&testnet.id);

    let nodes: Vec<Value> = testnet
        .nodes
        .iter()
        .map(|n| {
            let ws_port = crate::sandbox::network::ws_port(&n.ws_url);
            json!({
                "index": n.index,
                "role": n.role,
                "ws_url": n.ws_url,
                "ws_port": ws_port,
                "alive": n.alive,
                "ws_url_sandbox": ws_port.map(|p| format!("ws://127.0.0.1:{p}/v1/contract/command")),
            })
        })
        .collect();
    let ws_urls: Vec<String> = testnet.nodes.iter().map(|n| n.ws_url.clone()).collect();
    let ws_ports: Vec<u16> = testnet
        .nodes
        .iter()
        .filter_map(|n| crate::sandbox::network::ws_port(&n.ws_url))
        .collect();

    let vectors: Vec<Value> = finding
        .vector_id
        .as_deref()
        .and_then(|v| crate::custom_vectors::find_def(state, v))
        .map(|v| {
            vec![json!({
                "id": v.id,
                "code": v.code,
                "name": v.name,
                "class": v.class,
                "severity": v.severity,
                "summary": v.summary,
                "targets": v.targets,
            })]
        })
        .unwrap_or_default();

    let evidence = context_evidence(state, &finding)?;

    let version_ctx = version.as_ref().map(|v| {
        json!({
            "id": v.id,
            "label": v.label,
            "source": v.source,
            "artifact_id": v.artifact_id,
            "params_hex": v.params_hex,
            "code_hash_hex": v.code_hash_hex,
            "code_hash_b58": v.code_hash_b58,
            "wasm_len": v.wasm_len,
        })
    });
    let deployment_ctx = deployment.as_ref().map(|d| {
        json!({
            "id": d.id,
            "environment": d.environment,
            "testnet_id": d.testnet_id,
            "instance_id": d.instance_id,
            "contract_key": d.contract_key,
            "params_hex": d.params_hex,
            "state_hash": d.state_hash,
            "state_len": d.state_len,
        })
    });

    let constraints = vec![
        "Lab-only: the prepared testnet/instance is the only target; never touch the live node on :7509.",
        "Negative/baseline control is required for reproduced and fixed verdicts.",
        "Verdict rules: reproduced = the target vector still proves the issue on the prepared target; fixed = the oracle ran and did not prove it; inconclusive = cannot determine.",
        "Allowed tools: retest_context, retest_record_result, vector_run, sandbox_exec, workspace_list/read/write, skills_list/read, skill_resource, testnet_list/get/smoke/logs, get_freenet_source_path, fetch_crate_source, crate_source_list.",
        "Report evidence ids from your own vector_run/sandbox runs; do not claim results you did not execute.",
    ];
    let instructions = "Call retest_context first and use it as your only task context. Reproduce or refute the issue on the prepared lab target with vector_run against the prepared instance and/or sandbox_exec probes; run a negative/baseline control; then call retest_record_result ONCE with retest_id, verdict, summary, evidence_ids and negative_control. verdict=reproduced means the target vector still proves the issue on the prepared target; fixed means the oracle ran and did not prove it (and the control passes); inconclusive means you cannot determine. Cite evidence ids from your own runs and describe the control you actually ran. Do not attempt to read run findings/goals/facts/reports. Do not switch target testnet/instance. Lab-only: never touch the live node on :7509.";

    Ok(json!({
        "retest_id": retest.id,
        "mode": retest.mode,
        "status": retest.status,
        "asset": asset.as_ref().map(asset_brief),
        "version": version_ctx,
        "deployment": deployment_ctx,
        "testnet": {
            "id": testnet.id,
            "name": testnet.name,
            "cluster_name": testnet.name,
            "status": testnet.status,
            "gateways": testnet.gateways,
            "peers": testnet.peers,
            "live": live,
            "nodes": nodes,
        },
        "instance": {
            "id": instance.id,
            "name": instance.name,
            "kind": instance.kind,
            "instance_id_b58": instance.instance_id_b58,
            "code_hash_hex": instance.code_hash_hex,
            "params_hex": instance.params_hex,
            "state_hash": instance.state_hash,
            "state_len": instance.state_len,
            "imported_nodes": instance.imported_nodes,
        },
        "target": {
            "testnet_id": testnet_id,
            "instance_id": instance_id,
            "instance_id_b58": instance.instance_id_b58,
            "vector_id": finding.vector_id,
            "ws_urls": ws_urls,
            "ws_ports": ws_ports,
            "sandbox_reachability": "The prepared testnet/instance is your run's target: vector_run with these testnet_id/instance_id values and sandbox_exec with network=lab reach the same lab nodes through the sandbox relay on the ws_port values; host loopback (:8787, :7509) is blocked.",
        },
        "vectors": vectors,
        "evidence": evidence,
        "constraints": constraints,
        "instructions": instructions,
    }))
}

/// Evidence embedded in `retest_context`: finding `evidence_ids` first, then any other
/// evidence attached to the finding, bounded by count and total preview bytes.
fn context_evidence(state: &AppState, finding: &Finding) -> Result<Vec<Value>> {
    let mut ordered: Vec<Evidence> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for id in &finding.evidence_ids {
        let id = id.trim();
        if id.is_empty() || !seen.insert(id.to_string()) {
            continue;
        }
        if let Some(ev) = state.db.get_evidence(id)? {
            ordered.push(ev);
        }
    }
    for ev in state.db.evidence_for_finding(&finding.id)? {
        if seen.insert(ev.id.clone()) {
            ordered.push(ev);
        }
    }
    // Agent `vector_run` copies reference the oracle run's finding: include its evidence too
    // (the copy itself has no evidence rows attached — they belong to the oracle finding).
    if let Some(oid) = finding
        .details
        .get("oracle_finding_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(oracle) = state.db.get_finding(oid)? {
            for id in &oracle.evidence_ids {
                let id = id.trim();
                if id.is_empty() || !seen.insert(id.to_string()) {
                    continue;
                }
                if let Some(ev) = state.db.get_evidence(id)? {
                    ordered.push(ev);
                }
            }
            for ev in state.db.evidence_for_finding(&oracle.id)? {
                if seen.insert(ev.id.clone()) {
                    ordered.push(ev);
                }
            }
        }
    }
    let mut out = Vec::new();
    let mut budget = CONTEXT_EVIDENCE_TOTAL_BYTES;
    for ev in ordered.into_iter().take(MAX_CONTEXT_EVIDENCE) {
        if budget == 0 {
            break;
        }
        let cap = CONTEXT_EVIDENCE_PREVIEW_BYTES.min(budget);
        let item = evidence_context_item(state, &ev, cap);
        let used = item
            .pointer("/content/preview")
            .and_then(Value::as_str)
            .map(|s| s.len())
            .unwrap_or(0);
        budget = budget.saturating_sub(used);
        out.push(item);
    }
    Ok(out)
}

fn read_evidence_prefix(state: &AppState, ev: &Evidence, max: usize) -> std::io::Result<Vec<u8>> {
    let path = state.config.evidence_dir().join(&ev.path);
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(max as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

/// One redacted evidence item: preview only (UTF-8 text or hex prefix for binary); no
/// metadata/path/summary, so nothing sensitive attached to the evidence row leaks.
fn evidence_context_item(state: &AppState, ev: &Evidence, max_bytes: usize) -> Value {
    let max = max_bytes.min(CONTEXT_EVIDENCE_PREVIEW_BYTES);
    let total = ev.size;
    let base = json!({
        "id": ev.id,
        "kind": ev.kind,
        "label": ev.label,
        "content_type": ev.content_type,
        "bytes_len": ev.size,
        "sha256": ev.sha256,
        "created_at": ev.created_at,
    });
    let bytes = match read_evidence_prefix(state, ev, max) {
        Ok(b) => b,
        Err(_) => {
            let mut v = base;
            v["content"] = json!({"encoding": "unavailable", "preview": "", "truncated": total > 0, "total_bytes": total});
            return v;
        }
    };
    let truncated = total > bytes.len();
    let (encoding, preview, truncated) = if bytes.is_empty() {
        ("utf8", String::new(), false)
    } else {
        match std::str::from_utf8(&bytes) {
            Ok(s) => ("utf8", s.to_string(), truncated),
            Err(e) if e.error_len().is_none() && truncated => (
                "utf8",
                String::from_utf8_lossy(&bytes[..e.valid_up_to()]).to_string(),
                true,
            ),
            Err(_) => {
                let prefix = &bytes[..bytes.len().min(256)];
                (
                    "hex",
                    hex::encode(prefix),
                    total > prefix.len() || truncated,
                )
            }
        }
    };
    let mut v = base;
    v["content"] = json!({
        "encoding": encoding,
        "preview": preview,
        "truncated": truncated,
        "total_bytes": total,
    });
    v
}

// ---------------------------------------------------------------------------
// Fix / regression runner
// ---------------------------------------------------------------------------

fn load_active_retest(state: &AppState, id: &str) -> Result<Option<Retest>> {
    Ok(match state.db.get_retest(id)? {
        Some(r) if !r.status.is_terminal() => Some(r),
        _ => None,
    })
}

async fn run_retest(state: Arc<AppState>, retest_id: String) {
    let mode = match state.db.get_retest(&retest_id) {
        Ok(Some(r)) => r.mode,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(
                retest = %retest_id,
                error = %format!("{e:#}"),
                "retest runner could not load the retest row"
            );
            return;
        }
    };
    match mode {
        RetestMode::Fix => run_fix(state, retest_id).await,
        RetestMode::CleanRoom | RetestMode::AutoCleanRoom => {
            run_clean_room(state, retest_id).await
        }
    }
}

/// Mark an active retest `Failed` + `Inconclusive`, record the error and apply the
/// inconclusive note to the finding. Never overwrites a terminal row (a concurrent cancel or
/// recorded verdict wins).
fn fail_retest(state: &AppState, retest_id: &str, error: String, mut after: Value) {
    let Some(mut retest) = state.db.get_retest(retest_id).ok().flatten() else {
        return;
    };
    if retest.status.is_terminal() {
        return;
    }
    let now = now_iso();
    let err = super::sanitize_error(state, &error);
    let err = truncate_chars(&err, 4000);
    retest.status = RetestStatus::Failed;
    retest.verdict = Some(RetestVerdict::Inconclusive);
    retest.error = Some(err.clone());
    retest.finished_at = Some(now.clone());
    if retest.started_at.is_none() {
        retest.started_at = Some(now);
    }
    if !after.is_object() {
        after = json!({});
    }
    after["error"] = json!(err);
    after["verdict"] = json!("inconclusive");
    retest.after = after;
    if let Err(e) = state.db.save_retest(&retest) {
        tracing::warn!(
            retest = %retest.id,
            error = %format!("{e:#}"),
            "could not persist failed retest row"
        );
        return;
    }
    emit_retest(state, "failed", &retest);
    if let Err(e) = apply_retest_verdict(state, &retest) {
        tracing::warn!(
            retest = %retest.id,
            error = %format!("{e:#}"),
            "could not apply failed-retest note to the finding"
        );
    }
}

async fn run_fix(state: Arc<AppState>, retest_id: String) {
    if let Err(e) = run_fix_inner(&state, &retest_id).await {
        let msg = super::sanitize_error(&state, &format!("{e:#}"));
        fail_retest(&state, &retest_id, msg, json!({"mode": "fix"}));
    }
}

async fn run_fix_inner(state: &Arc<AppState>, retest_id: &str) -> Result<()> {
    let Some(mut retest) = load_active_retest(state, retest_id)? else {
        return Ok(());
    };
    let finding = state
        .db
        .get_finding(&retest.finding_id)?
        .ok_or_else(|| anyhow!("unknown finding '{}'", retest.finding_id))?;
    retest.status = RetestStatus::Running;
    if retest.started_at.is_none() {
        retest.started_at = Some(now_iso());
    }
    state.db.save_retest(&retest)?;
    emit_retest(state, "running", &retest);

    let mut after = json!({"mode": "fix"});

    // Validate the oracle vector before touching any testnet.
    let vector_id = match trim_opt(finding.vector_id.as_deref()) {
        Some(v) => v,
        None => {
            fail_retest(
                state,
                retest_id,
                "finding has no vector_id; a fix/regression retest needs the finding's oracle vector".into(),
                after,
            );
            return Ok(());
        }
    };
    match crate::custom_vectors::find_def(state, &vector_id) {
        Some(def) => {
            if !def.implemented {
                fail_retest(
                    state,
                    retest_id,
                    format!(
                        "vector '{}' is not implemented in this build; cannot run the fix/regression oracle",
                        def.id
                    ),
                    after,
                );
                return Ok(());
            }
        }
        None => {
            fail_retest(
                state,
                retest_id,
                format!(
                    "unknown vector '{}' on finding '{}'; cannot run the fix/regression oracle",
                    vector_id, finding.id
                ),
                after,
            );
            return Ok(());
        }
    }

    // Resolve the target (explicit hints → finding links → instance deployment → vector target).
    let req = StartRetestRequest {
        finding_id: finding.id.clone(),
        mode: RetestMode::Fix,
        version_id: retest.version_id.clone(),
        deployment_id: retest.deployment_id.clone(),
        asset_id: retest.asset_id.clone(),
        testnet_id: retest.testnet_id.clone(),
        notes: None,
        created_by: None,
    };
    let target = match resolve_target(state, &finding, &req) {
        Ok(t) => t,
        Err(e) => {
            fail_retest(state, retest_id, format!("{e:#}"), after);
            return Ok(());
        }
    };
    retest.asset_id = target.asset.as_ref().map(|a| a.id.clone()).or(retest.asset_id.take());
    retest.version_id = target
        .version
        .as_ref()
        .map(|v| v.id.clone())
        .or(retest.version_id.take());
    retest.deployment_id = target
        .deployment
        .as_ref()
        .map(|d| d.id.clone())
        .or(retest.deployment_id.take());
    if let Some(cur) = state.db.get_retest(retest_id)? {
        if cur.status.is_terminal() {
            return Ok(());
        }
    }
    state.db.save_retest(&retest)?;

    // Fresh lab testnet + fresh instance of the target version.
    let prepared = match prepare_lab_target(state, &finding, &retest, &target, &req).await {
        Ok(p) => p,
        Err(e) => {
            fail_retest(state, retest_id, format!("{e:#}"), after);
            return Ok(());
        }
    };
    for (k, v) in [
        ("testnet_id", json!(prepared.testnet_id)),
        ("instance_id", json!(prepared.instance_id)),
        ("instance_id_b58", json!(prepared.instance_id_b58)),
        ("state_hash", json!(prepared.state_hash)),
        ("state_len", json!(prepared.state_len)),
        ("deployment_id", json!(prepared.deployment_id)),
        ("asset_id", json!(prepared.asset_id)),
        ("version_id", json!(prepared.version_id)),
        ("vector_id", json!(vector_id)),
    ] {
        after[k] = v;
    }

    // Re-read after the import: a cancel may have arrived while we were preparing.
    let Some(mut retest) = state.db.get_retest(retest_id)? else {
        return Ok(());
    };
    if retest.status.is_terminal() {
        if prepared.created_testnet {
            let _ = crate::freenet::stop_testnet(state, &prepared.testnet_id).await;
        }
        return Ok(());
    }
    retest.asset_id = prepared.asset_id.clone().or(retest.asset_id.take());
    retest.version_id = prepared.version_id.clone().or(retest.version_id.take());
    retest.deployment_id = prepared.deployment_id.clone().or(retest.deployment_id.take());
    retest.testnet_id = Some(prepared.testnet_id.clone());
    retest.instance_id = Some(prepared.instance_id.clone());
    state.db.save_retest(&retest)?;
    emit_retest(state, "prepared", &retest);

    // Run the oracle vector against the fresh instance.
    let ctx = AttackContext {
        run_id: None,
        intent_id: None,
        testnet_id: prepared.testnet_id.clone(),
        instance_id: prepared.instance_id.clone(),
        node_index: None,
        params: json!({}),
    };
    let outcome = match crate::attacks::execute_vector(state, &vector_id, &ctx).await {
        Ok(o) => o,
        Err(e) => {
            let msg = format!(
                "oracle vector '{vector_id}' failed on the prepared lab instance: {e:#}"
            );
            after["oracle"] = json!({"vector_id": vector_id, "error": format!("{e:#}")});
            fail_retest(state, retest_id, msg, after);
            return Ok(());
        }
    };

    let confirmed = outcome
        .finding
        .as_ref()
        .map(|f| f.status == FindingStatus::Confirmed)
        .unwrap_or(false);
    let verdict = if confirmed {
        RetestVerdict::Reproduced
    } else {
        RetestVerdict::Fixed
    };
    let oracle_run_id = outcome
        .finding
        .as_ref()
        .and_then(|f| f.details.get("oracle_run_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);
    let outcome_finding_id = outcome.finding.as_ref().map(|f| f.id.clone());
    let confirmed_finding_ids: Vec<String> = outcome
        .finding
        .iter()
        .filter(|f| f.status == FindingStatus::Confirmed)
        .map(|f| f.id.clone())
        .collect();
    after["oracle"] = json!({
        "vector_id": vector_id,
        "proven": outcome.result.proven,
        "outcome_finding_id": outcome_finding_id,
        "outcome_finding_status": outcome.finding.as_ref().map(|f| f.status),
        "oracle_run_id": oracle_run_id,
        "evidence_ids": outcome.evidence_ids,
        "summary": truncate_chars(&outcome.result.summary, 1000),
        "title": truncate_chars(&outcome.result.title, 300),
        "severity": outcome.result.severity,
    });
    after["confirmed_finding_ids"] = json!(confirmed_finding_ids);
    after["evidence_ids"] = json!(outcome.evidence_ids);
    after["verdict"] = json!(verdict.as_str());

    let asset_label = target
        .asset
        .as_ref()
        .map(|a| a.name.clone())
        .or_else(|| prepared.asset_id.clone())
        .unwrap_or_else(|| "target asset".to_string());
    let version_label = target
        .version
        .as_ref()
        .map(|v| {
            if v.label.trim().is_empty() {
                v.id.clone()
            } else {
                v.label.clone()
            }
        })
        .or_else(|| prepared.version_id.clone())
        .unwrap_or_else(|| "target version".to_string());
    let summary = if confirmed {
        format!(
            "Fix/regression retest: oracle vector {vector_id} still confirms the issue against {asset_label} version {version_label} on fresh lab instance {} (testnet {}): reproduced. Evidence: {} record(s).",
            prepared.instance_id,
            prepared.testnet_id,
            outcome.evidence_ids.len()
        )
    } else {
        format!(
            "Fix/regression retest: oracle vector {vector_id} ran against {asset_label} version {version_label} on fresh lab instance {} (testnet {}) and no longer confirms: fixed. Evidence: {} record(s).",
            prepared.instance_id,
            prepared.testnet_id,
            outcome.evidence_ids.len()
        )
    };

    // Cancel wins if it arrived while the oracle was running.
    let Some(mut retest) = state.db.get_retest(retest_id)? else {
        return Ok(());
    };
    if retest.status.is_terminal() {
        return Ok(());
    }
    let now = now_iso();
    retest.status = RetestStatus::Completed;
    retest.verdict = Some(verdict);
    retest.summary = summary;
    retest.evidence_ids = outcome.evidence_ids.clone();
    retest.after = after;
    retest.error = None;
    retest.finished_at = Some(now.clone());
    if retest.started_at.is_none() {
        retest.started_at = Some(now);
    }
    if retest.run_id.is_none() {
        retest.run_id = oracle_run_id;
    }
    state.db.save_retest(&retest)?;
    emit_retest(state, "completed", &retest);
    if let Err(e) = apply_retest_verdict(state, &retest) {
        let msg = super::sanitize_error(state, &format!("{e:#}"));
        tracing::warn!(
            retest = %retest.id,
            error = %msg,
            "verdict recorded but updating the finding failed"
        );
        retest.error = Some(format!(
            "verdict recorded but updating the finding failed: {msg}"
        ));
        let _ = state.db.save_retest(&retest);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Clean-room runner
// ---------------------------------------------------------------------------

/// Prompt for the clean-room retester. It names **no** finding details: only the retest id
/// and the `retest_context` / `retest_record_result` workflow.
pub fn clean_room_prompt(retest_id: &str) -> String {
    format!(
        "You are a clean-room retester verifying an issue under test. A retest context has been prepared for you.\n\n\
Call tools.retest_context({{\"retest_id\":\"{retest_id}\"}}) FIRST to get your context (prepared lab asset/version, target testnet/instance, target vector id, embedded evidence and the rules).\n\n\
Work from that context only:\n\
- Reproduce or refute the issue on the prepared lab target with tools.vector_run against the prepared instance and/or sandbox_exec probes.\n\
- Run a negative/baseline control that shows the target and harness work.\n\
- Record your verdict ONCE with tools.retest_record_result(retest_id=\"{retest_id}\", verdict=\"reproduced\"|\"fixed\"|\"inconclusive\", summary=..., evidence_ids=[...], negative_control=...). The negative_control description is required for reproduced and fixed verdicts; cite evidence ids from your own vector_run/sandbox_exec results.\n\n\
Do not attempt to read run findings, goals, facts, reports or other agents' evidence. Do not switch target testnet/instance. Lab-only: never touch the live node on :7509 or any external target. If the target or vector is unusable, record inconclusive and explain exactly what blocked you in the summary.\n"
    )
}

async fn run_clean_room(state: Arc<AppState>, retest_id: String) {
    if let Err(e) = run_clean_room_inner(&state, &retest_id).await {
        let msg = super::sanitize_error(&state, &format!("{e:#}"));
        fail_retest(&state, &retest_id, msg, json!({"mode": "clean_room"}));
    }
}

async fn run_clean_room_inner(state: &Arc<AppState>, retest_id: &str) -> Result<()> {
    let Some(mut retest) = load_active_retest(state, retest_id)? else {
        return Ok(());
    };
    let finding = state
        .db
        .get_finding(&retest.finding_id)?
        .ok_or_else(|| anyhow!("unknown finding '{}'", retest.finding_id))?;
    retest.status = RetestStatus::Running;
    if retest.started_at.is_none() {
        retest.started_at = Some(now_iso());
    }
    state.db.save_retest(&retest)?;
    emit_retest(state, "running", &retest);

    // Prepare a dedicated lab target. If resolution/import fails, fall back to the finding's
    // original instance only when its testnet is still a live lab testnet.
    let req = StartRetestRequest {
        finding_id: finding.id.clone(),
        mode: retest.mode,
        version_id: retest.version_id.clone(),
        deployment_id: retest.deployment_id.clone(),
        asset_id: retest.asset_id.clone(),
        testnet_id: retest.testnet_id.clone(),
        notes: None,
        created_by: None,
    };
    let mut prepared: Option<PreparedLabTarget> = None;
    let mut prep_error: Option<String> = None;
    let mut target_asset: Option<Asset> = None;
    let mut target_version: Option<AssetVersion> = None;
    match resolve_target(state, &finding, &req) {
        Ok(target) => {
            target_asset = target.asset.clone();
            target_version = target.version.clone();
            match prepare_lab_target(state, &finding, &retest, &target, &req).await {
                Ok(p) => prepared = Some(p),
                Err(e) => prep_error = Some(format!("{e:#}")),
            }
        }
        Err(e) => prep_error = Some(format!("{e:#}")),
    }
    if prepared.is_none() {
        let err_text = prep_error.unwrap_or_else(|| "could not prepare a lab target".into());
        match fallback_lab_target(state, &finding).await {
            Some(fb) => {
                tracing::warn!(
                    retest = %retest.id,
                    error = %super::sanitize_error(state, &err_text),
                    "clean-room target preparation failed; falling back to the finding's live lab instance"
                );
                target_asset = match fb.asset_id.as_deref() {
                    Some(id) => state.db.get_asset(id)?,
                    None => None,
                };
                target_version = match fb.version_id.as_deref() {
                    Some(id) => state.db.get_asset_version(id)?,
                    None => None,
                };
                prepared = Some(fb);
            }
            None => {
                let msg = format!(
                    "cannot prepare a dedicated lab target for the clean-room retest: {err_text}; the finding's original instance/testnet is not live and no fallback target is available"
                );
                fail_retest(state, retest_id, msg, json!({"mode": retest.mode}));
                return Ok(());
            }
        }
    }
    let prepared = prepared.expect("prepared target is set");

    // Cancel may have arrived while preparing: stop a freshly created testnet and bail out.
    let Some(current) = state.db.get_retest(retest_id)? else {
        return Ok(());
    };
    if current.status.is_terminal() {
        if prepared.created_testnet {
            let _ = crate::freenet::stop_testnet(state, &prepared.testnet_id).await;
        }
        return Ok(());
    }
    let mut retest = current;
    retest.asset_id = prepared
        .asset_id
        .clone()
        .or_else(|| target_asset.as_ref().map(|a| a.id.clone()))
        .or(retest.asset_id.take());
    retest.version_id = prepared
        .version_id
        .clone()
        .or_else(|| target_version.as_ref().map(|v| v.id.clone()))
        .or(retest.version_id.take());
    retest.deployment_id = prepared
        .deployment_id
        .clone()
        .or(retest.deployment_id.take());
    retest.testnet_id = Some(prepared.testnet_id.clone());
    retest.instance_id = Some(prepared.instance_id.clone());
    state.db.save_retest(&retest)?;
    emit_retest(state, "prepared", &retest);

    // Spawn the restricted clean-room retester agent (prompt names no finding details).
    let client = match crate::subnet::sidecar::client(state).await {
        Ok(c) => c,
        Err(e) => {
            let msg = format!(
                "cannot spawn the clean-room retester: subnet sidecar unavailable: {e:#}"
            );
            fail_retest(
                state,
                retest_id,
                msg,
                json!({
                    "mode": retest.mode,
                    "testnet_id": prepared.testnet_id,
                    "instance_id": prepared.instance_id,
                }),
            );
            if prepared.created_testnet {
                let _ = crate::freenet::stop_testnet(state, &prepared.testnet_id).await;
            }
            return Ok(());
        }
    };
    let prompt = clean_room_prompt(retest_id);
    let tenant = format!("retest:{retest_id}");
    let spawned = match client.spawn("retester", &prompt, Some(&tenant)).await {
        Ok(sp) => sp,
        Err(e) => {
            let msg = format!("cannot spawn the clean-room retester agent: {e:#}");
            fail_retest(
                state,
                retest_id,
                msg,
                json!({
                    "mode": retest.mode,
                    "testnet_id": prepared.testnet_id,
                    "instance_id": prepared.instance_id,
                }),
            );
            if prepared.created_testnet {
                let _ = crate::freenet::stop_testnet(state, &prepared.testnet_id).await;
            }
            return Ok(());
        }
    };

    // The agent may already have recorded a result while spawn was returning.
    let Some(current) = state.db.get_retest(retest_id)? else {
        return Ok(());
    };
    if current.status.is_terminal() {
        let _ = client.cancel(&spawned.id).await;
        return Ok(());
    }
    let mut retest = current;
    retest.agent_id = Some(spawned.id.clone());
    retest.status = RetestStatus::Running;
    if retest.started_at.is_none() {
        retest.started_at = Some(now_iso());
    }
    state.db.save_retest(&retest)?;
    emit_retest(state, "spawned", &retest);

    // Poll until the retest is terminal, the deadline passes, the agent finishes without a
    // verdict, or the hub becomes unavailable for several consecutive ticks.
    let timeout = clean_room_timeout();
    let poll = clean_room_poll_interval();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut exit_ticks: u32 = 0;
    let mut hub_err_ticks: u32 = 0;
    loop {
        tokio::time::sleep(poll).await;
        let cur = match state.db.get_retest(retest_id)? {
            Some(r) => r,
            None => return Ok(()),
        };
        if cur.status.is_terminal() {
            // Completed/Failed/Cancelled: stop the agent tree. (On Completed the verdict is
            // already saved; cancelling only cleans up the agent's remaining turn.)
            if let Err(e) = client.cancel(&spawned.id).await {
                tracing::debug!(
                    retest = %retest_id,
                    agent = %spawned.id,
                    error = %format!("{e:#}"),
                    "retester agent cancel after terminal retest was a no-op or failed"
                );
            }
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            let msg = format!(
                "clean-room retester did not record a verdict within {}s",
                timeout.as_secs()
            );
            let _ = client.cancel(&spawned.id).await;
            fail_retest(
                state,
                retest_id,
                msg,
                json!({
                    "mode": cur.mode,
                    "agent_id": spawned.id,
                    "testnet_id": prepared.testnet_id,
                    "instance_id": prepared.instance_id,
                }),
            );
            return Ok(());
        }
        match client.list_agents().await {
            Ok(agents) => {
                hub_err_ticks = 0;
                match agents.iter().find(|a| a.id == spawned.id) {
                    Some(a) if a.phase == "idle" || a.is_terminal() => {
                        exit_ticks += 1;
                        if exit_ticks >= 2 {
                            let msg = format!(
                                "clean-room retester agent finished without recording a verdict (phase {})",
                                a.phase
                            );
                            let _ = client.cancel(&spawned.id).await;
                            fail_retest(
                                state,
                                retest_id,
                                msg,
                                json!({
                                    "mode": cur.mode,
                                    "agent_id": spawned.id,
                                    "agent_phase": a.phase,
                                    "testnet_id": prepared.testnet_id,
                                    "instance_id": prepared.instance_id,
                                }),
                            );
                            return Ok(());
                        }
                    }
                    _ => exit_ticks = 0,
                }
            }
            Err(e) => {
                hub_err_ticks += 1;
                if hub_err_ticks >= 6 {
                    let msg = format!(
                        "subnet hub unavailable while waiting for the clean-room retester: {e:#}"
                    );
                    let _ = client.cancel(&spawned.id).await;
                    fail_retest(
                        state,
                        retest_id,
                        msg,
                        json!({
                            "mode": cur.mode,
                            "agent_id": spawned.id,
                            "testnet_id": prepared.testnet_id,
                            "instance_id": prepared.instance_id,
                        }),
                    );
                    return Ok(());
                }
            }
        }
    }
}
