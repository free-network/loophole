//! Optional audit archive import: historical, point-in-time research findings from
//! `assets/audit-archive-findings.json` (or `$LOOPHOLE_ARCHIVE_FINDINGS` / `--file`).
//!
//! The archive is **not** loaded on normal startup. A fresh workbench starts with no findings
//! and no evidence; findings are produced only by executable vectors. Import the snapshot
//! explicitly with `freenet-loophole archive import` (idempotent).
//!
//! The archive file is flexible: either a JSON array of findings or an object
//! `{"findings": [...], "welcome_fact": "...", "run_id": "..."}`. Each finding may be a full
//! [`Finding`](crate::model::Finding) or a partial object with only `title` (or `vector_id`);
//! missing fields are filled from the vector catalog and sensible defaults. Embedded evidence
//! entries with inline `content` / `content_base64` are stored in the evidence store and linked
//! to the finding. Imported entries are idempotent: existing ids and `(code, title)` duplicates
//! are skipped.

use crate::model::*;
use crate::state::AppState;
use anyhow::{anyhow, Context, Result};
use base64::Engine as _;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Meta key marking that the optional audit archive has been imported.
pub const ARCHIVE_META_KEY: &str = "audit_archive_v1";
/// Legacy marker written by earlier builds that auto-seeded the same file on startup.
pub const LEGACY_SEED_META_KEY: &str = "demo_seed_v1";
/// Default archive file name under `config.assets_dir`.
pub const ARCHIVE_FINDINGS_FILE: &str = "audit-archive-findings.json";

/// Result of an explicit [`import_audit_archive`] call.
#[derive(Debug, Clone)]
pub struct ArchiveImport {
    pub path: PathBuf,
    pub imported: usize,
    pub skipped: usize,
    pub already_imported: bool,
}

fn parse_severity(v: Option<&Value>) -> Option<Severity> {
    let s = v?.as_str()?.trim().to_ascii_lowercase();
    match s.as_str() {
        "critical" | "crit" | "c" => Some(Severity::Critical),
        "high" | "h" => Some(Severity::High),
        "medium" | "med" | "m" => Some(Severity::Medium),
        "low" | "l" => Some(Severity::Low),
        "info" | "informational" | "i" => Some(Severity::Info),
        _ => None,
    }
}

fn parse_confidence(v: Option<&Value>) -> Option<Confidence> {
    let s = v?.as_str()?.trim().to_ascii_lowercase();
    match s.as_str() {
        "high" | "h" => Some(Confidence::High),
        "medium" | "med" | "m" => Some(Confidence::Medium),
        "low" | "l" => Some(Confidence::Low),
        _ => None,
    }
}

fn parse_status(v: Option<&Value>) -> Option<FindingStatus> {
    let s = v?.as_str()?.trim().to_ascii_lowercase().replace(['-', ' '], "_");
    match s.as_str() {
        "open" => Some(FindingStatus::Open),
        "confirmed" | "confirm" | "proven" => Some(FindingStatus::Confirmed),
        "fixed" | "resolved" => Some(FindingStatus::Fixed),
        "false_positive" | "falsepositive" | "fp" => Some(FindingStatus::FalsePositive),
        _ => None,
    }
}

fn parse_class(v: Option<&Value>) -> Option<VectorClass> {
    let s = v?.as_str()?.trim().to_ascii_lowercase().replace(['-', ' '], "_");
    s.parse::<VectorClass>().ok()
}

fn parse_kind(v: Option<&Value>) -> EvidenceKind {
    let s = v.and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase().replace(['-', ' '], "_");
    match s.as_str() {
        "request" => EvidenceKind::Request,
        "response" => EvidenceKind::Response,
        "state_before" | "before" | "baseline" => EvidenceKind::StateBefore,
        "state_after" | "after" | "result" => EvidenceKind::StateAfter,
        "wasm" => EvidenceKind::Wasm,
        "log" => EvidenceKind::Log,
        "artifact" => EvidenceKind::Artifact,
        _ => EvidenceKind::Note,
    }
}

fn string_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|x| {
                x.as_str()
                    .map(|s| s.trim().to_string())
                    .or_else(|| x.as_object().and_then(|o| o.get("text")).and_then(Value::as_str).map(|s| s.trim().to_string()))
            })
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Value::String(s)) => s
            .split('\n')
            .map(|x| x.trim().trim_start_matches(|c: char| c.is_ascii_digit() || c == '.' || c == ')' || c == '-').trim().to_string())
            .filter(|x| !x.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn get_str<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| v.get(*k).and_then(Value::as_str)).map(str::trim).filter(|s| !s.is_empty())
}

fn get_val<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    keys.iter().find_map(|k| v.get(*k)).filter(|x| !x.is_null())
}

fn vector_for(v: &Value) -> Option<VectorDef> {
    let catalog = crate::vectors::catalog();
    if let Some(id) = get_str(v, &["vector_id", "vector"]) {
        if let Some(def) = catalog.iter().find(|d| d.id == id) {
            return Some(def.clone());
        }
    }
    if let Some(code) = get_str(v, &["code", "finding_code"]) {
        if let Some(def) = catalog.iter().find(|d| d.code.eq_ignore_ascii_case(code)) {
            return Some(def.clone());
        }
    }
    None
}

/// Build an `EvidenceDraft` from an embedded archive evidence entry. Returns `None`
/// when the entry carries no inline bytes (a bare hash cannot be imported
/// without fabricating content).
fn evidence_draft(entry: &Value) -> Option<EvidenceDraft> {
    let content = entry.get("content").and_then(Value::as_str);
    let content_b64 = entry.get("content_base64").or_else(|| entry.get("bytes_base64")).and_then(Value::as_str);
    let bytes: Vec<u8> = if let Some(c) = content {
        c.as_bytes().to_vec()
    } else if let Some(b64) = content_b64 {
        base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b64.trim()))
            .ok()?
    } else {
        return None;
    };
    let label = get_str(entry, &["label", "name"]).unwrap_or("archive evidence").to_string();
    let content_type = get_str(entry, &["content_type", "contentType", "mime"]).unwrap_or("text/plain").to_string();
    Some(EvidenceDraft {
        kind: parse_kind(entry.get("kind")),
        label,
        content_type,
        bytes,
        metadata: entry.get("metadata").cloned().filter(|m| !m.is_null()).unwrap_or_else(|| serde_json::json!({"source": "audit-archive"})),
    })
}

/// Normalize one archive entry into a `Finding` (plus embedded evidence drafts).
/// Returns `None` for entries that cannot be imported (no title/vector and no
/// usable fields).
fn finding_from_value(v: &Value, now: &str) -> Option<(Finding, Vec<EvidenceDraft>)> {
    if !v.is_object() {
        return None;
    }
    let vector = vector_for(v);
    let title = get_str(v, &["title", "name"])
        .map(ToString::to_string)
        .or_else(|| vector.as_ref().map(|d| d.name.clone()))?;
    let vector_id = get_str(v, &["vector_id", "vector"])
        .map(ToString::to_string)
        .or_else(|| vector.as_ref().map(|d| d.id.clone()));
    let code = get_str(v, &["code", "finding_code"])
        .map(ToString::to_string)
        .or_else(|| vector.as_ref().map(|d| d.code.clone()))
        .unwrap_or_default();
    let severity = parse_severity(v.get("severity"))
        .or_else(|| vector.as_ref().map(|d| d.severity))
        .unwrap_or(Severity::Medium);
    let class = parse_class(v.get("class"))
        .or_else(|| vector.as_ref().map(|d| d.class))
        .unwrap_or(VectorClass::DataIntegrity);
    let status = parse_status(v.get("status")).unwrap_or(FindingStatus::Confirmed);
    let confidence = parse_confidence(v.get("confidence")).unwrap_or(Confidence::Medium);
    let target = get_str(v, &["target"])
        .map(ToString::to_string)
        .or_else(|| vector.as_ref().map(|d| d.targets.join(", ")))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "freenet".to_string());
    let summary = get_str(v, &["summary", "description"])
        .map(ToString::to_string)
        .or_else(|| vector.as_ref().map(|d| d.summary.clone()))
        .unwrap_or_else(|| title.clone());
    let root_cause = get_str(v, &["root_cause", "rootCause"]).unwrap_or("").to_string();
    let exploit_steps = string_list(get_val(v, &["exploit_steps", "exploitSteps", "steps", "repro"]));
    let remediation = get_str(v, &["remediation"]).unwrap_or("").to_string();
    let details = get_val(v, &["details", "technical_details"]).cloned().unwrap_or(Value::Null);
    let mut tags = string_list(v.get("tags"));
    if tags.is_empty() {
        if let Some(def) = &vector {
            tags = def.tags.clone();
        }
    }
    let source = get_str(v, &["source"]).unwrap_or("audit-archive").to_string();
    let created_at = get_str(v, &["created_at"]).unwrap_or(now).to_string();
    let updated_at = get_str(v, &["updated_at"]).unwrap_or(&created_at).to_string();
    let id = get_str(v, &["id"]).map(ToString::to_string).unwrap_or_else(|| new_id("find"));
    let instance_id = get_str(v, &["instance_id", "instance"]).map(ToString::to_string);
    let run_id = get_str(v, &["run_id", "run"]).map(ToString::to_string);
    let mut evidence_ids = string_list(get_val(v, &["evidence_ids", "evidenceIds"]));
    let drafts: Vec<EvidenceDraft> = match v.get("evidence") {
        Some(Value::Array(items)) => items.iter().filter_map(evidence_draft).collect(),
        Some(Value::Object(_)) => evidence_draft(v.get("evidence").unwrap()).into_iter().collect(),
        _ => Vec::new(),
    };
    // Embedded evidence will get ids when stored; keep provided ids as-is.
    evidence_ids.retain(|s| !s.is_empty());

    let finding = Finding {
        id,
        vector_id,
        code,
        run_id,
        instance_id,
        title,
        severity,
        class,
        confidence,
        status,
        target,
        summary,
        root_cause,
        exploit_steps,
        evidence_ids,
        remediation,
        details,
        tags,
        created_at,
        updated_at,
        source: Some(source),
        ..Default::default()
    };
    Some((finding, drafts))
}

fn archive_path(state: &AppState, file: Option<&Path>) -> PathBuf {
    if let Some(p) = file {
        return p.to_path_buf();
    }
    if let Ok(p) = std::env::var("LOOPHOLE_ARCHIVE_FINDINGS") {
        let p = p.trim();
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    state.config.assets_dir.join(ARCHIVE_FINDINGS_FILE)
}

/// Import the optional point-in-time audit archive explicitly.
///
/// Normal startup never calls this. Returns `already_imported = true` with zero imports when
/// the archive marker is already set (or a legacy auto-seed marker is present), unless `force`
/// is passed. A missing archive file is an error for the explicit CLI command.
pub fn import_audit_archive(
    state: &Arc<AppState>,
    file: Option<&Path>,
    force: bool,
) -> Result<ArchiveImport> {
    let path = archive_path(state, file);
    // Serialize concurrent imports within this process.
    let _guard = match state.bootstrap_lock.try_lock() {
        Ok(g) => g,
        Err(_) => {
            return Ok(ArchiveImport { path, imported: 0, skipped: 0, already_imported: true });
        }
    };
    if !force
        && (state.db.get_meta(ARCHIVE_META_KEY)?.is_some()
            || state.db.get_meta(LEGACY_SEED_META_KEY)?.is_some())
    {
        return Ok(ArchiveImport { path, imported: 0, skipped: 0, already_imported: true });
    }
    if !path.is_file() {
        return Err(anyhow!("audit archive file not found at {}", path.display()));
    }
    let raw = std::fs::read_to_string(&path).with_context(|| format!("read archive file {}", path.display()))?;
    let root: Value = serde_json::from_str(&raw).with_context(|| format!("parse archive file {}", path.display()))?;
    let entries: Vec<&Value> = match &root {
        Value::Array(items) => items.iter().collect(),
        Value::Object(o) => match o.get("findings") {
            Some(Value::Array(items)) => items.iter().collect(),
            Some(single @ Value::Object(_)) => vec![single],
            None => Vec::new(),
            Some(other) => return Err(anyhow!("archive file 'findings' must be an array, found {other}")),
        },
        _ => return Err(anyhow!("archive file must be a JSON array or object")),
    };

    let now = now_iso();
    let mut imported = 0usize;
    let mut skipped = 0usize;
    let mut first_run_id: Option<String> = None;
    let mut seen_keys: BTreeSet<(String, String)> = BTreeSet::new();
    // Existing findings (for idempotency across partial imports / --force).
    for existing in state.db.list_findings().unwrap_or_default() {
        seen_keys.insert((existing.code.clone(), existing.title.clone()));
    }

    for entry in entries {
        let Some((mut finding, drafts)) = finding_from_value(entry, &now) else {
            skipped += 1;
            continue;
        };
        if state.db.get_finding(&finding.id)?.is_some()
            || (!finding.title.is_empty() && seen_keys.contains(&(finding.code.clone(), finding.title.clone())))
        {
            skipped += 1;
            continue;
        }
        // Store inline evidence first so its ids can be referenced by the finding.
        let mut stored_ids: Vec<String> = Vec::new();
        for draft in &drafts {
            match state.store_evidence(finding.run_id.as_deref(), None, draft) {
                Ok(ev) => stored_ids.push(ev.id),
                Err(e) => tracing::warn!("archive evidence store failed for {}: {e:#}", finding.id),
            }
        }
        if !stored_ids.is_empty() {
            for id in &stored_ids {
                if !finding.evidence_ids.contains(id) {
                    finding.evidence_ids.push(id.clone());
                }
            }
        }
        if finding.source.as_deref().map(|s| s.is_empty()).unwrap_or(true) {
            finding.source = Some("audit-archive".into());
        }
        state.db.save_finding(&finding)?;
        if !stored_ids.is_empty() {
            state.db.link_evidence_to_finding(&stored_ids, &finding.id)?;
        }
        link_finding_graph(state, &finding)?;
        state.emit(
            "finding",
            finding.run_id.as_deref(),
            None,
            serde_json::to_value(&finding).unwrap_or(Value::Null),
        );
        state.emit(
            "log",
            finding.run_id.as_deref(),
            None,
            serde_json::json!({"source": "audit_archive", "message": format!("imported audit archive finding {} ({})", finding.code, finding.title), "finding_id": finding.id}),
        );
        seen_keys.insert((finding.code.clone(), finding.title.clone()));
        if first_run_id.is_none() {
            first_run_id = finding.run_id.clone();
        }
        imported += 1;
    }

    let fallback_run = first_run_id.or_else(|| {
        root.get("run_id").and_then(Value::as_str).map(ToString::to_string)
    });
    add_welcome_fact(state, &root, fallback_run.as_deref())?;

    state.db.set_meta(ARCHIVE_META_KEY, "1")?;
    state.db.set_meta("audit_archive_at", &now)?;
    if !force || imported > 0 {
        state.db.set_meta("audit_archive_count", &imported.to_string())?;
    }
    tracing::info!("audit archive: imported {} finding(s), skipped {} from {}", imported, skipped, path.display());
    Ok(ArchiveImport { path, imported, skipped, already_imported: false })
}

fn link_finding_graph(state: &AppState, f: &Finding) -> Result<()> {
    let node_id = format!("finding:{}", f.id);
    state.ensure_graph_node(
        &node_id,
        f.run_id.as_deref(),
        "finding",
        &f.title,
        serde_json::json!({
            "finding_id": f.id,
            "code": f.code,
            "severity": f.severity,
            "vector_id": f.vector_id,
            "source": f.source,
        }),
    )?;
    if let Some(vid) = &f.vector_id {
        let vnode = format!("vector:{vid}");
        if let Some(vdef) = crate::vectors::find(vid) {
            let _ = state.ensure_graph_node(&vnode, None, "vector", &vdef.name, serde_json::json!({"code": vdef.code, "class": vdef.class}));
            let _ = state.add_graph_edge(f.run_id.as_deref(), &node_id, &vnode, "via");
        }
    }
    if let Some(iid) = &f.instance_id {
        if state.db.get_instance(iid).ok().flatten().is_some() {
            let inode = format!("instance:{iid}");
            let _ = state.add_graph_edge(f.run_id.as_deref(), &node_id, &inode, "affects");
        }
    }
    Ok(())
}

fn add_welcome_fact(state: &AppState, root: &Value, fallback_run_id: Option<&str>) -> Result<()> {
    let (text, run_id) = match root.get("welcome_fact") {
        Some(Value::String(s)) => (s.trim().to_string(), fallback_run_id.map(ToString::to_string)),
        Some(Value::Object(o)) => (
            o.get("text").and_then(Value::as_str).unwrap_or("").trim().to_string(),
            o.get("run_id")
                .and_then(Value::as_str)
                .map(ToString::to_string)
                .or_else(|| fallback_run_id.map(ToString::to_string)),
        ),
        _ => return Ok(()),
    };
    if text.is_empty() {
        return Ok(());
    }
    // A fact is run-scoped; only attach when a real run exists.
    let Some(run_id) = run_id else { return Ok(()) };
    if state.db.get_run(&run_id)?.is_none() {
        return Ok(());
    }
    let existing = state.db.list_facts(&run_id)?;
    if existing.iter().any(|f| f.text == text) {
        return Ok(());
    }
    let fact = Fact {
        id: new_id("fact"),
        run_id,
        intent_id: None,
        agent_id: None,
        text,
        source: Some("audit-archive".into()),
        created_at: now_iso(),
        ..Default::default()
    };
    state.db.save_fact(&fact)?;
    let node_id = format!("fact:{}", fact.id);
    let _ = state.ensure_graph_node(&node_id, Some(&fact.run_id), "fact", &fact.text, serde_json::json!({"source": fact.source}));
    state.emit("fact", Some(&fact.run_id), None, serde_json::to_value(&fact).unwrap_or(Value::Null));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_state(tag: &str, archive: Option<&str>) -> (Arc<AppState>, PathBuf) {
        let n = TMP_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("loophole-archive-test-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("assets")).unwrap();
        if let Some(s) = archive {
            std::fs::write(dir.join("assets").join(ARCHIVE_FINDINGS_FILE), s).unwrap();
        }
        let mut cfg = Config::from_env();
        cfg.data_dir = dir.clone();
        cfg.assets_dir = dir.join("assets");
        cfg.skills_dir = dir.join("skills");
        let state = AppState::new(cfg).unwrap();
        (state, dir)
    }

    #[test]
    fn nothing_is_imported_unless_requested_and_missing_archive_errors() {
        let (state, dir) = temp_state("missing", None);
        // A plain AppState never imports findings or evidence by itself.
        assert!(state.db.list_findings().unwrap().is_empty());
        assert!(state.db.list_evidence().unwrap().is_empty());
        let err = import_audit_archive(&state, None, false).unwrap_err();
        assert!(err.to_string().contains("not found"), "unexpected error: {err}");
        assert!(state.db.list_findings().unwrap().is_empty());
        assert!(state.db.get_meta(ARCHIVE_META_KEY).unwrap().is_none());
        // Dropping the archive in later still imports it explicitly.
        std::fs::write(
            dir.join("assets").join(ARCHIVE_FINDINGS_FILE),
            r#"[{"vector_id":"calliope.board-equal-bump-order","title":"Archived later"}]"#,
        )
        .unwrap();
        let res = import_audit_archive(&state, None, false).unwrap();
        assert_eq!((res.imported, res.skipped, res.already_imported), (1, 0, false));
        assert_eq!(state.db.list_findings().unwrap().len(), 1);
        assert_eq!(state.db.get_meta(ARCHIVE_META_KEY).unwrap().as_deref(), Some("1"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn flexible_schema_imports_full_and_partial_findings_with_evidence() {
        let seed = r#"{
            "findings": [
                {
                    "id": "find_seed_full",
                    "vector_id": "calliope.board-equal-bump-order",
                    "title": "Curated board equal-bump finding",
                    "severity": "Critical",
                    "confidence": "high",
                    "status": "confirmed",
                    "target": "calliope_board@lab",
                    "summary": "Full-form archive finding.",
                    "root_cause": "Equal-bump metadata is first-writer-wins.",
                    "exploit_steps": ["step one", "step two"],
                    "remediation": "Make equal-bump merges deterministic.",
                    "tags": ["calliope", "board"],
                    "evidence": [
                        {"kind": "note", "label": "archive note", "content_type": "text/plain", "content": "observed state delta"},
                        {"kind": "request", "label": "inline b64", "content_type": "application/octet-stream", "content_base64": "aGVsbG8="}
                    ]
                },
                {
                    "vector_id": "radica.handle-backdate",
                    "title": "Minimal archive finding",
                    "details": {"observations": ["attacker ts=1 wins"]}
                },
                {"severity": "low"}
            ],
            "welcome_fact": {"text": "Archive findings imported explicitly.", "run_id": "run_missing"}
        }"#;
        let (state, dir) = temp_state("flex", Some(seed));
        let res = import_audit_archive(&state, None, false).unwrap();
        assert_eq!((res.imported, res.skipped, res.already_imported), (2, 1, false));
        let findings = state.db.list_findings().unwrap();
        assert_eq!(findings.len(), 2, "invalid entry skipped: {findings:?}");

        let full = findings.iter().find(|f| f.id == "find_seed_full").unwrap();
        assert_eq!(full.code, "FDA-C-04", "code filled from catalog");
        assert_eq!(full.class, VectorClass::OrderExecution, "class filled from catalog");
        assert_eq!(full.severity, Severity::Critical);
        assert_eq!(full.confidence, Confidence::High);
        assert_eq!(full.status, FindingStatus::Confirmed);
        assert_eq!(full.target, "calliope_board@lab");
        assert_eq!(full.exploit_steps, vec!["step one", "step two"]);
        assert_eq!(full.source.as_deref(), Some("audit-archive"));
        assert_eq!(full.evidence_ids.len(), 2, "two embedded evidence drafts stored and linked");
        let evs = state.db.evidence_for_finding(&full.id).unwrap();
        assert_eq!(evs.len(), 2);
        assert!(evs.iter().any(|e| e.label == "archive note" && e.size == "observed state delta".len()));
        assert!(evs.iter().any(|e| e.label == "inline b64" && e.size == 5));
        // evidence is content-addressed: blake3 of stored bytes matches the row
        for e in &evs {
            let bytes = state.read_evidence(e).unwrap();
            assert_eq!(blake3::hash(&bytes).to_hex().to_string(), e.sha256);
        }

        let minimal = findings.iter().find(|f| f.title == "Minimal archive finding").unwrap();
        assert_eq!(minimal.severity, Severity::High, "severity defaults to catalog severity");
        assert_eq!(minimal.class, VectorClass::Backdating);
        assert_eq!(minimal.target, "radica_log");
        assert_eq!(minimal.status, FindingStatus::Confirmed);
        assert!(minimal.details["observations"].is_array());
        assert!(!minimal.id.is_empty());
        assert_eq!(minimal.source.as_deref(), Some("audit-archive"));

        // welcome fact skipped because run_missing does not exist
        assert!(state.db.list_facts("run_missing").unwrap().is_empty());

        // graph nodes created for imported findings
        let graph = state.db.list_graph(None).unwrap();
        assert!(graph.nodes.iter().any(|n| n.id == format!("finding:{}", full.id)));

        // meta markers
        assert_eq!(state.db.get_meta(ARCHIVE_META_KEY).unwrap().as_deref(), Some("1"));
        assert_eq!(state.db.get_meta("audit_archive_count").unwrap().as_deref(), Some("2"));

        // second call is a no-op; a changed file is not re-imported.
        std::fs::write(
            dir.join("assets").join(ARCHIVE_FINDINGS_FILE),
            r#"[{"title":"Should not be imported"}]"#,
        )
        .unwrap();
        let again = import_audit_archive(&state, None, false).unwrap();
        assert!(again.already_imported);
        assert_eq!((again.imported, again.skipped), (0, 0));
        assert_eq!(state.db.list_findings().unwrap().len(), 2);

        // --force imports only entries that are still missing (duplicates skipped).
        let forced = import_audit_archive(&state, None, true).unwrap();
        assert_eq!((forced.imported, forced.skipped), (1, 0));
        assert_eq!(state.db.list_findings().unwrap().len(), 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn existing_findings_are_not_duplicated_and_welcome_fact_attaches_to_real_run() {
        let (state, dir) = temp_state("idem", None);
        let run = Run { id: "run_seed".into(), goal: "seed".into(), ..Default::default() };
        state.db.save_run(&run).unwrap();
        let existing = Finding {
            id: "find_existing".into(),
            title: "Already here".into(),
            code: "FDA-X".into(),
            ..Default::default()
        };
        state.db.save_finding(&existing).unwrap();
        let seed = r#"{
            "run_id": "run_seed",
            "findings": [
                {"id": "find_existing", "title": "Already here", "code": "FDA-X"},
                {"code": "FDA-X", "title": "Already here"},
                {"title": "Brand new", "code": "FDA-Y", "severity": "low", "run_id": "run_seed"}
            ],
            "welcome_fact": "Welcome to the archived workbench."
        }"#;
        std::fs::write(dir.join("assets").join(ARCHIVE_FINDINGS_FILE), seed).unwrap();
        import_audit_archive(&state, None, false).unwrap();
        let findings = state.db.list_findings().unwrap();
        let titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
        assert!(titles.contains(&"Already here"));
        assert!(titles.contains(&"Brand new"));
        assert_eq!(findings.len(), 2, "duplicates skipped: {titles:?}");
        let facts = state.db.list_facts("run_seed").unwrap();
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].text, "Welcome to the archived workbench.");
        // second call (and a forced one) does not duplicate entries or the fact.
        import_audit_archive(&state, None, false).unwrap();
        let forced = import_audit_archive(&state, None, true).unwrap();
        assert_eq!(forced.imported, 0);
        assert_eq!(state.db.list_findings().unwrap().len(), 2);
        assert_eq!(state.db.list_facts("run_seed").unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_archive_returns_error_without_marking_done() {
        let (state, dir) = temp_state("bad", Some("{not valid json"));
        assert!(import_audit_archive(&state, None, false).is_err());
        assert!(state.db.get_meta(ARCHIVE_META_KEY).unwrap().is_none());
        assert!(state.db.list_findings().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_auto_seed_marker_counts_as_already_imported() {
        let (state, dir) = temp_state("legacy", None);
        state.db.set_meta(LEGACY_SEED_META_KEY, "1").unwrap();
        std::fs::write(
            dir.join("assets").join(ARCHIVE_FINDINGS_FILE),
            r#"[{"vector_id":"calliope.board-equal-bump-order","title":"Legacy marker"}]"#,
        )
        .unwrap();
        let res = import_audit_archive(&state, None, false).unwrap();
        assert!(res.already_imported);
        assert_eq!(res.imported, 0);
        assert!(state.db.list_findings().unwrap().is_empty());
        // Explicit force still imports missing entries on an old DB.
        let forced = import_audit_archive(&state, None, true).unwrap();
        assert_eq!(forced.imported, 1);
        assert_eq!(state.db.get_meta(ARCHIVE_META_KEY).unwrap().as_deref(), Some("1"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
