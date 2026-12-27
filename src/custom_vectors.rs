//! Agent-authored scripted oracle vectors.
//!
//! The built-in attack catalog (`src/vectors.rs`) only covers the Calliope/Radica research
//! contracts. New targets (a repo, an app, a freshly reconstructed contract) need their own
//! executable oracle: a **custom vector** is a small program (Python, Node or Bash) that runs in
//! the bubblewrap sandbox against the run's lab testnet (relay only, no web), executes an attack
//! or probe, and writes a structured JSON verdict to `/workspace/vector-result.json`
//! (`$LOOPHOLE_RESULT_PATH`). The workbench stores the script + fixtures under
//! `<data>/vectors/<id>/`, mounts them read-only at `/vector`, and turns the verdict into the
//! usual attack-engine outcome: evidence blobs, facts, a `confirmed` finding when
//! `"proven": true` (only proven vectors can back an oracle goal), and retests.
//!
//! MCP tools: `vector_create`, `vector_update`, `vector_get`, `vector_delete`,
//! `vector_validate`, `vector_resource_write` (see `src/agent_mcp/tools.rs`). The same
//! definitions are visible in `vectors_list`, `run_context.vectors`, `tools.vector_run`,
//! `POST /api/vectors/:id/run` and the UI.

use crate::attacks::AttackRun;
use crate::model::*;
use crate::sandbox::{NetworkProfile, SandboxSpec};
use crate::state::AppState;
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

/// Directory (under `data_dir`) holding custom-vector scripts and fixtures.
pub const VECTORS_DIR: &str = "vectors";
/// Script languages a custom vector may use.
pub const LANGUAGES: &[&str] = &["python", "node", "bash"];
/// Maximum script size (bytes).
pub const MAX_SCRIPT_BYTES: usize = 128 * 1024;
/// Per-resource / total resource limits mounted at `/vector`.
pub const MAX_RESOURCE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_RESOURCE_FILES: usize = 20;
pub const MAX_RESOURCE_TOTAL: usize = 32 * 1024 * 1024;
/// Default/min/max execution timeout for a scripted vector.
pub const DEFAULT_TIMEOUT_SECS: u64 = 180;
pub const MIN_TIMEOUT_SECS: u64 = 10;
pub const MAX_TIMEOUT_SECS: u64 = 900;
/// File the script writes its JSON verdict to (inside `/workspace`).
pub const RESULT_FILE: &str = "vector-result.json";
/// Bound on the verdict file.
pub const MAX_RESULT_BYTES: usize = 4 * 1024 * 1024;
/// Evidence limits for verdict-embedded evidence items.
pub const MAX_EVIDENCE_ITEMS: usize = 32;
pub const MAX_EVIDENCE_ITEM_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_EVIDENCE_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Bound on stdout/stderr kept as execution-log evidence.
const EXEC_LOG_MAX_BYTES: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// Paths & naming
// ---------------------------------------------------------------------------

pub fn vectors_root(state: &AppState) -> PathBuf {
    state.config.data_dir.join(VECTORS_DIR)
}

pub fn vector_dir(state: &AppState, id: &str) -> PathBuf {
    vectors_root(state).join(id)
}

/// Canonical script filename for a language (`attack.py`, `attack.js`, `attack.sh`).
pub fn script_file_name(language: &str) -> String {
    match language {
        "node" => "attack.js".into(),
        "bash" => "attack.sh".into(),
        _ => "attack.py".into(),
    }
}

/// Host interpreter used to execute (and syntax-check) a script language.
pub fn interpreter(language: &str) -> &'static str {
    match language {
        "node" => "node",
        "bash" => "bash",
        _ => "python3",
    }
}

/// Normalize language aliases; returns `None` for unsupported values.
pub fn normalize_language(raw: &str) -> Option<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "python" | "py" | "python3" => Some("python".into()),
        "node" | "nodejs" | "javascript" | "js" => Some("node".into()),
        "bash" | "sh" | "shell" => Some("bash".into()),
        _ => None,
    }
}

pub fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

fn clean_opt(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// Validate a custom vector id: `[a-z0-9][a-z0-9._-]{1,63}`, not colliding with a built-in id.
pub fn validate_id(raw: &str) -> Result<String> {
    let id = raw.trim();
    if id.len() < 2 || id.len() > 64 {
        bail!("vector id must be 2-64 characters (got {})", id.len());
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-' | '_'))
    {
        bail!(
            "vector id '{id}' may only contain lowercase letters, digits, '.', '-' and '_'"
        );
    }
    let first = id.chars().next().unwrap_or(' ');
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        bail!("vector id '{id}' must start with a lowercase letter or digit");
    }
    if id.ends_with('.') || id.contains("..") {
        bail!("vector id '{id}' is not a valid identifier");
    }
    if crate::vectors::find(id).is_some() {
        bail!("vector id '{id}' is a built-in catalog vector; pick another id (e.g. 'custom.{id}')");
    }
    Ok(id.to_string())
}

/// Validate a finding code (e.g. `FH-01`): uppercase letters/digits/`-`, 2..=24 chars, unique
/// across built-in vectors and other custom vectors (`exclude_id` = the vector being updated).
pub fn validate_code(state: &AppState, raw: &str, exclude_id: Option<&str>) -> Result<String> {
    let code = raw.trim().to_ascii_uppercase();
    if code.len() < 2 || code.len() > 24 {
        bail!("code must be 2-24 characters (got {})", code.len());
    }
    if !code
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-')
    {
        bail!("code '{code}' may only contain uppercase letters, digits and '-'");
    }
    let first = code.chars().next().unwrap_or(' ');
    if !first.is_ascii_uppercase() {
        bail!("code '{code}' must start with an uppercase letter");
    }
    if let Some(v) = crate::vectors::catalog()
        .into_iter()
        .find(|v| v.code.eq_ignore_ascii_case(&code))
    {
        bail!("code '{code}' is already used by built-in vector '{}'", v.id);
    }
    for cv in state.db.list_custom_vectors()? {
        if exclude_id == Some(cv.id.as_str()) {
            continue;
        }
        if cv.code.eq_ignore_ascii_case(&code) {
            bail!("code '{code}' is already used by custom vector '{}'", cv.id);
        }
    }
    Ok(code)
}

fn validate_summary(raw: &str) -> Result<String> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("summary is required (one or two sentences describing the hypothesis/oracle)");
    }
    if s.chars().count() > 4000 {
        bail!("summary is too long (max 4000 chars)");
    }
    Ok(s.to_string())
}

fn validate_script(language: &str, script: &str) -> Result<()> {
    if script.trim().is_empty() {
        bail!("script must not be empty");
    }
    if script.len() > MAX_SCRIPT_BYTES {
        bail!(
            "script is too large ({} bytes; max {MAX_SCRIPT_BYTES})",
            script.len()
        );
    }
    if script.contains('\0') {
        bail!("script contains a NUL byte");
    }
    if !LANGUAGES.contains(&language) {
        bail!(
            "unsupported language '{language}' (allowed: {})",
            LANGUAGES.join(", ")
        );
    }
    Ok(())
}

fn validate_timeout(timeout_secs: u64) -> Result<u64> {
    if !(MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS).contains(&timeout_secs) {
        bail!(
            "timeout_secs must be between {MIN_TIMEOUT_SECS} and {MAX_TIMEOUT_SECS} (got {timeout_secs})"
        );
    }
    Ok(timeout_secs)
}

fn validate_list(items: &[String], what: &str, max_items: usize, max_len: usize) -> Result<Vec<String>> {
    if items.len() > max_items {
        bail!("{what}: too many entries (max {max_items})");
    }
    let mut out = Vec::with_capacity(items.len());
    for raw in items {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        if s.chars().count() > max_len {
            bail!("{what}: entry is too long (max {max_len} chars)");
        }
        if !out.iter().any(|x| x == s) {
            out.push(s.to_string());
        }
    }
    Ok(out)
}

/// Syntax-check a script with the interpreter's parser (no execution). Returns a status note;
/// when the interpreter is not installed on the host the check is skipped with a note.
pub fn check_script_syntax(language: &str, script: &str) -> Result<String> {
    let ext = match language {
        "node" => "js",
        "bash" => "sh",
        _ => "py",
    };
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() % 1_000_000_000)
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!(
        "lp-vec-syntax-{}-{}.{}",
        std::process::id(),
        nanos,
        ext
    ));
    std::fs::write(&path, script).with_context(|| format!("write temp script {}", path.display()))?;
    let (program, args): (&str, Vec<String>) = match language {
        "node" => ("node", vec!["--check".into(), path.display().to_string()]),
        "bash" => ("bash", vec!["-n".into(), path.display().to_string()]),
        _ => (
            "python3",
            vec![
                "-m".into(),
                "py_compile".into(),
                path.display().to_string(),
            ],
        ),
    };
    let out = std::process::Command::new(program).args(&args).output();
    let _ = std::fs::remove_file(&path);
    match out {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(format!(
            "syntax check skipped: host interpreter '{program}' not found (checked at execution time)"
        )),
        Err(e) => Err(anyhow!("could not run {program} for the syntax check: {e}")),
        Ok(o) if o.status.success() => Ok("syntax ok".into()),
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            let msg = truncate_chars(stderr.trim(), 1200);
            bail!("{language} syntax error: {msg}")
        }
    }
}

// ---------------------------------------------------------------------------
// CRUD
// ---------------------------------------------------------------------------

/// Input for creating/updating a custom vector (all fields optional except on create where
/// `name`, `class`, `severity`, `summary` and `script` are required).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CustomVectorInput {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub class: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub targets: Option<Vec<String>>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub steps: Option<Vec<String>>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub references: Option<Vec<String>>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub destructive: Option<bool>,
    #[serde(default)]
    pub script: Option<String>,
}

fn slugify(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for c in raw.trim().to_ascii_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn auto_code(state: &AppState) -> String {
    let used_codes: Vec<String> = crate::vectors::catalog()
        .into_iter()
        .map(|v| v.code.to_ascii_uppercase())
        .chain(
            state
                .db
                .list_custom_vectors()
                .unwrap_or_default()
                .into_iter()
                .map(|v| v.code.to_ascii_uppercase()),
        )
        .collect();
    for i in 1..1000 {
        let c = format!("CUSTOM-{i:02}");
        if !used_codes.iter().any(|u| u == &c) {
            return c;
        }
    }
    format!("CUSTOM-{:x}", crate::model::new_id("x").len())
}

fn auto_id(state: &AppState, seed: &str) -> String {
    let slug = {
        let s = slugify(seed);
        if s.is_empty() {
            "vector".to_string()
        } else {
            truncate_chars(&s, 40)
        }
    };
    let base = format!("custom.{slug}");
    if crate::vectors::find(&base).is_none() && state.db.get_custom_vector(&base).ok().flatten().is_none() {
        return base;
    }
    for i in 2..1000 {
        let cand = format!("{base}-{i}");
        if state.db.get_custom_vector(&cand).ok().flatten().is_none() {
            return cand;
        }
    }
    format!("custom.vector-{}", &crate::model::new_id("v")[2..])
}

/// Create a custom vector (writes `<data>/vectors/<id>/attack.<ext>` and the DB row).
pub fn create(state: &AppState, input: CustomVectorInput, created_by: &str) -> Result<CustomVector> {
    let name = clean_opt(input.name.as_deref())
        .ok_or_else(|| anyhow!("name is required (a short human-readable vector name)"))?;
    if name.chars().count() > 200 {
        bail!("name is too long (max 200 chars)");
    }
    let class_raw = clean_opt(input.class.as_deref())
        .ok_or_else(|| anyhow!("class is required (backdating|stale_state|signature_spoofing|order_execution|authorization|availability|data_integrity|host_trust|control)"))?;
    let class: VectorClass = class_raw
        .to_ascii_lowercase()
        .parse()
        .map_err(|e: String| anyhow!("invalid class: {e}"))?;
    let sev_raw = clean_opt(input.severity.as_deref())
        .ok_or_else(|| anyhow!("severity is required (critical|high|medium|low|info)"))?;
    let severity: Severity = sev_raw
        .to_ascii_lowercase()
        .parse()
        .map_err(|e: String| anyhow!("invalid severity: {e}"))?;
    let summary = validate_summary(
        input
            .summary
            .as_deref()
            .ok_or_else(|| anyhow!("summary is required"))?,
    )?;
    let script = input
        .script
        .as_deref()
        .ok_or_else(|| anyhow!("script is required (the oracle/attack program text)"))?;
    let language = match input.language.as_deref() {
        Some(raw) => normalize_language(raw)
            .ok_or_else(|| anyhow!("unsupported language '{raw}' (allowed: python, node, bash)"))?,
        None => "python".to_string(),
    };
    validate_script(&language, script)?;
    let timeout_secs = validate_timeout(input.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS))?;

    let code = match clean_opt(input.code.as_deref()) {
        Some(c) => validate_code(state, &c, None)?,
        None => auto_code(state),
    };
    let id = match clean_opt(input.id.as_deref()) {
        Some(raw) => {
            let id = validate_id(&raw)?;
            if state.db.get_custom_vector(&id)?.is_some() {
                bail!("custom vector '{id}' already exists; use vector_update to change it");
            }
            id
        }
        None => auto_id(state, &code),
    };
    let syntax = check_script_syntax(&language, script)?;
    let now = now_iso();
    let script_file = script_file_name(&language);
    let dir = vector_dir(state, &id);
    std::fs::create_dir_all(&dir).with_context(|| format!("create vector dir {}", dir.display()))?;
    std::fs::write(dir.join(&script_file), script)
        .with_context(|| format!("write vector script {}", script_file))?;
    let defensive = ["attack.py", "attack.js", "attack.sh"]
        .iter()
        .filter(|f| **f != script_file.as_str())
        .map(|f| dir.join(f))
        .filter(|p| p.exists());
    for old in defensive {
        let _ = std::fs::remove_file(old);
    }
    let cv = CustomVector {
        id: id.clone(),
        code,
        name,
        class,
        severity,
        targets: validate_list(input.targets.as_deref().unwrap_or(&[]), "targets", 20, 80)?,
        summary,
        description: truncate_chars(input.description.as_deref().unwrap_or("").trim(), 40000),
        steps: validate_list(input.steps.as_deref().unwrap_or(&[]), "steps", 50, 2000)?,
        tags: validate_list(input.tags.as_deref().unwrap_or(&[]), "tags", 30, 60)?,
        references: validate_list(
            input.references.as_deref().unwrap_or(&[]),
            "references",
            30,
            300,
        )?,
        language,
        timeout_secs,
        destructive: input.destructive.unwrap_or(false),
        script_file,
        script_sha256: sha256_hex(script.as_bytes()),
        script_len: script.len(),
        resources: Vec::new(),
        created_by: clean_opt(Some(created_by)),
        created_at: now.clone(),
        updated_at: now,
    };
    state.db.save_custom_vector(&cv)?;
    let _ = syntax;
    Ok(cv)
}

/// Update a custom vector. Only agent-created vectors can be updated; built-in catalog vectors
/// are read-only. Any provided field replaces the stored one; changing `language` without a new
/// `script` renames the existing script file.
pub fn update(state: &AppState, id: &str, input: CustomVectorInput) -> Result<CustomVector> {
    let id = id.trim();
    let Some(mut cv) = state.db.get_custom_vector(id)? else {
        if crate::vectors::find(id).is_some() {
            bail!("built-in vector '{id}' is read-only; create a custom vector instead");
        }
        bail!("unknown custom vector '{id}'");
    };
    let mut script_to_write: Option<(String, String)> = None; // (language, script)
    if let Some(code) = clean_opt(input.code.as_deref()) {
        cv.code = validate_code(state, &code, Some(&cv.id))?;
    }
    if let Some(name) = clean_opt(input.name.as_deref()) {
        if name.chars().count() > 200 {
            bail!("name is too long (max 200 chars)");
        }
        cv.name = name;
    }
    if let Some(class) = clean_opt(input.class.as_deref()) {
        cv.class = class
            .to_ascii_lowercase()
            .parse()
            .map_err(|e: String| anyhow!("invalid class: {e}"))?;
    }
    if let Some(sev) = clean_opt(input.severity.as_deref()) {
        cv.severity = sev
            .to_ascii_lowercase()
            .parse()
            .map_err(|e: String| anyhow!("invalid severity: {e}"))?;
    }
    if let Some(summary) = input.summary.as_deref() {
        cv.summary = validate_summary(summary)?;
    }
    if let Some(desc) = input.description.as_deref() {
        cv.description = truncate_chars(desc.trim(), 40000);
    }
    if let Some(steps) = input.steps.as_deref() {
        cv.steps = validate_list(steps, "steps", 50, 2000)?;
    }
    if let Some(tags) = input.tags.as_deref() {
        cv.tags = validate_list(tags, "tags", 30, 60)?;
    }
    if let Some(refs) = input.references.as_deref() {
        cv.references = validate_list(refs, "references", 30, 300)?;
    }
    if let Some(targets) = input.targets.as_deref() {
        cv.targets = validate_list(targets, "targets", 20, 80)?;
    }
    if let Some(t) = input.timeout_secs {
        cv.timeout_secs = validate_timeout(t)?;
    }
    if let Some(d) = input.destructive {
        cv.destructive = d;
    }
    if let Some(lang_raw) = input.language.as_deref() {
        let lang = normalize_language(lang_raw)
            .ok_or_else(|| anyhow!("unsupported language '{lang_raw}' (allowed: python, node, bash)"))?;
        cv.language = lang;
    }
    if let Some(script) = input.script.as_deref() {
        validate_script(&cv.language, script)?;
        script_to_write = Some((cv.language.clone(), script.to_string()));
    }
    let dir = vector_dir(state, &cv.id);
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("create vector dir {}", dir.display()))?;
    let new_script_file = script_file_name(&cv.language);
    let old_script_file = cv.script_file.clone();
    if let Some((lang, script)) = script_to_write {
        check_script_syntax(&lang, &script)?;
        std::fs::write(dir.join(&new_script_file), &script)
            .with_context(|| format!("write vector script {new_script_file}"))?;
        cv.script_file = new_script_file.clone();
        cv.script_sha256 = sha256_hex(script.as_bytes());
        cv.script_len = script.len();
    } else if old_script_file != new_script_file {
        // Language changed without a new script: move the existing script to the new name.
        let old_path = dir.join(&old_script_file);
        let bytes = std::fs::read(&old_path).with_context(|| {
            format!(
                "read existing script {} while changing language",
                old_path.display()
            )
        })?;
        let text = String::from_utf8_lossy(&bytes).to_string();
        check_script_syntax(&cv.language, &text)?;
        std::fs::write(dir.join(&new_script_file), &bytes)
            .with_context(|| format!("write vector script {new_script_file}"))?;
        let _ = std::fs::remove_file(&old_path);
        cv.script_file = new_script_file;
        cv.script_sha256 = sha256_hex(&bytes);
        cv.script_len = bytes.len();
    }
    cv.updated_at = now_iso();
    state.db.save_custom_vector(&cv)?;
    Ok(cv)
}

/// Delete a custom vector (DB row + script/resource directory). Refused when findings reference
/// it (history and fix retests rerun the vector). Built-in vectors cannot be deleted.
pub fn delete(state: &AppState, id: &str) -> Result<Value> {
    let id = id.trim();
    let Some(cv) = state.db.get_custom_vector(id)? else {
        if crate::vectors::find(id).is_some() {
            bail!("built-in vector '{id}' cannot be deleted");
        }
        bail!("unknown custom vector '{id}'");
    };
    let referencing: Vec<String> = state
        .db
        .list_findings()?
        .into_iter()
        .filter(|f| f.vector_id.as_deref() == Some(cv.id.as_str()))
        .map(|f| f.id)
        .collect();
    if !referencing.is_empty() {
        bail!(
            "custom vector '{}' is referenced by finding(s) {}; it is kept for history and fix retests",
            cv.id,
            referencing.join(", ")
        );
    }
    let dir = vector_dir(state, &cv.id);
    if dir.exists() {
        std::fs::remove_dir_all(&dir)
            .with_context(|| format!("remove vector dir {}", dir.display()))?;
    }
    state.db.delete_custom_vector(&cv.id)?;
    Ok(json!({
        "deleted": true,
        "vector_id": cv.id,
        "code": cv.code,
        "note": "custom vector and its script/resources were removed; runs that used it keep their history",
    }))
}

pub fn get(state: &AppState, id: &str) -> Result<Option<CustomVector>> {
    state.db.get_custom_vector(id.trim())
}

pub fn list(state: &AppState) -> Result<Vec<CustomVector>> {
    state.db.list_custom_vectors()
}

/// Resolve a custom vector by id or code.
pub fn find_custom(state: &AppState, raw: &str) -> Result<Option<CustomVector>> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    if let Some(cv) = state.db.get_custom_vector(raw)? {
        return Ok(Some(cv));
    }
    let lower = raw.to_ascii_lowercase();
    for cv in state.db.list_custom_vectors()? {
        if cv.id.eq_ignore_ascii_case(raw) || cv.code.eq_ignore_ascii_case(&lower) {
            return Ok(Some(cv));
        }
    }
    Ok(None)
}

/// Convert a custom vector to the catalog `VectorDef` shape used by the attack engine, planner
/// and UI.
pub fn to_vector_def(cv: &CustomVector) -> VectorDef {
    let mut tags = cv.tags.clone();
    if !tags.iter().any(|t| t == "custom") {
        tags.push("custom".into());
    }
    VectorDef {
        id: cv.id.clone(),
        code: cv.code.clone(),
        name: cv.name.clone(),
        class: cv.class,
        severity: cv.severity,
        summary: cv.summary.clone(),
        description: cv.description.clone(),
        targets: if cv.targets.is_empty() {
            vec!["any".into()]
        } else {
            cv.targets.clone()
        },
        preconditions: vec![
            "A live lab testnet (the run's target testnet); the script reaches its nodes through the sandbox relay (WS_API_PORT and /workspace/testnet.json).".into(),
            "The script runs in a fresh bubblewrap sandbox with network=lab; the vector script and fixtures are mounted read-only at /vector; /workspace is read-write for the verdict file.".into(),
        ],
        steps: cv.steps.clone(),
        skill: String::new(),
        tags,
        implemented: true,
        destructive: cv.destructive,
        references: cv.references.clone(),
    }
}

/// Built-in catalog followed by custom vectors (in creation order).
pub fn catalog_with_custom(state: &AppState) -> Vec<VectorDef> {
    let mut out = crate::vectors::catalog();
    if let Ok(cvs) = state.db.list_custom_vectors() {
        for cv in cvs {
            out.push(to_vector_def(&cv));
        }
    }
    out
}

/// Find a vector definition by id or finding code, checking the built-in catalog and custom
/// vectors. Built-in id match wins; custom id/code next; built-in code last.
pub fn find_def(state: &AppState, raw: &str) -> Option<VectorDef> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some(v) = crate::vectors::find(raw) {
        return Some(v);
    }
    if let Ok(Some(cv)) = find_custom(state, raw) {
        return Some(to_vector_def(&cv));
    }
    crate::vectors::catalog()
        .into_iter()
        .find(|v| v.code.eq_ignore_ascii_case(raw))
}

/// True when `id` is a custom vector id.
pub fn is_custom(state: &AppState, id: &str) -> bool {
    state
        .db
        .get_custom_vector(id.trim())
        .ok()
        .flatten()
        .is_some()
}

pub fn read_script(state: &AppState, cv: &CustomVector) -> Result<String> {
    let path = vector_dir(state, &cv.id).join(&cv.script_file);
    std::fs::read_to_string(&path).with_context(|| format!("read vector script {}", path.display()))
}

// ---------------------------------------------------------------------------
// Views (API / MCP)
// ---------------------------------------------------------------------------

/// JSON view of a custom vector (`custom: true`); optionally includes the script text.
pub fn view_json(state: &AppState, cv: &CustomVector, include_script: bool) -> Value {
    let def = to_vector_def(cv);
    let mut v = serde_json::to_value(&def).unwrap_or_else(|_| json!({}));
    if let Some(obj) = v.as_object_mut() {
        obj.insert("custom".into(), json!(true));
        obj.insert("language".into(), json!(cv.language));
        obj.insert("timeout_secs".into(), json!(cv.timeout_secs));
        obj.insert("script_file".into(), json!(cv.script_file));
        obj.insert("script_len".into(), json!(cv.script_len));
        obj.insert("script_sha256".into(), json!(cv.script_sha256));
        obj.insert("resources".into(), json!(cv.resources));
        obj.insert("created_by".into(), json!(cv.created_by));
        obj.insert("created_at".into(), json!(cv.created_at));
        obj.insert("updated_at".into(), json!(cv.updated_at));
        if include_script {
            let script = read_script(state, cv).unwrap_or_default();
            obj.insert("script".into(), json!(script));
            obj.insert(
                "result_protocol".into(),
                json!(RESULT_PROTOCOL_DOC),
            );
        }
    }
    v
}

/// List custom vectors (no script bodies).
pub fn list_views(state: &AppState) -> Result<Vec<Value>> {
    Ok(list(state)?
        .iter()
        .map(|cv| view_json(state, cv, false))
        .collect())
}

/// Documentation of the verdict protocol, returned by `vector_get` (and referenced in tool
/// descriptions) so agents have the exact contract in one place.
pub const RESULT_PROTOCOL_DOC: &str = r#"The script runs inside the sandbox (network=lab only) with the vector directory mounted read-only at /vector and a FRESH, EMPTY read-write /workspace. Only /workspace/testnet.json is pre-populated (lab nodes and imported instances); files left in the run workspace by earlier sandbox_exec calls are NOT present — bundle every fixture/target WASM the script needs as a vector resource (vector_resource_write → /vector/<name>) or fetch it from the asset version / chunk contract inside the script. Env: LOOPHOLE_VECTOR_ID, LOOPHOLE_VECTOR_CODE, LOOPHOLE_TESTNET_ID, LOOPHOLE_INSTANCE_ID, LOOPHOLE_RESULT_PATH=/workspace/vector-result.json, WS_API_PORT (gateway relay), VECTOR_DIR=/vector; fdev-lab / fdev-node <i> / python3 / node / jq / socat are available. The script MUST write a JSON object to $LOOPHOLE_RESULT_PATH: {"proven": bool (required; the oracle verdict; the string "true"/"false" is tolerated), "title": str, "summary": str, "root_cause": str, "exploit_steps": [str], "observations": [str] (preferred as an array of strings; a string or object is tolerated and coerced, never a reason to lose the verdict), "remediation": str, "target": str, "severity": "critical|high|medium|low|info" (optional override), "confidence": "high|medium|low", "facts": [str], "evidence": [{"kind": "request|response|state_before|state_after|wasm|log|note|artifact", "label": str, "content_type": str, "text": str} | {"kind":..., "label":..., "bytes_base64": base64}], "details": {object}, "aborted": bool|str, "error": str}. The workbench stores evidence, records facts, and (only when proven=true) creates a confirmed finding with the vector's code (e.g. FH-01) that can back goal_prove and be retested. LEGITIMATE NEGATIVE RESULT: proven=false with observations explaining what was run and why the hypothesis failed. ORACLE COULD NOT RUN (missing resource/WASM, dead/stopped target testnet, script exception, fdev/relay failure, timeout): set "aborted": true (or "error": "<reason>"; or write "oracle aborted: …" in summary/observations) — the workbench then records the run as FAILED with that reason instead of a silent proven=false, so the oracle is fixed and re-run rather than burying the issue as "not proven". Before running: check the run's pinned target testnet is running (testnet_get/testnet_info) and that every WASM/fixture the script loads exists at /vector or is fetched by the script. Exit 0 after writing the result; stdout/stderr are kept as execution-log evidence and as diagnostics when the result file is missing."#;

// ---------------------------------------------------------------------------
// Resources (fixtures mounted at /vector)
// ---------------------------------------------------------------------------

fn validate_resource_path(raw: &str) -> Result<String> {
    let p = raw.trim().replace('\\', "/");
    if p.is_empty() {
        bail!("resource path is required");
    }
    if p.starts_with('/') {
        bail!("resource path must be relative to the vector directory (no leading '/')");
    }
    if p.len() > 200 {
        bail!("resource path is too long (max 200 chars)");
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        if seg.is_empty() {
            bail!("resource path '{p}' has an empty path segment");
        }
        if seg == "." || seg == ".." {
            bail!("resource path '{p}' may not contain '.' or '..'");
        }
        if !seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        {
            bail!(
                "resource path '{p}' may only contain letters, digits, '.', '-' and '_'"
            );
        }
        parts.push(seg);
    }
    let clean = parts.join("/");
    if clean == "attack.py" || clean == "attack.js" || clean == "attack.sh" {
        bail!("resource path '{clean}' is reserved for the vector script; choose another name");
    }
    Ok(clean)
}

/// Write (or replace) a fixture file under `<data>/vectors/<id>/<path>` so the script can read
/// it at `/vector/<path>`.
pub fn write_resource(state: &AppState, id: &str, path: &str, bytes: &[u8]) -> Result<CustomVector> {
    let id = id.trim();
    let Some(mut cv) = state.db.get_custom_vector(id)? else {
        if crate::vectors::find(id).is_some() {
            bail!("built-in vector '{id}' is read-only; create a custom vector instead");
        }
        bail!("unknown custom vector '{id}'");
    };
    let rel = validate_resource_path(path)?;
    if bytes.len() > MAX_RESOURCE_BYTES {
        bail!(
            "resource '{rel}' is too large ({} bytes; max {MAX_RESOURCE_BYTES})",
            bytes.len()
        );
    }
    if cv.resources.len() >= MAX_RESOURCE_FILES && !cv.resources.iter().any(|r| r.path == rel) {
        bail!("too many vector resources (max {MAX_RESOURCE_FILES})");
    }
    let others_total: usize = cv
        .resources
        .iter()
        .filter(|r| r.path != rel)
        .map(|r| r.size as usize)
        .sum();
    if others_total + bytes.len() > MAX_RESOURCE_TOTAL {
        bail!(
            "vector resources would exceed the total limit ({MAX_RESOURCE_TOTAL} bytes across all files)"
        );
    }
    let dir = vector_dir(state, &cv.id);
    let target = dir.join(&rel);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create resource dir {}", parent.display()))?;
    }
    std::fs::write(&target, bytes)
        .with_context(|| format!("write vector resource {}", target.display()))?;
    let entry = CustomVectorResource {
        path: rel.clone(),
        size: bytes.len() as u64,
        sha256: sha256_hex(bytes),
    };
    if let Some(existing) = cv.resources.iter_mut().find(|r| r.path == rel) {
        *existing = entry;
    } else {
        cv.resources.push(entry);
    }
    cv.resources.sort_by(|a, b| a.path.cmp(&b.path));
    cv.updated_at = now_iso();
    state.db.save_custom_vector(&cv)?;
    Ok(cv)
}

// ---------------------------------------------------------------------------
// Execution (sandbox) + verdict parsing
// ---------------------------------------------------------------------------

fn run_slug(id: &str) -> String {
    // Keep this short: the synthetic run id is part of the Unix relay socket path
    // (`<data>/runs/<id>/net/relay/node-N.sock`), which is bounded by SUN_LEN (108 bytes).
    let s: String = id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    truncate_chars(&s, 10)
}

/// Execute a custom vector script in a fresh sandbox against the lab testnet in `ctx`, parse its
/// verdict file and return the attack outcome (evidence/facts/finding are persisted by
/// `attacks::finalize`).
pub async fn run_custom_vector(
    state: &Arc<AppState>,
    cv: &CustomVector,
    def: &VectorDef,
    ctx: &AttackContext,
) -> Result<AttackRun> {
    // Resolve the lab testnet: explicit ctx.testnet_id first, else the instance's testnet.
    let mut testnet_id = ctx.testnet_id.trim().to_string();
    if testnet_id.is_empty() && !ctx.instance_id.trim().is_empty() {
        if let Some(inst) = state.db.get_instance(ctx.instance_id.trim())? {
            testnet_id = inst.testnet_id;
        }
    }
    if testnet_id.is_empty() {
        bail!(
            "custom vector '{}' needs a lab testnet target: pass testnet_id (or instance_id of a lab testnet instance)",
            cv.id
        );
    }
    let testnet = state
        .db
        .get_testnet(&testnet_id)?
        .ok_or_else(|| anyhow!("unknown testnet '{testnet_id}'"))?;
    if testnet.status != TestnetStatus::Running {
        bail!(
            "custom vector '{}' target testnet '{}' is not running (status {})",
            cv.id,
            testnet.id,
            testnet.status
        );
    }
    if testnet.nodes.is_empty() {
        bail!("testnet '{}' has no nodes", testnet.id);
    }
    // Toolbox (bwrap sandbox) must be available.
    let tb = crate::sandbox::toolbox_for(state)?;
    tb.require_ok()
        .map_err(|e| anyhow!("sandbox toolbox is not ready: {e:#}"))?;
    // Validate the vector's stored script before starting.
    let _script = read_script(state, cv)
        .with_context(|| format!("custom vector '{}' script is missing", cv.id))?;
    let vector_dir = vector_dir(state, &cv.id);
    if !vector_dir.is_dir() {
        bail!("vector directory for '{}' is missing", cv.id);
    }
    let exec_id = format!(
        "v-{}-{}",
        run_slug(&cv.id),
        &uuid::Uuid::new_v4().simple().to_string()[..6]
    );
    let net_run = Run {
        id: exec_id.clone(),
        goal: format!("Custom vector {}", cv.id),
        status: RunStatus::Running,
        kind: RunKind::Vector,
        target_testnet_id: Some(testnet_id.clone()),
        created_at: now_iso(),
        ..Default::default()
    };
    let net = crate::sandbox::RunNetwork::start(state, &net_run)
        .await
        .with_context(|| format!("start lab relay for custom vector '{}'", cv.id))?;
    let run_dir_host = state.config.data_dir.join("runs").join(&exec_id);
    let ws = match crate::sandbox::ensure_workspace(state, &exec_id) {
        Ok(w) => w,
        Err(e) => {
            net.stop();
            let _ = std::fs::remove_dir_all(&run_dir_host);
            return Err(anyhow!("custom vector workspace error: {e:#}"));
        }
    };
    let script_in_sandbox = format!("/vector/{}", cv.script_file);
    let mut spec = SandboxSpec::new(exec_id.clone(), &ws, &state.config.skills_dir);
    spec.network = NetworkProfile::Lab;
    spec.argv = vec![interpreter(&cv.language).to_string(), script_in_sandbox];
    spec.shell = false;
    spec.timeout_secs = cv.timeout_secs.clamp(MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS);
    spec.max_output_bytes = 1024 * 1024;
    spec.freenet_src = crate::sandbox::source::source_dir(&state.config);
    spec.crate_src = Some(state.config.crate_cache_dir.clone());
    spec.vector_dir = Some(vector_dir);
    spec.relay_dir = Some(net.relay_dir.clone());
    spec.testnet_id = Some(testnet_id.clone());
    spec.gateway_ws_port = net.gateway_ws_port;
    let mut env = BTreeMap::new();
    env.insert("LOOPHOLE_VECTOR_ID".into(), cv.id.clone());
    env.insert("LOOPHOLE_VECTOR_CODE".into(), cv.code.clone());
    env.insert("LOOPHOLE_INSTANCE_ID".into(), ctx.instance_id.trim().to_string());
    env.insert(
        "LOOPHOLE_RESULT_PATH".into(),
        format!("/workspace/{RESULT_FILE}"),
    );
    if let Some(n) = ctx.node_index {
        env.insert("LOOPHOLE_NODE_INDEX".into(), n.to_string());
    }
    spec.extra_env = env;

    let res = crate::sandbox::run_sandbox(&tb, &spec).await;
    net.stop();
    let res = match res {
        Ok(r) => r,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&run_dir_host);
            return Err(anyhow!(
                "custom vector '{}' sandbox execution failed: {e:#}",
                cv.id
            ));
        }
    };
    // Read the verdict file (bounded) before cleaning the workspace.
    let result_path = ws.join(RESULT_FILE);
    let raw_result: Option<String> = if result_path.is_file() {
        let size = std::fs::metadata(&result_path).map(|m| m.len()).unwrap_or(0) as usize;
        if size > MAX_RESULT_BYTES {
            let _ = std::fs::remove_dir_all(&run_dir_host);
            return Err(anyhow!(
                "custom vector '{}' wrote {RESULT_FILE} with {size} bytes (max {MAX_RESULT_BYTES})",
                cv.id
            ));
        }
        std::fs::read_to_string(&result_path).ok()
    } else {
        None
    };
    let _ = std::fs::remove_dir_all(&run_dir_host);

    let exec_meta = json!({
        "exit_code": res.exit_code,
        "signal": res.signal,
        "timed_out": res.timed_out,
        "duration_ms": res.duration_ms,
        "language": cv.language,
        "script_file": cv.script_file,
        "testnet_id": testnet_id,
        "instance_id": ctx.instance_id,
    });
    let Some(raw) = raw_result else {
        let out_tail = truncate_chars(res.stdout.trim(), 700);
        let err_tail = truncate_chars(res.stderr.trim(), 700);
        let why = if res.timed_out {
            format!(
                "timed out after {}s",
                spec.timeout_secs
            )
        } else {
            format!("exited with code {:?}", res.exit_code)
        };
        bail!(
            "custom vector '{}' {why} without writing the verdict file {} (expected at $LOOPHOLE_RESULT_PATH); write the JSON result described by vector_get's result_protocol. stdout tail: {} | stderr tail: {}",
            cv.id,
            RESULT_FILE,
            if out_tail.is_empty() { "—" } else { &out_tail },
            if err_tail.is_empty() { "—" } else { &err_tail },
        );
    };
    if res.timed_out {
        bail!(
            "custom vector '{}' timed out after {}s (even though {RESULT_FILE} exists, the run is treated as failed)",
            cv.id,
            spec.timeout_secs
        );
    }
    let mut result = parse_result_json(cv, def, ctx, &raw, &exec_meta)?;
    // An oracle that could not run (missing resource, dead testnet, script exception, …) is
    // surfaced as an error, never as a quiet `proven:false`: otherwise a potential finding is
    // buried as "not proven" and the run moves on. `aborted` may be explicit in the verdict or
    // inferred from an "oracle aborted: …"/traceback summary (legacy scripts).
    if let Some(reason) = oracle_abort_reason(&result) {
        bail!(
            "oracle '{}' aborted before reaching a verdict: {} — this is NOT a negative result (the hypothesis was not tested). Fix the oracle target/resources/script (or the run's target testnet) and run it again. verdict observations: {}",
            cv.id,
            reason,
            truncate_chars(&result.observations.join(" | "), 500)
        );
    }
    // Keep the execution log (stdout/stderr, bounded) as evidence so the reasoning trail is
    // auditable alongside the verdict-embedded evidence.
    result.evidence.push(execution_log_draft(cv, ctx, &res));
    Ok(AttackRun {
        result,
        instance_id: None,
    })
}

/// Execution-log evidence draft (stdout + stderr, bounded).
pub fn execution_log_draft(cv: &CustomVector, ctx: &AttackContext, res: &crate::sandbox::SandboxResult) -> EvidenceDraft {
    let mut text = String::new();
    text.push_str(&format!(
        "custom vector {} ({}) — {} exit={:?} duration={}ms timed_out={}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        cv.id,
        cv.code,
        cv.language,
        res.exit_code,
        res.duration_ms,
        res.timed_out,
        res.stdout,
        res.stderr
    ));
    let bytes = truncate_chars(&text, EXEC_LOG_MAX_BYTES).into_bytes();
    EvidenceDraft {
        kind: EvidenceKind::Log,
        label: format!("custom vector {} execution log (stdout/stderr)", cv.code),
        content_type: "text/plain; charset=utf-8".into(),
        bytes,
        metadata: json!({
            "vector_id": cv.id,
            "vector_code": cv.code,
            "custom_vector": true,
            "language": cv.language,
            "exit_code": res.exit_code,
            "duration_ms": res.duration_ms,
            "timed_out": res.timed_out,
            "testnet_id": ctx.testnet_id,
            "instance_id": ctx.instance_id,
            "stream": "stdout+stderr",
        }),
    }
}

fn value_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn scalar_or_json(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

/// Optional string verdict field. Lenient on purpose: a scalar is stringified and a
/// string/object is serialized compactly instead of rejecting the whole verdict, so a cosmetic
/// type slip in an oracle script can never discard a proven finding.
fn opt_str_field(obj: &Map<String, Value>, key: &str, max_chars: usize) -> Option<String> {
    match obj.get(key) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(truncate_chars(t, max_chars))
            }
        }
        Some(Value::Bool(_)) | Some(Value::Number(_)) => {
            Some(truncate_chars(&scalar_or_json(obj.get(key).unwrap()), max_chars))
        }
        Some(other) => {
            let t = serde_json::to_string(other).unwrap_or_default();
            if t.is_empty() || t == "null" || t == "\"\"" {
                None
            } else {
                Some(truncate_chars(&t, max_chars))
            }
        }
    }
}

/// String-list verdict field (`observations`, `facts`, `exploit_steps`). Lenient: a string is
/// one entry, an object is flattened into `key: value` entries, other scalars are stringified,
/// and non-string array entries are coerced. Coercions are reported in `notes` and never fail
/// the verdict; the workbench must not throw away a proven oracle over a container type.
fn str_list_field(
    obj: &Map<String, Value>,
    key: &str,
    max_items: usize,
    max_len: usize,
    notes: &mut Vec<String>,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut overflow_noted = false;
    let mut coerce_noted = false;
    let mut push = |s: String, out: &mut Vec<String>, notes: &mut Vec<String>| {
        let t = s.trim();
        if t.is_empty() {
            return;
        }
        if out.len() >= max_items {
            if !overflow_noted {
                notes.push(format!(
                    "verdict field '{key}' had more than {max_items} entries; extra entries were ignored"
                ));
                overflow_noted = true;
            }
            return;
        }
        out.push(truncate_chars(t, max_len));
    };
    match obj.get(key) {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for v in items {
                match v {
                    Value::String(s) => push(s.clone(), &mut out, notes),
                    Value::Object(m) => {
                        if !coerce_noted {
                            notes.push(format!(
                                "verdict field '{key}' contained non-string entries; they were coerced to strings"
                            ));
                            coerce_noted = true;
                        }
                        for (k, val) in m {
                            push(format!("{k}: {}", scalar_or_json(val)), &mut out, notes);
                        }
                    }
                    other => {
                        if !coerce_noted {
                            notes.push(format!(
                                "verdict field '{key}' contained non-string entries; they were coerced to strings"
                            ));
                            coerce_noted = true;
                        }
                        push(scalar_or_json(other), &mut out, notes);
                    }
                }
            }
        }
        Some(Value::String(s)) => {
            notes.push(format!(
                "verdict field '{key}' was a string; treated as a one-entry list"
            ));
            push(s.clone(), &mut out, notes);
        }
        Some(Value::Object(m)) => {
            notes.push(format!(
                "verdict field '{key}' was an object; coerced to a list of 'key: value' strings"
            ));
            for (k, val) in m {
                push(format!("{k}: {}", scalar_or_json(val)), &mut out, notes);
            }
        }
        Some(other) => {
            notes.push(format!(
                "verdict field '{key}' was a {}; treated as a one-entry list",
                value_kind(other)
            ));
            push(scalar_or_json(other), &mut out, notes);
        }
    }
    out
}

/// Marker phrases meaning the oracle script could not run its plan (environment/resource/target
/// failure) rather than testing the hypothesis and finding it false. Legacy scripts write
/// `proven:false` with an "oracle aborted: …" summary or a traceback; the preferred protocol is
/// an explicit `"aborted": true` (or `"error"`) in the verdict.
fn abort_marker(text: &str) -> Option<&'static str> {
    let low = text.to_ascii_lowercase();
    const MARKERS: &[&str] = &[
        "oracle aborted",
        "oracle errored",
        "vector errored",
        "oracle failed to",
        "oracle could not",
        "oracle did not run",
        "could not locate",
        "could not fetch",
        "no testnet ports",
        "handshake not finished",
        "is not running (status",
        "connection refused",
        "sandbox execution failed",
        "traceback (most recent call last)",
        "runtimeerror(",
        "filenotfounderror(",
        "modulenotfounderror(",
    ];
    MARKERS.iter().find(|m| low.contains(**m)).copied()
}

/// Reason a parsed verdict says the oracle could not run to a conclusion (as opposed to a
/// legitimate `proven:false`). `run_custom_vector` turns these into errors so a broken oracle
/// never buries a potential finding as "not proven".
pub fn oracle_abort_reason(result: &AttackResult) -> Option<String> {
    if result.proven {
        return None;
    }
    let fallback = || {
        let s = result.summary.trim();
        if !s.is_empty() {
            truncate_chars(s, 400)
        } else if let Some(o) = result.observations.iter().find(|o| abort_marker(o).is_some()) {
            truncate_chars(o, 400)
        } else if let Some(o) = result.observations.first() {
            truncate_chars(o, 400)
        } else {
            "the oracle script marked the verdict aborted".to_string()
        }
    };
    if let Some(sr) = result.details.get("script_result") {
        match sr.get("aborted") {
            Some(Value::Bool(true)) => return Some(fallback()),
            Some(Value::String(s)) if !s.trim().is_empty() && !s.eq_ignore_ascii_case("false") => {
                return Some(truncate_chars(s.trim(), 400));
            }
            _ => {}
        }
        if let Some(e) = sr.get("error").filter(|v| !v.is_null()) {
            let t = match e {
                Value::String(s) => s.trim().to_string(),
                Value::Bool(false) => String::new(),
                other => scalar_or_json(other),
            };
            if !t.is_empty() {
                return Some(truncate_chars(&t, 400));
            }
        }
    }
    for t in [result.summary.as_str(), result.title.as_str()] {
        if abort_marker(t).is_some() {
            return Some(truncate_chars(t, 400));
        }
    }
    for o in &result.observations {
        if abort_marker(o).is_some() {
            return Some(truncate_chars(o, 400));
        }
    }
    None
}

/// Static warnings for an authored oracle script: things that commonly make a vector abort at
/// runtime in the vector sandbox (which gets a fresh, empty `/workspace` and only the `/vector`
/// resources) or that bury a proven verdict. Non-blocking; surfaced by `vector_validate` and
/// the create/update replies.
pub fn oracle_script_warnings(script: &str, resources: &[CustomVectorResource]) -> Vec<String> {
    let mut warnings: Vec<String> = Vec::new();
    if script.contains("/workspace/") {
        warnings.push(
            "script references /workspace/... paths. A vector-run sandbox gets a FRESH, EMPTY /workspace (only /workspace/testnet.json is pre-populated) — files left in the run workspace by sandbox_exec are NOT there. Bundle fixtures/contract WASM with vector_resource_write so they appear at /vector/<name>, or fetch them from an asset version / chunk contract inside the script.".into(),
        );
    }
    let mut names: Vec<String> = Vec::new();
    for tok in script.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')) {
        if tok.len() > 5 && tok.ends_with(".wasm") && !names.iter().any(|n| n == tok) {
            names.push(tok.to_string());
        }
    }
    for n in names {
        let bundled = resources
            .iter()
            .any(|r| r.path == n || r.path.ends_with(&format!("/{n}")));
        if !bundled {
            warnings.push(format!(
                "script references '{n}' but no vector resource matches it. Unless the script fetches it from the testnet/asset, write it with vector_resource_write(vector_id, '{n}', ...) so it mounts at /vector/{n} — the run workspace is not mounted in vector runs."
            ));
        }
    }
    warnings
}

/// Parse a custom vector verdict JSON into an [`AttackResult`]. Pure (unit-tested).
///
/// Required: `proven` (boolean). Optional: `title`, `summary`, `root_cause`, `exploit_steps`,
/// `observations`, `remediation`, `target`, `severity`, `confidence`, `facts`, `evidence`,
/// `details`. Evidence items carry `kind` + `label` + bytes (`text` or `bytes_base64`) and an
/// optional `content_type`/`metadata`.
pub fn parse_result_json(
    cv: &CustomVector,
    def: &VectorDef,
    ctx: &AttackContext,
    raw: &str,
    exec: &Value,
) -> Result<AttackResult> {
    let v: Value = serde_json::from_str(raw)
        .with_context(|| format!("custom vector verdict is not valid JSON ({} bytes)", raw.len()))?;
    let Some(obj) = v.as_object() else {
        bail!(
            "custom vector verdict must be a JSON object (got {}); top-level keys are expected to include 'proven'",
            value_kind(&v)
        );
    };
    let mut notes: Vec<String> = Vec::new();
    let proven = match obj.get("proven") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) if s.eq_ignore_ascii_case("true") => {
            notes.push("verdict field 'proven' was the string \"true\"; coerced to boolean".into());
            true
        }
        Some(Value::String(s)) if s.eq_ignore_ascii_case("false") => {
            notes.push("verdict field 'proven' was the string \"false\"; coerced to boolean".into());
            false
        }
        Some(other) => bail!(
            "verdict field 'proven' must be a boolean (true|false), got {} (verdict keys: {})",
            value_kind(other),
            obj.keys().cloned().collect::<Vec<_>>().join(", ")
        ),
        None => bail!(
            "verdict is missing the required boolean field 'proven' (verdict keys: {})",
            obj.keys().cloned().collect::<Vec<_>>().join(", ")
        ),
    };
    let default_confidence = if proven { Confidence::High } else { Confidence::Medium };
    let severity = match opt_str_field(obj, "severity", 20) {
        Some(s) => match s.to_ascii_lowercase().parse::<Severity>() {
            Ok(sev) => Some(sev),
            Err(e) => {
                notes.push(format!("ignored invalid severity '{s}': {e}"));
                None
            }
        },
        None => None,
    };
    let confidence = match opt_str_field(obj, "confidence", 20) {
        Some(s) => match s.to_ascii_lowercase().parse::<Confidence>() {
            Ok(c) => c,
            Err(e) => {
                notes.push(format!("ignored invalid confidence '{s}': {e}"));
                default_confidence
            }
        },
        None => default_confidence,
    };
    let title = opt_str_field(obj, "title", 300).unwrap_or_else(|| {
        if proven {
            cv.name.clone()
        } else {
            format!("{} — not reproduced in this run", cv.name)
        }
    });
    let summary = opt_str_field(obj, "summary", 8000).unwrap_or_default();
    let root_cause = opt_str_field(obj, "root_cause", 16000).unwrap_or_default();
    let remediation = opt_str_field(obj, "remediation", 8000).unwrap_or_default();
    let target = opt_str_field(obj, "target", 300).unwrap_or_else(|| {
        if ctx.instance_id.trim().is_empty() {
            format!("lab testnet {}", ctx.testnet_id)
        } else {
            format!(
                "instance {} on testnet {}",
                ctx.instance_id.trim(),
                ctx.testnet_id
            )
        }
    });
    let exploit_steps = str_list_field(obj, "exploit_steps", 100, 4000, &mut notes);
    let observations = str_list_field(obj, "observations", 200, 4000, &mut notes);
    let facts = str_list_field(obj, "facts", 50, 2000, &mut notes);

    // Evidence items: keep every valid item; skip/coerce malformed ones with a note instead of
    // rejecting the whole verdict (a proven oracle must not be discarded over one bad item).
    let mut evidence: Vec<EvidenceDraft> = Vec::new();
    let mut total_bytes: usize = 0;
    match obj.get("evidence") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for (i, item) in items.iter().enumerate() {
                if i >= MAX_EVIDENCE_ITEMS {
                    notes.push(format!(
                        "verdict has more than {MAX_EVIDENCE_ITEMS} evidence items; only the first {MAX_EVIDENCE_ITEMS} were kept"
                    ));
                    break;
                }
                let Some(eo) = item.as_object() else {
                    notes.push(format!(
                        "verdict evidence[{i}] is a {} (expected an object); skipped",
                        value_kind(item)
                    ));
                    continue;
                };
                let kind_raw = eo
                    .get("kind")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("note");
                let kind: EvidenceKind = match kind_raw.parse() {
                    Ok(k) => k,
                    Err(e) => {
                        notes.push(format!(
                            "verdict evidence[{i}].kind is not a known evidence kind ({e}); stored as 'note'"
                        ));
                        EvidenceKind::Note
                    }
                };
                let label = eo
                    .get("label")
                    .map(|v| match v {
                        Value::String(s) => s.trim().to_string(),
                        other => scalar_or_json(other).trim().to_string(),
                    })
                    .filter(|s| !s.is_empty());
                let Some(label) = label else {
                    notes.push(format!(
                        "verdict evidence[{i}] has no non-empty 'label'; skipped"
                    ));
                    continue;
                };
                let mut bytes: Vec<u8> = if let Some(t) = eo.get("text") {
                    match t {
                        Value::String(s) => s.as_bytes().to_vec(),
                        other => scalar_or_json(other).into_bytes(),
                    }
                } else if let Some(b64) = eo.get("bytes_base64") {
                    let Some(b64) = b64.as_str() else {
                        notes.push(format!(
                            "verdict evidence[{i}].bytes_base64 must be a base64 string; skipped"
                        ));
                        continue;
                    };
                    match base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
                        Ok(b) => b,
                        Err(e) => {
                            notes.push(format!(
                                "verdict evidence[{i}].bytes_base64 is not valid base64 ({e}); skipped"
                            ));
                            continue;
                        }
                    }
                } else {
                    notes.push(format!(
                        "verdict evidence[{i}] needs 'text' or 'bytes_base64'; skipped"
                    ));
                    continue;
                };
                if bytes.len() > MAX_EVIDENCE_ITEM_BYTES {
                    notes.push(format!(
                        "verdict evidence[{i}] was {} bytes (max {}); truncated",
                        bytes.len(),
                        MAX_EVIDENCE_ITEM_BYTES
                    ));
                    bytes.truncate(MAX_EVIDENCE_ITEM_BYTES);
                }
                if total_bytes + bytes.len() > MAX_EVIDENCE_TOTAL_BYTES {
                    notes.push(format!(
                        "verdict evidence exceeds the total size limit ({MAX_EVIDENCE_TOTAL_BYTES} bytes); evidence[{i}] and later items were skipped"
                    ));
                    break;
                }
                total_bytes += bytes.len();
                let content_type = eo
                    .get("content_type")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| truncate_chars(s, 120))
                    .unwrap_or_else(|| {
                        if eo.get("text").is_some() {
                            "text/plain; charset=utf-8".to_string()
                        } else {
                            "application/octet-stream".to_string()
                        }
                    });
                let metadata = match eo.get("metadata") {
                    Some(Value::Object(m)) => Value::Object(m.clone()),
                    _ => json!({}),
                };
                evidence.push(EvidenceDraft {
                    kind,
                    label: truncate_chars(&label, 300),
                    content_type,
                    bytes,
                    metadata,
                });
            }
        }
        Some(other) => notes.push(format!(
            "verdict field 'evidence' was a {} (expected an array); ignored",
            value_kind(other)
        )),
    }

    let mut user_details = match obj.get("details") {
        None | Some(Value::Null) => json!({}),
        Some(Value::Object(m)) => {
            let serialized = serde_json::to_string(m).unwrap_or_default();
            if serialized.len() > 64 * 1024 {
                notes.push(format!(
                    "verdict field 'details' was {} bytes serialized (max 64 KiB); kept a truncated preview",
                    serialized.len()
                ));
                json!({"_truncated": true, "preview": truncate_chars(&serialized, 4000)})
            } else {
                Value::Object(m.clone())
            }
        }
        Some(other) => {
            notes.push(format!(
                "verdict field 'details' was a {} (expected an object); wrapped as {{\"value\": ...}}",
                value_kind(other)
            ));
            json!({"value": other})
        }
    };
    // Keep explicit top-level `aborted`/`error` fields where `oracle_abort_reason` looks.
    if let Some(ud) = user_details.as_object_mut() {
        if let Some(ab) = obj.get("aborted") {
            ud.entry("aborted").or_insert_with(|| ab.clone());
        }
        if let Some(er) = obj.get("error") {
            ud.entry("error").or_insert_with(|| er.clone());
        }
    }

    // Make every coercion visible next to the oracle's own observations (bounded).
    let mut observations = observations;
    for n in &notes {
        if observations.len() >= 240 {
            break;
        }
        observations.push(format!("verdict note: {n}"));
    }
    let details = json!({
        "custom_vector": true,
        "oracle": {
            "type": "script",
            "language": cv.language,
            "exit_code": exec.get("exit_code").cloned().unwrap_or(Value::Null),
            "duration_ms": exec.get("duration_ms").cloned().unwrap_or(Value::Null),
            "timed_out": exec.get("timed_out").cloned().unwrap_or(Value::Null),
            "testnet_id": exec.get("testnet_id").cloned().unwrap_or(Value::Null),
            "instance_id": exec.get("instance_id").cloned().unwrap_or(Value::Null),
            "script_sha256": cv.script_sha256,
        },
        "script_result": user_details,
        "observations": observations,
        "verdict_notes": notes,
    });

    Ok(AttackResult {
        vector_id: def.id.clone(),
        proven,
        confidence,
        severity: severity.unwrap_or(def.severity),
        title,
        summary,
        root_cause,
        exploit_steps,
        observations,
        remediation,
        target,
        facts,
        evidence,
        details,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_state(tag: &str) -> (Arc<AppState>, PathBuf) {
        let n = TMP_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "lp-custom-vec-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = Config::from_env();
        cfg.data_dir = dir.clone();
        cfg.assets_dir = dir.join("assets");
        cfg.skills_dir = dir.join("skills");
        cfg.crate_cache_dir = dir.join("crate-cache");
        // Offline unit tests point at a non-existent binary; the gated real-sandbox test
        // sets LOOPHOLE_TEST_FREENET_BIN to the installed freenet binary.
        cfg.freenet_binary = std::env::var("LOOPHOLE_TEST_FREENET_BIN")
            .unwrap_or_else(|_| dir.join("no-freenet").to_string_lossy().to_string());
        (AppState::new(cfg).unwrap(), dir)
    }

    fn input(name: &str, script: &str) -> CustomVectorInput {
        CustomVectorInput {
            name: Some(name.into()),
            class: Some("authorization".into()),
            severity: Some("high".into()),
            summary: Some("test vector summary".into()),
            script: Some(script.into()),
            ..Default::default()
        }
    }

    fn ctx(testnet: &str, instance: &str) -> AttackContext {
        AttackContext {
            run_id: None,
            intent_id: None,
            testnet_id: testnet.into(),
            instance_id: instance.into(),
            node_index: None,
            params: json!({}),
        }
    }

    #[test]
    fn id_code_and_script_validation() {
        let (state, dir) = temp_state("validate");
        // Built-in collision rejected.
        assert!(validate_id("calliope.thread-cap-eviction").is_err());
        assert!(validate_id("Bad/Id").is_err());
        assert_eq!(validate_id("custom.freehole-01").unwrap(), "custom.freehole-01");
        // Codes: built-in collisions and invalid chars rejected.
        assert!(validate_code(&state, "FDA-C-01", None).is_err());
        assert_eq!(validate_code(&state, "lower", None).unwrap(), "LOWER");
        assert!(validate_code(&state, "bad code", None).is_err());
        assert!(validate_code(&state, "FH-01", None).is_ok());
        // Script size/language checks.
        let mut big = String::from("# ");
        big.push_str(&"x".repeat(MAX_SCRIPT_BYTES + 1));
        assert!(validate_script("python", &big).is_err());
        assert!(validate_script("ruby", "puts 1").is_err());
        assert!(validate_script("python", "   ").is_err());
        assert!(validate_timeout(5).is_err());
        assert!(validate_timeout(900).is_ok());
        assert!(validate_timeout(901).is_err());
        assert_eq!(normalize_language("py").unwrap(), "python");
        assert_eq!(normalize_language("JS").unwrap(), "node");
        assert!(normalize_language("ruby").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn syntax_check_accepts_valid_and_rejects_broken_scripts() {
        let ok = check_script_syntax("python", "print('hi')\n").unwrap();
        assert!(ok.contains("ok") || ok.contains("skipped"), "{ok}");
        let err = check_script_syntax("python", "def broken(:\n  pass\n");
        assert!(err.is_err(), "broken python should fail syntax check");
        let err = check_script_syntax("bash", "if then fi\n");
        assert!(err.is_err(), "broken bash should fail syntax check");
        let _ = check_script_syntax("node", "const x = 1; console.log(x);\n");
    }

    #[test]
    fn create_update_get_list_delete_lifecycle() {
        let (state, dir) = temp_state("crud");
        let cv = create(
            &state,
            input(
                "Freehole channel replay",
                "import json, os\nopen(os.environ['LOOPHOLE_RESULT_PATH'],'w').write(json.dumps({'proven': False, 'observations': ['stub']}))\n",
            ),
            "agent:test",
        )
        .unwrap();
        assert!(cv.id.starts_with("custom."), "{}", cv.id);
        assert_eq!(cv.code, "CUSTOM-01");
        assert_eq!(cv.language, "python");
        assert_eq!(cv.script_file, "attack.py");
        assert!(!cv.script_sha256.is_empty());
        assert!(vector_dir(&state, &cv.id).join("attack.py").is_file());
        assert!(get(&state, &cv.id).unwrap().is_some());
        assert_eq!(list(&state).unwrap().len(), 1);

        // Definition merges into the catalog; lookup by id and by code.
        let def = find_def(&state, &cv.id).unwrap();
        assert_eq!(def.id, cv.id);
        assert!(def.implemented);
        assert!(def.tags.contains(&"custom".to_string()));
        assert_eq!(find_def(&state, "CUSTOM-01").unwrap().id, cv.id);
        assert!(catalog_with_custom(&state).iter().any(|v| v.id == cv.id));
        assert!(is_custom(&state, &cv.id));
        assert!(!is_custom(&state, "calliope.thread-cap-eviction"));
        assert!(find_def(&state, "calliope.thread-cap-eviction").is_some());

        // Explicit id/code create; duplicate id/code rejected.
        let mut second = input("Second vector", "echo 1 >/dev/null\n");
        second.id = Some("custom.freehole-two".into());
        second.code = Some("FH-02".into());
        second.language = Some("bash".into());
        let cv2 = create(&state, second, "agent:test").unwrap();
        assert_eq!(cv2.id, "custom.freehole-two");
        assert_eq!(cv2.code, "FH-02");
        assert!(vector_dir(&state, &cv2.id).join("attack.sh").is_file());
        let mut dup = input("Dup", "print(1)\n");
        dup.id = Some("custom.freehole-two".into());
        assert!(create(&state, dup, "agent:test").is_err());
        let mut dup_code = input("Dup code", "print(1)\n");
        dup_code.code = Some("FH-02".into());
        assert!(create(&state, dup_code, "agent:test").is_err());

        // Update: script change re-hashes; language switch renames the script; built-in read-only.
        let mut upd = CustomVectorInput {
            script: Some("print('updated')\n".into()),
            name: Some("Freehole channel replay v2".into()),
            timeout_secs: Some(240),
            ..Default::default()
        };
        let u = update(&state, &cv.id, upd.clone()).unwrap();
        assert_eq!(u.name, "Freehole channel replay v2");
        assert_eq!(u.timeout_secs, 240);
        assert_ne!(u.script_sha256, cv.script_sha256);
        assert!(read_script(&state, &u).unwrap().contains("updated"));
        let mut lang = CustomVectorInput::default();
        lang.language = Some("node".into());
        let u2 = update(&state, &cv.id, lang).unwrap();
        assert_eq!(u2.language, "node");
        assert_eq!(u2.script_file, "attack.js");
        assert!(vector_dir(&state, &cv.id).join("attack.js").is_file());
        assert!(!vector_dir(&state, &cv.id).join("attack.py").exists());
        upd.script = None;
        assert!(update(&state, "calliope.thread-cap-eviction", upd).is_err());
        assert!(update(&state, "custom.nope", CustomVectorInput::default()).is_err());

        // Views.
        let view = view_json(&state, &u2, true);
        assert_eq!(view["custom"], true);
        assert_eq!(view["language"], "node");
        assert!(view["script"].as_str().unwrap().contains("updated"));
        assert!(view["result_protocol"].as_str().unwrap().contains("proven"));
        let listv = list_views(&state).unwrap();
        assert_eq!(listv.len(), 2);
        assert!(listv[0].get("script").is_none());

        // Delete: custom vector with no findings is removable; built-in refused.
        assert!(delete(&state, "calliope.thread-cap-eviction").is_err());
        let res = delete(&state, &cv2.id).unwrap();
        assert_eq!(res["deleted"], true);
        assert!(get(&state, &cv2.id).unwrap().is_none());
        assert!(!vector_dir(&state, &cv2.id).exists());
        assert!(delete(&state, "custom.nope").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn delete_is_blocked_when_findings_reference_the_vector() {
        let (state, dir) = temp_state("del-block");
        let cv = create(&state, input("Referenced vector", "print(1)\n"), "t").unwrap();
        let f = Finding {
            id: "FDA-X-01".into(),
            vector_id: Some(cv.id.clone()),
            code: cv.code.clone(),
            title: "t".into(),
            severity: Severity::High,
            class: VectorClass::Authorization,
            confidence: Confidence::High,
            status: FindingStatus::Confirmed,
            target: "x".into(),
            summary: "s".into(),
            root_cause: "r".into(),
            created_at: now_iso(),
            updated_at: now_iso(),
            ..Default::default()
        };
        state.db.save_finding(&f).unwrap();
        let err = delete(&state, &cv.id).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("referenced by finding"), "{msg}");
        assert!(msg.contains("FDA-X-01"), "{msg}");
        assert!(get(&state, &cv.id).unwrap().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resource_write_validates_paths_and_sizes() {
        let (state, dir) = temp_state("res");
        let cv = create(&state, input("Resource vector", "print(1)\n"), "t").unwrap();
        let upd = write_resource(&state, &cv.id, "fixtures/target.wasm", b"\0asm-fake").unwrap();
        assert_eq!(upd.resources.len(), 1);
        assert_eq!(upd.resources[0].path, "fixtures/target.wasm");
        assert!(vector_dir(&state, &cv.id).join("fixtures/target.wasm").is_file());
        // Replace the same path keeps one entry.
        let upd = write_resource(&state, &cv.id, "fixtures/target.wasm", b"v2").unwrap();
        assert_eq!(upd.resources.len(), 1);
        assert_eq!(upd.resources[0].size, 2);
        // Bad paths rejected.
        for bad in ["../escape", "/abs", "a/../b", "attack.py", "bad path", "a//b"] {
            assert!(
                write_resource(&state, &cv.id, bad, b"x").is_err(),
                "path {bad} should be rejected"
            );
        }
        // Oversize rejected.
        let big = vec![0u8; MAX_RESOURCE_BYTES + 1];
        assert!(write_resource(&state, &cv.id, "big.bin", &big).is_err());
        // Built-in refused.
        assert!(write_resource(&state, "calliope.thread-cap-eviction", "x.txt", b"x").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_result_json_maps_verdict_evidence_facts_and_errors() {
        let (state, dir) = temp_state("parse");
        let cv = create(
            &state,
            input(
                "Parse test",
                "print(1)\n",
            ),
            "t",
        )
        .unwrap();
        let def = to_vector_def(&cv);
        let c = ctx("tn_lab", "inst_1");
        let exec = json!({"exit_code": 0, "duration_ms": 1234, "timed_out": false, "testnet_id": "tn_lab", "instance_id": "inst_1"});

        // proven=true with all fields + evidence (text + base64).
        let raw = json!({
            "proven": true,
            "title": "Freehole channel replays an old message",
            "summary": "A replayed update is accepted.",
            "root_cause": "validate_state skips the nonce check.",
            "exploit_steps": ["get state", "replay update"],
            "observations": ["state changed as expected"],
            "remediation": "check nonces",
            "target": "inst_1",
            "severity": "critical",
            "confidence": "high",
            "facts": ["fact one", "fact two"],
            "evidence": [
                {"kind": "request", "label": "replay request", "content_type": "application/json", "text": "{\"x\":1}"},
                {"kind": "state_after", "label": "state after", "bytes_base64": "AAECAw==", "metadata": {"node": 0}}
            ],
            "details": {"notes": "extra"}
        })
        .to_string();
        let r = parse_result_json(&cv, &def, &c, &raw, &exec).unwrap();
        assert!(r.proven);
        assert_eq!(r.vector_id, cv.id);
        assert_eq!(r.title, "Freehole channel replays an old message");
        assert_eq!(r.severity, Severity::Critical);
        assert_eq!(r.confidence, Confidence::High);
        assert_eq!(r.exploit_steps.len(), 2);
        assert_eq!(r.facts, vec!["fact one", "fact two"]);
        assert_eq!(r.evidence.len(), 2);
        assert_eq!(r.evidence[0].kind, EvidenceKind::Request);
        assert_eq!(r.evidence[0].bytes, b"{\"x\":1}".to_vec());
        assert_eq!(r.evidence[1].kind, EvidenceKind::StateAfter);
        assert_eq!(r.evidence[1].bytes, vec![0, 1, 2, 3]);
        assert_eq!(r.evidence[1].metadata["node"], 0);
        assert_eq!(r.details["custom_vector"], true);
        assert_eq!(r.details["oracle"]["type"], "script");
        assert_eq!(r.details["script_result"]["notes"], "extra");

        // proven=false defaults: no severity override, medium confidence, title suffix.
        let r2 = parse_result_json(&cv, &def, &c, r#"{"proven": false, "observations": ["did not reproduce"]}"#, &exec).unwrap();
        assert!(!r2.proven);
        assert_eq!(r2.severity, cv.severity);
        assert_eq!(r2.confidence, Confidence::Medium);
        assert!(r2.title.contains("not reproduced"));
        assert_eq!(r2.observations, vec!["did not reproduce"]);

        // Missing/non-bool proven and non-JSON are the only hard errors.
        let bad_cases: Vec<String> = vec![
            r#"{"summary": "x"}"#.to_string(),
            r#"{"proven": "yes"}"#.to_string(),
            "not json".to_string(),
            "[]".to_string(),
        ];
        for bad in &bad_cases {
            assert!(parse_result_json(&cv, &def, &c, bad, &exec).is_err(), "should reject: {bad}");
        }

        // Tolerated verdict slips: a malformed evidence item, a wrong container type or an
        // invalid optional enum must never discard a proven verdict — they are coerced/skipped
        // with a visible note and the proven oracle result is kept.
        let lenient = json!({
            "proven": true,
            "title": "Good finding with a cosmetically broken verdict",
            "summary": "The oracle proved the issue; one evidence item and observations were misshapen.",
            "observations": {"gateway": "state flooded", "peer": "same state"},
            "exploit_steps": "get state then replay",
            "severity": "high",
            "confidence": "very-high",
            "evidence": [
                {"kind": "request", "label": "replay request", "text": "{\"x\":1}"},
                {"kind": "weird", "label": "bad kind", "text": "kept as note"},
                {"kind": "request", "label": "missing payload"},
                {"label": "no kind", "text": "defaults to note"},
                {"kind": "request", "text": "no label"}
            ],
            "details": {"checks": {"flood": true}}
        })
        .to_string();
        let r3 = parse_result_json(&cv, &def, &c, &lenient, &exec).unwrap();
        assert!(r3.proven, "a proven verdict must never be lost over cosmetic field types");
        assert_eq!(r3.severity, Severity::High);
        assert_eq!(r3.confidence, Confidence::High, "invalid confidence falls back to the proven default");
        assert_eq!(r3.evidence.len(), 3, "valid/coerced evidence kept, malformed skipped: {:#?}", r3.evidence);
        assert_eq!(r3.evidence[0].kind, EvidenceKind::Request);
        assert_eq!(r3.evidence[0].bytes, b"{\"x\":1}".to_vec());
        assert_eq!(r3.evidence[1].kind, EvidenceKind::Note, "unknown kind defaults to note, data kept");
        assert_eq!(r3.evidence[1].bytes, b"kept as note".to_vec());
        assert_eq!(r3.evidence[2].kind, EvidenceKind::Note, "missing kind defaults to note");
        assert!(r3.observations.iter().any(|o| o == "gateway: state flooded"), "observations coerced: {:#?}", r3.observations);
        assert!(r3.observations.iter().any(|o| o == "peer: same state"));
        assert!(r3.observations.iter().any(|o| o.starts_with("verdict note:")), "coercions visible as notes: {:#?}", r3.observations);
        assert!(r3.exploit_steps.iter().any(|s| s.contains("get state then replay")));
        assert_eq!(r3.details["script_result"]["checks"]["flood"], true);
        let note_text = r3.details["verdict_notes"].as_array().unwrap().iter().filter_map(|n| n.as_str()).collect::<Vec<_>>().join(" | ");
        assert!(note_text.contains("observations"), "notes mention the observations coercion: {note_text}");
        assert!(note_text.contains("evidence"), "notes mention skipped evidence: {note_text}");
        // The string form of proven is tolerated too.
        let r4 = parse_result_json(&cv, &def, &c, r#"{"proven": "true", "summary": "x"}"#, &exec).unwrap();
        assert!(r4.proven);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oracle_abort_verdicts_are_detected_but_legit_negatives_are_not() {
        let (state, dir) = temp_state("abort");
        let cv = create(&state, input("Abort test", "print(1)\n"), "t").unwrap();
        let def = to_vector_def(&cv);
        let c = ctx("tn_lab", "inst_1");
        let exec = json!({"exit_code": 0, "duration_ms": 5, "timed_out": false, "testnet_id": "tn_lab", "instance_id": "inst_1"});

        // Explicit top-level aborted flag.
        let raw = json!({
            "proven": false,
            "summary": "Oracle aborted: reports.wasm missing from /vector",
            "observations": ["oracle aborted: reports.wasm missing from /vector"],
            "aborted": true
        })
        .to_string();
        let r = parse_result_json(&cv, &def, &c, &raw, &exec).unwrap();
        let why = oracle_abort_reason(&r).expect("explicit aborted:true must be detected");
        assert!(why.contains("reports.wasm"), "reason: {why}");
        assert_eq!(r.details["script_result"]["aborted"], true);

        // Explicit aborted inside details, and explicit error string.
        let raw = json!({"proven": false, "summary": "env failure", "details": {"error": "target testnet tn_x is not running (status stopped)"}}).to_string();
        let r = parse_result_json(&cv, &def, &c, &raw, &exec).unwrap();
        assert!(oracle_abort_reason(&r).unwrap().contains("not running"));

        // Legacy script: proven=false + "oracle aborted: …" summary (the FT-02/FT-03 pattern).
        let raw = json!({
            "proven": false,
            "title": "FT-02 labels squatting oracle aborted",
            "summary": "oracle aborted: RuntimeError('could not locate labels.wasm')",
            "observations": ["oracle aborted: RuntimeError('could not locate labels.wasm')"]
        })
        .to_string();
        let r = parse_result_json(&cv, &def, &c, &raw, &exec).unwrap();
        assert!(oracle_abort_reason(&r).unwrap().contains("could not locate"));

        // A legitimate negative result is NOT an abort.
        let raw = json!({
            "proven": false,
            "title": "Hypothesis not reproduced",
            "summary": "The vector ran all checks; the state did not change as expected.",
            "observations": ["baseline ok", "attack rejected with rc=1, state unchanged"],
            "details": {"checks": {"attack_accepted": false}}
        })
        .to_string();
        let r = parse_result_json(&cv, &def, &c, &raw, &exec).unwrap();
        assert!(oracle_abort_reason(&r).is_none(), "a real negative result must stay proven=false: {:?}", oracle_abort_reason(&r));

        // A proven verdict is never an abort, even if details mention a control error.
        let raw = json!({"proven": true, "summary": "proven", "details": {"aborted": true, "error": "negative control rejected"}}).to_string();
        let r = parse_result_json(&cv, &def, &c, &raw, &exec).unwrap();
        assert!(oracle_abort_reason(&r).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oracle_script_warnings_flag_missing_wasm_and_run_workspace_paths() {
        let res = vec![CustomVectorResource { path: "labels.wasm".into(), size: 10, sha256: "x".into() }];
        let ok = oracle_script_warnings("w = open('/vector/labels.wasm','rb').read()", &res);
        assert!(ok.is_empty(), "bundled resource and no run-workspace path: {ok:?}");
        let warn = oracle_script_warnings("w = open('/workspace/target/ui/src/labels.wasm','rb').read()", &res);
        assert!(warn.iter().any(|w| w.contains("/workspace/")), "{warn:?}");
        let warn2 = oracle_script_warnings("w = open('/vector/reports.wasm','rb').read()", &res);
        assert!(
            warn2.iter().any(|w| w.contains("reports.wasm") && w.contains("vector_resource_write")),
            "{warn2:?}"
        );
        // A path like fixtures/labels.wasm counts as bundled when the resource ends with it.
        let res2 = vec![CustomVectorResource { path: "fixtures/labels.wasm".into(), size: 10, sha256: "x".into() }];
        let ok2 = oracle_script_warnings("w = open('/vector/fixtures/labels.wasm','rb').read()", &res2);
        assert!(ok2.is_empty(), "{ok2:?}");
    }

    #[test]
    fn vector_views_expose_custom_metadata() {
        let (state, dir) = temp_state("views");
        let cv = create(&state, input("View metadata vector", "print('x')\n"), "agent:test").unwrap();
        let listed = crate::attacks::list_vectors(&state).unwrap();
        let entry = listed.iter().find(|v| v.def.id == cv.id).expect("custom vector in list_vectors");
        assert_eq!(entry.custom, Some(true));
        assert_eq!(entry.language.as_deref(), Some("python"));
        assert_eq!(entry.script_file.as_deref(), Some("attack.py"));
        assert_eq!(entry.script_sha256.as_deref(), Some(cv.script_sha256.as_str()));
        assert_eq!(entry.created_by.as_deref(), Some("agent:test"));
        let by_code = crate::attacks::get_vector(&state, "CUSTOM-01").unwrap().expect("custom vector by code");
        assert_eq!(by_code.def.id, cv.id);
        assert_eq!(by_code.custom, Some(true));
        // Built-in vectors stay untouched (no custom metadata).
        let builtin = crate::attacks::get_vector(&state, "calliope.thread-cap-eviction")
            .unwrap()
            .expect("built-in vector");
        assert_eq!(builtin.custom, None);
        assert_eq!(builtin.language, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Real-sandbox execution test: runs a stub script in bwrap against a temp lab testnet and
    /// checks the verdict → evidence → confirmed finding flow. Gated on
    /// `LOOPHOLE_LIVE_CUSTOM_VECTOR_TESTS=1` (needs bwrap + toolbox + freenet binary).
    #[tokio::test]
    #[ignore = "real sandbox + lab testnet; set LOOPHOLE_LIVE_CUSTOM_VECTOR_TESTS=1"]
    async fn run_custom_vector_real_sandbox_and_finding() {
        if std::env::var("LOOPHOLE_LIVE_CUSTOM_VECTOR_TESTS").as_deref() != Ok("1") {
            return;
        }
        let (state, dir) = temp_state("live-run");
        let script = r#"import json, os, socket, sys
# Sanity: relay env + testnet.json are present in the sandbox.
port = int(os.environ.get('WS_API_PORT', '0'))
assert port > 0, 'WS_API_PORT missing'
tj = json.load(open('/workspace/testnet.json'))
assert tj['nodes'], 'testnet.json has no nodes'
res = {
  'proven': True,
  'title': 'Custom-vector sandbox oracle confirmed a test condition',
  'summary': 'Stub oracle: relay reachable on ws port %d with %d node(s).' % (port, len(tj['nodes'])),
  'root_cause': 'Test-only oracle; no real contract involved.',
  'exploit_steps': ['read testnet.json', 'check relay port'],
  'observations': ['ws port %d' % port, 'nodes: %d' % len(tj['nodes'])],
  'facts': ['custom vector sandbox reached relay port %d' % port],
  'evidence': [{'kind': 'note', 'label': 'oracle note', 'text': 'sandbox relay port %d' % port}],
}
open(os.environ['LOOPHOLE_RESULT_PATH'], 'w').write(json.dumps(res))
print('oracle done')
"#;
        let cv = create(&state, input("Sandbox stub oracle", script), "test").unwrap();
        // Start a tiny lab testnet (1 gateway, no peers) in the temp data dir.
        let tn = crate::freenet::start_testnet_blocking(
            &state,
            StartTestnetRequest {
                name: Some("custom-vec-test".into()),
                gateways: Some(1),
                peers: Some(0),
                binary: None,
            },
        )
        .await
        .expect("start lab testnet");
        let c = AttackContext {
            run_id: None,
            intent_id: None,
            testnet_id: tn.id.clone(),
            instance_id: String::new(),
            node_index: None,
            params: json!({}),
        };
        let outcome = crate::attacks::execute_vector(&state, &cv.id, &c)
            .await
            .expect("execute custom vector");
        assert!(outcome.result.proven, "{}", outcome.result.summary);
        assert!(outcome.finding.is_some(), "proven custom vector must create a confirmed finding");
        let f = outcome.finding.unwrap();
        assert_eq!(f.status, FindingStatus::Confirmed);
        assert_eq!(f.vector_id.as_deref(), Some(cv.id.as_str()));
        assert_eq!(f.code, cv.code);
        assert!(!f.evidence_ids.is_empty(), "evidence must be stored");
        assert!(f.evidence_ids.len() >= 2, "result evidence + execution log expected");
        assert!(!outcome.evidence_ids.is_empty());
        let _ = crate::freenet::stop_testnet(&state, &tn.id).await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
