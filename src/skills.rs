//! Skills catalog: `<skills_dir>/<kebab-name>/SKILL.md` with YAML-ish
//! frontmatter and a Markdown playbook body.
//!
//! The loader is deliberately tolerant: skills are written by humans/agents and
//! may appear on disk after startup; a missing directory, a missing field or a
//! malformed frontmatter block must never crash the server or hide the body.
//! Frontmatter is parsed with a small purpose-built parser (no YAML dependency):
//!
//! ```text
//! ---
//! name: calliope-thread-state-replace
//! description: "Use when ..."
//! category: calliope
//! tags: [calliope, thread, state-replacement]
//! vector_ids: [calliope.thread-state-replace]
//! version: 1
//! updated_at: 2026-01-01T00:00:00Z
//! ---
//! # Title
//! ...
//! ```
//!
//! Inline lists (`[a, b]`), block lists (`- a` on following indented lines),
//! quoted/unquoted scalars and `|` / `>` block scalars are supported. Unknown
//! keys are ignored. `id` is always the directory name.

use crate::model::{SkillInfo, SkillResourceInfo};
use crate::state::AppState;
use std::collections::BTreeMap;
use base64::Engine as _;
use std::path::{Path, PathBuf};

/// Maximum bytes served for one skill resource (larger files are truncated).
pub const SKILL_RESOURCE_MAX_BYTES: usize = 512 * 1024;
/// Maximum reference files listed per skill.
pub const SKILL_RESOURCE_MAX_FILES: usize = 400;

/// A parsed frontmatter value.
#[derive(Debug, Clone, PartialEq)]
enum FrontValue {
    Scalar(String),
    List(Vec<String>),
}

impl FrontValue {
    fn as_string(&self) -> String {
        match self {
            FrontValue::Scalar(s) => s.clone(),
            FrontValue::List(l) => l.join(", "),
        }
    }
    fn as_list(&self) -> Vec<String> {
        match self {
            FrontValue::Scalar(s) => split_inline_list(s)
                .into_iter()
                .filter(|x| !x.is_empty())
                .collect(),
            FrontValue::List(l) => l.clone(),
        }
    }
}

fn unquote(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        // Basic double-quoted YAML string unescaping.
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        out
    } else if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        s[1..s.len() - 1].replace("''", "'")
    } else {
        s.to_string()
    }
}

/// Split a comma-separated list respecting single/double quotes.
fn split_inline_list(raw: &str) -> Vec<String> {
    let s = raw.trim();
    let inner = if s.starts_with('[') && s.ends_with(']') && s.len() >= 2 {
        &s[1..s.len() - 1]
    } else {
        s
    };
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                cur.push(c);
                if c == '\\' {
                    if let Some(n) = chars.next() {
                        cur.push(n);
                    }
                } else if c == q {
                    quote = None;
                }
            }
            None => match c {
                '"' | '\'' => {
                    quote = Some(c);
                    cur.push(c);
                }
                ',' => {
                    out.push(unquote(&cur));
                    cur.clear();
                }
                _ => cur.push(c),
            },
        }
    }
    if !cur.trim().is_empty() || !out.is_empty() {
        out.push(unquote(&cur));
    }
    out.into_iter().map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
}

/// Split a file into (frontmatter text, body). Returns `(None, whole)` when the
/// file has no well-formed frontmatter block.
fn split_frontmatter(text: &str) -> (Option<String>, String) {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let raw_lines: Vec<&str> = normalized.split('\n').collect();
    let mut opened = false;
    let mut fm_lines: Vec<&str> = Vec::new();
    let mut i = 0usize;
    while i < raw_lines.len() {
        let line = raw_lines[i];
        if !opened {
            // Allow leading blank lines before the opening delimiter.
            if line.trim().is_empty() {
                i += 1;
                continue;
            }
            if line.trim_end() == "---" {
                opened = true;
                i += 1;
                continue;
            }
            // No frontmatter: whole file is body.
            break;
        }
        if line.trim_end() == "---" || line.trim_end() == "..." {
            let fm = fm_lines.join("\n");
            let body = raw_lines[i + 1..].join("\n");
            return (Some(fm), body);
        }
        fm_lines.push(line);
        i += 1;
    }
    // Unterminated frontmatter: treat the whole file as body so the playbook is
    // still readable (never drop the content).
    (None, normalized)
}

/// Parse the frontmatter body into a key -> value map. Never fails: malformed
/// lines are skipped.
fn parse_frontmatter(fm: &str) -> BTreeMap<String, FrontValue> {
    let lines: Vec<&str> = fm.split('\n').collect();
    let mut map: BTreeMap<String, FrontValue> = BTreeMap::new();
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('-') {
            i += 1;
            continue;
        }
        let indented = line.starts_with(' ') || line.starts_with('\t');
        if indented {
            // Stray indented line not attached to a key; skip.
            i += 1;
            continue;
        }
        let Some(colon) = line.find(':') else {
            i += 1;
            continue;
        };
        let key_raw = line[..colon].trim();
        let key = key_raw.trim_matches('"').trim_matches('\'').to_string();
        if key.is_empty() || key.contains(char::is_whitespace) {
            i += 1;
            continue;
        }
        // Normalize keys to lowercase so `updated_at`/`updatedAt` both work
        // (we only special-case a few; unknown keys are ignored anyway).
        let key_lc = key.to_ascii_lowercase().replace('-', "_");
        let val_raw = line[colon + 1..].trim();
        i += 1;
        if val_raw.is_empty() {
            // Gather a block list / indented continuation until the next
            // top-level key or a blank-run followed by non-indented text.
            let mut items: Vec<String> = Vec::new();
            while i < lines.len() {
                let l = lines[i];
                let t = l.trim();
                if t.is_empty() {
                    i += 1;
                    continue;
                }
                if l.starts_with(' ') || l.starts_with('\t') {
                    if let Some(rest) = t.strip_prefix('-') {
                        let item = rest.trim();
                        if !item.is_empty() {
                            items.push(unquote(item));
                        }
                    } else {
                        // continuation of a scalar (not handled as list)
                    }
                    i += 1;
                    continue;
                }
                break;
            }
            if items.is_empty() {
                map.insert(key_lc, FrontValue::Scalar(String::new()));
            } else {
                map.insert(key_lc, FrontValue::List(items));
            }
            continue;
        }
        // Block scalars: |, |-, >, >-
        if matches!(val_raw, "|" | "|-" | "|+" | ">" | ">-" | ">+") {
            let folded = val_raw.starts_with('>');
            let mut block: Vec<String> = Vec::new();
            while i < lines.len() {
                let l = lines[i];
                if l.trim().is_empty() {
                    block.push(String::new());
                    i += 1;
                    continue;
                }
                if l.starts_with(' ') || l.starts_with('\t') {
                    block.push(l.trim().to_string());
                    i += 1;
                    continue;
                }
                break;
            }
            while block.last().map(|s| s.is_empty()).unwrap_or(false) {
                block.pop();
            }
            let joined = if folded { block.join(" ") } else { block.join("\n") };
            map.insert(key_lc, FrontValue::Scalar(joined));
            continue;
        }
        // Inline list
        if val_raw.starts_with('[') && val_raw.ends_with(']') {
            let items = split_inline_list(val_raw);
            map.insert(key_lc, FrontValue::List(items));
            continue;
        }
        // Possibly a list continued on indented `- item` lines after a simple
        // scalar? Rare; treat a single scalar. Multi-line plain scalars with
        // indented continuation are joined with a space.
        let mut scalar = unquote(val_raw);
        while i < lines.len() {
            let l = lines[i];
            if l.trim().is_empty() {
                break;
            }
            if l.starts_with(' ') || l.starts_with('\t') {
                let t = l.trim();
                if t.starts_with('-') {
                    // Convert into a list: current scalar as first item.
                    let mut items = vec![scalar.clone()];
                    while i < lines.len() {
                        let l2 = lines[i];
                        let t2 = l2.trim();
                        if l2.starts_with(' ') || l2.starts_with('\t') {
                            if let Some(rest) = t2.strip_prefix('-') {
                                let item = rest.trim();
                                if !item.is_empty() {
                                    items.push(unquote(item));
                                }
                            }
                            i += 1;
                            continue;
                        }
                        break;
                    }
                    scalar = String::new();
                    map.insert(key_lc.clone(), FrontValue::List(items));
                    break;
                }
                if !scalar.is_empty() {
                    scalar.push(' ');
                }
                scalar.push_str(&unquote(t));
                i += 1;
                continue;
            }
            break;
        }
        if !scalar.is_empty() || !map.contains_key(&key_lc) {
            map.insert(key_lc, FrontValue::Scalar(scalar));
        }
    }
    map
}

fn first_h1(body: &str) -> Option<String> {
    let mut in_fence = false;
    for line in body.lines() {
        let t = line.trim();
        if t.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if let Some(rest) = t.strip_prefix("# ") {
            let title = rest.trim().trim_end_matches('#').trim();
            if !title.is_empty() {
                return Some(title.to_string());
            }
        }
    }
    None
}

fn first_paragraph(body: &str) -> String {
    let mut buf = String::new();
    let mut in_fence = false;
    for line in body.lines() {
        let t = line.trim();
        if t.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if t.is_empty() {
            if !buf.is_empty() {
                break;
            }
            continue;
        }
        if t.starts_with('#') || t.starts_with('>') || t.starts_with('-') || t.starts_with('|') {
            if !buf.is_empty() {
                break;
            }
            continue;
        }
        if !buf.is_empty() {
            buf.push(' ');
        }
        buf.push_str(t);
        if buf.chars().count() > 240 {
            break;
        }
    }
    let mut out: String = buf.chars().take(240).collect();
    if buf.chars().count() > 240 {
        out.push('…');
    }
    out
}

fn file_mtime_iso(path: &Path) -> String {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .map(|t| {
            let dt: chrono::DateTime<chrono::Utc> = t.into();
            dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        })
        .unwrap_or_default()
}

fn normalize_list(v: &FrontValue) -> Vec<String> {
    v.as_list()
        .into_iter()
        .map(|x| x.trim().trim_matches('"').trim_matches('\'').trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

fn resource_kind(rel: &str) -> &'static str {
    let lower = rel.to_ascii_lowercase();
    let ext = lower.rsplit('.').next().unwrap_or("");
    match ext {
        "md" | "markdown" => "markdown",
        "rs" => "rust",
        "toml" | "json" | "jsonl" | "yaml" | "yml" | "txt" | "py" | "sh" | "js" | "ts" | "wat" | "cbor" | "hex" => "text",
        "wasm" => "wasm",
        _ => "binary",
    }
}

fn walk_resources(root: &Path, dir: &Path, out: &mut Vec<SkillResourceInfo>) {
    if out.len() >= SKILL_RESOURCE_MAX_FILES {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if out.len() >= SKILL_RESOURCE_MAX_FILES {
            return;
        }
        let Ok(meta) = std::fs::metadata(&p) else { continue };
        if meta.is_dir() {
            walk_resources(root, &p, out);
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let rel = p.strip_prefix(root).unwrap_or(&p).to_string_lossy().replace('\\', "/");
        if rel == "SKILL.md" || rel.is_empty() {
            continue;
        }
        // Hidden/control files (e.g. the `.agent-created` marker) are not skill resources.
        if rel.split('/').any(|part| part.starts_with('.')) {
            continue;
        }
        out.push(SkillResourceInfo { kind: resource_kind(&rel).to_string(), path: rel, size: meta.len() });
    }
}

/// Reference files shipped in a skill directory (all regular files except SKILL.md).
pub fn collect_skill_resources(skills_dir: &Path, skill_id: &str) -> Vec<SkillResourceInfo> {
    // Only scan directories whose SKILL.md exists, like the loader.
    let dir = skills_dir.join(skill_id);
    if !dir.is_dir() || !dir.join("SKILL.md").is_file() {
        return Vec::new();
    }
    let mut out = Vec::new();
    walk_resources(&dir, &dir, &mut out);
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Read one reference file of a skill (bounded, path-confined).
/// Text files are returned as UTF-8; binary files as base64.
pub fn read_skill_resource(state: &AppState, skill_id: &str, resource: &str) -> anyhow::Result<serde_json::Value> {
    let skill_id = skill_id.trim();
    if skill_id.is_empty() || skill_id.contains('/') || skill_id.contains('\\') || skill_id.contains("..") {
        anyhow::bail!("invalid skill id");
    }
    let dir = state.config.skills_dir.join(skill_id);
    if !dir.join("SKILL.md").is_file() {
        anyhow::bail!("unknown skill '{skill_id}'");
    }
    let rel = resource.trim().replace('\\', "/");
    let rel = rel.trim_start_matches('/');
    if rel.is_empty() || rel.split('/').any(|p| p == ".." || p == ".") {
        anyhow::bail!("resource path must be a relative path inside the skill directory");
    }
    if rel.split('/').any(|p| p.starts_with('.')) {
        anyhow::bail!("resource path may not reference hidden/dot files");
    }
    let root = std::fs::canonicalize(&dir).map_err(|e| anyhow::anyhow!("skill dir: {e}"))?;
    let target = std::fs::canonicalize(dir.join(rel)).map_err(|_| anyhow::anyhow!("unknown resource '{rel}' in skill '{skill_id}'"))?;
    if !target.starts_with(&root) {
        anyhow::bail!("resource path escapes the skill directory");
    }
    let meta = std::fs::metadata(&target)?;
    if !meta.is_file() {
        anyhow::bail!("resource '{rel}' is not a file");
    }
    let bytes = std::fs::read(&target)?;
    let size = bytes.len();
    let truncated = size > SKILL_RESOURCE_MAX_BYTES;
    let slice = &bytes[..size.min(SKILL_RESOURCE_MAX_BYTES)];
    let kind = resource_kind(rel);
    let listing: Vec<SkillResourceInfo> = collect_skill_resources(&state.config.skills_dir, skill_id);
    let known = listing.iter().any(|r| r.path == rel);
    if !known && listing.len() >= SKILL_RESOURCE_MAX_FILES {
        anyhow::bail!("resource '{rel}' is not listed for skill '{skill_id}' (too many reference files)");
    }
    let rel_norm = target.strip_prefix(&root).unwrap_or(&target).to_string_lossy().replace('\\', "/");
    match std::str::from_utf8(slice) {
        Ok(text) if !matches!(kind, "wasm" | "binary") => Ok(serde_json::json!({
            "skill_id": skill_id,
            "path": rel_norm,
            "kind": kind,
            "size": size,
            "truncated": truncated,
            "encoding": "utf-8",
            "content": text,
        })),
        _ => Ok(serde_json::json!({
            "skill_id": skill_id,
            "path": rel_norm,
            "kind": kind,
            "size": size,
            "truncated": truncated,
            "encoding": "base64",
            "content": base64::engine::general_purpose::STANDARD.encode(slice),
        })),
    }
}

/// Parse one `SKILL.md` into a [`SkillInfo`]. `id` is the directory name.
pub fn parse_skill_file(id: &str, path: &Path) -> Option<SkillInfo> {
    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(_) => return None,
    };
    let (fm, body) = split_frontmatter(&raw);
    let map = fm.as_deref().map(parse_frontmatter).unwrap_or_default();
    let get = |key: &str| map.get(key).cloned();

    let mut name = get("name").map(|v| v.as_string()).unwrap_or_default();
    name = name.trim().trim_matches('"').trim_matches('\'').trim().to_string();
    if name.is_empty() {
        name = id.to_string();
    }
    let title = get("title")
        .map(|v| v.as_string())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| first_h1(&body))
        .unwrap_or_else(|| name.clone());
    let mut description = get("description").map(|v| v.as_string()).unwrap_or_default();
    description = description.trim().trim_matches('"').trim_matches('\'').trim().to_string();
    if description.is_empty() {
        description = first_paragraph(&body);
    }
    let mut category = get("category").map(|v| v.as_string()).unwrap_or_default();
    category = category.trim().trim_matches('"').trim_matches('\'').trim().to_string();
    if category.is_empty() {
        category = "general".to_string();
    }
    let tags = get("tags").map(|v| normalize_list(&v)).unwrap_or_default();
    let vector_ids = get("vector_ids")
        .or_else(|| get("vectors"))
        .map(|v| normalize_list(&v))
        .unwrap_or_default();
    let mut version = get("version").map(|v| v.as_string()).unwrap_or_default();
    version = version.trim().trim_matches('"').trim_matches('\'').trim().to_string();
    if version.is_empty() {
        version = "1".to_string();
    }
    let mut updated_at = get("updated_at")
        .or_else(|| get("updated"))
        .map(|v| v.as_string())
        .unwrap_or_default();
    updated_at = updated_at.trim().trim_matches('"').trim_matches('\'').trim().to_string();
    if updated_at.is_empty() {
        updated_at = file_mtime_iso(path);
    }
    let body = body.trim().to_string();
    let resources = match path.parent().and_then(|p| p.parent()) {
        Some(skills_dir) => collect_skill_resources(skills_dir, id),
        None => Vec::new(),
    };

    Some(SkillInfo {
        id: id.to_string(),
        name,
        title,
        description,
        category,
        tags,
        vector_ids,
        path: path.display().to_string(),
        version,
        body,
        updated_at,
        resources,
    })
}

fn skill_dirs(skills_dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(skills_dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(dir_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let skill_md = path.join("SKILL.md");
        if skill_md.is_file() {
            out.push((dir_name.to_string(), skill_md));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Load all skills from `skills_dir` (scanning `skills/*/SKILL.md`). Tolerates a
/// missing directory and malformed files; never panics. Sorted by category/name.
pub fn load_skills(skills_dir: &Path) -> Vec<SkillInfo> {
    let mut skills: Vec<SkillInfo> = skill_dirs(skills_dir)
        .into_iter()
        .filter_map(|(id, path)| parse_skill_file(&id, &path))
        .collect();
    skills.sort_by(|a, b| {
        a.category
            .cmp(&b.category)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.id.cmp(&b.id))
    });
    skills
}

/// List skills for the API: full metadata, bodies stripped, sorted by
/// category/name. Reads the directory on every call so skills added later are
/// picked up without a reload.
pub fn list_skills(state: &AppState) -> Vec<SkillInfo> {
    let mut skills = load_skills(&state.config.skills_dir);
    for s in &mut skills {
        s.body.clear();
    }
    skills
}

/// Fetch one skill with its Markdown body.
pub fn get_skill(state: &AppState, id: &str) -> Option<SkillInfo> {
    let skills = load_skills(&state.config.skills_dir);
    skills.into_iter().find(|s| s.id == id)
}

/// Load a single skill body by id (used by the LLM planner prompt builder).
pub fn load_skill_body(state: &AppState, id: &str) -> Option<String> {
    get_skill(state, id).map(|s| s.body)
}

const STOPWORDS: &[&str] = &[
    "the", "and", "for", "with", "from", "into", "that", "this", "these", "those", "all", "any",
    "each", "every", "one", "per", "via", "about", "against", "using", "use", "used", "run",
    "runs", "audit", "audits", "test", "tests", "target", "targets", "goal", "vector", "vectors",
    "contract", "contracts", "freenet", "testnet", "testnets", "node", "nodes", "exploit",
    "exploits", "exploitability", "prove", "proof", "evidence", "reproducible", "report", "reports",
    "should", "will", "can", "may", "must", "not", "but", "are", "was", "were", "has", "have",
    "had", "its", "it", "is", "be", "on", "in", "of", "to", "an", "as", "at", "by", "or", "if",
    "then", "than", "so", "we", "our", "you", "your", "they", "their", "them", "me", "my",
    "what", "when", "where", "which", "who", "how", "why", "do", "does", "did", "done", "also",
    "only", "more", "most", "some", "such", "very", "just", "like", "need", "needs", "make",
    "made", "get", "set", "new", "old", "all", "possible", "relevant", "selected", "select",
    // "state" occurs in almost every vector's name/tags (and in "stale state");
    // matching on it would select nearly the whole catalog for any goal.
    "state", "states",
];

/// Lowercase word tokens for goal/skill matching (keeps short but meaningful
/// identifiers like `ts`, `dm`, `sig`, `pow`).
pub(crate) fn tokenize(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            cur.push(c.to_ascii_lowercase());
        } else if !cur.is_empty() {
            let tok = std::mem::take(&mut cur);
            if tok.len() >= 2 && !STOPWORDS.contains(&tok.as_str()) {
                out.push(tok);
            }
        }
    }
    if !cur.is_empty() {
        let tok = cur;
        if tok.len() >= 2 && !STOPWORDS.contains(&tok.as_str()) {
            out.push(tok);
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Skills that apply to every run/intent regardless of vector: the evidence,
/// reporting, pipeline, catalog and harness playbooks (category `workflow` in
/// the bundled catalog; also matched by explicit ids for custom catalogs).
fn is_core_skill(skill: &SkillInfo) -> bool {
    skill.vector_ids.iter().any(|v| v == "*" || v == "all")
        || matches!(
            skill.id.as_str(),
            "evidence-and-findings"
                | "evidence-and-finding-quality"
                | "exploit-report-authoring"
                | "finding-report-writing"
                | "loophole-pipeline-usage"
                | "freenet-vector-catalog"
                | "freenet-testnet-harness"
                | "mcp-and-api-driving"
                | "freenet-contract-state-engineering"
                | "deterministic-sweep-and-triage"
        )
        || skill.category.eq_ignore_ascii_case("workflow")
        || skill.category.eq_ignore_ascii_case("reporting")
        || skill.category.eq_ignore_ascii_case("methodology")
}

fn score_skill(skill: &SkillInfo, vector_ids: &[String], goal_tokens: &[String]) -> i32 {
    let mut score = 0i32;
    let catalog = crate::vectors::catalog();
    for vid in vector_ids {
        let vdef = catalog.iter().find(|v| v.id == *vid);
        let mut matched = false;
        for sid in &skill.vector_ids {
            if sid == vid || sid == "*" || sid == "all" {
                matched = true;
            }
            if let Some(v) = vdef {
                if sid == &v.code || sid.eq_ignore_ascii_case(&v.skill) {
                    matched = true;
                }
            }
        }
        if let Some(v) = vdef {
            if v.skill == skill.id || v.skill == skill.name {
                matched = true;
            }
        }
        if matched {
            score += 10;
        }
    }
    if vector_ids.is_empty() {
        // No vector context (e.g. report-only selection): rely on core/goal.
        if is_core_skill(skill) {
            score += 2;
        }
    } else if is_core_skill(skill) {
        score += 2;
    }
    if !goal_tokens.is_empty() {
        let mut hay = String::new();
        hay.push_str(&skill.id);
        hay.push(' ');
        hay.push_str(&skill.name);
        hay.push(' ');
        hay.push_str(&skill.title);
        hay.push(' ');
        hay.push_str(&skill.category);
        hay.push(' ');
        hay.push_str(&skill.tags.join(" "));
        for t in &skill.vector_ids {
            hay.push(' ');
            hay.push_str(t);
        }
        let hay_tokens: Vec<String> = tokenize(&hay);
        let desc_tokens: Vec<String> = tokenize(&skill.description);
        let mut hits = 0i32;
        for g in goal_tokens {
            if hay_tokens.iter().any(|h| h == g) {
                score += 3;
                hits += 1;
            } else if desc_tokens.iter().any(|h| h == g) {
                score += 1;
                hits += 1;
            }
        }
        if hits > 0 && vector_ids.is_empty() {
            score += 1;
        }
    }
    score
}

/// Pure selection over already-loaded skills. Deterministic: score desc, then
/// category/name/id. Used by the planner (with one vector id per intent) and
/// exposed for tests/LLM prompt building.
pub fn select_from(skills: &[SkillInfo], vector_ids: &[String], goal: &str) -> Vec<SkillInfo> {
    let goal_tokens = tokenize(goal);
    let mut scored: Vec<(i32, &SkillInfo)> = skills
        .iter()
        .map(|s| (score_skill(s, vector_ids, &goal_tokens), s))
        .filter(|(score, _)| *score > 0)
        .collect();
    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.category.cmp(&b.1.category))
            .then_with(|| a.1.name.cmp(&b.1.name))
            .then_with(|| a.1.id.cmp(&b.1.id))
    });
    scored.into_iter().map(|(_, s)| s.clone()).collect()
}

/// Select skills relevant to a run: playbooks for the chosen vectors plus
/// goal-keyword matches and core evidence/reporting skills. Bodies are included
/// so callers (LLM prompt, report appendix) can use them directly.
pub fn select_skills(state: &AppState, vector_ids: &[String], goal: &str) -> Vec<SkillInfo> {
    let skills = load_skills(&state.config.skills_dir);
    select_from(&skills, vector_ids, goal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_skills_dir(tag: &str) -> PathBuf {
        let n = TMP_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "loophole-skills-test-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_skill(root: &Path, dir: &str, content: &str) {
        let d = root.join(dir);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("SKILL.md"), content).unwrap();
    }

    #[test]
    fn parses_full_frontmatter_and_body() {
        let root = temp_skills_dir("full");
        write_skill(
            &root,
            "calliope-thread-state-replace",
            r#"---
name: calliope-thread-state-replace
description: "Use when proving that update_state's State branch replaces the thread without removal signatures."
category: calliope
tags: [calliope, thread, state-replacement, auth-bypass]
vector_ids: [calliope.thread-state-replace, FDA-C-001]
version: 2
updated_at: 2026-01-02T03:04:05Z
---

# Thread State-branch replacement

The playbook body.
"#,
        );
        let skills = load_skills(&root);
        assert_eq!(skills.len(), 1);
        let s = &skills[0];
        assert_eq!(s.id, "calliope-thread-state-replace");
        assert_eq!(s.name, "calliope-thread-state-replace");
        assert_eq!(s.title, "Thread State-branch replacement");
        assert_eq!(s.category, "calliope");
        assert_eq!(s.tags, vec!["calliope", "thread", "state-replacement", "auth-bypass"]);
        assert_eq!(s.vector_ids, vec!["calliope.thread-state-replace", "FDA-C-001"]);
        assert_eq!(s.version, "2");
        assert_eq!(s.updated_at, "2026-01-02T03:04:05Z");
        assert!(s.description.starts_with("Use when proving"));
        assert!(s.body.starts_with("# Thread State-branch replacement"));
        assert!(s.body.contains("The playbook body."));
        assert!(s.path.ends_with("SKILL.md"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tolerates_missing_fields_block_lists_and_broken_frontmatter() {
        let root = temp_skills_dir("tolerant");
        // No frontmatter at all: id from dir, title from H1, description fallback.
        write_skill(
            &root,
            "no-frontmatter",
            "# My Playbook\n\nFirst paragraph of the body.\n\nSecond paragraph.\n",
        );
        // Block-list style + quoted strings + extra indentation + unknown keys.
        write_skill(
            &root,
            "block-style",
            "---\nname: block-style\ntitle: 'Block Style Playbook'\ndescription: >\n  folded description\n  over two lines\ncategory: recon\ntags:\n  - alpha\n  - \"beta\"\nvector_ids:\n  - v.one\n  - v.two\nversion: 3\nunknown_key: whatever\n---\n\n# Ignored H1\n\nBody here.\n",
        );
        // Unterminated frontmatter: whole file treated as body, no panic.
        write_skill(&root, "broken", "---\nname: broken\n# Broken\nBody without closing delimiter.\n");
        // Empty-ish file.
        write_skill(&root, "empty", "");
        // Non-skill file inside a dir is ignored; a stray file at root ignored.
        std::fs::write(root.join("README.md"), "not a skill").unwrap();
        std::fs::create_dir_all(root.join("empty-dir")).unwrap();

        let skills = load_skills(&root);
        let ids: Vec<&str> = skills.iter().map(|s| s.id.as_str()).collect();
        assert!(ids.contains(&"no-frontmatter"));
        assert!(ids.contains(&"block-style"));
        assert!(ids.contains(&"broken"));
        assert!(ids.contains(&"empty"));
        assert_eq!(skills.len(), 4, "only dirs with SKILL.md are loaded: {ids:?}");

        let nf = skills.iter().find(|s| s.id == "no-frontmatter").unwrap();
        assert_eq!(nf.title, "My Playbook");
        assert!(nf.description.starts_with("First paragraph of the body."));
        assert_eq!(nf.category, "general");
        assert_eq!(nf.version, "1");
        assert_eq!(nf.tags, Vec::<String>::new());

        let bs = skills.iter().find(|s| s.id == "block-style").unwrap();
        assert_eq!(bs.title, "Block Style Playbook");
        assert_eq!(bs.category, "recon");
        assert_eq!(bs.tags, vec!["alpha", "beta"]);
        assert_eq!(bs.vector_ids, vec!["v.one", "v.two"]);
        assert_eq!(bs.version, "3");
        assert!(bs.description.contains("folded description over two lines"), "desc: {}", bs.description);
        // Title from frontmatter wins over the H1; body still contains the H1.
        assert!(bs.body.contains("# Ignored H1"));

        let broken = skills.iter().find(|s| s.id == "broken").unwrap();
        assert!(broken.body.contains("Body without closing delimiter."));
        // Whole file is treated as body, so the H1 becomes the title.
        assert_eq!(broken.title, "Broken");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn inline_list_parsing_respects_quotes_and_whitespace() {
        assert_eq!(split_inline_list("[a, b, c]"), vec!["a", "b", "c"]);
        assert_eq!(split_inline_list("[\"a, b\", 'c', d]"), vec!["a, b", "c", "d"]);
        assert_eq!(split_inline_list("[]"), Vec::<String>::new());
        assert_eq!(split_inline_list("a, b"), vec!["a", "b"]);
        assert_eq!(unquote("\"hi \\\"there\\\"\""), "hi \"there\"");
        assert_eq!(unquote("'it''s'"), "it's");
    }

    #[test]
    fn missing_directory_yields_empty_catalog() {
        let root = temp_skills_dir("missing");
        let missing = root.join("does-not-exist");
        assert!(load_skills(&missing).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sorted_by_category_then_name() {
        let root = temp_skills_dir("sort");
        write_skill(&root, "zeta", "---\nname: zeta\ncategory: alpha\n---\n# Zeta\n");
        write_skill(&root, "beta", "---\nname: beta\ncategory: alpha\n---\n# Beta\n");
        write_skill(&root, "aardvark", "---\nname: aardvark\ncategory: zeta\n---\n# Aardvark\n");
        let skills = load_skills(&root);
        let ids: Vec<&str> = skills.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, vec!["beta", "zeta", "aardvark"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn selection_prefers_vector_playbook_and_includes_core() {
        let new_skill = |id: &str, category: &str, tags: &[&str], vectors: &[&str]| SkillInfo {
            id: id.to_string(),
            name: id.to_string(),
            title: id.to_string(),
            description: String::new(),
            category: category.to_string(),
            tags: tags.iter().map(|s| s.to_string()).collect(),
            vector_ids: vectors.iter().map(|s| s.to_string()).collect(),
            path: String::new(),
            version: "1".into(),
            body: format!("body of {id}"),
            updated_at: String::new(),
            ..Default::default()
        };
        let skills = vec![
            new_skill(
                "calliope-thread-state-replace",
                "calliope",
                &["calliope", "thread", "state-replacement"],
                &["calliope.thread-state-replace"],
            ),
            new_skill("radica-feed-legacy-profile", "radica", &["radica", "feed"], &["radica.feed-legacy-encpub"]),
            new_skill("evidence-and-finding-quality", "methodology", &["evidence"], &[]),
            new_skill("finding-report-writing", "reporting", &["report"], &[]),
            new_skill("testnet-operations", "operations", &["testnet", "nodes"], &[]),
        ];

        // Vector playbook + core skills selected; unrelated playbook excluded.
        let sel = select_from(&skills, &["calliope.thread-state-replace".to_string()], "prove the thread vector");
        let ids: Vec<&str> = sel.iter().map(|s| s.id.as_str()).collect();
        assert!(ids.contains(&"calliope-thread-state-replace"), "selected: {ids:?}");
        assert!(ids.contains(&"evidence-and-finding-quality"), "selected: {ids:?}");
        assert!(ids.contains(&"finding-report-writing"), "selected: {ids:?}");
        assert!(!ids.contains(&"radica-feed-legacy-profile"), "selected: {ids:?}");
        // Vector playbook scores above core skills.
        assert_eq!(ids[0], "calliope-thread-state-replace");
        // Deterministic across calls.
        let sel2 = select_from(&skills, &["calliope.thread-state-replace".to_string()], "prove the thread vector");
        let ids2: Vec<&str> = sel2.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ids2);

        // Goal keywords pull in the relevant playbook even without vector ids.
        let sel = select_from(&skills, &[], "investigate radica feed signature spoofing");
        let ids: Vec<&str> = sel.iter().map(|s| s.id.as_str()).collect();
        assert!(ids.contains(&"radica-feed-legacy-profile"), "selected: {ids:?}");

        // Vector code (FDA-C-001) also matches.
        let sel = select_from(&skills, &["FDA-C-001".to_string()], "state replacement");
        let ids: Vec<&str> = sel.iter().map(|s| s.id.as_str()).collect();
        assert!(ids.contains(&"calliope-thread-state-replace"), "selected: {ids:?}");
    }
}
