//! Agent-authored skills (`skill_create`, `skill_update`, `skill_delete`,
//! `skill_resource_write`).
//!
//! Skills live in `<skills_dir>/<id>/SKILL.md` (+ optional `resources/...`) and are
//! reloaded from disk on every `skills_list` / `skills_read`, so an agent can author a
//! target-specific playbook and use it in the same run.
//!
//! Safety: the bundled/operator skills shipped in `skills/` are **read-only**. A skill
//! created through this module carries a `.agent-created` marker file in its directory;
//! only marked directories may be updated, deleted or have resources written. Skill ids
//! are validated slugs, paths are confined to the skill directory, and sizes are bounded.

use crate::model::SkillInfo;
use crate::skills;
use crate::state::AppState;
use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// Marker file written by `skill_create`; only marked skills are agent-writable.
pub const AGENT_CREATED_MARKER: &str = ".agent-created";
/// Maximum size of an authored SKILL.md body.
pub const MAX_SKILL_MD_BYTES: usize = 256 * 1024;
/// Per-resource / total resource bounds for agent-authored skills.
pub const MAX_SKILL_RESOURCE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SKILL_RESOURCE_FILES: usize = 50;
pub const MAX_SKILL_RESOURCE_TOTAL: usize = 16 * 1024 * 1024;

/// Arguments for creating or updating a skill (all optional so `update` can take a subset).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SkillInput {
    pub id: Option<String>,
    pub name: Option<String>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub body: Option<String>,
    pub category: Option<String>,
    pub tags: Option<Vec<String>>,
    pub vector_ids: Option<Vec<String>>,
    pub version: Option<String>,
}

fn clean_opt(raw: Option<&str>) -> Option<String> {
    raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn char_limit(s: &str, max: usize, what: &str) -> Result<String> {
    if s.chars().count() > max {
        bail!("{what} is too long ({} chars; max {max})", s.chars().count());
    }
    Ok(s.to_string())
}

/// Validate a skill id (directory name): 2-64 chars, `[a-z0-9][a-z0-9_-]*`.
pub fn validate_skill_id(raw: &str) -> Result<String> {
    let id = raw.trim().to_ascii_lowercase();
    if id.len() < 2 || id.len() > 64 {
        bail!("skill id must be 2-64 characters (got {})", id.len());
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        bail!("skill id '{id}' may only contain lowercase letters, digits, '-' and '_'");
    }
    let first = id.chars().next().unwrap_or(' ');
    if !first.is_ascii_alphanumeric() {
        bail!("skill id '{id}' must start with a letter or digit");
    }
    Ok(id)
}

fn slugify(raw: &str) -> String {
    let mut out = String::new();
    let mut last_dash = true;
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 56 {
            break;
        }
    }
    out.trim_matches('-').to_string()
}

pub fn skill_dir(state: &AppState, id: &str) -> PathBuf {
    state.config.skills_dir.join(id)
}

fn marker_path(dir: &Path) -> PathBuf {
    dir.join(AGENT_CREATED_MARKER)
}

/// True when the skill directory was created by an agent (has the marker file).
pub fn is_agent_created(skills_dir: &Path, id: &str) -> bool {
    marker_path(&skills_dir.join(id)).is_file()
}

fn require_agent_created(state: &AppState, id: &str) -> Result<PathBuf> {
    let dir = skill_dir(state, id);
    if !dir.join("SKILL.md").is_file() {
        bail!("unknown skill '{id}' (see skills_list)");
    }
    if !marker_path(&dir).is_file() {
        bail!(
            "skill '{id}' is a bundled/operator skill and is read-only; create a new skill with skill_create or copy its content under a new id"
        );
    }
    Ok(dir)
}

fn yaml_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

fn yaml_list(items: &[String]) -> String {
    let inner = items
        .iter()
        .map(|x| {
            let simple = !x.is_empty()
                && x.chars().all(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, '-' | '_' | '.' | '/' | ':' | '@' | '+')
                });
            if simple {
                x.clone()
            } else {
                yaml_quote(x)
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{inner}]")
}

fn validate_list(items: &[String], what: &str, max_items: usize, max_len: usize) -> Result<Vec<String>> {
    if items.len() > max_items {
        bail!("too many {what} ({} ; max {max_items})", items.len());
    }
    let mut out = Vec::new();
    for raw in items {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if t.chars().count() > max_len {
            bail!("{what} entry is too long (max {max_len} chars)");
        }
        if !out.iter().any(|x: &String| x == t) {
            out.push(t.to_string());
        }
    }
    Ok(out)
}

fn normalize_body(body: &str, title: &str) -> Result<String> {
    let body = body.trim();
    if body.is_empty() {
        bail!("body is required (the Markdown playbook text: when to use the skill, the workflow, commands, pitfalls)");
    }
    if body.len() > MAX_SKILL_MD_BYTES {
        bail!("skill body is too large ({} bytes; max {MAX_SKILL_MD_BYTES})", body.len());
    }
    let out = if body.lines().next().map(|l| l.trim_start().starts_with("# ")).unwrap_or(false) {
        body.to_string()
    } else {
        format!("# {title}\n\n{body}")
    };
    Ok(out)
}

fn render_skill_md(
    id: &str,
    _title: &str,
    description: &str,
    category: &str,
    tags: &[String],
    vector_ids: &[String],
    version: &str,
    updated_at: &str,
    body: &str,
) -> String {
    format!(
        "---\nname: {name}\ndescription: {description}\ncategory: {category}\ntags: {tags}\nvector_ids: {vectors}\nversion: {version}\nupdated_at: {updated_at}\n---\n\n{body}\n",
        name = id,
        description = yaml_quote(description),
        category = yaml_quote(category),
        tags = yaml_list(tags),
        vectors = yaml_list(vector_ids),
        version = yaml_quote(version),
        updated_at = updated_at,
        body = body,
    )
}

fn write_md(dir: &Path, text: &str) -> Result<()> {
    let tmp = dir.join(format!(".SKILL.md.tmp-{}", std::process::id()));
    std::fs::write(&tmp, text).with_context(|| format!("write {}", tmp.display()))?;
    std::fs::rename(&tmp, dir.join("SKILL.md"))
        .with_context(|| format!("replace SKILL.md in {}", dir.display()))?;
    Ok(())
}

fn bump_version(old: &str) -> String {
    let parts: Vec<&str> = old.split('.').collect();
    if let Ok(last) = parts.last().unwrap_or(&"0").parse::<u64>() {
        let mut next: Vec<String> = parts[..parts.len().saturating_sub(1)]
            .iter()
            .map(|s| s.to_string())
            .collect();
        next.push((last + 1).to_string());
        return next.join(".");
    }
    "1".to_string()
}

/// Create an agent-authored skill. `created_by` is recorded in the marker file.
pub fn create_skill(state: &AppState, input: SkillInput, created_by: &str) -> Result<SkillInfo> {
    let title_raw = clean_opt(input.title.as_deref())
        .or_else(|| clean_opt(input.name.as_deref()))
        .or_else(|| clean_opt(input.id.as_deref()))
        .ok_or_else(|| anyhow!("title (or name) is required"))?;
    let title = char_limit(&title_raw, 200, "title")?;
    let description = clean_opt(input.description.as_deref())
        .ok_or_else(|| anyhow!("description is required (one or two sentences: when to use this skill)"))?;
    let description = char_limit(&description, 2000, "description")?;
    let body = input
        .body
        .as_deref()
        .ok_or_else(|| anyhow!("body is required (the Markdown playbook text)"))?;
    let category = clean_opt(input.category.as_deref())
        .unwrap_or_else(|| "agent".to_string());
    let category = char_limit(&category, 80, "category")?;
    let id = match clean_opt(input.id.as_deref()) {
        Some(raw) => validate_skill_id(&raw)?,
        None => {
            let slug = slugify(&title);
            if slug.len() < 2 {
                bail!("could not derive a skill id from the title; pass an explicit `id` (slug)");
            }
            slug
        }
    };
    let dir = skill_dir(state, &id);
    if dir.join("SKILL.md").is_file() {
        bail!("skill '{id}' already exists; use skill_update to change it");
    }
    let tags = validate_list(input.tags.as_deref().unwrap_or(&[]), "tags", 30, 60)?;
    let vector_ids = validate_list(
        input.vector_ids.as_deref().unwrap_or(&[]),
        "vector_ids",
        20,
        120,
    )?;
    // Validate referenced vectors exist (built-in or custom) so the linkage is meaningful.
    for v in &vector_ids {
        if crate::custom_vectors::find_def(state, v).is_none()
            && crate::vectors::find(v).is_none()
        {
            bail!("vector_ids references unknown vector '{v}' (see vectors_list)");
        }
    }
    let version = clean_opt(input.version.as_deref()).unwrap_or_else(|| "1".to_string());
    let version = char_limit(&version, 32, "version")?;
    let body = normalize_body(body, &title)?;
    let now = crate::model::now_iso();
    std::fs::create_dir_all(&dir).with_context(|| format!("create skill dir {}", dir.display()))?;
    let marker = json!({
        "agent_created": true,
        "created_by": created_by,
        "created_at": now,
    });
    std::fs::write(marker_path(&dir), serde_json::to_string_pretty(&marker).unwrap_or_default())
        .with_context(|| format!("write marker in {}", dir.display()))?;
    let md = render_skill_md(
        &id,
        &title,
        &description,
        &category,
        &tags,
        &vector_ids,
        &version,
        &now,
        &body,
    );
    write_md(&dir, &md)?;
    skills::get_skill(state, &id).ok_or_else(|| anyhow!("skill '{id}' was written but failed to parse"))
}

/// Update an agent-authored skill (subset of fields). Bundled skills are read-only.
pub fn update_skill(state: &AppState, id: &str, input: SkillInput) -> Result<SkillInfo> {
    let id = validate_skill_id(id)?;
    let dir = require_agent_created(state, &id)?;
    let existing = skills::get_skill(state, &id)
        .ok_or_else(|| anyhow!("skill '{id}' could not be parsed; fix or delete it"))?;
    let title = match clean_opt(input.title.as_deref()).or_else(|| clean_opt(input.name.as_deref())) {
        Some(t) => char_limit(&t, 200, "title")?,
        None => existing.title.clone(),
    };
    let description = match clean_opt(input.description.as_deref()) {
        Some(d) => char_limit(&d, 2000, "description")?,
        None => existing.description.clone(),
    };
    let category = match clean_opt(input.category.as_deref()) {
        Some(c) => char_limit(&c, 80, "category")?,
        None => existing.category.clone(),
    };
    let tags = match input.tags.as_deref() {
        Some(t) => validate_list(t, "tags", 30, 60)?,
        None => existing.tags.clone(),
    };
    let vector_ids = match input.vector_ids.as_deref() {
        Some(v) => validate_list(v, "vector_ids", 20, 120)?,
        None => existing.vector_ids.clone(),
    };
    for v in &vector_ids {
        if crate::custom_vectors::find_def(state, v).is_none()
            && crate::vectors::find(v).is_none()
        {
            bail!("vector_ids references unknown vector '{v}' (see vectors_list)");
        }
    }
    // Preserve the body unless one was provided. `existing.body` came from the loaded
    // SKILL.md and does not include the frontmatter; normalize may prepend the title H1.
    let raw_body = match input.body.as_deref() {
        Some(b) => b.to_string(),
        None => {
            let body = existing.body.clone();
            if body.trim().is_empty() {
                bail!("body is required (the existing skill has no body)");
            }
            body
        }
    };
    let body = normalize_body(&raw_body, &title)?;
    let version = match clean_opt(input.version.as_deref()) {
        Some(v) => char_limit(&v, 32, "version")?,
        None => bump_version(&existing.version),
    };
    let now = crate::model::now_iso();
    let md = render_skill_md(
        &id,
        &title,
        &description,
        &category,
        &tags,
        &vector_ids,
        &version,
        &now,
        &body,
    );
    write_md(&dir, &md)?;
    skills::get_skill(state, &id).ok_or_else(|| anyhow!("skill '{id}' was written but failed to parse"))
}

/// Delete an agent-authored skill (directory + resources). Bundled skills are protected.
pub fn delete_skill(state: &AppState, id: &str) -> Result<Value> {
    let id = validate_skill_id(id)?;
    let dir = require_agent_created(state, &id)?;
    std::fs::remove_dir_all(&dir)
        .with_context(|| format!("remove skill dir {}", dir.display()))?;
    Ok(json!({
        "deleted": true,
        "skill_id": id,
        "note": "agent-authored skill and its resources were removed; bundled skills were not touched",
    }))
}

fn validate_skill_resource_path(raw: &str) -> Result<String> {
    let p = raw.trim().replace('\\', "/");
    let p = p.trim_start_matches('/');
    if p.is_empty() {
        bail!("resource path is required (e.g. \"resources/vector-template.py\")");
    }
    let comps: Vec<&str> = p.split('/').collect();
    for c in &comps {
        if c.is_empty() || *c == "." || *c == ".." {
            bail!("invalid resource path '{raw}' (must be a relative path inside the skill directory)");
        }
        if c.starts_with('.') {
            bail!("resource path '{raw}' may not contain hidden/dot files");
        }
    }
    if p == "SKILL.md" {
        bail!("use skill_update to change SKILL.md, not skill_resource_write");
    }
    if p.chars().count() > 200 {
        bail!("resource path is too long (max 200 chars)");
    }
    Ok(p.to_string())
}

/// Write (or replace) a resource file inside an agent-authored skill directory.
pub fn write_skill_resource(state: &AppState, id: &str, path: &str, bytes: &[u8]) -> Result<Value> {
    let id = validate_skill_id(id)?;
    let dir = require_agent_created(state, &id)?;
    let rel = validate_skill_resource_path(path)?;
    if bytes.len() > MAX_SKILL_RESOURCE_BYTES {
        bail!(
            "resource '{rel}' is too large ({} bytes; max {MAX_SKILL_RESOURCE_BYTES})",
            bytes.len()
        );
    }
    let existing = skills::collect_skill_resources(&state.config.skills_dir, &id);
    let same = existing.iter().find(|r| r.path == rel);
    if existing.len() >= MAX_SKILL_RESOURCE_FILES && same.is_none() {
        bail!("too many skill resources (max {MAX_SKILL_RESOURCE_FILES})");
    }
    let others: usize = existing
        .iter()
        .filter(|r| r.path != rel)
        .map(|r| r.size as usize)
        .sum();
    if others + bytes.len() > MAX_SKILL_RESOURCE_TOTAL {
        bail!(
            "skill resources would exceed the total limit ({MAX_SKILL_RESOURCE_TOTAL} bytes across all files)"
        );
    }
    let target = dir.join(&rel);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create resource dir {}", parent.display()))?;
    }
    // Keep writes inside the skill directory even if something odd was created on disk.
    let root = std::fs::canonicalize(&dir).map_err(|e| anyhow!("skill dir: {e}"))?;
    let parent_canon = std::fs::canonicalize(target.parent().unwrap_or(&dir))
        .map_err(|e| anyhow!("resource dir: {e}"))?;
    if !parent_canon.starts_with(&root) {
        bail!("resource path escapes the skill directory");
    }
    std::fs::write(&target, bytes)
        .with_context(|| format!("write skill resource {}", target.display()))?;
    let info = skills::get_skill(state, &id)
        .ok_or_else(|| anyhow!("skill '{id}' could not be parsed after writing the resource"))?;
    Ok(json!({
        "skill_id": id,
        "path": rel,
        "size": bytes.len(),
        "sha256": crate::sandbox::sha256_hex(bytes),
        "resources": info.resources,
        "note": "resource mounted under /skills in the sandbox; read it with skill_resource(skill_id, path)",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_state(tag: &str) -> (std::sync::Arc<AppState>, PathBuf) {
        let n = TMP_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "lp-skill-admin-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("skills")).unwrap();
        // A bundled skill (no marker) must stay read-only.
        let bundled = dir.join("skills").join("bundled-skill");
        std::fs::create_dir_all(&bundled).unwrap();
        std::fs::write(
            bundled.join("SKILL.md"),
            "---\nname: bundled-skill\ndescription: bundled\ncategory: test\ntags: []\nvector_ids: []\nversion: \"1\"\n---\n\n# Bundled\n\nBundled body.\n",
        )
        .unwrap();
        let mut cfg = Config::from_env();
        cfg.data_dir = dir.clone();
        cfg.assets_dir = dir.join("assets");
        cfg.skills_dir = dir.join("skills");
        cfg.crate_cache_dir = dir.join("crate-cache");
        cfg.freenet_binary = dir.join("no-freenet").to_string_lossy().to_string();
        (AppState::new(cfg).unwrap(), dir)
    }

    fn input(title: &str, body: &str) -> SkillInput {
        SkillInput {
            title: Some(title.into()),
            description: Some("Use when testing the freehole target".into()),
            body: Some(body.into()),
            category: Some("agent".into()),
            tags: Some(vec!["freehole".into(), "provisioning".into()]),
            ..Default::default()
        }
    }

    #[test]
    fn skill_id_validation_and_slug() {
        assert_eq!(validate_skill_id("freehole-playbook").unwrap(), "freehole-playbook");
        assert_eq!(validate_skill_id(" Freehole_Playbook ").unwrap(), "freehole_playbook");
        assert!(validate_skill_id("bad/id").is_err());
        assert!(validate_skill_id("..").is_err());
        assert!(validate_skill_id("a").is_err());
        assert_eq!(slugify("Freehole Channel Replay!"), "freehole-channel-replay");
    }

    #[test]
    fn create_update_delete_lifecycle_and_bundled_readonly() {
        let (state, dir) = temp_state("lifecycle");
        let sk = create_skill(&state, input("Freehole Playbook", "## Steps\n\n1. Clone.\n"), "agent:test").unwrap();
        assert_eq!(sk.id, "freehole-playbook");
        assert_eq!(sk.title, "Freehole Playbook");
        assert_eq!(sk.category, "agent");
        assert_eq!(sk.tags, vec!["freehole", "provisioning"]);
        assert_eq!(sk.version, "1");
        assert!(sk.body.contains("## Steps"));
        assert!(is_agent_created(&state.config.skills_dir, "freehole-playbook"));
        assert!(skills::get_skill(&state, "freehole-playbook").is_some());
        // Duplicate id rejected.
        assert!(create_skill(&state, input("Freehole Playbook", "x"), "agent:test").is_err());

        // Update: subset merge, version bump, body replaced.
        let upd = SkillInput {
            body: Some("## Steps\n\n1. Updated.\n".into()),
            tags: Some(vec!["updated".into()]),
            ..Default::default()
        };
        let u = update_skill(&state, "freehole-playbook", upd).unwrap();
        assert!(u.body.contains("Updated"));
        assert_eq!(u.tags, vec!["updated"]);
        assert_eq!(u.version, "2");
        assert_eq!(u.title, "Freehole Playbook");

        // Resource write + read via skills.
        let r = write_skill_resource(&state, "freehole-playbook", "resources/template.py", b"print(1)\n").unwrap();
        assert_eq!(r["path"], "resources/template.py");
        let read = skills::read_skill_resource(&state, "freehole-playbook", "resources/template.py").unwrap();
        assert_eq!(read["content"], "print(1)\n");
        assert!(write_skill_resource(&state, "freehole-playbook", "../escape.txt", b"x").is_err());
        assert!(write_skill_resource(&state, "freehole-playbook", ".hidden", b"x").is_err());
        assert!(write_skill_resource(&state, "freehole-playbook", "SKILL.md", b"x").is_err());

        // Bundled skill is read-only.
        assert!(update_skill(&state, "bundled-skill", input("X", "y")).is_err());
        assert!(write_skill_resource(&state, "bundled-skill", "resources/a.txt", b"x").is_err());
        assert!(delete_skill(&state, "bundled-skill").is_err());
        // Unknown skill.
        assert!(delete_skill(&state, "nope-skill").is_err());

        // Delete removes the directory.
        let d = delete_skill(&state, "freehole-playbook").unwrap();
        assert_eq!(d["deleted"], true);
        assert!(skills::get_skill(&state, "freehole-playbook").is_none());
        assert!(!skill_dir(&state, "freehole-playbook").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_validates_fields_and_vector_links() {
        let (state, dir) = temp_state("validate");
        let mut bad = input("Playbook", "");
        bad.body = Some("  ".into());
        assert!(create_skill(&state, bad, "a").is_err());
        let mut bad_desc = input("Playbook", "body");
        bad_desc.description = None;
        assert!(create_skill(&state, bad_desc, "a").is_err());
        let mut bad_vec = input("Playbook", "body");
        bad_vec.vector_ids = Some(vec!["no.such.vector".into()]);
        assert!(create_skill(&state, bad_vec, "a").is_err());
        let mut good = input("Playbook", "body");
        good.vector_ids = Some(vec!["calliope.thread-cap-eviction".into()]);
        assert!(create_skill(&state, good, "a").is_ok());
        // Custom id + explicit version.
        let mut explicit = input("Other", "body");
        explicit.id = Some("custom-skill-id".into());
        explicit.version = Some("0.1".into());
        let sk = create_skill(&state, explicit, "a").unwrap();
        assert_eq!(sk.id, "custom-skill-id");
        assert_eq!(sk.version, "0.1");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
