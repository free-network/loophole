//! Latest Freenet source checkout exposed read-only at `/freenet-src` in agent
//! tool sandboxes, and reported by the `get_freenet_source_path` tool.
//!
//! The reference tree is fetched/updated by `scripts/fetch-freenet-source.sh`
//! (default `data/freenet-source`, gitignored) or taken from a sibling
//! `../freenet-core` checkout when present. It is mounted read-only so agents
//! can read/grep/git-inspect the source of the Freenet node they drive, without
//! letting them modify it or see host paths.

use crate::config::Config;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Mount point inside every agent tool sandbox.
pub const SANDBOX_MOUNT: &str = "/freenet-src";
/// Environment variable set in tool sandboxes to the same mount point.
pub const SANDBOX_ENV: &str = "FREENET_SRC";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FreenetSourceInfo {
    /// Host path of the reference checkout (diagnostics; not visible in the sandbox).
    pub host_path: String,
    /// Path inside the agent sandbox.
    pub path: String,
    /// Environment variable that points at `path` in the sandbox.
    pub env: String,
    pub commit: Option<String>,
    pub commit_date: Option<String>,
    pub subject: Option<String>,
    pub branch: Option<String>,
    /// Version from `crates/core/Cargo.toml` in the checkout.
    pub version: Option<String>,
    /// Working tree has uncommitted changes (should be false for the fetched snapshot).
    pub dirty: bool,
    /// Version reported by the configured `freenet` binary.
    pub installed_version: Option<String>,
    /// Commit embedded in the configured `freenet` binary (`Freenet version: x (sha)`).
    pub installed_commit: Option<String>,
    /// Whether the installed binary's version matches the checked-out source version.
    pub version_matches_installed: bool,
    pub note: String,
}

/// A candidate directory looks like a Freenet source checkout.
pub fn is_freenet_source(dir: &Path) -> bool {
    dir.is_dir()
        && dir.join("Cargo.toml").is_file()
        && dir.join("crates/core/Cargo.toml").is_file()
        && dir.join("crates/fdev/Cargo.toml").is_file()
}

/// Resolve the reference source directory: configured path first, then a
/// sibling `../freenet-core` checkout next to the workbench repo.
pub fn source_dir(cfg: &Config) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = vec![cfg.freenet_src_dir.clone()];
    if let Some(parent) = crate::config::manifest_dir().parent() {
        candidates.push(parent.join("freenet-core"));
    }
    candidates.into_iter().find(|d| is_freenet_source(d))
}

/// Parse `version = "x"` from `crates/core/Cargo.toml`.
pub fn source_version(dir: &Path) -> Option<String> {
    let text = std::fs::read_to_string(dir.join("crates/core/Cargo.toml")).ok()?;
    parse_cargo_version(&text)
}

pub(crate) fn parse_cargo_version(text: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("version") {
            let rest = rest.trim_start();
            if let Some(rest) = rest.strip_prefix('=') {
                let v = rest.trim().trim_matches('"').trim();
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Parse `freenet --version` output like:
/// `Freenet version: 1.0.0 (7907b3fce619)` / `Build timestamp: ...`.
pub(crate) fn parse_freenet_version(out: &str) -> (Option<String>, Option<String>) {
    let mut version = None;
    let mut commit = None;
    for line in out.lines() {
        if let Some(rest) = line.trim().strip_prefix("Freenet version:") {
            let rest = rest.trim();
            let mut it = rest.splitn(2, char::is_whitespace);
            version = it.next().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            let tail = it.next().unwrap_or("").trim();
            let stripped = tail.trim_start_matches('(').trim_end_matches(')').trim();
            if !stripped.is_empty() {
                commit = Some(stripped.to_string());
            }
        }
    }
    (version, commit)
}

/// Run the configured `freenet` binary with `--version`.
pub fn installed_freenet(bin: &str) -> (Option<String>, Option<String>) {
    let out = Command::new(bin).arg("--version").output();
    match out {
        Ok(o) => {
            let text = format!(
                "{}\n{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            parse_freenet_version(&text)
        }
        Err(_) => (None, None),
    }
}

/// Inspect the reference source checkout (and the installed binary) and return
/// the same structured information the `get_freenet_source_path` tool reports.
pub fn resolve(cfg: &Config) -> Option<FreenetSourceInfo> {
    let dir = source_dir(cfg)?;
    let commit = git(&dir, &["rev-parse", "HEAD"]);
    let commit_date = git(&dir, &["log", "-1", "--format=%cI"]);
    let subject = git(&dir, &["log", "-1", "--format=%s"]);
    let branch = git(&dir, &["rev-parse", "--abbrev-ref", "HEAD"]);
    let dirty = git(&dir, &["status", "--porcelain"]).is_some();
    let version = source_version(&dir);
    let (installed_version, installed_commit) = installed_freenet(&cfg.freenet_binary);
    let version_matches_installed = matches!(
        (&version, &installed_version),
        (Some(a), Some(b)) if a == b
    );
    let note = if dirty {
        "Reference checkout has local modifications; prefer read-only inspection. \
         The sandbox mount is read-only; use cat/rg/git log/git show."
    } else {
        "Read-only reference checkout mounted at /freenet-src (FREENET_SRC). \
         The sandbox mount is read-only: inspect with cat/rg/git log/git show; do not try to modify it. \
         The running freenet binary may be a different commit (see installed_commit)."
    };
    Some(FreenetSourceInfo {
        host_path: dir.display().to_string(),
        path: SANDBOX_MOUNT.to_string(),
        env: SANDBOX_ENV.to_string(),
        commit,
        commit_date,
        subject,
        branch,
        version,
        dirty,
        installed_version,
        installed_commit,
        version_matches_installed,
        note: note.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cargo_version_and_freenet_version() {
        assert_eq!(parse_cargo_version("name = \"freenet-core\"\nversion = \"1.0.0\"\n"), Some("1.0.0".into()));
        assert_eq!(parse_cargo_version("version = \"0.2.174\"\n"), Some("0.2.174".into()));
        assert_eq!(parse_cargo_version("name = \"x\"\n"), None);
        let (v, c) = parse_freenet_version(
            "Freenet version: 1.0.0 (7907b3fce619)\nBuild timestamp: 2026-12-25T15:21:59Z\n",
        );
        assert_eq!(v.as_deref(), Some("1.0.0"));
        assert_eq!(c.as_deref(), Some("7907b3fce619"));
        assert_eq!(parse_freenet_version("garbage"), (None, None));
    }

    #[test]
    fn reads_version_from_a_fake_source_tree() {
        let dir = std::env::temp_dir().join(format!("loophole-src-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("crates/core")).unwrap();
        std::fs::create_dir_all(dir.join("crates/fdev")).unwrap();
        std::fs::write(dir.join("crates/fdev/Cargo.toml"), "name = \"fdev\"\n").unwrap();
        std::fs::write(dir.join("Cargo.toml"), "[workspace]\n").unwrap();
        std::fs::write(
            dir.join("crates/core/Cargo.toml"),
            "name = \"freenet-core\"\nversion = \"9.8.7\"\n",
        )
        .unwrap();
        assert!(is_freenet_source(&dir));
        assert_eq!(source_version(&dir).as_deref(), Some("9.8.7"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
