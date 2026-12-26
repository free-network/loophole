//! crates.io source fetch for the workbench agent tools.
//!
//! `fetch_crate_source` resolves a crate version through the crates.io API (a
//! `User-Agent` is required), verifies the sha256 checksum reported by the API,
//! downloads `https://static.crates.io/crates/<name>/<name>-<version>.crate`,
//! safely extracts the archive into `<crate_cache_dir>/<name>-<version>/` and
//! records `SOURCE.json`. The cache directory is mounted read-only at
//! `/crate-src` in every tool sandbox, so the model only ever sees sandbox paths
//! (`/crate-src/<name>-<version>`), never host paths.
//!
//! Safety properties:
//! * crate names and versions are strictly validated (no path separators);
//! * the archive is authenticated by the crates.io checksum before extraction;
//! * downloads are capped at [`MAX_CRATE_DOWNLOAD_BYTES`] (~64 MiB);
//! * extraction rejects absolute paths, `..` components, symlinks/hardlinks,
//!   device/fifo entries, entries outside the expected `<name>-<version>/` root,
//!   and oversized archives/files (per-file and total caps);
//! * cache publication is atomic (extract to a temp dir, write `SOURCE.json`,
//!   then rename), so a partial fetch never looks like a cache hit.

use crate::model::now_iso;
use crate::state::AppState;
use anyhow::{anyhow, bail, Context, Result};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Sandbox mount point of the shared crate cache (read-only).
pub const SANDBOX_MOUNT: &str = "/crate-src";
/// Sandbox env var pointing at the crate cache.
pub const SANDBOX_ENV: &str = "CRATE_SRC";
/// User-Agent required by crates.io API policy.
pub const USER_AGENT: &str = "freenet-loophole/0.1 (+https://github.com/free-network/loophole)";
/// Public crates.io API base (overridable for tests through [`CrateEndpoints`]).
pub const CRATES_API_BASE: &str = "https://crates.io";
/// Public crate download base (overridable for tests through [`CrateEndpoints`]).
pub const CRATES_DOWNLOAD_BASE: &str = "https://static.crates.io";
/// Maximum `.crate` download size (64 MiB).
pub const MAX_CRATE_DOWNLOAD_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum size of one extracted file (32 MiB).
pub const MAX_EXTRACTED_FILE_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum total extracted bytes (256 MiB).
pub const MAX_EXTRACTED_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum number of archive entries (20k).
pub const MAX_EXTRACTED_ENTRIES: usize = 20_000;
/// Metadata file written next to the extracted crate sources.
pub const SOURCE_JSON: &str = "SOURCE.json";

/// Endpoint bases for the crates.io API and static downloads (tests point these
/// at a local mock server).
#[derive(Debug, Clone)]
pub struct CrateEndpoints {
    pub api_base: String,
    pub dl_base: String,
}

impl Default for CrateEndpoints {
    fn default() -> Self {
        Self {
            api_base: CRATES_API_BASE.to_string(),
            dl_base: CRATES_DOWNLOAD_BASE.to_string(),
        }
    }
}

/// Tool-facing result of [`fetch_crate_source`]. Never contains host paths.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrateSourceInfo {
    pub name: String,
    pub version: String,
    /// Sandbox path, e.g. `/crate-src/serde-1.0.0`.
    pub path: String,
    /// True when served from the existing cache without network access.
    pub cached: bool,
    pub sha256: String,
    /// Download URL of the `.crate` archive.
    pub source_url: String,
    pub fetched_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcs_commit: Option<String>,
}

impl CrateSourceInfo {
    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or_else(|_| json!({}))
    }
}

/// `SOURCE.json` record stored inside each cached crate directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrateSourceRecord {
    pub name: String,
    pub version: String,
    pub sha256: String,
    pub url: String,
    #[serde(default)]
    pub repository: Option<String>,
    #[serde(default)]
    pub vcs_commit: Option<String>,
    pub fetched_at: String,
}

/// Statistics from [`extract_crate_archive`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtractStats {
    pub files: usize,
    pub dirs: usize,
    pub bytes: u64,
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

/// Validate a crates.io package name. Rejects empty names, path separators,
/// traversal, whitespace and anything outside `[A-Za-z0-9_-]` (1-64 chars).
pub fn validate_crate_name(name: &str) -> Result<String> {
    let n = name.trim();
    let invalid = || {
        anyhow!(
            "invalid crate name '{}' (expected 1-64 chars of [A-Za-z0-9_-], e.g. 'serde')",
            name.trim()
        )
    };
    if n.is_empty() || n.len() > 64 {
        return Err(invalid());
    }
    if !n.chars().next().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false) {
        return Err(invalid());
    }
    if !n
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(invalid());
    }
    Ok(n.to_string())
}

/// Normalize an optional version argument. Accepts an exact version or an
/// `=x.y.z` requirement; ranges/wildcards are rejected (the API-resolved
/// checksum is only trustworthy for one exact version).
pub fn normalize_version_arg(raw: Option<&str>) -> Result<Option<String>> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let v = raw.strip_prefix('=').unwrap_or(raw).trim();
    let valid = !v.is_empty()
        && v.len() <= 64
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_'))
        && v.chars().any(|c| c.is_ascii_digit());
    if !valid {
        bail!(
            "invalid crate version '{raw}' (pass an exact version like 0.8.5 or =0.8.5; ranges are not supported)"
        );
    }
    Ok(Some(v.to_string()))
}

/// Validate an API-provided checksum (64 lowercase/uppercase hex chars).
fn validate_checksum_hex(raw: &str) -> Result<String> {
    let c = raw.trim();
    if c.len() != 64 || !c.chars().all(|ch| ch.is_ascii_hexdigit()) {
        bail!("crates.io returned an invalid sha256 checksum ({c:?})");
    }
    Ok(c.to_ascii_lowercase())
}

/// Hex sha256 of bytes (lowercase).
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Verify downloaded bytes against the API checksum.
pub fn verify_checksum(bytes: &[u8], expected_hex: &str, label: &str) -> Result<String> {
    let expected = validate_checksum_hex(expected_hex)?;
    let actual = sha256_hex(bytes);
    if actual != expected {
        bail!(
            "checksum mismatch for {label}: crates.io reports {expected}, downloaded archive hashes to {actual}"
        );
    }
    Ok(actual)
}

/// Sandbox path for a cached crate.
pub fn sandbox_path(name: &str, version: &str) -> String {
    format!("{SANDBOX_MOUNT}/{name}-{version}")
}

fn crate_dir_name(name: &str, version: &str) -> String {
    format!("{name}-{version}")
}

// ---------------------------------------------------------------------------
// Safe archive extraction
// ---------------------------------------------------------------------------

/// Normalize one archive entry path: reject absolute paths, `..` components and
/// entries outside the expected `<name>-<version>/` root. Returns the path
/// relative to the extraction root (None for the crate root directory entry).
fn normalize_entry_path(raw: &Path, expected_root: &str) -> Result<Option<PathBuf>> {
    let mut parts: Vec<String> = Vec::new();
    for comp in raw.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(os) => {
                let s = os
                    .to_str()
                    .ok_or_else(|| anyhow!("archive entry '{}' is not valid UTF-8", raw.display()))?;
                if s.is_empty() {
                    continue;
                }
                parts.push(s.to_string());
            }
            Component::ParentDir => {
                bail!(
                    "unsafe crate archive entry '{}': '..' components are not allowed",
                    raw.display()
                )
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!(
                    "unsafe crate archive entry '{}': absolute paths are not allowed",
                    raw.display()
                )
            }
        }
    }
    let Some((first, rest)) = parts.split_first() else {
        bail!("unsafe crate archive entry '{}': empty path", raw.display());
    };
    if first != expected_root {
        bail!(
            "unsafe crate archive entry '{}': expected every entry under '{expected_root}/'",
            raw.display()
        );
    }
    if rest.is_empty() {
        return Ok(None);
    }
    // All remaining components are `Normal` (no `..`, no root), so joining them
    // below stays strictly inside the extraction root.
    let mut rel = PathBuf::new();
    for p in rest {
        rel.push(p);
    }
    Ok(Some(rel))
}

/// Extract a gzipped `.crate` archive into `dest` safely.
///
/// Only regular files and directories under `<name>-<version>/` are accepted;
/// links, devices, absolute paths and `..` traversal are rejected. `dest` is
/// expected to be a fresh directory (the caller creates it); on error the caller
/// removes it. Returns the number of extracted files.
pub fn extract_crate_archive(
    archive: &[u8],
    name: &str,
    version: &str,
    dest: &Path,
) -> Result<ExtractStats> {
    let expected_root = crate_dir_name(name, version);
    let decoder = GzDecoder::new(archive);
    let mut tar = tar::Archive::new(decoder);
    let entries = tar
        .entries()
        .context("read crate tar.gz archive (not a valid gzip/tar archive)")?;
    let mut stats = ExtractStats::default();
    let mut seen = 0usize;
    for entry in entries {
        let mut entry = entry.context("read crate archive entry")?;
        seen += 1;
        if seen > MAX_EXTRACTED_ENTRIES {
            bail!("crate archive has too many entries (limit {MAX_EXTRACTED_ENTRIES})");
        }
        let raw_path = entry
            .path()
            .context("read archive entry path")?
            .into_owned();
        let Some(rel) = normalize_entry_path(&raw_path, &expected_root)? else {
            // Directory entry for the crate root itself.
            continue;
        };
        let kind = entry.header().entry_type();
        let full = dest.join(&rel);
        if kind == tar::EntryType::Directory {
            std::fs::create_dir_all(&full)
                .with_context(|| format!("create directory for archive entry '{}'", rel.display()))?;
            stats.dirs += 1;
            continue;
        }
        if kind != tar::EntryType::Regular {
            bail!(
                "unsafe crate archive entry '{}': {:?} entries are not allowed (only regular files and directories)",
                raw_path.display(),
                kind
            );
        }
        let declared = entry.size();
        if declared > MAX_EXTRACTED_FILE_BYTES {
            bail!(
                "crate archive entry '{}' is too large ({declared} bytes; per-file limit {MAX_EXTRACTED_FILE_BYTES})",
                raw_path.display()
            );
        }
        if stats.bytes.saturating_add(declared) > MAX_EXTRACTED_TOTAL_BYTES {
            bail!(
                "crate archive is too large (total extracted bytes exceed {MAX_EXTRACTED_TOTAL_BYTES})"
            );
        }
        let mut buf: Vec<u8> = Vec::new();
        let mut limited = (&mut entry).take(MAX_EXTRACTED_FILE_BYTES + 1);
        limited
            .read_to_end(&mut buf)
            .with_context(|| format!("read archive entry '{}'", raw_path.display()))?;
        if buf.len() as u64 != declared {
            bail!(
                "crate archive entry '{}' is truncated or oversized (header says {declared} bytes, read {})",
                raw_path.display(),
                buf.len()
            );
        }
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("create parent directory for archive entry '{}'", rel.display())
            })?;
        }
        std::fs::write(&full, &buf)
            .with_context(|| format!("write extracted crate file '{}'", rel.display()))?;
        stats.files += 1;
        stats.bytes += buf.len() as u64;
    }
    if stats.files == 0 {
        bail!("crate archive '{expected_root}' contained no files");
    }
    if !dest.join("Cargo.toml").is_file() {
        bail!("crate archive '{expected_root}' does not contain Cargo.toml; refusing to cache it");
    }
    Ok(stats)
}

// ---------------------------------------------------------------------------
// HTTP (crates.io API + download)
// ---------------------------------------------------------------------------

fn build_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(180))
        .build()
        .context("build crates.io HTTP client")
}

#[derive(Debug, Clone, Deserialize)]
struct CrateApiResponse {
    #[serde(rename = "crate")]
    krate: CrateApiCrate,
    #[serde(default)]
    versions: Vec<CrateApiVersion>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct CrateApiCrate {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    max_stable_version: Option<String>,
    #[serde(default)]
    newest_version: Option<String>,
    #[serde(default)]
    max_version: Option<String>,
    #[serde(default)]
    repository: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct CrateApiVersion {
    num: String,
    #[serde(default)]
    yanked: bool,
    checksum: String,
}

/// Resolve the exact version + API checksum for a crate metadata payload.
fn resolve_version_and_checksum(
    meta: &CrateApiResponse,
    requested: Option<&str>,
) -> Result<(String, String)> {
    let known: Vec<&CrateApiVersion> = meta.versions.iter().collect();
    if known.is_empty() {
        bail!("crates.io API returned no versions for this crate");
    }
    let chosen: &CrateApiVersion = match requested {
        Some(v) => known
            .iter()
            .copied()
            .find(|e| e.num == v)
            .ok_or_else(|| {
                let avail: Vec<&str> = known
                    .iter()
                    .rev()
                    .take(8)
                    .map(|e| e.num.as_str())
                    .collect();
                anyhow!(
                    "crate version '{v}' was not found on crates.io (recent versions: {})",
                    avail.join(", ")
                )
            })?,
        None => {
            let latest = meta
                .krate
                .max_stable_version
                .clone()
                .or_else(|| meta.krate.newest_version.clone())
                .or_else(|| meta.krate.max_version.clone())
                .ok_or_else(|| anyhow!("crates.io API did not report a latest version"))?;
            known
                .iter()
                .copied()
                .find(|e| e.num == latest)
                .or_else(|| known.iter().copied().find(|e| !e.yanked))
                .ok_or_else(|| anyhow!("could not resolve a publishable version from crates.io"))?
        }
    };
    if chosen.yanked && requested.is_none() {
        bail!(
            "resolved version {} is yanked; pass an exact version to fetch it explicitly",
            chosen.num
        );
    }
    let checksum = validate_checksum_hex(&chosen.checksum)?;
    Ok((chosen.num.clone(), checksum))
}

async fn fetch_crate_metadata(
    client: &reqwest::Client,
    api_base: &str,
    name: &str,
) -> Result<CrateApiResponse> {
    let url = format!(
        "{}/api/v1/crates/{}",
        api_base.trim_end_matches('/'),
        name
    );
    let resp = client
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .with_context(|| format!("request crates.io metadata for '{name}' ({url})"))?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        bail!("crate '{name}' was not found on crates.io");
    }
    if !status.is_success() {
        bail!("crates.io API request for '{name}' failed with HTTP {}", status.as_u16());
    }
    let text = resp
        .text()
        .await
        .with_context(|| format!("read crates.io metadata for '{name}'"))?;
    serde_json::from_str::<CrateApiResponse>(&text)
        .with_context(|| format!("parse crates.io metadata for '{name}'"))
}

async fn download_crate_bytes(
    client: &reqwest::Client,
    url: &str,
    expected_checksum: &str,
) -> Result<Vec<u8>> {
    let mut resp = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/octet-stream")
        .send()
        .await
        .with_context(|| format!("download crate archive {url}"))?;
    let status = resp.status();
    if !status.is_success() {
        bail!("crate download {url} failed with HTTP {}", status.as_u16());
    }
    if let Some(len) = resp.content_length() {
        if len > MAX_CRATE_DOWNLOAD_BYTES {
            bail!(
                "crate archive is too large ({len} bytes; download limit {MAX_CRATE_DOWNLOAD_BYTES} bytes)"
            );
        }
    }
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.context("read crate download stream")? {
        if bytes.len() as u64 + chunk.len() as u64 > MAX_CRATE_DOWNLOAD_BYTES {
            bail!(
                "crate archive exceeds the {MAX_CRATE_DOWNLOAD_BYTES}-byte download limit; refusing to cache it"
            );
        }
        bytes.extend_from_slice(&chunk);
    }
    verify_checksum(&bytes, expected_checksum, url)?;
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// Cache lookup / listing
// ---------------------------------------------------------------------------

fn is_cache_complete(dir: &Path) -> bool {
    dir.join(SOURCE_JSON).is_file() && dir.join("Cargo.toml").is_file()
}

fn read_source_record(dir: &Path) -> Option<CrateSourceRecord> {
    let text = std::fs::read_to_string(dir.join(SOURCE_JSON)).ok()?;
    serde_json::from_str::<CrateSourceRecord>(&text).ok()
}

fn cached_info(dir: &Path, name: &str, version: &str) -> Option<CrateSourceInfo> {
    if !is_cache_complete(dir) {
        return None;
    }
    let rec = read_source_record(dir)?;
    if !rec.name.eq_ignore_ascii_case(name) || rec.version != version {
        return None;
    }
    Some(CrateSourceInfo {
        name: rec.name.clone(),
        version: rec.version.clone(),
        path: sandbox_path(&rec.name, &rec.version),
        cached: true,
        sha256: rec.sha256,
        source_url: rec.url,
        fetched_at: rec.fetched_at,
        repository: rec.repository,
        vcs_commit: rec.vcs_commit,
    })
}

fn lookup_cached(cache_root: &Path, name: &str, version: &str) -> Option<CrateSourceInfo> {
    cached_info(&cache_root.join(crate_dir_name(name, version)), name, version)
}

fn publish_dir(tmp: &Path, final_dir: &Path, name: &str, version: &str) -> Result<()> {
    match std::fs::rename(tmp, final_dir) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            let _ = std::fs::remove_dir_all(tmp);
            if cached_info(final_dir, name, version).is_some() {
                // Another fetch won the race; use its published directory.
                return Ok(());
            }
            if final_dir.exists() {
                std::fs::remove_dir_all(final_dir).with_context(|| {
                    format!("replace stale crate cache dir {}", final_dir.display())
                })?;
                std::fs::rename(tmp, final_dir).map_err(|e| {
                    anyhow!(
                        "publish crate source cache (first attempt: {first_err}; retry: {e})"
                    )
                })?;
                return Ok(());
            }
            Err(anyhow!(
                "publish crate source cache {}: {first_err}",
                final_dir.display()
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Fetch a crate's source from crates.io into the shared cache and return its
/// sandbox path. Idempotent: an existing complete cache entry is returned
/// without network access (`cached: true`).
pub async fn fetch_crate_source(
    state: &Arc<AppState>,
    name: &str,
    version: Option<&str>,
) -> Result<CrateSourceInfo> {
    fetch_crate_source_in(
        &state.config.crate_cache_dir,
        name,
        version,
        &CrateEndpoints::default(),
    )
    .await
}

/// Implementation with injectable cache root and endpoints (unit tests).
async fn fetch_crate_source_in(
    cache_root: &Path,
    name: &str,
    version: Option<&str>,
    endpoints: &CrateEndpoints,
) -> Result<CrateSourceInfo> {
    let requested_name = validate_crate_name(name)?;
    let requested_version = normalize_version_arg(version)?;
    std::fs::create_dir_all(cache_root)
        .with_context(|| format!("create crate cache dir {}", cache_root.display()))?;

    // Fast path: exact version already cached (no network, no API call).
    if let Some(v) = &requested_version {
        if let Some(info) = lookup_cached(cache_root, &requested_name, v) {
            return Ok(info);
        }
    }

    let client = build_client()?;
    let meta = fetch_crate_metadata(&client, &endpoints.api_base, &requested_name).await?;
    let canonical = if !meta.krate.id.trim().is_empty() {
        meta.krate.id.trim()
    } else if !meta.krate.name.trim().is_empty() {
        meta.krate.name.trim()
    } else {
        requested_name.as_str()
    };
    let canonical = validate_crate_name(canonical)?;
    let (ver, checksum) = resolve_version_and_checksum(&meta, requested_version.as_deref())?;

    if let Some(info) = lookup_cached(cache_root, &canonical, &ver) {
        return Ok(info);
    }

    let url = format!(
        "{}/crates/{}/{}-{}.crate",
        endpoints.dl_base.trim_end_matches('/'),
        canonical,
        canonical,
        ver
    );
    let bytes = download_crate_bytes(&client, &url, &checksum).await?;
    let fetched_at = now_iso();
    let record = CrateSourceRecord {
        name: canonical.clone(),
        version: ver.clone(),
        sha256: checksum.clone(),
        url: url.clone(),
        repository: meta
            .krate
            .repository
            .clone()
            .filter(|r| !r.trim().is_empty()),
        vcs_commit: None,
        fetched_at: fetched_at.clone(),
    };

    let tmp = cache_root.join(format!(
        ".tmp-{}-{}-{}",
        canonical,
        ver,
        uuid::Uuid::new_v4().simple()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)
        .with_context(|| format!("create temp crate dir {}", tmp.display()))?;
    if let Err(e) = extract_crate_archive(&bytes, &canonical, &ver, &tmp) {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(e);
    }
    let record_json = serde_json::to_string_pretty(&record)?;
    if let Err(e) = std::fs::write(tmp.join(SOURCE_JSON), record_json) {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(anyhow!("write crate SOURCE.json: {e}"));
    }
    let final_dir = cache_root.join(crate_dir_name(&canonical, &ver));
    publish_dir(&tmp, &final_dir, &canonical, &ver)?;

    Ok(CrateSourceInfo {
        name: canonical,
        version: ver,
        path: sandbox_path(&record.name, &record.version),
        cached: false,
        sha256: checksum,
        source_url: url,
        fetched_at,
        repository: record.repository,
        vcs_commit: record.vcs_commit,
    })
}

/// List cached crate sources (sandbox paths only, never host paths).
pub fn crate_source_list(state: &AppState) -> Value {
    crate_source_list_in(&state.config.crate_cache_dir)
}

fn crate_source_list_in(cache_root: &Path) -> Value {
    let mut crates: Vec<Value> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(cache_root) {
        for entry in rd.filter_map(|e| e.ok()) {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let Some(rec) = read_source_record(&dir) else {
                continue;
            };
            if validate_crate_name(&rec.name).is_err() || normalize_version_arg(Some(&rec.version)).is_err() {
                continue;
            }
            if !is_cache_complete(&dir) {
                continue;
            }
            crates.push(json!({
                "name": rec.name,
                "version": rec.version,
                "path": sandbox_path(&rec.name, &rec.version),
                "sha256": rec.sha256,
                "source_url": rec.url,
                "fetched_at": rec.fetched_at,
                "repository": rec.repository,
                "vcs_commit": rec.vcs_commit,
            }));
        }
    }
    crates.sort_by(|a, b| {
        let ka = format!(
            "{}-{}",
            a["name"].as_str().unwrap_or(""),
            a["version"].as_str().unwrap_or("")
        );
        let kb = format!(
            "{}-{}",
            b["name"].as_str().unwrap_or(""),
            b["version"].as_str().unwrap_or("")
        );
        ka.cmp(&kb)
    });
    json!({
        "crates": crates,
        "count": crates.len(),
        "cache_dir": SANDBOX_MOUNT,
        "note": "Cached crate sources are mounted read-only at /crate-src inside sandbox_exec (env CRATE_SRC=/crate-src). Read them via the returned /crate-src/<name>-<version> path.",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
    use std::sync::Mutex as StdMutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = TMP_SEQ.fetch_add(1, AtomicOrdering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() % 1_000_000_000)
            .unwrap_or(0);
        let dir = PathBuf::from(format!("/tmp/lp-crates-{tag}-{}-{n}-{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    // ---- archive builders -------------------------------------------------

    struct TestEntry {
        /// Raw entry name written into the tar header (bypasses tar's path
        /// validation so traversal/absolute cases can be tested).
        path: String,
        kind: tar::EntryType,
        data: Vec<u8>,
        link: Option<String>,
    }

    fn file(path: &str, data: &[u8]) -> TestEntry {
        TestEntry {
            path: path.into(),
            kind: tar::EntryType::Regular,
            data: data.to_vec(),
            link: None,
        }
    }

    fn dir(path: &str) -> TestEntry {
        TestEntry {
            path: path.into(),
            kind: tar::EntryType::Directory,
            data: Vec::new(),
            link: None,
        }
    }

    fn link(path: &str, target: &str) -> TestEntry {
        TestEntry {
            path: path.into(),
            kind: tar::EntryType::Symlink,
            data: Vec::new(),
            link: Some(target.into()),
        }
    }

    fn tar_gz(entries: &[TestEntry]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut enc);
            for e in entries {
                let mut header = tar::Header::new_gnu();
                // Write the raw path bytes so traversal/absolute names survive.
                let name_bytes = e.path.as_bytes();
                assert!(name_bytes.len() <= 100, "test path too long");
                header.as_old_mut().name = [0u8; 100];
                header.as_old_mut().name[..name_bytes.len()].copy_from_slice(name_bytes);
                header.set_entry_type(e.kind);
                header.set_size(e.data.len() as u64);
                header.set_mode(if e.kind == tar::EntryType::Directory { 0o755 } else { 0o644 });
                header.set_mtime(0);
                if let Some(target) = &e.link {
                    let lb = target.as_bytes();
                    assert!(lb.len() <= 100);
                    header.as_old_mut().linkname = [0u8; 100];
                    header.as_old_mut().linkname[..lb.len()].copy_from_slice(lb);
                }
                header.set_cksum();
                builder.append(&header, &e.data[..]).unwrap();
            }
            builder.finish().unwrap();
        }
        enc.finish().unwrap()
    }

    fn good_entries(name: &str, version: &str) -> Vec<TestEntry> {
        let root = format!("{name}-{version}");
        vec![
            dir(&format!("{root}/")),
            file(
                &format!("{root}/Cargo.toml"),
                b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
            ),
            dir(&format!("{root}/src/")),
            file(&format!("{root}/src/lib.rs"), b"pub fn hello() -> u32 { 42 }\n"),
        ]
    }

    // ---- validation -------------------------------------------------------

    #[test]
    fn crate_names_and_versions_are_strictly_validated() {
        for ok in ["serde", "freenet-stdlib", "byteorder", "foo_bar", "a1"] {
            assert_eq!(validate_crate_name(ok).unwrap(), ok);
        }
        for bad in [
            "",
            " ",
            "../etc",
            "a/b",
            "a\\b",
            "serde/../../x",
            "-leading-dash",
            "_leading",
            "has space",
            "semi;colon",
            &"a".repeat(65),
        ] {
            assert!(validate_crate_name(bad).is_err(), "must reject crate name {bad:?}");
        }
        assert_eq!(normalize_version_arg(None).unwrap(), None);
        assert_eq!(normalize_version_arg(Some("  ")).unwrap(), None);
        assert_eq!(normalize_version_arg(Some("0.8.5")).unwrap().as_deref(), Some("0.8.5"));
        assert_eq!(normalize_version_arg(Some("=0.8.5")).unwrap().as_deref(), Some("0.8.5"));
        assert_eq!(
            normalize_version_arg(Some("1.0.0-rc.1+build.2")).unwrap().as_deref(),
            Some("1.0.0-rc.1+build.2")
        );
        for bad in ["*", "^0.8", "~0.8", ">=1", "0.8, <1", "../x", "1.0/../../x", ""] {
            if bad.is_empty() {
                continue;
            }
            assert!(normalize_version_arg(Some(bad)).is_err(), "must reject version {bad:?}");
        }
    }

    #[test]
    fn checksum_verification_accepts_matching_and_rejects_mismatch() {
        let data = b"crate-archive-bytes";
        let good = sha256_hex(data);
        assert_eq!(good.len(), 64);
        assert_eq!(verify_checksum(data, &good, "test").unwrap(), good);
        assert_eq!(verify_checksum(data, &good.to_uppercase(), "test").unwrap(), good);
        let bad = sha256_hex(b"other-bytes");
        let err = verify_checksum(data, &bad, "test").unwrap_err().to_string();
        assert!(err.contains("checksum mismatch"), "{err}");
        assert!(verify_checksum(data, "not-a-checksum", "test").is_err());
    }

    // ---- extraction safety ------------------------------------------------

    #[test]
    fn extracts_valid_crate_and_strips_root_directory() {
        let dir = temp_dir("extract-ok");
        let dest = dir.join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let archive = tar_gz(&good_entries("demo", "1.2.3"));
        let stats = extract_crate_archive(&archive, "demo", "1.2.3", &dest).unwrap();
        assert_eq!(stats.files, 2, "{stats:?}");
        // The crate-root directory entry is skipped; only src/ is counted.
        assert_eq!(stats.dirs, 1);
        assert_eq!(
            std::fs::read_to_string(dest.join("src/lib.rs")).unwrap(),
            "pub fn hello() -> u32 { 42 }\n"
        );
        assert!(dest.join("Cargo.toml").is_file());
        assert!(!dest.join("demo-1.2.3").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_traversal_absolute_and_outside_root_entries() {
        // `..` traversal under an otherwise valid root.
        let dir = temp_dir("extract-traversal");
        let dest = dir.join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let mut entries = good_entries("demo", "1.2.3");
        entries.push(file("demo-1.2.3/../evil.txt", b"pwned"));
        let archive = tar_gz(&entries);
        let err = extract_crate_archive(&archive, "demo", "1.2.3", &dest)
            .unwrap_err()
            .to_string();
        assert!(err.contains("..") || err.contains("unsafe"), "{err}");
        assert!(!dir.join("evil.txt").exists());
        assert!(!dest.join("evil.txt").exists());
        assert!(!dir.join("out/evil.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);

        // Absolute path entry.
        let dir = temp_dir("extract-abs");
        let dest = dir.join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let archive = tar_gz(&[
            file("demo-1.2.3/Cargo.toml", b"[package]\n"),
            file("/tmp/lp-crates-evil-abs.txt", b"pwned"),
        ]);
        let err = extract_crate_archive(&archive, "demo", "1.2.3", &dest)
            .unwrap_err()
            .to_string();
        assert!(err.contains("absolute"), "{err}");
        assert!(!Path::new("/tmp/lp-crates-evil-abs.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);

        // Entry under a different root directory.
        let dir = temp_dir("extract-otherroot");
        let dest = dir.join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let archive = tar_gz(&[
            file("demo-1.2.3/Cargo.toml", b"[package]\n"),
            file("other-9.9.9/src/lib.rs", b"x"),
        ]);
        let err = extract_crate_archive(&archive, "demo", "1.2.3", &dest)
            .unwrap_err()
            .to_string();
        assert!(err.contains("expected every entry under"), "{err}");
        assert!(!dest.join("other-9.9.9").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_symlink_and_hardlink_entries_and_links_are_never_created() {
        let dir = temp_dir("extract-links");
        let dest = dir.join("out");
        std::fs::create_dir_all(&dest).unwrap();
        // Symlink inside the crate pointing outside.
        let mut entries = good_entries("demo", "1.2.3");
        entries.push(link("demo-1.2.3/escape", "/etc/passwd"));
        let archive = tar_gz(&entries);
        let err = extract_crate_archive(&archive, "demo", "1.2.3", &dest)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not allowed") || err.contains("Symlink"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);

        // Hard link entry.
        let dir = temp_dir("extract-hardlink");
        let dest = dir.join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let mut entries = good_entries("demo", "1.2.3");
        entries.push(TestEntry {
            path: "demo-1.2.3/hard".into(),
            kind: tar::EntryType::Link,
            data: Vec::new(),
            link: Some("demo-1.2.3/Cargo.toml".into()),
        });
        let archive = tar_gz(&entries);
        let err = extract_crate_archive(&archive, "demo", "1.2.3", &dest)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not allowed") || err.contains("Link"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_archive_without_cargo_toml() {
        let dir = temp_dir("extract-nocargo");
        let dest = dir.join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let archive = tar_gz(&[file("demo-1.2.3/src/lib.rs", b"pub fn x() {}")]);
        let err = extract_crate_archive(&archive, "demo", "1.2.3", &dest)
            .unwrap_err()
            .to_string();
        assert!(err.contains("Cargo.toml"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- mock crates.io server -------------------------------------------

    struct MockCrates {
        base: String,
        requests: Arc<AtomicUsize>,
        seen_heads: Arc<StdMutex<Vec<String>>>,
        handle: tokio::task::JoinHandle<()>,
    }

    impl MockCrates {
        async fn start(api_json: String, crate_bytes: Vec<u8>, declared_len: Option<u64>) -> Self {
            Self::start_raw(api_json, crate_bytes, declared_len, false).await
        }

        async fn start_not_found() -> Self {
            Self::start_raw(String::new(), Vec::new(), None, true).await
        }

        async fn start_raw(
            api_json: String,
            crate_bytes: Vec<u8>,
            declared_len: Option<u64>,
            api_404: bool,
        ) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let requests = Arc::new(AtomicUsize::new(0));
            let seen_heads = Arc::new(StdMutex::new(Vec::new()));
            let req_c = requests.clone();
            let heads_c = seen_heads.clone();
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let req_c = req_c.clone();
                    let heads_c = heads_c.clone();
                    let api_json = api_json.clone();
                    let crate_bytes = crate_bytes.clone();
                    let api_404 = api_404;
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 8192];
                        let mut total = Vec::new();
                        loop {
                            let n = match sock.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => n,
                            };
                            total.extend_from_slice(&buf[..n]);
                            if total.windows(4).any(|w| w == b"\r\n\r\n") || total.len() > 64 * 1024 {
                                break;
                            }
                        }
                        let text = String::from_utf8_lossy(&total).to_string();
                        let first = text.lines().next().unwrap_or("").to_string();
                        let path = first.split_whitespace().nth(1).unwrap_or("/").to_string();
                        heads_c.lock().unwrap().push(text.clone());
                        req_c.fetch_add(1, AtomicOrdering::SeqCst);
                        let is_download = path.starts_with("/crates/") && path.ends_with(".crate");
                        let (status, ctype, body): (&str, &str, Vec<u8>) =
                            if path.starts_with("/api/v1/crates/") {
                                if api_404 {
                                    ("404 Not Found", "application/json", b"{\"errors\":[{\"detail\":\"Not Found\"}]}".to_vec())
                                } else {
                                    ("200 OK", "application/json", api_json.as_bytes().to_vec())
                                }
                            } else if is_download {
                                ("200 OK", "application/octet-stream", crate_bytes.clone())
                            } else {
                                ("404 Not Found", "text/plain", b"not found".to_vec())
                            };
                        // A declared length override only applies to the download route (used
                        // for the size-cap test); API responses always use their real length.
                        let len = if is_download {
                            declared_len.unwrap_or(body.len() as u64)
                        } else {
                            body.len() as u64
                        };
                        let head = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                        );
                        let _ = sock.write_all(head.as_bytes()).await;
                        if !is_download || declared_len.is_none() {
                            let _ = sock.write_all(&body).await;
                        }
                        let _ = sock.shutdown().await;
                    });
                }
            });
            Self {
                base: format!("http://{addr}"),
                requests,
                seen_heads,
                handle,
            }
        }

        fn endpoints(&self) -> CrateEndpoints {
            CrateEndpoints {
                api_base: self.base.clone(),
                dl_base: self.base.clone(),
            }
        }

        fn stop(self) {
            self.handle.abort();
        }
    }

    fn api_json(name: &str, version: &str, checksum: &str) -> String {
        json!({
            "crate": {
                "id": name,
                "name": name,
                "max_stable_version": version,
                "newest_version": version,
                "max_version": version,
                "repository": "https://example.invalid/repo",
            },
            "versions": [
                {"num": "0.9.0", "yanked": false, "checksum": "0".repeat(64)},
                {"num": version, "yanked": false, "checksum": checksum},
            ]
        })
        .to_string()
    }

    #[tokio::test]
    async fn fetch_verifies_checksum_extracts_and_cache_hits_without_network() {
        let dir = temp_dir("fetch-ok");
        let cache = dir.join("cache");
        let archive = tar_gz(&good_entries("demo", "1.2.3"));
        let checksum = sha256_hex(&archive);
        let mock = MockCrates::start(api_json("demo", "1.2.3", &checksum), archive.clone(), None).await;

        // First fetch: API + download + verified extraction + SOURCE.json.
        let info = fetch_crate_source_in(&cache, "demo", None, &mock.endpoints())
            .await
            .unwrap();
        assert_eq!(info.name, "demo");
        assert_eq!(info.version, "1.2.3");
        assert_eq!(info.path, "/crate-src/demo-1.2.3");
        assert!(!info.cached);
        assert_eq!(info.sha256, checksum);
        assert_eq!(
            info.source_url,
            format!("{}/crates/demo/demo-1.2.3.crate", mock.base)
        );
        assert_eq!(
            info.repository.as_deref(),
            Some("https://example.invalid/repo")
        );
        assert_eq!(mock.requests.load(AtomicOrdering::SeqCst), 2);
        let cached_dir = cache.join("demo-1.2.3");
        assert!(cached_dir.join("Cargo.toml").is_file());
        assert!(cached_dir.join("src/lib.rs").is_file());
        assert!(!cached_dir.join("demo-1.2.3").exists(), "leading dir must be stripped");
        let record: CrateSourceRecord =
            serde_json::from_str(&std::fs::read_to_string(cached_dir.join(SOURCE_JSON)).unwrap())
                .unwrap();
        assert_eq!(record.name, "demo");
        assert_eq!(record.version, "1.2.3");
        assert_eq!(record.sha256, checksum);
        assert_eq!(record.url, info.source_url);
        assert!(!record.fetched_at.is_empty());
        // crates.io requires a User-Agent; both requests must send it.
        let heads = mock.seen_heads.lock().unwrap().clone();
        assert_eq!(heads.len(), 2);
        for h in &heads {
            assert!(
                h.to_ascii_lowercase().contains("user-agent: freenet-loophole/0.1"),
                "missing user-agent in request: {h}"
            );
        }

        // Second fetch: cache hit, zero network requests, even with the mock down.
        mock.stop();
        let hit = fetch_crate_source_in(&cache, "demo", Some("=1.2.3"), &CrateEndpoints::default())
            .await
            .unwrap();
        assert!(hit.cached);
        assert_eq!(hit.path, "/crate-src/demo-1.2.3");
        assert_eq!(hit.sha256, checksum);
        assert_eq!(hit.fetched_at, info.fetched_at);

        // Listing shows the cached crate with a sandbox path only.
        let list = crate_source_list_in(&cache);
        assert_eq!(list["count"], 1);
        assert_eq!(list["cache_dir"], "/crate-src");
        assert_eq!(list["crates"][0]["name"], "demo");
        assert_eq!(list["crates"][0]["version"], "1.2.3");
        assert_eq!(list["crates"][0]["path"], "/crate-src/demo-1.2.3");
        let list_text = list.to_string();
        assert!(!list_text.contains(&cache.display().to_string()), "host path leaked: {list_text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fetch_rejects_checksum_mismatch_and_does_not_publish_cache() {
        let dir = temp_dir("fetch-badsha");
        let cache = dir.join("cache");
        let archive = tar_gz(&good_entries("demo", "1.2.3"));
        let wrong = sha256_hex(b"different bytes");
        let mock = MockCrates::start(api_json("demo", "1.2.3", &wrong), archive, None).await;
        let err = fetch_crate_source_in(&cache, "demo", None, &mock.endpoints())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("checksum mismatch"), "{err}");
        assert!(!cache.join("demo-1.2.3").exists());
        let leftovers: Vec<_> = std::fs::read_dir(&cache)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert!(leftovers.is_empty(), "failed fetch left temp dirs: {leftovers:?}");
        assert_eq!(crate_source_list_in(&cache)["count"], 0);
        // No response body written on declared-length cap tests is not this case.
        mock.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fetch_enforces_download_cap_unknown_crate_bad_version_and_bad_name() {
        let dir = temp_dir("fetch-caps");
        let cache = dir.join("cache");
        let archive = tar_gz(&good_entries("demo", "1.2.3"));
        let checksum = sha256_hex(&archive);

        // Download larger than the cap (declared via Content-Length) is rejected.
        let mock = MockCrates::start(
            api_json("demo", "1.2.3", &checksum),
            archive.clone(),
            Some(MAX_CRATE_DOWNLOAD_BYTES + 1),
        )
        .await;
        let err = fetch_crate_source_in(&cache, "demo", Some("1.2.3"), &mock.endpoints())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("too large") || err.contains("limit"), "{err}");
        assert!(!cache.join("demo-1.2.3").exists());
        mock.stop();

        // Unknown crate (API 404) -> clear error, no cache entry.
        let mock = MockCrates::start_not_found().await;
        let err = fetch_crate_source_in(&cache, "no-such-crate", None, &mock.endpoints())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("not found"), "{err}");
        mock.stop();

        // Requested version not in API version list -> clear error.
        let mock = MockCrates::start(api_json("demo", "1.2.3", &checksum), archive.clone(), None).await;
        let err = fetch_crate_source_in(&cache, "demo", Some("9.9.9"), &mock.endpoints())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("9.9.9") && err.contains("not found"), "{err}");
        mock.stop();

        // Invalid name/version rejected before any network attempt.
        let err = fetch_crate_source_in(&cache, "../evil", None, &CrateEndpoints::default())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("invalid crate name"), "{err}");
        let err = fetch_crate_source_in(&cache, "demo", Some("^1"), &CrateEndpoints::default())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("invalid crate version"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Live crates.io smoke test (ignored by default).
    /// `LOOPHOLE_LIVE_CRATES_TESTS=1 cargo test --lib crates::tests::live -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn live_fetch_small_crate_from_crates_io() {
        if std::env::var("LOOPHOLE_LIVE_CRATES_TESTS").ok().as_deref() != Some("1") {
            eprintln!("skipping: set LOOPHOLE_LIVE_CRATES_TESTS=1");
            return;
        }
        let dir = temp_dir("live");
        let cache = dir.join("cache");
        let info = fetch_crate_source_in(&cache, "cfg-if", None, &CrateEndpoints::default())
            .await
            .expect("live fetch cfg-if from crates.io");
        assert_eq!(info.name, "cfg-if");
        assert_eq!(info.path, format!("/crate-src/cfg-if-{}", info.version));
        assert!(!info.cached);
        assert_eq!(info.sha256.len(), 64);
        let extracted = cache.join(format!("cfg-if-{}", info.version));
        assert!(extracted.join("Cargo.toml").is_file());
        assert!(extracted.join("src/lib.rs").is_file());
        assert!(extracted.join(SOURCE_JSON).is_file());
        let hit = fetch_crate_source_in(&cache, "cfg-if", Some(&info.version), &CrateEndpoints::default())
            .await
            .unwrap();
        assert!(hit.cached);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
