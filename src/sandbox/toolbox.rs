//! Nix FHS toolbox discovery and verification.
//!
//! The toolbox is built by `scripts/build-toolbox.sh` (Nix `buildFHSEnv`, default
//! output `nix/toolbox/result`). It contains a read-only FHS rootfs with the pinned
//! `freenet`/`fdev` binaries, recon/exploit tools, `nix` and the sandbox wrappers.
//! The stock `buildFHSEnv` wrapper auto-binds host directories, so the workbench
//! never runs it directly: it mounts only `rootfs` (read-only) under its own bwrap.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const MANIFEST_FILE: &str = "manifest.json";

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ToolboxManifest {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub version: String,
    /// Pinned nixpkgs source store path baked into the toolbox.
    #[serde(default)]
    pub nixpkgs: String,
    #[serde(default)]
    pub freenet_sha256: String,
    #[serde(default)]
    pub fdev_sha256: String,
    /// Sandbox paths (inside the FHS rootfs), e.g. `/usr/bin/freenet`.
    #[serde(default)]
    pub freenet: String,
    #[serde(default)]
    pub fdev: String,
    #[serde(default)]
    pub nix: String,
    #[serde(default)]
    pub socat: String,
    #[serde(default)]
    pub entries: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Toolbox {
    pub dir: PathBuf,
    pub rootfs: PathBuf,
    pub manifest: ToolboxManifest,
    pub manifest_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolboxCheck {
    pub ok: bool,
    pub dir: String,
    pub rootfs: String,
    pub manifest_hash: String,
    pub name: String,
    pub version: String,
    pub freenet_sha256: String,
    pub fdev_sha256: String,
    pub problems: Vec<String>,
}

impl Toolbox {
    /// Load the toolbox from a build-output directory (resolves symlinks).
    pub fn discover(dir: &Path) -> Result<Self> {
        let dir = std::fs::canonicalize(dir).with_context(|| {
            format!(
                "toolbox directory {} not found (run scripts/build-toolbox.sh or set LOOPHOLE_TOOLBOX)",
                dir.display()
            )
        })?;
        let manifest_path = dir.join(MANIFEST_FILE);
        let raw = std::fs::read(&manifest_path)
            .with_context(|| format!("read {}", manifest_path.display()))?;
        let manifest: ToolboxManifest = serde_json::from_slice(&raw)
            .with_context(|| format!("parse {}", manifest_path.display()))?;
        let rootfs_link = dir.join("rootfs");
        let rootfs = std::fs::canonicalize(&rootfs_link)
            .with_context(|| format!("resolve {}", rootfs_link.display()))?;
        Ok(Self {
            dir,
            rootfs,
            manifest,
            manifest_hash: sha256_hex(&raw),
        })
    }

    /// Path inside the FHS rootfs for a manifest sandbox path like `/usr/bin/freenet`.
    pub fn rootfs_path(&self, sandbox_path: &str) -> PathBuf {
        self.rootfs
            .join(sandbox_path.trim_start_matches('/'))
    }

    /// Verify layout + pinned binary hashes. Returns a structured check.
    pub fn check(&self) -> ToolboxCheck {
        let mut problems: Vec<String> = Vec::new();
        for entry in ["usr", "etc", "usr/bin"] {
            if !self.rootfs.join(entry).exists() {
                problems.push(format!("rootfs missing /{entry}"));
            }
        }
        for (name, sandbox_path, expected) in [
            ("freenet", &self.manifest.freenet, &self.manifest.freenet_sha256),
            ("fdev", &self.manifest.fdev, &self.manifest.fdev_sha256),
            ("nix", &self.manifest.nix, &String::new()),
            ("socat", &self.manifest.socat, &String::new()),
        ] {
            if sandbox_path.is_empty() {
                problems.push(format!("manifest missing {name} path"));
                continue;
            }
            let p = self.rootfs_path(sandbox_path);
            if !p.is_file() {
                problems.push(format!("{name} missing at {sandbox_path} (rootfs {})", self.rootfs.display()));
                continue;
            }
            let expected = expected.trim();
            if !expected.is_empty() {
                match std::fs::read(&p) {
                    Ok(bytes) => {
                        let got = sha256_hex(&bytes);
                        if got != expected {
                            problems.push(format!(
                                "{name} hash mismatch: expected {expected}, got {got}"
                            ));
                        }
                    }
                    Err(e) => problems.push(format!("{name} unreadable: {e}")),
                }
            }
        }
        for wrapper in ["fdev-lab", "fdev-node", "sandbox-entry"] {
            let p = self.rootfs.join("usr/bin").join(wrapper);
            if !p.exists() {
                problems.push(format!("wrapper {wrapper} missing from rootfs /usr/bin"));
            }
        }
        if self.manifest.nixpkgs.is_empty() {
            problems.push("manifest missing pinned nixpkgs path".into());
        } else if !self.manifest.nixpkgs.starts_with("/nix/store/") {
            problems.push(format!("manifest nixpkgs is not a store path: {}", self.manifest.nixpkgs));
        }
        ToolboxCheck {
            ok: problems.is_empty(),
            dir: self.dir.display().to_string(),
            rootfs: self.rootfs.display().to_string(),
            manifest_hash: self.manifest_hash.clone(),
            name: self.manifest.name.clone(),
            version: self.manifest.version.clone(),
            freenet_sha256: self.manifest.freenet_sha256.trim().to_string(),
            fdev_sha256: self.manifest.fdev_sha256.trim().to_string(),
            problems,
        }
    }

    pub fn require_ok(&self) -> Result<ToolboxCheck> {
        let c = self.check();
        if c.ok {
            Ok(c)
        } else {
            Err(anyhow!(
                "toolbox check failed ({}): {}",
                c.dir,
                c.problems.join("; ")
            ))
        }
    }
}

/// Resolve the Nix package path for the pinned nixpkgs store path (for tests/diagnostics).
pub fn store_path(name: &str) -> Option<PathBuf> {
    std::fs::read_dir("/nix/store")
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.ends_with(&format!("-{name}")))
                .unwrap_or(false)
        })
}
