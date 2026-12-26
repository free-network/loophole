//! Runtime configuration. Environment wins over defaults; mutable values live in
//! the `settings` table and are resolved through [`crate::state::AppState`].

use crate::model::Autonomy;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Config {
    pub data_dir: PathBuf,
    pub bind: String,
    pub assets_dir: PathBuf,
    pub skills_dir: PathBuf,
    pub freenet_binary: String,
    pub fdev_binary: String,
    pub default_gateways: usize,
    pub default_peers: usize,
    pub default_workers: u32,
    pub default_max_steps: u32,
    pub default_token_budget: u32,
    pub autonomy: Autonomy,
    pub llm_base_url: String,
    pub llm_api_key: String,
    pub llm_model: String,
    pub testnet_timeout_secs: u64,
}

fn env_or(name: &str, default: impl Into<String>) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

impl Config {
    pub fn from_env() -> Self {
        let data_dir = PathBuf::from(env_or(
            "LOOPHOLE_DATA_DIR",
            manifest_dir().join("data").to_string_lossy().to_string(),
        ));
        let assets_dir = PathBuf::from(env_or(
            "LOOPHOLE_ASSETS_DIR",
            manifest_dir().join("assets").to_string_lossy().to_string(),
        ));
        let skills_dir = PathBuf::from(env_or(
            "LOOPHOLE_SKILLS_DIR",
            manifest_dir().join("skills").to_string_lossy().to_string(),
        ));
        let gateway_default = "stdio".to_string();
        let freenet_binary = env_or("FREENET_BIN", gateway_default.clone());
        let bind = env_or("LOOPHOLE_ADDR", "127.0.0.1:8787");
        Self {
            data_dir,
            bind,
            assets_dir,
            skills_dir,
            freenet_binary,
            fdev_binary: env_or("FDEV_BIN", "fdev"),
            default_gateways: env_or("LOOPHOLE_GATEWAYS", "1").parse().unwrap_or(1),
            default_peers: env_or("LOOPHOLE_PEERS", "2").parse().unwrap_or(2),
            default_workers: env_or("LOOPHOLE_WORKERS", "3").parse().unwrap_or(3),
            default_max_steps: env_or("LOOPHOLE_MAX_STEPS", "64").parse().unwrap_or(64),
            default_token_budget: env_or("LOOPHOLE_TOKEN_BUDGET", "200000").parse().unwrap_or(200_000),
            autonomy: env_or("LOOPHOLE_AUTONOMY", "full").parse().unwrap_or(Autonomy::Full),
            llm_base_url: env_or("LOOPHOLE_LLM_BASE_URL", "https://api.deepseek.com/v1"),
            llm_api_key: env_or("LOOPHOLE_LLM_API_KEY", ""),
            llm_model: env_or("LOOPHOLE_LLM_MODEL", "deepseek-chat"),
            testnet_timeout_secs: env_or("LOOPHOLE_TESTNET_TIMEOUT", "90").parse().unwrap_or(90),
        }
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        std::fs::create_dir_all(&self.data_dir)
            .with_context(|| format!("create data dir {}", self.data_dir.display()))?;
        std::fs::create_dir_all(self.evidence_dir())?;
        std::fs::create_dir_all(self.artifacts_dir())?;
        std::fs::create_dir_all(self.state_dir())?;
        std::fs::create_dir_all(self.reports_dir())?;
        Ok(())
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("loophole.db")
    }

    pub fn evidence_dir(&self) -> PathBuf {
        self.data_dir.join("evidence")
    }

    pub fn artifacts_dir(&self) -> PathBuf {
        self.data_dir.join("artifacts")
    }

    pub fn state_dir(&self) -> PathBuf {
        self.data_dir.join("states")
    }

    pub fn reports_dir(&self) -> PathBuf {
        self.data_dir.join("reports")
    }

    pub fn resolve_binary(&self, requested: Option<&str>) -> String {
        let bin = requested.unwrap_or(&self.freenet_binary);
        if bin == "stdio" {
            // "stdio" is a sentinel meaning: use PATH lookup.
            which("freenet").unwrap_or_else(|| "freenet".to_string())
        } else if Path::new(bin).exists() {
            bin.to_string()
        } else {
            which(bin).unwrap_or_else(|| bin.to_string())
        }
    }

    pub fn llm_configured(&self) -> bool {
        !self.llm_api_key.trim().is_empty()
    }
}

pub fn which(bin: &str) -> Option<String> {
    if bin.contains('/') {
        return Path::new(bin).exists().then(|| bin.to_string());
    }
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|p| p.join(bin))
            .find(|p| p.is_file())
            .map(|p| p.to_string_lossy().to_string())
    })
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}
