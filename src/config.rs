//! Runtime configuration. Environment wins over defaults; a local `.env` file can populate the
//! environment at startup (see [`load_dotenv`]); mutable values live in the `settings` table and
//! are resolved through [`crate::state::AppState`].

use crate::model::Autonomy;
use anyhow::{anyhow, Context, Result};
use rand::RngCore;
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
    /// Nix FHS toolbox build output (scripts/build-toolbox.sh; default nix/toolbox/result).
    pub toolbox_dir: PathBuf,
    /// subagent-net `subnet` binary built from the vendored snapshot (scripts/build-subnet.sh).
    pub subnet_bin: String,
    /// Latest Freenet source reference checkout (scripts/fetch-freenet-source.sh; default data/freenet-source).
    pub freenet_src_dir: PathBuf,
    /// Shared crates.io source cache, bound read-only at `/crate-src` in tool sandboxes
    /// (`LOOPHOLE_CRATE_CACHE`, default `data_dir/crate-cache`).
    pub crate_cache_dir: PathBuf,
    /// Sidecar state dir: hub.db, generated cluster HCL, tokens, log (default data/subnet).
    pub subnet_dir: PathBuf,
    /// Bearer token for the internal agent tools API + stdio MCP bridge.
    pub agent_mcp_token: String,
    /// Bearer token for the subagent-net policy hook endpoint.
    pub agent_hook_token: String,
    /// Agent prompt directory (default prompts/agent).
    pub prompts_dir: PathBuf,
    /// Default live Freenet node WS URL for read-only asset capture
    /// (`LOOPHOLE_REAL_NODE_URL`, default `ws://127.0.0.1:7509/v1/contract/command`).
    pub real_node_url: String,
    /// Chromium/Chrome executable for the shared browser (`LOOPHOLE_CHROMIUM_BIN`; default:
    /// auto-detect google-chrome-stable / google-chrome / chromium / chromium-browser).
    pub chromium_bin: Option<String>,
    /// Disable the shared browser feature (`LOOPHOLE_BROWSER_DISABLED=1`).
    pub browser_disabled: bool,
    /// Shared browser viewport (`LOOPHOLE_BROWSER_WIDTH` / `LOOPHOLE_BROWSER_HEIGHT`).
    pub browser_width: u32,
    pub browser_height: u32,
    /// Allow autonomous runs to opt into agent `nix` self-serve tooling
    /// (`allow_nix`: rw `/nix`, Nix daemon socket env and a `/proc` mount in the
    /// tool sandbox). Defaults to true on a host with a Nix daemon; set
    /// `LOOPHOLE_ALLOW_AGENT_NIX=0`/`false` to disable it. The Docker image sets
    /// `LOOPHOLE_ALLOW_AGENT_NIX=0`: the container has no Nix daemon/store DB and
    /// normal sandboxes do not mount `/proc`, so agent `nix` cannot work there.
    pub allow_agent_nix: bool,
}

/// Generate or load a random bearer token persisted with 0600 permissions.
pub fn load_or_create_token(path: &Path) -> String {
    if let Ok(s) = std::fs::read_to_string(path) {
        let t = s.trim().to_string();
        if !t.is_empty() {
            return t;
        }
    }
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    let token = hex::encode(buf);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Err(e) = std::fs::write(path, format!("{token}\n")) {
        eprintln!("warning: could not write token file {}: {e}", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    token
}

fn env_or(name: &str, default: impl Into<String>) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}

/// Parse `LOOPHOLE_ALLOW_AGENT_NIX` (default enabled; disabled only for explicit falsy values).
fn parse_allow_agent_nix(raw: Option<&str>) -> bool {
    !matches!(
        raw.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("0" | "false" | "no" | "off")
    )
}

/// First non-empty variable among `names`, else `default`. Provider aliases let both
/// `LOOPHOLE_LLM_*` and `DEEPSEEK_*` (plus `OPENAI_API_KEY`) work from the environment or `.env`.
fn env_first(names: &[&str], default: &str) -> String {
    for name in names {
        if let Ok(v) = std::env::var(name) {
            if !v.trim().is_empty() {
                return v;
            }
        }
    }
    default.to_string()
}

pub fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Resolve the shared crates.io source cache directory: `LOOPHOLE_CRATE_CACHE` when set and
/// non-empty, else `<data_dir>/crate-cache`.
fn crate_cache_dir_from_env(data_dir: &Path) -> PathBuf {
    match std::env::var("LOOPHOLE_CRATE_CACHE") {
        Ok(v) if !v.trim().is_empty() => PathBuf::from(v.trim()),
        _ => data_dir.join("crate-cache"),
    }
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
        let subnet_dir = PathBuf::from(env_or(
            "LOOPHOLE_SUBNET_DIR",
            data_dir.join("subnet").to_string_lossy().to_string(),
        ));
        let agent_mcp_token = match std::env::var("LOOPHOLE_AGENT_MCP_TOKEN") {
            Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
            _ => load_or_create_token(&subnet_dir.join("agent-mcp.token")),
        };
        let agent_hook_token = match std::env::var("LOOPHOLE_AGENT_HOOK_TOKEN") {
            Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
            _ => load_or_create_token(&subnet_dir.join("hook.token")),
        };
        let prompts_dir = PathBuf::from(env_or(
            "LOOPHOLE_PROMPTS_DIR",
            manifest_dir().join("prompts/agent").to_string_lossy().to_string(),
        ));
        let crate_cache_dir = crate_cache_dir_from_env(&data_dir);
        let real_node_url = match std::env::var("LOOPHOLE_REAL_NODE_URL") {
            Ok(v) if !v.trim().is_empty() => crate::assets::capture::normalize_node_url(Some(&v)),
            _ => crate::assets::capture::DEFAULT_REAL_NODE_URL.to_string(),
        };
        let chromium_bin = std::env::var("LOOPHOLE_CHROMIUM_BIN")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|s| !s.is_empty());
        let browser_disabled = matches!(
            std::env::var("LOOPHOLE_BROWSER_DISABLED")
                .ok()
                .map(|v| v.trim().to_ascii_lowercase())
                .as_deref(),
            Some("1" | "true" | "yes" | "on")
        );
        let browser_width = env_or("LOOPHOLE_BROWSER_WIDTH", "1440")
            .parse::<u32>()
            .unwrap_or(1440)
            .clamp(320, 4096);
        let browser_height = env_or("LOOPHOLE_BROWSER_HEIGHT", "900")
            .parse::<u32>()
            .unwrap_or(900)
            .clamp(240, 4096);
        // Agent `nix` is enabled by default on hosts (requires a Nix daemon);
        // `0`/`false`/`no`/`off` disables it server-wide (Docker image).
        let allow_agent_nix =
            parse_allow_agent_nix(std::env::var("LOOPHOLE_ALLOW_AGENT_NIX").ok().as_deref());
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
            llm_base_url: env_first(
                &["LOOPHOLE_LLM_BASE_URL", "DEEPSEEK_BASE_URL"],
                "https://api.deepseek.com/v1",
            ),
            llm_api_key: env_first(
                &["LOOPHOLE_LLM_API_KEY", "DEEPSEEK_API_KEY", "OPENAI_API_KEY"],
                "",
            ),
            llm_model: env_first(&["LOOPHOLE_LLM_MODEL", "DEEPSEEK_MODEL"], "deepseek-chat"),
            testnet_timeout_secs: env_or("LOOPHOLE_TESTNET_TIMEOUT", "90").parse().unwrap_or(90),
            toolbox_dir: PathBuf::from(env_or(
                "LOOPHOLE_TOOLBOX",
                manifest_dir().join("nix/toolbox/result").to_string_lossy().to_string(),
            )),
            subnet_bin: env_or(
                "SUBNET_BIN",
                manifest_dir()
                    .join("target/subnet-vendor/debug/subnet")
                    .to_string_lossy()
                    .to_string(),
            ),
            freenet_src_dir: PathBuf::from(env_or(
                "LOOPHOLE_FREENET_SRC",
                manifest_dir()
                    .join("data/freenet-source")
                    .to_string_lossy()
                    .to_string(),
            )),
            crate_cache_dir,
            subnet_dir,
            agent_mcp_token,
            agent_hook_token,
            prompts_dir,
            real_node_url,
            chromium_bin,
            browser_disabled,
            browser_width,
            browser_height,
            allow_agent_nix,
        }
    }

    /// Loopback URL of this workbench, derived from `bind` (for HCL / hooks).
    pub fn workbench_url(&self) -> String {
        let host = self
            .bind
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or("127.0.0.1");
        let host = if host.is_empty() || host == "0.0.0.0" || host == "[::]" || host == "::" {
            "127.0.0.1"
        } else {
            host
        };
        let port = self
            .bind
            .rsplit_once(':')
            .map(|(_, p)| p)
            .unwrap_or("8787");
        format!("http://{host}:{port}")
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        std::fs::create_dir_all(&self.data_dir)
            .with_context(|| format!("create data dir {}", self.data_dir.display()))?;
        std::fs::create_dir_all(self.evidence_dir())?;
        std::fs::create_dir_all(self.artifacts_dir())?;
        std::fs::create_dir_all(self.code_artifacts_dir())?;
        std::fs::create_dir_all(self.state_dir())?;
        std::fs::create_dir_all(self.reports_dir())?;
        // `crate_cache_dir` is created lazily by `crates::fetch_crate_source` (and by the
        // sandbox mount) so startup/tests do not create it under the repo data dir.
        Ok(())
    }

    /// Override the data directory (e.g. `--data-dir`) and recompute the paths and
    /// tokens derived from it, unless the corresponding environment variable pins
    /// them explicitly. Without this, `--data-dir` would leave the subnet dir, crate
    /// cache and tokens pointing at the repository data dir.
    pub fn apply_data_dir_override(&mut self, dir: PathBuf) {
        self.data_dir = dir;
        let envset = |name: &str| std::env::var(name).map(|v| !v.trim().is_empty()).unwrap_or(false);
        if !envset("LOOPHOLE_SUBNET_DIR") {
            self.subnet_dir = self.data_dir.join("subnet");
        }
        if !envset("LOOPHOLE_CRATE_CACHE") {
            self.crate_cache_dir = self.data_dir.join("crate-cache");
        }
        if !envset("LOOPHOLE_AGENT_MCP_TOKEN") {
            self.agent_mcp_token = load_or_create_token(&self.subnet_dir.join("agent-mcp.token"));
        }
        if !envset("LOOPHOLE_AGENT_HOOK_TOKEN") {
            self.agent_hook_token = load_or_create_token(&self.subnet_dir.join("hook.token"));
        }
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

    /// Shared, workbench-wide code artifact library (content-addressed blobs + metadata in
    /// SQLite). Distinct from `artifacts_dir()`, which holds contract WASM presets.
    pub fn code_artifacts_dir(&self) -> PathBuf {
        self.data_dir.join("code-artifacts")
    }

    pub fn state_dir(&self) -> PathBuf {
        self.data_dir.join("states")
    }

    pub fn reports_dir(&self) -> PathBuf {
        self.data_dir.join("reports")
    }

    /// Shared crates.io source cache (bound read-only at `/crate-src` in tool sandboxes).
    pub fn crate_cache_dir(&self) -> &Path {
        &self.crate_cache_dir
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


// ---------------------------------------------------------------------------
// `.env` support
// ---------------------------------------------------------------------------

/// Result of loading a `.env` file at startup.
#[derive(Debug, Clone)]
pub struct DotenvLoaded {
    pub path: PathBuf,
    /// Variables added to the process environment (existing variables are never overwritten).
    pub applied: usize,
    /// Variables parsed from the file.
    pub total: usize,
}

/// Load environment variables from a `.env` file at startup.
///
/// Lookup order:
/// 1. `LOOPHOLE_ENV_FILE` when set (a missing explicit file is an error);
/// 2. `.env` in the current working directory;
/// 3. `.env` in the repository root (`CARGO_MANIFEST_DIR`), so launching the binary from another
///    directory still finds the project file.
///
/// Variables already present in the process environment always win; `.env` only fills in unset
/// ones. Nothing is loaded when no file exists. Values are never logged.
pub fn load_dotenv() -> Result<Option<DotenvLoaded>> {
    if let Some(explicit) = std::env::var("LOOPHOLE_ENV_FILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        let path = PathBuf::from(explicit);
        if !path.is_file() {
            return Err(anyhow!(
                "LOOPHOLE_ENV_FILE points to a missing file: {}",
                path.display()
            ));
        }
        return apply_dotenv_file(&path).map(Some);
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join(".env"));
    }
    let manifest = manifest_dir().join(".env");
    if !candidates.contains(&manifest) {
        candidates.push(manifest);
    }
    for path in candidates {
        if path.is_file() {
            return apply_dotenv_file(&path).map(Some);
        }
    }
    Ok(None)
}

fn apply_dotenv_file(path: &Path) -> Result<DotenvLoaded> {
    let contents = std::fs::read_to_string(path)
        .with_context(|| format!("read .env file {}", path.display()))?;
    let pairs = parse_dotenv(&contents);
    let total = pairs.len();
    let mut applied = 0usize;
    for (key, value) in pairs {
        if std::env::var_os(&key).is_none() {
            std::env::set_var(&key, value);
            applied += 1;
        }
    }
    Ok(DotenvLoaded {
        path: path.to_path_buf(),
        applied,
        total,
    })
}

/// Parse `.env` contents into `(key, value)` pairs.
///
/// Supports blank lines, `#` comments, an optional `export ` prefix, single-quoted literal values,
/// double-quoted values with `\n`, `\r`, `\t`, `\"` and `\\` escapes, and unquoted values with
/// trailing ` #` comments. Lines without `=` or with an invalid variable name are ignored.
fn parse_dotenv(contents: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for raw in contents.lines() {
        let line = raw.trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim_start).unwrap_or(line);
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let mut chars = key.chars();
        let valid = match chars.next() {
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
            }
            _ => false,
        };
        if !valid {
            continue;
        }
        out.push((key.to_string(), parse_dotenv_value(value)));
    }
    out
}

fn parse_dotenv_value(raw: &str) -> String {
    let raw = raw.trim();
    if let Some(rest) = raw.strip_prefix('\'') {
        if let Some(end) = rest.find('\'') {
            return rest[..end].to_string();
        }
    }
    if let Some(rest) = raw.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                },
                '"' => return out,
                other => out.push(other),
            }
        }
    }
    // Unquoted (or unterminated quote): strip an inline comment introduced by whitespace + '#'.
    let mut end = raw.len();
    for (i, c) in raw.char_indices() {
        if c == '#'
            && i > 0
            && raw[..i]
                .chars()
                .last()
                .map(|p| p.is_whitespace())
                .unwrap_or(false)
        {
            end = i;
            break;
        }
    }
    raw[..end].trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn allow_agent_nix_defaults_on_and_honors_falsy_values() {
        assert!(parse_allow_agent_nix(None));
        assert!(parse_allow_agent_nix(Some("1")));
        assert!(parse_allow_agent_nix(Some("true")));
        assert!(parse_allow_agent_nix(Some("")));
        for v in ["0", "false", "FALSE", "no", "off", " off "] {
            assert!(!parse_allow_agent_nix(Some(v)), "{v} must disable agent nix");
        }
    }

    #[test]
    fn parse_dotenv_handles_comments_quotes_escapes_and_exports() {
        let pairs = parse_dotenv(
            r#"
# full-line comment
LOOPHOLE_LLM_API_KEY=sk-test-123
export LOOPHOLE_LLM_MODEL=deepseek-flash
QUOTED="hello world"
SINGLE='literal # not a comment'
ESCAPED="line1\nline2\"q\"\\end"
INLINE=value # trailing comment
HASH_IN_VALUE=abc#def
EMPTY=
BAD LINE
1BAD=x
NO_EQUALS
"#,
        );
        let map: std::collections::HashMap<_, _> = pairs.into_iter().collect();
        assert_eq!(map.get("LOOPHOLE_LLM_API_KEY").map(String::as_str), Some("sk-test-123"));
        assert_eq!(map.get("LOOPHOLE_LLM_MODEL").map(String::as_str), Some("deepseek-flash"));
        assert_eq!(map.get("QUOTED").map(String::as_str), Some("hello world"));
        assert_eq!(map.get("SINGLE").map(String::as_str), Some("literal # not a comment"));
        assert_eq!(map.get("ESCAPED").map(String::as_str), Some("line1\nline2\"q\"\\end"));
        assert_eq!(map.get("INLINE").map(String::as_str), Some("value"));
        assert_eq!(map.get("HASH_IN_VALUE").map(String::as_str), Some("abc#def"));
        assert_eq!(map.get("EMPTY").map(String::as_str), Some(""));
        assert!(!map.contains_key("BAD LINE"));
        assert!(!map.contains_key("1BAD"));
        assert!(!map.contains_key("NO_EQUALS"));
    }

    #[test]
    fn dotenv_does_not_override_existing_environment_and_ignores_missing_file() {
        let dir = std::env::temp_dir().join(format!(
            "loophole-dotenv-test-{}-{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".env");
        std::fs::write(
            &path,
            "LOOPHOLE_DOTENV_TEST_NEW=from-file\nLOOPHOLE_DOTENV_TEST_EXISTING=from-file\n",
        )
        .unwrap();
        std::env::set_var("LOOPHOLE_DOTENV_TEST_EXISTING", "from-env");
        std::env::remove_var("LOOPHOLE_DOTENV_TEST_NEW");
        let loaded = apply_dotenv_file(&path).unwrap();
        assert_eq!(loaded.path, path);
        assert_eq!(loaded.total, 2);
        assert_eq!(loaded.applied, 1);
        assert_eq!(std::env::var("LOOPHOLE_DOTENV_TEST_NEW").unwrap(), "from-file");
        assert_eq!(std::env::var("LOOPHOLE_DOTENV_TEST_EXISTING").unwrap(), "from-env");
        std::env::remove_var("LOOPHOLE_DOTENV_TEST_NEW");
        std::env::remove_var("LOOPHOLE_DOTENV_TEST_EXISTING");
        let _ = std::fs::remove_dir_all(&dir);

        // A missing explicit path is an error; missing default candidates are not.
        let missing = dir.join("nope.env");
        assert!(apply_dotenv_file(&missing).is_err());
    }

    #[test]
    fn apply_data_dir_override_moves_subnet_cache_and_tokens() {
        let base = std::env::temp_dir().join(format!("lp-cfg-override-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mut cfg = Config::from_env();
        // Simulate a CLI --data-dir override with env pins absent.
        for k in ["LOOPHOLE_SUBNET_DIR", "LOOPHOLE_CRATE_CACHE", "LOOPHOLE_AGENT_MCP_TOKEN", "LOOPHOLE_AGENT_HOOK_TOKEN"] {
            std::env::remove_var(k);
        }
        cfg.apply_data_dir_override(base.clone());
        assert_eq!(cfg.data_dir, base);
        assert_eq!(cfg.subnet_dir, base.join("subnet"));
        assert_eq!(cfg.crate_cache_dir, base.join("crate-cache"));
        assert!(cfg.subnet_dir.join("agent-mcp.token").is_file());
        assert!(cfg.subnet_dir.join("hook.token").is_file());
        assert_eq!(cfg.agent_mcp_token, std::fs::read_to_string(cfg.subnet_dir.join("agent-mcp.token")).unwrap().trim());
        // A second config with the same data dir reuses the same persisted tokens.
        let mut cfg2 = Config::from_env();
        cfg2.apply_data_dir_override(base.clone());
        assert_eq!(cfg2.agent_mcp_token, cfg.agent_mcp_token);
        assert_eq!(cfg2.agent_hook_token, cfg.agent_hook_token);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn crate_cache_dir_defaults_under_data_dir() {
        assert_eq!(
            crate_cache_dir_from_env(Path::new("/tmp/lp-data-x")),
            PathBuf::from("/tmp/lp-data-x/crate-cache")
        );
        let dir = std::env::temp_dir().join(format!(
            "loophole-cfg-cache-test-{}-{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = Config::from_env();
        cfg.data_dir = dir.clone();
        cfg.crate_cache_dir = dir.join("crate-cache");
        cfg.ensure_dirs().unwrap();
        // ensure_dirs stays side-effect free for the crate cache; fetch creates it lazily.
        assert!(!cfg.crate_cache_dir().exists());
        assert_eq!(cfg.crate_cache_dir(), dir.join("crate-cache"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
