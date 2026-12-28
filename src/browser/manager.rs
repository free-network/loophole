//! Shared Chromium browser manager (chromiumoxide).
//!
//! One Chromium process is launched lazily and shared by all browser users: the operator's
//! Browser page (`operator` session) and each worker/reverse agent (`agent:<agent_id>` session,
//! one page per agent). Sessions are pages in the same default browser context, so cookies and
//! localStorage are shared per origin; every session is addressable by id from the UI and from
//! the agent tools.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use chromiumoxide::browser::{Browser, BrowserConfig};
use chromiumoxide::cdp::browser_protocol::input::{
    DispatchKeyEventParams, DispatchKeyEventType, DispatchMouseEventParams,
    DispatchMouseEventType, InsertTextParams, MouseButton,
};
use chromiumoxide::cdp::browser_protocol::page::CaptureScreenshotFormat;
use chromiumoxide::handler::viewport::Viewport;
use chromiumoxide::keys::get_key_definition;
use chromiumoxide::page::{Page, ScreenshotParams};
use futures::StreamExt;
use serde::Serialize;
use serde_json::{json, Value};

use crate::config::Config;
use crate::state::AppState;

use super::net::BrowserProxy;
use super::policy::{self, OPERATOR_SESSION};

pub const AGENT_SESSION_PREFIX: &str = "agent:";

/// Session metadata exposed to the UI and agent tooling.
#[derive(Debug, Clone, Serialize)]
pub struct SessionInfo {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub run_id: Option<String>,
    pub agent_id: Option<String>,
    pub role: Option<String>,
    pub url: String,
    pub title: String,
    pub created_at: String,
    pub last_used_at: String,
}

/// A captured frame / screenshot.
#[derive(Debug, Clone)]
pub struct FrameShot {
    pub bytes: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub url: String,
    pub title: String,
}

struct Session {
    info: SessionInfo,
    page: Page,
}

struct Inner {
    browser: Option<Browser>,
    handler_task: Option<tokio::task::JoinHandle<()>>,
    proxy: Option<BrowserProxy>,
    sessions: HashMap<String, Session>,
    version: Option<String>,
    last_error: Option<String>,
}

/// The shared browser manager stored on `AppState`.
pub struct BrowserManager {
    data_dir: PathBuf,
    width: u32,
    height: u32,
    disabled: bool,
    executable: Option<PathBuf>,
    allowed_ports: Arc<RwLock<std::collections::HashSet<u16>>>,
    handler_alive: Arc<AtomicBool>,
    state: OnceLock<Weak<AppState>>,
    inner: tokio::sync::Mutex<Inner>,
}

impl std::fmt::Debug for BrowserManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserManager")
            .field("disabled", &self.disabled)
            .field("executable", &self.executable)
            .field("viewport", &(self.width, self.height))
            .finish()
    }
}

fn short(s: &str, n: usize) -> String {
    let s = s.trim();
    let s = s.strip_prefix("run_").unwrap_or(s);
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

/// Find a Chromium/Chrome executable: explicit config/env first, then common names on `PATH`
/// and NixOS/system locations.
pub fn detect_executable(explicit: Option<&str>) -> Option<PathBuf> {
    if let Some(p) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Some(path);
        }
        // Allow a bare command name too.
        if !p.contains('/') {
            if let Some(found) = find_on_path(p) {
                return Some(found);
            }
        }
        return Some(path); // report the configured path even if missing; launch will error clearly
    }
    for name in [
        "google-chrome-stable",
        "google-chrome",
        "chromium",
        "chromium-browser",
        "chrome",
    ] {
        if let Some(p) = find_on_path(name) {
            return Some(p);
        }
    }
    for p in [
        "/run/current-system/sw/bin/google-chrome-stable",
        "/run/current-system/sw/bin/google-chrome",
        "/run/current-system/sw/bin/chromium",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ] {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&paths) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn selector_for_target(target: &str) -> Result<String> {
    let t = target.trim();
    if t.is_empty() {
        bail!("empty element target");
    }
    if let Some(rest) = t.strip_prefix('@') {
        if is_ref(rest) {
            return Ok(format!("[data-lh-ref=\"{rest}\"]"));
        }
    } else if is_ref(t) {
        return Ok(format!("[data-lh-ref=\"{t}\"]"));
    }
    Ok(t.to_string())
}

fn is_ref(t: &str) -> bool {
    let mut chars = t.chars();
    match chars.next() {
        Some('e') => !chars.as_str().is_empty() && chars.as_str().chars().all(|c| c.is_ascii_digit()),
        _ => false,
    }
}

fn normalize_key_name(key: &str) -> String {
    match key.trim() {
        "Space" | "space" | "Spacebar" => " ".to_string(),
        "Esc" | "esc" => "Escape".to_string(),
        "Return" | "return" => "Enter".to_string(),
        "Del" | "del" => "Delete".to_string(),
        other => other.to_string(),
    }
}

fn point_for_wheel(x: Option<f64>, y: Option<f64>, width: u32, height: u32) -> (f64, f64) {
    (
        x.unwrap_or((width as f64) / 2.0),
        y.unwrap_or((height as f64) / 2.0),
    )
}

/// Evaluate JS robustly against chromiumoxide's `evaluate` quirks (verified by the API spike):
/// `page.evaluate` auto-awaits promises and handles arrow functions, but an `async () => {}`
/// can be treated as a plain expression and return `{}`, and a bare anonymous
/// `function() {}` throws a SyntaxError. Detect both and retry through `evaluate_function`;
/// surface JS exception descriptions instead of the whole debug struct.
async fn eval_js(page: &Page, expression: &str) -> Result<Value> {
    use chromiumoxide::error::CdpError;
    let res = match page.evaluate(expression).await {
        Ok(r) => r,
        Err(CdpError::JavascriptException(details)) => {
            let desc = details
                .exception
                .as_ref()
                .and_then(|e| e.description.clone())
                .unwrap_or_else(|| format!("{details:?}"));
            if desc.contains("Function statements require a function name") {
                page.evaluate_function(expression)
                    .await
                    .map_err(|e| anyhow!("JavaScript evaluation failed: {}", js_error_text(&e)))?
            } else {
                bail!("JavaScript exception: {desc}");
            }
        }
        Err(e) => bail!("JavaScript evaluation failed: {e}"),
    };
    // A function value means the expression was a function body (e.g. `async () => {...}`);
    // invoke it rather than returning `{}` as the remote object value.
    let res = if format!("{:?}", res.object().r#type) == "Function" {
        page.evaluate_function(expression)
            .await
            .map_err(|e| anyhow!("JavaScript evaluation failed: {}", js_error_text(&e)))?
    } else {
        res
    };
    Ok(res.object().value.clone().unwrap_or(Value::Null))
}

fn js_error_text(e: &chromiumoxide::error::CdpError) -> String {
    use chromiumoxide::error::CdpError;
    match e {
        CdpError::JavascriptException(details) => details
            .exception
            .as_ref()
            .and_then(|ex| ex.description.clone())
            .unwrap_or_else(|| format!("{details:?}")),
        other => other.to_string(),
    }
}

impl BrowserManager {
    pub fn new(config: &Config) -> Result<Arc<Self>> {
        let executable = detect_executable(config.chromium_bin.as_deref());
        Ok(Arc::new(Self {
            data_dir: config.data_dir.clone(),
            width: config.browser_width.max(320),
            height: config.browser_height.max(240),
            disabled: config.browser_disabled,
            executable,
            allowed_ports: Arc::new(RwLock::new(std::collections::HashSet::new())),
            handler_alive: Arc::new(AtomicBool::new(false)),
            state: OnceLock::new(),
            inner: tokio::sync::Mutex::new(Inner {
                browser: None,
                handler_task: None,
                proxy: None,
                sessions: HashMap::new(),
                version: None,
                last_error: None,
            }),
        }))
    }

    /// Attach the owning `AppState` (called once from `AppState::new`) so the manager can
    /// refresh the allowed lab-testnet loopback ports from the DB.
    pub fn attach_state(&self, state: &Arc<AppState>) {
        let _ = self.state.set(Arc::downgrade(state));
        self.refresh_ports();
    }

    /// Recompute the allowed lab-testnet loopback ports from the testnet rows.
    pub fn refresh_ports(&self) {
        let Some(st) = self.state.get().and_then(|w| w.upgrade()) else {
            return;
        };
        let ports = policy::testnet_loopback_ports(&st);
        if let Ok(mut g) = self.allowed_ports.write() {
            *g = ports;
        }
    }

    /// Test hook: set the loopback ports the egress proxy allows (normally derived from the
    /// running lab testnets via [`Self::refresh_ports`]).
    #[cfg(test)]
    pub(crate) fn set_test_allowed_ports(&self, ports: &[u16]) {
        if let Ok(mut g) = self.allowed_ports.write() {
            *g = ports.iter().copied().collect();
        }
    }

    pub fn viewport(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    pub fn enabled(&self) -> bool {
        !self.disabled && self.executable.is_some()
    }

    pub fn executable(&self) -> Option<&Path> {
        self.executable.as_deref()
    }

    fn config_error(&self) -> Option<String> {
        if self.disabled {
            return Some("the shared browser is disabled (LOOPHOLE_BROWSER_DISABLED=1)".into());
        }
        if self.executable.is_none() {
            return Some(
                "no Chromium/Chrome executable found; set LOOPHOLE_CHROMIUM_BIN to a Chrome/Chromium binary"
                    .into(),
            );
        }
        None
    }

    /// Status JSON for `/api/browser/status` (does not launch the browser).
    pub async fn status(&self) -> Value {
        self.refresh_ports();
        let inner = self.inner.lock().await;
        let running = inner.browser.is_some() && self.handler_alive.load(Ordering::SeqCst);
        let mut sessions: Vec<SessionInfo> = inner.sessions.values().map(|s| s.info.clone()).collect();
        sessions.sort_by(|a, b| match (a.kind.as_str(), b.kind.as_str()) {
            ("operator", "agent") => std::cmp::Ordering::Less,
            ("agent", "operator") => std::cmp::Ordering::Greater,
            _ => b.last_used_at.cmp(&a.last_used_at).then_with(|| a.id.cmp(&b.id)),
        });
        let error = if self.disabled || self.executable.is_none() {
            self.config_error()
        } else {
            inner.last_error.clone()
        };
        json!({
            "enabled": self.enabled(),
            "running": running,
            "executable": self.executable.as_ref().map(|p| p.display().to_string()),
            "version": if running { inner.version.clone() } else { None },
            "error": error,
            "viewport": {"width": self.width, "height": self.height},
            "sessions": sessions,
        })
    }

    /// Ensure the browser process is running (lazily launches Chromium + the egress proxy).
    async fn ensure_browser(&self, inner: &mut Inner) -> Result<()> {
        if inner.browser.is_some() && self.handler_alive.load(Ordering::SeqCst) {
            return Ok(());
        }
        if let Some(err) = self.config_error() {
            inner.last_error = Some(err.clone());
            bail!(err);
        }
        // Clean up a dead/old process and handler.
        if let Some(h) = inner.handler_task.take() {
            h.abort();
        }
        inner.browser = None;
        inner.version = None;
        // Pages of a dead/old browser process are unusable; drop them so sessions are
        // recreated cleanly (the operator stream recreates its page automatically).
        inner.sessions.clear();
        // (Re)start the egress proxy with the current allowed lab-testnet ports.
        self.refresh_ports();
        if inner.proxy.is_none() {
            inner.proxy = Some(
                BrowserProxy::start(self.allowed_ports.clone())
                    .await
                    .context("start browser egress proxy")?,
            );
        }
        let proxy_port = inner.proxy.as_ref().map(|p| p.port()).unwrap_or(0);
        if proxy_port == 0 {
            bail!("browser egress proxy is not available");
        }
        let exe = self.executable.clone().expect("checked above");
        let profile_dir = self.data_dir.join("browser").join("profile");
        std::fs::create_dir_all(&profile_dir)
            .with_context(|| format!("create browser profile dir {}", profile_dir.display()))?;
        let viewport = Viewport {
            width: self.width,
            height: self.height,
            device_scale_factor: Some(1.0),
            emulating_mobile: false,
            is_landscape: self.width >= self.height,
            has_touch: false,
        };
        let proxy_url = format!("http://127.0.0.1:{proxy_port}");
        let cfg = BrowserConfig::builder()
            .chrome_executable(&exe)
            .new_headless_mode()
            .no_sandbox()
            .window_size(self.width, self.height)
            .viewport(Some(viewport))
            .user_data_dir(&profile_dir)
            .launch_timeout(Duration::from_secs(45))
            .request_timeout(Duration::from_secs(20))
            // NOTE: `BrowserConfigBuilder::arg` takes a bare KEY (it prepends `--`), not a
            // full flag. `.arg("--proxy-server=...")` would be emitted as
            // `----proxy-server=...` and silently ignored by Chrome (no proxy at all), so
            // key/value args must be `("key", "value")` tuples and bare flags plain names.
            .arg("disable-dev-shm-usage")
            .arg("disable-gpu")
            .arg("hide-scrollbars")
            .arg("mute-audio")
            .arg("no-first-run")
            .arg("no-default-browser-check")
            .arg("disable-background-networking")
            .arg("disable-component-update")
            .arg("disable-domain-reliability")
            .arg("no-pings")
            .arg("disable-sync")
            .arg((
                "disable-features",
                "HttpsUpgrades,HttpsFirstBalancedModeAutoEnable,OptimizationHints,MediaRouter,AutofillServerCommunication,InterestFeedContentSuggestions,CertificateTransparencyComponentUpdater",
            ))
            // <-loopback> removes loopback from Chrome's implicit proxy bypass list, forcing
            // 127.0.0.1/localhost (lab testnet nodes, and everything that must be blocked)
            // through the policy proxy. Verified empirically: HTTP, HTTPS CONNECT and WS.
            .arg(("proxy-server", proxy_url.as_str()))
            .arg(("proxy-bypass-list", "<-loopback>"))
            .build()
            .map_err(|e| anyhow!("browser config: {e}"))?;
        match Browser::launch(cfg).await {
            Ok((browser, mut handler)) => {
                self.handler_alive.store(true, Ordering::SeqCst);
                let alive = self.handler_alive.clone();
                let task = tokio::spawn(async move {
                    loop {
                        match handler.next().await {
                            Some(Ok(_)) => {}
                            Some(Err(e)) => {
                                tracing::debug!(error = %e, "browser event handler ended");
                                break;
                            }
                            None => break,
                        }
                    }
                    alive.store(false, Ordering::SeqCst);
                });
                inner.handler_task = Some(task);
                inner.version = browser.version().await.ok().map(|v| v.product);
                inner.browser = Some(browser);
                inner.last_error = None;
                tracing::info!(exe = %exe.display(), proxy = proxy_port, viewport = format!("{}x{}", self.width, self.height), "shared Chromium browser started");
                Ok(())
            }
            Err(e) => {
                self.handler_alive.store(false, Ordering::SeqCst);
                let msg = format!("failed to launch Chromium ({}): {e:#}", exe.display());
                inner.last_error = Some(msg.clone());
                bail!(msg)
            }
        }
    }

    async fn ensure_session(
        &self,
        id: &str,
        kind: &str,
        run_id: Option<&str>,
        agent_id: Option<&str>,
        role: Option<&str>,
        label: &str,
    ) -> Result<SessionInfo> {
        self.refresh_ports();
        let mut inner = self.inner.lock().await;
        self.ensure_browser(&mut inner).await?;
        let now = now_iso();
        if let Some(s) = inner.sessions.get_mut(id) {
            s.info.last_used_at = now;
            return Ok(s.info.clone());
        }
        let browser = inner.browser.as_ref().ok_or_else(|| anyhow!("browser not running"))?;
        let page = browser
            .new_page("about:blank")
            .await
            .with_context(|| format!("create browser page for session {id}"))?;
        let info = SessionInfo {
            id: id.to_string(),
            kind: kind.to_string(),
            label: label.to_string(),
            run_id: run_id.map(ToString::to_string),
            agent_id: agent_id.map(ToString::to_string),
            role: role.map(ToString::to_string),
            url: "about:blank".into(),
            title: String::new(),
            created_at: now.clone(),
            last_used_at: now,
        };
        inner.sessions.insert(id.to_string(), Session { info: info.clone(), page });
        Ok(info)
    }

    /// Ensure the operator's page (default Browser page session).
    pub async fn ensure_operator_session(&self) -> Result<SessionInfo> {
        self.ensure_session(OPERATOR_SESSION, "operator", None, None, None, "Operator browser").await
    }

    /// Ensure an agent's own page (`agent:<agent_id>`).
    pub async fn ensure_agent_session(&self, run_id: &str, agent_id: &str, role: &str) -> Result<SessionInfo> {
        let id = format!("{AGENT_SESSION_PREFIX}{agent_id}");
        let label = format!(
            "{} · {} · {}",
            if role.trim().is_empty() { "agent" } else { role.trim() },
            short(run_id, 8),
            short(agent_id, 8)
        );
        self.ensure_session(&id, "agent", Some(run_id), Some(agent_id), Some(role), &label).await
    }

    /// Ensure a session exists for viewing/streaming: `operator` is auto-created; agent
    /// sessions must already exist.
    pub async fn ensure_stream_session(&self, id: &str) -> Result<SessionInfo> {
        if id == OPERATOR_SESSION {
            return self.ensure_operator_session().await;
        }
        self.refresh_ports();
        let mut inner = self.inner.lock().await;
        if let Some(s) = inner.sessions.get_mut(id) {
            s.info.last_used_at = now_iso();
            return Ok(s.info.clone());
        }
        // If the browser is not running and this is an agent session, it cannot exist.
        if inner.browser.is_none() || !self.handler_alive.load(Ordering::SeqCst) {
            // Launching the browser does not create unknown agent pages.
            self.ensure_browser(&mut inner).await?;
        }
        if let Some(s) = inner.sessions.get(id) {
            return Ok(s.info.clone());
        }
        bail!("unknown browser session {id}")
    }

    async fn page_for(&self, id: &str) -> Result<(Page, SessionInfo)> {
        let mut inner = self.inner.lock().await;
        self.ensure_browser(&mut inner).await?;
        let session = inner
            .sessions
            .get_mut(id)
            .ok_or_else(|| anyhow!("unknown browser session {id}"))?;
        session.info.last_used_at = now_iso();
        Ok((session.page.clone(), session.info.clone()))
    }

    /// Replace a session's page with a fresh `about:blank` page (recovery from a timed-out or
    /// wedged navigation). Session id/kind/label are preserved; the old page is closed.
    async fn replace_page(&self, id: &str) -> Result<()> {
        let mut inner = self.inner.lock().await;
        let old = inner.sessions.get(id).map(|s| s.page.clone());
        let page = {
            let Some(browser) = inner.browser.as_ref() else {
                bail!("browser is not running");
            };
            browser
                .new_page("about:blank")
                .await
                .map_err(|e| anyhow!("could not create a replacement page: {e}"))?
        };
        if let Some(s) = inner.sessions.get_mut(id) {
            s.page = page;
            s.info.url = "about:blank".into();
            s.info.title.clear();
            s.info.last_used_at = now_iso();
        } else {
            bail!("unknown browser session {id}");
        }
        if let Some(old) = old {
            let _ = tokio::time::timeout(Duration::from_secs(3), old.close()).await;
        }
        Ok(())
    }

    async fn touch(&self, id: &str, url: &str, title: &str) {
        let mut inner = self.inner.lock().await;
        if let Some(s) = inner.sessions.get_mut(id) {
            s.info.url = url.to_string();
            s.info.title = title.to_string();
            s.info.last_used_at = now_iso();
        }
    }

    async fn page_state(page: &Page) -> (String, String) {
        let url = page.url().await.ok().flatten().unwrap_or_default();
        let title = page
            .evaluate("document.title")
            .await
            .ok()
            .and_then(|r| r.value().cloned())
            .and_then(|v| v.as_str().map(ToString::to_string))
            .unwrap_or_default();
        (url, title)
    }

    fn clear_eval_error(e: impl std::fmt::Display) -> anyhow::Error {
        let s = format!("{e:#}");
        anyhow!("page JavaScript failed: {s}")
    }

    async fn settle(page: &Page, wait_ms: u64) {
        // Give a click/submit/history action a moment to start; if it started a navigation, wait
        // for it to load (bounded), otherwise don't block.
        tokio::time::sleep(Duration::from_millis(120)).await;
        let _ = tokio::time::timeout(Duration::from_millis(wait_ms), page.wait_for_navigation()).await;
    }

    async fn press_page_key(page: &Page, key: &str) -> Result<()> {
        let key = normalize_key_name(key);
        if let Some(def) = get_key_definition(&key) {
            let mut cmd = DispatchKeyEventParams::builder();
            let down_type = if let Some(txt) = def.text {
                cmd = cmd.text(txt);
                DispatchKeyEventType::KeyDown
            } else if def.key.chars().count() == 1 {
                cmd = cmd.text(def.key);
                DispatchKeyEventType::KeyDown
            } else {
                DispatchKeyEventType::RawKeyDown
            };
            cmd = cmd
                .key(def.key)
                .code(def.code)
                .windows_virtual_key_code(def.key_code)
                .native_virtual_key_code(def.key_code);
            let down = cmd
                .clone()
                .r#type(down_type)
                .build()
                .map_err(|e| anyhow!("key event: {e}"))?;
            page.execute(down).await.map_err(|e| anyhow!("key press failed: {e}"))?;
            let up = cmd
                .r#type(DispatchKeyEventType::KeyUp)
                .build()
                .map_err(|e| anyhow!("key event: {e}"))?;
            page.execute(up).await.map_err(|e| anyhow!("key release failed: {e}"))?;
            return Ok(());
        }
        if key.chars().count() == 1 {
            page.execute(InsertTextParams::new(key.clone()))
                .await
                .map_err(|e| anyhow!("insert text failed: {e}"))?;
            return Ok(());
        }
        bail!(
            "unsupported key {key:?}; use Enter, Tab, Escape, Backspace, Delete, ArrowUp/Down/Left/Right, Home, End, PageUp, PageDown, Space, or a single character"
        )
    }

    async fn click_coords(&self, page: &Page, x: f64, y: f64, button: Option<&str>, click_count: Option<u32>) -> Result<()> {
        let button = match button.unwrap_or("left").trim().to_ascii_lowercase().as_str() {
            "left" | "" => MouseButton::Left,
            "right" => MouseButton::Right,
            "middle" => MouseButton::Middle,
            other => bail!("unsupported mouse button {other:?} (left|right|middle)"),
        };
        let count = click_count.unwrap_or(1).clamp(1, 3);
        let mv = DispatchMouseEventParams::builder()
            .r#type(DispatchMouseEventType::MouseMoved)
            .x(x)
            .y(y)
            .build()
            .map_err(|e| anyhow!("mouse event: {e}"))?;
        page.execute(mv).await.map_err(|e| anyhow!("mouse move failed: {e}"))?;
        for i in 1..=count {
            let down = DispatchMouseEventParams::builder()
                .r#type(DispatchMouseEventType::MousePressed)
                .x(x)
                .y(y)
                .button(button.clone())
                .click_count(i as i64)
                .build()
                .map_err(|e| anyhow!("mouse event: {e}"))?;
            page.execute(down).await.map_err(|e| anyhow!("mouse press failed: {e}"))?;
            let up = DispatchMouseEventParams::builder()
                .r#type(DispatchMouseEventType::MouseReleased)
                .x(x)
                .y(y)
                .button(button.clone())
                .click_count(i as i64)
                .build()
                .map_err(|e| anyhow!("mouse event: {e}"))?;
            page.execute(up).await.map_err(|e| anyhow!("mouse release failed: {e}"))?;
            if count > 1 && i < count {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        }
        Ok(())
    }

    /// Navigate a session to an already-validated URL.
    pub async fn navigate(&self, session: &str, url: &str, timeout_ms: Option<u64>) -> Result<Value> {
        let (page, _) = self.page_for(session).await?;
        let timeout = Duration::from_millis(timeout_ms.unwrap_or(20_000).clamp(1_000, 120_000));
        match tokio::time::timeout(timeout, page.goto(url)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                // Navigation errors are common for blocked/refused pages; report them with the
                // URL so the model/operator can see what happened.
                let (u, t) = Self::page_state(&page).await;
                self.touch(session, &u, &t).await;
                bail!("navigation to {url} failed: {e}");
            }
            Err(_) => {
                // `goto` waits for the `load` event and a timed-out navigation keeps its CDP
                // watcher, which can stall the next navigation on the same page. Recreate the
                // session's page so the session stays usable. (Chromium itself enforces a hard
                // 30 s navigation timeout; this is our own shorter bound.)
                let _ = self.replace_page(session).await;
                bail!("navigation to {url} timed out after {} ms; page was reset", timeout.as_millis())
            }
        }
        // `goto` resolves on load; give SPAs a tiny beat to set the title.
        tokio::time::sleep(Duration::from_millis(80)).await;
        let (u, t) = Self::page_state(&page).await;
        self.touch(session, &u, &t).await;
        Ok(json!({"ok": true, "url": u, "title": t}))
    }

    /// Snapshot: page text + interactive elements with `eN` refs (stored as `data-lh-ref`).
    pub async fn snapshot(&self, session: &str, max_text: usize, include_text: bool) -> Result<Value> {
        let (page, _) = self.page_for(session).await?;
        let max_text = max_text.clamp(100, 20_000);
        let js = snapshot_js(max_text, include_text);
        let res = tokio::time::timeout(Duration::from_secs(15), page.evaluate(js))
            .await
            .map_err(|_| anyhow!("snapshot timed out"))?
            .map_err(Self::clear_eval_error)?;
        let raw = res.value().and_then(|v| v.as_str()).unwrap_or("");
        let mut v: Value = serde_json::from_str(raw)
            .map_err(|e| anyhow!("snapshot returned invalid JSON: {e}"))?;
        if let Some(obj) = v.as_object_mut() {
            obj.insert("ok".into(), json!(true));
        }
        let url = v.get("url").and_then(Value::as_str).unwrap_or("").to_string();
        let title = v.get("title").and_then(Value::as_str).unwrap_or("").to_string();
        self.touch(session, &url, &title).await;
        Ok(v)
    }

    /// Click an element (ref / CSS selector) or viewport coordinates.
    pub async fn click(
        &self,
        session: &str,
        target: Option<&str>,
        x: Option<f64>,
        y: Option<f64>,
        button: Option<&str>,
        click_count: Option<u32>,
    ) -> Result<Value> {
        let (page, _) = self.page_for(session).await?;
        let (px, py) = if let Some(t) = target.map(str::trim).filter(|s| !s.is_empty()) {
            let sel = selector_for_target(t)?;
            let el = page
                .find_element(sel)
                .await
                .map_err(|_| anyhow!("element {t:?} not found; take a new browser_snapshot and use its current ref or a CSS selector"))?;
            // `clickable_point` reports the element's current viewport-relative quads and does
            // NOT scroll; scroll it into view first (like Element::click does) so off-screen
            // elements get real coordinates.
            el.scroll_into_view()
                .await
                .map_err(|e| anyhow!("could not scroll {t:?} into view: {e}"))?;
            tokio::time::sleep(Duration::from_millis(60)).await;
            let p = el
                .clickable_point()
                .await
                .map_err(|e| anyhow!("element {t:?} has no clickable point: {e}"))?;
            (p.x, p.y)
        } else if let (Some(x), Some(y)) = (x, y) {
            (x, y)
        } else {
            bail!("browser_click needs a target (ref or CSS selector) or x and y coordinates");
        };
        self.click_coords(&page, px, py, button, click_count).await?;
        Self::settle(&page, 1_200).await;
        let (u, t) = Self::page_state(&page).await;
        self.touch(session, &u, &t).await;
        Ok(json!({"ok": true, "url": u, "title": t}))
    }

    /// Operator UI click at viewport coordinates (no settle; frames stream the result).
    pub async fn click_at(&self, session: &str, x: f64, y: f64) -> Result<()> {
        let (page, _) = self.page_for(session).await?;
        self.click_coords(&page, x, y, Some("left"), Some(1)).await?;
        let (u, t) = Self::page_state(&page).await;
        self.touch(session, &u, &t).await;
        Ok(())
    }

    /// Type `text` into an element (ref / CSS selector). Clears the field first by default;
    /// `submit` presses Enter afterwards.
    pub async fn type_text(
        &self,
        session: &str,
        target: &str,
        text: &str,
        clear: bool,
        submit: bool,
    ) -> Result<Value> {
        let (page, _) = self.page_for(session).await?;
        let sel = selector_for_target(target)?;
        let el = page.find_element(sel.clone()).await.map_err(|_| {
            anyhow!("element {target:?} not found; take a new browser_snapshot and use its current ref or a CSS selector")
        })?;
        el.click().await.map_err(|e| anyhow!("could not focus {target:?}: {e}"))?;
        if clear {
            let sel_json = serde_json::to_string(&sel)?;
            let js = format!(
                "(() => {{ const el = document.querySelector({sel_json}); if (!el) return false; el.focus(); try {{ if (typeof el.select === 'function') el.select(); else if (el.isContentEditable) {{ const r = document.createRange(); r.selectNodeContents(el); const s = window.getSelection(); s.removeAllRanges(); s.addRange(r); }} }} catch (e) {{}} return true; }})()"
            );
            let _ = page.evaluate(js).await;
        }
        page.execute(InsertTextParams::new(text.to_string()))
            .await
            .map_err(|e| anyhow!("typing failed: {e}"))?;
        if submit {
            Self::press_page_key(&page, "Enter").await?;
        }
        Self::settle(&page, if submit { 1_200 } else { 200 }).await;
        let (u, t) = Self::page_state(&page).await;
        self.touch(session, &u, &t).await;
        Ok(json!({"ok": true, "url": u, "title": t}))
    }

    /// Insert text into the currently focused element (operator keyboard input).
    pub async fn insert_text(&self, session: &str, text: &str) -> Result<()> {
        let (page, _) = self.page_for(session).await?;
        page.execute(InsertTextParams::new(text.to_string()))
            .await
            .map_err(|e| anyhow!("insert text failed: {e}"))?;
        Ok(())
    }

    /// Operator keyboard input: printable/single characters are inserted as text; named keys
    /// (Enter, Tab, Backspace, arrows, …) are dispatched as key events. No settle/wait — the
    /// frame stream shows the result.
    pub async fn input_key(&self, session: &str, key: &str) -> Result<()> {
        let (page, _) = self.page_for(session).await?;
        let key = normalize_key_name(key);
        if key.chars().count() == 1 && get_key_definition(&key).is_none() {
            page.execute(InsertTextParams::new(key))
                .await
                .map_err(|e| anyhow!("insert text failed: {e}"))?;
        } else if key.chars().count() == 1 && get_key_definition(&key).is_some() {
            // A printable key that maps to a key definition: let the page receive a real key
            // event (and its text) so input handlers / keydown listeners fire.
            Self::press_page_key(&page, &key).await?;
        } else {
            Self::press_page_key(&page, &key).await?;
        }
        Ok(())
    }

    /// Press a key on the page (special key name or single character).
    pub async fn press_key(&self, session: &str, key: &str) -> Result<Value> {
        let (page, _) = self.page_for(session).await?;
        Self::press_page_key(&page, key).await?;
        Self::settle(&page, 1_200).await;
        let (u, t) = Self::page_state(&page).await;
        self.touch(session, &u, &t).await;
        Ok(json!({"ok": true, "url": u, "title": t}))
    }

    /// Wheel scroll at (x,y) (defaults: viewport centre).
    pub async fn wheel(&self, session: &str, dy: f64, dx: f64, x: Option<f64>, y: Option<f64>) -> Result<()> {
        let (page, _) = self.page_for(session).await?;
        let (px, py) = point_for_wheel(x, y, self.width, self.height);
        let ev = DispatchMouseEventParams::builder()
            .r#type(DispatchMouseEventType::MouseWheel)
            .x(px)
            .y(py)
            .delta_x(dx)
            .delta_y(dy)
            .build()
            .map_err(|e| anyhow!("wheel event: {e}"))?;
        page.execute(ev).await.map_err(|e| anyhow!("scroll failed: {e}"))?;
        Ok(())
    }

    /// Scroll the page (or an element into view). Uses the wheel at the given coordinates (or
    /// viewport centre); `selector` scrolls that element into view.
    pub async fn scroll(
        &self,
        session: &str,
        dy: f64,
        dx: f64,
        x: Option<f64>,
        y: Option<f64>,
        selector: Option<&str>,
    ) -> Result<Value> {
        let (page, _) = self.page_for(session).await?;
        if let Some(sel) = selector.map(str::trim).filter(|s| !s.is_empty()) {
            let sel_json = serde_json::to_string(sel)?;
            let js = format!(
                "(() => {{ const el = document.querySelector({sel_json}); if (!el) return false; el.scrollIntoView({{block: 'center', inline: 'nearest'}}); return true; }})()"
            );
            let res = page.evaluate(js).await.map_err(Self::clear_eval_error)?;
            if res.value() != Some(&Value::Bool(true)) {
                bail!("element {sel:?} not found for scroll");
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
            let (u, t) = Self::page_state(&page).await;
            self.touch(session, &u, &t).await;
            return Ok(json!({"ok": true}));
        }
        self.wheel(session, dy, dx, x, y).await?;
        tokio::time::sleep(Duration::from_millis(120)).await;
        let (u, t) = Self::page_state(&page).await;
        self.touch(session, &u, &t).await;
        Ok(json!({"ok": true}))
    }

    /// Evaluate a JavaScript expression in the page. The result is bounded to 32 KiB of JSON.
    ///
    /// Handles expressions, promises (awaited), arrow functions and async functions; a JS
    /// exception is reported as an error with the exception description. `null`/`undefined`/
    /// `NaN` become JSON `null`.
    pub async fn eval(&self, session: &str, expression: &str, _await_promise: bool) -> Result<Value> {
        if expression.len() > 32_768 {
            bail!("expression too large (max 32768 bytes)");
        }
        let (page, _) = self.page_for(session).await?;
        let value = tokio::time::timeout(Duration::from_secs(20), eval_js(&page, expression))
            .await
            .map_err(|_| anyhow!("JavaScript evaluation timed out after 20s"))??;
        let type_name = match &value {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        };
        let serialized = serde_json::to_string(&value).unwrap_or_default();
        let (value, truncated) = if serialized.len() > 32_768 {
            // Truncate on a UTF-8 char boundary: page JSON can contain multibyte text.
            let mut end = 32_768;
            while end > 0 && !serialized.is_char_boundary(end) {
                end -= 1;
            }
            (json!({"truncated": true, "preview": &serialized[..end]}), true)
        } else {
            (value, false)
        };
        Ok(json!({"ok": true, "type": type_name, "value": value, "truncated": truncated}))
    }

    /// Wait for a CSS selector (up to `timeout_ms`) and/or sleep `ms`.
    pub async fn wait(
        &self,
        session: &str,
        selector: Option<&str>,
        ms: Option<u64>,
        timeout_ms: Option<u64>,
    ) -> Result<Value> {
        let (page, _) = self.page_for(session).await?;
        let selector = selector.map(str::trim).filter(|s| !s.is_empty());
        if let Some(sel) = selector {
            let sel_json = serde_json::to_string(sel)?;
            let js = format!("!!document.querySelector({sel_json})");
            let timeout = Duration::from_millis(timeout_ms.unwrap_or(5_000).clamp(100, 120_000));
            let deadline = Instant::now() + timeout;
            loop {
                let found = page
                    .evaluate(js.as_str())
                    .await
                    .ok()
                    .and_then(|r| r.value().cloned())
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if found {
                    break;
                }
                if Instant::now() >= deadline {
                    bail!(
                        "timed out after {} ms waiting for selector {sel:?}",
                        timeout.as_millis()
                    );
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        if let Some(ms) = ms {
            tokio::time::sleep(Duration::from_millis(ms.clamp(0, 60_000))).await;
        }
        let (u, t) = Self::page_state(&page).await;
        self.touch(session, &u, &t).await;
        Ok(json!({"ok": true, "found": selector.is_some() || ms.is_none()}))
    }

    /// Capture a PNG screenshot of the session's page.
    pub async fn screenshot_png(&self, session: &str, full_page: bool) -> Result<FrameShot> {
        let (page, _) = self.page_for(session).await?;
        let params = ScreenshotParams::builder()
            .format(CaptureScreenshotFormat::Png)
            .full_page(full_page)
            .build();
        let bytes = tokio::time::timeout(Duration::from_secs(20), page.screenshot(params))
            .await
            .map_err(|_| anyhow!("screenshot timed out"))?
            .map_err(|e| anyhow!("screenshot failed: {e}"))?;
        let (width, height) = image_dimensions(&bytes).unwrap_or((self.width, self.height));
        let (url, title) = Self::page_state(&page).await;
        self.touch(session, &url, &title).await;
        Ok(FrameShot { bytes, width, height, url, title })
    }

    /// Capture a JPEG frame of the session's viewport (used by the Browser page stream).
    pub async fn screenshot_jpeg(&self, session: &str, quality: u8) -> Result<FrameShot> {
        let (page, _) = self.page_for(session).await?;
        let quality = quality.clamp(20, 100) as i64;
        let params = ScreenshotParams::builder()
            .format(CaptureScreenshotFormat::Jpeg)
            .quality(quality)
            .full_page(false)
            .build();
        let bytes = tokio::time::timeout(Duration::from_secs(15), page.screenshot(params))
            .await
            .map_err(|_| anyhow!("frame capture timed out"))?
            .map_err(|e| anyhow!("frame capture failed: {e}"))?;
        let (width, height) = image_dimensions(&bytes).unwrap_or((self.width, self.height));
        let (url, title) = Self::page_state(&page).await;
        self.touch(session, &url, &title).await;
        Ok(FrameShot { bytes, width, height, url, title })
    }

    /// Run a history action (`back` | `forward` | `reload`).
    pub async fn history(&self, session: &str, action: &str) -> Result<Value> {
        let (page, _) = self.page_for(session).await?;
        match action.trim().to_ascii_lowercase().as_str() {
            "back" => {
                page.evaluate("history.back()").await.map_err(Self::clear_eval_error)?;
            }
            "forward" => {
                page.evaluate("history.forward()").await.map_err(Self::clear_eval_error)?;
            }
            "reload" => {
                page.reload().await.map_err(|e| anyhow!("reload failed: {e}"))?;
            }
            other => bail!("unsupported history action {other:?} (back|forward|reload)"),
        }
        Self::settle(&page, 1_500).await;
        let (u, t) = Self::page_state(&page).await;
        self.touch(session, &u, &t).await;
        Ok(json!({"ok": true, "url": u, "title": t}))
    }

    /// Close every agent session belonging to a run (called when the run becomes terminal so
    /// pages/browser memory do not accumulate after a run ends). The operator page is kept.
    /// Returns the number of sessions closed.
    pub async fn close_run_sessions(&self, run_id: &str) -> usize {
        let mut inner = self.inner.lock().await;
        let ids: Vec<String> = inner
            .sessions
            .iter()
            .filter(|(_, s)| s.info.kind == "agent" && s.info.run_id.as_deref() == Some(run_id))
            .map(|(id, _)| id.clone())
            .collect();
        let mut pages = Vec::new();
        for id in &ids {
            if let Some(s) = inner.sessions.remove(id) {
                pages.push(s.page);
            }
        }
        drop(inner);
        let n = ids.len();
        for page in pages {
            let _ = tokio::time::timeout(Duration::from_secs(3), page.close()).await;
        }
        n
    }

    /// Close one session's page. The operator page can be recreated later.
    pub async fn close_session(&self, session: &str) -> Result<()> {
        let mut inner = self.inner.lock().await;
        let Some(s) = inner.sessions.remove(session) else {
            return Ok(());
        };
        let _ = s.page.close().await;
        Ok(())
    }

    /// Shut the browser and egress proxy down (used on server shutdown / tests).
    pub async fn shutdown(&self) {
        let mut inner = self.inner.lock().await;
        if let Some(h) = inner.handler_task.take() {
            h.abort();
        }
        if let Some(mut b) = inner.browser.take() {
            let _ = b.close().await;
            let _ = b.kill().await;
        }
        if let Some(p) = inner.proxy.take() {
            p.stop();
        }
        inner.sessions.clear();
        self.handler_alive.store(false, Ordering::SeqCst);
    }
}

/// The JavaScript that builds the `browser_snapshot` payload.
fn snapshot_js(max_text: usize, include_text: bool) -> String {
    format!(
        r#"(() => {{
  const maxText = {max_text};
  const includeText = {include_text};
  const visible = (el) => {{
    const r = el.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) return false;
    const s = getComputedStyle(el);
    return s.display !== 'none' && s.visibility !== 'hidden' && Number(s.opacity) !== 0;
  }};
  document.querySelectorAll('[data-lh-ref]').forEach((e) => e.removeAttribute('data-lh-ref'));
  const sel = 'a,button,input,select,textarea,[role="button"],[role="link"],[role="tab"],[role="menuitem"],[role="checkbox"],[role="radio"],[role="switch"],[contenteditable="true"],[onclick],[tabindex]:not([tabindex="-1"])';
  const seen = new Set();
  const elements = [];
  let n = 0;
  let total = 0;
  for (const el of Array.from(document.querySelectorAll(sel))) {{
    if (seen.has(el) || !visible(el)) continue;
    seen.add(el);
    const tag = el.tagName.toLowerCase();
    if (tag === 'input' && (el.type === 'hidden')) continue;
    total += 1;
    if (elements.length >= 150) continue;
    n += 1;
    const ref = 'e' + n;
    el.setAttribute('data-lh-ref', ref);
    const r = el.getBoundingClientRect();
    const pick = (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim();
    const item = {{
      ref, tag,
      x: Math.round(r.x * 10) / 10,
      y: Math.round(r.y * 10) / 10,
      width: Math.round(r.width * 10) / 10,
      height: Math.round(r.height * 10) / 10,
    }};
    const role = el.getAttribute('role');
    if (role) item.role = role;
    if (tag === 'a') {{
      const href = el.getAttribute('href');
      if (href) item.href = href.slice(0, 300);
      if (pick) item.text = pick.slice(0, 120);
    }} else if (tag === 'button') {{
      item.type = el.getAttribute('type') || 'button';
      const name = (el.getAttribute('aria-label') || el.getAttribute('title') || pick || el.getAttribute('value') || '').trim();
      if (name) item.text = name.slice(0, 120);
    }} else if (tag === 'input' || tag === 'textarea' || tag === 'select') {{
      item.type = el.getAttribute('type') || tag;
      const name = el.getAttribute('aria-label') || el.getAttribute('name') || el.getAttribute('placeholder') || el.getAttribute('id') || '';
      if (name) item.name = name.slice(0, 120);
      const ph = el.getAttribute('placeholder');
      if (ph) item.placeholder = ph.slice(0, 120);
      if (tag === 'input' || tag === 'textarea') {{
        if (typeof el.value === 'string' && el.value) item.value = el.value.slice(0, 120);
        item.checked = !!el.checked;
      }}
      if (el.disabled) item.disabled = true;
    }} else {{
      const name = (el.getAttribute('aria-label') || el.getAttribute('title') || pick || '').trim();
      if (name) item.text = name.slice(0, 120);
      if (el.isContentEditable) item.type = 'contenteditable';
    }}
    elements.push(item);
  }}
  let bodyText = '';
  if (includeText && document.body) {{
    bodyText = (document.body.innerText || '').replace(/\n{{3,}}/g, '\n\n').trim();
  }}
  return JSON.stringify({{
    url: location.href,
    title: document.title,
    text: bodyText.slice(0, maxText),
    text_len: bodyText.length,
    truncated: bodyText.length > maxText,
    elements,
    count: elements.length,
    elements_total: total,
    elements_truncated: total > elements.length,
  }});
}})()"#,
        max_text = max_text,
        include_text = if include_text { "true" } else { "false" },
    )
}

/// Parse image dimensions from PNG/JPEG bytes (best effort).
pub fn image_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    // PNG: signature + IHDR (width/height big-endian at 16..24).
    if bytes.len() >= 24 && &bytes[..8] == b"\x89PNG\r\n\x1a\n" {
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if w > 0 && h > 0 {
            return Some((w, h));
        }
    }
    // JPEG: scan markers for a SOFn frame header.
    if bytes.len() > 4 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        let mut i = 2usize;
        while i + 9 < bytes.len() {
            if bytes[i] != 0xFF {
                i += 1;
                continue;
            }
            let marker = bytes[i + 1];
            if marker == 0xD8 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
                i += 2;
                continue;
            }
            if marker == 0xDA || marker == 0xD9 {
                break;
            }
            let len = u16::from_be_bytes([bytes[i + 2], bytes[i + 3]]) as usize;
            if len < 2 || i + 2 + len > bytes.len() {
                break;
            }
            let is_sof = matches!(marker, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF);
            if is_sof && i + 9 <= bytes.len() {
                let h = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
                let w = u16::from_be_bytes([bytes[i + 7], bytes[i + 8]]) as u32;
                if w > 0 && h > 0 {
                    return Some((w, h));
                }
            }
            i += 2 + len;
        }
    }
    None
}
