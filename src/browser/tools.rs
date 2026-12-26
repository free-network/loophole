//! Agent-facing `tools.browser_*` handlers.
//!
//! Tool definitions and dispatch live in `src/agent_mcp/tools.rs`; navigation policy and the
//! pre-tool hook rules in `src/subnet/policy.rs`. The handlers call `AppState::browser` (see
//! [`super::manager`]). Every handler resolves the caller's own `agent:<agent_id>` session via
//! [`super::manager::BrowserManager::ensure_agent_session`] and uses the policy helpers in
//! [`super::policy`] to validate navigation targets before calling the manager.
//!
//! Security invariants enforced here (not trusted from the model):
//! * only `worker`/`reverse` agents on the `tools` server may use browser tools (the retester,
//!   goals and planner roles never get them; the policy hook + MCP dispatch also deny them);
//! * every `browser_navigate` URL is re-validated with
//!   [`super::policy::validate_agent_navigation`] before the manager is called, so a direct
//!   `/api/agent/tool` call cannot bypass the hook (the egress proxy is defense-in-depth);
//! * screenshots are written only inside the caller's run workspace under
//!   `browser/screenshots/` (no absolute paths, `..`, symlinks or other directories);
//! * page text/DOM/eval output/elements are untrusted data; nothing returned here is executed.

use serde_json::{json, Value};

use crate::agent_mcp::tools::{
    ok, run_workspace_key, safe_workspace_path, workspace_for, Caller, ToolFailure, ToolReply,
};
use crate::state::AppState;

use super::policy::{allow_hosts_from_args, testnet_loopback_ports, validate_agent_navigation};

/// Names of the agent-facing browser tools, in registry order.
pub const TOOL_NAMES: &[&str] = &[
    "browser_navigate",
    "browser_snapshot",
    "browser_click",
    "browser_type",
    "browser_press",
    "browser_scroll",
    "browser_eval",
    "browser_screenshot",
    "browser_wait",
];

const MAX_URL_BYTES: usize = 8192;
const MAX_TARGET_CHARS: usize = 1000;
const MAX_KEY_BYTES: usize = 64;
const MAX_TEXT_BYTES: usize = 100_000;
const MAX_EXPRESSION_BYTES: usize = 32_768;
const MAX_WAIT_MS: u64 = 60_000;

// ---------------------------------------------------------------------------
// Argument helpers (locals: no panics on malformed JSON)
// ---------------------------------------------------------------------------

fn opt_string(args: &Value, key: &str) -> Result<Option<String>, ToolFailure> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let t = s.trim();
            Ok(if t.is_empty() { None } else { Some(t.to_string()) })
        }
        Some(_) => Err(ToolFailure::error(format!("argument '{key}' must be a string"))),
    }
}

fn required_string(args: &Value, key: &str) -> Result<String, ToolFailure> {
    match args.get(key) {
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                Err(ToolFailure::error(format!(
                    "argument '{key}' must not be empty"
                )))
            } else {
                Ok(t.to_string())
            }
        }
        None | Some(Value::Null) => Err(ToolFailure::error(format!(
            "missing required argument '{key}' (non-empty string)"
        ))),
        Some(_) => Err(ToolFailure::error(format!("argument '{key}' must be a string"))),
    }
}

fn opt_u64(args: &Value, key: &str) -> Result<Option<u64>, ToolFailure> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            ToolFailure::error(format!("argument '{key}' must be a non-negative integer"))
        }),
    }
}

fn opt_f64(args: &Value, key: &str) -> Result<Option<f64>, ToolFailure> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let n = v
                .as_f64()
                .ok_or_else(|| ToolFailure::error(format!("argument '{key}' must be a number")))?;
            if !n.is_finite() {
                return Err(ToolFailure::error(format!(
                    "argument '{key}' must be a finite number"
                )));
            }
            Ok(Some(n))
        }
    }
}

fn opt_bool(args: &Value, key: &str) -> Result<Option<bool>, ToolFailure> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| ToolFailure::error(format!("argument '{key}' must be a boolean"))),
    }
}

// ---------------------------------------------------------------------------
// Caller / session helpers
// ---------------------------------------------------------------------------

/// Browser tools are exposed only to worker/reverse agents on the `tools` MCP server.
/// Policy + dispatch already enforce this; check again here so a direct handler call can
/// never launch a browser session for another role.
fn ensure_browser_role(caller: &Caller) -> Result<(), ToolFailure> {
    if caller.server_role != "tools" || !matches!(caller.agent_role.as_str(), "worker" | "reverse") {
        return Err(ToolFailure::denied(format!(
            "browser tools are only available to worker/reverse agents on the tools server (caller role: {}/{})",
            caller.server_role, caller.agent_role
        )));
    }
    Ok(())
}

/// The caller's own `agent:<agent_id>` browser page (created lazily on first use).
async fn session_for(state: &AppState, caller: &Caller) -> Result<String, ToolFailure> {
    let info = state
        .browser
        .ensure_agent_session(&caller.run_id, &caller.agent_id, &caller.agent_role)
        .await
        .map_err(|e| ToolFailure::error(format!("browser unavailable: {e:#}")))?;
    Ok(info.id)
}

fn browser_err(e: anyhow::Error) -> ToolFailure {
    ToolFailure::error(format!("{e:#}"))
}

/// Workspace-relative screenshot path confined to `browser/screenshots/`.
fn screenshot_rel_path(args: &Value) -> Result<String, ToolFailure> {
    let raw = match args.get("path") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
        Some(_) => return Err(ToolFailure::error("argument 'path' must be a string")),
    };
    let Some(raw) = raw else {
        let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S-%3f");
        return Ok(format!("browser/screenshots/shot-{ts}.png"));
    };
    if raw.len() > 240 {
        return Err(ToolFailure::error("path is too long (max 240 chars)"));
    }
    if raw.contains('\0') {
        return Err(ToolFailure::error("path contains a NUL byte"));
    }
    if raw.contains('\\') {
        return Err(ToolFailure::error(
            "path must use '/' separators (backslashes are not allowed)",
        ));
    }
    if raw.starts_with('/') {
        return Err(ToolFailure::error(
            "path must be relative to the run workspace (no leading '/'); use e.g. browser/screenshots/login.png",
        ));
    }
    let raw = raw.strip_prefix("./").unwrap_or(&raw);
    let parts: Vec<&str> = raw.split('/').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() || parts.iter().any(|p| *p == "." || *p == "..") {
        return Err(ToolFailure::error(
            "path must name a .png file inside browser/screenshots/ (no '.' or '..' segments)",
        ));
    }
    let rel = if parts.len() == 1 {
        // A bare filename is placed in the screenshots directory.
        format!("browser/screenshots/{}", parts[0])
    } else if parts[0] == "browser" && parts.len() >= 3 && parts[1] == "screenshots" {
        parts.join("/")
    } else {
        return Err(ToolFailure::error(
            "path for browser_screenshot must be under browser/screenshots/ (e.g. browser/screenshots/login.png) or a bare filename; other workspace directories are not allowed",
        ));
    };
    if !rel.to_ascii_lowercase().ends_with(".png") {
        return Err(ToolFailure::error(format!(
            "screenshot path {rel:?} must end in .png"
        )));
    }
    Ok(rel)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `browser_navigate(url, allow_hosts?, timeout_ms?)` -> `{ok, url, title}`.
pub(crate) async fn handle_navigate(
    state: &AppState,
    caller: &Caller,
    args: &Value,
) -> Result<ToolReply, ToolFailure> {
    ensure_browser_role(caller)?;
    let url = required_string(args, "url")?;
    if url.len() > MAX_URL_BYTES {
        return Err(ToolFailure::error(format!(
            "url is too long ({} bytes; max {MAX_URL_BYTES})",
            url.len()
        )));
    }
    let allow_hosts = allow_hosts_from_args(args)
        .map_err(|e| ToolFailure::error(format!("allow_hosts: {e}")))?;
    // Refresh the egress proxy's lab-testnet port allowlist, then validate the target with
    // the shared policy (same rules as the pre-tool hook and the proxy).
    state.browser.refresh_ports();
    let ports = testnet_loopback_ports(state);
    let target = validate_agent_navigation(&url, &allow_hosts, &ports)
        .map_err(ToolFailure::denied)?;
    let timeout_ms = opt_u64(args, "timeout_ms")?;
    let session = session_for(state, caller).await?;
    let res = state
        .browser
        .navigate(&session, &target.url, timeout_ms)
        .await
        .map_err(browser_err)?;
    ok(res)
}

/// `browser_snapshot(max_text?, include_text?)` -> element refs + page text.
pub(crate) async fn handle_snapshot(
    state: &AppState,
    caller: &Caller,
    args: &Value,
) -> Result<ToolReply, ToolFailure> {
    ensure_browser_role(caller)?;
    let max_text = opt_u64(args, "max_text")?.unwrap_or(6_000).clamp(100, 20_000) as usize;
    let include_text = opt_bool(args, "include_text")?.unwrap_or(true);
    let session = session_for(state, caller).await?;
    let res = state
        .browser
        .snapshot(&session, max_text, include_text)
        .await
        .map_err(browser_err)?;
    ok(res)
}

/// `browser_click(target? | x+y, button?, click_count?)` -> `{ok, url, title}`.
pub(crate) async fn handle_click(
    state: &AppState,
    caller: &Caller,
    args: &Value,
) -> Result<ToolReply, ToolFailure> {
    ensure_browser_role(caller)?;
    let target = opt_string(args, "target")?;
    if target.as_deref().map(str::len).unwrap_or(0) > MAX_TARGET_CHARS {
        return Err(ToolFailure::error(format!(
            "target is too long (max {MAX_TARGET_CHARS} chars)"
        )));
    }
    let x = opt_f64(args, "x")?;
    let y = opt_f64(args, "y")?;
    match (&target, x, y) {
        (Some(_), None, None) => {}
        (None, Some(_), Some(_)) => {}
        (Some(_), _, _) => {
            return Err(ToolFailure::error(
                "pass either target (ref or CSS selector) or both x and y coordinates, not both",
            ))
        }
        _ => {
            return Err(ToolFailure::error(
                "browser_click needs a target (snapshot ref like e3 or @e3, or a CSS selector) or both x and y viewport coordinates",
            ))
        }
    }
    let button = opt_string(args, "button")?.map(|b| b.to_ascii_lowercase());
    if let Some(b) = &button {
        if !matches!(b.as_str(), "left" | "right" | "middle") {
            return Err(ToolFailure::error(format!(
                "unsupported mouse button {b:?} (use left, right or middle)"
            )));
        }
    }
    let click_count = match opt_u64(args, "click_count")? {
        Some(n) if (1..=3).contains(&n) => Some(n as u32),
        Some(n) => {
            return Err(ToolFailure::error(format!(
                "click_count must be 1, 2 or 3 (got {n})"
            )))
        }
        None => None,
    };
    let session = session_for(state, caller).await?;
    let res = state
        .browser
        .click(
            &session,
            target.as_deref(),
            x,
            y,
            button.as_deref(),
            click_count,
        )
        .await
        .map_err(browser_err)?;
    ok(res)
}

/// `browser_type(target, text, clear?, submit?)` -> `{ok, url, title}`.
pub(crate) async fn handle_type(
    state: &AppState,
    caller: &Caller,
    args: &Value,
) -> Result<ToolReply, ToolFailure> {
    ensure_browser_role(caller)?;
    let target = required_string(args, "target")?;
    if target.len() > MAX_TARGET_CHARS {
        return Err(ToolFailure::error(format!(
            "target is too long (max {MAX_TARGET_CHARS} chars)"
        )));
    }
    let text = match args.get("text") {
        Some(Value::String(s)) => s.clone(),
        None | Some(Value::Null) => {
            return Err(ToolFailure::error(
                "missing required argument 'text' (string; may be empty to clear the field)",
            ))
        }
        Some(_) => return Err(ToolFailure::error("argument 'text' must be a string")),
    };
    if text.len() > MAX_TEXT_BYTES {
        return Err(ToolFailure::error(format!(
            "text is too large ({} bytes; max {MAX_TEXT_BYTES})",
            text.len()
        )));
    }
    let clear = opt_bool(args, "clear")?.unwrap_or(true);
    let submit = opt_bool(args, "submit")?.unwrap_or(false);
    let session = session_for(state, caller).await?;
    let res = state
        .browser
        .type_text(&session, &target, &text, clear, submit)
        .await
        .map_err(browser_err)?;
    ok(res)
}

/// `browser_press(key)` -> `{ok, url, title}`.
pub(crate) async fn handle_press(
    state: &AppState,
    caller: &Caller,
    args: &Value,
) -> Result<ToolReply, ToolFailure> {
    ensure_browser_role(caller)?;
    let key = required_string(args, "key")?;
    if key.len() > MAX_KEY_BYTES {
        return Err(ToolFailure::error(format!(
            "key is too long (max {MAX_KEY_BYTES} bytes; use a key name or a single character)"
        )));
    }
    let session = session_for(state, caller).await?;
    let res = state
        .browser
        .press_key(&session, &key)
        .await
        .map_err(browser_err)?;
    ok(res)
}

/// `browser_scroll(direction?+amount? | dy?+dx?, x?, y?, selector?)` -> `{ok}`.
pub(crate) async fn handle_scroll(
    state: &AppState,
    caller: &Caller,
    args: &Value,
) -> Result<ToolReply, ToolFailure> {
    ensure_browser_role(caller)?;
    let selector = opt_string(args, "selector")?;
    if selector.as_deref().map(str::len).unwrap_or(0) > MAX_TARGET_CHARS {
        return Err(ToolFailure::error(format!(
            "selector is too long (max {MAX_TARGET_CHARS} chars)"
        )));
    }
    let direction = opt_string(args, "direction")?.map(|d| d.to_ascii_lowercase());
    if let Some(d) = &direction {
        if !matches!(d.as_str(), "up" | "down" | "left" | "right") {
            return Err(ToolFailure::error(format!(
                "unsupported scroll direction {d:?} (use up, down, left or right)"
            )));
        }
    }
    let amount = opt_f64(args, "amount")?.unwrap_or(600.0);
    let dy_arg = opt_f64(args, "dy")?;
    let dx_arg = opt_f64(args, "dx")?;
    let (dy, dx) = if let Some(dir) = direction.as_deref() {
        if dy_arg.is_some() || dx_arg.is_some() {
            return Err(ToolFailure::error(
                "pass either direction+amount or dy/dx, not both",
            ));
        }
        if !(amount > 0.0 && amount <= 1_000_000.0) {
            return Err(ToolFailure::error(
                "amount must be greater than 0 and at most 1000000",
            ));
        }
        match dir {
            "down" => (amount, 0.0),
            "up" => (-amount, 0.0),
            "right" => (0.0, amount),
            "left" => (0.0, -amount),
            _ => unreachable!("direction validated above"),
        }
    } else {
        // Raw wheel deltas. `amount` alone acts as a downward scroll.
        let dy = match dy_arg {
            Some(v) => v,
            None if dx_arg.is_none() => amount,
            None => 0.0,
        };
        let dx = dx_arg.unwrap_or(0.0);
        (dy, dx)
    };
    let x = opt_f64(args, "x")?;
    let y = opt_f64(args, "y")?;
    let session = session_for(state, caller).await?;
    let res = state
        .browser
        .scroll(&session, dy, dx, x, y, selector.as_deref())
        .await
        .map_err(browser_err)?;
    ok(res)
}

/// `browser_eval(expression, await_promise?)` -> `{ok, type, value, truncated}`.
pub(crate) async fn handle_eval(
    state: &AppState,
    caller: &Caller,
    args: &Value,
) -> Result<ToolReply, ToolFailure> {
    ensure_browser_role(caller)?;
    let expression = match args.get("expression") {
        Some(Value::String(s)) => {
            if s.trim().is_empty() {
                return Err(ToolFailure::error(
                    "argument 'expression' must not be empty",
                ));
            }
            s.clone()
        }
        None | Some(Value::Null) => {
            return Err(ToolFailure::error(
                "missing required argument 'expression' (JavaScript string)",
            ))
        }
        Some(_) => return Err(ToolFailure::error("argument 'expression' must be a string")),
    };
    if expression.len() > MAX_EXPRESSION_BYTES {
        return Err(ToolFailure::error(format!(
            "expression is too large ({} bytes; max {MAX_EXPRESSION_BYTES})",
            expression.len()
        )));
    }
    let await_promise = opt_bool(args, "await_promise")?.unwrap_or(true);
    let session = session_for(state, caller).await?;
    let res = state
        .browser
        .eval(&session, &expression, await_promise)
        .await
        .map_err(browser_err)?;
    ok(res)
}

/// `browser_screenshot(path?, full_page?)` -> saved workspace PNG metadata.
pub(crate) async fn handle_screenshot(
    state: &AppState,
    caller: &Caller,
    args: &Value,
) -> Result<ToolReply, ToolFailure> {
    ensure_browser_role(caller)?;
    let full_page = opt_bool(args, "full_page")?.unwrap_or(false);
    let rel = screenshot_rel_path(args)?;
    let session = session_for(state, caller).await?;
    let shot = state
        .browser
        .screenshot_png(&session, full_page)
        .await
        .map_err(browser_err)?;
    let ws = workspace_for(state, &run_workspace_key(&caller.run))?;
    // Confines the write to the run workspace (rejects absolute paths, '..' and symlinks;
    // creates missing parent directories) — the same helper workspace_write uses.
    let target = safe_workspace_path(&ws, &rel, true)?;
    let bytes = shot.bytes.len();
    std::fs::write(&target, &shot.bytes)
        .map_err(|e| ToolFailure::error(format!("write screenshot {rel}: {e}")))?;
    ok(json!({
        "ok": true,
        "path": rel,
        "bytes": bytes,
        "width": shot.width,
        "height": shot.height,
        "url": shot.url,
        "title": shot.title,
    }))
}

/// `browser_wait(selector?, ms?, timeout_ms?)` -> `{ok, found}`.
pub(crate) async fn handle_wait(
    state: &AppState,
    caller: &Caller,
    args: &Value,
) -> Result<ToolReply, ToolFailure> {
    ensure_browser_role(caller)?;
    let selector = opt_string(args, "selector")?;
    if selector.as_deref().map(str::len).unwrap_or(0) > MAX_TARGET_CHARS {
        return Err(ToolFailure::error(format!(
            "selector is too long (max {MAX_TARGET_CHARS} chars)"
        )));
    }
    let ms_arg = opt_u64(args, "ms")?;
    if let Some(v) = ms_arg {
        if v > MAX_WAIT_MS {
            return Err(ToolFailure::error(format!(
                "ms must be between 0 and {MAX_WAIT_MS} (got {v})"
            )));
        }
    }
    // Default sleep 500 ms when no selector is given; a selector-only wait returns as soon
    // as it appears (the manager only sleeps when `ms` is Some).
    let ms = match ms_arg {
        Some(v) => Some(v),
        None if selector.is_some() => None,
        None => Some(500),
    };
    let timeout_ms = Some(opt_u64(args, "timeout_ms")?.unwrap_or(5_000).clamp(100, 120_000));
    let session = session_for(state, caller).await?;
    let res = state
        .browser
        .wait(&session, selector.as_deref(), ms, timeout_ms)
        .await
        .map_err(browser_err)?;
    ok(res)
}
