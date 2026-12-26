//! Shared Chromium browser — navigation policy.
//!
//! One policy function is used by the agent tools, the pre-tool policy hook and the operator
//! HTTP API so all three agree on what the shared browser may open:
//!
//! * `http`/`https` only (operator may also open `about:blank`; `ws`/`wss` are only used by
//!   page JavaScript, via the same proxy).
//! * Loopback (`127.0.0.1` / `localhost` / `::1`) is reachable **only** on the WS/HTTP ports of
//!   currently running **lab testnet** nodes. The workbench (`:8787`), the live node (`:7509`)
//!   and every other host service are blocked by the browser egress proxy too.
//! * Public web: the operator UI may open any http(s) URL; agents may open hosts in the free
//!   web allowlist, or hosts they explicitly list in `allow_hosts` (which the policy hook
//!   routes through operator approval, like `sandbox_exec.allow_hosts`).
//! * Private / link-local / metadata / CGNAT / special IP ranges are never reachable.

use std::collections::HashSet;
use std::net::IpAddr;

use url::{Host, Url};

use crate::model::TestnetStatus;
use crate::state::AppState;

pub const OPERATOR_SESSION: &str = "operator";
pub const MAX_ALLOW_HOSTS: usize = 32;

/// What a validated navigation target looks like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavTarget {
    /// Normalized URL string (as parsed, scheme/host lower-cased by the url crate).
    pub url: String,
    pub host: String,
    pub port: u16,
    pub loopback: bool,
    pub testnet_port: bool,
}

/// Parse a node `ws_url` (`ws://127.0.0.1:PORT/v1/contract/command`) into its port.
pub fn node_ws_port(ws_url: &str) -> Option<u16> {
    crate::sandbox::network::ws_port(ws_url)
}

/// Ports of running/starting lab testnet nodes: the only loopback ports the shared browser may
/// reach. Computed from the testnet rows in the DB (the source of truth for both live and
/// restarted testnets).
pub fn testnet_loopback_ports(state: &AppState) -> HashSet<u16> {
    let mut out = HashSet::new();
    for t in state.db.list_testnets().unwrap_or_default() {
        if matches!(t.status, TestnetStatus::Running | TestnetStatus::Starting) {
            for n in &t.nodes {
                if let Some(p) = node_ws_port(&n.ws_url) {
                    out.insert(p);
                }
            }
        }
    }
    out
}

fn normalize_host(host: &str) -> String {
    host.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase()
}

fn ip_of_host(host: &str) -> Option<IpAddr> {
    normalize_host(host).parse::<IpAddr>().ok()
}

/// Is this host a loopback name/address?
pub fn is_loopback_host(host: &str) -> bool {
    let h = normalize_host(host);
    if h == "localhost" || h.ends_with(".localhost") {
        return true;
    }
    match h.parse::<IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

/// Does `host` match a allow-list rule (`host`, `.suffix`, `*.suffix`)?
pub fn host_matches_rule(host: &str, rule: &str) -> bool {
    let host = normalize_host(host);
    let rule = normalize_host(rule);
    if rule.is_empty() {
        return false;
    }
    if let Some(suffix) = rule.strip_prefix("*.") {
        return host == suffix || host.ends_with(&format!(".{suffix}"));
    }
    if let Some(suffix) = rule.strip_prefix('.') {
        return host == suffix || host.ends_with(&format!(".{suffix}"));
    }
    host == rule
}

pub fn host_in_free_allowlist(host: &str) -> bool {
    crate::sandbox::network::host_allowed(host)
}

pub fn host_in_allow_hosts(host: &str, allow_hosts: &[String]) -> bool {
    allow_hosts.iter().any(|r| host_matches_rule(host, r))
}

fn free_allowlist_text() -> String {
    crate::sandbox::network::web_allowlist().join(", ")
}

fn parse_nav_url(url: &str) -> Result<(Url, String, u16, bool), String> {
    let raw = url.trim();
    if raw.is_empty() {
        return Err("url is required".into());
    }
    let parsed = Url::parse(raw).map_err(|e| format!("invalid URL {raw:?}: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(format!(
                "unsupported URL scheme {other:?} (only http/https can be opened in the shared browser)"
            ))
        }
    }
    let host_raw = parsed
        .host_str()
        .ok_or_else(|| format!("URL {raw:?} has no host"))?;
    let host = normalize_host(host_raw);
    if host.is_empty() {
        return Err(format!("URL {raw:?} has an empty host"));
    }
    let port = parsed.port_or_known_default().unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
    let loopback = is_loopback_host(&host);
    Ok((parsed, host, port, loopback))
}

fn loopback_allowed(host: &str, port: u16, ports: &HashSet<u16>) -> Result<NavTarget, String> {
    if ports.contains(&port) {
        return Ok(NavTarget {
            url: format!("http://{host}:{port}/"),
            host: host.to_string(),
            port,
            loopback: true,
            testnet_port: true,
        });
    }
    let mut allowed: Vec<u16> = ports.iter().copied().collect();
    allowed.sort_unstable();
    let allowed_text = if allowed.is_empty() {
        "no running lab testnet nodes".to_string()
    } else {
        allowed.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
    };
    Err(format!(
        "loopback target {host}:{port} is blocked in the shared browser; only running lab testnet node ports are reachable ({allowed_text}), plus allowed public web hosts"
    ))
}

fn reject_forbidden_ip(host: &str) -> Result<(), String> {
    if let Some(ip) = ip_of_host(host) {
        if crate::sandbox::network::forbidden_ip(ip) {
            return Err(format!(
                "address {ip} is private/reserved and is never reachable from the shared browser"
            ));
        }
    }
    Ok(())
}

/// Validate an agent `browser_navigate` URL.
///
/// `allow_hosts` entries are the operator-approved host requests (the policy hook asks for
/// approval when the argument is present). Loopback is only allowed for running lab testnet
/// node ports; public hosts must be in the free web allowlist or `allow_hosts`.
pub fn validate_agent_navigation(
    url: &str,
    allow_hosts: &[String],
    ports: &HashSet<u16>,
) -> Result<NavTarget, String> {
    let (parsed, host, port, loopback) = parse_nav_url(url)?;
    if loopback {
        let mut t = loopback_allowed(&host, port, ports)?;
        t.url = parsed.to_string();
        return Ok(t);
    }
    reject_forbidden_ip(&host)?;
    if host_in_allow_hosts(&host, allow_hosts) || host_in_free_allowlist(&host) {
        return Ok(NavTarget {
            url: parsed.to_string(),
            host,
            port,
            loopback: false,
            testnet_port: false,
        });
    }
    Err(format!(
        "host {host} is not allowed for agent browser navigation; pass allow_hosts: [\"{host}\"] to request operator approval, or use a lab testnet node port / free-allowlist host ({})",
        free_allowlist_text()
    ))
}

/// Validate an operator (Browser page) navigation URL: any public http(s) URL, or a loopback
/// URL on a running lab testnet node port, or `about:blank`.
pub fn validate_operator_navigation(url: &str, ports: &HashSet<u16>) -> Result<NavTarget, String> {
    let raw = url.trim();
    if raw.is_empty() {
        return Err("url is required".into());
    }
    if raw == "about:blank" || raw.starts_with("about:blank#") {
        return Ok(NavTarget {
            url: "about:blank".into(),
            host: String::new(),
            port: 0,
            loopback: false,
            testnet_port: false,
        });
    }
    let (parsed, host, port, loopback) = parse_nav_url(raw)?;
    if loopback {
        let mut t = loopback_allowed(&host, port, ports)?;
        t.url = parsed.to_string();
        return Ok(t);
    }
    reject_forbidden_ip(&host)?;
    Ok(NavTarget {
        url: parsed.to_string(),
        host,
        port,
        loopback: false,
        testnet_port: false,
    })
}

/// Validate the same URL shape in the pre-tool policy hook without a `NavTarget`.
pub fn policy_check_navigation(
    url: &str,
    allow_hosts: &[String],
    ports: &HashSet<u16>,
) -> Result<(), String> {
    validate_agent_navigation(url, allow_hosts, ports).map(|_| ())
}

/// Extract `allow_hosts` (strings) from tool args, ignoring empties/duplicates. Returns an error
/// for malformed values so the handler/hook can fail clearly.
pub fn allow_hosts_from_args(args: &serde_json::Value) -> Result<Vec<String>, String> {
    let Some(v) = args.get("allow_hosts") else {
        return Ok(Vec::new());
    };
    if v.is_null() {
        return Ok(Vec::new());
    }
    let Some(arr) = v.as_array() else {
        return Err("allow_hosts must be an array of host strings".into());
    };
    if arr.len() > MAX_ALLOW_HOSTS {
        return Err(format!("allow_hosts accepts at most {MAX_ALLOW_HOSTS} hosts"));
    }
    let mut out: Vec<String> = Vec::new();
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err("allow_hosts entries must be strings".into());
        };
        let s = s.trim().trim_end_matches('.').to_ascii_lowercase();
        if s.is_empty() {
            continue;
        }
        if s.contains('/') || s.contains(' ') || s.contains("://") {
            return Err(format!(
                "allow_hosts entry {s:?} must be a hostname (e.g. app.example.com or .example.com)"
            ));
        }
        if !out.contains(&s) {
            out.push(s);
        }
    }
    Ok(out)
}

/// True when a loopback host:port pair is a running lab testnet node endpoint (used by the
/// egress proxy and tests).
pub fn loopback_port_allowed(port: u16, ports: &HashSet<u16>) -> bool {
    ports.contains(&port)
}

/// Host extraction helper for tests/tools: `http://host:port` -> `(host, port)`.
pub fn host_port_of(url: &str) -> Option<(String, u16)> {
    let parsed = Url::parse(url.trim()).ok()?;
    let host = normalize_host(parsed.host_str()?);
    let port = parsed.port_or_known_default().unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
    Some((host, port))
}

/// `Host` enum helper (unused outside tests but keeps the url crate import explicit).
pub fn url_host_is_ip(url: &str) -> bool {
    matches!(Url::parse(url.trim()).ok().and_then(|u| u.host().map(|h| matches!(h, Host::Ipv4(_) | Host::Ipv6(_)))), Some(true))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ports() -> HashSet<u16> {
        [54225u16, 51924, 59597].into_iter().collect()
    }

    #[test]
    fn loopback_only_allowed_on_running_testnet_ports() {
        let p = ports();
        let t = validate_agent_navigation("http://127.0.0.1:54225/v1/contract/web/abc/", &[], &p).unwrap();
        assert!(t.loopback && t.testnet_port && t.port == 54225);
        let t = validate_operator_navigation("http://localhost:51924/", &p).unwrap();
        assert!(t.loopback && t.testnet_port);
        for u in [
            "http://127.0.0.1:8787/",
            "http://127.0.0.1:7509/",
            "http://localhost:39999/",
            "http://127.0.0.1/",
        ] {
            let e = validate_agent_navigation(u, &[], &p).unwrap_err();
            assert!(e.contains("loopback"), "{u}: {e}");
            let e = validate_operator_navigation(u, &p).unwrap_err();
            assert!(e.contains("loopback"), "{u}: {e}");
        }
    }

    #[test]
    fn agent_hosts_need_free_allowlist_or_allow_hosts_approval() {
        let p = ports();
        // Free allowlist is allowed without allow_hosts.
        let t = validate_agent_navigation("https://github.com/foo/bar", &[], &p).unwrap();
        assert_eq!(t.host, "github.com");
        assert!(!t.loopback);
        // Other public hosts require allow_hosts.
        let e = validate_agent_navigation("https://app.example.com/login", &[], &p).unwrap_err();
        assert!(e.contains("allow_hosts"), "{e}");
        assert!(e.contains("app.example.com"), "{e}");
        let t = validate_agent_navigation(
            "https://app.example.com/login",
            &["app.example.com".into()],
            &p,
        )
        .unwrap();
        assert_eq!(t.host, "app.example.com");
        // Suffix rule in allow_hosts.
        let t = validate_agent_navigation(
            "https://sub.example.com/",
            &["*.example.com".into()],
            &p,
        )
        .unwrap();
        assert_eq!(t.host, "sub.example.com");
        // Operator can open any public host (proxy still blocks private/loopback).
        assert!(validate_operator_navigation("https://example.com/", &p).is_ok());
    }

    #[test]
    fn schemes_private_addresses_and_garbage_are_rejected() {
        let p = ports();
        for u in [
            "file:///etc/passwd",
            "chrome://settings",
            "ws://127.0.0.1:54225/v1/contract/command",
            "javascript:alert(1)",
            "data:text/html,hi",
            "not a url",
        ] {
            assert!(validate_agent_navigation(u, &[], &p).is_err(), "{u}");
            assert!(validate_operator_navigation(u, &p).is_err(), "{u}");
        }
        for u in [
            "http://10.0.0.1/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]:8080/",
        ] {
            assert!(validate_agent_navigation(u, &["10.0.0.1".into()], &p).is_err(), "{u}");
            assert!(validate_operator_navigation(u, &p).is_err(), "{u}");
        }
        // about:blank allowed for the operator stream only.
        assert!(validate_operator_navigation("about:blank", &p).is_ok());
        assert!(validate_agent_navigation("about:blank", &[], &p).is_err());
    }

    #[test]
    fn allow_hosts_parsing_and_rules() {
        let args = serde_json::json!({"url": "https://a.example/", "allow_hosts": ["A.Example", "a.example", ".example.org"]});
        let hosts = allow_hosts_from_args(&args).unwrap();
        assert_eq!(hosts, vec!["a.example".to_string(), ".example.org".to_string()]);
        assert!(host_matches_rule("a.example", "*.example"));
        assert!(host_matches_rule("sub.example.org", ".example.org"));
        assert!(!host_matches_rule("badexample.org", ".example.org"));
        assert!(allow_hosts_from_args(&serde_json::json!({"allow_hosts": "x"})).is_err());
        assert!(allow_hosts_from_args(&serde_json::json!({})).unwrap().is_empty());
    }
}
