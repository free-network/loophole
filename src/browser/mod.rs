//! Shared Chromium browser for agents and the operator.
//!
//! * [`manager::BrowserManager`] — one lazily-launched Chromium process (chromiumoxide), with
//!   an `operator` page plus one page per worker/reverse agent.
//! * [`policy`] — navigation rules shared by the agent tools, the pre-tool policy hook and the
//!   operator HTTP API (http/https only; loopback only on running lab testnet node ports; free
//!   web allowlist / `allow_hosts` for agents; public web for the operator).
//! * [`net::BrowserProxy`] — the local egress proxy Chromium is forced through
//!   (`--proxy-server` + `--proxy-bypass-list=<-loopback>`), blocking host services, private
//!   ranges and non-testnet loopback.
//! * [`http`] — `/api/browser/*` routes (status, sessions, navigate, history, input, close,
//!   and the live `stream` SSE frames used by the Browser page).
//! * [`tools`] — the agent-facing `tools.browser_*` handlers (registered in
//!   `agent_mcp::tools`).
//!
//! The browser is a shared, privileged capability: agents may only navigate to lab testnet
//! ports, free-allowlist hosts or hosts approved via `allow_hosts`; all agent calls are normal
//! audited tool calls; page content is untrusted data.

pub mod http;
pub mod manager;
pub mod net;
pub mod policy;
#[cfg(test)]
pub mod tests;
pub mod tools;

pub use manager::{BrowserManager, FrameShot, SessionInfo, AGENT_SESSION_PREFIX};
pub use policy::OPERATOR_SESSION;
