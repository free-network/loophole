//! Workbench-side agent tool boundary.
//!
//! * [`bridge`] — `freenet-loophole agent-mcp --role control|tools`: a stdio MCP
//!   server (newline-delimited JSON-RPC) spawned by the subagent-net node; it
//!   forwards tool listing/calls to the workbench HTTP API with the internal token.
//! * [`http`] — `/api/agent/tools` (list) and `/api/agent/tool` (call), bearer-token
//!   authenticated, resolving caller context from `_meta`.
//! * [`tools`] — role-scoped tool registry + handlers (sandbox, workspace, domain,
//!   oracle, Freenet source reference).

pub mod bridge;
pub mod http;
pub mod tools;
