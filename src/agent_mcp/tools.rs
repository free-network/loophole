//! Agent tool registry and handlers (implemented in M1b).

use crate::state::AppState;

/// Kill sandbox tool calls currently running for a run (called on run cancel).
pub fn cancel_run_sandboxes(_state: &AppState, _run_id: &str) {}

/// Role-scoped MCP tool definitions (`{name, description, inputSchema}`), used by
/// `/api/tools` and the stdio bridge. (lead stub; m1b replaces with the real registry)
pub fn tool_defs(_role: &str) -> Vec<serde_json::Value> {
    Vec::new()
}
