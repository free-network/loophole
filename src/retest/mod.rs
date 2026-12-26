//! Finding retests: fix/regression oracle reruns and clean-room retester agents.
//!
//! Module layout:
//! * [`runner`] — orchestration API ([`runner::start_retest`], [`runner::cancel_retest`],
//!   [`runner::maybe_auto_clean_room`], [`runner::active_retest_for_finding`]), target
//!   resolution, the fix/regression oracle runner, the clean-room retester runner, verdict
//!   application to the finding and the retest view/list helpers;
//! * [`tools`] — MCP-ready `retest_*` tools (`retest_start`, `retest_list`, `retest_get`,
//!   `retest_cancel`, `retest_context`, `retest_record_result`). The lead's agent tool
//!   registry adds [`tools::tool_specs`] and calls [`tools::dispatch`];
//! * [`http`] — workbench REST routes under `/api/findings/{id}/retests` and `/api/retests`
//!   (merged into `server::router` by the lead);
//! * [`tests`] — isolated temp-dir unit tests (never touch the live server, data dir or
//!   Freenet node on `:7509`).
//!
//! Security boundaries:
//! * a **clean-room retester** only ever receives the redacted context built by
//!   `retest_context` (asset/version/deployment/testnet/instance, target vector id, embedded
//!   evidence previews, rules) — never the finding title/summary/class/severity/root cause/
//!   remediation/exploit steps/details/notes/report, nor `retest.before`/`after`;
//! * clean-room runners never touch the live node: they only create/use workbench lab
//!   testnets through `crate::assets::import_to_testnet`, and fall back to the finding's own
//!   testnet only when it is a live lab testnet;
//! * `retest_record_result` requires a negative/baseline control description for
//!   `reproduced` and `fixed` verdicts, and validates cited evidence ids;
//! * finished retests are immutable: `retest_record_result`/`cancel_retest` refuse terminal
//!   rows and the runners never overwrite a terminal row.

pub mod http;
pub mod runner;
pub mod tools;

#[cfg(test)]
mod tests;

/// Maximum length (chars) of a retester-recorded verdict summary.
pub const MAX_SUMMARY_CHARS: usize = 8000;
/// Maximum length (chars) of a recorded negative/baseline control description.
pub const MAX_NEGATIVE_CONTROL_CHARS: usize = 4000;
/// Maximum length (chars) of operator/agent retest notes.
pub const MAX_NOTES_CHARS: usize = 4000;
/// Maximum number of evidence ids a retester may cite in one verdict.
pub const MAX_EVIDENCE_IDS: usize = 100;
/// Maximum number of finding evidence records embedded in `retest_context`.
pub const MAX_CONTEXT_EVIDENCE: usize = 24;
/// Per-evidence preview cap in `retest_context` (UTF-8 text bytes; binary evidence is
/// shown as a truncated hex prefix + sha256).
pub const CONTEXT_EVIDENCE_PREVIEW_BYTES: usize = 16 * 1024;
/// Total preview byte budget across all evidence records in `retest_context`.
pub const CONTEXT_EVIDENCE_TOTAL_BYTES: usize = 192 * 1024;

pub use runner::{
    active_retest_for_finding, apply_retest_verdict, cancel_retest, list_retests_view, parse_mode,
    retest_view, start_retest, start_retest_created, RetestFilters, StartRetestRequest,
};
pub use tools::{dispatch as dispatch_tool, tool_names, tool_specs};

/// Replace the workbench data directory (and its canonical form) with `<data>` so errors
/// never leak host paths.
pub(crate) fn sanitize_error(state: &crate::state::AppState, msg: &str) -> String {
    let data = state.config.data_dir.display().to_string();
    let mut out = msg.replace(&data, "<data>");
    if let Ok(canon) = std::fs::canonicalize(&state.config.data_dir) {
        let c = canon.display().to_string();
        if c != data && !c.is_empty() {
            out = out.replace(&c, "<data>");
        }
    }
    out
}
