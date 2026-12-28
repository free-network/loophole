//! Report generation: client-ready Markdown, structured JSON and one-row-per-
//! finding CSV for a run (or all findings when no run is given).
//!
//! Reports are deterministic renderings of persisted data: findings, their
//! evidence rows (hashes and metadata, never the raw bytes), vector coverage,
//! run/intent/agent/fact summaries, methodology and limitations. No claim is
//! invented here — every finding comes from an oracle-proven vector execution.
//!
//! Files are written under `config.reports_dir()` and indexed in the `reports`
//! table; the hash in [`ReportInfo::sha256`] is the blake3 digest of the bytes
//! (matching the evidence content-addressing scheme used elsewhere).

use crate::model::*;
use crate::state::AppState;
use crate::zip::{store_zip, ZipEntry};
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::sync::Arc;

const ALL_SEVERITIES: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];

const METHODOLOGY_MD: &str = "freenet-loophole executes each catalog attack vector against an isolated, local \
multi-node Freenet testnet (`freenet-test-network`). A run follows the chain goal -> intent -> worker -> fact -> \
finding. The planner (deterministic by default, or an OpenAI-compatible LLM when configured) selects intents from \
the vector catalog and the skills library; the LLM can only propose intents and never certifies a result. Each \
worker executes one vector with `execute_vector`, which performs the crafted contract interactions against the \
testnet, captures request/response/state evidence and evaluates the vector's machine oracle. A finding is recorded \
only when the oracle proves the exploit; non-proven runs produce facts/notes, not findings. Every finding is linked \
to content-addressed evidence (blake3) whose hashes are listed in this report; the raw bytes remain in the \
evidence store.";

const LIMITATIONS: &[&str] = &[
    "Results are specific to the local, isolated testnet topology (gateway and peer count, local timing) and the contract WASM/state presets used in this run; behaviour on the public Freenet network or other node versions/configurations may differ.",
    "Only vectors that were planned and executed in this run are covered. The absence of a finding for a vector or class is not evidence that the target is free of that vulnerability class.",
    "An execution that failed or was skipped is recorded as such and is not a security conclusion; only oracle-proven results become findings.",
    "All mutating vectors are scoped to throwaway lab instances on the local testnet. No external or live node was modified by this run.",
    "When the LLM planner is enabled it contributes intent selection only; it cannot create confirmed findings, override the oracle gate, or alter captured evidence.",
    "Evidence bytes are content-addressed and stored outside this report; verify a hash by reading the matching blob from the evidence store. Evidence is reproduced as captured at execution time.",
];

struct ReportFinding {
    finding: Finding,
    evidence: Vec<Evidence>,
    vector: Option<VectorDef>,
}

#[derive(Debug, Clone)]
struct CoverageRow {
    id: String,
    code: String,
    name: String,
    class: VectorClass,
    severity: Severity,
    implemented: bool,
    in_scope: bool,
    proven: bool,
    findings: usize,
}

struct ReportData {
    report_id: String,
    title: String,
    generated_at: String,
    run: Option<Run>,
    testnet: Option<Testnet>,
    instance: Option<ContractInstance>,
    findings: Vec<ReportFinding>,
    vectors: Vec<CoverageRow>,
    intents: Vec<Intent>,
    agents: Vec<Agent>,
    facts: Vec<Fact>,
    /// Autonomous-run domain (empty for vector runs).
    goals: Vec<Goal>,
    constraints: Vec<Constraint>,
    tool_calls: Vec<ToolCall>,
    approvals: Vec<Approval>,
    subnet_agents: Vec<SubnetAgent>,
    cluster: Option<SubnetCluster>,
    short_summary: String,
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

/// Escape a value for use inside a Markdown table cell / inline field.
fn md_cell(s: &str) -> String {
    s.replace("\r\n", " ")
        .replace('\n', " ")
        .replace('\r', " ")
        .replace('|', "\\|")
        .trim()
        .to_string()
}

fn md_code(s: &str) -> String {
    let cleaned = s.replace('`', "'").replace('\n', " ");
    format!("`{}`", cleaned.trim())
}

/// Human-facing severity label for Markdown prose/tables (JSON/CSV keep the
/// machine `high`/`critical` form).
fn sev_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "Critical",
        Severity::High => "High",
        Severity::Medium => "Medium",
        Severity::Low => "Low",
        Severity::Info => "Info",
    }
}

fn severity_counts(findings: &[Finding]) -> Vec<(Severity, usize)> {
    ALL_SEVERITIES
        .iter()
        .map(|sev| (*sev, findings.iter().filter(|f| f.severity == *sev).count()))
        .collect()
}

fn observations_of(f: &Finding) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_arr = |v: Option<&Value>| {
        if let Some(arr) = v.and_then(Value::as_array) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    if !s.trim().is_empty() {
                        out.push(s.trim().to_string());
                    }
                }
            }
        }
    };
    push_arr(f.details.get("observations"));
    push_arr(f.details.get("result").and_then(|r| r.get("observations")));
    let mut seen = std::collections::BTreeSet::new();
    out.retain(|s| seen.insert(s.clone()));
    out
}

fn evidence_sort_key(kind: EvidenceKind) -> u8 {
    match kind {
        EvidenceKind::StateBefore => 0,
        EvidenceKind::Request => 1,
        EvidenceKind::StateAfter => 2,
        EvidenceKind::Response => 3,
        EvidenceKind::Wasm => 4,
        EvidenceKind::Log => 5,
        EvidenceKind::Note => 6,
        EvidenceKind::Artifact => 7,
    }
}

/// Scope/target table shared by full reports (`## 2`) and single-finding
/// exports (`## Source run and target`).
fn render_scope_markdown(md: &mut String, d: &ReportData) {
    md.push_str("| Field | Value |\n| --- | --- |\n");
    match &d.run {
        Some(run) => {
            md.push_str(&format!("| Run ID | {} |\n", md_code(&run.id)));
            md.push_str(&format!("| Goal | {} |\n", md_cell(&run.goal)));
            md.push_str(&format!("| Run status | {} |\n", run.status));
            md.push_str(&format!(
                "| Planner | {} |\n",
                if run.planner.is_empty() { "deterministic" } else { &run.planner }
            ));
            md.push_str(&format!(
                "| Model | {} |\n",
                run.model.as_deref().map(md_cell).unwrap_or_else(|| "— (deterministic)".into())
            ));
            md.push_str(&format!("| Autonomy | {} |\n", run.autonomy));
            md.push_str(&format!(
                "| Workers / max steps | {} / {} |\n",
                run.worker_count, run.max_steps
            ));
            md.push_str(&format!(
                "| Steps used | {} |\n",
                run.steps_used
            ));
            md.push_str(&format!(
                "| Tokens used / budget | {} / {} |\n",
                run.tokens_used, run.token_budget
            ));
            if let Some(parent) = &run.parent_run_id {
                md.push_str(&format!("| Forked from | {} |\n", md_code(parent)));
            }
            md.push_str(&format!(
                "| Created / started / finished | {} / {} / {} |\n",
                run.created_at,
                run.started_at.as_deref().unwrap_or("—"),
                run.finished_at.as_deref().unwrap_or("—")
            ));
            if !run.vector_ids.is_empty() {
                md.push_str(&format!(
                    "| Selected vectors | {} |\n",
                    run.vector_ids.iter().map(|v| md_code(v)).collect::<Vec<_>>().join(", ")
                ));
            }
            if let Some(err) = &run.error {
                md.push_str(&format!("| Run error | {} |\n", md_cell(err)));
            }
        }
        None => {
            md.push_str("| Run ID | — (all findings) |\n");
            md.push_str("| Scope | Aggregate of every finding stored in the workbench |\n");
        }
    }
    match &d.testnet {
        Some(t) => {
            md.push_str(&format!("| Target testnet | {} ({}) — status {} |\n", md_cell(&t.name), md_code(&t.id), t.status));
            md.push_str(&format!(
                "| Testnet topology | {} gateway(s), {} peer(s); {} node(s) recorded |\n",
                t.gateways,
                t.peers,
                t.nodes.len()
            ));
        }
        None => {
            md.push_str("| Target testnet | — |\n");
        }
    }
    match &d.instance {
        Some(i) => {
            md.push_str(&format!(
                "| Target instance | {} ({}, kind {}) |\n",
                md_cell(&i.name),
                md_code(&i.id),
                md_cell(&i.kind)
            ));
            if !i.instance_id_b58.is_empty() {
                md.push_str(&format!("| Instance address | {} |\n", md_code(&i.instance_id_b58)));
            }
        }
        None => {
            md.push_str("| Target instance | — (vectors create/import lab instances as needed) |\n");
        }
    }
    md.push('\n');

    if let Some(t) = &d.testnet {
        if !t.nodes.is_empty() {
            md.push_str("**Testnet nodes**\n\n");
            md.push_str("| # | Role | Node ID | WS URL | Alive |\n| ---: | --- | --- | --- | --- |\n");
            for n in &t.nodes {
                md.push_str(&format!(
                    "| {} | {} | {} | {} | {} |\n",
                    n.index,
                    md_cell(&n.role),
                    md_cell(&n.id),
                    md_cell(&n.ws_url),
                    if n.alive { "yes" } else { "no" }
                ));
            }
            md.push('\n');
        }
    }
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

/// Field table and narrative sections for one finding, shared by the full
/// report (`### 4.N ...`) and single-finding Markdown exports (`# ...`).
fn render_finding_content(md: &mut String, rf: &ReportFinding) {
    let f = &rf.finding;
    md.push_str("| Field | Value |\n| --- | --- |\n");
    md.push_str(&format!("| Finding ID | {} |\n", md_code(&f.id)));
    md.push_str(&format!("| Severity | **{}** |\n", sev_label(f.severity)));
    md.push_str(&format!("| Class | {} ({}) |\n", f.class.label(), f.class.code()));
    md.push_str(&format!("| Confidence | {} |\n", f.confidence));
    md.push_str(&format!("| Status | {} |\n", f.status));
    if let Some(vid) = &f.vector_id {
        let vname = rf
            .vector
            .as_ref()
            .map(|v| format!(" — {}", md_cell(&v.name)))
            .unwrap_or_default();
        md.push_str(&format!("| Vector | {}{} |\n", md_code(vid), vname));
    }
    md.push_str(&format!("| Target | {} |\n", md_cell(&f.target)));
    if let Some(iid) = &f.instance_id {
        md.push_str(&format!("| Instance | {} |\n", md_code(iid)));
    }
    if let Some(rid) = &f.run_id {
        md.push_str(&format!("| Run | {} |\n", md_code(rid)));
    }
    if let Some(src) = &f.source {
        md.push_str(&format!("| Source | {} |\n", md_cell(src)));
    }
    if !f.tags.is_empty() {
        md.push_str(&format!(
            "| Tags | {} |\n",
            f.tags.iter().map(|t| md_cell(t)).collect::<Vec<_>>().join(", ")
        ));
    }
    md.push_str(&format!("| First seen / updated | {} / {} |\n\n", f.created_at, f.updated_at));

    if !f.summary.trim().is_empty() {
        md.push_str("**Summary**\n\n");
        md.push_str(f.summary.trim());
        md.push_str("\n\n");
    }
    if !f.root_cause.trim().is_empty() {
        md.push_str("**Root cause**\n\n");
        md.push_str(f.root_cause.trim());
        md.push_str("\n\n");
    }
    if !f.exploit_steps.is_empty() {
        md.push_str("**Exploit steps**\n\n");
        for (n, step) in f.exploit_steps.iter().enumerate() {
            let step = step.trim();
            if step.is_empty() {
                continue;
            }
            if let Some(rest) = step.strip_prefix(&format!("{}. ", n + 1)) {
                md.push_str(&format!("{}. {}\n", n + 1, rest));
            } else {
                md.push_str(&format!("{}. {}\n", n + 1, step));
            }
        }
        md.push('\n');
    }
    let observations = observations_of(f);
    if !observations.is_empty() {
        md.push_str("**Observations**\n\n");
        for o in &observations {
            md.push_str(&format!("- {}\n", o.replace('\n', " ")));
        }
        md.push('\n');
    }
    md.push_str("**Evidence**\n\n");
    if rf.evidence.is_empty() {
        md.push_str("_No evidence records are linked to this finding._\n\n");
    } else {
        md.push_str("| Label | Kind | Content type | Size (bytes) | blake3 hash |\n");
        md.push_str("| --- | --- | --- | ---: | --- |\n");
        for e in &rf.evidence {
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                md_cell(&e.label),
                e.kind,
                md_cell(&e.content_type),
                e.size,
                md_code(&e.sha256)
            ));
        }
        md.push('\n');
        let (total_bytes, n) = rf.evidence.iter().fold((0usize, 0usize), |(b, n), e| (b + e.size, n + 1));
        md.push_str(&format!(
            "_{} evidence record(s), {} byte(s) total. Raw evidence stays in the content-addressed evidence store._\n\n",
            n, total_bytes
        ));
    }
    md.push_str("**Remediation**\n\n");
    if f.remediation.trim().is_empty() {
        md.push_str("_No remediation guidance recorded._\n\n");
    } else {
        md.push_str(f.remediation.trim());
        md.push_str("\n\n");
    }
    let details_text = if f.details.is_null() {
        String::new()
    } else {
        let compact = f.details.to_string();
        if compact == "null" || compact == "{}" || compact.is_empty() {
            String::new()
        } else {
            truncate_chars(&compact, 3000).replace("```", "'''")
        }
    };
    if !details_text.is_empty() {
        md.push_str("**Technical details**\n\n");
        md.push_str("````json\n");
        md.push_str(&details_text);
        md.push_str("\n````\n\n");
    }
}

/// Methodology prose plus run-specific parameters, shared by the full report
/// and single-finding exports.
fn render_methodology_body(md: &mut String, d: &ReportData) {
    md.push_str(METHODOLOGY_MD);
    md.push_str("\n\n");
    if let Some(run) = &d.run {
        md.push_str(&format!(
            "- Planner mode: `{}`{}.\n- Worker concurrency: {}; step budget: {}; token budget: {} (used {}).\n- Autonomy: `{}`.\n",
            if run.planner.is_empty() { "deterministic" } else { &run.planner },
            run.model.as_ref().map(|m| format!(" (model `{m}`)")).unwrap_or_default(),
            run.worker_count,
            run.max_steps,
            run.token_budget,
            run.tokens_used,
            run.autonomy
        ));
        md.push_str("- A finding is confirmed only when a vector's machine oracle passes on the captured evidence; LLM output can propose intents but cannot certify or alter a result.\n\n");
    }
}

fn render_limitations_list(md: &mut String) {
    for l in LIMITATIONS {
        md.push_str(&format!("- {l}\n"));
    }
    md.push('\n');
}

fn render_markdown(d: &ReportData) -> String {
    let mut md = String::new();
    let version = env!("CARGO_PKG_VERSION");
    md.push_str(&format!("# {}\n\n", d.title.replace('\n', " ")));
    md.push_str(&format!(
        "> Generated by **freenet-loophole** v{version} on {} · report {}\n\n",
        d.generated_at,
        md_code(&d.report_id)
    ));

    // ---- 1. Executive summary -------------------------------------------
    let counts = severity_counts(&d.findings.iter().map(|rf| rf.finding.clone()).collect::<Vec<_>>());
    let total = d.findings.len();
    let confirmed_count = d
        .findings
        .iter()
        .filter(|rf| matches!(rf.finding.status, FindingStatus::Confirmed | FindingStatus::Fixed))
        .count();
    let open_count = total.saturating_sub(confirmed_count);
    let proven_vectors: Vec<String> = {
        let mut v: Vec<String> = d
            .findings
            .iter()
            .filter(|rf| matches!(rf.finding.status, FindingStatus::Confirmed | FindingStatus::Fixed))
            .map(|rf| {
                rf.finding
                    .code
                    .clone()
                    .if_empty(|| rf.finding.vector_id.clone().unwrap_or_else(|| rf.finding.id.clone()))
            })
            .collect();
        v.sort();
        v.dedup();
        v
    };
    md.push_str("## 1. Executive summary\n\n");
    md.push_str(&format!(
        "This report covers **{}** finding{}: **{}** confirmed by a vector oracle across **{}** proven vector{}, and **{}** open/code-proven research finding{}. ",
        total,
        if total == 1 { "" } else { "s" },
        confirmed_count,
        proven_vectors.len(),
        if proven_vectors.len() == 1 { "" } else { "s" },
        open_count,
        if open_count == 1 { "" } else { "s" }
    ));
    if let Some(run) = &d.run {
        md.push_str(&format!(
            "Run {} finished with status **{}** and recorded {}.",
            md_code(&run.id),
            run.status,
            run.summary.as_deref().unwrap_or("no summary")
        ));
    } else {
        md.push_str("This report aggregates all findings currently stored in the workbench.");
    }
    md.push_str("\n\n");

    md.push_str("| Severity | Findings |\n| --- | ---: |\n");
    for (sev, n) in &counts {
        md.push_str(&format!("| {} | {} |\n", sev_label(*sev), n));
    }
    md.push_str(&format!("| **Total** | **{}** |\n\n", total));

    if total == 0 {
        md.push_str("_No confirmed findings are linked to this scope. Failed, skipped or non-proven intents are listed in the run summary; they are not findings._\n\n");
    } else {
        md.push_str("**Key findings**\n\n");
        for (i, rf) in d.findings.iter().enumerate() {
            let f = &rf.finding;
            md.push_str(&format!(
                "{}. **{} · {}** — {} _(target: {})_\n",
                i + 1,
                sev_label(f.severity),
                if f.code.is_empty() { md_cell(&f.id) } else { md_cell(&f.code) },
                md_cell(&f.title),
                md_cell(&f.target)
            ));
        }
        md.push('\n');
    }

    // ---- 2. Scope and target --------------------------------------------
    md.push_str("## 2. Scope and target\n\n");
    render_scope_markdown(&mut md, d);

    // ---- 3. Findings summary table --------------------------------------
    md.push_str("## 3. Findings\n\n");
    if d.findings.is_empty() {
        md.push_str("_No findings recorded for this scope._\n\n");
    } else {
        md.push_str("| # | Severity | Code | Finding | Target | Confidence | Status |\n");
        md.push_str("| ---: | --- | --- | --- | --- | --- | --- |\n");
        for (i, rf) in d.findings.iter().enumerate() {
            let f = &rf.finding;
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} |\n",
                i + 1,
                sev_label(f.severity),
                md_cell(if f.code.is_empty() { "—" } else { &f.code }),
                md_cell(&f.title),
                md_cell(&f.target),
                f.confidence,
                f.status
            ));
        }
        md.push('\n');
        if d.findings.iter().any(|rf| rf.finding.status == FindingStatus::Open) {
            md.push_str("_Open findings (including findings proposed by agents) are **candidates**, not confirmed vulnerabilities. Only oracle-confirmed findings count as proven; candidates require operator triage._\n\n");
        }
    }

    // ---- 4. Per-finding detail ------------------------------------------
    if !d.findings.is_empty() {
        md.push_str("## 4. Finding details\n\n");
        for (i, rf) in d.findings.iter().enumerate() {
            let f = &rf.finding;
            md.push_str(&format!(
                "### 4.{} [{}] {} — {}\n\n",
                i + 1,
                sev_label(f.severity),
                if f.code.is_empty() { md_cell(&f.id) } else { md_cell(&f.code) },
                md_cell(&f.title)
            ));
            render_finding_content(&mut md, rf);
        }
    }

    // ---- 5. Run summary --------------------------------------------------
    md.push_str("## 5. Run summary\n\n");
    let summary = if d.run.is_some() {
        "Intent statuses below reflect the event-sourced run log. `done` means the vector executed and produced a verdict; `failed` means execution errored (not a security conclusion); `skipped` means the intent was not executed (budget, autonomy or cancellation)."
    } else {
        "No run was selected for this report; the table is empty."
    };
    md.push_str(summary);
    md.push_str("\n\n");
    if d.run.is_some() {
        if d.intents.is_empty() {
            md.push_str("_No intents recorded._\n\n");
        } else {
            md.push_str("| # | Intent | Vector | Status | Result |\n| ---: | --- | --- | --- | --- |\n");
            for (i, it) in d.intents.iter().enumerate() {
                let result = it
                    .error
                    .as_deref()
                    .or(it.result_summary.as_deref())
                    .unwrap_or("—");
                md.push_str(&format!(
                    "| {} | {} | {} | {} | {} |\n",
                    i + 1,
                    md_cell(&it.title),
                    md_cell(it.vector_id.as_deref().unwrap_or("—")),
                    it.status,
                    md_cell(&truncate_chars(result, 220))
                ));
            }
            md.push('\n');
        }
        if !d.agents.is_empty() {
            md.push_str("**Agents**\n\n| Role | Name | Status | Events | Current intent |\n| --- | --- | --- | ---: | --- |\n");
            for a in &d.agents {
                md.push_str(&format!(
                    "| {} | {} | {} | {} | {} |\n",
                    md_cell(&a.role),
                    md_cell(&a.name),
                    a.status,
                    a.event_count,
                    a.current_intent_id.as_deref().map(md_code).unwrap_or_else(|| "—".into())
                ));
            }
            md.push('\n');
        }
        md.push_str(&format!("**Facts recorded:** {}\n\n", d.facts.len()));
        if !d.facts.is_empty() {
            let shown = d.facts.iter().take(40);
            for fact in shown {
                md.push_str(&format!("- {}\n", fact.text.replace('\n', " ")));
            }
            if d.facts.len() > 40 {
                md.push_str(&format!("- _… and {} more fact(s); see the run transcript._\n", d.facts.len() - 40));
            }
            md.push('\n');
        }
    }

    // ---- 5.1 Autonomous plan: goals, constraints, agent tree, tools -----
    let autonomous = d.run.as_ref().is_some_and(|r| r.kind == RunKind::Autonomous)
        || !d.goals.is_empty()
        || !d.subnet_agents.is_empty()
        || !d.tool_calls.is_empty();
    if autonomous {
        md.push_str("## 5.1 Autonomous plan: goals and constraints\n\n");
        if d.goals.is_empty() {
            md.push_str("_No goals recorded._\n\n");
        } else {
            md.push_str("| # | Goal | Status | Source | Acceptance | Proof basis |\n| ---: | --- | --- | --- | --- | --- |\n");
            for (i, g) in d.goals.iter().enumerate() {
                let mut basis: Vec<String> = Vec::new();
                if let Some(f) = &g.finding_id {
                    basis.push(format!("finding {}", md_code(f)));
                }
                if !g.evidence_ids.is_empty() {
                    basis.push(format!("evidence {}", g.evidence_ids.iter().map(|e| md_code(e)).collect::<Vec<_>>().join(", ")));
                }
                if let Some(r) = &g.close_reason {
                    basis.push(md_cell(r));
                }
                md.push_str(&format!(
                    "| {} | {} | {} | {} | {} | {} |\n",
                    i + 1,
                    md_cell(&g.title),
                    g.status,
                    md_cell(&g.source),
                    md_cell(&truncate_chars(&g.acceptance, 180)),
                    if basis.is_empty() { "—".to_string() } else { basis.join("; ") }
                ));
            }
            md.push('\n');
        }
        if d.constraints.is_empty() {
            md.push_str("_No explicit constraints recorded._\n\n");
        } else {
            md.push_str("**Constraints**\n\n| Kind | Constraint | Source |\n| --- | --- | --- |\n");
            for c in &d.constraints {
                md.push_str(&format!("| {} | {} | {} |\n", md_cell(&c.kind), md_cell(&c.text), md_cell(&c.source)));
            }
            md.push('\n');
        }

        md.push_str("## 5.2 Agent tree\n\n");
        if d.subnet_agents.is_empty() {
            md.push_str("_No subnet agents recorded._\n\n");
        } else {
            md.push_str("| Agent | Role | Type | Parent | Status | Tokens | Last report |\n| --- | --- | --- | --- | --- | ---: | --- |\n");
            for a in &d.subnet_agents {
                let tokens = a
                    .usage_json
                    .get("tokens")
                    .or_else(|| a.usage_json.get("total_tokens"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                md.push_str(&format!(
                    "| {} | {} | {} | {} | {} | {} | {} |\n",
                    md_code(&a.agent_id),
                    md_cell(&a.role),
                    md_cell(&a.type_name),
                    a.parent_agent_id.as_deref().map(md_code).unwrap_or_else(|| "—".into()),
                    md_cell(if a.status.is_empty() { "?" } else { &a.status }),
                    tokens,
                    md_cell(&truncate_chars(a.report.as_deref().unwrap_or("—"), 160))
                ));
            }
            md.push('\n');
        }

        md.push_str("## 5.3 Tool-call appendix\n\n");
        if d.tool_calls.is_empty() {
            md.push_str("_No tool calls recorded._\n\n");
        } else {
            md.push_str("| Time | Agent | Tool | Status | Exit | Duration (ms) | Network | Evidence |\n| --- | --- | --- | --- | ---: | ---: | --- | --- |\n");
            for t in &d.tool_calls {
                let mut ev: Vec<String> = Vec::new();
                if let Some(e) = &t.stdout_evidence_id {
                    ev.push(md_code(e));
                }
                if let Some(e) = &t.stderr_evidence_id {
                    ev.push(md_code(e));
                }
                md.push_str(&format!(
                    "| {} | {} | {} | {} | {} | {} | {} | {} |\n",
                    md_cell(&t.created_at),
                    md_cell(&t.subnet_agent_id),
                    md_cell(&t.tool),
                    t.status,
                    t.exit_code.map(|c| c.to_string()).unwrap_or_else(|| "—".into()),
                    t.duration_ms,
                    md_cell(if t.network.is_empty() { "—" } else { &t.network }),
                    if ev.is_empty() { "—".to_string() } else { ev.join(", ") }
                ));
            }
            md.push('\n');
            let denied: Vec<&ToolCall> = d.tool_calls.iter().filter(|t| t.status == ToolCallStatus::Denied).collect();
            if !denied.is_empty() {
                md.push_str(&format!("**Denied tool calls:** {}\n\n", denied.len()));
            }
        }

        md.push_str("## 5.4 Approvals and policy\n\n");
        if d.approvals.is_empty() {
            md.push_str("_No approvals were requested._\n\n");
        } else {
            md.push_str("| Tool | Agent | Reason | Status | Decided by | Note |\n| --- | --- | --- | --- | --- | --- |\n");
            for a in &d.approvals {
                md.push_str(&format!(
                    "| {} | {} | {} | {} | {} | {} |\n",
                    md_cell(a.tool.as_deref().unwrap_or("—")),
                    md_cell(a.subnet_agent_id.as_deref().unwrap_or("—")),
                    md_cell(&truncate_chars(a.reason.as_deref().unwrap_or("—"), 140)),
                    a.status,
                    md_cell(a.decided_by.as_deref().unwrap_or("—")),
                    md_cell(a.decision_note.as_deref().unwrap_or("—"))
                ));
            }
            md.push('\n');
        }

        md.push_str("## 5.5 Reproducibility\n\n");
        if let Some(r) = &d.run {
            md.push_str(&format!("- Run kind: `{}`; goal mode: `{}`; planner model: `{}`\n", r.kind, r.goal_mode.as_deref().unwrap_or("—"), r.model.as_deref().unwrap_or("—")));
            let tb = if r.token_budget == 0 { "unlimited".to_string() } else { r.token_budget.to_string() };
            md.push_str(&format!("- Network profile: `{}`; nix allowed: `{}`; tool calls: {}; token budget: {}\n", r.network_default.as_deref().unwrap_or("lab+web"), r.allow_nix, d.tool_calls.len(), tb));
        }
        if let Some(c) = &d.cluster {
            md.push_str(&format!("- Subnet cluster: version `{}`; hash `{}`; model `{}`; prompts hash `{}`; HCL `{}`\n", c.version.map(|v| v.to_string()).unwrap_or_else(|| "?".into()), md_code(&c.hash), md_cell(&c.model), md_code(&c.prompts_hash), md_code(&c.hcl_path)));
        }
        md.push_str(&format!("- Subnet agents: {}; goals: {}; constraints: {}\n\n", d.subnet_agents.len(), d.goals.len(), d.constraints.len()));
    }

    // ---- 6. Vector coverage ---------------------------------------------
    md.push_str("## 6. Vector coverage\n\n");
    if d.vectors.is_empty() {
        md.push_str("_No vectors in scope._\n\n");
    } else {
        md.push_str("| Vector | Code | Class | Severity | Implemented | In scope | Proven | Findings |\n");
        md.push_str("| --- | --- | --- | --- | --- | --- | --- | ---: |\n");
        for v in &d.vectors {
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} | {} |\n",
                md_code(&v.id),
                md_cell(&v.code),
                v.class.label(),
                v.severity,
                if v.implemented { "yes" } else { "no" },
                if v.in_scope { "yes" } else { "no" },
                if v.proven { "yes" } else { "no" },
                v.findings
            ));
        }
        md.push('\n');
    }

    // ---- 7. Methodology --------------------------------------------------
    md.push_str("## 7. Methodology\n\n");
    render_methodology_body(&mut md, d);

    // ---- 8. Limitations --------------------------------------------------
    md.push_str("## 8. Limitations\n\n");
    render_limitations_list(&mut md);
    md.push_str("---\n\n");
    md.push_str(&format!(
        "_freenet-loophole v{version} · report {} · generated {} · findings: {} · evidence: {}_\n",
        d.report_id,
        d.generated_at,
        d.findings.len(),
        d.findings.iter().map(|rf| rf.evidence.len()).sum::<usize>()
    ));
    md
}

/// Render one finding as a standalone, client-ready Markdown document.
///
/// The finding body is the exact same field table and narrative used by the
/// full report's "Finding details" section, followed by the source run/target
/// scope, methodology and limitations so the export can be read on its own.
fn render_finding_markdown(d: &ReportData) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let mut md = String::new();
    let rf = match d.findings.first() {
        Some(rf) => rf,
        None => {
            md.push_str("# Finding export\n\n_No finding was supplied for this export._\n");
            return md;
        }
    };
    let f = &rf.finding;
    let code = if f.code.trim().is_empty() { md_cell(&f.id) } else { md_cell(&f.code) };
    let title = if f.title.trim().is_empty() { md_cell(&f.id) } else { md_cell(&f.title) };
    md.push_str(&format!("# [{}] {} — {}\n\n", sev_label(f.severity), code, title));
    md.push_str(&format!(
        "> Generated by **freenet-loophole** v{version} on {} · single-finding export · finding {}\n\n",
        d.generated_at,
        md_code(&f.id)
    ));
    render_finding_content(&mut md, rf);
    md.push_str("## Source run and target\n\n");
    if d.run.is_some() {
        render_scope_markdown(&mut md, d);
    } else {
        md.push_str("_No source run is available for this finding; target details are in the finding table above._\n\n");
    }
    md.push_str("## Methodology\n\n");
    render_methodology_body(&mut md, d);
    md.push_str("## Limitations\n\n");
    render_limitations_list(&mut md);
    md.push_str("---\n\n");
    md.push_str(&format!(
        "_freenet-loophole v{version} · finding export {} · generated {} · evidence: {}_\n",
        f.id,
        d.generated_at,
        rf.evidence.len()
    ));
    md
}

trait IfEmpty {
    fn if_empty(self, f: impl FnOnce() -> String) -> String;
}
impl IfEmpty for String {
    fn if_empty(self, f: impl FnOnce() -> String) -> String {
        if self.trim().is_empty() {
            f()
        } else {
            self
        }
    }
}

fn render_json(d: &ReportData) -> Result<String> {
    let finding_objs: Vec<Value> = d
        .findings
        .iter()
        .map(|rf| {
            let mut obj = serde_json::to_value(&rf.finding).unwrap_or(Value::Null);
            if let Some(map) = obj.as_object_mut() {
                map.insert("evidence".into(), serde_json::to_value(&rf.evidence).unwrap_or(Value::Null));
                map.insert(
                    "vector".into(),
                    rf.vector.as_ref().map(|v| serde_json::to_value(v).unwrap_or(Value::Null)).unwrap_or(Value::Null),
                );
            }
            obj
        })
        .collect();
    let counts = severity_counts(&d.findings.iter().map(|rf| rf.finding.clone()).collect::<Vec<_>>());
    let by_sev: serde_json::Map<String, Value> = counts
        .iter()
        .map(|(sev, n)| (sev.as_str().to_string(), json!(n)))
        .collect();
    let mut intent_counts = serde_json::Map::new();
    for st in [IntentStatus::Pending, IntentStatus::Running, IntentStatus::Done, IntentStatus::Failed, IntentStatus::Skipped] {
        let n = d.intents.iter().filter(|i| i.status == st).count();
        intent_counts.insert(st.as_str().to_string(), json!(n));
    }
    let total_evidence: usize = d.findings.iter().map(|rf| rf.evidence.len()).sum();
    let confirmed_count = d
        .findings
        .iter()
        .filter(|rf| matches!(rf.finding.status, FindingStatus::Confirmed | FindingStatus::Fixed))
        .count();
    let mut proven_vectors: Vec<&str> = d
        .findings
        .iter()
        .filter(|rf| matches!(rf.finding.status, FindingStatus::Confirmed | FindingStatus::Fixed))
        .filter_map(|rf| rf.finding.vector_id.as_deref())
        .collect();
    proven_vectors.sort_unstable();
    proven_vectors.dedup();
    let doc = json!({
        "meta": {
            "report_id": d.report_id,
            "title": d.title,
            "format": "json",
            "generated_at": d.generated_at,
            "generator": "freenet-loophole",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "summary": {
            "text": d.short_summary,
            "findings": d.findings.len(),
            "confirmed": confirmed_count,
            "open": d.findings.len().saturating_sub(confirmed_count),
            "by_severity": by_sev,
            "proven_vectors": proven_vectors,
            "evidence": total_evidence,
            "facts": d.facts.len(),
            "intents": intent_counts,
        },
        "run": d.run,
        "target": {
            "testnet": d.testnet,
            "instance": d.instance,
        },
        "findings": finding_objs,
        "vector_coverage": d.vectors.iter().map(|v| json!({
            "id": v.id,
            "code": v.code,
            "name": v.name,
            "class": v.class,
            "class_label": v.class.label(),
            "class_code": v.class.code(),
            "severity": v.severity,
            "implemented": v.implemented,
            "in_scope": v.in_scope,
            "proven": v.proven,
            "findings": v.findings,
        })).collect::<Vec<_>>(),
        "intents": d.intents,
        "agents": d.agents,
        "facts": d.facts,
        "autonomous": {
            "goals": d.goals,
            "constraints": d.constraints,
            "tool_calls": d.tool_calls,
            "approvals": d.approvals,
            "subnet_agents": d.subnet_agents,
            "cluster": d.cluster,
        },
        "methodology": METHODOLOGY_MD,
        "limitations": LIMITATIONS,
    });
    Ok(serde_json::to_string_pretty(&doc)?)
}

fn csv_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if c == '"' {
            out.push_str("\"\"");
        } else {
            out.push(c);
        }
    }
    out.push('"');
    out
}

fn render_csv(d: &ReportData) -> String {
    let header = [
        "id", "code", "title", "severity", "class", "confidence", "status", "vector_id", "target",
        "instance_id", "run_id", "root_cause", "summary", "exploit_steps", "observations",
        "evidence_hashes", "evidence_count", "remediation", "created_at", "updated_at",
    ];
    let mut out = String::new();
    out.push_str(&header.iter().map(|h| csv_escape(h)).collect::<Vec<_>>().join(","));
    out.push('\n');
    // One physical line per finding: multi-line text fields are flattened with
    // spaces / "; " so the CSV is trivially one row per finding for any reader.
    let flat = |s: &str| s.replace("\r\n", " ").replace('\n', " ").replace('\r', " ");
    for rf in &d.findings {
        let f = &rf.finding;
        let observations = flat(&observations_of(f).join("; "));
        let hashes = rf
            .evidence
            .iter()
            .map(|e| e.sha256.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        let fields: [String; 20] = [
            f.id.clone(),
            f.code.clone(),
            f.title.clone(),
            f.severity.to_string(),
            f.class.as_str().to_string(),
            f.confidence.to_string(),
            f.status.to_string(),
            f.vector_id.clone().unwrap_or_default(),
            f.target.clone(),
            f.instance_id.clone().unwrap_or_default(),
            f.run_id.clone().unwrap_or_default(),
            flat(&f.root_cause),
            flat(&f.summary),
            flat(&f.exploit_steps.join("; ")),
            observations,
            hashes,
            rf.evidence.len().to_string(),
            flat(&f.remediation),
            f.created_at.clone(),
            f.updated_at.clone(),
        ];
        out.push_str(&fields.iter().map(|s| csv_escape(s)).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    out
}

// ---------------------------------------------------------------------------
// Data gathering + public API
// ---------------------------------------------------------------------------

fn normalize_format(format: &str) -> Result<&'static str> {
    match format.trim().to_ascii_lowercase().as_str() {
        "" | "md" | "markdown" => Ok("md"),
        "json" => Ok("json"),
        "csv" => Ok("csv"),
        other => Err(anyhow!(
            "unsupported report format '{other}' (expected one of: md, json, csv)"
        )),
    }
}

/// Load one finding's evidence manifest (finding links plus explicit
/// `evidence_ids`, sorted deterministically) and its vector definition.
fn load_report_finding(state: &AppState, catalog: &[VectorDef], f: Finding) -> Result<ReportFinding> {
    let mut evidence = state.db.evidence_for_finding(&f.id)?;
    let mut seen: std::collections::BTreeSet<String> = evidence.iter().map(|e| e.id.clone()).collect();
    for eid in &f.evidence_ids {
        if seen.contains(eid) {
            continue;
        }
        if let Some(e) = state.db.get_evidence(eid)? {
            seen.insert(e.id.clone());
            evidence.push(e);
        }
    }
    evidence.sort_by(|a, b| {
        evidence_sort_key(a.kind)
            .cmp(&evidence_sort_key(b.kind))
            .then_with(|| a.created_at.cmp(&b.created_at))
            .then_with(|| a.id.cmp(&b.id))
    });
    let vector = f.vector_id.as_ref().and_then(|vid| catalog.iter().find(|v| v.id == *vid).cloned());
    Ok(ReportFinding { finding: f, evidence, vector })
}

fn gather(
    state: &AppState,
    run_id: Option<&str>,
    report_id: &str,
    title: Option<&str>,
    _format: &'static str,
) -> Result<ReportData> {
    let run: Option<Run> = match run_id {
        Some(rid) => Some(
            state
                .db
                .get_run(rid)?
                .ok_or_else(|| anyhow!("unknown run {rid}"))?,
        ),
        None => None,
    };
    let mut findings: Vec<Finding> = match &run {
        Some(r) => state.db.list_findings_for_run(&r.id)?,
        None => state.db.list_findings()?,
    };
    findings.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.title.cmp(&b.title))
            .then_with(|| a.id.cmp(&b.id))
    });

    let catalog = crate::custom_vectors::catalog_with_custom(state);
    let mut report_findings = Vec::with_capacity(findings.len());
    for f in findings {
        report_findings.push(load_report_finding(state, &catalog, f)?);
    }

    let testnet = match run.as_ref().and_then(|r| r.target_testnet_id.as_deref()) {
        Some(tid) => state.db.get_testnet(tid)?,
        None => None,
    };
    let instance = match run.as_ref().and_then(|r| r.target_instance_id.as_deref()) {
        Some(iid) => state.db.get_instance(iid)?,
        None => None,
    };

    // Vector coverage: in-scope vectors, implemented vectors and anything with
    // findings. Deterministic catalog order.
    let mut coverage: Vec<CoverageRow> = Vec::new();
    for v in &catalog {
        let matching: Vec<&ReportFinding> = report_findings
            .iter()
            .filter(|rf| rf.finding.vector_id.as_deref() == Some(v.id.as_str()))
            .collect();
        let proven = matching.iter().any(|rf| rf.finding.status != FindingStatus::FalsePositive);
        let in_scope = run
            .as_ref()
            .map(|r| r.vector_ids.is_empty() || r.vector_ids.iter().any(|x| x == &v.id))
            .unwrap_or(false);
        if !(in_scope || v.implemented || !matching.is_empty()) {
            continue;
        }
        coverage.push(CoverageRow {
            id: v.id.clone(),
            code: v.code.clone(),
            name: v.name.clone(),
            class: v.class,
            severity: v.severity,
            implemented: v.implemented,
            in_scope,
            proven,
            findings: matching.len(),
        });
    }

    let (intents, agents, facts) = match &run {
        Some(r) => (
            state.db.list_intents(&r.id)?,
            state.db.list_agents(&r.id)?,
            state.db.list_facts(&r.id)?,
        ),
        None => (Vec::new(), Vec::new(), Vec::new()),
    };
    let (goals, constraints, tool_calls, approvals, subnet_agents, cluster) = match &run {
        Some(r) => (
            state.db.list_goals(&r.id)?,
            state.db.list_constraints(&r.id)?,
            state.db.list_tool_calls(&r.id)?,
            state.db.list_approvals(&r.id)?,
            state.db.list_subnet_agents(&r.id)?,
            state.db.get_subnet_cluster()?,
        ),
        None => (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), None),
    };

    let counts = severity_counts(&report_findings.iter().map(|rf| rf.finding.clone()).collect::<Vec<_>>());
    let proven_vectors = coverage.iter().filter(|v| v.proven).count();
    let short_summary = format!(
        "{} finding(s) ({} critical, {} high); {} vector(s) proven; {} intent(s) recorded",
        report_findings.len(),
        counts.iter().find(|(s, _)| *s == Severity::Critical).map(|(_, n)| *n).unwrap_or(0),
        counts.iter().find(|(s, _)| *s == Severity::High).map(|(_, n)| *n).unwrap_or(0),
        proven_vectors,
        intents.len()
    );

    let generated_at = now_iso();
    let default_title = match &run {
        Some(r) => format!("Freenet Loophole Security Assessment — {}", truncate_chars(r.goal.trim(), 80)),
        None => "Freenet Loophole Security Assessment — Findings".to_string(),
    };
    let title = title
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .unwrap_or(default_title);

    Ok(ReportData {
        report_id: report_id.to_string(),
        title,
        generated_at,
        run,
        testnet,
        instance,
        findings: report_findings,
        vectors: coverage,
        intents,
        agents,
        facts,
        goals,
        constraints,
        tool_calls,
        approvals,
        subnet_agents,
        cluster,
        short_summary,
    })
}

/// Generate and persist a report for `run_id` (or all findings when `None`).
///
/// * `format`: `"md"` (default), `"json"` or `"csv"`.
/// * `title`: optional override; a sensible default is derived from the run.
///
/// Writes the file under `config.reports_dir()`, records [`ReportInfo`] with the
/// blake3 digest of the file bytes, emits an SSE `report` event and returns the
/// persisted metadata.
pub fn generate_report(
    state: &Arc<AppState>,
    run_id: Option<&str>,
    title: Option<&str>,
    format: &str,
) -> Result<ReportInfo> {
    let fmt = normalize_format(format)?;
    let report_id = new_id("rep");
    let data = gather(state, run_id, &report_id, title, fmt)?;
    let bytes: Vec<u8> = match fmt {
        "md" => render_markdown(&data).into_bytes(),
        "json" => render_json(&data)?.into_bytes(),
        "csv" => render_csv(&data).into_bytes(),
        _ => unreachable!("normalize_format restricts formats"),
    };
    let sha256 = blake3::hash(&bytes).to_hex().to_string();
    let now = chrono::Utc::now();
    let stamp = now.format("%Y%m%d-%H%M%S").to_string();
    let scope = data
        .run
        .as_ref()
        .map(|r| r.id.clone())
        .unwrap_or_else(|| "all".to_string());
    let short_id = report_id.strip_prefix("rep_").unwrap_or(&report_id).to_string();
    let filename = format!("report-{scope}-{stamp}-{short_id}.{fmt}");
    let dir = state.config.reports_dir();
    std::fs::create_dir_all(&dir).with_context(|| format!("create reports dir {}", dir.display()))?;
    let path = dir.join(&filename);
    std::fs::write(&path, &bytes).with_context(|| format!("write report {}", path.display()))?;
    let info = ReportInfo {
        id: report_id.clone(),
        run_id: data.run.as_ref().map(|r| r.id.clone()),
        title: data.title.clone(),
        format: fmt.to_string(),
        filename,
        path: path.display().to_string(),
        sha256,
        size: bytes.len(),
        created_at: data.generated_at.clone(),
        summary: data.short_summary.clone(),
    };
    state.db.save_report(&info)?;
    state.emit(
        "report",
        info.run_id.as_deref(),
        None,
        serde_json::to_value(&info).unwrap_or(Value::Null),
    );
    Ok(info)
}

/// List all generated reports, newest first.
pub fn list_reports(state: &AppState) -> Result<Vec<ReportInfo>> {
    state.db.list_reports()
}

/// Fetch one report's metadata.
pub fn get_report(state: &AppState, id: &str) -> Result<Option<ReportInfo>> {
    state.db.get_report(id)
}

/// Read a report's exact bytes from disk (for the download endpoint).
pub fn read_report_bytes(state: &AppState, id: &str) -> Result<Vec<u8>> {
    let rep = state
        .db
        .get_report(id)?
        .ok_or_else(|| anyhow!("unknown report {id}"))?;
    std::fs::read(&rep.path).with_context(|| format!("read report {}", rep.path))
}

// ---------------------------------------------------------------------------
// Finding export (single Markdown, or a ZIP of Markdown files)
// ---------------------------------------------------------------------------

/// A single-finding Markdown export: attachment filename plus document text.
#[derive(Debug, Clone)]
pub struct FindingExport {
    pub filename: String,
    pub markdown: String,
}

/// A ZIP archive of single-finding Markdown exports.
#[derive(Debug, Clone)]
pub struct FindingsZip {
    pub filename: String,
    pub bytes: Vec<u8>,
    pub count: usize,
}

/// Make a value safe for use as a ZIP entry or attachment filename: ASCII
/// letters, digits, `.`, `_` and `-` are kept; everything else becomes one
/// dash. Leading/trailing dots and dashes are dropped and the length is capped.
fn sanitize_filename_part(raw: &str) -> String {
    let mut out = String::new();
    let mut pending_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            if pending_dash && !out.is_empty() {
                out.push('-');
            }
            pending_dash = false;
            out.push(ch);
        } else {
            pending_dash = true;
        }
    }
    let trimmed = out.trim_matches(|c| c == '-' || c == '.');
    let mut s: String = trimmed.chars().take(96).collect();
    while s.ends_with('-') || s.ends_with('.') {
        s.pop();
    }
    s
}

fn short_finding_id(f: &Finding) -> String {
    let raw = f.id.trim();
    let stripped = raw
        .strip_prefix("finding_")
        .or_else(|| raw.strip_prefix("finding-"))
        .or_else(|| raw.strip_prefix("fnd_"))
        .unwrap_or(raw);
    let mut s: String = sanitize_filename_part(stripped).chars().take(12).collect();
    while s.ends_with('-') || s.ends_with('.') {
        s.pop();
    }
    s
}

/// Stable, human-readable export stem for one finding. A code is preferred;
/// when several findings share a code (common across runs) the finding id (or
/// a short suffix of it) is appended so ZIP entries do not collide.
fn finding_export_stem(f: &Finding) -> String {
    let code = sanitize_filename_part(&f.code);
    let id = sanitize_filename_part(&f.id);
    if code.is_empty() {
        return if id.is_empty() { "finding".into() } else { id };
    }
    if id == code || id.starts_with(&format!("{code}-")) {
        return id;
    }
    let short = short_finding_id(f);
    if short.is_empty() || short == code {
        code
    } else {
        format!("{code}-{short}")
    }
}

/// Ensure ZIP entry names are unique even on case-insensitive filesystems.
fn unique_zip_entry_name(stem: &str, used: &mut std::collections::BTreeMap<String, usize>) -> String {
    let key = stem.to_ascii_lowercase();
    let n = used.entry(key).or_insert(0);
    *n += 1;
    if *n == 1 {
        format!("{stem}.md")
    } else {
        format!("{stem}-{}.md", *n)
    }
}

/// Build the one-finding [`ReportData`] used by [`render_finding_markdown`]:
/// finding + evidence + vector, plus its source run/testnet/instance when the
/// finding is linked to a run (all fields are read-only context, never raw
/// evidence bytes).
fn export_data_for(
    state: &AppState,
    catalog: &[VectorDef],
    f: Finding,
    generated_at: &str,
) -> Result<ReportData> {
    let run = match f.run_id.as_deref() {
        Some(rid) => state.db.get_run(rid)?,
        None => None,
    };
    let testnet = match run.as_ref().and_then(|r| r.target_testnet_id.as_deref()) {
        Some(tid) => state.db.get_testnet(tid)?,
        None => None,
    };
    let instance = match run.as_ref().and_then(|r| r.target_instance_id.as_deref()) {
        Some(iid) => state.db.get_instance(iid)?,
        None => None,
    };
    let title = if f.title.trim().is_empty() { f.id.clone() } else { f.title.clone() };
    let report_id = f.id.clone();
    let rf = load_report_finding(state, catalog, f)?;
    Ok(ReportData {
        report_id,
        title,
        generated_at: generated_at.to_string(),
        run,
        testnet,
        instance,
        findings: vec![rf],
        vectors: Vec::new(),
        intents: Vec::new(),
        agents: Vec::new(),
        facts: Vec::new(),
        goals: Vec::new(),
        constraints: Vec::new(),
        tool_calls: Vec::new(),
        approvals: Vec::new(),
        subnet_agents: Vec::new(),
        cluster: None,
        short_summary: String::new(),
    })
}

/// Render one finding as Markdown for download. Returns the attachment
/// filename (`<code-or-id>.md`) and the document.
pub fn export_finding_markdown(state: &AppState, finding_id: &str) -> Result<FindingExport> {
    let finding = state
        .db
        .get_finding(finding_id)?
        .ok_or_else(|| anyhow!("unknown finding {finding_id}"))?;
    let filename = format!("{}.md", finding_export_stem(&finding));
    let catalog = crate::custom_vectors::catalog_with_custom(state);
    let generated_at = now_iso();
    let data = export_data_for(state, &catalog, finding, &generated_at)?;
    Ok(FindingExport { filename, markdown: render_finding_markdown(&data) })
}

/// Render several findings as one ZIP archive of Markdown files (one `.md` per
/// finding, in request order). Duplicate ids are collapsed; unknown ids are an
/// error. Callers validate existence first so HTTP can answer 404, but this
/// function is safe to call directly (e.g. from tests).
pub fn export_findings_zip(state: &AppState, finding_ids: &[String]) -> Result<FindingsZip> {
    let mut seen = std::collections::BTreeSet::new();
    let mut unique: Vec<String> = Vec::new();
    for id in finding_ids {
        let id = id.trim();
        if !id.is_empty() && seen.insert(id.to_string()) {
            unique.push(id.to_string());
        }
    }
    if unique.is_empty() {
        return Err(anyhow!("select at least one finding to export"));
    }
    let catalog = crate::custom_vectors::catalog_with_custom(state);
    let now = chrono::Utc::now();
    let generated_at = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mut used: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut entries: Vec<ZipEntry> = Vec::with_capacity(unique.len());
    for id in &unique {
        let finding = state
            .db
            .get_finding(id)?
            .ok_or_else(|| anyhow!("unknown finding {id}"))?;
        let name = unique_zip_entry_name(&finding_export_stem(&finding), &mut used);
        let data = export_data_for(state, &catalog, finding, &generated_at)?;
        let markdown = render_finding_markdown(&data);
        entries.push(ZipEntry { name, data: markdown.into_bytes() });
    }
    let count = entries.len();
    let bytes = store_zip(&entries, &now);
    let stamp = now.format("%Y%m%d-%H%M%S").to_string();
    let filename = format!("loophole-findings-{count}-{stamp}.zip");
    Ok(FindingsZip { filename, bytes, count })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = TMP_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("loophole-report-test-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_finding() -> Finding {
        Finding {
            id: "find_test_1".into(),
            vector_id: Some("calliope.board-equal-bump-order".into()),
            code: "FDA-C-04".into(),
            run_id: Some("run_test".into()),
            instance_id: Some("inst_test".into()),
            title: "Board equal-bump metadata merge is order-dependent and summary-blind".into(),
            severity: Severity::High,
            class: VectorClass::OrderExecution,
            confidence: Confidence::High,
            status: FindingStatus::Confirmed,
            target: "calliope_board".into(),
            summary: "Two equal-bump entries for one thread resolve first-writer-wins and never reconcile.".into(),
            root_cause: "update_state replaces metadata only when bump is strictly greater; summarize_state emits id->bump only.".into(),
            exploit_steps: vec![
                "Apply two equal-bump entries for the same thread in opposite orders on two nodes.".into(),
                "Observe divergent titles while both summaries report the same bump.".into(),
            ],
            evidence_ids: vec!["ev_1".into(), "ev_2".into()],
            remediation: "Make equal-bump metadata merges deterministic and include metadata in the summary.".into(),
            details: json!({"observations": ["node 0 and node 1 show different thread titles"]}),
            tags: vec!["calliope".into(), "board".into(), "order".into()],
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-01T00:00:01Z".into(),
            source: Some("vector".into()),
            ..Default::default()
        }
    }

    fn sample_evidence() -> Vec<Evidence> {
        vec![
            Evidence {
                id: "ev_1".into(),
                run_id: Some("run_test".into()),
                intent_id: Some("intent_1".into()),
                finding_id: Some("find_test_1".into()),
                kind: EvidenceKind::StateBefore,
                label: "state before attack".into(),
                content_type: "application/cbor".into(),
                sha256: "aa".repeat(32),
                size: 128,
                path: "aa/aa".into(),
                created_at: "2026-01-01T00:00:00Z".into(),
                metadata: json!({}),
            },
            Evidence {
                id: "ev_2".into(),
                run_id: Some("run_test".into()),
                intent_id: Some("intent_1".into()),
                finding_id: Some("find_test_1".into()),
                kind: EvidenceKind::Request,
                label: "update request".into(),
                content_type: "application/json".into(),
                sha256: "bb".repeat(32),
                size: 256,
                path: "bb/bb".into(),
                created_at: "2026-01-01T00:00:01Z".into(),
                metadata: json!({}),
            },
        ]
    }

    fn sample_data() -> ReportData {
        let f = sample_finding();
        let evidence = sample_evidence();
        let run = Run {
            id: "run_test".into(),
            goal: "Prove the Calliope thread state-replacement vector".into(),
            status: RunStatus::Completed,
            planner: "deterministic".into(),
            target_testnet_id: Some("tn_1".into()),
            target_instance_id: Some("inst_test".into()),
            vector_ids: vec!["calliope.board-equal-bump-order".into()],
            autonomy: Autonomy::Full,
            max_steps: 8,
            steps_used: 1,
            token_budget: 10_000,
            tokens_used: 0,
            worker_count: 2,
            scope: vec![],
            created_at: "2026-01-01T00:00:00Z".into(),
            started_at: Some("2026-01-01T00:00:00Z".into()),
            finished_at: Some("2026-01-01T00:00:05Z".into()),
            error: None,
            summary: Some("1 intents, 1 proven findings".into()),
            parent_run_id: None,
            model: None,
            ..Default::default()
        };
        let testnet = Testnet {
            id: "tn_1".into(),
            name: "primary".into(),
            status: TestnetStatus::Running,
            gateways: 1,
            peers: 2,
            binary: "/usr/local/bin/freenet".into(),
            run_root: Some("/tmp/net".into()),
            created_at: "2026-01-01T00:00:00Z".into(),
            started_at: Some("2026-01-01T00:00:00Z".into()),
            stopped_at: None,
            error: None,
            nodes: vec![NodeInfo {
                index: 0,
                role: "gateway".into(),
                id: "gw".into(),
                ws_url: "ws://127.0.0.1:7509/v1/contract/command".into(),
                network_port: 7509,
                data_dir: "/tmp/net/gw".into(),
                log_path: "/tmp/net/gw/peer.log".into(),
                alive: true,
                hosted: vec![],
            }],
            restart_count: 0,
            last_restarted_at: None,
        };
        let instance = ContractInstance {
            id: "inst_test".into(),
            artifact_id: "art_1".into(),
            testnet_id: "tn_1".into(),
            name: "lab thread".into(),
            kind: "calliope_thread".into(),
            instance_id_b58: "5xAbc".into(),
            ..Default::default()
        };
        let intent = Intent {
            id: "intent_1".into(),
            run_id: "run_test".into(),
            agent_id: Some("agent_1".into()),
            vector_id: Some("calliope.board-equal-bump-order".into()),
            title: "[FDA-C-04] Board equal-bump order divergence".into(),
            description: "playbook".into(),
            status: IntentStatus::Done,
            priority: 4,
            sequence: 0,
            result_summary: Some("proven: state replaced".into()),
            finding_id: Some("find_test_1".into()),
            error: None,
            created_at: "2026-01-01T00:00:00Z".into(),
            started_at: Some("2026-01-01T00:00:00Z".into()),
            finished_at: Some("2026-01-01T00:00:04Z".into()),
            ..Default::default()
        };
        let agent = Agent {
            id: "agent_1".into(),
            run_id: "run_test".into(),
            role: "worker".into(),
            name: "worker-1".into(),
            status: AgentStatus::Completed,
            model: None,
            current_intent_id: None,
            parent_agent_id: None,
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-01T00:00:04Z".into(),
            last_error: None,
            event_count: 7,
        };
        let fact = Fact {
            id: "fact_1".into(),
            run_id: "run_test".into(),
            intent_id: Some("intent_1".into()),
            agent_id: Some("agent_1".into()),
            text: "node 0 accepted the replacement state".into(),
            source: Some("vector:calliope.board-equal-bump-order".into()),
            created_at: "2026-01-01T00:00:02Z".into(),
            ..Default::default()
        };
        let vector = crate::vectors::find("calliope.board-equal-bump-order");
        let finding = f.clone();
        let vectors = vec![CoverageRow {
            id: "calliope.board-equal-bump-order".into(),
            code: "FDA-C-04".into(),
            name: vector.as_ref().unwrap().name.clone(),
            class: VectorClass::OrderExecution,
            severity: Severity::High,
            implemented: true,
            in_scope: true,
            proven: true,
            findings: 1,
        }];
        ReportData {
            report_id: "rep_test".into(),
            title: "Test Security Report".into(),
            generated_at: "2026-01-02T03:04:05Z".into(),
            run: Some(run),
            testnet: Some(testnet),
            instance: Some(instance),
            findings: vec![ReportFinding { finding, evidence, vector }],
            vectors,
            intents: vec![intent],
            agents: vec![agent],
            facts: vec![fact],
            goals: vec![],
            constraints: vec![],
            tool_calls: vec![],
            approvals: vec![],
            subnet_agents: vec![],
            cluster: None,
            short_summary: "1 finding(s) (0 critical, 1 high); 1 vector(s) proven; 1 intent(s) recorded".into(),
        }
    }

    #[test]
    fn autonomous_sections_render_goals_tools_approvals_and_open_candidates() {
        let mut d = sample_data();
        d.run.as_mut().unwrap().kind = RunKind::Autonomous;
        d.run.as_mut().unwrap().goal_mode = Some("decompose".into());
        d.run.as_mut().unwrap().network_default = Some("lab+web".into());
        d.goals.push(Goal {
            id: "goal_1".into(),
            run_id: "run_test".into(),
            title: "Confirm Calliope order divergence".into(),
            description: "Prove the ordering flaw".into(),
            acceptance: "A confirmed finding from the oracle vector".into(),
            status: GoalStatus::Proven,
            source: "agent".into(),
            finding_id: Some("fnd_1".into()),
            evidence_ids: vec!["ev_1".into()],
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-01T00:00:05Z".into(),
            ..Default::default()
        });
        d.constraints.push(Constraint {
            id: "con_1".into(),
            run_id: "run_test".into(),
            kind: "deny".into(),
            text: "Do not touch the live node".into(),
            source: "operator".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
        });
        d.subnet_agents.push(SubnetAgent {
            agent_id: "agent_plan".into(),
            run_id: "run_test".into(),
            type_name: "loophole-planner".into(),
            role: "planner".into(),
            status: "idle".into(),
            report: Some("Plan complete".into()),
            created_at: "2026-01-01T00:00:00Z".into(),
            ..Default::default()
        });
        d.tool_calls.push(ToolCall {
            id: "tc_1".into(),
            run_id: "run_test".into(),
            subnet_agent_id: "agent_worker".into(),
            call_id: "call_1".into(),
            tool: "tools.sandbox_exec".into(),
            status: ToolCallStatus::Ok,
            exit_code: Some(0),
            duration_ms: 123,
            network: "lab+web".into(),
            stdout_evidence_id: Some("ev_out".into()),
            created_at: "2026-01-01T00:00:02Z".into(),
            ..Default::default()
        });
        d.approvals.push(Approval {
            id: "apr_1".into(),
            run_id: "run_test".into(),
            subnet_agent_id: Some("agent_worker".into()),
            tool: Some("tools.sandbox_exec".into()),
            reason: Some("direct egress".into()),
            status: ApprovalStatus::Denied,
            decided_by: Some("operator".into()),
            decision_note: Some("not needed".into()),
            created_at: "2026-01-01T00:00:03Z".into(),
            ..Default::default()
        });
        d.cluster = Some(SubnetCluster {
            version: Some(1),
            hash: "abc123".into(),
            hcl_path: "data/subnet/cluster.hcl".into(),
            applied_at: "2026-01-01T00:00:00Z".into(),
            model: "deepseek-flash".into(),
            prompts_hash: "def456".into(),
        });
        d.findings[0].finding.status = FindingStatus::Open;
        d.findings[0].finding.source = Some("agent".into());
        let md = render_markdown(&d);
        for needle in [
            "## 5.1 Autonomous plan: goals and constraints",
            "Confirm Calliope order divergence",
            "Do not touch the live node",
            "## 5.2 Agent tree",
            "loophole-planner",
            "## 5.3 Tool-call appendix",
            "tools.sandbox_exec",
            "## 5.4 Approvals and policy",
            "direct egress",
            "## 5.5 Reproducibility",
            "prompts hash",
            "candidates",
        ] {
            assert!(md.contains(needle), "missing {needle:?} in markdown:\n{md}");
        }
        let json = render_json(&d).unwrap();
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["autonomous"]["goals"][0]["title"], "Confirm Calliope order divergence");
        assert_eq!(v["autonomous"]["tool_calls"][0]["tool"], "tools.sandbox_exec");
        assert_eq!(v["autonomous"]["approvals"][0]["status"], "denied");
        assert_eq!(v["autonomous"]["cluster"]["model"], "deepseek-flash");
        assert_eq!(v["autonomous"]["subnet_agents"][0]["role"], "planner");
    }

    #[test]
    fn markdown_contains_all_required_sections_and_escaping() {
        let mut d = sample_data();
        d.findings[0].finding.title = "Title with | pipe and\nnewline".into();
        let md = render_markdown(&d);
        for needle in [
            "# Test Security Report",
            "## 1. Executive summary",
            "## 2. Scope and target",
            "## 3. Findings",
            "## 4. Finding details",
            "## 5. Run summary",
            "## 6. Vector coverage",
            "## 7. Methodology",
            "## 8. Limitations",
            "FDA-C-04",
            "Board equal-bump",
            "Root cause",
            "Exploit steps",
            "1. Apply two equal-bump entries",
            "2. Observe divergent titles",
            "Observations",
            "node 0 and node 1 show different thread titles",
            "Evidence",
            "state before attack",
            &"aa".repeat(32),
            "Remediation",
            "Make equal-bump metadata merges deterministic",
            "Prove the Calliope thread state-replacement vector",
            "primary",
            "worker-1",
            "node 0 accepted the replacement state",
            "2026-01-02T03:04:05Z",
            "rep_test",
        ] {
            assert!(md.contains(needle), "markdown missing {needle:?}");
        }
        // Table-breaking characters are escaped in the findings table.
        assert!(md.contains("Title with \\| pipe and newline"), "title pipe not escaped");
        // Every finding contributes evidence hash + label; no raw evidence bytes.
        assert!(md.contains("| state before attack | state_before | application/cbor | 128 |"));
        // The generated report is client-ready: no placeholder markers.
        assert!(!md.contains("TODO"));
    }

    #[test]
    fn markdown_for_multiple_findings_is_severity_sorted_and_handles_empty_scope() {
        let mut d = sample_data();
        let mut low = sample_finding();
        low.id = "find_low".into();
        low.code = "FDA-R-003".into();
        low.severity = Severity::Low;
        low.title = "Low severity item".into();
        low.vector_id = None;
        low.evidence_ids.clear();
        d.findings.push(ReportFinding { finding: low, evidence: vec![], vector: None });
        // sort like gather() does
        d.findings.sort_by(|a, b| {
            b.finding.severity.rank().cmp(&a.finding.severity.rank()).then_with(|| a.finding.code.cmp(&b.finding.code))
        });
        let md = render_markdown(&d);
        let high_pos = md.find("### 4.1 [High]").expect("high detail section");
        let low_pos = md.find("### 4.2 [Low]").expect("low detail section");
        assert!(high_pos < low_pos, "higher severity must come first");
        assert!(md.contains("_No evidence records are linked to this finding._"));

        // Empty findings: report still renders with a clear no-findings note.
        d.findings.clear();
        let md = render_markdown(&d);
        assert!(md.contains("No findings recorded for this scope"));
        assert!(md.contains("_No confirmed findings are linked to this scope."));
        assert!(md.contains("## 8. Limitations"));
    }

    #[test]
    fn csv_is_one_quoted_row_per_finding_with_escaping() {
        let d = sample_data();
        let csv = render_csv(&d);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 2, "header + one finding row");
        assert!(lines[0].starts_with("\"id\",\"code\",\"title\""));
        assert!(lines[1].starts_with("\"find_test_1\",\"FDA-C-04\""));
        // all fields quoted; embedded quotes doubled
        let mut f = sample_finding();
        f.summary = "He said \"hello\" and left".into();
        let mut d2 = sample_data();
        d2.findings[0].finding = f;
        let csv2 = render_csv(&d2);
        assert!(csv2.contains("\"He said \"\"hello\"\" and left\""), "quote escaping failed: {csv2}");
        // evidence hashes are semicolon-joined
        assert!(csv2.contains(&format!("\"{}; {}\"", "aa".repeat(32), "bb".repeat(32))));
        // empty findings -> header only
        let mut d3 = sample_data();
        d3.findings.clear();
        assert_eq!(render_csv(&d3).lines().count(), 1);
    }

    #[test]
    fn json_includes_meta_run_findings_evidence_and_coverage() {
        let d = sample_data();
        let s = render_json(&d).unwrap();
        let v: Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["meta"]["report_id"], "rep_test");
        assert_eq!(v["meta"]["title"], "Test Security Report");
        assert_eq!(v["run"]["id"], "run_test");
        assert_eq!(v["run"]["status"], "completed");
        assert_eq!(v["findings"][0]["id"], "find_test_1");
        assert_eq!(v["findings"][0]["severity"], "high");
        assert_eq!(v["findings"][0]["evidence"][0]["id"], "ev_1");
        assert_eq!(v["findings"][0]["evidence"][0]["sha256"], "aa".repeat(32));
        assert_eq!(v["findings"][0]["vector"]["id"], "calliope.board-equal-bump-order");
        assert_eq!(v["vector_coverage"][0]["proven"], true);
        assert_eq!(v["target"]["testnet"]["name"], "primary");
        assert_eq!(v["summary"]["findings"], 1);
        assert_eq!(v["summary"]["by_severity"]["high"], 1);
        assert_eq!(v["summary"]["by_severity"]["critical"], 0);
        assert_eq!(v["intents"][0]["id"], "intent_1");
        assert!(v["methodology"].as_str().unwrap().contains("oracle"));
        assert!(v["limitations"].as_array().unwrap().len() >= 4);
    }

    #[test]
    fn normalize_format_accepts_aliases_and_rejects_unknown() {
        assert_eq!(normalize_format("").unwrap(), "md");
        assert_eq!(normalize_format("md").unwrap(), "md");
        assert_eq!(normalize_format("Markdown").unwrap(), "md");
        assert_eq!(normalize_format(" JSON ").unwrap(), "json");
        assert_eq!(normalize_format("csv").unwrap(), "csv");
        assert!(normalize_format("pdf").is_err());
        assert!(normalize_format("html").is_err());
    }

    #[test]
    fn generate_report_writes_file_hashes_and_indexes_it() {
        let dir = temp_dir("gen");
        let mut cfg = Config::from_env();
        cfg.data_dir = dir.clone();
        cfg.skills_dir = dir.join("skills");
        cfg.assets_dir = dir.join("assets");
        let state = AppState::new(cfg).unwrap();

        // Seed a run, finding and evidence rows directly (no testnet needed).
        let run = Run {
            id: "run_rep".into(),
            goal: "Demo goal for report generation".into(),
            status: RunStatus::Completed,
            planner: "deterministic".into(),
            target_testnet_id: None,
            target_instance_id: None,
            vector_ids: vec!["calliope.board-equal-bump-order".into()],
            autonomy: Autonomy::Full,
            max_steps: 4,
            steps_used: 1,
            token_budget: 1000,
            tokens_used: 0,
            worker_count: 1,
            scope: vec![],
            created_at: "2026-01-01T00:00:00Z".into(),
            started_at: None,
            summary: Some("1 intents, 1 proven findings".into()),
            ..Default::default()
        };
        state.db.save_run(&run).unwrap();
        let mut f = sample_finding();
        f.run_id = Some(run.id.clone());
        state.db.save_finding(&f).unwrap();
        let mut e = sample_evidence().remove(0);
        e.run_id = Some(run.id.clone());
        state.db.save_evidence(&e).unwrap();

        // md
        let rep = generate_report(&state, Some(&run.id), None, "md").unwrap();
        assert_eq!(rep.format, "md");
        assert_eq!(rep.run_id.as_deref(), Some("run_rep"));
        assert!(rep.filename.starts_with("report-run_rep-"));
        assert!(rep.filename.ends_with(".md"));
        let bytes = read_report_bytes(&state, &rep.id).unwrap();
        assert_eq!(bytes.len(), rep.size);
        assert_eq!(blake3::hash(&bytes).to_hex().to_string(), rep.sha256);
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("Demo goal for report generation"));
        assert!(text.contains("FDA-C-04"));
        assert!(rep.title.contains("Security Assessment"));
        assert!(rep.summary.contains("1 finding(s)"));

        // json
        let rep_json = generate_report(&state, Some(&run.id), Some("Custom Title"), "json").unwrap();
        assert_eq!(rep_json.format, "json");
        assert_eq!(rep_json.title, "Custom Title");
        let parsed: Value = serde_json::from_slice(&read_report_bytes(&state, &rep_json.id).unwrap()).unwrap();
        assert_eq!(parsed["run"]["id"], "run_rep");
        assert_eq!(parsed["findings"][0]["id"], "find_test_1");
        assert_eq!(parsed["target"]["testnet"], Value::Null);

        // csv
        let rep_csv = generate_report(&state, Some(&run.id), None, "csv").unwrap();
        let csv = String::from_utf8(read_report_bytes(&state, &rep_csv.id).unwrap()).unwrap();
        assert_eq!(csv.lines().count(), 2);
        assert!(csv.contains("\"find_test_1\""));

        // no-run report aggregates all findings
        let rep_all = generate_report(&state, None, Some("All findings"), "md").unwrap();
        assert_eq!(rep_all.run_id, None);
        assert!(rep_all.filename.starts_with("report-all-"));
        let all_md = String::from_utf8(read_report_bytes(&state, &rep_all.id).unwrap()).unwrap();
        assert!(all_md.contains("All findings"));
        assert!(all_md.contains("FDA-C-04"));

        // listing is newest-first and contains all four reports
        let reports = list_reports(&state).unwrap();
        assert_eq!(reports.len(), 4);
        assert!(get_report(&state, &rep.id).unwrap().is_some());
        assert!(get_report(&state, "rep_missing").unwrap().is_none());
        assert!(read_report_bytes(&state, "rep_missing").is_err());

        // unknown run / bad format are errors
        assert!(generate_report(&state, Some("run_missing"), None, "md").is_err());
        assert!(generate_report(&state, Some(&run.id), None, "pdf").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn single_finding_markdown_is_standalone_and_reuses_detail_blocks() {
        let mut d = sample_data();
        d.findings[0].finding.title = "Title with | pipe and\nnewline".into();
        let md = render_finding_markdown(&d);
        assert!(
            md.starts_with("# [High] FDA-C-04 — Title with \\| pipe and newline\n\n"),
            "unexpected heading:\n{md}"
        );
        for needle in [
            "single-finding export · finding `find_test_1`",
            "| Finding ID | `find_test_1` |",
            "| Severity | **High** |",
            "| Class | Order execution (O) |",
            "| Vector | `calliope.board-equal-bump-order`",
            "**Summary**",
            "**Root cause**",
            "**Exploit steps**",
            "1. Apply two equal-bump entries",
            "**Observations**",
            "**Evidence**",
            "state before attack",
            "| state_before | application/cbor | 128 |",
            &"aa".repeat(32),
            "**Remediation**",
            "**Technical details**",
            "## Source run and target",
            "| Run ID | `run_test` |",
            "Prove the Calliope thread state-replacement vector",
            "| Target testnet | primary (`tn_1`) — status running |",
            "| Target instance | lab thread (`inst_test`, kind calliope_thread) |",
            "ws://127.0.0.1:7509/v1/contract/command",
            "## Methodology",
            "## Limitations",
            "freenet-loophole",
            "finding export find_test_1",
            "evidence: 2",
        ] {
            assert!(md.contains(needle), "single-finding markdown missing {needle:?}:\n{md}");
        }
        // It is a finding document, not the full portfolio report.
        assert!(!md.contains("## 1. Executive summary"));
        assert!(!md.contains("## 4. Finding details"));
        assert!(!md.contains("**Key findings**"));
        assert_eq!(md.matches("**Root cause**").count(), 1, "finding body must not be duplicated");
        assert!(!md.contains("TODO"));

        // A finding without a source run still exports cleanly and says so.
        let mut d = sample_data();
        d.run = None;
        d.testnet = None;
        d.instance = None;
        let md = render_finding_markdown(&d);
        assert!(md.contains("_No source run is available for this finding; target details are in the finding table above._"));
        assert!(!md.contains("## 1. Executive summary"));
        assert!(md.contains("## Source run and target"));
        assert!(md.contains("## Methodology"));
        assert!(md.contains("## Limitations"));
    }

    #[test]
    fn export_stems_are_safe_and_unique_for_shared_codes() {
        let base = sample_finding();
        let stem = |id: &str, code: &str| {
            let mut f = base.clone();
            f.id = id.into();
            f.code = code.into();
            finding_export_stem(&f)
        };
        assert_eq!(stem("FDA-C-04-79befe", "FDA-C-04"), "FDA-C-04-79befe");
        assert_eq!(stem("finding_e520b0b2a020", "FDA-C-04"), "FDA-C-04-e520b0b2a020");
        assert_eq!(stem("finding_984cf6f515ee", "FDA-R-03"), "FDA-R-03-984cf6f515ee");
        assert_eq!(stem("PROV-C-01", "PROV-C-01"), "PROV-C-01");
        assert_eq!(stem("finding_abc", ""), "finding_abc");
        assert_eq!(stem("", ""), "finding");
        // Path separators, spaces and Markdown pipes never reach a filename.
        let ugly = stem("weird/id with spaces", "C/1 | x");
        assert_eq!(ugly, "C-1-x-weird-id-wit", "unexpected sanitized stem: {ugly}");
        let traversal = stem("x", "../etc/passwd");
        assert!(!traversal.contains('/') && !traversal.contains(".."), "{traversal}");
        assert_eq!(traversal, "etc-passwd-x");

        // ZIP entry names disambiguate repeated stems, case-insensitively.
        let mut used = std::collections::BTreeMap::new();
        assert_eq!(unique_zip_entry_name("FDA-C-04", &mut used), "FDA-C-04.md");
        assert_eq!(unique_zip_entry_name("FDA-C-04", &mut used), "FDA-C-04-2.md");
        assert_eq!(unique_zip_entry_name("fda-c-04", &mut used), "fda-c-04-3.md");
    }

    #[test]
    fn export_finding_markdown_and_zip_are_self_contained() {
        let dir = temp_dir("export");
        let mut cfg = Config::from_env();
        cfg.data_dir = dir.clone();
        cfg.skills_dir = dir.join("skills");
        cfg.assets_dir = dir.join("assets");
        let state = AppState::new(cfg).unwrap();

        // Seed a run with its target testnet/instance, two findings sharing a
        // code, and evidence rows attached to the first finding.
        let sample = sample_data();
        let mut run = sample.run.clone().unwrap();
        run.id = "run_export".into();
        run.status = RunStatus::Completed;
        state.db.save_run(&run).unwrap();
        state.db.save_testnet(sample.testnet.as_ref().unwrap()).unwrap();
        state.db.save_instance(sample.instance.as_ref().unwrap()).unwrap();
        for mut e in sample_evidence() {
            e.finding_id = Some("find_test_1".into());
            e.run_id = Some("run_export".into());
            state.db.save_evidence(&e).unwrap();
        }
        let mut f1 = sample_finding();
        f1.run_id = Some("run_export".into());
        state.db.save_finding(&f1).unwrap();
        let mut f2 = sample_finding();
        f2.id = "finding_export2".into();
        f2.title = "Second finding sharing the same code".into();
        f2.run_id = Some("run_export".into());
        f2.evidence_ids.clear();
        f2.summary = "A different summary that must not leak into the first export.".into();
        f2.details = json!({"note": "second-only detail"});
        state.db.save_finding(&f2).unwrap();

        // Single export: filename from the code/id, complete standalone document.
        let one = export_finding_markdown(&state, "find_test_1").unwrap();
        assert_eq!(one.filename, "FDA-C-04-find_test_1.md");
        for needle in [
            "# [High] FDA-C-04 — Board equal-bump metadata merge is order-dependent and summary-blind",
            "single-finding export · finding `find_test_1`",
            "| Run ID | `run_export` |",
            "Prove the Calliope thread state-replacement vector",
            "| Target testnet | primary (`tn_1`) — status running |",
            "| Target instance | lab thread (`inst_test`, kind calliope_thread) |",
            "state before attack",
            &"aa".repeat(32),
            "## Methodology",
            "## Limitations",
            "finding export find_test_1",
        ] {
            assert!(one.markdown.contains(needle), "export missing {needle:?}:\n{}", one.markdown);
        }
        assert!(one.markdown.contains("single-finding export"));
        assert!(!one.markdown.contains("Second finding sharing the same code"));
        assert!(!one.markdown.contains("second-only detail"));
        assert!(!one.markdown.contains("## 1. Executive summary"));
        assert_eq!(one.markdown.matches("**Root cause**").count(), 1);
        assert!(export_finding_markdown(&state, "find_missing").is_err());

        // Batch export: one .md per finding, request order, deduped ids.
        let zip = export_findings_zip(
            &state,
            &[
                "find_test_1".into(),
                "finding_export2".into(),
                "find_test_1".into(),
            ],
        )
        .unwrap();
        assert_eq!(zip.count, 2);
        assert!(zip.filename.starts_with("loophole-findings-2-"), "{}", zip.filename);
        assert!(zip.filename.ends_with(".zip"));
        let parsed = crate::zip::parse_store_zip(&zip.bytes);
        let names: Vec<&str> = parsed.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["FDA-C-04-find_test_1.md", "FDA-C-04-export2.md"]);
        let md1 = String::from_utf8(parsed[0].data.clone()).unwrap();
        let md2 = String::from_utf8(parsed[1].data.clone()).unwrap();
        assert!(md1.contains("find_test_1") && md1.contains("state before attack"));
        assert!(!md1.contains("Second finding sharing the same code"));
        assert!(md2.contains("Second finding sharing the same code"));
        assert!(md2.contains("second-only detail"));
        assert!(!md2.contains("state before attack"));
        assert!(!md2.contains("FDA-C-04-find_test_1.md"), "findings must not bleed into each other");
        let provenance = |md: &str| {
            md.lines()
                .find(|l| l.starts_with("> Generated by **freenet-loophole**"))
                .expect("provenance line")
                .split(" · ")
                .next()
                .unwrap()
                .to_string()
        };
        assert_eq!(provenance(&md1), provenance(&md2), "one batch uses one timestamp");

        // A stem collision inside one ZIP gets a numeric suffix.
        let mut f3 = sample_finding();
        f3.id = "FDA-C-04-find_test_1".into();
        f3.title = "Collision finding".into();
        f3.run_id = Some("run_export".into());
        state.db.save_finding(&f3).unwrap();
        let zip3 = export_findings_zip(
            &state,
            &["find_test_1".into(), "FDA-C-04-find_test_1".into()],
        )
        .unwrap();
        let parsed3 = crate::zip::parse_store_zip(&zip3.bytes);
        let names3: Vec<&str> = parsed3.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names3,
            vec!["FDA-C-04-find_test_1.md", "FDA-C-04-find_test_1-2.md"]
        );
        assert!(String::from_utf8(parsed3[1].data.clone()).unwrap().contains("Collision finding"));

        // Empty selection and unknown ids are rejected.
        assert!(export_findings_zip(&state, &[]).is_err());
        assert!(export_findings_zip(&state, &["find_missing".into()]).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
