//! Event-sourced agent model.
//!
//! Adapted from `subagent-net`'s `Agent` (`apply` / `replay` fold, effects-free
//! here): every agent is a log of [`AgentEvent`]s and an [`AgentState`] derived
//! by folding that log. The fold is pure and deterministic — it never reads the
//! clock, the RNG or the database; timestamps arrive inside the events. Persisted
//! events are the source of truth and can rebuild the agent after a restart via
//! [`AgentState::replay`] / [`AgentSession::open`].
//!
//! The run supervisor lives in `crate::pipeline`; this module only owns the
//! event vocabulary, the fold and the persistence helper.

use crate::model::*;
use crate::state::AppState;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

/// The agent-level event vocabulary. Serialized form is tagged with `type`
/// (snake_case), which is also the `AgentEvent.kind` string persisted in SQLite.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentEventKind {
    /// Agent process created. `role` is "planner" or "worker".
    Spawned {
        role: String,
        name: String,
        #[serde(default)]
        model: Option<String>,
    },
    /// An intent was assigned to a worker (or planned by the planner).
    Inbox {
        intent_id: String,
        #[serde(default)]
        vector_id: Option<String>,
        #[serde(default)]
        title: String,
    },
    /// Planner produced a set of intents.
    Plan {
        #[serde(default)]
        source: String,
        #[serde(default)]
        intent_ids: Vec<String>,
        #[serde(default)]
        vector_ids: Vec<String>,
        #[serde(default)]
        goal: String,
        #[serde(default)]
        skills: Vec<String>,
    },
    /// A tool is about to be called (for workers: `execute_vector`).
    ToolCall {
        tool: String,
        #[serde(default)]
        vector_id: Option<String>,
        #[serde(default)]
        intent_id: Option<String>,
        #[serde(default)]
        args: Value,
    },
    /// A tool call returned (success or failure).
    ToolResult {
        tool: String,
        ok: bool,
        #[serde(default)]
        vector_id: Option<String>,
        #[serde(default)]
        intent_id: Option<String>,
        #[serde(default)]
        finding_id: Option<String>,
        #[serde(default)]
        proven: Option<bool>,
        #[serde(default)]
        summary: String,
    },
    /// A fact was recorded (observed statement backed by a vector run).
    Fact {
        fact_id: String,
        text: String,
        #[serde(default)]
        source: Option<String>,
    },
    /// A finding was produced by a proven vector (oracle passed).
    Finding {
        finding_id: String,
        #[serde(default)]
        vector_id: Option<String>,
        #[serde(default)]
        title: String,
        #[serde(default)]
        severity: String,
        #[serde(default)]
        proven: bool,
    },
    /// Operator asked the agent to pause.
    PauseRequested {
        #[serde(default)]
        reason: Option<String>,
    },
    /// Pause cleared; agent resumes.
    Resumed,
    /// Agent finished its work.
    Completed {
        #[serde(default)]
        summary: String,
    },
    /// Agent failed (error text is kept for the UI / report).
    Failed {
        error: String,
    },
    /// Agent was cancelled by the operator.
    Cancelled {
        #[serde(default)]
        reason: Option<String>,
    },
    /// Free-form timeline note.
    Note {
        text: String,
    },
    /// An LLM reply (or streamed chunk) arrived. The deterministic planner never
    /// emits these; the LLM planner emits one delta per reply (non-streaming).
    LlmDelta {
        text: String,
    },
    /// LLM call accounting. Recorded against the run's token budget.
    LlmDone {
        #[serde(default)]
        model: String,
        #[serde(default)]
        prompt_tokens: u32,
        #[serde(default)]
        completion_tokens: u32,
        #[serde(default)]
        total_tokens: u32,
        #[serde(default)]
        error: Option<String>,
    },
}

impl AgentEventKind {
    /// The persisted `AgentEvent.kind` string.
    pub fn kind(&self) -> &'static str {
        match self {
            AgentEventKind::Spawned { .. } => "spawned",
            AgentEventKind::Inbox { .. } => "inbox",
            AgentEventKind::Plan { .. } => "plan",
            AgentEventKind::ToolCall { .. } => "tool_call",
            AgentEventKind::ToolResult { .. } => "tool_result",
            AgentEventKind::Fact { .. } => "fact",
            AgentEventKind::Finding { .. } => "finding",
            AgentEventKind::PauseRequested { .. } => "pause_requested",
            AgentEventKind::Resumed => "resumed",
            AgentEventKind::Completed { .. } => "completed",
            AgentEventKind::Failed { .. } => "failed",
            AgentEventKind::Cancelled { .. } => "cancelled",
            AgentEventKind::Note { .. } => "note",
            AgentEventKind::LlmDelta { .. } => "llm_delta",
            AgentEventKind::LlmDone { .. } => "llm_done",
        }
    }

    /// JSON payload stored in `AgentEvent.data`; includes the `type` tag so the
    /// event can be reconstructed from persisted rows without other context.
    pub fn payload(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// Default human-readable message used for `AgentEvent.message` and the UI.
    pub fn message(&self) -> String {
        match self {
            AgentEventKind::Spawned { role, name, .. } => format!("{role} {name} spawned"),
            AgentEventKind::Inbox { title, intent_id, .. } => {
                if title.is_empty() {
                    format!("intent assigned: {intent_id}")
                } else {
                    format!("intent assigned: {title}")
                }
            }
            AgentEventKind::Plan { source, intent_ids, .. } => {
                format!("planned {} intent(s) ({source})", intent_ids.len())
            }
            AgentEventKind::ToolCall { tool, vector_id, .. } => match vector_id {
                Some(v) => format!("calling {tool} for {v}"),
                None => format!("calling {tool}"),
            },
            AgentEventKind::ToolResult { tool, ok, summary, .. } => {
                if *ok {
                    if summary.is_empty() {
                        format!("{tool} succeeded")
                    } else {
                        format!("{tool} succeeded: {summary}")
                    }
                } else if summary.is_empty() {
                    format!("{tool} failed")
                } else {
                    format!("{tool} failed: {summary}")
                }
            }
            AgentEventKind::Fact { text, .. } => text.clone(),
            AgentEventKind::Finding { severity, title, .. } => {
                if severity.is_empty() {
                    format!("finding: {title}")
                } else {
                    format!("finding [{severity}]: {title}")
                }
            }
            AgentEventKind::PauseRequested { reason } => match reason {
                Some(r) if !r.is_empty() => format!("pause requested: {r}"),
                _ => "pause requested".to_string(),
            },
            AgentEventKind::Resumed => "resumed".to_string(),
            AgentEventKind::Completed { summary } => {
                if summary.is_empty() {
                    "completed".to_string()
                } else {
                    format!("completed: {summary}")
                }
            }
            AgentEventKind::Failed { error } => format!("failed: {error}"),
            AgentEventKind::Cancelled { reason } => match reason {
                Some(r) if !r.is_empty() => format!("cancelled: {r}"),
                _ => "cancelled".to_string(),
            },
            AgentEventKind::Note { text } => text.clone(),
            AgentEventKind::LlmDelta { text } => {
                let preview: String = text.chars().take(160).collect();
                if text.chars().count() > 160 {
                    format!("llm: {preview}…")
                } else {
                    format!("llm: {preview}")
                }
            }
            AgentEventKind::LlmDone { model, total_tokens, error, .. } => match error {
                Some(e) => format!("llm call failed ({model}): {e}"),
                None => format!("llm call done ({model}, {total_tokens} tokens)"),
            },
        }
    }

    /// Reconstruct an event from persisted `(kind, data, message)`. Tolerant of
    /// foreign/hand-written payloads: unknown kinds return `None` and are
    /// ignored by the fold instead of corrupting state.
    pub fn from_persisted(kind: &str, data: &Value, message: &str) -> Option<Self> {
        // Preferred path: our own tagged payload.
        if let Ok(ev) = serde_json::from_value::<AgentEventKind>(data.clone()) {
            return Some(ev);
        }
        let s = |k: &str| data.get(k).and_then(Value::as_str).map(ToString::to_string);
        let b = |k: &str| data.get(k).and_then(Value::as_bool);
        let sv = |k: &str| {
            data.get(k)
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|x| x.as_str().map(ToString::to_string)).collect::<Vec<_>>())
                .unwrap_or_default()
        };
        let u = |k: &str| data.get(k).and_then(Value::as_u64).unwrap_or(0) as u32;
        Some(match kind {
            "spawned" => AgentEventKind::Spawned {
                role: s("role").unwrap_or_default(),
                name: s("name").unwrap_or_default(),
                model: s("model"),
            },
            "inbox" => AgentEventKind::Inbox {
                intent_id: s("intent_id").unwrap_or_default(),
                vector_id: s("vector_id"),
                title: s("title").unwrap_or_else(|| message.to_string()),
            },
            "plan" => AgentEventKind::Plan {
                source: s("source").unwrap_or_default(),
                intent_ids: sv("intent_ids"),
                vector_ids: sv("vector_ids"),
                goal: s("goal").unwrap_or_default(),
                skills: sv("skills"),
            },
            "tool_call" => AgentEventKind::ToolCall {
                tool: s("tool").unwrap_or_else(|| "tool".into()),
                vector_id: s("vector_id"),
                intent_id: s("intent_id"),
                args: data.get("args").cloned().unwrap_or(Value::Null),
            },
            "tool_result" => AgentEventKind::ToolResult {
                tool: s("tool").unwrap_or_else(|| "tool".into()),
                ok: b("ok").unwrap_or(true),
                vector_id: s("vector_id"),
                intent_id: s("intent_id"),
                finding_id: s("finding_id"),
                proven: b("proven"),
                summary: s("summary").unwrap_or_else(|| message.to_string()),
            },
            "fact" => AgentEventKind::Fact {
                fact_id: s("fact_id").unwrap_or_default(),
                text: s("text").unwrap_or_else(|| message.to_string()),
                source: s("source"),
            },
            "finding" => AgentEventKind::Finding {
                finding_id: s("finding_id").unwrap_or_default(),
                vector_id: s("vector_id"),
                title: s("title").unwrap_or_else(|| message.to_string()),
                severity: s("severity").unwrap_or_default(),
                proven: b("proven").unwrap_or(true),
            },
            "pause_requested" => AgentEventKind::PauseRequested { reason: s("reason") },
            "resumed" => AgentEventKind::Resumed,
            "completed" => AgentEventKind::Completed {
                summary: s("summary").unwrap_or_else(|| message.to_string()),
            },
            "failed" => AgentEventKind::Failed {
                error: s("error").unwrap_or_else(|| message.to_string()),
            },
            "cancelled" => AgentEventKind::Cancelled { reason: s("reason") },
            "note" => AgentEventKind::Note {
                text: s("text").unwrap_or_else(|| message.to_string()),
            },
            "llm_delta" => AgentEventKind::LlmDelta {
                text: s("text").unwrap_or_else(|| message.to_string()),
            },
            "llm_done" => AgentEventKind::LlmDone {
                model: s("model").unwrap_or_default(),
                prompt_tokens: u("prompt_tokens"),
                completion_tokens: u("completion_tokens"),
                total_tokens: u("total_tokens"),
                error: s("error"),
            },
            _ => return None,
        })
    }
}

/// Folded state of one agent. Pure projection of its event log.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AgentState {
    pub id: String,
    pub run_id: String,
    pub role: String,
    pub name: String,
    pub status: AgentStatus,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub current_intent: Option<String>,
    #[serde(default)]
    pub current_intent_title: Option<String>,
    #[serde(default)]
    pub parent_agent_id: Option<String>,
    /// Intent ids produced by a planner.
    #[serde(default)]
    pub plan: Vec<String>,
    /// Intent ids assigned to a worker.
    #[serde(default)]
    pub inbox: Vec<String>,
    #[serde(default)]
    pub tool_calls: u32,
    #[serde(default)]
    pub current_tool: Option<String>,
    #[serde(default)]
    pub facts: Vec<String>,
    #[serde(default)]
    pub findings: Vec<String>,
    #[serde(default)]
    pub notes: Vec<String>,
    /// Compact human transcript folded from informative events.
    #[serde(default)]
    pub messages: Vec<String>,
    /// Completion summary or terminal failure text.
    #[serde(default)]
    pub outcome: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub llm_calls: u32,
    #[serde(default)]
    pub llm_tokens: u32,
    /// Seq of the last applied event.
    #[serde(default)]
    pub seq: i64,
    #[serde(default)]
    pub event_count: u64,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub last_event_at: Option<String>,
}

impl Default for AgentState {
    fn default() -> Self {
        Self {
            id: String::new(),
            run_id: String::new(),
            role: String::new(),
            name: String::new(),
            status: AgentStatus::Idle,
            model: None,
            current_intent: None,
            current_intent_title: None,
            parent_agent_id: None,
            plan: Vec::new(),
            inbox: Vec::new(),
            tool_calls: 0,
            current_tool: None,
            facts: Vec::new(),
            findings: Vec::new(),
            notes: Vec::new(),
            messages: Vec::new(),
            outcome: None,
            error: None,
            llm_calls: 0,
            llm_tokens: 0,
            seq: -1,
            event_count: 0,
            created_at: String::new(),
            updated_at: String::new(),
            last_event_at: None,
        }
    }
}

impl AgentState {
    /// Create a fresh state for a new agent. Timestamps stay empty until the
    /// first persisted event is folded, so `new(...) + apply_persisted(events)`
    /// is byte-for-byte identical to `replay(...)` regardless of the wall clock
    /// (the fold never reads the clock).
    pub fn new(id: &str, run_id: &str, role: &str, name: &str, model: Option<String>) -> Self {
        Self {
            id: id.to_string(),
            run_id: run_id.to_string(),
            role: role.to_string(),
            name: name.to_string(),
            status: AgentStatus::Idle,
            model,
            ..Default::default()
        }
    }

    /// Pure fold step. Must never read the clock, RNG, DB or environment.
    pub fn apply(&mut self, ev: &AgentEventKind) {
        match ev {
            AgentEventKind::Spawned { role, name, model } => {
                self.role = role.clone();
                self.name = name.clone();
                if model.is_some() {
                    self.model = model.clone();
                }
                self.status = AgentStatus::Idle;
                self.messages.push(format!("{role} {name} spawned"));
            }
            AgentEventKind::Inbox { intent_id, title, .. } => {
                self.status = AgentStatus::Running;
                self.current_intent = Some(intent_id.clone());
                if !title.is_empty() {
                    self.current_intent_title = Some(title.clone());
                    self.messages.push(format!("inbox: {title}"));
                } else {
                    self.current_intent_title = None;
                    self.messages.push(format!("inbox: {intent_id}"));
                }
                self.inbox.push(intent_id.clone());
            }
            AgentEventKind::Plan { intent_ids, source, .. } => {
                self.status = AgentStatus::Running;
                self.plan.extend(intent_ids.iter().cloned());
                self.messages.push(format!("plan ({}): {} intent(s)", source, intent_ids.len()));
            }
            AgentEventKind::ToolCall { tool, vector_id, .. } => {
                self.status = AgentStatus::Running;
                self.tool_calls += 1;
                self.current_tool = Some(match vector_id {
                    Some(v) => format!("{tool}:{v}"),
                    None => tool.clone(),
                });
                self.messages.push(match vector_id {
                    Some(v) => format!("tool_call {tool} {v}"),
                    None => format!("tool_call {tool}"),
                });
            }
            AgentEventKind::ToolResult { tool, ok, summary, .. } => {
                self.current_tool = None;
                self.messages.push(if *ok {
                    format!("tool_result {tool} ok{}", if summary.is_empty() { String::new() } else { format!(": {summary}") })
                } else {
                    format!("tool_result {tool} error{}", if summary.is_empty() { String::new() } else { format!(": {summary}") })
                });
            }
            AgentEventKind::Fact { fact_id, text, .. } => {
                self.facts.push(fact_id.clone());
                self.messages.push(format!("fact: {text}"));
            }
            AgentEventKind::Finding { finding_id, title, .. } => {
                self.findings.push(finding_id.clone());
                self.messages.push(format!("finding: {title}"));
            }
            AgentEventKind::PauseRequested { .. } => {
                self.status = AgentStatus::Paused;
                self.messages.push("pause requested".to_string());
            }
            AgentEventKind::Resumed => {
                self.status = AgentStatus::Running;
                self.messages.push("resumed".to_string());
            }
            AgentEventKind::Completed { summary } => {
                self.status = AgentStatus::Completed;
                self.current_intent = None;
                self.current_intent_title = None;
                self.current_tool = None;
                self.outcome = Some(summary.clone());
                self.messages.push(if summary.is_empty() { "completed".to_string() } else { format!("completed: {summary}") });
            }
            AgentEventKind::Failed { error } => {
                self.status = AgentStatus::Failed;
                self.current_tool = None;
                self.error = Some(error.clone());
                self.outcome = Some(format!("failed: {error}"));
                self.messages.push(format!("failed: {error}"));
            }
            AgentEventKind::Cancelled { reason } => {
                self.status = AgentStatus::Cancelled;
                self.current_tool = None;
                let text = match reason {
                    Some(r) if !r.is_empty() => format!("cancelled: {r}"),
                    _ => "cancelled".to_string(),
                };
                self.outcome = Some(text.clone());
                self.messages.push(text);
            }
            AgentEventKind::Note { text } => {
                self.notes.push(text.clone());
                self.messages.push(text.clone());
            }
            AgentEventKind::LlmDelta { .. } => {
                if self.status == AgentStatus::Idle {
                    self.status = AgentStatus::Running;
                }
            }
            AgentEventKind::LlmDone { prompt_tokens, completion_tokens, total_tokens, error, .. } => {
                self.llm_calls += 1;
                let total = if *total_tokens > 0 { *total_tokens } else { prompt_tokens.saturating_add(*completion_tokens) };
                self.llm_tokens = self.llm_tokens.saturating_add(total);
                if let Some(e) = error {
                    self.notes.push(format!("llm error: {e}"));
                }
            }
        }
    }

    /// Apply one persisted event (including its seq/timestamps) to the fold.
    pub fn apply_persisted(&mut self, ev: &AgentEvent) {
        if let Some(kind) = AgentEventKind::from_persisted(&ev.kind, &ev.data, &ev.message) {
            self.apply(&kind);
        }
        self.seq = ev.seq;
        self.event_count = self.event_count.max((ev.seq + 1).max(0) as u64);
        self.updated_at = ev.created_at.clone();
        if self.created_at.is_empty() {
            self.created_at = ev.created_at.clone();
        }
        self.last_event_at = Some(ev.created_at.clone());
    }

    /// Rebuild an agent's state from its persisted event log (deterministic).
    pub fn replay(id: &str, run_id: &str, events: &[AgentEvent]) -> Self {
        let mut st = AgentState {
            id: id.to_string(),
            run_id: run_id.to_string(),
            ..Default::default()
        };
        for ev in events {
            st.apply_persisted(ev);
        }
        st
    }

    /// Project the folded state onto the DB/API `Agent` row.
    pub fn to_agent(&self) -> Agent {
        Agent {
            id: self.id.clone(),
            run_id: self.run_id.clone(),
            role: self.role.clone(),
            name: self.name.clone(),
            status: self.status,
            model: self.model.clone(),
            current_intent_id: self.current_intent.clone(),
            parent_agent_id: self.parent_agent_id.clone(),
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
            last_error: self.error.clone(),
            event_count: self.event_count,
        }
    }
}

/// A live handle to one agent: persists every event, folds it into the local
/// state and keeps the `agents` projection row in sync.
///
/// Emitting an event appends to `agent_events`, publishes an SSE
/// `agent_event`, updates the agent row and folds the local `AgentState`.
pub struct AgentSession {
    pub state: Arc<AppState>,
    pub agent: AgentState,
}

impl AgentSession {
    /// Create a new agent row and emit its `spawned` event.
    pub fn spawn(state: Arc<AppState>, run_id: &str, role: &str, name: &str, model: Option<String>) -> Result<Self> {
        let id = new_id("agent");
        let mut agent = AgentState::new(&id, run_id, role, name, model.clone());
        // The row must exist before the first event so `agent_event` can bump it.
        let now = now_iso();
        agent.created_at = now.clone();
        agent.updated_at = now;
        state.db.save_agent(&agent.to_agent())?;
        let mut session = Self { state, agent };
        session.emit(AgentEventKind::Spawned {
            role: role.to_string(),
            name: name.to_string(),
            model,
        })?;
        Ok(session)
    }

    /// Re-open an existing agent from the database by replaying its event log.
    pub fn open(state: Arc<AppState>, agent_id: &str) -> Result<Option<Self>> {
        let Some(row) = state.db.get_agent(agent_id)? else {
            return Ok(None);
        };
        let events = state.db.list_agent_events(agent_id, -1, 20_000)?;
        let mut agent = AgentState::replay(agent_id, &row.run_id, &events);
        if agent.role.is_empty() {
            agent.role = row.role.clone();
        }
        if agent.name.is_empty() {
            agent.name = row.name.clone();
        }
        if agent.model.is_none() {
            agent.model = row.model.clone();
        }
        agent.parent_agent_id = row.parent_agent_id.clone();
        // Preserve the projection's creation metadata? The folded event log is
        // authoritative for state, but keep created_at stable across restarts.
        if !row.created_at.is_empty() {
            agent.created_at = row.created_at.clone();
        }
        agent.event_count = row.event_count.max(agent.event_count);
        if agent.updated_at.is_empty() {
            agent.updated_at = row.updated_at.clone();
        }
        Ok(Some(Self { state, agent }))
    }

    pub fn id(&self) -> &str {
        &self.agent.id
    }

    pub fn run_id(&self) -> &str {
        &self.agent.run_id
    }

    /// Append + fold + persist + publish one event.
    pub fn emit(&mut self, ev: AgentEventKind) -> Result<AgentEvent> {
        let event = self.state.agent_event(
            &self.agent.id,
            &self.agent.run_id,
            ev.kind(),
            &ev.message(),
            ev.payload(),
        )?;
        self.agent.apply_persisted(&event);
        self.state.db.save_agent(&self.agent.to_agent())?;
        Ok(event)
    }

    /// Convenience for free-form notes.
    pub fn note(&mut self, text: impl Into<String>) -> Result<AgentEvent> {
        self.emit(AgentEventKind::Note { text: text.into() })
    }

    /// Best-effort terminal event only when the agent is not already terminal.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self.agent.status,
            AgentStatus::Completed | AgentStatus::Failed | AgentStatus::Cancelled
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AgentEvent;

    fn ev(seq: i64, kind: &str, payload: AgentEventKind, at: &str) -> AgentEvent {
        AgentEvent {
            id: seq,
            agent_id: "agent_test".into(),
            run_id: "run_test".into(),
            seq,
            kind: kind.to_string(),
            message: payload.message(),
            data: payload.payload(),
            created_at: at.to_string(),
        }
    }

    fn sample_events() -> Vec<AgentEvent> {
        vec![
            ev(
                0,
                "spawned",
                AgentEventKind::Spawned { role: "worker".into(), name: "worker-1".into(), model: None },
                "2026-01-01T00:00:00Z",
            ),
            ev(
                1,
                "inbox",
                AgentEventKind::Inbox {
                    intent_id: "intent_a".into(),
                    vector_id: Some("v.a".into()),
                    title: "Vector A".into(),
                },
                "2026-01-01T00:00:01Z",
            ),
            ev(
                2,
                "tool_call",
                AgentEventKind::ToolCall {
                    tool: "execute_vector".into(),
                    vector_id: Some("v.a".into()),
                    intent_id: Some("intent_a".into()),
                    args: serde_json::json!({}),
                },
                "2026-01-01T00:00:02Z",
            ),
            ev(
                3,
                "fact",
                AgentEventKind::Fact {
                    fact_id: "fact_1".into(),
                    text: "node 0 accepted the update".into(),
                    source: Some("vector:v.a".into()),
                },
                "2026-01-01T00:00:03Z",
            ),
            ev(
                4,
                "finding",
                AgentEventKind::Finding {
                    finding_id: "find_1".into(),
                    vector_id: Some("v.a".into()),
                    title: "State replacement".into(),
                    severity: "high".into(),
                    proven: true,
                },
                "2026-01-01T00:00:04Z",
            ),
            ev(
                5,
                "tool_result",
                AgentEventKind::ToolResult {
                    tool: "execute_vector".into(),
                    ok: true,
                    vector_id: Some("v.a".into()),
                    intent_id: Some("intent_a".into()),
                    finding_id: Some("find_1".into()),
                    proven: Some(true),
                    summary: "proven".into(),
                },
                "2026-01-01T00:00:05Z",
            ),
            ev(
                6,
                "completed",
                AgentEventKind::Completed { summary: "intent done".into() },
                "2026-01-01T00:00:06Z",
            ),
        ]
    }

    #[test]
    fn fold_replay_is_deterministic_and_matches_incremental_apply() {
        let events = sample_events();

        // replay from scratch, twice
        let a = AgentState::replay("agent_test", "run_test", &events);
        let b = AgentState::replay("agent_test", "run_test", &events);
        assert_eq!(a, b, "replay must be deterministic");

        // incremental apply (new + apply_persisted) must match replay
        let mut inc = AgentState::new("agent_test", "run_test", "", "", None);
        for e in &events {
            inc.apply_persisted(e);
        }
        assert_eq!(inc, a, "incremental fold must equal replay");

        // pure apply over kinds, in order, produces the same semantic state
        let mut pure = AgentState::new("agent_test", "run_test", "", "", None);
        for e in &events {
            let k = AgentEventKind::from_persisted(&e.kind, &e.data, &e.message).expect("kind parses");
            pure.apply(&k);
        }
        assert_eq!(pure.status, AgentStatus::Completed);
        assert_eq!(pure.inbox, vec!["intent_a".to_string()]);
        assert_eq!(pure.facts, vec!["fact_1".to_string()]);
        assert_eq!(pure.findings, vec!["find_1".to_string()]);
        assert_eq!(pure.tool_calls, 1);
        assert_eq!(pure.current_intent, None);
        assert_eq!(pure.outcome.as_deref(), Some("intent done"));

        // state-level fields
        assert_eq!(a.status, AgentStatus::Completed);
        assert_eq!(a.role, "worker");
        assert_eq!(a.name, "worker-1");
        assert_eq!(a.seq, 6);
        assert_eq!(a.event_count, 7);
        assert_eq!(a.created_at, "2026-01-01T00:00:00Z");
        assert_eq!(a.updated_at, "2026-01-01T00:00:06Z");
        assert_eq!(a.notes.len(), 0);
    }

    #[test]
    fn replay_of_prefix_is_deterministic_and_apply_order_matters_only_along_log() {
        let events = sample_events();
        let prefix = AgentState::replay("agent_test", "run_test", &events[..2]);
        assert_eq!(prefix.status, AgentStatus::Running);
        assert_eq!(prefix.current_intent.as_deref(), Some("intent_a"));
        assert_eq!(prefix.findings.len(), 0);

        // Replaying the same prefix twice at different clock times is identical.
        let again = AgentState::replay("agent_test", "run_test", &events[..2]);
        assert_eq!(prefix, again);
    }

    #[test]
    fn paused_and_resumed_pause_events_fold_correctly() {
        let mut st = AgentState::new("a", "r", "planner", "planner", None);
        st.apply(&AgentEventKind::Spawned { role: "planner".into(), name: "planner".into(), model: None });
        st.apply(&AgentEventKind::PauseRequested { reason: Some("operator".into()) });
        assert_eq!(st.status, AgentStatus::Paused);
        st.apply(&AgentEventKind::Resumed);
        assert_eq!(st.status, AgentStatus::Running);
        st.apply(&AgentEventKind::Cancelled { reason: Some("operator".into()) });
        assert_eq!(st.status, AgentStatus::Cancelled);
    }

    #[test]
    fn from_persisted_tolerates_legacy_and_unknown_events() {
        // payload without a `type` tag but with a known persisted kind
        let data = serde_json::json!({"text": "hello from legacy"});
        let k = AgentEventKind::from_persisted("note", &data, "fallback").expect("legacy note parses");
        assert_eq!(k, AgentEventKind::Note { text: "hello from legacy".into() });

        // completely unknown kind is ignored
        assert!(AgentEventKind::from_persisted("mystery", &serde_json::json!({}), "?").is_none());

        // fallback to message when field missing
        let k = AgentEventKind::from_persisted("note", &serde_json::json!({}), "from message").unwrap();
        assert_eq!(k, AgentEventKind::Note { text: "from message".into() });

        // replay ignores unknown events but still advances seq
        let events = vec![
            ev(0, "spawned", AgentEventKind::Spawned { role: "worker".into(), name: "w".into(), model: None }, "t0"),
            AgentEvent {
                id: 99,
                agent_id: "agent_test".into(),
                run_id: "run_test".into(),
                seq: 1,
                kind: "mystery".into(),
                message: "???".into(),
                data: serde_json::json!({"foo": 1}),
                created_at: "t1".into(),
            },
            ev(2, "note", AgentEventKind::Note { text: "after mystery".into() }, "t2"),
        ];
        let st = AgentState::replay("agent_test", "run_test", &events);
        assert_eq!(st.status, AgentStatus::Idle);
        assert_eq!(st.notes, vec!["after mystery".to_string()]);
        assert_eq!(st.seq, 2);
        assert_eq!(st.event_count, 3);
    }

    #[test]
    fn llm_done_accounting_folds_tokens() {
        let mut st = AgentState::new("a", "r", "planner", "planner", None);
        st.apply(&AgentEventKind::LlmDelta { text: "{}".into() });
        st.apply(&AgentEventKind::LlmDone {
            model: "m".into(),
            prompt_tokens: 10,
            completion_tokens: 5,
            total_tokens: 15,
            error: None,
        });
        assert_eq!(st.llm_calls, 1);
        assert_eq!(st.llm_tokens, 15);
        // zero total falls back to prompt+completion
        st.apply(&AgentEventKind::LlmDone {
            model: "m".into(),
            prompt_tokens: 7,
            completion_tokens: 3,
            total_tokens: 0,
            error: None,
        });
        assert_eq!(st.llm_tokens, 25);
    }
}
