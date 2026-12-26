//! OpenAI-compatible chat client used by the optional LLM planner.
//!
//! Design rules:
//! * No network I/O when no API key is configured — callers get a clear error
//!   immediately and the pipeline falls back to the deterministic planner.
//! * API keys are never logged, debug-printed or included in error messages.
//! * Token usage is surfaced on every reply so the pipeline can charge the run's
//!   token budget and emit `llm_done` events.
//! * `json_mode` requests `response_format: {"type":"json_object"}`; providers
//!   that reject the parameter (400/422) are retried once without it.

use crate::state::{AppState, ResolvedSettings};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

impl ChatMessage {
    pub fn system(content: impl Into<String>) -> Self {
        Self { role: "system".into(), content: content.into() }
    }
    pub fn user(content: impl Into<String>) -> Self {
        Self { role: "user".into(), content: content.into() }
    }
    pub fn assistant(content: impl Into<String>) -> Self {
        Self { role: "assistant".into(), content: content.into() }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenUsage {
    #[serde(default)]
    pub prompt_tokens: u32,
    #[serde(default)]
    pub completion_tokens: u32,
    #[serde(default)]
    pub total_tokens: u32,
}

impl TokenUsage {
    pub fn normalized(mut self) -> Self {
        if self.total_tokens == 0 {
            self.total_tokens = self.prompt_tokens.saturating_add(self.completion_tokens);
        }
        self
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LlmReply {
    pub content: String,
    pub model: String,
    pub usage: TokenUsage,
    #[serde(default)]
    pub finish_reason: Option<String>,
}

/// OpenAI-compatible chat client. `Debug` masks the API key.
#[derive(Clone)]
pub struct LlmClient {
    pub base_url: String,
    pub api_key: String,
    pub model: String,
    http: reqwest::Client,
    max_retries: usize,
}

impl std::fmt::Debug for LlmClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LlmClient")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("api_key", &if self.is_configured() { "***" } else { "" })
            .finish()
    }
}

impl LlmClient {
    /// Build a client from explicit settings. A missing key is allowed; `chat`
    /// then fails fast without touching the network.
    pub fn new(base_url: impl Into<String>, api_key: impl Into<String>, model: impl Into<String>) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .connect_timeout(Duration::from_secs(15))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            base_url: base_url.into(),
            api_key: api_key.into(),
            model: model.into(),
            http,
            max_retries: 2,
        }
    }

    pub fn from_settings(s: &ResolvedSettings) -> Self {
        Self::new(s.llm_base_url.clone(), s.llm_api_key.clone(), s.llm_model.clone())
    }

    pub fn from_state(state: &AppState) -> Self {
        Self::from_settings(&state.settings())
    }

    /// True when an API key is present; the deterministic planner is used when
    /// this is false.
    pub fn is_configured(&self) -> bool {
        !self.api_key.trim().is_empty() && !self.base_url.trim().is_empty()
    }

    /// Resolved chat-completions endpoint (accepts a base URL or a full URL).
    pub fn endpoint(&self) -> String {
        let base = self.base_url.trim().trim_end_matches('/');
        if base.ends_with("/chat/completions") {
            base.to_string()
        } else {
            format!("{base}/chat/completions")
        }
    }

    /// Send a chat completion. `json_mode` asks the provider for a JSON object
    /// response; if the provider rejects `response_format` the request is
    /// retried once without it. Transient errors (429/5xx/transport) are retried
    /// with short backoff.
    pub async fn chat(&self, messages: &[ChatMessage], json_mode: bool) -> Result<LlmReply> {
        if messages.is_empty() {
            return Err(anyhow!("LLM chat called with no messages"));
        }
        if self.api_key.trim().is_empty() {
            return Err(anyhow!(
                "LLM API key is not configured (set LOOPHOLE_LLM_API_KEY or DEEPSEEK_API_KEY in the environment/.env, or PUT /api/settings llm_api_key); no request was sent"
            ));
        }
        if self.base_url.trim().is_empty() {
            return Err(anyhow!("LLM base_url is not configured; no request was sent"));
        }
        let endpoint = self.endpoint();
        let use_json = json_mode;
        let mut attempt = 0usize;
        let mut json_mode_active = use_json;
        let mut json_fallback_used = false;
        loop {
            let mut body = json!({
                "model": self.model,
                "messages": messages,
                "stream": false,
            });
            if json_mode_active {
                body["response_format"] = json!({"type": "json_object"});
            }
            let send = self
                .http
                .post(&endpoint)
                .bearer_auth(self.api_key.trim())
                .header(reqwest::header::ACCEPT, "application/json")
                .json(&body)
                .send()
                .await;
            match send {
                Ok(resp) => {
                    let status = resp.status();
                    let text = resp.text().await.unwrap_or_default();
                    if status.is_success() {
                        return parse_completion_response(&text)
                            .with_context(|| format!("parse LLM response from {endpoint}"));
                    }
                    // Provider may not support response_format: retry once without it.
                    if json_mode_active && !json_fallback_used && matches!(status.as_u16(), 400 | 404 | 422) {
                        json_mode_active = false;
                        json_fallback_used = true;
                        attempt = 0;
                        continue;
                    }
                    let transient = status.as_u16() == 429 || status.is_server_error();
                    let snippet = truncate(&text, 400);
                    if transient && attempt < self.max_retries {
                        attempt += 1;
                        sleep_backoff(attempt).await;
                        continue;
                    }
                    return Err(anyhow!("LLM request failed with HTTP {}: {}", status.as_u16(), snippet));
                }
                Err(e) => {
                    let err_text = format!("LLM transport error: {e}");
                    if attempt < self.max_retries {
                        attempt += 1;
                        sleep_backoff(attempt).await;
                        continue;
                    }
                    return Err(anyhow!(err_text));
                }
            }
        }
    }
}

async fn sleep_backoff(attempt: usize) {
    let ms = 350u64.saturating_mul(1u64 << attempt.min(4));
    tokio::time::sleep(Duration::from_millis(ms.min(4_000))).await;
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

/// Parse an OpenAI-compatible chat-completions response body. Handles string
/// content, array-of-parts content and legacy `choices[0].text`.
pub fn parse_completion_response(body: &str) -> Result<LlmReply> {
    let v: Value = serde_json::from_str(body).context("LLM response is not valid JSON")?;
    // Error envelope without choices: surface the provider message.
    if let Some(err) = v.get("error") {
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .or_else(|| err.as_str())
            .unwrap_or("unknown provider error");
        return Err(anyhow!("LLM provider error: {}", truncate(msg, 400)));
    }
    let choices = v.get("choices").and_then(Value::as_array).ok_or_else(|| {
        anyhow!("LLM response has no choices array: {}", truncate(body, 300))
    })?;
    let first = choices.first().ok_or_else(|| anyhow!("LLM response has an empty choices array"))?;
    let message = first.get("message");
    let content = match message.and_then(|m| m.get("content")) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(parts)) => parts
            .iter()
            .filter_map(|p| {
                p.get("text")
                    .and_then(Value::as_str)
                    .or_else(|| p.as_str())
                    .map(ToString::to_string)
            })
            .collect::<Vec<_>>()
            .join(""),
        Some(Value::Null) | None => first
            .get("text")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .unwrap_or_default(),
        Some(other) => other.to_string(),
    };
    if content.trim().is_empty() {
        return Err(anyhow!(
            "LLM response contained no content (finish_reason={:?})",
            first.get("finish_reason").and_then(Value::as_str)
        ));
    }
    let usage = TokenUsage {
        prompt_tokens: v.get("usage").and_then(|u| u.get("prompt_tokens")).and_then(Value::as_u64).unwrap_or(0) as u32,
        completion_tokens: v
            .get("usage")
            .and_then(|u| u.get("completion_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32,
        total_tokens: v.get("usage").and_then(|u| u.get("total_tokens")).and_then(Value::as_u64).unwrap_or(0) as u32,
    }
    .normalized();
    let model = v.get("model").and_then(Value::as_str).unwrap_or("").to_string();
    let finish_reason = first.get("finish_reason").and_then(Value::as_str).map(ToString::to_string);
    Ok(LlmReply { content, model, usage, finish_reason })
}

/// Extract a JSON value from model text: tolerates a bare object, a ```json
/// fenced block, or an object surrounded by prose. Returns `None` if no JSON
/// object/array can be parsed.
pub fn extract_json_value(content: &str) -> Option<Value> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return None;
    }
    // 1. Whole content is JSON.
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        if v.is_object() || v.is_array() {
            return Some(v);
        }
    }
    // 2. Fenced code blocks.
    let mut rest = trimmed;
    while let Some(start) = rest.find("```") {
        let after = &rest[start + 3..];
        let after = after.strip_prefix("json").or_else(|| after.strip_prefix("JSON")).unwrap_or(after);
        let after = after.trim_start_matches(|c: char| c.is_whitespace() && c != '\n');
        if let Some(end) = after.find("```") {
            let candidate = after[..end].trim();
            if let Ok(v) = serde_json::from_str::<Value>(candidate) {
                if v.is_object() || v.is_array() {
                    return Some(v);
                }
            }
            rest = &after[end + 3..];
        } else {
            break;
        }
    }
    // 3. First '{' .. last '}' (or '[' .. ']').
    for (open, close) in [('{', '}'), ('[', ']')] {
        if let Some(s) = trimmed.find(open) {
            if let Some(e) = trimmed.rfind(close) {
                if e > s {
                    if let Ok(v) = serde_json::from_str::<Value>(&trimmed[s..=e]) {
                        if v.is_object() || v.is_array() {
                            return Some(v);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Render a compact message transcript digest for logs/events (never includes
/// the API key; messages contain prompt text only).
pub fn messages_digest(messages: &[ChatMessage]) -> String {
    let mut h = blake3::Hasher::new();
    for m in messages {
        h.update(m.role.as_bytes());
        h.update(b"\0");
        h.update(m.content.as_bytes());
        h.update(b"\0");
    }
    h.finalize().to_hex().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_key_fails_fast_without_network() {
        // Base URL points at an unroutable port; if the client tried the
        // network this would be a transport error rather than the key error.
        let c = LlmClient::new("http://127.0.0.1:9/v1", "", "test-model");
        assert!(!c.is_configured());
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let err = rt.block_on(c.chat(&[ChatMessage::user("hi")], false)).unwrap_err().to_string();
        assert!(err.contains("API key is not configured"), "err: {err}");
        assert!(!err.contains("127.0.0.1"));
    }

    #[test]
    fn debug_output_masks_api_key() {
        let c = LlmClient::new("https://example.test/v1", "sk-super-secret-value", "m");
        let s = format!("{c:?}");
        assert!(!s.contains("sk-super-secret-value"), "debug leaked key: {s}");
        assert!(s.contains("***"));
        let c2 = LlmClient::new("https://example.test/v1", "", "m");
        let s2 = format!("{c2:?}");
        assert!(s2.contains("\"\""));
    }

    #[test]
    fn endpoint_normalization() {
        assert_eq!(LlmClient::new("https://api.example/v1", "k", "m").endpoint(), "https://api.example/v1/chat/completions");
        assert_eq!(LlmClient::new("https://api.example/v1/", "k", "m").endpoint(), "https://api.example/v1/chat/completions");
        assert_eq!(
            LlmClient::new("https://api.example/v1/chat/completions", "k", "m").endpoint(),
            "https://api.example/v1/chat/completions"
        );
    }

    #[test]
    fn parses_standard_completion_and_usage() {
        let body = r#"{
            "id":"chatcmpl-1","model":"deepseek-chat",
            "choices":[{"index":0,"message":{"role":"assistant","content":"{\"intents\":[]}"},"finish_reason":"stop"}],
            "usage":{"prompt_tokens":12,"completion_tokens":5,"total_tokens":17}
        }"#;
        let r = parse_completion_response(body).unwrap();
        assert_eq!(r.content, "{\"intents\":[]}");
        assert_eq!(r.model, "deepseek-chat");
        assert_eq!(r.usage.total_tokens, 17);
        assert_eq!(r.usage.prompt_tokens, 12);
        assert_eq!(r.usage.completion_tokens, 5);
        assert_eq!(r.finish_reason.as_deref(), Some("stop"));
    }

    #[test]
    fn parses_array_content_and_missing_total() {
        let body = r#"{
            "model":"m",
            "choices":[{"message":{"content":[{"type":"text","text":"part1 "},{"type":"text","text":"part2"}]}}],
            "usage":{"prompt_tokens":3,"completion_tokens":4}
        }"#;
        let r = parse_completion_response(body).unwrap();
        assert_eq!(r.content, "part1 part2");
        assert_eq!(r.usage.total_tokens, 7);
        assert_eq!(r.usage.prompt_tokens, 3);
    }

    #[test]
    fn surfaces_provider_error_and_empty_content() {
        let err = parse_completion_response(r#"{"error":{"message":"rate limited"}}"#).unwrap_err().to_string();
        assert!(err.contains("rate limited"), "err: {err}");
        let err = parse_completion_response(r#"{"choices":[{"message":{"content":""}}]}"#).unwrap_err().to_string();
        assert!(err.contains("no content"), "err: {err}");
        assert!(parse_completion_response("not json").is_err());
    }

    #[test]
    fn extracts_json_from_bare_fenced_and_prose() {
        let v = extract_json_value("{\"intents\":[{\"vector_id\":\"v\"}]}").unwrap();
        assert_eq!(v["intents"][0]["vector_id"], "v");

        let fenced = "Here is the plan:\n```json\n{\"intents\":[{\"vector_id\":\"a\"}],\"notes\":\"x\"}\n```\nThanks!";
        let v = extract_json_value(fenced).unwrap();
        assert_eq!(v["intents"][0]["vector_id"], "a");
        assert_eq!(v["notes"], "x");

        let prose = "Sure, I will plan this. {\"intents\": [], \"finish\": true} Hope that helps.";
        let v = extract_json_value(prose).unwrap();
        assert_eq!(v["finish"], true);

        assert!(extract_json_value("no json here at all").is_none());
        assert!(extract_json_value("").is_none());
        // Plain scalars are not accepted as a plan payload.
        assert!(extract_json_value("42").is_none());
    }

    #[test]
    fn usage_normalization() {
        let u = TokenUsage { prompt_tokens: 10, completion_tokens: 20, total_tokens: 0 }.normalized();
        assert_eq!(u.total_tokens, 30);
        let u = TokenUsage { prompt_tokens: 10, completion_tokens: 20, total_tokens: 31 }.normalized();
        assert_eq!(u.total_tokens, 31);
    }
}
