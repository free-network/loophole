//! Operator HTTP API for the shared Chromium browser (`/api/browser/*`).
//!
//! Routes:
//!
//! * `GET  /api/browser/status` → `{enabled, running, executable, version, error, viewport, sessions}`
//! * `POST /api/browser/session` `{session?}` → `{session}`
//! * `POST /api/browser/navigate` `{session?, url}` → `{ok, url, title}`
//! * `POST /api/browser/history` `{session?, action: "back"|"forward"|"reload"}` → `{ok, url, title}`
//! * `POST /api/browser/input` `{session?, action: "click"|"type"|"key"|"scroll", ...}` → `{ok}`
//! * `POST /api/browser/close` `{session}` → `{ok}`
//! * `GET  /api/browser/stream?session=operator&fps=2` → SSE `frame` / `status` events
//!
//! The operator may navigate to any public http(s) URL, or a loopback URL on a running lab
//! testnet node port (the egress proxy enforces the same rule for subresources/redirects).
//! Agent browser tools use their own session and stricter navigation policy (`policy.rs`).

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use futures::Stream;
use serde_json::{json, Value};

use super::policy::{self, OPERATOR_SESSION};
use crate::state::AppState;

pub type App = Arc<AppState>;

pub fn router() -> Router<App> {
    Router::new()
        .route("/api/browser/status", get(browser_status))
        .route("/api/browser/session", post(open_session))
        .route("/api/browser/navigate", post(browser_navigate))
        .route("/api/browser/history", post(browser_history))
        .route("/api/browser/input", post(browser_input))
        .route("/api/browser/close", post(browser_close))
        .route("/api/browser/stream", get(browser_stream))
}

fn err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({"error": msg.into()}))).into_response()
}

fn map_browser_err(e: anyhow::Error) -> Response {
    let msg = format!("{e:#}");
    let lower = msg.to_ascii_lowercase();
    if lower.contains("unknown browser session") {
        err(StatusCode::NOT_FOUND, msg)
    } else if lower.contains("disabled") || lower.contains("no chromium") || lower.contains("failed to launch") {
        err(StatusCode::SERVICE_UNAVAILABLE, msg)
    } else {
        err(StatusCode::BAD_GATEWAY, msg)
    }
}

fn session_from(body: &Value) -> String {
    body.get("session")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(OPERATOR_SESSION)
        .to_string()
}

async fn browser_status(State(state): State<App>) -> Json<Value> {
    Json(state.browser.status().await)
}

async fn open_session(State(state): State<App>, Json(body): Json<Value>) -> Response {
    let session = session_from(&body);
    let res = if session == OPERATOR_SESSION {
        state.browser.ensure_operator_session().await
    } else {
        state.browser.ensure_stream_session(&session).await
    };
    match res {
        Ok(info) => Json(json!({"session": info})).into_response(),
        Err(e) => map_browser_err(e),
    }
}

async fn browser_navigate(State(state): State<App>, Json(body): Json<Value>) -> Response {
    let session = session_from(&body);
    let url = body.get("url").and_then(Value::as_str).map(str::trim).unwrap_or("");
    state.browser.refresh_ports();
    let ports = policy::testnet_loopback_ports(&state);
    let target = match policy::validate_operator_navigation(url, &ports) {
        Ok(t) => t,
        Err(e) => return err(StatusCode::BAD_REQUEST, e),
    };
    if session == OPERATOR_SESSION {
        if let Err(e) = state.browser.ensure_operator_session().await {
            return map_browser_err(e);
        }
    }
    match state.browser.navigate(&session, &target.url, Some(30_000)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => map_browser_err(e),
    }
}

async fn browser_history(State(state): State<App>, Json(body): Json<Value>) -> Response {
    let session = session_from(&body);
    let action = body.get("action").and_then(Value::as_str).map(str::trim).unwrap_or("");
    if action.is_empty() {
        return err(StatusCode::BAD_REQUEST, "action is required (back|forward|reload)");
    }
    if session == OPERATOR_SESSION {
        if let Err(e) = state.browser.ensure_operator_session().await {
            return map_browser_err(e);
        }
    }
    match state.browser.history(&session, action).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => map_browser_err(e),
    }
}

fn num_opt(body: &Value, key: &str) -> Option<f64> {
    body.get(key).and_then(Value::as_f64)
}

async fn browser_input(State(state): State<App>, Json(body): Json<Value>) -> Response {
    let session = session_from(&body);
    let action = body.get("action").and_then(Value::as_str).map(str::trim).unwrap_or("");
    match action {
        "click" => {
            let (Some(x), Some(y)) = (num_opt(&body, "x"), num_opt(&body, "y")) else {
                return err(StatusCode::BAD_REQUEST, "click requires numeric x and y");
            };
            if session == OPERATOR_SESSION {
                if let Err(e) = state.browser.ensure_operator_session().await {
                    return map_browser_err(e);
                }
            }
            match state.browser.click_at(&session, x, y).await {
                Ok(()) => Json(json!({"ok": true})).into_response(),
                Err(e) => map_browser_err(e),
            }
        }
        "type" => {
            let text = body.get("text").and_then(Value::as_str).unwrap_or("");
            if text.is_empty() {
                return err(StatusCode::BAD_REQUEST, "type requires non-empty text");
            }
            if session == OPERATOR_SESSION {
                if let Err(e) = state.browser.ensure_operator_session().await {
                    return map_browser_err(e);
                }
            }
            match state.browser.insert_text(&session, text).await {
                Ok(()) => Json(json!({"ok": true})).into_response(),
                Err(e) => map_browser_err(e),
            }
        }
        "key" => {
            let key = body.get("key").and_then(Value::as_str).unwrap_or("");
            if key.is_empty() {
                return err(StatusCode::BAD_REQUEST, "key requires a key name or character");
            }
            if session == OPERATOR_SESSION {
                if let Err(e) = state.browser.ensure_operator_session().await {
                    return map_browser_err(e);
                }
            }
            match state.browser.input_key(&session, key).await {
                Ok(()) => Json(json!({"ok": true})).into_response(),
                Err(e) => map_browser_err(e),
            }
        }
        "scroll" => {
            let dy = num_opt(&body, "dy").unwrap_or(0.0);
            let dx = num_opt(&body, "dx").unwrap_or(0.0);
            if dy == 0.0 && dx == 0.0 {
                return err(StatusCode::BAD_REQUEST, "scroll requires non-zero dy or dx");
            }
            if session == OPERATOR_SESSION {
                if let Err(e) = state.browser.ensure_operator_session().await {
                    return map_browser_err(e);
                }
            }
            match state.browser.wheel(&session, dy, dx, num_opt(&body, "x"), num_opt(&body, "y")).await {
                Ok(()) => Json(json!({"ok": true})).into_response(),
                Err(e) => map_browser_err(e),
            }
        }
        other => err(
            StatusCode::BAD_REQUEST,
            format!("unsupported input action {other:?} (click|type|key|scroll)"),
        ),
    }
}

async fn browser_close(State(state): State<App>, Json(body): Json<Value>) -> Response {
    let session = session_from(&body);
    if session == OPERATOR_SESSION && body.get("session").is_none() {
        return err(StatusCode::BAD_REQUEST, "the operator session must be named explicitly to close it");
    }
    match state.browser.close_session(&session).await {
        Ok(()) => Json(json!({"ok": true})).into_response(),
        Err(e) => map_browser_err(e),
    }
}

async fn browser_stream(
    State(state): State<App>,
    Query(q): Query<HashMap<String, String>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let session = q
        .get("session")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(OPERATOR_SESSION)
        .to_string();
    let fps = q
        .get("fps")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(2)
        .clamp(1, 4);
    let (tx, rx) = tokio::sync::mpsc::channel::<Event>(2);
    let state2 = state.clone();
    let sid = session.clone();
    tokio::spawn(async move {
        let interval = Duration::from_millis(1000 / u64::from(fps));
        let mut last_status: Option<String> = None;
        loop {
            state2.browser.refresh_ports();
            let ensured: Result<(), String> = if sid == OPERATOR_SESSION {
                state2
                    .browser
                    .ensure_operator_session()
                    .await
                    .map(|_| ())
                    .map_err(|e| format!("{e:#}"))
            } else {
                let st = state2.browser.status().await;
                let exists = st["sessions"]
                    .as_array()
                    .map(|a| a.iter().any(|s| s["id"].as_str() == Some(sid.as_str())))
                    .unwrap_or(false);
                if exists {
                    Ok(())
                } else {
                    Err("unknown browser session".into())
                }
            };
            if let Err(e) = ensured {
                let missing = e.to_ascii_lowercase().contains("unknown browser session");
                let (st_name, err_msg) = if missing { ("missing", None) } else { ("error", Some(e.clone())) };
                let key = format!("{st_name}:{e}");
                if last_status.as_deref() != Some(key.as_str()) {
                    last_status = Some(key);
                    let ev = Event::default().event("status").data(
                        json!({"session": sid, "state": st_name, "error": err_msg}).to_string(),
                    );
                    if tx.send(ev).await.is_err() {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(700)).await;
                continue;
            }
            match state2.browser.screenshot_jpeg(&sid, 72).await {
                Ok(shot) => {
                    if last_status.as_deref() != Some("running") {
                        last_status = Some("running".into());
                        let ev = Event::default()
                            .event("status")
                            .data(json!({"session": sid, "state": "running", "error": null}).to_string());
                        if tx.send(ev).await.is_err() {
                            break;
                        }
                    }
                    let data = json!({
                        "session": sid,
                        "ts": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                        "url": shot.url,
                        "title": shot.title,
                        "width": shot.width,
                        "height": shot.height,
                        "format": "jpeg",
                        "data": base64::engine::general_purpose::STANDARD.encode(&shot.bytes),
                    });
                    let ev = Event::default().event("frame").data(data.to_string());
                    if tx.send(ev).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    let missing = msg.to_ascii_lowercase().contains("unknown browser session");
                    let (st_name, err_msg) = if missing { ("missing", None) } else { ("error", Some(msg.clone())) };
                    let key = format!("{st_name}:{msg}");
                    if last_status.as_deref() != Some(key.as_str()) {
                        last_status = Some(key);
                        let ev = Event::default().event("status").data(
                            json!({"session": sid, "state": st_name, "error": err_msg}).to_string(),
                        );
                        if tx.send(ev).await.is_err() {
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }
            }
            tokio::time::sleep(interval).await;
        }
    });
    let shutdown_rx = state.shutdown.subscribe();
    let stream = futures::stream::unfold((rx, shutdown_rx), |(mut rx, mut shutdown_rx)| async move {
        if *shutdown_rx.borrow() {
            return None;
        }
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => None,
            ev = rx.recv() => ev.map(|ev| (Ok::<_, Infallible>(ev), (rx, shutdown_rx))),
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(20)))
}
