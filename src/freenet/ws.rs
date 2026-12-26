//! Native WebSocket client for a Freenet node, built on `freenet_stdlib::client_api::WebApi`.
//!
//! The stdlib client speaks the native bincode protocol, so the connection URL must carry
//! `?encodingProtocol=native` (the node defaults to FlatBuffers otherwise). Every helper here
//! returns a [`Reply`] that carries both the structured response (JSON-safe, with state hashes
//! and short prefixes instead of megabyte blobs) and the raw state/summary bytes, plus the
//! node's error text when the host refused an operation. Requests never panic on protocol
//! errors; callers decide whether the node accepted or rejected.

use anyhow::{anyhow, Context, Result};
use freenet_stdlib::client_api::{
    ClientRequest, ContractRequest, ContractResponse, HostResponse, NodeQuery, WebApi,
};
use freenet_stdlib::prelude::{
    ContractCode, ContractContainer, ContractKey, ContractInstanceId, ContractWasmAPIVersion,
    Parameters, RelatedContracts, State, StateDelta, UpdateData, WrappedContract, WrappedState,
};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(45);
pub const BIG_TIMEOUT: Duration = Duration::from_secs(120);

pub fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

pub fn hex_prefix(bytes: &[u8], max: usize) -> String {
    hex::encode(&bytes[..bytes.len().min(max)])
}

/// Build the contract `ContractKey` (instance id + code hash) exactly as the node derives it.
pub fn contract_key(wasm: &[u8], params: &[u8]) -> ContractKey {
    let contract = WrappedContract::new(
        Arc::new(ContractCode::from(wasm.to_vec())),
        Parameters::from(params.to_vec()),
    );
    *contract.key()
}

/// Build the `ContractContainer` used by PUT.
pub fn contract_container(wasm: &[u8], params: &[u8]) -> ContractContainer {
    ContractContainer::Wasm(ContractWasmAPIVersion::V1(WrappedContract::new(
        Arc::new(ContractCode::from(wasm.to_vec())),
        Parameters::from(params.to_vec()),
    )))
}

/// Ensure the URL selects the native bincode encoding the stdlib client speaks.
pub fn normalize_ws_url(url: &str) -> String {
    let url = url.trim();
    if url.contains("encodingProtocol=") {
        url.to_string()
    } else if url.contains('?') {
        format!("{url}&encodingProtocol=native")
    } else {
        format!("{url}?encodingProtocol=native")
    }
}

/// Normalized outcome of one client request. `ok` is true when the node answered with a
/// protocol response (including `NotFound`); contract/host errors set `ok=false` and `error`.
#[derive(Debug, Clone, Default)]
pub struct Reply {
    pub ok: bool,
    pub response: Value,
    pub error: Option<String>,
    pub state: Option<Vec<u8>>,
    pub summary: Option<Vec<u8>>,
}

impl Reply {
    pub fn error_text(&self) -> String {
        self.error
            .clone()
            .unwrap_or_else(|| "unknown node error".to_string())
    }

    pub fn is_put_ok(&self) -> bool {
        self.ok && self.response.get("type").and_then(Value::as_str) == Some("put_response")
    }

    pub fn is_get_ok(&self) -> bool {
        self.ok && self.response.get("type").and_then(Value::as_str) == Some("get_response")
    }

    pub fn is_update_ok(&self) -> bool {
        self.ok && self.response.get("type").and_then(Value::as_str) == Some("update_response")
    }

    pub fn is_not_found(&self) -> bool {
        self.response.get("type").and_then(Value::as_str) == Some("not_found")
    }
}

/// JSON-safe view of a host response. Full state/summary bytes are returned separately so
/// evidence payloads stay small (hash + length + short hex prefix).
pub fn response_json(resp: &HostResponse) -> (Value, Option<Vec<u8>>, Option<Vec<u8>>) {
    match resp {
        HostResponse::ContractResponse(cr) => match cr {
            ContractResponse::GetResponse { key, state, .. } => {
                let bytes = state.as_ref().to_vec();
                let v = json!({
                    "type": "get_response",
                    "key": key.encoded_contract_id(),
                    "code_hash": key.encoded_code_hash(),
                    "state_len": bytes.len(),
                    "state_hash": blake3_hex(&bytes),
                    "state_hex_prefix": hex_prefix(&bytes, 64),
                });
                (v, Some(bytes), None)
            }
            ContractResponse::PutResponse { key } => (
                json!({
                    "type": "put_response",
                    "key": key.encoded_contract_id(),
                    "code_hash": key.encoded_code_hash(),
                }),
                None,
                None,
            ),
            ContractResponse::UpdateResponse { key, summary } => {
                let bytes = summary.as_ref().to_vec();
                let v = json!({
                    "type": "update_response",
                    "key": key.encoded_contract_id(),
                    "summary_len": bytes.len(),
                    "summary_hash": blake3_hex(&bytes),
                    "summary_hex_prefix": hex_prefix(&bytes, 256),
                    "summary_hex": if bytes.len() <= 4096 { hex::encode(&bytes) } else { hex_prefix(&bytes, 4096) },
                });
                (v, None, Some(bytes))
            }
            ContractResponse::NotFound { instance_id } => (
                json!({"type": "not_found", "instance_id": instance_id.encode()}),
                None,
                None,
            ),
            ContractResponse::SubscribeResponse { key, subscribed } => (
                json!({"type": "subscribe_response", "key": key.encoded_contract_id(), "subscribed": subscribed}),
                None,
                None,
            ),
            ContractResponse::UnsubscribeResponse {
                instance_id,
                was_subscribed,
            } => (
                json!({"type": "unsubscribe_response", "instance_id": instance_id.encode(), "was_subscribed": was_subscribed}),
                None,
                None,
            ),
            other => (
                json!({"type": "contract_response", "debug": format!("{other:?}").chars().take(400).collect::<String>()}),
                None,
                None,
            ),
        },
        HostResponse::Ok => (json!({"type": "ok"}), None, None),
        other => (
            json!({"type": "host_response", "debug": format!("{other:?}").chars().take(400).collect::<String>()}),
            None,
            None,
        ),
    }
}

pub struct WsClient {
    api: WebApi,
    pub url: String,
}

impl WsClient {
    /// Connect and start the stdlib client task. The URL is normalized to native encoding.
    pub async fn connect(ws_url: &str) -> Result<Self> {
        let url = normalize_ws_url(ws_url);
        let connect = tokio_tungstenite::connect_async(url.as_str());
        let (stream, _resp) = tokio::time::timeout(CONNECT_TIMEOUT, connect)
            .await
            .map_err(|_| anyhow!("timeout connecting to {url}"))?
            .with_context(|| format!("connect websocket {url}"))?;
        Ok(Self {
            api: WebApi::start(stream),
            url,
        })
    }

    /// Send a request and wait for the next response, bounded by `timeout`.
    pub async fn request(&mut self, req: ClientRequest<'static>, timeout: Duration) -> Reply {
        if let Err(e) = self.api.send(req).await {
            return Reply {
                ok: false,
                response: json!({"type": "client_error", "error": e.to_string()}),
                error: Some(format!("send failed: {e}")),
                ..Default::default()
            };
        }
        match tokio::time::timeout(timeout, self.api.recv()).await {
            Err(_) => Reply {
                ok: false,
                response: json!({"type": "timeout", "timeout_secs": timeout.as_secs()}),
                error: Some(format!("timeout after {}s waiting for node response", timeout.as_secs())),
                ..Default::default()
            },
            Ok(Err(e)) => Reply {
                ok: false,
                response: json!({"type": "node_error", "error": e.to_string()}),
                error: Some(e.to_string()),
                ..Default::default()
            },
            Ok(Ok(resp)) => {
                let (response, state, summary) = response_json(&resp);
                Reply {
                    ok: true,
                    response,
                    error: None,
                    state,
                    summary,
                }
            }
        }
    }

    pub async fn put(
        &mut self,
        wasm: &[u8],
        params: &[u8],
        state: &[u8],
        timeout: Duration,
    ) -> Reply {
        let req = ClientRequest::ContractOp(ContractRequest::Put {
            contract: contract_container(wasm, params),
            state: WrappedState::new(state.to_vec()),
            related_contracts: RelatedContracts::new(),
            subscribe: false,
            blocking_subscribe: false,
        });
        self.request(req, timeout).await
    }

    pub async fn update_state(
        &mut self,
        wasm: &[u8],
        params: &[u8],
        state: &[u8],
        timeout: Duration,
    ) -> Reply {
        self.update(wasm, params, UpdateData::State(State::from(state.to_vec())), timeout)
            .await
    }

    pub async fn update_delta(
        &mut self,
        wasm: &[u8],
        params: &[u8],
        delta: &[u8],
        timeout: Duration,
    ) -> Reply {
        self.update(wasm, params, UpdateData::Delta(StateDelta::from(delta.to_vec())), timeout)
            .await
    }

    pub async fn update(
        &mut self,
        wasm: &[u8],
        params: &[u8],
        data: UpdateData<'static>,
        timeout: Duration,
    ) -> Reply {
        let req = ClientRequest::ContractOp(ContractRequest::Update {
            key: contract_key(wasm, params),
            data,
        });
        self.request(req, timeout).await
    }

    pub async fn get(&mut self, wasm: &[u8], params: &[u8], timeout: Duration) -> Reply {
        let key = contract_key(wasm, params);
        self.get_instance_id(*key.id(), timeout).await
    }

    pub async fn get_by_instance(&mut self, instance_b58: &str, timeout: Duration) -> Reply {
        match ContractInstanceId::from_base58(instance_b58) {
            Ok(id) => self.get_instance_id(id, timeout).await,
            Err(e) => Reply {
                ok: false,
                response: json!({"type": "client_error", "error": format!("bad instance id: {e}")}),
                error: Some(format!("bad instance id {instance_b58}: {e}")),
                ..Default::default()
            },
        }
    }

    pub async fn get_instance_id(&mut self, id: ContractInstanceId, timeout: Duration) -> Reply {
        let req = ClientRequest::ContractOp(ContractRequest::Get {
            key: id,
            return_contract_code: false,
            subscribe: false,
            blocking_subscribe: false,
        });
        self.request(req, timeout).await
    }

    pub async fn node_query(&mut self, query: NodeQuery, timeout: Duration) -> Reply {
        self.request(ClientRequest::NodeQueries(query), timeout).await
    }
}

/// Extract a readable error/reason string from a failed update reply, for evidence.
pub fn reply_error(reply: &Reply) -> String {
    if let Some(e) = &reply.error {
        return e.clone();
    }
    reply
        .response
        .get("debug")
        .and_then(Value::as_str)
        .unwrap_or("unknown error")
        .to_string()
}

// ---------------------------------------------------------------------------
// Read-only contract-code capture (contract asset system)
// ---------------------------------------------------------------------------

/// Outcome of a read-only `Get` with `return_contract_code: true`: the contract's WASM,
/// parameters and state as reported by the node, plus the key the node answered with.
///
/// Used by `assets::capture` for real-world contract capture. This path only ever sends a
/// `ContractRequest::Get` — it never PUTs or UPDATEs anything, so it is safe against the live
/// node (`www` / `:7509`).
#[derive(Debug, Clone, Default)]
pub struct ContractCapture {
    /// Base58 contract instance id the node answered with.
    pub instance_b58: String,
    /// Base58 code hash the node answered with.
    pub code_hash_b58: String,
    pub wasm: Vec<u8>,
    pub params: Vec<u8>,
    pub state: Vec<u8>,
    /// JSON-safe summary of the GET response (lengths/hashes only, no full blobs).
    pub response: Value,
}

impl WsClient {
    /// Read-only GET that asks the node to include the contract WASM
    /// (`return_contract_code: true`) and returns WASM + params + state.
    ///
    /// Fails when the node answers `NotFound`, times out, or does not include contract code
    /// (for example a proxy/peer that only serves state). **GET only.**
    pub async fn get_contract_with_code(
        &mut self,
        instance_b58: &str,
        timeout: Duration,
    ) -> Result<ContractCapture> {
        use freenet_stdlib::client_api::HostResponse;

        let key = ContractInstanceId::from_base58(instance_b58.trim())
            .map_err(|e| anyhow!("invalid contract key '{instance_b58}': {e}"))?;
        let req = ClientRequest::ContractOp(ContractRequest::Get {
            key,
            return_contract_code: true,
            subscribe: false,
            blocking_subscribe: false,
        });
        if let Err(e) = self.api.send(req).await {
            return Err(anyhow!("send GET to {} failed: {e}", self.url));
        }
        let resp = match tokio::time::timeout(timeout, self.api.recv()).await {
            Err(_) => {
                return Err(anyhow!(
                    "timeout after {}s waiting for GET response from {}",
                    timeout.as_secs(),
                    self.url
                ))
            }
            Ok(Err(e)) => return Err(anyhow!("node {} error on GET: {e}", self.url)),
            Ok(Ok(r)) => r,
        };
        let cr = match resp {
            HostResponse::ContractResponse(cr) => cr,
            other => {
                return Err(anyhow!(
                    "unexpected host response to GET from {}: {}",
                    self.url,
                    format!("{other:?}").chars().take(200).collect::<String>()
                ))
            }
        };
        match cr {
            ContractResponse::GetResponse { key, contract, state } => {
                let instance_b58 = key.encoded_contract_id();
                let code_hash_b58 = key.encoded_code_hash();
                let state = state.as_ref().to_vec();
                let Some(contract) = contract else {
                    return Err(anyhow!(
                        "node {} did not return contract code for {instance_b58} (return_contract_code=true)",
                        self.url
                    ));
                };
                let (wasm, params) = match contract {
                    ContractContainer::Wasm(ContractWasmAPIVersion::V1(wc)) => {
                        (wc.code().data().to_vec(), wc.params().as_ref().to_vec())
                    }
                    #[allow(unreachable_patterns)]
                    other => {
                        return Err(anyhow!(
                            "unsupported contract container from {}: {other:?}",
                            self.url
                        ))
                    }
                };
                let response = json!({
                    "type": "get_response",
                    "key": instance_b58,
                    "code_hash": code_hash_b58,
                    "wasm_len": wasm.len(),
                    "params_len": params.len(),
                    "state_len": state.len(),
                    "state_hash": blake3_hex(&state),
                });
                Ok(ContractCapture {
                    instance_b58,
                    code_hash_b58,
                    wasm,
                    params,
                    state,
                    response,
                })
            }
            ContractResponse::NotFound { instance_id } => Err(anyhow!(
                "contract {instance_b58} not found on node {} (instance_id={})",
                self.url,
                instance_id.encode()
            )),
            other => {
                let name = match &other {
                    ContractResponse::PutResponse { .. } => "put_response",
                    ContractResponse::UpdateResponse { .. } => "update_response",
                    ContractResponse::SubscribeResponse { .. } => "subscribe_response",
                    ContractResponse::UnsubscribeResponse { .. } => "unsubscribe_response",
                    _ => "contract_response",
                };
                Err(anyhow!(
                    "node {} answered GET for {instance_b58} with unexpected {name}",
                    self.url
                ))
            }
        }
    }
}
