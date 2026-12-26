//! Freenet execution layer: real multi-node testnets, a native WebSocket client, and contract
//! codecs/builders for the Calliope and Radica WASM targets.
//!
//! Public API consumed by the server and pipeline:
//! * testnet lifecycle: [`start_testnet`], [`start_testnet_blocking`], [`stop_testnet`],
//!   [`resize_testnet`], [`smoke_test`], [`list_node_logs`]
//! * contracts: [`import_instance`], [`get_instance_state`], [`manual_update`],
//!   [`register_contract`]
//! * codecs: [`ws`], [`contracts`], [`calliope`], [`radica`]

pub mod calliope;
pub mod contracts;
pub mod radica;
pub mod testnet;
pub mod ws;

pub use contracts::{
    get_instance_state, import_instance, manual_update, register_contract,
};
pub use testnet::{
    list_node_logs, live_ws_urls, resize_testnet, smoke_test, start_testnet,
    start_testnet_blocking, stop_testnet,
};
pub use ws::{Reply, WsClient};
