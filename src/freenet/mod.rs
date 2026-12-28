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
    ensure_primary_testnet, list_node_logs, live_ws_urls, persist_live_testnets,
    resolve_new_testnet_name, restore_persisted_testnets, restart_testnet, resize_testnet,
    smoke_test, start_testnet, start_testnet_blocking, stop_testnet,
    unique_testnet_name,
};
pub use ws::{Reply, WsClient};
