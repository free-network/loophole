//! freenet-loophole: offensive security workbench for Freenet contracts.
//!
//! The implementation is intentionally one crate with clear module boundaries:
//! * core domain + SQLite: `model`, `db`, `state`, `config`, `keys`, `presets`, `vectors`
//! * Freenet execution: `freenet` (testnet, WS client, contract codecs), `attacks` (vectors)
//! * agent pipeline: `agents`, `pipeline`, `llm`, `skills`, `report`, `demo`
//! * product surface: `server` (REST/SSE/MCP), `ui` (embedded SPA)

pub mod agent_mcp;
pub mod agents;
pub mod assets;
pub mod attacks;
pub mod browser;
pub mod code_artifacts;
pub mod config;
pub mod crates;
pub mod custom_vectors;
pub mod db;
pub mod demo;
pub mod freenet;
pub mod keys;
pub mod llm;
pub mod model;
pub mod pipeline;
pub mod presets;
pub mod report;
pub mod retest;
pub mod sandbox;
pub mod server;
pub mod skill_admin;
pub mod skills;
pub mod state;
pub mod subnet;
pub mod ui;
pub mod vectors;
pub mod zip;
