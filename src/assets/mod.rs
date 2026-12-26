//! Contract-centric asset system: contract-type assets (app / utility / blob), their versions
//! (preset / reconstructed / real-world capture / fixed / uploaded), typed relations,
//! deployments (lab testnet instances + real-world contract captures), finding links and
//! retest history.
//!
//! Module layout:
//! * [`store`] — seeding of preset assets, CRUD, relations, versions, finding links, views and
//!   the helpers used by run/intent asset scoping;
//! * [`capture`] — read-only real-world capture (WS `Get{return_contract_code:true}` or manual
//!   upload) and import of an asset version/deployment into a lab testnet;
//! * [`http`] — workbench REST routes under `/api/assets` (merged by `server::router`);
//! * [`tools`] — MCP-ready `asset_*` tools for the agent tool registry.
//!
//! Storage: asset bytes live under `<data_dir>/contract-assets/<asset_id>/<version_id>/`
//! (`contract.wasm`, optional `state.bin`). DB rows refer to these files by relative name, so
//! API/tool responses never expose host paths.

pub mod capture;
pub mod http;
pub mod store;
pub mod tools;

#[cfg(test)]
mod tests;

/// Directory (under `data_dir`) holding asset versions' WASM/state files.
pub const ASSET_STORE_DIR: &str = "contract-assets";

pub use capture::{
    capture_real, import_to_testnet, normalize_node_url, prepare_import, resolve_import_target,
    CaptureRealRequest, ImportTarget, ImportToTestnetRequest, PreparedImport,
    DEFAULT_REAL_NODE_URL,
};
pub use store::{
    add_relation, add_version, asset_detail, asset_findings_view, asset_summary, assets_root,
    attach_asset_to_finding_by_instance, attach_finding, create_asset, default_deployment_for,
    delete_asset, detach_finding, ensure_seeded, list_assets_view, list_assets_view_filtered,
    remove_relation, scoped_assets, sync_all_finding_asset_ids, sync_asset_graph, update_asset,
    validate_asset_ids, version_state_bytes, version_store_dir, version_wasm_bytes,
    version_wasm_path, AddVersionRequest, AttachFindingLinkRequest, CreateAssetRequest,
    LinkRequest, UpdateAssetRequest, ASSET_SOURCES, FINDING_ROLES, RELATIONS,
};
