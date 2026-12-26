//! Tests for the contract-asset system.
//!
//! Everything uses isolated temp data dirs (`/tmp/lp-assets-*`); no test touches the live
//! workbench data dir (`data/`), the live server (:8787) or the live Freenet node (:7509).
//! The read-only WS capture roundtrip against a lab testnet is skipped unless
//! `LOOPHOLE_ASSET_WS_TESTS=1` (needs a real `freenet` binary), and the live-node GET smoke is
//! skipped unless `LOOPHOLE_LIVE_CAPTURE_KEY` is set.

use super::capture::{self, CaptureRealRequest, ImportToTestnetRequest};
use super::store::{
    self, AddVersionRequest, CreateAssetRequest, LinkRequest, UpdateAssetRequest,
};
use super::tools;
use base64::Engine as _;
use crate::config::Config;
use crate::freenet::ws;
use crate::model::*;
use crate::presets;
use crate::state::AppState;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_state_with(tag: &str, f: impl FnOnce(&mut Config)) -> (Arc<AppState>, PathBuf) {
    let n = TMP_SEQ.fetch_add(1, Ordering::SeqCst);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() % 1_000_000_000)
        .unwrap_or(0);
    let dir = PathBuf::from(format!(
        "/tmp/lp-assets-{tag}-{}-{n}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = Config::from_env();
    cfg.data_dir = dir.clone();
    cfg.subnet_dir = dir.join("subnet");
    cfg.skills_dir = dir.join("skills");
    cfg.freenet_src_dir = dir.join("no-freenet-source");
    cfg.toolbox_dir = dir.join("no-toolbox");
    cfg.agent_mcp_token = "test-agent-token".into();
    cfg.agent_hook_token = "test-hook-token".into();
    cfg.freenet_binary = dir.join("no-freenet-bin").to_string_lossy().to_string();
    cfg.crate_cache_dir = dir.join("crate-cache");
    // Real preset WASM/state fixtures from the repo.
    cfg.assets_dir = crate::config::manifest_dir().join("assets");
    f(&mut cfg);
    let state = AppState::new(cfg).unwrap();
    presets::seed(&state).unwrap();
    (state, dir)
}

fn temp_state(tag: &str) -> (Arc<AppState>, PathBuf) {
    temp_state_with(tag, |_| {})
}

fn seeded_state(tag: &str) -> (Arc<AppState>, PathBuf) {
    let (state, dir) = temp_state(tag);
    store::ensure_seeded(&state).unwrap();
    (state, dir)
}

fn make_finding(state: &AppState, id: &str, title: &str, run_id: Option<&str>) -> Finding {
    let now = now_iso();
    let f = Finding {
        id: id.into(),
        vector_id: None,
        code: "TEST-001".into(),
        run_id: run_id.map(ToString::to_string),
        title: title.into(),
        severity: Severity::High,
        class: VectorClass::DataIntegrity,
        confidence: Confidence::High,
        status: FindingStatus::Confirmed,
        target: "test-target".into(),
        summary: "test summary".into(),
        root_cause: "test root cause".into(),
        created_at: now.clone(),
        updated_at: now,
        source: Some("test".into()),
        ..Default::default()
    };
    state.db.save_finding(&f).unwrap();
    f
}

fn make_lab_deployment(
    state: &AppState,
    id: &str,
    asset_id: &str,
    version_id: Option<&str>,
    instance_id: &str,
) -> AssetDeployment {
    let d = AssetDeployment {
        id: id.into(),
        asset_id: asset_id.into(),
        version_id: version_id.map(ToString::to_string),
        environment: "lab".into(),
        testnet_id: Some("tn_test".into()),
        instance_id: Some(instance_id.into()),
        contract_key: None,
        params_hex: Some("00".into()),
        state_hash: None,
        state_len: None,
        node_url: None,
        notes: "test lab deployment".into(),
        created_at: now_iso(),
    };
    state.db.save_asset_deployment(&d).unwrap();
    d
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn artifact_default_state(state: &AppState, artifact_id: &str) -> Vec<u8> {
    let a = state.db.get_artifact(artifact_id).unwrap().unwrap();
    let (_, _, bytes) = crate::freenet::contracts::load_artifact_parts(state, &a, None, None).unwrap();
    bytes
}

fn asset_ids(list: &Value) -> Vec<String> {
    list["assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_str().unwrap().to_string())
        .collect()
}

// ---------------------------------------------------------------------------
// Seeding
// ---------------------------------------------------------------------------

#[test]
fn seed_catalog_is_idempotent_and_complete() {
    let (state, dir) = temp_state("seed");
    assert_eq!(store::ensure_seeded(&state).unwrap(), 7, "first seed creates 7 assets");
    assert_eq!(store::ensure_seeded(&state).unwrap(), 0, "second seed is a no-op");

    let list = store::list_assets_view(&state, None, None, None).unwrap();
    assert_eq!(list["count"], 7);
    let ids = asset_ids(&list);
    for want in [
        "asset_calliope_web",
        "asset_calliope_board",
        "asset_calliope_thread",
        "asset_freepic_blob",
        "asset_radica_feed",
        "asset_radica_log",
        "asset_radica_media",
    ] {
        assert!(ids.contains(&want.to_string()), "missing seeded asset {want}");
    }

    let kind_of = |id: &str| state.db.get_asset(id).unwrap().unwrap().kind;
    assert_eq!(kind_of("asset_calliope_web"), AssetKind::App);
    assert_eq!(kind_of("asset_calliope_board"), AssetKind::Utility);
    assert_eq!(kind_of("asset_calliope_thread"), AssetKind::Utility);
    assert_eq!(kind_of("asset_freepic_blob"), AssetKind::Blob);
    assert_eq!(kind_of("asset_radica_feed"), AssetKind::Utility);
    assert_eq!(kind_of("asset_radica_log"), AssetKind::Utility);
    assert_eq!(kind_of("asset_radica_media"), AssetKind::Blob);

    // One version per preset artifact of the mapped kind; deterministic ids.
    let version_ids = |aid: &str| -> Vec<String> {
        state
            .db
            .list_asset_versions(aid)
            .unwrap()
            .into_iter()
            .map(|v| v.id)
            .collect()
    };
    let expect_versions = |aid: &str, want: &[&str]| {
        let mut got = version_ids(aid);
        got.sort();
        let mut want: Vec<String> = want.iter().map(|s| s.to_string()).collect();
        want.sort();
        assert_eq!(got, want, "versions of {aid}");
    };
    expect_versions("asset_calliope_web", &["aver_preset_calliope_web"]);
    expect_versions(
        "asset_calliope_board",
        &[
            "aver_preset_calliope_board_general",
            "aver_preset_calliope_board_lab",
        ],
    );
    expect_versions(
        "asset_calliope_thread",
        &[
            "aver_preset_calliope_thread_rooms",
            "aver_preset_calliope_thread_lab",
        ],
    );
    expect_versions("asset_freepic_blob", &["aver_preset_freepic_blob"]);
    expect_versions("asset_radica_feed", &["aver_preset_radica_feed"]);
    expect_versions(
        "asset_radica_log",
        &[
            "aver_preset_radica_log_handles",
            "aver_preset_radica_log_reports",
            "aver_preset_radica_log_dm",
        ],
    );
    expect_versions("asset_radica_media", &["aver_preset_radica_media"]);

    // Versions carry artifact identity + hashes; WASM/state are copied under the asset store.
    let art = state.db.get_artifact("preset-calliope-web").unwrap().unwrap();
    let web = state.db.get_asset_version("aver_preset_calliope_web").unwrap().unwrap();
    assert_eq!(web.source, "preset");
    assert_eq!(web.label, art.name);
    assert_eq!(web.artifact_id.as_deref(), Some("preset-calliope-web"));
    assert_eq!(web.code_hash_hex, art.code_hash_hex);
    assert_eq!(web.code_hash_b58, art.code_hash_b58);
    assert_eq!(web.params_hex.as_deref(), Some(art.params_hex.as_str()));
    let wasm = store::version_wasm_bytes(&state, &web).unwrap();
    assert_eq!(wasm.len(), art.wasm_len);
    assert_eq!(web.wasm_sha256, sha256_hex(&wasm));
    assert_eq!(web.wasm_len, wasm.len());
    let web_dir = store::version_store_dir(&state, "asset_calliope_web", &web.id).unwrap();
    assert!(web_dir.join("contract.wasm").is_file());
    assert!(web_dir.join("state.bin").is_file(), "209 KB preset state stored as state.bin");
    assert_eq!(web.metadata["state_file"], "state.bin");
    assert_eq!(web.default_state_hex, None);
    let art_state = std::fs::read(&art.default_state_path).unwrap();
    assert_eq!(store::version_state_bytes(&state, &web).unwrap().unwrap(), art_state);
    // The store lives under the temp data dir, not the repo.
    assert!(web_dir.starts_with(dir.join("contract-assets")));

    // Small states stay inline (no state.bin); the lab board artifact's empty-board state is
    // a small ciborium blob, so it is stored inline as hex too.
    let thread = state
        .db
        .get_asset_version("aver_preset_calliope_thread_rooms")
        .unwrap()
        .unwrap();
    assert!(thread.default_state_hex.is_some());
    assert!(thread.metadata.get("state_file").is_none());
    let lab_art_state = artifact_default_state(&state, "preset-calliope-board-lab");
    assert!(!lab_art_state.is_empty(), "empty board state is a small ciborium struct");
    let lab = state
        .db
        .get_asset_version("aver_preset_calliope_board_lab")
        .unwrap()
        .unwrap();
    assert_eq!(lab.default_state_hex.as_deref(), Some(hex::encode(&lab_art_state).as_str()));
    assert!(lab.metadata.get("state_file").is_none());
    assert_eq!(
        store::version_state_bytes(&state, &lab).unwrap().unwrap(),
        lab_art_state
    );

    // Relations (7) with deterministic ids and names in detail views.
    let relations = state.db.list_asset_relations(None).unwrap();
    assert_eq!(relations.len(), 7);
    let triples: Vec<(String, String, String)> = relations
        .iter()
        .map(|r| (r.from_asset_id.clone(), r.relation.clone(), r.to_asset_id.clone()))
        .collect();
    for want in [
        ("asset_calliope_web", "uses", "asset_calliope_board"),
        ("asset_calliope_web", "uses", "asset_calliope_thread"),
        ("asset_calliope_board", "references", "asset_freepic_blob"),
        ("asset_calliope_thread", "references", "asset_freepic_blob"),
        ("asset_radica_feed", "uses", "asset_radica_log"),
        ("asset_radica_feed", "references", "asset_radica_media"),
        ("asset_radica_log", "references", "asset_radica_media"),
    ] {
        assert!(
            triples.contains(&(want.0.into(), want.1.into(), want.2.into())),
            "missing seeded relation {want:?}"
        );
    }
    let rel = state
        .db
        .get_asset_relation("arel_calliope_web_uses_calliope_board")
        .unwrap()
        .unwrap();
    assert_eq!(rel.from_asset_id, "asset_calliope_web");
    assert_eq!(rel.to_asset_id, "asset_calliope_board");
    assert!(!rel.note.is_empty());

    let detail = store::asset_detail(&state, "asset_calliope_web").unwrap();
    assert_eq!(detail["counts"]["versions"], 1);
    assert_eq!(detail["counts"]["deployments"], 0);
    assert_eq!(detail["counts"]["relations"], 2);
    let rels = detail["relations"].as_array().unwrap();
    assert!(rels.iter().all(|r| r["direction"] == "outgoing"));
    assert!(rels.iter().any(|r| r["to_asset_name"] == "Calliope Board"));
    assert_eq!(detail["findings"].as_array().unwrap().len(), 0);
    assert_eq!(detail["retests"].as_array().unwrap().len(), 0);

    let summary = store::asset_summary(&state, &state.db.get_asset("asset_calliope_board").unwrap().unwrap()).unwrap();
    assert_eq!(summary["counts"]["versions"], 2);
    assert_eq!(summary["counts"]["relations"], 2, "1 incoming (web uses) + 1 outgoing (references blob)");
    assert_eq!(summary["counts"]["relations_incoming"], 1);
    assert_eq!(summary["counts"]["relations_outgoing"], 1);
}

#[test]
fn seed_repairs_missing_versions_and_relations() {
    let (state, _dir) = seeded_state("seed-repair");
    // Remove one relation and one version, then re-run the idempotent seeder.
    let rel = state
        .db
        .get_asset_relation("arel_calliope_board_references_freepic_blob")
        .unwrap()
        .unwrap();
    state.db.delete_asset_relation(&rel.id).unwrap();
    state.db.delete_asset_version("aver_preset_freepic_blob").unwrap();
    assert_eq!(state.db.list_asset_relations(None).unwrap().len(), 6);
    assert!(state.db.list_asset_versions("asset_freepic_blob").unwrap().is_empty());

    assert_eq!(store::ensure_seeded(&state).unwrap(), 0, "no new assets, but repair happens");
    assert_eq!(state.db.list_asset_relations(None).unwrap().len(), 7);
    let versions = state.db.list_asset_versions("asset_freepic_blob").unwrap();
    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0].id, "aver_preset_freepic_blob");
    assert_eq!(versions[0].artifact_id.as_deref(), Some("preset-freepic-blob"));
    // A third run is still a no-op.
    assert_eq!(store::ensure_seeded(&state).unwrap(), 0);

    // Operator edits to seeded assets survive re-seeding.
    let mut web = state.db.get_asset("asset_calliope_web").unwrap().unwrap();
    web.name = "Renamed Web".into();
    state.db.save_asset(&web).unwrap();
    assert_eq!(store::ensure_seeded(&state).unwrap(), 0);
    assert_eq!(
        state.db.get_asset("asset_calliope_web").unwrap().unwrap().name,
        "Renamed Web"
    );
}

// ---------------------------------------------------------------------------
// CRUD, relations, filters
// ---------------------------------------------------------------------------

#[test]
fn asset_crud_relations_and_filters() {
    let (state, _dir) = seeded_state("crud");

    // Validation.
    let err = store::create_asset(
        &state,
        CreateAssetRequest {
            name: "No Kind".into(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("kind is required"), "{err}");
    let err = store::create_asset(
        &state,
        CreateAssetRequest {
            name: "Bad Kind".into(),
            kind: Some("widget".into()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("invalid asset kind"), "{err}");
    let err = store::create_asset(
        &state,
        CreateAssetRequest {
            name: "   ".into(),
            kind: Some("app".into()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("name is required"), "{err}");

    let app = store::create_asset(
        &state,
        CreateAssetRequest {
            name: "  My App  ".into(),
            kind: Some("app".into()),
            description: Some("A test app".into()),
            tags: Some(vec!["zeta".into(), "alpha".into(), "alpha".into()]),
            metadata: Some(json!({"owner": "test"})),
        },
    )
    .unwrap();
    assert!(app.id.starts_with("asset_"));
    assert_eq!(app.name, "My App");
    assert_eq!(app.kind, AssetKind::App);
    assert_eq!(app.tags, vec!["zeta".to_string(), "alpha".to_string()]);
    assert_eq!(app.metadata["owner"], "test");

    // Update.
    let updated = store::update_asset(
        &state,
        &app.id,
        UpdateAssetRequest {
            name: Some("My App v2".into()),
            description: Some("Updated".into()),
            tags: Some(vec!["beta".into()]),
            metadata: Some(json!({"owner": "test", "n": 2})),
        },
    )
    .unwrap();
    assert_eq!(updated.name, "My App v2");
    assert_eq!(updated.description, "Updated");
    assert_eq!(updated.tags, vec!["beta".to_string()]);
    assert_eq!(updated.metadata["n"], 2);
    let err = store::update_asset(
        &state,
        &app.id,
        UpdateAssetRequest {
            name: Some(" ".into()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("name is required"), "{err}");
    let err = store::update_asset(&state, "asset_missing", UpdateAssetRequest::default()).unwrap_err();
    assert!(err.to_string().contains("unknown asset"), "{err}");

    // Filters.
    let by_kind = store::list_assets_view(&state, Some("app"), None, None).unwrap();
    assert_eq!(by_kind["count"], 2);
    assert!(asset_ids(&by_kind).contains(&app.id));
    let by_q = store::list_assets_view(&state, None, Some("my app"), None).unwrap();
    assert_eq!(by_q["count"], 1);
    assert_eq!(asset_ids(&by_q), vec![app.id.clone()]);
    let by_tag = store::list_assets_view(&state, None, None, Some("beta")).unwrap();
    assert_eq!(by_tag["count"], 1);
    let by_source = store::list_assets_view_filtered(&state, None, None, None, Some("preset")).unwrap();
    assert_eq!(by_source["count"], 7);
    let err = store::list_assets_view(&state, Some("nope"), None, None).unwrap_err();
    assert!(err.to_string().contains("invalid asset kind"), "{err}");
    let err = store::list_assets_view_filtered(&state, None, None, None, Some("nope")).unwrap_err();
    assert!(err.to_string().contains("invalid source filter"), "{err}");

    // Relations.
    let err = store::add_relation(
        &state,
        &app.id,
        LinkRequest {
            to_asset_id: app.id.clone(),
            relation: "uses".into(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("cannot relate to itself"), "{err}");
    let err = store::add_relation(
        &state,
        &app.id,
        LinkRequest {
            to_asset_id: "asset_calliope_board".into(),
            relation: "bogus".into(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("invalid relation"), "{err}");
    let err = store::add_relation(
        &state,
        &app.id,
        LinkRequest {
            to_asset_id: "asset_nope".into(),
            relation: "uses".into(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("unknown asset"), "{err}");

    let rel = store::add_relation(
        &state,
        &app.id,
        LinkRequest {
            to_asset_id: "asset_calliope_board".into(),
            relation: "uses".into(),
            note: Some("first".into()),
            ..Default::default()
        },
    )
    .unwrap();
    let rel_again = store::add_relation(
        &state,
        &app.id,
        LinkRequest {
            to_asset_id: "asset_calliope_board".into(),
            relation: "uses".into(),
            note: Some("updated note".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rel_again.id, rel.id, "duplicate relation is idempotent");
    assert_eq!(rel_again.note, "updated note");
    assert_eq!(
        state.db.list_asset_relations(Some(&app.id)).unwrap().len(),
        1,
        "no duplicate row"
    );

    let detail = store::asset_detail(&state, &app.id).unwrap();
    assert_eq!(detail["relations"].as_array().unwrap().len(), 1);
    assert_eq!(detail["relations"][0]["to_asset_name"], "Calliope Board");
    assert_eq!(detail["relations"][0]["direction"], "outgoing");
    assert_eq!(detail["counts"]["relations"], 1);
    // The target's view sees the incoming side.
    let board = store::asset_detail(&state, "asset_calliope_board").unwrap();
    assert!(board["relations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["from_asset_id"] == app.id.as_str()
            && r["direction"] == "incoming"
            && r["from_asset_name"] == "My App v2"));

    let err = store::remove_relation(&state, Some("asset_radica_feed"), &rel.id).unwrap_err();
    assert!(err.to_string().contains("does not belong"), "{err}");
    let removed = store::remove_relation(&state, Some(&app.id), &rel.id).unwrap();
    assert_eq!(removed.id, rel.id);
    assert_eq!(state.db.list_asset_relations(Some(&app.id)).unwrap().len(), 0);
    let err = store::remove_relation(&state, None, &rel.id).unwrap_err();
    assert!(err.to_string().contains("unknown asset relation"), "{err}");

    // Graph projection: asset nodes + relation edges.
    store::add_relation(
        &state,
        &app.id,
        LinkRequest {
            to_asset_id: "asset_calliope_board".into(),
            relation: "uses".into(),
            ..Default::default()
        },
    )
    .unwrap();
    store::sync_asset_graph(&state).unwrap();
    let graph = state.db.list_graph(None).unwrap();
    assert!(graph.nodes.iter().any(|n| n.id == format!("asset:{}", app.id) && n.kind == "asset"));
    assert!(graph.edges.iter().any(|e| {
        e.from == format!("asset:{}", app.id)
            && e.to == "asset:asset_calliope_board"
            && e.relation == "uses"
    }));
}

// ---------------------------------------------------------------------------
// Versions
// ---------------------------------------------------------------------------

#[test]
fn version_add_from_preset_and_upload() {
    let (state, _dir) = seeded_state("versions");

    let asset = store::create_asset(
        &state,
        CreateAssetRequest {
            name: "Custom Board".into(),
            kind: Some("utility".into()),
            ..Default::default()
        },
    )
    .unwrap();
    let art = state
        .db
        .get_artifact("preset-calliope-board-lab")
        .unwrap()
        .unwrap();
    let art_wasm = std::fs::read(&art.wasm_path).unwrap();

    // Add from preset: defaults source=preset, label=artifact name, params/state from artifact.
    let v = store::add_version(
        &state,
        &asset.id,
        AddVersionRequest {
            preset: Some("preset-calliope-board-lab".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(v.id.starts_with("aver_"));
    assert_eq!(v.source, "preset");
    assert_eq!(v.label, art.name);
    assert_eq!(v.artifact_id.as_deref(), Some("preset-calliope-board-lab"));
    assert_eq!(v.params_hex.as_deref(), Some(art.params_hex.as_str()));
    assert_eq!(v.code_hash_hex, art.code_hash_hex);
    assert_eq!(v.code_hash_b58, art.code_hash_b58);
    assert_eq!(v.wasm_sha256, sha256_hex(&art_wasm));
    assert_eq!(v.wasm_len, art_wasm.len());
    let lab_state = artifact_default_state(&state, "preset-calliope-board-lab");
    assert!(!lab_state.is_empty());
    assert_eq!(
        v.default_state_hex.as_deref(),
        Some(hex::encode(&lab_state).as_str()),
        "small artifact state stays inline"
    );
    assert!(v.metadata.get("state_file").is_none());
    let stored = store::version_wasm_bytes(&state, &v).unwrap();
    assert_eq!(stored, art_wasm);
    let dir = store::version_store_dir(&state, &asset.id, &v.id).unwrap();
    assert!(dir.join("contract.wasm").is_file());
    assert_eq!(v.metadata["wasm_file"], "contract.wasm");
    assert_eq!(v.metadata["artifact_kind"], "calliope_board");
    // No host paths in stored metadata.
    let meta_text = serde_json::to_string(&v.metadata).unwrap();
    assert!(!meta_text.contains(&state.config.data_dir.display().to_string()));

    // Idempotent: same asset + code hash + params reuses the version.
    let v2 = store::add_version(
        &state,
        &asset.id,
        AddVersionRequest {
            preset: Some("preset-calliope-board-lab".into()),
            label: Some("different label ignored on reuse".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(v2.id, v.id);
    assert_eq!(state.db.list_asset_versions(&asset.id).unwrap().len(), 1);

    // Kind mismatch is rejected before anything is stored.
    let app = store::create_asset(
        &state,
        CreateAssetRequest {
            name: "Wrong Kind App".into(),
            kind: Some("app".into()),
            ..Default::default()
        },
    )
    .unwrap();
    let err = store::add_version(
        &state,
        &app.id,
        AddVersionRequest {
            preset: Some("preset-calliope-board-lab".into()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("does not match asset"), "{err}");
    assert!(state.db.list_asset_versions(&app.id).unwrap().is_empty());

    // Manual upload via wasm_base64 with explicit params/state; no artifact → source uploaded.
    let web_art = state.db.get_artifact("preset-calliope-web").unwrap().unwrap();
    let web_wasm = std::fs::read(&web_art.wasm_path).unwrap();
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&web_wasm);
    let upload = store::create_asset(
        &state,
        CreateAssetRequest {
            name: "Uploaded Web".into(),
            kind: Some("app".into()),
            ..Default::default()
        },
    )
    .unwrap();
    let uv = store::add_version(
        &state,
        &upload.id,
        AddVersionRequest {
            wasm_base64: Some(b64),
            params_hex: Some(web_art.params_hex.clone()),
            state_hex: Some("001122".into()),
            notes: Some("manual upload".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(uv.source, "uploaded");
    assert_eq!(uv.artifact_id, None);
    assert!(uv.label.starts_with("uploaded-"), "label default: {}", uv.label);
    assert_eq!(uv.code_hash_hex, web_art.code_hash_hex);
    assert_eq!(uv.params_hex.as_deref(), Some(web_art.params_hex.as_str()));
    assert_eq!(uv.default_state_hex.as_deref(), Some("001122"));
    assert_eq!(uv.wasm_sha256, sha256_hex(&web_wasm));
    assert_eq!(uv.notes, "manual upload");
    assert_eq!(store::version_state_bytes(&state, &uv).unwrap().unwrap(), vec![0x00, 0x11, 0x22]);

    // Same asset, different params → a distinct version (upload via wasm_path).
    let tmp_wasm = state.config.data_dir.join("upload.wasm");
    std::fs::write(&tmp_wasm, &web_wasm).unwrap();
    let pv = store::add_version(
        &state,
        &upload.id,
        AddVersionRequest {
            wasm_path: Some(tmp_wasm.display().to_string()),
            params_hex: Some("aabb".into()),
            source: Some("fixed".into()),
            label: Some("fixed-v2".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_ne!(pv.id, uv.id);
    assert_eq!(pv.source, "fixed");
    assert_eq!(pv.label, "fixed-v2");
    assert_eq!(pv.params_hex.as_deref(), Some("aabb"));
    assert_eq!(state.db.list_asset_versions(&upload.id).unwrap().len(), 2);

    // Big state (> 4 KiB) is stored in state.bin with metadata.state_file.
    let big_state = vec![0xABu8; 6000];
    let bv = store::add_version(
        &state,
        &app.id,
        AddVersionRequest {
            preset: Some("preset-calliope-web".into()),
            params_hex: Some("00".into()),
            state_hex: Some(hex::encode(&big_state)),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(bv.default_state_hex, None);
    assert_eq!(bv.metadata["state_file"], "state.bin");
    let bdir = store::version_store_dir(&state, &app.id, &bv.id).unwrap();
    assert_eq!(std::fs::read(bdir.join("state.bin")).unwrap(), big_state);
    assert_eq!(store::version_state_bytes(&state, &bv).unwrap().unwrap(), big_state);

    // Errors.
    let err = store::add_version(&state, "asset_missing", AddVersionRequest::default()).unwrap_err();
    assert!(err.to_string().contains("unknown asset"), "{err}");
    let err = store::add_version(&state, &app.id, AddVersionRequest::default()).unwrap_err();
    assert!(err.to_string().contains("is required to add a version"), "{err}");
    let err = store::add_version(
        &state,
        &app.id,
        AddVersionRequest {
            preset: Some("preset-calliope-web".into()),
            params_hex: Some("zz".into()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("invalid params_hex"), "{err}");
    let err = store::add_version(
        &state,
        &app.id,
        AddVersionRequest {
            preset: Some("preset-calliope-web".into()),
            state_hex: Some("0".into()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("odd number of hex digits"), "{err}");
    let err = store::add_version(
        &state,
        &app.id,
        AddVersionRequest {
            preset: Some("preset-calliope-web".into()),
            source: Some("bogus".into()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("invalid version source"), "{err}");
    let err = store::add_version(
        &state,
        &app.id,
        AddVersionRequest {
            artifact_id: Some("preset-calliope-web".into()),
            preset: Some("preset-calliope-web".into()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("only one of artifact_id or preset"), "{err}");
    let err = store::add_version(
        &state,
        &app.id,
        AddVersionRequest {
            wasm_base64: Some("!!!not base64!!!".into()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("invalid wasm_base64"), "{err}");
}

// ---------------------------------------------------------------------------
// Manual capture
// ---------------------------------------------------------------------------

#[tokio::test]
async fn manual_capture_creates_version_and_real_deployment() {
    let (state, _dir) = seeded_state("capture-manual");
    let art = state.db.get_artifact("preset-calliope-web").unwrap().unwrap();
    let art_state = std::fs::read(&art.default_state_path).unwrap();

    let res = capture::capture_real(
        &state,
        CaptureRealRequest {
            asset_id: Some("asset_calliope_web".into()),
            artifact_id: Some("preset-calliope-web".into()),
            source: Some("fixed".into()),
            label: Some("fixed-from-artifact".into()),
            notes: Some("unit test fixed capture".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(res["captured"]["mode"], "manual");
    assert_eq!(res["captured"]["contract_key"], art.instance_id_b58.as_str());
    assert_eq!(res["captured"]["code_hash_hex"], art.code_hash_hex.as_str());
    assert_eq!(res["captured"]["state_hash"], ws::blake3_hex(&art_state));
    assert_eq!(res["captured"]["state_len"], art_state.len());
    assert_eq!(res["captured"]["label"], "fixed-from-artifact");
    assert_eq!(res["created"]["asset"], false);
    assert_eq!(res["created"]["version"], true);
    assert_eq!(res["created"]["deployment"], true);
    assert_eq!(res["verification"]["key_match"], true);
    assert_eq!(res["verification"]["mode"], "manual");
    assert_eq!(res["warnings"].as_array().unwrap().len(), 0);

    let where_id = res["version"]["id"].as_str().unwrap();
    let version = state.db.get_asset_version(where_id).unwrap().unwrap();
    assert_eq!(version.source, "fixed");
    assert_eq!(version.asset_id, "asset_calliope_web");
    assert_eq!(version.artifact_id.as_deref(), Some("preset-calliope-web"));
    assert_eq!(version.code_hash_hex, art.code_hash_hex);
    // Capture always stores state.bin under the version dir.
    assert_eq!(version.default_state_hex, None);
    assert_eq!(version.metadata["state_file"], "state.bin");
    let vdir = store::version_store_dir(&state, "asset_calliope_web", &version.id).unwrap();
    assert_eq!(std::fs::read(vdir.join("state.bin")).unwrap(), art_state);
    assert_eq!(store::version_state_bytes(&state, &version).unwrap().unwrap(), art_state);
    assert!(vdir.join("contract.wasm").is_file());

    let dep_json = &res["deployment"];
    assert_eq!(dep_json["environment"], "real");
    assert_eq!(dep_json["asset_id"], "asset_calliope_web");
    assert_eq!(dep_json["version_id"], version.id.as_str());
    assert_eq!(dep_json["contract_key"], art.instance_id_b58.as_str());
    assert_eq!(dep_json["params_hex"], art.params_hex.as_str());
    assert_eq!(dep_json["state_hash"], ws::blake3_hex(&art_state));
    assert_eq!(dep_json["state_len"], art_state.len());
    assert!(dep_json["testnet_id"].is_null());
    assert!(dep_json["node_url"].is_null());
    let dep = state
        .db
        .get_asset_deployment(dep_json["id"].as_str().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(dep.environment, "real");
    assert_eq!(state.db.find_deployment_by_contract_key(&art.instance_id_b58).unwrap().unwrap().id, dep.id);

    // Detail counts reflect the real version + deployment.
    let detail = store::asset_detail(&state, "asset_calliope_web").unwrap();
    assert_eq!(detail["counts"]["versions"], 2, "seed preset + fixed capture");
    assert_eq!(detail["counts"]["deployments"], 1);

    // Idempotent re-capture: same asset/code/params/state/source → same version + deployment.
    let again = capture::capture_real(
        &state,
        CaptureRealRequest {
            asset_id: Some("asset_calliope_web".into()),
            artifact_id: Some("preset-calliope-web".into()),
            source: Some("fixed".into()),
            label: Some("ignored".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(again["version"]["id"], version.id);
    assert_eq!(again["deployment"]["id"], dep.id);
    assert_eq!(again["created"]["version"], false);
    assert_eq!(again["created"]["deployment"], false);
    assert_eq!(state.db.list_asset_deployments("asset_calliope_web").unwrap().len(), 1);

    // Same code/params but a different captured state → a new version + deployment (history).
    let mut changed = art_state.clone();
    changed.push(0x42);
    let changed_res = capture::capture_real(
        &state,
        CaptureRealRequest {
            asset_id: Some("asset_calliope_web".into()),
            artifact_id: Some("preset-calliope-web".into()),
            state_hex: Some(hex::encode(&changed)),
            source: Some("fixed".into()),
            label: Some("fixed-changed-state".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_ne!(changed_res["version"]["id"], version.id);
    assert_eq!(changed_res["captured"]["state_hash"], ws::blake3_hex(&changed));
    assert_eq!(changed_res["created"]["version"], true);
    let changed_v = state
        .db
        .get_asset_version(changed_res["version"]["id"].as_str().unwrap())
        .unwrap()
        .unwrap();
    // State differs from the artifact default, so no artifact is referenced.
    assert_eq!(changed_v.artifact_id, None);

    // Manual capture with a supplied (valid but wrong) contract key records a mismatch.
    let board = state.db.get_artifact("preset-calliope-board-general").unwrap().unwrap();
    let mism = capture::capture_real(
        &state,
        CaptureRealRequest {
            asset_id: Some("asset_calliope_web".into()),
            artifact_id: Some("preset-calliope-web".into()),
            contract_key: Some(board.instance_id_b58.clone()),
            source: Some("uploaded".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(mism["verification"]["key_match"], false);
    assert_eq!(mism["verification"]["requested_contract_key"], board.instance_id_b58.as_str());
    assert!(!mism["warnings"].as_array().unwrap().is_empty());
    assert_eq!(mism["deployment"]["contract_key"], board.instance_id_b58.as_str());
    // Default label for uploaded is uploaded-<key[..8]>.
    assert!(mism["version"]["label"].as_str().unwrap().starts_with("uploaded-"));
    assert_eq!(
        mism["version"]["label"].as_str().unwrap(),
        format!("uploaded-{}", &board.instance_id_b58[..8])
    );
}

#[tokio::test]
async fn capture_manual_inference_and_errors() {
    let (state, _dir) = seeded_state("capture-infer");

    // No key and no WASM source → clear error.
    let err = capture::capture_real(
        &state,
        CaptureRealRequest {
            name: Some("Nothing".into()),
            kind: Some("app".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("capture needs contract_key"), "{err}");

    // No asset_id and no name → error.
    let err = capture::capture_real(
        &state,
        CaptureRealRequest {
            artifact_id: Some("preset-calliope-web".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("capture needs asset_id, or name"), "{err}");

    // Unknown asset → error.
    let err = capture::capture_real(
        &state,
        CaptureRealRequest {
            asset_id: Some("asset_missing".into()),
            artifact_id: Some("preset-calliope-web".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("unknown asset"), "{err}");

    // Kind is inferred from a matched preset artifact (calliope_web → app).
    let inferred = capture::capture_real(
        &state,
        CaptureRealRequest {
            name: Some("Inferred Web".into()),
            artifact_id: Some("preset-calliope-web".into()),
            source: Some("real_world".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(inferred["created"]["asset"], true);
    assert_eq!(inferred["asset"]["kind"], "app");
    assert_eq!(inferred["asset"]["name"], "Inferred Web");
    assert_eq!(inferred["version"]["source"], "real_world");
    assert_eq!(inferred["version"]["label"], format!("real-{}", &inferred["captured"]["contract_key"].as_str().unwrap()[..8]));
    let new_asset_id = inferred["asset"]["id"].as_str().unwrap().to_string();
    assert_eq!(state.db.get_asset(&new_asset_id).unwrap().unwrap().kind, AssetKind::App);

    // Kind required when there is nothing to infer from (random WASM, no matching artifact).
    let random_wasm = base64::engine::general_purpose::STANDARD.encode(b"\0asm\x01\0\0\0not-a-known-contract");
    let err = capture::capture_real(
        &state,
        CaptureRealRequest {
            name: Some("Unknown Contract".into()),
            wasm_base64: Some(random_wasm.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("kind is required"), "{err}");
    // …but an explicit kind works and derives the contract key from empty params.
    let explicit = capture::capture_real(
        &state,
        CaptureRealRequest {
            name: Some("Unknown Contract".into()),
            kind: Some("utility".into()),
            wasm_base64: Some(random_wasm),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(explicit["asset"]["kind"], "utility");
    assert!(explicit["captured"]["contract_key"].as_str().unwrap().len() > 20);
    assert_eq!(explicit["verification"]["key_match"], true);

    // Explicit kind that contradicts the matched contract family is rejected.
    let err = capture::capture_real(
        &state,
        CaptureRealRequest {
            name: Some("Wrong Kind web".into()),
            kind: Some("utility".into()),
            artifact_id: Some("preset-calliope-web".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("does not match"), "{err}");
    assert!(state
        .db
        .list_assets()
        .unwrap()
        .iter()
        .all(|a| a.name != "Wrong Kind web"), "no orphan asset on failure");

    // Existing asset with a contradicting kind argument is rejected.
    let err = capture::capture_real(
        &state,
        CaptureRealRequest {
            asset_id: Some("asset_calliope_web".into()),
            kind: Some("blob".into()),
            artifact_id: Some("preset-calliope-web".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("is kind 'app'"), "{err}");

    // Invalid hex and invalid contract key are rejected.
    let err = capture::capture_real(
        &state,
        CaptureRealRequest {
            asset_id: Some("asset_calliope_web".into()),
            artifact_id: Some("preset-calliope-web".into()),
            params_hex: Some("not-hex".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("invalid params_hex"), "{err}");
    let err = capture::capture_real(
        &state,
        CaptureRealRequest {
            asset_id: Some("asset_calliope_web".into()),
            artifact_id: Some("preset-calliope-web".into()),
            contract_key: Some("!!!not-base58!!!".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("invalid contract_key"), "{err}");
    let err = capture::capture_real(
        &state,
        CaptureRealRequest {
            asset_id: Some("asset_calliope_web".into()),
            artifact_id: Some("preset-calliope-web".into()),
            source: Some("preset".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("invalid capture source"), "{err}");

    // Node URL normalization.
    assert_eq!(
        capture::normalize_node_url(None),
        "ws://127.0.0.1:7509/v1/contract/command"
    );
    assert_eq!(
        capture::normalize_node_url(Some("ws://127.0.0.1:7509")),
        "ws://127.0.0.1:7509/v1/contract/command"
    );
    assert_eq!(
        capture::normalize_node_url(Some("127.0.0.1:7509/")),
        "ws://127.0.0.1:7509/v1/contract/command"
    );
    assert_eq!(
        capture::normalize_node_url(Some("http://127.0.0.1:7509/v1/contract/command")),
        "ws://127.0.0.1:7509/v1/contract/command"
    );
    assert_eq!(
        capture::normalize_node_url(Some("ws://localhost:8080/custom?x=1")),
        "ws://localhost:8080/custom?x=1"
    );
    assert_eq!(
        capture::normalize_node_url(Some("ws://127.0.0.1:7509?encodingProtocol=native")),
        "ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native"
    );
}

// ---------------------------------------------------------------------------
// Import preparation (no testnet needed)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn import_prepare_resolution_and_artifact_reuse() {
    let (state, _dir) = seeded_state("import-prep");
    let artifacts_before = state.db.list_artifacts().unwrap().len();

    // Seeded preset version: resolves the asset's only version and reuses the preset artifact.
    let prep = capture::prepare_import(
        &state,
        &ImportToTestnetRequest {
            asset_id: Some("asset_calliope_web".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(prep.asset.id, "asset_calliope_web");
    assert_eq!(prep.version.id, "aver_preset_calliope_web");
    assert_eq!(prep.artifact.id, "preset-calliope-web");
    assert!(prep.artifact_reused);
    let art = state.db.get_artifact("preset-calliope-web").unwrap().unwrap();
    assert_eq!(prep.params_hex, art.params_hex);
    let art_state = std::fs::read(&art.default_state_path).unwrap();
    assert_eq!(prep.state, art_state);
    assert_eq!(prep.state_hash, ws::blake3_hex(&art_state));
    assert_eq!(prep.state_len, art_state.len());
    assert_eq!(state.db.list_artifacts().unwrap().len(), artifacts_before, "no new artifact");

    // Captured version with state differing from the artifact default: registers a new
    // artifact for the captured snapshot, points the version at it, then reuses it.
    let cap = capture::capture_real(
        &state,
        CaptureRealRequest {
            asset_id: Some("asset_calliope_web".into()),
            artifact_id: Some("preset-calliope-web".into()),
            state_hex: Some("deadbeef".into()),
            source: Some("real_world".into()),
            label: Some("captured-state".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let cap_version_id = cap["version"]["id"].as_str().unwrap().to_string();
    assert_eq!(cap["version"]["artifact_id"], Value::Null);

    let prep2 = capture::prepare_import(
        &state,
        &ImportToTestnetRequest {
            version_id: Some(cap_version_id.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(prep2.version.id, cap_version_id);
    assert_eq!(prep2.version.artifact_id.as_deref(), Some(prep2.artifact.id.as_str()));
    assert!(!prep2.artifact_reused);
    assert_eq!(prep2.state, vec![0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(prep2.params_hex, art.params_hex);
    assert_eq!(prep2.artifact.params_hex, art.params_hex);
    assert_eq!(prep2.artifact.code_hash_hex, art.code_hash_hex);
    assert_eq!(prep2.artifact.default_state_path.is_empty(), false, "state stored as file");
    let stored_art_state = std::fs::read(&prep2.artifact.default_state_path).unwrap();
    assert_eq!(stored_art_state, vec![0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(prep2.artifact.instance_id_b58, art.instance_id_b58);
    let artifacts_after_cap = state.db.list_artifacts().unwrap().len();
    assert_eq!(artifacts_after_cap, artifacts_before + 1);
    // Version now points at the registered artifact.
    let reloaded = state.db.get_asset_version(&cap_version_id).unwrap().unwrap();
    assert_eq!(reloaded.artifact_id.as_deref(), Some(prep2.artifact.id.as_str()));

    // Second prepare reuses the artifact.
    let prep2b = capture::prepare_import(
        &state,
        &ImportToTestnetRequest {
            asset_id: Some("asset_calliope_web".into()),
            version_id: Some(cap_version_id.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(prep2b.artifact_reused);
    assert_eq!(prep2b.artifact.id, prep2.artifact.id);
    assert_eq!(state.db.list_artifacts().unwrap().len(), artifacts_after_cap);

    // Params/state overrides register a separate artifact and leave the canonical version
    // artifact pointer untouched.
    let prep3 = capture::prepare_import(
        &state,
        &ImportToTestnetRequest {
            version_id: Some(cap_version_id.clone()),
            params_hex: Some("00ff".into()),
            state_hex: Some("0102".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(!prep3.artifact_reused);
    assert_ne!(prep3.artifact.id, prep2.artifact.id);
    assert_eq!(prep3.params_hex, "00ff");
    assert_eq!(prep3.artifact.params_hex, "00ff");
    assert_eq!(prep3.state, vec![0x01, 0x02]);
    assert_eq!(
        state.db.get_asset_version(&cap_version_id).unwrap().unwrap().artifact_id.as_deref(),
        Some(prep2.artifact.id.as_str()),
        "override import does not repoint the canonical artifact"
    );
    assert_eq!(state.db.list_artifacts().unwrap().len(), artifacts_after_cap + 1);
    // The override artifact derives a different instance id from the different params.
    assert_ne!(prep3.artifact.instance_id_b58, art.instance_id_b58);

    // Ambiguous asset (two versions) without version_id/deployment_id is an error.
    let err = capture::prepare_import(
        &state,
        &ImportToTestnetRequest {
            asset_id: Some("asset_calliope_board".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("has 2 versions"), "{err}");
    // Unknown ids.
    let err = capture::resolve_import_target(
        &state,
        &ImportToTestnetRequest {
            version_id: Some("aver_missing".into()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("unknown asset version"), "{err}");
    let err = capture::resolve_import_target(&state, &ImportToTestnetRequest::default()).unwrap_err();
    assert!(err.to_string().contains("needs one of asset_id, version_id or deployment_id"), "{err}");
    let err = capture::prepare_import(
        &state,
        &ImportToTestnetRequest {
            asset_id: Some("asset_calliope_board".into()),
            version_id: Some("aver_preset_calliope_thread_rooms".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("belongs to asset"), "{err}");
    // Explicit version on an ambiguous asset works.
    let prep_board = capture::prepare_import(
        &state,
        &ImportToTestnetRequest {
            asset_id: Some("asset_calliope_board".into()),
            version_id: Some("aver_preset_calliope_board_lab".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(prep_board.version.id, "aver_preset_calliope_board_lab");
    assert_eq!(prep_board.artifact.id, "preset-calliope-board-lab");
    assert!(prep_board.artifact_reused);

    // A version added from a preset with a state override keeps its artifact_id, but a
    // repeated import must reuse the artifact registered for the overridden snapshot rather
    // than register a new one every time.
    let ov_asset = store::create_asset(
        &state,
        CreateAssetRequest {
            name: "Preset State Override".into(),
            kind: Some("utility".into()),
            ..Default::default()
        },
    )
    .unwrap();
    let ov_version = store::add_version(
        &state,
        &ov_asset.id,
        AddVersionRequest {
            preset: Some("preset-calliope-board-lab".into()),
            state_hex: Some("01020304".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ov_version.artifact_id.as_deref(), Some("preset-calliope-board-lab"));
    let ov_prep1 = capture::prepare_import(
        &state,
        &ImportToTestnetRequest {
            version_id: Some(ov_version.id.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(!ov_prep1.artifact_reused);
    assert_ne!(ov_prep1.artifact.id, "preset-calliope-board-lab");
    assert_eq!(ov_prep1.state, vec![1, 2, 3, 4]);
    let count_after_ov1 = state.db.list_artifacts().unwrap().len();
    let ov_prep2 = capture::prepare_import(
        &state,
        &ImportToTestnetRequest {
            version_id: Some(ov_version.id.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(ov_prep2.artifact_reused, "second import reuses the override artifact");
    assert_eq!(ov_prep2.artifact.id, ov_prep1.artifact.id);
    assert_eq!(state.db.list_artifacts().unwrap().len(), count_after_ov1);
    assert_eq!(
        state.db.get_asset_version(&ov_version.id).unwrap().unwrap().artifact_id.as_deref(),
        Some("preset-calliope-board-lab"),
        "the version keeps pointing at the preset artifact"
    );

    // No testnet side effects: errors about missing/not-live testnets come before any PUT.
    let err = capture::import_to_testnet(
        &state,
        ImportToTestnetRequest {
            asset_id: Some("asset_calliope_web".into()),
            version_id: Some("aver_preset_calliope_web".into()),
            create_testnet: Some(false),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("no running lab testnet"), "{err}");
    assert!(state.db.list_testnets().unwrap().is_empty());

    let err = capture::import_to_testnet(
        &state,
        ImportToTestnetRequest {
            asset_id: Some("asset_calliope_web".into()),
            version_id: Some("aver_preset_calliope_web".into()),
            testnet_id: Some("tn_missing".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("unknown testnet"), "{err}");

    // A recorded-but-not-live testnet is rejected.
    state
        .db
        .save_testnet(&Testnet {
            id: "tn_dead".into(),
            name: "dead".into(),
            status: TestnetStatus::Stopped,
            created_at: now_iso(),
            ..Default::default()
        })
        .unwrap();
    let err = capture::import_to_testnet(
        &state,
        ImportToTestnetRequest {
            version_id: Some("aver_preset_calliope_web".into()),
            testnet_id: Some("tn_dead".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("not live"), "{err}");

    // Fresh-testnet size limits are enforced before any process starts.
    let err = capture::import_to_testnet(
        &state,
        ImportToTestnetRequest {
            version_id: Some("aver_preset_calliope_web".into()),
            gateways: Some(2),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("at most 1 gateway"), "{err}");
    let err = capture::import_to_testnet(
        &state,
        ImportToTestnetRequest {
            version_id: Some("aver_preset_calliope_web".into()),
            peers: Some(3),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("at most 2 peers"), "{err}");
    // Testnet slot cap (3 running/starting) is enforced before spawning.
    for i in 0..3 {
        state
            .db
            .save_testnet(&Testnet {
                id: format!("tn_busy_{i}"),
                name: format!("busy-{i}"),
                status: TestnetStatus::Running,
                created_at: now_iso(),
                ..Default::default()
            })
            .unwrap();
    }
    let err = capture::import_to_testnet(
        &state,
        ImportToTestnetRequest {
            version_id: Some("aver_preset_calliope_web".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("limit reached"), "{err}");
}

#[tokio::test]
async fn fixed_uploaded_version_inherits_contract_kind_for_import() {
    // A fixed/uploaded version of a preset asset keeps the concrete contract kind of the
    // asset's other versions (calliope_thread / calliope_board / radica_*), so the oracle
    // vectors' instance-kind checks pass when the version is imported for a retest.
    let (state, dir) = seeded_state("kind-inherit");
    let thread_asset = state.db.get_asset("asset_calliope_thread").unwrap().unwrap();
    let preset = state
        .db
        .list_asset_versions(&thread_asset.id)
        .unwrap()
        .into_iter()
        .find(|v| v.artifact_id.as_deref() == Some("preset-calliope-thread-rooms"))
        .expect("preset rooms version");
    let mut wasm = store::version_wasm_bytes(&state, &preset).unwrap();
    // Distinct bytes (a custom trailer) so the fixed version is a new code hash rather than
    // a dedupe hit against the preset version.
    wasm.extend_from_slice(b"\0fixed-version-test");
    let state_bytes = store::version_state_bytes(&state, &preset)
        .unwrap()
        .unwrap_or_default();
    assert!(!state_bytes.is_empty(), "preset thread state fixture should exist");
    let added = store::add_version(
        &state,
        &thread_asset.id,
        AddVersionRequest {
            label: Some("fixed (kind inheritance test)".into()),
            source: Some("fixed".into()),
            wasm_base64: Some(base64::engine::general_purpose::STANDARD.encode(&wasm)),
            params_hex: preset.params_hex.clone(),
            state_hex: Some(hex::encode(&state_bytes)),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(added.source, "fixed");
    assert!(added.artifact_id.is_none(), "raw upload has no artifact until import");
    let prep = capture::prepare_import(
        &state,
        &ImportToTestnetRequest {
            asset_id: Some(thread_asset.id.clone()),
            version_id: Some(added.id.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        prep.artifact.kind, "calliope_thread",
        "fixed version should keep the calliope_thread contract kind, not the generic asset kind"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn import_target_deployment_params_and_state_fallbacks() {
    let (state, _dir) = seeded_state("import-fallback");

    // --- deployment_id resolution + params fallback from the deployment ---------------
    let asset = store::create_asset(
        &state,
        CreateAssetRequest {
            name: "Fallback Asset".into(),
            kind: Some("utility".into()),
            ..Default::default()
        },
    )
    .unwrap();
    let v = store::add_version(
        &state,
        &asset.id,
        AddVersionRequest {
            preset: Some("preset-calliope-board-lab".into()),
            ..Default::default()
        },
    )
    .unwrap();
    // Simulate a legacy version without params/state so the deployment supplies params and
    // the artifact supplies the default state.
    let mut stripped = state.db.get_asset_version(&v.id).unwrap().unwrap();
    stripped.params_hex = None;
    stripped.default_state_hex = None;
    stripped.metadata = json!({"wasm_file": "contract.wasm"});
    state.db.save_asset_version(&stripped).unwrap();
    let dep = AssetDeployment {
        id: "adep_fallback".into(),
        asset_id: asset.id.clone(),
        version_id: Some(v.id.clone()),
        environment: "real".into(),
        testnet_id: None,
        instance_id: None,
        contract_key: Some("some-key".into()),
        params_hex: Some("aabbcc".into()),
        state_hash: None,
        state_len: None,
        node_url: None,
        notes: String::new(),
        created_at: now_iso(),
    };
    state.db.save_asset_deployment(&dep).unwrap();

    let target = capture::resolve_import_target(
        &state,
        &ImportToTestnetRequest {
            deployment_id: Some("adep_fallback".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(target.asset.id, asset.id);
    assert_eq!(target.version.id, v.id);
    assert!(target.explicit_deployment);
    assert_eq!(target.deployment.as_ref().unwrap().id, "adep_fallback");

    let prep = capture::prepare_import(
        &state,
        &ImportToTestnetRequest {
            deployment_id: Some("adep_fallback".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(prep.params_hex, "aabbcc", "params fall back to the deployment");
    let board_lab_state = artifact_default_state(&state, "preset-calliope-board-lab");
    assert_eq!(prep.state, board_lab_state, "state falls back to the artifact default state");
    assert_eq!(prep.version.id, v.id);

    // --- version with no state: artifact default state is used -----------------------
    let thread_asset = store::create_asset(
        &state,
        CreateAssetRequest {
            name: "Thread State Fallback".into(),
            kind: Some("utility".into()),
            ..Default::default()
        },
    )
    .unwrap();
    let tv = store::add_version(
        &state,
        &thread_asset.id,
        AddVersionRequest {
            preset: Some("preset-calliope-thread-rooms".into()),
            ..Default::default()
        },
    )
    .unwrap();
    let mut tv_stripped = state.db.get_asset_version(&tv.id).unwrap().unwrap();
    tv_stripped.default_state_hex = None;
    tv_stripped.metadata = json!({"wasm_file": "contract.wasm"});
    state.db.save_asset_version(&tv_stripped).unwrap();
    let art = state.db.get_artifact("preset-calliope-thread-rooms").unwrap().unwrap();
    let art_state = std::fs::read(&art.default_state_path).unwrap_or_else(|_| {
        hex::decode(&art.default_state_hex).unwrap()
    });
    let prep_state = capture::prepare_import(
        &state,
        &ImportToTestnetRequest {
            version_id: Some(tv.id.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(prep_state.params_hex, art.params_hex);
    assert_eq!(prep_state.state, art_state, "state falls back to the artifact default");
    assert!(prep_state.artifact_reused, "artifact matches params/state and is reused");
    assert_eq!(prep_state.artifact.id, "preset-calliope-thread-rooms");

    // --- params/state overrides take precedence -------------------------------------
    let prep_override = capture::prepare_import(
        &state,
        &ImportToTestnetRequest {
            version_id: Some(tv.id.clone()),
            params_hex: Some("0x0102".into()),
            state_hex: Some("ff".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(prep_override.params_hex, "0102", "0x prefix accepted, normalized");
    assert_eq!(prep_override.state, vec![0xff]);

    // --- deployment mismatch errors --------------------------------------------------
    let err = capture::resolve_import_target(
        &state,
        &ImportToTestnetRequest {
            version_id: Some(tv.id.clone()),
            deployment_id: Some("adep_fallback".into()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("belongs to asset"), "{err}");
    let err = capture::resolve_import_target(
        &state,
        &ImportToTestnetRequest {
            deployment_id: Some("adep_missing".into()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("unknown asset deployment"), "{err}");
}

// ---------------------------------------------------------------------------
// Finding links
// ---------------------------------------------------------------------------

#[test]
fn finding_links_sync_autolink_and_repair() {
    let (state, _dir) = seeded_state("links");
    let asset_id = "asset_calliope_web";
    let version_id = "aver_preset_calliope_web";
    let dep = make_lab_deployment(&state, "adep_test", asset_id, Some(version_id), "inst_test");
    let f1 = make_finding(&state, "find_1", "Finding One", Some("run_a"));
    assert!(f1.asset_ids.is_empty());

    // Attach with deployment only: version defaults to the deployment's version.
    let l1 = store::attach_finding(&state, "find_1", asset_id, None, Some("adep_test"), None).unwrap();
    assert_eq!(l1.asset_id, asset_id);
    assert_eq!(l1.version_id.as_deref(), Some(version_id));
    assert_eq!(l1.deployment_id.as_deref(), Some("adep_test"));
    assert_eq!(l1.role, "affected");
    let f1 = state.db.get_finding("find_1").unwrap().unwrap();
    assert_eq!(f1.asset_ids, vec![asset_id.to_string()]);
    assert_eq!(state.db.list_finding_assets("find_1").unwrap().len(), 1);
    let _ = dep;

    // Idempotent duplicate.
    let l1b = store::attach_finding(&state, "find_1", asset_id, Some(version_id), Some("adep_test"), Some("affected")).unwrap();
    assert_eq!(l1b.id, l1.id);
    assert_eq!(state.db.list_finding_assets("find_1").unwrap().len(), 1);

    // Different role → a second link row; asset_ids deduplicated.
    let l2 = store::attach_finding(&state, "find_1", asset_id, None, None, Some("fixed")).unwrap();
    assert_ne!(l2.id, l1.id);
    assert_eq!(l2.role, "fixed");
    assert!(l2.version_id.is_none());
    let f1 = state.db.get_finding("find_1").unwrap().unwrap();
    assert_eq!(f1.asset_ids, vec![asset_id.to_string()]);
    assert_eq!(state.db.list_finding_assets("find_1").unwrap().len(), 2);

    // Detail / findings views include both links with roles.
    let detail = store::asset_detail(&state, asset_id).unwrap();
    assert_eq!(detail["counts"]["findings"], 1);
    assert_eq!(detail["counts"]["finding_links"], 2);
    assert_eq!(detail["findings"].as_array().unwrap().len(), 2);
    assert!(detail["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["finding_id"] == "find_1" && f["role"] == "fixed" && f["title"] == "Finding One"));
    let list = store::asset_findings_view(&state, asset_id).unwrap();
    assert_eq!(list.len(), 2);
    let fv = store::list_assets_view(&state, None, None, None).unwrap();
    let web = fv["assets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == asset_id)
        .unwrap();
    assert_eq!(web["counts"]["findings"], 1);
    assert_eq!(web["counts"]["finding_links"], 2);

    // Validation errors.
    let err = store::attach_finding(&state, "find_missing", asset_id, None, None, None).unwrap_err();
    assert!(err.to_string().contains("unknown finding"), "{err}");
    let err = store::attach_finding(&state, "find_1", "asset_missing", None, None, None).unwrap_err();
    assert!(err.to_string().contains("unknown asset"), "{err}");
    let err = store::attach_finding(&state, "find_1", asset_id, Some("aver_missing"), None, None).unwrap_err();
    assert!(err.to_string().contains("unknown asset version"), "{err}");
    let err = store::attach_finding(&state, "find_1", asset_id, Some("aver_preset_calliope_thread_rooms"), None, None).unwrap_err();
    assert!(err.to_string().contains("belongs to asset"), "{err}");
    let err = store::attach_finding(&state, "find_1", asset_id, None, Some("adep_missing"), None).unwrap_err();
    assert!(err.to_string().contains("unknown asset deployment"), "{err}");
    let err = store::attach_finding(&state, "find_1", asset_id, None, None, Some("bogus")).unwrap_err();
    assert!(err.to_string().contains("invalid finding role"), "{err}");
    // A deployment of a different asset is rejected.
    let other_dep = make_lab_deployment(&state, "adep_other", "asset_freepic_blob", Some("aver_preset_freepic_blob"), "inst_other");
    let err = store::attach_finding(&state, "find_1", asset_id, None, Some(&other_dep.id), None).unwrap_err();
    assert!(err.to_string().contains("belongs to asset"), "{err}");

    // Detach removes all links for asset+finding and syncs asset_ids.
    let removed = store::detach_finding(&state, asset_id, "find_1").unwrap();
    assert_eq!(removed, 2);
    let f1 = state.db.get_finding("find_1").unwrap().unwrap();
    assert!(f1.asset_ids.is_empty());
    assert!(state.db.list_finding_assets("find_1").unwrap().is_empty());
    assert_eq!(store::detach_finding(&state, asset_id, "find_1").unwrap(), 0);

    // Auto-link by lab deployment instance id.
    let f2 = make_finding(&state, "find_2", "Finding Two", Some("run_b"));
    let _ = f2;
    let auto = store::attach_asset_to_finding_by_instance(&state, "find_2", "inst_test").unwrap();
    let auto = auto.expect("deployment instance should auto-link");
    assert_eq!(auto.asset_id, asset_id);
    assert_eq!(auto.version_id.as_deref(), Some(version_id));
    assert_eq!(auto.deployment_id.as_deref(), Some("adep_test"));
    assert_eq!(auto.role, "affected");
    let f2 = state.db.get_finding("find_2").unwrap().unwrap();
    assert_eq!(f2.asset_ids, vec![asset_id.to_string()]);
    // Repeating the auto-link is idempotent.
    let auto2 = store::attach_asset_to_finding_by_instance(&state, "find_2", "inst_test").unwrap().unwrap();
    assert_eq!(auto2.id, auto.id);
    assert_eq!(state.db.list_finding_assets("find_2").unwrap().len(), 1);
    // Unknown instance → no link; unknown finding → no link.
    assert!(store::attach_asset_to_finding_by_instance(&state, "find_2", "inst_unknown").unwrap().is_none());
    assert!(store::attach_asset_to_finding_by_instance(&state, "find_missing", "inst_test").unwrap().is_none());
    assert!(store::attach_asset_to_finding_by_instance(&state, "find_2", "  ").unwrap().is_none());

    // Fallback: an instance imported from a preset artifact (via testnet_import) matches the
    // asset version with that artifact_id.
    state
        .db
        .save_instance(&ContractInstance {
            id: "inst_vec".into(),
            artifact_id: "preset-calliope-board-lab".into(),
            testnet_id: "tn_test".into(),
            name: "lab board".into(),
            kind: "calliope_board".into(),
            instance_id_b58: "some-instance".into(),
            code_hash_hex: "00".into(),
            params_hex: "00".into(),
            created_at: now_iso(),
            ..Default::default()
        })
        .unwrap();
    let f3 = make_finding(&state, "find_3", "Finding Three", Some("run_c"));
    let _ = f3;
    let auto3 = store::attach_asset_to_finding_by_instance(&state, "find_3", "inst_vec")
        .unwrap()
        .expect("artifact-matched instance should auto-link");
    assert_eq!(auto3.asset_id, "asset_calliope_board");
    assert_eq!(auto3.version_id.as_deref(), Some("aver_preset_calliope_board_lab"));
    assert!(auto3.deployment_id.is_none());
    assert_eq!(auto3.role, "affected");
    let f3 = state.db.get_finding("find_3").unwrap().unwrap();
    assert_eq!(f3.asset_ids, vec!["asset_calliope_board".to_string()]);

    // Repair: sync_all_finding_asset_ids rebuilds from link rows.
    let mut f4 = make_finding(&state, "find_4", "Finding Four", Some("run_d"));
    f4.asset_ids = vec!["asset_ghost".into()];
    state.db.save_finding(&f4).unwrap();
    let changed = store::sync_all_finding_asset_ids(&state).unwrap();
    assert!(changed >= 1);
    let f4 = state.db.get_finding("find_4").unwrap().unwrap();
    assert!(f4.asset_ids.is_empty());
    // A finding with links but stale asset_ids is repaired to match the links.
    let mut f2 = state.db.get_finding("find_2").unwrap().unwrap();
    f2.asset_ids = vec!["stale".into()];
    state.db.save_finding(&f2).unwrap();
    assert_eq!(store::sync_all_finding_asset_ids(&state).unwrap(), 1);
    assert_eq!(
        state.db.get_finding("find_2").unwrap().unwrap().asset_ids,
        vec![asset_id.to_string()]
    );
}

// ---------------------------------------------------------------------------
// Delete guards
// ---------------------------------------------------------------------------

#[test]
fn delete_guards_and_force_semantics() {
    let (state, _dir) = seeded_state("delete");

    // Seeded asset with relations only: force=false refuses, force=true cascades relations
    // and versions and removes the store dir.
    let web_dir = store::asset_store_dir(&state, "asset_calliope_web").unwrap();
    assert!(web_dir.is_dir());
    let err = store::delete_asset(&state, "asset_calliope_web", false).unwrap_err();
    assert!(err.to_string().contains("still in use"), "{err}");
    assert!(err.to_string().contains("relation(s)"), "{err}");
    let out = store::delete_asset(&state, "asset_calliope_web", true).unwrap();
    assert_eq!(out["ok"], true);
    assert_eq!(out["relations_deleted"], 2);
    assert_eq!(out["versions_deleted"], 1);
    assert!(state.db.get_asset("asset_calliope_web").unwrap().is_none());
    assert!(state.db.list_asset_versions("asset_calliope_web").unwrap().is_empty());
    assert!(state.db.list_asset_relations(Some("asset_calliope_web")).unwrap().is_empty());
    assert!(!web_dir.exists(), "asset store dir removed");
    // Other assets and relations are untouched (only relations touching the deleted asset).
    assert_eq!(state.db.list_assets().unwrap().len(), 6);
    assert_eq!(state.db.list_asset_relations(None).unwrap().len(), 5);

    // Asset with relation + finding link (no deployments/retests): force cascades both and
    // syncs the finding.
    let a = store::create_asset(
        &state,
        CreateAssetRequest {
            name: "Cascade Asset".into(),
            kind: Some("utility".into()),
            ..Default::default()
        },
    )
    .unwrap();
    store::add_version(
        &state,
        &a.id,
        AddVersionRequest {
            preset: Some("preset-calliope-board-lab".into()),
            ..Default::default()
        },
    )
    .unwrap();
    let rel = store::add_relation(
        &state,
        &a.id,
        LinkRequest {
            to_asset_id: "asset_calliope_board".into(),
            relation: "part_of".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let _ = make_finding(&state, "find_del", "Delete Guard Finding", Some("run_del"));
    let link = store::attach_finding(&state, "find_del", &a.id, None, None, None).unwrap();
    let f_before = state.db.get_finding("find_del").unwrap().unwrap();
    assert_eq!(f_before.asset_ids, vec![a.id.clone()]);

    let err = store::delete_asset(&state, &a.id, false).unwrap_err();
    assert!(err.to_string().contains("relation(s)"), "{err}");
    assert!(err.to_string().contains("finding link(s)"), "{err}");
    let out = store::delete_asset(&state, &a.id, true).unwrap();
    assert_eq!(out["relations_deleted"], 1);
    assert_eq!(out["finding_links_deleted"], 1);
    assert!(state.db.get_asset_relation(&rel.id).unwrap().is_none());
    assert!(state.db.get_finding_asset(&link.id).unwrap().is_none());
    let f_after = state.db.get_finding("find_del").unwrap().unwrap();
    assert!(f_after.asset_ids.is_empty(), "finding.asset_ids synced after cascade");
    assert!(state.db.get_asset(&a.id).unwrap().is_none());
    assert_eq!(state.db.list_asset_versions(&a.id).unwrap().len(), 0);

    // Asset with a deployment: even force refuses and lists the deployment blocker, leaving
    // relations/finding links intact.
    let b = store::create_asset(
        &state,
        CreateAssetRequest {
            name: "Deployed Asset".into(),
            kind: Some("blob".into()),
            ..Default::default()
        },
    )
    .unwrap();
    let bv = store::add_version(
        &state,
        &b.id,
        AddVersionRequest {
            preset: Some("preset-freepic-blob".into()),
            ..Default::default()
        },
    )
    .unwrap();
    make_lab_deployment(&state, "adep_block", &b.id, Some(&bv.id), "inst_block");
    let brel = store::add_relation(
        &state,
        &b.id,
        LinkRequest {
            to_asset_id: "asset_radica_media".into(),
            relation: "related".into(),
            ..Default::default()
        },
    )
    .unwrap();
    make_finding(&state, "find_block", "Deployment Blocker", Some("run_b"));
    store::attach_finding(&state, "find_block", &b.id, None, None, None).unwrap();
    let err = store::delete_asset(&state, &b.id, false).unwrap_err();
    assert!(err.to_string().contains("deployment(s)"), "{err}");
    assert!(err.to_string().contains("still in use"), "{err}");
    let err = store::delete_asset(&state, &b.id, true).unwrap_err();
    assert!(err.to_string().contains("cannot be deleted even with force"), "{err}");
    assert!(err.to_string().contains("deployment(s)"), "{err}");
    assert!(state.db.get_asset(&b.id).unwrap().is_some());
    assert!(state.db.get_asset_relation(&brel.id).unwrap().is_some(), "no partial cascade on refused force");
    assert_eq!(state.db.list_asset_finding_links(&b.id).unwrap().len(), 1);

    // Asset with a retest: even force refuses.
    let c = store::create_asset(
        &state,
        CreateAssetRequest {
            name: "Retested Asset".into(),
            kind: Some("app".into()),
            ..Default::default()
        },
    )
    .unwrap();
    state
        .db
        .save_retest(&Retest {
            id: "retest_1".into(),
            finding_id: "find_block".into(),
            mode: RetestMode::Fix,
            status: RetestStatus::Completed,
            asset_id: Some(c.id.clone()),
            created_at: now_iso(),
            ..Default::default()
        })
        .unwrap();
    let err = store::delete_asset(&state, &c.id, false).unwrap_err();
    assert!(err.to_string().contains("retest(s)"), "{err}");
    let err = store::delete_asset(&state, &c.id, true).unwrap_err();
    assert!(err.to_string().contains("cannot be deleted even with force"), "{err}");
    assert!(err.to_string().contains("retest(s)"), "{err}");
    assert!(state.db.get_asset(&c.id).unwrap().is_some());

    // Unknown asset → error.
    let err = store::delete_asset(&state, "asset_missing", true).unwrap_err();
    assert!(err.to_string().contains("unknown asset"), "{err}");
}

// ---------------------------------------------------------------------------
// Scope helpers
// ---------------------------------------------------------------------------

#[test]
fn scoped_assets_and_validation() {
    let (state, _dir) = seeded_state("scope");
    let ids = vec![
        "asset_calliope_web".to_string(),
        "asset_calliope_web".to_string(),
        "asset_missing".to_string(),
        "asset_radica_log".to_string(),
    ];
    let scoped = store::scoped_assets(&state, &ids);
    assert_eq!(scoped.len(), 2, "dupes and unknown ids handled");
    assert_eq!(scoped[0]["id"], "asset_calliope_web");
    assert_eq!(scoped[0]["kind"], "app");
    let versions = scoped[0]["versions"].as_array().unwrap();
    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0]["source"], "preset");
    assert!(versions[0].get("default_state_hex").is_none(), "prompt view stays compact");
    assert_eq!(versions[0]["has_default_state"], true);
    assert_eq!(scoped[1]["id"], "asset_radica_log");
    assert_eq!(scoped[1]["versions"].as_array().unwrap().len(), 3);
    assert_eq!(scoped[1]["deployments"].as_array().unwrap().len(), 0);
    assert!(scoped[1]["relations"].as_array().unwrap().len() >= 1);
    assert!(store::scoped_assets(&state, &[]).is_empty());
    assert!(store::scoped_assets(&state, &["asset_nope".to_string()]).is_empty());

    let valid = store::validate_asset_ids(&state, &ids[..2]).unwrap();
    assert_eq!(valid.len(), 1);
    assert_eq!(valid[0].id, "asset_calliope_web");
    let err = store::validate_asset_ids(&state, &ids).unwrap_err();
    assert!(err.to_string().contains("unknown asset 'asset_missing'"), "{err}");
    let err = store::validate_asset_ids(&state, &["".to_string()]).unwrap_err();
    assert!(err.to_string().contains("empty ids"), "{err}");
    let err = store::validate_asset_ids(&state, &vec!["x".to_string(); 101]).unwrap_err();
    assert!(err.to_string().contains("too many asset ids"), "{err}");

    // Filters used by run/intent scope prompt.
    let list = store::list_assets_view(&state, Some("utility"), None, None).unwrap();
    assert_eq!(list["count"], 4, "board, thread, feed, log");
}

// ---------------------------------------------------------------------------
// MCP tools
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mcp_tools_contract_and_ownership() {
    let (state, dir) = seeded_state("tools");
    let dir_str = dir.display().to_string();

    // Names + schemas.
    let names: Vec<&str> = tools::tool_names().to_vec();
    assert_eq!(
        names,
        vec![
            "asset_list",
            "asset_get",
            "asset_register",
            "asset_update",
            "asset_version_add",
            "asset_link",
            "asset_unlink",
            "asset_capture_real",
            "asset_import",
            "asset_link_finding",
        ]
    );
    let specs = tools::tool_specs();
    assert_eq!(specs.len(), names.len());
    for (i, (name, desc, schema)) in specs.iter().enumerate() {
        assert_eq!(name, names[i]);
        assert!(!desc.is_empty(), "empty description for {name}");
        assert_eq!(schema["type"], "object", "{name}");
        assert!(schema["properties"].is_object(), "{name}");
        assert!(
            schema["properties"].get("_display").is_none(),
            "{name} schema must not define _display (registry injects it)"
        );
    }

    let call = |name: &'static str, args: Value| {
        let state = state.clone();
        async move { tools::dispatch(&state, "", "", name, &args).await }
    };

    // asset_list + filters.
    let list = call("asset_list", json!({"kind": "blob"})).await.unwrap();
    assert_eq!(list["count"], 2);
    let list = call("asset_list", json!({"q": "calliope"})).await.unwrap();
    assert_eq!(list["count"], 4);
    let list = call("asset_list", json!({"tag": "radica"})).await.unwrap();
    assert_eq!(list["count"], 3);
    let list = call("asset_list", json!({"_display": "List all assets", "_reason": "context"})).await.unwrap();
    assert_eq!(list["count"], 7);

    // asset_register / errors.
    let reg = call(
        "asset_register",
        json!({"name": "Tool App", "kind": "app", "description": "tool test", "tags": ["alpha", "alpha"]}),
    )
    .await
    .unwrap();
    let new_id = reg["asset"]["id"].as_str().unwrap().to_string();
    assert_eq!(reg["asset"]["kind"], "app");
    assert_eq!(reg["asset"]["tags"], json!(["alpha"]));
    let err = call("asset_register", json!({"name": "No Kind"})).await.unwrap_err();
    assert!(err.contains("kind"), "{err}");
    let err = call("asset_register", json!({"name": "Bad Kind", "kind": "widget"})).await.unwrap_err();
    assert!(err.contains("invalid asset kind"), "{err}");

    // asset_get / asset_update.
    let got = call("asset_get", json!({"asset_id": new_id})).await.unwrap();
    assert_eq!(got["asset"]["name"], "Tool App");
    assert!(got["versions"].as_array().unwrap().is_empty());
    let upd = call(
        "asset_update",
        json!({"asset_id": new_id, "name": "Tool App v2", "description": "updated"}),
    )
    .await
    .unwrap();
    assert_eq!(upd["asset"]["name"], "Tool App v2");
    let err = call("asset_update", json!({"asset_id": new_id})).await.unwrap_err();
    assert!(err.contains("at least one"), "{err}");

    // asset_version_add from preset.
    let ver = call(
        "asset_version_add",
        json!({"asset_id": new_id, "preset": "preset-calliope-web", "label": "tool-v1"}),
    )
    .await
    .unwrap();
    let vid = ver["version"]["id"].as_str().unwrap().to_string();
    assert_eq!(ver["version"]["source"], "preset");
    assert_eq!(ver["version"]["label"], "tool-v1");
    assert_eq!(ver["version"]["artifact_id"], "preset-calliope-web");
    let err = call("asset_version_add", json!({"asset_id": new_id})).await.unwrap_err();
    assert!(err.contains("is required to add a version"), "{err}");
    let err = call("asset_version_add", json!({"asset_id": "asset_missing", "preset": "preset-calliope-web"})).await.unwrap_err();
    assert!(err.contains("unknown asset"), "{err}");

    // asset_link / asset_unlink.
    let link = call(
        "asset_link",
        json!({"from_asset_id": new_id, "to_asset_id": "asset_calliope_board", "relation": "uses", "note": "tool link"}),
    )
    .await
    .unwrap();
    let rel_id = link["relation"]["id"].as_str().unwrap().to_string();
    assert_eq!(link["relation"]["relation"], "uses");
    let unlink = call("asset_unlink", json!({"relation_id": rel_id})).await.unwrap();
    assert_eq!(unlink["ok"], true);
    let err = call("asset_unlink", json!({"relation_id": rel_id})).await.unwrap_err();
    assert!(err.contains("unknown asset relation"), "{err}");

    // asset_capture_real: manual upload + fetch-without-key error.
    let cap = call(
        "asset_capture_real",
        json!({"asset_id": "asset_calliope_web", "artifact_id": "preset-calliope-web", "source": "fixed", "label": "tool-fixed"}),
    )
    .await
    .unwrap();
    assert_eq!(cap["captured"]["mode"], "manual");
    assert_eq!(cap["created"]["version"], true);
    assert_eq!(cap["deployment"]["environment"], "real");
    let cap_version_id = cap["version"]["id"].as_str().unwrap().to_string();
    let err = call("asset_capture_real", json!({"name": "No Source", "kind": "app"})).await.unwrap_err();
    assert!(err.contains("capture needs contract_key"), "{err}");
    let err = call("asset_capture_real", json!({"asset_id": "asset_calliope_web", "kind": "blob", "artifact_id": "preset-calliope-web"})).await.unwrap_err();
    assert!(err.contains("is kind 'app'"), "{err}");

    // asset_import: target resolution + testnet errors (no testnet is spawned).
    let err = call("asset_import", json!({"asset_id": "asset_freepic_blob", "create_testnet": false})).await.unwrap_err();
    assert!(err.contains("no running lab testnet"), "{err}");
    let err = call("asset_import", json!({"version_id": "aver_missing"})).await.unwrap_err();
    assert!(err.contains("unknown asset version"), "{err}");
    let err = call("asset_import", json!({"asset_id": "asset_calliope_board"})).await.unwrap_err();
    assert!(err.contains("has 2 versions"), "{err}");
    let err = call("asset_import", json!({"version_id": vid, "gateways": 2})).await.unwrap_err();
    // asset "Tool App v2" has 1 version (the tool-v1 one) and kind app → artifact reuse/register
    // happens before the fresh-testnet limit check; the limit error is returned.
    assert!(err.contains("at most 1 gateway"), "{err}");

    // asset_link_finding: run ownership + sync.
    let _ = make_finding(&state, "find_tool", "Tool Finding", Some("run_a"));
    let err = tools::dispatch(&state, "run_b", "agent-1", "asset_link_finding", &json!({"finding_id": "find_tool", "asset_id": new_id}))
        .await
        .unwrap_err();
    assert!(err.contains("does not belong to this run"), "{err}");
    let err = tools::dispatch(&state, "", "", "asset_link_finding", &json!({"finding_id": "find_missing", "asset_id": new_id}))
        .await
        .unwrap_err();
    assert!(err.contains("unknown finding"), "{err}");
    let linked = tools::dispatch(
        &state,
        "run_a",
        "agent-1",
        "asset_link_finding",
        &json!({"finding_id": "find_tool", "asset_id": new_id, "version_id": vid, "role": "fixed"}),
    )
    .await
    .unwrap();
    assert_eq!(linked["role"], "fixed");
    assert_eq!(linked["link"]["version_id"], vid);
    assert_eq!(linked["finding_asset_ids"], json!([new_id]));
    let f = state.db.get_finding("find_tool").unwrap().unwrap();
    assert_eq!(f.asset_ids, vec![new_id.clone()]);
    // Operator/no-run caller (empty run id) is allowed on any finding.
    let linked2 = tools::dispatch(&state, "", "", "asset_link_finding", &json!({"finding_id": "find_tool", "asset_id": "asset_calliope_web", "role": "related"}))
        .await
        .unwrap();
    assert_eq!(linked2["role"], "related");

    // Unknown tool.
    let err = tools::dispatch(&state, "", "", "asset_delete", &json!({})).await.unwrap_err();
    assert!(err.contains("unknown asset tool"), "{err}");
    let err = tools::dispatch(&state, "", "", "asset_list", &json!([])).await.unwrap_err();
    assert!(err.contains("JSON object"), "{err}");

    // No host data-dir paths leak in tool results or errors.
    let big = call("asset_get", json!({"asset_id": "asset_calliope_web"})).await.unwrap();
    let text = serde_json::to_string(&big).unwrap();
    assert!(!text.contains(&dir_str), "asset_get leaked data dir: {text}");
    assert!(!text.contains("/tmp/lp-assets-"), "asset_get leaked temp path: {text}");
    assert!(text.contains("\"state_file\":\"state.bin\""));
    let text = serde_json::to_string(&list).unwrap();
    assert!(!text.contains(&dir_str));
    let text = serde_json::to_string(&cap).unwrap();
    assert!(!text.contains(&dir_str));
    let text = serde_json::to_string(&ver).unwrap();
    assert!(!text.contains(&dir_str));
    // Error paths redact the data dir too (wasm for a missing stored file would name it).
    let err = tools::dispatch(&state, "", "", "asset_capture_real", &json!({"name": "Bad Path", "kind": "app", "wasm_path": format!("{dir_str}/nope.wasm")}))
        .await
        .unwrap_err();
    assert!(!err.contains(&dir_str), "error leaked data dir: {err}");
    assert!(err.contains("<data>") || err.contains("wasm_path"), "{err}");
    let _ = cap_version_id;
}

// ---------------------------------------------------------------------------
// HTTP router
// ---------------------------------------------------------------------------

async fn spawn_assets_server(state: Arc<AppState>) -> (String, tokio::task::JoinHandle<()>) {
    let app = super::http::router().with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn http_router_crud_capture_and_import() {
    let (state, _dir) = seeded_state("http");
    let (base, server) = spawn_assets_server(state.clone()).await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();

    // List + filters.
    let resp = client.get(format!("{base}/api/assets")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["count"], 7);
    let resp = client.get(format!("{base}/api/assets?kind=blob")).send().await.unwrap();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["count"], 2);
    let resp = client.get(format!("{base}/api/assets?kind=utility&q=radica")).send().await.unwrap();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["count"], 2);
    let resp = client.get(format!("{base}/api/assets?kind=nope")).send().await.unwrap();
    assert_eq!(resp.status(), 400);
    let err: Value = resp.json().await.unwrap();
    assert!(err["error"].as_str().unwrap().contains("invalid asset kind"));
    let resp = client.get(format!("{base}/api/assets?source=preset&tag=calliope")).send().await.unwrap();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["count"], 4);

    // Create + validation.
    let resp = client
        .post(format!("{base}/api/assets"))
        .json(&json!({"name": "HTTP App", "kind": "app", "description": "from http"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let created: Value = resp.json().await.unwrap();
    let id = created["id"].as_str().unwrap().to_string();
    assert!(id.starts_with("asset_"));
    assert_eq!(created["kind"], "app");
    let resp = client
        .post(format!("{base}/api/assets"))
        .json(&json!({"name": "Missing Kind"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let err: Value = resp.json().await.unwrap();
    assert!(err["error"].as_str().unwrap().contains("kind is required"));
    let resp = client
        .post(format!("{base}/api/assets"))
        .json(&json!({"name": "Bad Kind", "kind": "widget"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    // Get + patch.
    let resp = client.get(format!("{base}/api/assets/{id}")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let detail: Value = resp.json().await.unwrap();
    assert_eq!(detail["asset"]["name"], "HTTP App");
    assert_eq!(detail["counts"]["versions"], 0);
    let resp = client
        .patch(format!("{base}/api/assets/{id}"))
        .json(&json!({"description": "patched over http", "tags": ["http"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let patched: Value = resp.json().await.unwrap();
    assert_eq!(patched["description"], "patched over http");
    assert_eq!(patched["tags"], json!(["http"]));
    let resp = client.get(format!("{base}/api/assets/asset_missing")).send().await.unwrap();
    assert_eq!(resp.status(), 404);
    let err: Value = resp.json().await.unwrap();
    assert!(err["error"].as_str().unwrap().contains("unknown asset"));

    // Versions: add from preset, list.
    let resp = client
        .post(format!("{base}/api/assets/{id}/versions"))
        .json(&json!({"preset": "preset-calliope-web", "label": "http-v1"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let version: Value = resp.json().await.unwrap();
    let version_id = version["id"].as_str().unwrap().to_string();
    assert_eq!(version["source"], "preset");
    assert_eq!(version["artifact_id"], "preset-calliope-web");
    assert_eq!(version["label"], "http-v1");
    let resp = client.get(format!("{base}/api/assets/{id}/versions")).send().await.unwrap();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["count"], 1);
    assert_eq!(body["versions"][0]["id"], version_id.as_str());
    // Unknown asset versions route → 404.
    let resp = client
        .post(format!("{base}/api/assets/asset_missing/versions"))
        .json(&json!({"preset": "preset-calliope-web"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);

    // Links.
    let resp = client
        .post(format!("{base}/api/assets/{id}/links"))
        .json(&json!({"to_asset_id": "asset_calliope_board", "relation": "uses"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let rel: Value = resp.json().await.unwrap();
    let rel_id = rel["id"].as_str().unwrap().to_string();
    let resp = client.get(format!("{base}/api/assets/{id}")).send().await.unwrap();
    let detail: Value = resp.json().await.unwrap();
    assert_eq!(detail["relations"].as_array().unwrap().len(), 1);
    assert_eq!(detail["relations"][0]["to_asset_name"], "Calliope Board");
    let resp = client
        .delete(format!("{base}/api/assets/{id}/links/{rel_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    let resp = client.get(format!("{base}/api/assets/{id}")).send().await.unwrap();
    let detail: Value = resp.json().await.unwrap();
    assert_eq!(detail["relations"].as_array().unwrap().len(), 0);
    let resp = client
        .delete(format!("{base}/api/assets/asset_radica_feed/links/{rel_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);

    // Static capture route (manual upload from a preset artifact) — not shadowed by `{id}`.
    let resp = client
        .post(format!("{base}/api/assets/capture"))
        .json(&json!({"asset_id": "asset_calliope_web", "artifact_id": "preset-calliope-web", "source": "fixed", "label": "http-fixed"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let cap: Value = resp.json().await.unwrap();
    assert_eq!(cap["captured"]["mode"], "manual");
    assert_eq!(cap["asset"]["id"], "asset_calliope_web");
    assert_eq!(cap["version"]["source"], "fixed");
    assert_eq!(cap["deployment"]["environment"], "real");
    let fixed_version_id = cap["version"]["id"].as_str().unwrap().to_string();

    // Per-asset capture shortcut merges the path asset id.
    let resp = client
        .post(format!("{base}/api/assets/asset_calliope_web/capture"))
        .json(&json!({"artifact_id": "preset-calliope-web", "source": "fixed"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let cap2: Value = resp.json().await.unwrap();
    assert_eq!(cap2["version"]["id"], fixed_version_id.as_str(), "same capture is idempotent");
    assert_eq!(cap2["created"]["version"], false);
    // Mismatched path/body asset id is rejected.
    let resp = client
        .post(format!("{base}/api/assets/asset_calliope_web/capture"))
        .json(&json!({"asset_id": "asset_radica_media", "artifact_id": "preset-calliope-web"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    // Capture fetch-mode failure against a dead endpoint → 502 with JSON error.
    let resp = client
        .post(format!("{base}/api/assets/capture"))
        .json(&json!({"name": "Dead Fetch", "kind": "utility", "contract_key": "11111111111111111111111111111111", "node_url": "ws://127.0.0.1:1"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 502, "dead node → 502");
    let err: Value = resp.json().await.unwrap();
    assert!(err["error"].as_str().unwrap().contains("capture"), "{err}");

    // Import route resolution: no live testnet (create_testnet=false) → 400, no spawn.
    let resp = client
        .post(format!("{base}/api/assets/asset_freepic_blob/import"))
        .json(&json!({"create_testnet": false}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let err: Value = resp.json().await.unwrap();
    assert!(err["error"].as_str().unwrap().contains("no running lab testnet"), "{err}");
    // Static `/api/assets/import` route works with version_id too.
    let resp = client
        .post(format!("{base}/api/assets/import"))
        .json(&json!({"version_id": "aver_preset_freepic_blob", "create_testnet": false}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let err: Value = resp.json().await.unwrap();
    assert!(err["error"].as_str().unwrap().contains("no running lab testnet"), "{err}");
    // Unknown testnet → 404.
    let resp = client
        .post(format!("{base}/api/assets/asset_freepic_blob/import"))
        .json(&json!({"testnet_id": "tn_missing"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
    assert!(state.db.list_testnets().unwrap().is_empty(), "no testnet was created");

    // Findings + retests routes.
    let _ = make_finding(&state, "find_http", "HTTP Finding", Some("run_http"));
    let resp = client
        .post(format!("{base}/api/assets/asset_calliope_web/findings"))
        .json(&json!({"finding_id": "find_http", "role": "affected"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let link: Value = resp.json().await.unwrap();
    assert_eq!(link["finding_id"], "find_http");
    assert_eq!(link["role"], "affected");
    let resp = client.get(format!("{base}/api/assets/asset_calliope_web/findings")).send().await.unwrap();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["count"], 1);
    assert_eq!(body["findings"][0]["title"], "HTTP Finding");
    let resp = client
        .delete(format!("{base}/api/assets/asset_calliope_web/findings/find_http"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["removed"], 1);
    let resp = client.get(format!("{base}/api/assets/asset_calliope_web/findings")).send().await.unwrap();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["count"], 0);
    assert!(state.db.get_finding("find_http").unwrap().unwrap().asset_ids.is_empty());

    state
        .db
        .save_retest(&Retest {
            id: "retest_http".into(),
            finding_id: "find_http".into(),
            mode: RetestMode::Fix,
            status: RetestStatus::Completed,
            asset_id: Some("asset_calliope_web".into()),
            created_at: now_iso(),
            ..Default::default()
        })
        .unwrap();
    let resp = client.get(format!("{base}/api/assets/asset_calliope_web/retests")).send().await.unwrap();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["count"], 1);
    assert_eq!(body["retests"][0]["id"], "retest_http");
    let resp = client.get(format!("{base}/api/assets/asset_calliope_web/deployments")).send().await.unwrap();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["count"], 1);
    assert_eq!(body["deployments"][0]["environment"], "real");

    // Delete guards over HTTP: seeded web asset now has a deployment (and a retest).
    let resp = client.delete(format!("{base}/api/assets/asset_calliope_web")).send().await.unwrap();
    assert_eq!(resp.status(), 409);
    let err: Value = resp.json().await.unwrap();
    assert!(err["error"].as_str().unwrap().contains("still in use"), "{err}");
    let resp = client.delete(format!("{base}/api/assets/asset_calliope_web?force=1")).send().await.unwrap();
    assert_eq!(resp.status(), 409);
    let err: Value = resp.json().await.unwrap();
    assert!(err["error"].as_str().unwrap().contains("cannot be deleted even with force"), "{err}");
    let resp = client.delete(format!("{base}/api/assets/{id}?force=maybe")).send().await.unwrap();
    assert_eq!(resp.status(), 400);
    // Our HTTP App has only a version (no deployments/retests/findings/relations): delete works.
    let resp = client.delete(format!("{base}/api/assets/{id}")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["versions_deleted"], 1);
    let resp = client.get(format!("{base}/api/assets/{id}")).send().await.unwrap();
    assert_eq!(resp.status(), 404);

    server.abort();
}

// ---------------------------------------------------------------------------
// Gated: read-only WS capture against a lab testnet (real freenet binary)
// ---------------------------------------------------------------------------

fn find_freenet_binary() -> Option<String> {
    if let Ok(b) = std::env::var("FREENET_BIN") {
        if !b.trim().is_empty() && b != "stdio" && PathBuf::from(&b).is_file() {
            return Some(b);
        }
    }
    let manifest_guess = crate::config::manifest_dir().join("data");
    let _ = manifest_guess;
    if let Ok(out) = std::process::Command::new("which").arg("freenet").output() {
        if out.status.success() {
            let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !p.is_empty() {
                return Some(p);
            }
        }
    }
    for cand in ["/home/maciej/.local/bin/freenet", "/usr/local/bin/freenet"] {
        if std::path::Path::new(cand).is_file() {
            return Some(cand.to_string());
        }
    }
    None
}

#[tokio::test]
async fn ws_capture_against_lab_testnet_roundtrip() {
    if std::env::var("LOOPHOLE_ASSET_WS_TESTS").ok().as_deref() != Some("1") {
        eprintln!(
            "skipping ws_capture_against_lab_testnet_roundtrip: set LOOPHOLE_ASSET_WS_TESTS=1 (needs a real freenet binary)"
        );
        return;
    }
    let binary = match find_freenet_binary() {
        Some(b) => b,
        None => {
            eprintln!("skipping ws capture test: no freenet binary found (set FREENET_BIN)");
            return;
        }
    };
    let (state, _dir) = temp_state_with("ws", |cfg| {
        cfg.freenet_binary = binary;
        cfg.default_gateways = 1;
        cfg.default_peers = 2;
    });
    store::ensure_seeded(&state).unwrap();

    // Import the real Calliope web-container version into a fresh lab testnet.
    let res = capture::import_to_testnet(
        &state,
        ImportToTestnetRequest {
            asset_id: Some("asset_calliope_web".into()),
            testnet_name: Some("asset-ws-test".into()),
            gateways: Some(1),
            peers: Some(2),
            ..Default::default()
        },
    )
    .await
    .expect("import preset-calliope-web into fresh lab testnet");
    assert_eq!(res["created_testnet"], true);
    assert_eq!(res["artifact"]["reused"], true, "preset artifact reused");
    assert_eq!(res["artifact"]["id"], "preset-calliope-web");
    assert_eq!(res["deployment"]["environment"], "lab");
    assert_eq!(res["version"]["id"], "aver_preset_calliope_web");
    let testnet_id = res["testnet"]["id"].as_str().unwrap().to_string();
    let contract_key = res["instance"]["instance_id_b58"].as_str().unwrap().to_string();
    let lab_version_id = res["version"]["id"].as_str().unwrap().to_string();
    let imported_state_hash = res["state_hash"].as_str().unwrap().to_string();

    // Confirm a lab deployment + instance were recorded.
    let dep = state
        .db
        .find_deployment_by_instance(res["instance"]["id"].as_str().unwrap())
        .unwrap()
        .expect("lab deployment recorded");
    assert_eq!(dep.asset_id, "asset_calliope_web");
    assert_eq!(dep.version_id.as_deref(), Some(lab_version_id.as_str()));
    assert_eq!(dep.environment, "lab");
    assert_eq!(dep.testnet_id.as_deref(), Some(testnet_id.as_str()));

    let node_url = state
        .db
        .get_testnet(&testnet_id)
        .unwrap()
        .unwrap()
        .nodes
        .first()
        .unwrap()
        .ws_url
        .clone();

    // Capture read-only from the lab node (WS GET return_contract_code=true).
    let cap_req = CaptureRealRequest {
        asset_id: Some("asset_calliope_web".into()),
        contract_key: Some(contract_key.clone()),
        node_url: Some(node_url.clone()),
        source: Some("real_world".into()),
        label: Some("ws-capture".into()),
        ..Default::default()
    };
    let cap = capture::capture_real(&state, cap_req.clone())
        .await
        .expect("read-only capture from lab node");
    assert_eq!(cap["captured"]["mode"], "fetch");
    assert_eq!(cap["captured"]["contract_key"], contract_key);
    assert_eq!(cap["version"]["source"], "real_world");
    assert_eq!(cap["version"]["label"], "ws-capture");
    assert_eq!(cap["created"]["version"], true, "capture creates a real version alongside the preset one");
    assert_eq!(cap["deployment"]["environment"], "real");
    assert_eq!(cap["deployment"]["contract_key"], contract_key);
    assert_eq!(cap["deployment"]["node_url"], node_url);
    assert_eq!(cap["verification"]["key_match"], true);
    assert_eq!(cap["verification"]["mode"], "fetch");
    assert_eq!(cap["verification"]["node_reported_instance_id_b58"], contract_key);
    assert_eq!(cap["captured"]["state_hash"], imported_state_hash, "captured state matches imported state");

    let captured_version = state
        .db
        .get_asset_version(cap["version"]["id"].as_str().unwrap())
        .unwrap()
        .unwrap();
    let seed_version = state.db.get_asset_version(&lab_version_id).unwrap().unwrap();
    assert_eq!(captured_version.code_hash_hex, seed_version.code_hash_hex);
    assert_eq!(captured_version.params_hex, seed_version.params_hex);
    let captured_state = store::version_state_bytes(&state, &captured_version).unwrap().unwrap();
    let seed_state = store::version_state_bytes(&state, &seed_version).unwrap().unwrap();
    assert_eq!(captured_state, seed_state, "captured WASM+params+state roundtrip exactly");
    let wasm = store::version_wasm_bytes(&state, &captured_version).unwrap();
    assert_eq!(ws::blake3_hex(&wasm), captured_version.code_hash_hex);

    // A second identical capture reuses the version + real deployment.
    let cap2 = capture::capture_real(&state, cap_req)
        .await
        .expect("second capture");
    assert_eq!(cap2["version"]["id"], cap["version"]["id"]);
    assert_eq!(cap2["deployment"]["id"], cap["deployment"]["id"]);
    assert_eq!(cap2["created"]["version"], false);
    assert_eq!(cap2["created"]["deployment"], false);

    // Now import the captured real version onto a second fresh testnet and capture its state.
    let res2 = capture::import_to_testnet(
        &state,
        ImportToTestnetRequest {
            version_id: Some(cap["version"]["id"].as_str().unwrap().to_string()),
            testnet_name: Some("asset-ws-test-2".into()),
            gateways: Some(1),
            peers: Some(1),
            ..Default::default()
        },
    )
    .await
    .expect("import captured real version into second lab testnet");
    assert_eq!(res2["created_testnet"], true);
    assert_eq!(res2["deployment"]["environment"], "lab");
    assert_eq!(res2["artifact"]["instance_id_b58"], contract_key.as_str());
    assert_eq!(res2["state_hash"], imported_state_hash);
    let tn2 = res2["testnet"]["id"].as_str().unwrap().to_string();

    // Respect the 3-running-testnet cap: a third creation while two are running still works,
    // then a fourth is refused.
    let res3 = capture::import_to_testnet(
        &state,
        ImportToTestnetRequest {
            asset_id: Some("asset_freepic_blob".into()),
            testnet_name: Some("asset-ws-test-3".into()),
            gateways: Some(1),
            peers: Some(0),
            ..Default::default()
        },
    )
    .await
    .expect("third lab testnet");
    let tn3 = res3["testnet"]["id"].as_str().unwrap().to_string();
    let err = capture::import_to_testnet(
        &state,
        ImportToTestnetRequest {
            asset_id: Some("asset_radica_media".into()),
            testnet_name: Some("asset-ws-test-4".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("limit reached"), "{err}");

    // Clean up lab testnets.
    for tn in [&testnet_id, &tn2, &tn3] {
        let _ = crate::freenet::stop_testnet(&state, tn).await;
    }
}

// ---------------------------------------------------------------------------
// Gated: read-only capture from the LIVE node (:7509) — GET only, never mutates
// ---------------------------------------------------------------------------

#[tokio::test]
async fn live_capture_7509_read_only_when_key_set() {
    let Ok(key) = std::env::var("LOOPHOLE_LIVE_CAPTURE_KEY") else {
        eprintln!(
            "skipping live_capture_7509_read_only_when_key_set: set LOOPHOLE_LIVE_CAPTURE_KEY=<base58 contract key> (and optionally LOOPHOLE_LIVE_CAPTURE_URL / LOOPHOLE_LIVE_CAPTURE_KIND) to run the read-only GET smoke against the live node"
        );
        return;
    };
    let key = key.trim().to_string();
    if key.is_empty() {
        return;
    }
    let node_url = std::env::var("LOOPHOLE_LIVE_CAPTURE_URL").ok();
    // Only needed when the contract does not match a known preset artifact family.
    let kind = std::env::var("LOOPHOLE_LIVE_CAPTURE_KIND")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let (state, _dir) = temp_state("live7509");
    let res = capture::capture_real(
        &state,
        CaptureRealRequest {
            name: Some("Live node 7509 capture".into()),
            kind,
            contract_key: Some(key.clone()),
            node_url,
            source: Some("real_world".into()),
            label: Some("live-7509".into()),
            ..Default::default()
        },
    )
    .await
    .expect("read-only capture from live node 7509");
    assert_eq!(res["captured"]["mode"], "fetch");
    assert_eq!(res["captured"]["contract_key"], key);
    assert_eq!(res["verification"]["key_match"], true);
    assert_eq!(res["deployment"]["environment"], "real");
    assert!(res["captured"]["wasm_len"].as_u64().unwrap() > 0);
    let version = state
        .db
        .get_asset_version(res["version"]["id"].as_str().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(version.code_hash_hex, res["captured"]["code_hash_hex"].as_str().unwrap());
}

#[tokio::test]
async fn mcp_workspace_path_uploads_wasm_from_run_workspace() {
    let (state, dir) = seeded_state("workspace-upload");
    // A run workspace file written as if by sandbox_exec (host: <data>/runs/<id>/workspace).
    let run_id = "run_ws_test";
    let ws = crate::sandbox::ensure_workspace(&state, run_id).unwrap();
    let web_art = state.db.get_artifact("preset-calliope-web").unwrap().unwrap();
    let wasm = std::fs::read(&web_art.wasm_path).unwrap();
    std::fs::create_dir_all(ws.join("target/contracts")).unwrap();
    std::fs::write(ws.join("target/contracts/web.wasm"), &wasm).unwrap();
    let data_dir = state.config.data_dir.display().to_string();

    // Register an asset and upload via workspace_path (sandbox-relative path).
    let reg = tools::dispatch(
        &state,
        run_id,
        "agent",
        "asset_register",
        &json!({"name": "WS Upload", "kind": "app"}),
    )
    .await
    .unwrap();
    let aid = reg["asset"]["id"].as_str().unwrap().to_string();
    let v = tools::dispatch(
        &state,
        run_id,
        "agent",
        "asset_version_add",
        &json!({
            "asset_id": aid,
            "workspace_path": "target/contracts/web.wasm",
            "params_hex": web_art.params_hex,
            "label": "from-workspace",
        }),
    )
    .await
    .unwrap();
    assert_eq!(v["version"]["code_hash_hex"], web_art.code_hash_hex);
    assert_eq!(v["version"]["label"], "from-workspace");

    // The sandbox view '/workspace/...' is mapped to the same run workspace.
    let v2 = tools::dispatch(
        &state,
        run_id,
        "agent",
        "asset_version_add",
        &json!({
            "asset_id": aid,
            "wasm_path": "/workspace/target/contracts/web.wasm",
            "params_hex": "aabb",
        }),
    )
    .await
    .unwrap();
    assert_eq!(v2["version"]["params_hex"], "aabb");
    assert_eq!(v2["version"]["code_hash_hex"], web_art.code_hash_hex);

    // A plain relative wasm_path in an agent call resolves against the run workspace too
    // (the sandbox cwd is /workspace); the observed freehole run passed 'freehole/contracts/...'.
    let v3 = tools::dispatch(
        &state,
        run_id,
        "agent",
        "asset_version_add",
        &json!({
            "asset_id": aid,
            "wasm_path": "target/contracts/web.wasm",
            "params_hex": "ccdd",
        }),
    )
    .await
    .unwrap();
    assert_eq!(v3["version"]["code_hash_hex"], web_art.code_hash_hex);
    assert_eq!(v3["version"]["params_hex"], "ccdd");

    // Missing files, escapes and mixed arguments are rejected without leaking the data dir.
    let err = tools::dispatch(
        &state,
        run_id,
        "agent",
        "asset_version_add",
        &json!({"asset_id": aid, "workspace_path": "target/nope.wasm"}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("not found"), "{err}");
    assert!(!err.contains(&data_dir), "error leaked data dir: {err}");
    let err = tools::dispatch(
        &state,
        run_id,
        "agent",
        "asset_version_add",
        &json!({"asset_id": aid, "workspace_path": "../../../etc/passwd"}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("clean relative"), "{err}");
    let err = tools::dispatch(
        &state,
        run_id,
        "agent",
        "asset_version_add",
        &json!({
            "asset_id": aid,
            "workspace_path": "target/contracts/web.wasm",
            "wasm_path": "x.wasm",
        }),
    )
    .await
    .unwrap_err();
    assert!(err.contains("not both"), "{err}");
    // No run-scoped caller → no workspace root to resolve against.
    let err = tools::dispatch(
        &state,
        "",
        "",
        "asset_version_add",
        &json!({"asset_id": aid, "workspace_path": "target/contracts/web.wasm"}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("run-scoped"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}
