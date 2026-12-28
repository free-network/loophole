//! Store, HTTP, ZIP and persistence tests for the shared code-artifact library.

use super::store::{
    self, Actor, AddVersionRequest, ArtifactFilter, ArtifactFileInput, CreateArtifactRequest,
    UpdateArtifactRequest,
};
use super::*;
use crate::config::Config;
use crate::model::*;
use crate::state::AppState;
use base64::Engine as _;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_config(tag: &str) -> (Config, PathBuf) {
    let n = TMP_SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "lp-code-artifacts-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = Config::from_env();
    cfg.data_dir = dir.clone();
    cfg.subnet_dir = dir.join("subnet");
    cfg.skills_dir = dir.join("skills");
    cfg.assets_dir = dir.join("assets");
    cfg.freenet_src_dir = dir.join("no-freenet-source");
    cfg.toolbox_dir = dir.join("no-toolbox");
    cfg.agent_mcp_token = "test-agent-token".into();
    cfg.agent_hook_token = "test-hook-token".into();
    cfg.freenet_binary = dir.join("no-freenet-bin").to_string_lossy().to_string();
    cfg.crate_cache_dir = dir.join("crate-cache");
    (cfg, dir)
}

fn temp_state(tag: &str) -> (Arc<AppState>, Config, PathBuf) {
    let (cfg, dir) = temp_config(tag);
    let state = AppState::new(cfg.clone()).unwrap();
    (state, cfg, dir)
}

fn now() -> String {
    now_iso()
}

fn seed_run(state: &AppState, id: &str, asset_ids: Vec<String>) -> Run {
    let run = Run {
        id: id.into(),
        goal: "Share decompiled contracts".into(),
        status: RunStatus::Running,
        asset_ids,
        created_at: now(),
        ..Default::default()
    };
    state.db.save_run(&run).unwrap();
    run
}

fn seed_asset(state: &AppState, asset_id: &str, version_id: &str) -> (Asset, AssetVersion) {
    let ts = now();
    let asset = Asset {
        id: asset_id.into(),
        name: format!("Asset {asset_id}"),
        kind: AssetKind::App,
        created_at: ts.clone(),
        updated_at: ts.clone(),
        ..Default::default()
    };
    state.db.save_asset(&asset).unwrap();
    let version = AssetVersion {
        id: version_id.into(),
        asset_id: asset_id.into(),
        label: "v1".into(),
        source: "uploaded".into(),
        created_at: ts,
        ..Default::default()
    };
    state.db.save_asset_version(&version).unwrap();
    (asset, version)
}

fn seed_finding(state: &AppState, id: &str, run_id: &str) -> Finding {
    let ts = now();
    let f = Finding {
        id: id.into(),
        code: "CAF-01".into(),
        run_id: Some(run_id.into()),
        title: "Example finding".into(),
        severity: Severity::High,
        class: VectorClass::Authorization,
        confidence: Confidence::High,
        status: FindingStatus::Confirmed,
        target: "target".into(),
        summary: "summary".into(),
        root_cause: "root".into(),
        remediation: "fix".into(),
        details: json!({}),
        created_at: ts.clone(),
        updated_at: ts,
        ..Default::default()
    };
    state.db.save_finding(&f).unwrap();
    f
}

fn text_file(path: &str, content: &str) -> ArtifactFileInput {
    ArtifactFileInput {
        path: path.into(),
        content: Some(content.into()),
        ..Default::default()
    }
}

fn b64_file(path: &str, bytes: &[u8]) -> ArtifactFileInput {
    ArtifactFileInput {
        path: path.into(),
        content_base64: Some(base64::engine::general_purpose::STANDARD.encode(bytes)),
        ..Default::default()
    }
}

fn create_req(name: &str, files: Vec<ArtifactFileInput>) -> CreateArtifactRequest {
    CreateArtifactRequest {
        name: name.into(),
        description: Some("Decompiled contract bundle".into()),
        kind: Some("decompiled".into()),
        language: Some("JavaScript".into()),
        tags: Some(vec!["calliope".into(), "decompiled".into()]),
        files,
        ..Default::default()
    }
}

fn blob_files(state: &AppState) -> Vec<PathBuf> {
    let root = state.config.code_artifacts_dir().join("blobs");
    let mut out = Vec::new();
    let Ok(dirs) = std::fs::read_dir(&root) else {
        return out;
    };
    for sub in dirs.flatten() {
        if let Ok(files) = std::fs::read_dir(sub.path()) {
            for f in files.flatten() {
                if f.path().is_file() {
                    out.push(f.path());
                }
            }
        }
    }
    out
}

fn delete_artifact_ok(state: &AppState, id: &str) -> Value {
    store::delete_artifact(state, id).unwrap()
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

#[test]
fn create_versions_links_filters_and_zip() {
    let (state, _cfg, dir) = temp_state("crud");
    let run_a = seed_run(&state, "run_a", vec![]);
    let run_b = seed_run(&state, "run_b", vec![]);
    let (asset, version) = seed_asset(&state, "asset_board", "aver_board_1");
    let finding = seed_finding(&state, "find_board", &run_a.id);

    let mut req = create_req(
        "Calliope Board Decompiled",
        vec![
            text_file("src/board.js", "console.log(\"board\");\n"),
            b64_file("fixtures/state.bin", &[0, 1, 2, 3]),
            text_file("notes/read me.txt", "hello"),
        ],
    );
    req.asset_id = Some(asset.id.clone());
    req.asset_version_id = Some(version.id.clone());
    req.finding_id = Some(finding.id.clone());
    req.message = Some("initial decompile".into());
    let actor = Actor::agent(&run_a.id, "worker-1", "worker");
    let detail = store::create_artifact(&state, req, &actor).unwrap();

    let id = detail["artifact"]["id"].as_str().unwrap().to_string();
    assert!(id.starts_with("caf_"), "{id}");
    let a = &detail["artifact"];
    assert_eq!(a["name"], "Calliope Board Decompiled");
    assert_eq!(a["description"], "Decompiled contract bundle");
    assert_eq!(a["kind"], "decompiled");
    assert_eq!(a["language"], "JavaScript");
    assert_eq!(a["tags"], json!(["calliope", "decompiled"]));
    assert_eq!(a["latest_version"], 1);
    assert_eq!(a["version_count"], 1);
    assert_eq!(a["file_count"], 3);
    assert_eq!(a["total_size"], 22 + 4 + 5);
    assert_eq!(a["created_by"], "agent");
    assert_eq!(a["created_run_id"], "run_a");
    assert_eq!(a["created_agent_id"], "worker-1");
    assert_eq!(a["created_agent_role"], "worker");
    assert_eq!(a["asset"]["id"], "asset_board");
    assert_eq!(a["asset"]["name"], "Asset asset_board");
    assert_eq!(a["asset_version"]["id"], "aver_board_1");
    assert_eq!(a["finding"]["id"], "find_board");
    assert_eq!(a["finding"]["code"], "CAF-01");
    assert!(a["digest"].as_str().unwrap().len() == 64);
    assert_eq!(detail["version"], 1);
    assert_eq!(detail["latest_version"], 1);
    assert_eq!(detail["version_info"]["message"], "initial decompile");
    assert_eq!(detail["version_info"]["run_id"], "run_a");
    assert_eq!(detail["version_info"]["agent_role"], "worker");
    assert_eq!(detail["versions"].as_array().unwrap().len(), 1);
    let files = detail["files"].as_array().unwrap();
    // Sorted by path; binary vs text detected automatically.
    assert_eq!(files[0]["path"], "fixtures/state.bin");
    assert_eq!(files[0]["encoding"], "binary");
    assert_eq!(files[0]["size"], 4);
    assert_eq!(files[1]["path"], "notes/read me.txt");
    assert_eq!(files[1]["encoding"], "utf-8");
    assert_eq!(files[2]["path"], "src/board.js");
    assert_eq!(files[2]["encoding"], "utf-8");
    assert_eq!(files[2]["blake3"], blake3::hash(b"console.log(\"board\");\n").to_hex().to_string());

    // Raw content round-trip.
    let (v, m, bytes) = store::read_file_data(&state, &id, None, "src/board.js").unwrap();
    assert_eq!(v.version, 1);
    assert_eq!(m.path, "src/board.js");
    assert_eq!(bytes, b"console.log(\"board\");\n");
    let (_, _, bin) = store::read_file_data(&state, &id, Some(1), "fixtures/state.bin").unwrap();
    assert_eq!(bin, vec![0, 1, 2, 3]);
    assert!(store::read_file_data(&state, &id, None, "missing.js").is_err());
    assert!(store::read_file_data(&state, &id, Some(9), "src/board.js").is_err());

    // List + filters.
    let all = store::list_artifacts(&state, &ArtifactFilter::default()).unwrap();
    assert_eq!(all["count"], 1);
    assert_eq!(all["total"], 1);
    assert_eq!(all["artifacts"][0]["id"], id);
    let hit = |filter: ArtifactFilter| -> usize {
        store::list_artifacts(&state, &filter).unwrap()["count"].as_u64().unwrap() as usize
    };
    assert_eq!(hit(ArtifactFilter { q: Some("board.js".into()), ..Default::default() }), 1);
    assert_eq!(hit(ArtifactFilter { q: Some("calliope".into()), ..Default::default() }), 1);
    assert_eq!(hit(ArtifactFilter { q: Some("console.log".into()), ..Default::default() }), 0);
    assert_eq!(hit(ArtifactFilter { q: Some("initial decompile".into()), ..Default::default() }), 1);
    assert_eq!(hit(ArtifactFilter { kind: Some("decompiled".into()), ..Default::default() }), 1);
    assert_eq!(hit(ArtifactFilter { kind: Some("script".into()), ..Default::default() }), 0);
    assert_eq!(hit(ArtifactFilter { language: Some("javascript".into()), ..Default::default() }), 1);
    assert_eq!(hit(ArtifactFilter { tag: Some("DECOMPILED".into()), ..Default::default() }), 1);
    assert_eq!(hit(ArtifactFilter { asset_id: Some("asset_board".into()), ..Default::default() }), 1);
    assert_eq!(hit(ArtifactFilter { asset_version_id: Some("aver_board_1".into()), ..Default::default() }), 1);
    assert_eq!(hit(ArtifactFilter { finding_id: Some("find_board".into()), ..Default::default() }), 1);
    assert_eq!(hit(ArtifactFilter { run_id: Some("run_a".into()), ..Default::default() }), 1);
    assert_eq!(hit(ArtifactFilter { run_id: Some("run_b".into()), ..Default::default() }), 0);
    let err = store::list_artifacts(&state, &ArtifactFilter { kind: Some("bogus".into()), ..Default::default() }).unwrap_err();
    assert!(format!("{err:#}").contains("invalid code artifact kind"), "{err:#}");
    // Paging fields.
    let page = store::list_artifacts(&state, &ArtifactFilter { offset: Some(1), limit: Some(1), ..Default::default() }).unwrap();
    assert_eq!(page["count"], 0);
    assert_eq!(page["total"], 1);

    // ZIP download.
    let (zip_name, zip_bytes) = store::download_zip(&state, &id, Some(1)).unwrap();
    assert_eq!(zip_name, "Calliope-Board-Decompiled-v1.zip");
    let parsed = crate::zip::parse_store_zip(&zip_bytes);
    let names: Vec<&str> = parsed.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["fixtures/state.bin", "notes/read me.txt", "src/board.js"]);
    assert_eq!(parsed[0].data, vec![0, 1, 2, 3]);
    assert_eq!(parsed[2].data, b"console.log(\"board\");\n");
    let (latest_name, _) = store::download_zip(&state, &id, None).unwrap();
    assert_eq!(latest_name, zip_name);
    assert!(store::download_zip(&state, &id, Some(9)).is_err());
    assert!(store::download_zip(&state, "caf_missing", None).is_err());

    // ---- version 2: upsert + add + remove on top of v1
    let actor_b = Actor::agent(&run_b.id, "reverse-1", "reverse");
    let detail2 = store::add_version(
        &state,
        &id,
        AddVersionRequest {
            base_version: None,
            message: Some("patch board".into()),
            files: vec![
                text_file("src/board.js", "console.log(\"patched\");\n"),
                text_file("README.md", "notes"),
            ],
            remove_paths: vec!["fixtures/state.bin".into()],
        },
        &actor_b,
    )
    .unwrap();
    assert_eq!(detail2["latest_version"], 2);
    assert_eq!(detail2["version"], 2);
    assert_eq!(detail2["artifact"]["version_count"], 2);
    assert_eq!(detail2["version_info"]["message"], "patch board");
    assert_eq!(detail2["version_info"]["run_id"], "run_b");
    assert_eq!(detail2["version_info"]["agent_role"], "reverse");
    assert_eq!(detail2["artifact"]["created_run_id"], "run_a");
    assert_eq!(detail2["artifact"]["latest_run_id"], "run_b");
    assert_eq!(detail2["artifact"]["created_agent_role"], "worker");
    let files2: Vec<&str> = detail2["files"].as_array().unwrap().iter().map(|f| f["path"].as_str().unwrap()).collect();
    assert_eq!(files2, vec!["README.md", "notes/read me.txt", "src/board.js"]);
    assert_eq!(detail2["files"][2]["size"], 24);
    // v1 immutable; v2 reads new content and cannot read removed file.
    let (_, _, old_bytes) = store::read_file_data(&state, &id, Some(1), "src/board.js").unwrap();
    assert_eq!(old_bytes, b"console.log(\"board\");\n");
    assert!(store::read_file_data(&state, &id, Some(1), "fixtures/state.bin").is_ok());
    let (_, _, new_bytes) = store::read_file_data(&state, &id, Some(2), "src/board.js").unwrap();
    assert_eq!(new_bytes, b"console.log(\"patched\");\n");
    assert!(store::read_file_data(&state, &id, Some(2), "fixtures/state.bin").is_err());
    assert_eq!(
        store::list_artifacts(&state, &ArtifactFilter { run_id: Some("run_b".into()), ..Default::default() }).unwrap()["count"],
        1
    );

    // No-ops / invalid version adds.
    let noop = store::add_version(&state, &id, AddVersionRequest::default(), &actor_b).unwrap_err();
    assert!(format!("{noop:#}").contains("no changes"), "{noop:#}");
    let same = store::add_version(
        &state,
        &id,
        AddVersionRequest { files: vec![text_file("src/board.js", "console.log(\"patched\");\n")], ..Default::default() },
        &actor_b,
    )
    .unwrap_err();
    assert!(format!("{same:#}").contains("no changes"), "{same:#}");
    let bad_remove = store::add_version(
        &state,
        &id,
        AddVersionRequest { remove_paths: vec!["nope.txt".into()], ..Default::default() },
        &actor_b,
    )
    .unwrap_err();
    assert!(format!("{bad_remove:#}").contains("not present"), "{bad_remove:#}");
    let conflict = store::add_version(
        &state,
        &id,
        AddVersionRequest {
            files: vec![text_file("src/board.js", "x")],
            remove_paths: vec!["src/board.js".into()],
            ..Default::default()
        },
        &actor_b,
    )
    .unwrap_err();
    assert!(format!("{conflict:#}").contains("both added/replaced and removed"), "{conflict:#}");
    let bad_base = store::add_version(
        &state,
        &id,
        AddVersionRequest { base_version: Some(99), files: vec![text_file("x.txt", "x")], ..Default::default() },
        &actor_b,
    )
    .unwrap_err();
    assert!(format!("{bad_base:#}").contains("unknown base version 99"), "{bad_base:#}");

    // Branch from base v1: carries the original binary + old board.js + new file.
    let detail3 = store::add_version(
        &state,
        &id,
        AddVersionRequest { base_version: Some(1), files: vec![text_file("legacy.txt", "old base")], ..Default::default() },
        &actor_b,
    )
    .unwrap();
    assert_eq!(detail3["version"], 3);
    let files3: Vec<&str> = detail3["files"].as_array().unwrap().iter().map(|f| f["path"].as_str().unwrap()).collect();
    assert_eq!(files3, vec!["fixtures/state.bin", "legacy.txt", "notes/read me.txt", "src/board.js"]);
    let (_, _, b3) = store::read_file_data(&state, &id, Some(3), "src/board.js").unwrap();
    assert_eq!(b3, b"console.log(\"board\");\n");

    // ---- metadata + link updates
    let (asset2, _version2) = seed_asset(&state, "asset_other", "aver_other_1");
    // Switching the asset without a version clears the old asset version.
    let upd = store::update_artifact(
        &state,
        &id,
        UpdateArtifactRequest { asset_id: Some(Some(asset2.id.clone())), ..Default::default() },
    )
    .unwrap();
    assert_eq!(upd["artifact"]["asset_id"], "asset_other");
    assert!(upd["artifact"]["asset_version_id"].is_null());
    assert_eq!(upd["artifact"]["asset"]["id"], "asset_other");
    // With no asset link, setting only the version derives its asset.
    store::update_artifact(
        &state,
        &id,
        UpdateArtifactRequest { asset_id: Some(None), ..Default::default() },
    )
    .unwrap();
    let upd = store::update_artifact(
        &state,
        &id,
        UpdateArtifactRequest { asset_version_id: Some(Some(version.id.clone())), ..Default::default() },
    )
    .unwrap();
    assert_eq!(upd["artifact"]["asset_id"], "asset_board");
    assert_eq!(upd["artifact"]["asset_version_id"], "aver_board_1");
    // Mismatched asset+version is rejected.
    let err = store::update_artifact(
        &state,
        &id,
        UpdateArtifactRequest {
            asset_id: Some(Some(asset2.id.clone())),
            asset_version_id: Some(Some(version.id.clone())),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("does not belong"), "{err:#}");
    // Clearing asset clears both; clearing finding works; metadata edits persist.
    let upd = store::update_artifact(
        &state,
        &id,
        UpdateArtifactRequest {
            name: Some("Renamed Artifact".into()),
            description: Some("".into()),
            tags: Some(vec!["one".into(), "ONE".into(), " two ".into()]),
            asset_id: Some(None),
            finding_id: Some(None),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(upd["artifact"]["name"], "Renamed Artifact");
    assert_eq!(upd["artifact"]["description"], "");
    assert_eq!(upd["artifact"]["tags"], json!(["one", "two"]));
    assert!(upd["artifact"]["asset_id"].is_null());
    assert!(upd["artifact"]["asset_version_id"].is_null());
    assert!(upd["artifact"]["finding_id"].is_null());
    assert!(upd["artifact"]["asset"].is_null());
    assert!(upd["artifact"]["finding"].is_null());
    // Version contents were not touched by metadata updates.
    let (_, _, still) = store::read_file_data(&state, &id, Some(2), "src/board.js").unwrap();
    assert_eq!(still, b"console.log(\"patched\");\n");

    // Invalid links.
    let err = store::update_artifact(
        &state,
        &id,
        UpdateArtifactRequest { finding_id: Some(Some("nope".into())), ..Default::default() },
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("unknown finding 'nope'"), "{err:#}");
    let err = store::update_artifact(
        &state,
        &id,
        UpdateArtifactRequest { asset_id: Some(Some("nope".into())), ..Default::default() },
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("unknown asset 'nope'"), "{err:#}");
    let err = store::update_artifact(
        &state,
        &id,
        UpdateArtifactRequest {
            asset_id: Some(None),
            asset_version_id: Some(Some(version.id.clone())),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("while clearing asset_id"), "{err:#}");
    assert!(store::artifact_detail(&state, "caf_missing", None).is_err());
    assert!(store::artifact_detail(&state, &id, Some(99)).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn delete_gc_and_content_addressed_dedupe() {
    let (state, _cfg, dir) = temp_state("gc");
    let actor = Actor::operator();
    let a = store::create_artifact(
        &state,
        create_req("A", vec![text_file("shared.txt", "shared body"), text_file("only-a.txt", "a body")]),
        &actor,
    )
    .unwrap();
    let a_id = a["artifact"]["id"].as_str().unwrap().to_string();
    assert_eq!(blob_files(&state).len(), 2);
    let b = store::create_artifact(
        &state,
        create_req("B", vec![text_file("shared-copy.txt", "shared body")]),
        &actor,
    )
    .unwrap();
    let b_id = b["artifact"]["id"].as_str().unwrap().to_string();
    assert_eq!(blob_files(&state).len(), 2, "identical content must reuse one blob");

    // Deleting A removes only its unreferenced blob; B keeps the shared blob.
    let del = delete_artifact_ok(&state, &a_id);
    assert_eq!(del["ok"], true);
    assert_eq!(del["versions_removed"], 1);
    assert_eq!(del["blobs_removed"], 1);
    assert!(store::artifact_detail(&state, &a_id, None).is_err());
    assert_eq!(blob_files(&state).len(), 1);
    let (_, _, shared) = store::read_file_data(&state, &b_id, None, "shared-copy.txt").unwrap();
    assert_eq!(shared, b"shared body");

    let del = delete_artifact_ok(&state, &b_id);
    assert_eq!(del["blobs_removed"], 1);
    assert!(blob_files(&state).is_empty(), "all blobs collected after last artifact");

    // Deleting an unknown artifact is an error.
    let err = store::delete_artifact(&state, "caf_missing").unwrap_err();
    assert!(format!("{err:#}").contains("unknown code artifact"), "{err:#}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn validation_paths_sizes_encoding_and_caps() {
    let (state, _cfg, dir) = temp_state("validation");
    let actor = Actor::operator();

    let err = |req: CreateArtifactRequest| -> String {
        let e = store::create_artifact(&state, req, &actor).unwrap_err();
        format!("{e:#}")
    };
    assert!(err(create_req("", vec![text_file("a.txt", "x")])).contains("name is required"));
    assert!(err(create_req("bad\nname", vec![text_file("a.txt", "x")])).contains("single line"));
    assert!(err(CreateArtifactRequest { name: "x".into(), ..Default::default() }).contains("at least one file"));
    let mut bad_kind = create_req("x", vec![text_file("a.txt", "x")]);
    bad_kind.kind = Some("widget".into());
    assert!(err(bad_kind).contains("invalid code artifact kind"));
    let mut bad_lang = create_req("x", vec![text_file("a.txt", "x")]);
    bad_lang.language = Some("a\nb".into());
    assert!(err(bad_lang).contains("language"));
    let mut too_many_tags = create_req("x", vec![text_file("a.txt", "x")]);
    too_many_tags.tags = Some((0..MAX_TAGS + 1).map(|i| format!("t{i}")).collect());
    assert!(err(too_many_tags).contains("too many tags"));

    // Path validation / normalization.
    for bad in ["", "   ", "../x", "/abs/x", "a//b", "a/./b", "a/../b", "C:/x", "a:b", "a\\..\\b"] {
        let e = err(create_req("x", vec![text_file(bad, "x")]));
        assert!(e.contains("files[0]"), "path {bad:?} should be rejected: {e}");
    }
    let mut slash = create_req("Backslashes", vec![text_file("dir\\sub\\file.txt", "x")]);
    slash.kind = Some("code".into());
    let created = store::create_artifact(&state, slash, &actor).unwrap();
    assert_eq!(created["files"][0]["path"], "dir/sub/file.txt");
    let id = created["artifact"]["id"].as_str().unwrap().to_string();
    store::delete_artifact(&state, &id).unwrap();

    // Duplicate paths (case-insensitive).
    let e = err(create_req("dup", vec![text_file("A.txt", "1"), text_file("a.txt", "2")]));
    assert!(e.contains("duplicate file path"), "{e}");
    // content vs base64 exclusivity / decoding.
    let both = ArtifactFileInput {
        path: "x.txt".into(),
        content: Some("x".into()),
        content_base64: Some("eA==".into()),
        ..Default::default()
    };
    assert!(err(create_req("x", vec![both])).contains("exactly one"));
    let neither = ArtifactFileInput { path: "x.txt".into(), ..Default::default() };
    assert!(err(create_req("x", vec![neither])).contains("exactly one"));
    let bad_b64 = ArtifactFileInput { path: "x.bin".into(), content_base64: Some("!!!not-base64".into()), ..Default::default() };
    assert!(err(create_req("x", vec![bad_b64])).contains("invalid content_base64"));
    let bad_utf8 = ArtifactFileInput {
        path: "x.bin".into(),
        content_base64: Some(base64::engine::general_purpose::STANDARD.encode([0xff, 0xfe])),
        encoding: Some("utf-8".into()),
        ..Default::default()
    };
    assert!(err(create_req("x", vec![bad_utf8])).contains("not valid UTF-8"));
    let bad_enc = ArtifactFileInput {
        path: "x.bin".into(),
        content: Some("hello".into()),
        encoding: Some("latin-1".into()),
        ..Default::default()
    };
    assert!(err(create_req("x", vec![bad_enc])).contains("unsupported encoding"));
    // workspace_path only in agent tools.
    let ws = ArtifactFileInput { path: "x.txt".into(), workspace_path: Some("out.txt".into()), ..Default::default() };
    assert!(err(create_req("x", vec![ws])).contains("workspace_path is only supported in agent tools"));

    // Encoding auto-detection and forced binary.
    let enc = store::create_artifact(
        &state,
        create_req(
            "encodings",
            vec![
                b64_file("nul.bin", &[0, 1, 2]),
                b64_file("utf8.txt", "héllo".as_bytes()),
                ArtifactFileInput {
                    path: "forced.bin".into(),
                    content: Some("plain text".into()),
                    encoding: Some("binary".into()),
                    ..Default::default()
                },
            ],
        ),
        &actor,
    )
    .unwrap();
    let files = enc["files"].as_array().unwrap();
    // Sorted paths: forced.bin, nul.bin, utf8.txt.
    assert_eq!(files[0]["path"], "forced.bin");
    assert_eq!(files[0]["encoding"], "binary");
    assert_eq!(files[1]["path"], "nul.bin");
    assert_eq!(files[1]["encoding"], "binary");
    assert_eq!(files[2]["path"], "utf8.txt");
    assert_eq!(files[2]["encoding"], "utf-8");

    // Size/count caps.
    let big = ArtifactFileInput { path: "big.bin".into(), content: Some("a".repeat(MAX_FILE_BYTES + 1)), ..Default::default() };
    assert!(err(create_req("big", vec![big])).contains("max"));
    let chunk = "a".repeat(3_500_000);
    let five: Vec<ArtifactFileInput> = (0..5).map(|i| text_file(&format!("f{i}.txt"), &chunk)).collect();
    assert!(err(create_req("huge", five)).contains("total size exceeds"));
    let many: Vec<ArtifactFileInput> = (0..MAX_FILES_PER_VERSION + 1)
        .map(|i| text_file(&format!("f{i}.txt"), "x"))
        .collect();
    assert!(err(create_req("many", many)).contains("too many files"));

    // Link validation on create.
    let mut bad_asset = create_req("x", vec![text_file("a.txt", "x")]);
    bad_asset.asset_id = Some("asset_nope".into());
    assert!(err(bad_asset).contains("unknown asset 'asset_nope'"));
    let mut bad_version = create_req("x", vec![text_file("a.txt", "x")]);
    bad_version.asset_version_id = Some("aver_nope".into());
    assert!(err(bad_version).contains("unknown asset version 'aver_nope'"));
    let mut bad_finding = create_req("x", vec![text_file("a.txt", "x")]);
    bad_finding.finding_id = Some("find_nope".into());
    assert!(err(bad_finding).contains("unknown finding 'find_nope'"));

    // Version-only asset link derives the asset.
    let (asset, version) = seed_asset(&state, "asset_link", "aver_link_1");
    let mut with_version = create_req("linked", vec![text_file("a.txt", "x")]);
    with_version.asset_version_id = Some(version.id.clone());
    let linked = store::create_artifact(&state, with_version, &actor).unwrap();
    assert_eq!(linked["artifact"]["asset_id"], asset.id);
    assert_eq!(linked["artifact"]["asset_version_id"], version.id);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn persistence_across_reopen() {
    let (cfg, dir) = temp_config("persist");
    let id;
    {
        let state = AppState::new(cfg.clone()).unwrap();
        let actor = Actor::operator();
        let detail = store::create_artifact(
            &state,
            create_req("Persisted", vec![text_file("src/a.txt", "v1")]),
            &actor,
        )
        .unwrap();
        id = detail["artifact"]["id"].as_str().unwrap().to_string();
        store::add_version(
            &state,
            &id,
            AddVersionRequest {
                message: Some("v2".into()),
                files: vec![text_file("src/a.txt", "v2")],
                ..Default::default()
            },
            &actor,
        )
        .unwrap();
    }
    // Fresh process/state over the same data dir + SQLite file: library is shared/persistent.
    {
        let state = AppState::new(cfg.clone()).unwrap();
        let detail = store::artifact_detail(&state, &id, None).unwrap();
        assert_eq!(detail["latest_version"], 2);
        assert_eq!(detail["artifact"]["name"], "Persisted");
        assert_eq!(detail["artifact"]["version_count"], 2);
        let (_, _, v1) = store::read_file_data(&state, &id, Some(1), "src/a.txt").unwrap();
        let (_, _, v2) = store::read_file_data(&state, &id, Some(2), "src/a.txt").unwrap();
        assert_eq!(v1, b"v1");
        assert_eq!(v2, b"v2");
        let list = store::list_artifacts(&state, &ArtifactFilter::default()).unwrap();
        assert_eq!(list["count"], 1);
        // New versions still allocate correctly after reopen.
        let actor = Actor::agent("run_reopen", "worker-9", "worker");
        let d3 = store::add_version(
            &state,
            &id,
            AddVersionRequest { files: vec![text_file("src/new.txt", "v3")], ..Default::default() },
            &actor,
        )
        .unwrap();
        assert_eq!(d3["version"], 3);
        assert_eq!(d3["version_info"]["run_id"], "run_reopen");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn run_context_summary_is_compact_prioritized_and_truncated() {
    let (state, _cfg, dir) = temp_state("runctx");
    let (asset, _version) = seed_asset(&state, "asset_ctx", "aver_ctx_1");
    let run = seed_run(&state, "run_ctx", vec![asset.id.clone()]);
    let actor = Actor::operator();

    let empty = store::run_context_summary(&state, &run).unwrap();
    assert_eq!(empty["count"], 0);
    assert_eq!(empty["shown"], 0);
    assert_eq!(empty["truncated"], false);
    assert_eq!(empty["artifacts"], json!([]));
    assert!(empty["tools"].as_array().unwrap().iter().any(|t| t == "artifact_materialize"));

    // One asset-linked artifact + 11 unrelated ones.
    let mut linked_req = create_req("Linked to run asset", vec![text_file("a.js", "x")]);
    linked_req.asset_id = Some(asset.id.clone());
    let linked = store::create_artifact(&state, linked_req, &actor).unwrap();
    let linked_id = linked["artifact"]["id"].as_str().unwrap().to_string();
    for i in 0..RUN_CONTEXT_ARTIFACTS + 1 {
        store::create_artifact(
            &state,
            create_req(&format!("Unrelated {i:02}"), vec![text_file("b.js", "y")]),
            &actor,
        )
        .unwrap();
    }
    let summary = store::run_context_summary(&state, &run).unwrap();
    assert_eq!(summary["count"], RUN_CONTEXT_ARTIFACTS + 2);
    assert_eq!(summary["shown"], RUN_CONTEXT_ARTIFACTS);
    assert_eq!(summary["truncated"], true);
    let artifacts = summary["artifacts"].as_array().unwrap();
    assert_eq!(artifacts.len(), RUN_CONTEXT_ARTIFACTS);
    // Asset-linked artifact is prioritized first even though it was not the newest.
    assert_eq!(artifacts[0]["id"], linked_id);
    assert_eq!(artifacts[0]["name"], "Linked to run asset");
    assert!(artifacts[0]["description"].is_string());
    assert!(artifacts[0].get("files").is_none(), "summary must not include file manifests/bodies");
    // Compact: no file body content leaks into the summary.
    let text = summary.to_string();
    assert!(!text.contains("console"), "{text}");
    assert!(text.len() < 20_000, "run_context artifact summary should stay compact: {} bytes", text.len());
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// HTTP router
// ---------------------------------------------------------------------------

async fn spawn_artifacts_server(state: Arc<AppState>) -> (String, tokio::task::JoinHandle<()>) {
    let app = super::http::router().with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn http_router_crud_versions_files_zip_and_errors() {
    let (state, _cfg, dir) = temp_state("http");
    let run = seed_run(&state, "run_http", vec![]);
    let (asset, version) = seed_asset(&state, "asset_http", "aver_http_1");
    let finding = seed_finding(&state, "find_http", &run.id);
    let (base, server) = spawn_artifacts_server(state.clone()).await;
    let client = reqwest::Client::builder().timeout(Duration::from_secs(30)).build().unwrap();

    // Create (text + base64 binary + space in a path + links).
    let create = json!({
        "name": "HTTP Artifact",
        "description": "from http",
        "kind": "decompiled",
        "language": "WAT",
        "tags": ["http", "test"],
        "asset_id": asset.id,
        "asset_version_id": version.id,
        "finding_id": finding.id,
        "message": "v1 via http",
        "files": [
            {"path": "src/hello world.wat", "content": "(module)\n"},
            {"path": "blob.bin", "content_base64": "AAECAw=="}
        ]
    });
    let resp = client.post(format!("{base}/api/code-artifacts")).json(&create).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let created: Value = resp.json().await.unwrap();
    let id = created["artifact"]["id"].as_str().unwrap().to_string();
    assert!(id.starts_with("caf_"));
    assert_eq!(created["latest_version"], 1);
    assert_eq!(created["artifact"]["created_by"], "operator");
    assert_eq!(created["artifact"]["asset"]["id"], "asset_http");
    assert_eq!(created["artifact"]["finding"]["id"], "find_http");
    assert_eq!(created["files"][0]["path"], "blob.bin");
    assert_eq!(created["files"][0]["encoding"], "binary");
    assert_eq!(created["files"][1]["path"], "src/hello world.wat");
    assert_eq!(created["files"][1]["encoding"], "utf-8");

    // List + filters.
    let list: Value = client.get(format!("{base}/api/code-artifacts?asset_id=asset_http&q=hello")).send().await.unwrap().json().await.unwrap();
    assert_eq!(list["count"], 1);
    assert_eq!(list["artifacts"][0]["id"], id);
    let list: Value = client.get(format!("{base}/api/code-artifacts?kind=decompiled&language=wat&tag=HTTp")).send().await.unwrap().json().await.unwrap();
    assert_eq!(list["count"], 1);
    let list: Value = client.get(format!("{base}/api/code-artifacts?finding_id=find_http&run_id=run_http")).send().await.unwrap().json().await.unwrap();
    assert_eq!(list["count"], 1);
    let resp = client.get(format!("{base}/api/code-artifacts?kind=bogus")).send().await.unwrap();
    assert_eq!(resp.status(), 400);
    let err: Value = resp.json().await.unwrap();
    assert!(err["error"].as_str().unwrap().contains("invalid code artifact kind"));

    // Detail + version query.
    let detail: Value = client.get(format!("{base}/api/code-artifacts/{id}")).send().await.unwrap().json().await.unwrap();
    assert_eq!(detail["artifact"]["name"], "HTTP Artifact");
    assert_eq!(detail["version"], 1);
    assert_eq!(detail["files"].as_array().unwrap().len(), 2);
    let resp = client.get(format!("{base}/api/code-artifacts/{id}?version=9")).send().await.unwrap();
    assert_eq!(resp.status(), 404);
    let resp = client.get(format!("{base}/api/code-artifacts/caf_missing")).send().await.unwrap();
    assert_eq!(resp.status(), 404);
    let err: Value = resp.json().await.unwrap();
    assert!(err["error"].as_str().unwrap().contains("unknown code artifact"));

    // Raw text file (encoded path with space) inline; raw binary attachment; download=1.
    let url_text = format!("{base}/api/code-artifacts/{id}/versions/1/files/src/hello%20world.wat");
    let resp = client.get(&url_text).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "text/plain; charset=utf-8");
    let disp = resp.headers()["content-disposition"].to_str().unwrap();
    assert!(disp.starts_with("inline"), "{disp}");
    assert_eq!(resp.headers()["x-code-artifact-version"], "1");
    assert_eq!(resp.text().await.unwrap(), "(module)\n");
    let url_text_dl = format!("{url_text}?download=1");
    let resp = client.get(&url_text_dl).send().await.unwrap();
    let disp = resp.headers()["content-disposition"].to_str().unwrap();
    assert!(disp.starts_with("attachment"), "{disp}");
    assert!(disp.contains("hello world.wat") || disp.contains("hello_world.wat"), "{disp}");
    let url_bin = format!("{base}/api/code-artifacts/{id}/versions/1/files/blob.bin");
    let resp = client.get(&url_bin).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "application/octet-stream");
    let disp = resp.headers()["content-disposition"].to_str().unwrap();
    assert!(disp.starts_with("attachment"), "{disp}");
    assert_eq!(resp.bytes().await.unwrap().as_ref(), &[0, 1, 2, 3]);
    let resp = client.get(format!("{base}/api/code-artifacts/{id}/versions/1/files/nope.txt")).send().await.unwrap();
    assert_eq!(resp.status(), 404);
    let resp = client.get(format!("{base}/api/code-artifacts/{id}/versions/abc/files/blob.bin")).send().await.unwrap();
    assert_eq!(resp.status(), 400);

    // ZIP downloads (latest + explicit version).
    let resp = client.get(format!("{base}/api/code-artifacts/{id}/download")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "application/zip");
    let disp = resp.headers()["content-disposition"].to_str().unwrap();
    assert!(disp.starts_with("attachment") && disp.contains("HTTP-Artifact-v1.zip"), "{disp}");
    let bytes = resp.bytes().await.unwrap();
    let parsed = crate::zip::parse_store_zip(&bytes);
    let names: Vec<&str> = parsed.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["blob.bin", "src/hello world.wat"]);
    assert_eq!(parsed[0].data, vec![0, 1, 2, 3]);
    let resp = client.get(format!("{base}/api/code-artifacts/{id}/versions/1/download")).send().await.unwrap();
    assert_eq!(resp.status(), 200);

    // Add version via HTTP.
    let v2: Value = client
        .post(format!("{base}/api/code-artifacts/{id}/versions"))
        .json(&json!({
            "message": "v2 via http",
            "files": [{"path": "src/hello world.wat", "content": "(module (memory 1))\n"}],
            "remove_paths": ["blob.bin"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v2["latest_version"], 2);
    assert_eq!(v2["version"], 2);
    assert_eq!(v2["files"].as_array().unwrap().len(), 1);
    assert_eq!(v2["files"][0]["path"], "src/hello world.wat");
    let resp = client.get(format!("{base}/api/code-artifacts/{id}/versions/2/files/src/hello%20world.wat")).send().await.unwrap();
    assert_eq!(resp.text().await.unwrap(), "(module (memory 1))\n");
    let resp = client.get(format!("{base}/api/code-artifacts/{id}/versions/1/files/src/hello%20world.wat")).send().await.unwrap();
    assert_eq!(resp.text().await.unwrap(), "(module)\n");
    let resp = client
        .post(format!("{base}/api/code-artifacts/{id}/versions"))
        .json(&json!({"files": [{"path": "src/hello world.wat", "content": "(module (memory 1))\n"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409, "no-op version must be a conflict");
    let err: Value = resp.json().await.unwrap();
    assert!(err["error"].as_str().unwrap().contains("no changes"), "{err}");
    let resp = client.post(format!("{base}/api/code-artifacts/caf_missing/versions")).json(&json!({"files": [{"path": "a", "content": "x"}]})).send().await.unwrap();
    assert_eq!(resp.status(), 404);

    // PATCH metadata + links (null clears links); invalid links are 400/404.
    let patched: Value = client
        .patch(format!("{base}/api/code-artifacts/{id}"))
        .json(&json!({"name": "HTTP Artifact Renamed", "tags": ["renamed"], "asset_id": null, "finding_id": null}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(patched["artifact"]["name"], "HTTP Artifact Renamed");
    assert_eq!(patched["artifact"]["tags"], json!(["renamed"]));
    assert!(patched["artifact"]["asset_id"].is_null());
    assert!(patched["artifact"]["asset_version_id"].is_null());
    assert!(patched["artifact"]["finding_id"].is_null());
    let resp = client.patch(format!("{base}/api/code-artifacts/{id}")).json(&json!({"finding_id": "nope"})).send().await.unwrap();
    assert_eq!(resp.status(), 404);
    let resp = client.patch(format!("{base}/api/code-artifacts/caf_missing")).json(&json!({"name": "x"})).send().await.unwrap();
    assert_eq!(resp.status(), 404);

    // Create validation errors.
    let resp = client.post(format!("{base}/api/code-artifacts")).json(&json!({"name": "No files"})).send().await.unwrap();
    assert_eq!(resp.status(), 400);
    let err: Value = resp.json().await.unwrap();
    assert!(err["error"].as_str().unwrap().contains("at least one file"), "{err}");
    let resp = client
        .post(format!("{base}/api/code-artifacts"))
        .json(&json!({"name": "Bad path", "files": [{"path": "../escape", "content": "x"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let err: Value = resp.json().await.unwrap();
    assert!(err["error"].as_str().unwrap().contains("clean relative path"), "{err}");

    // Delete.
    let deleted: Value = client.delete(format!("{base}/api/code-artifacts/{id}")).send().await.unwrap().json().await.unwrap();
    assert_eq!(deleted["ok"], true);
    assert_eq!(deleted["versions_removed"], 2);
    let resp = client.get(format!("{base}/api/code-artifacts/{id}")).send().await.unwrap();
    assert_eq!(resp.status(), 404);
    let resp = client.delete(format!("{base}/api/code-artifacts/{id}")).send().await.unwrap();
    assert_eq!(resp.status(), 404);

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn blob_paths_are_content_addressed_and_never_under_data_root_escape() {
    let (state, _cfg, dir) = temp_state("paths");
    let actor = Actor::operator();
    let detail = store::create_artifact(&state, create_req("Paths", vec![text_file("a/b.txt", "hello")]), &actor).unwrap();
    let id = detail["artifact"]["id"].as_str().unwrap().to_string();
    let hash = detail["files"][0]["blake3"].as_str().unwrap();
    let expected = state.config.code_artifacts_dir().join("blobs").join(&hash[..2]).join(hash);
    assert!(expected.is_file(), "blob should live under code-artifacts/blobs/<2>/<hash>: {}", expected.display());
    assert!(expected.starts_with(&state.config.code_artifacts_dir()));
    assert!(expected.starts_with(Path::new(&dir)));
    // Store never exposes host paths in errors/details.
    let text = detail.to_string();
    assert!(!text.contains(&dir.to_string_lossy().to_string()), "response leaked host path: {text}");
    let _ = store::delete_artifact(&state, &id);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn tools_dispatch_workspace_path_materialize_and_role_guards() {
    let (state, _cfg, dir) = temp_state("tools");
    let run = seed_run(&state, "run_tool", vec![]);
    let ws = crate::sandbox::workspace_dir(&state.config, &run.id);
    std::fs::create_dir_all(ws.join("work/src")).unwrap();
    std::fs::write(ws.join("work/src/main.js"), "console.log('hi');\n").unwrap();
    std::fs::write(ws.join("work/update.js"), "console.log('v2');\n").unwrap();

    let dispatch = |name: &'static str, role: &'static str, args: Value| {
        let state = state.clone();
        async move { super::tools::dispatch(&state, "run_tool", "worker-1", role, name, &args).await }
    };

    // workspace_path resolves files from the caller run's /workspace without inline bytes.
    let created = dispatch(
        "artifact_create",
        "worker",
        json!({
            "name": "Tool Artifact",
            "kind": "script",
            "language": "JavaScript",
            "message": "from workspace",
            "files": [
                {"path": "src/main.js", "workspace_path": "work/src/main.js"},
                {"path": "pkg/info.json", "content": "{\"ok\":true}"}
            ]
        }),
    )
    .await
    .unwrap();
    let id = created["artifact"]["id"].as_str().unwrap().to_string();
    assert_eq!(created["artifact"]["created_by"], "agent");
    assert_eq!(created["artifact"]["created_run_id"], "run_tool");
    assert_eq!(created["artifact"]["created_agent_id"], "worker-1");
    assert_eq!(created["artifact"]["created_agent_role"], "worker");
    let files: Vec<&str> = created["files"].as_array().unwrap().iter().map(|f| f["path"].as_str().unwrap()).collect();
    assert_eq!(files, vec!["pkg/info.json", "src/main.js"]);
    let (_, _, bytes) = store::read_file_data(&state, &id, None, "src/main.js").unwrap();
    assert_eq!(bytes, b"console.log('hi');\n");

    // artifact_get with path + byte slices.
    let slice = dispatch(
        "artifact_get",
        "worker",
        json!({"artifact_id": id, "path": "src/main.js", "offset": 0, "limit": 8}),
    )
    .await
    .unwrap();
    assert_eq!(slice["content"], "console.");
    assert_eq!(slice["truncated"], true);
    assert_eq!(slice["next_offset"], 8);
    assert_eq!(slice["size"], 19);
    let rest = dispatch(
        "artifact_get",
        "worker",
        json!({"artifact_id": id, "path": "src/main.js", "offset": 8}),
    )
    .await
    .unwrap();
    assert_eq!(rest["content"], "log('hi');\n");
    assert_eq!(rest["truncated"], false);
    assert!(rest["next_offset"].is_null());
    let bad_offset = dispatch(
        "artifact_get",
        "worker",
        json!({"artifact_id": id, "path": "src/main.js", "offset": 999}),
    )
    .await
    .unwrap_err();
    assert!(bad_offset.contains("beyond the end"), "{bad_offset}");
    let detail = dispatch("artifact_get", "worker", json!({"artifact_id": id})).await.unwrap();
    assert_eq!(detail["latest_version"], 1);
    assert_eq!(detail["files"].as_array().unwrap().len(), 2);
    let listed = dispatch("artifact_list", "worker", json!({"q": "Tool Artifact"})).await.unwrap();
    assert_eq!(listed["count"], 1);

    // artifact_version_add from a workspace file.
    let v2 = dispatch(
        "artifact_version_add",
        "worker",
        json!({
            "artifact_id": id,
            "message": "v2 from workspace",
            "files": [{"path": "src/main.js", "workspace_path": "work/update.js"}]
        }),
    )
    .await
    .unwrap();
    assert_eq!(v2["version"], 2);
    let (_, _, updated) = store::read_file_data(&state, &id, None, "src/main.js").unwrap();
    assert_eq!(updated, b"console.log('v2');\n");

    // artifact_update metadata through the tool surface.
    let upd = dispatch(
        "artifact_update",
        "worker",
        json!({"artifact_id": id, "description": "updated via tool", "tags": ["tool"]}),
    )
    .await
    .unwrap();
    assert_eq!(upd["artifact"]["description"], "updated via tool");
    assert_eq!(upd["artifact"]["tags"], json!(["tool"]));

    // artifact_materialize: default target, overwrite guard, custom dir, escape rejection.
    let mat = dispatch("artifact_materialize", "worker", json!({"artifact_id": id})).await.unwrap();
    assert_eq!(mat["version"], 2);
    let default_target = format!("artifacts/{id}-v2");
    assert_eq!(mat["target_dir"], default_target);
    let dest = ws.join(&default_target).join("src/main.js");
    assert_eq!(std::fs::read(&dest).unwrap(), b"console.log('v2');\n");
    assert!(mat["workspace_paths"].as_array().unwrap().iter().any(|p| p.as_str().unwrap().ends_with("src/main.js")));
    // The response must not leak the host workspace path.
    assert!(!mat.to_string().contains(&ws.to_string_lossy().to_string()));
    let exists_err = dispatch("artifact_materialize", "worker", json!({"artifact_id": id}))
        .await
        .unwrap_err();
    assert!(exists_err.contains("already exists"), "{exists_err}");
    let overwritten = dispatch(
        "artifact_materialize",
        "worker",
        json!({"artifact_id": id, "overwrite": true}),
    )
    .await
    .unwrap();
    assert_eq!(overwritten["overwrite"], true);
    let custom = dispatch(
        "artifact_materialize",
        "worker",
        json!({"artifact_id": id, "version": 1, "target_dir": "custom/dir"}),
    )
    .await
    .unwrap();
    assert_eq!(custom["version"], 1);
    assert_eq!(custom["target_dir"], "custom/dir");
    assert_eq!(std::fs::read(ws.join("custom/dir/src/main.js")).unwrap(), b"console.log('hi');\n");
    for bad_target in ["../escape", "/etc/passwd", "a/../../b"] {
        let err = dispatch(
            "artifact_materialize",
            "worker",
            json!({"artifact_id": id, "target_dir": bad_target, "overwrite": true}),
        )
        .await
        .unwrap_err();
        assert!(err.contains("target_dir") || err.contains("clean relative"), "{bad_target}: {err}");
    }
    // Symlink inside the workspace may not be traversed.
    #[cfg(unix)]
    {
        let outside = dir.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, ws.join("link")).unwrap();
        let err = dispatch(
            "artifact_materialize",
            "worker",
            json!({"artifact_id": id, "target_dir": "link", "overwrite": true}),
        )
        .await
        .unwrap_err();
        assert!(err.contains("symlinks are not allowed"), "{err}");
        assert!(!outside.join("src").exists());
    }

    // Invalid workspace_path inputs.
    let err = dispatch(
        "artifact_create",
        "worker",
        json!({"name": "Missing file", "files": [{"path": "x.js", "workspace_path": "work/nope.js"}]}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("workspace file not found"), "{err}");
    let err = dispatch(
        "artifact_create",
        "worker",
        json!({"name": "Escape", "files": [{"path": "x.js", "workspace_path": "../secret"}]}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("clean relative path") || err.contains("no '..'") || err.contains("workspace_path") || err.contains("clean relative"), "{err}");
    let err = dispatch(
        "artifact_create",
        "worker",
        json!({"name": "Both", "files": [{"path": "x.js", "content": "x", "workspace_path": "work/update.js"}]}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("not both"), "{err}");

    // Role guards (defense in depth in dispatch; policy also enforces these).
    let err = dispatch("artifact_list", "retester", json!({})).await.unwrap_err();
    assert!(err.contains("clean-room retesters may not use code artifact tools"), "{err}");
    let err = dispatch("artifact_create", "goals", json!({"name": "x", "files": [{"path": "a", "content": "x"}]}))
        .await
        .unwrap_err();
    assert!(err.contains("goals agents are read-only"), "{err}");
    let ok = dispatch("artifact_list", "goals", json!({})).await.unwrap();
    assert_eq!(ok["count"], 1);

    let _ = std::fs::remove_dir_all(&dir);
}
