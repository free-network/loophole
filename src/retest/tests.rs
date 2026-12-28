//! Unit tests for the retest system.
//!
//! Everything runs against isolated temp data dirs (`/tmp/lp-retest-*`); no test touches the
//! live workbench data dir (`data/`), the live server on `:8787`, or the live Freenet node on
//! `:7509`. The temp config points `freenet_binary` at a nonexistent path and leaves the
//! subnet sidecar unstarted, so import/spawn paths fail fast without side effects. Runner
//! tests use findings with no resolvable target (they fail before any testnet creation).

use super::runner::{
    active_retest_for_finding, apply_retest_verdict, cancel_retest, list_retests_view, parse_mode,
    resolve_target, retest_view, start_retest, start_retest_created, RetestFilters,
    StartRetestRequest,
};
use super::tools;
use crate::config::Config;
use crate::model::*;
use crate::presets;
use crate::state::AppState;
use serde_json::{json, Value};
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
        "/tmp/lp-retest-{tag}-{}-{n}-{nanos}",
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
    cfg.subnet_bin = dir.join("no-subnet-bin").to_string_lossy().to_string();
    cfg.crate_cache_dir = dir.join("crate-cache");
    cfg.assets_dir = crate::config::manifest_dir().join("assets");
    f(&mut cfg);
    let state = AppState::new(cfg).unwrap();
    (state, dir)
}

fn temp_state(tag: &str) -> (Arc<AppState>, PathBuf) {
    temp_state_with(tag, |_| {})
}

fn seeded_state(tag: &str) -> (Arc<AppState>, PathBuf) {
    let (state, dir) = temp_state(tag);
    presets::seed(&state).unwrap();
    crate::assets::ensure_seeded(&state).unwrap();
    (state, dir)
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn make_finding(
    state: &AppState,
    id: &str,
    run_id: Option<&str>,
    status: FindingStatus,
    severity: Severity,
) -> Finding {
    let now = now_iso();
    let f = Finding {
        id: id.into(),
        vector_id: None,
        code: "TEST-001".into(),
        run_id: run_id.map(ToString::to_string),
        instance_id: None,
        title: format!("Finding {id}"),
        severity,
        class: VectorClass::DataIntegrity,
        confidence: Confidence::High,
        status,
        target: "test-target".into(),
        summary: "test summary".into(),
        root_cause: "test root cause".into(),
        exploit_steps: vec!["test step".into()],
        evidence_ids: Vec::new(),
        remediation: "test remediation".into(),
        details: json!({}),
        tags: Vec::new(),
        created_at: now.clone(),
        updated_at: now,
        source: Some("test".into()),
        asset_ids: Vec::new(),
    };
    state.db.save_finding(&f).unwrap();
    f
}

fn make_asset(state: &AppState, id: &str, name: &str, kind: AssetKind) -> Asset {
    let now = now_iso();
    let a = Asset {
        id: id.into(),
        name: name.into(),
        kind,
        description: format!("{name} description"),
        tags: vec![],
        metadata: json!({}),
        created_at: now.clone(),
        updated_at: now,
    };
    state.db.save_asset(&a).unwrap();
    a
}

fn make_version(
    state: &AppState,
    id: &str,
    asset_id: &str,
    label: &str,
    artifact_id: Option<&str>,
) -> AssetVersion {
    let v = AssetVersion {
        id: id.into(),
        asset_id: asset_id.into(),
        label: label.into(),
        source: "fixed".into(),
        artifact_id: artifact_id.map(ToString::to_string),
        wasm_sha256: "wasmsha".into(),
        code_hash_hex: "aa".repeat(32),
        code_hash_b58: "codeb58".into(),
        wasm_len: 1234,
        params_hex: Some("cafe".into()),
        default_state_hex: None,
        notes: String::new(),
        metadata: json!({}),
        created_at: now_iso(),
    };
    state.db.save_asset_version(&v).unwrap();
    v
}

fn make_testnet(state: &AppState, id: &str, name: &str) -> Testnet {
    let now = now_iso();
    let t = Testnet {
        id: id.into(),
        name: name.into(),
        status: TestnetStatus::Running,
        gateways: 1,
        peers: 2,
        binary: "freenet".into(),
        run_root: None,
        created_at: now.clone(),
        started_at: Some(now),
        stopped_at: None,
        error: None,
        nodes: vec![NodeInfo {
            index: 0,
            role: "gateway".into(),
            id: "node0".into(),
            ws_url: "ws://127.0.0.1:41234/v1/contract/command".into(),
            network_port: 42234,
            data_dir: "/tmp/lp-retest-node0".into(),
            log_path: "/tmp/lp-retest-node0.log".into(),
            alive: true,
            hosted: vec![],
        }],
        restart_count: 0,
        last_restarted_at: None,
    };
    state.db.save_testnet(&t).unwrap();
    t
}

fn make_instance(
    state: &AppState,
    id: &str,
    testnet_id: &str,
    name: &str,
) -> ContractInstance {
    let i = ContractInstance {
        id: id.into(),
        artifact_id: "art_test".into(),
        testnet_id: testnet_id.into(),
        name: name.into(),
        kind: "calliope_board".into(),
        instance_id_b58: "instb58".into(),
        code_hash_hex: "aa".repeat(32),
        params_hex: "cafe".into(),
        imported_nodes: vec![0],
        state_hash: Some("statehash123".into()),
        state_len: Some(55),
        created_at: now_iso(),
        metadata: json!({}),
    };
    state.db.save_instance(&i).unwrap();
    i
}

fn make_deployment(
    state: &AppState,
    id: &str,
    asset_id: &str,
    version_id: Option<&str>,
    testnet_id: &str,
    instance_id: &str,
) -> AssetDeployment {
    let d = AssetDeployment {
        id: id.into(),
        asset_id: asset_id.into(),
        version_id: version_id.map(ToString::to_string),
        environment: "lab".into(),
        testnet_id: Some(testnet_id.into()),
        instance_id: Some(instance_id.into()),
        contract_key: None,
        params_hex: Some("cafe".into()),
        state_hash: Some("statehash123".into()),
        state_len: Some(55),
        node_url: None,
        notes: "deployment notes".into(),
        created_at: now_iso(),
    };
    state.db.save_asset_deployment(&d).unwrap();
    d
}

fn make_evidence(
    state: &AppState,
    label: &str,
    content_type: &str,
    bytes: &[u8],
    run_id: Option<&str>,
    metadata: Value,
) -> Evidence {
    state
        .store_evidence(
            run_id,
            None,
            &EvidenceDraft {
                kind: EvidenceKind::Note,
                label: label.into(),
                content_type: content_type.into(),
                bytes: bytes.to_vec(),
                metadata,
            },
        )
        .unwrap()
}

fn base_retest(id: &str, finding_id: &str, mode: RetestMode, status: RetestStatus) -> Retest {
    Retest {
        id: id.into(),
        finding_id: finding_id.into(),
        mode,
        status,
        created_at: now_iso(),
        ..Default::default()
    }
}

fn result_args(
    retest_id: &str,
    verdict: &str,
    summary: &str,
    negative_control: Option<&str>,
    evidence_ids: &[&str],
) -> Value {
    let mut m = serde_json::Map::new();
    m.insert("retest_id".into(), json!(retest_id));
    m.insert("verdict".into(), json!(verdict));
    m.insert("summary".into(), json!(summary));
    if let Some(n) = negative_control {
        m.insert("negative_control".into(), json!(n));
    }
    if !evidence_ids.is_empty() {
        m.insert("evidence_ids".into(), json!(evidence_ids));
    }
    Value::Object(m)
}

struct CleanFixture {
    state: Arc<AppState>,
    #[allow(dead_code)]
    dir: PathBuf,
    finding_id: String,
    retest_id: String,
    asset_id: String,
    version_id: String,
    deployment_id: String,
    testnet_id: String,
    instance_id: String,
    evidence_text_id: String,
    evidence_bin_id: String,
    agent_id: String,
    run_id: Option<String>,
}

/// Build a full clean-room retest scenario: asset/version/deployment/testnet/instance,
/// a finding whose writeup fields all carry `*_LEAKMARK` markers, two evidence records
/// (UTF-8 text + binary), and a running clean-room retest with a redacted-safe `before`.
fn clean_room_fixture(
    tag: &str,
    finding_id: &str,
    retest_id: &str,
    agent_id: &str,
    run_id: Option<&str>,
    vector_id: Option<&str>,
) -> CleanFixture {
    let (state, dir) = temp_state(tag);
    let asset = make_asset(&state, "asset_testboard", "Test Board", AssetKind::Utility);
    let mut version = make_version(
        &state,
        "aver_testboard_fixed",
        &asset.id,
        "fixed-1",
        Some("art_test"),
    );
    version.notes = "VERSION_NOTES_LEAKMARK".into();
    version.metadata = json!({"secret": "VERSION_META_LEAKMARK"});
    state.db.save_asset_version(&version).unwrap();
    let testnet = make_testnet(&state, "tn_retest", "retest TEST-001");
    let instance = make_instance(&state, "inst_retest", &testnet.id, "retest instance");
    let deployment = make_deployment(
        &state,
        "adep_retest",
        &asset.id,
        Some(&version.id),
        &testnet.id,
        &instance.id,
    );
    let ev_text = make_evidence(
        &state,
        "oracle request",
        "text/plain; charset=utf-8",
        b"oracle request bytes: GET /state",
        Some("oracle_run_1"),
        json!({}),
    );
    let ev_bin = make_evidence(
        &state,
        "oracle response",
        "application/octet-stream",
        &[0xff, 0x00, 0x01, 0xfe, 0x42],
        Some("oracle_run_1"),
        json!({}),
    );
    let now = now_iso();
    let finding = Finding {
        id: finding_id.into(),
        vector_id: vector_id.map(ToString::to_string),
        code: "TEST-001".into(),
        run_id: run_id.map(ToString::to_string),
        instance_id: None,
        title: "TITLE_LEAKMARK finding title".into(),
        severity: Severity::High,
        class: VectorClass::DataIntegrity,
        confidence: Confidence::High,
        status: FindingStatus::Confirmed,
        target: "TARGET_LEAKMARK target".into(),
        summary: "SUMMARY_LEAKMARK finding summary".into(),
        root_cause: "ROOT_LEAKMARK root cause".into(),
        exploit_steps: vec!["STEP_LEAKMARK exploit step".into()],
        evidence_ids: vec![ev_text.id.clone(), ev_bin.id.clone()],
        remediation: "REMED_LEAKMARK remediation".into(),
        details: json!({
            "notes": "DETAILS_NOTES_LEAKMARK",
            "report": "REPORT_LEAKMARK",
        }),
        tags: vec!["TAG_LEAKMARK".into()],
        created_at: now.clone(),
        updated_at: now.clone(),
        source: Some("test".into()),
        asset_ids: vec![asset.id.clone()],
    };
    state.db.save_finding(&finding).unwrap();
    state
        .db
        .link_evidence_to_finding(&finding.evidence_ids, &finding.id)
        .unwrap();
    let retest = Retest {
        id: retest_id.into(),
        finding_id: finding_id.into(),
        mode: RetestMode::CleanRoom,
        status: RetestStatus::Running,
        verdict: None,
        asset_id: Some(asset.id.clone()),
        version_id: Some(version.id.clone()),
        deployment_id: Some(deployment.id.clone()),
        testnet_id: Some(testnet.id.clone()),
        instance_id: Some(instance.id.clone()),
        agent_id: Some(agent_id.into()),
        run_id: None,
        summary: "RETEST_SUMMARY_LEAKMARK".into(),
        notes: "RETEST_NOTES_LEAKMARK".into(),
        negative_control: Some("RETEST_NEG_LEAKMARK".into()),
        evidence_ids: Vec::new(),
        before: json!({"marker": "BEFORE_LEAKMARK"}),
        after: json!({"marker": "AFTER_LEAKMARK"}),
        error: None,
        created_by: Some("operator:api".into()),
        created_at: now.clone(),
        started_at: Some(now),
        finished_at: None,
    };
    state.db.save_retest(&retest).unwrap();
    CleanFixture {
        state,
        dir,
        finding_id: finding_id.into(),
        retest_id: retest_id.into(),
        asset_id: asset.id,
        version_id: version.id,
        deployment_id: deployment.id,
        testnet_id: testnet.id,
        instance_id: instance.id,
        evidence_text_id: ev_text.id,
        evidence_bin_id: ev_bin.id,
        agent_id: agent_id.into(),
        run_id: run_id.map(ToString::to_string),
    }
}

impl CleanFixture {
    fn tenant(&self) -> String {
        format!("retest:{}", self.retest_id)
    }
    fn caller_run(&self) -> &str {
        self.run_id.as_deref().unwrap_or("")
    }
    async fn record(&self, args: Value) -> Result<Value, String> {
        tools::dispatch(
            &self.state,
            self.caller_run(),
            &self.agent_id,
            "retester",
            Some(&self.tenant()),
            "retest_record_result",
            &args,
        )
        .await
    }
}

async fn wait_terminal(state: &AppState, retest_id: &str, max_ms: u64) -> Retest {
    let deadline = std::time::Instant::now() + Duration::from_millis(max_ms);
    loop {
        let r = state.db.get_retest(retest_id).unwrap().unwrap();
        if r.status.is_terminal() || std::time::Instant::now() >= deadline {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

fn as_str_vec(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Mode parsing / request deserialization
// ---------------------------------------------------------------------------

#[test]
fn mode_parsing_and_request_deserialization() {
    for (raw, want) in [
        ("fix", RetestMode::Fix),
        ("regression", RetestMode::Fix),
        (" FIX ", RetestMode::Fix),
        ("clean_room", RetestMode::CleanRoom),
        ("clean-room", RetestMode::CleanRoom),
        ("cleanroom", RetestMode::CleanRoom),
        (" Clean-Room ", RetestMode::CleanRoom),
        ("auto_clean_room", RetestMode::AutoCleanRoom),
        ("auto", RetestMode::AutoCleanRoom),
    ] {
        assert_eq!(parse_mode(raw).unwrap(), want, "parse_mode({raw:?})");
    }
    for bad in ["", "bogus", "clean room"] {
        assert!(parse_mode(bad).is_err(), "parse_mode({bad:?}) should fail");
    }
    let def = StartRetestRequest::default();
    assert_eq!(def.mode, RetestMode::Fix);
    let req: StartRetestRequest = serde_json::from_value(json!({"finding_id": "f1"})).unwrap();
    assert_eq!(req.mode, RetestMode::Fix);
    assert_eq!(req.finding_id, "f1");
    assert!(req.version_id.is_none() && req.deployment_id.is_none() && req.asset_id.is_none());
    assert!(req.testnet_id.is_none() && req.notes.is_none() && req.created_by.is_none());
    let req: StartRetestRequest = serde_json::from_value(
        json!({"finding_id": "f1", "mode": "clean-room", "version_id": "aver_1", "notes": "n"}),
    )
    .unwrap();
    assert_eq!(req.mode, RetestMode::CleanRoom);
    assert_eq!(req.version_id.as_deref(), Some("aver_1"));
    assert_eq!(req.notes.as_deref(), Some("n"));
    let req: StartRetestRequest =
        serde_json::from_value(json!({"finding_id": "f1", "mode": "auto"})).unwrap();
    assert_eq!(req.mode, RetestMode::AutoCleanRoom);
    let req: StartRetestRequest =
        serde_json::from_value(json!({"finding_id": "f1", "mode": "regression"})).unwrap();
    assert_eq!(req.mode, RetestMode::Fix);
    assert!(
        serde_json::from_value::<StartRetestRequest>(json!({"finding_id": "f1", "mode": "bogus"}))
            .is_err()
    );
    assert!(serde_json::from_value::<StartRetestRequest>(
        json!({"finding_id": "f1", "mode": 7})
    )
    .is_err());
}

// ---------------------------------------------------------------------------
// Tool specs
// ---------------------------------------------------------------------------

#[test]
fn tool_specs_are_complete_and_sane() {
    let names = tools::tool_names();
    assert_eq!(names.len(), 6);
    let mut expect = vec![
        "retest_start",
        "retest_list",
        "retest_get",
        "retest_cancel",
        "retest_context",
        "retest_record_result",
    ];
    let mut got = names.to_vec();
    expect.sort_unstable();
    got.sort_unstable();
    assert_eq!(got, expect);
    let specs = tools::tool_specs();
    assert_eq!(specs.len(), 6);
    let find = |n: &str| {
        specs
            .iter()
            .find(|(name, _, _)| name == n)
            .unwrap_or_else(|| panic!("missing spec {n}"))
    };
    for (name, desc, schema) in &specs {
        assert!(names.contains(&name.as_str()), "unexpected spec {name}");
        assert!(!desc.trim().is_empty(), "empty description for {name}");
        assert_eq!(schema["type"], "object", "{name} schema type");
        assert_eq!(
            schema["additionalProperties"],
            json!(false),
            "{name} additionalProperties"
        );
        let props = schema["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("{name} missing properties"));
        assert!(!props.contains_key("_display"), "{name} must not define _display");
        assert!(!props.contains_key("_reason"), "{name} must not define _reason");
        if let Some(required) = schema.get("required").and_then(Value::as_array) {
            for r in required {
                let r = r.as_str().unwrap();
                assert!(
                    props.contains_key(r),
                    "{name} required field {r} not in properties"
                );
            }
        }
    }
    // retest_start
    let (_, _, start) = find("retest_start");
    assert_eq!(start["required"], json!(["finding_id"]));
    assert_eq!(
        start["properties"]["mode"]["enum"],
        json!(["fix", "clean_room"])
    );
    assert_eq!(start["properties"]["mode"]["default"], json!("fix"));
    for k in ["version_id", "deployment_id", "asset_id", "testnet_id", "notes"] {
        assert_eq!(start["properties"][k]["type"], "string", "start.{k}");
    }
    // retest_list
    let (_, _, list) = find("retest_list");
    assert_eq!(list["properties"]["limit"]["type"], "integer");
    assert_eq!(list["properties"]["limit"]["minimum"], json!(1));
    assert_eq!(list["properties"]["limit"]["maximum"], json!(100));
    assert_eq!(list["properties"]["limit"]["default"], json!(20));
    // retest_get / retest_cancel / retest_context
    for n in ["retest_get", "retest_cancel", "retest_context"] {
        let (_, _, s) = find(n);
        assert_eq!(s["required"], json!(["retest_id"]), "{n} required");
    }
    // retest_record_result
    let (_, rec_desc, rec) = find("retest_record_result");
    let req = rec["required"].as_array().unwrap();
    for k in ["retest_id", "verdict", "summary"] {
        assert!(
            req.iter().any(|x| x == &json!(k)),
            "record_result missing required {k}"
        );
    }
    assert!(
        !req.iter().any(|x| x == &json!("negative_control")),
        "negative_control must stay optional in schema (enforced per-verdict at runtime)"
    );
    assert!(
        !req.iter().any(|x| x == &json!("evidence_ids")),
        "evidence_ids must stay optional in schema"
    );
    assert_eq!(rec["properties"]["verdict"]["type"], "string");
    assert_eq!(
        rec["properties"]["verdict"]["enum"],
        json!(["reproduced", "fixed", "inconclusive"])
    );
    assert_eq!(rec["properties"]["evidence_ids"]["type"], "array");
    assert_eq!(rec["properties"]["evidence_ids"]["items"]["type"], "string");
    assert_eq!(rec["properties"]["negative_control"]["type"], "string");
    assert!(rec_desc.contains("negative_control"));
    assert!(rec_desc.contains("reproduced"));
    let (_, ctx_desc, _) = find("retest_context");
    assert!(ctx_desc.contains("does NOT contain the finding title"));
    let (_, start_desc, _) = find("retest_start");
    assert!(start_desc.contains("auto_clean_room") || start_desc.contains("Auto clean-room"));
}

// ---------------------------------------------------------------------------
// Clean-room context redaction + ownership
// ---------------------------------------------------------------------------

#[tokio::test]
async fn context_redacts_finding_writeup_and_exposes_target() {
    let fx = clean_room_fixture(
        "ctx",
        "finding_ctx",
        "retest_ctx",
        "agent_ret",
        Some("run_secret"),
        Some("calliope.board-metadata-spoof"),
    );
    let ctx = tools::dispatch(
        &fx.state,
        "run_secret",
        "agent_ret",
        "retester",
        Some(&fx.tenant()),
        "retest_context",
        &json!({"retest_id": fx.retest_id}),
    )
    .await
    .expect("retest_context");
    let text = ctx.to_string();
    assert!(
        !text.contains("LEAKMARK"),
        "retest_context leaked a finding/retest writeup field: {text}"
    );
    for marker in [
        "TITLE_LEAKMARK",
        "SUMMARY_LEAKMARK",
        "ROOT_LEAKMARK",
        "REMED_LEAKMARK",
        "STEP_LEAKMARK",
        "TARGET_LEAKMARK",
        "TAG_LEAKMARK",
        "DETAILS_NOTES_LEAKMARK",
        "REPORT_LEAKMARK",
        "VERSION_NOTES_LEAKMARK",
        "VERSION_META_LEAKMARK",
        "DEPLOY_NOTES_LEAKMARK",
        "RETEST_NOTES_LEAKMARK",
        "RETEST_SUMMARY_LEAKMARK",
        "RETEST_NEG_LEAKMARK",
        "BEFORE_LEAKMARK",
        "AFTER_LEAKMARK",
    ] {
        assert!(!text.contains(marker), "context leaked {marker}");
    }

    assert_eq!(ctx["retest_id"], "retest_ctx");
    assert_eq!(ctx["mode"], "clean_room");
    assert_eq!(ctx["status"], "running");
    assert_eq!(ctx["asset"]["id"], "asset_testboard");
    assert_eq!(ctx["asset"]["name"], "Test Board");
    assert_eq!(ctx["asset"]["kind"], "utility");
    assert_eq!(ctx["version"]["id"], "aver_testboard_fixed");
    assert_eq!(ctx["version"]["label"], "fixed-1");
    assert_eq!(ctx["version"]["source"], "fixed");
    assert_eq!(ctx["version"]["params_hex"], "cafe");
    assert_eq!(ctx["version"]["code_hash_b58"], "codeb58");
    assert_eq!(ctx["version"]["wasm_len"], 1234);
    assert!(ctx["version"].get("notes").is_none(), "version notes leaked");
    assert!(ctx["version"].get("metadata").is_none(), "version metadata leaked");
    assert_eq!(ctx["deployment"]["id"], "adep_retest");
    assert_eq!(ctx["deployment"]["environment"], "lab");
    assert_eq!(ctx["deployment"]["testnet_id"], "tn_retest");
    assert_eq!(ctx["deployment"]["instance_id"], "inst_retest");
    assert_eq!(ctx["deployment"]["state_hash"], "statehash123");
    assert_eq!(ctx["deployment"]["state_len"], 55);
    assert!(ctx["deployment"].get("notes").is_none(), "deployment notes leaked");
    assert_eq!(ctx["testnet"]["id"], "tn_retest");
    assert_eq!(ctx["testnet"]["status"], "running");
    assert_eq!(ctx["testnet"]["nodes"][0]["index"], 0);
    assert_eq!(ctx["testnet"]["nodes"][0]["role"], "gateway");
    assert_eq!(ctx["testnet"]["nodes"][0]["ws_port"], 41234);
    assert_eq!(
        ctx["testnet"]["nodes"][0]["ws_url"],
        "ws://127.0.0.1:41234/v1/contract/command"
    );
    assert_eq!(ctx["instance"]["id"], "inst_retest");
    assert_eq!(ctx["instance"]["instance_id_b58"], "instb58");
    assert_eq!(ctx["instance"]["state_hash"], "statehash123");
    assert_eq!(ctx["instance"]["state_len"], 55);
    assert_eq!(ctx["target"]["testnet_id"], "tn_retest");
    assert_eq!(ctx["target"]["instance_id"], "inst_retest");
    assert_eq!(ctx["target"]["vector_id"], "calliope.board-metadata-spoof");
    assert_eq!(ctx["vectors"][0]["id"], "calliope.board-metadata-spoof");
    assert_eq!(ctx["vectors"][0]["code"], "FDA-C-06");
    assert!(!ctx["vectors"][0]["targets"].as_array().unwrap().is_empty());
    // Evidence previews: text is UTF-8, binary is a hex prefix + sha256; no metadata/path.
    let evs = ctx["evidence"].as_array().unwrap();
    assert_eq!(evs.len(), 2, "both linked evidence records included");
    let text_ev = evs
        .iter()
        .find(|e| e["id"] == fx.evidence_text_id)
        .expect("text evidence present");
    assert_eq!(text_ev["content"]["encoding"], "utf8");
    assert!(text_ev["content"]["preview"]
        .as_str()
        .unwrap()
        .contains("oracle request bytes"));
    assert_eq!(text_ev["content"]["truncated"], json!(false));
    assert!(text_ev.get("metadata").is_none());
    assert!(text_ev.get("path").is_none());
    assert!(!text_ev["sha256"].as_str().unwrap().is_empty());
    let bin_ev = evs
        .iter()
        .find(|e| e["id"] == fx.evidence_bin_id)
        .expect("binary evidence present");
    assert_eq!(bin_ev["content"]["encoding"], "hex");
    assert_eq!(bin_ev["content"]["preview"], "ff0001fe42");
    let constraints = ctx["constraints"].as_array().unwrap();
    assert_eq!(constraints.len(), 5);
    let joined = constraints
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(joined.contains("never touch the live node on :7509"));
    assert!(joined.contains("Negative/baseline control is required"));
    assert!(ctx["instructions"]
        .as_str()
        .unwrap()
        .contains("retest_record_result"));
    assert!(ctx["instructions"].as_str().unwrap().contains(":7509"));
}

#[tokio::test]
async fn context_enforces_retester_tenant_and_agent_ownership() {
    let fx = clean_room_fixture(
        "ctx-own",
        "finding_own",
        "retest_own",
        "agent_ret",
        Some("run_secret"),
        Some("calliope.board-metadata-spoof"),
    );
    let tid = fx.tenant();
    let id = fx.retest_id.clone();
    // wrong role
    let err = tools::dispatch(
        &fx.state,
        "run_secret",
        "agent_ret",
        "worker",
        Some(&tid),
        "retest_context",
        &json!({"retest_id": id}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("only available to the clean-room retester"), "err: {err}");
    // wrong agent
    let err = tools::dispatch(
        &fx.state,
        "run_secret",
        "agent_other",
        "retester",
        Some(&tid),
        "retest_context",
        &json!({"retest_id": id}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("not the retester assigned"), "err: {err}");
    // wrong tenant
    let err = tools::dispatch(
        &fx.state,
        "run_secret",
        "agent_ret",
        "retester",
        Some("retest:retest_other"),
        "retest_context",
        &json!({"retest_id": id}),
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("is not this clean-room retester's retest"),
        "err: {err}"
    );
    // non-retest tenant
    let err = tools::dispatch(
        &fx.state,
        "run_secret",
        "agent_ret",
        "retester",
        Some("run_secret"),
        "retest_context",
        &json!({"retest_id": id}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("retest:<id> tenant"), "err: {err}");
    // wrong retest id argument; errors never echo finding writeup
    let err = tools::dispatch(
        &fx.state,
        "run_secret",
        "agent_ret",
        "retester",
        Some(&tid),
        "retest_context",
        &json!({"retest_id": "retest_other"}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("unknown retest"), "err: {err}");
    assert!(!err.contains("LEAKMARK"), "error leaked finding writeup: {err}");
    // fix-mode retest is rejected
    let mut fix = base_retest(
        "retest_fixmode",
        &fx.finding_id,
        RetestMode::Fix,
        RetestStatus::Running,
    );
    fix.agent_id = Some("agent_ret".into());
    fx.state.db.save_retest(&fix).unwrap();
    let err = tools::dispatch(
        &fx.state,
        "run_secret",
        "agent_ret",
        "retester",
        Some("retest:retest_fixmode"),
        "retest_context",
        &json!({"retest_id": "retest_fixmode"}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("not a clean-room retest"), "err: {err}");
    assert!(!err.contains("LEAKMARK"));
    // terminal retest is rejected
    let mut done = base_retest(
        "retest_done",
        &fx.finding_id,
        RetestMode::CleanRoom,
        RetestStatus::Completed,
    );
    done.agent_id = Some("agent_ret".into());
    fx.state.db.save_retest(&done).unwrap();
    let err = tools::dispatch(
        &fx.state,
        "run_secret",
        "agent_ret",
        "retester",
        Some("retest:retest_done"),
        "retest_context",
        &json!({"retest_id": "retest_done"}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("no longer active"), "err: {err}");
    // No agent recorded yet (spawn race): matching tenant + retester role is enough.
    let mut race = base_retest(
        "retest_race",
        &fx.finding_id,
        RetestMode::CleanRoom,
        RetestStatus::Running,
    );
    race.asset_id = Some(fx.asset_id.clone());
    race.version_id = Some(fx.version_id.clone());
    race.deployment_id = Some(fx.deployment_id.clone());
    race.testnet_id = Some(fx.testnet_id.clone());
    race.instance_id = Some(fx.instance_id.clone());
    fx.state.db.save_retest(&race).unwrap();
    let race_ctx = tools::dispatch(
        &fx.state,
        "run_secret",
        "agent_new",
        "retester",
        Some("retest:retest_race"),
        "retest_context",
        &json!({"retest_id": "retest_race"}),
    )
    .await
    .expect("context allowed for the tenant's retest before agent_id is recorded");
    assert_eq!(race_ctx["retest_id"], "retest_race");
}

// ---------------------------------------------------------------------------
// Context evidence from the oracle finding (agent vector_run copies)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn context_and_record_result_include_oracle_finding_evidence() {
    let (state, _dir) = temp_state("oracle-ev");
    let asset = make_asset(&state, "asset_calliope_board", "Calliope Board", AssetKind::Utility);
    let version = make_version(
        &state,
        "aver_board_preset",
        &asset.id,
        "preset",
        Some("preset-calliope-board-general"),
    );
    let testnet = make_testnet(&state, "tn_o", "retest oracle");
    let instance = make_instance(&state, "inst_o", &testnet.id, "retest oracle inst");
    let deployment = make_deployment(
        &state,
        "adep_o",
        &asset.id,
        Some(&version.id),
        &testnet.id,
        &instance.id,
    );
    let now = now_iso();
    let oracle_finding = Finding {
        id: "finding_oracle_raw".into(),
        vector_id: Some("calliope.board-metadata-spoof".into()),
        code: "FDA-C-06".into(),
        run_id: Some("oracle_run_777".into()),
        title: "oracle title ORACLE_TITLE_MARK".into(),
        severity: Severity::High,
        class: VectorClass::Authorization,
        confidence: Confidence::High,
        status: FindingStatus::Confirmed,
        target: "t".into(),
        summary: "oracle summary".into(),
        root_cause: "root".into(),
        created_at: now.clone(),
        updated_at: now.clone(),
        evidence_ids: vec![],
        ..Default::default()
    };
    state.db.save_finding(&oracle_finding).unwrap();
    let ev_oracle = make_evidence(
        &state,
        "oracle raw evidence",
        "text/plain; charset=utf-8",
        b"raw oracle evidence bytes",
        Some("oracle_run_777"),
        json!({}),
    );
    state
        .db
        .link_evidence_to_finding(&[ev_oracle.id.clone()], &oracle_finding.id)
        .unwrap();
    // Agent `vector_run` copy: references the oracle finding, no evidence rows of its own.
    let copy = Finding {
        id: "finding_copy".into(),
        vector_id: Some("calliope.board-metadata-spoof".into()),
        code: "FDA-C-06".into(),
        run_id: Some("run_auto".into()),
        title: "copy title COPY_TITLE_MARK".into(),
        severity: Severity::High,
        class: VectorClass::Authorization,
        confidence: Confidence::High,
        status: FindingStatus::Confirmed,
        target: "t".into(),
        summary: "copy summary".into(),
        root_cause: "root".into(),
        created_at: now.clone(),
        updated_at: now.clone(),
        evidence_ids: vec![],
        details: json!({
            "oracle_finding_id": oracle_finding.id,
            "oracle_run_id": "oracle_run_777",
        }),
        ..Default::default()
    };
    state.db.save_finding(&copy).unwrap();
    let retest = Retest {
        id: "retest_oracle".into(),
        finding_id: copy.id.clone(),
        mode: RetestMode::CleanRoom,
        status: RetestStatus::Running,
        asset_id: Some(asset.id.clone()),
        version_id: Some(version.id.clone()),
        deployment_id: Some(deployment.id.clone()),
        testnet_id: Some(testnet.id.clone()),
        instance_id: Some(instance.id.clone()),
        agent_id: Some("agent_o".into()),
        created_at: now.clone(),
        started_at: Some(now),
        ..Default::default()
    };
    state.db.save_retest(&retest).unwrap();

    let ctx = tools::dispatch(
        &state,
        "run_auto",
        "agent_o",
        "retester",
        Some("retest:retest_oracle"),
        "retest_context",
        &json!({"retest_id": "retest_oracle"}),
    )
    .await
    .expect("context");
    let evs = ctx["evidence"].as_array().unwrap();
    assert!(
        evs.iter().any(|e| e["id"] == ev_oracle.id),
        "oracle finding evidence must be included in the clean-room context"
    );
    let text = ctx.to_string();
    assert!(!text.contains("ORACLE_TITLE_MARK"));
    assert!(!text.contains("COPY_TITLE_MARK"));

    // record_result accepts the oracle finding's evidence id
    let out = tools::dispatch(
        &state,
        "run_auto",
        "agent_o",
        "retester",
        Some("retest:retest_oracle"),
        "retest_record_result",
        &result_args(
            "retest_oracle",
            "inconclusive",
            "Could not determine; oracle evidence attached.",
            None,
            &[&ev_oracle.id],
        ),
    )
    .await
    .expect("record accepted oracle evidence");
    assert_eq!(out["finding"]["status"], "confirmed");
    assert_eq!(out["retest"]["verdict"], "inconclusive");
}

// ---------------------------------------------------------------------------
// record_result: validation, verdict mapping, immutability
// ---------------------------------------------------------------------------

#[tokio::test]
async fn record_result_requires_negative_control_for_reproduced_and_fixed() {
    let fx = clean_room_fixture(
        "rec-nc",
        "finding_nc",
        "retest_nc",
        "agent_ret",
        Some("run_secret"),
        Some("calliope.board-metadata-spoof"),
    );
    // reproduced without negative_control
    let err = fx
        .record(result_args(
            &fx.retest_id,
            "reproduced",
            "vector still confirms on the prepared target",
            None,
            &[],
        ))
        .await
        .unwrap_err();
    assert!(
        err.contains("negative/baseline control description is required for verdict 'reproduced'"),
        "err: {err}"
    );
    // fixed with a whitespace-only negative_control
    let err = fx
        .record(result_args(
            &fx.retest_id,
            "fixed",
            "oracle no longer confirms",
            Some("   "),
            &[],
        ))
        .await
        .unwrap_err();
    assert!(
        err.contains("negative/baseline control description is required for verdict 'fixed'"),
        "err: {err}"
    );
    assert_eq!(
        fx.state.db.get_retest(&fx.retest_id).unwrap().unwrap().status,
        RetestStatus::Running,
        "rejected verdicts must not change the retest"
    );
    // empty summary
    let err = fx
        .record(result_args(&fx.retest_id, "inconclusive", "   ", None, &[]))
        .await
        .unwrap_err();
    assert!(err.contains("summary"), "err: {err}");
    // too-long summary
    let long = "x".repeat(super::MAX_SUMMARY_CHARS + 1);
    let err = fx
        .record(result_args(&fx.retest_id, "inconclusive", &long, None, &[]))
        .await
        .unwrap_err();
    assert!(err.contains("summary is too long"), "err: {err}");
    // inconclusive without a negative control is allowed
    let out = fx
        .record(result_args(
            &fx.retest_id,
            "inconclusive",
            "target unreachable; could not establish the issue",
            None,
            &[],
        ))
        .await
        .expect("inconclusive allowed without negative_control");
    assert_eq!(out["retest"]["status"], "completed");
    assert_eq!(out["retest"]["verdict"], "inconclusive");
    assert!(out["retest"]["negative_control"].is_null());
    assert_eq!(out["finding"]["status"], "confirmed");
    let r = fx.state.db.get_retest(&fx.retest_id).unwrap().unwrap();
    assert_eq!(r.status, RetestStatus::Completed);
    assert_eq!(r.verdict, Some(RetestVerdict::Inconclusive));
    let f = fx.state.db.get_finding(&fx.finding_id).unwrap().unwrap();
    assert_eq!(f.status, FindingStatus::Confirmed, "inconclusive must not change status");
    let notes = f.details["retests"].as_array().unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["retest_id"], fx.retest_id);
    assert_eq!(notes[0]["verdict"], "inconclusive");
    assert!(fx
        .state
        .db
        .list_finding_assets(&fx.finding_id)
        .unwrap()
        .iter()
        .all(|l| l.role != "fixed"));
}

#[tokio::test]
async fn record_result_fixed_applies_verdict_and_links_fixed_version() {
    let fx = clean_room_fixture(
        "rec-fixed",
        "finding_fixed",
        "retest_fixed",
        "agent_ret",
        Some("run_secret"),
        Some("calliope.board-metadata-spoof"),
    );
    let out = fx
        .record(result_args(
            &fx.retest_id,
            "fixed",
            "Ran the oracle vector and a sandbox probe; the crafted update is rejected; baseline control passes.",
            Some("benign signed update accepted; forged update rejected (baseline control)"),
            &[&fx.evidence_text_id],
        ))
        .await
        .expect("record fixed");
    assert_eq!(out["finding"]["status"], "fixed");
    assert_eq!(out["finding"]["verdict"], "fixed");
    assert_eq!(out["finding"]["id"], fx.finding_id);
    assert_eq!(out["retest"]["status"], "completed");
    assert_eq!(out["retest"]["verdict"], "fixed");
    assert_eq!(
        out["retest"]["negative_control"],
        "benign signed update accepted; forged update rejected (baseline control)"
    );
    assert_eq!(out["retest"]["after"]["recorded_by"], "agent_ret");
    assert_eq!(out["retest"]["after"]["agent_id"], "agent_ret");
    assert!(out["retest"]["after"]["at"].as_str().is_some());
    assert_eq!(
        as_str_vec(&out["retest"]["after"]["evidence_ids"]),
        vec![fx.evidence_text_id.clone()]
    );
    assert!(as_str_vec(&out["retest"]["evidence_ids"]).contains(&fx.evidence_text_id));

    let r = fx.state.db.get_retest(&fx.retest_id).unwrap().unwrap();
    assert_eq!(r.status, RetestStatus::Completed);
    assert_eq!(r.verdict, Some(RetestVerdict::Fixed));
    assert!(r.finished_at.is_some());
    assert!(r.error.is_none());
    let f = fx.state.db.get_finding(&fx.finding_id).unwrap().unwrap();
    assert_eq!(f.status, FindingStatus::Fixed);
    assert!(f.evidence_ids.contains(&fx.evidence_text_id));
    let notes = f.details["retests"].as_array().expect("retest notes");
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["retest_id"], fx.retest_id);
    assert_eq!(notes[0]["verdict"], "fixed");
    assert_eq!(notes[0]["mode"], "clean_room");
    assert_eq!(f.details["last_retest"]["retest_id"], fx.retest_id);
    let links = fx.state.db.list_finding_assets(&fx.finding_id).unwrap();
    let fixed = links
        .iter()
        .find(|l| l.role == "fixed")
        .expect("fixed version link");
    assert_eq!(fixed.asset_id, fx.asset_id);
    assert_eq!(fixed.version_id.as_deref(), Some(fx.version_id.as_str()));
    assert_eq!(fixed.deployment_id.as_deref(), Some(fx.deployment_id.as_str()));
    assert!(f.asset_ids.contains(&fx.asset_id));

    // Finished retests are immutable: a second record_result is refused.
    let err = fx
        .record(result_args(
            &fx.retest_id,
            "reproduced",
            "trying to overwrite history",
            Some("control"),
            &[],
        ))
        .await
        .unwrap_err();
    assert!(err.contains("not active"), "err: {err}");
    assert!(err.contains("immutable"), "err: {err}");
    let r2 = fx.state.db.get_retest(&fx.retest_id).unwrap().unwrap();
    assert_eq!(r2.verdict, Some(RetestVerdict::Fixed));
    assert_eq!(r2.summary, "Ran the oracle vector and a sandbox probe; the crafted update is rejected; baseline control passes.");
    let f2 = fx.state.db.get_finding(&fx.finding_id).unwrap().unwrap();
    assert_eq!(f2.status, FindingStatus::Fixed);
    assert_eq!(f2.details["retests"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn record_result_reproduced_keeps_finding_confirmed_and_notes_evidence() {
    let fx = clean_room_fixture(
        "rec-repro",
        "finding_repro",
        "retest_repro",
        "agent_ret",
        Some("run_secret"),
        Some("calliope.board-metadata-spoof"),
    );
    let out = fx
        .record(result_args(
            &fx.retest_id,
            "reproduced",
            "vector still confirms on the prepared target; baseline accepted",
            Some("benign baseline accepted; crafted input accepted (reproduced)"),
            &[&fx.evidence_text_id, &fx.evidence_bin_id],
        ))
        .await
        .expect("record reproduced");
    assert_eq!(out["finding"]["status"], "confirmed");
    assert_eq!(out["finding"]["verdict"], "reproduced");
    assert_eq!(out["retest"]["status"], "completed");
    assert_eq!(out["retest"]["verdict"], "reproduced");
    let f = fx.state.db.get_finding(&fx.finding_id).unwrap().unwrap();
    assert_eq!(f.status, FindingStatus::Confirmed);
    let notes = f.details["retests"].as_array().unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["verdict"], "reproduced");
    assert_eq!(notes[0]["retest_id"], fx.retest_id);
    assert!(
        fx.state
            .db
            .list_finding_assets(&fx.finding_id)
            .unwrap()
            .iter()
            .all(|l| l.role != "fixed"),
        "reproduced must not add a fixed link"
    );
    let r = fx.state.db.get_retest(&fx.retest_id).unwrap().unwrap();
    assert_eq!(r.status, RetestStatus::Completed);
    assert_eq!(r.verdict, Some(RetestVerdict::Reproduced));
    assert_eq!(
        r.negative_control.as_deref(),
        Some("benign baseline accepted; crafted input accepted (reproduced)")
    );
    assert!(r.evidence_ids.contains(&fx.evidence_text_id));
    assert!(r.evidence_ids.contains(&fx.evidence_bin_id));
}

#[tokio::test]
async fn record_result_validates_evidence_ids() {
    let fx = clean_room_fixture(
        "rec-ev",
        "finding_ev",
        "retest_ev",
        "agent_ret",
        Some("run_secret"),
        Some("calliope.board-metadata-spoof"),
    );
    // Unknown evidence id.
    let err = fx
        .record(result_args(
            &fx.retest_id,
            "inconclusive",
            "unknown evidence test",
            None,
            &["ev_missing"],
        ))
        .await
        .unwrap_err();
    assert!(err.contains("invalid evidence_ids"), "err: {err}");
    assert!(err.contains("ev_missing"), "err: {err}");
    assert!(err.contains("unknown"), "err: {err}");
    // Existing but unrelated evidence (another run, no link to this finding/retest/oracle).
    let unrelated = make_evidence(
        &fx.state,
        "unrelated evidence",
        "text/plain; charset=utf-8",
        b"evidence from an unrelated run",
        Some("some_other_run"),
        json!({}),
    );
    let err = fx
        .record(result_args(
            &fx.retest_id,
            "inconclusive",
            "unrelated evidence test",
            None,
            &[&unrelated.id],
        ))
        .await
        .unwrap_err();
    assert!(err.contains("invalid evidence_ids"), "err: {err}");
    assert!(err.contains(&unrelated.id), "err: {err}");
    assert!(err.contains("not part of"), "err: {err}");
    assert_eq!(
        fx.state.db.get_retest(&fx.retest_id).unwrap().unwrap().status,
        RetestStatus::Running,
        "validation failures must not complete the retest"
    );
    // Evidence produced by the retester's own oracle/probe (metadata agent_id) is accepted.
    let own = make_evidence(
        &fx.state,
        "retester probe output",
        "text/plain; charset=utf-8",
        b"probe stdout from the retester",
        Some("oracle_run_own"),
        json!({"agent_id": "agent_ret"}),
    );
    let out = fx
        .record(result_args(
            &fx.retest_id,
            "inconclusive",
            "Could not determine; probe output attached.",
            None,
            &[&own.id],
        ))
        .await
        .expect("own evidence accepted");
    assert_eq!(out["retest"]["status"], "completed");
    assert!(as_str_vec(&out["retest"]["evidence_ids"]).contains(&own.id));
    let r = fx.state.db.get_retest(&fx.retest_id).unwrap().unwrap();
    assert!(r.evidence_ids.contains(&own.id));
}

#[tokio::test]
async fn record_result_enforces_ownership_and_mode() {
    let fx = clean_room_fixture(
        "rec-own",
        "finding_rown",
        "retest_rown",
        "agent_ret",
        Some("run_secret"),
        Some("calliope.board-metadata-spoof"),
    );
    let tid = fx.tenant();
    let args = result_args(&fx.retest_id, "inconclusive", "cannot determine", None, &[]);
    let err = tools::dispatch(
        &fx.state,
        "run_secret",
        "agent_ret",
        "worker",
        Some(&tid),
        "retest_record_result",
        &args,
    )
    .await
    .unwrap_err();
    assert!(err.contains("only available to the clean-room retester"), "err: {err}");
    let err = tools::dispatch(
        &fx.state,
        "run_secret",
        "agent_other",
        "retester",
        Some(&tid),
        "retest_record_result",
        &args,
    )
    .await
    .unwrap_err();
    assert!(err.contains("not the retester assigned"), "err: {err}");
    let err = tools::dispatch(
        &fx.state,
        "run_secret",
        "agent_ret",
        "retester",
        Some("retest:other"),
        "retest_record_result",
        &args,
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("is not this clean-room retester's retest"),
        "err: {err}"
    );
    let err = tools::dispatch(
        &fx.state,
        "run_secret",
        "agent_ret",
        "retester",
        Some(&tid),
        "retest_record_result",
        &result_args("retest_other", "inconclusive", "x", None, &[]),
    )
    .await
    .unwrap_err();
    assert!(err.contains("unknown retest"), "err: {err}");
    assert_eq!(
        fx.state.db.get_retest(&fx.retest_id).unwrap().unwrap().status,
        RetestStatus::Running
    );
    // Fix/regression retests are verified by the oracle runner, not record_result.
    let mut fix = base_retest(
        "retest_fixrec",
        &fx.finding_id,
        RetestMode::Fix,
        RetestStatus::Running,
    );
    fix.agent_id = Some("agent_ret".into());
    fx.state.db.save_retest(&fix).unwrap();
    let err = tools::dispatch(
        &fx.state,
        "run_secret",
        "agent_ret",
        "retester",
        Some("retest:retest_fixrec"),
        "retest_record_result",
        &result_args("retest_fixrec", "inconclusive", "x", None, &[]),
    )
    .await
    .unwrap_err();
    assert!(err.contains("only for clean-room retests"), "err: {err}");
    // Unknown retest id.
    let err = tools::dispatch(
        &fx.state,
        "run_secret",
        "agent_ret",
        "retester",
        Some("retest:nope"),
        "retest_record_result",
        &result_args("nope", "inconclusive", "x", None, &[]),
    )
    .await
    .unwrap_err();
    assert!(err.contains("unknown retest"), "err: {err}");
}

// ---------------------------------------------------------------------------
// Shared verdict helper
// ---------------------------------------------------------------------------

#[test]
fn apply_retest_verdict_maps_status_links_and_evidence() {
    let (state, _dir) = temp_state("apply");
    let asset = make_asset(&state, "asset_apply", "Apply Asset", AssetKind::Utility);
    let version = make_version(&state, "aver_apply", &asset.id, "fixed-apply", Some("art_apply"));
    let dep = make_deployment(
        &state,
        "adep_apply",
        &asset.id,
        Some(&version.id),
        "tn_apply",
        "inst_apply",
    );
    let ev = make_evidence(
        &state,
        "retest evidence",
        "text/plain; charset=utf-8",
        b"evidence for verdict",
        None,
        json!({}),
    );
    let ev_other_owned = make_evidence(
        &state,
        "other evidence",
        "text/plain; charset=utf-8",
        b"owned by other finding",
        None,
        json!({}),
    );
    let other = make_finding(&state, "finding_other", None, FindingStatus::Confirmed, Severity::High);
    state
        .db
        .link_evidence_to_finding(&[ev_other_owned.id.clone()], &other.id)
        .unwrap();

    let mk = |id: &str, finding_id: &str, verdict: RetestVerdict, summary: &str, ev_ids: Vec<String>| -> Retest {
        let mut r = base_retest(id, finding_id, RetestMode::Fix, RetestStatus::Completed);
        r.verdict = Some(verdict);
        r.summary = summary.into();
        r.evidence_ids = ev_ids;
        r.asset_id = Some(asset.id.clone());
        r.version_id = Some(version.id.clone());
        r.deployment_id = Some(dep.id.clone());
        r.finished_at = Some(now_iso());
        r.negative_control = Some("baseline control ok".into());
        state.db.save_retest(&r).unwrap();
        r
    };

    // fixed -> FindingStatus::Fixed + fixed link + evidence + note
    let f_fixed = make_finding(&state, "finding_fixed_apply", None, FindingStatus::Confirmed, Severity::High);
    let r_fixed = mk(
        "retest_apply_fixed",
        &f_fixed.id,
        RetestVerdict::Fixed,
        "fix verified",
        vec![ev.id.clone(), ev_other_owned.id.clone()],
    );
    let updated = apply_retest_verdict(&state, &r_fixed).unwrap();
    assert_eq!(updated.status, FindingStatus::Fixed);
    let stored = state.db.get_finding(&f_fixed.id).unwrap().unwrap();
    assert_eq!(stored.status, FindingStatus::Fixed);
    assert!(stored.evidence_ids.contains(&ev.id));
    assert!(stored.evidence_ids.contains(&ev_other_owned.id));
    assert_eq!(
        state.db.get_evidence(&ev.id).unwrap().unwrap().finding_id.as_deref(),
        Some(f_fixed.id.as_str()),
        "unowned evidence is linked to the finding"
    );
    assert_eq!(
        state.db.get_evidence(&ev_other_owned.id).unwrap().unwrap().finding_id.as_deref(),
        Some(other.id.as_str()),
        "evidence owned by another finding keeps its owner"
    );
    let links = state.db.list_finding_assets(&f_fixed.id).unwrap();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].role, "fixed");
    assert_eq!(links[0].asset_id, asset.id);
    assert_eq!(links[0].version_id.as_deref(), Some(version.id.as_str()));
    assert_eq!(links[0].deployment_id.as_deref(), Some(dep.id.as_str()));
    assert!(stored.asset_ids.contains(&asset.id));
    let notes = stored.details["retests"].as_array().unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["retest_id"], r_fixed.id);
    assert_eq!(notes[0]["verdict"], "fixed");
    assert_eq!(notes[0]["mode"], "fix");
    assert_eq!(notes[0]["summary"], "fix verified");
    assert_eq!(notes[0]["negative_control"], "baseline control ok");
    assert_eq!(stored.details["last_retest"]["retest_id"], r_fixed.id);

    // idempotent re-apply: no duplicate note, no duplicate fixed link/evidence
    let again = apply_retest_verdict(&state, &r_fixed).unwrap();
    assert_eq!(again.status, FindingStatus::Fixed);
    assert_eq!(again.details["retests"].as_array().unwrap().len(), 1);
    assert_eq!(
        state
            .db
            .list_finding_assets(&f_fixed.id)
            .unwrap()
            .iter()
            .filter(|l| l.role == "fixed")
            .count(),
        1
    );
    let stored2 = state.db.get_finding(&f_fixed.id).unwrap().unwrap();
    assert_eq!(
        stored2.evidence_ids.iter().filter(|x| x.as_str() == ev.id).count(),
        1
    );

    // reproduced -> stays Confirmed, note + evidence, no fixed link, evidence not stolen
    let f_repro = make_finding(&state, "finding_repro_apply", None, FindingStatus::Confirmed, Severity::High);
    let r_repro = mk(
        "retest_apply_repro",
        &f_repro.id,
        RetestVerdict::Reproduced,
        "still reproduces",
        vec![ev.id.clone()],
    );
    let updated = apply_retest_verdict(&state, &r_repro).unwrap();
    assert_eq!(updated.status, FindingStatus::Confirmed);
    let stored = state.db.get_finding(&f_repro.id).unwrap().unwrap();
    assert_eq!(stored.status, FindingStatus::Confirmed);
    assert!(stored.evidence_ids.contains(&ev.id));
    assert!(state.db.list_finding_assets(&f_repro.id).unwrap().is_empty());
    assert_eq!(
        state.db.get_evidence(&ev.id).unwrap().unwrap().finding_id.as_deref(),
        Some(f_fixed.id.as_str()),
        "reproduced must not steal evidence already owned by another finding"
    );
    assert_eq!(stored.details["retests"][0]["verdict"], "reproduced");
    assert_eq!(stored.details["retests"][0]["retest_id"], r_repro.id);

    // inconclusive -> status unchanged + note only
    let f_inc = make_finding(&state, "finding_inc_apply", None, FindingStatus::Confirmed, Severity::High);
    let r_inc = mk(
        "retest_apply_inc",
        &f_inc.id,
        RetestVerdict::Inconclusive,
        "ambiguous",
        vec![],
    );
    let updated = apply_retest_verdict(&state, &r_inc).unwrap();
    assert_eq!(updated.status, FindingStatus::Confirmed);
    let stored = state.db.get_finding(&f_inc.id).unwrap().unwrap();
    assert_eq!(stored.details["retests"][0]["verdict"], "inconclusive");
    assert!(state.db.list_finding_assets(&f_inc.id).unwrap().is_empty());

    // a later reproduction on a fixed finding moves it back to Confirmed
    let r_back = mk(
        "retest_apply_back",
        &f_fixed.id,
        RetestVerdict::Reproduced,
        "reproduces again on the affected version",
        vec![],
    );
    let updated = apply_retest_verdict(&state, &r_back).unwrap();
    assert_eq!(updated.status, FindingStatus::Confirmed);
    let stored = state.db.get_finding(&f_fixed.id).unwrap().unwrap();
    assert_eq!(stored.details["retests"].as_array().unwrap().len(), 2);

    // helper requires a verdict
    let mut no_verdict = r_back.clone();
    no_verdict.id = "retest_no_verdict".into();
    no_verdict.verdict = None;
    let err = apply_retest_verdict(&state, &no_verdict).unwrap_err();
    assert!(format!("{err:#}").contains("has no verdict"), "err: {err:#}");
}

// ---------------------------------------------------------------------------
// Auto clean-room trigger
// ---------------------------------------------------------------------------

#[tokio::test]
async fn maybe_auto_clean_room_obeys_setting_severity_and_dedupes() {
    use super::runner::maybe_auto_clean_room;
    let (state, _dir) = temp_state("auto");
    let f_high = make_finding(&state, "finding_high", None, FindingStatus::Confirmed, Severity::High);
    let f_med = make_finding(&state, "finding_med", None, FindingStatus::Confirmed, Severity::Medium);
    let f_fixed = make_finding(&state, "finding_fixed_auto", None, FindingStatus::Fixed, Severity::High);
    let f_open = make_finding(&state, "finding_open_auto", None, FindingStatus::Open, Severity::Critical);
    let f_low = make_finding(&state, "finding_low", None, FindingStatus::Confirmed, Severity::Low);

    // Default setting is off.
    assert_eq!(state.settings().clean_room_retest, "off");
    assert!(maybe_auto_clean_room(&state, &f_high.id, "").await.is_none());
    assert!(state.db.list_retests_for_finding(&f_high.id).unwrap().is_empty());

    // high_critical: medium/low are skipped, high creates an AutoCleanRoom retest.
    state.db.set_setting("clean_room_retest", "high_critical").unwrap();
    assert!(maybe_auto_clean_room(&state, &f_med.id, "").await.is_none());
    assert!(maybe_auto_clean_room(&state, &f_low.id, "").await.is_none());
    assert!(state.db.list_retests_for_finding(&f_med.id).unwrap().is_empty());
    let auto = maybe_auto_clean_room(&state, &f_high.id, "")
        .await
        .expect("high severity qualifies");
    assert_eq!(auto.mode, RetestMode::AutoCleanRoom);
    assert_eq!(auto.created_by.as_deref(), Some("auto:clean_room_retest"));
    assert_eq!(state.db.list_retests_for_finding(&f_high.id).unwrap().len(), 1);
    assert!(matches!(
        state.db.get_retest(&auto.id).unwrap().unwrap().status,
        RetestStatus::Pending | RetestStatus::Running | RetestStatus::Failed
    ));

    // Only confirmed findings are auto-retested.
    assert!(maybe_auto_clean_room(&state, &f_fixed.id, "").await.is_none());
    assert!(maybe_auto_clean_room(&state, &f_open.id, "").await.is_none());
    assert!(state.db.list_retests_for_finding(&f_fixed.id).unwrap().is_empty());
    assert!(state.db.list_retests_for_finding(&f_open.id).unwrap().is_empty());
    // Unknown finding is a no-op (never panics).
    assert!(maybe_auto_clean_room(&state, "finding_nope", "").await.is_none());

    // Dedupe (a): an active clean_room/auto retest for the same finding is reused.
    let f_dup = make_finding(&state, "finding_dup", None, FindingStatus::Confirmed, Severity::Critical);
    let mut active = base_retest("retest_dup_active", &f_dup.id, RetestMode::CleanRoom, RetestStatus::Running);
    active.created_by = Some("operator:api".into());
    state.db.save_retest(&active).unwrap();
    let got = maybe_auto_clean_room(&state, &f_dup.id, "attack_engine")
        .await
        .expect("active clean-room retest returned");
    assert_eq!(got.id, "retest_dup_active");
    assert_eq!(state.db.list_retests_for_finding(&f_dup.id).unwrap().len(), 1);

    // Dedupe (b): another finding with the same (vector_id, instance_id) — e.g. the oracle
    // finding created by a fix retest and a run copy.
    let mut f_v1 = make_finding(&state, "finding_v1", None, FindingStatus::Confirmed, Severity::High);
    f_v1.vector_id = Some("calliope.board-metadata-spoof".into());
    f_v1.instance_id = Some("inst_same".into());
    state.db.save_finding(&f_v1).unwrap();
    let mut f_v2 = make_finding(&state, "finding_v2", None, FindingStatus::Confirmed, Severity::High);
    f_v2.vector_id = Some("calliope.board-metadata-spoof".into());
    f_v2.instance_id = Some("inst_same".into());
    state.db.save_finding(&f_v2).unwrap();
    state
        .db
        .save_retest(&base_retest(
            "retest_same_vec_inst",
            &f_v1.id,
            RetestMode::AutoCleanRoom,
            RetestStatus::Pending,
        ))
        .unwrap();
    let got = maybe_auto_clean_room(&state, &f_v2.id, "")
        .await
        .expect("same vector+instance dedupes");
    assert_eq!(got.id, "retest_same_vec_inst");
    assert!(state.db.list_retests_for_finding(&f_v2.id).unwrap().is_empty());

    // Dedupe (c): a `vector_run` copy whose `details["oracle_finding_id"]` already has an
    // active auto/clean-room retest (different instance so (b) would not match).
    let f_oracle = make_finding(&state, "finding_oracle_auto", None, FindingStatus::Confirmed, Severity::High);
    let mut f_copy = make_finding(&state, "finding_copy_auto", Some("run_auto_copy"), FindingStatus::Confirmed, Severity::High);
    f_copy.details = json!({"oracle_finding_id": f_oracle.id, "oracle_run_id": "oracle_run_auto"});
    f_copy.vector_id = Some("calliope.board-metadata-spoof".into());
    f_copy.instance_id = Some("inst_copy_differs".into());
    state.db.save_finding(&f_copy).unwrap();
    state
        .db
        .save_retest(&base_retest(
            "retest_oracle_active",
            &f_oracle.id,
            RetestMode::AutoCleanRoom,
            RetestStatus::Running,
        ))
        .unwrap();
    let got = maybe_auto_clean_room(&state, &f_copy.id, "")
        .await
        .expect("oracle finding dedupe");
    assert_eq!(got.id, "retest_oracle_active");
    assert!(state.db.list_retests_for_finding(&f_copy.id).unwrap().is_empty());

    // 'all' includes low severity; a non-`auto:` created_by gets an `auto:` prefix.
    state.db.set_setting("clean_room_retest", "all").unwrap();
    let out = maybe_auto_clean_room(&state, &f_low.id, "attack_engine")
        .await
        .expect("all includes low severity");
    assert_eq!(out.mode, RetestMode::AutoCleanRoom);
    assert_eq!(out.created_by.as_deref(), Some("auto:attack_engine"));
    assert_eq!(state.db.list_retests_for_finding(&f_low.id).unwrap().len(), 1);

    // Recursion guard: a finding produced by a retest's own oracle run on its prepared
    // instance must NOT spawn another clean-room retest (the clean-room retester's
    // `vector_run` would otherwise create a chain of auto retests until the lab limit).
    state.db.set_setting("clean_room_retest", "high_critical").unwrap();
    let mut f_retest_oracle = make_finding(&state, "finding_retest_oracle", None, FindingStatus::Confirmed, Severity::High);
    f_retest_oracle.vector_id = Some("calliope.thread-cap-eviction".into());
    f_retest_oracle.instance_id = Some("inst_retest_prepared".into());
    state.db.save_finding(&f_retest_oracle).unwrap();
    let mut r_prepared = base_retest("retest_prepared_owner", "finding_high", RetestMode::AutoCleanRoom, RetestStatus::Running);
    r_prepared.instance_id = Some("inst_retest_prepared".into());
    state.db.save_retest(&r_prepared).unwrap();
    assert!(
        maybe_auto_clean_room(&state, &f_retest_oracle.id, "auto:clean_room_retest")
            .await
            .is_none(),
        "a finding on a retest-prepared instance must not trigger another auto retest"
    );
    assert!(state.db.list_retests_for_finding(&f_retest_oracle.id).unwrap().is_empty());

    // Unknown setting behaves like off (warn + None), never an error.
    state.db.set_setting("clean_room_retest", "bogus").unwrap();
    assert!(maybe_auto_clean_room(&state, &f_med.id, "").await.is_none());
}

// ---------------------------------------------------------------------------
// start_retest + tool ownership
// ---------------------------------------------------------------------------

#[tokio::test]
async fn start_retest_dedupes_and_enforces_ownership() {
    let (state, _dir) = temp_state("start");
    let finding_a = make_finding(&state, "finding_a", Some("run_a"), FindingStatus::Confirmed, Severity::High);
    let finding_b = make_finding(&state, "finding_b", Some("run_b"), FindingStatus::Confirmed, Severity::High);
    let manual = make_finding(&state, "finding_manual", None, FindingStatus::Confirmed, Severity::High);

    // Pre-insert an active fix retest for A (no runner spawned).
    let existing = base_retest("retest_active_fix", &finding_a.id, RetestMode::Fix, RetestStatus::Pending);
    state.db.save_retest(&existing).unwrap();
    assert_eq!(
        active_retest_for_finding(&state, &finding_a.id, RetestMode::Fix).unwrap().unwrap().id,
        existing.id
    );
    assert!(active_retest_for_finding(&state, &finding_a.id, RetestMode::AutoCleanRoom).unwrap().is_none());

    // start_retest returns the existing active row and does not spawn a duplicate.
    let got = start_retest(
        &state,
        StartRetestRequest {
            finding_id: finding_a.id.clone(),
            mode: RetestMode::Fix,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(got.id, existing.id);
    assert_eq!(state.db.list_retests_for_finding(&finding_a.id).unwrap().len(), 1);

    // A different mode creates a new row (the clean-room runner fails target resolution in the
    // background; no testnet or sidecar is touched).
    let (new_clean, created) = start_retest_created(
        &state,
        StartRetestRequest {
            finding_id: finding_a.id.clone(),
            mode: RetestMode::CleanRoom,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(created);
    assert_ne!(new_clean.id, existing.id);
    assert_eq!(new_clean.mode, RetestMode::CleanRoom);
    assert_eq!(new_clean.created_by, None);
    assert_eq!(state.db.list_retests_for_finding(&finding_a.id).unwrap().len(), 2);

    // Unknown finding / over-long notes are refused before creating a row.
    let err = start_retest(
        &state,
        StartRetestRequest {
            finding_id: "finding_missing".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("unknown finding"));
    let err = start_retest(
        &state,
        StartRetestRequest {
            finding_id: finding_b.id.clone(),
            mode: RetestMode::Fix,
            notes: Some("n".repeat(super::MAX_NOTES_CHARS + 1)),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("notes are too long"));
    assert!(state.db.list_retests_for_finding(&finding_b.id).unwrap().is_empty());

    // --- tool ownership ---
    // Another run's finding is rejected and no row is created.
    let err = tools::dispatch(
        &state,
        "run_b",
        "agent_b",
        "worker",
        None,
        "retest_start",
        &json!({"finding_id": finding_a.id, "mode": "fix"}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("belongs to another run"), "err: {err}");
    assert_eq!(state.db.list_retests_for_finding(&finding_a.id).unwrap().len(), 2);
    // Own run: dedupes to the active fix retest.
    let out = tools::dispatch(
        &state,
        "run_a",
        "agent_a",
        "worker",
        None,
        "retest_start",
        &json!({"finding_id": finding_a.id, "mode": "fix"}),
    )
    .await
    .unwrap();
    assert_eq!(out["created"], json!(false));
    assert_eq!(out["retest"]["id"], existing.id);
    assert_eq!(out["retest"]["finding"]["run_id"], "run_a");
    // Agents may not request auto_clean_room.
    let err = tools::dispatch(
        &state,
        "run_a",
        "agent_a",
        "worker",
        None,
        "retest_start",
        &json!({"finding_id": finding_a.id, "mode": "auto_clean_room"}),
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("auto clean-room retests are created automatically"),
        "err: {err}"
    );
    assert_eq!(state.db.list_retests_for_finding(&finding_a.id).unwrap().len(), 2);
    // Clean-room retesters may not start retests.
    let err = tools::dispatch(
        &state,
        "run_a",
        "agent_r",
        "retester",
        Some("retest:retest_active_fix"),
        "retest_start",
        &json!({"finding_id": finding_a.id}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("may not call 'retest_start'"), "err: {err}");
    // Operator can start for B (the runner fails target resolution; the row is created).
    let out = tools::dispatch(
        &state,
        "",
        "",
        "operator",
        None,
        "retest_start",
        &json!({"finding_id": finding_b.id, "mode": "fix", "notes": "operator retest"}),
    )
    .await
    .unwrap();
    assert_eq!(out["created"], json!(true));
    assert_eq!(out["retest"]["mode"], "fix");
    assert_eq!(out["retest"]["created_by"], "operator:tool");
    assert_eq!(out["retest"]["notes"], "operator retest");
    assert_eq!(state.db.list_retests_for_finding(&finding_b.id).unwrap().len(), 1);
    // Unscoped manual finding is allowed for a run-scoped agent.
    let out = tools::dispatch(
        &state,
        "run_a",
        "agent_a",
        "worker",
        None,
        "retest_start",
        &json!({"finding_id": manual.id}),
    )
    .await
    .unwrap();
    assert_eq!(out["created"], json!(true));
    assert_eq!(out["retest"]["mode"], "fix");
    assert_eq!(out["retest"]["created_by"], "agent:agent_a");
    // Invalid mode / unknown finding.
    let err = tools::dispatch(
        &state,
        "run_a",
        "agent_a",
        "worker",
        None,
        "retest_start",
        &json!({"finding_id": manual.id, "mode": "bogus"}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("unknown retest mode"), "err: {err}");
    let err = tools::dispatch(
        &state,
        "run_a",
        "agent_a",
        "worker",
        None,
        "retest_start",
        &json!({"finding_id": "nope"}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("unknown finding"), "err: {err}");
    // Missing required argument.
    let err = tools::dispatch(&state, "run_a", "agent_a", "worker", None, "retest_start", &json!({}))
        .await
        .unwrap_err();
    assert!(err.contains("missing required argument 'finding_id'"), "err: {err}");
}

// ---------------------------------------------------------------------------
// list / get / cancel ownership + terminal errors
// ---------------------------------------------------------------------------

#[tokio::test]
async fn list_get_cancel_ownership_and_terminal_errors() {
    let (state, _dir) = temp_state("list-get-cancel");
    let fa = make_finding(&state, "finding_la", Some("run_a"), FindingStatus::Confirmed, Severity::High);
    let fb = make_finding(&state, "finding_lb", Some("run_b"), FindingStatus::Confirmed, Severity::High);
    let r1 = base_retest("retest_la_fix", &fa.id, RetestMode::Fix, RetestStatus::Pending);
    state.db.save_retest(&r1).unwrap();
    let mut r2 = base_retest("retest_lb_done", &fb.id, RetestMode::CleanRoom, RetestStatus::Completed);
    r2.verdict = Some(RetestVerdict::Fixed);
    r2.finished_at = Some(now_iso());
    r2.summary = "done".into();
    state.db.save_retest(&r2).unwrap();
    let mut r3 = base_retest("retest_la_clean", &fa.id, RetestMode::CleanRoom, RetestStatus::Running);
    r3.agent_id = Some("agent_gone".into());
    state.db.save_retest(&r3).unwrap();

    // get: ownership
    let err = tools::dispatch(
        &state,
        "run_b",
        "agent_b",
        "worker",
        None,
        "retest_get",
        &json!({"retest_id": r1.id}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("belongs to another run"), "err: {err}");
    let view = tools::dispatch(
        &state,
        "run_a",
        "agent_a",
        "worker",
        None,
        "retest_get",
        &json!({"retest_id": r1.id}),
    )
    .await
    .unwrap();
    assert_eq!(view["id"], r1.id);
    assert_eq!(view["finding"]["id"], fa.id);
    assert_eq!(view["finding"]["run_id"], "run_a");
    assert_eq!(view["transcript"]["available"], json!(false));
    let view = tools::dispatch(
        &state,
        "",
        "",
        "operator",
        None,
        "retest_get",
        &json!({"retest_id": r2.id}),
    )
    .await
    .unwrap();
    assert_eq!(view["id"], r2.id);
    assert_eq!(view["verdict"], "fixed");
    let err = tools::dispatch(
        &state,
        "",
        "",
        "operator",
        None,
        "retest_get",
        &json!({"retest_id": "retest_nope"}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("unknown retest"), "err: {err}");

    // list: ownership filter, limit validation
    let out = tools::dispatch(&state, "run_b", "agent_b", "worker", None, "retest_list", &json!({}))
        .await
        .unwrap();
    let ids = as_str_vec(
        &out["retests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].clone())
            .collect::<Value>(),
    );
    assert_eq!(ids, vec![r2.id.clone()]);
    assert_eq!(out["count"], 1);
    let out = tools::dispatch(
        &state,
        "run_a",
        "agent_a",
        "worker",
        None,
        "retest_list",
        &json!({"limit": 1}),
    )
    .await
    .unwrap();
    assert_eq!(out["count"], 1);
    assert_eq!(out["retests"].as_array().unwrap().len(), 1);
    // Finding filter is ownership-checked.
    let err = tools::dispatch(
        &state,
        "run_b",
        "agent_b",
        "worker",
        None,
        "retest_list",
        &json!({"finding_id": fa.id}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("belongs to another run"), "err: {err}");
    let out = tools::dispatch(
        &state,
        "run_a",
        "agent_a",
        "worker",
        None,
        "retest_list",
        &json!({"finding_id": fa.id}),
    )
    .await
    .unwrap();
    assert_eq!(out["count"], 2);
    let err = tools::dispatch(
        &state,
        "run_a",
        "agent_a",
        "worker",
        None,
        "retest_list",
        &json!({"limit": 0}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("limit"), "err: {err}");
    let err = tools::dispatch(
        &state,
        "run_a",
        "agent_a",
        "worker",
        None,
        "retest_list",
        &json!({"limit": 101}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("limit"), "err: {err}");
    let err = tools::dispatch(
        &state,
        "run_a",
        "agent_a",
        "worker",
        None,
        "retest_list",
        &json!({"limit": "x"}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("non-negative integer"), "err: {err}");

    // retesters may not call management tools
    let err = tools::dispatch(
        &state,
        "run_a",
        "agent_r",
        "retester",
        Some("retest:retest_la_clean"),
        "retest_list",
        &json!({}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("may not call 'retest_list'"), "err: {err}");
    let err = tools::dispatch(
        &state,
        "run_a",
        "agent_r",
        "retester",
        Some("retest:retest_la_clean"),
        "retest_get",
        &json!({"retest_id": r3.id}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("may not call 'retest_get'"), "err: {err}");
    let err = tools::dispatch(
        &state,
        "run_a",
        "agent_r",
        "retester",
        Some("retest:retest_la_clean"),
        "retest_cancel",
        &json!({"retest_id": r3.id}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("may not call 'retest_cancel'"), "err: {err}");

    // cancel: ownership
    let err = tools::dispatch(
        &state,
        "run_b",
        "agent_b",
        "worker",
        None,
        "retest_cancel",
        &json!({"retest_id": r1.id}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("belongs to another run"), "err: {err}");
    assert_eq!(state.db.get_retest(&r1.id).unwrap().unwrap().status, RetestStatus::Pending);

    // cancel by owner (no sidecar running: hub cancel is best effort and must not fail)
    let out = tools::dispatch(
        &state,
        "run_a",
        "agent_a",
        "worker",
        None,
        "retest_cancel",
        &json!({"retest_id": r3.id}),
    )
    .await
    .unwrap();
    assert_eq!(out["cancelled"], json!(true));
    assert_eq!(out["retest"]["id"], r3.id);
    assert_eq!(out["retest"]["status"], "cancelled");
    assert_eq!(out["retest"]["error"], "cancelled by operator/agent");
    let stored = state.db.get_retest(&r3.id).unwrap().unwrap();
    assert_eq!(stored.status, RetestStatus::Cancelled);
    assert!(stored.finished_at.is_some());
    assert!(stored.verdict.is_none());

    // Terminal rows refuse cancellation (409 in the HTTP layer).
    let err = tools::dispatch(
        &state,
        "run_a",
        "agent_a",
        "worker",
        None,
        "retest_cancel",
        &json!({"retest_id": r3.id}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("already finished (cancelled)"), "err: {err}");
    let err = cancel_retest(&state, &r2.id).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("already finished (completed)"),
        "err: {err:#}"
    );
    let err = cancel_retest(&state, "retest_nope").await.unwrap_err();
    assert!(format!("{err:#}").contains("unknown retest"), "err: {err:#}");
    let err = cancel_retest(&state, "   ").await.unwrap_err();
    assert!(format!("{err:#}").contains("retest_id is required"), "err: {err:#}");
}

// ---------------------------------------------------------------------------
// Views / filters
// ---------------------------------------------------------------------------

#[test]
fn retest_view_shape_and_list_filters() {
    let fx = clean_room_fixture(
        "view",
        "finding_view",
        "retest_view_one",
        "agent_ret",
        Some("run_view"),
        Some("calliope.board-metadata-spoof"),
    );
    let state = &fx.state;
    let view = retest_view(state, &state.db.get_retest(&fx.retest_id).unwrap().unwrap()).unwrap();
    assert_eq!(view["id"], fx.retest_id);
    assert_eq!(view["finding_id"], fx.finding_id);
    assert_eq!(view["mode"], "clean_room");
    assert_eq!(view["status"], "running");
    assert!(view["verdict"].is_null());
    assert_eq!(view["finding"]["id"], fx.finding_id);
    assert_eq!(view["finding"]["code"], "TEST-001");
    assert_eq!(view["finding"]["title"], "TITLE_LEAKMARK finding title");
    assert_eq!(view["finding"]["status"], "confirmed");
    assert_eq!(view["finding"]["severity"], "high");
    assert_eq!(view["finding"]["run_id"], "run_view");
    assert_eq!(view["asset"]["id"], fx.asset_id);
    assert_eq!(view["asset"]["name"], "Test Board");
    assert_eq!(view["asset"]["kind"], "utility");
    assert_eq!(view["version"]["id"], fx.version_id);
    assert_eq!(view["version"]["label"], "fixed-1");
    assert_eq!(view["version"]["source"], "fixed");
    assert!(view["version"].get("notes").is_none(), "view version notes leaked");
    assert!(view["version"].get("metadata").is_none(), "view version metadata leaked");
    assert_eq!(view["deployment"]["id"], fx.deployment_id);
    assert_eq!(view["deployment"]["environment"], "lab");
    assert!(view["deployment"].get("notes").is_none(), "view deployment notes leaked");
    assert_eq!(view["transcript"]["agent_id"], "agent_ret");
    assert_eq!(view["transcript"]["available"], json!(true));
    assert_eq!(
        view["transcript"]["url"],
        format!("/api/retests/{}/transcript", fx.retest_id)
    );
    // operator view keeps the before/after snapshots
    assert_eq!(view["before"]["marker"], "BEFORE_LEAKMARK");

    // Agent-less retest: transcript unavailable; flat r_done has no asset/version/deployment.
    let mut r_done = base_retest("retest_view_done", &fx.finding_id, RetestMode::CleanRoom, RetestStatus::Completed);
    r_done.id = "retest_view_done".into();
    r_done.verdict = Some(RetestVerdict::Fixed);
    r_done.summary = "done".into();
    r_done.asset_id = Some(fx.asset_id.clone());
    r_done.finished_at = Some(now_iso());
    state.db.save_retest(&r_done).unwrap();
    let v2 = retest_view(state, &r_done).unwrap();
    assert_eq!(v2["id"], "retest_view_done");
    assert_eq!(v2["transcript"]["available"], json!(false));
    assert!(v2["transcript"]["agent_id"].is_null());
    assert!(v2["version"].is_null());
    assert!(v2["deployment"].is_null());

    // list filters
    let all = list_retests_view(
        state,
        &RetestFilters {
            finding_id: Some(fx.finding_id.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(all.len(), 2);
    let running = list_retests_view(
        state,
        &RetestFilters {
            finding_id: Some(fx.finding_id.clone()),
            status: Some(RetestStatus::Running),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(running.len(), 1);
    assert_eq!(running[0]["id"], fx.retest_id);
    let completed = list_retests_view(
        state,
        &RetestFilters {
            finding_id: Some(fx.finding_id.clone()),
            status: Some(RetestStatus::Completed),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(completed.len(), 1);
    assert_eq!(completed[0]["id"], "retest_view_done");
    let by_asset = list_retests_view(
        state,
        &RetestFilters {
            asset_id: Some(fx.asset_id.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(by_asset.len(), 2);
    let limited = list_retests_view(
        state,
        &RetestFilters {
            finding_id: Some(fx.finding_id.clone()),
            limit: Some(1),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(limited.len(), 1);
    let mismatch = list_retests_view(
        state,
        &RetestFilters {
            finding_id: Some(fx.finding_id.clone()),
            asset_id: Some("asset_other".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(mismatch.is_empty());
}

// ---------------------------------------------------------------------------
// Target resolution
// ---------------------------------------------------------------------------

#[test]
fn target_resolution_covers_explicit_links_instance_and_vector_targets() {
    let (state, _dir) = seeded_state("target");
    // 1. Vector target -> seeded asset/version.
    let mut f_vec = make_finding(&state, "finding_t_vec", None, FindingStatus::Confirmed, Severity::High);
    f_vec.vector_id = Some("calliope.board-metadata-spoof".into());
    state.db.save_finding(&f_vec).unwrap();
    let t = resolve_target(&state, &f_vec, &StartRetestRequest::default()).unwrap();
    assert_eq!(t.source, "vector_target");
    assert_eq!(t.asset.as_ref().unwrap().id, "asset_calliope_board");
    let v = t.version.as_ref().expect("seeded version");
    let art = state
        .db
        .get_artifact(v.artifact_id.as_deref().expect("artifact id"))
        .unwrap()
        .expect("artifact");
    assert_eq!(art.kind, "calliope_board");

    // Custom asset/version/deployment for the explicit/link/instance cases.
    let asset = make_asset(&state, "asset_custom_target", "Custom Target", AssetKind::Utility);
    let version = make_version(&state, "aver_custom_1", &asset.id, "fixed", None);
    let dep = make_deployment(
        &state,
        "adep_custom_target",
        &asset.id,
        Some(&version.id),
        "tn_target",
        "inst_target",
    );
    let default_req = StartRetestRequest::default();

    // 2. Explicit version / deployment / asset.
    let f = make_finding(&state, "finding_t_ver", None, FindingStatus::Confirmed, Severity::High);
    let req = StartRetestRequest {
        version_id: Some(version.id.clone()),
        ..Default::default()
    };
    let t = resolve_target(&state, &f, &req).unwrap();
    assert_eq!(t.source, "explicit");
    assert_eq!(t.asset.as_ref().unwrap().id, asset.id);
    assert_eq!(t.version.as_ref().unwrap().id, version.id);
    assert!(t.deployment.is_none());
    // version + mismatched asset
    let req = StartRetestRequest {
        version_id: Some(version.id.clone()),
        asset_id: Some("asset_calliope_board".into()),
        ..Default::default()
    };
    let err = resolve_target(&state, &f, &req).unwrap_err();
    assert!(format!("{err:#}").contains("belongs to asset"), "err: {err:#}");
    // version + matching deployment
    let req = StartRetestRequest {
        version_id: Some(version.id.clone()),
        deployment_id: Some(dep.id.clone()),
        ..Default::default()
    };
    let t = resolve_target(&state, &f, &req).unwrap();
    assert_eq!(t.deployment.as_ref().unwrap().id, dep.id);
    // explicit deployment
    let req = StartRetestRequest {
        deployment_id: Some(dep.id.clone()),
        ..Default::default()
    };
    let t = resolve_target(&state, &f, &req).unwrap();
    assert_eq!(t.source, "explicit");
    assert_eq!(t.asset.as_ref().unwrap().id, asset.id);
    assert_eq!(t.version.as_ref().unwrap().id, version.id);
    assert_eq!(t.deployment.as_ref().unwrap().id, dep.id);
    // explicit asset with a single version
    let req = StartRetestRequest {
        asset_id: Some(asset.id.clone()),
        ..Default::default()
    };
    let t = resolve_target(&state, &f, &req).unwrap();
    assert_eq!(t.source, "explicit");
    assert_eq!(t.version.as_ref().unwrap().id, version.id);
    // multi-version asset is ambiguous without version_id
    let asset_multi = make_asset(&state, "asset_multi_target", "Multi Target", AssetKind::Utility);
    make_version(&state, "aver_multi_a", &asset_multi.id, "a", None);
    let version_b = make_version(&state, "aver_multi_b", &asset_multi.id, "b", None);
    let req = StartRetestRequest {
        asset_id: Some(asset_multi.id.clone()),
        ..Default::default()
    };
    let err = resolve_target(&state, &f, &req).unwrap_err();
    assert!(format!("{err:#}").contains("has 2 versions"), "err: {err:#}");
    let req = StartRetestRequest {
        asset_id: Some(asset_multi.id.clone()),
        version_id: Some(version_b.id.clone()),
        ..Default::default()
    };
    let t = resolve_target(&state, &f, &req).unwrap();
    assert_eq!(t.version.as_ref().unwrap().id, version_b.id);

    // 3. Finding links: prefer `affected` (with version/deployment) over `fixed`.
    let f_link = make_finding(&state, "finding_t_link", None, FindingStatus::Confirmed, Severity::High);
    let fixed_link = crate::assets::attach_finding(
        &state,
        &f_link.id,
        &asset.id,
        Some(&version.id),
        None,
        Some("fixed"),
    )
    .unwrap();
    assert_eq!(fixed_link.role, "fixed");
    let affected = crate::assets::attach_finding(
        &state,
        &f_link.id,
        &asset.id,
        Some(&version.id),
        Some(&dep.id),
        Some("affected"),
    )
    .unwrap();
    assert_eq!(affected.role, "affected");
    // A fixed link on another asset must not win over the affected link.
    let other_asset = make_asset(&state, "asset_other_target", "Other Target", AssetKind::Blob);
    let other_version = make_version(&state, "aver_other_1", &other_asset.id, "other", None);
    crate::assets::attach_finding(
        &state,
        &f_link.id,
        &other_asset.id,
        Some(&other_version.id),
        None,
        Some("fixed"),
    )
    .unwrap();
    let t = resolve_target(&state, &f_link, &default_req).unwrap();
    assert_eq!(t.source, "link");
    assert_eq!(t.asset.as_ref().unwrap().id, asset.id);
    assert_eq!(t.version.as_ref().unwrap().id, version.id);
    assert_eq!(t.deployment.as_ref().unwrap().id, dep.id);

    // 4. Finding's original instance deployment.
    let mut f_inst = make_finding(&state, "finding_t_inst", None, FindingStatus::Confirmed, Severity::High);
    f_inst.instance_id = Some("inst_target".into());
    state.db.save_finding(&f_inst).unwrap();
    let t = resolve_target(&state, &f_inst, &default_req).unwrap();
    assert_eq!(t.source, "instance");
    assert_eq!(t.asset.as_ref().unwrap().id, asset.id);
    assert_eq!(t.version.as_ref().unwrap().id, version.id);
    assert_eq!(t.deployment.as_ref().unwrap().id, dep.id);

    // 5. finding.asset_ids fallback (links not materialised).
    let mut f_assets = make_finding(&state, "finding_t_assets", None, FindingStatus::Confirmed, Severity::High);
    f_assets.asset_ids = vec![asset.id.clone()];
    state.db.save_finding(&f_assets).unwrap();
    let t = resolve_target(&state, &f_assets, &default_req).unwrap();
    assert_eq!(t.source, "finding_asset");
    assert_eq!(t.version.as_ref().unwrap().id, version.id);

    // 6. Nothing resolves -> clear error naming the fix.
    let f_none = make_finding(&state, "finding_t_none", None, FindingStatus::Confirmed, Severity::High);
    let err = resolve_target(&state, &f_none, &default_req).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("cannot resolve a target asset/version"), "msg: {msg}");
    assert!(msg.contains("version_id, deployment_id or asset_id"), "msg: {msg}");
    // Unknown vector id.
    let mut f_badvec = make_finding(&state, "finding_t_badvec", None, FindingStatus::Confirmed, Severity::High);
    f_badvec.vector_id = Some("no.such-vector".into());
    state.db.save_finding(&f_badvec).unwrap();
    let err = resolve_target(&state, &f_badvec, &default_req).unwrap_err();
    assert!(format!("{err:#}").contains("unknown vector 'no.such-vector'"), "err: {err:#}");
}

// ---------------------------------------------------------------------------
// Fix/regression runner: clean failure paths (no target / unknown vector / no version)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn fix_runner_fails_cleanly_without_resolvable_target() {
    let (state, _dir) = temp_state("fix-fail");
    // Give the finding a real (implemented) oracle vector so the runner reaches target
    // resolution and fails there (no asset/version/deployment resolves).
    let mut f = make_finding(&state, "finding_fixfail", None, FindingStatus::Confirmed, Severity::High);
    f.vector_id = Some(
        crate::vectors::catalog()
            .iter()
            .find(|v| v.implemented)
            .expect("implemented vector")
            .id
            .clone(),
    );
    state.db.save_finding(&f).unwrap();
    let r = start_retest(
        &state,
        StartRetestRequest {
            finding_id: f.id.clone(),
            mode: RetestMode::Fix,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r.mode, RetestMode::Fix);
    assert_eq!(r.before["finding"]["title"], "Finding finding_fixfail");
    let done = wait_terminal(&state, &r.id, 3000).await;
    assert_eq!(done.status, RetestStatus::Failed);
    assert_eq!(done.verdict, Some(RetestVerdict::Inconclusive));
    let err = done.error.as_deref().unwrap_or("");
    assert!(
        err.contains("cannot resolve a target asset/version")
            || err.contains("has no versions to retest"),
        "error: {:?}",
        done.error
    );
    assert!(done.finished_at.is_some());
    assert!(done.started_at.is_some());
    let stored = state.db.get_finding(&f.id).unwrap().unwrap();
    assert_eq!(stored.status, FindingStatus::Confirmed);
    let notes = stored.details["retests"].as_array().unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["retest_id"], r.id);
    assert_eq!(notes[0]["verdict"], "inconclusive");
    assert_eq!(stored.details["last_retest"]["retest_id"], r.id);
    assert!(state.db.list_testnets().unwrap().is_empty());

    // Unknown vector fails before touching any testnet.
    let mut f2 = make_finding(&state, "finding_fixfail_vec", None, FindingStatus::Confirmed, Severity::High);
    f2.vector_id = Some("no.such-vector".into());
    state.db.save_finding(&f2).unwrap();
    let r2 = start_retest(
        &state,
        StartRetestRequest {
            finding_id: f2.id.clone(),
            mode: RetestMode::Fix,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let done2 = wait_terminal(&state, &r2.id, 3000).await;
    assert_eq!(done2.status, RetestStatus::Failed);
    assert!(
        done2
            .error
            .as_deref()
            .unwrap_or("")
            .contains("unknown vector 'no.such-vector'"),
        "error: {:?}",
        done2.error
    );
    assert!(state.db.list_testnets().unwrap().is_empty());

    // A vector target with no seeded version fails cleanly (no testnet is created).
    let mut f3 = make_finding(&state, "finding_fixfail_asset", None, FindingStatus::Confirmed, Severity::High);
    f3.vector_id = Some("calliope.board-metadata-spoof".into());
    state.db.save_finding(&f3).unwrap();
    let r3 = start_retest(
        &state,
        StartRetestRequest {
            finding_id: f3.id.clone(),
            mode: RetestMode::Fix,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let done3 = wait_terminal(&state, &r3.id, 3000).await;
    assert_eq!(done3.status, RetestStatus::Failed);
    let err3 = done3.error.as_deref().unwrap_or("");
    assert!(
        err3.contains("has no versions to retest") || err3.contains("cannot resolve"),
        "error: {err3}"
    );
    assert!(state.db.list_testnets().unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// Clean-room runner: preparation failure without any live target fails cleanly
// ---------------------------------------------------------------------------

#[tokio::test]
async fn clean_room_runner_fails_cleanly_without_target_and_never_touches_live() {
    let (state, _dir) = temp_state("clean-fail");
    let f = make_finding(&state, "finding_cleanfail", None, FindingStatus::Confirmed, Severity::High);
    let r = start_retest(
        &state,
        StartRetestRequest {
            finding_id: f.id.clone(),
            mode: RetestMode::CleanRoom,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    // Clean-room `before` snapshot omits the finding writeup.
    assert!(r.before["finding"].get("title").is_none());
    assert!(r.before["finding"].get("summary").is_none());
    assert_eq!(r.before["finding"]["id"], f.id);
    assert_eq!(r.before["finding"]["severity"], "high");
    let done = wait_terminal(&state, &r.id, 3000).await;
    assert_eq!(done.status, RetestStatus::Failed);
    assert_eq!(done.verdict, Some(RetestVerdict::Inconclusive));
    let err = done.error.as_deref().unwrap_or("");
    assert!(
        err.contains("cannot prepare a dedicated lab target") || err.contains("cannot resolve"),
        "error: {err}"
    );
    assert!(done.finished_at.is_some());
    // No testnet was started, no agent spawned, no live node touched.
    assert!(state.db.list_testnets().unwrap().is_empty());
    assert!(done.agent_id.is_none());
    let stored = state.db.get_finding(&f.id).unwrap().unwrap();
    assert_eq!(stored.status, FindingStatus::Confirmed);
    assert_eq!(stored.details["retests"].as_array().unwrap().len(), 1);
    assert_eq!(stored.details["retests"][0]["verdict"], "inconclusive");
}
