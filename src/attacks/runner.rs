//! Manual/CI integration harness for the attack engine.
//!
//! Runs selected vectors against a real private testnet (1 gateway + 2 peers) through the same
//! `execute_vector` path the pipeline uses, and prints/saves each `AttackOutcome`.
//!
//! Usage (slow; ignored by default):
//! ```text
//! LOOPHOLE_TEST_VECTORS="calliope.thread-cap-eviction,calliope.board-cap-freeze" \
//!   cargo test --lib attacks::runner -- --ignored --nocapture
//! ```
//! Env: `LOOPHOLE_TEST_VECTORS` (comma-separated; default all executable), `LOOPHOLE_TEST_PARAMS`
//! (JSON object), `LOOPHOLE_TEST_GATEWAYS`, `LOOPHOLE_TEST_PEERS`, `LOOPHOLE_TEST_DATA_DIR`,
//! `LOOPHOLE_TEST_KEEP` (keep testnet data dirs).

use crate::config::Config;
use crate::model::*;
use crate::presets;
use crate::state::AppState;
use serde_json::{json, Value};

fn executable_vectors() -> Vec<&'static str> {
    vec![
        "calliope.thread-cap-eviction",
        "calliope.board-cap-freeze",
        "calliope.board-equal-bump-order",
        "calliope.board-fake-tombstone",
        "calliope.board-metadata-spoof",
        "calliope.thread-first-put-seq-freeze",
        "control.thread-state-merge-parity",
        "control.thread-update-seq",
        "control.board-pin-join",
        "radica.handle-backdate",
        "radica.feed-future-divergence",
        "radica.log-shared-fill",
        "radica.feed-legacy-pow-bypass",
        "radica.feed-legacy-comment-replay",
        "radica.log-dm-acl",
        "radica.room-takeover",
        "radica.handles-fold-trust",
        "radica.chat-delete-local",
        "control.feed-legacy-profile",
        "control.blob-immutability",
        "control.web-signature",
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore]
async fn run_attacks() {
    let data_dir = std::env::var("LOOPHOLE_TEST_DATA_DIR").unwrap_or_else(|_| {
        format!(
            "{}/target/runner-data/{}",
            env!("CARGO_MANIFEST_DIR"),
            chrono::Utc::now().format("%Y%m%d-%H%M%S")
        )
    });
    std::env::set_var("LOOPHOLE_DATA_DIR", &data_dir);
    std::fs::create_dir_all(&data_dir).unwrap();
    let config = Config::from_env();
    let state = AppState::new(config).expect("state");
    presets::seed(&state).expect("seed presets");

    let wanted: Vec<String> = match std::env::var("LOOPHOLE_TEST_VECTORS") {
        Ok(s) if !s.trim().is_empty() => s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
        _ => executable_vectors().iter().map(|s| s.to_string()).collect(),
    };
    let params: Value = std::env::var("LOOPHOLE_TEST_PARAMS")
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));
    let gateways: usize = std::env::var("LOOPHOLE_TEST_GATEWAYS").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
    let peers: usize = std::env::var("LOOPHOLE_TEST_PEERS").ok().and_then(|s| s.parse().ok()).unwrap_or(2);

    eprintln!("[runner] data_dir={data_dir} vectors={wanted:?}");
    let started = std::time::Instant::now();
    let testnet = crate::freenet::start_testnet_blocking(
        &state,
        StartTestnetRequest {
            name: Some("attack-runner".to_string()),
            gateways: Some(gateways),
            peers: Some(peers),
            binary: None,
        },
    )
    .await
    .expect("start testnet");
    eprintln!(
        "[runner] testnet {} running with {} nodes in {:?} (run_root={:?})",
        testnet.id,
        testnet.nodes.len(),
        started.elapsed(),
        testnet.run_root
    );

    let run_id = "run_runner";
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut errors = 0usize;
    let out_dir = std::path::Path::new(&data_dir).join("runner");
    let _ = std::fs::create_dir_all(&out_dir);
    for vector_id in &wanted {
        let ctx = AttackContext {
            run_id: Some(run_id.to_string()),
            intent_id: None,
            testnet_id: testnet.id.clone(),
            instance_id: String::new(),
            node_index: None,
            params: params.clone(),
        };
        let t0 = std::time::Instant::now();
        match super::execute_vector(&state, vector_id, &ctx).await {
            Ok(outcome) => {
                let elapsed = t0.elapsed();
                let proven = outcome.result.proven;
                if proven {
                    passed += 1;
                } else {
                    failed += 1;
                }
                let summary = json!({
                    "vector_id": vector_id,
                    "proven": proven,
                    "elapsed_ms": elapsed.as_millis(),
                    "finding_id": outcome.finding.as_ref().map(|f| f.id.clone()),
                    "finding_code": outcome.finding.as_ref().map(|f| f.code.clone()),
                    "finding_status": outcome.finding.as_ref().map(|f| f.status),
                    "finding_severity": outcome.finding.as_ref().map(|f| f.severity),
                    "instance_id": outcome.instance_id,
                    "evidence_ids": outcome.evidence_ids,
                    "facts": outcome.result.facts,
                    "title": outcome.result.title,
                    "result_summary": outcome.result.summary,
                    "observations": outcome.result.observations,
                    "details": outcome.result.details,
                });
                let _ = std::fs::write(
                    out_dir.join(format!("{}.json", vector_id.replace(['.', '/'], "_"))),
                    serde_json::to_vec_pretty(&summary).unwrap_or_default(),
                );
                println!(
                    "VECTOR {} proven={} finding={:?} evidence={} elapsed={}ms",
                    vector_id,
                    proven,
                    outcome.finding.as_ref().map(|f| f.id.clone()),
                    outcome.evidence_ids.len(),
                    elapsed.as_millis()
                );
                println!("  summary: {}", outcome.result.summary);
                if let Some(f) = &outcome.finding {
                    println!("  finding: id={} code={} status={} severity={}", f.id, f.code, f.status, f.severity);
                }
                for o in &outcome.result.observations {
                    println!("  obs: {o}");
                }
                println!("  facts: {:?}", outcome.result.facts);
            }
            Err(e) => {
                errors += 1;
                println!("VECTOR {} ERROR: {e:#}", vector_id);
                let _ = std::fs::write(
                    out_dir.join(format!("{}.error.txt", vector_id.replace(['.', '/'], "_"))),
                    format!("{e:#}"),
                );
            }
        }
    }
    eprintln!(
        "[runner] done: proven={passed} not_proven={failed} errors={errors} total_elapsed={:?}",
        started.elapsed()
    );
    if std::env::var("LOOPHOLE_TEST_KEEP").is_err() {
        let _ = crate::freenet::stop_testnet(&state, &testnet.id).await;
    }
    assert_eq!(errors, 0, "some vectors errored");
}

/// Exercise the public freenet API surface used by the server/CLI against a real private
/// testnet: non-blocking start, smoke, node logs, import, get state, manual update,
/// register_contract (preset and base64 wasm), and stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn api_lifecycle() {
    use base64::Engine as _;
    let data_dir = std::env::var("LOOPHOLE_TEST_DATA_DIR").unwrap_or_else(|_| {
        format!(
            "{}/target/runner-data/api-{}",
            env!("CARGO_MANIFEST_DIR"),
            chrono::Utc::now().format("%Y%m%d-%H%M%S")
        )
    });
    std::env::set_var("LOOPHOLE_DATA_DIR", &data_dir);
    std::fs::create_dir_all(&data_dir).unwrap();
    let state = AppState::new(Config::from_env()).expect("state");
    presets::seed(&state).expect("seed presets");

    // Non-blocking start: poll the DB until running.
    let started = crate::freenet::start_testnet(
        &state,
        StartTestnetRequest {
            name: Some("api-lifecycle".into()),
            gateways: Some(1),
            peers: Some(2),
            binary: None,
        },
    )
    .await
    .expect("start_testnet");
    assert_eq!(started.status, TestnetStatus::Starting);
    let mut testnet = started.clone();
    for _ in 0..180 {
        testnet = state.db.get_testnet(&started.id).unwrap().unwrap();
        if testnet.status != TestnetStatus::Starting {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    assert_eq!(testnet.status, TestnetStatus::Running, "testnet did not reach running: {:?}", testnet.error);
    assert_eq!(testnet.nodes.len(), 3);
    println!("[api] testnet {} running: {:?}", testnet.id, testnet.nodes.iter().map(|n| (n.index, n.role.clone(), n.ws_url.clone())).collect::<Vec<_>>());

    // Smoke (no instances yet).
    let smoke = crate::freenet::smoke_test(&state, &testnet.id).await.expect("smoke");
    println!("[api] smoke(no instances): ok={} detail={}", smoke["ok"], smoke["detail"]);
    assert_eq!(smoke["ok"], json!(true));

    // Node logs.
    for n in 0..3 {
        let logs = crate::freenet::list_node_logs(&state, &testnet.id, n, 20).await.expect("logs");
        println!("[api] node {n} logs: path={} exists={} lines={}", logs["path"], logs["exists"], logs["lines"].as_array().map(|a| a.len()).unwrap_or(0));
    }

    // Import the lab thread preset.
    let inst = crate::freenet::import_instance(
        &state,
        &testnet.id,
        ImportContractRequest {
            artifact_id: "preset-calliope-thread-lab".into(),
            name: Some("api thread".into()),
            params_hex: None,
            state_hex: None,
            all_nodes: true,
        },
    )
    .await
    .expect("import thread");
    println!("[api] imported thread instance {} freenet={} nodes={:?} state_len={:?}", inst.id, inst.instance_id_b58, inst.imported_nodes, inst.state_len);
    assert_eq!(inst.imported_nodes.len(), 3);

    // GET state.
    let st = crate::freenet::get_instance_state(&state, &inst.id, Some(0)).await.expect("get state");
    println!("[api] get_instance_state: ok={} len={} hash={}", st["ok"], st["state_len"], st["state_hash"]);
    assert_eq!(st["ok"], json!(true));

    // Manual update: add one post via Delta.
    let post = crate::freenet::calliope::post(1, "api post", "api", 1, &[7u8; 8], 1_700_000_000_000);
    let delta = crate::freenet::calliope::encode_value(&crate::freenet::calliope::thread_delta(vec![post], vec![])).unwrap();
    let upd = crate::freenet::manual_update(
        &state,
        &inst.id,
        ManualUpdateRequest { kind: "delta".into(), data_hex: hex::encode(&delta), node_index: Some(0) },
    )
    .await
    .expect("manual update");
    println!("[api] manual_update: ok={} state_len={:?} state_hash={:?} error={:?}", upd["ok"], upd["state_len"], upd["state_hash"], upd["error"]);
    assert_eq!(upd["ok"], json!(true));
    assert_eq!(upd["state_len"], json!(snapshot_state_len(&state, &inst.id).await));

    // Manual update with bad data -> reported ok=false, not an HTTP error.
    let bad = crate::freenet::manual_update(
        &state,
        &inst.id,
        ManualUpdateRequest { kind: "delta".into(), data_hex: "00".into(), node_index: Some(0) },
    )
    .await
    .expect("manual update bad");
    println!("[api] manual_update(bad delta): ok={} error={:?}", bad["ok"], bad["error"]);
    assert_eq!(bad["ok"], json!(false));

    // register_contract from a preset.
    let copy = crate::freenet::register_contract(
        &state,
        RegisterContractRequest {
            name: "Copied board preset".into(),
            kind: "calliope_board".into(),
            description: "copy of lab board".into(),
            wasm_path: None,
            wasm_base64: None,
            preset: Some("preset-calliope-board-lab".into()),
            params_hex: None,
            state_hex: None,
            default_state_path: None,
        },
    )
    .await
    .expect("register preset");
    println!("[api] register_contract(preset): id={} wasm_len={} params_len={} wasm_exists={}", copy.id, copy.wasm_len, copy.params_len, std::path::Path::new(&copy.wasm_path).exists());
    assert!(std::path::Path::new(&copy.wasm_path).exists());

    // register_contract from base64 wasm with explicit params.
    let wasm = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/contracts/calliope_thread.wasm")).unwrap();
    let params = crate::freenet::calliope::lab_thread_params("api-registered");
    let reg = crate::freenet::register_contract(
        &state,
        RegisterContractRequest {
            name: "Registered thread".into(),
            kind: "calliope_thread".into(),
            description: "base64 registered".into(),
            wasm_path: None,
            wasm_base64: Some(base64::engine::general_purpose::STANDARD.encode(&wasm)),
            preset: None,
            params_hex: Some(hex::encode(&params)),
            state_hex: None,
            default_state_path: None,
        },
    )
    .await
    .expect("register base64");
    println!("[api] register_contract(base64): id={} wasm_len={} instance={} code_hash={}", reg.id, reg.wasm_len, reg.instance_id_b58, reg.code_hash_hex);
    assert_eq!(reg.wasm_len, wasm.len());

    // Smoke after import: every node hosts the thread.
    let smoke2 = crate::freenet::smoke_test(&state, &testnet.id).await.expect("smoke2");
    println!("[api] smoke(with instance): ok={} nodes={}", smoke2["ok"], smoke2["nodes"]);
    assert_eq!(smoke2["ok"], json!(true));

    // Stop.
    crate::freenet::stop_testnet(&state, &testnet.id).await.expect("stop");
    let stopped = state.db.get_testnet(&testnet.id).unwrap().unwrap();
    assert_eq!(stopped.status, TestnetStatus::Stopped);
    assert!(state.testnets.lock().await.get(&testnet.id).is_none());
    println!("[api] stopped {}; status={}", testnet.id, stopped.status);
}

async fn snapshot_state_len(state: &std::sync::Arc<AppState>, instance_id: &str) -> u64 {
    let st = crate::freenet::get_instance_state(state, instance_id, Some(0)).await.unwrap();
    st["state_len"].as_u64().unwrap_or(0)
}

/// Validate the remaining public attack API surface: resolve_and_execute (default testnet),
/// list_vectors/get_vector counters, and executing a vector against a caller-supplied
/// already-imported instance.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn resolve_and_explicit_instance() {
    let data_dir = std::env::var("LOOPHOLE_TEST_DATA_DIR").unwrap_or_else(|_| {
        format!(
            "{}/target/runner-data/resolve-{}",
            env!("CARGO_MANIFEST_DIR"),
            chrono::Utc::now().format("%Y%m%d-%H%M%S")
        )
    });
    std::env::set_var("LOOPHOLE_DATA_DIR", &data_dir);
    std::fs::create_dir_all(&data_dir).unwrap();
    let state = AppState::new(Config::from_env()).expect("state");
    presets::seed(&state).expect("seed presets");

    // Before any testnet: resolve_and_execute must fail with a clear error.
    let err = super::resolve_and_execute(
        &state,
        "control.blob-immutability",
        AttackRequest::default(),
    )
    .await
    .err()
    .map(|e| format!("{e:#}"))
    .unwrap_or_default();
    println!("[resolve] no-testnet error: {err}");
    assert!(err.contains("no running testnet"), "unexpected error: {err}");

    let testnet = crate::freenet::start_testnet_blocking(
        &state,
        StartTestnetRequest {
            name: Some("resolve-test".into()),
            gateways: Some(1),
            peers: Some(2),
            binary: None,
        },
    )
    .await
    .expect("testnet");

    let before = super::list_vectors(&state).expect("list_vectors");
    let implemented = before.iter().filter(|v| v.def.implemented).count();
    let proven_before = before.iter().filter(|v| v.proven).count();
    println!("[resolve] catalog: {} vectors, {} implemented, {} proven before", before.len(), implemented, proven_before);
    assert!(implemented >= 18);
    assert_eq!(proven_before, 0);

    // Import a board instance with explicit unique params, then run a vector against it.
    let unique = crate::freenet::calliope::unique_tag("explicit-instance");
    let params = crate::freenet::calliope::lab_board_params(&unique);
    let inst = crate::freenet::import_instance(
        &state,
        &testnet.id,
        ImportContractRequest {
            artifact_id: "preset-calliope-board-general".into(),
            name: Some("explicit board".into()),
            params_hex: Some(hex::encode(&params)),
            state_hex: None,
            all_nodes: true,
        },
    )
    .await
    .expect("import board");
    let ctx = AttackContext {
        run_id: Some("run_explicit".into()),
        intent_id: None,
        testnet_id: testnet.id.clone(),
        instance_id: inst.id.clone(),
        node_index: None,
        params: json!({}),
    };
    let outcome = super::execute_vector(&state, "calliope.board-metadata-spoof", &ctx)
        .await
        .expect("explicit instance attack");
    println!(
        "[resolve] explicit-instance board-metadata-spoof: proven={} finding={:?} instance_id={:?} (expected {})",
        outcome.result.proven,
        outcome.finding.as_ref().map(|f| f.id.clone()),
        outcome.instance_id,
        inst.id
    );
    assert!(outcome.result.proven);
    assert_eq!(outcome.instance_id.as_deref(), Some(inst.id.as_str()));
    let f = outcome.finding.as_ref().expect("finding");
    assert_eq!(f.instance_id.as_deref(), Some(inst.id.as_str()));
    assert_eq!(f.run_id.as_deref(), Some("run_explicit"));
    assert!(!f.evidence_ids.is_empty());

    // resolve_and_execute with no testnet_id picks the running testnet; no instance_id means a
    // fresh lab instance is created by the vector.
    let resolved = super::resolve_and_execute(
        &state,
        "control.blob-immutability",
        AttackRequest { testnet_id: None, instance_id: None, node_index: None, params: json!({}) },
    )
    .await
    .expect("resolve_and_execute");
    println!(
        "[resolve] resolve_and_execute(blob): proven={} finding={:?} instance={:?}",
        resolved.result.proven,
        resolved.finding.as_ref().map(|f| f.id.clone()),
        resolved.instance_id
    );
    assert!(resolved.result.proven);
    assert!(resolved.instance_id.is_some());

    let after = super::list_vectors(&state).expect("list_vectors");
    let spoof = super::get_vector(&state, "calliope.board-metadata-spoof").unwrap().unwrap();
    let blob = super::get_vector(&state, "control.blob-immutability").unwrap().unwrap();
    println!(
        "[resolve] counters: spoof proven={} findings={} runs={}; blob proven={} findings={} runs={}",
        spoof.proven, spoof.findings, spoof.runs, blob.proven, blob.findings, blob.runs
    );
    // Direct execute_vector/resolve_and_execute calls do not create Run rows, so `runs` stays 0
    // here; pipeline-created runs increment it via their Run.vector_ids / intents.
    assert!(spoof.proven && spoof.findings >= 1);
    assert!(blob.proven && blob.findings >= 1);
    assert!(after.iter().filter(|v| v.proven).count() >= 2);
    assert!(super::get_vector(&state, "nope").unwrap().is_none());

    crate::freenet::stop_testnet(&state, &testnet.id).await.expect("stop");
}
