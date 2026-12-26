//! Built-in contract artifacts. The WASM binaries and observed states under
//! `assets/` are real Calliope contracts recovered from the live network and the
//! real Radica feed/log/media contracts from the upstream repository.
//!
//! Seeding is idempotent and happens once on first boot.

use crate::keys::{self, ATTACKER_LABEL, LAB_OWNER_LABEL, PEER_A_LABEL, PEER_B_LABEL, VICTIM_LABEL};
use crate::model::{now_iso, ContractArtifact};
use crate::state::AppState;
use anyhow::{anyhow, Context, Result};
use serde::Serialize;
use std::path::Path;

#[derive(Serialize)]
struct EmptyBoard {
    threads: Vec<serde_json::Value>,
    removals: Vec<serde_json::Value>,
    pins: Vec<serde_json::Value>,
}

#[derive(Serialize)]
struct EmptyThread {
    posts: Vec<serde_json::Value>,
    removals: Vec<serde_json::Value>,
}

pub fn empty_board_state() -> Vec<u8> {
    let mut buf = Vec::new();
    ciborium::into_writer(
        &EmptyBoard {
            threads: vec![],
            removals: vec![],
            pins: vec![],
        },
        &mut buf,
    )
    .expect("encode empty board");
    buf
}

pub fn empty_thread_state() -> Vec<u8> {
    let mut buf = Vec::new();
    ciborium::into_writer(
        &EmptyThread {
            posts: vec![],
            removals: vec![],
        },
        &mut buf,
    )
    .expect("encode empty thread");
    buf
}

pub fn lab_board_params() -> Vec<u8> {
    let mut p = vec![0x01u8];
    p.extend_from_slice(&keys::pubkey_bytes(LAB_OWNER_LABEL));
    p.extend_from_slice(b"loophole-lab");
    p
}

pub fn lab_thread_params() -> Vec<u8> {
    let mut p = vec![0x01u8];
    p.extend_from_slice(&keys::pubkey_bytes(LAB_OWNER_LABEL));
    let nonce = blake3::hash(b"freenet-loophole:lab-thread-nonce:v1");
    p.extend_from_slice(&nonce.as_bytes()[..16]);
    p.extend_from_slice(b"@loophole-lab");
    p
}

pub fn radica_handles_params() -> Vec<u8> {
    b"radica/handles|/v1/contract/web/radica/".to_vec()
}

pub fn radica_reports_params() -> Vec<u8> {
    b"radica/reports|/v1/contract/web/radica/".to_vec()
}

pub fn radica_dm_params() -> Vec<u8> {
    format!(
        "radica/dm/{}:{}|/v1/contract/web/radica/",
        keys::pubkey_hex(PEER_A_LABEL),
        keys::pubkey_hex(PEER_B_LABEL)
    )
    .into_bytes()
}

fn read(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).with_context(|| format!("read {}", path.display()))
}

fn write_artifact(
    state: &AppState,
    id: &str,
    name: &str,
    kind: &str,
    description: &str,
    wasm_src: &Path,
    params: Vec<u8>,
    default_state: Vec<u8>,
    source: &str,
) -> Result<()> {
    if state.db.get_artifact(id)?.is_some() {
        return Ok(());
    }
    let wasm = read(wasm_src)?;
    if wasm.is_empty() {
        return Err(anyhow!("empty wasm for {id}"));
    }
    let code_hash = keys::wasm_code_hash(&wasm);
    let code_hash_hex = hex::encode(code_hash);
    let code_hash_b58 = keys::base58(&code_hash);
    let instance_b58 = keys::instance_id_b58(&code_hash, &params);
    let instance_hex = hex::encode(keys::instance_id_bytes(&code_hash, &params));

    let wasm_path = state.config.artifacts_dir().join(format!("{id}.wasm"));
    std::fs::write(&wasm_path, &wasm)?;
    let state_path = if default_state.is_empty() {
        String::new()
    } else {
        let p = state.config.state_dir().join(format!("{id}.state"));
        std::fs::write(&p, &default_state)?;
        p.to_string_lossy().to_string()
    };

    let artifact = ContractArtifact {
        id: id.to_string(),
        name: name.to_string(),
        kind: kind.to_string(),
        description: description.to_string(),
        wasm_path: wasm_path.to_string_lossy().to_string(),
        wasm_sha256: hex::encode(blake3::hash(&wasm).as_bytes()),
        wasm_len: wasm.len(),
        code_hash_hex,
        code_hash_b58,
        params_hex: hex::encode(&params),
        params_len: params.len(),
        instance_id_b58: instance_b58,
        instance_id_hex: instance_hex,
        default_state_hex: if default_state.len() <= 4096 {
            hex::encode(&default_state)
        } else {
            String::new()
        },
        default_state_path: state_path,
        default_state_len: default_state.len(),
        source: source.to_string(),
        created_at: now_iso(),
    };
    state.db.save_artifact(&artifact)?;
    tracing::info!(artifact = id, kind, "seeded contract artifact");
    Ok(())
}

pub fn seed(state: &AppState) -> Result<()> {
    let a = &state.config.assets_dir;
    let c = a.join("contracts");
    let s = a.join("states");
    let src_calliope = "https://calliope site DPZS3nmaS8XRqLufy3cq4t2DWkfG8k22gi8jcbykRzAH (recovered 2026-12-01)";
    let src_radica = "https://github.com/scobru/radica @ 1f02a0d1";

    // --- Calliope, real observed instances --------------------------------
    write_artifact(
        state,
        "preset-calliope-board-general",
        "Calliope board · general (real)",
        "calliope_board",
        "Calliope board/registry contract at its live general-board parameters (real 17 KB state). Admin signatures not forgeable; lab instance uses our key.",
        &c.join("calliope_board.wasm"),
        read(&s.join("calliope_board_general.params"))?,
        read(&s.join("calliope_board_general.state"))?,
        src_calliope,
    )?;
    write_artifact(
        state,
        "preset-calliope-thread-rooms",
        "Calliope thread · rooms (real)",
        "calliope_thread",
        "Calliope append-only thread contract with its live rooms parameters and 15-post state. Unauthenticated 300-post cap eviction needs no key; UpdateData::State merges like Delta (disproven replacement lead).",
        &c.join("calliope_thread.wasm"),
        read(&s.join("calliope_thread_3rS9sW.params"))?,
        read(&s.join("calliope_thread_3rS9sW.state"))?,
        src_calliope,
    )?;
    write_artifact(
        state,
        "preset-calliope-web",
        "Calliope web container (real)",
        "calliope_web",
        "Signed web-container contract state (calliope site). Version monotonic; signature verified by validate_state.",
        &c.join("calliope_web.wasm"),
        read(&s.join("calliope_web.params"))?,
        read(&s.join("calliope_web.state"))?,
        src_calliope,
    )?;
    write_artifact(
        state,
        "preset-freepic-blob",
        "FreePic content-addressed blob (real)",
        "freepic_blob",
        "Content-addressed immutable blob contract: params = blake3(state). Negative control for integrity.",
        &c.join("freepic_blob.wasm"),
        read(&s.join("freepic_blob1.params"))?,
        read(&s.join("freepic_blob1.state"))?,
        src_calliope,
    )?;

    // --- Calliope lab instances (our owner key) ---------------------------
    write_artifact(
        state,
        "preset-calliope-board-lab",
        "Calliope board · lab key",
        "calliope_board",
        "Calliope board contract with a known owner key (loophole lab) and empty state. Supports signed pin/remove experiments.",
        &c.join("calliope_board.wasm"),
        lab_board_params(),
        empty_board_state(),
        "freenet-loophole lab instance of real Calliope WASM",
    )?;
    write_artifact(
        state,
        "preset-calliope-thread-lab",
        "Calliope thread · lab key",
        "calliope_thread",
        "Calliope thread contract with a known owner key and empty state. Supports removal-signature and replacement experiments.",
        &c.join("calliope_thread.wasm"),
        lab_thread_params(),
        empty_thread_state(),
        "freenet-loophole lab instance of real Calliope WASM",
    )?;

    // --- Radica, real WASM with deterministic lab keys --------------------
    write_artifact(
        state,
        "preset-radica-feed",
        "Radica feed (real WASM)",
        "radica_feed",
        "Radica feed contract, params = deterministic lab victim pubkey. Deployed profile/v3 signs enc_pub; legacy v=None comments/likes skip PoW and legacy comments replay across feeds.",
        &c.join("radica_feed.wasm"),
        keys::pubkey_bytes(VICTIM_LABEL).to_vec(),
        Vec::new(),
        src_radica,
    )?;
    write_artifact(
        state,
        "preset-radica-log-handles",
        "Radica handles log (real WASM)",
        "radica_log",
        "Shared Radica 'handles' log (owner-less). Accepts backdated ts=1 claims and is subject to shared-log fill DoS.",
        &c.join("radica_log.wasm"),
        radica_handles_params(),
        Vec::new(),
        src_radica,
    )?;
    write_artifact(
        state,
        "preset-radica-log-reports",
        "Radica reports log (real WASM)",
        "radica_log",
        "Shared Radica 'reports' log (owner-less) used for the 10k-entry fill DoS proof.",
        &c.join("radica_log.wasm"),
        radica_reports_params(),
        Vec::new(),
        src_radica,
    )?;
    write_artifact(
        state,
        "preset-radica-log-dm",
        "Radica DM log (real WASM)",
        "radica_log",
        "Radica DM log for lab peers A:B; the contract does not restrict authors to the participants.",
        &c.join("radica_log.wasm"),
        radica_dm_params(),
        Vec::new(),
        src_radica,
    )?;
    {
        let state_bytes = b"freenet-loophole-media-fixture:v1".to_vec();
        let params = blake3::hash(&state_bytes).as_bytes().to_vec();
        write_artifact(
            state,
            "preset-radica-media",
            "Radica media (real WASM)",
            "radica_media",
            "Radica immutable media contract; params = blake3(state). Negative control.",
            &c.join("radica_media.wasm"),
            params,
            state_bytes,
            src_radica,
        )?;
    }

    // Silence unused warning for attacker label on builds where it is used only
    // by attack modules.
    let _ = ATTACKER_LABEL;
    Ok(())
}
