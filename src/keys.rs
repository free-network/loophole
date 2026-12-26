//! Deterministic lab keys and Freenet key/hash helpers.
//!
//! Real Freenet addresses are `base58(blake3(code_hash || parameters))`; the code
//! hash is `blake3(wasm_bytes)`. Test keys are derived from labels so exploit
//! runs are reproducible across machines and runs.

use anyhow::{anyhow, Result};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};

pub const LAB_OWNER_LABEL: &str = "freenet-loophole:lab-owner:v1";
pub const VICTIM_LABEL: &str = "freenet-loophole:victim:v1";
pub const ATTACKER_LABEL: &str = "freenet-loophole:attacker:v1";
pub const PEER_A_LABEL: &str = "freenet-loophole:peer-a:v1";
pub const PEER_B_LABEL: &str = "freenet-loophole:peer-b:v1";
pub const PEER_C_LABEL: &str = "freenet-loophole:peer-c:v1";

pub fn signing_key(label: &str) -> SigningKey {
    let h = blake3::hash(label.as_bytes());
    SigningKey::from_bytes(h.as_bytes())
}

pub fn verifying_key(label: &str) -> VerifyingKey {
    signing_key(label).verifying_key()
}

pub fn pubkey_bytes(label: &str) -> [u8; 32] {
    verifying_key(label).to_bytes()
}

pub fn pubkey_hex(label: &str) -> String {
    hex::encode(pubkey_bytes(label))
}

pub fn sign_bytes(label: &str, msg: &[u8]) -> [u8; 64] {
    signing_key(label).sign(msg).to_bytes()
}

pub fn sign_hex(label: &str, msg: &[u8]) -> String {
    hex::encode(sign_bytes(label, msg))
}

pub fn wasm_code_hash(wasm: &[u8]) -> [u8; 32] {
    *blake3::hash(wasm).as_bytes()
}

pub fn instance_id_bytes(code_hash: &[u8; 32], params: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(code_hash);
    h.update(params);
    *h.finalize().as_bytes()
}

pub fn base58(bytes: &[u8]) -> String {
    bs58::encode(bytes).with_alphabet(bs58::Alphabet::BITCOIN).into_string()
}

pub fn instance_id_b58(code_hash: &[u8; 32], params: &[u8]) -> String {
    base58(&instance_id_bytes(code_hash, params))
}

pub fn parse_hex32(s: &str) -> Result<[u8; 32]> {
    let b = hex::decode(s.trim()).map_err(|e| anyhow!("invalid hex: {e}"))?;
    b.try_into().map_err(|_| anyhow!("expected 32 bytes, got {}", s.len() / 2))
}

pub fn parse_hex64(s: &str) -> Result<[u8; 64]> {
    let b = hex::decode(s.trim()).map_err(|e| anyhow!("invalid hex: {e}"))?;
    b.try_into().map_err(|_| anyhow!("expected 64 bytes, got {}", s.len() / 2))
}
