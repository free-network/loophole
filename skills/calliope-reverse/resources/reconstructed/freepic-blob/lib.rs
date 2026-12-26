//! Reconstruction of the `freepic_blob` Freenet contract.
//!
//! Original artifact: `contracts/freepic_blob.wasm` (113_740 bytes,
//! code hash `00f3920a73aa993aa2a8d3d7032836f9b170ba396236e3c386070611b0ce7654`,
//! built against freenet-stdlib 0.8.5, blake3 1.8.5, no name section).
//!
//! Model
//! -----
//! The contract is a content-addressed immutable byte container:
//!
//! * `parameters` = exactly 32 bytes = `BLAKE3(state)`.
//! * `state`      = arbitrary bytes (image, GIF, thumbnail, WebApp-framed image,
//!   or a `CMM1` chunk manifest) with `state.len() <= 480 * 1024 = 491_520`.
//! * Otherwise the state is opaque: no magic bytes / image-format check exists
//!   in the wasm (verified by PUTting arbitrary 100 random bytes).
//!
//! This was confirmed against the original wasm on a local node; see
//! `analysis/blob/REPORT.md` for the probe transcript.

#![cfg_attr(not(feature = "freenet-main-contract"), allow(dead_code))]

use freenet_stdlib::prelude::*;

/// The one hard state-size limit in the wasm: `if len > 491_520 { Invalid }`.
pub const MAX_STATE_BYTES: usize = 480 * 1024; // 491_520
/// `parameters` must be a raw 32-byte BLAKE3 digest (no domain prefix).
pub const PARAM_BYTES: usize = 32;

pub struct BlobContract;

impl ContractInterface for BlobContract {
    /// `validate_state` in the wasm (export func 34 -> func 19 -> func 7):
    ///
    /// 1. `parameters.len() != 32`  -> `ContractError` whose message is
    ///    `parameters must be a {32}-byte BLAKE3 digest, got {len}`.
    /// 2. `state.len() > 491_520`   -> `ValidateResult::Invalid`.
    /// 3. `blake3(state) != parameters` -> `ValidateResult::Invalid`.
    /// 4. otherwise                 -> `ValidateResult::Valid`.
    ///
    /// Note: on a stock node the params-length failure is surfaced as the
    /// generic `reason: not valid` (the host maps invalid validation to
    /// `ContractError::Put`), but the formatted string is present in the wasm
    /// data section and is reproduced faithfully here.
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        validate(parameters.as_ref(), state.as_ref())
    }

    /// The blob is immutable. The only accepted update is a proposal whose
    /// payload bytes are byte-identical to the current state (and therefore
    /// hash to the same parameters); anything else is rejected with
    /// `ContractError::InvalidState` ("trying to read an invalid state").
    ///
    /// Observed on the original wasm:
    /// * `UpdateData::State(current_state)`   -> success (no-op)
    /// * `UpdateData::State(other_bytes)`     -> Err(InvalidState)
    /// * `UpdateData::Delta(current_state)`   -> success (no-op)
    /// * `UpdateData::Delta(b"hello")`        -> Err(InvalidState)
    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        updates: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let current = state.as_ref();
        for update in updates {
            let proposed: &[u8] = match &update {
                UpdateData::State(s) => s.as_ref(),
                UpdateData::Delta(d) => d.as_ref(),
                UpdateData::StateAndDelta { state, .. } => state.as_ref(),
                // Related* variants are never meaningful for a self-contained
                // blob; the original rejects them through the same error.
                _ => return Err(ContractError::InvalidState),
            };
            if proposed != current {
                return Err(ContractError::InvalidState);
            }
            if parameters.as_ref().len() != PARAM_BYTES
                || blake3::hash(proposed).as_bytes() != parameters.as_ref()
            {
                return Err(ContractError::InvalidState);
            }
        }
        // No state change: keep the stored bytes as they are.
        Ok(UpdateModification::valid(state))
    }

    /// `summarize_state` (export func 32 -> func 22 -> func 13) allocates a
    /// single byte `state.len() != 0`. Confirmed live: updating the real blob
    /// printed `summary: StateSummary([1])`.
    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let flag = u8::from(!state.as_ref().is_empty());
        Ok(StateSummary::from(vec![flag]))
    }

    /// `get_state_delta` (export func 31 -> func 21 -> func 11).
    ///
    /// Summary `[0]` / empty means the peer has no state -> ship the whole
    /// state as the delta (single-shot full sync). A non-zero summary means
    /// the peer already holds the state (it is immutable) -> empty delta.
    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let s = summary.as_ref();
        let peer_has_state = !s.is_empty() && s[0] != 0;
        if peer_has_state || state.as_ref().is_empty() {
            Ok(StateDelta::from(Vec::new()))
        } else {
            Ok(StateDelta::from(state.as_ref().to_vec()))
        }
    }
}

/// Shared core so the logic can be unit tested without the host.
pub fn validate(parameters: &[u8], state: &[u8]) -> Result<ValidateResult, ContractError> {
    if parameters.as_ref().len() != PARAM_BYTES {
        return Err(ContractError::Other(format!(
            "parameters must be a {}-byte BLAKE3 digest, got {}",
            PARAM_BYTES,
            parameters.len()
        )));
    }
    if state.len() > MAX_STATE_BYTES {
        return Ok(ValidateResult::Invalid);
    }
    if blake3::hash(state).as_bytes() != parameters {
        return Ok(ValidateResult::Invalid);
    }
    Ok(ValidateResult::Valid)
}

// ---------------------------------------------------------------------------
// Raw ABI exports, byte-for-byte the same shape as the original wasm:
//   validate_state(i64, i64, i64) -> i64   (export func 34)
//   update_state(i64, i64, i64) -> i64     (export func 33)
//   summarize_state(i64, i64) -> i64       (export func 32)
//   get_state_delta(i64, i64, i64) -> i64  (export func 31)
// The i64 pointers are `StreamingBuffer`s set up by the host; the stdlib
// `inner_*` helpers deserialize the arguments, call the trait impl above and
// return a pointer to a bincode-serialized `ContractInterfaceResult`.
// ---------------------------------------------------------------------------

#[cfg(feature = "freenet-main-contract")]
mod exports {
    use super::BlobContract;
    use freenet_stdlib::memory::wasm_interface;

    #[no_mangle]
    pub extern "C" fn validate_state(parameters: i64, state: i64, related: i64) -> i64 {
        wasm_interface::inner_validate_state::<BlobContract>(parameters, state, related)
    }

    #[no_mangle]
    pub extern "C" fn update_state(parameters: i64, state: i64, updates: i64) -> i64 {
        wasm_interface::inner_update_state::<BlobContract>(parameters, state, updates)
    }

    #[no_mangle]
    pub extern "C" fn summarize_state(parameters: i64, state: i64) -> i64 {
        wasm_interface::inner_summarize_state::<BlobContract>(parameters, state)
    }

    #[no_mangle]
    pub extern "C" fn get_state_delta(parameters: i64, state: i64, summary: i64) -> i64 {
        wasm_interface::inner_get_state_delta::<BlobContract>(parameters, state, summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(state: &[u8]) -> Vec<u8> {
        blake3::hash(state).as_bytes().to_vec()
    }

    #[test]
    fn accepts_hash_matching_state() {
        let state = b"hello blob";
        assert!(matches!(validate(&params(state), state), Ok(ValidateResult::Valid)));
    }

    #[test]
    fn rejects_wrong_params_length() {
        let err = validate(&[0u8; 31], b"x").unwrap_err();
        assert!(format!("{err}").contains("parameters must be a 32-byte BLAKE3 digest, got 31"));
    }

    #[test]
    fn rejects_hash_mismatch() {
        assert!(matches!(validate(&[0u8; 32], b"x"), Ok(ValidateResult::Invalid)));
    }

    #[test]
    fn rejects_oversized_state() {
        let state = vec![7u8; MAX_STATE_BYTES + 1];
        assert!(matches!(validate(&params(&state), &state), Ok(ValidateResult::Invalid)));
    }

    #[test]
    fn accepts_exact_cap() {
        let state = vec![7u8; MAX_STATE_BYTES];
        assert!(matches!(validate(&params(&state), &state), Ok(ValidateResult::Valid)));
    }
}
