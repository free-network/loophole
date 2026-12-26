//! Reconstruction of the Freenet **web-container** contract
//! (`freenet_website_contract`), the contract behind the live instance
//! `DPZS3nmaS8XRqLufy3cq4t2DWkfG8k22gi8jcbykRzAH`.
//!
//! The original wasm (`target-contract/web_container_contract.wasm`, 219525 B,
//! blake3 `7EBvjNgTAteeJBKE3TRHq9vSiDPi8Ex7aKWZfhwtf13r`) is a `freenet-stdlib`
//! 0.4.0 contract with a full `name` section, so every project function is
//! identifiable. Mapping of reconstructed items to original wasm symbols
//! (`wasm-objdump -x/-d` function indices):
//!
//! | wasm fn | symbol                                                                                          | here |
//! |---------|-------------------------------------------------------------------------------------------------|------|
//! | f37     | `_ZN135_..freenet_website_contract..WebsiteContainerContract..ContractInterface$GT$12update_state` | `update_state` (990 B body) |
//! | f38     | `_ZN24freenet_website_contract13parse_version17h28ea8e066609cc4aE`                                | `parse_version` (1407 B) |
//! | f40     | `...$GT$14validate_state17h5779577397dc7daaE`                                                     | `validate_state` (2938 B) |
//! | f48     | `...$GT$15get_state_delta17ha256f2e6c533122fE`                                                    | `get_state_delta` (965 B) |
//! | f49     | `...$GT$15summarize_state17h0959f6bab80b79ecE`                                                    | `summarize_state` (662 B) |
//! | f54-57  | exported `get_state_delta`, `summarize_state`, `update_state`, `validate_state`                   | `#[contract]` trampolines |
//!
//! Everything else in the module is monomorphised dependency code (ciborium 0.2.2,
//! ed25519-dalek 2.x + curve25519-dalek 4.1.3, byteorder, serde_core, bincode for
//! the host ABI, dlmalloc). The only non-stdlib dependency that shows up in the
//! wasm strings beyond those is `serde_with-3.18.0/src/utils.rs`, which is pulled
//! in by ed25519/curve25519-dalek, not by contract logic.
//!
//! ## State format (identical to the `river` web-container contract, same
//! constants, same error strings):
//!
//! ```text
//! [metadata_len: u64 big-endian][metadata: CBOR][web_len: u64 big-endian][web bytes]
//! ```
//!
//! `metadata` is `WebContainerMetadata`:
//!
//! ```text
//! { "version": u32, "signature": <64 u8> }
//! ```
//!
//! `signature` is `ed25519_dalek::Signature`, whose serde impl (ed25519 2.x
//! `src/serde.rs`) serialises as a *tuple* => CBOR `0x98 0x40` (array of 64
//! small ints) — exactly what the live state contains. Deserialisation uses
//! `deserialize_tuple(64, ..)`, which ciborium also satisfies from a CBOR byte
//! string, so a `bstr(64)` encoding is accepted too (verified live, test M1).
//!
//! `web` is an **XZ-compressed tar** of the site (`index.html` at root); the
//! contract never decompresses it, it only signs/hashes it. The node's HTTP
//! layer (`freenet-core/crates/core/src/server/app_packaging.rs`) does the
//! unpacking with the same framing and the same 1 KiB / 100 MB caps.
//!
//! Signature message: `version.to_be_bytes() || web_bytes` (4 + web_len bytes),
//! verified with `VerifyingKey::verify_strict`. Proven against the live state:
//! version 1792255472, web 209060 B, message 209064 B -> `SIGNATURE OK`.
//!
//! ## API notes (stdlib 0.4.0 -> 0.8.5)
//! The four `ContractInterface` methods have identical signatures in 0.4.0 and
//! 0.8.5, and `ContractError::{Other, Deser, InvalidState, InvalidUpdate,
//! InvalidUpdateWithInfo{reason}}` plus `ValidateResult::Valid`,
//! `UpdateModification::valid(..)`, `StateSummary::from(Vec<u8>)`,
//! `StateDelta::from(Vec<u8>)`, `UpdateData::State(..)` all still exist, so this
//! file compiles unchanged against both (the `#[contract]` re-export lives
//! behind the `contract` feature in 0.8.5). Behavioural difference in the host,
//! not the ABI: 0.4.0-era nodes accepted the update result without re-running
//! `validate_state`; current nodes revalidate the resulting state (see REPORT).

use byteorder::{BigEndian, ReadBytesExt};
use ciborium::{de::from_reader, ser::into_writer};
use ed25519_dalek::{Signature, VerifyingKey};
use freenet_stdlib::prelude::*;
use std::io::{Cursor, Read};

/// `MAX_METADATA_SIZE` — original: immediate `i64.const 1024` compare, error
/// string "Metadata size {} exceeds maximum allowed size of {} bytes".
const MAX_METADATA_SIZE: u64 = 1024; // 1 KiB
/// `MAX_WEB_SIZE` — original: `i64.const 104857600` compare, error string
/// "Web size {} exceeds maximum allowed size of {} bytes".
const MAX_WEB_SIZE: u64 = 1024 * 1024 * 100; // 100 MiB

/// Byte layout of the CBOR metadata blob. Field names in the wasm data section:
/// `version` / `signature` (`0x1005d5: "versionsignature"`).
#[derive(serde::Serialize, serde::Deserialize)]
struct WebContainerMetadata {
    /// Unix-seconds-ish monotonic counter; live state = 1792255472
    /// (2026-10-17). 0 is reserved/invalid.
    version: u32,
    /// ed25519 signature over `version.to_be_bytes() || web`.
    signature: Signature,
}

/// ```text
/// func[38] _ZN24freenet_website_contract13parse_version17h28ea8e066609cc4aE
/// ```
///
/// NEW in this contract (the `river` version duplicates this parsing inline in
/// every entry point). Reads `[len:u64 BE][CBOR metadata]` from the front of
/// `state` and returns `metadata.version`.
///
/// Error order and message strings, as recovered from the disassembly
/// (format-string statics resolved at virtual addresses 0x10037b, 0x1003d8,
/// 0x100952):
/// 1. state shorter than 8 bytes -> `Other("Failed to read metadata size: {io}")`
/// 2. `len > 1024` -> `Other("Metadata size {len} exceeds maximum allowed size of 1024 bytes")`
/// 3. short metadata slice -> `Other("Failed to read metadata: {io}")`
/// 4. CBOR failure -> `Deser(ciborium_error.to_string())`
///
/// Note: it does **not** look at the web length or web bytes at all, so
/// `update_state` (which uses only this helper) never notices a truncated or
/// oversized `web` section — proven live by test M7.
fn parse_version(state: &[u8]) -> Result<u32, ContractError> {
    let mut cursor = Cursor::new(state);

    let metadata_size = cursor
        .read_u64::<BigEndian>()
        .map_err(|e| ContractError::Other(format!("Failed to read metadata size: {}", e)))?;

    if metadata_size > MAX_METADATA_SIZE {
        return Err(ContractError::Other(format!(
            "Metadata size {} exceeds maximum allowed size of {} bytes",
            metadata_size, MAX_METADATA_SIZE
        )));
    }

    let mut metadata_bytes = vec![0; metadata_size as usize];
    cursor
        .read_exact(&mut metadata_bytes)
        .map_err(|e| ContractError::Other(format!("Failed to read metadata: {}", e)))?;

    let metadata: WebContainerMetadata =
        from_reader(&metadata_bytes[..]).map_err(|e| ContractError::Deser(e.to_string()))?;

    Ok(metadata.version)
}

pub struct WebsiteContainerContract;

#[contract]
impl ContractInterface for WebsiteContainerContract {
    /// ```text
    /// func[40] ...$GT$14validate_state17h5779577397dc7daaE   (2938 B)
    /// callees: CompressedEdwardsY::decompress (f174), ciborium deserialize_map
    /// (f12), ReadBytesExt::read_u64 (f43), u8::from_elem (f46) -> vec![0; n],
    /// <[u8]>::to_vec (f47) + Vec::spec_extend (f64) to build the message,
    /// VerifyingKey::verify_strict (f149), alloc::fmt::format (f44).
    /// ```
    ///
    /// Order of checks (each one identical to `river`, same strings):
    /// 1. `parameters.len() != 32` -> Other("Parameters must be 32 bytes")
    /// 2. `VerifyingKey::from_bytes` -> Other("Invalid public key: {e}")
    /// 3. metadata framing as in `parse_version` steps 1-4 (inlined here, with
    ///    the same "Failed to read metadata size"/"Metadata size ..."/"Failed
    ///    to read metadata" strings; the CBOR error becomes `Deser`)
    /// 4. `version == 0` -> `InvalidState`
    /// 5. web length: read u64 BE -> Other("Failed to read web size: {e}");
    ///    `> 100 MiB` -> Other("Web size {} exceeds maximum allowed size of {} bytes")
    /// 6. read web bytes -> Other("Failed to read web bytes: {e}")
    /// 7. `verify_strict(version.to_be_bytes() || web, signature)` ->
    ///    Other("Signature verification failed: {e}")   (dalek: "signature error")
    /// 8. `Ok(ValidateResult::Valid)`
    ///
    /// Trailing bytes after `web` are ignored (no cursor-exhaustion check).
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        // 1. parameters must be the raw 32-byte ed25519 verifying key
        let params_bytes: &[u8] = parameters.as_ref();
        if params_bytes.len() != 32 {
            return Err(ContractError::Other("Parameters must be 32 bytes".to_string()));
        }
        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(params_bytes);
        // 2.
        let verifying_key = VerifyingKey::from_bytes(&key_bytes)
            .map_err(|e| ContractError::Other(format!("Invalid public key: {}", e)))?;

        // 3. split the state
        let mut cursor = Cursor::new(state.as_ref());
        let metadata_size = cursor
            .read_u64::<BigEndian>()
            .map_err(|e| ContractError::Other(format!("Failed to read metadata size: {}", e)))?;
        if metadata_size > MAX_METADATA_SIZE {
            return Err(ContractError::Other(format!(
                "Metadata size {} exceeds maximum allowed size of {} bytes",
                metadata_size, MAX_METADATA_SIZE
            )));
        }
        let mut metadata_bytes = vec![0; metadata_size as usize];
        cursor
            .read_exact(&mut metadata_bytes)
            .map_err(|e| ContractError::Other(format!("Failed to read metadata: {}", e)))?;
        let metadata: WebContainerMetadata =
            from_reader(&metadata_bytes[..]).map_err(|e| ContractError::Deser(e.to_string()))?;

        // 4. version 0 is invalid (live: host reports "trying to read an invalid state")
        if metadata.version == 0 {
            return Err(ContractError::InvalidState);
        }

        // 5.
        let web_size = cursor
            .read_u64::<BigEndian>()
            .map_err(|e| ContractError::Other(format!("Failed to read web size: {}", e)))?;
        if web_size > MAX_WEB_SIZE {
            return Err(ContractError::Other(format!(
                "Web size {} exceeds maximum allowed size of {} bytes",
                web_size, MAX_WEB_SIZE
            )));
        }
        // 6.
        let mut webapp_bytes = vec![0; web_size as usize];
        cursor
            .read_exact(&mut webapp_bytes)
            .map_err(|e| ContractError::Other(format!("Failed to read web bytes: {}", e)))?;

        // 7. message = version_be(4) || web   (only these two fields!)
        let mut message = metadata.version.to_be_bytes().to_vec();
        message.extend_from_slice(&webapp_bytes);
        verifying_key
            .verify_strict(&message, &metadata.signature)
            .map_err(|_| ContractError::Other("Signature verification failed: signature error".to_string()))?;

        Ok(ValidateResult::Valid)
    }

    /// ```text
    /// func[37] ...$GT$12update_state17h2a7d05caddc2fbcbE   (990 B)
    /// callees: parse_version x2 (f38), fmt::format (f270), drops.
    /// NO ciborium serializer, NO verify_strict -> this function never checks
    /// the signature or even the web framing of the new state.
    /// ```
    ///
    /// 1. `current_version = if state.is_empty() { 0 } else { parse_version(state)? }`
    /// 2. `data.into_iter().next()` must be `UpdateData::State(new_state)`;
    ///    anything else (Delta, StateAndDelta, Related*, or an empty vec) ->
    ///    `Err(ContractError::InvalidUpdate)`.
    /// 3. `new_version = parse_version(new_state)?`
    /// 4. `new_version <= current_version` ->
    ///    `Err(InvalidUpdateWithInfo { reason: "New state version {new} must be
    ///    higher than current version {cur}" })`
    /// 5. `Ok(UpdateModification::valid(new_state))`  (full state replacement;
    ///    the host then re-runs validate_state, which is where a bad signature
    ///    is caught — live test U4).
    ///
    /// The empty-current-state case (version 0) means *any* version >= 1 state
    /// can be installed on a fresh/empty contract by update, subject to
    /// revalidation.
    fn update_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let current_version = if state.as_ref().is_empty() {
            0
        } else {
            parse_version(state.as_ref())?
        };

        if let Some(UpdateData::State(new_state)) = data.into_iter().next() {
            let new_version = parse_version(new_state.as_ref())?;
            if new_version <= current_version {
                return Err(ContractError::InvalidUpdateWithInfo {
                    reason: format!(
                        "New state version {} must be higher than current version {}",
                        new_version, current_version
                    ),
                });
            }
            Ok(UpdateModification::valid(new_state))
        } else {
            Err(ContractError::InvalidUpdate)
        }
    }

    /// ```text
    /// func[49] ...$GT$15summarize_state17h0959f6bab80b79ecE   (662 B)
    /// callees: parse_version (f38), ciborium_ll Header/Title encoding (f186).
    /// ```
    ///
    /// - empty state -> `StateSummary::from(vec![])`
    /// - otherwise `StateSummary::from(CBOR(version))` — i.e. a bare CBOR
    ///   unsigned integer (the original emits the ciborium_ll header bytes
    ///   directly; for the live version 1792255472 that is
    ///   `1a 6a d3 a5 f0`), exactly like river.
    /// - a malformed state propagates `parse_version`'s error.
    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        if state.as_ref().is_empty() {
            return Ok(StateSummary::from(Vec::new()));
        }
        let version = parse_version(state.as_ref())?;
        let mut summary = Vec::new();
        into_writer(&version, &mut summary).map_err(|e| ContractError::Deser(e.to_string()))?;
        Ok(StateSummary::from(summary))
    }

    /// ```text
    /// func[48] ...$GT$15get_state_delta17ha256f2e6c533122fE   (965 B)
    /// callees: parse_version (f38), ciborium deserialize_u64 (f13).
    /// ```
    ///
    /// - empty state -> empty delta
    /// - `current = parse_version(state)?`
    /// - `summary_version: u64 = from_reader(summary)`; a summary that is not a
    ///   CBOR integer -> `Deser(..)` (original calls `deserialize_u64`, not
    ///   `deserialize_u32` — river used u32)
    /// - `current as u64 > summary_version` -> **full state** as the delta
    /// - else -> empty delta (the delta size is the whole state; there is no
    ///   incremental delta for this contract at all)
    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        let current_version = parse_version(state.as_ref())?;
        let summary_version: u64 =
            from_reader(summary.as_ref()).map_err(|e| ContractError::Deser(e.to_string()))?;
        if u64::from(current_version) > summary_version {
            Ok(StateDelta::from(state.as_ref().to_vec()))
        } else {
            Ok(StateDelta::from(Vec::new()))
        }
    }
}
