# Reconstruction parity report

Date: 2026-12-01. Compares each `reconstructed/<kind>/` crate (built with
`cargo build --release --features freenet-main-contract --target wasm32-unknown-unknown`)
against the deployed wasm, through the direct ABI harness
(`analysis/board/tests/harness.mjs`, stdlib 0.8.5 FFI). "Equal" means the
`ContractInterfaceResult` bincode bytes (return kind + payload) are identical,
not merely equivalent.

Build commands (offline, `RUSTC_WRAPPER=` because the environment's sccache
shim points at a missing temp path):

```bash
export CARGO_TARGET_DIR=$PWD/.cargo-target RUSTC_WRAPPER=
for k in freepic-blob calliope-board calliope-thread web-container; do
  cargo build --release --offline --features freenet-main-contract \
    --target wasm32-unknown-unknown --manifest-path reconstructed/$k/Cargo.toml
done
```

| contract | case | original | reconstruction | equal |
|---|---|---|---|---|
| blob | validate real state + params | `Ok(Valid)` | `Ok(Valid)` | yes |
| blob | validate wrong 32-byte params | `Ok(Invalid)` | `Ok(Invalid)` | yes |
| blob | summarize real state | `Ok(StateSummary([1]))` | same | yes |
| blob | delta vs empty summary | 81 570 B full state | same | yes |
| blob | delta vs summary `[1]` | empty | empty | yes |
| blob | update identical state | `Ok(state)` | same | yes |
| board | validate real 43-thread board | `Ok(Valid)` | `Ok(Valid)` | yes |
| board | validate unsorted / duplicate states | `Ok(Invalid)` | `Ok(Invalid)` | yes |
| board | summarize real board | 3 202 B CBOR summary | same bytes | yes |
| board | delta vs own summary | 38 B empty delta | same | yes |
| board | delta vs empty summary | 17 269 B full delta | same | yes |
| board | update empty state + 1 entry | 200 B result | same bytes | yes |
| thread | validate real 15-post thread | `Ok(Valid)` | `Ok(Valid)` | yes |
| thread | summarize real thread | 519 B CBOR summary | same bytes | yes |
| thread | delta vs own summary | 30 B empty delta | same | yes |
| thread | delta vs empty summary | 2 255 B full delta | same | yes |
| thread | update empty state + 1 post | 106 B result | same bytes | yes |
| web | validate real state + key | `Ok(Valid)` | `Ok(Valid)` | yes |
| web | validate wrong key | `Err("Signature verification failed: signature error")` | same 62 B | yes |
| web | summarize real state | CBOR u32 version | same | yes |
| web | delta vs own summary | empty | empty | yes |
| web | delta vs empty summary | 89 B | same | yes |
| web | update same state (State) | `Err(InvalidUpdateWithInfo(version...))` | same | yes |

## Reconstruction fixes made while reaching parity

- `freenet-stdlib` must be declared with `features = ["contract"]`; the
  `#[contract]` macro's exports are gated by a **crate** feature named
  `freenet-main-contract` (add `[features] freenet-main-contract = []` and build
  with it, or the wasm has no `validate_state`/… exports).
- `Parameters::len()` does not exist; use `parameters.as_ref().len()`/`size()`.
- `UpdateModification` is `#[non_exhaustive]`; use `UpdateModification::valid`.
- `UpdateData` is non-exhaustive: add a `_ => {}` match arm.
- Summaries are sets/maps: thread `post_ids`/`removed` are **sorted** (BTreeSet
  order), board maps are key-sorted; preserve that or the bytes differ.
- Empty `StateSummary` means "peer has nothing": treat it as the default summary
  in `get_state_delta` (the deployed contracts return the full state then).
- ed25519-dalek 2.2's `Display` adds ": Verification equation was not
  satisfied"; the deployed build prints only "signature error", so normalize the
  message if byte parity of errors matters.

Remaining known difference: none on the tested cases. Untested: exotic
`UpdateData` variants (`Related*`, `StateAndDelta`), `OldestRetained` horizons,
multi-element `Vec<UpdateData>`, and >cap stress cases (see each report's
"uncertainties").
