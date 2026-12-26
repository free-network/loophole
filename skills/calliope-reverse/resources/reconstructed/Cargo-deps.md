# Reconstructed Calliope crates — dependencies and build notes

The four `lib.rs` files in this directory are behavioural reconstructions of
the deployed Calliope WASM, taken from `reconstructed/<crate>/src/lib.rs` on the
operator host. They are **reference material, not the ground truth**: several
branches are known to differ from the deployed binaries (see
`../findings.md` §6 and `../analysis-parity.md`). The deployed WASM always wins.

## `Cargo.toml` dependencies (verbatim)

| Crate | `freenet-stdlib` | Other dependencies | Feature gating |
|---|---|---|---|
| `calliope-board` | `{ version = "0.8.5", features = ["contract"] }` | `serde = { version = "1", features = ["derive"] }`, `ciborium = "0.2"`, `ed25519-dalek = "2"`, `blake3 = "1"` | `[features] freenet-main-contract = []`; `crate-type = ["cdylib", "rlib"]` |
| `calliope-thread` | `{ version = "0.8.5", features = ["contract"] }` | `serde = { version = "1", features = ["derive"] }`, `ciborium = "0.2"`, `blake3 = "1"`, `ed25519-dalek = "2"` | `freenet-main-contract = []`; release `opt-level = "s"`, `lto = true` |
| `freepic-blob` | `{ version = "=0.8.5", features = ["contract"] }` | `blake3 = "1.8.5"` | `freenet-main-contract = []`; release `opt-level = "s"`, `lto = true`, `panic = "abort"`, `codegen-units = 1` |
| `web-container` | `{ version = "0.8.5", features = ["contract"] }` | `ciborium = "0.2"`, `ed25519-dalek = { version = "2", features = ["serde"] }`, `byteorder = "1.5"`, `serde = { version = "1", features = ["derive"] }` | `freenet-main-contract = []`; release `opt-level = "s"`, `lto = true`, `panic = "abort"` |

The original web-container WASM was built against **freenet-stdlib 0.4.0**
(registry paths in its data section); 0.4.0 is not vendored, so the reconstruction
targets 0.8.5. The four `ContractInterface` entry points are source-compatible
between those versions, but the host behaviour around them changed (current nodes
re-run `validate_state` after an update).

## Lockfile resolutions when the reconstructions were built

Versions resolved in the host `Cargo.lock` files (reconstruction build):

- `freenet-stdlib 0.8.5`
- `ciborium 0.2.2`
- `ed25519-dalek 2.2.0`, `curve25519-dalek 4.1.3`, `serde_with 3.25.0`
- `blake3 1.8.8` (the deployed Calliope binaries embed **blake3 1.8.5** strings)
- `serde 1.0.229` / `serde_core 1.0.229`
- `byteorder 1.5.0`, `bincode 1.3.3`, `bs58 0.5.1`

The versions embedded in the **deployed** WASM strings (from
`analysis/*/REPORT.md` and `../findings.md`) are: board/thread/blob
`freenet-stdlib 0.8.5`, `ciborium 0.2.2`, `ed25519-dalek 2.2.0`, `blake3 1.8.5`;
web `freenet-stdlib 0.4.0`, `ciborium 0.2.2`, `ed25519-dalek 2.x`,
`curve25519-dalek 4.1.3`, `byteorder`, `serde`, `serde_with 3.18.0` (pulled in).

## Build recipe (operator host, offline)

```bash
export CARGO_TARGET_DIR=$PWD/.cargo-target RUSTC_WRAPPER=
for k in freepic-blob calliope-board calliope-thread web-container; do
  cargo build --release --offline --features freenet-main-contract \
    --target wasm32-unknown-unknown --manifest-path reconstructed/$k/Cargo.toml
done
```

Important build details discovered during parity work (see
`../analysis-parity.md`):

- `freenet-stdlib` must have the `contract` feature; the `#[contract]` macro's
  exports are gated by the **crate** feature `freenet-main-contract`, so add
  `[features] freenet-main-contract = []` and build with it (otherwise the WASM
  has no `validate_state`/`update_state`/`summarize_state`/`get_state_delta`
  exports).
- `Parameters::len()` does not exist; use `parameters.as_ref().len()`.
- `UpdateModification` and `UpdateData` are `#[non_exhaustive]`: use
  `UpdateModification::valid` and a `_ => {}` match arm.
- Summaries use maps/sets: preserve key-sorted / sorted-set order or the bytes
  differ.
- Empty `StateSummary` means "peer has nothing"; the deployed contracts return
  the full state then.
- ed25519-dalek 2.2's `Display` appends ": Verification equation was not
  satisfied"; the deployed build prints only "signature error".

Within the agent sandbox, the same crates are available read-only at
`/crate-src/<name>-<version>` after `fetch_crate_source` (e.g.
`/crate-src/freenet-stdlib-0.8.5`). See the `rust-crate-sources` skill.
