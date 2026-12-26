# DISCOVERY — freepic blob contract

- wasm: `contracts/freepic_blob.wasm`, 113 740 B, code hash `00f3920a…`, stdlib 0.8.5, blake3 1.8.5.
- Instance `DH9gq2kkbDvm9nupTkE8iyxftNU2sGeszcjcejtBQtTh`; state = `blob1.state` (81 558 B GIF).
- **params = exactly 32 raw bytes = `BLAKE3(state)`** (no prefix, no encoding). Wrong length →
  formatted error `parameters must be a 32-byte BLAKE3 digest, got N` (data @0x10010d, func7);
  node surfaces it as `not valid`.
- **State cap = 491 520 B (480 KiB)**; 491 520 PUTs, 491 521 → Invalid.
- **No content checks**: arbitrary 100 random bytes accepted. State is opaque (image, thumb,
  WebApp-framed `FPC1` blob, or `CMM1` manifest).
- **Immutable**: `update_state` accepts only a payload byte-identical to current state
  (`State` or `Delta`, observed both), else `ContractError::InvalidState`
  (“trying to read an invalid state”). No real mutation.
- **summarize_state = 1 byte** `state_len != 0` (live: `StateSummary([1])`).
- **get_state_delta**: summary `!= 0` → empty delta; else full state as delta (one-shot sync).
- **Chunking is client-side** (`app.pretty.js`): media split into 480 KiB chunks, 11 data + 3
  striped parity per group; every chunk and the manifest are separate blob contracts with
  params = blake3(bytes). Manifest `CMM1` header 32 B (magic/ver/kind/mime/flags/totalLen/
  chunkLen/w/h/duration/k/m) + k+m 32-byte chunk hashes; manifest state = manifest bytes.
- Framed single image = `u64be metaLen ‖ "FPC1"+mime+w+h ‖ u64be webLen ‖ xz-webapp`.
- Reconstruction: `reconstructed/freepic-blob/` (Cargo.toml + src/lib.rs, blake3, stdlib 0.8.5).
- Evidence: `analysis/blob/REPORT.md`, `analysis/blob/tests/` (disassembly, decompile, vectors,
  run.sh); probes on own node ws 7515 / network 31343.
