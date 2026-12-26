# Third-party notices and provenance

freenet-loophole is MIT-licensed (see `LICENSE`). It vendors or depends on the following
third-party components; their licenses and attributions apply to those parts.

## Vendored source

### subagent-net (`vendor/subagent-net/`)

- **Project:** subagent-net — distributed network of resumable LLM agents (agent loop, LLM client,
  MCP tool calling, subagents, hooks, approvals, pause/fork, budgets, transcripts, hub/node).
- **License:** MIT (`license = "MIT"` in the vendored `Cargo.toml`; there is no top-level LICENSE
  file upstream). Copyright (c) the subagent-net authors.
- **Snapshot:** HEAD `410d98f` plus local working-tree changes present on 2026-12-26, copied
  from `~/plan-ai/subagent-net`; see `vendor/subagent-net/README.freenet-loophole.md` and
  `vendor/subagent-net/SNAPSHOT.sha256`. Built via `scripts/build-subnet.sh`.
- **Usage:** the autonomous-run agent runtime (`subnet dev` sidecar: hub + node; SQLite hub DB).
  The snapshot is unmodified except for the copied working-tree state; upstream changes are not
  pulled in place.

### zapcode-core (`vendor/subagent-net/vendor/zapcode-core/`)

- Part of the subagent-net workspace snapshot; MIT (see `vendor/zapcode-core/LICENSE`).
  Copyright (c) the zapcode authors.

### freenet-test-network (`vendor/freenet-test-network/`, patched crate)

- Patched copy of the `freenet-test-network` crate used by the existing testnet harness;
  LGPL-3.0-only upstream. See the crate's own metadata and `Cargo.toml` `[patch.crates-io]`.

## Runtime data fetched at setup (not committed)

- **Freenet source reference** — `scripts/fetch-freenet-source.sh` shallow-clones
  `https://github.com/freenet/freenet-core.git` into `data/freenet-source` (gitignored). Freenet is
  licensed under the terms in the upstream repository (`LICENSE.md`); the checkout is used as a
  read-only reference for agents and is not redistributed with this repository.

## Tools installed into the Nix toolbox at build time

`nix/toolbox/default.nix` builds an FHS environment from nixpkgs containing (among others)
`freenet`, `fdev`, `fdev-lab`, `fdev-node`, `nix`, `curl`, `wget`, `jq`, `python3`, `nodejs`,
`git`, `ripgrep`, `wasm-tools`, `wabt`, `binaryen`, `openssl`, `socat`, coreutils and related
packages. Each retains its upstream license from nixpkgs; they are fetched/built at build time and
not committed to this repository. The pinned `freenet` and `fdev` binaries are taken from a local
installation by SHA-256.

## Other dependencies

Rust crates are pinned in `Cargo.lock`; their licenses are those declared by their authors.
`freenet-stdlib` and `freenet-test-network` are LGPL-3.0-only. Third-party WASM and Radica client
fixtures under `assets/` retain their upstream provenance — see `assets/README.md` and
`assets/radica-client/README.md`. ARTeX (AGPL-3.0) was used as design inspiration (planner →
intent → worker → evidence-bound finding workflow) only; no ARTeX code or prose is copied.
