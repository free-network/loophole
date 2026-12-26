# Vendored subagent-net snapshot (freenet-loophole agent runtime)

Frozen snapshot of the **subagent-net** agent runtime used for autonomous agent runs
(planner/worker/sub-agent loops, MCP tool calling, hooks, approvals, pause/fork, budgets,
transcript/event store). Source: `~/plan-ai/subagent-net`, HEAD `410d98f` plus the local
working-tree changes present on 2026-12-26 (DESIGN.md, crates/core, scripting libs, zapcode
patches). The snapshot is copied as-is; do not pull upstream changes into it in place.

- **Upstream license:** MIT (`license = "MIT"` in `Cargo.toml`; crates inherit; there is no
  top-level LICENSE file upstream — the vendored `vendor/zapcode-core/LICENSE` (MIT) is included).
  Attribution: Copyright (c) the subagent-net authors and the zapcode authors.
- **What is vendored:** the workspace `crates/*` (core, llm, ops, cluster, switchboard, script,
  subnet), `vendor/zapcode-core`, `personality-example/crates` (workspace member manifests),
  `Cargo.toml`, `Cargo.lock`, docs. Not vendored: `webui/` (203 MB node_modules; not needed with
  `--no-default-features`), `patches/`, `examples/`, flake files, `target/`.
- **Build:** `scripts/build-subnet.sh` (runs `cargo build -p subnet --no-default-features --locked`
  with `CARGO_TARGET_DIR=target/subnet-vendor`); output `target/subnet-vendor/debug/subnet` (or
  `release/`). Default features `webui` and `router`/fastembed are disabled. The hub store is
  SQLite (`--db sqlite://…`); Postgres is not required.
- **Usage:** the workbench manages one `subnet dev` sidecar (hub + local node + SQLite
  `data/subnet/hub.db`) and talks to it over loopback HTTP/SSE with an admin token; agent tool
  calls go through our stdio MCP bridge (`freenet-loophole agent-mcp --role …`). See
  `docs/plans/autonomous-agent-runs.md`.

Provenance: snapshot taken 2026-12-26 from the local checkout at commit `410d98f` (dirty tree);
the manifest hash is in `vendor/subagent-net/SNAPSHOT.sha256` (generated over the vendored
sources). Keep this directory frozen; add separate snapshots for upgrades.
