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

## Local changes on top of the snapshot (operator token grants)

One feature was added to the vendored runtime for the workbench's **"Add tokens to this run"**
flow (the rest of the snapshot stays as taken):

- `Event::BudgetAdded { tokens }` (`crates/core/src/agent.rs`): adds `tokens` to the agent's
  `budget.max_tokens` (an unlimited budget stays unlimited). It is a normal log event, so
  replicas, snapshots and reloads fold the same top-up; `StepKind::BudgetAdded` renders it in
  event timelines (`crates/core/src/replay.rs`). A failed agent is not resumed by the event
  itself — `resume` continues it with the larger budget.
- `Op::AddBudget { id, tokens }` (`crates/core/src/proto.rs`) and the hub op
  `add_budget` → `POST /v1/agents/{id}/budget` (`crates/subnet/src/api.rs`,
  `crates/subnet/src/hub/mod.rs`). Operators (non-agent callers) may top up an agent; agents
  cannot change budgets; `tokens` must be positive.
- Tests: `agent::tests::budget_top_up_extends_remaining_replays_and_does_not_auto_resume`
  (`subnet-core`) and `add_budget_tops_up_an_agent_and_reaches_the_node` /
  `add_budget_is_a_noop_on_an_unlimited_budget` (`subnet` `tests/hub.rs`; run with
  `SUBNET_TEST_DB=sqlite`).

The workbench calls this from `POST /api/runs/:id/tokens` (`src/subnet/mod.rs`
`grant_run_tokens`): an active run's planner is topped up in place; a run that failed on its
token budget is resumed with a fresh planner carrying the grant via `Run.token_grant_pending`.

