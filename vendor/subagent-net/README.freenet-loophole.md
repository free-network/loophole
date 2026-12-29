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

## Local changes on top of the snapshot (unbounded worker budgets)

The workbench can spawn a run's planner with the worker token-budget bound disabled, so workers
may use up to all tokens available to the run instead of being carved out of the planner's budget:

- `Spec.unbounded_children: bool` (`crates/core/src/agent.rs`; default `false`, omitted from JSON
  when false, inherited by descendants). `Op::Spawn.unbounded_children: Option<bool>`
  (`crates/core/src/proto.rs`; old JSON without it still parses) and `SpawnArgs.unbounded_children`
  (`crates/subnet/src/api.rs`, `POST /v1/agents` / `spawn`).
- `Hub::spawn_with(caller, ty, prompt, tenant, unbounded_children)` (`crates/subnet/src/hub/mod.rs`);
  `Hub::spawn` and `Hub::spawn_for` keep their signatures and delegate with `None`. Both the API/RPC
  handler and `Op::Spawn` dispatch use `spawn_with`.
- Semantics: a root spawned with `Some(true)` gets `Spec.unbounded_children = true`; its children
  inherit the flag. Under an unbounded parent (or any descendant of one), a child gets its type's
  full `budget.max_tokens` (`None` = unlimited; a finite type cap still applies exactly), nothing is
  reserved from the parent (`ChildSpawned.reserved = 0`), and the half-of-what's-left rule and the
  less-than-a-tenth-of-the-type-cap refusal are skipped. `max_depth`, `max_children` and
  `cached_percent` rules are unchanged, and a `Some(0)` child type is still refused as "token
  budget exhausted". `current_spec` preserves the flag across upgrades, like budget and tenant.
- Operators only: an agent caller (`Addr::Agent`) passing `Some` is rejected `Forbidden` (children
  inherit their parent's setting, mirroring the tenant rule). The built-in `spawn_agent` tool always
  constructs `unbounded_children: None`, so agents can't set it through their tool schema.
- Tests: `unbounded_parent_gives_children_their_full_type_budget`,
  `unbounded_parent_gives_a_finite_type_its_exact_cap_and_reserves_nothing`,
  `unbounded_children_is_inherited_by_descendants`,
  `unbounded_parent_still_refuses_a_zero_token_child_type`,
  `agents_cannot_set_their_childrens_budget_bound` (`subnet` `tests/hub.rs`, run with
  `SUBNET_TEST_DB=sqlite`); `subnet-core`'s `proto::tests::op_wire_format` and
  `tools::tests::spawn_args` cover the wire format and built-in tool construction.

## Local changes on top of the snapshot (upgrading failed/cancelled roots)

`Event::Superseded` (`crates/core/src/agent.rs`) now records `superseded_by = Some(by)` even when
the agent is already terminal (failed or cancelled); its phase and report stay as they were.
`hub.upgrade` of a terminal root — used by the workbench to move an outdated failed
goals/planner root of a frozen run onto the current cluster — therefore marks the old root
superseded: it can no longer be mistaken for the run's current root, be upgraded again, or
receive new work (messages addressed to it follow to the copy).

The workbench passes the flag when spawning the planner/root agent (`POST /v1/agents` with
`"unbounded_children": true` for unbounded workers or `false` for bounded mode).
