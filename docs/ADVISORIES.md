# Host advisories — Freenet 1.0.0

Point-in-time **code-audit advisories** for the Freenet host layer (`freenet-core` HEAD
`3e3f24cb4`, installed `freenet 1.0.0`) from the 2026-12-26 audit.

These are **advisories, not workbench findings**:

- They describe host trust/order/validation properties observed in a specific host revision.
  There is no pinned vulnerable host fixture that the testnet can execute, so the workbench does
  **not** generate them as oracle-backed findings and they are **not loaded into the findings
  database** on a fresh start.
- The workbench is not the right place to demonstrate them: the host on any machine running the
  testnet may already be patched or a different revision. Revalidate each item against the host
  version you actually run before relying on it.
- The full trust model, code citations, evidence classes and probe designs are in
  [`research/host/FINDINGS.md`](../research/host/FINDINGS.md) and
  [`research/host/TOOL_CHECKS.md`](../research/host/TOOL_CHECKS.md). A historical snapshot of all
  12 research findings (these 9 advisories plus the 3 Radica client items, which are now live
  vectors) can be imported explicitly with `freenet-loophole archive import`; imported entries are
  labelled `audit-archive` and are not current, oracle-produced findings.

## Summary

| ID | Severity | Title | Affected code (host) | Evidence class |
| --- | --- | --- | --- | --- |
| FDA-H-01 | High | First-install trust asymmetry: fresh PUT / GET-cache install runs `validate_state` only; existing writes run `update_state` (+ `validate_state`). Enables poisoned first install and node-vs-node fork divergence. | `executor_impl.rs:737-900,970-1100`; `contract_ops.rs:427-560`; `get/op_ctx_task.rs:2745-2860` | Code-proven + target evidence |
| FDA-H-02 | Medium | `UpdateData::StateAndDelta` silently drops the delta; the host applies only the full state. | `contract.rs:7770-7815`; `update.rs:1038-1125` | Code-proven |
| FDA-H-03 | Medium | In-flight `RequestRouter` coalesces byte-identical concurrent client UPDATEs; the second update is never applied but both clients get success. | `request_router.rs:122-195,354-470`; `client_events.rs:1150-1245` | Code-proven + in-tree unit test |
| FDA-H-04 | Medium | 60 s broadcast dedup + 15 min `AppliedPayloads` + summary-delta anti-entropy trust assume idempotent, truth-telling semilattice contracts; non-idempotent deltas are dropped and lossy summaries/deltas silently disable healing. | `update.rs:64`; `update/op_ctx_task.rs:2180,2223,3527,3560`; `applied_payloads.rs:1-110`; `interest.rs:1350-1380,5013-5160`; `node.rs:4475-4800` | Code-proven / design risk |
| FDA-H-05 | Medium | Client/relay-supplied related-contract state is passed to `update_state` unvalidated (`RelatedStateAndDelta`, PUT `related_contracts`) while `validate_state` never sees it; no current target uses related state. | `contract.rs:7795-7815,3903`; `executor_impl.rs:1040-1060,3178-3260` | Code-proven; target impact none today |
| FDA-H-06 | Low | `__frnt__update_validates` is detected by export presence only; a process-lifetime verified-state cache lets a marker contract skip incoming/output host validation. No Calliope/Radica target opts in. | `wasmtime_engine.rs:2389-2401`; `wasm_runtime/contract.rs:368-378`; `executor_impl.rs:660-680,1013-1060,1436-1510,1953-2010` | Code-proven; target opt-in checked by `wasm-objdump` |
| FDA-H-07 | Low | Init queue ACKs queued UPDATEs as `NoChange` before apply and can drop them on init failure/stale cleanup/replay; effectively unreachable from the single serial contract loop. | `init_tracker.rs:37-41,148-200`; `executor_impl.rs:290-305,430-455,2819-2960`; `p2p_impl.rs:1152` | Code-proven; reachability plausible |
| FDA-H-08 | Medium | Cross-node ordering/lost-update model: a client UPDATE applies locally then forwards the post-merge full state (not the delta), fire-and-forget; convergence relies on contract merge laws and anti-entropy. | `update/op_ctx_task.rs:1-10,416-560`; `update.rs:920-1070` | Code-proven / design risk |
| FDA-H-09 | Info | Web-container auth/sandbox boundary: largely hardened; residual design risks only (bridge trusts `event.source` only, localhost-origin trust, app token can install/talk to delegates). | `server/client_api.rs`; `websocket.rs`; `permission_prompts.rs`; `path_handlers.rs`; `assets/shell_bridge.js` | Code-proven review |

## Relationship to contract findings

The host advisories are the mechanism side of several contract findings, which **are** executed
and verified by the workbench against pinned vulnerable contract/client snapshots:

- **FDA-H-01** is the host mechanism behind first-install issues such as Calliope `FDA-C-03`
  (forged tombstones on a fresh PUT) and Radica `FDA-R-02` (future-dated first PUT divergence).
- **FDA-H-03/H-04/H-08** relate to ordering/lost-update/anti-entropy assumptions exercised by
  `FDA-C-04` (equal-bump split with identical summaries) and `FDA-R-03` (shared-log fill).

Those contract findings are produced live by the attack engine; the advisories above remain
documentation until a pinned vulnerable host revision and code-level harness are added.

## Revalidation checklist

When a new host version is available, re-check each item against its source location above and,
where applicable, run the probes in `research/host/TOOL_CHECKS.md` on an **isolated private**
node (never the live node on port 7509). If a host fix lands, record the patched revision and add
a regression note here. Do not report these as current vulnerabilities for a host version that
has not been re-tested.

## Reporting

If you operate or maintain a Freenet host, treat H-01..H-08 as trust-boundary/contract-design
guidance and host-hardening candidates (first-install validation symmetry, delta handling,
concurrent-update semantics, anti-entropy assumptions, related-state validation, update-validates
marker, init-queue ACK semantics, cross-node update propagation). H-09 is informational.
