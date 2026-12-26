---
name: freenet-host-trust
description: "Invoke this skill when analyzing or proving Freenet host-layer trust behavior for FDA-H-01..09: first-install validate-only admission, StateAndDelta delta drop, identical-update coalescing, dedup/anti-entropy assumptions, update_validates opt-in, related-state injection, init-queue ACK, cross-node ordering and the web-container auth/sandbox boundary."
category: host
tags: [host, freenet-core, first-put, validate-update-gap, ordering, dedup, anti-entropy, sandbox, trust-boundary]
vector_ids:
  - host.put-vs-update-asymmetry
  - host.update-validates-trust
  - host.concurrent-order-race
  - host.web-container-boundary
  - host.stateanddelta-drops-delta
  - host.identical-update-coalesced
  - host.dedup-antientropy-trust
  - host.related-state-unvalidated
  - host.init-queue-ack-drop
version: "1.0.0"
updated_at: 2026-12-26
---

# Freenet Host Trust

The host is a semi-trusted data plane: it enforces key identity, resource bounds and ordered local
application, but it does not enforce state semantics. All validation and merge logic is contract WASM.
This skill covers the nine host-trust catalog entries (FDA-H-01..09). Most are **code-proven** in Freenet
1.0.0; the contract consequences are proven on target WASM, but the host scenarios were not all replayed
on a live testnet. Label them accordingly.

> **These are advisories, not executable findings.** The workbench does not seed them into the findings
> database and there is no pinned vulnerable host fixture to run. They are published as versioned
> advisories in [`docs/ADVISORIES.md`](../../docs/ADVISORIES.md) (full trust model in
> `research/host/FINDINGS.md`). Revalidate against the host revision you actually run before relying on
> them.

## When to use

- A contract finding depends on how the host admits, merges, dedups or heals state.
- You need to check whether a target opts into `__frnt__update_validates`, or whether first-install and
  update paths disagree.
- You are assessing a web-container/shell deployment or a host ordering/lost-update claim.
- Before running any first-PUT vector (board tombstones, radica future-dated, seq freeze), to understand
  why a fresh node accepts state that existing nodes filter.

## Root cause: the host write state machine

Source: `research/host/FINDINGS.md` (Freenet `1.0.0`, checkout `3e3f24cb4`).

- **Fresh contract, full state** (PUT or GET-cache write): size check → `validate_state` **only** → store
  bytes as sent → fan out. `update_state` never runs. `executor_impl.rs:490-520` (`is_new_contract`),
  `:737-900`; `contract_ops.rs:427-560` (`verify_and_store_contract`); GET-cache
  `get/op_ctx_task.rs:2745-2860` (`PutQuery { origin: GetCacheWrite }`).
- **Existing contract, incoming `State`** (UPDATE or re-PUT): `validate_state(incoming)` →
  `update_state(current, [State])` → `validate_state(result)` → commit. Full-state PUT is a **merge**,
  never a replace (`executor_impl.rs:763-790,970-1010,1050-1510`).
- **Existing contract, `Delta`**: `update_state(current, [Delta])` → `validate_state(result)`; a delta
  cannot initialize a missing contract (`executor_impl.rs:504-515,970-990,1440-1510`).
- **`__frnt__update_validates`**: detected by export presence only (`wasmtime_engine.rs:2389-2401`,
  `wasm_runtime/contract.rs:368-378`), never called. Once the stored state validates once per process
  (`executor_impl.rs:1953-2010`), incoming and output host validation are skipped (`:660-680,1013-1060,
  1400-1510`). None of the target Calliope/Radica WASMs exports it (only `river` room-contract does).
- **Dedup and anti-entropy**: 60 s `BroadcastDedupCache` (`update.rs:64`) and 15 min `AppliedPayloads`
  (`ring/applied_payloads.rs`, checked at `update/op_ctx_task.rs:2180,2223,3527,3560`) skip identical
  payload bytes before merge. Summaries/deltas are trusted as convergence oracles
  (`interest.rs:1350-1380,5013-5160`; `node.rs:4475-4800`); a lossy summary/delta silently disables
  healing.
- **Request coalescing**: `RequestRouter` coalesces in-flight byte-identical client UPDATEs
  (`request_router.rs:122-195,354-470`; `client_events.rs:1150-1245`); both callers get success but
  `update_state` runs once.
- **StateAndDelta is reduced to its state half** (`contract.rs:7770-7815`, `update.rs:1038-1125`).
- **Related state** supplied via `RelatedStateAndDelta` or PUT `related_contracts` reaches `update_state`
  unvalidated, while `validate_state` never sees it (`contract.rs:7795-7815,3903`;
  `executor_impl.rs:1040-1060,3178-3260`).
- **Web boundary** (`server/client_api.rs`, `websocket.rs`, `assets/shell_bridge.js`,
  `path_handlers.rs`): reviewed as largely hardened; residual risks are design-level (bridge
  authenticates messages by `event.source` only; localhost-origin trust is broad; non-hosted LAN bind is
  unauthenticated; an app token can install/talk to delegates). No sandbox escape was found.

## Proof playbook

1. **Static preflight of targets** (offline, required before any host claim):

```bash
for w in target-contract/site/contracts/*.wasm target-contract/web_container_contract.wasm; do
  echo "== $w"; wasm-objdump -x "$w" | grep -E 'update_validates|Export' | head -20
done
# expected: only the four classic functions (+ init helpers); no __frnt__update_validates
```

2. **Trace host code paths** for the vector:

```bash
cd /home/maciej/freenet-rev/freenet-core
rg -n 'is_new_contract|verified_stored_state_hash|incoming_validation_skipped|update_validates' \
  crates/core/src/contract/executor/runtime/{executor_impl.rs,contract_ops.rs}
rg -n 'StateAndDelta|AppliedPayloads|DEDUP_TTL|summary_indicates_stale_peer' \
  crates/core/src/contract.rs crates/core/src/operations/update.rs \
  crates/core/src/ring/{applied_payloads.rs,interest.rs}
```

3. **FDA-H-01 first-install vs merge (board).** On a private 1+2 testnet, with `S_poison` = honest board
   state plus a forged zero-signature removal and the victim thread removed (validate-clean):
   - node A (does not host the board): first PUT `S_poison`; expect **accepted** (validate only);
   - node B (hosts honest board): send `S_poison` as a full-state UPDATE; expect the victim thread still
     present and the forged removal dropped by `update_state`;
   - compare states/summaries on A and B → divergence. Probe recipe P1 in `research/host/TOOL_CHECKS.md`;
     construct `S_poison` as in `calliope-board-forged-validate`.
4. **FDA-H-02:** send `Update { StateAndDelta { state: S, delta: D } }` where `D` adds an entry absent from
   `S`; expect only `S` applied, success returned (P3).
5. **FDA-H-03/04:** two identical concurrent UPDATEs of a non-idempotent delta → one apply, both success
   (P4); two replicas differing only in a field the summary omits → identical/indistinguishable summaries,
   empty delta, no heal (P5).
6. **FDA-H-05/06/07/08:** related-state injection (P6, needs a trusting contract); scan/opt-in review for
   H-06; init-queue trace/reachability for H-07; concurrent two-origin updates (P7).
7. **FDA-H-09:** run the private auth probe (defaults to a private port; refuses 7509):

```bash
bash research/host/repro/auth_boundary_probe.sh 7549 <contract-instance-b58>
# checks A1/A2/A3 foreign Origin/null/Host -> 403/400; A4 tokenless loopback -> 101;
# A8 sandbox CSP; A9 shell headers; A10 untrusted Host; A11 deep-link traversal
```

Expected: all checks PASS on a current node. A FAIL is a real boundary regression; a skipped check (no
contract key supplied) is not a pass.

## Success / failure

- **Success (host finding):** a documented host path produces the claimed effect with the cited code and,
  where possible, a probe (e.g. fresh node stores validate-only state; merge node drops it; both success).
- **Failure:** the code path is conditioned on something absent in production (init-queue reachability,
  marker opt-in, related-contract use); report it as code-proven/limited, not exploited.
- **Not a host finding:** non-commutative or lossy contract merge (e.g. board equal-bump) is the
  contract's bug; the host assumptions explain why it persists. Cite both but attribute correctly.

## False positives / pitfalls

- Do not claim a live network exploit from a code read; the host audit did not run a live testnet pass.
- `__frnt__update_validates` target scan: none of Calliope board/thread/blob/web or Radica feed/log/media
  opts in — do not report H-06 as affecting these targets.
- The host's own `validate_state` on existing-contract state does run; "first PUT skips update_state" is not
  "the host accepts anything" — size/key/disk gates, key derivation, and validate_state still apply.
- A timeout/transport drop is not lost-update evidence; for H-03/H-04 the dedup window is 60 s / 15 min.
- Web H-09: review result is "hardened with residual design risks", not a proven sandbox escape.
- Do not test on 7509; use private ports (`research/host/TOOL_CHECKS.md` suggests 7539+/31380+).

## Impact

High enabler for first-install poisoning and node-vs-node forks (H-01; realized by board forged
tombstones, radica future-dated divergence, board cap/metadata effects). Medium lost-update/silent-drop
and non-healing risks for non-idempotent or lossy contracts (H-02..H-04, H-08). Host opt-in and related
trust are conditional (H-05/H-06). Low reachable init-queue ACK risk (H-07). Web boundary: informational
with deployment and delegate-install residuals (H-09).

## Remediation

- Host: for fresh install, run `update_state` against a canonical/empty baseline or require both paths to
  agree; optionally cross-check first-install state with a peer; call the `update_validates` export and
  bound/invalidate the trust cache; trap the host clock; include a client nonce in dedup keys or skip
  dedup for non-idempotent contracts; treat "differing summaries + empty delta" as unknown rather than
  converged; validate related state; restrict delegate install from app origins if not intended.
- Contract: make `validate_state` enforce the same invariants as merge; make summaries injective and
  deltas complete; make merge commutative/associative/idempotent; validate any related state used.
- Deployment: loopback bind; hosted/token mode for non-loopback; keep sandbox CSP and origin checks.

## Evidence checklist

- [ ] Exact code refs (file:line) and host version/commit; static export scan output.
- [ ] Probe script/case names, commands, expected vs observed (states, summaries, HTTP statuses).
- [ ] Target artifact hashes and affected instances; testnet topology if a network probe ran.
- [ ] Explicit evidence class: CODE-PROVEN / TARGET-EVIDENCE / EXECUTED / DESIGN-RISK.
- [ ] Confirmation 7509 was untouched; private ports noted.

## Related

`freenet-contract-recon`, `calliope-board-forged-validate`, `radica-future-dated-divergence`,
`freenet-testnet-harness`, `evidence-and-findings`, `exploit-report-authoring`.
