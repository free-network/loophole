---
name: freenet-vector-catalog
description: "Invoke this skill when choosing which freenet-loophole vectors to run or report, mapping FDA codes and ids to skills, reading implemented/proven/control status, auditing coverage, or changing the vector catalog and its skills consistently."
category: workflow
tags: [catalog, vectors, coverage, codes, status, triage, skills, controls]
vector_ids: []
version: "1.1.0"
updated_at: 2026-12-26
---

# Freenet Vector Catalog

`src/vectors.rs` is the attack knowledge base. Each `VectorDef` is a reproducible hypothesis with a code,
class, severity, targets, preconditions, steps, flags (`implemented`, `destructive`), references and the
`skill` that teaches an operator how to run it. This skill is the map.

## When to use

- Decide which vector(s) to run for a goal or contract; map a finding code/id to its skill.
- Explain why a vector is `implemented: false`, a negative control, or a disproven lead.
- Audit coverage before a report, or add/rename a vector and keep `skills/` in sync.

## Query the catalog

```bash
BASE=http://127.0.0.1:8787
curl -s $BASE/api/vectors | jq -r '.[] | [.code,.id,.severity,.class,.implemented,.skill,(.proven|tostring)] | @tsv'
curl -s $BASE/api/vectors/calliope.thread-cap-eviction | jq '{id,code,skill,implemented,proven,findings,runs}'
freenet-loophole vector list            # CLI client against a running server
freenet-loophole vector show calliope.thread-cap-eviction
grep -n 'id: "\|code: "\|skill: "\|implemented: ' src/vectors.rs   # source of truth
```

`VectorView` adds `proven` (a confirmed finding exists), `findings`, `runs`, `last_run`. A vector with
`implemented: false` is not "false" — it may be confirmed by manual/research probes (e.g. Radica DM ACL,
thread first-PUT seq freeze) or deliberately not automated (host vectors, controls).

## Current catalog (2026-12-26, 30 vectors)

| Code | Vector id | Sev | Class | Skill | Status |
|---|---|---|---|---|---|
| FDA-C-01 | `calliope.thread-cap-eviction` | High | Authorization | `calliope-thread-cap-eviction` | confirmed; implemented |
| FDA-C-02 | `calliope.board-cap-freeze` | Critical | Availability | `calliope-board-cap-freeze` | confirmed; implemented |
| FDA-C-03 | `calliope.board-fake-tombstone` | Medium | Signature spoofing | `calliope-board-forged-validate` | confirmed; implemented |
| FDA-C-04 | `calliope.board-equal-bump-order` | High | Order execution | `calliope-board-order-divergence` | confirmed; implemented |
| FDA-C-06 | `calliope.board-metadata-spoof` | High | Authorization | `calliope-board-metadata-spoof` | confirmed; implemented |
| FDA-C-07 | `calliope.thread-first-put-seq-freeze` | Low | Order execution | `calliope-thread-seq-freeze` | confirmed fresh-install; implemented |
| FDA-R-01 | `radica.handle-backdate` | High | Backdating | `radica-handle-backdating` | confirmed; implemented |
| FDA-R-02 | `radica.feed-future-divergence` | High | Stale state | `radica-future-dated-divergence` | confirmed; implemented |
| FDA-R-03 | `radica.log-shared-fill` | High | Availability | `radica-shared-log-fill` | confirmed; implemented |
| FDA-R-05 | `radica.feed-legacy-pow-bypass` | Medium | Signature spoofing | `radica-feed-legacy-pow` | confirmed; implemented |
| FDA-R-05B | `radica.feed-legacy-comment-replay` | Medium | Signature spoofing | `radica-feed-legacy-comment-replay` | confirmed; implemented |
| FDA-R-06 | `radica.log-dm-acl` | High | Authorization | `radica-log-dm-acl` | confirmed; implemented |
| FDA-R-07 | `radica.room-takeover` | Critical | Authorization | `radica-room-takeover` | confirmed; implemented (vendored client modules + node) |
| FDA-R-08 | `radica.handles-fold-trust` | Low | Host trust | `radica-handle-backdating` | defense-in-depth; implemented (real foldHandles) |
| FDA-R-09 | `radica.chat-delete-local` | Low | Authorization | `radica-client-integrity` | handler-level confirmed; implemented |
| FDA-H-01 | `host.put-vs-update-asymmetry` | High | Host trust | `freenet-host-trust` | advisory; catalog-only |
| FDA-H-02 | `host.stateanddelta-drops-delta` | Medium | Host trust | `freenet-host-trust` | advisory; catalog-only |
| FDA-H-03 | `host.identical-update-coalesced` | Medium | Order execution | `freenet-host-trust` | advisory; catalog-only |
| FDA-H-04 | `host.dedup-antientropy-trust` | Medium | Stale state | `freenet-host-trust` | advisory; catalog-only |
| FDA-H-05 | `host.related-state-unvalidated` | Medium | Host trust | `freenet-host-trust` | advisory; catalog-only |
| FDA-H-06 | `host.update-validates-trust` | Low | Host trust | `freenet-host-trust` | advisory; catalog-only |
| FDA-H-07 | `host.init-queue-ack-drop` | Low | Stale state | `freenet-host-trust` | advisory; catalog-only |
| FDA-H-08 | `host.concurrent-order-race` | Medium | Order execution | `freenet-host-trust` | advisory; catalog-only |
| FDA-H-09 | `host.web-container-boundary` | Info | Host trust | `freenet-host-trust` | advisory; catalog-only |
| FDA-N-01 | `control.thread-state-merge-parity` | Info | Control | `freenet-contract-recon` | negative control; implemented |
| FDA-N-02 | `control.board-pin-join` | Info | Control | `calliope-board-pin-join` | negative control |
| FDA-N-03 | `control.thread-update-seq` | Info | Control | `freenet-contract-recon` | negative control |
| FDA-N-04 | `control.blob-immutability` | Info | Control | `freenet-contract-recon` | negative control; implemented |
| FDA-N-05 | `control.web-signature` | Info | Control | `freenet-contract-recon` | negative control; implemented |
| FDA-R-04 | `control.feed-legacy-profile` | Info | Control | `radica-feed-legacy-profile` | negative control (disproven enc_pub lead) |

Read the current `src/vectors.rs` before citing ids/codes: the catalog was revised repeatedly during this
engagement (pin replay → N-02, thread update seq → N-03, blob → N-04, web → N-05, profile → R-04 control,
legacy PoW → R-05, comment replay → R-05B, room takeover → R-07, fold trust → R-08, client integrity →
R-09, host expansion to nine vectors). Severities can differ slightly between the catalog and
`research/*/FINDINGS.md`; the skill for each vector notes the calibration and you must reconcile before
publishing.

## Classes and flags

`VectorClass`: `backdating`, `stale_state`, `signature_spoofing`, `order_execution`, `authorization`,
`availability`, `data_integrity`, `host_trust`, `control`. `severity`: `critical | high | medium | low |
info`. `destructive: true` vectors mutate contract state and should run on disposable instances/testnets;
autonomy `destructive_only`/`ask` gates them.

**Negative controls are not exploits.** They exist so the oracle and the skills stay honest: N-01 proves
thread `UpdateData::State` merges like `Delta`; N-02 proves board pin merge is a commutative max-join, not
a replayable upsert; N-03 proves `seq=2^32` is not installable via update on an existing thread; N-04 blob
and N-05 web are content/signature baselines; R-04 control proves `enc_pub` is signed and historical
`profile/v2` records are rejected. Controls can be "implemented" and "proven" without being
vulnerabilities.

## Coverage audit before reporting

1. List confirmed findings and map each to a vector/code and a skill.
2. For each class/target in scope, note vectors that are unimplemented or unproven; call out gaps
   (host vectors are code-audit advisories — see `docs/ADVISORIES.md` — and are catalog-only; 21 of 30 vectors are
   executable now, including C-07, R-06, R-07, R-08 and R-09; R-09 is a handler-level reproduction).
3. Reconcile any finding whose premise changed: thread State replacement (N-01), board pin replay (N-02),
   update-side seq install (N-03), profile `enc_pub` (R-04 control) must be recorded as disproven/controls,
   not confirmed exploits. See `research/calliope/FINDINGS.md` and `research/radica/FINDINGS.md`.
4. Do not count the same behavior twice across a C-vector and its N-control.

## Changing a vector or skill

Vector metadata lives in `src/vectors.rs`; skills live under `skills/<name>/SKILL.md`; the index is
`docs/SKILLS.md`. A change is complete only when:

1. the vector's `skill` string resolves to an existing `skills/<name>/SKILL.md` whose `name` equals it;
2. the skill's `vector_ids` includes the vector id (and no stale ids);
3. the skill body's status (confirmed / limited / disproven / control) matches the evidence and vector
   description;
4. `docs/SKILLS.md` lists the skill and its vectors;
5. the running server was reloaded (`POST /api/skills/reload`) and `GET /api/skills/<name>` returns the new
   body; `freenet-loophole skills list` shows the new catalog.

If only a skill is added/edited, stay inside `skills/**` + `docs/SKILLS.md`; catalog edits are a separate
change to `src/vectors.rs`.

**Custom (agent-authored) vectors.** For a target outside the built-in catalog you do not edit
`src/vectors.rs`: create a scripted oracle at runtime with `vector_create` (Python/Node/Bash;
verdict JSON to `$LOOPHOLE_RESULT_PATH`), inspect the exact protocol with `vector_get`, add fixtures
with `vector_resource_write` (mounted at `/vector`), validate with `vector_validate`, update with
`vector_update`, and remove an unreferenced one with `vector_delete`. Custom vectors get code
`CUSTOM-NN` (or an explicit `code`), appear in `vectors_list`/`run_context`/`GET /api/vectors` and the
Attack Lab with `custom: true`, and work with `vector_run`, `POST /api/vectors/:id/run`, retests and
`goal_prove` like built-in vectors. Built-ins remain read-only. See `target-provisioning` for the
full provisioning workflow. Agent-authored skills (`skill_create`/`skill_update`/
`skill_resource_write`/`skill_delete`) follow the same seven frontmatter keys and live under
`skills/<id>/` with a `.agent-created` marker; bundled skills stay read-only.

**Oracle-script pitfalls that bury findings** (the workbench now guards against these, but write
scripts correctly):
- **The vector sandbox `/workspace` is fresh and empty** (only `/workspace/testnet.json`): a script
  that looks for contracts/WASM in `/workspace/target/...` aborts. Bundle every WASM/fixture with
  `vector_resource_write` so it mounts at `/vector/<name>` (or fetch it from the asset/chunk
  contract in-script). `vector_validate` warns about `/workspace/` paths and unbundled `.wasm`
  references.
- **Check the run's pinned target testnet is running** (`testnet_get`) before `vector_run`; a
  stopped testnet makes every oracle fail ("target testnet … is not running"). Persisted running
  testnets auto-restore after a workbench restart; a stopped/failed target can be restarted under
  the same id/name (`testnet_restart` / `POST /api/testnets/:id/restart`). That is an infra blocker
  for the operator (restart / re-pin / start another testnet) — not a negative result.
- **A verdict that could not run must say so**: set `"aborted": true` (+ `"error"`/summary) when the
  script cannot reach a verdict. The workbench returns a tool **error** for aborted verdicts (and
  detects legacy `"oracle aborted: …"`/traceback summaries) so the run is failed and the oracle is
  fixed and re-run — it is never recorded as a quiet `proven=false`. A genuine negative is
  `proven=false` with observations of what ran and why it failed.
- **Verdict schema is forgiving where it can be**: `observations` is an array of strings (a
  string/object is coerced with a visible note), invalid `severity`/`confidence` fall back, and
  malformed evidence items are skipped with a note instead of discarding a `proven: true` verdict.
  Only invalid JSON / a non-object / a missing or non-boolean `proven` are hard errors.
- **Prove non-vacuously**: include negative controls (bad PoW/signature/owner/scope rejected with
  state unchanged) and gateway+peer readback. Bundle heavy proof helpers (e.g. PoW grinders) and
  long computations into your 10–900 s timeout; benchmark first.
- **Persist early**: `vector_create` + `vector_resource_write` as soon as the script/resources
  exist; save reconstructed proof formats/grinders as code artifacts and a target playbook skill.

## Evidence checklist

- [ ] Catalog snapshot used (file revision/time) and the filtered vector list for the run.
- [ ] Mapping table: finding code → vector id → skill → evidence ids.
- [ ] Status labels proven vs code-proven vs control vs disproven.
- [ ] Coverage gaps listed explicitly.

## Pitfalls

- **Trusting old prose:** the catalog changed several times; check the current file, not memory or an
  earlier report.
- **`implemented: false` read as "not real":** the nine host vectors are catalog-only **advisories**
  (`docs/ADVISORIES.md`) and are never seeded as findings; controls are intentionally not implemented. C-07,
  R-06, R-07, R-08 and R-09 are executable in this build (R-09 handler-level). A fresh data directory starts
  with no findings/evidence; the historical audit snapshot is opt-in via `freenet-loophole archive import`.
- **Code collisions:** early findings used `FDA-C-001`/`FDA-H-001`; current codes are two-digit. Map by
  vector id as well as code. Calliope FINDINGS internal `N-03` (seq via update) is catalog
  `control.thread-update-seq` (FDA-N-03); don't confuse it with blob (FDA-N-04), web (FDA-N-05) or the
  Radica profile control (FDA-R-04). Radica FINDINGS FDA-R-05 covers both the PoW bypass (vector code
  FDA-R-05) and the comment replay (vector code FDA-R-05B).
- **Running controls as attacks:** a "proven" N-control confirms safety, not compromise.
- **Skill name drift:** if a vector's `skill` is renamed, an orphan catalog entry silently loses its
  playbook; grep `skill:` against `skills/`.

## Related

Every per-vector skill, `freenet-testnet-harness`, `loophole-pipeline-usage`, `evidence-and-findings`,
`exploit-report-authoring`.
