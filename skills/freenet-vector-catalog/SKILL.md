---
name: freenet-vector-catalog
description: "Invoke this skill when choosing which freenet-artex vectors to run or report, mapping FDA codes to skills, reading implemented/proven/control status, auditing coverage, or changing the vector catalog and its skills consistently."
category: workflow
tags: [catalog, vectors, coverage, codes, status, triage, skills]
vector_ids: []
version: "1.0.0"
updated_at: 2026-12-26
---

# Freenet Vector Catalog

`src/vectors.rs` is the attack knowledge base. Each `VectorDef` is a reproducible hypothesis with a code,
class, severity, targets, preconditions, steps, flags (`implemented`, `destructive`), references and the
`skill` that teaches an operator how to run it. This skill is the map.

## When to use

- Decide which vector(s) to run for a goal or contract; map a finding code to its skill.
- Explain why a vector is `implemented: false`, a negative control, or a disproven lead.
- Audit coverage before a report, or add/rename a vector and keep `skills/` in sync.

## Query the catalog

```bash
BASE=http://127.0.0.1:8787
curl -s $BASE/api/vectors | jq -r '.[] | [.code,.id,.severity,.class,.implemented,.skill,(.proven|tostring)] | @tsv'
curl -s $BASE/api/vectors/calliope.thread-cap-eviction | jq '{id,code,skill,implemented,proven,findings,runs}'
freenet-artex vector list            # CLI client against a running server
freenet-artex vector show calliope.thread-cap-eviction
grep -n 'id: "\|code: "\|skill: "\|implemented: ' src/vectors.rs   # source of truth
```

`VectorView` adds `proven` (a confirmed finding exists), `findings`, `runs`, `last_run`. A vector with
`implemented: false` is not "false" — it may be confirmed by manual/research probes (e.g. radica DM ACL) or
deliberately not automated (host vectors, low-severity first-PUT freeze).

## Current catalog (2026-12-26, 26 vectors)

| Code | Vector id | Sev | Class | Skill | Status |
|---|---|---|---|---|---|
| FDA-C-01 | `calliope.thread-cap-eviction` | Critical | Authorization | `calliope-thread-cap-eviction` | confirmed, implemented |
| FDA-C-02 | `calliope.board-cap-freeze` | High | Availability | `calliope-board-cap-freeze` | confirmed, implemented |
| FDA-C-03 | `calliope.board-fake-tombstone` | High | Signature spoofing | `calliope-board-forged-validate` | confirmed, implemented |
| FDA-C-04 | `calliope.board-equal-bump-order` | High | Order execution | `calliope-board-order-divergence` | confirmed, implemented |
| FDA-C-06 | `calliope.board-metadata-spoof` | Medium | Authorization | `calliope-board-metadata-spoof` | confirmed, implemented |
| FDA-C-07 | `calliope.thread-first-put-seq-freeze` | Low | Order execution | `calliope-thread-seq-freeze` | limited, not implemented |
| FDA-R-01 | `radica.handle-backdate` | High | Backdating | `radica-handle-backdating` | confirmed, implemented |
| FDA-R-02 | `radica.log-future-divergence` | High | Stale state | `radica-future-dated-divergence` | confirmed, implemented |
| FDA-R-03 | `radica.log-shared-fill` | High | Availability | `radica-shared-log-fill` | confirmed, implemented |
| FDA-R-04 | `radica.feed-legacy-pow-bypass` | Medium | Signature spoofing | `radica-feed-legacy-pow` | confirmed, implemented |
| FDA-R-05 | `radica.feed-legacy-comment-replay` | Medium | Signature spoofing | `radica-feed-legacy-comment-replay` | confirmed, implemented |
| FDA-R-06 | `radica.log-dm-acl` | Medium | Authorization | `radica-log-dm-acl` | confirmed, not implemented |
| FDA-H-01..09 | `host.*` (9 vectors) | High..Low | Host trust / order / stale | `freenet-host-trust` | code-proven, not implemented |
| FDA-N-01 | `control.thread-state-merge-parity` | Info | Control | `freenet-contract-recon` | negative control |
| FDA-N-02 | `control.board-pin-join` | Info | Control | `calliope-board-pin-join` | negative control |
| FDA-N-03 | `control.blob-immutability` | Info | Control | `freenet-contract-recon` | negative control |
| FDA-N-04 | `control.web-signature` | Info | Control | `freenet-contract-recon` | negative control |
| FDA-N-05 | `control.feed-legacy-profile` | Info | Control | `radica-feed-legacy-profile` | negative control |

Read the current `src/vectors.rs` before citing codes: the catalog was revised during this engagement
(FDA-C-04/C-06 order, pin replay → N-02, profile enc_pub → N-05, legacy PoW → R-04, host expansion to nine
vectors).

## Classes and flags

`VectorClass`: `backdating`, `stale_state`, `signature_spoofing`, `order_execution`, `authorization`,
`availability`, `data_integrity`, `host_trust`, `control` (labels in `src/model.rs`). `severity`:
`critical | high | medium | low | info`. `destructive: true` vectors mutate contract state and should be
run on disposable instances/testnets; autonomy `destructive_only`/`ask` exists to gate them.

**Negative controls are not exploits.** They exist so the oracle and the skills stay honest: N-01 proves
thread `UpdateData::State` merges like `Delta`; N-02 proves board pin merge is a commutative max-join, not a
replayable upsert; N-05 proves `enc_pub` is signed and historical `profile/v2` records are rejected; N-03
and N-04 are blob/web signature baselines. Controls can be "implemented" and "proven" without being
vulnerabilities.

## Coverage audit before reporting

1. List confirmed findings and map each to a vector/code and a skill.
2. For each class/target in scope, note vectors that are unimplemented or unproven; call out gaps
   (e.g. host vectors are code-proven and not exercised on a live testnet in this release).
3. Reconcile any finding whose premise changed: thread State replacement, pin replay and profile enc_pub
   must be recorded as disproven/controls, not as confirmed exploits. See `research/calliope/FINDINGS.md`
   and `research/radica/FINDINGS.md`.
4. Do not count the same behavior twice across a C-vector and its N-control.

## Changing a vector or skill

Vector metadata lives in `src/vectors.rs`; skills live under `skills/<name>/SKILL.md`; the index is
`docs/SKILLS.md`. A change is complete only when:

1. the vector's `skill` string resolves to an existing `skills/<name>/SKILL.md` whose `name` equals it;
2. the skill's `vector_ids` includes the vector id (and no stale ids);
3. the skill body's status (confirmed / limited / disproven / control) matches the evidence and the vector
   description;
4. `docs/SKILLS.md` lists the skill and its vectors;
5. the running server was reloaded (`POST /api/skills/reload`) and `GET /api/skills/<name>` returns the new
   body; `freenet-artex skills list` shows the new catalog.

If only a skill is added/edited, stay inside `skills/**` + `docs/SKILLS.md`; catalog edits are a separate
change to `src/vectors.rs`.

## Evidence checklist

- [ ] Catalog snapshot used (file revision/time) and the filtered vector list for the run.
- [ ] Mapping table: finding code → vector id → skill → evidence ids.
- [ ] Status labels proven vs code-proven vs control vs disproven.
- [ ] Coverage gaps listed explicitly.

## Pitfalls

- **Trusting old prose:** the catalog changed several times; check the current file, not memory or an
  earlier report.
- **`implemented: false` read as "not real":** FDA-R-06 is confirmed at source/WASM level without a runner;
  FDA-C-07 is a limited first-PUT issue.
- **Code collisions:** early findings were numbered `FDA-C-001`/`FDA-H-001`; current codes are two-digit.
  Map by vector id as well as code.
- **Running controls as attacks:** a "proven" N-control confirms safety, not compromise.
- **Skill name drift:** if a vector's `skill` is renamed, an orphan catalog entry silently loses its
  playbook; grep `skill:` against `skills/`.

## Related

Every per-vector skill, `freenet-testnet-harness`, `artex-pipeline-usage`, `evidence-and-findings`,
`exploit-report-authoring`.
