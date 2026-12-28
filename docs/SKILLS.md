# freenet-loophole skills

The skills library is the operator/agent playbook set for the workbench. It lives in `skills/`, one
directory per skill with a `SKILL.md` (YAML frontmatter + Markdown body), and is served by the running
server at `GET /api/skills` / `GET /api/skills/:id` and by the CLI (`freenet-loophole skills list|show`).

Status at 2026-12-27: **33 skills** — 18 vector/host/recon/control skills covering every `skill:`
referenced by `src/vectors.rs` (30 catalog vectors: 6 Calliope findings, 9 Radica findings, 9 host
advisories, 6 negative controls; **21 executable** — all contract findings, the three Radica client-fold
findings and the negative controls). The 9 host entries are catalog-only advisories (no executable
host target); see [`docs/ADVISORIES.md`](ADVISORIES.md). Plus 15 workflow/reverse-reference skills: the
11 workflow skills (including `agent-toolbox` for autonomous-run sandbox agents and
`web-app-pentesting` for the shared Chromium browser,
`target-provisioning` for new targets/custom vectors, `freetunes-target-playbook` for the proven
scobru/freetunes oracle vectors FT-01..FT-04), the Calliope reverse bundle index
`calliope-reverse`, `contract-reverse-engineering`, `rust-crate-sources` and
`contract-assets-and-retests`. Note: the count/toollist snapshot above refers to the built-in library;
autonomous agents can also author new skills at runtime with `skill_create`/`skill_update`/
`skill_resource_write` (bundled/operator skills are read-only via the `.agent-created` marker). `calliope-reverse` also ships reference resources under
`skills/calliope-reverse/resources/` (see [Calliope reverse bundle](#calliope-reverse-bundle)).

## Index

| Skill | Category | Vector(s) | Purpose |
|---|---|---|---|
| `calliope-thread-cap-eviction` | calliope | FDA-C-01 `calliope.thread-cap-eviction` | One unauthenticated 300-post Delta erases a thread (in-ceiling flood, over-ceiling empty wipe, tombstone-horizon loss); include N-01 false lead. |
| `calliope-board-cap-freeze` | calliope | FDA-C-02 `calliope.board-cap-freeze` | 150 threads at `bump=2^40` (highest ids) wipe the real board, clear removals/pins, freeze future legit threads. |
| `calliope-board-forged-validate` | calliope | FDA-C-03 `calliope.board-fake-tombstone` | `validate_state` ignores removal/pin signatures; fresh PUT accepts zero-sig tombstones/pins; update drops them. |
| `calliope-board-order-divergence` | calliope | FDA-C-04 `calliope.board-equal-bump-order` | Equal-bump metadata is non-commutative and summary-blind → permanent split-brain. |
| `calliope-board-metadata-spoof` | calliope | FDA-C-06 `calliope.board-metadata-spoof` | Unauthenticated `bump=2^40` metadata hijack and `replies=u32::MAX` freeze; no in-band restore. |
| `calliope-thread-seq-freeze` | calliope | FDA-C-07 `calliope.thread-first-put-seq-freeze` | Fresh-install `seq=2^32` freezes normal appends; not reachable via update (N-03). |
| `calliope-reverse` | calliope | — (`vector_ids: []`) | Calliope reverse playbook/index + reference bundle: four-contract architecture (web app, board/thread utility, blob), method, fixtures/scripts/keys/evidence, attack primitives, corrections, asset/retest registration. |
| `calliope-board-pin-join` | control | FDA-N-02 `control.board-pin-join` | Negative control: pin merge is a commutative max-join on `(at_ms, pinned)`; pin replay disproven. |
| `radica-handle-backdating` | radica | FDA-R-01 `radica.handle-backdate`; FDA-R-08 `radica.handles-fold-trust` | Four winning @handle cases (bootstrap `ts=1`, in-window `victim_ts-1`, equal-ts key grind, stale tie); Tier-2 fallback; FDA-R-08 executable fold-trust vector with a forged attestation (defense-in-depth, no remote bypass). |
| `radica-future-dated-divergence` | radica | FDA-R-02 `radica.feed-future-divergence` | Future-dated non-owner comments accepted on first PUT, dropped on update; 500-comment cap lock; log class too. |
| `radica-shared-log-fill` | radica | FDA-R-03 `radica.log-shared-fill` | 10,000 free legacy entries fill a shared log; `log is full` blocks claims/attestations; Tier-2 attacker wins. |
| `radica-feed-legacy-pow` | radica | FDA-R-05 `radica.feed-legacy-pow-bypass` | New `v=None` comments/likes skip 12-bit PoW; free writes, cap filling, legacy eviction. |
| `radica-feed-legacy-comment-replay` | radica | FDA-R-05B `radica.feed-legacy-comment-replay` | Owner-less legacy comment message replays across feeds on a matching `post_id`; v3/likes controls. |
| `radica-log-dm-acl` | radica | FDA-R-06 `radica.log-dm-acl` | No DM/room write ACL; non-participant writes; 10k-cap eviction; corrects the "pkB is owner" claim (owner=None). |
| `radica-room-takeover` | radica | FDA-R-07 `radica.room-takeover` | Executable: self-declared `private_room` descriptor in the open room log → attacker becomes creator (real vendored client fold), victims encrypt future messages under an attacker-chosen key. |
| `radica-client-integrity` | radica | FDA-R-09 `radica.chat-delete-local` | Executable handler-level: inbox `chat_delete`/`chat_burn` branch honors any author and removes local cached messages (Low; full browser runtime not booted). |
| `radica-feed-legacy-profile` | control | FDA-R-04 `control.feed-legacy-profile` | Negative control: `enc_pub` is signed in `profile/v3`; historical `v2` rejected; stale doc comment. |
| `freenet-host-trust` | host | FDA-H-01..H-09 (advisories, catalog-only) | Host write state machine, first-install asymmetry, StateAndDelta drop, coalescing, dedup/anti-entropy, update_validates, related state, init queue, ordering, web boundary. Documented as versioned advisories in `docs/ADVISORIES.md`; not executable findings. |
| `freenet-contract-recon` | recon | FDA-N-01/N-03/N-04/N-05 | Contract identification, thread merge parity, update-seq control, blob immutability, web signature/version controls. |
| `contract-reverse-engineering` | recon | — (`vector_ids: []`) | Generic Freenet contract reverse method for `loophole-reverse`: WASM inspection, host/stdlib/crate sources, reconstruct state/validate/update/signatures, lab probes, asset registration, read-only real capture, facts/oracle, retest fixtures. |
| `freenet-testnet-harness` | workflow | — | Start/verify/import/stop/restart isolated multi-node testnets; testnets and imported instance state persist across workbench restarts (auto-restore on boot, `serve --testnet` reuses `primary`); unique names (trimmed/case-insensitive, explicit duplicates rejected, auto names suffixed); resize a running network after creation (gateways/peers, instance state preserved); disk and port hygiene; never 7509. |
| `freenet-contract-state-engineering` | workflow | — | Params/key derivations, canonical CBOR/JSON layouts, post ids, signatures, PoW, harnesses and manual updates. |
| `freenet-vector-catalog` | workflow | — | Catalog map (30 vectors, 21 executable), classes/flags, coverage audit, how to add/change vectors and skills. |
| `loophole-pipeline-usage` | workflow | — | Runs, intents, agents, events, deterministic/LLM planning, pause/resume/cancel/fork, budgets, reports. |
| `evidence-and-findings` | workflow | — | Evidence roles/capture, finding model, confirmation gate, false-positive handling, review. |
| `exploit-report-authoring` | workflow | — | Generate/review md/json/csv reports: scope, per-finding detail, evidence manifest, disproven leads, remediation. |
| `mcp-and-api-driving` | workflow | — | REST/SSE/CLI and MCP JSON-RPC driving for external agents; tools, polling, safety, reload. |
| `agent-toolbox` | workflow | — | Autonomous-run agents inside the bwrap sandbox: tool catalog, shared Chromium browser (`browser_*`; worker/reverse only), testnet relay, free allowlisted web egress, nix, read-only Freenet source at `/freenet-src` (`get_freenet_source_path`), evidence/fact/finding recording, budget and untrusted-data rules. |
| `web-app-pentesting` | workflow | — (`vector_ids: []`) | Web-app and testnet-UI testing with the shared Chromium browser tools (`browser_navigate`/`snapshot`/`click`/`type`/`press`/`scroll`/`eval`/`screenshot`/`wait`): recon/element map, auth/session/cookie/localStorage inspection, form and input fuzzing, XSS/CSRF checks, screenshot evidence, `allow_hosts` approvals, testnet UI URLs, scope and untrusted-data rules. |
| `rust-crate-sources` | workflow | — (`vector_ids: []`) | `fetch_crate_source` / `crate_source_list` / read-only `/crate-src`; exact-vs-latest versions; common Freenet contract crates (`freenet-stdlib` 0.8.5, ciborium 0.2, ed25519-dalek 2, blake3, serde, byteorder); inspecting sources, comparing Cargo deps, serialization/signature notes, curl fallback. |
| `contract-assets-and-retests` | workflow | — (`vector_ids: []`) | Asset kinds app/utility/blob, registering/versioning/linking, read-only `asset_capture_real` (never mutate 7509), `asset_import` to lab testnets, run/intent asset scope, clean-room vs fix retests (`retest_start`/`retest_context`/`retest_record_result`, verdicts + negative control), `_display`/`_reason`. |
| `freetunes-target-playbook` | workflow | — (`vector_ids: []`; custom vectors `custom.ft01-comments-evict`, `custom.ft02-labels-squat`, `custom.ft03-directory-takeover`, `custom.ft04-reports-evict`) | scobru/freetunes target map + WASM hashes (comments/labels/directory/reports) and the proven oracle vectors FT-01..FT-04 with bundled `/vector` WASM resources: how to run them (`vector_run`/`POST /api/vectors/:id/run`), the ante proof format for reports, re-pin recovery for a stopped testnet, and the pitfalls that previously buried findings (missing WASM, dead testnet, aborted verdicts, silent no-op State deltas). |
| `target-provisioning` | workflow | — (`vector_ids: []`) | New-target route: sandbox intake (clone/hash/map), `asset_register`/`asset_version_add(workspace_path=…)`/`asset_link`/`asset_import`, `lab_instance_state`, authoring custom oracle vectors (`vector_create`/`vector_update`/`vector_get`/`vector_validate`/`vector_resource_write`, verdict JSON protocol, resources at `/vector`), `vector_run`, `evidence_write`, fix/clean-room retests, agent-authored skills (`skill_create`/`skill_resource_write`), pitfalls from live runs; ships `resources/vector-template.py`. |

### Vector-to-skill mapping (all 30 catalog entries; host rows are catalog-only advisories)

`src/vectors.rs` is authoritative; this appendix shows where each vector is taught. Negative controls are
marked; `implemented` is the catalog flag, not a proof status.

| Code | Vector id | Skill |
|---|---|---|
| FDA-C-01 | `calliope.thread-cap-eviction` | `calliope-thread-cap-eviction` |
| FDA-C-02 | `calliope.board-cap-freeze` | `calliope-board-cap-freeze` |
| FDA-C-03 | `calliope.board-fake-tombstone` | `calliope-board-forged-validate` |
| FDA-C-04 | `calliope.board-equal-bump-order` | `calliope-board-order-divergence` |
| FDA-C-06 | `calliope.board-metadata-spoof` | `calliope-board-metadata-spoof` |
| FDA-C-07 | `calliope.thread-first-put-seq-freeze` | `calliope-thread-seq-freeze` |
| FDA-R-01 | `radica.handle-backdate` | `radica-handle-backdating` |
| FDA-R-02 | `radica.feed-future-divergence` | `radica-future-dated-divergence` |
| FDA-R-03 | `radica.log-shared-fill` | `radica-shared-log-fill` |
| FDA-R-05 | `radica.feed-legacy-pow-bypass` | `radica-feed-legacy-pow` |
| FDA-R-05B | `radica.feed-legacy-comment-replay` | `radica-feed-legacy-comment-replay` |
| FDA-R-06 | `radica.log-dm-acl` | `radica-log-dm-acl` |
| FDA-R-07 | `radica.room-takeover` | `radica-room-takeover` |
| FDA-R-08 | `radica.handles-fold-trust` | `radica-handle-backdating` |
| FDA-R-09 | `radica.chat-delete-local` | `radica-client-integrity` |
| FDA-H-01 | `host.put-vs-update-asymmetry` | `freenet-host-trust` |
| FDA-H-02 | `host.stateanddelta-drops-delta` | `freenet-host-trust` |
| FDA-H-03 | `host.identical-update-coalesced` | `freenet-host-trust` |
| FDA-H-04 | `host.dedup-antientropy-trust` | `freenet-host-trust` |
| FDA-H-05 | `host.related-state-unvalidated` | `freenet-host-trust` |
| FDA-H-06 | `host.update-validates-trust` | `freenet-host-trust` |
| FDA-H-07 | `host.init-queue-ack-drop` | `freenet-host-trust` |
| FDA-H-08 | `host.concurrent-order-race` | `freenet-host-trust` |
| FDA-H-09 | `host.web-container-boundary` | `freenet-host-trust` |
| FDA-N-01 | `control.thread-state-merge-parity` | `freenet-contract-recon` |
| FDA-N-02 | `control.board-pin-join` | `calliope-board-pin-join` |
| FDA-N-03 | `control.thread-update-seq` | `freenet-contract-recon` |
| FDA-N-04 | `control.blob-immutability` | `freenet-contract-recon` |
| FDA-N-05 | `control.web-signature` | `freenet-contract-recon` |
| FDA-R-04 | `control.feed-legacy-profile` | `radica-feed-legacy-profile` |

## Calliope reverse bundle

`skills/calliope-reverse/` is both a skill and a reference bundle. The new skills/prompts from the
contract-assets/retest/reverse workstream are:

| Item | Role | Notes |
|---|---|---|
| `skills/calliope-reverse/SKILL.md` | calliope index/method | Frontmatter `vector_ids: []`; links the 7 Calliope vector/control skills and the recon/workflow skills. |
| `skills/calliope-reverse/resources/` | reference files | 117 files, ~3.0 MB: `findings.md` (FINDINGS verbatim), `analysis-{context,parity,lead-probes}.md`, `reconstructed/{calliope-board,calliope-thread,freepic-blob,web-container}/lib.rs` + `Cargo-deps.md`, `analysis/reports/*` (+ README marking superseded sections), `attack-primitives.md`, `fixtures.md`, `evidence-manifest.md`, `keys/*` (disposable research test keys + pubkeys), `scripts/*` (sandbox-adapted probe scripts + `b3cli-bin`), `harness/{harness.mjs,cbor.py}`, `fixtures/{wasm,states,web,app.js,setup-sandbox.sh}`, `evidence/` (selected results, `HASHES.txt`, 52 node logs). |
| `skills/contract-reverse-engineering/SKILL.md` | recon | Generic method for the `loophole-reverse` worker (WASM/host/crate sources → reconstruct → probe → assets → facts/oracle → retest fixtures). |
| `skills/rust-crate-sources/SKILL.md` | workflow | `fetch_crate_source`/`crate_source_list`, `/crate-src`, pinned versions and curl fallback. |
| `skills/contract-assets-and-retests/SKILL.md` | workflow | Asset/version/relation/deployment model, read-only capture, lab import, clean-room vs fix retests, verdicts/negative control, `_display`/`_reason`. |
| `skills/target-provisioning/SKILL.md` | workflow | Target-first provisioning for a new repo/contract/asset: assets + `workspace_path` uploads, lab import, custom oracle vector authoring/validation/run, evidence, retests, agent-authored skills; `resources/vector-template.py` is the oracle skeleton. |
| `prompts/agent/reverse.md` | system prompt | `loophole-reverse` (mixture `reverse`), HCL embeds it; budget follows the run's `worker_budget_unbounded` mode (default unbounded: no fixed per-type cap, `agent_reverse_token_budget` optional; bounded: at most half of the planner's remaining tree budget). |
| `prompts/agent/retester.md` | system prompt | `loophole-retester` (mixture `retester`), clean-room rules; default budget 2M tokens. |

Source material and the bundle were verified by re-running the adapted direct-WASM probes:
`resources/fixtures/setup-sandbox.sh` + `scripts/probe_{board,thread}.py` reproduce 155 board + 131
thread evidence files and the expected state/delta/summary hashes (`findings.md`/`evidence-manifest.md`).
All bundled files are under the per-resource 512 KiB read limit and the 400-file listing limit;
the 12 MB evidence dump, node state CBORs, WASM disassembly and `app.pretty.js` remain on the host.
See `docs/plans/calliope-reverse-material.md` for the source→bundle map and limitations.

**Fixture correction:** the real Calliope web-container verifying key is
`ba30a13e9e726f313d4f43e9a55dc53845bd9a9247eaa9695bd89089da22bebeb` (`target-contract/params.bin`,
blake3 `56806a4c…`). `assets/states/calliope_web.params` originally held the probe key `a10b01cf…d85c`;
it was corrected to the real key (commit `668f5eb`) and the bundle's `fixtures/states/calliope_web.params`
matches it, so `preset-calliope-web` / the web control validate. The host-only
`target-contract/web_pub_params.bin` still holds the stale probe key.

## Frontmatter and loader specification

Each file is `skills/<name>/SKILL.md` and begins with a YAML frontmatter block delimited by `---` lines
followed by the Markdown body:

```markdown
---
name: calliope-thread-cap-eviction
description: "Invoke this skill when proving or triaging FDA-C-01: ..."
category: calliope
tags: [calliope, thread, cap-eviction, unauthenticated-write, deletion, dos]
vector_ids: [calliope.thread-cap-eviction]
version: "1.1.0"
updated_at: 2026-12-26
---

# Calliope Thread 300-Post Cap Eviction (FDA-C-01)
...
```

Required keys (all skills in this library have exactly these seven, plus no other top-level keys):

| Key | Type | Rules |
|---|---|---|
| `name` | string | kebab-case, unique, **must equal the directory name** (`skills/<name>/`). |
| `description` | string | One-line "Invoke this skill when …" trigger; quote it as a YAML scalar because it may contain `:`/`—`. |
| `category` | string | One of `calliope`, `radica`, `host`, `recon`, `control`, `workflow`. |
| `tags` | list of strings | Lowercase kebab tags, YAML flow list (`[a, b]`). |
| `vector_ids` | list of strings | Catalog vector ids covered; YAML flow list (`[id]` or `[]` for non-vector/workflow/reference skills). Must exist in `src/vectors.rs`. |
| `version` | string | Quoted semantic version (`"1.0.0"`, `"1.1.0"`). |
| `updated_at` | string | `YYYY-MM-DD`; all current skills use `2026-12-26`. |

Loader mapping to `SkillInfo` (`src/model.rs`): `id = name`; `title` = text of the first Markdown `# `
heading after the frontmatter (fallback: `name`); `description`, `category`, `tags`, `vector_ids`,
`version`, `updated_at` from frontmatter; `path = skills/<name>/SKILL.md`; `body` = the Markdown body
(frontmatter stripped); `resources` = reference files under the skill directory (rule 5 below).
`GET /api/skills` omits `body`; `GET /api/skills/:id` includes it.

Parsing rules as implemented in `src/skills.rs` (tolerant, no YAML dependency):

1. The file must start with a line `---`; the block ends at the next `---` (or `...`). Everything after it
   is the body. Unterminated frontmatter → the whole file is the body (content is never dropped).
2. Frontmatter is parsed by a purpose-built parser: `key: value` scalars (single/double quoted or bare),
   inline lists (`[a, b]`), block lists (`- a` on indented lines), and `|`/`>` block scalars. Unknown keys
   are ignored; `-` and `#` lines outside keys are skipped. There is no `serde_yaml`/YAML crate
   dependency and a malformed block never crashes startup.
3. `id` is always the **directory name**; `name` is the frontmatter `name` (falling back to the directory
   name). `title` = frontmatter `title` if present, else the first Markdown `# ` heading in the body, else
   `name`. `description` falls back to the first body paragraph; `category` falls back to `general`;
   `version` to `1`; `updated_at` to the file mtime. Aliases `vectors` (for `vector_ids`) and `updated`
   (for `updated_at`) are accepted.
4. A missing file/dir is ignored; malformed values are tolerated rather than rejecting the skill. The
   loader does not itself cross-check `vector_ids` against `src/vectors.rs` — the catalog/coverage checks
   in the validation snippet below do that.
5. Directories without `SKILL.md` are ignored. Any other regular file under a skill directory (e.g.
   `resources/**`) is listed in `SkillInfo.resources` as `SkillResourceInfo {path, size, kind}` (relative
   path, size, `text|markdown|rust|wasm|binary`), unless the skill exceeds `SKILL_RESOURCE_MAX_FILES`
   (400) or the file exceeds `SKILL_RESOURCE_MAX_BYTES` (512 KiB, truncated on read). Reference files are
   served by `skills_read(skill_id, resource?)` / `skill_resource(skill_id, path)`,
   `GET /api/skills/:id/resources/:path`; text is returned as UTF-8, binary as base64. They are **not**
   executed. This is what backs the `calliope-reverse` bundle; the loader does not recurse into
   directories without `SKILL.md`.
6. After editing any skill file, reload with `POST /api/skills/reload`; verify with
   `GET /api/skills/<name>` (body present) and `freenet-loophole skills list` (reads the local data dir).

## Body conventions

Vector skills target 300–900 words; the evidence-heavy ones currently run ~850–1,260 raw words (dense
case tables/hashes from FINDINGS; see the word-count note below) and use: title, **When to use**, **Root cause** with precise file/function/WASM
references (from `research/*/FINDINGS.md` and the analysis reports; never invented), **Proof playbook**
with real runnable commands/API calls and expected outputs, success/failure criteria, **Evidence
checklist**, **False positives / pitfalls**, **Impact**, **Remediation**, **Related**. Negative-control
skills state what was believed vs what the deployed wasm does and how to re-run the control. Do not claim
an unproven/disproven behavior as an exploit; say "code-proven", "direct-WASM proven", "on-node proven",
or "design risk" explicitly.

Workflow skills are end-to-end operator guides: when to use, preconditions/safety, step-by-step
commands/API/CLI, expected outputs and failure handling, evidence checklist, pitfalls, related skills.
Reverse/workflow reference skills (`calliope-reverse`, `contract-reverse-engineering`,
`rust-crate-sources`, `contract-assets-and-retests`) follow the same structure with `vector_ids: []`;
they are allowed to be longer because detailed artifacts live in `skills/calliope-reverse/resources/`
instead of the SKILL.md body. Quote exact paths/hashes/findings; mark superseded material explicitly.

## How to add or change a skill

1. **Decide the owner.** A vector skill corresponds to a `VectorDef` in `src/vectors.rs`. A workflow skill
   covers an operator process and has `vector_ids: []`.
2. **Do the evidence first.** Read the relevant `research/*/FINDINGS.md`, `research/*/evidence/*.json` and
   the real WASM/probe scripts. If a claim is unproven, the skill must say so and mark it as a lead/control.
3. **Create the directory and file** `skills/<name>/SKILL.md` with the seven frontmatter keys
   (`name` = directory, `updated_at: 2026-12-26`, current `version`). Keep `description` quoted and
   single-line.
   For reference material, add files under the skill directory (e.g. `resources/…`); any file except
   `SKILL.md` is listed as a resource. Keep each file under 512 KiB and the total under 400 files; do not
   put private production keys or live target secrets in a bundle.
4. **Write the body** in the conventions above. Cite exact paths/functions (`func 81`, `func 103`,
   `shared/handles.js planHandleAttestations`, `log-contract/src/lib.rs merge_at`, etc.) and cite evidence
   case names so a reader can re-run them.
5. **Update this index** (`docs/SKILLS.md`): add the row (skill, category, vectors, purpose) and any
   status note.
6. **If the catalog changes** (separate change to `src/vectors.rs`): make sure the vector's `skill`
   string equals the skill `name`, the skill's `vector_ids` includes the vector id, old ids/codes are
   removed from both, and every `skill:` in `src/vectors.rs` resolves to a `SKILL.md`.
7. **Validate** (example):

```bash
cd loophole
# every referenced skill exists
for s in $(grep -o 'skill: "[^"]*"' src/vectors.rs | sed 's/skill: "//;s/"//' | sort -u); do
  test -f "skills/$s/SKILL.md" || echo "MISSING skill $s"
done
# frontmatter parses and name == directory, vector_ids exist
python3 - <<'PY'
import re, pathlib, yaml, sys
cat = set(re.findall(r'id: "([^"]+)"\.into\(\)', open('src/vectors.rs').read()))
bad = []
for p in sorted(pathlib.Path('skills').glob('*/SKILL.md')):
    t = p.read_text()
    m = re.match(r'^---\n(.*?)\n---\n', t, re.S)
    if not m: bad.append((str(p), 'no frontmatter')); continue
    fm = yaml.safe_load(m.group(1))
    req = {'name','description','category','tags','vector_ids','version','updated_at'}
    if set(fm) != req: bad.append((str(p), f'keys {sorted(fm)}'))
    if fm.get('name') != p.parent.name: bad.append((str(p), 'name/dir mismatch'))
    if not set(fm.get('vector_ids', [])) <= cat: bad.append((str(p), 'unknown vector_ids'))
print('BAD:', bad if bad else 'none')
PY
# reload a running server and spot-check
curl -s -X POST http://127.0.0.1:8787/api/skills/reload
curl -s http://127.0.0.1:8787/api/skills/calliope-thread-cap-eviction | jq '{name,category,vector_ids,version,updated_at}'
```

## Current gaps and thin evidence areas

- **Calliope C-07 / control N-03:** C-07 is now an executable vector
  (`calliope.thread-first-put-seq-freeze`, `implemented: true`); the fresh-install `seq=2^32` freeze is
  proven on real WASM + a private node, while N-03 (`control.thread-update-seq`) confirms it is **not**
  reachable via update on an existing thread. Host first-install asymmetry is the enabler. The finding
  remains Low severity and fresh-install only; do not report an update-path install.
- **Calliope C-03:** fresh-install only; clean nodes already hosting the real state reject forged incoming
  tombstones. Do not overstate.
- **Calliope C-01/C-02/C-04/C-06:** proven on real WASM + private nodes; severities in the catalog vs
  `FINDINGS.md` were reconciled to C-01 High, C-02 Critical, C-03 Medium, C-04 Medium-High/High, C-06
  High, C-07 Low/Medium-Low. Skills note the FINDINGS rating; re-check the catalog at report time.
- **Radica R-02:** node evidence is for feed first-PUT/update; the log-contract variant is code-derived
  (same `validate`/`merge_at` split) rather than a separate node run in this pass.
- **Radica R-06:** executable (`radica.log-dm-acl`); client UI effects of injected entries are not fully
  tested (folds may filter by author). The "pkB is owner" sub-claim is wrong (`owner=None`, both
  participants need PoW) — corrected in the skill and catalog.
- **Radica R-07 (Critical):** executable vector (`radica.room-takeover`); runs the real vendored client
  modules (`assets/radica-client/`, Radica @ `1f02a0d1`) in Node and a fresh room log + victim inbox log on
  the testnet. The browser UI itself is not launched and the native/non-River key-swap path is the one
  exercised. Future messages only (past messages stay protected).
- **Radica R-08:** executable vector (`radica.handles-fold-trust`); real vendored `foldHandles` accepts a
  forged `handle_attest` from a trusted issuer author (invalid signature, no PoW), while the victim wins
  without it. Defense-in-depth only — shipped callers verify before folding, no remote bypass found.
  Covered in `radica-handle-backdating`.
- **Radica R-09:** executable handler-level vector (`radica.chat-delete-local`); the exact
  `chat_delete`/`chat_burn` branch from the vendored `ui/src/freenet.ts:1935-1942` runs against a
  localStorage stub and proves an attacker-authored entry removes a victim message. Full browser
  persistence (IndexedDB/logStore) is not booted; rated Low. Covered in `radica-client-integrity`.
- **Host FDA-H-01..H-09:** published as versioned **advisories** in `docs/ADVISORIES.md`
  (`research/host/FINDINGS.md` has the full trust model); code-proven (plus target evidence for H-01) and
  not loaded into findings. H-09 is a code review (no browser test). Treat them as design-risk/enabler
  guidance for the host version you actually run, not live exploits.
- **Known stale text (outside this write scope, flag for the catalog owner):** `src/presets.rs` comments
  still mention the disproven thread State replacement and the legacy profile `enc_pub` claim, and
  `src/vectors.rs` `control.board-pin-join`/`control.feed-legacy-profile` descriptions were updated late —
  re-read them before reporting. Skills and FINDINGS are authoritative; fix the preset prose in a
  follow-up.
- **Word counts:** workflow skills are 625–1,015 prose words; vector/control skills are 833–1,213 prose
  words (864–1,263 raw body). Several exceed the 300–900 target because they embed the verified case
  tables/hashes; if a hard cap is required, move the "Expected" evidence lists into
  `skills/<name>/reference.md` (optional nested references are allowed by the loader spec) and keep the
  SKILL.md narrative under 900. No required section is missing.
  The four reverse-reference skills are intentionally longer (the Calliope index is ~3.9k words; the
  generic reverse method ~2.3k) and point to `skills/calliope-reverse/resources/` (findings, reconstructed
  sources, reports, fixtures, evidence, scripts) rather than embedding the artifact dump. Those resources
  are listed/served separately and are not part of any prompt.
- **Live-node incident disclosure:** `research/radica/FINDINGS.md` records that an early `fdev` PUT without
  `--port` published one inert empty feed contract to 7509; all other work used private ports
  (7531/7535/7536). Do not repeat that mistake; always pass `--port` and prefer the workbench testnet.
- **Radica R-04/R-05/R-05B renumbering:** FDA-R-04 is now the DISPROVEN profile `enc_pub` control
  (`control.feed-legacy-profile`, skill `radica-feed-legacy-profile`); FDA-R-05 is the legacy PoW bypass
  (`radica.feed-legacy-pow-bypass`); FDA-R-05B is the legacy comment replay
  (`radica.feed-legacy-comment-replay`). Old `radica-feed-legacy-encpub` / `radica.log-future-divergence`
  / `calliope-board-pin-replay` names are gone — grep `skill:` and `id:` in `src/vectors.rs` before citing.
- **Runtime verification:** API/CLI commands are written against `docs/API.md`, `src/main.rs` and
  `docs/ARCHITECTURE.md`; the research scripts and evidence are verified. Full end-to-end execution of the
  workbench API depends on `src/freenet/**`, `src/attacks/**`, `src/skills.rs`, `src/report.rs` and the
  server wiring landing; check `/api/health` and `GET /api/skills` after a build.
- **Reverse/asset/retest surface:** the `calliope-reverse` bundle and the adapted scripts are verified
  (direct probes reproduce the evidence hashes); the generic `contract-reverse-engineering`,
  `rust-crate-sources` and `contract-assets-and-retests` skills describe the new tools
  (`fetch_crate_source`/`crate_source_list`, `asset_*`, `testnet_*`, `retest_*`, `skill_resource`) as
  specified in `docs/plans/contract-assets-retest-and-agent-tools.md`. Tool availability is role-scoped
  (reverse/worker/planner/operator vs the restricted clean-room retester); verify the live schema via
  `skills_list`/tool output and `docs/API.md` when a build differs. The live node `:7509` remains
  read-only capture (`asset_capture_real`) and is never mutated. **Testnet scope:** `sandbox_exec`
  (network `lab`) and `vector_run` reach the run's target testnet (`run_context.testnet`,
  `/workspace/testnet.json`); `testnet_create` creates additional isolated lab testnets for
  `testnet_import`/`asset_import`/`testnet_smoke`/`testnet_logs` and retest fixtures, not new sandbox
  targets. The clean-room retester's run target is set to the prepared retest testnet/instance, so
  `retest_context` reports the reachable target. `testnet_stop` keeps the lab testnet record as
  stopped (restartable); `testnet_restart` re-provisions it under the same id/name, restoring
  imported instances from live state (running) or persisted state snapshots/artifact defaults
  (stopped/failed); a restarted testnet keeps its id/name, so run pins and instances stay valid.
- **Calliope web fixture:** `assets/states/calliope_web.params` was corrected (commit `668f5eb`) from the
  probe key `a10b01cf…` to the verified real key `ba30a13e…`; the bundle copy matches. The host-only
  `target-contract/web_pub_params.bin` still holds the stale probe key — don't use it. `preset-calliope-web`
  and `control.web-signature` now validate with the corrected fixture.

## Related docs

`docs/API.md` (HTTP/SSE/MCP), `docs/ARCHITECTURE.md` (domain model, skills loader, evidence), `src/vectors.rs`
(catalog), `src/model.rs` (`VectorDef`/`SkillInfo`), `research/calliope/FINDINGS.md`,
`research/radica/FINDINGS.md`, `research/host/FINDINGS.md`,
`docs/plans/contract-assets-retest-and-agent-tools.md`, `docs/plans/calliope-reverse-material.md`,
`prompts/agent/{reverse,retester}.md`.
