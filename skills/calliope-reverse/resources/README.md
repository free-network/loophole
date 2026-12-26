# Calliope reverse bundle — resource index

Read the main playbook first: `skills_read("calliope-reverse")`. Every file here
is also listed on the skill (`SkillInfo.resources`) and readable with
`skill_resource(skill_id="calliope-reverse", path="<path>")` (or
`skills_read(skill_id="calliope-reverse", resource="<path>")` where supported;
paths are relative to the skill directory, e.g. `resources/findings.md`). Inside `sandbox_exec` the
same files are at `/skills/calliope-reverse/<path>` (read-only). Files larger
than 512 KiB are truncated by the resource API — read/copy those from `/skills`
directly. All bundled files are below the limit (`b3cli-bin` was stripped to fit;
the 795 KB `app.pretty.js` is deliberately not bundled — `app.js` is).

| Resource | What it is |
|---|---|
| `resources/findings.md` | **Ground truth**: `research/calliope/FINDINGS.md` — provenance, confirmed findings FDA-C-01..C-07, negative results N-01..N-03, corrections §6, attack primitives §7, evidence map §8, limitations §9 |
| `resources/analysis-context.md` | Shared reverse-engineering context: target, Freenet model, params/instance derivations, state schemas, signature domains, tooling, method |
| `resources/analysis-parity.md` | Reconstruction-build parity report (which cases matched the real WASM; known untested paths) |
| `resources/analysis-lead-probes.md` | Lead's independent probe log (web/board/thread/blob, signature messages, key derivations) |
| `resources/attack-primitives.md` | FINDINGS §7 expanded into build recipes: inputs, CBOR shapes, expected hashes, oracle mapping, controls, do-not-implement list |
| `resources/fixtures.md` | Fixture map: WASM hashes/sizes, real instances/params/states, keys, scripts, target-contract paths, evidence map, sandbox run instructions |
| `resources/evidence-manifest.md` | Per-finding evidence files/hashes, node-log index, regeneration/checking |
| `resources/reconstructed/<crate>/lib.rs` | Behavioural Rust reconstructions (`calliope-board`, `calliope-thread`, `freepic-blob`, `web-container`) — **not** ground truth; see caveats |
| `resources/reconstructed/Cargo-deps.md` | Dependencies, pinned versions, build notes |
| `resources/analysis/reports/` | Original per-contract `REPORT.md`/`DISCOVERY_*.md` + thread `ADDENDUM.md`; read `README.md` there first — several sections are superseded by `findings.md` |
| `resources/keys/` | Disposable research test keys (`board_admin.pem`, `thread_admin.pem`) + derived public keys; see `README.md` |
| `resources/scripts/` | Sandbox-adapted probe scripts (`probe_board.py`, `probe_thread.py`, `node_probes.py`, `probe_lib.py`, `b3cli-bin`, …); see `SANDBOX.md` |
| `resources/harness/` | `harness.mjs` (direct freenet-stdlib 0.8.5 ABI harness) + `cbor.py` |
| `resources/fixtures/` | WASM copies, real state/params fixtures, web tampered/v0 states, `app.js`, `setup-sandbox.sh`; see `fixtures/README.md` |
| `resources/evidence/` | Selected results JSONs, `HASHES.txt`, node logs |

Note on encoding: `skill_resource` returns `.wasm`, `.pem`, `.lock` and other
non-listed extensions as `encoding: "base64"` (kind `wasm`/`binary`). That is
normal; decode it or copy the file directly from `/skills/calliope-reverse/...`
inside `sandbox_exec` (e.g. `setup-sandbox.sh` copies the WASM/keys/scripts for
you). Text/Markdown/Rust/Python/Shell/JS/JSON files come back as UTF-8.

## Shortest path

1. Read this skill, then `resources/findings.md` (or its §1 table + §6/§7).
2. For a specific contract, read `resources/analysis/reports/<kind>-REPORT.md`
   for function indices/strings and the matching `reconstructed/<crate>/lib.rs`
   for the inferred logic; always check `findings.md` §6 for corrections.
3. Reproduce with `resources/scripts/*` (see `fixtures.md` "Running the fixtures
   in the agent sandbox") or import a preset/version with `asset_import` and run
   the oracle (`vector_run`) on a lab testnet.
4. Register/version/link assets and build retest fixtures with `asset_*` /
   `testnet_*`; record facts (`record_fact`) with evidence and propose candidate
   findings (`propose_finding`) — never claim `confirmed` without `vector_run`.

## Caveats up front

- The three deployments are **utility** contracts (`calliope_board`,
  `calliope_thread`), one **app** (`calliope_web` web container) and one **blob**
  (`freepic_blob`). The app tar embeds board/thread/blob WASM and the client
  hardcodes their code hashes.
- The reconstructions differ from the deployed WASM on the thread `State` branch
  (N-01), board pins/nonce/replies/retention (N-02, §6), so never derive update
  semantics from the reconstruction alone.
- The real web-container params are `ba30a13e…` (bundle
  `fixtures/states/calliope_web.params`); the host `assets/states/calliope_web.params`
  was corrected to that key (commit `668f5eb`), while the host-only
  `target-contract/web_pub_params.bin` still holds the stale probe key — see `fixtures.md`.
- No live-node writes. `:7509` is read-only capture only (`asset_capture_real`).
