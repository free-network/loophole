# Calliope reverse material — skill bundle index

Status: **delivered** (content workstream of
[`contract-assets-retest-and-agent-tools.md`](contract-assets-retest-and-agent-tools.md) §2/§5).
This note indexes what was packaged from the Calliope reverse-engineering pass into
skills and prompts, where it came from, and what was deliberately left out.

## Deliverables

| Path | What it is |
|---|---|
| `skills/calliope-reverse/SKILL.md` | Calliope reverse playbook/index: contract architecture (web app, board/thread utility, blob), method, fixtures, links to the 7 vector/control skills, pitfalls/corrections, attack primitives, asset/retest registration |
| `skills/calliope-reverse/resources/` | The bundle: `findings.md`, `analysis-{context,parity,lead-probes}.md`, `reconstructed/*`, `analysis/reports/*`, `attack-primitives.md`, `fixtures.md`, `evidence-manifest.md`, `keys/*`, `scripts/*`, `harness/*`, `fixtures/*`, `evidence/*` (~3.0 MB, 117 resource files) |
| `skills/contract-reverse-engineering/SKILL.md` | Generic Freenet contract reverse method for `loophole-reverse` (WASM inspect, host + crate sources, reconstruction, probe, asset registration, read-only capture, oracle/facts/findings, retest fixtures) |
| `skills/rust-crate-sources/SKILL.md` | `fetch_crate_source` / `crate_source_list` / `/crate-src`, pinned crate versions, exact-vs-latest, source-reading recipes, serialization/signature notes, curl fallback |
| `skills/contract-assets-and-retests/SKILL.md` | Asset kinds/versions/relations/deployments, capture (GET-only), import to lab, run/intent scoping, clean-room vs fix retests, verdicts + negative control, `_display`/`_reason` |
| `prompts/agent/reverse.md` | System prompt for `loophole-reverse` (mixture `reverse`) |
| `prompts/agent/retester.md` | Clean-room system prompt for `loophole-retester` (mixture `retester`) |
| `skills/calliope-reverse/resources/README.md` | Resource index / shortest path |
| `docs/SKILLS.md` | Updated index, counts and frontmatter/resource loader notes |

Related existing skills (not modified): `calliope-thread-cap-eviction`,
`calliope-board-cap-freeze`, `calliope-board-forged-validate`,
`calliope-board-order-divergence`, `calliope-board-metadata-spoof`,
`calliope-thread-seq-freeze`, `calliope-board-pin-join`, `freenet-contract-recon`,
`freenet-testnet-harness`, `freenet-contract-state-engineering`,
`evidence-and-findings`, `freenet-vector-catalog`.

## Source → bundle mapping

Host sources (outside/inside the repo):

| Source (host) | Bundle copy |
|---|---|
| `research/calliope/FINDINGS.md` | `resources/findings.md` (verbatim) |
| `../analysis/{CONTEXT,PARITY,lead-probes}.md` | `resources/analysis-context.md`, `analysis-parity.md`, `analysis-lead-probes.md` (verbatim) |
| `../reconstructed/{calliope-board,calliope-thread,freepic-blob,web-container}/src/lib.rs` | `resources/reconstructed/<crate>/lib.rs` (verbatim) + new `Cargo-deps.md` |
| `../analysis/{board,thread,web,blob}/REPORT.md`, `DISCOVERY_*.md`, `thread/ADDENDUM.md` | `resources/analysis/reports/*` + new `README.md` flagging superseded sections |
| `research/calliope/scripts/*` (probe + b3cli) | `resources/scripts/*` (path/port-adapted copies; originals unchanged) |
| `../analysis/board/tests/harness.mjs`, `../tools/cbor.py` | `resources/harness/{harness.mjs,cbor.py}` |
| `research/calliope/keys/{board_admin,thread_admin}.pem` | `resources/keys/*` (+ derived `*.pub.hex`, new `README.md`) |
| `assets/contracts/calliope_{board,thread,web}.wasm`, `freepic_blob.wasm` | `resources/fixtures/wasm/*` (byte-identical) |
| `assets/states/calliope_*`, `freepic_blob1.*`, `../target-contract/params.bin` | `resources/fixtures/states/*` |
| `../target-contract/{web_tampered,web_v0}.state`, `site/app.js` | `resources/fixtures/web/*`, `resources/fixtures/app.js` |
| `research/calliope/evidence/{board,thread,node}/results.json`, `n01_results.json`, `HASHES.txt`, 52 node logs | `resources/evidence/*` |
| `../target-contract/*` (pkg wasm, deltas, summaries, `web.bin`, `app.pretty.js`, other thread states) | **not bundled** — catalogued in `fixtures.md` |
| `research/calliope/evidence/{wasm,node/*.state.cbor,...}` (~11 MB) | **not bundled** — results/logs/hashes only; reproducible via scripts |

New authored resources: `attack-primitives.md` (FINDINGS §7 expanded into build
recipes with expected hashes), `fixtures.md` (WASM/state/params/script/evidence
map + sandbox run instructions), `evidence-manifest.md` (per-finding evidence
hashes, node-log index, regeneration checks), `fixtures/setup-sandbox.sh`,
`scripts/SANDBOX.md`, `keys/README.md`, `reconstructed/Cargo-deps.md`,
`analysis/reports/README.md`, `resources/README.md`.

## Verification performed

- All 4 Calliope WASM copies match `assets/contracts/*` (blake3/sha256 in
  `fixtures.md`); real board/thread/web/blob state fixtures hash-match
  `evidence/HASHES.txt`/probe results.
- `fixtures/setup-sandbox.sh` + `scripts/probe_board.py` + `scripts/probe_thread.py`
  were run in a scratch root (`/tmp/calliope-run`, not `/workspace`): they
  regenerated 155 board + 131 thread evidence files and reproduced the key
  hashes (`fda_c02_flood_check` output `d7be1838…`, `fda_c01_flood_300posts`
  `b744809a…`, `fda_c01_over_ceiling_wipe` `ec2185ef…`, `n01`/`n03`/`c06`/`c07`
  cases) and the `results.json` verdicts. The adapted script paths work without
  editing the originals.
- Web controls via the bundled harness: `calliope_web.state` + real params →
  `Valid`; `web_tampered.state` → `Signature verification failed: signature
  error`; `web_v0.state` → `Invalid`. Blob real state → `Valid`.
- Skill frontmatter checked against `src/skills.rs` rules (7 keys, name =
  directory, categories, tags, `vector_ids: []`, quoted version, date) and the
  resource listing limit (<400 files, <512 KiB each).

## Fixture correction (resolved on the host)

The real web-container verifying key is
`ba30a13e9e726f313d4f43e9a55dc53845bd9a9247eaa9695bd89089da22bebeb`
(`../target-contract/params.bin`, blake3 `56806a4c…`). `assets/states/calliope_web.params`
originally held the probe pubkey `a10b01cf…d85c`, so `preset-calliope-web` failed
validation against the real `calliope_web.state`; it was **fixed in commit `668f5eb`**
("Fix preset-calliope-web params: use the real web-container verifying key"), and the
bundle's `resources/fixtures/states/calliope_web.params` matches. The host-only
`../target-contract/web_pub_params.bin` still contains the probe key and should not be used
as web params. Verified: `calliope_web.state` + real params → `Valid`; `web_tampered.state`
→ `Signature verification failed: signature error`; `web_v0.state` → `Invalid`.

## Notes / limitations

- The 12 MB evidence dump, node state CBORs, WASM disassembly (7.6 MB), the
  beautified `app.pretty.js` (795 KB > the 512 KiB skill-resource read limit),
  `pkg_*.wasm` and the unstripped `b3cli-bin` are not bundled; `app.js` and a
  stripped `b3cli-bin` (436 KB) are.
- `resources/scripts/node_probes.py` needs a **fresh** lab testnet (nodes must
  not already host the real board/own-key probe instances); the sandbox
  equivalent of `start_private_nodes.sh` is `tools.testnet_create`, with
  `CALLIOPE_NODE_PORTS` set to the two node WS ports.
- The `b3cli-bin` is dynamically linked against the host Nix glibc store path; it
  runs in the sandbox because `/nix/store` is mounted. Fallback:
  `nix shell nixpkgs#b3sum -c b3sum` when nix is enabled.
- **Sandbox relay scope (confirmed decision, lead):** `sandbox_exec`'s lab relay and
  `vector_run` are pinned to the run's `target_testnet_id` (the run's target is in
  `run_context.testnet`; check `testnet_list`/`testnet_get` first). `testnet_create`
  starts an additional **isolated** lab testnet and does **not** change the run's
  target/relay or `/workspace/testnet.json`; use created testnets for
  `testnet_import` of an artifact/asset version, `testnet_smoke`, `testnet_logs`, and
  fixtures for `asset_import`/`retest_start`/`retest_context` (server-side). The
  skills/prompts document exactly that. For the clean-room retester, the workbench
  sets the retester's run target to the prepared retest testnet + instance, so its
  `sandbox_exec`/`vector_run` reach the prepared target reported by
  `retest_context` (`testnet_id`/`instance_id` + sandbox-reachable ws ports).
- Scripts/resources are adapted copies; canonical originals remain in
  `research/calliope/scripts/`, `analysis/`, `reconstructed/` on the host.
- The Calliope reverse-content workstream did **not** edit `src/**`, `web/**`,
  Cargo files, `assets/**`, `README.md` or the vector catalog.
- `docs/SKILLS.md` counts were off by one before this change: 26 skill
  directories existed (docs said 25). Adding the 4 new skills gives **30**
  (calliope 7, recon 2, workflow 10, plus control 2, host 1, radica 8); see the
  updated status line.
