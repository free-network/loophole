# Research fixtures

These files are **test fixtures**, not part of the freenet-loophole source license.

| File | Source | Notes |
| --- | --- | --- |
| `contracts/calliope_board.wasm`, `calliope_thread.wasm`, `freepic_blob.wasm`, `calliope_web.wasm` | Calliope site `DPZS3nmaS8XRqLufy3cq4t2DWkfG8k22gi8jcbykRzAH`, recovered 2026-12-01 (see `../RESEARCH` / workspace `REPORT.md`) | Deployed public contract code. Included only for offline reproducible security research against a private testnet. |
| `states/calliope_*` | Captured public contract state / parameters from the same site | Public state; used to reproduce real instance keys and initial conditions. |
| `contracts/radica_{feed,log,media}.wasm` | `https://github.com/scobru/radica` @ `1f02a0d1` (MIT) | Real Radica contracts. |
| `contracts/*_lab`, generated states | `freenet-loophole` lab keys | Deterministic test keys; never used on the public network. |
| `radica-client/` | `https://github.com/scobru/radica` @ `1f02a0d1` (MIT) + `@noble/*` packages | **Vulnerable client snapshot** (fold/crypto modules + `ui/src/freenet.ts`) used by executable vectors FDA-R-07/08/09. Frozen at the audited commit; see `radica-client/README.md`. |
| `audit-archive-findings.json` | freenet-loophole audit, 2026-12-26 | Optional point-in-time archive of 12 research findings (incl. host advisories H-01..H-09). **Not loaded on startup**; import explicitly with `freenet-loophole archive import`. |

Findings are produced by executable vectors against these pinned vulnerable snapshots; a fresh data directory starts with **no findings and no evidence**. The host advisories (FDA-H-01..H-09) are documented in `../docs/ADVISORIES.md` and are not loaded into findings by default.

The tool **never writes to the public Freenet network or the user's live node on port 7509**
unless an external node is explicitly configured. Every attack runs against a private,
ephemeral `freenet-test-network` loopback network.
