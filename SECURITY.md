# Security, scope and disclosure

`freenet-loophole` is an offensive-security research tool. It is built to prove Freenet contract
weaknesses on **isolated test networks**, not to attack the public network.

## Hard boundaries

- **No public-network writes.** The default and demo flows only start loopback
  `freenet-test-network` processes with disposable data directories. The tool never connects to
  a public gateway unless an operator explicitly configures an external node.
- **Port 7509 is off-limits.** The installed demo targets only test-network-assigned ports. The
  research scripts refuse `7509` and the test harness uses private ports and its own data dirs.
- **Disclosed incident:** one early `fdev execute put` in the Radica audit omitted `--port` and
  published one **empty, inert** feed contract to the live node (instance
  `CDgn8P42EvMqVnBaA96jDCknHmzS9qceGpLWa2nw1gap`, 0-byte state, random throwaway pubkey whose
  secret was discarded). No existing contract, identity or state was modified; all later runs
  were pinned to private ports. See `research/radica/FINDINGS.md` for the full disclosure.
- **Fixtures are cloned and pinned.** Lab attacks use fresh parameters (`loophole-lab` deterministic keys)
  or cloned captured states on the testnet. No deployed Calliope or Radica contract is modified. The
  vulnerable contract WASM/states and Radica client modules under `assets/` are frozen snapshots for
  reproducible test runs; do not refresh them to patched upstream code in place.
- **Findings require evidence.** A finding is only `confirmed` when a vector oracle observes the
  claim on captured request/response/state evidence. No findings or evidence are pre-seeded: a fresh
  data directory starts empty. Negative controls and disproven leads are recorded; the LLM cannot
  certify a finding. Host audit items (`FDA-H-01..H-09`) are published as **advisories** in
  `docs/ADVISORIES.md`, not loaded into findings. The historical audit snapshot is opt-in via
  `freenet-loophole archive import` (source `audit-archive`).
- **API exposure.** The HTTP API/UI binds `127.0.0.1:8787` by default and has no authentication.
  Do not bind it to an untrusted interface. The MCP endpoint inherits the same boundary.

## Responsible disclosure

The findings in `docs/FINDINGS.md` concern public Freenet contracts and the Freenet 1.0.0 host:

- **Calliope** contracts are recovered from a live site; the board/thread issues should be
  reported to the Calliope maintainers with the evidence in `research/calliope/`. `calliope_thread`
  and `calliope_board` need a WASM re-key to fix; until then, treat board/thread state as
  attacker-controlled and do not rely on board cap/removal metadata for safety.
- **Radica** (`github.com/scobru/radica`) has public tasks TASK-060/062/066 already documenting
  related trust assumptions. The oracle bypasses (FDA-R-01), legacy PoW bypass (FDA-R-05),
  cross-feed comment replay (FDA-R-05B) and shared-log fill (FDA-R-03) should be reported with the
  reproducers in `research/radica/`.
- **Freenet 1.0.0** host items are design/trust-boundary **advisories** (`docs/ADVISORIES.md`,
  FDA-H-01..H-09). Report the first-install asymmetry and StateAndDelta/coalescing issues to the
  Freenet maintainers; they are best fixed by contract-author guidance plus host hardening, not
  emergency patches. Revalidate advisories against the host version you run before relying on them.

Do not run these attacks against production contracts or other people's nodes without written
authorization. The tool's lab keys and payloads are intentionally public and deterministic; do
not reuse them as production identities.

## Tool security

- Imported WASM is treated as untrusted input but is only executed by the real `freenet` node in
  its Wasmtime sandbox; the tool itself does not execute untrusted WASM in-process.
- Evidence blobs are addressed by BLAKE3 over their exact bytes; reports link hashes. Paths are
  limited to the data directory (no user-controlled traversal in evidence/report paths).
- API keys for the optional LLM can come from the process environment or a local `.env` file
  (gitignored; `.env.example` contains placeholders only, and `.env` is recommended to be mode
  `0600`), or be stored in SQLite settings via the Settings API. Real environment variables win over
  `.env`. The API returns keys masked, keys are never logged or emitted in events, and the settings
  page only sends a newly typed value. Do not commit `.env`, expose the data directory, or put keys
  in reports/evidence. Use a local model or an environment key for sensitive targets.
- The Radica client-fold vectors (`FDA-R-07/08/09`) execute the pinned vendored Radica modules in Node
  (`assets/radica-client/`, MIT). Those are trusted audited fixtures, not untrusted target code; the
  `--experimental-strip-types` flag is only needed to import the vendored `.ts` sources. Node is not
  required for the other vectors or for the UI.
- `freenet-test-network` and `freenet-stdlib` are LGPL-3.0; this repository's original code is MIT.
  Third-party WASM and Radica client fixtures retain their upstream provenance (`assets/README.md`,
  `assets/radica-client/README.md`).
