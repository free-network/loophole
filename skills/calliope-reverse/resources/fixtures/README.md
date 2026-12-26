# Bundle fixtures (WASM, states, web, app.js)

Origin and hashes are catalogued in `../fixtures.md`; verify anything with
`../scripts/b3cli-bin -`.

- `wasm/` — byte-identical copies of `assets/contracts/{calliope_web,calliope_board,calliope_thread,freepic_blob}.wasm`.
- `states/` — real public state/params fixtures (from `assets/states/`).
  **`calliope_web.params` is the verified real 32-byte ed25519 verifying key**
  `ba30a13e…` from `target-contract/params.bin` (same as the corrected
  `assets/states/calliope_web.params`, commit `668f5eb`). The host-only
  `target-contract/web_pub_params.bin` remains the old probe key `a10b01cf…`.
  `calliope_web.state` is the real state and validates `Valid` with the real key.
- `web/` — `web_tampered.state` and `web_v0.state` from `target-contract/`
  (N-05 controls).
- `app.js` — minified Calliope client (`target-contract/site/app.js`), useful
  for signature domains, limits, code hashes and instance derivations. The
  beautified `app.pretty.js` is host-only (795 KB exceeds the 512 KiB skill
  resource read limit).
- `setup-sandbox.sh` — assembles `/workspace/calliope-run` so the bundled
  probe scripts run inside `sandbox_exec`. See `../scripts/SANDBOX.md`.
