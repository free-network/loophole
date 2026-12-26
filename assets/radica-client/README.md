# Vendored vulnerable Radica client snapshot

Frozen snapshot of the **Radica** client modules used by the executable client-fold vectors
**FDA-R-07**, **FDA-R-08** and **FDA-R-09**. These are the *vulnerable* versions from Radica
commit `1f02a0d1` (the commit audited on 2026-12-26), vendored so test runs and demos remain
reproducible even after upstream patches ship.

- **Upstream:** <https://github.com/scobru/radica> @ `1f02a0d1` (**MIT**, see `LICENSE`)
- **What is here:** only the import closure required by `shared/roomFold.js`,
  `shared/handles.js`, `ui/src/privateRooms.ts` and `ui/src/crypto.ts`, plus
  `ui/src/freenet.ts` (used for the FDA-R-09 handler snapshot), and the `@noble/hashes`,
  `@noble/curves`, `@noble/ed25519` packages they import from `ui/node_modules`.
- **Why here:** findings must be produced from executable targets, not pre-seeded conclusions.
  The vulnerable contract WASM snapshots live in `assets/contracts/`; these are the matching
  vulnerable client snapshots. Do **not** update them to patched upstream code in place — add a
  separate patched snapshot directory for regression vectors instead.
- **License:** Radica is MIT (`LICENSE`). The vendored `@noble/*` packages are MIT and include
  their own `LICENSE` files. These fixtures are not part of the freenet-loophole source license.

## Layout

| Path | Used by |
| --- | --- |
| `shared/roomFold.js` | FDA-R-07 — `foldRoom` selects the attacker's `private_room` descriptor |
| `ui/src/privateRooms.ts` | FDA-R-07 — `PrivateRoomManager.mergeFoldedRoom` / `getPrivateRoomKey` adopt the attacker key |
| `ui/src/crypto.ts` | FDA-R-07 — seals room keys to peers and encrypts/decrypts messages |
| `shared/handles.js`, `shared/protocol.js` | FDA-R-08 — `foldHandles` trusts an unverified attestation author |
| `ui/src/freenet.ts` | FDA-R-09 — source of the extracted inbox `chat_delete`/`chat_burn` handler (lines 1935–1942) |
| `oracle/room_takeover.mjs` | FDA-R-07 oracle (fold + manager + confidentiality; no node calls) |
| `oracle/handles_fold_trust.mjs` | FDA-R-08 oracle (`foldHandles` with/without forged attestation + signature/PoW checks) |
| `oracle/chat_delete.mjs` | FDA-R-09 oracle (extracts and executes the exact handler branch on a localStorage stub) |
| `MANIFEST.sha256` | SHA-256 of the vendored source files (excluding `ui/node_modules`) |

## Running the oracles

Node.js 22+ (tested with Node 24, using `--experimental-strip-types`) is required for these
three vectors only; the rest of the engine (Calliope/Radica WASM vectors) does not need Node.
The Rust engine runs them automatically, using `LOOPHOLE_RADICA_CLIENT` or
`$LOOPHOLE_ASSETS_DIR/radica-client`. Standalone examples:

```bash
cd assets/radica-client
LOOPHOLE_ORACLE_INPUT='{"now":1766750000000,"unique":"demo"}' \
  node --experimental-strip-types oracle/room_takeover.mjs
LOOPHOLE_ORACLE_INPUT='{...}' node --experimental-strip-types oracle/handles_fold_trust.mjs
node --experimental-strip-types oracle/chat_delete.mjs
```

Each oracle prints one JSON object. `room_takeover.mjs` returns the deterministic test keys,
the signed log entries (creator, attacker, room invite) and the fold/crypto results; the Rust
vector publishes those entries to a fresh `room/<id>` and `inbox/<victim>` log on the testnet
and records node acceptance. `handles_fold_trust.mjs` takes entries built by Rust (victim
claim, later attacker claim, forged attestation) and folds them; Rust independently verifies
the Ed25519 signatures. `chat_delete.mjs` reads the vendored `ui/src/freenet.ts` at run time
and executes the exact `chat_delete`/`chat_burn` branch (only the TypeScript annotation is
stripped) against a localStorage stub.

## Scope and limitations

- **FDA-R-07** runs the real vendored fold, manager and crypto modules. The Rust vector adds
  the real `radica_log.wasm` room/inbox acceptance. This is the strongest client-fold proof.
- **FDA-R-08** runs the real vendored `foldHandles`. It is defense-in-depth: shipped callers
  (`ui/src/logStore.ts`, `attester/src/core.js`) verify entries first and the log-contract
  rejects the forged signature; the vector demonstrates that the fold *itself* does not verify.
- **FDA-R-09** is a **handler-level** reproduction: the full browser UI runtime
  (IndexedDB/logStore) is not booted. The exact vulnerable branch is extracted from the
  vendored source and executed against a localStorage stub. This limitation is recorded in
  the finding and evidence.

`MANIFEST.sha256` covers the Radica source files; verify with `sha256sum -c MANIFEST.sha256`.
