# Calliope research test keys (disposable, lab-only)

These are **throw-away ed25519 keys generated for the Calliope reverse-engineering
probes** (research/calliope/scripts/probe_lib.py `ensure_key`). They are **not**
the real Calliope owner key and must never be used on a public network or the
live node on port 7509.

| File | Purpose | Derived public key (hex) |
|---|---|---|
| `board_admin.pem` | Signs board removal/pin messages in `probe_board.py` (`calliope-board-remove-v1` / `calliope-board-pin-v1`) | `45e7538a6ea7a671c7130d311f125f27e646ffc6f96486b82414e5b07c6a4a07` (`board_admin.pub.hex`) |
| `thread_admin.pem` | Signs thread post-removal messages in `probe_thread.py` (`calliope-remove-v1`) | `e4d77f3717d08c731e70b8940e0586b9a45d27117edb0ae83e20e49a41283e75` (`thread_admin.pub.hex`) |

Public keys are the last 32 bytes of the DER-encoded `openssl pkey -pubout
-outform DER` output:

```bash
openssl pkey -in board_admin.pem -pubout -outform DER | tail -c 32 | xxd -p -c 64
openssl pkey -in thread_admin.pem -pubout -outform DER | tail -c 32 | xxd -p -c 64
```

The scripts use these keys for the **own-key probe instances** only
(`params = 0x01 || pubkey || nonce || tag`), so signed removal/pin paths can be
exercised on a lab node. They are not valid signers for the real Calliope
instances: the real owner public key is
`1bd0be8881d887d02fd56c3c800e736b8fb18e6faf8987fafbc4677fea785b5f` (hardcoded in
the Calliope `app.js`); its private key is not present in this bundle.

Two more probe keys exist on the operator host but are **not** copied here:

- `target-contract/probe_key.pem` — the lead probe key; its public key is
  `a10b01cfc793f16fbe793ec0e5149ffd6535564f17821412093a5ff6fecbd85c`.
- `target-contract/web_pub_params.bin` (host-only) contains that probe public
  key, **not** the real web-container verifying key
  (`ba30a13e9e726f313d4f43e9a55dc53845bd9a9247eaa9695bd89089da22bebeb`).
  `assets/states/calliope_web.params` originally held the probe key too but was
  corrected to the real key (commit `668f5eb`, 2026-12-26).

The bundle's `fixtures/states/calliope_web.params` holds the verified real
verifying key (`target-contract/params.bin`); see `fixtures.md`.

Unused key material: `research/calliope/keys/_msg.bin` is a scratch signing
input from the probe run and is not needed.
