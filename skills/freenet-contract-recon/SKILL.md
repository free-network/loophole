---
name: freenet-contract-recon
description: "Invoke this skill for Freenet contract reconnaissance and the freenet-loophole negative controls: identify a contract from its WASM/params/state, run the blob immutability (FDA-N-04), web-container signature/version (FDA-N-05), thread State/Delta merge-parity (FDA-N-01) and thread update-seq (FDA-N-03) controls, and keep outdated report claims from becoming false findings."
category: recon
tags: [recon, control, negative-control, calliope, blob, web, thread, merge-parity, validation]
vector_ids:
  - control.thread-state-merge-parity
  - control.thread-update-seq
  - control.blob-immutability
  - control.web-signature
version: "1.1.0"
updated_at: 2026-12-26
---

# Freenet Contract Recon and Negative Controls

This skill is the baseline of the workbench: identify what a contract is, prove the oracle distinguishes
safe from unsafe behaviour, and record the controls that keep findings honest. The per-vector exploits
assume these controls pass. Board pin-join (FDA-N-02) and feed profile (FDA-R-04 control) are separate skills.

## When to use

- Starting reconnaissance on an imported artifact or an observed Freenet contract.
- A vector returns a "rejected"/"no effect" result and you need to know whether that is a secure control
  or a broken probe.
- A report or reconstruction makes a claim that later probes contradict (State replacement, seq install,
  pin replay, profile enc_pub) and you must correct it with evidence.
- Before publishing: verify the negative results and the oracle.

## Recon workflow

1. **Identify the artifact.** `code_hash = blake3(raw_wasm)`; `instance_id = blake3(code_hash ‖ params)`.
   Inspect WASM strings/exports and state schema: Calliope board (CBOR `threads/removals/pins`, strings
   `calliope-board-remove-v1`/`-pin-v1`), thread (CBOR `posts/removals`; `calliope-remove-v1`), blob
   (`blake3(state)==params`), web (32-byte ed25519 params + framed xz tar), Radica feed (JSON, profile/
   comment/post tags), Radica log (JSON `entries`, `radica/log/v2`), media (immutable). Known deployed
   artifacts: thread `275815406…81a9a` (287,497 B), board `22ab1dd66…3a36` (303,376 B), blob
   `00f3920a…7654` (113,740 B), web `7EBvjNg…f13r` (219,525 B, stdlib 0.4.0), Radica feed
   `1de9075b…1bce` / log `8fcda219…8458`.
2. **Baseline validate.** `validate_state` on the real state must be `Valid`; capture state hash and
   schema counts. For a fresh-params lab instance use the lab artifact/preset and known owner key.
3. **Probe both write paths.** Fresh PUT runs `validate_state` only; existing contracts merge via
   `update_state`. Compare the same bytes on both (see `freenet-host-trust`).
4. **Run the controls below** and record them as evidence (`counterevidence`) before running exploit
   vectors. Controls are not attacks.

## Control N-01 — thread `UpdateData::State` merges like Delta (FDA-N-01)

`control.thread-state-merge-parity` (implemented). On the deployed `calliope_thread.wasm`, the State
variant **merges** posts by id and **verifies removal signatures** — exactly like Delta. The old claim
(analysis/thread/REPORT.md §6; reconstructed `lib.rs:459-468`) is disproven; the reconstruction's wasm
actually replaces on variant 0 and skips signatures, so **do not use it for update semantics**.

Proof (direct harness; own key/params, base 2 posts; `FINDINGS.md` N-01):
`{posts:[P3]}` as State → `Ok(245 B)` P1,P2,P3, blake3 `0576e2d9…` == Delta; zero-sig removal of P1 as
State → `Ok(168 B)` unchanged, `8410e1f4…` == Delta; valid signed removal as State → `Ok(272 B)` P1
deleted + tombstone, `5c64da92…` == Delta; empty state → unchanged; `StateAndDelta` applies only the state
part; `Related*` → `Err(InvalidUpdate)`. On-node: `--as-state` P3-only merged to 3 posts; zero-sig dropped;
valid delta removal deleted P1 (`evidence/node/th_after_state_p3.state.cbor`, `th_after_state_badrem…`,
`th_after_delta_goodrem…`, logs 01–12). Evidence: `research/calliope/evidence/thread/n01_*`.

```bash
cd /home/maciej/freenet-rev/freenet-loophole
python3 research/calliope/scripts/probe_thread.py
jq -c 'with_entries(select(.key|startswith("n01_")))' research/calliope/evidence/thread/results.json
# workbench: POST /api/vectors/control.thread-state-merge-parity/run  (implemented: true)
```

## Control N-03 — `seq=2^32` is not installable via update (FDA-N-03)

`control.thread-update-seq` (implemented: false). On an existing thread, a State or Delta post at
`seq=2^32` is filtered by the ceiling `min(current_max+256, 2^32)` and the state is unchanged. The
`seq=2^32` freeze only works as a fresh install (FDA-C-07). Evidence: `fda_c07_delta_append_2pow32_plus1`,
`n03_state_seq_2pow32_on_real_rejected` (state `8015cd3e…` unchanged), `FINDINGS.md` N-03. Do not report
"update installs seq=2^32". (Note: 300 over-ceiling posts in a Delta *do* wipe a thread by truncation
before filtering — that is FDA-C-01, a different mechanism.)

## Control N-04 — blob immutability (FDA-N-04)

`control.blob-immutability` (implemented). `freepic_blob.wasm` (113,740 B, blake3
`00f3920a73aa993aa2a8d3d7032836f9b170ba396236e3c386070611b0ce7654`): params are exactly 32 bytes =
`blake3(state)`; state cap 491,520 B; no magic/image check; `update_state` accepts any payload
byte-identical to the current state and rejects everything else with `trying to read an invalid state`;
`summarize_state` is 1 byte (`state_len != 0`); delta is full state iff summary is zero. Probes
(analysis/blob/REPORT.md, `analysis/blob/tests/run.sh`): valid PUT/instance
`DH9gq2kkbDvm9nupTkE8iyxftNU2sGeszcjcejtBQtTh`; wrong/tampered params or state → `not valid`; modified
update → invalid-state error; identical update → no-op `StateSummary([1])`; 491,520 B accepted, 491,521
rejected. Fresh-params lab: `preset-freepic-blob` or `control.blob-immutability` runner.

## Control N-05 — web-container signature and version monotonicity (FDA-N-05)

`control.web-signature` (implemented). `web_container_contract.wasm` (219,525 B, blake3
`7EBvjNgTAteeJBKE3TRHq9vSiDPi8Ex7aKWZfhwtf13r`, stdlib 0.4.0): state =
`u64be meta_len ‖ CBOR{version:u32, signature:[u8;64]} ‖ u64be web_len ‖ xz(tar)`; signature is ed25519
over `version_be4 ‖ xz_bytes`; params are the 32-byte verifying key; `validate_state` checks framing,
caps (metadata ≤1024 B, web ≤100 MiB), `version != 0` and the signature; `update_state` accepts only
`UpdateData::State` and requires the new version to be **strictly greater** (`New state version X must be
higher than current version Y`). Probes (analysis/web/REPORT.md, `analysis/web/tests/run.sh`): live state
`DPZS3nma…RzAH`, version 1792255472; wrong params / tampered web → `Signature verification failed`;
version 0 → invalid state; delta update → invalid update; same-version state → version-must-increase.
No rollback by replay; no incremental delta (full state sync).

## Expected outputs / failure handling

- Controls pass: `validate` accepts the genuine state; tampered/wrong-param states are rejected; State and
  Delta produce identical outputs on thread; blob rejects mutation; web rejects same/lower version and
  tampered bytes. Any mismatch means the artifact/code hash differs or the probe is malformed.
- `ValidateResult::Invalid` is often surfaced as `not valid` by the node; rule strings surface through
  update/summary paths on thread, not through validate. Don't assume an error message identifies the rule.

## Evidence checklist

- [ ] Artifact paths, blake3 code hashes, params/state hashes, instance ids; wasm export/strings snapshot.
- [ ] Control case names, inputs (update/state bytes), outputs, validate/update results and hashes.
- [ ] On-node confirmation and logs if run; fresh-node data dirs noted.
- [ ] Explicit "disproven/superseded" notes for N-01/N-03/N-02/N-06 and which report lines they correct.
- [ ] Testnet/private-node ports (never 7509).

## Pitfalls

- **Controls do not prove the absence of all vulnerabilities** — only that the oracle distinguishes these
  safe paths. Don't report a control as a finding, and don't skip controls before report.
- **Reconstructions can be wrong.** The reconstructed thread State branch and board pin branch differ
  from the deployed wasm; always re-probe the deployed artifact and record its hash.
- **Stale reports.** analysis/thread/REPORT.md §6 and analysis/board/REPORT.md §4 are superseded by
  `FINDINGS.md`; the catalog was revised several times (codes/ids). Re-read `src/vectors.rs` + FINDINGS.
- **Blob/web errors differ:** blob returns `not valid` / invalid-state; web returns signature/version
  errors. Do not generalize error handling across contracts.
- **Same state, different fresh/update path:** a state can validate on fresh PUT but differ on update;
  that is FDA-H-01, not a control failure.
- **Node state reuse:** node probe scripts assume fresh data dirs; stale state/instances change results.

## Impact

No security impact from the controls themselves. They validate the testnet/oracle, catch regressions
(e.g. a future thread build reintroducing replacement, a board build reintroducing pin upsert), and prevent
false positives from stale reports. N-01/N-03 corrections are essential to honest Calliope reporting.

## Remediation

- Keep the four control vectors in the regression suite and run them whenever a contract WASM or the
  harness/reconstruction changes.
- Fix the reconstruction (`reconstructed/calliope-thread`, `reconstructed/calliope-board`) and superseded
  report sections so they stop documenting wrong update semantics; add validate/update-consistency tests.
- For new contracts, run validate-vs-update parity and a safe-path control before writing attack vectors.

## Related

`freenet-host-trust`, `calliope-board-pin-join`, `radica-feed-legacy-profile`, `calliope-thread-cap-eviction`,
`calliope-thread-seq-freeze`, `freenet-testnet-harness`, `evidence-and-findings`, `freenet-vector-catalog`.
