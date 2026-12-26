# Per-contract reverse-engineering reports (context; partially superseded)

These are the original per-contract reports from the Calliope reverse-engineering
pass (`analysis/{board,thread,web,blob}/REPORT.md` + `DISCOVERY_*.md`, and the
thread `ADDENDUM.md`). They contain the detailed WASM function-index maps, string
addresses, error-message vocabulary and initial probe matrices — useful when you
need to re-derive a rule from the binary.

**They are not all current.** The later, executable audit in
`../../findings.md` corrected several statements. Where they conflict,
`findings.md` wins; the deployed WASM wins over both.

## Superseded / corrected sections

| Report & section | Earlier claim | Reality on the deployed WASM (evidence) |
|---|---|---|
| `thread-REPORT.md` §6 (`update_state`, lines ~175–193) | `UpdateData::State` replaces working contents and skips ed25519 removal verification | State **merges like Delta** and verifies removal signatures (one shared verify site in `func81`); `StateAndDelta` applies only the state part in this build; `Related*` → `Err(InvalidUpdate)`. See `findings.md` N-01, `evidence/n01-*` |
| `board-REPORT.md` §4 pins (line ~105–108) | Pins upsert by thread id ("whole Pin replaced, even with an older `at_ms`") | Pin merge is a commutative **max-join on `(at_ms, pinned)`**; an older signed pin never overwrites a newer one; no replay. See `findings.md` N-02 / FDA-N-02 |
| `board-REPORT.md` §4 (line ~97) | `nonce` is replaced on a higher bump (marked uncertain) | `nonce` is **kept**; `title/preview/thumb/created_ms/bump` are replaced; `replies` is max-joined. See `findings.md` §6 / FDA-C-06 |
| `board-REPORT.md` §2 (line ~25) | `replies: u64` | `replies` is **u32** (CBOR `2^32` is rejected with `expected u32`); max is `4_294_967_295`. See `findings.md` §6 |
| `board-REPORT.md` §4/§8 | Caps are independent keep-last-150 trims; nonce/behaviour "uncertain" | When the thread cap trims, removals sorting before the first retained thread are dropped (retention horizon) and pins on evicted threads are dropped; pins on an already-absent thread survive. See `findings.md` FDA-C-02 / §6 |
| `thread-REPORT.md` §6 | Deletion semantics uncertain; "posts are never removed" | A valid signed removal deletes the post and stores the tombstone (`thread-ADDENDUM.md` §1). A zero-signature removal is silently dropped |
| `board-REPORT.md` / `thread-REPORT.md` reconstruction parity | `analysis/PARITY.md` compared only trivial update cases | The reconstruction differs on the thread State branch (N-01) and board pins/nonce/replies/retention; parity did **not** cover those paths |
| `analysis/PARITY.md` "Remaining known difference: none" | No differences on tested cases | True only for the tested cases; exotic variants and cap-stress cases were untested and the State-branch difference was later found |

Also note:

- `thread-REPORT.md` correctly records that **`chunked` is not part of the
  wasm's `Image` struct**; a live state may carry `chunked:true` (written by a
  publish path that does not round-trip through this code), and the field is
  dropped on the next update (`thread-ADDENDUM.md` §2).
- `thread-REPORT.md` correctly notes that `validate_state` ignores params and
  does not verify removal signatures; the update path verifies them. That is the
  basis for FDA-C-03 and is **not** superseded.
- `web-REPORT.md` and `blob-REPORT.md` are consistent with `findings.md`; the
  web report's live-node probe table uses the disposable probe key, which is not
  the real web-container verifying key (see `../../fixtures.md`).
- `board-REPORT.md` §3's error-string table (string addresses, func 149/134) and
  `thread-REPORT.md` §5's validation order are still the best quick reference for
  the WASM rule vocabulary.
