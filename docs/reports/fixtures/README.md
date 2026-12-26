# E2E fixtures

## `calliope-thread-fix.patch`

A **reference fix** for FDA-C-01 (unauthenticated 300-post cap eviction in `calliope_thread`),
used to demonstrate a `fixed` retest verdict end to end. It patches the behavioural reconstruction
at `reconstructed/calliope-thread/src/lib.rs`: `update_state` remembers the pre-existing post ids
and rejects an update that would evict any of them through the `MAX_POSTS` truncation (the
deployed contract truncates after merging, so a 300-post delta at the seq ceiling drains every
existing post).

This is a retest fixture, **not** a proposed upstream patch: it trades one availability property
(a legitimate thread cannot grow past 300 posts by appending in one update) for preventing the
unauthenticated wipe; the real fix is to authenticate post writes and bound delta growth.

Build (offline, wasm32 target; see `analysis/PARITY.md` in the workspace for the reconstruction
setup):

```bash
rm -rf /tmp/calliope-thread-fixed
cp -r reconstructed/calliope-thread /tmp/calliope-thread-fixed
patch -p1 -d /tmp/calliope-thread-fixed < docs/reports/fixtures/calliope-thread-fix.patch
CARGO_TARGET_DIR=/tmp/calliope-fix-target RUSTC_WRAPPER= \
  cargo build --release --offline --features freenet-main-contract \
  --target wasm32-unknown-unknown --manifest-path /tmp/calliope-thread-fixed/Cargo.toml
cp /tmp/calliope-fix-target/wasm32-unknown-unknown/release/calliope_thread.wasm /tmp/calliope-fixed-thread.wasm
```

`scripts/e2e-assets-retests.sh` uploads that wasm as a `fixed` version of the seeded
`calliope_thread` asset (with the real thread params/state), runs a fix retest against it and
expects `fixed` (the oracle's flood delta is rejected, no posts are evicted).
