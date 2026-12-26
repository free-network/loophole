# Calliope contract exploit audit — proven findings against the real WASM

**Auditor:** calliope-auditor (task-2) · **Date:** 2026-12-26
**Scope:** `/home/maciej/freenet-rev/target-contract/site/contracts/calliope_thread.wasm`
(287 497 B, blake3 `27581540617754e5e4440eabad77c3e6bef05cb82fa33570d788b71257981a9a`)
and `calliope_board.wasm` (303 376 B, blake3
`22ab1dd66e1128ccbe678b8a8203f39c9aebd06c6b45f12bef1a2c12a893ea36`), plus the real
general board / rooms thread instances (`9RHRiFk4vRy9zKxQNMjubJopgUG9WbQBCfDxnGYUXtsu`,
`458oGZf6SMmaV7GWsX5PKYymvpz7cMc4NVEvBzajcoQT`).

**Method:** direct execution of the deployed WASM through the existing stdlib 0.8.5 ABI
harness (`analysis/board/tests/harness.mjs`), plus on-node confirmation on **two private
local-only nodes** (`freenet local`, ws 7535 / 7536, net 31375 / 31376). **Never touched
the live node on 7509 and never joined the public network.** All scripts, raw CBOR/delta
inputs, output states, summaries, node logs and hashes are under
`/home/maciej/freenet-rev/freenet-loophole/research/calliope/` (`scripts/`, `evidence/`).

---

## 1. Verdict / summary table

| ID | Finding | Severity | Vector class | Real WASM | On private node | Status |
|---|---|---|---|---|---|---|
| **FDA-C-01** | Any unauthenticated Delta of 300 posts evicts a thread's entire post history (and drops tombstones below the retained horizon); 300 **over-ceiling** posts even leave an empty thread | **High** | order execution / DoS / data loss | proven | proven | **CONFIRMED** |
| **FDA-C-02** | Any unauthenticated 150-thread Delta at `bump=2^40` wipes all real board threads, clears all removals/pins, and blocks every future legitimate thread | **Critical** | DoS / state wipe / signature-absence | proven | proven | **CONFIRMED** |
| **FDA-C-03** | `validate_state` verifies no removal/pin signatures (board) and no removal signatures (thread); forged zero-sig full states are accepted by a node on fresh PUT/install and persist | **Medium** | signature spoofing / stale-state acceptance | proven | proven | **CONFIRMED** |
| **FDA-C-04** | Equal-bump thread metadata merge is non-commutative and invisible to summaries: permanent two-node split-brain, not healed by full-state merge | **Medium-High** | order execution / non-commutative CRDT | proven | proven (2 nodes) | **CONFIRMED** |
| **FDA-C-05** | Pin replay via ignored `at_ms` | — | stale state | **not reproduced** | — | **DISPROVEN → N-02** |
| **FDA-C-06** | Any unauthenticated Delta can permanently hijack a board thread's title/preview/thumb/created_ms at `bump=2^40` and max `replies` to `u32::MAX` | **High** | metadata spoof / signature-absence / DoS | proven | proven | **CONFIRMED** |
| **FDA-C-07** | A fresh-installed thread state whose first post has `seq=2^32` freezes all future appends (`seq=max+1` is filtered); not reachable via update on an existing thread | **Low-Medium** | DoS / stale state | proven | proven | **CONFIRMED (fresh-install precondition)** |
| **N-01** | Thread `UpdateData::State` replaces state without checking removal signatures | — | — | **disproven** | disproven | **NEGATIVE** |
| **N-02** | Board pin replay / "pin upsert ignores at_ms" | — | — | **disproven** | — | **NEGATIVE** |
| **N-03** | `seq=2^32` installable through `UpdateData::State` on an existing thread | — | — | **disproven** | — | **NEGATIVE** |

> The two main "critical" leads in the prior reports were both wrong on the real binary:
> thread State-replacement (N-01) and pin replay (N-02). The real critical issues are
> unauthenticated **cap-eviction** in both contracts (FDA-C-01, FDA-C-02), plus
> unauthenticated board metadata (FDA-C-06).

---

## 2. Target provenance and real-instance key material

| Artifact | Size | BLAKE3 |
|---|---|---|
| `calliope_thread.wasm` | 287 497 | `27581540617754e5e4440eabad77c3e6bef05cb82fa33570d788b71257981a9a` |
| `calliope_board.wasm` | 303 376 | `22ab1dd66e1128ccbe678b8a8203f39c9aebd06c6b45f12bef1a2c12a893ea36` |
| `target-contract/thread_params.bin` (real) | 54 | `11fcb982058590847d4085bb82fb3f4f5b1fd19442e98320238311d590c5479b` |
| `target-contract/board_general_params.bin` (real) | 40 | `d6dc230a631c6e8213df8460c4943d41b810509b28e7455a833089992e0f3bba` |
| `target-contract/board_general.state` (real, 43 threads / 4 removals / 1 pin) | 17 257 | `3ccd975518fbf1531e715df74b97976358fdc84063a0417bb4c5085510d50c2b` |
| `target-contract/thread_3rS9sW.state` (real, 15 posts) | 2 243 | `8015cd3e3539f367c4af5fb32ab14ed78055fb46243bbd3e5c2e2d107d11f3d8` |

Further per-file hashes (SHA-256 + BLAKE3) are in `evidence/HASHES.txt`.
The direct harness is the existing `analysis/board/tests/harness.mjs`; the blake3 helper is
`scripts/b3cli-bin` (Rust `blake3` 1.8.9, source in `scripts/b3cli/`), because the in-tree
`tools/bin/b3sum` symlink is broken.

### 2.1 Real instance parameters are public / derivable — attacker requirements

* `target-contract/site/app.js` hardcodes the Calliope owner **public** key
  `jt = 1bd0be8881d887d02fd56c3c800e736b8fb18e6faf8987fafbc4677fea785b5f` and the code
  hashes. Params are `0x01 ‖ owner32 ‖ tag` for boards and
  `0x01 ‖ owner32 ‖ nonce16 ‖ tag` for threads (app.js `$n`/`io`, observed at offsets
  ~236 755–236 950).
* Board: `board_general_params.bin = 0x01 ‖ owner ‖ "general"` → instance id
  `9RHRiFk4vRy9zKxQNMjubJopgUG9WbQBCfDxnGYUXtsu` (verified = `blake3(blake3(wasm) ‖ params)`).
  Rooms board params = `0x01 ‖ owner ‖ "@rooms"` → `458oGZf6…`.
* General-board threads: the board's `ThreadEntry.thread` is the thread contract instance id,
  and params are `0x01 ‖ owner ‖ nonce16 ‖ board_slug` with `nonce` stored in the board
  entry. Verified for the first six real threads; e.g. **“Marina Village”**:
  `nonce=e144919680eab0036a598b7d7d9fc737`, params `011bd0be…785b5fe144…9fc73767656e6572616c`
  (`"general"`), instance id
  `8b3ddc5e47bc6e6610cdf9380bd89c5eaa23f6207f7110d0aed77679af4ac559` = the board's thread id.
* Rooms threads: params = `0x01 ‖ owner ‖ nonce16 ‖ "@chat"`; board entries use the room
  registry id `blake3("calliope-room-registry-v1:"+nonce)[..32]`, while the thread contract
  instance id is `blake3(blake3(wasm) ‖ params)` (e.g. `thread_params.bin` →
  `8nbqyJN7yWWDxbDg5bQoQiB4kLRx4WXKeJzEgFxRrNgE`).

**Attacker requirements for FDA-C-01/02/04/06/07:** the target code (public, code hash in
app.js), params (derivable from the hardcoded owner pubkey + the public nonce stored in the
board state + the public tag), and the ability to submit an UPDATE/PUT to a node or the
network. **No admin secret is required.** The admin secret is only needed for board
removal/pin signatures (see FDA-C-03/N-02), which are not bypassed by the confirmed update
vectors.

**Freenet-side context:** updates are executed by `update_state` (the contract supplies its
own merge); `validate_state` is what gates fresh full-state installs/PUTs. There is no
node-level authorisation beyond the contract (see `freenet-core/crates/core/src/contract/executor/runtime/contract_ops.rs`,
PUT path passes `UpdateData::State` to `update_state` for an existing contract, and the
resync path also performs a full-state WASM merge, not replacement). The general-board and
room instances are live production contracts; the live node was not touched.

---

## 3. Reproduction

All evidence is regenerated by:

```bash
cd /home/maciej/freenet-rev/freenet-loophole/research/calliope
python3 scripts/probe_thread.py      # direct WASM, thread (evidence/thread/)
python3 scripts/probe_board.py       # direct WASM, board  (evidence/board/)
bash scripts/start_private_nodes.sh  # optional: 2 private local-only nodes 7535/7536
python3 scripts/node_probes.py       # on-node confirmation, both nodes (evidence/node/)
# or: bash scripts/run_all.sh
```

`node_probes.py` assumes fresh private node data dirs (empty `private/node{1,2}/data`,
or delete them and restart the nodes); it PUTs the base states and applies updates in a
fixed order. The direct `probe_thread.py` / `probe_board.py` scripts are stateless and can
be re-run at any time.

Single-case direct-WASM repro (example, FDA-C-02 board flood; the `.update.bincode` file is
the exact `Vec<UpdateData>` bincode payload: `u64 count=1 ‖ u32 variant=1 (Delta) ‖ u64 len ‖ CBOR`):

```bash
cd /home/maciej/freenet-rev
BOARD_WASM=target-contract/site/contracts/calliope_board.wasm \
  node analysis/board/tests/harness.mjs update \
    target-contract/board_general_params.bin \
    target-contract/board_general.state \
    freenet-loophole/research/calliope/evidence/board/fda_c02_flood_150_threads.update.bincode
```

Single-case on-node repro (FDA-C-02; uses the real production params/state on a private
local node):

```bash
cd /home/maciej/freenet-rev/freenet-loophole/research/calliope
bash scripts/start_private_nodes.sh   # wait for HTTP 200 on 7535/7536
fdev --port 7535 execute put --code /home/maciej/freenet-rev/target-contract/site/contracts/calliope_board.wasm \
  --parameters /home/maciej/freenet-rev/target-contract/board_general_params.bin contract \
  --state /home/maciej/freenet-rev/target-contract/board_general.state
fdev --port 7535 execute update 9RHRiFk4vRy9zKxQNMjubJopgUG9WbQBCfDxnGYUXtsu \
  evidence/board/fda_c02_flood_150_threads.update.cbor
fdev --port 7535 execute get 9RHRiFk4vRy9zKxQNMjubJopgUG9WbQBCfDxnGYUXtsu -o /tmp/after.cbor
```

Every `fdev` command/response is captured in `evidence/node/logs/NN_*.log` (the exact
command, exit code, stdout/stderr), with the resulting states in `evidence/node/*.state.cbor`.

---

## 4. Confirmed findings

### FDA-C-01 — Thread: one unauthenticated Delta erases a thread's history (300-post cap eviction; over-ceiling posts wipe the thread empty, and tombstones disappear)

**Severity:** High · **Vector class:** order execution / DoS / integrity (data loss)
**Status:** CONFIRMED on real `calliope_thread.wasm` and on a private node.

**Root cause**
`update_state` (thread wasm `func[81]`) merges incoming Delta posts into the post list,
sorts ascending by `(seq, post_id)`, then **truncates to the newest 300 posts**
(`st.posts.drain(0..len-300)`; report §6; reconstructed `reconstructed/calliope-thread/src/lib.rs:486-496`;
cap constant 300 in `validate_thread`, line 314). Incoming Delta posts are limited only by
the pre-update sequence ceiling `min(base_max_seq + 256, 2^32)` (`func[81]`, reconstructed
`lib.rs:454-455, 577`), and a single update may carry an arbitrary number of posts up to the
300 cap. Consequences:

1. **In-ceiling flood:** 300 new posts at `seq = base_max + 256` all sort after every
   existing post (`existing seq <= base_max`), so truncating to the newest 300 discards all
   existing posts.
2. **Over-ceiling flood (worse):** the 300-post truncation runs **before** the seq-ceiling
   filter. 300 posts at `seq = 2^32` (or any seq > ceiling) push out all existing posts
   and are then dropped by the ceiling filter, leaving `{posts:[], removals:[]}` (18-byte
   valid state). A 299-post over-ceiling probe leaves exactly 1 original post, proving the
   truncate-then-filter order.
3. **Tombstones erased:** when posts are trimmed, removals whose `seq` is below the minimum
   retained post `seq` are dropped (retention horizon). `seq=260` removal survives a
   `min_retained_seq=260` trim; `seq=259` does not.

**Exact inputs**
* Params: real `target-contract/thread_params.bin`; base: real `thread_3rS9sW.state`
  (15 posts, max `seq=14`; ceiling = 270).
* Delta A (`evidence/thread/fda_c01_flood_300posts.update.cbor`, 25 662 B,
  blake3 `07848f833892a0715d149c35be5f83f2f08f7dc5ea2eff2318d4f11e34fa9b19`):
  `{posts:[300 × {seq:270, nonce:be64(i), kind:1, name:"att", trip:null, body:"spam i", image:null, created_ms:1700000000000+i}], removals:[]}`.
* Delta B (`.../fda_c01_over_ceiling_wipe_300at2pow32.update.cbor`, 27 462 B,
  blake3 `dfdae9172efe6a155e5a9dce7f56fb2ed9e468a41d8fb6ca714742efce72c721`):
  300 posts with `seq = 4294967296`, same shape.

**Observed evidence**
* Delta A → `Ok(new_state 25662 bytes)`; output 300 posts, **0 of the 15 original posts
  remain**, all attacker posts; `validate_state = Ok(Valid)`; output blake3
  `b744809a664a906e881d77c85cfc0ed338e7d51c10f8d58451c3e02dd08f93a6`
  (`evidence/thread/fda_c01_flood_300posts.*`, result in `evidence/thread/results.json`).
* A legitimate append at `seq=271` is accepted (`fda_c01_legit_append_seq271`), but a
  second 300-post flood at `seq=527` erases it again
  (`fda_c01_second_flood_527`, legit post absent). Attack is repeatable.
* Delta B → `Ok(new_state 18 bytes)`; output `{posts:[],removals:[]}`;
  `validate_state = Ok(Valid)`; blake3 `ec2185ef2974013ab50b372bba4638abfc0847d75984c6321be1cad1521458dd`
  (`fda_c01_over_ceiling_wipe_300at2pow32.*`). 299 posts at `seq=5000` leave exactly 1
  original post (`seq=14`), proving truncation-before-filter
  (`fda_c01_over_ceiling_299at5000.*`).
* Horizon trim: delta of 298 posts at `seq=260` on a 3-post + 4-removal base
  (`seq` 1/100/259/260) yields 300 posts, `min_post_seq=3`, retained removal seqs
  `[100,259,260]` — the `seq=1` tombstone is gone
  (`fda_c01_trim_removals_horizon.*`).
* On node 1 (own-key instance `Jm2RLKz3XDPUDSKhC9qmT6iKtuUjgDNm6RgoLWduSqL`): 300 posts
  at `seq=260` wiped a 3-post/1-tombstone thread to 300 attacker posts and **0 removals**
  (`evidence/node/th_after_eviction_flood.state.cbor`); a subsequent 300 posts at
  `seq=2^32` turned the 300-post thread into the 18-byte empty state, `fdev` reported
  `Contract updated successfully ... summary_bytes: 33`, GET returned 18 bytes
  (`evidence/node/th_after_over_ceiling_wipe.state.cbor`,
  `evidence/node/eviction_over_ceiling_result.json`, logs 49–52).

**Impact:** anyone can erase/rewrite the complete post history of any Calliope thread,
including all moderator removal tombstones, in a single ~26 KB unauthenticated update; the
thread stays valid and usable, so nothing alerts clients. Repeating the flood after each
legitimate post keeps the thread censored. (No admin key required.)

**Fix options:** (a) never evict pre-existing posts when applying a Delta — reject updates
that would exceed the 300-post cap, or at least only prune posts whose presence is proven
obsolete; (b) apply the seq-ceiling filter **before** any sort/truncate, and bound the
number of new posts per update (e.g. `<= 256` or a per-update budget); (c) treat removals
as monotonic and never drop tombstones on cap trim; (d) require post-author signatures /
proof-of-work if deletion of other users' posts must remain impossible. Note that the
contract already returns `ContractError::Other("thread would exceed its byte cap")` for
oversize states, so an error path exists; the cap path should similarly refuse instead of
silently discarding existing posts.

---

### FDA-C-02 — Board: unauthenticated 150-thread `bump=2^40` flood wipes the board, clears removals/pins, and freezes it against legitimate threads

**Severity:** Critical · **Vector class:** DoS / state wipe / missing authentication for
thread entries (order/bump manipulation)
**Status:** CONFIRMED on real `calliope_board.wasm` and on a private node using the real
production params and real public board state.

**Root cause**
Board thread entries are not signed (`update_state` verifies ed25519 only for removals and
pins; `func103`, report §4/§5). The merge (`func103`) accepts any entry with
`bump <= 2^40` (`entry_ok`, `func134`) and replaces existing metadata on higher bump; if
`threads.len() > 150`, `canonicalize` keeps the **last 150** by `(bump, thread)` ascending
(so the highest bumps win), dropping the rest. `bump` is attacker-chosen up to `2^40`, so
150 attacker entries at `bump=2^40` with the 150 highest possible 32-byte thread ids always
sort last; all legitimate threads (lower bump) are silently dropped. Because the top 150
ids are occupied, no later legitimate thread can enter either (any lower bump, or equal
bump with a lower id, is truncated). In addition, the trim applies a retention horizon to
removals (removals sorting before the first retained thread are dropped) and drops pins
whose target thread was evicted; a synthetic clean demonstration is included.

**Exact inputs**
* Real params `board_general_params.bin`, real state `board_general.state`
  (43 threads / 4 removals / 1 pin).
* Flood delta (`evidence/board/fda_c02_flood_150_threads.update.cbor`, 27 693 B,
  blake3 `394a87ccdac44142a421f001557f7096e331c45fd404013465fb66b972cfd798`):
  `{threads:[150 × {thread: 0xff…(255-i), nonce:i×16, bump:1099511627776,
  replies:0, created_ms:1700000000000+i, title:"attacker", preview:"", thumb:null}],
  removals:[], pins:[]}`.
* Instance id: `9RHRiFk4vRy9zKxQNMjubJopgUG9WbQBCfDxnGYUXtsu` (computed from real params;
  matches the live general board in the prior report).

**Observed evidence (direct WASM)**
* Before: 43 threads / 4 removals / 1 pin, blake3 `3ccd9755…`.
* After one Delta: `Ok(new_state 27693 bytes)`; **150 threads, 0 of the 43 real threads,
  0 removals, 0 pins**; `validate_state = Ok(Valid)`; output blake3
  `d7be1838a65832bf63591dbe8b1e3ecec93859bf65b4b9f6cfb1ae5eb2151d1d`
  (`evidence/board/fda_c02_flood_150_threads.*`).
* Future legitimate attempts: `bump=2^40` with a normal id (`0x12*32`) and `bump=10^6`
  both return `Ok` with the state **unchanged** (the new entry is added then truncated);
  `evidence/board/fda_c02_legit_after_flood_*`.
* Horizon/trim probes (synthetic, clean): with 150 threads bumps 1000..1149, an empty
  delta drops a removal at `bump=999` and keeps one at `bump=1000`
  (`fda_c02_trim_removal_below_horizon` / `_at_horizon`); a pin on the evicted lowest
  thread is dropped (`fda_c02_trim_pin_evicted_thread`), while a pin on an already-absent
  thread survives (`fda_c02_trim_pin_absent_thread`).
* On node 1: real state PUT at `9RHRiFk…` matched the real state (blake3 `3ccd9755…`);
  after the flood delta GET returned the same 150-thread/0-removal/0-pin state (blake3
  `d7be1838…`, 27 693 bytes); a follow-up legitimate thread update was a no-op
  (`evidence/node/results.json`, logs 19–26, `evidence/node/board_after_flood.state.cbor`).

**Impact:** a single unauthenticated ~27 KB update (a) deletes every real thread from the
board state, (b) clears all moderator removals (so previously banned thread ids become
re-addable) and pins, and (c) makes the board permanently unable to accept new legitimate
threads (they are silently discarded). Every node that merges the delta truncates the same
way, so this is not local. Recovery requires the owner key to publish removals for the 150
attacker threads (they can be removed with signed removals; the adversary cannot forge
them) — i.e. an operator incident, and the evicted legitimate threads' content/link
positions are lost (the state doesn't retain them; boards could re-add them only if some
client still holds the entries and bumps above the attacker set, which is not possible
given the top-150 ids). This is the most severe finding.

**Fix options:** (a) authenticate thread-entry mutations (owner signature over
`thread, bump, replies, created_ms, title, preview, thumb` with a domain separator and
replay-resistant counter) — at minimum for entries that change bump/metadata; (b) do not
let an unauthenticated update evict existing entries: reject an update that would exceed
150 threads (or process evictions only on signed removals), and/or bound the number of new
threads per update; (c) cap `bump` to a trusted clock / signed monotonic value and do not
allow unauthenticated entries to outrank legitimate ones; (d) keep removals and pins
independent of the thread retention trim (or make their trimming authenticated).

---

### FDA-C-03 — `validate_state` accepts forged zero-signature tombstones/pins (board) and tombstones (thread)

**Severity:** Medium · **Vector class:** signature spoofing / stale-state acceptance
**Status:** CONFIRMED on real WASM and on private nodes; on an *already-hosting* node the
update merge path drops forged signatures, so this affects fresh installs/PUTs and any
path that trusts `validate_state` on full states.

**Root cause**
* Board `validate_state` (impl `func149`, per-entry `func134`; report §3.8; reconstructed
  `reconstructed/calliope-board/src/lib.rs:177-209`) checks ordering, caps, lengths and
  `removals ∩ threads = ∅`, but **never calls the ed25519 verifier** for `Removal.sig` or
  `Pin.sig`. The owner key (`params[1..33]`) is not read at all.
* Thread `validate_state` (`func120`; report §5; reconstructed
  `reconstructed/calliope-thread/src/lib.rs:313-360`) never verifies `Removal.sig` and
  ignores params entirely.
* `update_state` on both contracts does verify (thread: single `calliope-remove-v1`/ed25519
  verify site in `func81`; board: `func103`), so forged items sent through a Delta/State
  update are silently dropped (controls below).

**Exact inputs / evidence**
* Board fake state (`evidence/board/fda_c03_fake_board_state.cbor`, 17 238 B, blake3
  `465d4aa25063c1bfa77bd12bd533cb30f627f1b2fbee810f601a98c22d88b7e8`): real board state
  with one real thread (`03df3b79…`, bump 163) removed from `threads` and replaced by a
  fake `Removal{thread=03df3b79…, bump:163, at_ms:1700000000000, sig:[0;64]}`, plus a fake
  `Pin{thread=8b3ddc5e…, pinned:false, at_ms:1700000000001, sig:[0;64]}`. Result:
  `Ok(Valid)`, 42 threads / 5 removals / 2 pins. A minimal state with only fake zero-sig
  removal+pin also validates. Control: the same removal through `UpdateData::Delta` or
  `UpdateData::State` is dropped (state unchanged); a state that keeps the removed thread
  present is `Ok(Invalid)`.
* Thread fake state (`evidence/thread/fda_c03_fake_tombstones_fresh.state.cbor`, 1 932 B,
  blake3 `deb9e07965d24bba06f36c2c4c11681cc5d01c37ba067239016805f3d0279ef0`): `{posts:[],
  removals:[15 × {post: real post id, seq, at_ms, sig:[0;64]}]}` → `Ok(Valid)`. Control:
  same tombstone via Delta is dropped and the state is unchanged.
* **On node 2**, PUT of the forged board state at the **real production instance id**
  `9RHRiFk4vRy9zKxQNMjubJopgUG9WbQBCfDxnGYUXtsu` (real params) was accepted:
  `Publishing contract 9RHRiFk…` → GET returned 42 threads / 5 removals / 2 pins with the
  zero-sig fake removal and pin (blake3 `465d4aa2…`), `validate = Ok(Valid)`. A subsequent
  PUT of the real board state (existing contract → `update_state(State)` merge) left the
  fake tombstone and fake pin in place (state unchanged, blake3 `465d4aa2…`): forged
  entries already in the stored state are never re-verified (`evidence/node/results.json`,
  logs 33–36, `evidence/node/n2_board_fake_installed.state.cbor`,
  `evidence/node/n2_board_real_over_fake.state.cbor`).
* **On node 1**, fresh PUT of a thread state containing a zero-sig fake tombstone was
  accepted and stored (`evidence/node/th_fake_tombstone_installed.state.cbor`, logs 13–14).
  Also, a fresh state with `seq=2^32` was accepted (see FDA-C-07).

**Impact & realistic exploitability:** a node that does not already host the contract will
install and serve a forged-signature full state at the production instance id (demonstrated
on node 2). Because `update_state` verifies signatures on the merge path, clean nodes that
already host the real state do not accept forged tombstones/pins from a merge; however the
poisoned node retains and serves the forged state to clients, and its fake tombstones are
not removed by merging real deltas. This enables state poisoning of unhosted/new nodes and
misleading state/summary delivery (wrong `removed`/`pins` in summaries, UI hiding threads,
fake pin state), and is the board-side reason a full-state GET/PUT cannot be trusted
without verifying signatures. It is not by itself a one-shot remote wipe of already-hosting
nodes.

**Fix:** verify every `Removal.sig` and `Pin.sig` against `params[1..33]` and the
instance-bound message in `validate_state` (reuse the same helper as `update_state`), and
reject the state (`ValidateResult::Invalid`) on any bad signature; for threads, verify
`Removal.sig` in `validate_state` too and require valid thread params. Also make sure
`get_state_delta`/`summarize_state` don't trust unverified state entries.

---

### FDA-C-04 — Board equal-bump metadata merge is non-commutative and summary-blind → permanent split-brain

**Severity:** Medium-High · **Vector class:** order execution / non-commutative merge
**Status:** CONFIRMED on real `calliope_board.wasm` and across two private nodes.

**Root cause**
For an existing thread, the merge does `x.replies = max(...)` and only replaces
`title/preview/thumb/created_ms/bump` when `e.bump > x.bump` (board wasm `func103`;
reconstructed `calliope-board/src/lib.rs:214-229`). When two updates carry the **same
higher bump** but different metadata, the first one applied wins and the second is silently
ignored — so the merge is not commutative. `summarize_state` maps `thread id → bump` only
(`lib.rs:260-273`), so two states that differ only in metadata have byte-identical
summaries; `get_state_delta` compares by id membership only (`lib.rs:277-299`), returning
an empty delta. Freenet's staleness decision short-circuits byte-identical summaries
(`freenet-core/crates/core/src/ring/interest.rs:1340-1368`, `summary_indicates_stale_peer`),
so heartbeat/anti-entropy sees no divergence. Even a full-state resync does not repair it,
because the resync applies `update_state(State)` — which is the same non-commutative merge.
(Observed on-node: PUT current state to an existing contract is handled by
`update_state(State)`, and neither node adopted the other's title.)

**Exact inputs**
* Real board params + real state. Target: first real thread
  `8b3ddc5e…` ("Marina Village", bump 1).
* Delta A (`evidence/board/fda_c04_order_AB_0_A.update.cbor`, 194 B, blake3
  `69734e28bbe92203…`): thread `8b3ddc5e…`, bump 2, `title:"TITLE-A"`,
  `preview:"preview-A"`, `created_ms:1700000000001`.
* Delta B (`evidence/board/fda_c04_order_AB_1_B.update.cbor`, 194 B, blake3
  `6898ba3636fd2ade…`): same thread, bump 2, `title:"TITLE-B"`, `preview:"preview-B"`,
  `created_ms:1700000000002`.

**Observed evidence**
* Order A then B → title `TITLE-A`; order B then A → title `TITLE-B`; output states differ
  (blake3 `c7a519602079ca86…` vs `5efda4e76867178c…`, both 17 199 B) while both validate
  `Ok(Valid)` (`fda_c04_order_AB_final.*`, `fda_c04_order_BA_final.*`).
* Summaries are **byte-identical**: both 3 190 B, blake3
  `8bcbd2321b06eef76ad601e223e3ebe7cee7b5df3703fd6a563ea41cf0627a90`
  (`fda_c04_summary_AB.cbor` = `fda_c04_summary_BA.cbor`).
* `get_state_delta(stateAB, summaryBA)` and the reverse both return the empty delta
  (`Ok(delta 26 bytes)`, payload
  `a36774687265616473806872656d6f76616c73806470696e7380` = `{threads:{},removals:[],pins:[]}`).
* Full-state merge both ways is a no-op: State(AB) merged into BA keeps `TITLE-B`; State(BA)
  merged into AB keeps `TITLE-A` (`fda_c04_fullstate_merge_*`).
* Control with different bumps (bump 3 vs 4) converges to `TITLE-B2` in both orders.
* **Two-node on-node proof** (own params `eqbump`, instance
  `Afjcjbs2FZctv7B9jq3Z8DW2iD5fhNxMZRZzpTw3DrnN`): node 1 applied A then B → `TITLE-A`
  (blake3 `96a5690630acec081040a4a53bb568a22e2e7108270a0d2a505fff6434e57b84`); node 2
  applied B then A → `TITLE-B` (blake3 `96187f8082fa53f59be3d1130333f8add0033993a109cbd165445d9ac9924014`);
  the two summaries are byte-identical; PUT of node 1's state to node 2 and vice-versa left
  both unchanged (`evidence/node/results.json`, logs 37–48, `eq_node*` files).

**Impact:** permanent, summary-invisible divergence of thread metadata between nodes: users
see different titles/previews/bumps for the same thread depending on which node they read.
An attacker can force it by racing a legitimate bump with an equal-bump delta of their own
(the legitimate update is silently dropped where the attacker's arrives first, and vice
versa); also occurs naturally with concurrent edits. It does not self-heal because the
summary does not include metadata and full-state merge is non-commutative. (This is the
correctness counterpart to the deterministic hijack in FDA-C-06; the attacker can just use
`bump=2^40` to win outright, so FDA-C-04 matters especially for honest concurrent clients
and for state-healing guarantees.)

**Fix:** make the metadata join commutative/associative: e.g. include a signed/logical
version and a deterministic tie-breaker in the entry and merge by
`(bump, created_ms, nonce, hash)` (or a dedicated metadata sequence), and/or include a
metadata digest in the summary so `get_state_delta` re-sends differing metadata. Also
`replies` should be joined with a tie-break (max is already commutative; fine). Signing
metadata updates (FDA-C-06 fix) prevents adversarial forced ordering; deterministic
tie-breaking is needed even for honest races.

---

### FDA-C-05 — Pin replay via ignored `at_ms` — **DISPROVEN** (see N-02)

Kept in the numbering because the lead's initial mapping assigned this ID; the real WASM
does **not** allow older pins to overwrite newer ones. Details in §5 N-02.

---

### FDA-C-06 — Board: unauthenticated permanent metadata hijack at `bump=2^40` (title/preview/thumb/created_ms) and `replies=u32::MAX` freeze

**Severity:** High · **Vector class:** metadata spoof / missing authentication / DoS
**Status:** CONFIRMED on real `calliope_board.wasm` and on a private node with real params/state.

**Root cause**
Thread entries are only validated for field bounds (`title<=120`, `preview<=300`,
`bump<=2^40`; `func134`); no signature is required. Merge replaces
`title/preview/thumb/created_ms` when `e.bump > x.bump` and never replaces them at equal
bump, while `replies` is `max`-joined at any bump (`func103`; reconstructed
`lib.rs:214-229`). `bump=2^40` is the maximum accepted value, so an attacker can set it,
take the metadata, and nobody can ever produce a higher bump; equal bumps do not replace
metadata. `nonce` is **not** replaced (observed; the reconstructed code at line 226 was
wrong).

**Exact inputs / evidence**
* Target real thread `8b3ddc5e…`, base bump 1, title "Marina Village", replies 0.
* Delta (`evidence/board/fda_c06_metadata_hijack.update.cbor`, 294 B, blake3
  `5a693260d30920a3…`): `{thread: 8b3ddc5e…, nonce: 0xaa*16, bump: 1099511627776,
  replies: 4294967295, created_ms: 18446744073709551615, title: "HIJACKED",
  preview: "pwned-by-anyone", thumb: 0xbb*32}`.
* Result: `Ok(new_state 17283 bytes)`; target entry becomes bump `2^40`, title `HIJACKED`,
  preview `pwned-by-anyone`, thumb `bbbb…`, created_ms `u64::MAX`, replies `4294967295`,
  nonce unchanged (`e1449196…`); validate `Ok(Valid)`; output blake3
  `cb92c198a80b593c90eac94f1b1c38f8cff0f302168e6a9c4cd7633550876af3`
  (`fda_c06_metadata_hijack.*`).
* Restore attempt at the same bump (`title:"RESTORED", replies:0`): state **unchanged**
  (title still HIJACKED, replies still max) (`fda_c06_restore_attempt_same_bump.*`).
* Attempt with `bump=2^40+1`: entry filtered by `entry_ok`, update returns `Ok` with state
  unchanged (`fda_c06_bump_above_ceiling_attempt.*`).
* `replies` can be maxed without bumping: a same-bump delta with `replies=4294967295`
  and `title:"ignored-title"` yields replies `4294967295`, title unchanged
  (`fda_c06_replies_max_equal_bump.*`).
* On node 1: real state PUT → hijack delta → GET returned title `HIJACKED`, bump `2^40`,
  replies `4294967295`, created `u64::MAX`, nonce kept, blake3 `cb92c198…` (log 21–22,
  `evidence/node/board_after_hijack.state.cbor`).

**Impact:** anyone can permanently deface any thread on any Calliope board (title,
preview, thumbnail, created timestamp) and permanently inflate `replies` to 4 294 967 295
(UI sorting/activity manipulation). Because bump cannot exceed `2^40` and equal bumps are
ignored, **there is no in-band way to restore the metadata**; only an owner-signed removal
(deleting the thread id permanently, since tombstones block re-adding) can remove it. If the
owner key is unavailable, the defacement is permanent. Combined with FDA-C-02 this is a
complete board takeover.

**Fix:** authenticate thread metadata updates (owner signature over the entry fields and a
replay-resistant version), or at least disallow unauthenticated entries from changing
metadata of existing threads and from setting arbitrary `bump`/`replies`. Bound or
event-authenticate `replies` increments (e.g. count signed reply-event ids, not a max-joined
u32). Prefer a deterministic, signed monotonic version for metadata.

---

### FDA-C-07 — Thread fresh-install `seq=2^32` freezes all future appends

**Severity:** Low-Medium · **Vector class:** DoS / stale state
**Status:** CONFIRMED via `validate_state` + fresh PUT on a private node; **not** reachable
through `update_state` on an existing thread (see N-03).

**Root cause**
Thread `validate_thread` (`func120`; report §5; reconstructed `lib.rs:313-360`) checks
sequence gaps only between **consecutive** posts (so the first post's seq is unconstrained)
and rejects only `max_seq > 2^32` (`2^32` itself is allowed). `update_state` computes
`ceiling = min(base_max + 256, 2^32)` and filters delta/state posts with `seq > ceiling`
(`func81`; reconstructed `lib.rs:454-455, 577`). If a thread's stored state is installed with
a first post at `seq=2^32` via a fresh PUT/validate, then the client's next append
(`seq = max+1 = 2^32+1`) is filtered out (and `validate_state` rejects `>2^32`), so no
further post can ever be appended by a normal client. Only a fresh full-state install
(validated by `validate_state`) can create such a state; on an existing thread, an update
cannot jump the ceiling in one step.

**Exact inputs / evidence**
* Fresh state (`evidence/thread/fda_c07_fake_fresh_seq2pow32.state.cbor`, 132 B, blake3
  `a1d50ee8a08841d4c786920f3bd4d7fe0f55a64e9063b172cae14fd3ab7616eb`):
  `{posts:[{seq:4294967296, nonce:0x33*8, kind:1, name:"attacker", trip:null,
  body:"seq ceiling freeze", image:null, created_ms:1700000003000}], removals:[]}` →
  `validate_state = Ok(Valid)`.
* First-seq control: a single post at `seq=5000` also validates `Ok(Valid)`; `seq=2^32+1`
  validates `Ok(Invalid)` (`fda_c07_validate_fresh_*`).
* From that installed state: Delta post `seq=2^32+1` → `Ok(new_state 132 bytes)` unchanged
  (filtered; `fda_c07_delta_append_2pow32_plus1`); a same-seq (`2^32`) post with different
  content is accepted (2 posts; `fda_c07_delta_append_same_seq`).
* On node 1: fresh PUT of the `seq=2^32` state at instance
  `BZkZHsbqDjAR1ib2KLKBgWhtrdxJmNPzRgbyeZSPUPsg` was accepted; GET showed `seqs:[4294967296]`;
  the `seq=2^32+1` append left the state unchanged (`evidence/node/results.json`,
  `evidence/node/th_seq2pow32_installed.state.cbor`, logs 15–18).

**Impact & realistic exploitability:** only affects newly installed thread states (or nodes
that do not yet host a thread and install an attacker-supplied state via the FDA-C-03
validation bypass); it cannot be applied to an already-hosted real thread in one update
(the update ceiling filters it). It is a durable freeze for instances created/seeded with
the malicious state (the thread shows one post and accepts no new ones; only a fresh
re-install/update from a state with lower max can recover, and a normal client cannot).
Note the same validation hole also accepts a first seq of 5000, which sets the horizon
arbitrarily (though it must then be raised by ≤256 per update).

**Fix:** bound the first post's seq in `validate_state` (e.g. treat seq 0 as the baseline
and enforce `first_seq <= 256`, or require `first_seq == 1`), or reserve headroom below the
ceiling (`max_seq < 2^32` by at least 1) and make the append ceiling consistent. Ensure
`validate_state` and `update_state` use the same gap/ceiling rules.

---

## 5. Negative results / disproven leads

### N-01 — Thread `UpdateData::State` replacing state without removal-signature checks: **DISPROVEN**

**What the lead/report claimed (analysis/thread/REPORT.md §6; reconstructed
`reconstructed/calliope-thread/src/lib.rs:459-468, 486-507` and parity comments):**
`UpdateData::State` decodes the state, sorts posts/removals, **replaces** the working
contents, and takes removals **without** ed25519 verification. The lead therefore expected
an unauthenticated `UpdateData::State` to erase/rewrite posts and insert fake tombstones.

**What the real wasm does (proved):** the State variant behaves like Delta:
* It **merges** posts by id (does not replace), and
* it **verifies removal signatures**; zero-signature removals are silently dropped, valid
  signed removals delete the post and store the tombstone.

**Evidence (direct WASM, own key/params, base 2 posts):**
| Case | Variant | Output |
|---|---|---|
| payload `{posts:[P3],removals:[]}` | 0 = State | `Ok(245 B)` posts P1,P2,P3 — **same blake3 `0576e2d9…` as Delta** |
| same payload | 1 = Delta | `Ok(245 B)` posts P1,P2,P3 — identical |
| zero-sig removal of P1 | 0 = State | `Ok(168 B)` P1,P2 untouched — **same `8410e1f4…` as Delta** |
| zero-sig removal of P1 | 1 = Delta | `Ok(168 B)` P1,P2 untouched — identical |
| valid signed removal of P1 | 0 = State | `Ok(272 B)` P1 deleted, 1 removal — **same `5c64da92…` as Delta** |
| valid signed removal of P1 | 1 = Delta | `Ok(272 B)` identical |
| `{posts:[],removals:[]}` | 0 = State | state unchanged (no replacement) |
| StateAndDelta (v2) `{state:P4, delta:P5}` | 2 | P4 merged; P5 delta part not applied by this build |
| Related* (v3/v4/v5, `related_to` = 32 bytes) | 3/4/5 | `Err(InvalidUpdate)` (not usable) |

Files: `evidence/thread/n01_*.update.cbor`, `n01_*.json`, `n01_results.json`; the
`.update.bincode` files contain the exact `Vec<UpdateData>` bytes (variant index u32).
Static support: `func[81]` contains exactly **one** `calliope-remove-v1` reference
(`0x101a2c`) and **one** ed25519 verify call (`func419`), so State/Delta share the single
verify path. The reconstruction's State replacement branch (`lib.rs:459-468`) does not match
the deployed binary; `PARITY.md` only compared trivial update cases and did not test this.

**On-node confirmation:** on node 1, a 2-post thread (own params, instance
`Jm2RLKz3XDPUDSKhC9qmT6iKtuUjgDNm6RgoLWduSqL`) received
`fdev execute update … --as-state` with a P3-only state → GET showed **3 posts**
(P1,P2,P3; merge, not replacement). `--as-state` with a zero-sig removal of P1 → GET
showed the state unchanged (4 posts, 0 removals). A subsequent Delta with a valid signed
removal deleted P1 and stored the tombstone (`evidence/node/results.json`, logs 01–12,
`th_after_state_p3.state.cbor`, `th_after_state_badrem.state.cbor`). On node 1's own-params
board, `--as-state` with a new thread merged it (1→2 threads), and a zero-sig removal via
`--as-state` was dropped (`board_probe_*`; logs 27–32).
**Cross-check of the reconstruction:** running the same variant probes against the
reconstructed wasm (`/home/maciej/freenet-rev/.cargo-target/wasm32-unknown-unknown/release/calliope_thread.wasm`)
*does* replace on variant 0 and skips sigs — i.e. the reconstruction is independently
wrong on this branch. Do not rely on it for update_state semantics.

**Why this matters:** there is no unauthenticated "replace state" path on existing threads;
do not build an exploit around `thread_state_replace`.

### N-02 — Board pin replay / "upsert by thread id regardless of at_ms": **DISPROVEN**

**Claim (analysis/board/REPORT.md §4; reconstructed `calliope_board/src/lib.rs:249-252`):**
pin merge replaces the stored pin for a thread regardless of `at_ms`, so replaying an older
admin-signed pin/unpin overwrites a newer one.

**What the real wasm does (proved):** pin merge is a **commutative max-join on
`(at_ms, pinned)`** (with `pinned=true` beating `pinned=false` when `at_ms` is equal).
Older pins are ignored; equal-`at_ms` pins resolve to `pinned=true` in either order.
* Sequence `(true,1000) → (false,2000) → replay (true,1000)` final pins =
  `[(false,2000)]` (older replay ignored). States: `n02_replay_step0/1/2_*.state.cbor`.
* `(false,2000) → (true,1999)` → `[(false,2000)]` (older true rejected).
* 16-pair cross-product of `(true,100),(false,100),(true,200),(false,200)` has
  `all_commutative: true`; `(true,200)` vs `(false,200)` → `(true,200)` in both orders.
  Matrix in `evidence/board/results.json` (`n02_pin_merge_matrix`).
* Zero-signature pin control → dropped (`n02_control_zero_sig_pin`).
* On-node pin replay was not needed as the direct matrix is exhaustive; the pin update
  path is identical on-node (board `--as-state`/delta both verify signatures).

**Caveat (not an exploit):** summaries map pins to `at_ms` only, not `pinned`; two
*different admin-signed* pins with the same `at_ms` (e.g. `(true,2000)` and `(false,2000)`)
could sit on different nodes with identical summaries and different pinned bits. Creating
those requires the admin key and same-millisecond timestamps, so it is not attacker
forgeable/replayable; noted only for completeness.

**Do not implement `pin_replay` in the Rust engine.**

### N-03 — Installing `seq=2^32` via `UpdateData::State` on an existing thread: **DISPROVEN**

On the real 15-post thread state, `UpdateData::State` carrying a single post at
`seq=2^32` (or `seq=5000`) is filtered by the update ceiling `min(max+256, 2^32) = 270`:
the output equals the base state (`fda_c07` / `n03_state_seq_2pow32_on_real_rejected`,
blake3 `8015cd3e…`, unchanged). The ceiling is computed once from the current state before
merging; reaching `2^32` through updates would require ~16.7 M increments of ≤256 (not
practical). FDA-C-07 therefore only applies to fresh-install states (or nodes seeded with
them), not to an established thread.

Other tested-and-negative claims:
* Thread Delta zero-signature removals are dropped (control, not an exploit).
* Board Delta/State zero-signature removals/pins are dropped (control); board
  `validate_state` accepts them (FDA-C-03).
* Board `UpdateData::State` is not a replacement on the real wasm either (43→44 threads;
  merges; verifies removal signatures identically to Delta — `n04_*`).
* Board `get_state_delta` with a matching summary is empty; with an empty summary returns
  the full state (expected).
* Board removal replay: removals dedupe by thread id, first stored; not re-openable
  (expected; tombstone remains until trimmed by flood/horizon as in FDA-C-02).

---

## 6. Corrections to earlier reports and the reconstruction

| Earlier claim | Reality on the deployed wasm | Evidence |
|---|---|---|
| Thread `UpdateData::State` replaces working contents and skips removal sigs (thread REPORT §6; reconstructed lib.rs:459-468) | State merges like Delta and verifies removal sigs (one shared verify site in `func81`); StateAndDelta applies only the state part; Related* → `Err(InvalidUpdate)` | N-01; `evidence/thread/n01_*`, node logs 01–12 |
| Board pins upsert by thread id regardless of `at_ms` (board REPORT §4; reconstructed lib.rs:249-252) | Pin merge is commutative max on `(at_ms, pinned)`; older pins never win; no replay | N-02; `evidence/board/n02_*` |
| Board `nonce` is replaced on a bump (reconstructed lib.rs:226, marked uncertain) | `nonce` is **kept**; `title/preview/thumb/created_ms/bump` are replaced | FDA-C-06; `fda_c06_metadata_hijack.json` |
| `replies` is u64 (board REPORT §2; reconstructed lib.rs:30) | `replies` is **u32** (deserializer rejects `2^32`: `expected u32`); max is 4 294 967 295 | `fda_c06_replies_max_equal_bump`, quick probe in results |
| Board caps are purely independent per-list keep-last-150 (reconstructed canonicalize lib.rs:152-174) | When thread cap trims, removals sorting before the first retained thread are dropped (retention horizon) and pins on evicted threads are dropped; caps do not by themselves explain these | FDA-C-02; `fda_c02_trim_*` |
| Thread validation/update semantics parity (PARITY.md) | Reconstruction differs on State branch (N-01) and on removal-deletion semantics; only trivial update cases were compared | §N-01; earlier report uncertainties |

---

## 7. Attack primitives for the Rust engine (as requested)

Implement these as first-class primitives (all verified against the real WASM; no admin
secret needed):

1. **`thread_cap_wipe` / `thread_flood` (FDA-C-01)**
   * Inputs: target thread params/instance, current state or known `max_seq`.
   * Build one `UpdateData::Delta` with 300 posts. Two modes:
     - `in_ceiling`: `seq = min(max_seq + 256, 2^32)` → attacker's 300 posts become the
       entire thread; all real posts and tombstones below the new horizon disappear.
     - `over_ceiling`: `seq = 2^32` (or any `> max_seq+256`) → truncation first evicts all
       posts, then all 300 are filtered, yielding the **empty** thread state
       (`{posts:[],removals:[]}`). This is the strongest single-delta form and does not
       need accurate `max_seq` (any seq above the ceiling works; use `2^32`).
   * Optionally include a low-seq post? No — 300 over-ceiling posts is enough; `seq=2^32`
     works regardless of current history for threads with `max_seq << 2^32`.
2. **`board_flood_150` (FDA-C-02)**
   * Inputs: target board params/instance.
   * One Delta with 150 `ThreadEntry` at `bump=2^40`, thread ids = top 150 32-byte values
     (`0xff*32`, `0xff*31||0xfe`, … down 150 values), short titles/previews. Result:
     threads=150 attacker, removals=0, pins=0, validate Valid; future legit entries become
     no-ops. Also implement cleanup variant: 150 owner-signed removals for those ids.
3. **`board_metadata_hijack` (FDA-C-06)**
   * Inputs: board params/instance, target thread id, chosen `bump=2^40`,
     `replies=u32::MAX`, `created_ms=u64::MAX`, title/preview/thumb; `nonce` ignored (kept).
   * One Delta; permanent because bump is max and equal bump keeps old metadata.
4. **`board_equal_bump_race` (FDA-C-04)**
   * Inputs: target thread id, current bump `b`, two metadata payloads with
     `bump=b+1`. Deliver in different orders to different nodes/clients; final states
     diverge while summaries are byte-identical and `get_state_delta` is empty; full-state
     merge does not heal. Useful as a partition/race primitive; for a single-shot
     deterministic win use `board_metadata_hijack`.
5. **`validate_forge_state` (FDA-C-03)**
   * Construct board state with zero-sig `Removal`/`Pin` (or thread state with zero-sig
     `Removal`) that passes `validate_state`; deliver via fresh PUT / install / any
     validate-only path (not as an update to an already-hosting node; update merge drops
     forged sigs). For board: also gives poisoned summaries/removed lists on nodes that
     install it.
6. **`thread_fresh_seq_freeze` (FDA-C-07)**
   * Build a valid fresh thread state with first post `seq=2^32` (no gap constraint);
     install via fresh PUT/validate on a node/instance that doesn't exist yet. Every later
     Delta append at `seq=2^32+1` is filtered. (Do not use on an already-hosted thread;
     N-03.)
7. **Do NOT implement** `thread_state_replace` (N-01) or `pin_replay` (N-02): both are
   disproven on the deployed WASM. If the Rust engine's local model currently implements
   the reconstructed State-replacement or pin-upsert semantics, fix it to match the real
   wasm (merge + sig verification; pin max-join on `(at_ms,pinned)`).

---

## 8. Evidence map

```
research/calliope/
├── FINDINGS.md                      this file
├── scripts/
│   ├── probe_lib.py                 shared helpers (BLAKE3/openssl, bincode/CBOR, harness driver, builders)
│   ├── probe_thread.py              FDA-C-01, C-03, C-07, N-01, N-03 (real calliope_thread.wasm)
│   ├── probe_board.py               FDA-C-02, C-03, C-04, C-06, N-02, N-04 (real calliope_board.wasm)
│   ├── node_probes.py               private-node confirmation (ws 7535/7536)
│   ├── start_private_nodes.sh       starts 2 local-only nodes (never 7509)
│   ├── run_all.sh                   runs all of the above
│   └── b3cli/ + b3cli-bin + b3.sh   offline-built Rust blake3 CLI
├── evidence/
│   ├── HASHES.txt                   SHA-256 + BLAKE3 provenance of key artifacts
│   ├── wasm/calliope_thread.dis     wasm-objdump disassembly used for func/verify-site checks
│   ├── thread/                      results.json + per-case .update.cbor/.bincode/.output.state.cbor/.summary.cbor/.json
│   ├── board/                       results.json + per-case .update.cbor/.bincode/.state.cbor/.summary.cbor/.json
│   └── node/                        results.json, logs/NN_*.log (exact fdev cmd+response), *.state.cbor
└── private/                         ephemeral node data dirs + work files (not needed to read the evidence)
```

Key evidence files by finding:

| Finding | Inputs / outputs |
|---|---|
| FDA-C-01 | `evidence/thread/fda_c01_flood_300posts.{update.cbor,output.state.cbor,summary.cbor}`, `fda_c01_over_ceiling_wipe_300at2pow32.*`, `fda_c01_over_ceiling_299at5000.*`, `fda_c01_trim_removals_horizon.*`; node: `evidence/node/th_after_eviction_flood.state.cbor`, `th_after_over_ceiling_wipe.state.cbor`, `eviction_over_ceiling_result.json`, logs 49–52 |
| FDA-C-02 | `evidence/board/fda_c02_flood_150_threads.{update.cbor,state.cbor,summary.cbor}`, `fda_c02_legit_after_flood_*`, `fda_c02_trim_*`; node: `evidence/node/board_after_flood.state.cbor`, logs 19–26 |
| FDA-C-03 | `evidence/board/fda_c03_fake_board_state.{cbor,validate.bin}`, `fda_c03_control_*`; `evidence/thread/fda_c03_fake_tombstones_fresh.*`; node: `evidence/node/n2_board_fake_installed.state.cbor`, `n2_board_real_over_fake.state.cbor`, `th_fake_tombstone_installed.state.cbor`, logs 13–14 and 33–36 |
| FDA-C-04 | `evidence/board/fda_c04_order_AB_final.state.cbor`, `fda_c04_order_BA_final.state.cbor`, `fda_c04_summary_AB/BA.cbor`, `fda_c04_delta_*.cbor`, `fda_c04_fullstate_merge_*`; node: `eq_node1_final.state.cbor`, `eq_node2_final.state.cbor`, `eq_node{1,2}_summary.cbor`, logs 37–48 |
| FDA-C-06 | `evidence/board/fda_c06_metadata_hijack.{update.cbor,state.cbor,json}`, `fda_c06_restore_attempt_same_bump.*`, `fda_c06_bump_above_ceiling_attempt.*`, `fda_c06_replies_max_equal_bump.*`; node: `evidence/node/board_after_hijack.state.cbor`, logs 19–22 |
| FDA-C-07 | `evidence/thread/fda_c07_*`, `fda_c07_*` results; node: `evidence/node/th_seq2pow32_installed.state.cbor`, `th_after_append_2pow32_plus1.state.cbor`, logs 15–18 |
| N-01 | `evidence/thread/n01_*` (all cases + `n01_results.json`); node: `th_after_state_p3.state.cbor`, `th_after_state_badrem.state.cbor`, `th_after_delta_goodrem.state.cbor`, logs 01–12 |
| N-02 | `evidence/board/n02_replay_step{0,1,2}_*`, `n02_pin_merge_matrix` in `evidence/board/results.json`, `n02_older_true_pin_vs_newer_false`, `n02_control_zero_sig_pin` |
| N-03 | `evidence/thread/n03_state_seq_2pow32_on_real_rejected.*` |
| Board State/Delta mapping (N-04) | `evidence/board/n04_state_v0_add_thread.*`, `n04_removal_via_state.*`, `n04_removal_via_delta.*`; node: `board_probe_*`, logs 27–32 |

---

## 9. Limitations / not proven

* **Live network not touched.** The live node on 7509 and the public network were not used.
  On-node confirmation used two isolated `freenet local` nodes (local-only mode, no peers).
  Whether a real network propagates the flood/wipe to enough peers to be permanent depends
  on query/anti-entropy behaviour; the WASM merge is deterministic and every peer applying
  the delta truncates identically, so network-wide convergence to the attacker state is
  expected but not measured here.
* **Applied-payload dedup:** freenet-core remembers payloads merged into the current state
  for up to 15 minutes (`ring/applied_payloads.rs`) and may skip re-receiving the *exact*
  same bytes. This affects repeated identical payloads, not a first-time attack, and an
  attacker can trivially vary fields (nonce/body/at_ms/bump) to make a new payload.
* **`OldestRetained` horizon** in summaries was not triggered/observed (still unknown); the
  retention-horizon trims we observed are in update_state's cap trimming, not in the summary
  horizon field.
* **Targeted real-thread deployment** was proven with real state/params on private nodes and
  with derived params for real general-board threads; we did not send any update to the
  production instances. The proof that params are derivable is static/verified for the
  general board's threads; for arbitrary third-party boards with a different owner key the
  owner pubkey is still public in the contract params/board key.
* **Node tests used the current `freenet` 1.0.0 build**; live network may have other nodes
  at different versions, but the contract WASM is identical (code hash verified).
