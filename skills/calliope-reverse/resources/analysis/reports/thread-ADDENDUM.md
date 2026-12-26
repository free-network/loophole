# Thread contract — lead verification addendum

The thread report (`REPORT.md`) was written from static analysis plus node
probes that could not sign as the params owner. Two open questions were resolved
afterwards by generating our own ed25519 key and using it as the thread owner
(`params = 0x01 ‖ our_pub32 ‖ nonce16 ‖ "probe"`, instance
`H8zcUvhy7Py1FZWJbQZaGeohC3riqHjShU6QoT3afWRb`).

1. **A valid removal of a present post deletes it.** Add post seq 2 (id
   `d3bb6477cdff148d06f10ef5efdb3258`), GET shows `posts=1`; send a delta with
   a valid ed25519 removal for that id, GET shows `posts=0, removals=3`. The
   tombstone stays. So the final-state "post present despite its removal" rule
   is satisfied by the merge deleting the post, not by rejecting the update.
2. **`chunked` is not part of this wasm's `Image` struct.** A delta post with
   `image.chunked=true` is accepted, then the contract's re-serialization drops
   `chunked` (`posts[1].image` has only thumb/full/width/height/bytes). The
   live `thread_general1.state` carries `chunked:true` because it was written by
   a publish path that does not round-trip through this code; the field is
   ignored by serde and lost on the next update. (Matches the report's "no
   `chunked` field" but explains the observed live state.)
3. **The verifying key is `params[1..33]`.** Our own-key signature was accepted;
   the same digest signed by a second key was dropped. This confirms the
   report's inference.
4. **Update parity:** the reconstructed crate produces byte-identical bincode
   output for validate/summarize/delta/update on real and synthetic inputs —
   see `analysis/PARITY.md`.

Reproduce the two probes with `analysis/lead-probes.md` and
`target-contract/th_*.bin` / `probe_key.pem`.
