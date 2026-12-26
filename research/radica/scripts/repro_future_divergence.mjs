// Repro: clock-free validate_state accepts others' future-dated feed records on first PUT, while
// update_state drops them -> replica divergence; and future-dated v3 comments fill the per-post
// cap and permanently outrank/drop real comments (eviction lock).
//
// Background: TASK-062 made validate_state clock-free on purpose (a state's validity must not
// depend on a node's clock). First PUT runs only validate_state; an update runs update_state,
// whose merge_at(now) drops others' entries dated > now + MAX_SKEW_MS (10 min).
//
// Evidence produced with REAL ui/src/wasm/contract.wasm + private node:
//  A. validate_state accepts a feed with a future-dated comment (legacy and v3).
//  B. first PUT of that state to a fresh feed contract stores the future comment.
//  C. update of a fresh feed contract with the same future comment drops it.
//  D. eviction: 500 future-dated v3 comments + 1 real v3 comment is rejected by validate_state
//     (canonical merge evicts the real one); first PUT of the canonical 500-future state is valid,
//     and a later update adding a real comment silently drops it (state unchanged).
import {
  keypair,
  WASM,
  validateState,
  saveArtifact,
  nodePut,
  nodeUpdate,
  nodeGet,
  instanceId,
  APP,
} from "./lib.mjs";
import {
  feedParams,
  feedState,
  makePostV3,
  makeCommentLegacy,
  makeCommentV3,
  addComment,
} from "./feed_helpers.mjs";
import crypto from "node:crypto";

const sha = (b) => crypto.createHash("sha256").update(b).digest("hex");
const now = Date.now();
const FUTURE = now + 1_000_000_000_000; // ~31 years ahead
const PAST = now - 100_000;
const evidence = { title: "Feed clock-free first PUT accepts future-dated records; update drops them; future comments lock the per-post cap", wasm: WASM.feed, now, future_ts: FUTURE, past_ts: PAST };

const owner1 = keypair(Buffer.alloc(32, 0x71));
const owner2 = keypair(Buffer.alloc(32, 0x72));
const owner3 = keypair(Buffer.alloc(32, 0x73));
const attacker = keypair(Buffer.alloc(32, 0x74));
const realCommenter = keypair(Buffer.alloc(32, 0x75));
const P = "p1";
const val = (ownerHex, state) => validateState(WASM.feed, feedParams(ownerHex), Buffer.from(JSON.stringify(state)));

// ---- A/B/C. future-dated legacy comment ------------------------------------------------
const post1 = makePostV3(owner1, { id: P, timestamp: PAST, caption: "owner1 post" });
const futureLegacy = makeCommentLegacy(attacker, { id: "fut1", post_id: P, text: "future-dated legacy comment", timestamp: FUTURE });
const state1 = addComment(feedState(owner1.pkHex, { posts: { [P]: post1 } }), P, futureLegacy);

const post2 = makePostV3(owner2, { id: P, timestamp: PAST, caption: "owner2 post" });
const base2 = feedState(owner2.pkHex, { posts: { [P]: structuredClone(post2) } });
base2.posts[P].comments = {};

evidence.A_direct_validate_future_legacy = val(owner1.pkHex, state1);
evidence.A2_direct_validate_future_v3 = (() => {
  const post = makePostV3(owner1, { id: P, timestamp: PAST, caption: "owner1 post" });
  const futureV3 = makeCommentV3(attacker, owner1.pkHex, { id: "futv3", post_id: P, text: "future v3", timestamp: FUTURE });
  const s = addComment(feedState(owner1.pkHex, { posts: { [P]: post } }), P, futureV3);
  return val(owner1.pkHex, s);
})();
evidence.A3_note = "The clock-free upper bound is u64::MAX/2 ~= 9.2e18 ms (unreachable by Date.now), so every realistic future timestamp is accepted by validate_state; only update_state\'s 10-minute skew gate drops others\' future records.";

const put1 = nodePut(WASM.feed, feedParams(owner1.pkHex), Buffer.from(JSON.stringify(state1)));
const get1 = nodeGet(instanceId(WASM.feed, feedParams(owner1.pkHex)));
const s1 = get1.exists ? JSON.parse(get1.bytes.toString("utf8")) : null;
evidence.B_first_put_future = {
  key: put1.key,
  put_status: put1.status,
  put_stdout_tail: put1.stdout.trim().split("\n").slice(-2).join("\n"),
  stored_has_future_comment: !!s1?.posts?.[P]?.comments?.[`${attacker.pkHex}:fut1`],
  stored_comment_timestamp: s1?.posts?.[P]?.comments?.[`${attacker.pkHex}:fut1`]?.timestamp ?? null,
  state_sha256: get1.bytes ? sha(get1.bytes) : null,
};

const put2 = nodePut(WASM.feed, feedParams(owner2.pkHex), Buffer.from(JSON.stringify(base2)));
const key2 = instanceId(WASM.feed, feedParams(owner2.pkHex));
const get2a = nodeGet(key2);
const delta2 = feedState(owner2.pkHex, { posts: { [P]: { ...structuredClone(post2), comments: { [`${attacker.pkHex}:fut1`]: futureLegacy } } } });
const upd2 = nodeUpdate(key2, Buffer.from(JSON.stringify(delta2)));
const get2b = nodeGet(key2);
const s2b = get2b.exists ? JSON.parse(get2b.bytes.toString("utf8")) : null;
evidence.C_update_future_dropped = {
  key: key2,
  before_bytes: get2a.bytes?.length ?? null,
  update_status: upd2.status,
  update_stdout_tail: upd2.stdout.trim().split("\n").slice(-2).join("\n"),
  stored_has_future_comment: !!s2b?.posts?.[P]?.comments?.[`${attacker.pkHex}:fut1`],
  state_sha256: get2b.bytes ? sha(get2b.bytes) : null,
  divergence:
    "same future-dated comment is present on owner1's feed (first PUT) but absent on owner2's feed (update). " +
    "Nodes that first-put the attacker state keep it; nodes that already hold the feed never accept it.",
};

// ---- D. eviction lock: 500 future-dated v3 comments fill MAX_COMMENTS_PER_POST ---------------
const MAX_PER_POST = 500;
const post3 = makePostV3(owner3, { id: P, timestamp: PAST, caption: "owner3 post" });
const realComment = makeCommentV3(realCommenter, owner3.pkHex, { id: "real", post_id: P, text: "real comment", timestamp: PAST });
const futureComments = [];
for (let i = 0; i < MAX_PER_POST; i++) {
  futureComments.push(
    makeCommentV3(attacker, owner3.pkHex, { id: `f${String(i).padStart(4, "0")}`, post_id: P, text: `future spam ${i}`, timestamp: FUTURE + i }),
  );
}
const stateFutureOnly = feedState(owner3.pkHex, { posts: { [P]: makePostV3(owner3, { id: P, timestamp: PAST, caption: "owner3 post" }) } });
for (const c of futureComments) addComment(stateFutureOnly, P, c);
const stateFuturePlusReal = structuredClone(stateFutureOnly);
addComment(stateFuturePlusReal, P, realComment);

evidence.D_direct = {
  validate_500_future_comments: val(owner3.pkHex, stateFutureOnly),
  validate_500_future_plus_1_real: val(owner3.pkHex, stateFuturePlusReal),
  note: "validate_500_future_plus_1_real is Invalid because the canonical merge evicts the lowest-ranked (oldest) comment, i.e. the real one.",
};

const key3 = instanceId(WASM.feed, feedParams(owner3.pkHex));
const put3 = nodePut(WASM.feed, feedParams(owner3.pkHex), Buffer.from(JSON.stringify(stateFutureOnly)));
const get3a = nodeGet(key3);
const delta3 = feedState(owner3.pkHex, { posts: { [P]: { ...structuredClone(post3), comments: { [`${realCommenter.pkHex}:real`]: realComment } } } });
const upd3 = nodeUpdate(key3, Buffer.from(JSON.stringify(delta3)));
const get3b = nodeGet(key3);
const s3b = get3b.exists ? JSON.parse(get3b.bytes.toString("utf8")) : null;
const storedComments3 = Object.keys(s3b?.posts?.[P]?.comments ?? {});
evidence.D_node = {
  key: key3,
  put_status: put3.status,
  put_stdout_tail: put3.stdout.trim().split("\n").slice(-2).join("\n"),
  stored_comment_count_after_put: Object.keys(get3a.exists ? JSON.parse(get3a.bytes.toString("utf8")).posts?.[P]?.comments ?? {} : {}).length,
  update_real_comment_status: upd3.status,
  update_stdout_tail: upd3.stdout.trim().split("\n").slice(-3).join("\n"),
  stored_comment_count_after_update: storedComments3.length,
  stored_has_real_comment: storedComments3.includes(`${realCommenter.pkHex}:real`),
  state_sha256_after: get3b.bytes ? sha(get3b.bytes) : null,
  note: "update_state returned success, but merge evicted the real comment; the state is unchanged and the comment never sticks.",
};

evidence.summary = {
  validate_accepts_future: evidence.A_direct_validate_future_legacy.valid === true,
  first_put_stores_future: evidence.B_first_put_future.stored_has_future_comment === true,
  update_drops_future: evidence.C_update_future_dropped.stored_has_future_comment === false,
  eviction_lock_first_put_accepts: evidence.D_direct.validate_500_future_comments.valid === true,
  eviction_lock_blocks_real_comment: evidence.D_node.stored_has_real_comment === false,
  TASK_062_known: true,
};
const out = saveArtifact("future-divergence.json", evidence);
console.log("saved", out);
console.log(JSON.stringify({
  A_future_legacy_valid: evidence.A_direct_validate_future_legacy.valid,
  A_future_v3_valid: evidence.A2_direct_validate_future_v3.valid,
  B_first_put_stored_future: evidence.B_first_put_future.stored_has_future_comment,
  C_update_dropped_future: !evidence.C_update_future_dropped.stored_has_future_comment,
  D_500_future_valid: evidence.D_direct.validate_500_future_comments.valid,
  D_501_with_real_valid: evidence.D_direct.validate_500_future_plus_1_real.valid,
  D_node_real_comment_sticks: evidence.D_node.stored_has_real_comment,
  D_node_comment_count: evidence.D_node.stored_comment_count_after_update,
  summary: evidence.summary,
}, null, 2));
