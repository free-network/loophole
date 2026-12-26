// Builders for the radica feed contract (contract/src/lib.rs) state JSON and record signatures.
// Shapes follow FeedState/Post/Comment/Like/ProfileInfo/Deletion serde defaults exactly, so
// validate_state (which compares against a canonical merge) accepts them.
import {
  APP,
  POW_BITS,
  blake3hex,
  grind,
  lp,
  postMsg3,
  postMsgLegacy,
  commentMsgLegacy,
  commentMsg3,
  likeMsgLegacy,
  likeMsg3,
  profileMsg4,
  profileMsgV3,
  deleteMsg3,
  followingMsg3,
  hex,
} from "./lib.mjs";

export function feedParams(ownerPkHex, app = APP) {
  const pk = Buffer.from(ownerPkHex, "hex");
  if (pk.length !== 32) throw new Error("owner pubkey must be 32 bytes");
  return Buffer.concat([pk, Buffer.from(app, "utf8")]);
}
export function feedParamsHex(ownerPkHex, app = APP) {
  return hex(feedParams(ownerPkHex, app));
}

/** Minimal yet canonical feed state: only the fields we set. */
export function feedState(ownerHex, extra = {}) {
  return { owner: ownerHex, posts: {}, following: [], ...extra };
}

export function makePostV3(ownerKp, p) {
  const post = {
    id: p.id,
    author: ownerKp.pkHex,
    category: p.category ?? "thought",
    caption: p.caption ?? "",
    is_nsfw: p.is_nsfw ?? false,
    timestamp: p.timestamp,
    sig: "",
    v: 3,
    likes: {},
    comments: {},
  };
  if (p.media_uri !== undefined) post.media_uri = p.media_uri;
  if (p.community_id !== undefined) post.community_id = p.community_id;
  if (p.location !== undefined) post.location = p.location;
  if (p.event_date !== undefined) post.event_date = p.event_date;
  post.sig = ownerKp.sign(postMsg3(post));
  return post;
}

/** Legacy (no `v`) comment: signed over `radica/comment/v2:<id>:<post_id>:<author>:<text>:<timestamp>` (NO owner, NO PoW). */
export function makeCommentLegacy(authorKp, c) {
  const comment = {
    id: c.id,
    post_id: c.post_id,
    author: authorKp.pkHex,
    text: c.text,
    timestamp: c.timestamp,
    sig: "",
  };
  comment.sig = authorKp.sign(commentMsgLegacy(comment));
  return comment;
}

/** v3 comment: includes feed owner, 12-bit PoW for non-owner, `v: 3`. */
export function makeCommentV3(authorKp, ownerHex, c, opts = {}) {
  const base = {
    id: c.id,
    post_id: c.post_id,
    author: authorKp.pkHex,
    text: c.text,
    timestamp: c.timestamp,
    sig: "",
    v: 3,
    nonce: 0,
  };
  const needPow = authorKp.pkHex !== ownerHex && opts.pow !== false;
  if (needPow) base.nonce = grind((n) => commentMsg3(ownerHex, { ...base, nonce: n }), 0, POW_BITS);
  base.sig = authorKp.sign(commentMsg3(ownerHex, base));
  return base;
}

export function makeLikeV3(likerKp, ownerHex, postId, liked, ts) {
  const base = { liked, ts, sig: "", v: 3, nonce: 0 };
  if (likerKp.pkHex !== ownerHex) base.nonce = grind((n) => likeMsg3(ownerHex, postId, likerKp.pkHex, { ...base, nonce: n }), 0, POW_BITS);
  base.sig = likerKp.sign(likeMsg3(ownerHex, postId, likerKp.pkHex, base));
  return base;
}
export function makeLikeLegacy(likerKp, ownerHex, postId, liked, ts) {
  const base = { liked, ts, sig: "" };
  base.sig = likerKp.sign(likeMsgLegacy(ownerHex, postId, likerKp.pkHex, base));
  return base;
}

/** Legacy profile (no `v`): signed with the deployed `radica/profile/v3:...:<enc_pub>:<updated_at>` message. */
export function makeProfileLegacyV3(ownerKp, p) {
  const prof = {
    display_name: p.display_name ?? "",
    bio: p.bio ?? "",
    avatar_url: p.avatar_url ?? "",
    enc_pub: p.enc_pub ?? "",
    updated_at: p.updated_at,
    sig: "",
  };
  prof.sig = ownerKp.sign(profileMsgV3(ownerKp.pkHex, prof.display_name, prof.bio, prof.avatar_url, prof.enc_pub, prof.updated_at));
  return prof;
}
/** Historical pre-42c394af profile format (no enc_pub, tag /v2). NOT accepted by the deployed wasm (see repro). */
export function makeProfileLegacyV2(ownerKp, p) {
  const prof = {
    display_name: p.display_name ?? "",
    bio: p.bio ?? "",
    avatar_url: p.avatar_url ?? "",
    updated_at: p.updated_at,
    sig: "",
  };
  prof.sig = ownerKp.sign(`radica/profile/v2:${ownerKp.pkHex}:${prof.display_name}:${prof.bio}:${prof.avatar_url}:${prof.updated_at}`);
  return prof;
}
export function makeProfileV4(ownerKp, p) {
  const prof = {
    display_name: p.display_name ?? "",
    bio: p.bio ?? "",
    avatar_url: p.avatar_url ?? "",
    enc_pub: p.enc_pub ?? "",
    updated_at: p.updated_at,
    sig: "",
    v: 3,
  };
  prof.sig = ownerKp.sign(profileMsg4(ownerKp.pkHex, prof));
  return prof;
}

export function makeFollowingV3(ownerKp, updatedAt, list) {
  return {
    following: [...list].sort(),
    following_updated_at: updatedAt,
    following_sig: ownerKp.sign(followingMsg3(ownerKp.pkHex, updatedAt, list)),
    following_v: 3,
  };
}

export function makeDeletionV3(ownerKp, postId) {
  const d = { sig: "", v: 3 };
  d.sig = ownerKp.sign(deleteMsg3(ownerKp.pkHex, postId));
  return d;
}

export function addComment(state, postId, comment) {
  const p = state.posts[postId];
  if (!p) throw new Error(`no post ${postId}`);
  p.comments ??= {};
  p.comments[`${comment.author}:${comment.id}`] = comment;
  return state;
}
