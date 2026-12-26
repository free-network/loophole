// Shared helpers for the Radica audit repros.
// - Ed25519 signing with Node's native crypto (same RFC8032 signatures the Radica client makes)
// - BLAKE3 from radica/ui/node_modules (same hash the contracts and client use)
// - Message builders copied from contract/src/lib.rs, log-contract/src/lib.rs and ui/src/crypto.ts
// - A direct real-WASM validate_state runner (stubs the two host imports; validate_state reads no clock)
// - fdev wrappers pinned to the private local node on 7531 (NEVER 7509)
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { blake3 } from "/home/maciej/radica/ui/node_modules/@noble/hashes/blake3.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.resolve(HERE, "..");
export const RADICA = "/home/maciej/radica";
export const WASM = {
  feed: `${RADICA}/ui/src/wasm/contract.wasm`,
  log: `${RADICA}/ui/src/wasm/log.wasm`,
  media: `${RADICA}/ui/src/wasm/media.wasm`,
};
export const APP = "/v1/contract/web/Ex88TLL48HQPA6CuYQuhc2zKFjcEdUeHbreNBrfVL2Sw/";
export const ATTESTER_PK = "f1701795fa6b4a2e367ce09980a82c8f896a7a00a413f863502838789acb0830";
export const MAINTAINER_PK = "464b576da4cc5bcf31febd41a863ac251d04024c19f1786b24ca6620a0cce53b";
export const HANDLE_ISSUERS = [MAINTAINER_PK, ATTESTER_PK];
export const MAX_SKEW_MS = 10 * 60 * 1000;
export const POW_BITS = 12;
export const MAX_LOG_ENTRIES = 10_000;

export const hex = (b) => Buffer.from(b).toString("hex");
export const unhex = (s) => Buffer.from(s, "hex");
export const blake3hex = (data) => hex(blake3(typeof data === "string" ? Buffer.from(data, "utf8") : data));
export const sha256hex = (data) => crypto.createHash("sha256").update(data).digest("hex");
export const child = (msg, nonce) => `${msg}${nonce}`; // placeholder, unused

// ---------------------------------------------------------------------------
// Ed25519 (node:crypto). seed = 32 raw bytes; same key/signature encoding as @noble/ed25519.
// ---------------------------------------------------------------------------
const PKCS8 = Buffer.from("302e020100300506032b657004220420", "hex");
export function keypair(seed = crypto.randomBytes(32)) {
  const seedHex = hex(seed);
  const priv = crypto.createPrivateKey({ key: Buffer.concat([PKCS8, seed]), format: "der", type: "pkcs8" });
  const pub = crypto.createPublicKey(priv).export({ format: "der", type: "spki" }).subarray(-32);
  const pkHex = hex(pub);
  return {
    seedHex,
    pkHex,
    pub,
    sign(msg) {
      return crypto.sign(null, Buffer.from(msg, "utf8"), priv).toString("hex");
    },
  };
}
export function verifyEd(pkHex, msg, sigHex) {
  try {
    const pub = crypto.createPublicKey({
      key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), unhex(pkHex)]),
      format: "der",
      type: "spki",
    });
    return crypto.verify(null, Buffer.from(msg, "utf8"), pub, unhex(sigHex));
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// BLAKE3 leading-zero-bit PoW (matches pow_bits in both contracts)
// ---------------------------------------------------------------------------
export function powBits(msg) {
  let n = 0;
  for (const b of blake3(Buffer.from(msg, "utf8"))) {
    n += Math.clz32(b) - 24;
    if (b !== 0) break;
  }
  return n;
}
/** Find the first nonce >= from with POW_BITS leading zero bits. */
export function grind(msgOf, from = 0, bits = POW_BITS) {
  let n = from;
  while (powBits(msgOf(n)) < bits) n++;
  return n;
}

// ---------------------------------------------------------------------------
// Length-prefixed and legacy message builders. Each mirrors the Rust / TS source named above it.
// ---------------------------------------------------------------------------
export const lp = (tag, fields) => `${tag}|` + fields.map((f) => `${Buffer.byteLength(String(f), "utf8")}:${f}`).join("");

// log-contract/src/lib.rs entry_msg / entry_msg2
export function logParams(logName, app = APP) {
  return `radica/${logName}|${app}`;
}
export function logParamsHex(logName, app = APP) {
  return hex(Buffer.from(logParams(logName, app), "utf8"));
}
export function logEntryMessage(logName, app, author, id, ts, body) {
  return `radica/log/v1:${logParamsHex(logName, app)}:${author}:${id}:${ts}:${body}`;
}
export function logEntryMessage2(logName, app, author, id, ts, bodyHashHex, nonce) {
  return lp("radica/log/v2", [logParamsHex(logName, app), author, id, ts, bodyHashHex, nonce]);
}
export function logMsg2Of(logName, app, author, id, ts, body) {
  const bodyHash = blake3hex(body);
  return (nonce) => logEntryMessage2(logName, app, author, id, ts, bodyHash, nonce);
}

// contract/src/lib.rs legacy messages
export const profileMsgV3 = (owner, name, bio, avatar, encPub, updatedAt) =>
  `radica/profile/v3:${owner}:${name}:${bio}:${avatar}:${encPub}:${updatedAt}`;
export const profileMsgV2NoEnc = (owner, name, bio, avatar, updatedAt) =>
  `radica/profile/v2:${owner}:${name}:${bio}:${avatar}:${updatedAt}`; // historical pre-42c394af format
export const profileMsg4 = (owner, p) =>
  lp("radica/profile/v4", [owner, p.display_name ?? "", p.bio ?? "", p.avatar_url ?? "", p.enc_pub ?? "", p.updated_at ?? 0]);
export const commentMsgLegacy = (c) => `radica/comment/v2:${c.id}:${c.post_id}:${c.author}:${c.text}:${c.timestamp}`;
export const commentMsg3 = (owner, c) =>
  lp("radica/comment/v3", [owner, c.post_id, c.id, c.author, c.text, c.timestamp, c.nonce ?? 0]);
export const likeMsgLegacy = (owner, postId, liker, l) =>
  `radica/like/v2:${owner}:${postId}:${liker}:${l.liked}:${l.ts}`;
export const likeMsg3 = (owner, postId, liker, l) =>
  lp("radica/like/v3", [owner, postId, liker, l.liked, l.ts, l.nonce ?? 0]);
export const postMsgLegacy = (p) =>
  `radica/post/v2:${p.id}:${p.author}:${p.category}:${p.caption}:${p.media_uri ?? ""}:${p.community_id ?? ""}:${p.location ?? ""}:${p.event_date ?? ""}:${!!p.is_nsfw}:${p.timestamp}`;
export const postMsg3 = (p) =>
  lp("radica/post/v3", [p.id, p.author, p.category, p.caption, p.media_uri ?? "", p.community_id ?? "", p.location ?? "", p.event_date ?? "", !!p.is_nsfw, p.timestamp]);
export const followingMsgLegacy = (owner, ts, list) => `radica/following/v2:${owner}:${ts}:${[...list].sort().join(",")}`;
export const followingMsg3 = (owner, ts, list) => lp("radica/following/v3", [owner, ts, ...[...list].sort()]);
export const deleteMsgLegacy = (owner, postId) => `radica/delete/v2:${owner}:${postId}`;
export const deleteMsg3 = (owner, postId) => lp("radica/delete/v3", [owner, postId]);

// ---------------------------------------------------------------------------
// Direct real-WASM validate_state runner (freenet-stdlib 0.8 ABI).
// validate_state reads no clock, so a no-op time import is exact for it.
// Returns { valid: true|false, raw: hex payload } or { error }.
// ---------------------------------------------------------------------------
let wasmCache = new Map();
function loadWasm(wasmPath) {
  let m = wasmCache.get(wasmPath);
  if (!m) {
    m = new WebAssembly.Module(fs.readFileSync(wasmPath));
    wasmCache.set(wasmPath, m);
  }
  return m;
}
export function validateState(wasmPath, paramsBytes, stateBytes) {
  const mod = loadWasm(wasmPath);
  const inst = new WebAssembly.Instance(mod, {
    freenet_contract_io: { __frnt__fill_buffer: () => 0 },
    freenet_time: { __frnt__time__utc_now: () => {} },
  });
  const ex = inst.exports;
  const dv = () => new DataView(ex.memory.buffer);
  const u8 = () => new Uint8Array(ex.memory.buffer);
  function allocBuf(bytes) {
    const b = Number(ex.__frnt__initiate_buffer(bytes.length + 64));
    const d = dv();
    const start = Number(d.getBigInt64(b, true));
    const cap = d.getUint32(b + 8, true);
    if (bytes.length + 4 > cap) throw new Error("cap too small");
    d.setUint32(start, bytes.length, true);
    u8().set(bytes, start + 4);
    const lr = Number(d.getBigInt64(b + 16, true));
    const lw = Number(d.getBigInt64(b + 24, true));
    d.setUint32(lr, 0, true);
    d.setUint32(lw, 4 + bytes.length, true);
    return b;
  }
  const p = allocBuf(Buffer.from(paramsBytes));
  const s = allocBuf(Buffer.from(stateBytes));
  const related = allocBuf(Buffer.alloc(8)); // bincode empty Redis/RelatedContracts map
  const r = Number(ex.validate_state(BigInt(p), BigInt(s), BigInt(related)));
  const d = dv();
  const ptr = Number(d.getBigInt64(r, true));
  const kind = d.getUint32(r + 8, true);
  const size = d.getUint32(r + 12, true);
  const bytes = Buffer.from(u8().slice(ptr, ptr + size));
  const raw = bytes.toString("hex");
  // Result<ValidateResult, ContractError> bincode: 0 = Ok, 1 = Err; ValidateResult 0 = Valid, 1 = Invalid
  if (bytes.length >= 8 && bytes.readUInt32LE(0) === 0) {
    return { valid: bytes.readUInt32LE(4) === 0, raw };
  }
  return { valid: false, error: bytes.slice(8).toString("utf8"), raw };
}

// ---------------------------------------------------------------------------
// Base58 (Bitcoin alphabet) for contract instance ids, and contract key derivation.
// key = (code_hash = blake3(wasm), params); instance_id = blake3(code_hash || params).
// ---------------------------------------------------------------------------
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
export function b58encode(bytes) {
  let n = 0n;
  for (const b of bytes) n = n * 256n + BigInt(b);
  let out = "";
  while (n > 0n) {
    out = B58[Number(n % 58n)] + out;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    out = "1" + out;
  }
  return out;
}
export function codeHash(wasmPath) {
  return blake3hex(fs.readFileSync(wasmPath));
}
export function instanceId(wasmPath, paramsBytes) {
  const ch = Buffer.from(codeHash(wasmPath), "hex");
  return b58encode(Buffer.from(blake3(Buffer.concat([ch, Buffer.from(paramsBytes)]))));
}

// ---------------------------------------------------------------------------
// Private node helpers. Pinned to port 7531; every call asserts it is not 7509.
// ---------------------------------------------------------------------------
export const NODE_PORT = "7531";
export const NODE = `http://127.0.0.1:${NODE_PORT}`;
function fdev(args, opts = {}) {
  if (args.includes("7509")) throw new Error("refusing to target the live node on 7509");
  const res = spawnSync("fdev", ["--port", NODE_PORT, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: opts.timeout ?? 120_000,
    env: { ...process.env, WS_API_PORT: NODE_PORT, FREENET_WS_API_PORT: NODE_PORT },
  });
  return { status: res.status, stdout: res.stdout ?? "", stderr: res.stderr ?? "", error: res.error?.message };
}
let tmpN = 0;
export function tmpFile(ext = "bin", bytes) {
  const dir = path.join(ROOT, "work", "tmp");
  fs.mkdirSync(dir, { recursive: true });
  const p = path.join(dir, `t${process.pid}_${tmpN++}.${ext}`);
  fs.writeFileSync(p, Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes));
  return p;
}
export function nodePut(wasmPath, paramsBytes, stateBytes, paramsName) {
  const pp = tmpFile("params", paramsBytes);
  const sp = tmpFile("state", stateBytes);
  const r = fdev(["execute", "put", "--code", wasmPath, "--parameters", pp, "contract", "--state", sp], { timeout: 180_000 });
  const key = instanceId(wasmPath, paramsBytes);
  const m = /Publishing contract ([1-9A-HJ-NP-Za-km-z]+)/.exec(r.stdout);
  return { key, printedKey: m?.[1], ...r, paramsPath: pp, statePath: sp, paramsName };
}
export function nodeGet(key) {
  const out = tmpFile("out", Buffer.alloc(0));
  const r = fdev(["execute", "get", key, "-o", out], { timeout: 120_000 });
  const exists = r.status === 0 && fs.existsSync(out);
  return { ...r, exists, bytes: exists ? fs.readFileSync(out) : null, outPath: out };
}
export function nodeUpdate(key, deltaBytes, asState = false) {
  const dp = tmpFile("json", deltaBytes);
  const args = ["execute", "update", key, dp];
  if (asState) args.push("--as-state");
  const r = fdev(args, { timeout: 180_000 });
  return { ...r, deltaPath: dp };
}
export function fdevRaw(args, opts) {
  return fdev(args, opts);
}

// ---------------------------------------------------------------------------
// Log entry builders (v2, matching ui/src/logStore.ts + log-contract check).
// ---------------------------------------------------------------------------
/** Same fixed state-slot id the client uses: `${type}:${sha256(type|subject)[0..12]}`. */
export function stateSlot(type, subject = "") {
  return `${type}:${sha256hex(`${type}|${String(subject ?? "")}`).slice(0, 24)}`;
}
/** Sign one v2 log entry. `pow:false` is only for a log whose owner is the author. */
export function makeLogEntryV2(kp, logName, bodyObj, ts, opts = {}) {
  const author = kp.pkHex;
  const id = opts.id ?? stateSlot(bodyObj.type ?? opts.type ?? "x", opts.subject ?? "");
  const body = JSON.stringify(bodyObj);
  const msgOf = logMsg2Of(logName, APP, author, id, ts, body);
  let nonce = 0;
  if (opts.pow !== false) nonce = grind(msgOf, 0, POW_BITS);
  const sig = kp.sign(msgOf(nonce));
  return { author, id, ts, body, sig, v: 2, nonce };
}
/** Legacy (v1) log entry: NO proof of work is required for anyone (log-contract check, v == None). */
export function makeLogEntryLegacy(kp, logName, bodyObj, ts, opts = {}) {
  const author = kp.pkHex;
  const id = opts.id ?? `f${opts.n ?? 0}`;
  const body = JSON.stringify(bodyObj);
  const sig = kp.sign(logEntryMessage(logName, APP, author, id, ts, body));
  return { author, id, ts, body, sig };
}
/** Wrap entries as a LogState JSON (BTreeMap "<author>:<id>" -> entry). */
export function logState(entries) {
  const map = {};
  for (const e of entries) map[`${e.author}:${e.id}`] = e;
  return { entries: map };
}
export function logStateBytes(entries) {
  return Buffer.from(JSON.stringify(logState(entries)));
}

export function saveArtifact(name, value) {
  const dir = path.join(ROOT, "evidence");
  fs.mkdirSync(dir, { recursive: true });
  const p = path.join(dir, name);
  fs.writeFileSync(p, typeof value === "string" ? value : JSON.stringify(value, null, 2) + "\n");
  return p;
}
export function nowMs() {
  return Date.now();
}
