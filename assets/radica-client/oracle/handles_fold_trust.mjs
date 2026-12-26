// FDA-R-08 oracle: foldHandles() trusts a handle_attest entry's author field and claim_sig
// without verifying the entry's signature or PoW (shared/handles.js @ Radica 1f02a0d1).
//
// The Rust engine builds:
//   - a victim handle_claim at ts T
//   - an attacker handle_claim at ts T+1 (later, so the victim wins the Tier-2 chronology)
//   - a forged handle_attest "from" the production attester pubkey with an all-zero signature
//     and nonce 0 (the attester secret is not available; callers are expected to verify first)
// This script folds the real vendored handles.js and independently checks the forged entry's
// Ed25519 signature and 12-bit PoW. Result: with the unverifiable attestation, the fold gives
// the attacker the handle; without it, the victim keeps the handle.
//
// Input (env LOOPHOLE_ORACLE_INPUT):
//   { entries: [claim, claim, forgedAttest], forged_entry_key: "<author>:<id>",
//     issuers: [hex...], handle, attacker, victim, params_hex }
// Output: one JSON object on stdout.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { foldHandles } from "../shared/handles.js";
import { blake3 } from "../ui/node_modules/@noble/hashes/blake3.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLIENT_ROOT = path.resolve(HERE, "..");
const input = JSON.parse(process.env.LOOPHOLE_ORACLE_INPUT || "{}");
const entries = Array.isArray(input.entries) ? input.entries : [];
const issuers = Array.isArray(input.issuers) ? input.issuers : [];
const forgedKey = String(input.forged_entry_key || "");
const handle = String(input.handle || "");
const attacker = String(input.attacker || "");
const victim = String(input.victim || "");
const paramsHex = String(input.params_hex || "");

const hex = (b) => Buffer.from(b).toString("hex");
const sha256hex = (data) => crypto.createHash("sha256").update(data).digest("hex");
const blake3hex = (data) => hex(blake3(Buffer.from(data, "utf8")));
const lp = (tag, fields) => `${tag}|` + fields.map((f) => `${Buffer.byteLength(String(f), "utf8")}:${f}`).join("");
const mapObj = (m) => Object.fromEntries([...m.entries()].sort());

const entryMsg2 = (e) =>
  lp("radica/log/v2", [paramsHex, e.author, e.id, e.ts, blake3hex(e.body), e.nonce ?? 0]);

function powBits(msg) {
  let n = 0;
  for (const b of blake3(Buffer.from(msg, "utf8"))) {
    n += Math.clz32(b) - 24;
    if (b !== 0) break;
  }
  return n;
}

function verifyEd(pkHex, msg, sigHex) {
  try {
    const pub = crypto.createPublicKey({
      key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(pkHex, "hex")]),
      format: "der",
      type: "spki",
    });
    return crypto.verify(null, Buffer.from(msg, "utf8"), pub, Buffer.from(sigHex, "hex"));
  } catch {
    return false;
  }
}

const forged = entries.find((e) => `${e.author}:${e.id}` === forgedKey);
const claims = entries.filter((e) => e !== forged);
const checkEntry = (e) => ({
  key: `${e.author}:${e.id}`,
  signature_valid: verifyEd(e.author, entryMsg2(e), e.sig || ""),
  pow_bits: powBits(entryMsg2(e)),
  pow_ok: powBits(entryMsg2(e)) >= 12,
});

const foldWith = foldHandles(entries, issuers);
const foldWithout = foldHandles(
  entries.filter((e) => `${e.author}:${e.id}` !== forgedKey),
  issuers,
);

const forgedCheck = forged ? checkEntry(forged) : { signature_valid: null, pow_bits: null, pow_ok: null };
const claimChecks = claims.map(checkEntry);

const modules = {};
for (const rel of ["shared/handles.js", "shared/protocol.js"]) {
  const p = path.join(CLIENT_ROOT, rel);
  if (fs.existsSync(p)) modules[rel] = sha256hex(fs.readFileSync(p));
}

const verdict = {
  attacker_owns_handle_with_forged_attestation: foldWith.byHandle.get(handle) === attacker,
  victim_owns_handle_without_forged_attestation: foldWithout.byHandle.get(handle) === victim,
  forged_signature_valid: forgedCheck.signature_valid === true,
  forged_pow_ok: forgedCheck.pow_ok === true,
  claim_signatures_valid: claimChecks.every((c) => c.signature_valid === true && c.pow_ok === true),
  all_pass: false,
};
verdict.all_pass =
  verdict.attacker_owns_handle_with_forged_attestation &&
  verdict.victim_owns_handle_without_forged_attestation &&
  verdict.forged_signature_valid === false &&
  verdict.forged_pow_ok === false &&
  verdict.claim_signatures_valid === true;

const out = {
  oracle: "handles_fold_trust",
  source: {
    repo: "https://github.com/scobru/radica",
    commit: "1f02a0d1",
    license: "MIT",
    client_root: "assets/radica-client",
  },
  modules,
  handle,
  victim,
  attacker,
  issuers,
  forged_entry_key: forgedKey,
  entries,
  fold_with_forged_attestation: {
    byHandle: mapObj(foldWith.byHandle),
    byPubkey: mapObj(foldWith.byPubkey),
    attested: [...foldWith.attested].sort(),
  },
  fold_without_forged_attestation: {
    byHandle: mapObj(foldWithout.byHandle),
    byPubkey: mapObj(foldWithout.byPubkey),
    attested: [...foldWithout.attested].sort(),
  },
  entry_checks: { forged: forgedCheck, claims: claimChecks },
  verdict,
};
console.log(JSON.stringify(out));
