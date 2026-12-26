// FDA-R-09 oracle: the Radica inbox `chat_delete` / `chat_burn` handler removes local messages
// for ANY entry author (ui/src/freenet.ts:1935-1942 @ Radica 1f02a0d1, vendored here).
//
// The full UI module cannot run headlessly in Node (browser/IndexedDB dependencies), so this
// oracle extracts the exact handler branch from the vendored freenet.ts at run time (only the
// TypeScript annotation `: ChatMessage[]` is stripped) and executes it against a localStorage
// stub. The bug: the branch deletes messages from `freenet_chat_<roomId>` without checking that
// the log entry author is the message sender or a room participant.
//
// Input (env LOOPHOLE_ORACLE_INPUT): {} (optional: { victim, attacker, room })
// Output: one JSON object on stdout.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLIENT_ROOT = path.resolve(HERE, "..");
const srcPath = path.join(CLIENT_ROOT, "ui", "src", "freenet.ts");
const input = JSON.parse(process.env.LOOPHOLE_ORACLE_INPUT || "{}");

const sha256hex = (data) => crypto.createHash("sha256").update(data).digest("hex");
const src = fs.readFileSync(srcPath, "utf8");
const srcLines = src.split("\n");
const sourceSha256 = sha256hex(fs.readFileSync(srcPath));

const startMark = 'if ((b.type === "chat_delete" || b.type === "chat_burn")';
const endMark = '} else if (b.type === "chat_read"';
const startIdx = src.indexOf(startMark);
const endIdx = src.indexOf(endMark, startIdx);
if (startIdx < 0 || endIdx < 0) {
  console.error("could not locate chat_delete handler in vendored freenet.ts");
  process.exit(2);
}
// The outer closing brace of the branch is the `}` that starts the next `else if` line.
const block = (src.slice(startIdx, endIdx) + "}").replace("const messages: ChatMessage[] =", "const messages =");
const startLine = src.slice(0, startIdx).split("\n").length;
// endIdx points at the closing brace on the next `else if` line; the branch content ends on the line before it.
const endLine = src.slice(0, endIdx).split("\n").length - 1;

// Ensure the extraction is exactly the known vulnerable branch shape.
if (!block.includes("freenet_chat_${b.roomId}") || !block.includes("m.id !== b.messageId")) {
  console.error("extracted block does not match the expected chat_delete handler");
  process.exit(2);
}

const handler = new Function("b", "localStorage", block);
const handlerReferencesAuthor = /\bauthor\b/.test(block);

const victim = String(input.victim || "b".repeat(64));
const attacker = String(input.attacker || "a".repeat(64));
const room = String(input.room || "dm_test_room");

function storageWith(messages) {
  const map = new Map();
  map.set(`freenet_chat_${room}`, JSON.stringify(messages));
  return {
    map,
    localStorage: {
      getItem: (k) => map.get(k) ?? null,
      setItem: (k, v) => map.set(k, String(v)),
      removeItem: (k) => map.delete(k),
    },
    read() {
      try {
        return JSON.parse(map.get(`freenet_chat_${room}`) || "[]");
      } catch {
        return [];
      }
    },
  };
}
const baseMessages = () => [
  { id: "m_victim_1", sender: victim, recipient: victim, text: "victim's local message", timestamp: 1 },
  { id: "m_other", sender: victim, recipient: victim, text: "another local message", timestamp: 2 },
];

// 1) attacker-authored chat_delete removes the victim's local message
let runDelete;
{
  const st = storageWith(baseMessages());
  const entryAuthor = attacker;
  const body = { type: "chat_delete", roomId: room, messageId: "m_victim_1" };
  handler(body, st.localStorage);
  const after = st.read();
  runDelete = {
    entry_author: entryAuthor,
    body,
    messages_before: baseMessages().map((m) => m.id),
    messages_after: after.map((m) => m.id),
    victim_message_removed: !after.some((m) => m.id === "m_victim_1"),
  };
}

// 2) attacker-authored chat_burn removes another local message
let runBurn;
{
  const st = storageWith(baseMessages());
  const entryAuthor = attacker;
  const body = { type: "chat_burn", roomId: room, messageId: "m_other" };
  handler(body, st.localStorage);
  const after = st.read();
  runBurn = {
    entry_author: entryAuthor,
    body,
    messages_before: baseMessages().map((m) => m.id),
    messages_after: after.map((m) => m.id),
    message_removed: !after.some((m) => m.id === "m_other"),
  };
}

// 3) control: a chat_read body does not hit the delete/burn branch (messages stay)
let runControl;
{
  const st = storageWith(baseMessages());
  const body = { type: "chat_read", room, upto: 5 };
  handler(body, st.localStorage);
  const after = st.read();
  runControl = {
    body,
    messages_after: after.map((m) => m.id),
    messages_kept: after.length === 2 && after.some((m) => m.id === "m_victim_1"),
  };
}

const verdict = {
  attacker_delete_removes_victim_message: runDelete.victim_message_removed === true,
  attacker_burn_removes_message: runBurn.message_removed === true,
  control_chat_read_keeps_messages: runControl.messages_kept === true,
  handler_references_author: handlerReferencesAuthor,
  all_pass: false,
};
verdict.all_pass =
  verdict.attacker_delete_removes_victim_message &&
  verdict.attacker_burn_removes_message &&
  verdict.control_chat_read_keeps_messages &&
  verdict.handler_references_author === false;

const out = {
  oracle: "chat_delete_local",
  source: {
    repo: "https://github.com/scobru/radica",
    commit: "1f02a0d1",
    license: "MIT",
    file: "ui/src/freenet.ts",
    file_sha256: sourceSha256,
    handler_start_line: startLine,
    handler_end_line: endLine,
    extraction: "exact source lines; only the TypeScript annotation `: ChatMessage[]` is stripped",
    limitation: "handler-level execution against a localStorage stub; the full browser UI runtime (IndexedDB/logStore) is not booted",
  },
  handler_source: block,
  handler_references_author: handlerReferencesAuthor,
  room,
  victim,
  attacker,
  scenarios: { chat_delete: runDelete, chat_burn: runBurn, control_chat_read: runControl },
  verdict,
};
console.log(JSON.stringify(out));
