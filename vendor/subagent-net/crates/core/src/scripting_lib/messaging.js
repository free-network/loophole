// The scripts' MessageChannel, MessagePort, MessageEvent and BroadcastChannel
// (the prelude's own JavaScript, as node 22's behave; node's are its C++'s),
// made when first used. One run is one thread: a port's messages are
// delivered on the event loop, in node's poll phase (after the timers that
// are due, before the immediates: `__poll`), cloned as `structuredClone`
// clones (`transfer` moves buffers and ports); a started port, and an open
// BroadcastChannel, keep the run going as they keep node's process
// (`__handles`), until closed or `unref()`ed.
const { codes: { ERR_INVALID_ARG_TYPE, ERR_INVALID_THIS, ERR_MISSING_ARGS } } = __internalErrors;
const kEventsSym = __kEvents;
const kHandlers = __kHandlers;
// (0044) A port's state, where no listing of it sees it (node's is its C++'s).
const states = new WeakMap();
function stateOf(p) { return states.get(p); }
const kCurrentlyReceivingPorts = Symbol.for("nodejs.internal.kCurrentlyReceivingPorts");
let making = false;

let isMessageEvent;
// (0047) undici's: its class `_MessageEvent` (V8's words when called
// without `new`) named `MessageEvent`; its arguments converted by its
// webidl, its errors and frames.
const U = "node:internal/deps/undici/undici";
const webidlFail = (message, frames) => __nodeFramed(new TypeError("MessageEvent constructor: " + message), [`webidl.errors.exception (${U}:3769:14)`, ...frames]);
const stringify = (v) => typeof v === "symbol" ? `Symbol(${v.description})` : (typeof v === "object" && v !== null) || typeof v === "function" ? __inspect(v) : typeof v === "string" ? `"${v}"` : `${v}`;
class _MessageEvent extends Event {
  #data; #origin; #lastEventId; #source; #ports;
  constructor(type, options = undefined) {
    if (arguments.length === 0) { throw webidlFail("1 argument required, but 0 found.", [`webidl.argumentLengthCheck (${U}:3802:29)`, `new MessageEvent (${U}:11649:16)`]); }
    if (typeof type === "symbol") { throw webidlFail("type is a symbol, which cannot be converted to a DOMString.", [`webidl.converters.DOMString (${U}:4037:29)`, `new MessageEvent (${U}:11650:34)`]); }
    type = `${type}`;
    const at = `new MessageEvent (${U}:11651:43)`, init = `Object.MessageEventInit (${U}:4011:21)`;
    if (options !== undefined && options !== null && typeof options !== "object" && typeof options !== "function") { throw webidlFail(`Expected ${String(options)} to be one of: Null, Undefined, Object.`, [`Object.MessageEventInit (${U}:3990:31)`, at]); }
    const o = options ?? {};
    const bubbles = !!o.bubbles, cancelable = !!o.cancelable, composed = !!o.composed;
    const data = o.data === undefined ? null : o.data;
    let origin = o.origin;
    if (origin === undefined) { origin = ""; } else if (typeof origin === "symbol") { throw __nodeFramed(new TypeError("Cannot convert a Symbol value to a string"), [`toUSVString (${U}:1658:35)`, init, at]); } else { origin = `${origin}`.toWellFormed(); }
    let lastEventId = o.lastEventId;
    if (lastEventId === undefined) { lastEventId = ""; } else if (typeof lastEventId === "symbol") { throw webidlFail("eventInitDict.lastEventId is a symbol, which cannot be converted to a DOMString.", [`webidl.converters.DOMString (${U}:4037:29)`, init, at]); } else { lastEventId = `${lastEventId}`; }
    const source = o.source ?? null;
    const notPort = (v, what, frames) => webidlFail(`Expected ${what} ("${stringify(v)}") to be an instance of MessagePort.`, [`${U}:3975:31`, ...frames, init, at]);
    if (source !== null && !(source instanceof MessagePort)) { throw notPort(source, "eventInitDict.source", [`${U}:4029:16`]); }
    let ports = o.ports;
    if (ports === undefined) { ports = []; } else {
      if ((typeof ports !== "object" && typeof ports !== "function") || ports === null || typeof ports[Symbol.iterator] !== "function") { throw webidlFail(`eventInitDict.ports (${stringify(ports)}) is not iterable.`, [`${U}:3918:31`, init, at]); }
      const list = [];
      for (const p of ports) {
        if (!(p instanceof MessagePort)) { throw notPort(p, `eventInitDict.ports[${list.length}]`, [`${U}:3937:20`]); }
        list.push(p);
      }
      ports = list;
    }
    super(type, { bubbles, cancelable, composed });
    this.#data = data;
    this.#origin = origin;
    this.#lastEventId = lastEventId;
    this.#source = source;
    // (Of a `null` dictionary: none, as undici's.)
    this.#ports = options === null ? undefined : ports;
  }
  get data() { return this.#data; }
  get origin() { return this.#origin; }
  get lastEventId() { return this.#lastEventId; }
  get source() { return this.#source; }
  get ports() { return this.#ports; }
  initMessageEvent(type, bubbles = false, cancelable = false, data = null, origin = "", lastEventId = "", source = null, ports = []) {
    this.#data = data; this.#origin = `${origin}`; this.#lastEventId = `${lastEventId}`; this.#source = source; this.#ports = [...ports];
  }
  static { isMessageEvent = (e) => typeof e === "object" && e !== null && #data in e; }
}
const MessageEvent = _MessageEvent;
Object.defineProperty(MessageEvent, "name", { value: "MessageEvent" });
// (0044) undici's brand checks (`Illegal invocation`), its frames.
__brandMembers(MessageEvent, (e) => isMessageEvent(e), () => new TypeError("Illegal invocation"), [
  ["data", "get", "node:internal/deps/undici/undici:11657:16"], ["origin", "get", "node:internal/deps/undici/undici:11661:16"], ["lastEventId", "get", "node:internal/deps/undici/undici:11665:16"],
  ["source", "get", "node:internal/deps/undici/undici:11669:16"], ["ports", "get", "node:internal/deps/undici/undici:11673:16"], ["initMessageEvent", "call", "node:internal/deps/undici/undici:11680:16"],
], ["webidl.brandCheck (node:internal/deps/undici/undici:3788:23)"]);
for (const k of ["data", "origin", "lastEventId", "source", "ports", "initMessageEvent"]) { Object.defineProperty(MessageEvent.prototype, k, { enumerable: true }); }
// (0034) node's own tag.
Object.defineProperty(MessageEvent.prototype, Symbol.toStringTag, { value: "MessageEvent", configurable: true });

// What a channel's ends share.
function entangle(a, b) { stateOf(a).peer = b; stateOf(b).peer = a; }

function setRef(port, on) {
  const st = stateOf(port);
  const want = on && !st.closed;
  if (want !== st.refed) { st.refed = want; __handles(want ? 1 : -1); }
}

function messageListeners(port) { return port[kEventsSym].get("message")?.size ?? 0; }

function start(port) {
  const st = stateOf(port);
  if (st.closed || st.started) { return; }
  st.started = true;
  for (let i = 0; i < st.queue.length; i++) { arrive(port); }
}

// (0045) As node's `emitMessage` (its frame): the ports it brought made
// then (their `asyncId`s), its event made by the port's `kCreateEvent`.
// (0045) A message's arrival at `port`: in the poll phase, keeping the run
// going only if the port is referenced (node's process ends without it).
// (node's poll phase takes its ports in the order they were made: their
// `asyncId`s.)
function arrive(port) {
  __pollPort(stateOf(port).order, stateOf(port).refed ? 0 : 1, deliver, port);
}
function deliver(port) {
  const st = stateOf(port);
  if (st.closed && st.queue.length === 0) { return; }
  const m = st.queue.shift();
  if (m === undefined) { return; }
  for (const p of m.ports) { stateOf(p).order = __asyncId(true); }
  // (0045) The port's `asyncId` the one running (node's callback scope).
  __asyncId(st.order);
  __standsFor("MessagePort.<anonymous> (node:internal/per_context/messageport:23:28)");
  port[kCurrentlyReceivingPorts] = m.ports;
  try {
    port[__kHybrid](m.error === undefined ? m.data : m.error, m.error === undefined ? "message" : "messageerror", undefined);
  } finally {
    port[kCurrentlyReceivingPorts] = undefined;
  }
}

// (0045) A clone of `value` whose transfer list has what the host moves
// itself, as node's serializer has it: ports (new ends of their channels)
// and node's own transferables (a web stream, a transferable signal: their
// `kTransferList` adds the ports they need, `kTransfer` says what their copy
// is made of, its `deserializeInfo`'s constructor makes it, `kDeserialize`
// gives it that). The list checked as node checks it (`source`: the port
// posting it), what is nested added, `value` cloned (each moved one as its
// new end, a stand-in for a transferable's), then the transferables'
// `kTransfer`, the ports moved, the transferables made and given their data.
// Its new `ports` get their `asyncId`s when they are received (node's).
function transferClone(value, list, source) {
  const hosts = [], buffers = [];
  for (const t of list) {
    // (A message's: `structuredClone`'s are objects, its webidl checked.)
    if (t === null || (typeof t !== "object" && typeof t !== "function")) { throw new DOMException("Found invalid value in transferList.", "DataCloneError"); }
    if (stateOf(t) !== undefined) {
      if (t === source) { throw new DOMException("Transfer list contains source port", "DataCloneError"); }
      if (stateOf(t).moved || stateOf(t).detached) { throw new DOMException("MessagePort in transfer list is already detached", "DataCloneError"); }
    } else if (__cloneHooks.modes.get(t) !== 2) {
      buffers.push(t);
      continue;
    }
    if (hosts.includes(t)) { throw new DOMException("Transfer list contains duplicate " + __typeOf(t), "DataCloneError"); }
    hosts.push(t);
  }
  for (let i = 0; i < hosts.length; i++) {
    if (stateOf(hosts[i]) !== undefined || typeof hosts[i][__kTransferList] !== "function") { continue; }
    for (const n of hosts[i][__kTransferList]() ?? []) { if (!hosts.includes(n)) { hosts.push(n); } }
  }
  const to = hosts.map((h) => {
    if (stateOf(h) !== undefined) { return newPort(false); }
    return {};
  });
  const data = __cloneWith(value, buffers, hosts, to);
  const made = [];
  for (const h of hosts) {
    if (stateOf(h) !== undefined) { continue; }
    if (typeof h[__kTransfer] !== "function") { throw new DOMException("Found invalid value in transferList.", "DataCloneError"); }
    made.push(h[__kTransfer]());
  }
  const datas = made.length === 0 ? [] : __cloneWith(made.map((m) => m?.data), [], hosts, to);
  const ports = [];
  for (let i = 0; i < hosts.length; i++) {
    const p = hosts[i];
    if (stateOf(p) === undefined) { continue; }
    const q = to[i];
    const peer = stateOf(p).peer;
    stateOf(p).moved = true;
    stateOf(p).closed = true;
    setRef(p, false);
    stateOf(q).queue = stateOf(p).queue;
    stateOf(p).queue = [];
    if (peer !== undefined) { entangle(q, peer); }
    ports.push(q);
  }
  if (made.length === 0) { return { data, ports }; }
  const real = new Map();
  const objects = [];
  let k = 0;
  for (let i = 0; i < hosts.length; i++) {
    if (stateOf(hosts[i]) !== undefined) { continue; }
    const o = __deserializeObject(made[k++]?.deserializeInfo);
    real.set(to[i], o);
    objects.push(o);
  }
  const seen = new Set();
  const out = patchCopy(data, real, seen);
  const given = patchCopy(datas, real, seen);
  for (let i = 0; i < objects.length; i++) { objects[i][__kDeserialize](given[i]); }
  return { data: out, ports };
}
// (0045) What node's `deserializeInfo` (`module:Constructor`) makes.
function __deserializeObject(info) {
  const [mod, name] = String(info).split(":", 2);
  let Ctor;
  try { Ctor = __nodeRequire(mod)?.[name]; } catch {}
  if (typeof Ctor !== "function" || typeof Ctor.prototype?.[__kDeserialize] !== "function") { throw __cloneHooks.unknown(info); }
  return new Ctor();
}
// (0045) The copy with the transferables made where their stand-ins are.
function patchCopy(v, real, seen) {
  if (v === null || typeof v !== "object") { return v; }
  if (real.has(v)) { return real.get(v); }
  if (seen.has(v) || stateOf(v) !== undefined) { return v; }
  seen.add(v);
  if (v instanceof Map) {
    const entries = [...v];
    v.clear();
    for (const [a, b] of entries) { v.set(patchCopy(a, real, seen), patchCopy(b, real, seen)); }
    return v;
  }
  if (v instanceof Set) {
    const items = [...v];
    v.clear();
    for (const a of items) { v.add(patchCopy(a, real, seen)); }
    return v;
  }
  const proto = Object.getPrototypeOf(v);
  if (proto === Object.prototype || proto === null || Array.isArray(v) || v instanceof Error) {
    for (const key of Object.getOwnPropertyNames(v)) {
      const d = Object.getOwnPropertyDescriptor(v, key);
      if (!("value" in d) || d.value === null || typeof d.value !== "object") { continue; }
      const n = patchCopy(d.value, real, seen);
      if (n !== d.value) { d.value = n; Object.defineProperty(v, key, d); }
    }
  }
  return v;
}

// A message's value cloned: its ports, those transferred, moved.
function cloneMessage(value, transfer, source) {
  const list = transfer === undefined ? [] : transfer;
  if (list !== null && typeof list === "object" && !Array.isArray(list) && typeof list[Symbol.iterator] !== "function") {
    return cloneMessage(value, list.transfer, source);
  }
  if (list === null || typeof list !== "object") { throw new ERR_INVALID_ARG_TYPE("transfer", "object", list); }
  return transferClone(value, [...list], source);
}

// (0044) `structuredClone(v, { transfer })` with what the host moves in its
// transfer list (ports, streams): as a message's, received at once.
__cloneHooks.transfer = function transfer(value, options) {
  __standsFor("structuredClone (node:internal/worker/js_transferable:126:26)");
  const r = transferClone(value, [...options.transfer], undefined);
  for (const p of r.ports) { stateOf(p).order = __asyncId(true); }
  return r.data;
};

// (0045) Each a resource of node's (an `asyncId`; a received one's when
// it is received).
function newPort(id = true) {
  making = true;
  let p;
  try { p = new MessagePort(); } finally { making = false; }
  if (id) { stateOf(p).order = __asyncId(true); }
  return p;
}


class SafeMap extends Map {}
Object.defineProperty(SafeMap.prototype, Symbol.toStringTag, { value: "SafeMap" });
class Listener { constructor() { this.listener = undefined; } }
const MirrorPort = { MessagePort: function () {} }.MessagePort;
Object.defineProperty(MirrorPort.prototype, Symbol.toStringTag, { value: "EventTarget" });

// node's `NodeEventTarget`: an EventEmitter's methods (a `message`
// listener of them gets the data).
// (0035) In node's order, enumerable, its statics.
const kIsNodeEventTarget = Symbol("kIsNodeEventTarget");
class NodeEventTarget extends EventTarget {
  static [kIsNodeEventTarget] = true;
  static defaultMaxListeners = 10;
  setMaxListeners(n) { return this; }
  getMaxListeners() { return 10; }
  eventNames() { return [...this[kEventsSym].keys()]; }
  listenerCount(type) { return this[kEventsSym].get(type)?.size ?? 0; }
  // (0045) node's: node-style listeners (given the value, as node's `kHybridDispatch` gives it).
  off(type, listener, options) { this.removeEventListener(type, listener, options); return this; }
  removeListener(type, listener, options) { return this.off(type, listener, options); }
  on(type, listener) { this.addEventListener(type, listener, { [__kIsNodeStyleListener]: true }); return this; }
  addListener(type, listener) { return this.on(type, listener); }
  emit(type, arg) {
    __nodeRequire("internal/validators").validateString(type, "type");
    const hadListeners = this.listenerCount(type) > 0;
    this[__kHybrid](arg, type);
    return hadListeners;
  }
  once(type, listener) { this.addEventListener(type, listener, { once: true, [__kIsNodeStyleListener]: true }); return this; }
  removeAllListeners(type) {
    for (const t of type === undefined ? [...this[kEventsSym].keys()] : [type]) {
      if (t === "newListener" || t === "removeListener") { continue; }
      if (!this[kEventsSym].has(t)) { continue; }
      this[kEventsSym].delete(t);
      this[__kRemoveListener](0, t, undefined, false);
    }
    return this;
  }
}
for (const k of ["setMaxListeners", "getMaxListeners", "eventNames", "listenerCount", "off", "removeListener", "on", "addListener", "emit", "once", "removeAllListeners"]) { Object.defineProperty(NodeEventTarget.prototype, k, { enumerable: true }); }
// (0035) node's `MessagePort.prototype`'s internals (its C++'s and
// `internal/worker/io`'s): none called here.
const kCreateEvent = __kCreateEvent, onInit = Symbol("oninit"), handleOnClose = Symbol("handle_onclose");
// (0045) node's event of a port's closing, and what dispatches it.
class MessagePortCloseEvent extends Event {
  constructor() { super("close"); }
}
function onclose() {
  __standsFor(__typeOf(this) + ".onclose (node:internal/worker/io:173:8)");
  this.dispatchEvent(new MessagePortCloseEvent());
}
// (0045) A port closed (node's `OnClose`): its peer told, a message of its
// own that closes it in turn when it arrives (after the messages before it;
// keeping the run going if the peer is referenced); its `close`.
function closed(port) {
  __asyncId(stateOf(port).order);
  const peer = stateOf(port).peer;
  if (peer !== undefined && !stateOf(peer).closed) { __pollPort(stateOf(peer).order, stateOf(peer).refed ? 0 : 4, peerClosed, peer); }
  Reflect.apply(onclose, port, []);
}
function peerClosed(port) {
  const st = stateOf(port);
  __asyncId(st.order);
  if (st.closed) { return; }
  st.closed = true;
  setRef(port, false);
  __pollClose(closed, port);
}
// (0044) Of no `extends` (its chain set below): what makes one is
// `MessagePort`, as node's C++ makes it (`[MessagePort: null prototype]`
// off its chain).
class MessagePort {
  constructor() {
    if (!making) { throw __nodeError(TypeError, "ERR_CONSTRUCT_CALL_INVALID", "Constructor cannot be called"); }
    __initEventTarget(this);
    states.set(this, { peer: undefined, queue: [], started: false, closed: false, refed: false, moved: false, unrefd: false, order: 0 });
    // (0044) Transferable, not cloneable (`structuredClone` without it in
    // its transfer list: node's `DataCloneError`).
    __markTransferMode(this, false, true);
    this.addEventListener("newListener", () => {});
    this.addEventListener("removeListener", () => {});
    // (0035) Its own, as node's `setupPortReferencing` sets them.
    Object.defineProperty(this, __kNewListener, { value: portNewListener, writable: true, enumerable: true, configurable: true });
    Object.defineProperty(this, __kRemoveListener, { value: portRemoveListener, writable: true, enumerable: true, configurable: true });
    this[kCurrentlyReceivingPorts] = undefined;
  }
  // (0034) node's lengths.
  postMessage(...args) {
    const [message, transfer] = args;
    if (!(this instanceof MessagePort)) { throw new ERR_INVALID_THIS("MessagePort"); }
    if (arguments.length === 0) { throw new ERR_MISSING_ARGS("message"); }
    const st = stateOf(this);
    let m;
    try {
      m = cloneMessage(message, transfer, this);
    } catch (e) {
      // (0045) What could be sent but not received: a `messageerror` there.
      if (!__cloneHooks.failed(e)) { throw e; }
      m = { error: e, ports: [] };
    }
    const peer = st.peer;
    if (st.closed || peer === undefined || stateOf(peer).closed) { return; }
    stateOf(peer).queue.push(m);
    if (stateOf(peer).started) { arrive(peer); }
  }
  start() { start(this); }
  ref() { stateOf(this).unrefd = false; if (messageListeners(this) > 0 && stateOf(this).started) { setRef(this, true); } }
  unref() { stateOf(this).unrefd = true; setRef(this, false); }
  get onmessage() { return this[kHandlers]?.get("message")?.handler ?? null; }
  set onmessage(value) { setHandler(this, "message", value); }
  get onmessageerror() { return this[kHandlers]?.get("messageerror")?.handler ?? null; }
  set onmessageerror(value) { setHandler(this, "messageerror", value); }
  [__custom](depth, options) {
    const inspect = arguments[2];
    // (0045) node's: what is no port, itself.
    if (stateOf(this) === undefined) { return this; }
    if (depth < 0) { return "[MessagePort [EventTarget]]"; }
    const m = new MirrorPort();
    m.active = !stateOf(this).closed;
    m.refed = stateOf(this).refed;
    const events = new SafeMap();
    for (const [k, root] of this[kEventsSym]) { const l = new Listener(); events.set(k, { size: root.size, next: l, resistStopPropagation: root.resistStopPropagation }); }
    m[Symbol("kEvents")] = events;
    m[Symbol("events.maxEventTargetListeners")] = 10;
    m[Symbol("events.maxEventTargetListenersWarned")] = false;
    const handlers = new SafeMap();
    for (const [k, v] of this[kHandlers] ?? []) { handlers.set(k, v); }
    m[Symbol("kHandlers")] = handlers;
    m[Symbol("kNewListener")] = (() => () => {})();
    m[Symbol("kRemoveListener")] = (() => () => {})();
    m[kCurrentlyReceivingPorts] = undefined;
    return inspect(m, { ...options, depth: options.depth == null ? null : depth, customInspect: false });
  }
}
// (0044) Anonymous, as node's.
Object.setPrototypeOf(MessagePort.prototype, NodeEventTarget.prototype);
Object.setPrototypeOf(MessagePort, NodeEventTarget);
const portNewListener = [function (size, type, ...args) {
  if (type === "message" && stateOf(this) !== undefined) {
    start(this);
    if (!stateOf(this).unrefd) { setRef(this, true); }
  }
}][0];
const portRemoveListener = [function (size, type, ...args) {
  if (type === "message" && stateOf(this) !== undefined && messageListeners(this) === 0) { setRef(this, false); }
}][0];
// (0035) node's own JavaScript (`function`s) for these.
Object.defineProperties(MessagePort.prototype, {
  hasRef: { value: function hasRef() { return stateOf(this).refed; }, writable: true, enumerable: true, configurable: true },
  close: { value: function close(callback) {
    const st = stateOf(this);
    if (st.closed) { return; }
    // (0045) Its closing detaches it; its `close` in node's close phase
    // (see `__pollClose`), where its peer is told (see `closed`).
    st.detached = true;
    st.closed = true;
    setRef(this, false);
    __pollClose(closed, this);
  }, writable: true, enumerable: true, configurable: true },
});
// `onmessage` & co.: one listener of the handler's (starting the port).
function setHandler(target, type, value) {
  let h = target[kHandlers];
  if (h === undefined) { h = new Map(); target[kHandlers] = h; }
  const old = h.get(type);
  if (old !== undefined) { target.removeEventListener(type, old.wrapped); h.delete(type); }
  if (typeof value === "function" || (typeof value === "object" && value !== null)) {
    // (0045) node's `eventHandler` (its frame).
    const wrapped = function eventHandler(e) {
      __standsFor(__typeOf(this) + ".eventHandler (node:internal/event_target:1128:12)");
      if (typeof value === "function") { return Reflect.apply(value, this, [e]); }
      return value.handleEvent(e);
    };
    h.set(type, { handler: value, wrapped });
    target.addEventListener(type, wrapped);
  }
}
// node's order of its members (`constructor` third), enumerable as its.
for (const k of ["postMessage", "start", "constructor", "ref", "unref", "hasRef", "onmessage", "onmessageerror", "close"]) {
  const d = Object.getOwnPropertyDescriptor(MessagePort.prototype, k);
  delete MessagePort.prototype[k];
  Object.defineProperty(MessagePort.prototype, k, { ...d, enumerable: k !== "constructor" });
}

class MessageChannel {
  constructor() {
    const port1 = newPort(), port2 = newPort();
    entangle(port1, port2);
    Object.defineProperty(this, "port1", { value: port1, enumerable: true, configurable: true, writable: true });
    Object.defineProperty(this, "port2", { value: port2, enumerable: true, configurable: true, writable: true });
  }
}

// BroadcastChannel: the run's channels of each name.
const channels = new Map();
const kName = Symbol("kName"), kOpen = Symbol("kHandle");
// (0036) node's own symbols of a channel, in its order (what it has there).
const kBcType = Symbol("kType"), kOnMessage = Symbol("kOnMessage"), kOnMessageError = Symbol("kOnMessageError");
function onMessageEvent(type, data) {}
// (0044) node's check: by its own `kType`, not its chain.
function isBroadcastChannel(value) { return value?.[kBcType] === "BroadcastChannel"; }
class BroadcastChannel extends EventTarget {
  constructor(name) {
    if (arguments.length === 0) { throw new ERR_MISSING_ARGS("name"); }
    super();
    this[kBcType] = "BroadcastChannel";
    this[kName] = `${name}`;
    // (0044) Its handle a port, as node's (what keeps the run going).
    this[kOpen] = newPort();
    this[kOnMessage] = onMessageEvent.bind(this, "message");
    this[kOnMessageError] = onMessageEvent.bind(this, "messageerror");
    this[kOpen].on("message", this[kOnMessage]);
    this[kOpen].on("messageerror", this[kOnMessageError]);
    let set = channels.get(this[kName]);
    if (set === undefined) { set = new Set(); channels.set(this[kName], set); }
    set.add(this);
  }
  [__custom](depth, options) {
    const inspect = arguments[2];
    if (!isBroadcastChannel(this)) { throw __nodeFramed(new ERR_INVALID_THIS("BroadcastChannel"), ["[nodejs.util.inspect.custom] (node:internal/worker/io:376:13)"]); }
    if (depth < 0) { return "BroadcastChannel"; }
    const opts = { ...options, depth: options.depth == null ? null : options.depth - 1 };
    return `BroadcastChannel ${inspect({ name: this[kName], active: this[kOpen] !== undefined }, opts)}`;
  }
  get name() { if (!isBroadcastChannel(this)) { throw new ERR_INVALID_THIS("BroadcastChannel"); } return this[kName]; }
  close() {
    if (!isBroadcastChannel(this)) { throw new ERR_INVALID_THIS("BroadcastChannel"); }
    if (this[kOpen] === undefined) { return; }
    const h = this[kOpen];
    h.off("message", this[kOnMessage]);
    h.off("messageerror", this[kOnMessageError]);
    h.close();
    channels.get(this[kName])?.delete(this);
    this[kOpen] = undefined;
  }
  postMessage(message) {
    if (!isBroadcastChannel(this)) { throw new ERR_INVALID_THIS("BroadcastChannel"); }
    if (arguments.length === 0) { throw new ERR_MISSING_ARGS("message"); }
    if (this[kOpen] === undefined) { throw new DOMException("BroadcastChannel is closed.", "InvalidStateError"); }
    for (const other of channels.get(this[kName]) ?? []) {
      if (other === this) { continue; }
      const data = structuredClone(message);
      // (0045) As node's channel's port receives it (its frames).
      __pollPort(stateOf(other[kOpen]).order, stateOf(other[kOpen]).refed ? 0 : 1, (c) => {
        if (c[kOpen] === undefined) { return; }
        __asyncId(stateOf(c[kOpen]).order);
        __standsFor("BroadcastChannel.onMessageEvent (node:internal/worker/io:349:8)\n[nodejs.internal.kHybridDispatch] (node:internal/event_target:843:20)\nMessagePort.<anonymous> (node:internal/per_context/messageport:23:28)");
        __undici();
        c.dispatchEvent(new MessageEvent("message", { data }));
      }, other);
    }
  }
  ref() { this[kOpen]?.ref(); return this; }
  unref() { this[kOpen]?.unref(); return this; }
  get onmessage() { return this[kHandlers]?.get("message")?.handler ?? null; }
  set onmessage(value) { setHandler(this, "message", value); }
  get onmessageerror() { return this[kHandlers]?.get("messageerror")?.handler ?? null; }
  set onmessageerror(value) { setHandler(this, "messageerror", value); }
}
for (const k of ["name", "close", "postMessage", "onmessage", "onmessageerror"]) { Object.defineProperty(BroadcastChannel.prototype, k, { enumerable: true }); }

// (0034) node's own inspection of a port: a function `inspect`, fixed
// ((0035) after node's internals of it).
{
  const f = MessagePort.prototype[__custom];
  delete MessagePort.prototype[__custom];
  Object.defineProperties(MessagePort.prototype, {
    // (0045) node's: a message's event with the ports it brought.
    [kCreateEvent]: { value: { [kCreateEvent]: function (data, type) {
      if (type !== "message" && type !== "messageerror") { return Reflect.apply(EventTarget.prototype[__kCreateEvent], this, arguments); }
      const ports = this[kCurrentlyReceivingPorts];
      this[kCurrentlyReceivingPorts] = undefined;
      __undici();
      return new MessageEvent(type, { data, ports });
    } }[kCreateEvent], writable: false, enumerable: false, configurable: false },
    // (0045) node's (called by its C++ when a port is made, closed).
    [onInit]: { value: function oninit() {
      __initEventTarget(this);
      const port = this;
      __standsFor("setupPortReferencing (node:internal/worker/io:216:8)\n" + __typeOf(this) + ".oninit (node:internal/worker/io:151:3)");
      port.unref();
      this[kCurrentlyReceivingPorts] = undefined;
    }, writable: false, enumerable: true, configurable: false },
    [handleOnClose]: { value: onclose, writable: false, enumerable: false, configurable: false },
    [__custom]: { value: function inspect(...a) { return Reflect.apply(f, this, a); }, writable: false, enumerable: false, configurable: false },
  });
}
for (const C of [MessageEvent, BroadcastChannel]) { __nativeAll(C); }
// (0035) node's native functions (its C++'s), sloppy ones.
for (const C of [MessagePort, MessageChannel]) { __nativeAll(C, "function"); __sloppy(C); }
module.exports = { MessageChannel, MessagePort, MessageEvent, BroadcastChannel, kIncrementsPortRef: Symbol("kIncrementsPortRef") };
