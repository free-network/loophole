/* ==========================================================================
   freenet-loophole — embedded web console (dependency-free SPA)
   --------------------------------------------------------------------------
   Enterprise theme: flat surfaces, dense monospace-first UI, light + dark
   themes with a persisted toggle (localStorage `loophole.theme`).
   Sections:
     1. constants + utilities
     2. API client, state, toast / modal / drawer / confirm
     3. safe markdown renderer (skills, reports)
     4. shared view helpers (badges, cards, evidence, instances, graph)
     5. shell chrome: sidebar, topbar, global search, SSE, router
     6. pages: dashboard, testnet, contracts, attack lab, browser, runs, run detail,
        findings, finding detail, evidence, graph, skills, reports, settings
     7. boot

   No external libraries, fonts, images or network calls. Everything dynamic is
   HTML-escaped; the only HTML injected verbatim comes from renderMarkdown(),
   which escapes all source text and only emits a fixed tag allow-list.
   ========================================================================== */
(() => {
'use strict';

// ---------------------------------------------------------------------------
// 1. Constants & utilities
// ---------------------------------------------------------------------------

const APP_VERSION_FALLBACK = '0.1.0';
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const FINDING_STATUSES = ['open', 'confirmed', 'fixed', 'false_positive'];
const RUN_STATUSES = ['queued', 'planning', 'running', 'paused', 'completed', 'failed', 'cancelled'];

const SEV_META = {
  critical: { label: 'Critical', color: 'var(--sev-critical)', tone: 'red' },
  high: { label: 'High', color: 'var(--sev-high)', tone: 'orange' },
  medium: { label: 'Medium', color: 'var(--sev-medium)', tone: 'amber' },
  low: { label: 'Low', color: 'var(--sev-low)', tone: 'blue' },
  info: { label: 'Info', color: 'var(--sev-info)', tone: 'gray' },
};

// Mirrors VectorClass::label()/code() in src/model.rs.
const CLASS_META = {
  backdating: { label: 'Backdating', code: 'B', tone: 'amber' },
  stale_state: { label: 'Stale state', code: 'S', tone: 'orange' },
  signature_spoofing: { label: 'Signature spoofing', code: 'G', tone: 'pink' },
  order_execution: { label: 'Order execution', code: 'O', tone: 'violet' },
  authorization: { label: 'Authorization', code: 'A', tone: 'blue' },
  availability: { label: 'Availability / DoS', code: 'D', tone: 'red' },
  data_integrity: { label: 'Data integrity', code: 'I', tone: 'cyan' },
  host_trust: { label: 'Host trust boundary', code: 'H', tone: 'green' },
  control: { label: 'Negative control', code: 'N', tone: 'gray' },
};

const RUN_STATUS_META = {
  queued: { label: 'Queued', tone: 'gray' },
  planning: { label: 'Planning', tone: 'violet', pulse: true },
  running: { label: 'Running', tone: 'cyan', pulse: true },
  paused: { label: 'Paused', tone: 'amber' },
  completed: { label: 'Completed', tone: 'green' },
  failed: { label: 'Failed', tone: 'red' },
  cancelled: { label: 'Cancelled', tone: 'gray' },
};

const TESTNET_STATUS_META = {
  starting: { label: 'Starting', tone: 'cyan', pulse: true },
  running: { label: 'Running', tone: 'green' },
  stopped: { label: 'Stopped', tone: 'gray' },
  failed: { label: 'Failed', tone: 'red' },
};

const AGENT_STATUS_META = {
  idle: { label: 'Idle', tone: 'gray' },
  running: { label: 'Running', tone: 'cyan', pulse: true },
  paused: { label: 'Paused', tone: 'amber' },
  completed: { label: 'Completed', tone: 'green' },
  failed: { label: 'Failed', tone: 'red' },
  cancelled: { label: 'Cancelled', tone: 'gray' },
};

const INTENT_STATUS_META = {
  pending: { label: 'Pending', tone: 'gray' },
  running: { label: 'Running', tone: 'cyan', pulse: true },
  done: { label: 'Done', tone: 'green' },
  failed: { label: 'Failed', tone: 'red' },
  skipped: { label: 'Skipped', tone: 'gray' },
};

const FINDING_STATUS_META = {
  open: { label: 'Open', tone: 'amber' },
  confirmed: { label: 'Confirmed', tone: 'cyan' },
  fixed: { label: 'Fixed', tone: 'green' },
  false_positive: { label: 'False positive', tone: 'gray' },
};

// Mirrors AssetKind / AssetVersion.source / AssetRelation.relation in src/model.rs.
const ASSET_KINDS = ['app', 'utility', 'blob'];
const ASSET_KIND_META = {
  app: { label: 'App', tone: 'violet', icon: 'layout' },
  utility: { label: 'Utility', tone: 'cyan', icon: 'layers' },
  blob: { label: 'Blob', tone: 'amber', icon: 'database' },
};
const ASSET_SOURCES = ['preset', 'lab', 'reconstructed', 'real_world', 'fixed', 'uploaded'];
const ASSET_SOURCE_META = {
  preset: { label: 'Preset', tone: 'gray' },
  lab: { label: 'Lab', tone: 'cyan' },
  reconstructed: { label: 'Reconstructed', tone: 'violet' },
  real_world: { label: 'Real world', tone: 'blue' },
  fixed: { label: 'Fixed', tone: 'green' },
  uploaded: { label: 'Uploaded', tone: 'amber' },
};
const ASSET_RELATIONS = [
  { value: 'uses', label: 'uses', hint: 'app → utility' },
  { value: 'references', label: 'references', hint: 'utility → blob' },
  { value: 'depends_on', label: 'depends on', hint: 'runtime dependency' },
  { value: 'part_of', label: 'part of', hint: 'child → parent' },
  { value: 'related', label: 'related', hint: 'loose association' },
];
const ASSET_RELATION_LABELS = {
  uses: 'uses', references: 'references', depends_on: 'depends on', part_of: 'part of',
  related: 'related', deployed_as: 'deployed as', captured_from: 'captured from', version_of: 'version of',
};
const FINDING_ASSET_ROLES = ['affected', 'fixed', 'related'];
const FINDING_ASSET_ROLE_META = {
  affected: { label: 'Affected', tone: 'red' },
  fixed: { label: 'Fixed', tone: 'green' },
  related: { label: 'Related', tone: 'gray' },
};
const RETEST_MODE_META = {
  clean_room: { label: 'Clean-room', tone: 'violet', icon: 'lock' },
  fix: { label: 'Fix retest', tone: 'cyan', icon: 'check' },
  auto_clean_room: { label: 'Auto clean-room', tone: 'violet', icon: 'spark' },
};
const RETEST_STATUS_META = {
  pending: { label: 'Pending', tone: 'gray', pulse: true },
  running: { label: 'Running', tone: 'cyan', pulse: true },
  completed: { label: 'Completed', tone: 'green' },
  failed: { label: 'Failed', tone: 'red' },
  cancelled: { label: 'Cancelled', tone: 'gray' },
};
const RETEST_VERDICT_META = {
  reproduced: { label: 'Reproduced', tone: 'red', icon: 'bug' },
  fixed: { label: 'Fixed', tone: 'green', icon: 'check' },
  inconclusive: { label: 'Inconclusive', tone: 'gray', icon: 'info' },
};
const CLEAN_ROOM_MODES = [
  { value: 'off', label: 'Off — default', hint: 'No automatic clean-room retests.' },
  { value: 'high_critical', label: 'High / Critical confirmed findings', hint: 'Spawn the retester when a high or critical finding becomes confirmed.' },
  { value: 'all', label: 'All confirmed findings', hint: 'Spawn the retester for every finding that becomes confirmed.' },
];
const ASSET_PRESET_ALIASES = ['calliope_web', 'calliope_board', 'calliope_thread', 'freepic_blob', 'radica_feed', 'radica_log', 'radica_media'];

const EVIDENCE_KINDS = ['request', 'response', 'state_before', 'state_after', 'wasm', 'log', 'note', 'artifact'];
const EVIDENCE_KIND_META = {
  request: { label: 'Request', icon: 'send' },
  response: { label: 'Response', icon: 'inbox' },
  state_before: { label: 'State before', icon: 'database' },
  state_after: { label: 'State after', icon: 'database' },
  wasm: { label: 'WASM', icon: 'box' },
  log: { label: 'Log', icon: 'terminal' },
  note: { label: 'Note', icon: 'file' },
  artifact: { label: 'Artifact', icon: 'layers' },
};

const GRAPH_KINDS = {
  run: { label: 'Run', color: 'var(--graph-run)', r: 10 },
  goal: { label: 'Goal', color: 'var(--graph-goal)', r: 11 },
  intent: { label: 'Intent', color: 'var(--graph-intent)', r: 8 },
  agent: { label: 'Agent', color: 'var(--graph-agent)', r: 7 },
  fact: { label: 'Fact', color: 'var(--graph-fact)', r: 6 },
  finding: { label: 'Finding', color: 'var(--graph-finding)', r: 11 },
  evidence: { label: 'Evidence', color: 'var(--graph-evidence)', r: 6 },
  vector: { label: 'Vector', color: 'var(--graph-vector)', r: 8 },
  testnet: { label: 'Testnet', color: 'var(--graph-testnet)', r: 9 },
  node: { label: 'Node', color: 'var(--graph-node)', r: 6 },
  contract: { label: 'Contract', color: 'var(--graph-contract)', r: 8 },
  contract_instance: { label: 'Real contract', color: 'var(--graph-contract)', r: 8 },
  instance: { label: 'Instance', color: 'var(--graph-instance)', r: 8 },
  skill: { label: 'Skill', color: 'var(--graph-skill)', r: 7 },
  asset: { label: 'Asset', color: 'var(--graph-asset)', r: 9 },
};
const GRAPH_DEFAULT_STYLE = { label: 'Node', color: 'var(--gray)', r: 6 };
const GRAPH_KIND_ORDER = ['goal', 'run', 'intent', 'agent', 'finding', 'fact', 'evidence', 'vector', 'asset', 'contract', 'contract_instance', 'instance', 'testnet', 'node', 'skill'];

const SSE_EVENTS = ['agent_event', 'run', 'finding', 'evidence', 'testnet', 'intent', 'graph', 'log', 'instance', 'contract', 'report', 'asset', 'retest', 'code_artifact'];

const $ = (sel, root = document) => (root || document).querySelector(sel);
const $$ = (sel, root = document) => Array.from((root || document).querySelectorAll(sel));

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
const attr = esc;
const enc = (v) => encodeURIComponent(String(v ?? ''));

function icon(name, cls = '') {
  return `<svg class="ic ${cls}" aria-hidden="true"><use href="#i-${esc(name)}"></use></svg>`;
}
function spinner(cls = '') {
  return `<span class="spinner ${cls}" aria-hidden="true"></span>`;
}
function safeArray(v) { return Array.isArray(v) ? v : []; }
function asObject(v) { return v && typeof v === 'object' && !Array.isArray(v) ? v : {}; }

function storeGet(key, fallback) {
  try { const v = window.localStorage.getItem(key); return v == null ? fallback : v; } catch { return fallback; }
}
function storeSet(key, value) {
  try { window.localStorage.setItem(key, String(value)); } catch { /* private mode */ }
}

// ---- theme (light / dark, persisted; follows the OS until the user chooses) --

const THEME_KEY = 'loophole.theme';
const THEME_COLORS = { dark: '#0a0d11', light: '#f4f5f6' };

function currentTheme() {
  return document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
}

function syncThemeUi() {
  const theme = currentTheme();
  const btn = $('#theme-toggle');
  if (btn) {
    const next = theme === 'dark' ? 'light' : 'dark';
    btn.innerHTML = `<svg class="ic"><use href="#i-${theme === 'dark' ? 'sun' : 'moon'}"></use></svg>`;
    btn.setAttribute('aria-label', `Switch to ${next} theme`);
    btn.title = `Switch to ${next} theme`;
  }
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', THEME_COLORS[theme] || THEME_COLORS.dark);
}

function applyTheme(theme, persist = true) {
  const t = theme === 'light' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', t);
  document.documentElement.style.colorScheme = t;
  if (persist) {
    try { window.localStorage.setItem(THEME_KEY, t); } catch { /* private mode */ }
  }
  syncThemeUi();
}

function toggleTheme() {
  applyTheme(currentTheme() === 'dark' ? 'light' : 'dark');
}

function fmtNum(n) {
  if (n == null || Number.isNaN(Number(n))) return '0';
  return Number(n).toLocaleString('en-US');
}
function fmtBytes(n) {
  const v = Number(n);
  if (!Number.isFinite(v) || v < 0) return '—';
  if (v < 1024) return `${v} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(v < 10240 ? 1 : 0)} KB`;
  if (v < 1024 * 1024 * 1024) return `${(v / (1024 * 1024)).toFixed(1)} MB`;
  return `${(v / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}
function fmtDuration(totalSecs) {
  const s = Math.max(0, Math.floor(Number(totalSecs) || 0));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ${m % 60}m`;
  return `${Math.floor(h / 24)}d ${h % 24}h`;
}
// Wall-clock durations for budgets: drop the zero trailing unit so 3600s renders as
// "1h", 28800s as "8h" and 38175s as "10h 36m" (budget copy stays readable next to
// the raw second counts reported by the server).
function fmtWallSecs(totalSecs) {
  const s = Math.max(0, Math.floor(Number(totalSecs) || 0));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return s % 60 ? `${m}m ${s % 60}s` : `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 24) return m % 60 ? `${h}h ${m % 60}m` : `${h}h`;
  const d = Math.floor(h / 24);
  return h % 24 ? `${d}d ${h % 24}h` : `${d}d`;
}
// Same elapsed semantics as the supervisor: whole seconds from run.started_at to now
// (pause time and time spent stopped after a failure both count toward wall clock).
function wallElapsedSecs(run) {
  const started = parseDate(run && run.started_at);
  if (!started) return 0;
  const secs = Math.floor((Date.now() - started.getTime()) / 1000);
  return Number.isFinite(secs) && secs > 0 ? secs : 0;
}
// Wall clock used for the run progress line: active runs keep counting to now; finished
// runs stop at finished_at (the cap no longer applies once the run has ended, so a
// completed run must not drift into "wall budget exhausted" as time passes).
function wallUsedSecs(run) {
  const started = parseDate(run && run.started_at);
  if (!started) return 0;
  const ended = parseDate(run && run.finished_at);
  const secs = Math.floor(((ended || new Date()).getTime() - started.getTime()) / 1000);
  return Number.isFinite(secs) && secs > 0 ? secs : 0;
}
function formatUptime(secs) {
  const s = Math.max(0, Math.floor(Number(secs) || 0));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ${m % 60}m`;
  return `${Math.floor(h / 24)}d ${h % 24}h`;
}
function parseDate(value) {
  if (!value) return null;
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? null : d;
}
function timeAgo(value) {
  const d = parseDate(value);
  if (!d) return '—';
  const diff = Math.max(0, (Date.now() - d.getTime()) / 1000);
  if (diff < 5) return 'just now';
  if (diff < 60) return `${Math.floor(diff)}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  if (diff < 86400 * 7) return `${Math.floor(diff / 86400)}d ago`;
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}
function fmtDateTime(value, withYear = false) {
  const d = parseDate(value);
  if (!d) return '—';
  const opts = { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' };
  if (withYear || d.getFullYear() !== new Date().getFullYear()) opts.year = 'numeric';
  return d.toLocaleString(undefined, opts);
}
function fmtClock(value) {
  const d = parseDate(value);
  if (!d) return '--:--:--';
  return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
}
function shortId(value, n = 12) {
  const s = String(value ?? '');
  if (s.length <= n) return s;
  return s.slice(0, n) + '…';
}
function truncate(value, n = 60) {
  const s = String(value ?? '');
  return s.length > n ? s.slice(0, n - 1) + '…' : s;
}
function safeJson(value, space = 2) {
  try { return JSON.stringify(value, null, space); } catch { return String(value); }
}
function debounce(fn, ms = 200) {
  let t = null;
  const wrapped = (...args) => { clearTimeout(t); t = setTimeout(() => fn(...args), ms); };
  wrapped.cancel = () => clearTimeout(t);
  return wrapped;
}
function highlight(text, query) {
  const src = String(text ?? '');
  const q = String(query ?? '').trim();
  if (!q) return esc(src);
  const lower = src.toLowerCase();
  const needle = q.toLowerCase();
  let out = '';
  let from = 0;
  let idx = lower.indexOf(needle);
  let guard = 0;
  while (idx !== -1 && guard++ < 30) {
    out += esc(src.slice(from, idx)) + '<mark>' + esc(src.slice(idx, idx + q.length)) + '</mark>';
    from = idx + q.length;
    idx = lower.indexOf(needle, from);
  }
  return out + esc(src.slice(from));
}

// ---------------------------------------------------------------------------
// 2. API client, state, toasts, modals, drawers, confirmations
// ---------------------------------------------------------------------------

class ApiError extends Error {
  constructor(message, status = 0, path = '') {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.path = path;
  }
}

const api = {
  async request(path, { method = 'GET', body, raw = false, headers = {}, signal } = {}) {
    const init = { method, headers: { Accept: 'application/json', ...headers }, signal };
    if (body !== undefined) {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    let res;
    try {
      res = await fetch(path, init);
    } catch (err) {
      if (err && err.name === 'AbortError') throw err;
      throw new ApiError('Cannot reach the freenet-loophole server. Is it running?', 0, path);
    }
    if (!res.ok) {
      let msg = `${res.status} ${res.statusText || 'Request failed'}`;
      try {
        const text = await res.text();
        if (text) {
          try {
            const data = JSON.parse(text);
            if (data && typeof data.error === 'string' && data.error) msg = data.error;
            else if (data && typeof data.message === 'string' && data.message) msg = data.message;
          } catch { if (text.length < 240) msg = text; }
        }
      } catch { /* ignore body read errors */ }
      throw new ApiError(msg, res.status, path);
    }
    if (raw) return res;
    let text = '';
    try { text = await res.text(); } catch { return null; }
    if (!text || !text.trim()) return null;
    try { return JSON.parse(text); } catch { throw new ApiError('Server returned a non-JSON response.', res.status, path); }
  },
  get(path, opts = {}) { return this.request(path, { ...opts, method: 'GET' }); },
  post(path, body, opts = {}) { return this.request(path, { ...opts, method: 'POST', body: body === undefined ? {} : body }); },
  postNoBody(path, opts = {}) { return this.request(path, { ...opts, method: 'POST' }); },
  put(path, body, opts = {}) { return this.request(path, { ...opts, method: 'PUT', body }); },
  patch(path, body, opts = {}) { return this.request(path, { ...opts, method: 'PATCH', body }); },
  del(path, opts = {}) { return this.request(path, { ...opts, method: 'DELETE' }); },
};

const state = {
  route: { name: 'dashboard', params: {}, query: {}, raw: '' },
  token: 0,
  cleanup: [],
  pageEventHandler: null,
  sse: { connected: false, status: 'connecting', lastAt: null, seq: 0, notified: new Set(), restarting: new Set() },
  feed: [],
  feedKeys: new Set(),
  shell: { health: null, testnets: [], counts: null, loadedAt: 0 },
  searchCache: { at: 0, findings: [], vectors: [], runs: [], codeArtifacts: [] },
  findingsView: storeGet('loophole.findingsView', 'cards') === 'table' ? 'table' : 'cards',
  evidenceView: storeGet('loophole.evidenceView', 'list') === 'grid' ? 'grid' : 'list',
  vectorFilter: storeGet('loophole.vectorFilter', 'all'),
  lastVectorResult: null,
};

function onLeave(fn) { if (typeof fn === 'function') state.cleanup.push(fn); }
function runCleanup() {
  const fns = state.cleanup;
  state.cleanup = [];
  for (const fn of fns) { try { fn(); } catch (e) { console.error('cleanup failed', e); } }
}
function isCurrent(token) { return token === state.token; }

// ---- toasts ---------------------------------------------------------------

function toast({ type = 'info', title = '', message = '', href = null, timeout = null, iconName = null } = {}) {
  const root = $('#toast-root');
  if (!root) return;
  const ICONS = { success: 'check', error: 'alert', warning: 'alert', info: 'info', finding: 'shield', run: 'activity' };
  const el = document.createElement('div');
  el.className = `toast toast-${type}`;
  el.setAttribute('role', type === 'error' ? 'alert' : 'status');
  el.innerHTML = `<span class="toast-icon">${icon(iconName || ICONS[type] || 'info')}</span>
    <div class="toast-body"><div class="toast-title">${esc(title)}</div>${message ? `<div class="toast-msg">${esc(message)}</div>` : ''}</div>
    <button class="toast-close" type="button" aria-label="Dismiss notification">${icon('x')}</button>`;
  let removed = false;
  const remove = () => {
    if (removed) return;
    removed = true;
    el.classList.add('is-leaving');
    setTimeout(() => el.remove(), 240);
  };
  el.querySelector('.toast-close').addEventListener('click', (e) => { e.stopPropagation(); remove(); });
  if (href && href.startsWith('#/')) {
    el.classList.add('is-clickable');
    el.tabIndex = 0;
    el.setAttribute('role', 'link');
    el.addEventListener('click', () => { remove(); if (location.hash === href) renderRoute(); else location.hash = href; });
    el.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); el.click(); } });
  }
  root.appendChild(el);
  while (root.children.length > 4) root.firstElementChild.remove();
  const ms = timeout != null ? timeout : (type === 'error' ? 8000 : type === 'finding' || type === 'run' ? 6500 : 4800);
  if (ms > 0) setTimeout(remove, ms);
  return remove;
}

// ---- modal ----------------------------------------------------------------

let activeModal = null;

function openModal(opts = {}) {
  const {
    kicker = '', title = '', subtitle = '', body = '', footer = '', size = 'md',
    onMount = null, onClose = null, closable = true, initialFocus = null, className = '',
  } = opts;
  closeModal();
  const root = $('#modal-root');
  if (!root) return null;
  const prevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  const backdrop = document.createElement('div');
  backdrop.className = 'modal-backdrop';
  backdrop.innerHTML = `<div class="modal modal-${esc(size)} ${esc(className)}" role="dialog" aria-modal="true" aria-labelledby="modal-title" tabindex="-1">
    <header class="modal-head">
      <div class="modal-head-main">${kicker ? `<div class="modal-kicker">${esc(kicker)}</div>` : ''}<h2 class="modal-title" id="modal-title">${esc(title)}</h2>${subtitle ? `<p class="modal-sub">${esc(subtitle)}</p>` : ''}</div>
      <button class="icon-btn modal-close" type="button" aria-label="Close dialog">${icon('x')}</button>
    </header>
    <div class="modal-body">${body}</div>
    ${footer ? `<footer class="modal-foot">${footer}</footer>` : ''}
  </div>`;
  root.appendChild(backdrop);
  document.body.classList.add('modal-open');
  const modalEl = backdrop.querySelector('.modal');
  const closeBtn = backdrop.querySelector('.modal-close');
  const record = { backdrop, modalEl, onClose, prevFocus, closable };
  activeModal = record;
  if (!closable) closeBtn.style.display = 'none';
  else closeBtn.addEventListener('click', () => closeModal());
  backdrop.addEventListener('mousedown', (e) => {
    if (e.target === backdrop && activeModal === record && record.closable !== false) closeModal();
  });
  const modalApi = {
    el: modalEl,
    backdrop,
    body: modalEl.querySelector('.modal-body'),
    foot: modalEl.querySelector('.modal-foot'),
    close: () => closeModal(),
    setClosable: (v) => { record.closable = !!v; },
    isOpen: () => activeModal === record && backdrop.isConnected,
  };
  requestAnimationFrame(() => backdrop.classList.add('show'));
  if (typeof onMount === 'function') {
    try { onMount(modalApi); } catch (err) { console.error('modal mount failed', err); }
  }
  setTimeout(() => {
    if (!backdrop.isConnected) return;
    // Do not steal focus if the user (or an automated test) already focused a control in the
    // dialog before this deferred autofocus fires; otherwise typing lands in the wrong field.
    const activeNow = document.activeElement;
    if (activeNow && activeNow !== document.body && modalEl.contains(activeNow)) return;
    let target = null;
    if (initialFocus) target = modalEl.querySelector(initialFocus);
    if (!target) target = modalEl.querySelector('[autofocus]')
      || modalEl.querySelector('.modal-body input:not([type="hidden"]):not([disabled]):not([type="checkbox"]):not([type="radio"]), .modal-body select, .modal-body textarea')
      || modalEl.querySelector('.modal-foot .btn-primary, .modal-foot .btn-danger')
      || modalEl;
    if (target && typeof target.focus === 'function') target.focus({ preventScroll: true });
  }, 40);
  return modalApi;
}

function closeModal() {
  const m = activeModal;
  if (!m) return;
  activeModal = null;
  m.backdrop.classList.remove('show');
  m.backdrop.remove();
  if (!document.querySelector('.modal-backdrop') && !document.querySelector('.drawer-backdrop')) {
    document.body.classList.remove('modal-open');
  }
  if (typeof m.onClose === 'function') { try { m.onClose(); } catch (e) { console.error(e); } }
  if (m.prevFocus && m.prevFocus.isConnected) { try { m.prevFocus.focus({ preventScroll: true }); } catch { /* noop */ } }
}

function confirmDialog({ title = 'Confirm action', message = '', confirmLabel = 'Confirm', cancelLabel = 'Cancel', danger = false, kicker = 'CONFIRM ACTION', note = '' } = {}) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (v) => { if (settled) return; settled = true; resolve(v); };
    openModal({
      kicker,
      title,
      size: 'sm',
      body: `<div class="confirm-body">${message ? `<p>${esc(message)}</p>` : ''}${note ? `<div class="confirm-warn">${icon('alert')}<span>${esc(note)}</span></div>` : ''}</div>`,
      footer: `<button class="btn btn-secondary" type="button" data-confirm-cancel>${esc(cancelLabel)}</button><button class="btn ${danger ? 'btn-danger' : 'btn-primary'}" type="button" data-confirm-ok>${esc(confirmLabel)}</button>`,
      onClose: () => done(false),
      onMount: (modal) => {
        modal.el.querySelector('[data-confirm-cancel]').addEventListener('click', () => { done(false); closeModal(); });
        modal.el.querySelector('[data-confirm-ok]').addEventListener('click', () => { done(true); closeModal(); });
      },
      initialFocus: danger ? '[data-confirm-cancel]' : '[data-confirm-ok]',
    });
  });
}

async function withBusy(btn, label, fn) {
  if (!btn) return fn();
  if (btn.dataset.busy === '1') return undefined;
  const orig = btn.innerHTML;
  btn.dataset.busy = '1';
  btn.disabled = true;
  btn.classList.add('is-busy');
  if (label) btn.innerHTML = `${spinner()}<span>${esc(label)}</span>`;
  try {
    return await fn();
  } finally {
    btn.dataset.busy = '';
    btn.disabled = false;
    btn.classList.remove('is-busy');
    if (btn.isConnected) btn.innerHTML = orig;
  }
}

// ---- blob downloads (client-side generated ZIP/Markdown exports) ----------

function filenameFromDisposition(value) {
  if (!value) return '';
  const utf8 = /filename\*=UTF-8''([^;]+)/i.exec(value);
  if (utf8) {
    try { return decodeURIComponent(utf8[1].trim().replace(/^"|"$/g, '')); } catch { /* fall through */ }
  }
  const plain = /filename="?([^";]+)"?/i.exec(value);
  return plain ? plain[1].trim() : '';
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename || 'download';
  a.rel = 'noopener';
  a.style.display = 'none';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

// ---- drawer ---------------------------------------------------------------

let activeDrawer = null;

function openDrawer({ title = '', kicker = '', body = '', onMount = null, onClose = null, closable = true, className = '' } = {}) {
  closeDrawer();
  closeModal();
  const root = $('#drawer-root');
  if (!root) return null;
  const prevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  const backdrop = document.createElement('div');
  backdrop.className = 'drawer-backdrop';
  backdrop.innerHTML = `<aside class="drawer ${esc(className)}" role="dialog" aria-modal="true" aria-label="${esc(title || 'Panel')}">
    <header class="drawer-head"><div><div class="modal-kicker">${esc(kicker || 'PANEL')}</div><div class="drawer-title">${esc(title)}</div></div><button class="icon-btn drawer-close" type="button" aria-label="Close panel">${icon('x')}</button></header>
    <div class="drawer-body">${body}</div>
  </aside>`;
  root.appendChild(backdrop);
  document.body.classList.add('modal-open');
  const record = { backdrop, onClose, prevFocus, closable };
  activeDrawer = record;
  const closeBtn = backdrop.querySelector('.drawer-close');
  const close = () => closeDrawer();
  if (!closable) closeBtn.style.display = 'none';
  else closeBtn.addEventListener('click', close);
  backdrop.addEventListener('mousedown', (e) => { if (e.target === backdrop && activeDrawer === record && record.closable !== false) close(); });
  const drawerApi = { el: backdrop.querySelector('.drawer'), body: backdrop.querySelector('.drawer-body'), close, setClosable: (v) => { record.closable = !!v; }, isOpen: () => activeDrawer === record && backdrop.isConnected };
  requestAnimationFrame(() => backdrop.classList.add('show'));
  closeBtn.focus({ preventScroll: true });
  if (typeof onMount === 'function') { try { onMount(drawerApi); } catch (e) { console.error('drawer mount failed', e); } }
  return drawerApi;
}

function closeDrawer() {
  const d = activeDrawer;
  if (!d) return;
  activeDrawer = null;
  d.backdrop.remove();
  if (!document.querySelector('.modal-backdrop') && !document.querySelector('.drawer-backdrop')) {
    document.body.classList.remove('modal-open');
  }
  if (typeof d.onClose === 'function') { try { d.onClose(); } catch (e) { console.error(e); } }
  if (d.prevFocus && d.prevFocus.isConnected) { try { d.prevFocus.focus({ preventScroll: true }); } catch { /* noop */ } }
}

function closeOverlays() {
  closeModal();
  closeDrawer();
  closeSearch();
  closeSidebar();
}

// ---- copy helpers ----------------------------------------------------------

async function copyText(value, { silent = false } = {}) {
  const text = String(value ?? '');
  let ok = false;
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      ok = true;
    }
  } catch { ok = false; }
  if (!ok) {
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.left = '-9999px';
      ta.style.top = '0';
      document.body.appendChild(ta);
      ta.select();
      ok = document.execCommand('copy');
      ta.remove();
    } catch { ok = false; }
  }
  if (!silent) {
    if (ok) toast({ type: 'success', title: 'Copied to clipboard', message: text.length > 72 ? text.slice(0, 72) + '…' : text, timeout: 2200 });
    else toast({ type: 'error', title: 'Copy failed', message: 'Your browser blocked clipboard access.' });
  }
  return ok;
}

function copyBtn(text, label = 'Copy', cls = '') {
  return `<button class="copy-btn ${cls}" type="button" data-copy="${esc(text)}" aria-label="${esc(label)}" title="${esc(label)}">${icon('copy')}</button>`;
}
function hashCopy(text, display, { cls = '' } = {}) {
  const raw = String(text ?? '');
  if (!raw) return '<span class="dim">—</span>';
  return `<span class="copyable ${cls}"><span class="mono" title="${esc(raw)}">${esc(display ?? shortId(raw, 18))}</span>${copyBtn(raw, 'Copy value')}</span>`;
}

// delegated global clicks: copy buttons + in-page markdown anchors
document.addEventListener('click', (e) => {
  const copyEl = e.target.closest('[data-copy]');
  if (copyEl) {
    e.preventDefault();
    e.stopPropagation();
    copyText(copyEl.getAttribute('data-copy'));
    return;
  }
  const anchorEl = e.target.closest('[data-scroll-to]');
  if (anchorEl) {
    e.preventDefault();
    const target = document.getElementById(anchorEl.getAttribute('data-scroll-to'));
    if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
});

// ---------------------------------------------------------------------------
// 3. Safe markdown renderer (headings, fenced code, lists, tables, links, emphasis)
// ---------------------------------------------------------------------------

function safeHref(url) {
  const u = String(url ?? '').trim();
  if (!u) return null;
  if (/^https?:\/\//i.test(u)) return u;
  if (/^mailto:/i.test(u)) return u;
  if (u.startsWith('#/')) return u;
  if (u.startsWith('/')) return u;
  return null;
}

function renderInline(text) {
  const codes = [];
  let s = String(text ?? '');
  s = s.replace(/`([^`\n]+)`/g, (m, c) => { codes.push(c); return `\u0002${codes.length - 1}\u0002`; });
  s = esc(s);
  s = s.replace(/\[([^\]]+)\]\(([^)\s]+)(?:\s+&quot;[^&]*&quot;)?\)/g, (m, label, url) => {
    const decoded = url.replace(/&amp;/g, '&').replace(/&quot;/g, '"');
    if (decoded.startsWith('#') && !decoded.startsWith('#/')) {
      return `<a class="md-anchor" role="link" tabindex="0" data-scroll-to="${esc(decoded.slice(1))}">${label}</a>`;
    }
    const safe = safeHref(decoded);
    if (!safe) return label;
    const ext = /^https?:/i.test(safe) ? ' target="_blank" rel="noopener noreferrer"' : '';
    return `<a href="${esc(safe)}"${ext}>${label}</a>`;
  });
  s = s.replace(/&lt;((?:https?:\/\/|mailto:)[^\s&]+)&gt;/g, (m, url) => `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(url)}</a>`);
  s = s.replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>');
  s = s.replace(/__([^_\n]+)__/g, '<strong>$1</strong>');
  s = s.replace(/(^|[\s(])\*([^*\n]+)\*(?=[\s).,!?:;]|$)/g, '$1<em>$2</em>');
  s = s.replace(/~~([^~\n]+)~~/g, '<del>$1</del>');
  s = s.replace(/\u0002(\d+)\u0002/g, (m, i) => `<code class="inline">${esc(codes[Number(i)] ?? '')}</code>`);
  return s;
}

function parseListBlock(lines, start, baseIndent, inline) {
  const firstMatch = lines[start].text.match(/^(\s*)([-*+]|\d+[.)])\s+(.*)$/);
  const ordered = firstMatch ? /\d/.test(firstMatch[2]) : false;
  const firstNum = ordered ? parseInt(firstMatch[2], 10) : 1;
  const items = [];
  let i = start;
  while (i < lines.length) {
    const ln = lines[i];
    if (!ln || ln.text === undefined) break;
    const m = ln.text.match(/^(\s*)([-*+]|\d+[.)])\s+(.*)$/);
    if (!m || m[1].length !== baseIndent) break;
    const item = { text: m[3], children: [], task: null };
    const task = item.text.match(/^\[([ xX])\]\s+(.*)$/);
    if (task) { item.task = task[1].toLowerCase() === 'x'; item.text = task[2]; }
    i++;
    while (i < lines.length && lines[i].text !== undefined) {
      const l = lines[i].text;
      if (!l.trim()) {
        let j = i + 1;
        while (j < lines.length && lines[j].text !== undefined && !lines[j].text.trim()) j++;
        if (j < lines.length && lines[j].text !== undefined) {
          const nm = lines[j].text.match(/^(\s*)([-*+]|\d+[.)])\s+/);
          if (nm && nm[1].length > baseIndent) { i++; continue; }
          if (nm && nm[1].length === baseIndent) { i = j; break; }
          if (lines[j].text.startsWith(' '.repeat(baseIndent + 2))) { i++; continue; }
        }
        i = j;
        break;
      }
      if (/^\s{0,3}(#{1,6}\s|>|```)/.test(l)) break;
      const cm = l.match(/^(\s*)([-*+]|\d+[.)])\s+/);
      if (cm && cm[1].length > baseIndent) {
        const child = parseListBlock(lines, i, cm[1].length, inline);
        item.children.push(child.html);
        i = child.next;
        continue;
      }
      if (cm) break;
      // indented or lazy continuation
      item.text += '\n' + l.trim();
      i++;
    }
    items.push(item);
  }
  const tag = ordered ? 'ol' : 'ul';
  const startAttr = ordered && firstNum !== 1 ? ` start="${firstNum}"` : '';
  const html = `<${tag}${startAttr}>${items.map((it) => {
    const box = it.task == null ? '' : `<input type="checkbox" disabled${it.task ? ' checked' : ''} aria-label="task">`;
    const label = inline(it.text).replace(/\n/g, '<br>');
    return `<li${it.task != null ? ' class="task-list-item"' : ''}>${box}${label}${it.children.join('')}</li>`;
  }).join('')}</${tag}>`;
  return { html, next: i };
}

function renderMarkdown(source) {
  const input = String(source ?? '').replace(/\r\n?/g, '\n').replace(/\u0000/g, '');
  const rawLines = input.split('\n');
  const codeBlocks = [];
  const lines = [];
  for (let i = 0; i < rawLines.length; i++) {
    const m = rawLines[i].match(/^\s*```\s*([\w+#.\-]*)\s*$/);
    if (m) {
      const lang = m[1] || '';
      const body = [];
      i++;
      while (i < rawLines.length && !/^\s*```\s*$/.test(rawLines[i])) { body.push(rawLines[i]); i++; }
      codeBlocks.push({ lang, code: body.join('\n') });
      lines.push({ code: codeBlocks.length - 1 });
    } else {
      lines.push({ text: rawLines[i] });
    }
  }
  const out = [];
  let i = 0;
  const inline = renderInline;
  const isTableSep = (l) => l && l.text !== undefined && /^\s*\|?\s*:?-{1,}:?\s*(\|\s*:?-{1,}:?\s*)*\|?\s*$/.test(l.text);
  while (i < lines.length) {
    const ln = lines[i];
    if (ln.code !== undefined) {
      const b = codeBlocks[ln.code];
      out.push(`<pre><code${b.lang ? ` class="lang-${esc(b.lang)}"` : ''}>${esc(b.code)}</code></pre>`);
      i++;
      continue;
    }
    const t = ln.text;
    if (!t.trim()) { i++; continue; }
    const hm = t.match(/^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$/);
    if (hm) {
      const lvl = hm[1].length;
      out.push(`<h${lvl}>${inline(hm[2])}</h${lvl}>`);
      i++;
      continue;
    }
    if (/^\s{0,3}([-*_])\s*(\1\s*){2,}$/.test(t)) { out.push('<hr>'); i++; continue; }
    // table
    if (t.includes('|') && i + 1 < lines.length && isTableSep(lines[i + 1])) {
      const splitRow = (row) => {
        let r = row.trim();
        if (r.startsWith('|')) r = r.slice(1);
        if (r.endsWith('|')) r = r.slice(0, -1);
        return r.split('|').map((c) => c.trim());
      };
      const header = splitRow(t);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].text !== undefined && lines[i].text.includes('|') && lines[i].text.trim() !== '') {
        rows.push(splitRow(lines[i].text));
        i++;
      }
      out.push(`<table><thead><tr>${header.map((c) => `<th>${inline(c)}</th>`).join('')}</tr></thead><tbody>${rows.map((r) => `<tr>${header.map((_, ci) => `<td>${inline(r[ci] ?? '')}</td>`).join('')}</tr>`).join('')}</tbody></table>`);
      continue;
    }
    // blockquote
    if (/^\s{0,3}>\s?/.test(t)) {
      const qLines = [];
      while (i < lines.length && lines[i].text !== undefined && /^\s{0,3}>\s?/.test(lines[i].text)) {
        qLines.push(lines[i].text.replace(/^\s{0,3}>\s?/, ''));
        i++;
      }
      out.push(`<blockquote>${renderMarkdown(qLines.join('\n'))}</blockquote>`);
      continue;
    }
    // list
    if (/^\s{0,3}([-*+]|\d+[.)])\s+/.test(t)) {
      const indent = t.match(/^(\s*)/)[1].length;
      const listRes = parseListBlock(lines, i, indent, inline);
      if (listRes.next > i) { out.push(listRes.html); i = listRes.next; continue; }
    }
    // paragraph
    const pLines = [];
    while (i < lines.length && lines[i].text !== undefined && lines[i].text.trim() !== '') {
      const cur = lines[i].text;
      if (pLines.length > 0) {
        if (/^\s{0,3}(#{1,6}\s|>|```)/.test(cur)) break;
        if (/^\s{0,3}([-*+]|\d+[.)])\s+/.test(cur)) break;
        if (cur.includes('|') && i + 1 < lines.length && isTableSep(lines[i + 1])) break;
        if (/^\s{0,3}([-*_])\s*(\1\s*){2,}$/.test(cur)) break;
      }
      pLines.push(cur.trim());
      i++;
    }
    if (pLines.length) out.push(`<p>${pLines.map(inline).join('<br>')}</p>`);
    else { out.push(`<p>${inline(t.trim())}</p>`); i++; }
  }
  return out.join('\n');
}


// ---------------------------------------------------------------------------
// 4. Shared view helpers (badges, states, evidence viewer, graph layout)
// ---------------------------------------------------------------------------

function pill(text, tone = 'gray', { dot = false, pulse = false, iconName = null, cls = '' } = {}) {
  return `<span class="pill ${tone}${pulse ? ' pulse' : ''} ${cls}">${dot || pulse ? '<span class="pdot"></span>' : ''}${iconName ? icon(iconName) : ''}${esc(text)}</span>`;
}
function sevBadge(sev) {
  const key = SEVERITIES.includes(sev) ? sev : 'info';
  const m = SEV_META[key];
  return `<span class="pill sev sev-${key}">${esc(m.label)}</span>`;
}
function classChip(cls) {
  const key = String(cls || '').toLowerCase();
  const m = CLASS_META[key] || { label: key ? key.replace(/_/g, ' ') : 'Unclassified', code: '?', tone: 'gray' };
  return `<span class="class-chip cc-${m.tone}"><span class="cc" aria-hidden="true">${esc(m.code)}</span>${esc(m.label)}</span>`;
}
function classLabel(cls) {
  const key = String(cls || '').toLowerCase();
  return (CLASS_META[key] || { label: key ? key.replace(/_/g, ' ') : 'Unclassified' }).label;
}
function statusPill(text, meta) {
  const m = meta || { label: text, tone: 'gray' };
  return pill(m.label || text, m.tone || 'gray', { pulse: !!m.pulse });
}
function runStatusPill(status) { return statusPill(status, RUN_STATUS_META[status] || { label: status || 'unknown', tone: 'gray' }); }
// A run frozen on a token/wall limit keeps its active status (`planning`/`running`, or
// `paused` if the operator also paused it) and carries `frozen`/`freeze_reason`/`frozen_at`.
function runIsFrozen(run) { return !!(run && run.frozen === true); }
function runFreezeReason(run) { return String((run && run.freeze_reason) || '').trim(); }
function runFrozenPill(run, { withTitle = true } = {}) {
  if (!runIsFrozen(run)) return '';
  const reason = runFreezeReason(run);
  const badge = pill('Frozen', 'amber', { iconName: 'pause', cls: 'run-frozen-pill' });
  return withTitle && reason ? `<span title="Frozen: ${esc(reason)}">${badge}</span>` : badge;
}
function testnetStatusPill(status) { return statusPill(status, TESTNET_STATUS_META[status] || { label: status || 'unknown', tone: 'gray' }); }
function agentStatusPill(status) { return statusPill(status, AGENT_STATUS_META[status] || { label: status || 'unknown', tone: 'gray' }); }
function intentStatusPill(status) { return statusPill(status, INTENT_STATUS_META[status] || { label: status || 'unknown', tone: 'gray' }); }
function findingStatusPill(status) { return statusPill(status, FINDING_STATUS_META[status] || { label: status || 'unknown', tone: 'gray' }); }
function plannerLabel(planner) {
  const p = String(planner || '').toLowerCase();
  if (p === 'deterministic') return 'Deterministic';
  if (p === 'llm') return 'LLM planner';
  if (p === 'auto') return 'Auto planner';
  if (p === 'subnet') return 'subagent-net';
  return planner || 'planner';
}
function autonomyLabel(a) {
  const v = String(a || '').toLowerCase();
  if (v === 'full') return 'Full';
  if (v === 'destructive_only') return 'Destructive only';
  if (v === 'ask') return 'Ask first';
  return a || '—';
}
function vectorById(vectors, id) { return safeArray(vectors).find((v) => v.id === id) || null; }
function vectorCode(vectors, id) {
  const v = vectorById(vectors, id);
  return v ? v.code : id;
}
function evidenceKind(kind) {
  return EVIDENCE_KIND_META[kind] || { label: kind || 'file', icon: 'file' };
}
function evidenceKindPill(kind) {
  const m = evidenceKind(kind);
  return `<span class="ev-tile-kind ek-${esc(kind || 'file')}">${icon(m.icon)}${esc(m.label)}</span>`;
}

// ---- contract assets & retests (shared helpers) ---------------------------

function assetKindMeta(kind) {
  const k = String(kind || '').toLowerCase();
  return ASSET_KIND_META[k] || { label: k || 'Asset', tone: 'gray', icon: 'box' };
}
function assetKindPill(kind) {
  if (!kind) return '<span class="pill gray asset-kind-pill">asset</span>';
  const k = String(kind).toLowerCase();
  const m = assetKindMeta(k);
  return pill(m.label, m.tone, { iconName: m.icon, cls: `asset-kind-pill kind-${esc(k)}` });
}
function assetSourceMeta(source) {
  const s = String(source || '').toLowerCase();
  return ASSET_SOURCE_META[s] || { label: s || 'unknown', tone: 'gray' };
}
function assetSourcePill(source) {
  if (!source) return '';
  const m = assetSourceMeta(source);
  return `<span class="pill ${m.tone} asset-source-pill" title="Version source: ${esc(m.label)}">${esc(m.label)}</span>`;
}
function findingAssetRolePill(role) {
  const r = String(role || 'related').toLowerCase();
  const m = FINDING_ASSET_ROLE_META[r] || { label: r || 'related', tone: 'gray' };
  return `<span class="pill ${m.tone} finding-role-pill">${esc(m.label)}</span>`;
}
function retestModeMeta(mode) {
  const m = String(mode || 'fix').toLowerCase();
  return RETEST_MODE_META[m] || { label: m || 'retest', tone: 'gray', icon: 'refresh' };
}
function retestModePill(mode) {
  const m = retestModeMeta(mode);
  return pill(m.label, m.tone, { iconName: m.icon, cls: 'retest-mode-pill' });
}
function retestStatusPill(status) {
  const s = String(status || 'pending').toLowerCase();
  const m = RETEST_STATUS_META[s] || { label: s || 'unknown', tone: 'gray' };
  return statusPill(s, m);
}
function retestVerdictMeta(verdict) {
  const v = String(verdict || '').toLowerCase();
  return RETEST_VERDICT_META[v] || { label: v || 'pending', tone: 'gray', icon: 'clock' };
}
function retestVerdictPill(verdict) {
  if (!verdict) return '';
  const m = retestVerdictMeta(verdict);
  return pill(m.label, m.tone, { iconName: m.icon, cls: `retest-verdict-pill verdict-${esc(String(verdict).toLowerCase())}` });
}
function isRetestActive(r) {
  return !!r && (r.status === 'pending' || r.status === 'running');
}
function retestListSig(list) {
  return safeArray(list).map((r) => [r && r.id, r && r.status, r && r.verdict, r && r.summary, r && r.error, r && r.finished_at, r && r.agent_id].join(':')).join('|');
}
function graphRelationLabel(rel) {
  const k = String(rel || '').toLowerCase();
  return ASSET_RELATION_LABELS[k] || (k || 'rel');
}
function parseTagsInput(value) {
  return String(value || '').split(/[,\n]/).map((s) => s.trim()).filter(Boolean);
}
function fileToBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const s = String(reader.result || '');
      const i = s.indexOf(',');
      resolve(i >= 0 ? s.slice(i + 1) : s);
    };
    reader.onerror = () => reject(new Error('Could not read the selected file'));
    reader.readAsDataURL(file);
  });
}

// One shared asset index (`GET /api/assets`) so finding/run/asset lists can map
// asset ids to names/kinds without a request per row. Failures are tolerated:
// the API may be unavailable while the backend is still starting.
const assetIndex = { at: 0, items: [], byId: new Map(), pending: null };
function setAssetIndex(items) {
  const list = safeArray(items).filter((a) => a && a.id);
  assetIndex.items = list;
  assetIndex.byId = new Map(list.map((a) => [a.id, a]));
  assetIndex.at = Date.now();
  return assetIndex;
}
async function loadAssetIndex(force = false) {
  if (!force && assetIndex.at && Date.now() - assetIndex.at < 15000) return assetIndex;
  if (assetIndex.pending && !force) return assetIndex.pending;
  const p = (async () => {
    try {
      const res = await api.get('/api/assets');
      setAssetIndex(safeArray(res && res.assets ? res.assets : res));
    } catch { /* tolerate missing assets API */ }
    return assetIndex;
  })();
  assetIndex.pending = p;
  try { return await p; } finally { if (assetIndex.pending === p) assetIndex.pending = null; }
}
function invalidateAssetIndex() { assetIndex.at = 0; }
function assetFor(id) { return assetIndex.byId.get(String(id || '')) || null; }

function assetChipHTML(ref, { link = true, cls = '', title = '' } = {}) {
  let a = null;
  let id = '';
  if (typeof ref === 'string') { id = ref.trim(); a = assetFor(id); }
  else if (ref && typeof ref === 'object') { a = ref; id = String(ref.id || '').trim(); }
  if (!id) return '';
  const name = a ? (a.name || id) : shortId(id, 16);
  const kind = a && a.kind ? String(a.kind).toLowerCase() : '';
  const km = kind ? assetKindMeta(kind) : null;
  const tip = title || (a ? `${name}${km ? ' · ' + km.label : ''}` : `Asset ${id}`);
  const inner = `${km ? `<span class="ac-dot kind-${esc(kind)}" aria-hidden="true"></span>` : ''}<span class="ac-name">${esc(name)}</span>${km ? `<span class="ac-kind">${esc(km.label)}</span>` : ''}`;
  const classes = `asset-chip${kind ? ` is-kind-${esc(kind)}` : ''}${a ? '' : ' is-missing'}${cls ? ` ${esc(cls)}` : ''}`;
  if (link) return `<a class="${classes}" href="#/assets/${enc(id)}" title="${esc(tip)}">${inner}</a>`;
  return `<span class="${classes}" title="${esc(tip)}">${inner}</span>`;
}
function assetChipsForIds(ids, opts = {}) {
  const list = safeArray(ids).map((x) => String(x || '').trim()).filter(Boolean);
  if (!list.length) return '';
  return `<span class="asset-chips">${list.map((id) => assetChipHTML(id, opts)).join('')}</span>`;
}

// Retest card shared by the finding-detail panel and the asset-detail page.
function retestCardHTML(r, { showFinding = false, showAsset = false, showCancel = true, showTranscript = true, cls = '' } = {}) {
  if (!r || typeof r !== 'object') return '';
  const id = String(r.id || '');
  const mode = String(r.mode || 'fix');
  const status = String(r.status || 'pending');
  const verdict = r.verdict ? String(r.verdict) : '';
  const active = isRetestActive(r);
  const finding = r.finding && typeof r.finding === 'object' ? r.finding : null;
  const asset = r.asset && typeof r.asset === 'object' && r.asset.id ? r.asset : (r.asset_id ? assetFor(r.asset_id) : null);
  const version = r.version && typeof r.version === 'object' && r.version.id ? r.version : null;
  const deployment = r.deployment && typeof r.deployment === 'object' && r.deployment.id ? r.deployment : null;
  const findingId = (finding && finding.id) || r.finding_id || '';
  const assetId = (asset && asset.id) || r.asset_id || '';
  const targetParts = [];
  if (showFinding && findingId) {
    const label = finding ? `${finding.code || shortId(finding.id, 12)}${finding.title ? ' — ' + truncate(finding.title, 48) : ''}` : shortId(findingId, 16);
    targetParts.push(`<a href="#/findings/${enc(findingId)}" title="Open finding">${icon('shield')} ${esc(label)}</a>`);
  }
  if ((showAsset || !showFinding) && assetId) {
    targetParts.push(`<a href="#/assets/${enc(assetId)}" title="Open asset">${icon('layers')} ${esc((asset && asset.name) || shortId(assetId, 16))}</a>`);
  }
  if (version) targetParts.push(`<span class="retest-target">${assetSourcePill(version.source)} <span class="mono" title="${esc(version.id)}">${esc(version.label || version.id)}</span></span>`);
  if (r.testnet_id) targetParts.push(`<a href="#/testnet" title="Test network">${icon('network')} testnet ${esc(shortId(r.testnet_id, 14))}</a>`);
  if (r.instance_id) targetParts.push(`<span class="mono" title="${esc(r.instance_id)}">${icon('box')} instance ${esc(shortId(r.instance_id, 14))}</span>`);
  if (deployment && deployment.contract_key) targetParts.push(`<span class="mono" title="${esc(deployment.contract_key)}">${icon('key')} ${esc(shortId(deployment.contract_key, 16))}</span>`);
  else if (r.deployment_id) targetParts.push(`<span class="mono" title="${esc(r.deployment_id)}">${icon('layers')} deployment ${esc(shortId(r.deployment_id, 16))}</span>`);
  const evIds = safeArray(r.evidence_ids).filter(Boolean);
  const hasSnapshot = (r.before && typeof r.before === 'object' && Object.keys(r.before).length) || (r.after && typeof r.after === 'object' && Object.keys(r.after).length);
  const canTranscript = !!(r.agent_id || (r.transcript && r.transcript.available) || mode !== 'fix');
  const times = [];
  if (r.created_at) times.push(`created ${timeAgo(r.created_at)}`);
  if (r.started_at) times.push(`started ${timeAgo(r.started_at)}`);
  if (r.finished_at) times.push(`finished ${timeAgo(r.finished_at)}`);
  return `<article class="retest-card status-${esc(status)}${verdict ? ` verdict-${esc(verdict)}` : ''}${cls ? ` ${esc(cls)}` : ''}" data-retest-id="${esc(id)}">
    <div class="retest-head">
      ${retestModePill(mode)} ${retestStatusPill(status)} ${verdict ? retestVerdictPill(verdict) : ''}${active ? `<span class="retest-live">${spinner()}<span>${status === 'pending' ? 'queued' : 'running'}</span></span>` : ''}
      <span class="spacer"></span>
      <span class="retest-id mono" title="${esc(id)}">${esc(shortId(id, 20))}</span>
      ${copyBtn(id, 'Copy retest id')}
    </div>
    ${targetParts.length ? `<div class="retest-meta">${targetParts.join('<span class="sep">·</span>')}</div>` : ''}
    ${r.summary ? `<p class="retest-summary">${esc(r.summary)}</p>` : (active ? `<p class="retest-summary dim">${status === 'pending' ? 'Waiting for the retest runner to pick this up…' : 'Retest in progress — results are recorded when the oracle/agent finishes.'}</p>` : '')}
    ${r.notes ? `<p class="retest-notes"><span class="retest-k">Notes</span> ${esc(r.notes)}</p>` : ''}
    ${r.negative_control ? `<div class="retest-kv"><span class="retest-k">${icon('shield')} Negative control</span><span class="retest-v">${esc(r.negative_control)}</span></div>` : ''}
    ${evIds.length ? `<div class="retest-evidence"><span class="retest-k">${icon('archive')} Evidence</span><span class="retest-ev-links">${evIds.map((e) => `<a href="#/evidence/${enc(e)}" class="mono" title="${esc(e)}">${esc(shortId(e, 16))}</a>`).join(' ')}</span></div>` : ''}
    ${r.error ? `<div class="alert alert-error retest-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Retest error</span>${esc(r.error)}</div></div>` : ''}
    ${hasSnapshot ? `<details class="detail-json retest-json"><summary>${icon('chevron-right')} Retest snapshot (before / after)</summary><pre class="code">${esc(truncate(safeJson({ before: r.before, after: r.after }), 9000))}</pre></details>` : ''}
    <div class="retest-foot">
      <span class="retest-times" title="${esc(fmtDateTime(r.finished_at || r.created_at || '', true))}">${icon('clock')} ${esc(times.join(' · ') || '—')}${r.created_by ? ` · by ${esc(r.created_by)}` : ''}</span>
      <span class="spacer"></span>
      ${active && showCancel ? `<button class="btn btn-xs btn-danger-ghost" type="button" data-retest-cancel="${esc(id)}">${icon('stop')} Cancel</button>` : ''}
      ${showTranscript && canTranscript ? `<button class="btn btn-xs btn-secondary" type="button" data-retest-transcript="${esc(id)}" data-retest-mode="${esc(mode)}">${icon('terminal')} Transcript</button>` : ''}
    </div>
  </article>`;
}

// ---- clean-room transcript rendering (bounded, reuses conversation styles) --

function retestTranscriptMessages(transcript) {
  if (Array.isArray(transcript)) return transcript;
  const o = asObject(transcript);
  if (Array.isArray(o.messages)) return o.messages;
  if (o.transcript && typeof o.transcript === 'object') {
    const inner = asObject(o.transcript);
    if (Array.isArray(inner.messages)) return inner.messages;
  }
  return [];
}

function retestToolResultHTML(resultMsg) {
  const raw = contentToText(resultMsg && resultMsg.content);
  if (!raw.trim()) return '<div class="conv-note dim">Empty result.</div>';
  const LIMIT = 8000;
  let pretty = raw;
  try {
    const v = JSON.parse(raw);
    if (v && typeof v === 'object') pretty = safeJson(v);
  } catch { /* keep raw text */ }
  const shown = truncate(pretty, LIMIT);
  return `<pre class="conv-pre">${esc(shown)}</pre>${raw.length > LIMIT ? `<div class="conv-note dim">Showing first ${fmtNum(LIMIT)} of ${fmtNum(raw.length)} chars — open Raw JSON for more.</div>` : ''}`;
}

function retestToolCallHTML(tc, resultMsg) {
  const fn = (tc && tc.function) || {};
  const name = fn.name || 'tool';
  const shortName = toolShortName(name);
  const parsed = parseCallArgs(fn.arguments);
  const display = parsed.display || '';
  const reason = parsed.reason || '';
  const label = display || reason || parsed.description || '';
  let argsTxt = '';
  if (parsed.object && parsed.rest && Object.keys(parsed.rest).length) argsTxt = safeJson(parsed.rest);
  else if (!parsed.object && parsed.raw) argsTxt = parsed.raw;
  const errText = resultMsg ? toolResultErrorText(resultMsg.content) : '';
  return `<details class="conv-call${errText ? ' conv-call--error' : ''}">
    <summary>
      <span class="conv-call-ic">${icon(toolIconName(name))}</span>
      <span class="conv-tool mono" title="${esc(name)}">${esc(shortName)}</span>
      ${label ? `<span class="conv-call-label" title="${esc(label)}">${esc(truncate(label, 130))}</span>` : ''}
      ${display && reason ? `<span class="conv-call-reason" title="${esc(reason)}">${esc(truncate(reason, 70))}</span>` : ''}
      <span class="spacer"></span>
      ${resultMsg ? pill(errText ? 'error' : 'ok', errText ? 'red' : 'green', { dot: true }) : pill('no result', 'gray')}
      <span class="conv-chev">${icon('chevron-right')}</span>
    </summary>
    <div class="conv-call-body">
      ${display ? `<div class="conv-callout conv-callout--display"><b>Display</b><span>${esc(display)}</span></div>` : ''}
      ${reason ? `<div class="conv-callout"><b>Reason</b><span>${esc(reason)}</span></div>` : ''}
      <div class="conv-section"><div class="conv-section-title">${icon('code')} Arguments</div>${argsTxt ? `<pre class="conv-pre">${esc(truncate(argsTxt, 8000))}</pre>` : '<div class="conv-note dim">No arguments.</div>'}</div>
      ${errText ? `<div class="conv-callout conv-callout--error">${icon('alert')}<b>Error</b><span>${esc(errText)}</span></div>` : ''}
      <div class="conv-section"><div class="conv-section-title">${icon('terminal')} Result</div>${resultMsg ? retestToolResultHTML(resultMsg) : '<div class="conv-note dim">No tool result was recorded.</div>'}</div>
    </div>
  </details>`;
}

function retestTranscriptHTML(transcript) {
  const messages = retestTranscriptMessages(transcript);
  if (!messages.length) {
    const raw = typeof transcript === 'string' ? transcript : safeJson(transcript);
    return `<div class="retest-transcript-empty">${icon('terminal')}<div><b>No structured messages.</b><div class="dim">Showing raw transcript data (bounded).</div></div></div><pre class="conv-pre">${esc(truncate(raw || 'null', 16000))}</pre>`;
  }
  const callIds = new Set();
  for (const m of messages) if (m && m.role === 'assistant') for (const tc of safeArray(m.tool_calls)) { if (tc && tc.id && tc.function) callIds.add(tc.id); }
  const resultById = new Map();
  for (const m of messages) if (m && m.role === 'tool' && m.tool_call_id && callIds.has(m.tool_call_id)) resultById.set(m.tool_call_id, m);
  const parts = [];
  let toolCount = 0;
  for (const m of messages) {
    if (!m || typeof m !== 'object') continue;
    const role = String(m.role || '');
    if (role === 'user') {
      const content = contentToText(m.content);
      if (!content.trim()) continue;
      const long = content.length > 1400 || content.split('\n').length > 18;
      if (long) {
        const preview = truncate(content.replace(/\s+/g, ' ').trim(), 140);
        parts.push(`<details class="conv-user conv-user--long">
          <summary><span class="conv-role conv-role--user">USER</span><span class="conv-user-tag">prompt</span><span class="conv-user-preview">${esc(preview)}</span><span class="spacer"></span><span class="conv-call-meta">${fmtNum(content.length)} chars</span><span class="conv-chev">${icon('chevron-right')}</span></summary>
          <div class="conv-user-body md conv-user-md">${renderMarkdown(truncate(content, 60000))}</div>
        </details>`);
      } else {
        parts.push(`<div class="conv-user conv-user--short"><div class="conv-user-head"><span class="conv-role conv-role--user">USER</span><span class="conv-user-tag">message</span><span class="spacer"></span><span class="conv-call-meta">${fmtNum(content.length)} chars</span></div><div class="conv-user-body md conv-user-md">${renderMarkdown(content)}</div></div>`);
      }
      continue;
    }
    if (role === 'assistant') {
      const content = contentToText(m.content);
      const reasoning = reasoningFromMessage(m);
      const calls = safeArray(m.tool_calls).filter((tc) => tc && tc.function);
      const blocks = [];
      if (content.trim()) blocks.push(`<div class="md conv-assistant-md">${renderMarkdown(truncate(content, 60000))}</div>`);
      if (reasoning.trim()) blocks.push(`<details class="conv-reason"><summary>${icon('spark')}<span>Reasoning</span><span class="conv-call-meta">${fmtNum(reasoning.length)} chars</span><span class="spacer"></span><span class="conv-chev">${icon('chevron-right')}</span></summary><div class="conv-reason-body md conv-reason-md">${renderMarkdown(truncate(reasoning, 30000))}</div></details>`);
      if (calls.length) {
        toolCount += calls.length;
        blocks.push(`<div class="conv-tools">${calls.map((tc) => retestToolCallHTML(tc, resultById.get(tc.id))).join('')}</div>`);
      }
      if (!blocks.length) continue;
      parts.push(`<div class="conv-msg conv-msg--assistant"><div class="conv-msg-head"><span class="conv-role">ASSISTANT</span></div>${blocks.join('')}</div>`);
      continue;
    }
    if (role === 'tool') {
      if (m.tool_call_id && callIds.has(m.tool_call_id)) continue;
      const errText = toolResultErrorText(m.content);
      parts.push(`<details class="conv-call conv-call--orphan${errText ? ' conv-call--error' : ''}">
        <summary><span class="conv-call-ic">${icon('terminal')}</span><span class="conv-call-label conv-call-label--tool mono">tool result</span>${m.tool_call_id ? `<span class="conv-tool mono">${esc(shortId(m.tool_call_id, 18))}</span>` : ''}<span class="spacer"></span>${pill(errText ? 'error' : 'ok', errText ? 'red' : 'green', { dot: true })}<span class="conv-chev">${icon('chevron-right')}</span></summary>
        <div class="conv-call-body"><div class="conv-section"><div class="conv-section-title">${icon('terminal')} Result</div>${retestToolResultHTML(m)}</div></div>
      </details>`);
      continue;
    }
  }
  const partial = contentToText(asObject(transcript).partial);
  if (partial.trim()) parts.push(`<div class="conv-msg conv-msg--assistant conv-msg--streaming"><div class="conv-msg-head"><span class="conv-role">ASSISTANT</span><span class="conv-stream"><span class="conv-stream-dot"></span>streaming</span></div><div class="md conv-assistant-md">${renderMarkdown(truncate(partial, 20000))}</div></div>`);
  if (!parts.length) return `<div class="transcript-empty">${icon('cpu')}<span>No messages were recorded for this agent.</span></div>`;
  return `<div class="retest-transcript-meta-row"><span>${fmtNum(messages.length)} message${messages.length === 1 ? '' : 's'}</span>${toolCount ? `<span>· ${fmtNum(toolCount)} tool call${toolCount === 1 ? '' : 's'}</span>` : ''}</div>${parts.join('')}`;
}

// ---- contract assets & retests: pages, modals, actions --------------------

function assetNameOf(a) { return (a && (a.name || a.id)) || 'asset'; }

function assetCardHTML(a) {
  const id = String(a.id || '');
  const counts = asObject(a.counts);
  const latest = a.latest_version && typeof a.latest_version === 'object' ? a.latest_version : null;
  const num = (key) => Number(counts[key] ?? 0) || 0;
  return `<article class="asset-card reveal kind-${esc(String(a.kind || '').toLowerCase())}">
    <div class="asset-card-top">
      ${assetKindPill(a.kind)}
      <a class="asset-card-name" href="#/assets/${enc(id)}">${esc(a.name || id)}</a>
      <span class="spacer"></span>
      <button class="icon-btn" type="button" data-copy="${esc(id)}" title="Copy asset id" aria-label="Copy asset id">${icon('copy')}</button>
    </div>
    ${a.description ? `<p class="asset-card-desc">${esc(truncate(a.description, 230))}</p>` : ''}
    <div class="asset-card-stats">
      <span title="Versions">${icon('layers')} ${num('versions')} version${num('versions') === 1 ? '' : 's'}</span>
      <span title="Deployments">${icon('network')} ${num('deployments')} deployment${num('deployments') === 1 ? '' : 's'}</span>
      <span title="Linked findings">${icon('shield')} ${num('findings')} finding${num('findings') === 1 ? '' : 's'}</span>
      <span title="Retests">${icon('refresh')} ${num('retests')} retest${num('retests') === 1 ? '' : 's'}</span>
    </div>
    ${latest ? `<div class="asset-card-latest">${assetSourcePill(latest.source)} <span class="mono" title="${esc(latest.id || '')}">${esc(latest.label || latest.id || 'version')}</span></div>` : '<div class="asset-card-latest dim">No versions yet</div>'}
    ${safeArray(a.tags).length ? `<div class="cluster asset-card-tags">${safeArray(a.tags).map((t) => `<span class="tag">${esc(t)}</span>`).join('')}</div>` : ''}
    <div class="asset-card-foot">
      <a class="btn btn-xs btn-secondary" href="#/assets/${enc(id)}">${icon('layers')} Open</a>
      <button class="btn btn-xs btn-ghost" type="button" data-asset-import="${esc(id)}">${icon('network')} Import to lab</button>
      <button class="btn btn-xs btn-ghost" type="button" data-asset-capture="${esc(id)}">${icon('globe')} Capture real</button>
    </div>
  </article>`;
}

function openRegisterAssetModal(onDone) {
  openModal({
    kicker: 'CONTRACT ASSETS',
    title: 'Register a contract asset',
    subtitle: 'Assets are contract-type entities (app, utility or blob) with versions, deployments and findings. Preset Calliope/Radica assets are seeded at boot; register custom ones here.',
    body: `<form id="asset-register-form" class="stack-sm" novalidate>
      <div class="form-grid">
        <div class="field"><label class="field-label" for="ar-name">Name <span class="req">*</span></label><input class="input" id="ar-name" type="text" placeholder="e.g. Calliope board (custom)" required autocomplete="off"></div>
        <div class="field"><label class="field-label" for="ar-kind">Kind <span class="req">*</span></label><select class="select" id="ar-kind"><option value="app">app — user-facing contract</option><option value="utility" selected>utility — board, thread, feed, log</option><option value="blob">blob — content-addressed blob / media</option></select></div>
      </div>
      <div class="field"><label class="field-label" for="ar-desc">Description</label><textarea class="textarea" id="ar-desc" rows="2" placeholder="What does this contract do?"></textarea></div>
      <div class="field"><label class="field-label" for="ar-tags">Tags <span class="field-optional">optional</span></label><input class="input" id="ar-tags" type="text" placeholder="comma separated, e.g. calliope, board"><p class="hint">Tags are searchable and shown as chips.</p></div>
      <div id="ar-error" hidden></div>
    </form>`,
    footer: `<span class="foot-note">${icon('info')} You can add versions, capture real-world state and link findings from the asset page.</span><button class="btn btn-secondary" type="button" data-ar-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="asset-register-form" id="ar-submit">${icon('plus')} Register asset</button>`,
    onMount: (m) => {
      const errBox = m.el.querySelector('#ar-error');
      const showErr = (msg) => { errBox.hidden = false; errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Could not register asset</span>${esc(msg)}</div></div>`; };
      m.el.querySelector('[data-ar-cancel]').addEventListener('click', () => m.close());
      m.el.querySelector('#asset-register-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        errBox.hidden = true;
        const name = m.el.querySelector('#ar-name').value.trim();
        if (!name) { showErr('A name is required.'); return; }
        const body = { name, kind: m.el.querySelector('#ar-kind').value, tags: parseTagsInput(m.el.querySelector('#ar-tags').value) };
        const desc = m.el.querySelector('#ar-desc').value.trim();
        if (desc) body.description = desc;
        await withBusy(m.el.querySelector('#ar-submit'), 'Registering…', async () => {
          try {
            const asset = await api.post('/api/assets', body);
            invalidateAssetIndex();
            toast({ type: 'success', title: 'Asset registered', message: `${asset.name || name} (${asset.kind || body.kind}) — ${asset.id || ''}` });
            m.close();
            if (typeof onDone === 'function') onDone(asset);
          } catch (err) { showErr(err.message || 'Could not register the asset.'); }
        });
      });
    },
  });
}

function openAssetCaptureModal({ assetId = '', onDone = null } = {}) {
  Promise.all([
    api.get('/api/assets').catch(() => ({ assets: [] })),
    api.get('/api/contracts').catch(() => []),
    api.get('/api/settings').catch(() => null),
  ]).then(([assetsRes, contracts, settingsRes]) => {
    const assets = safeArray(assetsRes && assetsRes.assets ? assetsRes.assets : assetsRes);
    const presets = safeArray(contracts).filter((c) => c && c.id);
    const defaultNodeUrl = (settingsRes && settingsRes.settings && settingsRes.settings.real_node_url) || 'ws://127.0.0.1:7509/v1/contract/command';
    const fixedAsset = !!assetId;
    const modal = openModal({
      kicker: 'REAL-WORLD CAPTURE',
      title: 'Capture a real-world contract',
      subtitle: 'Read-only: fetches the contract WASM, parameters and state from a Freenet node with a WS Get (never a mutation; the live node on :7509 is only read). You can also upload a WASM/params/state manually instead of fetching.',
      size: 'lg',
      body: `<form id="asset-capture-form" class="stack-sm" novalidate>
        <div class="form-grid">
          <div class="field"><label class="field-label" for="ac-asset">Asset</label><select class="select" id="ac-asset"${fixedAsset ? ' disabled' : ''}>
            ${assets.map((a) => `<option value="${esc(a.id)}"${a.id === assetId ? ' selected' : ''}>${esc(a.name || a.id)} · ${esc(a.kind || 'asset')}</option>`).join('')}
            ${fixedAsset ? '' : '<option value="__new__">＋ New asset…</option>'}
          </select><p class="hint">The captured version and real deployment are added to this asset.</p></div>
          <div class="field" id="ac-new-asset-fields" hidden>
            <label class="field-label">New asset name &amp; kind</label>
            <div class="cluster"><input class="input" id="ac-new-name" type="text" placeholder="Asset name" autocomplete="off" style="flex:1 1 150px"><select class="select" id="ac-new-kind" style="flex:0 1 130px"><option value="app">app</option><option value="utility" selected>utility</option><option value="blob">blob</option></select></div>
          </div>
        </div>
        <div class="field">
          <label class="field-label">Capture source</label>
          <div class="segmented" role="radiogroup" aria-label="Capture source">
            <label class="seg-opt"><input type="radio" name="ac-mode" value="fetch" checked><span>${icon('globe')} Fetch from node (read-only GET)</span></label>
            <label class="seg-opt"><input type="radio" name="ac-mode" value="manual"><span>${icon('upload')} Manual upload</span></label>
          </div>
        </div>
        <div id="ac-fetch-fields" class="stack-sm">
          <div class="field"><label class="field-label" for="ac-key">Contract instance id / key <span class="req">*</span></label><input class="input mono" id="ac-key" type="text" placeholder="e.g. DPZS3nmaS8XRqLufy3cq4t2DWkfG8k22gi8jcbykRzAH" autocomplete="off" spellcheck="false"><p class="hint">Base58 contract instance id or contract key (code hash + params).</p></div>
          <div class="field"><label class="field-label" for="ac-node">Node WS command URL</label><input class="input mono" id="ac-node" type="text" value="${esc(defaultNodeUrl)}" spellcheck="false"><p class="hint">Read-only GET only. Never point capture at a node you do not control for mutation — capture performs no writes.</p></div>
        </div>
        <div id="ac-manual-fields" class="stack-sm" hidden>
          <div class="form-grid">
            <div class="field"><label class="field-label" for="ac-wasm-file">WASM file</label><input class="input" id="ac-wasm-file" type="file" accept=".wasm,application/wasm"><p class="hint">Or pick an existing contract artifact below.</p></div>
            <div class="field"><label class="field-label" for="ac-artifact">Existing artifact <span class="field-optional">optional</span></label><select class="select" id="ac-artifact"><option value="">— none —</option>${presets.map((c) => `<option value="${esc(c.id)}">${esc(c.name || c.id)} · ${esc(c.kind || 'contract')}</option>`).join('')}</select></div>
          </div>
          <div class="field"><label class="field-label" for="ac-params">Parameters hex <span class="field-optional">optional</span></label><input class="input mono" id="ac-params" type="text" placeholder="hex-encoded params (e.g. 32-byte verifying key)" autocomplete="off" spellcheck="false"></div>
          <div class="field"><label class="field-label" for="ac-state">State hex <span class="field-optional">optional</span></label><textarea class="textarea mono" id="ac-state" rows="2" placeholder="hex-encoded state bytes" spellcheck="false"></textarea></div>
        </div>
        <div class="form-grid">
          <div class="field"><label class="field-label" for="ac-label">Version label <span class="field-optional">optional</span></label><input class="input" id="ac-label" type="text" placeholder="e.g. live capture 2026-12-26" autocomplete="off"></div>
          <div class="field"><label class="field-label" for="ac-notes">Notes <span class="field-optional">optional</span></label><input class="input" id="ac-notes" type="text" placeholder="provenance / purpose" autocomplete="off"></div>
        </div>
        <div id="ac-error" hidden></div>
      </form>`,
      footer: `<span class="foot-note">${icon('lock')} Capture is GET-only: no PUT, UPDATE or DELETE is sent to the node.</span><button class="btn btn-secondary" type="button" data-ac-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="asset-capture-form" id="ac-submit">${icon('globe')} Capture</button>`,
      onMount: (m) => {
        const errBox = m.el.querySelector('#ac-error');
        const showErr = (msg) => { errBox.hidden = false; errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Capture failed</span>${esc(msg)}</div></div>`; };
        const assetSel = m.el.querySelector('#ac-asset');
        const newFields = m.el.querySelector('#ac-new-asset-fields');
        const syncAsset = () => { newFields.hidden = assetSel.value !== '__new__'; };
        assetSel.addEventListener('change', syncAsset);
        syncAsset();
        const syncMode = () => {
          const mode = (m.el.querySelector('input[name="ac-mode"]:checked') || {}).value || 'fetch';
          m.el.querySelector('#ac-fetch-fields').hidden = mode !== 'fetch';
          m.el.querySelector('#ac-manual-fields').hidden = mode !== 'manual';
        };
        m.el.querySelectorAll('input[name="ac-mode"]').forEach((r) => r.addEventListener('change', syncMode));
        syncMode();
        m.el.querySelector('[data-ac-cancel]').addEventListener('click', () => m.close());
        m.el.querySelector('#asset-capture-form').addEventListener('submit', async (e) => {
          e.preventDefault();
          errBox.hidden = true;
          const mode = (m.el.querySelector('input[name="ac-mode"]:checked') || {}).value || 'fetch';
          const body = {};
          if (assetSel.value === '__new__') {
            const name = m.el.querySelector('#ac-new-name').value.trim();
            if (!name) { showErr('A name is required for the new asset.'); return; }
            body.name = name;
            body.kind = m.el.querySelector('#ac-new-kind').value;
          } else if (assetSel.value) {
            body.asset_id = assetSel.value;
          }
          if (mode === 'fetch') {
            const key = m.el.querySelector('#ac-key').value.trim();
            if (!key) { showErr('Contract instance id / key is required for a node fetch.'); return; }
            body.contract_key = key;
            const node = m.el.querySelector('#ac-node').value.trim();
            if (node) body.node_url = node;
          } else {
            const file = m.el.querySelector('#ac-wasm-file').files && m.el.querySelector('#ac-wasm-file').files[0];
            if (file) {
              try { body.wasm_base64 = await fileToBase64(file); } catch { showErr('Could not read the WASM file.'); return; }
            } else if (m.el.querySelector('#ac-artifact').value) {
              body.artifact_id = m.el.querySelector('#ac-artifact').value;
            } else {
              showErr('Manual upload needs a WASM file or an existing artifact.');
              return;
            }
            const params = m.el.querySelector('#ac-params').value.trim();
            const stateHex = m.el.querySelector('#ac-state').value.replace(/\s+/g, '');
            if (params) body.params_hex = params;
            if (stateHex) body.state_hex = stateHex;
          }
          const label = m.el.querySelector('#ac-label').value.trim();
          const notes = m.el.querySelector('#ac-notes').value.trim();
          if (label) body.label = label;
          if (notes) body.notes = notes;
          await withBusy(m.el.querySelector('#ac-submit'), 'Capturing…', async () => {
            try {
              const res = await api.post('/api/assets/capture', body);
              const ver = (res && res.version) || {};
              const dep = (res && res.deployment) || {};
              const verif = asObject(res && res.verification);
              const keyMatch = verif.key_match === true ? ' · key verified' : (verif.key_match === false ? ' · key mismatch warning' : '');
              invalidateAssetIndex();
              toast({ type: 'success', title: 'Real-world contract captured', message: `${ver.source || 'captured'} version ${ver.id ? shortId(ver.id, 14) : ''} · deployment ${dep.id ? shortId(dep.id, 14) : ''}${keyMatch}`, timeout: 6500 });
              m.close();
              if (typeof onDone === 'function') onDone(res);
            } catch (err) { showErr(err.message || 'Could not capture the contract.'); }
          });
        });
      },
    });
    return modal;
  }).catch((err) => toast({ type: 'error', title: 'Could not prepare capture form', message: err.message || 'Unknown error' }));
}

function openAssetImportModal({ assetId = '', versionId = '', deploymentId = '', onDone = null } = {}) {
  Promise.all([
    api.get('/api/assets').catch(() => ({ assets: [] })),
    api.get('/api/testnets').catch(() => []),
  ]).then(async ([assetsRes, tns]) => {
    const assets = safeArray(assetsRes && assetsRes.assets ? assetsRes.assets : assetsRes);
    const testnets = safeArray(tns).filter((t) => t && t.id);
    const running = testnets.filter((t) => t.status === 'running');
    let detail = null;
    async function loadDetail(id) {
      if (!id) { detail = null; return; }
      try { detail = await api.get(`/api/assets/${enc(id)}`); } catch { detail = null; }
    }
    if (assetId) await loadDetail(assetId);
    const modal = openModal({
      kicker: 'IMPORT TO LAB TESTNET',
      title: 'Import an asset version into a lab testnet',
      subtitle: 'The version is registered as a contract artifact and imported onto every node of a lab testnet (a fresh 1-gateway + 2-peer testnet by default). A lab deployment is recorded. The live node on :7509 is never touched.',
      size: 'lg',
      body: `<form id="asset-import-form" class="stack-sm" novalidate>
        <div class="form-grid">
          <div class="field"><label class="field-label" for="ai-asset">Asset <span class="req">*</span></label><select class="select" id="ai-asset"><option value="">Select an asset…</option>${assets.map((a) => `<option value="${esc(a.id)}"${a.id === assetId ? ' selected' : ''}>${esc(a.name || a.id)} · ${esc(a.kind || 'asset')}</option>`).join('')}</select></div>
          <div class="field"><label class="field-label" for="ai-target">Version / deployment <span class="req">*</span></label><select class="select" id="ai-target" disabled><option value="">Pick an asset first…</option></select></div>
        </div>
        <div class="form-grid">
          <div class="field"><label class="field-label" for="ai-testnet">Lab testnet</label><select class="select" id="ai-testnet"><option value="">Create a fresh lab testnet (1 gateway + 2 peers)</option>${running.map((t) => `<option value="${esc(t.id)}">${esc(t.name || t.id)} · running · ${safeArray(t.nodes).length} node(s)</option>`).join('')}</select><p class="hint">Only running lab testnets are listed. At most 3 lab testnets may run at once (agent/asset limit).</p></div>
          <div class="field"><label class="field-label" for="ai-name">Instance name <span class="field-optional">optional</span></label><input class="input" id="ai-name" type="text" placeholder="e.g. retest fixed version" autocomplete="off"></div>
        </div>
        <div id="ai-error" hidden></div>
      </form>`,
      footer: `<span class="foot-note">${icon('info')} Importing takes a few seconds (contract PUT on every node).</span><button class="btn btn-secondary" type="button" data-ai-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="asset-import-form" id="ai-submit">${icon('network')} Import to lab testnet</button>`,
      onMount: (m) => {
        const errBox = m.el.querySelector('#ai-error');
        const showErr = (msg) => { errBox.hidden = false; errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Import failed</span>${esc(msg)}</div></div>`; };
        const assetSel = m.el.querySelector('#ai-asset');
        const targetSel = m.el.querySelector('#ai-target');
        const fillTargets = (prefV, prefD) => {
          if (!detail) { targetSel.disabled = true; targetSel.innerHTML = '<option value="">Pick an asset first…</option>'; return; }
          const versions = safeArray(detail.versions);
          const deps = safeArray(detail.deployments);
          const opts = [];
          for (const v of versions) opts.push(`<option value="v:${esc(v.id)}"${prefV === v.id ? ' selected' : ''}>version · ${esc(v.label || v.id)} · ${esc(v.source || '')}${v.artifact_id ? ' · ' + esc(v.artifact_id) : ''}</option>`);
          for (const d of deps) opts.push(`<option value="d:${esc(d.id)}"${prefD === d.id ? ' selected' : ''}>deployment · ${esc(d.environment || '')} · ${esc(d.contract_key || d.instance_id || d.id)}</option>`);
          targetSel.disabled = !opts.length;
          targetSel.innerHTML = opts.length ? opts.join('') : '<option value="">No versions/deployments — add a version first</option>';
        };
        assetSel.addEventListener('change', async () => {
          await loadDetail(assetSel.value);
          fillTargets(versionId, deploymentId);
        });
        fillTargets(versionId, deploymentId);
        const initialTarget = versionId ? `v:${versionId}` : (deploymentId ? `d:${deploymentId}` : '');
        if (initialTarget && Array.from(targetSel.options).some((o) => o.value === initialTarget)) targetSel.value = initialTarget;
        m.el.querySelector('[data-ai-cancel]').addEventListener('click', () => m.close());
        m.el.querySelector('#asset-import-form').addEventListener('submit', async (e) => {
          e.preventDefault();
          errBox.hidden = true;
          const aid = assetSel.value;
          const tv = targetSel.value;
          if (!aid) { showErr('Select an asset.'); return; }
          if (!tv) { showErr('Select a version or deployment to import.'); return; }
          const body = { all_nodes: true };
          if (tv.startsWith('v:')) body.version_id = tv.slice(2); else body.deployment_id = tv.slice(2);
          const tn = m.el.querySelector('#ai-testnet').value;
          if (tn) { body.testnet_id = tn; body.create_testnet = false; } else { body.create_testnet = true; }
          const nm = m.el.querySelector('#ai-name').value.trim();
          if (nm) body.name = nm;
          await withBusy(m.el.querySelector('#ai-submit'), 'Importing…', async () => {
            try {
              const res = await api.post(`/api/assets/${enc(aid)}/import`, body);
              const tnId = (res && res.testnet && res.testnet.id) || '';
              const instId = (res && res.instance && res.instance.id) || '';
              const depId = (res && res.deployment && res.deployment.id) || '';
              invalidateAssetIndex();
              toast({ type: 'success', title: 'Imported to lab testnet', message: `testnet ${tnId ? shortId(tnId, 14) : '—'} · instance ${instId ? shortId(instId, 14) : '—'} · deployment ${depId ? shortId(depId, 14) : '—'}`, timeout: 6500 });
              m.close();
              if (typeof onDone === 'function') onDone(res);
            } catch (err) { showErr(err.message || 'Could not import the asset version.'); }
          });
        });
      },
    });
    return modal;
  }).catch((err) => toast({ type: 'error', title: 'Could not prepare import form', message: err.message || 'Unknown error' }));
}

function openAddVersionModal(asset, onDone) {
  Promise.all([api.get('/api/contracts').catch(() => [])]).then(([contracts]) => {
    const presets = safeArray(contracts).filter((c) => c && c.id);
    openModal({
      kicker: 'ASSET VERSION',
      title: `Add a version to ${assetNameOf(asset)}`,
      subtitle: 'A version is a concrete contract build: WASM or a reference to an existing artifact/preset, plus parameters and default state. Sources: preset, lab, reconstructed, real_world, fixed, uploaded.',
      size: 'lg',
      body: `<form id="av-form" class="stack-sm" novalidate>
        <div class="form-grid">
          <div class="field"><label class="field-label" for="av-label">Label</label><input class="input" id="av-label" type="text" placeholder="e.g. reference fix (eviction guard)" autocomplete="off"></div>
          <div class="field"><label class="field-label" for="av-source">Source</label><select class="select" id="av-source">${ASSET_SOURCES.map((s) => `<option value="${s}"${s === 'fixed' ? ' selected' : ''}>${esc(assetSourceMeta(s).label)} (${esc(s)})</option>`).join('')}</select></div>
        </div>
        <div class="field"><label class="field-label" for="av-artifact">Artifact / preset <span class="field-optional">optional</span></label><select class="select" id="av-artifact"><option value="">— upload a WASM file below —</option>${presets.map((c) => `<option value="${esc(c.id)}">${esc(c.name || c.id)} · ${esc(c.kind || 'contract')}</option>`).join('')}</select><p class="hint">Reuse an already-imported artifact (presets are listed), or upload a WASM file instead.</p></div>
        <div class="field"><label class="field-label" for="av-wasm">WASM file <span class="field-optional">optional</span></label><input class="input" id="av-wasm" type="file" accept=".wasm,application/wasm"><p class="hint">Provide either the artifact/preset or a WASM file. Max 16 MiB.</p></div>
        <div class="form-grid">
          <div class="field"><label class="field-label" for="av-params">Parameters hex <span class="field-optional">optional</span></label><input class="input mono" id="av-params" type="text" placeholder="hex-encoded params" autocomplete="off" spellcheck="false"></div>
          <div class="field"><label class="field-label" for="av-state">Default state hex <span class="field-optional">optional</span></label><input class="input mono" id="av-state" type="text" placeholder="hex-encoded state (optional)" autocomplete="off" spellcheck="false"><p class="hint">Large states may be pasted in full; empty uses the artifact default.</p></div>
        </div>
        <div class="field"><label class="field-label" for="av-notes">Notes <span class="field-optional">optional</span></label><textarea class="textarea" id="av-notes" rows="2" placeholder="provenance, patch description, commit…"></textarea></div>
        <div id="av-error" hidden></div>
      </form>`,
      footer: `<span class="foot-note">${icon('info')} Versions are content-addressed: identical code/params are deduplicated.</span><button class="btn btn-secondary" type="button" data-av-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="av-form" id="av-submit">${icon('upload')} Add version</button>`,
      onMount: (m) => {
        const errBox = m.el.querySelector('#av-error');
        const showErr = (msg) => { errBox.hidden = false; errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Could not add the version</span>${esc(msg)}</div></div>`; };
        m.el.querySelector('[data-av-cancel]').addEventListener('click', () => m.close());
        m.el.querySelector('#av-form').addEventListener('submit', async (e) => {
          e.preventDefault();
          errBox.hidden = true;
          const body = { source: m.el.querySelector('#av-source').value };
          const label = m.el.querySelector('#av-label').value.trim();
          if (label) body.label = label;
          const art = m.el.querySelector('#av-artifact').value;
          const file = m.el.querySelector('#av-wasm').files && m.el.querySelector('#av-wasm').files[0];
          if (file) {
            try { body.wasm_base64 = await fileToBase64(file); } catch { showErr('Could not read the WASM file.'); return; }
          } else if (art) {
            body.artifact_id = art;
          } else {
            showErr('Provide a WASM file or choose an artifact/preset.');
            return;
          }
          const params = m.el.querySelector('#av-params').value.trim();
          const stateHex = m.el.querySelector('#av-state').value.trim();
          if (params) body.params_hex = params;
          if (stateHex) body.state_hex = stateHex;
          const notes = m.el.querySelector('#av-notes').value.trim();
          if (notes) body.notes = notes;
          await withBusy(m.el.querySelector('#av-submit'), 'Adding…', async () => {
            try {
              const ver = await api.post(`/api/assets/${enc(asset.id)}/versions`, body);
              invalidateAssetIndex();
              toast({ type: 'success', title: 'Version added', message: `${ver.label || ver.id || 'version'} · ${ver.source || body.source}` });
              m.close();
              if (typeof onDone === 'function') onDone(ver);
            } catch (err) { showErr(err.message || 'Could not add the version.'); }
          });
        });
      },
    });
  }).catch((err) => toast({ type: 'error', title: 'Could not prepare version form', message: err.message || 'Unknown error' }));
}

function openAssetLinkModal(asset, others, onDone) {
  const candidates = safeArray(others).filter((a) => a && a.id && a.id !== asset.id);
  openModal({
    kicker: 'ASSET RELATION',
    title: `Link ${assetNameOf(asset)} to another asset`,
    subtitle: 'Typed relations describe how contracts work together: app → uses → utility → references → blob; depends_on, part_of and related cover the rest.',
    body: `<form id="al-form" class="stack-sm" novalidate>
      <div class="form-grid">
        <div class="field"><label class="field-label" for="al-to">Target asset <span class="req">*</span></label><select class="select" id="al-to"><option value="">Select an asset…</option>${candidates.map((a) => `<option value="${esc(a.id)}">${esc(a.name || a.id)} · ${esc(a.kind || 'asset')}</option>`).join('')}</select></div>
        <div class="field"><label class="field-label" for="al-rel">Relation</label><select class="select" id="al-rel">${ASSET_RELATIONS.map((r) => `<option value="${r.value}">${esc(r.label)} — ${esc(r.hint)}</option>`).join('')}</select></div>
      </div>
      <div class="field"><label class="field-label" for="al-note">Note <span class="field-optional">optional</span></label><input class="input" id="al-note" type="text" placeholder="why they are related" autocomplete="off"></div>
      <div id="al-error" hidden></div>
    </form>`,
    footer: `<button class="btn btn-secondary" type="button" data-al-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="al-form" id="al-submit">${icon('link')} Add relation</button>`,
    onMount: (m) => {
      const errBox = m.el.querySelector('#al-error');
      const showErr = (msg) => { errBox.hidden = false; errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Could not add relation</span>${esc(msg)}</div></div>`; };
      m.el.querySelector('[data-al-cancel]').addEventListener('click', () => m.close());
      m.el.querySelector('#al-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        errBox.hidden = true;
        const to = m.el.querySelector('#al-to').value;
        if (!to) { showErr('Select a target asset.'); return; }
        const body = { to_asset_id: to, relation: m.el.querySelector('#al-rel').value };
        const note = m.el.querySelector('#al-note').value.trim();
        if (note) body.note = note;
        await withBusy(m.el.querySelector('#al-submit'), 'Linking…', async () => {
          try {
            await api.post(`/api/assets/${enc(asset.id)}/links`, body);
            invalidateAssetIndex();
            toast({ type: 'success', title: 'Relation added', message: `${assetNameOf(asset)} ${body.relation} ${(candidates.find((a) => a.id === to) || {}).name || to}` });
            m.close();
            if (typeof onDone === 'function') onDone();
          } catch (err) { showErr(err.message || 'Could not add the relation.'); }
        });
      });
    },
  });
}

function openAssetLinkFindingModal(asset, onDone) {
  Promise.all([
    api.get('/api/findings').catch(() => []),
    api.get(`/api/assets/${enc(asset.id)}`).catch(() => null),
  ]).then(([findingsRes, detail]) => {
    const findings = safeArray(findingsRes);
    const versions = safeArray(detail && detail.versions);
    openModal({
      kicker: 'FINDING LINK',
      title: `Link a finding to ${assetNameOf(asset)}`,
      subtitle: 'Mark whether a finding affects this asset version (affected), was fixed by it (fixed), or is merely related.',
      body: `<form id="alf-form" class="stack-sm" novalidate>
        <div class="field"><label class="field-label" for="alf-finding">Finding <span class="req">*</span></label><select class="select" id="alf-finding"><option value="">Select a finding…</option>${findings.map((f) => `<option value="${esc(f.id)}">${esc((f.code ? f.code + ' · ' : '') + truncate(f.title || f.id, 80))} · ${esc(f.status || '')}</option>`).join('')}</select></div>
        <div class="form-grid">
          <div class="field"><label class="field-label" for="alf-role">Role</label><select class="select" id="alf-role">${FINDING_ASSET_ROLES.map((r) => `<option value="${r}">${esc(FINDING_ASSET_ROLE_META[r].label)} (${esc(r)})</option>`).join('')}</select></div>
          <div class="field"><label class="field-label" for="alf-version">Version <span class="field-optional">optional</span></label><select class="select" id="alf-version"><option value="">— any / unspecified —</option>${versions.map((v) => `<option value="${esc(v.id)}">${esc(v.label || v.id)} · ${esc(v.source || '')}</option>`).join('')}</select></div>
        </div>
        <div id="alf-error" hidden></div>
      </form>`,
      footer: `<button class="btn btn-secondary" type="button" data-alf-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="alf-form" id="alf-submit">${icon('link')} Link finding</button>`,
      onMount: (m) => {
        const errBox = m.el.querySelector('#alf-error');
        const showErr = (msg) => { errBox.hidden = false; errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Could not link finding</span>${esc(msg)}</div></div>`; };
        m.el.querySelector('[data-alf-cancel]').addEventListener('click', () => m.close());
        m.el.querySelector('#alf-form').addEventListener('submit', async (e) => {
          e.preventDefault();
          errBox.hidden = true;
          const fid = m.el.querySelector('#alf-finding').value;
          if (!fid) { showErr('Select a finding.'); return; }
          const body = { finding_id: fid, role: m.el.querySelector('#alf-role').value };
          const vid = m.el.querySelector('#alf-version').value;
          if (vid) body.version_id = vid;
          await withBusy(m.el.querySelector('#alf-submit'), 'Linking…', async () => {
            try {
              await api.post(`/api/assets/${enc(asset.id)}/findings`, body);
              invalidateAssetIndex();
              toast({ type: 'success', title: 'Finding linked', message: `${fid} → ${assetNameOf(asset)} (${body.role})` });
              m.close();
              if (typeof onDone === 'function') onDone();
            } catch (err) { showErr(err.message || 'Could not link the finding.'); }
          });
        });
      },
    });
  }).catch((err) => toast({ type: 'error', title: 'Could not prepare link form', message: err.message || 'Unknown error' }));
}

function openRetestFixModal(finding, findingAssets, onDone) {
  Promise.all([
    api.get('/api/assets').catch(() => ({ assets: [] })),
    api.get('/api/testnets').catch(() => []),
    loadAssetIndex().catch(() => ({})),
  ]).then(async ([assetsRes, tns]) => {
    const assets = safeArray(assetsRes && assetsRes.assets ? assetsRes.assets : assetsRes);
    const runningTns = safeArray(tns).filter((t) => t && t.id && t.status === 'running');
    const linkedIds = new Set();
    for (const l of safeArray(findingAssets)) { const aid = (l.link && l.link.asset_id) || (l.asset && l.asset.id); if (aid) linkedIds.add(aid); }
    for (const aid of safeArray(finding.asset_ids)) linkedIds.add(aid);
    // Fetch details for linked assets so their versions/deployments can be offered first.
    const linkedDetails = [];
    for (const aid of linkedIds) {
      try { linkedDetails.push(await api.get(`/api/assets/${enc(aid)}`)); } catch { /* skip */ }
    }
    const targetOptions = [];
    for (const d of linkedDetails) {
      const a = d.asset || { id: '', name: '' };
      for (const v of safeArray(d.versions)) targetOptions.push({ value: `version_id:${v.id}`, label: `version · ${a.name || a.id} · ${v.label || v.id} · ${v.source || ''}`, group: 'Linked to this finding' });
      for (const dep of safeArray(d.deployments)) targetOptions.push({ value: `deployment_id:${dep.id}`, label: `deployment · ${a.name || a.id} · ${dep.environment || ''} · ${dep.contract_key || dep.instance_id || dep.id}`, group: 'Linked to this finding' });
    }
    const optGroups = (groupName, opts) => opts.length ? `<optgroup label="${esc(groupName)}">${opts.map((o) => `<option value="${esc(o.value)}">${esc(o.label)}</option>`).join('')}</optgroup>` : '';
    const linkedSet = new Set(targetOptions.map((o) => o.value));
    const otherOpts = [];
    for (const a of assets) {
      if (linkedIds.has(a.id)) continue;
      const idPart = a.id;
      otherOpts.push({ value: `asset_id:${idPart}`, label: `asset · ${a.name || a.id} · ${a.kind || 'asset'}` });
    }
    openModal({
      kicker: 'FIX / REGRESSION RETEST',
      title: `Retest ${finding.code || shortId(finding.id, 14)} against a version`,
      subtitle: 'The oracle vector of this finding is re-run against a fresh lab instance of the chosen asset version. Pick a fixed/uploaded/real-world version to verify a fix, or the affected version to reproduce. The verdict is applied to the finding.',
      size: 'lg',
      body: `<form id="rf-form" class="stack-sm" novalidate>
        <div class="field"><label class="field-label" for="rf-target">Target version / deployment <span class="req">*</span></label><select class="select" id="rf-target">
          ${linkedDetails.length ? optGroups('Linked to this finding', targetOptions) : ''}
          ${targetOptions.length ? '' : '<option value="">No linked assets — choose an asset below</option>'}
          ${optGroups('Other assets (uses default version)', otherOpts)}
        </select><p class="hint">A fresh lab testnet + instance is created for the retest unless you pick an existing running lab testnet below. The finding's affected version is used when no linked asset has a version.</p></div>
        <div class="form-grid">
          <div class="field"><label class="field-label" for="rf-testnet">Lab testnet <span class="field-optional">optional</span></label><select class="select" id="rf-testnet"><option value="">Create a fresh lab testnet (default)</option>${runningTns.map((t) => `<option value="${esc(t.id)}">${esc(t.name || t.id)} · running</option>`).join('')}</select></div>
          <div class="field"><label class="field-label" for="rf-notes">Notes <span class="field-optional">optional</span></label><input class="input" id="rf-notes" type="text" placeholder="e.g. verify the eviction-guard fix" autocomplete="off"></div>
        </div>
        <div id="rf-error" hidden></div>
      </form>`,
      footer: `<span class="foot-note">${icon('info')} Fix retests run the finding's oracle on a fresh lab instance; the live node is never touched.</span><button class="btn btn-secondary" type="button" data-rf-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="rf-form" id="rf-submit">${icon('check')} Start fix retest</button>`,
      onMount: (m) => {
        const errBox = m.el.querySelector('#rf-error');
        const showErr = (msg) => { errBox.hidden = false; errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Could not start the retest</span>${esc(msg)}</div></div>`; };
        m.el.querySelector('[data-rf-cancel]').addEventListener('click', () => m.close());
        m.el.querySelector('#rf-form').addEventListener('submit', async (e) => {
          e.preventDefault();
          errBox.hidden = true;
          const tv = m.el.querySelector('#rf-target').value;
          if (!tv) { showErr('Select a target version, deployment or asset.'); return; }
          const body = { mode: 'fix' };
          const idx = tv.indexOf(':');
          body[tv.slice(0, idx)] = tv.slice(idx + 1);
          const tn = m.el.querySelector('#rf-testnet').value;
          if (tn) body.testnet_id = tn;
          const notes = m.el.querySelector('#rf-notes').value.trim();
          if (notes) body.notes = notes;
          await withBusy(m.el.querySelector('#rf-submit'), 'Starting…', async () => {
            try {
              const res = await api.post(`/api/findings/${enc(finding.id)}/retests`, body);
              const r = (res && res.retest) || res || {};
              toast({ type: 'success', title: res && res.created === false ? 'Active retest reused' : 'Fix retest started', message: `retest ${r.id ? shortId(r.id, 16) : ''} · ${r.mode || 'fix'} · ${r.status || 'pending'}`, timeout: 6000 });
              m.close();
              if (typeof onDone === 'function') onDone(r);
            } catch (err) { showErr(err.message || 'Could not start the retest.'); }
          });
        });
      },
    });
  }).catch((err) => toast({ type: 'error', title: 'Could not prepare retest form', message: err.message || 'Unknown error' }));
}

function openFindingLinkAssetModal(finding, onDone) {
  Promise.all([
    api.get('/api/assets').catch(() => ({ assets: [] })),
    api.get('/api/findings/' + enc(finding.id)).catch(() => null),
  ]).then(([assetsRes, fdRes]) => {
    const assets = safeArray(assetsRes && assetsRes.assets ? assetsRes.assets : assetsRes);
    const linked = new Set(safeArray(fdRes && fdRes.assets).map((l) => (l.link && l.link.asset_id) || (l.asset && l.asset.id)).filter(Boolean));
    const candidates = assets.filter((a) => !linked.has(a.id));
    openModal({
      kicker: 'LINK CONTRACT ASSET',
      title: 'Link an asset to this finding',
      subtitle: 'Choose the contract asset this finding affects (or that fixes it) and optionally the specific version/deployment.',
      body: `<form id="fla-form" class="stack-sm" novalidate>
        <div class="field"><label class="field-label" for="fla-asset">Asset <span class="req">*</span></label><select class="select" id="fla-asset"><option value="">Select an asset…</option>${candidates.map((a) => `<option value="${esc(a.id)}">${esc(a.name || a.id)} · ${esc(a.kind || 'asset')}</option>`).join('')}</select>${candidates.length ? '' : '<p class="hint">Every registered asset is already linked to this finding (or none exist yet).</p>'}</div>
        <div class="form-grid">
          <div class="field"><label class="field-label" for="fla-role">Role</label><select class="select" id="fla-role">${FINDING_ASSET_ROLES.map((r) => `<option value="${r}">${esc(FINDING_ASSET_ROLE_META[r].label)} (${esc(r)})</option>`).join('')}</select></div>
          <div class="field"><label class="field-label" for="fla-version">Version <span class="field-optional">optional</span></label><select class="select" id="fla-version"><option value="">— any / unspecified —</option></select></div>
        </div>
        <div id="fla-error" hidden></div>
      </form>`,
      footer: `<button class="btn btn-secondary" type="button" data-fla-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="fla-form" id="fla-submit">${icon('link')} Link asset</button>`,
      onMount: (m) => {
        const errBox = m.el.querySelector('#fla-error');
        const showErr = (msg) => { errBox.hidden = false; errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Could not link asset</span>${esc(msg)}</div></div>`; };
        const assetSel = m.el.querySelector('#fla-asset');
        const verSel = m.el.querySelector('#fla-version');
        async function loadVersions() {
          verSel.innerHTML = '<option value="">— any / unspecified —</option>';
          if (!assetSel.value) return;
          try {
            const d = await api.get(`/api/assets/${enc(assetSel.value)}`);
            verSel.innerHTML += safeArray(d && d.versions).map((v) => `<option value="${esc(v.id)}">${esc(v.label || v.id)} · ${esc(v.source || '')}</option>`).join('');
          } catch { /* ignore */ }
        }
        assetSel.addEventListener('change', loadVersions);
        m.el.querySelector('[data-fla-cancel]').addEventListener('click', () => m.close());
        m.el.querySelector('#fla-form').addEventListener('submit', async (e) => {
          e.preventDefault();
          errBox.hidden = true;
          const aid = assetSel.value;
          if (!aid) { showErr('Select an asset.'); return; }
          const body = { finding_id: finding.id, role: m.el.querySelector('#fla-role').value };
          if (verSel.value) body.version_id = verSel.value;
          await withBusy(m.el.querySelector('#fla-submit'), 'Linking…', async () => {
            try {
              await api.post(`/api/assets/${enc(aid)}/findings`, body);
              invalidateAssetIndex();
              refreshShell();
              toast({ type: 'success', title: 'Asset linked', message: `${finding.code || shortId(finding.id, 12)} → ${(assetFor(aid) || {}).name || aid} (${body.role})` });
              m.close();
              if (typeof onDone === 'function') onDone();
            } catch (err) { showErr(err.message || 'Could not link the asset.'); }
          });
        });
      },
    });
  }).catch((err) => toast({ type: 'error', title: 'Could not prepare link form', message: err.message || 'Unknown error' }));
}

async function startCleanRoomRetest(finding, onDone) {
  const ok = await confirmDialog({
    kicker: 'CLEAN-ROOM RETEST',
    title: 'Start an independent clean-room retest?',
    message: 'A restricted loophole-retester agent is spawned for this finding. It sees only the retest context (prepared lab target, target vector, evidence and rules) — never this finding\'s title, summary, severity or report. It must reproduce or refute the issue on a fresh lab instance, run a negative/baseline control and record its own verdict (reproduced, fixed or inconclusive). The verdict is applied to this finding.',
    confirmLabel: 'Start clean-room retest',
    cancelLabel: 'Cancel',
    note: 'This may take a few minutes and uses the configured LLM.',
  });
  if (!ok) return;
  try {
    const res = await api.post(`/api/findings/${enc(finding.id)}/retests`, { mode: 'clean_room' });
    const r = (res && res.retest) || res || {};
    toast({ type: 'success', title: res && res.created === false ? 'Active clean-room retest reused' : 'Clean-room retest started', message: `retest ${r.id ? shortId(r.id, 16) : ''} · ${r.mode || 'clean_room'} · ${r.status || 'pending'}`, timeout: 6000 });
    if (typeof onDone === 'function') onDone(r);
  } catch (err) {
    toast({ type: 'error', title: 'Could not start clean-room retest', message: err.message || 'Unknown error' });
  }
}

function openRetestTranscriptModal(retestId) {
  const modal = openModal({
    kicker: 'CLEAN-ROOM TRANSCRIPT',
    title: 'Retester agent transcript',
    subtitle: `Transcript of the restricted retester agent for retest ${retestId}. Tool calls and results are shown as they were recorded; the prompt names no finding details.`,
    size: 'xl',
    body: `<div id="rt-body"><div class="sk sk-panel" style="height:160px"></div></div>`,
    footer: `<span class="foot-note">${icon('lock')} Clean-room: the agent works only from retest_context.</span><button class="btn btn-secondary" type="button" data-rt-close>Close</button>`,
    onMount: async (m) => {
      const bodyEl = m.el.querySelector('#rt-body');
      m.el.querySelector('[data-rt-close]').addEventListener('click', () => m.close());
      try {
        const res = await api.get(`/api/retests/${enc(retestId)}/transcript`);
        if (!res || res.available === false || res.transcript == null) {
          bodyEl.innerHTML = `<div class="empty empty--inline"><div class="empty-icon">${icon('terminal')}</div><div class="empty-title">No transcript available yet</div><p class="empty-text">${esc((res && (res.error || res.note)) || 'The retester agent has not produced messages yet (or the sidecar hub is unavailable). Try again when the retest is running or completed.')}</p></div>`;
          return;
        }
        bodyEl.innerHTML = `<div class="retest-transcript-meta-row">${icon('cpu')} agent ${esc(shortId(res.agent_id || '', 16))} · retest ${esc(shortId(res.retest_id || retestId, 16))}</div>${retestTranscriptHTML(res.transcript)}`;
      } catch (err) {
        bodyEl.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Could not load transcript</span>${esc(err.message || 'Unknown error')}</div></div>`;
      }
    },
  });
  return modal;
}

async function pageAssets(view, token) {
  const q = (sel) => view.querySelector(sel);
  const filters = {
    q: state.route.query.q || '',
    kind: ASSET_KINDS.includes(state.route.query.kind) ? state.route.query.kind : 'all',
  };
  let all = [];

  view.innerHTML = `${pageHead({
    kicker: 'CONTRACT ASSETS',
    title: 'Contract assets',
    sub: 'Contract-type assets (app, utility, blob) with versions, deployments, relations and linked findings & retests. Real-world contracts are captured read-only from a node or uploaded manually; any version can be imported into a lab testnet and retested.',
    actions: `<button class="btn btn-sm btn-secondary" type="button" id="assets-refresh-btn">${icon('refresh')} Refresh</button><button class="btn btn-sm btn-secondary" type="button" id="assets-capture-btn">${icon('globe')} Capture real</button><button class="btn btn-sm btn-primary" type="button" id="assets-register-btn">${icon('plus')} Register asset</button>`,
  })}
  <div class="filter-bar reveal">
    <div class="filter-search">${icon('search')}<input class="input" id="assets-search" type="search" placeholder="Search name, id, description, tag…" aria-label="Search assets" value="${esc(filters.q)}" autocomplete="off" spellcheck="false"></div>
    <span class="spacer" style="flex:1"></span>
    <span class="result-count" id="assets-count" aria-live="polite">loading…</span>
  </div>
  <div class="chips-scroll reveal" id="assets-kind-chips" style="margin-bottom:14px" role="group" aria-label="Filter by asset kind"></div>
  <div id="assets-body"><div class="asset-card-grid">${Array.from({ length: 6 }, () => '<div class="sk" style="height:190px;border-radius:14px"></div>').join('')}</div></div>`;

  const searchInput = q('#assets-search');
  const chipsEl = q('#assets-kind-chips');
  const bodyEl = q('#assets-body');
  const countEl = q('#assets-count');

  function renderChips() {
    const counts = {};
    for (const a of all) counts[a.kind] = (counts[a.kind] || 0) + 1;
    const chips = [{ key: 'all', label: 'All assets', count: all.length, icon: 'layers' }].concat(ASSET_KINDS.map((k) => ({ key: k, label: assetKindMeta(k).label, count: counts[k] || 0, icon: assetKindMeta(k).icon })));
    chipsEl.innerHTML = chips.map((c) => `<button class="chip${filters.kind === c.key ? ' is-active' : ''}" type="button" data-asset-kind="${c.key}" aria-pressed="${filters.kind === c.key}">${icon(c.icon)}<span>${esc(c.label)}</span><span class="chip-count">${c.count}</span></button>`).join('');
  }

  function renderBody() {
    const needle = filters.q.trim().toLowerCase();
    const items = all.filter((a) => {
      if (filters.kind !== 'all' && a.kind !== filters.kind) return false;
      if (!needle) return true;
      const hay = [a.id, a.name, a.kind, a.description, ...safeArray(a.tags)].join(' ').toLowerCase();
      return needle.split(/\s+/).every((part) => hay.includes(part));
    }).sort((a, b) => ASSET_KINDS.indexOf(a.kind) - ASSET_KINDS.indexOf(b.kind) || String(a.name || '').localeCompare(String(b.name || '')));
    countEl.textContent = `${items.length} of ${all.length} asset${all.length === 1 ? '' : 's'}`;
    if (!all.length) {
      bodyEl.innerHTML = `<div class="panel">${emptyState({ iconName: 'layers', title: 'No contract assets registered', text: 'Register an asset or capture a real-world contract to start tracking versions, deployments and findings.', actions: [{ label: 'Register asset', icon: 'plus', attrs: 'data-assets-empty-register' }, { label: 'Capture real contract', variant: 'btn-secondary', icon: 'globe', attrs: 'data-assets-empty-capture' }] })}</div>`;
      return;
    }
    if (!items.length) {
      bodyEl.innerHTML = `<div class="panel">${emptyState({ iconName: 'filter', title: 'No assets match these filters', text: 'Try another kind, clear the search, or show all assets.', actions: [{ label: 'Clear filters', icon: 'x', attrs: 'data-assets-clear' }], inline: true })}</div>`;
      return;
    }
    bodyEl.innerHTML = `<div class="asset-card-grid reveal">${items.map(assetCardHTML).join('')}</div>`;
  }

  async function load() {
    try {
      const res = await api.get('/api/assets');
      if (!isCurrent(token)) return;
      all = safeArray(res && res.assets ? res.assets : res);
      setAssetIndex(all);
      renderChips();
      renderBody();
    } catch (err) {
      if (!isCurrent(token)) return;
      all = [];
      bodyEl.innerHTML = `<div class="panel">${errorState(err, { title: 'Could not load contract assets', hint: 'The API server may still be starting.' })}</div>`;
      bindRetry(bodyEl, () => load());
      countEl.textContent = '—';
    }
  }

  searchInput.addEventListener('input', debounce(() => { filters.q = searchInput.value; renderBody(); }, 120));
  chipsEl.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-asset-kind]');
    if (!btn) return;
    filters.kind = btn.getAttribute('data-asset-kind') || 'all';
    renderChips(); renderBody();
  });
  q('#assets-refresh-btn').addEventListener('click', async (e) => { const b = e.currentTarget; await withBusy(b, 'Refreshing…', () => load()); });
  q('#assets-register-btn').addEventListener('click', () => openRegisterAssetModal(() => load()));
  q('#assets-capture-btn').addEventListener('click', () => openAssetCaptureModal({ onDone: () => load() }));
  const clearFilters = () => { filters.q = ''; filters.kind = 'all'; searchInput.value = ''; renderChips(); renderBody(); };
  bodyEl.addEventListener('click', (e) => {
    const imp = e.target.closest('[data-asset-import]');
    if (imp) { openAssetImportModal({ assetId: imp.getAttribute('data-asset-import'), onDone: () => load() }); return; }
    const cap = e.target.closest('[data-asset-capture]');
    if (cap) { openAssetCaptureModal({ assetId: cap.getAttribute('data-asset-capture'), onDone: () => load() }); return; }
    if (e.target.closest('[data-assets-clear]')) { clearFilters(); return; }
    if (e.target.closest('[data-assets-empty-register]')) { openRegisterAssetModal(() => load()); return; }
    if (e.target.closest('[data-assets-empty-capture]')) { openAssetCaptureModal({ onDone: () => load() }); return; }
  });
  state.pageEventHandler = (ev) => {
    if (ev && ['asset', 'finding', 'retest'].includes(ev.kind)) {
      if (ev.kind === 'asset' || ev.kind === 'retest') invalidateAssetIndex();
      debouncedReload();
    }
  };
  const debouncedReload = debounce(() => { if (isCurrent(token)) load().catch(() => {}); }, 700);
  onLeave(() => debouncedReload.cancel());
  await load();
}

async function pageAssetDetail(view, token, assetId) {
  const q = (sel) => view.querySelector(sel);
  if (!assetId) { view.innerHTML = `<div class="panel">${errorState(new Error('No asset id in the URL'), { title: 'Missing asset id', retry: false })}</div>`; return; }
  view.innerHTML = `${backLink('#/assets', 'All assets')}<div class="sk sk-panel" style="height:170px;margin-bottom:14px;border-radius:18px"></div><div class="sk sk-tall"></div>`;

  let detail = null;
  let retests = [];
  let allAssets = [];
  let loadSeq = 0;

  async function fetchDetail() {
    const d = await api.get(`/api/assets/${enc(assetId)}`);
    if (!d || !d.asset || !d.asset.id) throw new ApiError('Asset not found', 404, `/api/assets/${assetId}`);
    let rv = [];
    try {
      const res = await api.get(`/api/retests?asset_id=${enc(assetId)}&limit=50`);
      rv = safeArray(res && res.retests ? res.retests : res);
    } catch { rv = []; }
    let list = [];
    try { const res = await api.get('/api/assets'); list = safeArray(res && res.assets ? res.assets : res); } catch { list = []; }
    return { detail: d, retests: rv, assets: list };
  }

  // ---- code artifacts panel (lazy; never blocks the asset page) ----
  let assetArtifacts = [];
  let assetArtifactsTotal = 0;
  let assetArtifactsSeq = 0;
  function bindArtifactRefreshButtons(root) {
    Array.from((root || view).querySelectorAll('[data-artifact-refresh]')).forEach((b) => b.addEventListener('click', (e) => { e.preventDefault(); loadAssetArtifacts(); }));
  }
  function renderAssetArtifactsPanel() {
    const a = detail && detail.asset;
    const host = view.querySelector('#asset-artifacts-body');
    const countEl = view.querySelector('#asset-artifacts-count');
    if (countEl) countEl.textContent = `${fmtNum(assetArtifacts.length)}${assetArtifactsTotal > assetArtifacts.length ? ` of ${fmtNum(assetArtifactsTotal)}` : ''}`;
    if (!host || !a) return;
    if (!assetArtifacts.length) {
      host.innerHTML = emptyState({ iconName: 'code', title: 'No code artifacts linked yet', text: 'Attach source, decompiled code, a PoC, a patch or notes to this asset. Each artifact keeps immutable versions, a file tree and a ZIP download.', actions: [{ label: 'New artifact', icon: 'plus', href: `#/code-artifacts?new=1&asset_id=${enc(a.id)}` }, { label: 'Browse library', icon: 'code', variant: 'btn-secondary', href: `#/code-artifacts?asset_id=${enc(a.id)}` }], inline: true });
      return;
    }
    host.innerHTML = codeArtifactPanelRowsHTML(assetArtifacts);
  }
  async function loadAssetArtifacts() {
    const seq = ++assetArtifactsSeq;
    const a = detail && detail.asset;
    if (!a) return;
    try {
      const res = await api.get(codeArtifactListPath({ asset_id: a.id, limit: 200 }));
      if (seq !== assetArtifactsSeq || !isCurrent(token)) return;
      const norm = normalizeArtifactList(res);
      assetArtifacts = norm.artifacts;
      assetArtifactsTotal = norm.total;
      renderAssetArtifactsPanel();
    } catch (err) {
      if (seq !== assetArtifactsSeq || !isCurrent(token)) return;
      const host = view.querySelector('#asset-artifacts-body');
      const countEl = view.querySelector('#asset-artifacts-count');
      if (countEl) countEl.textContent = '—';
      if (!host) return;
      host.innerHTML = `<div class="empty empty--inline"><div class="empty-icon">${icon('code')}</div><div class="empty-title">Could not load code artifacts</div><p class="empty-text">${esc(err.message || 'Unknown error')}</p><div class="empty-actions"><button class="btn btn-xs btn-secondary" type="button" data-artifact-refresh>${icon('refresh')} Retry</button></div></div>`;
      bindArtifactRefreshButtons(host);
    }
  }
  const assetArtifactsSoon = debounce(() => { if (isCurrent(token)) loadAssetArtifacts(); }, 450);

  function renderAssetPage() {
    if (!detail || !detail.asset) return;
    const a = detail.asset;
    const versions = safeArray(detail.versions);
    const deployments = safeArray(detail.deployments);
    const relations = safeArray(detail.relations);
    const findings = safeArray(detail.findings);
    const counts = asObject(detail.counts);
    const relById = new Map(allAssets.map((x) => [x.id, x]));
    const relName = (id) => { const x = relById.get(id); return x ? `${x.name || id}` : shortId(id, 16); };
    const outgoing = relations.filter((r) => r.from_asset_id === a.id);
    const incoming = relations.filter((r) => r.to_asset_id === a.id && r.from_asset_id !== a.id);
    const relationRow = (r) => {
      const out = r.from_asset_id === a.id;
      const otherId = out ? r.to_asset_id : r.from_asset_id;
      return `<div class="rel-row">
        <span class="rel-dir">${out ? 'out' : 'in'}</span>
        <a class="rel-name" href="#/assets/${enc(otherId)}">${esc(relName(otherId))}</a>
        <span class="rel-tag">${esc(graphRelationLabel(r.relation))}</span>
        ${r.note ? `<span class="rel-note dim">${esc(r.note)}</span>` : ''}
        <span class="spacer"></span>
        <button class="icon-btn" type="button" data-relation-remove="${esc(r.id || '')}" title="Remove relation" aria-label="Remove relation">${icon('trash')}</button>
      </div>`;
    };
    const versionRow = (v) => `<tr>
      <td><div class="cell-main">${esc(v.label || v.id)}</div><div class="cell-sub mono">${esc(v.id)} ${copyBtn(v.id, 'Copy version id')}</div></td>
      <td>${assetSourcePill(v.source)}</td>
      <td>${v.artifact_id ? `<span class="mono" style="font-size:10.5px">${esc(v.artifact_id)}</span>` : `<span class="dim">—</span>`}</td>
      <td><div class="mono" style="font-size:10px" title="${esc(v.code_hash_hex || '')}">${esc(shortId(v.code_hash_hex || v.code_hash_b58 || '', 16) || '—')}</div>${v.params_hex ? `<div class="cell-sub mono" title="${esc(v.params_hex)}">params ${esc(shortId(v.params_hex, 16))}</div>` : ''}</td>
      <td><span class="nowrap dim" style="font-size:10px" title="${esc(fmtDateTime(v.created_at, true))}">${esc(timeAgo(v.created_at))}</span></td>
      <td><div class="row-actions"><button class="btn btn-xs btn-secondary" type="button" data-version-import="${esc(v.id)}">${icon('network')} Import</button></div></td>
    </tr>`;
    const deploymentRow = (d) => {
      const isReal = String(d.environment || '').toLowerCase() === 'real';
      return `<tr>
        <td>${pill(isReal ? 'real world' : 'lab', isReal ? 'blue' : 'cyan', { iconName: isReal ? 'globe' : 'server' })}</td>
        <td>${isReal
          ? `<div class="mono" style="font-size:10.5px">${esc(d.contract_key || '—')}</div><div class="cell-sub">${d.node_url ? esc(d.node_url) : ''}</div>`
          : `<div class="cluster" style="gap:5px">${d.testnet_id ? `<a class="tag" href="#/testnet" title="${esc(d.testnet_id)}">testnet ${esc(shortId(d.testnet_id, 10))}</a>` : ''}${d.instance_id ? `<span class="tag" title="${esc(d.instance_id)}">instance ${esc(shortId(d.instance_id, 10))}</span>` : ''}</div>`}</td>
        <td>${d.version_id ? `<span class="mono" style="font-size:10px" title="${esc(d.version_id)}">${esc(shortId(d.version_id, 14))}</span>` : '<span class="dim">—</span>'}</td>
        <td><div class="mono" style="font-size:10px" title="${esc(d.state_hash || '')}">${esc(shortId(d.state_hash || '', 14) || '—')}</div>${d.state_len != null ? `<div class="cell-sub">${esc(fmtBytes(Number(d.state_len) || 0))}</div>` : ''}</td>
        <td><span class="nowrap dim" style="font-size:10px" title="${esc(fmtDateTime(d.created_at, true))}">${esc(timeAgo(d.created_at))}</span></td>
      </tr>`;
    };

    view.innerHTML = `${backLink('#/assets', 'All assets')}
      <article class="paper reveal">
        <section class="panel fd-head">
          <div class="fd-title-row">
            <div class="fd-title-main">
              <div class="kicker">${icon('layers')} Contract asset ${a.kind ? `· ${esc(assetKindMeta(a.kind).label)}` : ''}</div>
              <h1 class="fd-title">${assetKindPill(a.kind)} ${esc(a.name || a.id)}</h1>
              <div class="fd-meta">
                <span class="meta-item">${icon('hash')} <span class="mono">${esc(a.id)}</span> ${copyBtn(a.id, 'Copy asset id')}</span>
                <span class="meta-item">${icon('clock')} updated ${esc(timeAgo(a.updated_at || a.created_at))}</span>
                ${safeArray(a.tags).map((t) => `<span class="tag">${esc(t)}</span>`).join('')}
              </div>
              ${a.description ? `<p class="fd-summary">${esc(a.description)}</p>` : ''}
            </div>
            <div class="fd-actions asset-actions">
              <button class="btn btn-sm btn-primary" type="button" data-asset-add-version>${icon('upload')} Add version</button>
              <button class="btn btn-sm btn-secondary" type="button" data-asset-detail-import>${icon('network')} Import to lab</button>
              <button class="btn btn-sm btn-secondary" type="button" data-asset-detail-capture>${icon('globe')} Capture real</button>
              <button class="btn btn-sm btn-danger-ghost" type="button" data-asset-delete>${icon('trash')} Delete</button>
            </div>
          </div>
          <div class="asset-detail-stats">
            <span class="run-stat"><span class="run-stat-val">${fmtNum(versions.length)}</span><span class="run-stat-label">Versions</span></span>
            <span class="run-stat"><span class="run-stat-val">${fmtNum(deployments.length)}</span><span class="run-stat-label">Deployments</span></span>
            <span class="run-stat"><span class="run-stat-val">${fmtNum(findings.length)}</span><span class="run-stat-label">Findings</span></span>
            <span class="run-stat"><span class="run-stat-val">${fmtNum(retests.length)}</span><span class="run-stat-label">Retests</span></span>
            <span class="run-stat"><span class="run-stat-val">${fmtNum(relations.length)}</span><span class="run-stat-label">Relations</span></span>
          </div>
        </section>
        <div class="fd-grid" style="margin-top:14px">
          <div class="fd-main">
            <section class="panel" id="asset-versions">
              <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('layers')} Builds</div><div class="panel-title">Versions <span class="muted" style="font-weight:500;font-size:12px">· ${versions.length}</span></div><div class="panel-sub">Each version is a concrete WASM/params/state build: preset, lab, reconstructed, real_world capture, fixed or uploaded. Import any version into a lab testnet to test or retest it.</div></div><div class="panel-actions"><button class="btn btn-xs btn-secondary" type="button" data-asset-add-version>${icon('plus')} Add version</button></div></div>
              ${versions.length ? `<div class="table-wrap"><table class="data asset-table"><thead><tr><th>Version</th><th>Source</th><th>Artifact</th><th>Code hash / params</th><th>Created</th><th></th></tr></thead><tbody>${versions.map(versionRow).join('')}</tbody></table></div>` : emptyState({ iconName: 'layers', title: 'No versions yet', text: 'Add a version from a preset/artifact or upload a WASM file to make this asset testable.', actions: [{ label: 'Add version', icon: 'plus', attrs: 'data-asset-add-version' }], inline: true })}
            </section>
            <section class="panel" id="asset-deployments">
              <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('server')} Where it runs</div><div class="panel-title">Deployments <span class="muted" style="font-weight:500;font-size:12px">· ${deployments.length}</span></div><div class="panel-sub">Lab deployments are testnet instances created by imports/retests; real deployments are read-only captures of contracts running on a node.</div></div></div>
              ${deployments.length ? `<div class="table-wrap"><table class="data asset-table"><thead><tr><th>Environment</th><th>Target</th><th>Version</th><th>State</th><th>Created</th></tr></thead><tbody>${deployments.map(deploymentRow).join('')}</tbody></table></div>` : emptyState({ iconName: 'server', title: 'No deployments yet', text: 'Import a version into a lab testnet or capture a real-world contract to record a deployment.', actions: [{ label: 'Import to lab', icon: 'network', attrs: 'data-asset-detail-import' }], inline: true })}
            </section>
            <section class="panel" id="asset-findings">
              <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('shield')} Linked findings</div><div class="panel-title">Findings on this asset <span class="muted" style="font-weight:500;font-size:12px">· ${findings.length}</span></div><div class="panel-sub">Findings are linked as affected, fixed (the retested fixed version) or related — with an optional version.</div></div><div class="panel-actions"><button class="btn btn-xs btn-secondary" type="button" data-asset-link-finding>${icon('link')} Link finding</button></div></div>
              ${findings.length ? `<div class="asset-links-list">${findings.map((f) => `<div class="asset-link-row">
                <a href="#/findings/${enc(f.finding_id || f.id)}" class="asset-link-main">${sevBadge(f.severity)} ${f.code ? `<span class="code-chip">${esc(f.code)}</span>` : ''} <span class="asset-link-title">${esc(f.title || f.finding_id || f.id)}</span></a>
                <span class="asset-link-meta">${findingAssetRolePill(f.role)} ${findingStatusPill(f.status)}${f.version_id ? ` <span class="mono dim" style="font-size:10px" title="${esc(f.version_id)}">version ${esc(shortId(f.version_id, 12))}</span>` : ''}</span>
                <button class="icon-btn" type="button" data-finding-unlink="${esc(f.finding_id || f.id)}" title="Unlink finding" aria-label="Unlink finding">${icon('x')}</button>
              </div>`).join('')}</div>` : emptyState({ iconName: 'shield', title: 'No findings linked yet', text: 'Link a finding to mark this asset as affected or fixed, or let retests link it automatically.', actions: [{ label: 'Link finding', icon: 'link', attrs: 'data-asset-link-finding' }], inline: true })}
            </section>
            <section class="panel" id="asset-artifacts">
              <div class="panel-head">
                <div class="panel-head-main"><div class="panel-kicker">${icon('code')} Code artifacts</div><div class="panel-title">Code artifacts <span class="muted" style="font-weight:500;font-size:12px">· <span id="asset-artifacts-count">…</span></span></div><div class="panel-sub">Source, decompiled code, scripts, patches and notes linked to this asset — each with immutable versions, a file tree and a ZIP export.</div></div>
                <div class="panel-actions"><a class="btn btn-xs btn-secondary" href="#/code-artifacts?new=1&asset_id=${enc(a.id)}">${icon('plus')} New artifact</a><a class="btn btn-xs btn-ghost" href="#/code-artifacts?asset_id=${enc(a.id)}">View all ${icon('arrow-right')}</a><button class="btn btn-xs btn-ghost" type="button" data-artifact-refresh title="Refresh code artifacts">${icon('refresh')} Refresh</button></div>
              </div>
              <div id="asset-artifacts-body"><div class="dim" style="font-size:11.5px">Loading code artifacts…</div></div>
            </section>
            <section class="panel" id="asset-retests">
              <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('refresh')} Retests</div><div class="panel-title">Retest history <span class="muted" style="font-weight:500;font-size:12px">· ${retests.length}</span></div><div class="panel-sub">Clean-room re-verifications and fix/regression retests that targeted this asset. Open the finding to start a new retest.</div></div></div>
              ${retests.length ? `<div class="retest-list">${retests.map((r) => retestCardHTML(r, { showFinding: true, showTranscript: true })).join('')}</div>` : emptyState({ iconName: 'refresh', title: 'No retests for this asset yet', text: 'Retests are started from a finding (clean-room or fix) or automatically for confirmed findings when clean_room_retest is enabled.', inline: true })}
            </section>
          </div>
          <div class="fd-side">
            <section class="panel">
              <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('link')} Relations</div><div class="panel-title">Asset graph <span class="muted" style="font-weight:500;font-size:12px">· ${relations.length}</span></div></div><div class="panel-actions"><button class="btn btn-xs btn-secondary" type="button" data-asset-link-rel>${icon('plus')} Link asset</button></div></div>
              ${relations.length ? `<div class="rel-list">${outgoing.map(relationRow).join('')}${incoming.map(relationRow).join('')}</div>` : '<p class="muted" style="font-size:12px">No relations yet. Link the app/utility/blob contracts that work together.</p>'}
              <p class="hint" style="margin-top:8px">Relations are also projected onto the <a href="#/graph">evidence graph</a>.</p>
            </section>
            <section class="panel">
              <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('clock')} Provenance</div><div class="panel-title">Identity</div></div></div>
              <div class="prov-kv kv">
                <div class="kv-row"><span class="kv-key">Asset ID</span><span class="kv-val mono">${esc(a.id)} ${copyBtn(a.id, 'Copy asset id')}</span></div>
                <div class="kv-row"><span class="kv-key">Kind</span><span class="kv-val">${assetKindPill(a.kind)}</span></div>
                <div class="kv-row"><span class="kv-key">Created</span><span class="kv-val">${esc(fmtDateTime(a.created_at, true))}</span></div>
                <div class="kv-row"><span class="kv-key">Updated</span><span class="kv-val">${esc(fmtDateTime(a.updated_at || a.created_at, true))}</span></div>
              </div>
              <div class="cluster" style="margin-top:12px">
                <a class="btn btn-xs btn-secondary" href="#/findings">${icon('shield')} All findings</a>
                <a class="btn btn-xs btn-ghost" href="#/graph">${icon('graph')} Graph</a>
              </div>
            </section>
          </div>
        </div>
      </article>`;

    // ---- bindings ----
    bindArtifactRefreshButtons(view);
    loadAssetArtifacts();
    view.querySelectorAll('[data-asset-add-version]').forEach((b) => b.addEventListener('click', () => openAddVersionModal(a, () => reload())));
    view.querySelectorAll('[data-asset-detail-import]').forEach((b) => b.addEventListener('click', (e) => { e.preventDefault(); openAssetImportModal({ assetId: a.id, onDone: () => reload() }); }));
    view.querySelector('[data-asset-detail-capture]')?.addEventListener('click', () => openAssetCaptureModal({ assetId: a.id, onDone: () => reload() }));
    view.querySelector('[data-asset-link-rel]')?.addEventListener('click', () => openAssetLinkModal(a, allAssets, () => reload()));
    view.querySelectorAll('[data-asset-link-finding]').forEach((b) => b.addEventListener('click', () => openAssetLinkFindingModal(a, () => reload())));
    view.querySelector('[data-asset-delete]')?.addEventListener('click', async () => {
      const ok = await confirmDialog({
        kicker: 'DELETE ASSET',
        title: `Delete ${assetNameOf(a)}?`,
        message: 'Force-delete removes the asset, its versions (and stored WASM/state bytes), relations and finding links. Assets with lab/real deployments or retests cannot be deleted (history is kept).',
        confirmLabel: 'Delete asset',
        cancelLabel: 'Keep asset',
        danger: true,
      });
      if (!ok) return;
      try {
        const res = await api.del(`/api/assets/${enc(a.id)}?force=1`);
        invalidateAssetIndex();
        toast({ type: 'success', title: 'Asset deleted', message: res && res.deleted ? `${res.deleted} asset, ${res.versions_deleted || 0} version(s)` : 'Deleted' });
        navigate('#/assets');
      } catch (err) {
        toast({ type: 'error', title: 'Could not delete asset', message: err.message || 'Unknown error', timeout: 8000 });
      }
    });
    view.querySelector('#asset-retests')?.addEventListener('click', async (e) => {
      const cancel = e.target.closest('[data-retest-cancel]');
      if (cancel) {
        const rid = cancel.getAttribute('data-retest-cancel');
        const ok = await confirmDialog({ kicker: 'CANCEL RETEST', title: 'Cancel this retest?', message: 'The runner stops and records the retest as cancelled; the clean-room agent (if any) is cancelled.', confirmLabel: 'Cancel retest', cancelLabel: 'Keep running', danger: true });
        if (!ok) return;
        try { await api.post(`/api/retests/${enc(rid)}/cancel`, {}); toast({ type: 'success', title: 'Retest cancelled', message: shortId(rid, 16) }); reload(); } catch (err) { toast({ type: 'error', title: 'Could not cancel retest', message: err.message || 'Unknown error' }); }
        return;
      }
      const tr = e.target.closest('[data-retest-transcript]');
      if (tr) openRetestTranscriptModal(tr.getAttribute('data-retest-transcript'));
    });
    view.addEventListener('click', async (e) => {
      const vi = e.target.closest('[data-version-import]');
      if (vi) { openAssetImportModal({ assetId: a.id, versionId: vi.getAttribute('data-version-import'), onDone: () => reload() }); return; }
      const rr = e.target.closest('[data-relation-remove]');
      if (rr) {
        const rid = rr.getAttribute('data-relation-remove');
        if (!rid) return;
        try { await api.del(`/api/assets/${enc(a.id)}/links/${enc(rid)}`); toast({ type: 'success', title: 'Relation removed' }); reload(); } catch (err) { toast({ type: 'error', title: 'Could not remove relation', message: err.message || 'Unknown error' }); }
        return;
      }
      const fu = e.target.closest('[data-finding-unlink]');
      if (fu) {
        const fid = fu.getAttribute('data-finding-unlink');
        const ok = await confirmDialog({ kicker: 'UNLINK FINDING', title: 'Unlink this finding from the asset?', message: 'The finding and its evidence are kept; only the asset link is removed.', confirmLabel: 'Unlink', cancelLabel: 'Keep link', danger: true });
        if (!ok) return;
        try { await api.del(`/api/assets/${enc(a.id)}/findings/${enc(fid)}`); invalidateAssetIndex(); toast({ type: 'success', title: 'Finding unlinked' }); reload(); } catch (err) { toast({ type: 'error', title: 'Could not unlink finding', message: err.message || 'Unknown error' }); }
      }
    });
  }

  async function reloadSilent() {
    const seq = ++loadSeq;
    try {
      const res = await fetchDetail();
      if (seq !== loadSeq || !isCurrent(token)) return;
      detail = res.detail; retests = res.retests; allAssets = res.assets;
      setAssetIndex(allAssets);
      renderAssetPage();
    } catch { /* keep current view */ }
  }
  async function reload() {
    try {
      const res = await fetchDetail();
      detail = res.detail; retests = res.retests; allAssets = res.assets;
      setAssetIndex(allAssets);
      renderAssetPage();
    } catch (err) {
      if (!isCurrent(token)) return;
      view.innerHTML = `${backLink('#/assets', 'All assets')}<div class="panel">${errorState(err, { title: 'Could not load this asset', hint: 'It may have been removed, or the API server is still starting.' })}</div>`;
      bindRetry(view, () => renderRoute());
    }
  }

  state.pageEventHandler = (ev) => {
    if (!ev) return;
    if (ev.kind === 'asset' && ev.data && ev.data.id === assetId) reloadSoon();
    else if (ev.kind === 'retest' || ev.kind === 'finding') reloadSoon();
    else if (ev.kind === 'code_artifact') assetArtifactsSoon();
  };
  const reloadSoon = debounce(() => { if (isCurrent(token)) reloadSilent(); }, 650);
  const poll = setInterval(() => { if (retests.some(isRetestActive)) reloadSilent(); }, 3500);
  onLeave(() => { clearInterval(poll); reloadSoon.cancel(); assetArtifactsSoon.cancel(); });

  await reload();
}

function pageHead({ kicker = '', title = '', sub = '', actions = '', kickerClass = '' }) {
  return `<header class="page-head reveal">
    <div class="page-head-main">
      ${kicker ? `<div class="kicker ${kickerClass}">${esc(kicker)}</div>` : ''}
      <h1 class="page-title">${esc(title)}</h1>
      ${sub ? `<p class="page-sub">${esc(sub)}</p>` : ''}
    </div>
    ${actions ? `<div class="page-head-actions">${actions}</div>` : ''}
  </header>`;
}

function backLink(href, label = 'Back') {
  return `<a class="back-link" href="${esc(href)}">${icon('arrow-left')}<span>${esc(label)}</span></a>`;
}

function emptyState({ iconName = 'inbox', title = 'Nothing here yet', text = '', actions = [], inline = false } = {}) {
  const acts = safeArray(actions).map((a) => {
    if (!a) return '';
    const cls = `btn ${a.variant || 'btn-primary'} btn-sm`;
    const inner = `${a.icon ? icon(a.icon) : ''}<span>${esc(a.label)}</span>`;
    if (a.href) return `<a class="${cls}" href="${esc(a.href)}">${inner}</a>`;
    return `<button class="${cls}" type="button" ${a.attrs || ''}>${inner}</button>`;
  }).join('');
  return `<div class="empty ${inline ? 'empty--inline' : ''}">
    <div class="empty-icon">${icon(iconName)}</div>
    <div class="empty-title">${esc(title)}</div>
    ${text ? `<p class="empty-text">${esc(text)}</p>` : ''}
    ${acts ? `<div class="empty-actions">${acts}</div>` : ''}
  </div>`;
}

function errorState(err, { title = 'Something went wrong', retry = true, hint = '' } = {}) {
  const msg = err && err.message ? err.message : String(err || 'Unknown error');
  const status = err && err.status ? `HTTP ${err.status}` : '';
  return `<div class="empty error-panel">
    <div class="empty-icon">${icon('alert')}</div>
    <div class="empty-title">${esc(title)}</div>
    <p class="empty-text">${esc(msg)}${status ? ` <span class="mono dim">(${esc(status)})</span>` : ''}</p>
    ${hint ? `<p class="empty-text">${esc(hint)}</p>` : ''}
    ${retry ? `<div class="empty-actions"><button class="btn btn-secondary btn-sm" type="button" data-retry>${icon('refresh')} Retry</button></div>` : ''}
  </div>`;
}

function bindRetry(container, fn) {
  const btn = container && container.querySelector('[data-retry]');
  if (btn) btn.addEventListener('click', () => fn());
}

// ---- evidence raw viewer ---------------------------------------------------

function decodeUtf8(bytes) {
  try { return new TextDecoder('utf-8', { fatal: false }).decode(bytes); } catch { return ''; }
}
function printableRatio(text) {
  if (!text) return 0;
  const sample = text.length > 6000 ? text.slice(0, 6000) : text;
  let printable = 0;
  for (let i = 0; i < sample.length; i++) {
    const c = sample.charCodeAt(i);
    if (c === 9 || c === 10 || c === 13 || (c >= 32 && c !== 0xfffd && c < 0xfffe)) printable++;
  }
  return printable / sample.length;
}
function analyzeEvidence(bytes, contentType, kind) {
  const ct = String(contentType || '').toLowerCase();
  const isImage = ct.startsWith('image/');
  if (isImage) return { type: 'image', binary: true };
  const ctText = ct.includes('json') || ct.startsWith('text/') || ct.includes('xml') || ct.includes('javascript') || ct.includes('yaml') || ct.includes('csv') || ct.includes('markdown') || ct.includes('x-www-form-urlencoded');
  const wasm = ct.includes('wasm') || kind === 'wasm';
  const decoded = decodeUtf8(bytes);
  const looksText = !wasm && (ctText || (printableRatio(decoded) > 0.92 && !decoded.includes('\uFFFD')));
  if (!looksText) return { type: 'binary', binary: true };
  const text = decoded.replace(/^\uFEFF/, '');
  const trimmed = text.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try { return { type: 'json', binary: false, text, pretty: JSON.stringify(JSON.parse(text), null, 2) }; } catch { /* fall through */ }
  }
  return { type: 'text', binary: false, text, pretty: text };
}
function hexDump(bytes, maxBytes = 32768) {
  const len = Math.min(bytes.length, maxBytes);
  let html = '';
  for (let off = 0; off < len; off += 16) {
    const chunk = bytes.subarray(off, Math.min(off + 16, len));
    const hex = Array.from(chunk, (b) => b.toString(16).padStart(2, '0')).join(' ').padEnd(47, ' ');
    const ascii = Array.from(chunk, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join('');
    html += `<span class="hx">${String(off).padStart(8, '0')}  ${esc(hex)}</span>  <span class="asc">${esc(ascii)}</span>\n`;
  }
  return { html, truncated: bytes.length > maxBytes, shown: len };
}
function evidenceDownloadLink(ev, cls = 'btn btn-xs btn-secondary') {
  return `<a class="${cls}" href="/api/evidence/${enc(ev.id)}/raw" download="${esc(ev.id)}.bin" title="Download raw bytes">${icon('download')} Download</a>`;
}
function evidenceInspectButton(ev, cls = 'btn btn-xs btn-secondary') {
  return `<button class="${cls}" type="button" data-ev-view="${esc(ev.id)}">${icon('eye')} Inspect</button>`;
}

async function openEvidenceViewer(ev) {
  if (!ev || !ev.id) return;
  const kmeta = evidenceKind(ev.kind);
  const modal = openModal({
    kicker: `EVIDENCE // ${kmeta.label.toUpperCase()}`,
    title: ev.label || `${kmeta.label} evidence`,
    subtitle: `${ev.content_type || 'application/octet-stream'} · ${fmtBytes(ev.size)} · captured ${fmtDateTime(ev.created_at)}`,
    size: 'xl',
    body: `<div class="evv-loading">${spinner()}<span>Loading content-addressed bytes…</span></div>`,
    footer: `${evidenceDownloadLink(ev, 'btn btn-sm btn-secondary')}<button class="btn btn-sm btn-primary" type="button" data-evv-close>Close</button>`,
    onMount: (m) => {
      const closeBtn = m.el.querySelector('[data-evv-close]');
      if (closeBtn) closeBtn.addEventListener('click', () => m.close());
    },
  });
  if (!modal) return;
  let bytes;
  try {
    const res = await api.request(`/api/evidence/${enc(ev.id)}/raw`, { raw: true });
    const buf = await res.arrayBuffer();
    bytes = new Uint8Array(buf);
  } catch (err) {
    if (!modal.isOpen()) return;
    modal.body.innerHTML = `<div class="evv-error">${errorState(err, { title: 'Could not load raw evidence', retry: false, hint: 'The evidence blob may be missing from the data directory.' })}</div>`;
    return;
  }
  if (!modal.isOpen()) return;
  const analysis = analyzeEvidence(bytes, ev.content_type, ev.kind);
  const dump = hexDump(bytes);
  const tabs = [];
  if (analysis.type === 'json') tabs.push({ id: 'preview', label: 'Preview', icon: 'eye' }, { id: 'raw', label: 'Raw', icon: 'file' }, { id: 'hex', label: 'Hex', icon: 'code' });
  else if (analysis.type === 'text') tabs.push({ id: 'preview', label: 'Text', icon: 'file' }, { id: 'hex', label: 'Hex', icon: 'code' });
  else if (analysis.type === 'image') tabs.push({ id: 'image', label: 'Image', icon: 'image' }, { id: 'hex', label: 'Hex', icon: 'code' });
  else tabs.push({ id: 'hex', label: 'Hex', icon: 'code' }, { id: 'text', label: 'Text', icon: 'file' });
  const sha = ev.sha256 || ev.hash || '';
  const metaHtml = `<div class="evv-meta">
      ${evidenceKindPill(ev.kind)}
      <span class="pill gray">${esc(ev.content_type || 'application/octet-stream')}</span>
      <span class="pill gray">${esc(fmtBytes(bytes.length))}</span>
      ${sha ? `<span class="copyable"><span class="mono dim" title="${esc(sha)}">blake3 ${esc(shortId(sha, 16))}</span>${copyBtn(sha, 'Copy blake3 hash')}</span>` : ''}
      ${ev.run_id ? `<a class="evv-finding-link" href="#/runs/${enc(ev.run_id)}">${icon('activity')} run ${esc(shortId(ev.run_id, 10))}</a>` : ''}
      ${ev.finding_id ? `<a class="evv-finding-link" href="#/findings/${enc(ev.finding_id)}">${icon('shield')} finding ${esc(shortId(ev.finding_id, 10))}</a>` : ''}
      <a class="evv-finding-link" href="#/evidence">${icon('archive')} evidence</a>
    </div>`;
  const tabsHtml = `<div class="evv-bar">
      <div class="evv-tabs" role="tablist" aria-label="Evidence views">${tabs.map((t, i) => `<button class="evv-tab${i === 0 ? ' is-active' : ''}" type="button" role="tab" data-evv-tab="${t.id}" aria-selected="${i === 0}">${icon(t.icon)}${esc(t.label)}</button>`).join('')}</div>
      <span class="spacer" style="flex:1"></span>
      ${copyBtn(analysis.binary ? Array.from(bytes.slice(0, 1024)).map((b) => b.toString(16).padStart(2, '0')).join('') : (analysis.text || ''), 'Copy content')}
    </div>
    <div class="evv-pane" id="evv-pane" role="tabpanel"></div>
    <div class="evv-note">${icon('info')}<span>${analysis.type === 'image' ? 'Image rendered directly from the raw endpoint.' : analysis.type === 'binary' ? `Binary content shown as a hex dump${dump && dump.truncated ? ` (first ${fmtBytes(dump.shown)} of ${fmtBytes(bytes.length)})` : ''}.` : analysis.type === 'json' ? 'JSON pretty-printed for review.' : 'UTF-8 text content.'} Stored at <code>${esc(ev.path || 'evidence/' + (sha ? sha.slice(0, 2) + '/' + sha : ev.id))}</code>.</span></div>`;
  modal.body.innerHTML = metaHtml + tabsHtml;
  const pane = modal.body.querySelector('#evv-pane');
  const renderTab = (tabId) => {
    if (tabId === 'preview') pane.innerHTML = `<pre class="evv-pre">${esc(analysis.pretty ?? '')}</pre>`;
    else if (tabId === 'raw') pane.innerHTML = `<pre class="evv-pre">${esc(analysis.text ?? '')}</pre>`;
    else if (tabId === 'image') pane.innerHTML = `<div class="evv-img-wrap"><img class="evv-img" src="/api/evidence/${enc(ev.id)}/raw" alt="${esc(ev.label || 'Evidence image')}"></div>`;
    else if (tabId === 'text') {
      const lossy = decodeUtf8(bytes).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '·');
      pane.innerHTML = `<pre class="evv-pre">${esc(lossy)}</pre>`;
    } else {
      pane.innerHTML = `<pre class="evv-hex">${dump ? dump.html : ''}</pre>`;
    }
  };
  renderTab(tabs[0].id);
  modal.body.querySelectorAll('[data-evv-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      modal.body.querySelectorAll('[data-evv-tab]').forEach((b) => { b.classList.toggle('is-active', b === btn); b.setAttribute('aria-selected', b === btn ? 'true' : 'false'); });
      renderTab(btn.getAttribute('data-evv-tab'));
    });
  });
}

// Global inspect-button handling: fetch fresh metadata then open the viewer.
document.addEventListener('click', async (e) => {
  const btn = e.target.closest('[data-ev-view]');
  if (!btn) return;
  e.preventDefault();
  e.stopPropagation();
  const id = btn.getAttribute('data-ev-view');
  if (!id) return;
  try {
    const ev = await api.get(`/api/evidence/${enc(id)}`);
    openEvidenceViewer(ev);
  } catch (err) {
    toast({ type: 'error', title: 'Could not open evidence', message: err.message || 'Unknown error' });
  }
});

// ---- instances table (shared by testnet + contracts pages) -----------------

function instancesTableHTML(instances, testnets = [], { showTestnet = true } = {}) {
  const rows = safeArray(instances);
  if (!rows.length) return '';
  const tnById = new Map(safeArray(testnets).map((t) => [t.id, t]));
  return `<div class="table-wrap"><table class="data">
    <thead><tr>
      <th>Instance</th>${showTestnet ? '<th>Testnet</th>' : ''}<th>Instance ID</th><th>State</th><th>Nodes</th><th>Created</th><th style="text-align:right">Actions</th>
    </tr></thead>
    <tbody>${rows.map((inst) => {
      const tn = tnById.get(inst.testnet_id);
      const nodes = safeArray(inst.imported_nodes);
      return `<tr>
        <td><div class="inst-name">${icon('box', 'ic-sm')}<span class="cell-main">${esc(inst.name || inst.id)}</span></div><div class="inst-kind">${esc(inst.kind || 'contract')} · <span class="mono">${esc(shortId(inst.id, 14))}</span></div></td>
        ${showTestnet ? `<td>${tn ? `<a href="#/testnet" title="${esc(tn.name || tn.id)}">${esc(tn.name || shortId(tn.id, 12))}</a>` : `<span class="mono dim" title="${esc(inst.testnet_id)}">${esc(shortId(inst.testnet_id, 12))}</span>`}</td>` : ''}
        <td>${hashCopy(inst.instance_id_b58 || '', shortId(inst.instance_id_b58 || '', 14))}</td>
        <td>${stateCellHTML(inst)}</td>
        <td><span class="mono" style="font-size:10.5px" title="imported nodes">${nodes.length ? nodes.map((n) => `#${esc(n)}`).join(' ') : '—'}</span></td>
        <td><span class="mono" style="font-size:10px" title="${esc(inst.created_at || '')}">${esc(timeAgo(inst.created_at))}</span></td>
        <td><div class="row-actions">
          <button class="btn btn-xs btn-secondary" type="button" data-inst-state="${esc(inst.id)}" title="Read live state from a node">${icon('database')} State</button>
          <button class="icon-btn" type="button" data-inst-delete="${esc(inst.id)}" aria-label="Delete instance" title="Delete instance record">${icon('trash')}</button>
        </div></td>
      </tr>`;
    }).join('')}</tbody>
  </table></div>`;
}
function stateCellHTML(inst) {
  const hash = inst.state_hash;
  const len = inst.state_len;
  return `<div class="state-cell">${hash ? `<span class="mono" title="${esc(hash)}">${esc(shortId(hash, 16))}</span>` : '<span class="dim">—</span>'}<span class="state-len">${len != null ? `${esc(fmtBytes(len))} · ${fmtNum(len)} B` : 'not read'}</span></div>`;
}

function bindInstanceActions(container, { instances, testnets, onChanged }) {
  if (!container) return;
  const findInst = (id) => safeArray(instances).find((i) => i.id === id);
  const findTn = (id) => safeArray(testnets).find((t) => t.id === id);
  container.querySelectorAll('[data-inst-state]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const inst = findInst(btn.getAttribute('data-inst-state'));
      if (inst) openInstanceStateModal(inst, findTn(inst.testnet_id), onChanged);
    });
  });
  container.querySelectorAll('[data-inst-delete]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const inst = findInst(btn.getAttribute('data-inst-delete'));
      if (!inst) return;
      const ok = await confirmDialog({
        kicker: 'DELETE INSTANCE',
        title: 'Delete instance record?',
        message: `Remove "${inst.name || inst.id}" from the local registry. The contract remains on any running nodes until the testnet is stopped; findings and evidence are kept.`,
        confirmLabel: 'Delete instance',
        danger: true,
      });
      if (!ok) return;
      await withBusy(btn, '', async () => {
        try {
          await api.del(`/api/instances/${enc(inst.id)}`);
          toast({ type: 'success', title: 'Instance deleted', message: inst.name || inst.id });
          onChanged && onChanged();
        } catch (err) {
          toast({ type: 'error', title: 'Delete failed', message: err.message });
        }
      });
    });
  });
}

function openInstanceStateModal(inst, testnet, onChanged) {
  const nodes = safeArray(testnet && testnet.nodes);
  const imported = safeArray(inst.imported_nodes);
  const preferred = nodes.find((n) => imported.includes(n.index)) || nodes[0];
  const nodeOptions = nodes.length
    ? nodes.map((n) => `<option value="${esc(n.index)}"${preferred && n.index === preferred.index ? ' selected' : ''}>#${esc(n.index)} · ${esc(n.role || 'node')} · ${esc(n.ws_url || '')}</option>`).join('')
    : `<option value="0">#0 · node</option>`;
  let closeHandler = null;
  const modal = openModal({
    kicker: 'LIVE STATE READ',
    title: inst.name || inst.id,
    subtitle: `${inst.kind || 'contract'} · instance ${inst.instance_id_b58 || inst.id}`,
    size: 'lg',
    body: `<div class="field"><label class="field-label" for="state-node-select">Read state from node</label><select id="state-node-select" class="select">${nodeOptions}</select><p class="hint">Reads the current contract state over WebSocket from that node. Nodes must be alive.</p></div><div id="state-body" style="margin-top:13px"><div class="evv-loading">${spinner()}<span>Reading state…</span></div></div>`,
    footer: `<button class="btn btn-secondary" type="button" data-state-refresh>${icon('refresh')} Re-read</button><button class="btn btn-primary" type="button" data-state-close>Close</button>`,
    onMount: (m) => {
      closeHandler = m.close;
      const select = m.el.querySelector('#state-node-select');
      const body = m.el.querySelector('#state-body');
      const load = async () => {
        const node = Number(select.value);
        body.innerHTML = `<div class="evv-loading">${spinner()}<span>Reading state from node #${esc(node)}…</span></div>`;
        try {
          const data = await api.get(`/api/instances/${enc(inst.id)}/state?node=${enc(node)}`);
          if (!m.isOpen()) return;
          const hash = data.state_hash || data.state_id || '';
          const prefix = data.state_hex_prefix || data.state_hex || '';
          const b64 = data.state_b64 || '';
          body.innerHTML = `<div class="state-meta">
              <div class="tn-stat"><div class="tn-stat-label">State hash</div><div class="tn-stat-value mono" title="${esc(hash)}">${esc(shortId(hash, 22))}${hash ? ' ' + copyBtn(hash, 'Copy state hash') : ''}</div></div>
              <div class="tn-stat"><div class="tn-stat-label">Length</div><div class="tn-stat-value mono">${data.state_len != null ? `${fmtNum(data.state_len)} bytes` : '—'}</div></div>
              <div class="tn-stat"><div class="tn-stat-label">Node</div><div class="tn-stat-value mono">#${esc(data.node ?? node)}</div></div>
              ${data.summary_hex ? `<div class="tn-stat"><div class="tn-stat-label">Summary</div><div class="tn-stat-value mono" title="${esc(data.summary_hex)}">${esc(shortId(data.summary_hex, 22))}</div></div>` : ''}
            </div>
            <div class="detail-block-title">${icon('code')} State hex ${prefix ? `(prefix, ${prefix.length} chars)` : ''}</div>
            ${prefix ? `<pre class="code" style="margin-bottom:11px">${esc(prefix)}</pre>` : `<div class="alert alert-info">${icon('info')}<div class="alert-body">Node returned an empty state (0 bytes)${data.state_len ? '' : ' — the contract state may not have been materialized yet'}.</div></div>`}
            ${b64 ? `<details class="detail-json"><summary>${icon('chevron-right')} Raw base64 (<span class="mono">${fmtNum(b64.length)}</span> chars)</summary><pre class="code" style="max-height:220px;overflow:auto">${esc(b64.length > 8000 ? b64.slice(0, 8000) + '\n… truncated' : b64)}</pre></details>` : ''}
            <div class="hint" style="margin-top:10px">Read from node <span class="mono">#${esc(data.node ?? node)}</span>${data.instance_id ? ` · instance <span class="mono">${esc(shortId(data.instance_id, 18))}</span>` : ''}.</div>`;
        } catch (err) {
          if (!m.isOpen()) return;
          body.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">State read failed</span>${esc(err.message)}</div></div><p class="hint" style="margin-top:8px">Is the testnet running and the node alive?</p>`;
        }
      };
      m.el.querySelector('[data-state-refresh]').addEventListener('click', load);
      m.el.querySelector('[data-state-close]').addEventListener('click', () => m.close());
      select.addEventListener('change', load);
      load();
    },
  });
  return modal;
}

// ---- graph layout + mini graph --------------------------------------------

function graphKindMeta(kind) {
  const k = String(kind || '').toLowerCase();
  return GRAPH_KINDS[k] || { ...GRAPH_DEFAULT_STYLE, label: kind ? String(kind) : 'Node' };
}
function hashSeed(str) {
  let h = 2166136261;
  const s = String(str ?? '');
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
  return h >>> 0;
}

/**
 * Deterministic force-directed layout. Pure JS, no deps, runs in a few ms for
 * the graph sizes the API returns. Returns Map<nodeId, {x, y}>.
 */
function layoutGraph(nodes, edges, width, height, opts = {}) {
  const list = safeArray(nodes);
  const pos = new Map();
  const n = list.length;
  if (!n) return pos;
  const cx = width / 2;
  const cy = height / 2;
  const seed = hashSeed(list.map((x) => x.id).join('|'));
  let rnd = seed || 1;
  const rand = () => { rnd = (Math.imul(rnd, 1664525) + 1013904223) >>> 0; return rnd / 4294967296; };

  // deterministic concentric seeding by graph role
  const buckets = { center: [], inner: [], mid: [], outer: [] };
  for (const nd of list) {
    const k = String(nd.kind || '').toLowerCase();
    if (k === 'run' || k === 'goal') buckets.center.push(nd);
    else if (k === 'intent' || k === 'finding') buckets.inner.push(nd);
    else if (k === 'fact' || k === 'evidence' || k === 'agent') buckets.mid.push(nd);
    else buckets.outer.push(nd);
  }
  const place = (items, r0, r1) => {
    const count = items.length;
    if (!count) return;
    items.forEach((nd, i) => {
      let r;
      if (r0 === 0) {
        const spread = Math.min(width * 0.24, count * 46);
        r = 0;
        const x = cx + (count === 1 ? 0 : (i - (count - 1) / 2) * (spread / Math.max(1, count - 1)) * 2 * 0.9);
        pos.set(nd.id, { x, y: cy + (count > 3 ? (i % 2 ? 22 : -22) : 0), vx: 0, vy: 0 });
        return;
      }
      const twoRings = count > 16;
      const ring = twoRings ? (i % 2) : 0;
      r = ring === 0 ? r0 : r1;
      const countInRing = twoRings ? Math.ceil(count / 2) : count;
      const indexInRing = twoRings ? Math.floor(i / 2) : i;
      const angle = (indexInRing / Math.max(1, countInRing)) * Math.PI * 2 + (r0 * 0.013) + (rand() - 0.5) * 0.22;
      const jitter = 0.86 + rand() * 0.28;
      pos.set(nd.id, { x: cx + Math.cos(angle) * r * jitter, y: cy + Math.sin(angle) * r * jitter, vx: 0, vy: 0 });
    });
  };
  const base = Math.min(width, height);
  place(buckets.center, 0, 0);
  place(buckets.inner, base * 0.2, base * 0.28);
  place(buckets.mid, base * 0.33, base * 0.42);
  place(buckets.outer, base * 0.44, base * 0.5);

  const arr = list.map((nd) => ({ id: nd.id, p: pos.get(nd.id) }));
  const edgePairs = [];
  for (const e of safeArray(edges)) {
    const a = pos.get(e.from);
    const b = pos.get(e.to);
    if (a && b && e.from !== e.to) edgePairs.push([a, b]);
  }
  const pad = Math.max(28, Math.min(width, height) * 0.075);
  const ideal = Math.max(54, Math.min(width, height) * 0.185);
  const repulse = Math.min(120000, Math.max(9000, base * base * 0.18));
  const iterations = opts.iterations || (n > 160 ? 110 : n > 80 ? 160 : n > 40 ? 210 : 260);
  const centerGravity = 0.0028;
  for (let it = 0; it < iterations; it++) {
    const cool = 1 - it / iterations;
    // pairwise repulsion
    for (let i = 0; i < arr.length; i++) {
      const a = arr[i].p;
      for (let j = i + 1; j < arr.length; j++) {
        const b = arr[j].p;
        let dx = a.x - b.x;
        let dy = a.y - b.y;
        let d2 = dx * dx + dy * dy;
        if (d2 < 0.01) { dx = 0.4 + (i % 5) * 0.1; dy = 0.5; d2 = dx * dx + dy * dy; }
        const dist = Math.sqrt(d2);
        if (dist > base * 0.9) continue;
        const f = Math.min(8, repulse / d2 / 16);
        const ux = dx / dist;
        const uy = dy / dist;
        a.vx += ux * f;
        a.vy += uy * f;
        b.vx -= ux * f;
        b.vy -= uy * f;
      }
    }
    // spring attraction for edges
    for (const [a, b] of edgePairs) {
      let dx = b.x - a.x;
      let dy = b.y - a.y;
      const dist = Math.sqrt(dx * dx + dy * dy) || 0.01;
      const f = (dist - ideal) * 0.016;
      const ux = dx / dist;
      const uy = dy / dist;
      a.vx += ux * f;
      a.vy += uy * f;
      b.vx -= ux * f;
      b.vy -= uy * f;
    }
    // gravity + integrate
    for (const node of arr) {
      const p = node.p;
      p.vx += (cx - p.x) * centerGravity;
      p.vy += (cy - p.y) * centerGravity;
      p.vx *= 0.8;
      p.vy *= 0.8;
      const speed = Math.sqrt(p.vx * p.vx + p.vy * p.vy);
      const maxSpeed = 26 * (0.35 + cool * 0.65);
      if (speed > maxSpeed) { p.vx = (p.vx / speed) * maxSpeed; p.vy = (p.vy / speed) * maxSpeed; }
      p.x += p.vx * cool;
      p.y += p.vy * cool;
      p.x = Math.max(pad, Math.min(width - pad, p.x));
      p.y = Math.max(pad, Math.min(height - pad - 8, p.y));
    }
  }
  // Fit the settled layout into the canvas so clusters use the available space.
  let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
  for (const node of arr) { minX = Math.min(minX, node.p.x); maxX = Math.max(maxX, node.p.x); minY = Math.min(minY, node.p.y); maxY = Math.max(maxY, node.p.y); }
  const availW = Math.max(40, width - pad * 2);
  const availH = Math.max(30, height - pad * 2 - 10);
  const spanX = Math.max(1, maxX - minX);
  const spanY = Math.max(1, maxY - minY);
  const fit = Math.min(availW / spanX, availH / spanY, 2.2);
  const offX = (width - spanX * fit) / 2;
  const offY = (height - spanY * fit) / 2;
  for (const node of arr) {
    node.p.x = offX + (node.p.x - minX) * fit;
    node.p.y = offY + (node.p.y - minY) * fit;
  }
  for (const node of arr) pos.set(node.id, { x: node.p.x, y: node.p.y });
  return pos;
}

function miniGraphSVG(nodes, edges, opts = {}) {
  const W = 460;
  const H = 210;
  const list = safeArray(nodes);
  const safeEdges = safeArray(edges).filter((e) => e && e.from && e.to);
  if (!list.length) return '';
  const pos = layoutGraph(list, safeEdges, W, H, { iterations: 150 });
  const showAllLabels = list.length <= 13;
  let svg = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Run exploration graph preview">`;
  for (const e of safeEdges) {
    const a = pos.get(e.from);
    const b = pos.get(e.to);
    if (!a || !b) continue;
    svg += `<line x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}" stroke="var(--graph-edge)" stroke-width="1"/>`;
  }
  const order = list.slice().sort((a, b) => graphKindMeta(a.kind).r - graphKindMeta(b.kind).r);
  for (const nd of order) {
    const p = pos.get(nd.id);
    if (!p) continue;
    const m = graphKindMeta(nd.kind);
    const r = Math.max(3.5, m.r * 0.68);
    const label = truncate(nd.label || nd.id || '', 17);
    const kindKey = String(nd.kind || '').toLowerCase();
    const showLabel = showAllLabels || kindKey === 'finding' || kindKey === 'run';
    svg += `<g><title>${esc(m.label)}: ${esc(nd.label || nd.id || '')}</title>`;
    svg += `<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${r.toFixed(1)}" fill="${m.color}" fill-opacity="0.24" stroke="${m.color}" stroke-width="1.5"/>`;
    if (showLabel) {
      svg += `<text x="${p.x.toFixed(1)}" y="${(p.y + r + 9.5).toFixed(1)}" text-anchor="middle" font-family="ui-monospace, Menlo, monospace" font-size="7.8" fill="var(--text-2)" paint-order="stroke" stroke="var(--graph-halo)" stroke-width="2.6">${esc(label)}</text>`;
    }
    svg += '</g>';
  }
  svg += '</svg>';
  return svg;
}


// ---------------------------------------------------------------------------
// 5. Shell chrome: navigation, breadcrumbs, global search, SSE, router
// ---------------------------------------------------------------------------

const ROUTE_NAV = {
  dashboard: 'dashboard', testnet: 'testnet', contracts: 'contracts', vectors: 'vectors',
  browser: 'browser',
  runs: 'runs', run: 'runs', findings: 'findings', finding: 'findings',
  assets: 'assets', asset: 'assets',
  codeArtifacts: 'code-artifacts', codeArtifact: 'code-artifacts',
  evidence: 'evidence', evidenceView: 'evidence', graph: 'graph',
  skills: 'skills', skill: 'skills', reports: 'reports', report: 'reports', settings: 'settings',
};

function parseRoute() {
  let raw = location.hash || '#/';
  if (raw === '#' || raw === '') raw = '#/';
  if (raw.startsWith('#')) raw = raw.slice(1);
  if (!raw.startsWith('/')) raw = '/' + raw;
  const qIdx = raw.indexOf('?');
  const path = qIdx >= 0 ? raw.slice(0, qIdx) : raw;
  const queryStr = qIdx >= 0 ? raw.slice(qIdx + 1) : '';
  const segs = path.split('/').filter(Boolean).map((s) => { try { return decodeURIComponent(s); } catch { return s; } });
  const query = {};
  try { new URLSearchParams(queryStr).forEach((v, k) => { query[k] = v; }); } catch { /* ignore */ }
  let name = 'notfound';
  let id = null;
  const head = segs[0] || '';
  const second = segs[1] || null;
  if (!head) name = 'dashboard';
  else if (head === 'runs') { name = second ? 'run' : 'runs'; id = second; }
  else if (head === 'testnet') name = 'testnet';
  else if (head === 'contracts') name = 'contracts';
  else if (head === 'vectors') name = 'vectors';
  else if (head === 'browser') name = 'browser';
  else if (head === 'findings') { name = second ? 'finding' : 'findings'; id = second; }
  else if (head === 'assets') { name = second ? 'asset' : 'assets'; id = second; }
  else if (head === 'code-artifacts') { name = second ? 'codeArtifact' : 'codeArtifacts'; id = second; }
  else if (head === 'evidence') { name = second ? 'evidenceView' : 'evidence'; id = second; }
  else if (head === 'graph') name = 'graph';
  else if (head === 'skills') { name = second ? 'skill' : 'skills'; id = second; }
  else if (head === 'reports') { name = second ? 'report' : 'reports'; id = second; }
  else if (head === 'settings') name = 'settings';
  return { name, id, query, raw, segs, path };
}

function closeSidebar() {
  const sb = $('#sidebar');
  const scrim = $('#sidebar-scrim');
  const menu = $('#menu-btn');
  if (sb) sb.classList.remove('is-open');
  if (scrim) { scrim.classList.remove('is-open'); scrim.hidden = true; }
  if (menu) menu.setAttribute('aria-expanded', 'false');
}
function openSidebar() {
  const sb = $('#sidebar');
  const scrim = $('#sidebar-scrim');
  const menu = $('#menu-btn');
  if (sb) sb.classList.add('is-open');
  if (scrim) { scrim.hidden = false; scrim.classList.add('is-open'); }
  if (menu) menu.setAttribute('aria-expanded', 'true');
}

function triggerRefresh() {
  const btn = $('#refresh-btn');
  if (btn) {
    btn.classList.add('is-spinning');
    setTimeout(() => btn.classList.remove('is-spinning'), 700);
  }
  renderRoute();
}

function crumbsFor(route) {
  const id = route.id;
  switch (route.name) {
    case 'dashboard': return [{ label: 'Overview' }];
    case 'runs': return [{ label: 'Agent runs' }];
    case 'run': return [{ label: 'Agent runs', href: '#/runs' }, { label: id || 'run' }];
    case 'testnet': return [{ label: 'Test network' }];
    case 'contracts': return [{ label: 'Contracts' }];
    case 'vectors': return [{ label: 'Attack lab' }];
    case 'browser': return [{ label: 'Browser' }];
    case 'findings': return [{ label: 'Findings' }];
    case 'finding': return [{ label: 'Findings', href: '#/findings' }, { label: id || 'finding' }];
    case 'assets': return [{ label: 'Assets' }];
    case 'asset': return [{ label: 'Assets', href: '#/assets' }, { label: id || 'asset' }];
    case 'codeArtifacts': return [{ label: 'Code artifacts' }];
    case 'codeArtifact': return [{ label: 'Code artifacts', href: '#/code-artifacts' }, { label: id || 'artifact' }];
    case 'evidence': case 'evidenceView': return [{ label: 'Evidence' }];
    case 'graph': return [{ label: 'Graph explorer' }];
    case 'skills': return [{ label: 'Skills library' }];
    case 'skill': return [{ label: 'Skills library', href: '#/skills' }, { label: id || 'skill' }];
    case 'reports': case 'report': return [{ label: 'Reports' }];
    case 'settings': return [{ label: 'Settings' }];
    default: return [{ label: 'Not found' }];
  }
}
function titleFor(route) {
  switch (route.name) {
    case 'dashboard': return 'Overview';
    case 'runs': return 'Agent runs';
    case 'run': return `Run ${shortId(route.id, 14)}`;
    case 'testnet': return 'Test network';
    case 'contracts': return 'Contracts';
    case 'vectors': return 'Attack lab';
    case 'browser': return 'Browser';
    case 'findings': return 'Findings';
    case 'finding': return 'Finding';
    case 'assets': return 'Assets';
    case 'asset': return 'Asset';
    case 'codeArtifacts': return 'Code artifacts';
    case 'codeArtifact': return 'Code artifact';
    case 'evidence': case 'evidenceView': return 'Evidence';
    case 'graph': return 'Graph explorer';
    case 'skills': return 'Skills library';
    case 'skill': return 'Skill';
    case 'reports': case 'report': return 'Reports';
    case 'settings': return 'Settings';
    default: return 'Not found';
  }
}

function updateChrome(route) {
  // nav
  const nav = ROUTE_NAV[route.name] || null;
  $$('.nav-item').forEach((a) => {
    const active = !!nav && a.getAttribute('data-nav') === nav;
    a.classList.toggle('is-active', active);
    if (active) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  });
  // breadcrumbs
  const crumbs = $('#crumbs');
  if (crumbs) {
    const items = crumbsFor(route);
    crumbs.innerHTML = `<a class="crumb crumb-root" href="#/" title="Overview">Loophole</a>` + items.map((it, i) => {
      const last = i === items.length - 1;
      const label = it.label === route.id ? shortId(it.label, 16) : it.label;
      return `<span class="crumb-sep" aria-hidden="true">${icon('chevron-right')}</span>${it.href && !last ? `<a class="crumb" href="${esc(it.href)}">${esc(label)}</a>` : `<span class="crumb${last ? ' is-current' : ''}" aria-current="${last ? 'page' : 'false'}">${esc(label)}</span>`}`;
    }).join('');
  }
  document.title = route.name === 'dashboard' ? 'Overview · Loophole' : `${titleFor(route)} · Loophole`;
}

function renderNotFound(view, route) {
  view.innerHTML = `<div class="notfound reveal">
    <div class="notfound-code">404</div>
    <div class="notfound-title">Page not found</div>
    <p class="notfound-text">No route matches <span class="mono">${esc(route.raw || '#/')}</span>. Pick a destination below.</p>
    <div class="empty-actions">
      <a class="btn btn-primary btn-sm" href="#/">${icon('grid')} Overview</a>
      <a class="btn btn-secondary btn-sm" href="#/vectors">${icon('crosshair')} Attack lab</a>
      <a class="btn btn-secondary btn-sm" href="#/findings">${icon('shield')} Findings</a>
    </div>
  </div>`;
}

// ---- router ----------------------------------------------------------------

async function renderRoute() {
  const token = ++state.token;
  runCleanup();
  state.pageEventHandler = null;
  closeOverlays();
  const route = parseRoute();
  state.route = route;
  updateChrome(route);
  const view = $('#view');
  if (!view) return;
  view.innerHTML = '';
  try {
    switch (route.name) {
      case 'dashboard': await pageDashboard(view, token); break;
      case 'runs': await pageRuns(view, token); break;
      case 'run': await pageRunDetail(view, token, route.id); break;
      case 'testnet': await pageTestnet(view, token); break;
      case 'contracts': await pageContracts(view, token); break;
      case 'vectors': await pageVectors(view, token); break;
      case 'browser': await pageBrowser(view, token); break;
      case 'findings': await pageFindings(view, token); break;
      case 'finding': await pageFindingDetail(view, token, route.id); break;
      case 'assets': await pageAssets(view, token); break;
      case 'asset': await pageAssetDetail(view, token, route.id); break;
      case 'codeArtifacts': await pageCodeArtifacts(view, token); break;
      case 'codeArtifact': await pageCodeArtifact(view, token, route.id); break;
      case 'evidence': await pageEvidence(view, token, null); break;
      case 'evidenceView': await pageEvidence(view, token, route.id); break;
      case 'graph': await pageGraph(view, token); break;
      case 'skills': await pageSkills(view, token); break;
      case 'skill': await pageSkillDetail(view, token, route.id); break;
      case 'reports': await pageReports(view, token, null); break;
      case 'report': await pageReports(view, token, route.id); break;
      case 'settings': await pageSettings(view, token); break;
      default: renderNotFound(view, route);
    }
  } catch (err) {
    if (!isCurrent(token)) return;
    console.error('page render failed', err);
    view.innerHTML = `<div class="panel">${errorState(err, { title: 'This view failed to render', hint: 'Retry, or navigate to another section.' })}</div>`;
    bindRetry(view, () => renderRoute());
  }
  if (isCurrent(token)) {
    window.scrollTo(0, 0);
    const viewEl = $('#view');
    if (viewEl && document.activeElement !== viewEl) viewEl.focus({ preventScroll: true });
  }
}

function navigate(path) {
  if (location.hash === path) renderRoute();
  else location.hash = path;
}

// ---- global search ---------------------------------------------------------

const QUICK_LINKS = [
  { label: 'Overview', sub: 'Status, coverage, findings and recent activity', href: '#/', icon: 'grid' },
  { label: 'Attack lab', sub: 'Exploit vector catalog — run real WASM attacks', href: '#/vectors', icon: 'crosshair' },
  { label: 'Agent runs', sub: 'Event-sourced planner / worker runs', href: '#/runs', icon: 'activity' },
  { label: 'Test network', sub: 'Spawn local nodes, import contracts, read logs', href: '#/testnet', icon: 'network' },
  { label: 'Browser', sub: 'Shared Chromium — live view, click/type/scroll, testnet quick-open, agent sessions', href: '#/browser', icon: 'browser' },
  { label: 'Findings', sub: 'Evidence-backed vulnerabilities', href: '#/findings', icon: 'shield' },
  { label: 'Assets', sub: 'Contract assets — app / utility / blob, versions, deployments, findings & retests', href: '#/assets', icon: 'layers' },
  { label: 'Code artifacts', sub: 'Shared source, decompiled code, PoCs, patches and notes — versioned with ZIP export', href: '#/code-artifacts', icon: 'code' },
  { label: 'Evidence', sub: 'Content-addressed request / response / state blobs', href: '#/evidence', icon: 'archive' },
  { label: 'Graph explorer', sub: 'Asset + exploration graph', href: '#/graph', icon: 'graph' },
  { label: 'Skills library', sub: 'Playbooks and tradecraft', href: '#/skills', icon: 'book' },
  { label: 'Reports', sub: 'Generate and preview deliverables', href: '#/reports', icon: 'file' },
  { label: 'Contracts', sub: 'WASM artifacts and presets', href: '#/contracts', icon: 'box' },
  { label: 'Settings', sub: 'LLM, autonomy, testnet defaults', href: '#/settings', icon: 'sliders' },
];

const search = { open: false, index: -1, items: [], requestId: 0, mode: 'links', q: '' };

function openSearch() {
  const pop = $('#search-results');
  const input = $('#search-input');
  if (pop) pop.hidden = false;
  if (input) input.setAttribute('aria-expanded', 'true');
  search.open = true;
}
function closeSearch() {
  const pop = $('#search-results');
  const input = $('#search-input');
  if (pop) pop.hidden = true;
  if (input) input.setAttribute('aria-expanded', 'false');
  search.open = false;
  search.index = -1;
  search.items = [];
}

function updateSearchActive() {
  const pop = $('#search-results');
  if (!pop) return;
  pop.querySelectorAll('.search-item').forEach((el, i) => {
    const on = i === search.index;
    el.classList.toggle('is-active', on);
    el.setAttribute('aria-selected', on ? 'true' : 'false');
    if (on) el.scrollIntoView({ block: 'nearest' });
  });
}

function renderSearchGroups(groups) {
  const pop = $('#search-results');
  if (!pop) return;
  search.items = [];
  let html = '';
  for (const g of groups) {
    if (!g.items || !g.items.length) continue;
    html += `<div class="search-group"><div class="search-group-title">${esc(g.title)}</div>`;
    for (const it of g.items) {
      const idx = search.items.length;
      search.items.push(it);
      html += `<button class="search-item" type="button" role="option" data-search-index="${idx}" aria-selected="false">
        <span class="search-item-icon">${icon(it.icon || 'arrow-right')}</span>
        <span class="search-item-main"><span class="search-item-title">${it.titleHtml || esc(it.title)}</span><span class="search-item-sub">${it.subHtml || esc(it.sub || '')}</span></span>
        ${it.tag ? `<span class="search-item-tag">${esc(it.tag)}</span>` : ''}
      </button>`;
    }
    html += '</div>';
  }
  if (!html) html = `<div class="search-empty">No matches for “${esc(search.q)}”. Try a finding code (FDA-C-001), a vector id, a run goal or a keyword.</div>`;
  html += `<div class="search-foot"><span><kbd>↑</kbd><kbd>↓</kbd> navigate</span><span><kbd>↵</kbd> open</span><span><kbd>esc</kbd> close</span><span style="margin-left:auto">${esc(search.mode === 'links' ? 'quick jump' : 'findings · vectors · runs · assets · code artifacts')}</span></div>`;
  pop.innerHTML = html;
  pop.hidden = false;
  search.index = search.items.length ? 0 : -1;
  updateSearchActive();
  pop.querySelectorAll('.search-item').forEach((btn) => {
    btn.addEventListener('mousedown', (e) => e.preventDefault());
    btn.addEventListener('click', () => {
      const idx = Number(btn.getAttribute('data-search-index'));
      if (search.items[idx]) goSearchItem(search.items[idx]);
    });
  });
}

function goSearchItem(item) {
  const input = $('#search-input');
  closeSearch();
  if (input) { input.value = ''; input.blur(); }
  if (location.hash === item.href) renderRoute();
  else location.hash = item.href;
}

function showSearchLinks() {
  search.mode = 'links';
  search.q = '';
  renderSearchGroups([{
    title: 'Jump to',
    items: QUICK_LINKS.map((l) => ({ ...l, titleHtml: esc(l.label), subHtml: esc(l.sub) })),
  }]);
  openSearch();
}

async function ensureSearchData(force = false) {
  const now = Date.now();
  if (!force && state.searchCache.at && now - state.searchCache.at < 20000) return state.searchCache;
  const [findings, vectors, runs, assetsRes, codeArtifactsRes] = await Promise.all([
    api.get('/api/findings').catch(() => []),
    api.get('/api/vectors').catch(() => []),
    api.get('/api/runs?limit=100').catch(() => []),
    api.get('/api/assets').catch(() => ({ assets: [] })),
    api.get('/api/code-artifacts?limit=200').catch(() => ({ artifacts: [] })),
  ]);
  const assets = safeArray(assetsRes && assetsRes.assets ? assetsRes.assets : assetsRes);
  const codeArtifacts = safeArray(codeArtifactsRes && codeArtifactsRes.artifacts ? codeArtifactsRes.artifacts : codeArtifactsRes);
  state.searchCache = { at: Date.now(), findings: safeArray(findings), vectors: safeArray(vectors), runs: safeArray(runs), assets, codeArtifacts };
  return state.searchCache;
}

function buildSearchGroups(q, data) {
  const needle = q.toLowerCase();
  const score = (fields, extra = 0) => {
    let best = 0;
    for (const f of fields) {
      if (f == null || f === '') continue;
      const s = String(f).toLowerCase();
      if (s === needle) best = Math.max(best, 100);
      else if (s.startsWith(needle)) best = Math.max(best, 72);
      else if (s.includes(needle)) best = Math.max(best, 42);
    }
    return best ? best + extra : 0;
  };
  const findings = safeArray(data.findings).map((f) => ({
    f,
    s: score([f.code, f.title, f.id, f.target]) + (f.title && String(f.title).toLowerCase().includes(needle) ? 14 : 0) + (f.code && String(f.code).toLowerCase().includes(needle) ? 20 : 0),
  })).filter((x) => x.s > 0).sort((a, b) => b.s - a.s || SEVERITIES.indexOf(a.f.severity) - SEVERITIES.indexOf(b.f.severity)).slice(0, 5);
  const vectors = safeArray(data.vectors).map((v) => ({
    v,
    s: score([v.id, v.code, v.name, v.summary, ...(v.tags || []), ...(v.targets || [])]) + (v.code && String(v.code).toLowerCase().includes(needle) ? 20 : 0),
  })).filter((x) => x.s > 0).sort((a, b) => b.s - a.s).slice(0, 5);
  const runs = safeArray(data.runs).map((r) => ({
    r,
    s: score([r.id, r.goal, r.status, ...(r.vector_ids || [])]) + (r.goal && String(r.goal).toLowerCase().startsWith(needle) ? 10 : 0),
  })).filter((x) => x.s > 0).sort((a, b) => b.s - a.s || String(b.r.created_at || '').localeCompare(String(a.r.created_at || ''))).slice(0, 5);
  const assets = safeArray(data.assets).map((a) => ({
    a,
    s: score([a.id, a.name, a.kind, a.description, ...(a.tags || [])]) + (a.name && String(a.name).toLowerCase().includes(needle) ? 12 : 0),
  })).filter((x) => x.s > 0).sort((a, b) => b.s - a.s).slice(0, 5);
  const codeArtifacts = safeArray(data.codeArtifacts).map((a) => ({
    a,
    s: score([a.id, a.name, a.description, a.kind, a.language, ...(a.tags || []), a.asset_id, a.finding_id, a.latest_message]) + (a.name && String(a.name).toLowerCase().includes(needle) ? 12 : 0),
  })).filter((x) => x.s > 0).sort((a, b) => b.s - a.s).slice(0, 5);

  return [
    {
      title: 'Code artifacts',
      items: codeArtifacts.map(({ a }) => ({
        icon: 'code',
        href: `#/code-artifacts/${enc(a.id)}`,
        titleHtml: highlight(a.name || a.id, q),
        subHtml: `${esc(codeArtifactKindMeta(a.kind).label)}${a.language ? ' · ' + esc(a.language) : ''} · ${esc(fmtBytes(Number(a.total_size) || 0))}${a.asset ? ' · ' + esc(a.asset.name || a.asset.id) : ''}`,
        tag: a.latest_version != null ? `v${a.latest_version}` : 'artifact',
      })),
    },
    {
      title: 'Contract assets',
      items: assets.map(({ a }) => ({
        icon: 'layers',
        href: `#/assets/${enc(a.id)}`,
        titleHtml: highlight(a.name || a.id, q),
        subHtml: `${esc((ASSET_KIND_META[a.kind] || {}).label || a.kind || 'asset')} · ${esc(truncate(a.description || a.id, 72))}`,
        tag: a.kind || 'asset',
      })),
    },
    {
      title: 'Findings',
      items: findings.map(({ f }) => ({
        icon: 'shield',
        href: `#/findings/${enc(f.id)}`,
        titleHtml: highlight(f.title || f.id, q),
        subHtml: `<span class="mono">${esc(f.code || '')}</span> · ${esc(classLabel(f.class))} · ${esc(f.target || '')}`,
        tag: (SEV_META[f.severity] || SEV_META.info).label,
      })),
    },
    {
      title: 'Exploit vectors',
      items: vectors.map(({ v }) => ({
        icon: 'crosshair',
        href: `#/vectors?q=${enc(v.id)}`,
        titleHtml: highlight(`${v.code || ''} — ${v.name || v.id}`, q),
        subHtml: `${esc(classLabel(v.class))} · targets ${esc((v.targets || []).join(', ') || 'any')}`,
        tag: v.proven ? 'proven' : v.implemented ? 'implemented' : 'planned',
      })),
    },
    {
      title: 'Agent runs',
      items: runs.map(({ r }) => ({
        icon: 'activity',
        href: `#/runs/${enc(r.id)}`,
        titleHtml: highlight(r.goal || r.id, q),
        subHtml: `<span class="mono">${esc(shortId(r.id, 16))}</span> · ${esc(plannerLabel(r.planner))} · ${esc((r.vector_ids || []).length)} vector(s)`,
        tag: r.status,
      })),
    },
  ];
}

const onSearchInput = debounce(async () => {
  const input = $('#search-input');
  if (!input) return;
  const q = input.value.trim();
  search.q = q;
  if (!q) { showSearchLinks(); return; }
  search.mode = 'results';
  openSearch();
  const reqId = ++search.requestId;
  const fresh = state.searchCache.at && Date.now() - state.searchCache.at < 20000;
  if (!fresh) {
    const pop = $('#search-results');
    if (pop) { pop.hidden = false; pop.innerHTML = `<div class="search-loading">${spinner()}<span>Searching findings, vectors, runs, assets and code artifacts…</span></div>`; }
  }
  let data;
  try { data = await ensureSearchData(); } catch { data = { findings: [], vectors: [], runs: [] }; }
  if (reqId !== search.requestId) return;
  const inputNow = $('#search-input');
  if (!inputNow || inputNow.value.trim() !== q) return;
  renderSearchGroups(buildSearchGroups(q, data));
  openSearch();
}, 130);

function onSearchFocus() {
  const input = $('#search-input');
  if (!input) return;
  if (!search.open) {
    if (input.value.trim()) onSearchInput();
    else showSearchLinks();
  }
}

function onSearchKeydown(e) {
  if (e.key === 'ArrowDown') {
    e.preventDefault();
    if (!search.open) { onSearchFocus(); return; }
    if (!search.items.length) return;
    search.index = (search.index + 1) % search.items.length;
    updateSearchActive();
  } else if (e.key === 'ArrowUp') {
    e.preventDefault();
    if (!search.items.length) return;
    search.index = (search.index - 1 + search.items.length) % search.items.length;
    updateSearchActive();
  } else if (e.key === 'Enter') {
    e.preventDefault();
    const item = search.items[search.index];
    if (item) goSearchItem(item);
  } else if (e.key === 'Escape') {
    e.preventDefault();
    closeSearch();
    $('#search-input')?.blur();
  } else if (e.key === 'Tab') {
    closeSearch();
  }
}

function isTypingTarget(el) {
  if (!el) return false;
  const tag = (el.tagName || '').toLowerCase();
  return tag === 'input' || tag === 'textarea' || tag === 'select' || el.isContentEditable === true;
}

function onGlobalKeydown(e) {
  if (e.key === 'Escape') {
    if (activeModal) { e.preventDefault(); closeModal(); return; }
    if (activeDrawer) { e.preventDefault(); closeDrawer(); return; }
    if (search.open) { closeSearch(); $('#search-input')?.blur(); return; }
    if ($('#sidebar')?.classList.contains('is-open')) { closeSidebar(); return; }
    return;
  }
  if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey && !isTypingTarget(e.target)) {
    e.preventDefault();
    const input = $('#search-input');
    if (input) { input.focus(); input.select(); onSearchFocus(); }
    return;
  }
  if ((e.key === 'r' || e.key === 'R') && !e.ctrlKey && !e.metaKey && !e.altKey && !isTypingTarget(e.target)) {
    // Only when no modal/drawer is open, to avoid clobbering in-progress work.
    if (!activeModal && !activeDrawer && !search.open) { e.preventDefault(); triggerRefresh(); }
  }
}

// ---- live event feed -------------------------------------------------------

function normalizeFeedEvent(ev) {
  const out = { ...(ev || {}) };
  if (!out.kind) out.kind = 'log';
  if (out.data == null) out.data = {};
  if (!out.created_at) out.created_at = new Date().toISOString();
  return out;
}
function eventKey(ev) {
  if (ev && ev.kind === 'agent_event' && ev.data && ev.data.id != null) return `a:${ev.data.id}`;
  return `s:${ev && ev.seq != null ? ev.seq : ''}:${ev && ev.kind ? ev.kind : ''}`;
}
function mergeFeed(events) {
  const map = new Map();
  for (const e of state.feed) map.set(eventKey(e), e);
  for (const raw of safeArray(events)) {
    if (!raw || typeof raw !== 'object') continue;
    const e = normalizeFeedEvent(raw);
    map.set(eventKey(e), e);
  }
  const merged = Array.from(map.values());
  merged.sort((a, b) => {
    const ta = parseDate(a.created_at)?.getTime() || 0;
    const tb = parseDate(b.created_at)?.getTime() || 0;
    if (tb !== ta) return tb - ta;
    return (Number(b.seq) || 0) - (Number(a.seq) || 0);
  });
  state.feed = merged.slice(0, 80);
  state.feedKeys = new Set(state.feed.map(eventKey));
}
function pushFeed(ev) {
  const item = normalizeFeedEvent(ev);
  const key = eventKey(item);
  if (state.feedKeys.has(key)) return false;
  state.feedKeys.add(key);
  state.feed.unshift(item);
  if (state.feed.length > 80) {
    const removed = state.feed.splice(80);
    for (const r of removed) state.feedKeys.delete(eventKey(r));
  }
  return true;
}

function eventPresentation(ev) {
  const kind = ev.kind || 'log';
  const d = asObject(ev.data);
  if (kind === 'agent_event') {
    const k = String(d.kind || 'event');
    const MAP = {
      finding: { icon: 'shield', tone: 'k-finding', title: 'Finding' },
      tool_call: { icon: 'terminal', tone: 'k-tool', title: 'Tool call' },
      tool_result: { icon: 'check', tone: 'k-tool', title: 'Tool result' },
      plan: { icon: 'list', tone: 'k-intent', title: 'Plan' },
      fact: { icon: 'spark', tone: 'k-fact', title: 'Fact' },
      spawned: { icon: 'cpu', tone: 'k-run', title: 'Agent spawned' },
      completed: { icon: 'check', tone: 'k-done', title: 'Completed' },
      failed: { icon: 'alert', tone: 'k-fail', title: 'Failed' },
      cancelled: { icon: 'stop', tone: 'k-fail', title: 'Cancelled' },
      pause_requested: { icon: 'pause', tone: 'k-fact', title: 'Pause requested' },
      resumed: { icon: 'play', tone: 'k-done', title: 'Resumed' },
      llm_delta: { icon: 'spark', tone: 'k-run', title: 'LLM stream' },
      llm_done: { icon: 'spark', tone: 'k-run', title: 'LLM done' },
      note: { icon: 'info', tone: 'k-intent', title: 'Note' },
      inbox: { icon: 'inbox', tone: 'k-intent', title: 'Inbox' },
    };
    const meta = MAP[k] || { icon: 'activity', tone: 'k-tool', title: k };
    const text = d.message || d.text || (typeof d === 'string' ? d : k);
    return { icon: meta.icon, tone: meta.tone, title: meta.title, text: String(text || 'event'), href: ev.run_id ? `#/runs/${enc(ev.run_id)}` : null };
  }
  if (kind === 'finding') {
    const sev = (SEV_META[d.severity] || {}).label;
    return { icon: 'shield', tone: 'k-finding', title: sev ? `Finding · ${sev}` : 'Finding', text: d.title || d.id || 'recorded', href: d.id ? `#/findings/${enc(d.id)}` : '#/findings' };
  }
  if (kind === 'run') {
    const rid = d.id || d.run_id || ev.run_id;
    if (d.action === 'frozen') {
      const reason = String(d.reason || 'budget/wall budget exhausted');
      const since = d.frozen_at ? ` · frozen ${timeAgo(d.frozen_at)}` : '';
      return { icon: 'pause', tone: 'k-pause', title: 'Run frozen', text: `run ${shortId(String(rid || ''), 12)} — ${reason}; agents paused (not cancelled)${since}`, href: rid ? `#/runs/${enc(rid)}` : '#/runs' };
    }
    if (d.action === 'unfrozen') {
      const reason = String(d.reason || '').trim();
      return { icon: 'play', tone: 'k-done', title: 'Run unfrozen', text: `run ${shortId(String(rid || ''), 12)} — agents resumed automatically${reason ? ` · overrun cleared: ${reason}` : ''}`, href: rid ? `#/runs/${enc(rid)}` : '#/runs' };
    }
    if (d.action === 'tokens_added') {
      const added = Number(d.added) || 0;
      const budget = Number(d.token_budget) || 0;
      const extra = d.resumed ? ' · resumed' : '';
      return { icon: 'plus', tone: 'k-run', title: 'Tokens added', text: `run ${shortId(String(rid || ''), 12)} — +${fmtNum(added)} tokens${budget ? ` (budget ${fmtNum(budget)})` : ' (unlimited)'}${extra}`, href: rid ? `#/runs/${enc(rid)}` : '#/runs' };
    }
    if (d.action === 'wall_extended') {
      const added = Math.max(0, Math.floor(Number(d.added_secs) || 0));
      const maxWall = Math.max(0, Math.floor(Number(d.max_wall_secs) || 0));
      const extra = d.resumed ? ' · resumed' : '';
      return { icon: 'clock', tone: 'k-run', title: 'Wall clock extended', text: `run ${shortId(String(rid || ''), 12)} — +${fmtWallSecs(added)}${maxWall ? ` (max wall ${fmtWallSecs(maxWall)})` : ''}${extra}`, href: rid ? `#/runs/${enc(rid)}` : '#/runs' };
    }
    if (d.action === 'agents_upgraded') {
      const upgraded = safeArray(d.upgraded);
      const count = upgraded.reduce((n, u) => n + (Number(u && u.count) || safeArray(u && u.new_agents).length || safeArray(u && u.old_agents).length || 0), 0);
      const version = d.cluster_version != null && d.cluster_version !== '' ? ` to cluster v${d.cluster_version}` : '';
      return { icon: 'refresh', tone: 'k-run', title: 'Agents upgraded', text: `run ${shortId(String(rid || ''), 12)} — ${count} agent${count === 1 ? '' : 's'} upgraded${version}`, href: rid ? `#/runs/${enc(rid)}` : '#/runs' };
    }
    return { icon: 'activity', tone: 'k-run', title: 'Run', text: `${d.goal || rid || ''} — ${d.status || 'updated'}`, href: rid ? `#/runs/${enc(rid)}` : '#/runs' };
  }
  if (kind === 'testnet') {
    const t = asObject(d.testnet || d);
    const action = String(d.action || t.status || 'updated');
    const automatic = d.automatic === true;
    const instN = Array.isArray(d.instances) ? d.instances.length : (typeof d.instances === 'number' ? d.instances : null);
    const nodeN = safeArray(t.nodes).length || (d.alive_nodes != null ? Number(d.alive_nodes) : 0);
    let text;
    if (action === 'running') text = `${t.name || t.id || 'testnet'} — running${d.alive_nodes != null ? ` · ${d.alive_nodes} node(s) alive` : ''}`;
    else if (action === 'resizing') text = `${t.name || t.id || 'testnet'} — resizing from ${asObject(d.from).gateways ?? '?'} gateway(s) / ${asObject(d.from).peers ?? '?'} peer(s) to ${asObject(d.to).gateways ?? t.gateways} / ${asObject(d.to).peers ?? t.peers}`;
    else if (action === 'resized') text = `${t.name || t.id || 'testnet'} — resized to ${t.gateways} gateway(s) / ${t.peers} peer(s)`;
    else if (action === 'restarting') text = `${t.name || t.id || 'testnet'} — restarting${automatic ? ' · automatic restore after workbench restart' : ' · re-provisioning nodes'}${instN ? ` · ${instN} instance(s)` : ''}`;
    else if (action === 'restarted') text = `${t.name || t.id || 'testnet'} — restarted${automatic ? ' · automatic restore' : ''}${nodeN ? ` · ${nodeN} node(s) ready` : ''}${instN != null ? ` · ${instN} instance(s) re-materialized` : ''}${d.all_instances_hosted === false ? ' · some instances not hosted on all nodes' : ''}${Number(t.restart_count) ? ` · restart #${Number(t.restart_count)}` : ''}`;
    else if (action === 'failed') text = `${t.name || t.id || 'testnet'} — failed${t.error ? ': ' + String(t.error).slice(0, 90) : ''}`;
    else if (action === 'instance_imported') text = `${t.name || t.id || 'testnet'} — instance imported${d.instance && d.instance.name ? ': ' + d.instance.name : ''}`;
    else text = `${t.name || t.id || 'testnet'} — ${action}`;
    return { icon: 'network', tone: 'k-testnet', title: 'Testnet', text, href: '#/testnet' };
  }
  if (kind === 'instance') {
    const i = asObject(d.instance || d);
    return { icon: 'layers', tone: 'k-evidence', title: 'Instance', text: `${i.name || i.id || 'instance'} — ${d.action || 'imported'}`, href: '#/testnet' };
  }
  if (kind === 'contract') {
    const a = asObject(d.artifact || d);
    return { icon: 'box', tone: 'k-intent', title: 'Contract', text: `${a.name || a.id || 'artifact'} — ${d.action || 'registered'}`, href: '#/contracts' };
  }
  if (kind === 'report') {
    const r = asObject(d);
    return { icon: 'file', tone: 'k-done', title: 'Report', text: `${r.title || r.filename || r.id || 'report'}${r.format ? ' · ' + r.format : ''}`, href: r.id ? `#/reports/${enc(r.id)}` : '#/reports' };
  }
  if (kind === 'evidence') {
    return { icon: 'archive', tone: 'k-evidence', title: 'Evidence', text: d.label || d.kind || d.id || 'captured', href: d.id ? `#/evidence/${enc(d.id)}` : '#/evidence' };
  }
  if (kind === 'code_artifact') {
    const aid = d.artifact_id || d.id;
    const action = String(d.action || 'updated').replace(/_/g, ' ');
    return { icon: 'code', tone: 'k-tool', title: 'Code artifact', text: `${d.name || aid || 'artifact'} — ${action}${d.latest_version != null ? ' · v' + d.latest_version : ''}`, href: aid ? `#/code-artifacts/${enc(aid)}` : '#/code-artifacts' };
  }
  if (kind === 'intent') {
    const rid = d.run_id || ev.run_id;
    return { icon: 'list', tone: 'k-intent', title: 'Intent', text: d.title || d.message || d.status || 'updated', href: rid ? `#/runs/${enc(rid)}` : '#/runs' };
  }
  if (kind === 'graph') {
    return { icon: 'graph', tone: 'k-intent', title: 'Graph', text: d.message || 'projection updated', href: ev.run_id ? `#/graph?run_id=${enc(ev.run_id)}` : '#/graph' };
  }
  return { icon: 'terminal', tone: 'k-tool', title: kind, text: d.message || d.line || d.msg || 'event', href: ev.run_id ? `#/runs/${enc(ev.run_id)}` : null };
}

function feedItemHTML(ev) {
  const p = eventPresentation(ev);
  const key = eventKey(ev);
  const body = `<span class="feed-icon ${p.tone}">${icon(p.icon)}</span><span class="feed-body"><span class="feed-top"><span class="feed-title">${esc(p.title)}</span><span class="feed-time">${esc(timeAgo(ev.created_at))}</span></span><span class="feed-text">${esc(p.text)}</span></span>`;
  if (p.href && p.href.startsWith('#/')) return `<a class="feed-item" href="${esc(p.href)}" data-feed-key="${esc(key)}">${body}</a>`;
  return `<div class="feed-item" data-feed-key="${esc(key)}">${body}</div>`;
}
function feedListHTML() {
  if (!state.feed.length) {
    return `<div class="feed-empty">No events yet. Start a run or launch an attack vector — agent events, findings and evidence will stream here live.</div>`;
  }
  return state.feed.slice(0, 40).map((ev) => feedItemHTML(ev)).join('');
}

// dashboard live refresh hook (registered by pageDashboard)
let dashRefreshFn = null;
const scheduleDashRefresh = debounce(() => {
  if (state.route.name === 'dashboard' && typeof dashRefreshFn === 'function') dashRefreshFn();
}, 900);

function prependFeedItem(ev) {
  const list = $('#dash-feed');
  if (!list) return;
  const key = eventKey(ev);
  for (const child of Array.from(list.children)) {
    if (child.getAttribute('data-feed-key') === key) return;
  }
  const empty = list.querySelector('.feed-empty');
  if (empty) empty.remove();
  const tpl = document.createElement('template');
  tpl.innerHTML = feedItemHTML(ev).trim();
  const node = tpl.content.firstElementChild;
  if (!node) return;
  list.prepend(node);
  while (list.children.length > 40) list.lastElementChild.remove();
}

// ---- SSE -------------------------------------------------------------------

let eventSource = null;
let sseReconnectTimer = null;

function updateSseUi() {
  const chip = $('#sse-chip');
  const dot = $('#sse-dot');
  const label = $('#sse-label');
  if (!chip) return;
  chip.classList.toggle('is-live', state.sse.connected);
  chip.classList.toggle('is-offline', !state.sse.connected);
  if (label) label.textContent = state.sse.connected ? 'live' : state.sse.status === 'connecting' ? 'connecting' : state.sse.status === 'reconnecting' ? 'reconnecting' : 'offline';
  if (dot) dot.className = 'dot ' + (state.sse.connected ? 'is-live' : state.sse.status === 'connecting' || state.sse.status === 'reconnecting' ? 'is-warn' : 'is-bad');
  chip.title = state.sse.connected
    ? `Live event stream connected${state.sse.lastAt ? ' · last event ' + timeAgo(new Date(state.sse.lastAt).toISOString()) : ''}`
    : 'Live event stream disconnected — reconnecting';
}

function connectSSE() {
  if (sseReconnectTimer) { clearTimeout(sseReconnectTimer); sseReconnectTimer = null; }
  if (eventSource) { try { eventSource.close(); } catch { /* noop */ } eventSource = null; }
  if (typeof EventSource === 'undefined') {
    state.sse.connected = false;
    state.sse.status = 'offline';
    updateSseUi();
    return;
  }
  if (state.sse.status !== 'reconnecting') state.sse.status = 'connecting';
  updateSseUi();
  let es;
  try { es = new EventSource('/api/events'); } catch { scheduleSseReconnect(); return; }
  eventSource = es;
  es.onopen = () => {
    state.sse.connected = true;
    state.sse.status = 'live';
    state.sse.lastAt = Date.now();
    // Recompute in-flight restores from the server's replay after a reconnect; otherwise
    // a `restarted` event missed while disconnected would keep suppressing "online" toasts.
    state.sse.restarting = new Set();
    updateSseUi();
  };
  es.onerror = () => {
    const wasConnected = state.sse.connected;
    state.sse.connected = false;
    state.sse.status = 'reconnecting';
    updateSseUi();
    if (es.readyState === 2) scheduleSseReconnect();
    else if (wasConnected) { /* browser auto-reconnects */ }
  };
  for (const kind of SSE_EVENTS) {
    es.addEventListener(kind, (e) => {
      let ev;
      try { ev = JSON.parse(e.data); } catch { return; }
      if (ev && typeof ev === 'object') {
        if (!ev.kind) ev.kind = kind;
        handleServerEvent(ev);
      }
    });
  }
  es.onmessage = (e) => {
    try {
      const ev = JSON.parse(e.data);
      if (ev && typeof ev === 'object') handleServerEvent(ev);
    } catch { /* ignore keep-alive/comment frames */ }
  };
}

function scheduleSseReconnect() {
  if (sseReconnectTimer) return;
  state.sse.status = 'reconnecting';
  updateSseUi();
  sseReconnectTimer = setTimeout(() => { sseReconnectTimer = null; connectSSE(); }, 3000);
}

function maybeToastForEvent(ev) {
  if (!ev) return;
  if (ev.kind === 'finding') {
    const f = asObject(ev.data);
    if (!f.id || !f.title) return;
    const key = `finding:${f.id}:${f.status || ''}:${f.updated_at || ''}`;
    if (state.sse.notified.has(key)) return;
    state.sse.notified.add(key);
    if (state.sse.notified.size > 240) state.sse.notified = new Set(Array.from(state.sse.notified).slice(-160));
    if (state.route.name === 'finding' && state.route.id === f.id) return;
    toast({
      type: 'finding',
      title: `${(SEV_META[f.severity] || SEV_META.info).label} · ${f.code || 'finding'}`,
      message: truncate(f.title, 120),
      href: `#/findings/${f.id}`,
      timeout: 7000,
    });
    return;
  }
  if (ev.kind === 'run') {
    const r = asObject(ev.data);
    const rid = r.id || r.run_id || ev.run_id;
    // Freeze/unfreeze state changes are action events emitted in addition to the full-Run
    // update; toast them once, keyed by (run id, frozen_at) / the unfrozen event, and skip
    // when the operator is already on that run's page.
    if (r.action === 'frozen') {
      if (!rid) return;
      const key = `run:${rid}:frozen:${r.frozen_at || r.reason || ''}`;
      if (state.sse.notified.has(key)) return;
      state.sse.notified.add(key);
      if (state.sse.notified.size > 240) state.sse.notified = new Set(Array.from(state.sse.notified).slice(-160));
      if (state.route.name === 'run' && state.route.id === rid) return;
      toast({
        type: 'info',
        title: 'Run frozen',
        message: `${truncate(r.reason || 'budget/wall budget exhausted', 120)} — agents paused (not cancelled); add tokens or extend the wall clock to resume automatically`,
        href: `#/runs/${rid}`,
        timeout: 8500,
      });
      return;
    }
    if (r.action === 'unfrozen') {
      if (!rid) return;
      const key = `run:${rid}:unfrozen:${ev.seq != null ? ev.seq : (ev.created_at || r.reason || '')}`;
      if (state.sse.notified.has(key)) return;
      state.sse.notified.add(key);
      if (state.sse.notified.size > 240) state.sse.notified = new Set(Array.from(state.sse.notified).slice(-160));
      if (state.route.name === 'run' && state.route.id === rid) return;
      const reason = String(r.reason || '').trim();
      toast({
        type: 'success',
        title: 'Run unfrozen',
        message: `${reason ? `Overrun cleared: ${truncate(reason, 100)} — ` : ''}agents resumed automatically`,
        href: `#/runs/${rid}`,
        timeout: 6500,
      });
      return;
    }
    if (!rid || !['completed', 'failed', 'cancelled'].includes(r.status)) return;
    const key = `run:${rid}:${r.status}`;
    if (state.sse.notified.has(key)) return;
    state.sse.notified.add(key);
    if (state.sse.notified.size > 240) state.sse.notified = new Set(Array.from(state.sse.notified).slice(-160));
    if (state.route.name === 'run' && state.route.id === rid) return;
    const ok = r.status === 'completed';
    toast({
      type: ok ? 'run' : 'error',
      title: ok ? 'Run completed' : `Run ${r.status}`,
      message: truncate(r.goal || rid, 120),
      href: `#/runs/${rid}`,
      timeout: 8000,
    });
    return;
  }
  if (ev.kind === 'testnet') {
    const d = asObject(ev.data);
    const t = asObject(d.testnet || d);
    const tid = t.id || ev.run_id;
    const action = String(d.action || '');
    const status = t.status || action;
    if (!tid || !status) return;
    const automatic = d.automatic === true;
    const instN = Array.isArray(d.instances) ? d.instances.length : (typeof d.instances === 'number' ? d.instances : null);
    // Remember a testnet that is being re-provisioned so the generic `running` event emitted
    // mid-restart does not raise a competing "Testnet online" toast before `restarted`.
    if (action === 'restarting') state.sse.restarting.add(tid);
    else if (action === 'restarted' || action === 'stopped' || status === 'failed') state.sse.restarting.delete(tid);
    // `resized`/`restarted` share status=running with the generic `running` event; give them
    // their own key so the specific toast is not swallowed by the already-notified running event.
    const actionTag = ['resizing', 'resized', 'restarting', 'restarted'].includes(action) ? `:${action}` : '';
    const key = `tn:${tid}:${status}${actionTag}`;
    if (state.sse.notified.has(key)) return;
    state.sse.notified.add(key);
    if (state.sse.notified.size > 240) state.sse.notified = new Set(Array.from(state.sse.notified).slice(-160));
    if (d.action === 'resized') {
      const count = safeArray(t.nodes).length;
      toast({ type: 'success', title: 'Testnet resized', message: `${t.name || tid} — ${t.gateways} gateway${Number(t.gateways) === 1 ? '' : 's'} + ${t.peers} peer${Number(t.peers) === 1 ? '' : 's'} · ${count} node${count === 1 ? '' : 's'} live`, href: '#/testnet', timeout: 6500 });
      return;
    }
    if (action === 'restarting') {
      if (automatic) toast({ type: 'info', title: 'Restoring testnet', message: `${t.name || tid} — re-provisioning persisted testnet after a workbench restart`, href: '#/testnet', timeout: 5500 });
      return;
    }
    if (action === 'restarted') {
      const count = safeArray(t.nodes).length || (d.alive_nodes != null ? Number(d.alive_nodes) : 0) || (Number(t.gateways) || 0) + (Number(t.peers) || 0);
      const restarts = Number(t.restart_count) || 0;
      toast({
        type: 'success',
        title: automatic ? 'Testnet restored' : 'Testnet restarted',
        message: `${t.name || tid} — ${count} node${count === 1 ? '' : 's'} ready${instN != null ? ` · ${instN} instance${instN === 1 ? '' : 's'} re-materialized` : ''}${d.all_instances_hosted === false ? ' · some instances not hosted on all nodes' : ''}${restarts ? ` · restart #${restarts}` : ''}${automatic ? ' · automatic restore' : ''}`,
        href: '#/testnet',
        timeout: 6500,
      });
      return;
    }
    if (status === 'running' && action !== 'instance_imported') {
      if (state.sse.restarting.has(tid)) return;
      const count = safeArray(t.nodes).length || (d.alive_nodes != null ? Number(d.alive_nodes) : 0) || (Number(t.gateways) || 0) + (Number(t.peers) || 0);
      toast({ type: 'success', title: 'Testnet online', message: `${t.name || tid} — ${count} node${count === 1 ? '' : 's'} ready`, href: '#/testnet', timeout: 5000 });
    } else if (status === 'failed') {
      toast({ type: 'error', title: 'Testnet failed', message: t.error || t.name || tid, href: '#/testnet', timeout: 9000 });
    }
  }
}

function handleServerEvent(raw) {
  if (!raw || typeof raw !== 'object') return;
  const ev = normalizeFeedEvent(raw);
  if (ev.seq != null) state.sse.seq = Math.max(state.sse.seq || 0, Number(ev.seq) || 0);
  state.sse.lastAt = Date.now();
  state.sse.connected = true;
  state.sse.status = 'live';
  updateSseUi();
  pushFeed(ev);
  if (state.route.name === 'dashboard') {
    prependFeedItem(ev);
    scheduleDashRefresh();
  }
  maybeToastForEvent(ev);
  if (['run', 'finding', 'evidence', 'testnet', 'instance', 'contract', 'report'].includes(ev.kind)) scheduleShellRefresh();
  if (typeof state.pageEventHandler === 'function') {
    try { state.pageEventHandler(ev); } catch (err) { console.error('page event handler failed', err); }
  }
}

// ---- shell status ----------------------------------------------------------

function setNavBadge(name, value, { hot = false, cap = 0 } = {}) {
  const el = document.querySelector(`[data-badge="${name}"]`);
  if (!el) return;
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) { el.hidden = true; el.textContent = ''; return; }
  el.hidden = false;
  el.textContent = cap && n > cap ? `${cap}+` : String(n);
  el.classList.toggle('is-hot', !!hot);
}

function updateShellUi() {
  const { health, testnets, counts } = state.shell;
  const online = !!(health && health.ok) || state.sse.connected;
  const dot = $('#side-status-dot');
  if (dot) dot.className = 'dot ' + (online ? 'is-live' : 'is-bad');
  const title = $('#side-status-title');
  if (title) title.textContent = online ? 'System operational' : 'Server unreachable';
  const sub = $('#side-status-sub');
  if (sub) sub.textContent = health ? `API v${health.version || APP_VERSION_FALLBACK} · ${health.llm_configured ? 'LLM ready' : 'deterministic mode'}` : 'freenet-loophole API';
  const ver = $('#side-version');
  if (ver) ver.textContent = (health && health.version) || APP_VERSION_FALLBACK;

  const runningTn = safeArray(testnets).filter((t) => t.status === 'running').length;
  const runningCount = runningTn || (health && Number(health.active_testnets)) || 0;
  const chip = $('#testnet-chip');
  const chipDot = $('#testnet-chip-dot');
  const chipLabel = $('#testnet-chip-label');
  if (chip) chip.title = runningCount ? `${runningCount} testnet${runningCount === 1 ? '' : 's'} running — open test network console` : 'No running testnet — open test network console';
  if (chipDot) chipDot.className = 'dot ' + (runningCount > 0 ? 'is-live' : 'is-idle');
  if (chipLabel) chipLabel.textContent = runningCount > 0 ? `${runningCount} testnet${runningCount === 1 ? '' : 's'} live` : 'No testnet';

  if (counts) {
    setNavBadge('findings', counts.findings, { hot: Number(counts.critical_findings) > 0 });
    setNavBadge('runs', counts.active_runs);
    setNavBadge('testnets', runningCount);
    setNavBadge('evidence', counts.evidence, { cap: 999 });
    setNavBadge('vectors', counts.vectors);
  } else {
    setNavBadge('testnets', runningCount);
  }
}

async function refreshShell() {
  try {
    const d = await api.get('/api/dashboard');
    if (d && typeof d === 'object') {
      state.shell.health = d.health || state.shell.health;
      state.shell.testnets = safeArray(d.testnets);
      state.shell.counts = d.counts || state.shell.counts;
      state.shell.loadedAt = Date.now();
    }
  } catch {
    try {
      const h = await api.get('/api/health');
      if (h) state.shell.health = h;
    } catch { /* offline — keep previous shell state */ }
  }
  updateShellUi();
}
const scheduleShellRefresh = debounce(() => { refreshShell(); }, 1800);

function bindChrome() {
  const menu = $('#menu-btn');
  if (menu) menu.addEventListener('click', () => {
    if ($('#sidebar')?.classList.contains('is-open')) closeSidebar(); else openSidebar();
  });
  $('#sidebar-close')?.addEventListener('click', closeSidebar);
  $('#sidebar-scrim')?.addEventListener('click', closeSidebar);
  $$('.nav-item').forEach((a) => a.addEventListener('click', () => closeSidebar()));
  $('#refresh-btn')?.addEventListener('click', triggerRefresh);
  $('#theme-toggle')?.addEventListener('click', toggleTheme);
  try {
    const mq = window.matchMedia('(prefers-color-scheme: light)');
    mq.addEventListener?.('change', (e) => {
      let stored = null;
      try { stored = window.localStorage.getItem(THEME_KEY); } catch { /* private mode */ }
      if (!stored) applyTheme(e.matches ? 'light' : 'dark', false);
    });
  } catch { /* matchMedia unavailable */ }
  $('#new-run-btn')?.addEventListener('click', () => openCreateRunModal());

  const input = $('#search-input');
  if (input) {
    input.addEventListener('focus', onSearchFocus);
    input.addEventListener('input', () => onSearchInput());
    input.addEventListener('keydown', onSearchKeydown);
  }
  document.addEventListener('pointerdown', (e) => {
    if (search.open && !e.target.closest('#global-search')) closeSearch();
  });
  document.addEventListener('keydown', onGlobalKeydown);
  window.addEventListener('hashchange', () => renderRoute());
  window.addEventListener('online', () => {
    if (!state.sse.connected) connectSSE();
    refreshShell();
  });
  window.addEventListener('offline', () => {
    state.sse.connected = false;
    state.sse.status = 'offline';
    updateSseUi();
  });
  setInterval(() => {
    updateSseUi();
    if (!state.sse.connected && !sseReconnectTimer) connectSSE();
  }, 20000);
}


// ---------------------------------------------------------------------------
// 6a. Dashboard
// ---------------------------------------------------------------------------

const DEFAULT_COUNTS = {
  testnets: 0, running_testnets: 0, contracts: 0, instances: 0, vectors: 0, implemented_vectors: 0,
  proven_vectors: 0, runs: 0, active_runs: 0, findings: 0, confirmed_findings: 0, critical_findings: 0,
  evidence: 0, skills: 0, reports: 0,
};

function dashboardSkeleton() {
  return `<div class="skeleton-page">
    <div class="page-head"><div class="page-head-main"><div class="sk sk-line w-30"></div><div class="sk sk-title" style="width:44%"></div><div class="sk sk-line w-60"></div></div></div>
    <div class="sk sk-hero"></div>
    <div class="sk-grid">${Array.from({ length: 6 }, () => '<div class="sk sk-card"></div>').join('')}</div>
    <div class="dash-grid"><div class="sk sk-panel"></div><div class="sk sk-panel"></div></div>
    <div class="dash-row"><div class="sk sk-panel"></div><div class="sk sk-panel"></div></div>
  </div>`;
}

function normalizeDashboard(d) {
  const src = asObject(d);
  return {
    health: src.health && typeof src.health === 'object' ? src.health : null,
    counts: { ...DEFAULT_COUNTS, ...asObject(src.counts) },
    severity: safeArray(src.severity).map((s) => ({ severity: s.severity || 'info', count: Number(s.count) || 0 })),
    classes: safeArray(src.classes),
    recent_runs: safeArray(src.recent_runs),
    recent_findings: safeArray(src.recent_findings),
    testnets: safeArray(src.testnets),
    vector_coverage: safeArray(src.vector_coverage),
    recent_events: safeArray(src.recent_events),
  };
}

function deepSevRank(sev) { return SEVERITIES.indexOf(sev) < 0 ? 99 : SEVERITIES.indexOf(sev); }

async function composeDashboardFallback(primaryErr) {
  const [health, testnets, vectors, findings, runs, evidence, skills, contracts, instances, reports] = await Promise.all([
    api.get('/api/health').catch(() => null),
    api.get('/api/testnets').catch(() => null),
    api.get('/api/vectors').catch(() => null),
    api.get('/api/findings').catch(() => null),
    api.get('/api/runs?limit=50').catch(() => null),
    api.get('/api/evidence').catch(() => null),
    api.get('/api/skills').catch(() => null),
    api.get('/api/contracts').catch(() => null),
    api.get('/api/instances').catch(() => null),
    api.get('/api/reports').catch(() => null),
  ]);
  if (!health && !testnets && !vectors && !findings && !runs) throw primaryErr;
  const vs = safeArray(vectors);
  const fs = safeArray(findings);
  const rs = safeArray(runs);
  const tns = safeArray(testnets);
  const insts = safeArray(instances);
  const classes = [];
  for (const key of Object.keys(CLASS_META)) {
    const cv = vs.filter((v) => v.class === key);
    const cf = fs.filter((f) => f.class === key);
    if (!cv.length && !cf.length) continue;
    classes.push({ class: key, label: CLASS_META[key].label, vectors: cv.length, proven: cv.filter((v) => v.proven).length, findings: cf.length });
  }
  const vector_coverage = classes.map((c) => ({ class: c.class, label: c.label, total: c.vectors, proven: c.proven, implemented: vs.filter((v) => v.class === c.class && v.implemented).length }));
  const severity = SEVERITIES.map((s) => ({ severity: s, count: fs.filter((f) => f.severity === s).length })).filter((x) => x.count > 0 || x.severity !== 'info');
  const activeRuns = rs.filter((r) => ['queued', 'planning', 'running', 'paused'].includes(r.status)).length;
  const counts = {
    ...DEFAULT_COUNTS,
    testnets: tns.length,
    running_testnets: tns.filter((t) => t.status === 'running').length,
    contracts: safeArray(contracts).length,
    instances: insts.length,
    vectors: vs.length,
    implemented_vectors: vs.filter((v) => v.implemented).length,
    proven_vectors: vs.filter((v) => v.proven).length,
    runs: rs.length,
    active_runs: activeRuns,
    findings: fs.length,
    confirmed_findings: fs.filter((f) => f.status === 'confirmed').length,
    critical_findings: fs.filter((f) => f.severity === 'critical').length,
    evidence: safeArray(evidence).length,
    skills: safeArray(skills).length,
    reports: safeArray(reports).length,
  };
  const sortedFindings = fs.slice().sort((a, b) => deepSevRank(a.severity) - deepSevRank(b.severity) || String(b.updated_at || '').localeCompare(String(a.updated_at || '')));
  return {
    health,
    counts,
    severity,
    classes,
    recent_runs: rs.slice(0, 8),
    recent_findings: sortedFindings.slice(0, 8),
    testnets: tns,
    vector_coverage,
    recent_events: [],
  };
}

async function fetchDashboard() {
  try {
    const d = await api.get('/api/dashboard');
    if (d && typeof d === 'object' && (d.counts || d.health)) return normalizeDashboard(d);
    throw new ApiError('Unexpected dashboard payload', 500, '/api/dashboard');
  } catch (err) {
    if (err && err.name === 'AbortError') throw err;
    return composeDashboardFallback(err);
  }
}

function donutSVG(items, total, { size = 150, stroke = 16 } = {}) {
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const cx = size / 2;
  const nonzero = items.filter((i) => i.count > 0);
  let segs = `<circle cx="${cx}" cy="${cx}" r="${r}" fill="none" stroke="var(--panel-3)" stroke-width="${stroke}"/>`;
  if (total > 0 && nonzero.length) {
    let offset = 0;
    for (const it of nonzero) {
      const frac = it.count / total;
      const gap = nonzero.length > 1 ? 2.5 : 0;
      const len = Math.max(0, frac * c - gap);
      segs += `<circle cx="${cx}" cy="${cx}" r="${r}" fill="none" stroke="${it.color}" stroke-width="${stroke}" stroke-dasharray="${len.toFixed(2)} ${(c - len).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" stroke-linecap="butt"/>`;
      offset += frac * c;
    }
  }
  return `<svg viewBox="0 0 ${size} ${size}" width="${size}" height="${size}" role="img" aria-label="Findings by severity">${segs}</svg>`;
}

function overviewHTML(data) {
  const c = data.counts;
  const h = data.health || {};
  const running = c.running_testnets || 0;
  const sse = state.sse.connected ? 'live' : (state.sse.status === 'reconnecting' ? 'reconnecting' : 'connecting');
  return `<section class="overview">
    <div class="overview-main">
      <div class="kicker">${icon('grid')} System overview</div>
      <h1 class="page-title">Overview</h1>
      <p class="page-sub">Test network, vector coverage, findings and evidence for this workspace — read from the local evidence store.</p>
      <div class="overview-status">
        <span class="ov-item"><span class="dot ${h.ok ? 'is-live' : 'is-bad'}"></span>API <b>${h.ok ? `online · v${esc(h.version || APP_VERSION_FALLBACK)}` : 'unreachable'}</b></span>
        <span class="ov-item">Testnets <b>${fmtNum(running)} running</b></span>
        <span class="ov-item">Events <b>${esc(sse)}</b></span>
        <span class="ov-item">Planner <b>${h.llm_configured ? `LLM · ${esc(h.llm_model || 'configured')}` : 'deterministic'}</b></span>
        <span class="ov-item">Autonomy <b>${esc(autonomyLabel(h.autonomy || 'full'))}</b></span>
        <span class="ov-item">Uptime <b>${esc(formatUptime(h.uptime_secs))}</b></span>
      </div>
      <div class="overview-actions">
        <a class="btn btn-primary" href="#/vectors">${icon('crosshair')} Open attack lab</a>
        <button class="btn btn-secondary" type="button" data-hero-action="new-run">${icon('plus')} New agent run</button>
        <a class="btn btn-secondary" href="#/testnet">${icon('network')} Test network</a>
      </div>
      <div class="overview-cmds">
        <button class="cmd" type="button" data-copy="freenet-loophole serve --testnet" title="Copy command"><span class="cmd-prompt">$</span> freenet-loophole serve --testnet ${icon('copy')}</button>
        <button class="cmd" type="button" data-copy="freenet-loophole demo" title="Copy command"><span class="cmd-prompt">$</span> freenet-loophole demo ${icon('copy')}</button>
        <a class="cmd" href="/mcp" target="_blank" rel="noopener" title="MCP JSON-RPC endpoint"><span class="cmd-prompt">MCP</span> /mcp ${icon('external')}</a>
      </div>
    </div>
    <div class="overview-side">
      <div class="radar" aria-hidden="true">
        <span class="radar-ring"></span><span class="radar-ring r2"></span><span class="radar-ring r3"></span>
        <span class="radar-blip b1"></span><span class="radar-blip b2"></span><span class="radar-blip b3"></span>
        <span class="radar-core"></span>
      </div>
      <div class="ov-readout">
        <div><span>Implemented vectors</span><b>${fmtNum(c.implemented_vectors)}</b></div>
        <div><span>Proven exploits</span><b>${fmtNum(c.proven_vectors)}</b></div>
        <div><span>Critical findings</span><b class="${c.critical_findings ? 'red' : ''}">${fmtNum(c.critical_findings)}</b></div>
        <div><span>Evidence blobs</span><b>${fmtNum(c.evidence)}</b></div>
      </div>
    </div>
  </section>`;
}

function statsHTML(data) {
  const c = data.counts;
  const pct = (a, b) => (b > 0 && a > 0 ? Math.max(3, Math.min(100, Math.round((a / b) * 100))) : 0);
  const cards = [
    { href: '#/vectors', icon: 'crosshair', label: 'Vectors', value: c.vectors, sub: `<b>${fmtNum(c.implemented_vectors)}</b> implemented · <b>${fmtNum(c.proven_vectors)}</b> proven`, accent: 'cyan', bar: pct(c.proven_vectors, c.vectors || 1) },
    { href: '#/findings', icon: 'shield', label: 'Findings', value: c.findings, sub: `<b>${fmtNum(c.critical_findings)}</b> critical · <b>${fmtNum(c.confirmed_findings)}</b> confirmed`, accent: 'red', bar: pct(c.confirmed_findings, c.findings || 1), barClass: 'meter-red' },
    { href: '#/runs', icon: 'activity', label: 'Agent runs', value: c.runs, sub: c.runs ? `<b>${fmtNum(c.active_runs)}</b> active now · event-sourced` : 'none yet — start a run', accent: 'violet', bar: pct(c.active_runs, c.runs || 1) },
    { href: '#/evidence', icon: 'archive', label: 'Evidence', value: c.evidence, sub: 'blake3 content-addressed blobs', accent: 'blue' },
    { href: '#/contracts', icon: 'box', label: 'Contracts', value: c.contracts, sub: `<b>${fmtNum(c.instances)}</b> instance${c.instances === 1 ? '' : 's'} materialized`, accent: 'amber' },
    { href: '#/skills', icon: 'book', label: 'Skills', value: c.skills, sub: `<b>${fmtNum(c.reports)}</b> report${c.reports === 1 ? '' : 's'} generated`, accent: 'green' },
  ];
  return `<div class="stat-grid">${cards.map((s) => `<a class="stat stat--${s.accent}" href="${esc(s.href)}">
      <div class="stat-top"><span class="stat-icon">${icon(s.icon)}</span><span class="stat-label">${esc(s.label)}</span><span class="stat-arrow">${icon('arrow-up-right')}</span></div>
      <div class="stat-value">${fmtNum(s.value)}</div>
      <div class="stat-sub">${s.sub}</div>
      ${s.bar != null && s.bar > 0 ? `<div class="stat-bar"><div class="meter ${s.barClass || ''}"><span style="width:${s.bar}%"></span></div></div>` : ''}
    </a>`).join('')}</div>`;
}

function severityPanelHTML(data) {
  const total = data.counts.findings || 0;
  const sevList = SEVERITIES.map((s) => ({ severity: s, count: (data.severity.find((x) => x.severity === s) || {}).count || 0, color: SEV_META[s].color })).filter((x) => x.count > 0 || x.severity !== 'info');
  const hasAny = sevList.some((s) => s.count > 0);
  const max = Math.max(1, ...sevList.map((s) => s.count));
  return `<div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('shield')} Findings</div><div class="panel-title">Findings by severity</div><div class="panel-sub">Confirmed and open findings across all runs and testnets.</div></div><div class="panel-actions"><a class="view-all" href="#/findings">All findings ${icon('arrow-right')}</a></div></div>
    ${hasAny ? `<div class="sev-donut">
      <div class="donut-wrap">${donutSVG(sevList, total)}<div class="donut-center"><div class="donut-total">${fmtNum(total)}</div><div class="donut-label">findings</div></div></div>
      <div class="sev-legend">${sevList.map((s) => `<div class="sev-row"><span class="sev-swatch" style="background:${s.color}"></span><span class="sev-name">${esc(SEV_META[s.severity].label)}</span><span class="sev-bar-track"><span style="width:${Math.round((s.count / max) * 100)}%;background:${s.color}"></span></span><span class="sev-num">${fmtNum(s.count)}</span></div>`).join('')}</div>
    </div>` : emptyState({ iconName: 'shield', title: 'No findings recorded yet', text: 'Run an exploit vector or an agent run to populate findings.', actions: [{ label: 'Open attack lab', href: '#/vectors', icon: 'crosshair' }, { label: 'New agent run', variant: 'btn-secondary', icon: 'plus', attrs: 'data-dash-action="new-run"' }], inline: true })}`;
}

function coveragePanelHTML(data) {
  let cov = safeArray(data.vector_coverage);
  if (!cov.length && safeArray(data.classes).length) {
    cov = data.classes.map((c) => ({ class: c.class, label: c.label || classLabel(c.class), total: c.vectors || 0, proven: c.proven || 0, implemented: c.vectors || 0 }));
  }
  if (!cov.length) {
    return `<div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('layers')} Coverage</div><div class="panel-title">Vector classes</div></div></div>${emptyState({ iconName: 'crosshair', title: 'No vectors catalogued', text: 'The vector catalog is empty. Check that the server seeded its built-in vectors.', actions: [{ label: 'Open attack lab', href: '#/vectors', variant: 'btn-secondary', icon: 'crosshair' }], inline: true })}`;
  }
  return `<div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('layers')} Coverage</div><div class="panel-title">Vector classes</div><div class="panel-sub">Proven vectors by vulnerability class — click a class to filter the attack lab.</div></div><div class="panel-actions"><a class="view-all" href="#/vectors">Vector catalog ${icon('arrow-right')}</a></div></div>
    <div class="coverage-grid">${cov.map((c) => {
      const meta = CLASS_META[c.class] || { code: '?', tone: 'gray', label: c.label || c.class };
      const total = Number(c.total || c.vectors || 0);
      const proven = Number(c.proven || 0);
      const implemented = Number(c.implemented != null ? c.implemented : total);
      const pct = total > 0 ? Math.round((proven / total) * 100) : 0;
      return `<a class="cov-card" href="#/vectors?class=${enc(c.class)}" title="Filter ${esc(meta.label)} vectors">
        <div class="cov-head"><span class="cov-code cc-${meta.tone}">${esc(meta.code || '?')}</span><span class="cov-label">${esc(c.label || meta.label)}</span></div>
        <div class="cov-meta"><span><b>${fmtNum(proven)}</b> / ${fmtNum(total)} proven</span><span class="cov-impl">${fmtNum(implemented)} impl</span></div>
        <div class="meter ${proven > 0 ? '' : 'meter-slim'}"><span style="width:${pct}%"></span></div>
      </a>`;
    }).join('')}</div>`;
}

function recentRunsPanelHTML(data) {
  const runs = safeArray(data.recent_runs).slice(0, 8);
  const body = runs.length
    ? `<div class="table-wrap"><table class="data">
        <thead><tr><th>Run</th><th>Status</th><th>Planner</th><th>Vectors</th><th>Steps</th><th>Started</th></tr></thead>
        <tbody>${runs.map((r) => {
          const vids = safeArray(r.vector_ids);
          const steps = Number(r.steps_used) || 0;
          const maxSteps = Number(r.max_steps) || 0;
          const pct = maxSteps > 0 ? Math.min(100, Math.round((steps / maxSteps) * 100)) : 0;
          return `<tr${runIsFrozen(r) ? ' data-run-frozen="1"' : ''}>
            <td><div class="run-goal-cell"><a class="run-goal-link" href="#/runs/${enc(r.id)}">${esc(r.goal || r.id)}</a><span class="run-id">${esc(r.id)}</span></div></td>
            <td class="run-status-cell">${runStatusPill(r.status)}${runIsFrozen(r) ? ` ${runFrozenPill(r)}` : ''}</td>
            <td><span class="mono" style="font-size:10px;color:var(--muted)">${esc(plannerLabel(r.planner))}</span></td>
            <td><div class="run-vectors">${vids.slice(0, 2).map((v) => `<span class="tag" title="${esc(v)}">${esc(v.split('.').pop() || v)}</span>`).join('')}${vids.length > 2 ? `<span class="tag">+${vids.length - 2}</span>` : ''}${!vids.length ? '<span class="dim">goal-driven</span>' : ''}</div></td>
            <td><div class="run-steps-cell"><span class="mono">${steps}${maxSteps ? ` / ${maxSteps}` : ''}</span>${maxSteps ? `<div class="meter"><span style="width:${pct}%"></span></div>` : ''}</div></td>
            <td><span class="nowrap mono" style="font-size:10px;color:var(--muted)" title="${esc(r.started_at || r.created_at || '')}">${esc(timeAgo(r.started_at || r.created_at))}</span></td>
          </tr>`;
        }).join('')}</tbody>
      </table></div>`
    : emptyState({ iconName: 'activity', title: 'No agent runs yet', text: 'A run maps a goal to intents, dispatches parallel workers and records every step. The planner can be deterministic or LLM-backed.', actions: [{ label: 'New agent run', icon: 'plus', attrs: 'data-dash-action="new-run"' }, { label: 'Open attack lab', href: '#/vectors', variant: 'btn-secondary', icon: 'crosshair' }], inline: true });
  return `<div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('activity')} Runs</div><div class="panel-title">Recent runs</div><div class="panel-sub">Event-sourced executions — open one for the intent timeline, transcript and evidence.</div></div><div class="panel-actions"><button class="btn btn-sm btn-secondary" type="button" data-dash-action="new-run">${icon('plus')} New run</button><a class="view-all" href="#/runs">All runs ${icon('arrow-right')}</a></div></div>${body}`;
}

function systemStatusPanelHTML(data) {
  const h = data.health;
  const body = h
    ? `<div class="system-list">
        <div class="sys-row"><span class="sys-label">${icon('server')} API server</span><span class="sys-value is-ok"><span class="dot is-live"></span> online · v${esc(h.version || '—')}</span></div>
        <div class="sys-row"><span class="sys-label">${icon('clock')} Uptime</span><span class="sys-value">${esc(formatUptime(h.uptime_secs))}</span></div>
        <div class="sys-row"><span class="sys-label">${icon('cpu')} LLM planner</span><span class="sys-value ${h.llm_configured ? 'is-ok' : 'is-warn'}">${h.llm_configured ? `ready · ${esc(h.llm_model || 'configured')}` : 'not configured — deterministic'}</span></div>
        <div class="sys-row"><span class="sys-label">${icon('lock')} Autonomy policy</span><span class="sys-value">${esc(autonomyLabel(h.autonomy))}</span></div>
        <div class="sys-row"><span class="sys-label">${icon('network')} Active testnets</span><span class="sys-value">${fmtNum(h.active_testnets || 0)} running</span></div>
        <div class="sys-row"><span class="sys-label">${icon('terminal')} Freenet binary</span><span class="sys-value mono" title="${esc(h.freenet_binary || '')}">${esc(truncate(h.freenet_binary || '—', 34))}</span></div>
        <div class="sys-row"><span class="sys-label">${icon('database')} Data dir</span><span class="sys-value mono" title="${esc(h.data_dir || '')}">${esc(truncate(h.data_dir || '—', 34))}</span></div>
      </div>`
    : emptyState({ iconName: 'server', title: 'Health unavailable', text: 'The /api/health endpoint did not respond. The server may still be starting.', inline: true });
  return `<div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('radio')} System</div><div class="panel-title">System status</div></div><div class="panel-actions"><a class="btn btn-sm btn-ghost" href="#/settings">${icon('sliders')} Settings</a></div></div>${body}`;
}

function topFindingsPanelHTML(data) {
  const findings = safeArray(data.recent_findings).slice(0, 5);
  const body = findings.length
    ? `<div class="tf-list">${findings.map((f) => {
      const sev = SEVERITIES.includes(f.severity) ? f.severity : 'info';
      return `<a class="tf-item" href="#/findings/${enc(f.id)}">
        <span class="tf-sev sev-${sev}" aria-hidden="true"></span>
        <span class="tf-body">
          <span class="tf-top">${sevBadge(f.severity)} ${f.code ? `<span class="code-chip">${esc(f.code)}</span>` : ''} ${findingStatusPill(f.status)}</span>
          <span class="tf-title">${esc(f.title || f.id)}</span>
          <span class="tf-meta"><span>${esc(classLabel(f.class))}</span><span class="mono">${esc(truncate(f.target || 'unknown target', 38))}</span><span>${icon('archive')} ${safeArray(f.evidence_ids).length} evidence</span><span>${esc(timeAgo(f.updated_at || f.created_at))}</span></span>
        </span>
        <span class="tf-arrow">${icon('chevron-right')}</span>
      </a>`;
    }).join('')}</div>`
    : emptyState({ iconName: 'shield', title: 'No findings recorded yet', text: 'Run an exploit vector from the attack lab or start an agent run — proven exploits land here as evidence-backed findings.', actions: [{ label: 'Open attack lab', href: '#/vectors', icon: 'crosshair' }, { label: 'Start a run', variant: 'btn-secondary', icon: 'plus', attrs: 'data-dash-action="new-run"' }], inline: true });
  return `<div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('shield')} Findings</div><div class="panel-title">Top findings</div><div class="panel-sub">Ranked by severity, then recency.</div></div><div class="panel-actions"><a class="view-all" href="#/findings">All findings ${icon('arrow-right')}</a></div></div>${body}`;
}

function feedPanelHTML() {
  return `<div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('radio')} Events</div><div class="panel-title">Event feed</div><div class="panel-sub">Streaming from <span class="mono">/api/events</span> — agent events, findings, run state and testnet lifecycle.</div></div><div class="panel-actions"><span class="feed-live-tag"><span class="dot ${state.sse.connected ? 'is-live' : 'is-idle'}"></span> SSE</span></div></div><div class="feed" id="dash-feed" aria-live="polite">${feedListHTML()}</div>`;
}

function renderDashboard(view, data) {
  view.innerHTML = `<div class="dash-page">
    <div id="dash-overview">${overviewHTML(data)}</div>
    <div id="dash-stats">${statsHTML(data)}</div>
    <div class="dash-grid">
      <section class="panel reveal" id="dash-sev">${severityPanelHTML(data)}</section>
      <section class="panel reveal" id="dash-cov">${coveragePanelHTML(data)}</section>
    </div>
    <div class="dash-row">
      <section class="panel reveal" id="dash-runs">${recentRunsPanelHTML(data)}</section>
      <section class="panel reveal" id="dash-sys">${systemStatusPanelHTML(data)}</section>
    </div>
    <div class="dash-row-2">
      <section class="panel reveal" id="dash-findings">${topFindingsPanelHTML(data)}</section>
      <section class="panel reveal" id="dash-feed-panel">${feedPanelHTML()}</section>
    </div>
  </div>`;
}

function updateDashboardSections(view, data) {
  const set = (sel, html) => { const el = view.querySelector(sel); if (el) el.innerHTML = html; };
  set('#dash-overview', overviewHTML(data));
  set('#dash-stats', statsHTML(data));
  set('#dash-sev', severityPanelHTML(data));
  set('#dash-cov', coveragePanelHTML(data));
  set('#dash-runs', recentRunsPanelHTML(data));
  set('#dash-sys', systemStatusPanelHTML(data));
  set('#dash-findings', topFindingsPanelHTML(data));
}

async function pageDashboard(view, token) {
  view.innerHTML = dashboardSkeleton();
  let data;
  try {
    data = await fetchDashboard();
  } catch (err) {
    if (!isCurrent(token)) return;
    view.innerHTML = `<div class="panel">${errorState(err, { title: 'Could not load overview', hint: 'The server may still be starting. Check that freenet-loophole serve is running, then retry.' })}</div>`;
    bindRetry(view, () => renderRoute());
    return;
  }
  if (!isCurrent(token)) return;
  mergeFeed(data.recent_events);
  renderDashboard(view, data);
  let current = data;

  const refresh = async () => {
    if (!isCurrent(token)) return;
    try {
      const d = await fetchDashboard();
      if (!isCurrent(token)) return;
      current = d;
      // Do not reorder the live feed DOM; only merge unknown recent events into state.
      mergeFeed(d.recent_events);
      updateDashboardSections(view, d);
    } catch { /* keep the last good dashboard */ }
  };
  dashRefreshFn = refresh;

  const onClick = (e) => {
    if (e.target.closest('[data-hero-action="new-run"], [data-dash-action="new-run"]')) {
      e.preventDefault();
      openCreateRunModal();
    }
  };
  view.addEventListener('click', onClick);
  const iv = setInterval(() => { if (!document.hidden) refresh(); }, 20000);
  const onVis = () => { if (!document.hidden) refresh(); };
  document.addEventListener('visibilitychange', onVis);
  onLeave(() => {
    clearInterval(iv);
    document.removeEventListener('visibilitychange', onVis);
    view.removeEventListener('click', onClick);
    if (dashRefreshFn === refresh) dashRefreshFn = null;
  });
}

// ---------------------------------------------------------------------------
// 6b. Test network console
// ---------------------------------------------------------------------------

async function pageTestnet(view, token) {
  const q = (sel) => view.querySelector(sel);
  view.innerHTML = `${pageHead({
    kicker: 'NETWORK',
    title: 'Test network',
    sub: 'Spawn an isolated local Freenet network, import real contract WASM, read live state and tail node logs. Testnets and their imported instances persist across workbench restarts and are restored automatically on boot; Restart re-provisions fresh nodes and re-materializes instances from live or saved state.',
    actions: `<button class="btn btn-sm btn-secondary" type="button" id="tn-refresh-btn">${icon('refresh')} Refresh</button><a class="btn btn-sm btn-ghost" href="#/contracts">${icon('box')} Contract library</a>`,
  })}
  <section class="panel start-panel reveal" aria-labelledby="tn-start-title">
    <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('plus')} New network</div><div class="panel-title" id="tn-start-title">Spawn a testnet</div><div class="panel-sub">One gateway plus N peers on loopback, each with an isolated data dir and WebSocket endpoint. Starting is asynchronous — cards update while nodes boot. A testnet record and its imported instances persist across workbench restarts: running testnets are re-provisioned automatically on boot, and stopped or failed ones stay as they are until you Restart them.</div></div></div>
    <form class="start-form" id="tn-start-form" novalidate>
      <div class="field"><label class="field-label" for="tn-name">Network name <span class="field-optional">optional</span></label><input class="input" id="tn-name" name="name" type="text" placeholder="calliope-lab" maxlength="160" autocomplete="off"><p class="hint">Names are unique across all testnets (trimmed, case-insensitive) and at most 80 characters with no control characters. Leave blank for an auto-generated <span class="mono">lab-&lt;6hex&gt;</span> name.</p></div>
      <div class="field"><label class="field-label" for="tn-gateways">Gateways</label><input class="input" id="tn-gateways" name="gateways" type="number" min="1" max="5" step="1" value="1"></div>
      <div class="field"><label class="field-label" for="tn-peers">Peers</label><input class="input" id="tn-peers" name="peers" type="number" min="0" max="12" step="1" value="2"></div>
      <div class="field"><label class="field-label" for="tn-binary">Freenet binary <span class="field-optional">optional</span></label><input class="input mono" id="tn-binary" name="binary" type="text" placeholder="stdio → PATH lookup" autocomplete="off" spellcheck="false"></div>
      <div class="field btn-field"><button class="btn btn-primary" type="submit" id="tn-start-btn">${icon('play')} Spawn network</button></div>
    </form>
    <div class="form-error" id="tn-start-error" hidden></div>
    <div class="tn-tips"><span>${icon('cpu')} 1 gateway + N peers on loopback</span><span>${icon('lock')} Isolated data dirs per node</span><span>${icon('radio')} WebSocket endpoints on localhost</span><span>${icon('archive')} Logs tailed from the drawer</span><span>${icon('refresh')} Testnets &amp; instances survive workbench restarts</span><span>${icon('play')} Restart re-provisions nodes &amp; restores instance state</span></div>
  </section>
  <div id="tn-list" class="stack"><div class="sk sk-card" style="height:170px"></div><div class="sk sk-card" style="height:170px"></div></div>
  <section class="panel instances-panel reveal" id="tn-instances-panel"><div class="sk sk-line w-30"></div><div class="sk sk-row"></div><div class="sk sk-row"></div></section>`;

  const listEl = q('#tn-list');
  const instancesPanel = q('#tn-instances-panel');
  const form = q('#tn-start-form');
  const errEl = q('#tn-start-error');
  let data = { testnets: [], instances: [], contracts: [], loaded: false };
  let loadSeq = 0;
  let timer = null;
  let importOpened = false;

  function schedule() {
    if (timer) clearTimeout(timer);
    const fast = data.testnets.some((t) => t.status === 'starting');
    timer = setTimeout(async () => {
      if (!isCurrent(token)) return;
      if (!document.hidden) await load();
      schedule();
    }, fast ? 1300 : 8000);
  }

  function showStartError(message) {
    errEl.hidden = false;
    errEl.innerHTML = `<span class="form-error">${icon('alert')} ${esc(message)}</span>`;
  }

  function renderList() {
    if (!data.testnets.length) {
      listEl.innerHTML = `<div class="panel">${emptyState({ iconName: 'network', title: 'No test networks yet', text: 'Spawn a local Freenet network above — one gateway plus N peers on loopback. Then import a contract artifact, read its state and start running attack vectors against it.', inline: false })}</div>`;
      return;
    }
    const rank = (t) => (t.status === 'running' ? 0 : (t.status === 'starting' ? 1 : 2));
    const sorted = data.testnets.slice().sort((a, b) => rank(a) - rank(b) || String(b.created_at || '').localeCompare(String(a.created_at || '')));
    listEl.innerHTML = sorted.map(testnetCardHTML).join('');
  }

  function nodeCardHTML(t, n) {
    const alive = !!n.alive;
    const roleCls = String(n.role || '').toLowerCase().includes('gateway') ? 'role-gateway' : '';
    const hosted = safeArray(n.hosted);
    return `<div class="node-card">
      <div class="node-head"><span class="node-index">#${esc(n.index)}</span><span class="node-role ${roleCls}">${esc(n.role || 'node')}</span><span class="node-alive ${alive ? 'is-alive' : ''}"><span class="dot ${alive ? 'is-live' : (t.status === 'starting' ? 'is-warn' : 'is-idle')}"></span>${alive ? 'alive' : (t.status === 'starting' ? 'booting' : 'down')}</span></div>
      <div class="node-ws"><span class="node-ws-text" title="${esc(n.ws_url || '')}">${esc(n.ws_url || 'no ws url')}</span>${n.ws_url ? copyBtn(n.ws_url, 'Copy ws url') : ''}</div>
      <div class="node-meta"><span>port ${esc(n.network_port ?? '—')}</span><span title="${esc(n.data_dir || '')}">${esc(shortId(n.data_dir || 'data', 16))}</span><button class="btn btn-xs btn-ghost" type="button" data-tn-logs="${esc(t.id)}" data-tn-node="${esc(n.index)}" title="Tail this node's log">${icon('terminal')} logs</button></div>
      <div class="hosted-list">${hosted.length ? hosted.map((h) => `<span class="hosted-chip" title="${esc(h)}">${esc(shortId(h, 14))}</span>`).join('') : '<span class="hosted-none">no hosted instances observed</span>'}</div>
    </div>`;
  }

  function testnetCardHTML(t) {
    const nodes = safeArray(t.nodes);
    const alive = nodes.filter((n) => n.alive).length;
    const isStarting = t.status === 'starting';
    const isRestarting = state.sse.restarting.has(t.id);
    const isActive = t.status === 'running' || t.status === 'starting';
    const restarts = Number(t.restart_count) || 0;
    const restartMeta = (t.last_restarted_at || restarts > 0)
      ? `<span class="sep">·</span><span title="${esc(t.last_restarted_at ? `Last restarted ${fmtDateTime(t.last_restarted_at, true)} (${t.last_restarted_at}) · ${restarts} restart${restarts === 1 ? '' : 's'}` : `Restarted ${restarts} time${restarts === 1 ? '' : 's'}`)}">restarted ${esc(t.last_restarted_at ? timeAgo(t.last_restarted_at) : '—')} · ${esc(restarts)}×</span>`
      : '';
    const instancesForTn = data.instances.filter((i) => i.testnet_id === t.id);
    return `<article class="panel tn-card reveal" data-testnet-id="${esc(t.id)}">
      <div class="tn-head">
        <div class="tn-title"><div class="tn-icon">${icon('network')}</div><div><div class="tn-name">${esc(t.name || 'testnet')} ${testnetStatusPill(t.status)}</div><div class="tn-meta"><span>${esc(t.id)}</span><span class="sep">·</span><span>${esc(t.gateways)} gateway${t.gateways === 1 ? '' : 's'} / ${esc(t.peers)} peer${t.peers === 1 ? '' : 's'}</span><span class="sep">·</span><span>created ${esc(timeAgo(t.created_at))}</span>${restartMeta}</div></div></div>
        <div class="tn-actions">
          <button class="btn btn-sm btn-secondary" type="button" data-tn-action="import" data-tn-id="${esc(t.id)}">${icon('upload')} Import contract</button>
          ${t.status === 'running' && !isRestarting ? `<button class="btn btn-sm btn-secondary" type="button" data-tn-action="resize" data-tn-id="${esc(t.id)}">${icon('sliders')} Resize</button>` : ''}
          <button class="btn btn-sm btn-secondary" type="button" data-tn-action="smoke" data-tn-id="${esc(t.id)}">${icon('wifi')} Smoke test</button>
          <button class="btn btn-sm btn-secondary" type="button" data-tn-action="logs" data-tn-id="${esc(t.id)}">${icon('terminal')} Logs</button>
          ${isStarting || isRestarting ? '' : `<button class="btn btn-sm btn-secondary" type="button" data-tn-action="restart" data-tn-id="${esc(t.id)}" title="Stop the nodes, provision fresh ones and re-materialize imported instances">${icon('refresh')} Restart</button>`}
          ${isRestarting
            ? `<button class="btn btn-sm btn-secondary" type="button" disabled title="Re-provisioning nodes and restoring instance state — stop/restart are unavailable until it finishes">${icon('refresh')} Restarting…</button>`
            : isActive
              ? `<button class="btn btn-sm btn-danger-ghost" type="button" data-tn-action="stop" data-tn-id="${esc(t.id)}" title="Stop the nodes and keep the testnet record">${icon('stop')} Stop</button>`
              : `<button class="btn btn-sm btn-secondary" type="button" data-tn-action="remove" data-tn-id="${esc(t.id)}" title="Remove the stopped testnet record">${icon('trash')} Remove</button>`}
        </div>
      </div>
      ${t.error ? `<div class="alert alert-error tn-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Provisioning failed</span>${esc(t.error)}</div></div>` : ''}
      ${isStarting ? `<div class="tn-progress"><div class="meter is-indeterminate"><span></span></div><div class="tn-progress-text">${spinner()} ${isRestarting ? 'RE-PROVISIONING NODES — restoring nodes and instance state' : 'PROVISIONING NODES — polling until running or failed'}</div></div>` : ''}
      <div class="tn-stats">
        <div class="tn-stat"><div class="tn-stat-label">Nodes</div><div class="tn-stat-value">${nodes.length || (Number(t.gateways) || 0) + (Number(t.peers) || 0)} <span class="muted">· ${alive} alive</span></div></div>
        <div class="tn-stat"><div class="tn-stat-label">WebSocket endpoints</div><div class="tn-stat-value mono" title="${esc(nodes.map((n) => n.ws_url).join('\n'))}">${nodes.length ? `${nodes.length} ws://` : 'pending'}</div></div>
        <div class="tn-stat"><div class="tn-stat-label">Binary</div><div class="tn-stat-value mono" title="${esc(t.binary || '')}">${esc(truncate(t.binary || '—', 26))}</div></div>
        <div class="tn-stat"><div class="tn-stat-label">Instances</div><div class="tn-stat-value">${instancesForTn.length} imported</div></div>
        <div class="tn-stat"><div class="tn-stat-label">Started</div><div class="tn-stat-value mono">${t.started_at ? esc(timeAgo(t.started_at)) : '—'}</div></div>
        <div class="tn-stat"><div class="tn-stat-label">Run root</div><div class="tn-stat-value mono">${t.run_root ? `<span title="${esc(t.run_root)}">${esc(shortId(t.run_root, 22))}</span>${copyBtn(t.run_root, 'Copy run root')}` : '<span class="dim">—</span>'}</div></div>
      </div>
      <div class="node-grid">${nodes.length
        ? nodes.slice().sort((a, b) => Number(a.index) - Number(b.index)).map((n) => nodeCardHTML(t, n)).join('')
        : (isStarting ? '<div class="sk node-skeleton"></div><div class="sk node-skeleton"></div><div class="sk node-skeleton"></div>' : `<div class="hint">${esc(t.status === 'running' ? 'No nodes reported by the server.' : 'Nodes are created when the network starts.')}</div>`)}</div>
    </article>`;
  }

  function renderInstances() {
    if (!instancesPanel) return;
    const list = data.instances;
    instancesPanel.innerHTML = `<div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('layers')} Materialized contracts</div><div class="panel-title">Imported instances <span class="muted" style="font-weight:500;font-size:12px">· ${list.length}</span></div><div class="panel-sub">Each instance is a contract key (code hash + params) imported onto a testnet's nodes. Read live state from a node or remove local records.</div></div><div class="panel-actions"><a class="btn btn-sm btn-secondary" href="#/contracts">${icon('box')} Artifacts</a></div></div>
      ${list.length
        ? instancesTableHTML(list, data.testnets, { showTestnet: true })
        : emptyState({ iconName: 'layers', title: 'No instances imported', text: 'Pick a contract artifact and import it onto a running testnet. The Attack Lab can also auto-create its own lab instances.', actions: [{ label: 'Import contract', icon: 'upload', attrs: 'data-inst-import' }, { label: 'Browse contracts', href: '#/contracts', variant: 'btn-secondary', icon: 'box' }], inline: true })}`;
    bindInstanceActions(instancesPanel, { instances: data.instances, testnets: data.testnets, onChanged: () => { load(); } });
    const impBtn = instancesPanel.querySelector('[data-inst-import]');
    if (impBtn) impBtn.addEventListener('click', () => {
      const tn = data.testnets.find((t) => t.status === 'running');
      if (tn) openImportModal(tn.id);
      else toast({ type: 'warning', title: 'No running testnet', message: 'Spawn a testnet first, then import a contract onto its nodes.' });
    });
  }

  async function load() {
    const seq = ++loadSeq;
    try {
      const results = await Promise.all([
        api.get('/api/testnets').catch((e) => { if (!data.loaded) throw e; return data.testnets; }),
        api.get('/api/instances').catch(() => data.instances),
        api.get('/api/contracts').catch(() => data.contracts),
      ]);
      if (seq !== loadSeq || !isCurrent(token)) return;
      data = { testnets: safeArray(results[0]), instances: safeArray(results[1]), contracts: safeArray(results[2]), loaded: true };
      renderList();
      renderInstances();
      if (!importOpened && state.route.query.import) {
        importOpened = true;
        openImportModal(null, state.route.query.import);
      }
      schedule();
    } catch (err) {
      if (!isCurrent(token)) return;
      if (!data.loaded) {
        listEl.innerHTML = `<div class="panel">${errorState(err, { title: 'Could not load test networks', hint: 'The API server may still be starting.' })}</div>`;
        bindRetry(listEl, () => load());
      }
      schedule();
    }
  }

  // ---- import modal (closure over data/load) ----
  function openImportModal(testnetId = null, artifactId = null) {
    const running = data.testnets.filter((t) => t.status === 'running');
    const defaultTn = (testnetId && data.testnets.find((t) => t.id === testnetId)) || running[0] || null;
    const artifacts = data.contracts;
    const defaultArt = (artifactId && artifacts.find((a) => a.id === artifactId)) || artifacts[0] || null;
    const tnOptions = data.testnets.length
      ? data.testnets.map((t) => `<option value="${esc(t.id)}"${defaultTn && t.id === defaultTn.id ? ' selected' : ''}${t.status !== 'running' ? ' disabled' : ''}>${esc(t.name || t.id)} — ${esc(t.status)}${t.status === 'running' ? ` · ${safeArray(t.nodes).length} node${safeArray(t.nodes).length === 1 ? '' : 's'}` : ' (not running)'}</option>`).join('')
      : '<option value="">No testnets available</option>';
    openModal({
      kicker: 'IMPORT CONTRACT',
      title: 'Materialize on testnet',
      subtitle: 'PUTs the contract WASM + params + initial state to every node, then GETs it back to verify hosting.',
      size: 'lg',
      body: `<form id="import-form" class="stack-sm" novalidate>
        ${running.length ? '' : `<div class="alert alert-warn">${icon('alert')}<div class="alert-body"><span class="alert-title">No running testnet</span>Start a testnet first, then import a contract onto its nodes. <a href="#/testnet" data-close-modal>Back to testnet</a>.</div></div>`}
        ${artifacts.length ? '' : `<div class="alert alert-warn">${icon('alert')}<div class="alert-body"><span class="alert-title">No contract artifacts</span><a href="#/contracts" data-close-modal>Register a contract</a> first, then import it here.</div></div>`}
        <div class="form-grid">
          <div class="field span-2"><label class="field-label" for="imp-testnet">Target testnet cluster <span class="req">*</span></label><select class="select" id="imp-testnet" name="testnet">${tnOptions}</select></div>
          <div class="field span-2"><label class="field-label" for="imp-artifact">Contract artifact <span class="req">*</span></label><select class="select" id="imp-artifact" name="artifact">${artifacts.length ? artifacts.map((a) => `<option value="${esc(a.id)}"${defaultArt && a.id === defaultArt.id ? ' selected' : ''}>${esc(a.name)} — ${esc(a.kind)} (${esc(a.source || 'artifact')})</option>`).join('') : '<option value="">No artifacts</option>'}</select><div class="hint" id="imp-artifact-info"></div></div>
          <div class="field span-2"><label class="field-label" for="imp-name">Instance name <span class="field-optional">optional</span></label><input class="input" id="imp-name" name="name" type="text" placeholder="e.g. calliope-board-lab" maxlength="80" autocomplete="off"></div>
          <div class="field"><label class="field-label" for="imp-params">Params hex override <span class="field-optional">optional</span></label><textarea class="textarea" id="imp-params" name="params" rows="2" placeholder="Leave blank for artifact defaults" spellcheck="false"></textarea></div>
          <div class="field"><label class="field-label" for="imp-state">Initial state hex override <span class="field-optional">optional</span></label><textarea class="textarea" id="imp-state" name="state" rows="2" placeholder="Leave blank for artifact default" spellcheck="false"></textarea></div>
          <div class="span-2"><label class="checkbox"><input type="checkbox" id="imp-all-nodes" checked> Import on all nodes and verify hosting (recommended)</label></div>
          <div class="span-2" id="imp-error" hidden></div>
        </div>
        <div class="hint">Lab vectors normally create their own instances with controlled params. Use this form to materialize a specific artifact for manual probing or runs.</div>
      </form>`,
      footer: `<span class="foot-note">${icon('info')} Real WASM import can take a moment.</span><button class="btn btn-secondary" type="button" data-imp-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="import-form" id="imp-submit">${icon('upload')} Import contract</button>`,
      onMount: (m) => {
        const formEl = m.el.querySelector('#import-form');
        const errBox = m.el.querySelector('#imp-error');
        const info = m.el.querySelector('#imp-artifact-info');
        const artSel = m.el.querySelector('#imp-artifact');
        const updateInfo = () => {
          const a = artifacts.find((x) => x.id === artSel.value);
          info.innerHTML = a ? `instance <span class="mono">${esc(shortId(a.instance_id_b58 || '—', 22))}</span> · code <span class="mono">${esc(shortId(a.code_hash_hex || '—', 16))}</span> · wasm ${esc(fmtBytes(a.wasm_len || 0))} · params ${fmtNum(a.params_len || 0)} B` : 'Select an artifact to see its contract key.';
        };
        artSel.addEventListener('change', updateInfo);
        updateInfo();
        m.el.querySelectorAll('[data-close-modal]').forEach((a) => a.addEventListener('click', (e) => { e.preventDefault(); const href = a.getAttribute('href'); m.close(); navigate(href); }));
        m.el.querySelector('[data-imp-cancel]').addEventListener('click', () => m.close());
        const showErr = (msg) => { errBox.hidden = false; errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Import failed</span>${esc(msg)}</div></div>`; };
        formEl.addEventListener('submit', async (e) => {
          e.preventDefault();
          errBox.hidden = true;
          const tnId = m.el.querySelector('#imp-testnet').value;
          const artId = artSel.value;
          if (!tnId) { showErr('Select a running testnet. Start one first.'); return; }
          if (!artId) { showErr('Select a contract artifact.'); return; }
          const body = { artifact_id: artId, all_nodes: m.el.querySelector('#imp-all-nodes').checked };
          const name = m.el.querySelector('#imp-name').value.trim();
          if (name) body.name = name;
          const params = m.el.querySelector('#imp-params').value.trim();
          if (params) body.params_hex = params.replace(/\s+/g, '');
          const st = m.el.querySelector('#imp-state').value.trim();
          if (st) body.state_hex = st.replace(/\s+/g, '');
          const submitBtn = m.el.querySelector('#imp-submit');
          m.setClosable(false);
          await withBusy(submitBtn, 'Importing on all nodes…', async () => {
            try {
              const inst = await api.post(`/api/testnets/${enc(tnId)}/import`, body);
              toast({ type: 'success', title: 'Contract imported', message: `${inst.name || artId} · ${safeArray(inst.imported_nodes).length} node(s) hosting`, timeout: 5000 });
              m.close();
              await load();
              refreshShell();
            } catch (err) {
              m.setClosable(true);
              showErr(err.message || 'Import failed');
            }
          });
        });
      },
    });
  }

  // ---- resize (post-creation network size change) ----
  function openResizeModal(tn) {
    const nodes = safeArray(tn.nodes);
    const currentGateways = Number(tn.gateways) || 1;
    const currentPeers = Number(tn.peers) || 0;
    const currentNodes = nodes.length || currentGateways + currentPeers;
    const running = tn.status === 'running';
    const instances = data.instances.filter((i) => i.testnet_id === tn.id);
    const totalWords = (g, p) => `${g} gateway${g === 1 ? '' : 's'} + ${p} peer${p === 1 ? '' : 's'} = ${g + p} node${g + p === 1 ? '' : 's'}`;
    openModal({
      kicker: 'RESIZE TESTNET',
      title: `Resize "${tn.name || tn.id}"`,
      subtitle: `Currently ${totalWords(currentGateways, currentPeers)} on loopback`,
      size: 'md',
      body: `<form id="resize-form" class="stack-sm" novalidate>
        <div class="alert alert-warn">${icon('alert')}<div class="alert-body"><span class="alert-title">Resizing re-provisions this network</span>Every current node process is stopped and replaced with a fresh topology (new run root and WebSocket ports). ${instances.length ? `The <strong>${instances.length}</strong> imported instance${instances.length === 1 ? '' : 's'} will be re-materialized with the state captured from the current nodes.` : 'There are no imported instances to re-materialize.'} Findings, evidence and run history stay in the workspace; the testnet ID, name and binary are kept.</div></div>
        ${running ? '' : `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Testnet is not running</span>Only a running testnet can be resized. Spawn a new network with the size you want instead.</div></div>`}
        <div class="form-grid">
          <div class="field"><label class="field-label" for="rs-gateways">Gateways</label><input class="input" id="rs-gateways" name="gateways" type="number" min="1" max="5" step="1" value="${currentGateways}" autocomplete="off"><div class="hint">1–5. A second gateway needs at least one peer to connect them.</div></div>
          <div class="field"><label class="field-label" for="rs-peers">Peers</label><input class="input" id="rs-peers" name="peers" type="number" min="0" max="12" step="1" value="${currentPeers}" autocomplete="off"><div class="hint">0–12. Peers dial every gateway and add replicas.</div></div>
          <div class="span-2" id="rs-preview"></div>
          <div class="span-2" id="rs-error" hidden></div>
        </div>
        <div class="hint">${icon('info')} A running Freenet testnet's topology is fixed at boot, so a size change restarts the network with the new topology. Node indices restart from #0; old node data dirs remain under the previous run root.</div>
      </form>`,
      footer: `<span class="foot-note">${icon('info')} Resizing can take a few seconds while nodes boot.</span><button class="btn btn-secondary" type="button" data-rs-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="resize-form" id="rs-submit">${icon('sliders')} Resize network</button>`,
      onMount: (m) => {
        const formEl = m.el.querySelector('#resize-form');
        const errBox = m.el.querySelector('#rs-error');
        const preview = m.el.querySelector('#rs-preview');
        const gEl = m.el.querySelector('#rs-gateways');
        const pEl = m.el.querySelector('#rs-peers');
        const submitBtn = m.el.querySelector('#rs-submit');
        const read = () => ({ g: Number(gEl.value), p: Number(pEl.value) });
        const valid = (g, p) => Number.isFinite(g) && Number.isInteger(g) && g >= 1 && g <= 5 && Number.isFinite(p) && Number.isInteger(p) && p >= 0 && p <= 12;
        const topologyOk = (g, p) => !(g > 1 && p === 0);
        const updatePreview = () => {
          const { g, p } = read();
          if (!valid(g, p)) {
            preview.innerHTML = `<div class="rs-preview is-invalid">${icon('alert')} <span>Gateways must be a whole number 1–5 and peers 0–12.</span></div>`;
            submitBtn.disabled = true;
            return;
          }
          if (!topologyOk(g, p)) {
            preview.innerHTML = `<div class="rs-preview is-invalid">${icon('alert')} <span>A network with ${g} gateways needs at least one peer to connect the gateways.</span></div>`;
            submitBtn.disabled = true;
            return;
          }
          const changed = g !== currentGateways || p !== currentPeers;
          const total = g + p;
          preview.innerHTML = `<div class="rs-preview ${changed ? 'is-changed' : ''}">${icon('network')} <span>New size: <strong>${g} gateway${g === 1 ? '' : 's'} + ${p} peer${p === 1 ? '' : 's'}</strong> = ${total} node${total === 1 ? '' : 's'}${changed ? ` <span class="muted">(was ${currentNodes} node${currentNodes === 1 ? '' : 's'})</span>` : ' <span class="muted">— unchanged</span>'}</span></div>`;
          submitBtn.disabled = !changed || !running;
        };
        const showErr = (msg) => { errBox.hidden = false; errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Resize failed</span>${esc(msg)}</div></div>`; };
        gEl.addEventListener('input', updatePreview);
        pEl.addEventListener('input', updatePreview);
        updatePreview();
        m.el.querySelector('[data-rs-cancel]').addEventListener('click', () => m.close());
        formEl.addEventListener('submit', async (e) => {
          e.preventDefault();
          errBox.hidden = true;
          const { g, p } = read();
          if (!valid(g, p)) { showErr('Gateways must be a whole number 1–5 and peers 0–12.'); return; }
          if (!topologyOk(g, p)) { showErr('A network with more than one gateway needs at least one peer to connect the gateways.'); return; }
          if (g === currentGateways && p === currentPeers) { showErr('Choose a different size — the testnet is already that size.'); return; }
          m.setClosable(false);
          await withBusy(submitBtn, 'Resizing network…', async () => {
            try {
              const updated = await api.post(`/api/testnets/${enc(tn.id)}/resize`, { gateways: g, peers: p });
              const count = safeArray(updated && updated.nodes).length || (g + p);
              toast({ type: 'success', title: 'Testnet resized', message: `${updated.name || tn.id} — ${g} gateway${g === 1 ? '' : 's'} + ${p} peer${p === 1 ? '' : 's'} · ${count} node${count === 1 ? '' : 's'} ready`, timeout: 6500 });
              m.close();
              await load();
              refreshShell();
            } catch (err) {
              m.setClosable(true);
              showErr(err.message || 'Resize failed');
              await load();
            }
          });
        });
      },
    });
  }

  // ---- restart (re-provision the same testnet record, restore instances) ----
  function openRestartModal(tn) {
    const isStarting = tn.status === 'starting';
    const isRunning = tn.status === 'running';
    const instances = data.instances.filter((i) => i.testnet_id === tn.id);
    const stateSentence = isRunning
      ? (instances.length
        ? `The <strong>${instances.length}</strong> imported instance${instances.length === 1 ? '' : 's'} will be re-materialized with the state captured from the current live nodes.`
        : 'There are no imported instances to re-materialize.')
      : (instances.length
        ? `The <strong>${instances.length}</strong> imported instance${instances.length === 1 ? '' : 's'} will be re-materialized from the last saved state snapshot (falling back to the artifact default when no snapshot exists).`
        : 'There are no imported instances to re-materialize.');
    openModal({
      kicker: 'RESTART TESTNET',
      title: `Restart "${tn.name || tn.id}"?`,
      subtitle: `${safeArray(tn.nodes).length || (Number(tn.gateways) || 0) + (Number(tn.peers) || 0)} node(s) will be replaced with a fresh topology`,
      size: 'md',
      body: `<form id="restart-form" class="stack-sm" novalidate>
        <div class="alert alert-warn">${icon('alert')}<div class="alert-body"><span class="alert-title">Restarting re-provisions this network</span>Every current node process is stopped and replaced with fresh nodes (new run root and WebSocket ports). ${stateSentence} Findings, evidence, run history and instance records stay in the workspace; the testnet keeps its id, name, binary, created_at, gateways and peers, and its restart count and last-restarted time are updated.</div></div>
        ${isStarting ? `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Testnet is starting</span>Wait until it is running, stopped or failed before restarting it.</div></div>` : ''}
        ${isRunning ? `<div class="hint">${icon('info')} A running testnet with an active run targeting it cannot be restarted — let the run finish or cancel it first.</div>` : `<div class="hint">${icon('info')} Restarting a stopped or failed testnet brings it back online with the same id and name; instances are restored from the saved snapshots or artifact defaults.</div>`}
        <div id="rst-error" hidden></div>
      </form>`,
      footer: `<span class="foot-note">${icon('info')} Restarting can take a few seconds while nodes boot and instances are re-materialized.</span><button class="btn btn-secondary" type="button" data-rst-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="restart-form" id="rst-submit"${isStarting ? ' disabled' : ''}>${icon('refresh')} Restart network</button>`,
      onMount: (m) => {
        const formEl = m.el.querySelector('#restart-form');
        const errBox = m.el.querySelector('#rst-error');
        const submitBtn = m.el.querySelector('#rst-submit');
        const showErr = (msg) => { errBox.hidden = false; errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Restart failed</span>${esc(msg)}</div></div>`; };
        m.el.querySelector('[data-rst-cancel]').addEventListener('click', () => m.close());
        formEl.addEventListener('submit', async (e) => {
          e.preventDefault();
          errBox.hidden = true;
          if (isStarting) return;
          m.setClosable(false);
          await withBusy(submitBtn, 'Restarting network…', async () => {
            try {
              const updated = await api.post(`/api/testnets/${enc(tn.id)}/restart`, {});
              const count = safeArray(updated && updated.nodes).length || (Number(updated && updated.gateways) || 0) + (Number(updated && updated.peers) || 0);
              const restarts = Number(updated && updated.restart_count) || 0;
              toast({ type: 'success', title: 'Testnet restarted', message: `${(updated && updated.name) || tn.name || tn.id} — ${count} node${count === 1 ? '' : 's'} ready${instances.length ? ` · ${instances.length} instance${instances.length === 1 ? '' : 's'} re-materialized` : ''}${restarts ? ` · restart #${restarts}` : ''}`, timeout: 6500 });
              m.close();
              await load();
              refreshShell();
            } catch (err) {
              m.setClosable(true);
              showErr(err.message || 'Restart failed');
              toast({ type: 'error', title: 'Could not restart testnet', message: err.message || 'Restart failed' });
              await load();
              refreshShell();
            }
          });
        });
      },
    });
  }

  // ---- smoke test ----
  async function runSmokeTest(tn) {
    const modal = openModal({
      kicker: 'NETWORK DIAGNOSTICS',
      title: 'Smoke test',
      subtitle: `${tn.name || tn.id} · connecting to every node over WebSocket`,
      size: 'md',
      body: `<div class="evv-loading">${spinner()}<span>Probing ${safeArray(tn.nodes).length} node(s)…</span></div>`,
      footer: `<button class="btn btn-secondary btn-sm" type="button" data-smoke-close>Close</button>`,
      onMount: (m) => { m.el.querySelector('[data-smoke-close]')?.addEventListener('click', () => m.close()); },
    });
    try {
      const res = await api.postNoBody(`/api/testnets/${enc(tn.id)}/smoke`);
      if (!modal || !modal.isOpen()) return;
      const nodes = safeArray(res && res.nodes);
      const ok = !!(res && res.ok);
      const rows = nodes.map((n) => `<div class="smoke-node"><span class="node-index">#${esc(n.index)}</span><span class="node-ws-text" title="${esc(n.ws_url || '')}">${esc(n.ws_url || '—')}</span>${n.connected ? pill('connected', 'green', { dot: true }) : pill('unreachable', 'red', { dot: true })}<span class="smoke-hosted">${safeArray(n.hosted).length ? `${safeArray(n.hosted).length} hosted` : '0 hosted'}</span></div>`).join('');
      modal.body.innerHTML = `<div class="alert ${ok ? 'alert-success' : 'alert-warn'}" style="margin-bottom:12px">${icon(ok ? 'check' : 'alert')}<div class="alert-body"><span class="alert-title">${ok ? 'All nodes responded' : 'Smoke test finished with issues'}</span>${esc((res && res.detail) || (ok ? 'Every node answered over WebSocket.' : 'One or more nodes did not answer.'))}</div></div>
        <div class="smoke-nodes">${rows || '<div class="hint">No node results returned.</div>'}</div>`;
      await load();
    } catch (err) {
      if (!modal || !modal.isOpen()) return;
      modal.body.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Smoke test failed</span>${esc(err.message)}</div></div>`;
    }
  }

  // ---- stop / remove testnet ----
  async function stopTestnet(tn, btn) {
    const ok = await confirmDialog({
      kicker: 'STOP TESTNET',
      title: `Stop "${tn.name || tn.id}"?`,
      message: 'All local Freenet nodes in this testnet are terminated and the testnet record is kept as stopped together with its imported instances and latest state snapshots. You can restart it later; findings, evidence and run history are kept.',
      confirmLabel: 'Stop network',
      danger: true,
      note: 'The testnet id, name and configuration are kept; imported instances are unreachable for live state reads until you restart it. A run targeting this testnet would be interrupted — let it finish or cancel it first.',
    });
    if (!ok) return;
    await withBusy(btn, 'Stopping…', async () => {
      try {
        await api.postNoBody(`/api/testnets/${enc(tn.id)}/stop`);
        toast({ type: 'success', title: 'Testnet stopped', message: `${tn.name || tn.id} — kept as stopped; restart it any time` });
        await load();
        refreshShell();
      } catch (err) {
        toast({ type: 'error', title: 'Could not stop testnet', message: err.message });
        await load();
        refreshShell();
      }
    });
  }

  // Hard-delete the record (stopped/failed testnets only): DELETE /api/testnets/:id stops any
  // lingering processes and removes the row; use Restart instead to keep the identity.
  async function removeTestnet(tn, btn) {
    const ok = await confirmDialog({
      kicker: 'REMOVE TESTNET',
      title: `Remove "${tn.name || tn.id}"?`,
      message: 'Remove the stopped testnet record. Nothing is running. Findings, evidence, run history and the local imported-instance registry entries are kept.',
      confirmLabel: 'Remove record',
      danger: true,
      note: 'This deletes the testnet record and id; to bring the same network back later, use Restart instead.',
    });
    if (!ok) return;
    await withBusy(btn, 'Removing…', async () => {
      try {
        await api.del(`/api/testnets/${enc(tn.id)}`);
        toast({ type: 'success', title: 'Testnet removed', message: tn.name || tn.id });
        await load();
        refreshShell();
      } catch (err) {
        toast({ type: 'error', title: 'Could not remove testnet', message: err.message });
        await load();
        refreshShell();
      }
    });
  }

  // ---- logs drawer ----
  function openLogsDrawer(tn, nodeIndex = 0) {
    const nodes = safeArray(tn.nodes);
    let activeNode = nodes.some((n) => Number(n.index) === Number(nodeIndex)) ? Number(nodeIndex) : (nodes[0] ? Number(nodes[0].index) : 0);
    let lines = 200;
    let auto = true;
    let timer = null;
    let loading = false;
    let closed = false;
    const drawer = openDrawer({
      kicker: 'NODE LOGS',
      title: `Logs · ${tn.name || tn.id}`,
      body: `<div class="log-toolbar">
          <div class="node-tabs" id="log-node-tabs"></div>
          <span class="spacer"></span>
          <select class="select filter-select" id="log-lines" aria-label="Number of log lines">${[100, 200, 500, 1000].map((n) => `<option value="${n}"${n === lines ? ' selected' : ''}>${n} lines</option>`).join('')}</select>
          <label class="checkbox"><input type="checkbox" id="log-auto" ${auto ? 'checked' : ''}> Auto-refresh</label>
          <button class="btn btn-xs btn-secondary" type="button" id="log-refresh">${icon('refresh')} Tail</button>
        </div>
        <div class="log-path" id="log-path">—</div>
        <pre class="log-view" id="log-view" tabindex="0"><span class="log-empty">Loading logs…</span></pre>`,
      onClose: () => { closed = true; if (timer) { clearInterval(timer); timer = null; } },
    });
    if (!drawer) return;
    const tabsEl = drawer.el.querySelector('#log-node-tabs');
    const pre = drawer.el.querySelector('#log-view');
    const pathEl = drawer.el.querySelector('#log-path');
    const renderTabs = () => {
      const list = nodes.length ? nodes.slice().sort((a, b) => Number(a.index) - Number(b.index)) : [{ index: 0, role: 'node', alive: false }];
      tabsEl.innerHTML = list.map((n) => `<button class="node-tab${Number(n.index) === activeNode ? ' is-active' : ''}" type="button" data-log-node="${esc(n.index)}"><span class="dot ${n.alive ? 'is-live' : 'is-idle'}"></span>#${esc(n.index)} ${esc(n.role || 'node')}</button>`).join('');
    };
    const stopTimer = () => { if (timer) { clearInterval(timer); timer = null; } };
    const startTimer = () => { stopTimer(); if (!auto) return; timer = setInterval(() => { if (!document.hidden && !closed && drawer.isOpen()) tail(); }, 2000); };
    async function tail(scroll = true) {
      if (loading || closed || !drawer.isOpen()) return;
      loading = true;
      try {
        const res = await api.get(`/api/testnets/${enc(tn.id)}/logs?node=${enc(activeNode)}&lines=${enc(lines)}`);
        if (closed || !drawer.isOpen()) return;
        const arr = safeArray(res && res.lines);
        const text = arr.length ? arr.join('\n') : (res && res.tail ? String(res.tail) : '');
        pathEl.textContent = res && res.path ? res.path : 'log file path unavailable';
        pre.innerHTML = text ? esc(text) : `<span class="log-empty">${res && res.exists === false ? 'Log file has not been created yet — the node may still be booting.' : 'No log lines captured yet — the node may still be booting, or freenet is logging to stdout.'}</span>`;
        if (scroll) pre.scrollTop = pre.scrollHeight;
      } catch (err) {
        if (closed || !drawer.isOpen()) return;
        pathEl.textContent = '—';
        pre.innerHTML = `<span class="log-empty">Log read failed: ${esc(err.message)}</span>`;
      } finally {
        loading = false;
      }
    }
    tabsEl.addEventListener('click', (e) => {
      const b = e.target.closest('[data-log-node]');
      if (!b) return;
      activeNode = Number(b.getAttribute('data-log-node')) || 0;
      renderTabs();
      tail();
    });
    drawer.el.querySelector('#log-lines').addEventListener('change', (e) => { lines = Number(e.target.value) || 200; tail(); });
    drawer.el.querySelector('#log-auto').addEventListener('change', (e) => { auto = e.target.checked; if (auto) startTimer(); else stopTimer(); });
    drawer.el.querySelector('#log-refresh').addEventListener('click', () => tail());
    renderTabs();
    tail();
    startTimer();
  }

  // ---- bindings ----
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    errEl.hidden = true;
    const name = q('#tn-name').value.trim();
    const gateways = Number(q('#tn-gateways').value);
    const peers = Number(q('#tn-peers').value);
    const binary = q('#tn-binary').value.trim();
    if (!Number.isFinite(gateways) || gateways < 1 || gateways > 5 || !Number.isInteger(gateways)) { showStartError('Gateways must be a whole number between 1 and 5.'); return; }
    if (!Number.isFinite(peers) || peers < 0 || peers > 12 || !Number.isInteger(peers)) { showStartError('Peers must be a whole number between 0 and 12.'); return; }
    if (gateways > 1 && peers === 0) { showStartError('A network with more than one gateway needs at least one peer to connect the gateways.'); return; }
    if (Array.from(name).length > 80) { showStartError('Network name must be 80 characters or fewer.'); return; }
    if (/[\u0000-\u001f\u007f]/.test(name)) { showStartError('Network name must not contain control characters.'); return; }
    const body = { gateways, peers };
    if (name) body.name = name;
    if (binary) body.binary = binary;
    const btn = q('#tn-start-btn');
    await withBusy(btn, 'Spawning…', async () => {
      try {
        const tn = await api.post('/api/testnets', body);
        toast({ type: 'success', title: 'Testnet starting', message: `${tn.name || tn.id} — provisioning ${(tn.gateways || gateways) + (tn.peers || peers)} node(s)` });
        q('#tn-name').value = '';
        await load();
        refreshShell();
      } catch (err) {
        showStartError(err.message || 'Could not start testnet.');
        toast({ type: 'error', title: 'Could not start testnet', message: err.message });
      }
    });
  });

  listEl.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-tn-action], [data-tn-logs]');
    if (!btn) return;
    const tid = btn.getAttribute('data-tn-id') || btn.getAttribute('data-tn-logs');
    const tn = data.testnets.find((t) => t.id === tid);
    if (!tn) return;
    if (btn.hasAttribute('data-tn-logs')) { openLogsDrawer(tn, Number(btn.getAttribute('data-tn-node')) || 0); return; }
    const action = btn.getAttribute('data-tn-action');
    if (action === 'import') openImportModal(tn.id);
    else if (action === 'resize') openResizeModal(tn);
    else if (action === 'restart') openRestartModal(tn);
    else if (action === 'smoke') runSmokeTest(tn);
    else if (action === 'logs') openLogsDrawer(tn, 0);
    else if (action === 'stop') stopTestnet(tn, btn);
    else if (action === 'remove') removeTestnet(tn, btn);
  });

  q('#tn-refresh-btn')?.addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    await withBusy(btn, 'Refreshing…', async () => { await load(); refreshShell(); });
  });

  const reloadSoon = debounce(() => { if (isCurrent(token)) load(); }, 500);
  state.pageEventHandler = (ev) => {
    if (ev.kind === 'testnet' || ev.kind === 'log' || ev.kind === 'instance' || ev.kind === 'contract') reloadSoon();
  };
  onLeave(() => {
    if (timer) clearTimeout(timer);
    reloadSoon.cancel();
  });

  await load();
}

// ---------------------------------------------------------------------------
// 6c. Contracts library
// ---------------------------------------------------------------------------

async function pageContracts(view, token) {
  const q = (sel) => view.querySelector(sel);
  view.innerHTML = `${pageHead({
    kicker: 'ARTIFACTS',
    title: 'Contracts & artifacts',
    sub: 'Real Calliope and Radica WASM presets plus anything you register. Every artifact exposes its contract key (code hash + params) so it can be materialized on a testnet and attacked by matching vectors.',
    actions: `<button class="btn btn-sm btn-primary" type="button" id="ct-register-btn">${icon('plus')} Register contract</button><button class="btn btn-sm btn-secondary" type="button" id="ct-refresh-btn">${icon('refresh')} Refresh</button>`,
  })}
  <div id="ct-list"><div class="sk-grid" style="grid-template-columns:repeat(auto-fill,minmax(340px,1fr))">${Array.from({ length: 4 }, () => '<div class="sk sk-card" style="height:330px;border-radius:16px"></div>').join('')}</div></div>
  <section class="panel instances-panel reveal" id="ct-instances"><div class="sk sk-line w-30"></div><div class="sk sk-row"></div><div class="sk sk-row"></div></section>`;

  let data = { artifacts: [], instances: [], testnets: [] };
  let loadSeq = 0;

  function artifactCardHTML(a) {
    const src = String(a.source || 'registered').toLowerCase();
    const isPreset = src.includes('preset') || src.includes('builtin') || src.includes('built-in');
    const stateLen = a.default_state_len || (a.default_state_hex ? Math.floor(a.default_state_hex.length / 2) : 0);
    const stateVal = a.default_state_hex
      ? `<span class="mono" title="${esc(a.default_state_hex)}">${esc(shortId(a.default_state_hex, 26))}</span>`
      : (a.default_state_path ? `<span class="mono" title="${esc(a.default_state_path)}">${esc(truncate(a.default_state_path, 28))}</span>` : '<span class="dim">empty</span>');
    return `<article class="panel artifact-card reveal">
      <div class="artifact-top"><span class="artifact-kind">${icon('box')} ${esc(a.kind || 'contract')}</span><span class="source-tag ${isPreset ? 'is-preset' : ''}">${esc(a.source || 'registered')}</span></div>
      <h2 class="artifact-name">${esc(a.name || a.id)}</h2>
      <p class="artifact-desc">${esc(a.description || 'No description recorded for this artifact.')}</p>
      <div class="artifact-kv kv">
        <div class="kv-row"><span class="kv-key">Artifact ID</span><span class="kv-val mono">${esc(a.id)} ${copyBtn(a.id, 'Copy artifact id')}</span></div>
        <div class="kv-row"><span class="kv-key">Instance ID</span><span class="kv-val">${hashCopy(a.instance_id_b58 || '', shortId(a.instance_id_b58 || '', 20))}</span></div>
        <div class="kv-row"><span class="kv-key">Code hash</span><span class="kv-val">${hashCopy(a.code_hash_hex || '', shortId(a.code_hash_hex || '', 20))}</span></div>
        <div class="kv-row"><span class="kv-key">Params / WASM</span><span class="kv-val mono">${fmtNum(a.params_len || 0)} B / ${esc(fmtBytes(a.wasm_len || 0))}</span></div>
        <div class="kv-row"><span class="kv-key">Default state</span><span class="kv-val">${stateVal}${stateLen ? ` <span class="tag">${fmtNum(stateLen)} B</span>` : ''}</span></div>
        <div class="kv-row"><span class="kv-key">Registered</span><span class="kv-val">${esc(fmtDateTime(a.created_at))}</span></div>
      </div>
      <div class="artifact-actions">
        <a class="btn btn-sm btn-primary" href="#/testnet?import=${enc(a.id)}" title="Open the testnet console with this artifact preselected for import">${icon('upload')} Import to testnet</a>
        <button class="btn btn-sm btn-secondary" type="button" data-artifact-info="${esc(a.id)}">${icon('code')} WASM & state</button>
        <a class="btn btn-sm btn-ghost icon-only" href="/api/contracts/${enc(a.id)}/wasm" target="_blank" rel="noopener" title="Download raw WASM" aria-label="Download raw WASM">${icon('download')}</a>
      </div>
    </article>`;
  }

  function renderArtifacts() {
    const listEl = q('#ct-list');
    if (!listEl) return;
    if (!data.artifacts.length) {
      listEl.innerHTML = `<div class="panel">${emptyState({ iconName: 'box', title: 'No contract artifacts', text: 'Register a real WASM artifact from a built-in preset, a filesystem path or base64 to start importing and attacking contracts.', actions: [{ label: 'Register contract', icon: 'plus', attrs: 'data-ct-register' }] })}</div>`;
      const b = listEl.querySelector('[data-ct-register]');
      if (b) b.addEventListener('click', openRegisterModal);
      return;
    }
    listEl.innerHTML = `<div class="artifact-grid">${data.artifacts.map(artifactCardHTML).join('')}</div>`;
    listEl.querySelectorAll('[data-artifact-info]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const a = data.artifacts.find((x) => x.id === btn.getAttribute('data-artifact-info'));
        if (a) openArtifactInfoModal(a);
      });
    });
  }

  function renderInstances() {
    const panel = q('#ct-instances');
    if (!panel) return;
    panel.innerHTML = `<div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('layers')} Materialized contracts</div><div class="panel-title">Instances <span class="muted" style="font-weight:500;font-size:12px">· ${data.instances.length}</span></div><div class="panel-sub">Contract keys imported onto a testnet. Manage them here or on the Test network page.</div></div><div class="panel-actions"><a class="btn btn-sm btn-secondary" href="#/testnet">${icon('network')} Test network</a></div></div>
      ${data.instances.length
        ? instancesTableHTML(data.instances, data.testnets, { showTestnet: true })
        : emptyState({ iconName: 'layers', title: 'Nothing materialized yet', text: 'Import one of the artifacts above onto a running testnet — or let the Attack Lab auto-create its own lab instance.', actions: [{ label: 'Open test network', href: '#/testnet', variant: 'btn-secondary', icon: 'network' }], inline: true })}`;
    bindInstanceActions(panel, { instances: data.instances, testnets: data.testnets, onChanged: () => { load(); } });
  }

  async function load() {
    const seq = ++loadSeq;
    try {
      const [artifacts, instances, testnets] = await Promise.all([
        api.get('/api/contracts'),
        api.get('/api/instances').catch(() => []),
        api.get('/api/testnets').catch(() => []),
      ]);
      if (seq !== loadSeq || !isCurrent(token)) return;
      data = { artifacts: safeArray(artifacts), instances: safeArray(instances), testnets: safeArray(testnets) };
      renderArtifacts();
      renderInstances();
    } catch (err) {
      if (!isCurrent(token)) return;
      q('#ct-list').innerHTML = `<div class="panel">${errorState(err, { title: 'Could not load contract artifacts', hint: 'The API server may still be starting.' })}</div>`;
      bindRetry(q('#ct-list'), () => load());
      q('#ct-instances').innerHTML = '';
    }
  }

  function openArtifactInfoModal(a) {
    const stateLen = a.default_state_len || (a.default_state_hex ? Math.floor(a.default_state_hex.length / 2) : 0);
    const kvRows = [
      ['Artifact ID', a.id, true],
      ['Name', a.name || '—', false],
      ['Kind', a.kind || '—', true],
      ['Source', a.source || '—', false],
      ['WASM path', a.wasm_path || '—', true],
      ['WASM SHA-256', a.wasm_sha256 || '—', true],
      ['WASM length', `${fmtNum(a.wasm_len || 0)} bytes`, false],
      ['Code hash (hex)', a.code_hash_hex || '—', true],
      ['Code hash (base58)', a.code_hash_b58 || '—', true],
      ['Params length', `${fmtNum(a.params_len || 0)} bytes`, false],
      ['Instance ID (base58)', a.instance_id_b58 || '—', true],
      ['Instance ID (hex)', a.instance_id_hex || '—', true],
      ['Default state length', `${fmtNum(stateLen)} bytes`, false],
      ['Default state path', a.default_state_path || '—', true],
      ['Registered', fmtDateTime(a.created_at, true), false],
    ];
    const kvHtml = kvRows.map(([k, v, mono]) => `<div class="kv-row"><span class="kv-key">${esc(k)}</span><span class="kv-val ${mono ? 'mono' : ''}">${esc(v)}${mono && v && v !== '—' ? ' ' + copyBtn(String(v), 'Copy ' + k) : ''}</span></div>`).join('');
    openModal({
      kicker: 'CONTRACT ARTIFACT',
      title: a.name || a.id,
      subtitle: `${a.kind || 'contract'} · ${a.source || 'registered'} · ${fmtBytes(a.wasm_len || 0)} WASM`,
      size: 'lg',
      body: `<div class="kv" style="margin-bottom:13px">${kvHtml}</div>
        ${a.params_hex ? `<div class="detail-block-title">${icon('hash')} Params hex</div><pre class="code" style="margin-bottom:12px">${esc(a.params_hex.length > 2000 ? a.params_hex.slice(0, 2000) + '\n… truncated' : a.params_hex)}</pre>` : ''}
        ${a.default_state_hex ? `<div class="detail-block-title">${icon('database')} Default state hex ${stateLen ? `(${fmtNum(stateLen)} bytes)` : ''}</div><pre class="code" style="margin-bottom:12px">${esc(a.default_state_hex.length > 2000 ? a.default_state_hex.slice(0, 2000) + '\n… truncated' : a.default_state_hex)}</pre>` : ''}
        ${a.description ? `<div class="detail-block-title">${icon('file')} Description</div><p class="prose-block" style="margin-bottom:12px">${esc(a.description)}</p>` : ''}
        <details class="detail-json"><summary>${icon('chevron-right')} Raw artifact JSON</summary><pre class="code">${esc(safeJson(a))}</pre></details>`,
      footer: `<a class="btn btn-sm btn-secondary" href="/api/contracts/${enc(a.id)}/wasm" target="_blank" rel="noopener">${icon('download')} Raw WASM</a><a class="btn btn-sm btn-primary" href="#/testnet?import=${enc(a.id)}">${icon('upload')} Import to testnet</a><button class="btn btn-sm btn-ghost" type="button" data-art-close>Close</button>`,
      onMount: (m) => { m.el.querySelector('[data-art-close]')?.addEventListener('click', () => m.close()); },
    });
  }

  // ---- register modal (closure over load) ----
  function openRegisterModal() {
    const presets = data.artifacts;
    openModal({
      kicker: 'ARTIFACTS',
      title: 'Register contract artifact',
      subtitle: 'Add a real WASM artifact from a built-in preset, a filesystem path or raw base64. It becomes importable on any testnet and attackable by matching vectors.',
      size: 'lg',
      body: `<form id="reg-form" class="stack-sm" novalidate>
        <div class="form-grid">
          <div class="field"><label class="field-label" for="reg-name">Name <span class="req">*</span></label><input class="input" id="reg-name" name="name" type="text" placeholder="e.g. Calliope Board — Lab Clone" maxlength="80" autocomplete="off"></div>
          <div class="field"><label class="field-label" for="reg-kind">Kind <span class="req">*</span></label><input class="input mono" id="reg-kind" name="kind" type="text" list="reg-kinds" placeholder="calliope_board" autocomplete="off" spellcheck="false"><datalist id="reg-kinds"><option value="calliope_board"></option><option value="calliope_thread"></option><option value="calliope_web"></option><option value="freepic_blob"></option><option value="radica_feed"></option><option value="radica_log"></option><option value="radica_media"></option><option value="lab"></option><option value="custom"></option></datalist></div>
          <div class="field span-2"><label class="field-label" for="reg-desc">Description <span class="field-optional">optional</span></label><textarea class="textarea" id="reg-desc" name="description" rows="2" placeholder="What is this contract and what should vectors target?" spellcheck="false"></textarea></div>
        </div>
        <div class="form-grid">
          <div class="span-2">
            <div class="field-label" style="margin-bottom:6px">WASM source</div>
            <div class="segmented" role="radiogroup" aria-label="WASM source type">
              <label class="seg-opt"><input type="radio" name="reg-mode" value="preset" checked><span>${icon('box')} Built-in preset</span></label>
              <label class="seg-opt"><input type="radio" name="reg-mode" value="wasm_path"><span>${icon('folder')} WASM path</span></label>
              <label class="seg-opt"><input type="radio" name="reg-mode" value="wasm_base64"><span>${icon('code')} Base64</span></label>
            </div>
          </div>
          <div class="field span-2" data-reg-pane="preset"><label class="field-label" for="reg-preset">Preset artifact <span class="req">*</span></label><select class="select" id="reg-preset">${presets.length ? presets.map((a) => `<option value="${esc(a.id)}">${esc(a.name)} — ${esc(a.kind)}</option>`).join('') : '<option value="">No artifacts available</option>'}</select><p class="hint">Re-materializes the preset's WASM under the name, kind and params you give here. Default params/state are copied unless overridden below.</p></div>
          <div class="field span-2" data-reg-pane="wasm_path" hidden><label class="field-label" for="reg-wasm-path">WASM file path <span class="req">*</span></label><input class="input mono" id="reg-wasm-path" type="text" placeholder="/absolute/path/to/contract.wasm" autocomplete="off" spellcheck="false"><p class="hint">Absolute path on the server host. The server copies the module into its artifact store.</p></div>
          <div class="field span-2" data-reg-pane="wasm_base64" hidden><label class="field-label" for="reg-wasm-b64">WASM base64 <span class="req">*</span></label><textarea class="textarea" id="reg-wasm-b64" rows="4" placeholder="AGFzbQEAAAA…" spellcheck="false"></textarea><p class="hint">Base64-encoded WASM module bytes. Keep payloads reasonable — the UI is not a file uploader.</p></div>
          <div class="field"><label class="field-label" for="reg-params">Params hex <span class="field-optional">optional</span></label><textarea class="textarea" id="reg-params" rows="2" placeholder="Defaults to preset params (or empty)" spellcheck="false"></textarea></div>
          <div class="field"><label class="field-label" for="reg-state">Initial state hex <span class="field-optional">optional</span></label><textarea class="textarea" id="reg-state" rows="2" placeholder="Defaults to preset state (or empty)" spellcheck="false"></textarea></div>
          <div class="field span-2"><label class="field-label" for="reg-state-path">Default state path <span class="field-optional">optional</span></label><input class="input mono" id="reg-state-path" type="text" placeholder="/absolute/path/to/initial.state" autocomplete="off" spellcheck="false"></div>
          <div class="span-2" id="reg-error" hidden></div>
        </div>
      </form>`,
      footer: `<span class="foot-note">${icon('info')} Registration computes the code hash, instance id and WASM metadata server-side.</span><button class="btn btn-secondary" type="button" data-reg-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="reg-form" id="reg-submit">${icon('plus')} Register artifact</button>`,
      onMount: (m) => {
        const formEl = m.el.querySelector('#reg-form');
        const errBox = m.el.querySelector('#reg-error');
        const panes = m.el.querySelectorAll('[data-reg-pane]');
        const syncPanes = () => {
          const mode = m.el.querySelector('input[name="reg-mode"]:checked')?.value || 'preset';
          panes.forEach((p) => { p.hidden = p.getAttribute('data-reg-pane') !== mode; });
        };
        m.el.querySelectorAll('input[name="reg-mode"]').forEach((r) => r.addEventListener('change', syncPanes));
        syncPanes();
        m.el.querySelector('[data-reg-cancel]')?.addEventListener('click', () => m.close());
        const showErr = (msg) => { errBox.hidden = false; errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Registration failed</span>${esc(msg)}</div></div>`; };
        formEl.addEventListener('submit', async (e) => {
          e.preventDefault();
          errBox.hidden = true;
          const name = m.el.querySelector('#reg-name').value.trim();
          const kind = m.el.querySelector('#reg-kind').value.trim();
          const description = m.el.querySelector('#reg-desc').value.trim();
          const mode = m.el.querySelector('input[name="reg-mode"]:checked')?.value || 'preset';
          if (!name) { showErr('Name is required.'); return; }
          if (!kind) { showErr('Kind is required (for example calliope_board).'); return; }
          const body = { name, kind, description };
          if (mode === 'preset') {
            const preset = m.el.querySelector('#reg-preset').value;
            if (!preset) { showErr('Select a preset artifact, or switch to a WASM path / base64 source.'); return; }
            body.preset = preset;
          } else if (mode === 'wasm_path') {
            const p = m.el.querySelector('#reg-wasm-path').value.trim();
            if (!p) { showErr('WASM file path is required for this source mode.'); return; }
            body.wasm_path = p;
          } else {
            const b = m.el.querySelector('#reg-wasm-b64').value.trim();
            if (!b) { showErr('WASM base64 is required for this source mode.'); return; }
            body.wasm_base64 = b.replace(/\s+/g, '');
          }
          const params = m.el.querySelector('#reg-params').value.trim();
          if (params) body.params_hex = params.replace(/\s+/g, '');
          const state = m.el.querySelector('#reg-state').value.trim();
          if (state) body.state_hex = state.replace(/\s+/g, '');
          const statePath = m.el.querySelector('#reg-state-path').value.trim();
          if (statePath) body.default_state_path = statePath;
          const btn = m.el.querySelector('#reg-submit');
          m.setClosable(false);
          await withBusy(btn, 'Registering…', async () => {
            try {
              const art = await api.post('/api/contracts', body);
              toast({ type: 'success', title: 'Contract artifact registered', message: `${art.name || name} · ${art.kind || kind}`, timeout: 5000 });
              m.close();
              await load();
              refreshShell();
            } catch (err) {
              m.setClosable(true);
              showErr(err.message || 'Registration failed');
            }
          });
        });
      },
    });
  }

  q('#ct-register-btn')?.addEventListener('click', openRegisterModal);
  q('#ct-refresh-btn')?.addEventListener('click', async (e) => {
    await withBusy(e.currentTarget, 'Refreshing…', async () => { await load(); refreshShell(); });
  });

  await load();
}

// ---------------------------------------------------------------------------
// 6d. Attack lab (vectors)
// ---------------------------------------------------------------------------

const VECTOR_MODES = [
  { value: 'all', label: 'All vectors' },
  { value: 'implemented', label: 'Implemented only' },
  { value: 'proven', label: 'Proven only' },
  { value: 'unproven', label: 'Not yet proven' },
];

async function pageVectors(view, token) {
  const q = (sel) => view.querySelector(sel);
  const initMode = VECTOR_MODES.some((m) => m.value === state.route.query.filter) ? state.route.query.filter : 'all';
  const filters = { q: state.route.query.q || '', cls: state.route.query.class || 'all', mode: initMode };
  let all = [];
  let classChips = [];

  view.innerHTML = `${pageHead({
    kicker: 'VECTORS',
    title: 'Exploit vector catalog',
    sub: 'Each vector is a concrete, oracle-checked attack against real Freenet contracts. Run one synchronously or sweep every compatible vector through the agent pipeline.',
    actions: `<button class="btn btn-sm btn-primary" type="button" id="vec-run-all">${icon('play')} <span id="vec-run-all-label">Run all compatible</span></button><button class="btn btn-sm btn-secondary" type="button" id="vec-refresh-btn">${icon('refresh')} Refresh</button>`,
  })}
  <div class="vec-toolbar reveal" id="vec-toolbar">
    <div class="vec-toolbar-row">
      <div class="chips-scroll" id="vec-class-chips" role="group" aria-label="Filter by vector class"></div>
    </div>
    <div class="vec-toolbar-row">
      <div class="filter-search">${icon('search')}<input class="input" id="vec-search" type="search" placeholder="Search code, name, target, tag…" aria-label="Search vectors" value="${esc(filters.q)}" autocomplete="off" spellcheck="false"></div>
      <select class="select filter-select" id="vec-mode" aria-label="Filter by status">${VECTOR_MODES.map((m) => `<option value="${m.value}"${m.value === filters.mode ? ' selected' : ''}>${esc(m.label)}</option>`).join('')}</select>
      <span class="result-count" id="vec-count" aria-live="polite">loading…</span>
    </div>
  </div>
  <div id="vec-result-slot"></div>
  <div id="vec-list" class="vec-list"><div class="sk sk-card" style="height:170px;border-radius:18px"></div><div class="sk sk-card" style="height:170px;border-radius:18px"></div><div class="sk sk-card" style="height:170px;border-radius:18px"></div></div>`;

  const listEl = q('#vec-list');
  const chipsEl = q('#vec-class-chips');
  const searchInput = q('#vec-search');
  const modeSel = q('#vec-mode');
  const countEl = q('#vec-count');

  function filteredVectors() {
    const needle = filters.q.trim().toLowerCase();
    const parts = needle.split(/\s+/).filter(Boolean);
    return all.filter((v) => {
      if (filters.cls !== 'all' && v.class !== filters.cls) return false;
      if (filters.mode === 'implemented' && !v.implemented) return false;
      if (filters.mode === 'proven' && !v.proven) return false;
      if (filters.mode === 'unproven' && v.proven) return false;
      if (!parts.length) return true;
      const hay = [v.id, v.code, v.name, v.summary, v.description, v.skill, ...(v.tags || []), ...(v.targets || [])].join(' ').toLowerCase();
      return parts.every((p) => hay.includes(p));
    });
  }

  function renderClassChips() {
    const counts = new Map();
    for (const v of all) counts.set(v.class, (counts.get(v.class) || 0) + 1);
    const keys = Object.keys(CLASS_META).filter((k) => counts.has(k));
    for (const k of counts.keys()) if (!keys.includes(k)) keys.push(k);
    classChips = [{ key: 'all', label: 'All classes', count: all.length, meta: null }].concat(keys.map((k) => ({ key: k, label: (CLASS_META[k] || { label: classLabel(k) }).label, count: counts.get(k), meta: CLASS_META[k] || null })));
    chipsEl.innerHTML = classChips.map((c) => `<button class="chip${filters.cls === c.key ? ' is-active' : ''}" type="button" data-vec-class="${esc(c.key)}" aria-pressed="${filters.cls === c.key}">${c.meta ? `<span class="cov-code cc-${c.meta.tone}" style="width:16px;height:16px;font-size:8px;border-radius:4px">${esc(c.meta.code)}</span>` : ''}<span>${esc(c.label)}</span><span class="chip-count">${c.count}</span></button>`).join('');
  }

  function vectorCardHTML(v) {
    const sev = SEVERITIES.includes(v.severity) ? v.severity : 'info';
    const skills = v.skill ? `#/skills/${enc(v.skill)}` : '';
    return `<article class="vec-card sev-${sev}${v.proven ? ' is-proven' : ''}" data-vector-id="${esc(v.id)}">
      <div class="vec-side" aria-hidden="true"></div>
      <div class="vec-main">
        <div class="vec-head">
          <div class="vec-head-main">
            <div class="vec-chips">${sevBadge(v.severity)} ${classChip(v.class)} <span class="code-chip">${esc(v.code || v.id)}</span> ${v.implemented ? pill('implemented', 'green', { dot: true }) : pill('planned', 'gray', { dot: true })} ${v.custom ? pill('custom', 'violet', { dot: true }) : ''} ${v.proven ? pill('proven', 'cyan', { iconName: 'check' }) : ''} ${v.destructive ? pill('state-write', 'amber', { iconName: 'zap' }) : ''}</div>
            <h2 class="vec-title">${esc(v.name || v.id)}</h2>
            <p class="vec-summary">${esc(v.summary || 'No summary recorded.')}</p>
            <div class="vec-targets"><span>targets</span>${safeArray(v.targets).map((t) => `<span class="target-chip">${esc(t)}</span>`).join('') || '<span class="target-chip">any</span>'}<span class="mono" style="margin-left:4px;color:var(--dim);font-size:8.5px">${esc(v.id)}</span></div>
          </div>
          <div class="vec-actions">
            ${skills ? `<a class="btn btn-sm btn-secondary" href="${skills}" title="Open the playbook for this vector">${icon('book')} Playbook</a>` : ''}
            <button class="btn btn-sm btn-primary" type="button" data-vec-run="${esc(v.id)}" ${v.implemented ? '' : 'disabled title="Catalogued but not implemented yet"'}>${icon('play')} Run</button>
          </div>
        </div>
        <div class="vec-foot">
          <div class="vec-stats">
            <span>${icon('shield')} ${fmtNum(v.findings || 0)} finding${v.findings === 1 ? '' : 's'}</span>
            <span>${icon('activity')} ${fmtNum(v.runs || 0)} run${v.runs === 1 ? '' : 's'}</span>
            <span>${icon('clock')} ${v.last_run ? `last ${esc(timeAgo(v.last_run))}` : 'never run'}</span>
          </div>
          <span class="spacer"></span>
          ${v.destructive ? `<span class="vec-stats" title="This vector writes contract state; the autonomy policy may gate it.">${icon('lock')} state-mutating</span>` : ''}
        </div>
        <details class="vec-details">
          <summary><span class="chev">${icon('chevron-right')}</span> Preconditions, exploit steps &amp; references</summary>
          <div class="vec-details-body">
            ${v.description ? `<p class="vec-desc">${esc(v.description)}</p>` : ''}
            ${v.custom ? `<p class="hint" style="margin:2px 0 8px">Agent-authored custom oracle: ${esc(v.language || 'python')} script <span class="mono">${esc(v.script_file || '')}</span>${v.timeout_secs ? ` · timeout ${esc(String(v.timeout_secs))}s` : ''}${v.script_sha256 ? ` · sha256 <span class="mono" title="${esc(v.script_sha256)}">${esc(shortId(v.script_sha256, 16))}</span>` : ''}${v.created_by ? ` · by ${esc(v.created_by)}` : ''}. It runs in the lab sandbox against the vector target testnet; edit it with the vector_* MCP tools (vector_get returns script + result protocol).</p>` : ''}
            <div class="detail-cols">
              <div><div class="detail-block-title">${icon('flag')} Preconditions</div>${safeArray(v.preconditions).length ? `<ul class="bullet-list">${v.preconditions.map((p) => `<li>${esc(p)}</li>`).join('')}</ul>` : '<div class="hint">No preconditions recorded.</div>'}</div>
              <div><div class="detail-block-title">${icon('terminal')} Exploit steps</div>${safeArray(v.steps).length ? `<ol class="step-list">${v.steps.map((s) => `<li>${esc(s)}</li>`).join('')}</ol>` : '<div class="hint">No steps recorded.</div>'}</div>
            </div>
            ${(safeArray(v.tags).length || safeArray(v.references).length) ? `<div class="cluster" style="align-items:flex-start;gap:14px">
              <div style="flex:1;min-width:160px"><div class="detail-block-title">${icon('hash')} Tags</div><div class="cluster">${safeArray(v.tags).map((t) => `<span class="tag">${esc(t)}</span>`).join('') || '<span class="dim">—</span>'}</div></div>
              <div style="flex:2;min-width:220px"><div class="detail-block-title">${icon('link')} References</div><div class="vec-refs">${safeArray(v.references).map((r) => { const safe = /^https?:\/\//i.test(String(r)) ? String(r) : null; return safe ? `<a href="${esc(safe)}" target="_blank" rel="noopener noreferrer">${esc(safe)}</a>` : `<span>${esc(r)}</span>`; }).join('') || '<span class="dim">—</span>'}</div></div>
            </div>` : ''}
          </div>
        </details>
      </div>
    </article>`;
  }

  function updateRunAllLabel() {
    const pool = all.filter((v) => v.implemented && (filters.cls === 'all' || v.class === filters.cls));
    const label = q('#vec-run-all-label');
    if (label) label.textContent = pool.length ? `Run all compatible (${pool.length})` : 'Run all compatible';
  }

  function renderList() {
    const items = filteredVectors();
    countEl.textContent = `${items.length} of ${all.length} vector${all.length === 1 ? '' : 's'}`;
    updateRunAllLabel();
    if (!all.length) {
      listEl.innerHTML = `<div class="panel">${emptyState({ iconName: 'crosshair', title: 'Vector catalog is empty', text: 'The server returned no vectors. Check that the built-in catalog seeded correctly, then refresh.', inline: true })}</div>`;
      return;
    }
    if (!items.length) {
      listEl.innerHTML = `<div class="panel">${emptyState({ iconName: 'filter', title: 'No vectors match these filters', text: 'Try a broader search, a different class, or clear the filters to see the full catalog.', actions: [{ label: 'Clear filters', icon: 'x', attrs: 'data-vec-clear' }], inline: true })}</div>`;
      return;
    }
    listEl.innerHTML = items.map(vectorCardHTML).join('');
  }

  function renderResultBanner() {
    const slot = q('#vec-result-slot');
    if (!slot) return;
    const lr = state.lastVectorResult;
    if (!lr) { slot.innerHTML = ''; return; }
    const { vector, res } = lr;
    const finding = res && res.finding;
    const result = res && res.result;
    const proven = !!(finding || (result && result.proven));
    const runId = res && res.run && res.run.id;
    const obs = [];
    const fd = asObject(finding && finding.details);
    const fr = asObject(fd.result);
    for (const o of [...safeArray(result && result.observations), ...safeArray(fr.observations), ...safeArray(fd.observations)]) if (!obs.includes(o)) obs.push(o);
    slot.innerHTML = `<div class="result-banner ${proven ? 'is-proven' : 'is-safe'} reveal">
      <div class="result-banner-icon">${icon(proven ? 'alert' : 'check')}</div>
      <div class="result-banner-body">
        <div class="result-banner-title">${proven ? 'Exploit proven' : 'Not proven — control held'} <span class="code-chip">${esc(vector.code || vector.id)}</span> ${finding ? findingStatusPill(finding.status) : ''} <span class="muted" style="font-weight:400;font-size:11.5px">${esc(vector.name || '')}</span></div>
        <div class="result-banner-text">${esc((result && result.summary) || (finding && finding.summary) || (res && res.run && res.run.summary) || 'Vector run finished. Open the finding or run for full detail.')}</div>
        ${obs.length ? `<ul class="result-obs">${obs.slice(0, 5).map((o) => `<li>${esc(o)}</li>`).join('')}</ul>` : ''}
        <div class="result-banner-actions">
          ${finding ? `<a class="btn btn-xs btn-primary" href="#/findings/${enc(finding.id)}">${icon('shield')} Open finding</a>` : ''}
          ${runId ? `<a class="btn btn-xs btn-secondary" href="#/runs/${enc(runId)}">${icon('activity')} View run</a>` : ''}
          ${vector.skill ? `<a class="btn btn-xs btn-ghost" href="#/skills/${enc(vector.skill)}">${icon('book')} Playbook</a>` : ''}
          <button class="btn btn-xs btn-ghost" type="button" data-vec-banner-dismiss>Dismiss</button>
        </div>
      </div>
    </div>`;
    slot.querySelector('[data-vec-banner-dismiss]')?.addEventListener('click', () => { state.lastVectorResult = null; renderResultBanner(); });
  }

  async function loadVectors() {
    try {
      const vectors = await api.get('/api/vectors');
      if (!isCurrent(token)) return;
      all = safeArray(vectors);
      if (filters.cls !== 'all' && !all.some((v) => v.class === filters.cls)) filters.cls = 'all';
      renderClassChips();
      renderList();
      renderResultBanner();
    } catch (err) {
      if (!isCurrent(token)) return;
      all = [];
      listEl.innerHTML = `<div class="panel">${errorState(err, { title: 'Could not load the vector catalog', hint: 'The API server may still be starting.' })}</div>`;
      bindRetry(listEl, () => loadVectors());
      countEl.textContent = '—';
    }
  }

  // bindings
  chipsEl.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-vec-class]');
    if (!btn) return;
    filters.cls = btn.getAttribute('data-vec-class') || 'all';
    renderClassChips();
    renderList();
  });
  searchInput.addEventListener('input', debounce(() => { filters.q = searchInput.value; renderList(); }, 120));
  modeSel.addEventListener('change', () => { filters.mode = modeSel.value; renderList(); });
  listEl.addEventListener('click', (e) => {
    const runBtn = e.target.closest('[data-vec-run]');
    if (runBtn) {
      e.preventDefault();
      e.stopPropagation();
      const v = all.find((x) => x.id === runBtn.getAttribute('data-vec-run'));
      if (v) openVectorRunModal(v, { onDone: (res) => { state.lastVectorResult = { vector: v, res, at: Date.now() }; renderResultBanner(); loadVectors(); } });
      return;
    }
    const clear = e.target.closest('[data-vec-clear]');
    if (clear) {
      filters.q = ''; filters.cls = 'all'; filters.mode = 'all';
      searchInput.value = ''; modeSel.value = 'all';
      renderClassChips(); renderList();
    }
  });
  q('#vec-run-all').addEventListener('click', () => {
    const pool = all.filter((v) => v.implemented && (filters.cls === 'all' || v.class === filters.cls));
    if (!pool.length) {
      toast({ type: 'warning', title: 'No compatible vectors', message: filters.cls === 'all' ? 'The catalog has no implemented vectors yet.' : `No implemented vectors in ${classLabel(filters.cls)}.` });
      return;
    }
    openCreateRunModal({
      vectorIds: pool.map((v) => v.id),
      goal: `Prove all compatible vectors${filters.cls !== 'all' ? ` (${classLabel(filters.cls)})` : ''}`,
      bulk: true,
    });
  });
  q('#vec-refresh-btn').addEventListener('click', async (e) => {
    await withBusy(e.currentTarget, 'Refreshing…', async () => { await loadVectors(); refreshShell(); });
  });

  state.pageEventHandler = (ev) => {
    if (ev.kind === 'finding' || ev.kind === 'run' || ev.kind === 'agent_event') {
      loadVectorsSoon();
    }
  };
  const loadVectorsSoon = debounce(() => { if (isCurrent(token)) loadVectors(); }, 1200);
  onLeave(() => loadVectorsSoon.cancel());

  await loadVectors();
}


// ---------------------------------------------------------------------------
// 6e. Vector run modal (Attack Lab → POST /api/vectors/:id/run)
// ---------------------------------------------------------------------------

function openVectorRunModal(vector, opts = {}) {
  Promise.all([
    api.get('/api/testnets').catch(() => []),
    api.get('/api/instances').catch(() => []),
  ]).then(([tns, insts]) => {
    const testnets = safeArray(tns);
    const instances = safeArray(insts);
    const running = testnets.filter((t) => t.status === 'running');
    const defaultTn = running[0] || null;
    const modal = openModal({
      kicker: 'VECTOR RUN',
      title: vector.name || vector.id,
      subtitle: `${vector.code || vector.id} · ${classLabel(vector.class)} · ${(SEV_META[vector.severity] || SEV_META.info).label}${vector.destructive ? ' · state-mutating' : ''}`,
      size: 'lg',
      body: `<form id="vector-run-form" class="stack-sm" novalidate>
        <div class="alert alert-info">${icon('info')}<div class="alert-body"><span class="alert-title">${esc(vector.summary || vector.name || vector.id)}</span>${esc(vector.description ? truncate(vector.description, 260) : 'Runs on live testnet nodes, records evidence and returns the finding when finished.')}</div></div>
        <div class="form-grid">
          <div class="field"><label class="field-label" for="vr-testnet">Target testnet cluster</label><select class="select" id="vr-testnet">
            <option value="">Auto — first running testnet</option>
            ${testnets.map((t) => `<option value="${esc(t.id)}"${defaultTn && t.id === defaultTn.id ? ' selected' : ''}>${esc(t.name || t.id)} — ${esc(t.status)}${t.status === 'running' ? ` · ${safeArray(t.nodes).length} node(s)` : ' (not running)'}</option>`).join('')}
          </select>${defaultTn ? '' : `<p class="hint" style="color:var(--amber)">No running testnet detected. <a href="#/testnet" data-vr-goto-testnet>Start one first</a> if the vector needs live nodes.</p>`}</div>
          <div class="field"><label class="field-label" for="vr-instance">Target instance</label><select class="select" id="vr-instance">
            <option value="">Auto — create a fresh preset instance</option>
            ${instances.map((i) => `<option value="${esc(i.id)}">${esc(i.name || i.id)} · ${esc(i.kind || 'contract')}</option>`).join('')}
          </select><p class="hint">Leave on Auto to let the vector create and import its own lab instance with controlled params.</p></div>
          <div class="field"><label class="field-label" for="vr-node">Node index <span class="field-optional">optional</span></label><input class="input mono" id="vr-node" type="number" min="0" max="32" step="1" placeholder="auto" autocomplete="off"><p class="hint">Pin the vector to a specific node, or let it pick one.</p></div>
          <div class="field"><label class="field-label" for="vr-params">Vector params (JSON) <span class="field-optional">optional</span></label><textarea class="textarea" id="vr-params" rows="3" placeholder="{}" spellcheck="false">{}</textarea><p class="hint">Vector-specific options object. Empty <span class="mono">{}</span> uses defaults.</p></div>
        </div>
        <div id="vr-error" hidden></div>
      </form>`,
      footer: `<span class="foot-note">${icon('info')} Executes against live nodes and returns when the vector finishes.</span><button class="btn btn-secondary" type="button" data-vr-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="vector-run-form" id="vr-submit">${icon('play')} Execute vector</button>`,
      onMount: (m) => {
        const formEl = m.el.querySelector('#vector-run-form');
        const errBox = m.el.querySelector('#vr-error');
        const cancelBtn = m.el.querySelector('[data-vr-cancel]');
        cancelBtn.addEventListener('click', () => m.close());
        m.el.querySelector('[data-vr-goto-testnet]')?.addEventListener('click', (e) => { e.preventDefault(); m.close(); navigate('#/testnet'); });
        const showErr = (msg) => { errBox.hidden = false; errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Vector run failed</span>${esc(msg)}</div></div>`; };
        formEl.addEventListener('submit', async (e) => {
          e.preventDefault();
          errBox.hidden = true;
          const tnId = m.el.querySelector('#vr-testnet').value;
          const instId = m.el.querySelector('#vr-instance').value;
          const nodeRaw = m.el.querySelector('#vr-node').value.trim();
          const paramsRaw = m.el.querySelector('#vr-params').value.trim();
          let params = {};
          if (paramsRaw) {
            try { params = JSON.parse(paramsRaw); } catch (err) { showErr('Params must be valid JSON. ' + (err.message || '')); m.el.querySelector('#vr-params').focus(); return; }
            if (params === null || typeof params !== 'object' || Array.isArray(params)) { showErr('Params must be a JSON object, e.g. {"node": 0}.'); return; }
          }
          if (nodeRaw !== '' && (!Number.isInteger(Number(nodeRaw)) || Number(nodeRaw) < 0)) { showErr('Node index must be a non-negative integer.'); return; }
          const body = { params };
          if (tnId) body.testnet_id = tnId;
          if (instId) body.instance_id = instId;
          if (nodeRaw !== '') body.node_index = Number(nodeRaw);
          const submitBtn = m.el.querySelector('#vr-submit');
          m.setClosable(false);
          if (cancelBtn) cancelBtn.disabled = true;
          await withBusy(submitBtn, 'Executing vector…', async () => {
            try {
              const res = await api.post(`/api/vectors/${enc(vector.id)}/run`, body);
              if (typeof opts.onDone === 'function') { try { opts.onDone(res); } catch (err) { console.error(err); } }
              refreshShell();
              if (!m.isOpen()) return;
              renderVectorRunResult(m, vector, res, opts);
            } catch (err) {
              m.setClosable(true);
              if (cancelBtn) cancelBtn.disabled = false;
              showErr(err.message || 'Vector execution failed.');
            }
          });
        });
      },
    });
    return modal;
  }).catch((err) => {
    toast({ type: 'error', title: 'Could not prepare vector run', message: err.message || 'Unknown error' });
  });
}

function renderVectorRunResult(m, vector, res, opts) {
  const finding = (res && res.finding) || null;
  const result = (res && res.result) || null;
  const proven = !!(finding || (result && result.proven));
  const runId = res && res.run && res.run.id;
  const observations = [];
  const fd = asObject(finding && finding.details);
  const fr = asObject(fd.result);
  for (const o of [...safeArray(result && result.observations), ...safeArray(fr.observations), ...safeArray(fd.observations)]) if (!observations.includes(o)) observations.push(o);
  const facts = [];
  for (const f of [...safeArray(result && result.facts), ...safeArray(fr.facts), ...safeArray(fd.facts)]) if (!facts.includes(f)) facts.push(f);
  const rootCause = (finding && finding.root_cause) || (result && result.root_cause) || '';
  const summary = (result && result.summary) || (finding && finding.summary) || (res && res.run && res.run.summary) || '';
  const title = (finding && finding.title) || (result && result.title) || vector.name || vector.id;
  const evidenceCount = finding ? safeArray(finding.evidence_ids).length : (result ? safeArray(result.evidence).length : 0);
  m.setClosable(true);
  if (m.foot) m.foot.innerHTML = `<span class="foot-note">${icon('info')} Finding, evidence and events are persisted — inspect them any time.</span><button class="btn btn-secondary" type="button" data-vr-again>${icon('refresh')} Run again</button><button class="btn btn-primary" type="button" data-vr-close>Done</button>`;
  m.body.innerHTML = `<div class="run-result">
    <div class="run-result-banner ${proven ? 'is-proven' : 'is-safe'}">
      <div class="run-result-icon">${icon(proven ? 'alert' : 'check')}</div>
      <div style="flex:1;min-width:0">
        <div class="run-result-title">${proven ? 'Exploit proven' : 'Not proven — control held'} ${finding ? findingStatusPill(finding.status) : ''} ${finding && finding.code ? `<span class="code-chip">${esc(finding.code)}</span>` : ''} ${result && result.confidence ? pill('confidence: ' + result.confidence, 'gray') : ''}</div>
        <div class="run-result-sub">${esc(title)}</div>
        ${summary ? `<div class="run-result-sub" style="color:var(--muted);font-size:12px;margin-top:5px">${esc(summary)}</div>` : ''}
        <div class="run-result-actions">
          ${finding ? `<a class="btn btn-sm btn-primary" href="#/findings/${enc(finding.id)}">${icon('shield')} Open finding</a>` : ''}
          ${runId ? `<a class="btn btn-sm btn-secondary" href="#/runs/${enc(runId)}">${icon('activity')} Open run</a>` : ''}
          ${vector.skill ? `<a class="btn btn-sm btn-ghost" href="#/skills/${enc(vector.skill)}">${icon('book')} Playbook</a>` : ''}
        </div>
      </div>
    </div>
    ${observations.length ? `<div class="run-result-section"><div class="run-result-section-title">Observations</div><ul class="obs-list">${observations.map((o) => `<li>${esc(o)}</li>`).join('')}</ul></div>` : ''}
    ${rootCause ? `<div class="run-result-section"><div class="run-result-section-title">Root cause</div><p>${esc(rootCause)}</p></div>` : ''}
    ${facts.length ? `<div class="run-result-section"><div class="run-result-section-title">Facts recorded</div><ul class="obs-list is-facts">${facts.map((f) => `<li>${esc(f)}</li>`).join('')}</ul></div>` : ''}
    ${evidenceCount ? `<div class="run-result-section"><div class="run-result-section-title">Evidence captured</div><p>${fmtNum(evidenceCount)} content-addressed blob${evidenceCount === 1 ? '' : 's'} recorded for this vector. <a href="#/evidence">Open evidence</a>.</p></div>` : ''}
    ${!proven && !observations.length ? `<div class="run-result-section"><div class="run-result-section-title">No exploit condition observed</div><p>The oracle did not confirm the target condition on this run. Check that the testnet is running, the target contract kind matches, and any required params are set. ${runId ? `<a href="#/runs/${enc(runId)}">Open the run</a> for events.` : ''}</p></div>` : ''}
    <div class="hint">Returned synchronously by <span class="mono">POST /api/vectors/${esc(vector.id)}/run</span>. A single-intent run was created and executed.</div>
  </div>`;
  m.el.querySelectorAll('[data-vr-close]').forEach((b) => b.addEventListener('click', () => m.close()));
  m.el.querySelectorAll('[data-vr-again]').forEach((b) => b.addEventListener('click', () => { openVectorRunModal(vector, opts); }));
}

// ---------------------------------------------------------------------------
// 6f. Runs list + create-run modal + fork modal
// ---------------------------------------------------------------------------

const RUN_FILTERS = [
  { key: 'all', label: 'All' },
  { key: 'active', label: 'Active' },
  { key: 'running', label: 'Running' },
  { key: 'completed', label: 'Completed' },
  { key: 'failed', label: 'Failed' },
  { key: 'paused', label: 'Paused' },
  { key: 'cancelled', label: 'Cancelled' },
];
function runMatchesFilter(run, key) {
  if (key === 'all') return true;
  if (key === 'active') return ['queued', 'planning', 'running'].includes(run.status);
  return run.status === key;
}

// Display a testnet target as "cluster name · short id" (the testnet object's `name` is the
// cluster name; `id` is `tn_…`). Falls back to the short id when /api/testnets is unavailable.
function testnetClusterRef(testnets, id) {
  const raw = String(id || '');
  if (!raw) return { id: '', name: '', chip: '', title: '' };
  const t = safeArray(testnets).find((x) => x && String(x.id) === raw) || null;
  const name = t && t.name ? String(t.name) : '';
  return {
    id: raw,
    name,
    chip: name ? `${name} · ${shortId(raw, 10)}` : shortId(raw, 14),
    title: name ? `${name} (${raw})` : raw,
  };
}

async function pageRuns(view, token) {
  const q = (sel) => view.querySelector(sel);
  const filters = { status: 'all', q: '' };
  let allRuns = [];
  let vectorCodes = new Map();
  let testnets = [];
  let loaded = false;

  view.innerHTML = `${pageHead({
    kicker: 'RUNS',
    title: 'Agent runs',
    sub: 'Every run is an event-sourced execution: a planner maps the goal to intents, workers execute them in parallel, and findings + evidence are projected from the event log. Pause, resume, cancel or fork at any time.',
    actions: `<button class="btn btn-sm btn-primary" type="button" id="runs-new-btn">${icon('plus')} New run</button><button class="btn btn-sm btn-secondary" type="button" id="runs-refresh-btn">${icon('refresh')} Refresh</button>`,
  })}
  <div class="filter-bar reveal">
    <div class="chips-scroll" id="runs-status-chips" role="group" aria-label="Filter runs by status"></div>
    <span class="spacer" style="flex:1"></span>
    <div class="filter-search">${icon('search')}<input class="input" id="runs-search" type="search" placeholder="Search goal or run id…" aria-label="Search runs" autocomplete="off" spellcheck="false"></div>
  </div>
  <div class="panel panel--flush reveal" id="runs-panel"><div class="sk sk-row" style="margin:16px"></div><div class="sk sk-row" style="margin:16px"></div><div class="sk sk-row" style="margin:16px"></div></div>`;

  const panel = q('#runs-panel');
  const chipsEl = q('#runs-status-chips');
  const searchInput = q('#runs-search');

  function renderChips() {
    chipsEl.innerHTML = RUN_FILTERS.map((f) => {
      const count = allRuns.filter((r) => runMatchesFilter(r, f.key)).length;
      return `<button class="chip${filters.status === f.key ? ' is-active' : ''}" type="button" data-run-filter="${f.key}" aria-pressed="${filters.status === f.key}">${esc(f.label)}<span class="chip-count">${count}</span></button>`;
    }).join('');
  }

  function renderRuns() {
    const needle = filters.q.trim().toLowerCase();
    const items = allRuns.filter((r) => runMatchesFilter(r, filters.status)).filter((r) => {
      if (!needle) return true;
      const tnName = r.target_testnet_id ? testnetClusterRef(testnets, r.target_testnet_id).name : '';
      return [r.id, r.goal, r.status, r.planner, r.model, r.target_testnet_id, tnName, r.frozen ? 'frozen' : '', r.freeze_reason || '', ...(r.vector_ids || [])].join(' ').toLowerCase().includes(needle);
    });
    if (!allRuns.length) {
      panel.innerHTML = emptyState({ iconName: 'activity', title: 'No agent runs yet', text: 'Create a run to turn a goal into intents, execute exploit vectors with parallel workers, and project findings and evidence from the event log.', actions: [{ label: 'New agent run', icon: 'plus', attrs: 'data-runs-new' }, { label: 'Open Attack Lab', href: '#/vectors', variant: 'btn-secondary', icon: 'crosshair' }] });
      return;
    }
    if (!items.length) {
      panel.innerHTML = emptyState({ iconName: 'filter', title: 'No runs match these filters', text: 'Try another status or clear the search to see every run.', actions: [{ label: 'Clear filters', icon: 'x', attrs: 'data-runs-clear' }], inline: true });
      return;
    }
    panel.innerHTML = `<div class="table-wrap"><table class="data">
      <thead><tr><th>Run</th><th>Status</th><th>Planner</th><th>Target</th><th>Vectors</th><th>Steps</th><th>Started</th><th></th></tr></thead>
      <tbody>${items.map((r) => {
        const vids = safeArray(r.vector_ids);
        const steps = Number(r.steps_used) || 0;
        const maxSteps = Number(r.max_steps) || 0;
        const pct = maxSteps > 0 ? Math.min(100, Math.round((steps / maxSteps) * 100)) : 0;
        const tnRef = r.target_testnet_id ? testnetClusterRef(testnets, r.target_testnet_id) : null;
        return `<tr${runIsFrozen(r) ? ' data-run-frozen="1"' : ''}>
          <td><div class="run-goal-cell"><a class="run-goal-link" href="#/runs/${enc(r.id)}">${esc(r.goal || r.id)}</a><span class="run-id">${r.kind === 'autonomous' ? pill('autonomous', 'cyan', { iconName: 'cpu' }) + ' ' : ''}${esc(r.id)}${r.parent_run_id ? ` · fork of ${esc(shortId(r.parent_run_id, 10))}` : ''}</span></div></td>
          <td class="run-status-cell">${runStatusPill(r.status)}${runIsFrozen(r) ? ` ${runFrozenPill(r)}` : ''}</td>
          <td><div class="cell-main" style="font-size:12px">${esc(plannerLabel(r.planner))}</div><div class="cell-sub mono">${esc(r.model || (r.planner === 'llm' ? 'llm' : r.planner === 'auto' ? 'deterministic fallback' : 'rule-based'))}</div></td>
          <td><span class="mono" style="font-size:10px;color:var(--muted)" title="${tnRef ? `Target testnet cluster: ${esc(tnRef.title)}` : 'Auto — first running testnet cluster'}">${tnRef ? esc(tnRef.chip) : 'auto'}</span>${r.target_instance_id ? `<div class="cell-sub mono" title="Target instance ${esc(r.target_instance_id)}">${esc(shortId(r.target_instance_id, 12))}</div>` : ''}</td>
          <td><div class="run-vectors">${vids.slice(0, 2).map((v) => `<span class="tag" title="${esc(v)}">${esc(vectorCodes.get(v) || v.split('.').pop() || v)}</span>`).join('')}${vids.length > 2 ? `<span class="tag">+${vids.length - 2}</span>` : ''}${!vids.length ? '<span class="dim">goal-driven</span>' : ''}</div></td>
          <td><div class="run-steps-cell"><span class="mono">${steps}${maxSteps ? ` / ${maxSteps}` : ''}</span>${maxSteps ? `<div class="meter"><span style="width:${pct}%"></span></div>` : ''}</div></td>
          <td><span class="nowrap mono" style="font-size:10px;color:var(--muted)" title="${esc(r.started_at || r.created_at || '')}">${esc(timeAgo(r.started_at || r.created_at))}</span></td>
          <td><div class="row-actions"><a class="icon-btn" href="#/runs/${enc(r.id)}" aria-label="Open run" title="Open run">${icon('chevron-right')}</a></div></td>
        </tr>`;
      }).join('')}</tbody>
    </table></div>`;
  }

  async function load() {
    try {
      const [runs, vectorsRaw, tns] = await Promise.all([
        api.get('/api/runs?limit=100'),
        api.get('/api/vectors').catch(() => []),
        api.get('/api/testnets').catch(() => []),
      ]);
      if (!isCurrent(token)) return;
      vectorCodes = new Map(safeArray(vectorsRaw).map((v) => [v.id, v.code || v.id]));
      testnets = safeArray(tns);
      allRuns = safeArray(runs);
      loaded = true;
      renderChips();
      renderRuns();
    } catch (err) {
      if (!isCurrent(token)) return;
      allRuns = [];
      panel.innerHTML = `<div class="panel" style="margin:14px">${errorState(err, { title: 'Could not load runs', hint: 'The API server may still be starting.' })}</div>`;
      bindRetry(panel, () => load());
      chipsEl.innerHTML = '';
    }
  }

  q('#runs-new-btn').addEventListener('click', () => openCreateRunModal());
  q('#runs-refresh-btn').addEventListener('click', async (e) => {
    await withBusy(e.currentTarget, 'Refreshing…', async () => { await load(); refreshShell(); });
  });
  chipsEl.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-run-filter]');
    if (!btn) return;
    filters.status = btn.getAttribute('data-run-filter') || 'all';
    renderChips();
    renderRuns();
  });
  searchInput.addEventListener('input', debounce(() => { filters.q = searchInput.value; renderRuns(); }, 130));
  panel.addEventListener('click', (e) => {
    if (e.target.closest('[data-runs-new]')) { e.preventDefault(); openCreateRunModal(); }
    else if (e.target.closest('[data-runs-clear]')) {
      filters.status = 'all'; filters.q = ''; searchInput.value = '';
      renderChips(); renderRuns();
    }
  });

  const reloadSoon = debounce(() => { if (isCurrent(token)) load(); }, 900);
  state.pageEventHandler = (ev) => {
    if (ev.kind === 'run' || ev.kind === 'agent_event' || ev.kind === 'finding') {
      if (ev.kind === 'agent_event') {
        const k = ev.data && ev.data.kind;
        if (!['completed', 'failed', 'cancelled', 'finding', 'spawned'].includes(k)) return;
      }
      reloadSoon();
    }
  };
  onLeave(() => reloadSoon.cancel());

  await load();
}

function vectorPickHTML(v, checked) {
  return `<label class="vector-pick${v.implemented ? '' : ' is-disabled'}" data-pick-search="${esc([v.code, v.name, v.id, ...(v.tags || [])].join(' ').toLowerCase())}">
    <input type="checkbox" name="run-vector" value="${esc(v.id)}"${checked ? ' checked' : ''}${v.implemented ? '' : ' disabled'}>
    <span class="vector-pick-main">
      <span class="vector-pick-title">${sevBadge(v.severity)} <span class="code-chip">${esc(v.code || '')}</span> ${esc(v.name || v.id)}</span>
      <span class="vector-pick-sub"><span>${esc(classLabel(v.class))}</span><span class="sep">·</span><span>${esc(v.id)}</span>${v.proven ? '<span class="sep">·</span><span class="green">proven</span>' : ''}${v.implemented ? '' : '<span class="sep">·</span><span>not implemented</span>'}</span>
    </span>
  </label>`;
}

function openCreateRunModal(opts = {}) {
  Promise.all([
    api.get('/api/testnets').catch(() => []),
    api.get('/api/instances').catch(() => []),
    api.get('/api/vectors').catch(() => []),
    api.get('/api/health').catch(() => null),
    api.get('/api/settings').catch(() => null),
    api.get('/api/assets').catch(() => ({ assets: [] })),
  ]).then(([tns, insts, vecs, health, settingsRes, assetsRes]) => {
    const testnets = safeArray(tns);
    const instances = safeArray(insts);
    const scopeAssets = safeArray(assetsRes && assetsRes.assets ? assetsRes.assets : assetsRes);
    const preScope = new Set(safeArray(opts.assetIds));
    const vectors = safeArray(vecs).slice().sort((a, b) => Number(!!b.implemented) - Number(!!a.implemented) || String(a.code || '').localeCompare(String(b.code || '')));
    const aset = (settingsRes && settingsRes.settings) || {};
    const budgetDefault = (v, fallback) => {
      if (v === undefined || v === null) return fallback;
      const s = String(v).toLowerCase();
      if (s === 'unlimited' || s === '0' || s === '') return 0;
      const n = Number(v);
      return Number.isFinite(n) ? n : fallback;
    };
    const defaultWorkers = budgetDefault(aset.default_workers, 3) || 3;
    const bTokens = budgetDefault(aset.agent_default_token_budget, 1200000);
    const bWall = budgetDefault(aset.agent_default_max_wall_secs, 1800);
    const bRounds = budgetDefault(aset.agent_default_max_rounds, 8);
    const running = testnets.filter((t) => t.status === 'running');
    const defaultTn = opts.testnetId || (running[0] && running[0].id) || '';
    const implemented = vectors.filter((v) => v.implemented);
    const initialIds = new Set(opts.vectorIds && opts.vectorIds.length ? opts.vectorIds : (opts.bulk ? implemented.map((v) => v.id) : []));
    const defaultGoal = opts.goal || '';
    const llmReady = !!(health && health.llm_configured);
    // Autonomous agents are the right default when an LLM is configured: a vector run only
    // executes the built-in Calliope/Radica oracle catalog, so an arbitrary goal/target would
    // otherwise "complete" with off-target catalog findings.
    const defaultMode = llmReady ? 'autonomous' : 'vector';
    const modal = openModal({
      kicker: opts.bulk ? 'VECTOR SWEEP' : 'RUN',
      title: opts.bulk ? 'Run compatible vectors' : 'New agent run',
      subtitle: 'Goal → planner → intents → parallel workers → evidence → findings. Every step lands in an event log you can pause, resume, fork and replay.',
      size: 'xl',
      body: `<form id="run-form" class="run-form" novalidate>
        <div class="field">
          <label class="field-label">Run engine</label>
          <div class="segmented" role="radiogroup" aria-label="Run engine">
            <label class="seg-opt"><input type="radio" name="run-mode" value="vector"${defaultMode === 'vector' ? ' checked' : ''}><span>${icon('list')} Vector pipeline</span></label>
            <label class="seg-opt"><input type="radio" name="run-mode" value="autonomous"${defaultMode === 'autonomous' ? ' checked' : ''}><span>${icon('cpu')} Autonomous agents ${llmReady ? '' : '(LLM key needed)'}</span></label>
          </div>
          <p class="hint" style="margin-top:5px"><b>Vector pipeline</b> only runs the built-in Calliope/Radica oracle catalog (pick vectors below) — it cannot audit a new repo/URL/contract. <b>Autonomous agents</b> use subagent-net: a planner spawns sandboxed workers/reverse workers, fetches or reverse-engineers the target, and proves goals with oracle/evidence validation. Use autonomous for any external target.</p>
        </div>
        <div id="run-auto-fields" hidden style="margin-top:11px">
          <div class="form-grid cols-3">
            <div class="field"><label class="field-label" for="run-goal-mode">Goal handling</label><select class="select" id="run-goal-mode"><option value="decompose">Decompose — goals agent proposes goal tree</option><option value="operator">Operator goals only</option><option value="autonomous">Autonomous — planner creates goals</option></select></div>
            <div class="field"><label class="field-label" for="run-network">Default network</label><select class="select" id="run-network"><option value="lab+web">lab+web — testnet relay + free web (GitHub/nix/PyPI/npm)</option><option value="lab">lab — testnet relay only</option><option value="web">web — free allowlisted web only</option><option value="none">none — fully offline</option></select></div>
            <div class="field"><label class="field-label" for="run-allow-nix">Nix in sandbox</label><select class="select" id="run-allow-nix"><option value="false">Off</option><option value="true">On — pinned nixpkgs via host daemon</option></select><p class="hint">Web egress and testnet relay are free; no approval needed.</p></div>
          </div>
          <div class="run-form-section-title" style="margin-top:12px">${icon('sliders')} Run budgets <span class="dim" style="font-weight:400;font-size:10.5px">— 0 = unlimited; defaults come from Settings → Autonomous agent budgets</span></div>
          <p class="hint" style="margin:2px 0 9px">There is no subagent-spawn or tool-call cap: the planner can spawn as many workers and make as many tool calls as its token budget allows. By default worker budget bounding is disabled: each spawned worker/reverse may use up to all tokens available to the run (a finite per-type cap in Settings still applies), and the planner tree is aligned to the run token budget. Enable bounding below to give each worker at most half of the planner's remaining tree budget instead. Work is bounded by the token budget, max wall seconds and max re-prompts.</p>
          <div class="form-grid cols-3">
            <div class="field"><label class="field-label" for="run-token-budget">Token budget</label><div class="field-input-row"><input class="input" id="run-token-budget" type="number" min="0" max="20000000" step="1000" value="${esc(String(bTokens))}"><button class="btn btn-xs btn-secondary input-max-btn" type="button" data-run-max="20000000" data-run-max-target="#run-token-budget" aria-label="Set Token budget to maximum 20,000,000" title="Maximum allowed at creation: 20,000,000 tokens (20M)">Max</button></div><p class="hint">Prompt + completion tokens across all agents (0 = unlimited).</p></div>
            <div class="field"><label class="field-label" for="run-max-wall">Max wall seconds</label><div class="field-input-row"><input class="input" id="run-max-wall" type="number" min="0" max="28800" step="30" value="${esc(String(bWall))}"><button class="btn btn-xs btn-secondary input-max-btn" type="button" data-run-max="28800" data-run-max-target="#run-max-wall" aria-label="Set Max wall seconds to maximum 28,800 (8h)" title="Maximum allowed at creation: 28,800 seconds (8h)">Max</button></div><p class="hint">Wall-clock cap, pause time included (0 = unlimited).</p></div>
            <div class="field"><label class="field-label" for="run-max-rounds">Max re-prompts</label><div class="field-input-row"><input class="input" id="run-max-rounds" type="number" min="0" max="50" step="1" value="${esc(String(bRounds))}"><button class="btn btn-xs btn-secondary input-max-btn" type="button" data-run-max="50" data-run-max-target="#run-max-rounds" aria-label="Set Max re-prompts to maximum 50" title="Maximum allowed at creation: 50 re-prompts">Max</button></div><p class="hint">Planner continue rounds when goals remain open (0 = unlimited).</p></div>
          </div>
          <div class="field" style="margin-top:9px">
            <label class="checkbox" for="run-worker-budget-unbounded"><input type="checkbox" id="run-worker-budget-unbounded" checked> Disable worker budget bounding</label>
            <p class="hint" style="margin:5px 0 0">Default on: each spawned worker/reverse may use up to all tokens available to the run (its per-type cap from Settings still applies; the run token budget is the hard cap). Uncheck to bound every worker to at most half of the planner's remaining tree budget, reserved from the planner (the old share rule).</p>
          </div>
        </div>
        <div class="field">
          <label class="field-label" for="run-goal">Goal <span class="req">*</span></label>
          <textarea class="textarea" id="run-goal" rows="2" placeholder="e.g. Prove the Calliope board equal-bump ordering flaw and capture evidence across replicas" required>${esc(defaultGoal)}</textarea>
          <p class="hint">Deterministic planning matches the goal text and selected vectors to catalog entries; LLM planning can propose custom intents. Selected vectors are always planned.</p>
        </div>
        <div class="field" style="margin-top:13px">
          <label class="field-label">Contract asset scope <span class="field-optional">optional</span></label>
          ${scopeAssets.length ? `<div class="asset-scope-list" id="run-asset-scope">${scopeAssets.map((a) => `<label class="asset-scope-opt" title="${esc(a.name || a.id)}"><input type="checkbox" name="run-asset" value="${esc(a.id)}"${preScope.has(a.id) ? ' checked' : ''}><span class="as-pill">${assetKindPill(a.kind)}</span><span class="as-name">${esc(a.name || a.id)}</span></label>`).join('')}</div>` : '<p class="hint">No contract assets registered yet — run unscoped, or register assets from the Assets page.</p>'}
          <p class="hint">Optional. Scopes the run to these contract assets (<span class="mono">run_context.assets</span>, planner context, finding/retest links). Leave empty for the whole catalog.</p>
        </div>
        <div class="form-grid" style="margin-top:13px">
          <div class="field"><label class="field-label" for="run-testnet">Target testnet cluster</label><select class="select" id="run-testnet">
            <option value="">Auto — first running testnet cluster</option>
            ${testnets.map((t) => `<option value="${esc(t.id)}"${defaultTn === t.id ? ' selected' : ''}>${esc(t.name || t.id)} — ${esc(t.status)}${t.status === 'running' ? ` · ${safeArray(t.nodes).length} node(s)` : ' (not running)'}</option>`).join('')}
          </select><p class="hint" id="run-testnet-hint">${running.length ? 'Vectors on live nodes need a running testnet cluster; auto picks the first one.' : 'No running testnet cluster detected. Workers may fail when they need live nodes — start one from the Test network page.'}</p></div>
          <div class="field"><label class="field-label" for="run-instance">Target instance <span class="field-optional">optional</span></label><select class="select" id="run-instance"></select><p class="hint">Optional. Leave on auto to let vectors create their own preset instances.</p></div>
        </div>
        <div class="run-form-divider"></div>
        <div class="run-form-section-title">${icon('crosshair')} Vector selection <span class="result-count" id="run-vec-count" style="margin-left:6px"></span></div>
        <div class="vector-pick-toolbar">
          <button class="btn btn-xs btn-secondary" type="button" data-run-pick-all>${icon('check')} Select all compatible</button>
          <button class="btn btn-xs btn-ghost" type="button" data-run-pick-clear>${icon('x')} Clear</button>
          <div class="filter-search" style="max-width:210px;flex:0 1 210px"><span class="ic" style="position:absolute;left:9px;top:50%;transform:translateY(-50%);width:13px;height:13px;color:var(--muted)">${icon('search')}</span><input class="input" id="run-vec-filter" type="search" placeholder="Filter vectors…" aria-label="Filter vector list" autocomplete="off" style="height:30px;font-size:11.5px"></div>
        </div>
        <div class="vector-pick-list" id="run-vec-list">${vectors.length ? vectors.map((v) => vectorPickHTML(v, initialIds.has(v.id) && v.implemented)).join('') : '<div class="hint" style="padding:10px">No vectors available — the run will rely on goal-driven planning.</div>'}</div>
        <div class="run-form-divider"></div>
        <div class="run-form-section-title">${icon('cpu')} Planner, workers &amp; autonomy</div>
        <div class="field" style="margin-bottom:11px">
          <div class="segmented" role="radiogroup" aria-label="Planner mode">
            <label class="seg-opt"><input type="radio" name="run-planner" value="auto" checked><span>${icon('spark')} Auto</span></label>
            <label class="seg-opt"><input type="radio" name="run-planner" value="deterministic"><span>${icon('list')} Deterministic</span></label>
            <label class="seg-opt"><input type="radio" name="run-planner" value="llm"><span>${icon('cpu')} LLM</span></label>
          </div>
          <p class="hint" style="margin-top:5px">${llmReady ? 'LLM is configured — auto uses it when a goal needs custom intents, and always falls back to deterministic planning.' : 'No LLM API key configured — auto and deterministic use the built-in planner. Add a key in Settings for LLM planning.'}</p>
        </div>
        <div class="form-grid cols-3">
          <div class="field" id="run-workers-field"><label class="field-label" for="run-workers">Worker agents</label><div class="field-input-row"><input class="input" id="run-workers" type="number" min="1" max="16" step="1" value="${esc(String(defaultWorkers))}"><button class="btn btn-xs btn-secondary input-max-btn" type="button" data-run-max="16" data-run-max-target="#run-workers" aria-label="Set Worker agents to maximum 16" title="Maximum allowed at creation: 16 worker agents">Max</button></div><p class="hint">Vector pipeline only: 1–16 parallel worker agents. Autonomous runs have no subagent-spawn cap (no worker field is sent).</p></div>
          <div class="field"><label class="field-label" for="run-max-steps">Max steps</label><div class="field-input-row"><input class="input" id="run-max-steps" type="number" min="1" max="512" step="1" value="64"><button class="btn btn-xs btn-secondary input-max-btn" type="button" data-run-max="512" data-run-max-target="#run-max-steps" aria-label="Set Max steps to maximum 512" title="Maximum allowed at creation: 512 steps">Max</button></div><p class="hint">Budget cap before the run stops.</p></div>
          <div class="field"><label class="field-label" for="run-autonomy">Autonomy</label><select class="select" id="run-autonomy"><option value="full">Full — act autonomously</option><option value="destructive_only">Destructive only — gate state writes</option><option value="ask">Ask first — confirm before acting</option></select><p class="hint">Policy hint passed to the run.</p></div>
        </div>
        <div id="run-error" hidden style="margin-top:11px"></div>
      </form>`,
      footer: `<span class="foot-note">${icon('info')} The run starts asynchronously and streams events over SSE.</span><button class="btn btn-secondary" type="button" data-run-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="run-form" id="run-submit">${icon('play')} Launch run</button>`,
      onMount: (m) => {
        const formEl = m.el.querySelector('#run-form');
        const errBox = m.el.querySelector('#run-error');
        const goalEl = m.el.querySelector('#run-goal');
        const tnSel = m.el.querySelector('#run-testnet');
        const instSel = m.el.querySelector('#run-instance');
        const listEl = m.el.querySelector('#run-vec-list');
        const countEl = m.el.querySelector('#run-vec-count');
        const filterEl = m.el.querySelector('#run-vec-filter');
        const cancelBtn = m.el.querySelector('[data-run-cancel]');
        const autoFields = m.el.querySelector('#run-auto-fields');
        const workersField = m.el.querySelector('#run-workers-field');
        const syncMode = () => {
          const mode = (m.el.querySelector('input[name="run-mode"]:checked') || {}).value || 'vector';
          if (autoFields) autoFields.hidden = mode !== 'autonomous';
          if (workersField) workersField.hidden = mode === 'autonomous';
        };
        m.el.querySelectorAll('input[name="run-mode"]').forEach((r) => r.addEventListener('change', syncMode));
        syncMode();

        const refreshInstances = () => {
          const tnId = tnSel.value;
          const cur = instSel.value;
          const list = instances.filter((i) => !tnId || i.testnet_id === tnId);
          instSel.innerHTML = `<option value="">Auto — planner picks / vectors create instances</option>` + list.map((i) => `<option value="${esc(i.id)}">${esc(i.name || i.id)} · ${esc(i.kind || 'contract')}${i.testnet_id ? ` · ${esc(shortId(i.testnet_id, 10))}` : ''}</option>`).join('');
          if (list.some((i) => i.id === cur)) instSel.value = cur;
          else if (opts.instanceId && list.some((i) => i.id === opts.instanceId)) instSel.value = opts.instanceId;
        };
        refreshInstances();
        tnSel.addEventListener('change', refreshInstances);

        const updateCount = () => {
          const checks = Array.from(listEl.querySelectorAll('input[name="run-vector"]:not([disabled])'));
          const on = checks.filter((c) => c.checked).length;
          countEl.textContent = `${on} / ${checks.length} implemented selected`;
        };
        listEl.addEventListener('change', updateCount);
        updateCount();
        m.el.querySelector('[data-run-pick-all]')?.addEventListener('click', () => {
          listEl.querySelectorAll('.vector-pick').forEach((lbl) => { if (lbl.style.display !== 'none') { const inp = lbl.querySelector('input[name="run-vector"]'); if (inp && !inp.disabled) inp.checked = true; } });
          updateCount();
        });
        m.el.querySelector('[data-run-pick-clear]')?.addEventListener('click', () => {
          listEl.querySelectorAll('input[name="run-vector"]').forEach((i) => { i.checked = false; });
          updateCount();
        });
        filterEl.addEventListener('input', () => {
          const n = filterEl.value.trim().toLowerCase();
          listEl.querySelectorAll('.vector-pick').forEach((lbl) => { lbl.style.display = !n || (lbl.getAttribute('data-pick-search') || '').includes(n) ? '' : 'none'; });
        });
        cancelBtn.addEventListener('click', () => m.close());

        // "Max" shortcuts: set a creation-time cap to the largest value the form validation
        // (and server clamps) accept. `data-run-max` is the single source for the value, so
        // the button can never push an input past what submit accepts; clicking also clears
        // any stale launch error and returns focus to the field.
        m.el.querySelectorAll('[data-run-max-target]').forEach((btn) => {
          btn.addEventListener('click', () => {
            const target = btn.getAttribute('data-run-max-target') || '';
            const input = target ? m.el.querySelector(target) : null;
            if (!input) return;
            input.value = btn.getAttribute('data-run-max') || '';
            errBox.hidden = true;
            errBox.innerHTML = '';
            input.dispatchEvent(new Event('input', { bubbles: true }));
            input.dispatchEvent(new Event('change', { bubbles: true }));
            input.focus();
          });
        });

        const showErr = (msg) => { errBox.hidden = false; errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Could not launch run</span>${esc(msg)}</div></div>`; };
        formEl.addEventListener('submit', async (e) => {
          e.preventDefault();
          errBox.hidden = true;
          const goal = goalEl.value.trim();
          if (!goal) { showErr('A goal is required — describe what the run should prove or target.'); goalEl.focus(); return; }
          const vector_ids = Array.from(listEl.querySelectorAll('input[name="run-vector"]:checked')).map((i) => i.value);
          const planner = (m.el.querySelector('input[name="run-planner"]:checked') || {}).value || 'auto';
          const workers = Number(m.el.querySelector('#run-workers').value);
          const maxSteps = Number(m.el.querySelector('#run-max-steps').value);
          const autonomy = m.el.querySelector('#run-autonomy').value;
          if (!Number.isInteger(maxSteps) || maxSteps < 1 || maxSteps > 512) { showErr('Max steps must be a whole number between 1 and 512.'); return; }
          const mode = (m.el.querySelector('input[name="run-mode"]:checked') || {}).value || 'vector';
          let body;
          if (mode === 'autonomous') {
            if (!llmReady) { showErr('Autonomous runs need an LLM API key — configure one in Settings first.'); return; }
            const bnum = (sel, name, max) => {
              const raw = (m.el.querySelector(sel) || {}).value;
              if (raw === undefined || raw === '') return undefined;
              const v = Number(raw);
              if (!Number.isInteger(v) || v < 0 || v > max) throw new Error(`${name} must be a whole number between 0 and ${max} (0 = unlimited).`);
              return v;
            };
            let budgets;
            try {
              budgets = {
                token_budget: bnum('#run-token-budget', 'Token budget', 20000000),
                max_wall_secs: bnum('#run-max-wall', 'Max wall seconds', 28800),
                max_rounds: bnum('#run-max-rounds', 'Max re-prompts', 50),
              };
            } catch (err) { showErr(err.message); return; }
            body = {
              // No subagent-spawn cap: worker_count/max_agents/max_tool_calls are intentionally omitted.
              goal, mode: 'autonomous',
              goal_mode: (m.el.querySelector('#run-goal-mode') || {}).value || 'decompose',
              network_default: (m.el.querySelector('#run-network') || {}).value || 'lab+web',
              allow_nix: (m.el.querySelector('#run-allow-nix') || {}).value === 'true',
              worker_budget_unbounded: (() => {
                const el = m.el.querySelector('#run-worker-budget-unbounded');
                return el ? !!el.checked : true;
              })(),
            };
            for (const [k, v] of Object.entries(budgets)) if (v !== undefined) body[k] = v;
            if (vector_ids.length) body.vector_ids = vector_ids;
          } else {
            if (!Number.isInteger(workers) || workers < 1 || workers > 16) { showErr('Vector runs need 1–16 worker agents.'); return; }
            const looksExternal = /https?:\/\/|github\.com|gitlab\.com|git@/i.test(goal);
            if (looksExternal && !vector_ids.length) {
              showErr('Vector pipeline only runs the built-in Calliope/Radica oracle catalog, which does not cover this target. Switch Run engine to “Autonomous agents” (recommended — it can fetch/clone and reverse-engineer the target with a reverse worker), or select explicit vectors.');
              return;
            }
            body = { goal, vector_ids, planner, autonomy, worker_count: workers, max_steps: maxSteps };
          }
          const assetIds = Array.from(m.el.querySelectorAll('input[name="run-asset"]:checked')).map((i) => i.value).filter(Boolean);
          if (assetIds.length) body.asset_ids = assetIds;
          if (tnSel.value) body.target_testnet_id = tnSel.value;
          if (instSel.value) body.target_instance_id = instSel.value;
          const submitBtn = m.el.querySelector('#run-submit');
          m.setClosable(false);
          cancelBtn.disabled = true;
          await withBusy(submitBtn, 'Launching…', async () => {
            try {
              const run = await api.post('/api/runs', body);
              toast({ type: 'run', title: 'Run launched', message: truncate(goal, 100), timeout: 4500 });
              m.close();
              refreshShell();
              navigate(`#/runs/${enc(run.id)}`);
            } catch (err) {
              m.setClosable(true);
              cancelBtn.disabled = false;
              showErr(err.message || 'Could not create the run.');
            }
          });
        });
      },
    });
    return modal;
  }).catch((err) => {
    toast({ type: 'error', title: 'Could not prepare run form', message: err.message || 'Unknown error' });
  });
}

function openForkModal(run) {
  Promise.all([
    api.get('/api/testnets').catch(() => []),
    api.get('/api/instances').catch(() => []),
    api.get('/api/vectors').catch(() => []),
  ]).then(([tns, insts, vecs]) => {
    const testnets = safeArray(tns);
    const instances = safeArray(insts);
    const vectors = safeArray(vecs).slice().sort((a, b) => Number(!!b.implemented) - Number(!!a.implemented) || String(a.code || '').localeCompare(String(b.code || '')));
    const pre = new Set(safeArray(run.vector_ids));
    const modal = openModal({
      kicker: 'RUN FORK',
      title: 'Fork this run',
      subtitle: `New run derived from ${shortId(run.id, 18)}. Adjust the goal, vector set or target; the fork gets its own event log while evidence blobs stay content-addressed and shared.`,
      size: 'lg',
      body: `<form id="fork-form" class="stack-sm" novalidate>
        <div class="field"><label class="field-label" for="fork-goal">Goal <span class="req">*</span></label><textarea class="textarea" id="fork-goal" rows="2" required>${esc(run.goal || '')}</textarea></div>
        <div class="form-grid">
          <div class="field"><label class="field-label" for="fork-testnet">Target testnet cluster</label><select class="select" id="fork-testnet"><option value="">Keep auto — first running testnet cluster</option>${testnets.map((t) => `<option value="${esc(t.id)}"${run.target_testnet_id === t.id ? ' selected' : ''}>${esc(t.name || t.id)} — ${esc(t.status)}</option>`).join('')}</select></div>
          <div class="field"><label class="field-label" for="fork-instance">Target instance <span class="field-optional">optional</span></label><select class="select" id="fork-instance"><option value="">Auto</option>${instances.map((i) => `<option value="${esc(i.id)}"${run.target_instance_id === i.id ? ' selected' : ''}>${esc(i.name || i.id)} · ${esc(i.kind || 'contract')}</option>`).join('')}</select></div>
        </div>
        <div>
          <div class="run-form-section-title">${icon('crosshair')} Vectors <span class="result-count" id="fork-vec-count" style="margin-left:6px"></span></div>
          <div class="vector-pick-list" style="max-height:200px">${vectors.map((v) => vectorPickHTML(v, pre.has(v.id) && v.implemented)).join('') || '<div class="hint" style="padding:10px">No vectors available.</div>'}</div>
        </div>
        <div id="fork-error" hidden></div>
      </form>`,
      footer: `<span class="foot-note">${icon('branch')} Original run and its evidence are untouched.</span><button class="btn btn-secondary" type="button" data-fork-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="fork-form" id="fork-submit">${icon('branch')} Create fork</button>`,
      onMount: (m) => {
        const formEl = m.el.querySelector('#fork-form');
        const errBox = m.el.querySelector('#fork-error');
        const listEl = m.el.querySelector('.vector-pick-list');
        const countEl = m.el.querySelector('#fork-vec-count');
        const updateCount = () => { const checks = Array.from(listEl.querySelectorAll('input[name="run-vector"]:not([disabled])')); countEl.textContent = `${checks.filter((c) => c.checked).length} / ${checks.length} implemented selected`; };
        listEl.addEventListener('change', updateCount);
        updateCount();
        m.el.querySelector('[data-fork-cancel]')?.addEventListener('click', () => m.close());
        const showErr = (msg) => { errBox.hidden = false; errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Fork failed</span>${esc(msg)}</div></div>`; };
        formEl.addEventListener('submit', async (e) => {
          e.preventDefault();
          errBox.hidden = true;
          const goal = m.el.querySelector('#fork-goal').value.trim();
          if (!goal) { showErr('A goal is required.'); return; }
          const vector_ids = Array.from(listEl.querySelectorAll('input[name="run-vector"]:checked')).map((i) => i.value);
          const body = { goal, vector_ids };
          const tn = m.el.querySelector('#fork-testnet').value;
          const inst = m.el.querySelector('#fork-instance').value;
          if (tn) body.target_testnet_id = tn;
          if (inst) body.target_instance_id = inst;
          const btn = m.el.querySelector('#fork-submit');
          m.setClosable(false);
          await withBusy(btn, 'Forking…', async () => {
            try {
              const newRun = await api.post(`/api/runs/${enc(run.id)}/fork`, body);
              toast({ type: 'run', title: 'Fork created', message: truncate(goal, 100), timeout: 4500 });
              m.close();
              refreshShell();
              navigate(`#/runs/${enc(newRun.id)}`);
            } catch (err) {
              m.setClosable(true);
              showErr(err.message || 'Could not fork the run.');
            }
          });
        });
      },
    });
    return modal;
  }).catch((err) => toast({ type: 'error', title: 'Could not prepare fork form', message: err.message || 'Unknown error' }));
}

// ---------------------------------------------------------------------------
// "Add tokens to this run" modal (presets 5M / 10M / 15M + custom amount)
// ---------------------------------------------------------------------------

function runStoppedOnTokenBudget(run) {
  if (!run || run.status !== 'failed') return false;
  return /token budget/i.test(`${run.error || ''}\n${run.summary || ''}`);
}

// What a frozen run's budgets say is still overrun. The grant modals use this to warn when
// raising only one limit cannot unfreeze the run (token + wall must both be green). Prefer the
// actual budgets over the stored reason: a grant applied while the run is paused updates the
// budgets before the supervisor re-evaluates the (still stored) freeze_reason. A leading-agent
// token failure can only be inferred from the reason (the agent budget is not on the Run row).
// The wall boundary is strictly `elapsed > max_wall_secs`, matching the supervisor.
function runFreezeLimits(run) {
  const frozen = runIsFrozen(run);
  const reason = runFreezeReason(run);
  const low = reason.toLowerCase();
  const used = Number(run && run.tokens_used) || 0;
  const budget = Number(run && run.token_budget) || 0;
  const maxWall = Math.max(0, Math.floor(Number(run && run.max_wall_secs) || 0));
  const wallElapsed = wallUsedSecs(run);
  const runTokenOver = budget > 0 && used > budget;
  const rootTokenFailure = /failed on token budget|leading .*token budget/i.test(reason);
  const tokenOver = frozen && (runTokenOver || rootTokenFailure || (budget === 0 && low.includes('token')));
  const wallOver = frozen && maxWall > 0 && wallElapsed > maxWall;
  return {
    frozen, reason, used, budget, maxWall, wallElapsed,
    tokenOver,
    wallOver,
  };
}

function openAddTokensModal(run, onDone) {
  const used = Number(run.tokens_used) || 0;
  const budget = Number(run.token_budget) || 0;
  const tokenFailure = runStoppedOnTokenBudget(run);
  const freeze = runFreezeLimits(run);
  const frozen = freeze.frozen;
  const freezeReason = freeze.reason;
  const wallAlsoOver = freeze.wallOver;
  const paused = run.status === 'paused';
  const frozenPaused = frozen && paused;
  const isAutonomous = run.kind === 'autonomous';
  const M = 1000000;
  const MAX_TOKENS = 1000000000; // one grant; matches the server's MAX_TOKEN_GRANT
  const presets = [5, 10, 15];
  let selected = 5;
  const modal = openModal({
    kicker: 'ADD TOKENS',
    title: 'Add tokens to this run',
    subtitle: tokenFailure
      ? `Run ${shortId(run.id, 18)} stopped on its token budget. Adding tokens resumes it with a fresh planner — existing goals, facts, intents, findings and assets are kept.`
      : frozen
        ? (frozenPaused
          ? `Run ${shortId(run.id, 18)} is frozen${freezeReason ? ` (${freezeReason})` : ''} and paused by the operator. Adding tokens raises the run/agent-tree budget and tops up token-limited agents, but does not resume agents while the run is paused; press Resume to unfreeze and resume the same planner and subagents automatically once every overrun is clear${wallAlsoOver ? ' — the wall clock is also exhausted, so Extend wall clock is needed too' : ''}. No fresh planner is needed.`
          : `Run ${shortId(run.id, 18)} is frozen${freezeReason ? ` (${freezeReason})` : ''}. Adding tokens raises the run/agent-tree budget; the same planner and subagents unfreeze and resume automatically once every overrun is clear${wallAlsoOver ? ' — the wall clock is also exhausted, so Extend wall clock is needed too' : ''}. No fresh planner or manual Resume is needed.`)
      : `Top up the token budget of run ${shortId(run.id, 18)}. ${isAutonomous ? (paused ? 'The grant applies immediately to the planner and to the run-level budget; agents in the run that failed only on their token budget are topped up, but their resume is deferred until you press Resume.' : 'The grant applies immediately to the running planner and to the run-level budget; agents in the run that failed only on their token budget are topped up and resumed.') : 'Vector runs have no agent tree, so only the run-level budget changes.'}`,
    size: 'md',
    body: `<form id="tokens-form" class="stack-sm" novalidate>
      <div class="token-grant-summary">
        <div><span class="token-grant-k">Used</span><b>${fmtNum(used)}</b><span class="dim">tokens</span></div>
        <div><span class="token-grant-k">Current budget</span><b>${budget ? fmtNum(budget) : 'unlimited'}</b>${budget ? `<span class="dim">(${fmtNum(Math.max(0, budget - used))} left)</span>` : '<span class="dim">— no run-level cap</span>'}</div>
        <div><span class="token-grant-k">Grant</span><b id="token-grant-preview">+${fmtNum(selected * M)}</b><span class="dim">tokens</span></div>
        <div><span class="token-grant-k">New budget</span><b id="token-grant-new">${budget ? fmtNum(Math.max(budget, used) + selected * M) : 'unlimited'}</b>${budget ? '' : '<span class="dim">(run-level stays unlimited; the agent-tree budget grows)</span>'}</div>
      </div>
      <div class="field">
        <label class="field-label">Presets</label>
        <div class="token-presets" role="group" aria-label="Preset token amounts">
          ${presets.map((m) => `<button class="btn btn-secondary token-preset${m === selected ? ' is-active' : ''}" type="button" data-token-preset="${m}" aria-pressed="${m === selected}">+${m}M</button>`).join('')}
        </div>
      </div>
      <div class="field">
        <label class="field-label" for="token-amount">Enter amount <span class="field-optional">millions of tokens</span></label>
        <div class="token-amount-wrap"><input class="input" id="token-amount" type="number" min="0.01" step="0.5" value="${selected}" inputmode="decimal" autocomplete="off" aria-describedby="token-amount-hint"><span class="token-amount-suffix" aria-hidden="true">M</span></div>
        <p class="hint" id="token-amount-hint">Pick a preset or type an amount in millions (e.g. 7.5 = 7,500,000 tokens; minimum 0.01M = 10,000). ${isAutonomous ? `Autonomous runs: the grant extends the agent-tree token budget (the planner and the workers it spawns); agents that failed only on their token budget are topped up${paused ? ' (resume is deferred while the run is paused)' : ' and resumed in place'}.${frozen ? (frozenPaused ? ' The run is also paused by the operator — this grant tops up budgets and token-limited agents, but Resume is required to unfreeze and resume the same planner/subagents automatically once every overrun (token and, if exhausted, wall clock) is cleared.' : ' A frozen run unfreezes and resumes the same planner/subagents automatically once every overrun (token and, if exhausted, wall clock) is cleared.') : (paused ? ' Press Resume to continue the topped-up agents.' : '')}` : 'Vector runs have no agent tree, so only the run-level budget changes.'}</p>
      </div>
      ${frozen && wallAlsoOver ? `<div class="alert alert-warn">${icon('alert')}<div class="alert-body"><span class="alert-title">Wall-clock budget is also exhausted</span>Adding tokens alone will not unfreeze this run — extend the wall clock too (Extend wall). ${frozenPaused ? 'The run stays paused and frozen until every overrun is cleared, then press Resume to unfreeze and resume the same agents.' : 'The run stays frozen until every overrun is cleared.'}</div></div>` : ''}
      <div id="tokens-error" hidden></div>
    </form>`,
    footer: `<span class="foot-note">${icon('info')} ${tokenFailure ? 'The run will be resumed automatically.' : frozen ? (frozenPaused ? (wallAlsoOver ? 'The run stays paused; extend the wall clock too, then press Resume to unfreeze and resume the same agents.' : 'The run stays paused; press Resume to unfreeze and resume the same agents automatically.') : (wallAlsoOver ? 'The run stays frozen until the wall clock is extended too.' : 'The frozen run unfreezes and resumes the same agents automatically.')) : (paused ? 'The run is paused; press Resume to continue the topped-up agents.' : 'The run keeps running; no restart needed.')}</span><button class="btn btn-secondary" type="button" data-tokens-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="tokens-form" id="tokens-submit">${icon('plus')} Add tokens</button>`,
    initialFocus: '#token-amount',
    onMount: (m) => {
      const input = m.el.querySelector('#token-amount');
      const errBox = m.el.querySelector('#tokens-error');
      const preview = m.el.querySelector('#token-grant-preview');
      const newBudget = m.el.querySelector('#token-grant-new');
      const submit = m.el.querySelector('#tokens-submit');
      const presetBtns = Array.from(m.el.querySelectorAll('[data-token-preset]'));
      const parseAmount = () => {
        const raw = String(input.value || '').trim();
        if (!raw) return { error: 'Enter an amount of tokens (in millions).' };
        if (!/^\d+(\.\d+)?$/.test(raw)) return { error: 'Amount must be a positive number of millions (e.g. 5 or 7.5).' };
        const millions = Number(raw);
        if (!isFinite(millions) || millions <= 0) return { error: 'Amount must be greater than 0.' };
        const tokens = Math.round(millions * M);
        if (tokens <= 0) return { error: 'Amount is too small (minimum 0.01M = 10,000 tokens).' };
        if (tokens > MAX_TOKENS) return { error: 'A single grant is limited to 1000M (1,000,000,000) tokens.' };
        return { tokens, millions };
      };
      const sync = () => {
        errBox.hidden = true;
        const p = parseAmount();
        presetBtns.forEach((b) => {
          const active = !p.error && Number(b.getAttribute('data-token-preset')) === p.millions;
          b.classList.toggle('is-active', active);
          b.setAttribute('aria-pressed', active ? 'true' : 'false');
        });
        if (p.error) {
          preview.textContent = '—';
          newBudget.textContent = '—';
          return;
        }
        preview.textContent = '+' + fmtNum(p.tokens);
        // Same arithmetic as the server: a failed run may have overshot its old cap, so the
        // grant adds headroom from what it already used rather than from the old cap.
        newBudget.textContent = budget ? fmtNum(Math.max(budget, used) + p.tokens) : 'unlimited';
      };
      presetBtns.forEach((b) => b.addEventListener('click', () => {
        input.value = b.getAttribute('data-token-preset') || '5';
        sync();
      }));
      input.addEventListener('input', sync);
      m.el.querySelector('[data-tokens-cancel]')?.addEventListener('click', () => m.close());
      const showErr = (msg) => {
        errBox.hidden = false;
        errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Could not add tokens</span>${esc(msg)}</div></div>`;
      };
      sync();
      m.el.querySelector('#tokens-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        errBox.hidden = true;
        const p = parseAmount();
        if (p.error) { showErr(p.error); input.focus(); return; }
        m.setClosable(false);
        await withBusy(submit, 'Adding tokens…', async () => {
          try {
            const res = await api.post(`/api/runs/${enc(run.id)}/tokens`, { tokens: p.tokens });
            const warnings = safeArray(res && res.warnings);
            const msg = String((res && res.message) || '');
            const resumed = !!(res && res.resumed);
            const frozenBefore = !!(res && res.frozen_before);
            const pausedNow = !!(res && res.paused);
            // Explicit server fields only: `warnings` can be non-empty for unrelated reasons (e.g.
            // a paused grant's deferred agents) and must not claim the run stays frozen.
            const staysFrozen = !!(res && res.stays_frozen === true);
            let title = 'Tokens added';
            let type = 'success';
            if (resumed) title = 'Tokens added — run resumed';
            else if (staysFrozen) { title = 'Tokens added — run stays frozen'; type = 'warning'; }
            else if (frozenBefore && pausedNow) { title = 'Tokens added — Resume the run to unfreeze'; type = 'warning'; }
            else if (frozenBefore) title = 'Tokens added — frozen run will resume';
            else if (warnings.length) { title = 'Tokens added — warning'; type = 'warning'; }
            toast({
              type,
              title,
              message: msg,
              timeout: type === 'warning' ? 9000 : 6500,
            });
            m.close();
            if (typeof onDone === 'function') onDone(res);
            refreshShell();
          } catch (err) {
            m.setClosable(true);
            showErr(err.message || 'Could not add tokens to this run.');
          }
        });
      });
    },
  });
  return modal;
}

// ---------------------------------------------------------------------------
// "Extend wall clock" modal (presets +1h / +2h / +4h + custom hours)
// ---------------------------------------------------------------------------

function runStoppedOnWallClock(run) {
  if (!run || run.status !== 'failed') return false;
  return /wall[-\s]?clock/i.test(`${run.error || ''}\n${run.summary || ''}`);
}

function openExtendWallModal(run, onDone) {
  const maxWall = Math.max(0, Math.floor(Number(run.max_wall_secs) || 0));
  const elapsed = wallElapsedSecs(run);
  const wallFailure = runStoppedOnWallClock(run);
  const freeze = runFreezeLimits(run);
  const frozen = freeze.frozen;
  const freezeReason = freeze.reason;
  const tokenAlsoOver = freeze.tokenOver;
  const paused = run.status === 'paused';
  const frozenPaused = frozen && paused;
  const presets = [1, 2, 4];
  let selected = 1; // hours
  // Same arithmetic as the server: a run that already overran its old cap gets the
  // extension as headroom from now (max(old cap, elapsed) + added), not from the old cap.
  const previewMax = (hours) => {
    const base = maxWall ? Math.max(maxWall, elapsed) : elapsed;
    return base + Math.round(hours * 3600);
  };
  const modal = openModal({
    kicker: 'EXTEND WALL CLOCK',
    title: 'Extend wall clock',
    subtitle: wallFailure
      ? `Run ${shortId(run.id, 18)} stopped on its wall-clock budget. Extending resumes it with a fresh planner — existing goals, facts, intents, findings and assets are kept.`
      : frozen
        ? (frozenPaused
          ? `Run ${shortId(run.id, 18)} is frozen${freezeReason ? ` (${freezeReason})` : ''} and paused by the operator. Extending the wall clock raises the budget, but does not resume agents while the run is paused; press Resume to unfreeze and resume the same planner and subagents automatically once every overrun is clear${tokenAlsoOver ? ' — the token budget is also exhausted, so Add tokens is needed too' : ''}. No fresh planner is needed.`
          : `Run ${shortId(run.id, 18)} is frozen${freezeReason ? ` (${freezeReason})` : ''}. Extending the wall clock raises the budget; the same planner and subagents unfreeze and resume automatically once every overrun is clear${tokenAlsoOver ? ' — the token budget is also exhausted, so Add tokens is needed too' : ''}. No fresh planner or manual Resume is needed.`)
      : `Extend the wall-clock budget of run ${shortId(run.id, 18)}. ${paused ? 'The run is paused; the larger budget applies when you press Resume.' : 'The run keeps running; no restart needed.'}`,
    size: 'md',
    body: `<form id="wall-form" class="stack-sm" novalidate>
      <div class="token-grant-summary wall-grant-summary">
        <div><span class="token-grant-k">Elapsed</span><b id="wall-elapsed">${esc(fmtWallSecs(elapsed))}</b><span class="dim">(${fmtNum(elapsed)}s wall clock since start)</span></div>
        <div><span class="token-grant-k">Current max wall</span><b id="wall-current-max">${maxWall ? esc(fmtWallSecs(maxWall)) : 'unlimited'}</b>${maxWall ? `<span class="dim">(${fmtNum(maxWall)}s)</span>` : '<span class="dim">— no cap</span>'}</div>
        <div><span class="token-grant-k">Extension</span><b id="wall-extension-preview">+${esc(fmtWallSecs(selected * 3600))}</b><span class="dim">wall clock</span></div>
        <div><span class="token-grant-k">New max wall</span><b id="wall-new-max">${esc(fmtWallSecs(previewMax(selected)))}</b><span class="dim" id="wall-new-max-note"></span></div>
      </div>
      <p class="hint wall-arith-hint" id="wall-arith-hint"></p>
      <div class="field">
        <label class="field-label">Presets</label>
        <div class="token-presets" role="group" aria-label="Preset wall-clock extensions">
          ${presets.map((h) => `<button class="btn btn-secondary token-preset${h === selected ? ' is-active' : ''}" type="button" data-wall-preset="${h}" aria-pressed="${h === selected}">+${h}h</button>`).join('')}
        </div>
      </div>
      <div class="field">
        <label class="field-label" for="wall-hours">Enter extension <span class="field-optional">hours</span></label>
        <div class="token-amount-wrap"><input class="input" id="wall-hours" type="number" min="0.01" max="168" step="0.25" value="${selected}" inputmode="decimal" autocomplete="off" aria-describedby="wall-hours-hint wall-arith-hint"><span class="token-amount-suffix" aria-hidden="true">h</span></div>
        <p class="hint" id="wall-hours-hint">Pick a preset or type an extension in hours (e.g. 1.5 = 1h 30m; up to 168 hours = 7 days, rounded to whole seconds). ${wallFailure ? 'The run resumes automatically with a fresh planner; existing goals, facts, intents, findings and assets are kept.' : frozen ? `${frozenPaused ? 'The run is also paused by the operator — after this grant, press Resume to unfreeze and resume the same planner/subagents automatically once every overrun (wall clock and, if exhausted, token budget) is cleared' : 'The frozen run unfreezes and resumes the same planner/subagents automatically once every overrun (wall clock and, if exhausted, token budget) is cleared'}; existing goals, facts, intents, findings and assets are kept.${tokenAlsoOver ? ' The token budget is also exhausted — add tokens too.' : ''}` : (paused ? 'The run is paused; press Resume to continue with the larger wall budget.' : 'The run keeps running; no restart needed.')}</p>
      </div>
      ${frozen && tokenAlsoOver ? `<div class="alert alert-warn">${icon('alert')}<div class="alert-body"><span class="alert-title">Token budget is also exhausted</span>Extending the wall alone will not unfreeze this run — add tokens too (Add tokens). ${frozenPaused ? 'The run stays paused and frozen until every overrun is cleared, then press Resume to unfreeze and resume the same agents.' : 'The run stays frozen until every overrun is cleared.'}</div></div>` : ''}
      <div id="wall-error" hidden></div>
    </form>`,
    footer: `<span class="foot-note">${icon('info')} ${wallFailure ? 'The run will be resumed automatically.' : frozen ? (frozenPaused ? (tokenAlsoOver ? 'The run stays paused; add tokens too, then press Resume to unfreeze and resume the same agents.' : 'The run stays paused; press Resume to unfreeze and resume the same agents automatically.') : (tokenAlsoOver ? 'The run stays frozen until tokens are added too.' : 'The frozen run unfreezes and resumes the same agents automatically.')) : (paused ? 'The run is paused; press Resume to continue.' : 'The run keeps running; no restart needed.')}</span><button class="btn btn-secondary" type="button" data-wall-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="wall-form" id="wall-submit">${icon('clock')} Extend wall clock</button>`,
    initialFocus: '#wall-hours',
    onMount: (m) => {
      const input = m.el.querySelector('#wall-hours');
      const errBox = m.el.querySelector('#wall-error');
      const preview = m.el.querySelector('#wall-extension-preview');
      const newMax = m.el.querySelector('#wall-new-max');
      const newMaxNote = m.el.querySelector('#wall-new-max-note');
      const hint = m.el.querySelector('#wall-arith-hint');
      const submit = m.el.querySelector('#wall-submit');
      const presetBtns = Array.from(m.el.querySelectorAll('[data-wall-preset]'));
      const MAX_HOURS = 168; // one extension; 7 days
      const parseHours = () => {
        const raw = String(input.value || '').trim();
        if (!raw) return { error: 'Enter an extension in hours (e.g. 1 or 1.5).' };
        if (!/^\d+(\.\d+)?$/.test(raw)) return { error: 'Extension must be a positive number of hours (e.g. 1 or 1.5).' };
        const hours = Number(raw);
        if (!isFinite(hours) || hours <= 0) return { error: 'Extension must be greater than 0.' };
        if (hours > MAX_HOURS) return { error: 'A single extension is limited to 168 hours (7 days).' };
        const seconds = Math.round(hours * 3600);
        if (seconds < 1) return { error: 'Extension is too small (minimum 1 second).' };
        return { hours, seconds };
      };
      const sync = () => {
        errBox.hidden = true;
        const p = parseHours();
        presetBtns.forEach((b) => {
          const active = !p.error && Number(b.getAttribute('data-wall-preset')) === p.hours;
          b.classList.toggle('is-active', active);
          b.setAttribute('aria-pressed', active ? 'true' : 'false');
        });
        if (p.error) {
          preview.textContent = '—';
          newMax.textContent = '—';
          newMaxNote.textContent = '';
          hint.hidden = true;
          hint.textContent = '';
          return;
        }
        const base = maxWall ? Math.max(maxWall, elapsed) : elapsed;
        preview.textContent = '+' + fmtWallSecs(p.seconds);
        newMax.textContent = fmtWallSecs(base + p.seconds);
        if (maxWall && elapsed > maxWall) newMaxNote.textContent = `(${fmtWallSecs(elapsed)} elapsed + ${fmtWallSecs(p.seconds)})`;
        else if (maxWall) newMaxNote.textContent = `(${fmtWallSecs(maxWall)} max + ${fmtWallSecs(p.seconds)})`;
        else newMaxNote.textContent = '';
        hint.hidden = false;
        if (maxWall && elapsed > maxWall) {
          hint.textContent = `This run already overran its old ${fmtWallSecs(maxWall)} cap (${fmtWallSecs(elapsed)} elapsed): the extension adds headroom from now, so the new max is ${fmtWallSecs(elapsed)} + ${fmtWallSecs(p.seconds)} = ${fmtWallSecs(elapsed + p.seconds)}.`;
        } else if (maxWall) {
          hint.textContent = `New max = current max (${fmtWallSecs(maxWall)}) + extension (${fmtWallSecs(p.seconds)}) = ${fmtWallSecs(maxWall + p.seconds)}.`;
        } else {
          hint.hidden = true;
          hint.textContent = '';
        }
      };
      presetBtns.forEach((b) => b.addEventListener('click', () => {
        input.value = b.getAttribute('data-wall-preset') || '1';
        sync();
      }));
      input.addEventListener('input', sync);
      m.el.querySelector('[data-wall-cancel]')?.addEventListener('click', () => m.close());
      const showErr = (msg) => {
        errBox.hidden = false;
        errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Could not extend wall clock</span>${esc(msg)}</div></div>`;
      };
      sync();
      m.el.querySelector('#wall-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        errBox.hidden = true;
        const p = parseHours();
        if (p.error) { showErr(p.error); input.focus(); return; }
        m.setClosable(false);
        await withBusy(submit, 'Extending…', async () => {
          try {
            const res = await api.post(`/api/runs/${enc(run.id)}/wall`, { seconds: p.seconds });
            const warnings = safeArray(res && res.warnings);
            const msg = String((res && res.message) || '');
            const resumed = !!(res && res.resumed);
            const frozenBefore = !!(res && res.frozen_before);
            const pausedNow = !!(res && res.paused);
            const staysFrozen = !!(res && res.stays_frozen === true);
            let title = 'Wall clock extended';
            let type = 'success';
            if (resumed) title = 'Wall clock extended — run resumed';
            else if (staysFrozen) { title = 'Wall clock extended — run stays frozen'; type = 'warning'; }
            else if (frozenBefore && pausedNow) { title = 'Wall clock extended — Resume the run to unfreeze'; type = 'warning'; }
            else if (frozenBefore) title = 'Wall clock extended — frozen run will resume';
            else if (warnings.length) { title = 'Wall clock extended — warning'; type = 'warning'; }
            toast({
              type,
              title,
              message: msg,
              timeout: type === 'warning' ? 9000 : 6500,
            });
            m.close();
            if (typeof onDone === 'function') onDone(res);
            refreshShell();
          } catch (err) {
            m.setClosable(true);
            showErr(err.message || 'Could not extend the wall clock for this run.');
            input.focus();
          }
        });
      });
    },
  });
  return modal;
}

// ---------------------------------------------------------------------------
// 6g. Run detail (timeline, live transcript, facts, findings, evidence, graph)
// ---------------------------------------------------------------------------

function isTerminalStatus(status) { return ['completed', 'failed', 'cancelled'].includes(status); }

function agentEventKey(e) {
  if (!e) return '';
  if (e.id != null) return 'e:' + e.id;
  return `s:${e.seq ?? ''}:${e.agent_id ?? ''}:${e.kind ?? ''}:${e.created_at ?? ''}`;
}
function normalizeAgentEvent(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const ev = { ...raw };
  if (ev.id == null && ev.message == null && ev.kind == null) return null;
  if (!ev.kind) ev.kind = 'event';
  if (ev.data == null) ev.data = {};
  if (!ev.created_at) ev.created_at = new Date().toISOString();
  return ev;
}
function agentEventKindMeta(kind) {
  const k = String(kind || 'event');
  const MAP = {
    finding: ['k-finding', 'FINDING'], tool_call: ['k-tool', 'TOOL'], tool_result: ['k-tool', 'RESULT'], plan: ['k-plan', 'PLAN'],
    fact: ['k-fact', 'FACT'], spawned: ['k-run', 'SPAWN'], completed: ['k-done', 'DONE'], failed: ['k-fail', 'FAIL'],
    cancelled: ['k-fail', 'CANCEL'], pause_requested: ['k-pause', 'PAUSE'], resumed: ['k-done', 'RESUME'],
    llm_delta: ['k-plan', 'LLM'], llm_done: ['k-plan', 'LLM'], note: ['k-tool', 'NOTE'], inbox: ['k-plan', 'INBOX'], error: ['k-fail', 'ERROR'],
  };
  const m = MAP[k] || ['k-tool', k.toUpperCase().slice(0, 8)];
  return { tone: m[0], label: m[1] };
}
// ---- conversation / tool-call presentation helpers -------------------------

const TOOL_ICON_NAMES = {
  sandbox_exec: 'terminal', workspace_read: 'file', workspace_write: 'file', workspace_list: 'folder', workspace_delete: 'file',
  vector_run: 'crosshair', vectors_list: 'crosshair', evidence_read: 'archive', evidence_list: 'archive',
  record_fact: 'spark', facts_list: 'spark', propose_finding: 'shield', findings_list: 'shield', finding_get: 'shield',
  skills_read: 'book', skills_list: 'book', run_context: 'info', intent_add: 'list', intent_list: 'list', intent_complete: 'check',
  goal_add: 'flag', goal_list: 'flag', goal_prove: 'flag', goal_abandon: 'flag', goal_update: 'flag',
  testnet_info: 'network', testnet_list: 'network', testnet_create: 'network', testnet_stop: 'network', testnet_resize: 'network',
  testnet_smoke: 'network', testnet_logs: 'network', testnet_get: 'network', testnet_import: 'upload',
  fetch_crate_source: 'database', crate_source_list: 'database',
  retest_start: 'refresh', retest_list: 'refresh', retest_get: 'refresh', retest_cancel: 'refresh', retest_context: 'refresh', retest_record_result: 'refresh',
  spawn_agent: 'cpu', agent_list: 'cpu', agent_status: 'cpu', inbox_send: 'inbox', inbox_list: 'inbox',
  report_submit: 'file', report_get: 'file', asset_list: 'layers', asset_get: 'layers', asset_register: 'layers', asset_update: 'layers',
  asset_version_add: 'layers', asset_link: 'link', asset_unlink: 'link', asset_capture_real: 'globe', asset_import: 'upload', asset_link_finding: 'shield',
  send_message: 'send', steer: 'send', approval_request: 'shield', ask_operator: 'shield',
};
function toolShortName(name) {
  const s = String(name ?? 'tool').trim() || 'tool';
  return s.replace(/^(tools|control|mcp)\./, '').replace(/^mcp__/, '');
}
function toolIconName(name) {
  const n = toolShortName(name).toLowerCase();
  if (TOOL_ICON_NAMES[n]) return TOOL_ICON_NAMES[n];
  if (n.includes('sandbox') || n.includes('exec') || n.includes('bash') || n.includes('shell') || n.includes('command')) return 'terminal';
  if (n.includes('workspace') || n.includes('file')) return 'file';
  if (n.includes('vector') || n.includes('attack')) return 'crosshair';
  if (n.includes('finding')) return 'shield';
  if (n.includes('fact')) return 'spark';
  if (n.includes('skill')) return 'book';
  if (n.includes('testnet')) return 'network';
  if (n.includes('crate')) return 'database';
  if (n.includes('evidence')) return 'archive';
  if (n.includes('agent')) return 'cpu';
  if (n.includes('goal')) return 'flag';
  if (n.includes('intent')) return 'list';
  if (n.includes('retest')) return 'refresh';
  if (n.includes('asset')) return 'layers';
  if (n.includes('report')) return 'file';
  return 'zap';
}
function contentToText(content) {
  if (content == null) return '';
  if (typeof content === 'string') return content;
  if (Array.isArray(content)) {
    return content.map((p) => {
      if (typeof p === 'string') return p;
      if (p && typeof p === 'object') return typeof p.text === 'string' ? p.text : (typeof p.content === 'string' ? p.content : '');
      return '';
    }).filter(Boolean).join('\n');
  }
  if (typeof content === 'object') return safeJson(content);
  return String(content);
}
function reasoningFromMessage(m) {
  if (!m || typeof m !== 'object') return '';
  for (const k of ['reasoning_content', 'reasoning', 'thinking', 'reasoning_text']) {
    const v = m[k];
    if (typeof v === 'string' && v.trim()) return v;
    if (v && typeof v === 'object') { const t = contentToText(v); if (t.trim()) return t; }
  }
  return '';
}
// Heuristic: only hand text to renderMarkdown when it clearly carries Markdown
// structure; plain logs stay in <pre> so whitespace and alignment survive.
function looksLikeMarkdown(text) {
  const s = String(text ?? '');
  if (!s.trim()) return false;
  if (s.includes('```')) return true;
  if (/(^|\n)\s{0,3}(#{1,6}\s|>\s)/.test(s)) return true;
  if (/(^|\n)\s{0,3}[-*+]\s+\S/.test(s)) return true;
  if (/(^|\n)\s{0,3}\d+[.)]\s+\S/.test(s)) return true;
  if (/(^|\n)\s*\|?[^\n|]+\|[^\n]*\n\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)+\|?\s*(\n|$)/.test(s)) return true;
  if (/\*\*[^*\n]+\*\*/.test(s)) return true;
  if (/\[[^\]\n]+\]\(https?:\/\//.test(s)) return true;
  return false;
}
function strHash(value) {
  const str = String(value ?? '');
  let h = 5381;
  for (let i = 0; i < str.length; i++) h = ((h << 5) + h + str.charCodeAt(i)) | 0;
  return `${(h >>> 0).toString(36)}:${str.length}`;
}
// Parse a tool call's `arguments` (JSON string from the hub transcript, or an
// already-decoded object from `ToolCall.args`). `_display` / `_reason` are
// pulled out as presentation metadata; `rest` is the real tool input.
function parseCallArgs(rawArgs) {
  let obj = null;
  if (rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs)) obj = rawArgs;
  else if (typeof rawArgs === 'string' && rawArgs.trim()) {
    try {
      const v = JSON.parse(rawArgs);
      if (v && typeof v === 'object' && !Array.isArray(v)) obj = v;
    } catch { /* not JSON: treat as raw text */ }
  }
  const raw = typeof rawArgs === 'string' ? rawArgs : (rawArgs != null ? safeJson(rawArgs) : '');
  if (obj) {
    const display = typeof obj._display === 'string' ? obj._display.trim() : '';
    const reason = typeof obj._reason === 'string' ? obj._reason.trim() : '';
    const description = typeof obj.description === 'string' ? obj.description.trim() : '';
    const rest = { ...obj };
    delete rest._display;
    delete rest._reason;
    return { object: obj, rest, display, reason, description, raw, parseError: false };
  }
  const pick = (key) => {
    const m = raw.match(new RegExp(`"${key}"\\s*:\\s*"((?:[^"\\\\]|\\\\.)*)"`));
    if (!m) return '';
    try { return JSON.parse(`"${m[1]}"`).trim(); } catch { return m[1].trim(); }
  };
  return { object: null, rest: null, display: pick('_display'), reason: pick('_reason'), description: pick('description'), raw, parseError: !!raw.trim() };
}
// Best-effort error hint for a tool result payload.
function toolResultErrorText(content) {
  const raw = contentToText(content);
  const t = raw.trim();
  if (!t) return '';
  if (/^error\b/i.test(t)) return t.length > 400 ? truncate(t, 400) : t;
  try {
    const v = JSON.parse(t);
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      if (typeof v.error === 'string' && v.error.trim()) return v.error.trim();
      if (v.is_error === true) return typeof v.message === 'string' && v.message ? v.message : 'Tool reported an error';
      if (v.ok === false) return typeof v.message === 'string' && v.message ? v.message : (typeof v.error === 'string' && v.error ? v.error : 'Tool reported failure');
    }
  } catch { /* plain text */ }
  return '';
}
function isNoisySandboxValue(key, val) {
  if (val === undefined || val === null || val === '' || val === 'none') return true;
  if (key === 'network' && String(val).toLowerCase() === 'none') return true;
  if (key === 'egress' && val && typeof val === 'object' && !safeArray(val.events).length && !Number(val.allowed) && !Number(val.denied)) return true;
  if (Array.isArray(val)) return val.length === 0;
  if (typeof val === 'object') return Object.keys(val).length === 0;
  return false;
}

function transcriptItemHTML(ev, nameOf = null) {
  const km = agentEventKindMeta(ev.kind);
  const rawAgentId = ev.agent_id || 'system';
  let displayName = rawAgentId;
  if (typeof nameOf === 'function') {
    try { const resolved = nameOf(rawAgentId); if (resolved) displayName = String(resolved); } catch { /* fall back to the raw id */ }
  }
  const data = ev.data;
  const hasData = data != null && !(typeof data === 'object' && !Array.isArray(data) && Object.keys(data).length === 0);
  const msg = ev.message || '';
  const mdKinds = ['note', 'completed', 'plan', 'llm_done'];
  const useMd = !!msg && mdKinds.includes(ev.kind) && msg.length <= 12000 && looksLikeMarkdown(msg);
  const msgHtml = useMd
    ? `<div class="ev-msg ev-md md">${renderMarkdown(msg)}</div>`
    : `<span class="ev-msg">${esc(msg)}</span>`;
  return `<div class="ev" data-ev-id="${esc(ev.id ?? '')}">
    <span class="ev-time" title="${esc(fmtDateTime(ev.created_at, true))}">${esc(fmtClock(ev.created_at))}</span>
    <span class="ev-kind ${km.tone}" title="${esc(ev.kind || 'event')}">${esc(km.label)}</span>
    <div class="ev-body">
      <span class="ev-top"><span class="ev-agent" data-agent-id="${esc(rawAgentId)}" title="${esc(rawAgentId)}">${esc(displayName)}</span></span>
      ${msgHtml}
      ${hasData ? `<details class="ev-data"><summary>${icon('chevron-right')} data</summary><pre class="ev-pre">${esc(truncate(safeJson(data), 4000))}</pre></details>` : ''}
    </div>
  </div>`;
}

function runDetailSkeleton() {
  return `<div class="run-page">
    <div class="sk sk-line w-30" style="margin-bottom:14px"></div>
    <div class="sk sk-panel" style="height:190px;margin-bottom:14px;border-radius:18px"></div>
    <div class="sk-grid" style="grid-template-columns:repeat(6,minmax(0,1fr))">${Array.from({ length: 6 }, () => '<div class="sk sk-card-sm"></div>').join('')}</div>
    <div class="run-grid"><div class="run-col-main"><div class="sk sk-tall"></div><div class="sk sk-panel" style="height:220px"></div></div><div class="run-col-side"><div class="sk sk-tall" style="height:520px"></div><div class="sk sk-panel" style="height:180px"></div></div></div>
  </div>`;
}

async function pageRunDetail(view, token, runId) {
  if (!runId) { view.innerHTML = `<div class="panel">${errorState(new Error('No run id in the URL'), { title: 'Missing run id', retry: false })}<div style="text-align:center"><a class="btn btn-secondary btn-sm" href="#/runs">${icon('arrow-left')} All runs</a></div></div>`; return; }
  view.innerHTML = runDetailSkeleton();
  const q = (sel) => view.querySelector(sel);
  const local = {
    detail: null, evidence: [], graph: null, testnets: [],
    activeAgent: 'all', seen: new Set(), lastEventId: 0,
    autoScroll: true, loading: false, refreshQueued: false, loadingPoll: false,
    terminal: false, syncTick: 0,
    tab: null, workspace: null, wsFile: null, wsContent: null, wsLoading: false,
    steerBusy: false,
    // transcript: 'conversation' (hub messages) | 'events' (raw event log)
    transcriptMode: null, transcriptModeTouched: false, transcripts: {}, convOpen: new Set(), convMore: new Set(),
    convCalls: new Map(), convRenderSig: '',
  };
  let refreshTimer = null;
  let syncTimer = null;
  let convTimer = null;
  let cleanupFns = [];

  // ---- agent identity, names, role groups & the run's current tree ---------
  // Backend contract: `subnet_agents[].name` (e.g. "Planner", "Planner 2", "Worker 1"),
  // unique per run in creation order. Fallback when missing/empty: derive per-role names
  // from payload order so every agent is still addressable by a stable human name.
  const ROLE_GROUP_ORDER = ['planner', 'goals', 'worker', 'reverse', 'retester', 'other'];
  const ROLE_GROUP_LABELS = { planner: 'Planner', goals: 'Goals', worker: 'Workers', reverse: 'Reverse', retester: 'Retesters', other: 'Other' };
  function roleOfRaw(a) {
    const r = String((a && a.role) || '').trim().toLowerCase();
    if (r) return r;
    const t = String((a && a.type) || '').toLowerCase();
    if (/retest/.test(t)) return 'retester';
    if (/revers/.test(t)) return 'reverse';
    if (/goal/.test(t)) return 'goals';
    if (/plan/.test(t)) return 'planner';
    if (/worker/.test(t)) return 'worker';
    return 'agent';
  }
  function roleGroupKey(role) {
    const r = String(role || '').toLowerCase();
    return ['planner', 'goals', 'worker', 'reverse', 'retester'].includes(r) ? r : 'other';
  }
  function deriveAgentName(role, n) {
    const group = roleGroupKey(role);
    if (group === 'planner') return n <= 1 ? 'Planner' : `Planner ${n}`;
    if (group === 'goals') return n <= 1 ? 'Goals' : `Goals ${n}`;
    if (group === 'worker') return `Worker ${n}`;
    if (group === 'reverse') return `Reverse ${n}`;
    if (group === 'retester') return `Retester ${n}`;
    const base = String(role || 'agent').replace(/[_\-]+/g, ' ').trim() || 'agent';
    return `${base.charAt(0).toUpperCase() + base.slice(1)} ${n}`;
  }
  // One-line activity snippet from `usage_json.last` (Markdown stripped, whitespace collapsed).
  function activitySnippet(value, n = 100) {
    const raw = String(value == null ? '' : value)
      .replace(/```[\s\S]*?```/g, ' ')
      .replace(/[#>*_`~]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
    if (!raw) return '';
    return raw.length > n ? raw.slice(0, n - 1).trimEnd() + '…' : raw;
  }
  // Assigned intent for a worker/reverse/retester session: prefer running, then pending,
  // then the latest finished intent (falling back to creation sequence).
  function pickAssignedIntent(intents, id) {
    const mine = safeArray(intents).filter((it) => it && (String(it.assigned_agent_id || '') === id || String(it.agent_id || '') === id));
    if (!mine.length) return null;
    const rank = (it) => { const s = String(it.status || '').toLowerCase(); return s === 'running' ? 0 : s === 'pending' ? 1 : 2; };
    const when = (it) => { const t = Date.parse(it.finished_at || it.started_at || it.created_at || ''); return Number.isFinite(t) ? t : 0; };
    mine.sort((a, b) => rank(a) - rank(b) || when(b) - when(a) || (Number(b.sequence) || 0) - (Number(a.sequence) || 0));
    return mine[0];
  }
  // The run's *current* tree: the active planner (`run.subnet_planner_id`) or, when that is
  // not a live root, the latest live planner; plus a live goals root; plus every descendant
  // via parent_agent_id. Outdated/superseded agents from earlier attempts are history and
  // are NOT marked current (or manually upgraded).
  function currentTreeInfo(rawAgents) {
    const list = safeArray(rawAgents).filter((a) => a && a.agent_id);
    const byId = new Map(list.map((a) => [String(a.agent_id), a]));
    const supersededOf = (a) => { const u = agentUsage(a); return u && u.superseded_by ? String(u.superseded_by) : ''; };
    const statusOf = (a) => String((a && a.status) || '').toLowerCase();
    const plannerUpgradable = (a) => !!a && statusOf(a) !== 'cancelled' && !supersededOf(a);
    const goalsLive = (a) => !!a && !['failed', 'cancelled'].includes(statusOf(a)) && !supersededOf(a);
    const rootIds = new Set();
    const plannerId = String((local.detail && local.detail.run && local.detail.run.subnet_planner_id) || '');
    const curPlanner = plannerId && byId.get(plannerId) && !byId.get(plannerId).parent_agent_id && plannerUpgradable(byId.get(plannerId)) ? byId.get(plannerId) : null;
    if (curPlanner) rootIds.add(String(curPlanner.agent_id));
    else {
      const livePlanners = list.filter((a) => roleOfRaw(a) === 'planner' && !a.parent_agent_id && goalsLive(a));
      if (livePlanners.length) rootIds.add(String(livePlanners[livePlanners.length - 1].agent_id));
    }
    const liveGoals = list.filter((a) => roleOfRaw(a) === 'goals' && !a.parent_agent_id && goalsLive(a));
    if (liveGoals.length) rootIds.add(String(liveGoals[liveGoals.length - 1].agent_id));
    const currentTree = new Set(rootIds);
    let grew = true;
    while (grew) {
      grew = false;
      for (const a of list) {
        if (!currentTree.has(String(a.agent_id)) && a.parent_agent_id && currentTree.has(String(a.parent_agent_id))) {
          currentTree.add(String(a.agent_id));
          grew = true;
        }
      }
    }
    return { byId, currentTree, curPlanner };
  }
  // Unified agent models for the sessions sidebar, steer target, agent tree and name lookups.
  // Subnet (hub) agents come first in payload order, then legacy event-only agents.
  function sessionAgentModels() {
    if (!local.detail) return [];
    const detail = local.detail;
    const subnetRaw = safeArray(detail.subnet_agents).filter((a) => a && a.agent_id);
    const subnetIds = new Set(subnetRaw.map((a) => String(a.agent_id)));
    const legacyRaw = safeArray(detail.agents).filter((a) => a && a.id && !subnetIds.has(String(a.id)));
    const events = safeArray(detail.events);
    const intents = safeArray(detail.intents);
    const eventCounts = new Map();
    for (const e of events) {
      const id = e && e.agent_id ? String(e.agent_id) : '';
      if (id) eventCounts.set(id, (eventCounts.get(id) || 0) + 1);
    }
    const tree = currentTreeInfo(subnetRaw);
    const counters = new Map();
    const models = [];
    const build = (raw, isSubnet) => {
      const id = String(isSubnet ? raw.agent_id : raw.id);
      const role = roleOfRaw(raw);
      const group = roleGroupKey(role);
      const counterKey = group === 'other' ? role : group;
      const n = (counters.get(counterKey) || 0) + 1;
      counters.set(counterKey, n);
      const explicitName = typeof raw.name === 'string' ? raw.name.trim() : '';
      const name = explicitName || deriveAgentName(role, n);
      const usage = isSubnet ? agentUsage(raw) : {};
      const supersededBy = usage.superseded_by ? String(usage.superseded_by) : (raw.superseded_by ? String(raw.superseded_by) : '');
      const outdated = !!usage.outdated && !supersededBy;
      const status = String(raw.status || 'idle');
      const st = status.toLowerCase();
      const paused = !!usage.paused || !!raw.pause;
      const isLive = !['', 'idle', 'failed', 'cancelled', 'completed', 'done', 'error', 'superseded'].includes(st) && !paused;
      const eventCount = eventCounts.has(id) ? eventCounts.get(id) : (Number(raw.event_count) || 0);
      const cached = local.transcripts[id];
      const messageCount = cached && cached.data ? safeArray(cached.data.messages).length : null;
      let intent = null;
      if (['worker', 'reverse', 'retester'].includes(group)) intent = pickAssignedIntent(intents, id);
      else if (!isSubnet && raw.current_intent_id) intent = intents.find((it) => it && String(it.id) === String(raw.current_intent_id)) || null;
      const last = isSubnet ? activitySnippet(usage.last, 110) : '';
      const subtitle = intent ? String(intent.title || intent.id || '').trim() : (last || 'No activity recorded yet');
      return {
        id, name, role, roleGroup: group, roleLabel: ROLE_GROUP_LABELS[group], type: raw.type || '',
        status, paused, isLive, usage, outdated, supersededBy, isSuperseded: !!supersededBy,
        // A superseded row is history even if its parent is in the current tree.
        isCurrent: !supersededBy && isSubnet && tree.currentTree.has(id),
        parentId: raw.parent_agent_id ? String(raw.parent_agent_id) : null,
        parentName: '', isSubnet,
        eventCount, messageCount, intent, subtitle,
        currentIntentId: raw.current_intent_id ? String(raw.current_intent_id) : null,
        shortLabel: shortId(id, 8), parent_agent_id: raw.parent_agent_id || null, event_count: eventCount,
      };
    };
    for (const raw of subnetRaw) models.push(build(raw, true));
    for (const raw of legacyRaw) models.push(build(raw, false));
    const byId = new Map(models.map((m) => [m.id, m]));
    for (const m of models) {
      const parent = m.parentId ? byId.get(m.parentId) : null;
      m.parentName = parent ? parent.name : (m.parentId || '');
    }
    return models;
  }
  function allAgentRows() { return sessionAgentModels(); }
  function findAgent(id) { return allAgentRows().find((a) => a.id === String(id || '')) || null; }
  function agentName(id) {
    const raw = String(id == null ? '' : id);
    if (!raw) return 'system';
    const a = findAgent(raw);
    return a ? (a.name || raw) : raw;
  }
  function agentNameResolver() {
    const map = new Map();
    for (const a of allAgentRows()) map.set(a.id, a.name || a.id);
    return (id) => {
      const raw = String(id == null ? '' : id);
      if (!raw) return 'system';
      return map.get(raw) || raw;
    };
  }
  // Conversation default: current planner (`run.subnet_planner_id`) or the latest live
  // planner — never the first historical/failed planner in payload order.
  function defaultConversationAgentId(agents) {
    const list = safeArray(agents);
    if (!list.length) return null;
    const ids = new Set(list.map((a) => a.id));
    const rawSubnet = safeArray(local.detail && local.detail.subnet_agents);
    const tree = currentTreeInfo(rawSubnet);
    if (tree.curPlanner && ids.has(String(tree.curPlanner.agent_id))) return String(tree.curPlanner.agent_id);
    const planners = list.filter((a) => a.roleGroup === 'planner');
    const live = planners.filter((a) => !['failed', 'cancelled'].includes(String(a.status || '').toLowerCase()) && !a.isSuperseded);
    if (live.length) return live[live.length - 1].id;
    if (planners.length) return planners[planners.length - 1].id;
    return list[0].id;
  }
  // `usage_json` is the hub usage snapshot mirrored onto each run agent: it carries
  // `outdated` (the agent's type/MCP-tools version differs from the current cluster) and,
  // once replaced by an upgrade, `superseded_by`. Tolerate a JSON string for older rows.
  function agentUsage(a) {
    let u = a && a.usage_json;
    if (typeof u === 'string') { try { u = JSON.parse(u); } catch { u = null; } }
    return u && typeof u === 'object' && !Array.isArray(u) ? u : {};
  }

  // ---- structured conversation helpers (hub transcript per subnet agent) ----
  function conversationCapable() {
    return safeArray(local.detail && local.detail.subnet_agents).filter((a) => a && a.agent_id).length > 0;
  }
  function conversationAgents() {
    return sessionAgentModels().filter((a) => a.isSubnet);
  }
  function conversationAgentId() {
    const agents = conversationAgents();
    if (!agents.length) return null;
    if (local.activeAgent && local.activeAgent !== 'all' && agents.some((a) => a.id === local.activeAgent)) return local.activeAgent;
    return defaultConversationAgentId(agents);
  }
  function conversationAgent() {
    const id = conversationAgentId();
    return conversationAgents().find((a) => a.id === id) || null;
  }
  function toolCallRecordMap() {
    const map = new Map();
    for (const rec of safeArray(local.detail && local.detail.tool_calls)) {
      if (rec && rec.call_id) map.set(rec.call_id, rec);
    }
    return map;
  }
  function toolCallRecordIdMap() {
    const map = new Map();
    for (const rec of safeArray(local.detail && local.detail.tool_calls)) {
      if (rec && rec.id) map.set(rec.id, rec);
    }
    return map;
  }
  // The hub transcript carries provider tool-call ids (`call_00_…`), while the
  // workbench records its own call ids (`call_<hex>`) on `ToolCall`. Tool
  // results that embed their own `call_id`/`tool_call_id` (e.g. sandbox_exec)
  // let us still attach status, exit code, duration and evidence ids.
  function toolResultRef(content) {
    const raw = contentToText(content).trim();
    if (!raw.startsWith('{')) return null;
    let callId = '';
    let toolCallId = '';
    try {
      const v = JSON.parse(raw);
      if (v && typeof v === 'object' && !Array.isArray(v)) {
        callId = typeof v.call_id === 'string' ? v.call_id : '';
        toolCallId = typeof v.tool_call_id === 'string' ? v.tool_call_id : '';
      }
    } catch { /* truncated JSON: best-effort regex below */ }
    if (!callId) { const m = raw.match(/"call_id"\s*:\s*"([^"]+)"/); if (m) callId = m[1]; }
    if (!toolCallId) { const m = raw.match(/"tool_call_id"\s*:\s*"([^"]+)"/); if (m) toolCallId = m[1]; }
    return callId || toolCallId ? { callId, toolCallId } : null;
  }
  function resolveCallRecord(callId, resultMsg, recByCall, recById) {
    if (callId && recByCall.has(callId)) return recByCall.get(callId);
    if (resultMsg) {
      const ref = toolResultRef(resultMsg.content);
      if (ref) {
        if (ref.callId && recByCall.has(ref.callId)) return recByCall.get(ref.callId);
        if (ref.toolCallId && recById && recById.has(ref.toolCallId)) return recById.get(ref.toolCallId);
      }
    }
    return null;
  }
  function transcriptSig(entry, agentId) {
    const term = local.terminal ? 't' : 'a';
    if (!entry) return `${agentId}|none|${term}`;
    if (!entry.data) return `${agentId}|${entry.loading ? 'loading' : 'empty'}|${entry.error || ''}|${term}`;
    const d = entry.data;
    return [agentId, strHash(safeJson(safeArray(d.messages))), strHash(contentToText(d.partial)), d.phase || '', entry.error || '', term].join('|');
  }
  function conversationCallStatus(rec, resultMsg) {
    const st = rec && rec.status ? String(rec.status) : '';
    if (st === 'ok') {
      if (rec && rec.exit_code != null && Number(rec.exit_code) !== 0) return { status: 'error', tone: 'red', label: 'error' };
      return { status: 'ok', tone: 'green', label: 'ok' };
    }
    if (st === 'error') return { status: 'error', tone: 'red', label: 'error' };
    if (st === 'denied') return { status: 'denied', tone: 'amber', label: 'denied' };
    if (st === 'running') return { status: 'running', tone: 'cyan', label: 'running', pulse: true };
    if (st === 'cancelled') return { status: 'cancelled', tone: 'gray', label: 'cancelled' };
    if (st) return { status: st, tone: 'gray', label: st };
    if (resultMsg) {
      if (toolResultErrorText(resultMsg.content)) return { status: 'error', tone: 'red', label: 'error' };
      return { status: 'ok', tone: 'green', label: 'ok' };
    }
    if (local.terminal) return { status: 'missing', tone: 'gray', label: 'no result' };
    return { status: 'running', tone: 'cyan', label: 'running', pulse: true };
  }

  // Bounded tool output: JSON pretty-printed, Markdown rendered when it looks
  // like Markdown, plain text in a scrollable <pre>. Larger payloads are cut
  // to 4 KB with a "show more" button that re-renders the card body in place.
  function convOutputHTML(content, key, showAll) {
    const raw = contentToText(content);
    if (!raw.trim()) return `<div class="conv-note dim">Empty result.</div>`;
    const LIMIT = 4000;
    const MAX_ALL = 120000;
    const clipped = !showAll && raw.length > LIMIT;
    const overCap = showAll && raw.length > MAX_ALL;
    const shown = clipped ? raw.slice(0, LIMIT) : (overCap ? raw.slice(0, MAX_ALL) : raw);
    let parsed = null;
    let parseOk = false;
    if (!clipped && !overCap) {
      try { parsed = JSON.parse(raw); parseOk = true; } catch { parseOk = false; }
    }
    let body;
    const jsonish = /^[{[]/.test(raw.trim());
    if (parseOk && parsed !== null && typeof parsed === 'object') {
      body = `<pre class="conv-pre conv-pre--json">${esc(safeJson(parsed))}</pre>`;
    } else if (parseOk && typeof parsed === 'string' && looksLikeMarkdown(parsed)) {
      body = `<div class="md conv-out-md conv-assistant-md">${renderMarkdown(parsed)}</div>`;
    } else if (!parseOk && !clipped && !overCap && !jsonish && looksLikeMarkdown(raw)) {
      body = `<div class="md conv-out-md conv-assistant-md">${renderMarkdown(raw)}</div>`;
    } else {
      body = `<pre class="conv-pre">${esc(shown)}</pre>`;
    }
    let tail = '';
    if (clipped) {
      tail = `<div class="conv-out-more"><button class="btn btn-xs btn-ghost conv-more" type="button" data-conv-more="${esc(key)}">${icon('chevron-down')} Show ${fmtNum(raw.length - LIMIT)} more chars</button><span class="dim">${fmtNum(raw.length)} chars total</span></div>`;
    } else if (overCap) {
      tail = `<div class="conv-out-more"><span class="dim">Showing first ${fmtNum(MAX_ALL)} of ${fmtNum(raw.length)} chars.</span></div>`;
    }
    return body + tail;
  }

  function conversationUserHTML(m, idx) {
    const content = contentToText(m.content);
    if (!content.trim()) return '';
    const key = `user:${conversationAgentId() || ''}:${idx}`;
    const open = local.convOpen.has(key);
    const long = content.length > 480 || content.split('\n').length > 12;
    const md = renderMarkdown(content);
    if (long) {
      const preview = truncate(content.replace(/\s+/g, ' ').trim(), 130);
      return `<details class="conv-user conv-user--long" data-conv-key="${esc(key)}"${open ? ' open' : ''}>
        <summary><span class="conv-role conv-role--user">USER</span><span class="conv-user-tag">prompt</span><span class="conv-user-preview">${esc(preview)}</span><span class="spacer"></span><span class="conv-call-meta">${fmtNum(content.length)} chars</span><span class="conv-chev">${icon('chevron-right')}</span></summary>
        <div class="conv-user-body md conv-user-md">${md}</div>
      </details>`;
    }
    return `<div class="conv-user conv-user--short"><div class="conv-user-head"><span class="conv-role conv-role--user">USER</span><span class="conv-user-tag">message</span><span class="spacer"></span><span class="conv-call-meta">${fmtNum(content.length)} chars</span></div><div class="conv-user-body md conv-user-md">${md}</div></div>`;
  }

  function conversationReasoningHTML(reasoning, idx) {
    if (!reasoning || !reasoning.trim()) return '';
    const key = `reason:${conversationAgentId() || ''}:${idx}`;
    const open = local.convOpen.has(key);
    return `<details class="conv-reason" data-conv-key="${esc(key)}"${open ? ' open' : ''}><summary>${icon('spark')}<span>Reasoning</span><span class="conv-call-meta">${fmtNum(reasoning.length)} chars</span><span class="spacer"></span><span class="conv-chev">${icon('chevron-right')}</span></summary><div class="conv-reason-body md conv-reason-md">${renderMarkdown(reasoning)}</div></details>`;
  }

  function conversationAssistantHTML(content, reasoning, idx, streaming = false) {
    const head = [`<span class="conv-role">ASSISTANT</span>`];
    if (streaming) head.push(`<span class="conv-stream"><span class="conv-stream-dot"></span>streaming</span>`);
    return `<div class="conv-msg conv-msg--assistant${streaming ? ' conv-msg--streaming' : ''}">
      <div class="conv-msg-head">${head.join('')}</div>
      ${conversationReasoningHTML(reasoning, idx)}
      ${content.trim() ? `<div class="md conv-assistant-md">${renderMarkdown(content)}</div>` : ''}
    </div>`;
  }

  function conversationCallHTML(tc, recByCall, recById, resultById) {
    const fn = tc.function || {};
    const name = fn.name || 'tool';
    const shortName = toolShortName(name);
    const parsed = parseCallArgs(fn.arguments);
    const res = resultById.get(tc.id) || null;
    const rec = resolveCallRecord(tc.id, res && res.msg, recByCall, recById);
    const st = conversationCallStatus(rec, res && res.msg);
    const display = parsed.display || (rec && typeof rec.display === 'string' ? rec.display.trim() : '');
    const reason = parsed.reason || '';
    // Old runs have no `_display`; `_reason` is the intended label, and
    // sandbox-style tools use a one-line `description` argument.
    const label = display || reason || parsed.description || '';
    const extraReason = display && reason ? truncate(reason, 80) : '';
    const key = 'call:' + (tc.id || `idx-${shortName}`);
    const open = local.convOpen.has(key);
    local.convCalls.set(key, { kind: 'call', call: tc, rec, result: res ? res.msg : null, name });
    const metaBits = [];
    if (rec && rec.created_at) metaBits.push(fmtClock(rec.created_at));
    if (rec && rec.duration_ms != null) metaBits.push(`${rec.duration_ms}ms`);
    if (rec && rec.exit_code != null) metaBits.push(`exit ${rec.exit_code}`);
    const toolChip = `<span class="conv-tool mono" title="${esc(name)}">${esc(shortName)}</span>`;
    const labelHtml = label
      ? `${toolChip}<span class="conv-call-label" title="${esc(label)}">${esc(label)}</span>${extraReason ? `<span class="conv-call-reason" title="${esc(reason)}">${esc(extraReason)}</span>` : ''}`
      : `<span class="conv-call-label conv-call-label--tool mono" title="${esc(name)}">${esc(shortName)}</span>`;
    return `<details class="conv-call conv-call--${esc(st.status)}" data-conv-key="${esc(key)}" data-call-id="${esc(tc.id || '')}" data-tool="${esc(name)}"${open ? ' open' : ''}>
      <summary>
        <span class="conv-call-ic">${icon(toolIconName(name))}</span>
        ${labelHtml}
        <span class="spacer"></span>
        ${metaBits.length ? `<span class="conv-call-meta">${esc(metaBits.join(' · '))}</span>` : ''}
        ${pill(st.label, st.tone, { dot: true, pulse: !!st.pulse })}
        <span class="conv-chev">${icon('chevron-right')}</span>
      </summary>
      <div class="conv-call-body"${open ? ' data-filled="1"' : ''}>${open ? conversationCallBodyHTML(key) : ''}</div>
    </details>`;
  }

  function conversationOrphanToolHTML(m, idx) {
    const key = `msg:${conversationAgentId() || ''}:${idx}`;
    const open = local.convOpen.has(key);
    local.convCalls.set(key, { kind: 'orphan', result: m });
    const st = conversationCallStatus(null, m);
    return `<details class="conv-call conv-call--orphan conv-call--${esc(st.status)}" data-conv-key="${esc(key)}"${open ? ' open' : ''}>
      <summary>
        <span class="conv-call-ic">${icon('terminal')}</span>
        <span class="conv-call-label conv-call-label--tool mono">tool result</span>
        ${m.tool_call_id ? `<span class="conv-tool mono" title="${esc(m.tool_call_id)}">${esc(shortId(m.tool_call_id, 18))}</span>` : ''}
        <span class="spacer"></span>
        ${pill(st.label, st.tone, { dot: true, pulse: !!st.pulse })}
        <span class="conv-chev">${icon('chevron-right')}</span>
      </summary>
      <div class="conv-call-body"${open ? ' data-filled="1"' : ''}>${open ? conversationCallBodyHTML(key) : ''}</div>
    </details>`;
  }

  function conversationCallBodyHTML(key) {
    const entry = local.convCalls.get(key);
    if (!entry) return `<div class="conv-note dim">No details available.</div>`;
    const showAll = local.convMore.has(key);
    if (entry.kind === 'orphan') {
      const errText = toolResultErrorText(entry.result && entry.result.content);
      return `<div class="conv-section"><div class="conv-section-title">${icon('terminal')} Result${errText ? ' · error' : ''}</div>${errText ? `<div class="conv-callout conv-callout--error">${icon('alert')}<span>${esc(truncate(errText, 600))}</span></div>` : ''}${convOutputHTML(entry.result && entry.result.content, key, showAll)}</div>`;
    }
    const { call, rec, result, name } = entry;
    const parsed = parseCallArgs(call.function && call.function.arguments);
    const display = parsed.display || (rec && typeof rec.display === 'string' ? rec.display.trim() : '');
    const reason = parsed.reason || '';
    let argsTxt = '';
    if (parsed.object && parsed.rest && Object.keys(parsed.rest).length) argsTxt = safeJson(parsed.rest);
    else if (!parsed.object && parsed.raw) argsTxt = parsed.raw;
    const errText = result ? toolResultErrorText(result.content) : '';
    const recErr = rec && rec.error ? String(rec.error) : '';
    const evIds = rec ? [rec.stdout_evidence_id, rec.stderr_evidence_id].filter(Boolean) : [];
    const artIds = rec ? safeArray(rec.artifact_ids) : [];
    const metaBits = [];
    if (rec && rec.status) metaBits.push(`status ${rec.status}`);
    if (rec && rec.exit_code != null) metaBits.push(`exit ${rec.exit_code}`);
    if (rec && rec.duration_ms != null) metaBits.push(`${rec.duration_ms}ms`);
    if (rec && rec.network && rec.network !== 'none') metaBits.push(`network ${rec.network}`);
    if (rec && rec.cwd) metaBits.push(`cwd ${rec.cwd}`);
    if (rec && rec.timed_out) metaBits.push('timed out');
    if (rec && rec.truncated) metaBits.push('truncated');
    if (rec && rec.created_at && rec.finished_at) metaBits.push(`${fmtClock(rec.created_at)} → ${fmtClock(rec.finished_at)}`);
    return `
      ${display ? `<div class="conv-callout conv-callout--display"><b>Display</b><span>${esc(display)}</span></div>` : ''}
      ${reason ? `<div class="conv-callout"><b>Reason</b><span>${esc(reason)}</span></div>` : ''}
      <div class="conv-section"><div class="conv-section-title">${icon('code')} Arguments${name ? ` <span class="conv-section-hint">${esc(toolShortName(name))}</span>` : ''}</div>${argsTxt ? `<pre class="conv-pre">${esc(truncate(argsTxt, 12000))}</pre>` : `<div class="conv-note dim">No arguments beyond the call label.</div>`}</div>
      ${recErr ? `<div class="conv-callout conv-callout--error">${icon('alert')}<b>Error</b><span>${esc(truncate(recErr, 900))}</span></div>` : ''}
      <div class="conv-section"><div class="conv-section-title">${icon('terminal')} Result${errText ? ' · error' : ''}${result ? '' : ' · pending'}</div>${!result ? `<div class="conv-note dim">${local.terminal ? 'No tool result was recorded for this call.' : 'Waiting for the tool result…'}</div>` : convOutputHTML(result.content, key, showAll)}</div>
      ${(metaBits.length || evIds.length || artIds.length) ? `<div class="conv-meta-row">${metaBits.length ? `<span class="conv-call-meta">${esc(metaBits.join(' · '))}</span>` : ''}${evIds.length ? `<span class="conv-evidence">Evidence: ${evIds.map((e) => `<a href="#/evidence/${enc(e)}" class="mono">${esc(shortId(e, 16))}</a>`).join(', ')}</span>` : ''}${artIds.length ? `<span class="conv-evidence">${artIds.length} artifact${artIds.length === 1 ? '' : 's'}</span>` : ''}</div>` : ''}
    `;
  }

  async function fetchAll() {
    const [detail, evidence, graph, tns] = await Promise.all([
      api.get(`/api/runs/${enc(runId)}`),
      api.get('/api/evidence').catch(() => []),
      api.get(`/api/graph?run_id=${enc(runId)}`).catch(() => null),
      api.get('/api/testnets').catch(() => local.testnets || []),
    ]);
    if (!detail || !detail.run) throw new ApiError('Run not found', 404, `/api/runs/${runId}`);
    const findingIds = new Set(safeArray(detail.findings).map((f) => f.id));
    const ev = safeArray(evidence).filter((e) => e.run_id === runId || (e.finding_id && findingIds.has(e.finding_id)));
    return {
      detail: {
        run: detail.run,
        intents: safeArray(detail.intents),
        agents: safeArray(detail.agents),
        facts: safeArray(detail.facts),
        findings: safeArray(detail.findings),
        events: safeArray(detail.events),
        goals: safeArray(detail.goals),
        constraints: safeArray(detail.constraints),
        tool_calls: safeArray(detail.tool_calls),
        approvals: safeArray(detail.approvals),
        subnet_agents: safeArray(detail.subnet_agents),
        cluster: detail.cluster || null,
      },
      evidence: ev,
      graph: graph && typeof graph === 'object' ? { nodes: safeArray(graph.nodes), edges: safeArray(graph.edges) } : null,
      testnets: safeArray(tns),
    };
  }

  // ---- renderers ----
  function renderRunHead() {
    const el = q('#run-head');
    if (!el || !local.detail) return;
    const run = local.detail.run;
    const intents = safeArray(local.detail.intents);
    const done = intents.filter((i) => i.status === 'done').length;
    const total = intents.length;
    const steps = Number(run.steps_used) || 0;
    const maxSteps = Number(run.max_steps) || 0;
    let pct = local.terminal
      ? (run.status === 'completed' ? 100 : (total ? Math.round((done / total) * 100) : (maxSteps ? Math.round((steps / maxSteps) * 100) : 0)))
      : Math.max(total ? Math.round((done / total) * 100) : 0, maxSteps ? Math.round((steps / maxSteps) * 100) : 0);
    pct = Math.max(3, Math.min(100, pct));
    const frozen = runIsFrozen(run);
    const freezeReason = runFreezeReason(run) || 'budget/wall budget exhausted';
    const maxWallSecs = Math.max(0, Math.floor(Number(run.max_wall_secs) || 0));
    const wallElapsed = wallUsedSecs(run);
    const wallFailure = runStoppedOnWallClock(run);
    const statusText = frozen
      ? (run.status === 'paused'
        ? `paused — frozen: ${freezeReason}; add tokens / extend wall, then Resume to continue`
        : `frozen — ${freezeReason}; add tokens / extend wall to resume automatically`)
      : run.status === 'queued' ? 'waiting for planner' : run.status === 'planning' ? 'planner mapping goal to intents' : run.status === 'running' ? 'workers executing intents' : run.status === 'paused' ? 'paused — resume to continue' : run.status === 'completed' ? `finished ${timeAgo(run.finished_at)}` : run.status === 'failed' ? `failed ${timeAgo(run.finished_at)}` : `cancelled ${timeAgo(run.finished_at)}`;
    const btns = [];
    if (run.kind === 'autonomous' && !local.terminal) btns.push(`<button class="btn btn-sm btn-secondary" type="button" data-run-action="steer" title="Write a steering message below the transcript">${icon('spark')} Steer</button>`);
    // "Add tokens": available on active runs, on a frozen run, and on a legacy failed run that
    // stopped on its token budget (it is resumed with a fresh planner carrying the grant).
    const canAddTokens = ['queued', 'planning', 'running', 'paused'].includes(run.status)
      || (runStoppedOnTokenBudget(run) && run.kind === 'autonomous') || frozen;
    if (canAddTokens) btns.push(`<button class="btn btn-sm btn-secondary" type="button" data-run-action="add-tokens" title="Add more tokens to this run">${icon('plus')} Add tokens</button>`);
    // "Extend wall": available on active/frozen autonomous runs with a finite wall budget, and
    // on a legacy failed run that stopped on its wall-clock budget (resumes with a fresh planner).
    const canExtendWall = run.kind === 'autonomous' && maxWallSecs > 0
      && (wallFailure || ['queued', 'planning', 'running', 'paused'].includes(run.status) || frozen);
    if (canExtendWall) btns.push(`<button class="btn btn-sm btn-secondary" type="button" data-run-action="extend-wall" title="Extend the wall-clock budget of this run">${icon('clock')} Extend wall</button>`);
    // A frozen run is already paused at the agent level; hide Pause (paused+frozen still shows
    // Resume so the operator can clear the pause and let the auto-unfreeze run).
    if (['queued', 'planning', 'running'].includes(run.status) && !frozen) btns.push(`<button class="btn btn-sm btn-amber-ghost" type="button" data-run-action="pause">${icon('pause')} Pause</button>`);
    if (run.status === 'paused') btns.push(`<button class="btn btn-sm btn-green-ghost" type="button" data-run-action="resume">${icon('play')} Resume</button>`);
    if (!local.terminal) btns.push(`<button class="btn btn-sm btn-danger-ghost" type="button" data-run-action="cancel">${icon('stop')} Cancel</button>`);
    btns.push(`<button class="btn btn-sm btn-secondary" type="button" data-run-action="fork">${icon('branch')} Fork</button>`);
    btns.push(`<button class="btn btn-sm btn-secondary" type="button" data-run-action="report">${icon('file')} Report</button>`);
    const vCount = safeArray(run.vector_ids).length;
    const frozenBanner = frozen ? `<div class="alert alert-warn run-note run-frozen-note" data-run-frozen>
      ${icon('pause')}<div class="alert-body">
        <span class="alert-title">Run frozen</span>
        <div class="run-frozen-reason" data-run-freeze-reason>${esc(freezeReason)}${run.frozen_at ? ` <span class="muted">· frozen ${esc(timeAgo(run.frozen_at))}</span>` : ''}</div>
        <div class="run-frozen-text">${run.status === 'paused'
          ? 'Agents are paused (not cancelled) and the run is also paused by the operator. Add tokens / extend the wall clock, then Resume — the same planner and subagents resume automatically once the budget/wall is green again.'
          : 'Agents are paused (not cancelled). The same planner and subagents resume automatically once every budget/wall overrun is cleared — no fresh planner and no manual Resume is needed.'}</div>
        <div class="run-note-actions">
          ${canAddTokens ? `<button class="btn btn-xs btn-primary" type="button" data-run-action="add-tokens" title="Add tokens to this run">${icon('plus')} Add tokens</button>` : ''}
          ${canExtendWall ? `<button class="btn btn-xs btn-secondary" type="button" data-run-action="extend-wall" title="Extend this run's wall-clock budget">${icon('clock')} Extend wall clock</button>` : ''}
        </div>
      </div>
    </div>` : '';
    el.innerHTML = `<div class="run-head-top">
      <div class="run-head-main">
        <div class="run-eyebrow"><span class="kicker" style="margin:0">${run.kind === 'autonomous' ? 'Autonomous run' : 'Agent run'}</span> ${runStatusPill(run.status)}${frozen ? ` ${runFrozenPill(run)}` : ''} ${run.kind === 'autonomous' ? pill('subagent-net', 'cyan', { iconName: 'cpu' }) : ''} ${run.parent_run_id ? `<a class="pill violet" href="#/runs/${enc(run.parent_run_id)}" title="Forked from ${esc(run.parent_run_id)}">${icon('branch')} fork of ${esc(shortId(run.parent_run_id, 10))}</a>` : ''} <span class="mono dim" style="font-size:9px">${esc(run.id)}</span></div>
        <h1 class="run-goal">${esc(run.goal || 'Untitled run')}</h1>
        <div class="run-tags">${pill('planner: ' + plannerLabel(run.planner), 'violet', { iconName: 'cpu' })} ${run.model ? pill(run.model, 'gray', { iconName: 'spark' }) : ''} ${pill('autonomy: ' + autonomyLabel(run.autonomy), 'amber', { iconName: 'lock' })} ${pill('workers: ' + (Number(run.worker_count) === 0 ? 'unlimited' : (Number(run.worker_count) || 1)), 'cyan', { iconName: 'activity' })} ${run.kind === 'autonomous' ? pill('worker budgets: ' + (run.worker_budget_unbounded === false ? 'bounded (½ planner share)' : 'unbounded'), run.worker_budget_unbounded === false ? 'amber' : 'green', { iconName: 'sliders' }) : ''} ${vCount ? pill(`${vCount} selected vector${vCount === 1 ? '' : 's'}`, 'gray', { iconName: 'crosshair' }) : ''}</div>
      </div>
      <div class="run-actions">${btns.join('')}</div>
    </div>
    <div class="run-progress-row">
      <div class="meter-wrap"><div class="meter"><span style="width:${pct}%"></span></div><div class="run-progress-meta"><span><b>${done}</b> / ${total || '—'} intents done</span><span><b>${steps}</b> / ${maxSteps || '—'} steps</span><span>${run.tokens_used ? `${fmtNum(run.tokens_used)} tokens${run.token_budget ? ' / ' + fmtNum(run.token_budget) : ''}` : 'no token use'}</span>${maxWallSecs > 0 ? (() => {
        const over = wallElapsed > maxWallSecs;
        return `<span class="run-wall-meta${over ? ' is-over' : ''}" data-run-wall title="Wall clock: ${esc(fmtWallSecs(wallElapsed))} elapsed of ${esc(fmtWallSecs(maxWallSecs))} max (${fmtNum(wallElapsed)}s / ${fmtNum(maxWallSecs)}s)">wall ${esc(fmtWallSecs(wallElapsed))} / ${esc(fmtWallSecs(maxWallSecs))} · ${over ? 'wall budget exhausted' : `${esc(fmtWallSecs(maxWallSecs - wallElapsed))} left`}</span>`;
      })() : ''}<span>${esc(statusText)}</span></div></div>
      <div class="run-target">${run.target_testnet_id ? (() => { const tn = testnetClusterRef(local.testnets, run.target_testnet_id); return `<a class="target-chip" href="#/testnet" title="Target testnet cluster: ${esc(tn.title)}">${icon('network')} ${esc(tn.chip)}</a>`; })() : `<span class="target-chip" title="No explicit target — the first running testnet cluster is used automatically">${icon('network')} auto testnet cluster</span>`}${run.target_instance_id ? `<span class="target-chip" title="Target instance ${esc(run.target_instance_id)}">${icon('box')} ${esc(shortId(run.target_instance_id, 14))}</span>` : ''}<span class="target-chip" title="${esc(fmtDateTime(run.created_at, true))}">${icon('clock')} started ${esc(timeAgo(run.started_at || run.created_at))}</span></div>
    </div>
    ${run.error ? `<div class="alert alert-error run-note">${icon('alert')}<div class="alert-body"><span class="alert-title">Run error</span>${esc(run.error)}${wallFailure && canExtendWall ? `<div class="run-note-actions"><button class="btn btn-xs btn-primary" type="button" data-run-action="extend-wall" title="Extend this run's wall-clock budget">${icon('clock')} Extend wall clock</button></div>` : ''}</div></div>` : ''}
    ${frozenBanner}
    ${run.summary ? `<div class="run-summary"><b>Run summary</b>${esc(run.summary)}</div>` : ''}`;
  }

  function renderRunStats() {
    const el = q('#run-stats');
    if (!el || !local.detail) return;
    const intents = safeArray(local.detail.intents);
    const done = intents.filter((i) => i.status === 'done').length;
    const stats = [
      ['Intents', `${done}<small>/ ${intents.length}</small>`],
      ['Agents', fmtNum(safeArray(local.detail.agents).length)],
      ['Findings', fmtNum(safeArray(local.detail.findings).length)],
      ['Evidence', fmtNum(local.evidence.length)],
      ['Facts', fmtNum(safeArray(local.detail.facts).length)],
      ['Events', fmtNum(safeArray(local.detail.events).length)],
    ];
    el.innerHTML = stats.map(([label, val]) => `<div class="run-stat"><div class="run-stat-val">${val}</div><div class="run-stat-label">${esc(label)}</div></div>`).join('');
  }

  function renderRunIntents() {
    const el = q('#run-intents');
    if (!el || !local.detail) return;
    const intents = safeArray(local.detail.intents).slice().sort((a, b) => (Number(a.sequence) || 0) - (Number(b.sequence) || 0) || String(a.created_at || '').localeCompare(String(b.created_at || '')));
    if (!intents.length) {
      el.innerHTML = `<div class="empty empty--inline"><div class="empty-icon">${icon('list')}</div><div class="empty-title">${local.terminal ? 'No intents were recorded' : 'Planner is mapping the goal to intents…'}</div><p class="empty-text">${local.terminal ? 'This run finished without projected intents. Check the transcript and run error for details.' : 'The planner (deterministic or LLM) is decomposing the goal. Intents appear here as soon as they are emitted.'}</p></div>`;
      return;
    }
    const findings = safeArray(local.detail.findings);
    el.innerHTML = `<div class="tl">${intents.map((it) => {
      const status = it.status || 'pending';
      const dot = status === 'running' ? spinner() : status === 'done' ? icon('check') : status === 'failed' ? icon('x') : status === 'skipped' ? icon('stop') : icon('clock');
      const assigneeId = it.assigned_agent_id || it.agent_id || null;
      const agent = assigneeId ? agentName(assigneeId) : null;
      const finding = it.finding_id ? findings.find((f) => f.id === it.finding_id) : null;
      return `<div class="tl-item tl-${esc(status)}" data-intent-id="${esc(it.id)}">
        <div class="tl-rail"><div class="tl-dot">${dot}</div></div>
        <div class="tl-body">
          <div class="tl-head"><span class="tl-title">${esc(it.title || it.id)}</span> ${intentStatusPill(status)}${it.vector_id ? ` <span class="code-chip" title="${esc(it.vector_id)}">${esc(shortId(it.vector_id, 24))}</span>` : ''}</div>
          ${it.description ? `<div class="tl-desc">${esc(it.description)}</div>` : ''}
          ${it.result_summary ? `<div class="tl-result">${esc(it.result_summary)}</div>` : ''}
          ${it.error ? `<div class="tl-result is-error">${icon('alert')} ${esc(it.error)}</div>` : ''}
          <div class="tl-meta"><span>${esc(it.id)}</span>${agent ? `<span class="tl-agent" title="agent ${esc(String(assigneeId || ''))}">${icon('cpu')} ${esc(agent)}</span>` : ''}<span>${esc(timeAgo(it.started_at || it.created_at))}${it.finished_at ? ` → ${esc(timeAgo(it.finished_at))}` : ''}</span></div>
          ${(finding || it.finding_id || it.vector_id) ? `<div class="tl-links">${finding ? `<a href="#/findings/${enc(finding.id)}">${icon('shield')} ${esc(finding.code || 'finding')} — ${esc(SEV_META[finding.severity]?.label || '')}</a>` : (it.finding_id ? `<a href="#/findings/${enc(it.finding_id)}">${icon('shield')} open finding</a>` : '')}${it.vector_id ? `<a href="#/vectors?q=${enc(it.vector_id)}">${icon('crosshair')} vector</a>` : ''}</div>` : ''}
        </div>
      </div>`;
    }).join('')}</div>`;
  }

  function renderRunFindings() {
    const el = q('#run-findings');
    const countEl = q('#run-findings-count');
    if (!el || !local.detail) return;
    const findings = safeArray(local.detail.findings);
    if (countEl) countEl.textContent = findings.length ? `${findings.length} recorded` : '';
    if (!findings.length) {
      el.innerHTML = `<div class="empty empty--inline"><div class="empty-icon">${icon('shield')}</div><div class="empty-title">${local.terminal ? 'No findings from this run' : 'No findings yet'}</div><p class="empty-text">${local.terminal ? 'Workers finished without a proven exploit. Check intent results and the transcript for oracle outcomes.' : 'Findings appear here as soon as a worker proves a vector and the projection records it.'}</p></div>`;
      return;
    }
    el.innerHTML = `<div class="run-finding-list">${findings.map((f) => `<a class="run-finding" href="#/findings/${enc(f.id)}">
      ${sevBadge(f.severity)}
      <span class="run-finding-main"><span class="run-finding-title">${esc(f.title || f.id)}</span><span class="run-finding-meta"><span>${esc(f.code || shortId(f.id, 12))}</span><span>·</span><span>${esc(classLabel(f.class))}</span><span>·</span>${findingStatusPill(f.status)}<span>·</span><span>${safeArray(f.evidence_ids).length} evidence</span></span></span>
      ${icon('chevron-right')}
    </a>`).join('')}</div>`;
  }

  function renderRunEvidence() {
    const el = q('#run-evidence');
    const countEl = q('#run-evidence-count');
    if (!el || !local.detail) return;
    const ev = local.evidence;
    if (countEl) countEl.textContent = ev.length ? `${ev.length} blob${ev.length === 1 ? '' : 's'}` : '';
    if (!ev.length) {
      el.innerHTML = `<div class="empty empty--inline"><div class="empty-icon">${icon('archive')}</div><div class="empty-title">${local.terminal ? 'No evidence captured' : 'No evidence yet'}</div><p class="empty-text">${local.terminal ? 'This run did not record any evidence blobs.' : 'Requests, responses, before/after state and notes are captured as intents execute.'}</p></div>`;
      return;
    }
    el.innerHTML = `<div class="run-evidence-list">${ev.slice().sort((a, b) => String(a.created_at || '').localeCompare(String(b.created_at || ''))).map((e) => {
      const km = evidenceKind(e.kind);
      return `<div class="run-evidence">
        <div class="run-evidence-kind">${icon(km.icon)}</div>
        <div class="run-evidence-main"><div class="run-evidence-label" title="${esc(e.label || '')}">${esc(e.label || km.label)}</div><div class="run-evidence-meta">${esc(km.label)} · ${esc(fmtBytes(e.size))} · ${esc(timeAgo(e.created_at))}</div></div>
        ${evidenceInspectButton(e, 'btn btn-xs btn-secondary')}
        ${evidenceDownloadLink(e, 'btn btn-xs btn-ghost')}
      </div>`;
    }).join('')}</div>`;
  }

  function renderRunFacts() {
    const el = q('#run-facts');
    const countEl = q('#run-facts-count');
    if (!el || !local.detail) return;
    const facts = safeArray(local.detail.facts);
    if (countEl) countEl.textContent = facts.length ? `${facts.length}` : '';
    if (!facts.length) {
      el.innerHTML = `<div class="empty empty--inline"><div class="empty-icon">${icon('spark')}</div><div class="empty-title">No facts recorded</div><p class="empty-text">Durable observations emitted by workers during the run land here.</p></div>`;
      return;
    }
    el.innerHTML = `<div class="fact-list">${facts.map((f) => `<div class="fact-item"><div class="fact-text">${esc(f.text || '')}</div><div class="fact-meta">${f.source ? `<span class="fact-src">${esc(f.source)}</span>` : ''}${f.agent_id ? `<span title="agent ${esc(String(f.agent_id))}">${icon('cpu')} ${esc(agentName(f.agent_id))}</span>` : ''}<span>${esc(timeAgo(f.created_at))}</span></div></div>`).join('')}</div>`;
  }

  function renderTranscriptModes() {
    const el = q('#run-transcript-mode');
    if (!el || !local.detail) return;
    const capable = conversationCapable();
    if (!capable) local.transcriptMode = 'events';
    if (local.transcriptMode !== 'conversation' && local.transcriptMode !== 'events') local.transcriptMode = capable ? 'conversation' : 'events';
    const conv = local.transcriptMode === 'conversation';
    const agentId = conversationAgentId();
    const cached = agentId ? local.transcripts[agentId] : null;
    const msgCount = cached && cached.data ? safeArray(cached.data.messages).length : null;
    const eventCount = safeArray(local.detail.events).length;
    el.innerHTML = `
      <button class="transcript-mode${conv ? ' is-active' : ''}" type="button" role="tab" aria-selected="${conv}" data-transcript-mode="conversation"${capable ? '' : ' disabled title="Conversation is available for autonomous runs with a hub agent transcript"'}>${icon('cpu')}<span>Conversation</span>${conv && msgCount != null ? `<span class="transcript-mode-count">${fmtNum(msgCount)}</span>` : ''}</button>
      <button class="transcript-mode${!conv ? ' is-active' : ''}" type="button" role="tab" aria-selected="${!conv}" data-transcript-mode="events">${icon('terminal')}<span>Events</span><span class="transcript-mode-count">${fmtNum(eventCount)}</span></button>`;
    const sub = q('#run-transcript-sub');
    if (sub) sub.textContent = capable
      ? 'Conversation from the agent hub — pick a session on the left; Markdown, collapsed tool calls, live refresh.'
      : 'Raw agent event log. Conversation is available for autonomous runs with a hub transcript.';
  }

  function agentStatusClass(status) {
    const s = String(status || 'idle').toLowerCase().replace(/[^a-z0-9_-]/g, '');
    return s || 'idle';
  }
  // Compact session markers: current tree member / live / outdated / superseded.
  function sessionMarkerHtml(m) {
    const marks = [];
    if (m.isCurrent) marks.push(`<span class="session-mark mark-current" data-mark="current">${icon('check')}current</span>`);
    if (m.isLive) marks.push(`<span class="session-mark mark-live" data-mark="live"><span class="pdot"></span>live</span>`);
    if (m.outdated) marks.push(`<span class="session-mark mark-outdated" data-mark="outdated">${icon('alert')}outdated</span>`);
    if (m.isSuperseded) marks.push(`<span class="session-mark mark-superseded" data-mark="superseded">superseded</span>`);
    return marks.join('');
  }
  function sessionCountInfo(m, conv) {
    if (conv && m.messageCount != null) return { count: m.messageCount, unit: 'msgs', title: `${m.messageCount} message${m.messageCount === 1 ? '' : 's'}` };
    return { count: m.eventCount, unit: 'ev', title: `${m.eventCount} event${m.eventCount === 1 ? '' : 's'}` };
  }
  function sessionItemHTML(m, active, conv) {
    const c = sessionCountInfo(m, conv);
    const subtitle = m.subtitle || 'No activity recorded yet';
    const title = `${m.name} · ${m.role} · ${m.status}${m.parentName ? ` · parent ${m.parentName}` : ''} · ${m.id} · ${c.title}`;
    return `<button class="session-item${active ? ' is-active' : ''}${m.isCurrent ? ' is-current' : ''}${m.outdated ? ' is-outdated' : ''}${m.isSuperseded ? ' is-superseded' : ''}" type="button" role="tab" aria-selected="${active ? 'true' : 'false'}" data-agent-tab="${esc(m.id)}" data-agent-id="${esc(m.id)}" data-session-id="${esc(m.id)}" data-session-role="${esc(m.roleGroup)}" data-session-outdated="${m.outdated ? '1' : '0'}" title="${esc(title)}">
      <span class="session-item-top"><span class="agent-dot st-${esc(agentStatusClass(m.status))}"></span><span class="session-name">${esc(m.name)}</span><span class="session-count" title="${esc(c.title)}" data-count="${c.count}">${fmtNum(c.count)}<small>${c.unit}</small></span></span>
      <span class="session-meta"><span class="session-phase">${esc(m.status)}</span>${sessionMarkerHtml(m)}<span class="session-id mono">${esc(shortId(m.id, 10))}</span></span>
      <span class="session-sub" title="${esc(subtitle)}">${esc(subtitle)}</span>
    </button>`;
  }
  function sessionAllItemHTML(eventCount, active) {
    return `<button class="session-item session-item--all${active ? ' is-active' : ''}" type="button" role="tab" aria-selected="${active ? 'true' : 'false'}" data-agent-tab="all" data-agent-id="all" data-session-id="all" title="All agents · every recorded agent event">
      <span class="session-item-top"><span class="session-all-ic">${icon('terminal')}</span><span class="session-name">All agents</span><span class="session-count" title="${eventCount} event${eventCount === 1 ? '' : 's'}" data-count="${eventCount}">${fmtNum(eventCount)}<small>ev</small></span></span>
      <span class="session-sub">Every recorded agent event</span>
    </button>`;
  }
  function renderSessionHead(agents, selectedId, conv, eventCount) {
    const el = q('#run-session-head');
    if (!el) return;
    if (!conv && selectedId === 'all') {
      el.innerHTML = `<div class="session-head-main"><span class="session-head-ic">${icon('terminal')}</span><span class="session-head-name">All agents</span><span class="session-head-role">events</span></div><span class="session-head-meta">${fmtNum(eventCount)} event${eventCount === 1 ? '' : 's'}</span>`;
      return;
    }
    const m = agents.find((a) => a.id === selectedId) || sessionAgentModels().find((a) => a.id === selectedId) || null;
    if (!m) {
      el.innerHTML = `<div class="session-head-main"><span class="session-head-name dim">No session selected</span></div>`;
      return;
    }
    const c = sessionCountInfo(m, conv);
    el.innerHTML = `<div class="session-head-main"><span class="agent-dot st-${esc(agentStatusClass(m.status))}"></span><span class="session-head-name">${esc(m.name)}</span><span class="session-head-role">${esc(m.role)}</span><span class="session-head-id mono" title="${esc(m.id)}">${esc(shortId(m.id, 12))}</span>${sessionMarkerHtml(m)}</div><span class="session-head-meta" title="${esc(c.title)}">${esc(m.status)} · ${fmtNum(c.count)} ${c.unit}</span>`;
  }
  function renderSessionSelect(agents, selectedId, conv, eventCount) {
    const sel = q('#run-session-select');
    if (!sel) return;
    const opts = [];
    if (!conv) opts.push(`<option value="all"${selectedId === 'all' ? ' selected' : ''}>All agents · ${fmtNum(eventCount)} event${eventCount === 1 ? '' : 's'}</option>`);
    for (const groupKey of ROLE_GROUP_ORDER) {
      const members = agents.filter((a) => a.roleGroup === groupKey);
      if (!members.length) continue;
      opts.push(`<optgroup label="${esc(ROLE_GROUP_LABELS[groupKey])}">${members.map((m) => {
        const marks = [m.isCurrent ? 'current' : '', m.isLive ? 'live' : '', m.outdated ? 'outdated' : '', m.isSuperseded ? 'superseded' : ''].filter(Boolean).join(', ');
        const label = `${m.name} · ${m.role} · ${m.status}${marks ? ` · ${marks}` : ''}`;
        return `<option value="${esc(m.id)}"${m.id === selectedId ? ' selected' : ''}>${esc(label)}</option>`;
      }).join('')}</optgroup>`);
    }
    if (!opts.length) opts.push('<option value="all">No sessions yet</option>');
    sel.innerHTML = opts.join('');
    sel.value = selectedId || (!conv ? 'all' : '');
    if (!sel.value && sel.options.length) sel.selectedIndex = 0;
  }
  function renderAgentTabs() {
    const el = q('#run-agent-tabs');
    if (!el || !local.detail) return;
    renderTranscriptModes();
    const events = safeArray(local.detail.events);
    const conv = local.transcriptMode === 'conversation' && conversationCapable();
    const allModels = sessionAgentModels();
    const agents = conv ? allModels.filter((a) => a.isSubnet) : allModels;
    const ids = new Set(agents.map((a) => a.id));
    if (conv) {
      const eff = conversationAgentId();
      if (eff && local.activeAgent !== eff) local.activeAgent = eff;
    } else if (local.activeAgent !== 'all' && !ids.has(local.activeAgent)) {
      local.activeAgent = 'all';
    }
    const selectedId = conv ? (conversationAgentId() || '') : (local.activeAgent || 'all');
    const parts = [];
    if (!conv) parts.push(sessionAllItemHTML(events.length, selectedId === 'all'));
    for (const groupKey of ROLE_GROUP_ORDER) {
      const members = agents.filter((a) => a.roleGroup === groupKey);
      if (!members.length) continue;
      parts.push(`<div class="session-group" data-session-group="${groupKey}"><div class="session-group-title">${esc(ROLE_GROUP_LABELS[groupKey])}<span class="session-group-count">${members.length}</span></div>${members.map((m) => sessionItemHTML(m, selectedId === m.id, conv)).join('')}</div>`);
    }
    if (!agents.length) parts.push(`<div class="session-empty dim">${conv ? 'No hub agents yet — the planner appears here once it spawns.' : 'No agents have emitted events yet.'}</div>`);
    el.innerHTML = parts.join('');
    const countEl = q('#run-sessions-count');
    if (countEl) countEl.textContent = agents.length ? `${agents.length} session${agents.length === 1 ? '' : 's'}` : '';
    renderSessionSelect(agents, selectedId, conv, events.length);
    renderSessionHead(agents, selectedId, conv, events.length);
  }

  function transcriptEvents() {
    const events = safeArray(local.detail && local.detail.events).slice().sort((a, b) => (Number(a.id) || 0) - (Number(b.id) || 0) || (Number(a.seq) || 0) - (Number(b.seq) || 0));
    return local.activeAgent === 'all' ? events : events.filter((e) => e.agent_id === local.activeAgent);
  }

  function renderConversation(el) {
    const agent = conversationAgent();
    const agentId = agent ? agent.id : null;
    const entry = agentId ? local.transcripts[agentId] : null;
    const data = entry && entry.data;
    const meta = q('#run-transcript-meta');
    if (!agentId) {
      local.convRenderSig = 'no-agent';
      el.innerHTML = `<div class="transcript-empty">${icon('cpu')}<span>No hub agents are recorded for this run, so there is no structured conversation. Switch to Events for the raw log.</span></div>`;
      if (meta) meta.textContent = 'no agent';
      return;
    }
    const sig = transcriptSig(entry, agentId);
    if (sig === local.convRenderSig) return;
    local.convRenderSig = sig;
    const prevScrollTop = el.scrollTop;
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 64;
    const agentLabel = agent.name || agent.role || 'agent';
    if (!data) {
      if (entry && entry.error) {
        el.innerHTML = `<div class="transcript-empty conv-error">${icon('alert')}<span class="conv-error-title">Could not load the conversation for ${esc(agentLabel)}</span><span class="dim">${esc(entry.error)}</span><div class="conv-error-actions"><button class="btn btn-xs btn-secondary" type="button" data-conv-retry>${icon('refresh')} Retry</button><button class="btn btn-xs btn-ghost" type="button" data-transcript-mode="events">${icon('terminal')} Show events</button></div></div>`;
        if (meta) meta.textContent = `${agentLabel} · conversation unavailable`;
      } else {
        el.innerHTML = `<div class="transcript-empty">${spinner()}<span>Loading ${esc(agentLabel)} conversation…</span></div>`;
        if (meta) meta.textContent = `${agentLabel} · loading…`;
      }
      return;
    }
    const messages = safeArray(data.messages);
    const recByCall = toolCallRecordMap();
    const recById = toolCallRecordIdMap();
    const callIds = new Set();
    for (const m of messages) {
      if (m && m.role === 'assistant') for (const tc of safeArray(m.tool_calls)) { if (tc && tc.id && tc.function) callIds.add(tc.id); }
    }
    const resultById = new Map();
    for (let i = 0; i < messages.length; i++) {
      const m = messages[i];
      if (m && m.role === 'tool' && m.tool_call_id && callIds.has(m.tool_call_id)) resultById.set(m.tool_call_id, { msg: m, idx: i });
    }
    local.convCalls = new Map();
    const parts = [];
    let toolCount = 0;
    for (let i = 0; i < messages.length; i++) {
      const m = messages[i];
      if (!m || typeof m !== 'object') continue;
      if (m.role === 'user') {
        const u = conversationUserHTML(m, i);
        if (u) parts.push(u);
        continue;
      }
      if (m.role === 'assistant') {
        const content = contentToText(m.content);
        const reasoning = reasoningFromMessage(m);
        const calls = safeArray(m.tool_calls).filter((tc) => tc && tc.function);
        if (content.trim() || reasoning.trim()) parts.push(conversationAssistantHTML(content, reasoning, i));
        if (calls.length) {
          toolCount += calls.length;
          parts.push(`<div class="conv-tools">${calls.map((tc) => conversationCallHTML(tc, recByCall, recById, resultById)).join('')}</div>`);
        }
        continue;
      }
      if (m.role === 'tool') {
        if (m.tool_call_id && callIds.has(m.tool_call_id)) continue; // paired with its call card
        parts.push(conversationOrphanToolHTML(m, i));
        continue;
      }
      // Unknown/system roles are not shown in the conversation view; the raw
      // event log (Events) still carries everything the run recorded.
    }
    const partial = contentToText(data.partial);
    if (partial.trim()) parts.push(conversationAssistantHTML(partial, '', -1, true));
    let html = parts.join('');
    if (entry.error) html = `<div class="conv-stale">${icon('alert')} Live refresh failed — showing the last loaded transcript. <span class="dim">${esc(entry.error)}</span></div>${html}`;
    if (!html) html = `<div class="transcript-empty">${icon('cpu')}<span>No messages were recorded for ${esc(agentLabel)}${local.terminal ? '' : ' yet'}.</span></div>`;
    el.innerHTML = html;
    if (nearBottom || local.autoScroll) { el.scrollTop = el.scrollHeight; local.autoScroll = true; }
    else { el.scrollTop = prevScrollTop; }
    const bits = [`${messages.length} message${messages.length === 1 ? '' : 's'}`];
    if (toolCount) bits.push(`${toolCount} tool call${toolCount === 1 ? '' : 's'}`);
    bits.push(agentLabel);
    if (data.phase) bits.push(`phase ${data.phase}`);
    if (!local.terminal && partial.trim()) bits.push('streaming');
    if (meta) meta.textContent = bits.join(' · ');
    const jump = q('#run-jump-latest');
    if (jump) jump.hidden = nearBottom || local.autoScroll || el.scrollHeight <= el.clientHeight + 4;
  }

  function renderTranscript() {
    const el = q('#run-transcript');
    if (!el || !local.detail) return;
    const conv = local.transcriptMode === 'conversation' && conversationCapable();
    el.classList.toggle('is-conversation', conv);
    if (conv) { renderConversation(el); return; }
    local.convRenderSig = '';
    const events = transcriptEvents();
    const filterName = local.activeAgent === 'all' ? 'all agents' : agentName(local.activeAgent);
    if (!events.length) {
      const scope = local.activeAgent === 'all' ? 'this run' : agentName(local.activeAgent);
      const emptyText = local.activeAgent === 'all'
        ? (local.terminal ? 'No events were recorded for this run.' : 'Waiting for agent events — the planner emits its first event shortly.')
        : (local.terminal ? `No events were recorded for ${esc(scope)}.` : `Waiting for events from ${esc(scope)} — they appear here as the agent works.`);
      el.innerHTML = `<div class="transcript-empty">${icon('terminal')}<span>${emptyText}</span></div>`;
    } else {
      const nameOf = agentNameResolver();
      el.innerHTML = events.map((ev) => transcriptItemHTML(ev, nameOf)).join('');
    }
    const meta = q('#run-transcript-meta');
    if (meta) meta.textContent = `${events.length} event${events.length === 1 ? '' : 's'} · ${filterName}`;
    const t = el;
    t.scrollTop = t.scrollHeight;
    local.autoScroll = true;
    const jump = q('#run-jump-latest');
    if (jump) jump.hidden = true;
  }

  async function refreshConversation(force = false, minInterval = 600) {
    if (local.transcriptMode !== 'conversation' || !conversationCapable()) return;
    const agentId = conversationAgentId();
    if (!agentId) return;
    const prev = local.transcripts[agentId];
    if (prev && prev.loading) return;
    if (!force && prev && (prev.data || prev.error)) return;
    if (force && prev && Date.now() - (prev.fetchedAt || 0) < minInterval) return;
    local.transcripts[agentId] = { ...(prev || {}), loading: true, error: null, fetchedAt: Date.now() };
    if (!prev || !prev.data) renderRunAgents();
    try {
      const data = await api.get(`/api/runs/${enc(runId)}/agents/${enc(agentId)}/transcript`);
      if (!isCurrent(token)) return;
      local.transcripts[agentId] = { data: data && typeof data === 'object' ? data : { messages: [] }, error: null, loading: false, fetchedAt: Date.now() };
    } catch (err) {
      if (!isCurrent(token)) return;
      local.transcripts[agentId] = { ...(prev || {}), loading: false, error: (err && err.message) || 'Could not load conversation', fetchedAt: Date.now() };
    }
    if (!isCurrent(token)) return;
    if (local.transcriptMode === 'conversation') renderRunAgents();
  }

  function scheduleConversationRefresh(delay = 350) {
    if (convTimer) return;
    convTimer = setTimeout(() => { convTimer = null; refreshConversation(true).catch(() => {}); }, delay);
  }

  // ---- steer composer (native input below the transcript) --------------------
  // Autonomous runs can be steered with an operator message delivered to the planner's (or a
  // specific agent's) inbox. The composer lives under the transcript; the header "Steer" button
  // jumps here. State (typed text, target) survives re-renders: only the target options and
  // enabled/hint state are updated.
  function renderSteerBox() {
    const box = q('#run-steer-box');
    if (!box || !local.detail) return;
    const run = local.detail.run;
    const autonomous = run.kind === 'autonomous';
    box.hidden = !autonomous;
    if (!autonomous) return;
    const terminal = local.terminal;
    const input = q('#run-steer-message');
    const send = q('#run-steer-send');
    const target = q('#run-steer-target');
    const hint = q('#run-steer-hint');
    const fb = q('#run-steer-feedback');
    if (hint) {
      hint.textContent = terminal
        ? 'This run has finished — steering is unavailable.'
        : 'Delivered to the agent’s inbox; it reads it on its next turn. Enter sends · Shift+Enter adds a new line.';
    }
    if (input) {
      input.disabled = terminal;
      input.placeholder = terminal ? 'Run finished — steering is unavailable.' : 'Message the planner (or a worker)…';
    }
    if (send) send.disabled = terminal || local.steerBusy === true || !String((input && input.value) || '').trim();
    if (fb && terminal) { fb.hidden = true; fb.innerHTML = ''; }
    if (target) {
      const agents = conversationCapable()
        ? conversationAgents()
        : allAgentRows();
      const prev = target.value || '';
      // Default = the current planner by name (same default as the conversation session).
      const defaultId = defaultConversationAgentId(agents);
      const defaultAgent = defaultId ? agents.find((a) => a.id === defaultId) : null;
      const opts = [`<option value="">${esc(`${defaultAgent ? defaultAgent.name : 'Planner'} (default)`)}</option>`].concat(
        agents.map((a) => `<option value="${esc(a.id)}">${esc(`${a.name || a.id} · ${a.role || 'agent'}${a.status ? ` (${a.status})` : ''}`)}</option>`),
      );
      const sig = opts.join('|');
      if (target.getAttribute('data-sig') !== sig) {
        target.innerHTML = opts.join('');
        target.setAttribute('data-sig', sig);
      }
      target.disabled = terminal;
      target.value = agents.some((a) => a.id === prev) ? prev : '';
    }
  }

  function renderRunAgents() {
    if (!local.detail) return;
    renderAgentTabs();
    renderTranscript();
    renderSteerBox();
  }

  function renderRunGraph() {
    const el = q('#run-graph');
    const meta = q('#run-graph-meta');
    if (!el) return;
    const nodes = safeArray(local.graph && local.graph.nodes);
    const edges = safeArray(local.graph && local.graph.edges);
    if (nodes.length) {
      el.innerHTML = miniGraphSVG(nodes, edges);
      if (meta) meta.textContent = `${nodes.length} node${nodes.length === 1 ? '' : 's'} · ${edges.length} edge${edges.length === 1 ? '' : 's'}`;
    } else {
      el.innerHTML = `<div class="mini-graph-empty">${icon('graph')}<span>${local.terminal ? 'No graph nodes recorded for this run.' : 'Graph nodes appear as intents and findings are projected.'}</span></div>`;
      if (meta) meta.textContent = '0 nodes';
    }
  }

  function updateLiveIndicator() {
    const live = q('#run-live');
    const label = q('#run-live-label');
    if (!live || !local.detail) return;
    const active = !local.terminal;
    live.classList.toggle('is-live', active && state.sse.connected);
    const dot = live.querySelector('.dot');
    if (dot) dot.className = 'dot ' + (active ? (state.sse.connected ? 'is-live' : 'is-warn') : 'is-idle');
    if (label) label.textContent = active ? (state.sse.connected ? 'SSE live' : 'polling') : 'archived';
  }

  function renderRunAutonomous() {
    const panel = q('#run-autonomous-panel');
    const el = q('#run-autonomous');
    const countEl = q('#run-auto-count');
    if (!panel || !el || !local.detail) return;
    const d = local.detail;
    const isAuto = (d.run && d.run.kind === 'autonomous') || safeArray(d.goals).length || safeArray(d.subnet_agents).length;
    panel.hidden = !isAuto;
    if (!isAuto) return;
    const goals = safeArray(d.goals);
    const constraints = safeArray(d.constraints);
    const agents = safeArray(d.subnet_agents);
    const calls = safeArray(d.tool_calls);
    const approvals = safeArray(d.approvals);
    const outdatedAgents = agents.filter((a) => {
      const u = agentUsage(a);
      return !!u.outdated && !u.superseded_by;
    });
    // The manual fallback for a hot cluster change: only active runs can move their
    // outdated trees onto the current cluster version, and only the run's *current* tree
    // (its active planner and a live goals agent, plus their descendants) is upgraded —
    // outdated agents from earlier attempts are history and are left alone.
    const currentTree = currentTreeInfo(agents).currentTree;
    const canUpgradeAgents = !local.terminal && outdatedAgents.some((a) => currentTree.has(a.agent_id));
    if (countEl) countEl.textContent = `${goals.length} goals · ${agents.length} agents · ${calls.length} tool calls`;
    const statusTone = (st) => st === 'proven' ? 'green' : st === 'abandoned' || st === 'exhausted' ? 'gray' : st === 'in_progress' ? 'amber' : 'cyan';
    const basis = (g) => {
      const bits = [];
      if (g.finding_id) bits.push(`finding ${esc(shortId(g.finding_id, 12))}`);
      if (safeArray(g.evidence_ids).length) bits.push(`${g.evidence_ids.length} evidence`);
      if (g.close_reason) bits.push(esc(truncate(g.close_reason, 90)));
      return bits.join(' · ') || '—';
    };
    const apprHtml = approvals.length ? `<div style="margin-top:12px"><div class="run-form-section-title">${icon('shield')} Approvals</div>${approvals.map((a) => {
      const requester = a.subnet_agent_id ? agentName(a.subnet_agent_id) : '';
      const decider = a.decided_by ? agentName(a.decided_by) : '';
      return `<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:6px;font-size:11.5px">${pill(a.status, a.status === 'pending' ? 'amber' : a.status === 'approved' ? 'green' : 'gray', { iconName: 'shield' })} <b>${esc(a.tool || '—')}</b>${requester ? ` <span class="dim" title="agent ${esc(String(a.subnet_agent_id || ''))}">${icon('cpu')} ${esc(requester)}</span>` : ''} <span class="dim">${esc(truncate(a.reason || '', 140))}</span>${a.status === 'pending' ? `<span style="flex:1"></span><button class="btn btn-xs btn-green-ghost" type="button" data-approval="${esc(a.id)}" data-approve="true">${icon('check')} Approve</button><button class="btn btn-xs btn-danger-ghost" type="button" data-approval="${esc(a.id)}" data-approve="false">${icon('x')} Deny</button>` : `<span class="dim">${esc(decider)} ${esc(a.decision_note || '')}</span>`}</div>`;
    }).join('')}</div>` : '';
    const agentRowsHtml = agents.length ? agents.map((a) => {
      const u = agentUsage(a);
      const supersededBy = u.superseded_by ? String(u.superseded_by) : '';
      // A superseded agent is history (its work moved to the new root): show the superseded
      // note instead of an "outdated — not resumed until upgraded" pill.
      const outdated = !!u.outdated && !supersededBy;
      const status = String(a.status || '?');
      // When the hub marks the row status itself as "superseded", the note below already
      // says so — don't print "superseded superseded by …".
      const showStatus = !(supersededBy && status === 'superseded');
      const name = agentName(a.agent_id);
      const parentName = a.parent_agent_id ? agentName(a.parent_agent_id) : '';
      const current = currentTree.has(a.agent_id) && !supersededBy;
      const supersededName = supersededBy ? agentName(supersededBy) : '';
      return `<div class="agent-row${outdated ? ' is-outdated' : ''}${supersededBy ? ' is-superseded' : ''}${current ? ' is-current' : ''}" data-agent-id="${esc(a.agent_id || '')}" data-agent-outdated="${outdated ? '1' : '0'}" data-agent-current="${current ? '1' : '0'}">${pill(a.role || a.type || 'agent', a.role === 'planner' ? 'violet' : a.role === 'worker' ? 'cyan' : 'gray', { iconName: 'cpu' })} <span class="agent-row-name">${esc(name)}</span> <span class="mono" style="font-size:10px" title="${esc(String(a.agent_id || ''))}">${esc(shortId(a.agent_id, 12))}</span> ${showStatus ? `<span class="dim">${esc(status)}</span>` : ''}${current ? pill('current', 'cyan', { iconName: 'check', cls: 'agent-current-pill' }) : ''}${a.parent_agent_id ? `<span class="dim agent-parent" title="parent ${esc(String(a.parent_agent_id || ''))}">parent <span class="mono">${esc(shortId(a.parent_agent_id, 10))}</span> · ${esc(parentName)}</span>` : ''}${outdated ? pill('outdated', 'amber', { iconName: 'alert', cls: 'agent-outdated-pill' }) : ''}${supersededBy ? `<span class="dim agent-superseded" title="Superseded by ${esc(supersededBy)}${supersededName ? ` (${esc(supersededName)})` : ''} on the current cluster version">superseded by ${esc(shortId(supersededBy, 12))}${supersededName ? ` (${esc(supersededName)})` : ''}</span>` : ''}${outdated ? `<div class="dim agent-outdated-hint" title="Older agent type/tools version — this agent is not resumed until upgraded">${icon('alert')} older type/tools version — not resumed until upgraded</div>` : ''}${a.report ? `<div class="dim" style="flex-basis:100%;font-size:10.5px">${esc(truncate(a.report, 220))}</div>` : ''}</div>`;
    }).join('') : '<div class="dim" style="padding:8px 0;font-size:11.5px">No agents recorded yet.</div>';
    el.innerHTML = `
      <div class="run-auto-grid" style="display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:14px">
        <div>
          <div class="run-form-section-title">${icon('crosshair')} Goal tree</div>
          ${goals.length ? goals.map((g) => `<div style="border:1px solid var(--line);border-radius:12px;padding:9px 11px;margin-top:7px;background:var(--panel-2)"><div style="display:flex;gap:7px;align-items:center;flex-wrap:wrap"><b style="font-size:12px">${esc(g.title || g.id)}</b>${pill(g.status || 'open', statusTone(g.status), { iconName: 'crosshair' })}${pill(g.source || 'agent', 'gray')}${g.parent_id ? `<span class="dim" style="font-size:10px">↳ ${esc(shortId(g.parent_id, 10))}</span>` : ''}</div>${g.acceptance ? `<div class="dim" style="font-size:11px;margin-top:4px">Acceptance: ${esc(truncate(g.acceptance, 220))}</div>` : ''}<div class="dim" style="font-size:10.5px;margin-top:3px">Proof basis: ${basis(g)}</div></div>`).join('') : '<div class="dim" style="padding:8px 0;font-size:11.5px">No goals recorded yet.</div>'}
          ${constraints.length ? `<div class="run-form-section-title" style="margin-top:12px">${icon('lock')} Constraints</div>${constraints.map((c) => `<div style="font-size:11.5px;margin-top:5px">${pill(c.kind || 'deny', c.kind === 'allow' ? 'green' : 'amber', { iconName: 'lock' })} ${esc(c.text)}</div>`).join('')}` : ''}
        </div>
        <div>
          <div class="run-form-section-title agent-tree-head">${icon('cpu')} Agent tree${canUpgradeAgents ? `<button class="btn btn-xs btn-secondary agent-upgrade-btn" type="button" data-run-action="upgrade-agents" title="Move outdated agents (and their workers) onto the current cluster version — history is copied, old agents are superseded" aria-label="Upgrade outdated agents to the current cluster version">${icon('refresh')} Upgrade agents</button>` : ''}</div>
          ${agentRowsHtml}
          ${calls.length ? `<div class="run-form-section-title" style="margin-top:12px">${icon('terminal')} Recent tool calls</div>${calls.slice(-8).reverse().map((t) => `<div style="display:flex;gap:7px;align-items:center;flex-wrap:wrap;margin-top:5px;font-size:11px">${pill(t.tool || 'tool', 'cyan', { iconName: 'terminal' })} ${pill(t.status || '?', t.status === 'ok' ? 'green' : t.status === 'denied' ? 'amber' : 'gray')}${t.subnet_agent_id ? ` <span class="dim" title="${esc(String(t.subnet_agent_id))}">${icon('cpu')} ${esc(agentName(t.subnet_agent_id))}</span>` : ''}${t.exit_code != null ? `<span class="dim">exit ${esc(String(t.exit_code))}</span>` : ''}<span class="dim">${esc(String(t.duration_ms || 0))}ms</span></div>`).join('')}${calls.length > 8 ? `<div class="dim" style="font-size:10.5px;margin-top:4px">… ${calls.length - 8} earlier tool call(s) — see the report appendix.</div>` : ''}` : ''}
          ${apprHtml}
        </div>
      </div>`;
  }

  // ---- tabs: Overview | Plan | Findings | Tool calls | Transcript | Graph ----
  function runTabs(run) {
    const auto = !!(run && run.kind === 'autonomous');
    const tabs = [
      { id: 'overview', label: 'Overview', icon: 'grid' },
      { id: 'plan', label: 'Plan', icon: 'list' },
      { id: 'findings', label: 'Findings', icon: 'shield' },
    ];
    if (auto) tabs.push({ id: 'tools', label: 'Tool calls', icon: 'terminal' });
    tabs.push({ id: 'transcript', label: 'Transcript', icon: 'cpu' });
    tabs.push({ id: 'graph', label: 'Graph', icon: 'graph' });
    return tabs;
  }

  function tabCount(id) {
    if (!local.detail) return null;
    const d = local.detail;
    switch (id) {
      case 'overview': return safeArray(d.goals).length ? safeArray(d.goals).length : null;
      case 'plan': return safeArray(d.intents).length;
      case 'findings': return safeArray(d.findings).length;
      case 'tools': return safeArray(d.tool_calls).length;
      case 'transcript': return safeArray(d.events).length;
      case 'graph': return local.graph ? safeArray(local.graph.nodes).length : null;
      default: return null;
    }
  }

  function renderRunTabs() {
    const el = q('#run-tabs');
    if (!el || !local.detail) return;
    const tabs = runTabs(local.detail.run);
    if (!tabs.some((t) => t.id === local.tab)) local.tab = tabs[0].id;
    el.innerHTML = tabs.map((t) => {
      const n = tabCount(t.id);
      const active = local.tab === t.id;
      return `<button class="run-tab${active ? ' is-active' : ''}" type="button" role="tab" aria-selected="${active}" data-run-tab="${t.id}">${icon(t.icon)}<span>${esc(t.label)}</span>${n != null ? `<span class="run-tab-count">${esc(fmtNum(n))}</span>` : ''}</button>`;
    }).join('');
    applyRunTab();
  }

  function applyRunTab() {
    if (!local.detail) return;
    const tabs = runTabs(local.detail.run);
    if (!tabs.some((t) => t.id === local.tab)) local.tab = tabs[0].id;
    view.querySelectorAll('.run-tab-panel').forEach((panel) => {
      panel.hidden = panel.getAttribute('data-run-panel') !== local.tab;
    });
    view.querySelectorAll('[data-run-tab]').forEach((btn) => {
      const active = btn.getAttribute('data-run-tab') === local.tab;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
  }

  async function setRunTab(tab) {
    if (!local.detail || local.tab === tab) return;
    local.tab = tab;
    applyRunTab();
    if (tab === 'tools') {
      renderRunTools();
      await loadWorkspace(false);
    } else if (tab === 'transcript') {
      renderRunAgents();
      if (local.transcriptMode === 'conversation') refreshConversation(!local.terminal).catch(() => {});
    }
  }

  function renderRunTools() {
    const el = q('#run-tools');
    const countEl = q('#run-tools-count');
    if (!el || !local.detail) return;
    const calls = safeArray(local.detail.tool_calls);
    if (countEl) countEl.textContent = `${calls.length} call${calls.length === 1 ? '' : 's'}`;
    if (!calls.length) {
      el.innerHTML = `<div class="empty empty--inline"><div class="empty-icon">${icon('terminal')}</div><div class="empty-title">${local.terminal ? 'No tool calls were recorded' : 'No tool calls yet'}</div><p class="empty-text">Every agent tool invocation (sandbox commands, workspace, facts/findings, oracle vectors) is recorded with its arguments digest, status, duration, evidence ids and sandbox metadata.</p></div>`;
      return;
    }
    const tone = (st) => st === 'ok' ? 'green' : st === 'denied' ? 'amber' : st === 'running' ? 'cyan' : st === 'cancelled' ? 'gray' : 'red';
    const nameOf = agentNameResolver();
    el.innerHTML = `<div class="run-tools-list">${calls.slice().reverse().map((t) => {
      const parsed = parseCallArgs(t.args);
      const display = (typeof t.display === 'string' && t.display.trim()) || parsed.display || '';
      const reason = parsed.reason || '';
      const label = display || reason || parsed.description || '';
      const sb = (t.sandbox && typeof t.sandbox === 'object') ? t.sandbox : {};
      const ev = [t.stdout_evidence_id, t.stderr_evidence_id].filter(Boolean);
      const artifacts = safeArray(t.artifact_ids);
      const rawArgs = typeof t.args === 'string' ? t.args : (t.args && typeof t.args === 'object' ? safeJson(t.args) : '');
      const argsTxt = rawArgs && rawArgs.trim() && rawArgs.trim() !== '{}' && rawArgs.trim() !== 'null' ? rawArgs : '';
      const excerpt = typeof t.result_excerpt === 'string' ? t.result_excerpt : '';
      const errText = t.error ? String(t.error) : '';
      const network = t.network && t.network !== 'none' ? String(t.network) : '';
      const sbKeys = ['role', 'tool', 'toolbox', 'mounts', 'network', 'relay_targets', 'egress', 'nix', 'freenet_src', 'workspace', 'truncated'];
      const sbObj = {};
      for (const k of sbKeys) {
        const v = sb[k];
        if (v === undefined || v === null || v === '') continue;
        if (isNoisySandboxValue(k, v)) continue;
        sbObj[k] = v;
      }
      return `<details class="run-tool" data-tool="${esc(t.tool || '')}">
        <summary>
          <span class="run-tool-ic">${icon(toolIconName(t.tool))}</span>
          ${pill(t.tool || 'tool', 'cyan')}
          ${label ? `<span class="run-tool-label" title="${esc(label)}">${esc(truncate(label, 110))}</span>` : ''}
          ${display && reason ? `<span class="run-tool-reason" title="${esc(reason)}">${esc(truncate(reason, 70))}</span>` : ''}
          ${pill(t.status || '?', tone(t.status), { dot: true })}
          ${t.subnet_agent_id ? `<span class="dim" style="font-size:10px" title="agent ${esc(String(t.subnet_agent_id))}">${icon('cpu')} ${esc(nameOf(t.subnet_agent_id))}</span>` : ''}
          ${t.exit_code != null ? `<span class="dim" style="font-size:10.5px">exit ${esc(String(t.exit_code))}</span>` : ''}
          ${t.duration_ms != null ? `<span class="dim" style="font-size:10.5px">${esc(String(t.duration_ms))}ms</span>` : ''}
          ${network ? `<span class="dim" style="font-size:10.5px">${icon('globe')} ${esc(network)}</span>` : ''}
          ${t.timed_out ? `<span class="dim" style="font-size:10.5px">${icon('clock')} timed out</span>` : ''}
          ${t.truncated ? `<span class="dim" style="font-size:10.5px">truncated</span>` : ''}
          <span class="spacer" style="flex:1"></span>
          <span class="dim" style="font-size:10px" title="${esc(fmtDateTime(t.created_at, true))}">${esc(timeAgo(t.created_at))}</span>
          <span class="conv-chev">${icon('chevron-right')}</span>
        </summary>
        <div class="run-tool-body">
          ${display ? `<div class="conv-callout conv-callout--display"><b>Display</b><span>${esc(display)}</span></div>` : ''}
          ${reason ? `<div class="conv-callout"><b>Reason</b><span>${esc(reason)}</span></div>` : ''}
          ${argsTxt ? `<div><div class="run-form-section-title" style="margin:0 0 4px">Arguments (redacted)</div><pre>${esc(truncate(argsTxt, 4000))}</pre></div>` : ''}
          ${excerpt ? `<div><div class="run-form-section-title" style="margin:0 0 4px">${icon('terminal')} Result excerpt</div><pre class="run-tool-excerpt">${esc(truncate(excerpt, 2600))}</pre></div>` : ''}
          ${errText ? `<div><div class="run-form-section-title" style="margin:0 0 4px">${icon('alert')} Error</div><pre class="run-tool-error">${esc(truncate(errText, 2000))}</pre></div>` : ''}
          ${ev.length || artifacts.length ? `<div class="dim" style="font-size:10.5px">${ev.length ? `Evidence: ${ev.map((e) => `<a href="#/evidence/${enc(e)}" class="mono">${esc(shortId(e, 14))}</a>`).join(', ')}` : ''}${ev.length && artifacts.length ? ' · ' : ''}${artifacts.length ? `${artifacts.length} artifact(s)` : ''}</div>` : ''}
          ${Object.keys(sbObj).length ? `<div><div class="run-form-section-title" style="margin:0 0 4px">Sandbox metadata</div><pre>${esc(truncate(safeJson(sbObj), 3500))}</pre></div>` : ''}
        </div>
      </details>`;
    }).join('')}</div>`;
  }

  function renderWorkspace() {
    const el = q('#run-workspace');
    const countEl = q('#run-ws-count');
    if (!el) return;
    const ws = local.workspace;
    if (!ws) {
      el.innerHTML = `<div class="dim" style="font-size:11.5px">Loading workspace…</div>`;
      return;
    }
    const entries = safeArray(ws.entries);
    if (countEl) countEl.textContent = `${entries.length} item${entries.length === 1 ? '' : 's'}`;
    if (ws.error || !entries.length) {
      el.innerHTML = `<div class="empty empty--inline"><div class="empty-icon">${icon('folder')}</div><div class="empty-title">${ws.error ? 'Could not load workspace' : 'Workspace is empty'}</div><p class="empty-text">${ws.error ? esc(ws.error) : 'Files written with workspace_write or sandbox commands under /workspace appear here (read-only view).'}</p></div>`;
      return;
    }
    const list = entries.map((e) => e.dir
      ? `<div class="run-ws-file is-dir">${icon('folder')} ${esc(e.path)}/</div>`
      : `<button class="run-ws-file${local.wsFile === e.path ? ' is-active' : ''}" type="button" data-ws-file="${esc(e.path)}">${esc(e.path)} <span class="dim">· ${esc(fmtBytes(Number(e.size) || 0))}</span></button>`).join('');
    let preview = `<div class="dim" style="padding:12px;font-size:11.5px">Select a file to preview it (read-only).</div>`;
    if (local.wsFile) {
      if (local.wsLoading) preview = `<div class="dim" style="padding:12px;font-size:11.5px">Loading ${esc(local.wsFile)}…</div>`;
      else if (local.wsContent) {
        const c = local.wsContent;
        const body = c.encoding === 'base64' ? `[binary file, ${esc(String(c.size))} bytes, base64]\n${esc(c.content)}` : c.content;
        preview = `<div class="run-ws-head"><span class="mono">${esc(c.path)}</span><span class="dim">${esc(fmtBytes(Number(c.size) || 0))}${c.truncated ? ' · truncated' : ''}</span></div><pre>${esc(body)}</pre>`;
      }
    }
    el.innerHTML = `<div class="run-ws"><div class="run-ws-list">${list}</div><div class="run-ws-preview">${preview}</div></div>`;
  }

  async function loadWorkspace(force = false) {
    if (!local.detail) return;
    if (local.workspace && !force) { renderWorkspace(); return; }
    try {
      local.workspace = await api.get(`/api/runs/${enc(runId)}/workspace`);
    } catch (err) {
      local.workspace = { entries: [], error: err.message || 'Could not load workspace' };
    }
    if (!isCurrent(token)) return;
    renderWorkspace();
  }

  async function loadWsFile(path) {
    if (!path) return;
    local.wsFile = path;
    local.wsContent = null;
    local.wsLoading = true;
    renderWorkspace();
    try {
      local.wsContent = await api.get(`/api/runs/${enc(runId)}/workspace/${path.split('/').map(enc).join('/')}`);
    } catch (err) {
      local.wsContent = { path, size: 0, encoding: 'utf-8', content: 'Error: ' + (err.message || 'could not read file') };
    }
    local.wsLoading = false;
    if (isCurrent(token)) renderWorkspace();
  }

  function renderRunScopedAssets() {
    const panel = q('#run-assets-panel');
    const el = q('#run-assets');
    if (!panel || !el || !local.detail) return;
    const run = local.detail.run || {};
    const ids = safeArray(run.asset_ids).slice();
    const assets = safeArray(local.detail.assets);
    const list = assets.length ? assets : ids.map((id) => assetFor(id)).filter(Boolean);
    panel.hidden = !ids.length && !assets.length;
    if (panel.hidden) { el.innerHTML = ''; return; }
    const seen = new Set();
    const items = [];
    for (const a of list) {
      const id = (a && a.id) || '';
      if (id && seen.has(id)) continue;
      if (id) seen.add(id);
      items.push(`<a class="run-scope-asset" href="#/assets/${enc(id || '')}" title="Open asset"><span class="rsa-kind">${a && a.kind ? assetKindPill(a.kind) : ''}</span><span class="rsa-name">${esc((a && (a.name || a.id)) || id || 'asset')}</span></a>`);
    }
    for (const id of ids) {
      if (!seen.has(id)) items.push(`<a class="run-scope-asset" href="#/assets/${enc(id)}" title="Open asset"><span class="rsa-name mono">${esc(shortId(id, 18))}</span></a>`);
    }
    el.innerHTML = `<div class="run-scope-assets">${items.join('')}</div>`;
  }

  function renderAll() {
    if (!local.detail) return;
    renderRunHead();
    renderRunStats();
    renderRunTabs();
    renderRunScopedAssets();
    renderRunAutonomous();
    renderRunIntents();
    renderRunFindings();
    renderRunEvidence();
    renderRunFacts();
    renderRunAgents();
    renderRunGraph();
    if (local.tab === 'tools') { renderRunTools(); renderWorkspace(); }
    updateLiveIndicator();
  }

  function renderShell() {
    const autoPanel = `<section class="panel run-section reveal" id="run-autonomous-panel" hidden><div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('cpu')} Autonomous plan</div><div class="panel-title">Goals, constraints, agents &amp; approvals</div><div class="panel-sub">Goals are proven only by oracle-confirmed findings or verified evidence; agent-proposed findings stay open candidates.</div></div><div class="panel-actions"><span class="result-count" id="run-auto-count"></span></div></div><div id="run-autonomous"></div></section>`;
    const factsPanel = `<section class="panel run-section reveal" id="run-facts-panel"><div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('spark')} Knowledge</div><div class="panel-title">Facts</div><div class="panel-sub">Verified observations recorded by agents, with evidence and confidence.</div></div><div class="panel-actions"><span class="result-count" id="run-facts-count"></span></div></div><div id="run-facts"></div></section>`;
    const intentsPanel = `<section class="panel run-section reveal" id="run-intents-panel"><div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('list')} Execution plan</div><div class="panel-title">Intent timeline</div><div class="panel-sub">Each intent is dispatched to a worker; outcomes are projected from the event log.</div></div></div><div id="run-intents"></div></section>`;
    const findingsPanel = `<section class="panel run-section reveal" id="run-findings-panel"><div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('shield')} Proven results</div><div class="panel-title">Findings</div></div><div class="panel-actions"><span class="result-count" id="run-findings-count"></span><a class="view-all" href="#/findings">All findings ${icon('arrow-right')}</a></div></div><div id="run-findings"></div></section>`;
    const evidencePanel = `<section class="panel run-section reveal" id="run-evidence-panel"><div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('archive')} Evidence</div><div class="panel-title">Evidence</div></div><div class="panel-actions"><span class="result-count" id="run-evidence-count"></span><a class="view-all" href="#/evidence">All evidence ${icon('arrow-right')}</a></div></div><div id="run-evidence"></div></section>`;
    const toolsPanel = `<section class="panel run-section reveal" id="run-tools-panel"><div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('terminal')} Execution detail</div><div class="panel-title">Tool calls</div><div class="panel-sub">Every recorded agent tool invocation: arguments digest, status, exit code, duration, evidence ids and sandbox metadata. Newest first.</div></div><div class="panel-actions"><span class="result-count" id="run-tools-count"></span></div></div><div id="run-tools"></div></section>`;
    const wsPanel = `<section class="panel run-section reveal" id="run-workspace-panel"><div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('folder')} Artifacts</div><div class="panel-title">Workspace</div><div class="panel-sub">Read-only view of the run's persistent workspace at <span class="mono">/workspace</span>.</div></div><div class="panel-actions"><span class="result-count" id="run-ws-count"></span><button class="btn btn-xs btn-ghost" type="button" data-ws-refresh>${icon('refresh')} Refresh</button></div></div><div id="run-workspace"></div></section>`;
    const transcriptPanel = `<section class="panel run-section run-agents reveal" id="run-agents-panel">
            <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('cpu')} Transcript</div><div class="panel-title">Sessions &amp; transcript</div><div class="panel-sub" id="run-transcript-sub">Conversation from the agent hub — pick a session on the left; Markdown, collapsed tool calls, live refresh.</div></div><div class="panel-actions"><div class="transcript-modes" id="run-transcript-mode" role="tablist" aria-label="Transcript view"></div><span class="live-indicator" id="run-live"><span class="dot is-idle"></span><span id="run-live-label">live</span></span></div></div>
            <div class="transcript-sessions">
              <aside class="sessions-side" aria-label="Transcript sessions">
                <div class="sessions-side-head"><span class="sessions-side-title">${icon('cpu')} Sessions</span><span class="sessions-side-count" id="run-sessions-count"></span></div>
                <div id="run-agent-tabs" class="session-list" role="tablist" aria-label="Sessions"></div>
              </aside>
              <div class="session-main">
                <div class="sessions-mobile"><label class="field-label" for="run-session-select">Session</label><select class="select" id="run-session-select" aria-label="Select transcript session"></select></div>
                <div class="session-head" id="run-session-head"></div>
                <div id="run-transcript" class="transcript" tabindex="0" role="log" aria-label="Agent transcript"></div>
                <div class="transcript-foot"><span id="run-transcript-meta"></span><span class="spacer" style="flex:1"></span><button class="jump-latest" type="button" id="run-jump-latest" hidden>${icon('chevron-down')} Jump to latest</button></div>
                <div class="steer-box" id="run-steer-box" hidden>
                  <div class="steer-head">
                    <span class="steer-kicker">${icon('send')} Steer this run</span>
                    <span class="spacer"></span>
                    <label class="steer-target-label" for="run-steer-target">Send to</label>
                    <select class="select steer-target" id="run-steer-target" aria-label="Steer target"></select>
                  </div>
                  <textarea class="textarea steer-input" id="run-steer-message" rows="2" placeholder="Message the planner (or a worker)…" aria-label="Steering message" spellcheck="true"></textarea>
                  <div class="steer-actions">
                    <span class="steer-hint" id="run-steer-hint"></span>
                    <span class="spacer"></span>
                    <button class="btn btn-primary steer-send" type="button" id="run-steer-send">${icon('send')} Send</button>
                  </div>
                  <div class="steer-feedback" id="run-steer-feedback" hidden role="status" aria-live="polite"></div>
                </div>
              </div>
            </div>
          </section>`;
    const graphPanel = `<section class="panel run-section reveal" id="run-graph-panel"><div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('graph')} Projection</div><div class="panel-title">Exploration graph</div></div><div class="panel-actions"><a class="view-all" href="#/graph?run_id=${enc(runId)}">Open explorer ${icon('arrow-right')}</a></div></div><div class="mini-graph" id="run-graph"></div><div class="mini-graph-foot"><span id="run-graph-meta"></span><span class="mono">${esc(runId)}</span></div></section>`;
    const assetsPanel = `<section class="panel run-section reveal" id="run-assets-panel" hidden><div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('layers')} Contract scope</div><div class="panel-title">Scoped assets</div><div class="panel-sub">Assets this run is scoped to: agents see their versions and deployments in run_context.assets and link findings/retests to them.</div></div><div class="panel-actions"><a class="view-all" href="#/assets">All assets ${icon('arrow-right')}</a></div></div><div id="run-assets"></div></section>`;
    view.innerHTML = `<div class="run-page">
      <div class="run-top">${backLink('#/runs', 'All runs')}<section class="panel run-head reveal" id="run-head"></section></div>
      <div class="run-stats" id="run-stats"></div>
      <div class="run-tabs" id="run-tabs" role="tablist" aria-label="Run sections"></div>
      <div class="run-tab-panels">
        <div class="run-tab-panel" data-run-panel="overview">${assetsPanel}${autoPanel}${factsPanel}</div>
        <div class="run-tab-panel" data-run-panel="plan">${intentsPanel}</div>
        <div class="run-tab-panel" data-run-panel="findings">${findingsPanel}${evidencePanel}</div>
        <div class="run-tab-panel" data-run-panel="tools">${toolsPanel}${wsPanel}</div>
        <div class="run-tab-panel" data-run-panel="transcript">${transcriptPanel}</div>
        <div class="run-tab-panel" data-run-panel="graph">${graphPanel}</div>
      </div>
    </div>`;
  }

  // ---- live updates ----
  function applyLoaded(loaded) {
    // preserve locally received events the projection may not have caught up with yet
    const prevEvents = safeArray(local.detail && local.detail.events);
    const next = { ...loaded.detail, events: safeArray(loaded.detail.events).slice() };
    const keys = new Set(next.events.map(agentEventKey));
    for (const e of prevEvents) { const k = agentEventKey(e); if (!keys.has(k)) { next.events.push(e); keys.add(k); } }
    next.events.sort((a, b) => (Number(a.id) || 0) - (Number(b.id) || 0) || (Number(a.seq) || 0) - (Number(b.seq) || 0));
    local.detail = next;
    local.evidence = loaded.evidence;
    local.graph = loaded.graph;
    if (loaded.testnets) local.testnets = safeArray(loaded.testnets);
    local.seen = new Set(next.events.map(agentEventKey));
    local.lastEventId = next.events.reduce((m, e) => Math.max(m, Number(e.id) || 0), 0);
    local.terminal = isTerminalStatus(next.run.status);
    if (!local.tab) local.tab = next.run && next.run.kind === 'autonomous' ? 'overview' : 'plan';
    if (!runTabs(next.run).some((t) => t.id === local.tab)) local.tab = runTabs(next.run)[0].id;
    // Conversation is the default when the run has hub agents (autonomous runs);
    // legacy/vector runs only have the raw event log. Runs start with no agents
    // until the planner spawns them, so keep auto-selecting until the operator
    // picks a view explicitly.
    if (!local.transcriptModeTouched) local.transcriptMode = conversationCapable() ? 'conversation' : 'events';
    if (local.transcriptMode === 'conversation' && !conversationCapable()) local.transcriptMode = 'events';
  }

  function scheduleRefresh(delay = 450) {
    if (refreshTimer) return;
    refreshTimer = setTimeout(async () => { refreshTimer = null; await refresh(); }, delay);
  }

  async function refresh() {
    if (!isCurrent(token)) return;
    if (local.loading) { local.refreshQueued = true; return; }
    local.loading = true;
    const t = q('#run-transcript');
    const nearBottom = t ? (t.scrollHeight - t.scrollTop - t.clientHeight < 64) : true;
    try {
      const loaded = await fetchAll();
      if (!isCurrent(token)) return;
      applyLoaded(loaded);
      renderAll();
      const t2 = q('#run-transcript');
      if (t2) {
        if (nearBottom || local.autoScroll) { t2.scrollTop = t2.scrollHeight; local.autoScroll = true; }
        else { local.autoScroll = false; const jump = q('#run-jump-latest'); if (jump) jump.hidden = false; }
      }
      if (local.tab === 'transcript' && local.transcriptMode === 'conversation' && !local.terminal) refreshConversation(true).catch(() => {});
    } catch { /* keep the last good state on transient refresh errors */ } finally {
      local.loading = false;
      if (local.refreshQueued) { local.refreshQueued = false; scheduleRefresh(180); }
    }
  }

  function appendTranscriptEvent(ev) {
    if (local.transcriptMode === 'conversation') return;
    const t = q('#run-transcript');
    if (!t) return;
    if (local.activeAgent !== 'all' && ev.agent_id !== local.activeAgent) return;
    const nearBottom = t.scrollHeight - t.scrollTop - t.clientHeight < 56;
    const emptyEl = t.querySelector('.transcript-empty');
    if (emptyEl) emptyEl.remove();
    const tpl = document.createElement('template');
    tpl.innerHTML = transcriptItemHTML(ev, agentNameResolver()).trim();
    const node = tpl.content.firstElementChild;
    if (node) t.appendChild(node);
    if (nearBottom || local.autoScroll) { t.scrollTop = t.scrollHeight; local.autoScroll = true; }
    else { const jump = q('#run-jump-latest'); if (jump) jump.hidden = false; }
    const meta = q('#run-transcript-meta');
    if (meta) {
      const n = transcriptEvents().length;
      meta.textContent = `${n} event${n === 1 ? '' : 's'} · ${local.activeAgent === 'all' ? 'all agents' : agentName(local.activeAgent)}`;
    }
  }

  function absorbAgentEvent(ev) {
    if (!local.detail) return false;
    if (ev.run_id && ev.run_id !== runId) return false;
    const key = agentEventKey(ev);
    if (local.seen.has(key)) return false;
    local.seen.add(key);
    if (ev.id != null) local.lastEventId = Math.max(local.lastEventId, Number(ev.id) || 0);
    // avoid duplicate if an event with the same id is already in the transcript list
    if (!local.detail.events.some((e) => agentEventKey(e) === key)) {
      local.detail.events.push(ev);
      local.detail.events.sort((a, b) => (Number(a.id) || 0) - (Number(b.id) || 0) || (Number(a.seq) || 0) - (Number(b.seq) || 0));
      const agent = findAgent(ev.agent_id);
      if (agent) agent.event_count = (Number(agent.event_count) || 0) + 1;
      renderAgentTabs();
      if (local.transcriptMode === 'conversation') {
        if (!local.terminal) scheduleConversationRefresh(300);
      } else {
        appendTranscriptEvent(ev);
      }
      renderRunStats();
    }
    return true;
  }

  async function pollEvents() {
    if (local.loadingPoll || local.loading || local.terminal) return;
    local.loadingPoll = true;
    try {
      const after = local.lastEventId || 0;
      const events = await api.get(`/api/runs/${enc(runId)}/events?after=${enc(after)}&limit=500`);
      if (!isCurrent(token)) return;
      let got = 0;
      for (const raw of safeArray(events)) {
        const ae = normalizeAgentEvent(raw);
        if (ae && absorbAgentEvent(ae)) got++;
      }
      if (got > 0) scheduleRefresh(350);
    } catch { /* transient */ } finally {
      local.loadingPoll = false;
    }
  }

  function onServerEvent(ev) {
    if (!local.detail) return;
    const rid = ev.run_id || (ev.data && ev.data.run_id) || null;
    if (rid && rid !== runId) return;
    if (local.transcriptMode === 'conversation' && local.tab === 'transcript' && ['agent_event', 'tool_call', 'tool_result', 'agent', 'run'].includes(ev.kind)) {
      scheduleConversationRefresh(ev.kind === 'run' ? 500 : 350);
    }
    if (ev.kind === 'agent_event') {
      const ae = normalizeAgentEvent(ev.data);
      if (!ae) return;
      if (ae.run_id && ae.run_id !== runId) return;
      absorbAgentEvent(ae);
      if (['spawned', 'plan', 'finding', 'fact', 'completed', 'failed', 'cancelled', 'pause_requested', 'resumed', 'error'].includes(ae.kind)) {
        scheduleRefresh(ae.kind === 'completed' || ae.kind === 'failed' || ae.kind === 'cancelled' ? 350 : 550);
      }
      return;
    }
    if (['run', 'intent', 'finding', 'evidence', 'graph', 'goal', 'constraint', 'approval', 'tool_call', 'tool_result', 'agent'].includes(ev.kind)) {
      scheduleRefresh(450);
    }
  }

  // ---- steer composer actions ------------------------------------------------
  function setSteerFeedback(kind, text) {
    const fb = q('#run-steer-feedback');
    if (!fb) return;
    if (!text) { fb.hidden = true; fb.className = 'steer-feedback'; fb.innerHTML = ''; return; }
    fb.hidden = false;
    fb.className = `steer-feedback steer-feedback--${kind || 'info'}`;
    fb.innerHTML = `${icon(kind === 'error' ? 'alert' : kind === 'success' ? 'check' : 'info')}<span>${esc(text)}</span>`;
  }

  async function sendSteer() {
    const input = q('#run-steer-message');
    const targetSel = q('#run-steer-target');
    if (!input || !local.detail || local.steerBusy || local.terminal) return;
    const message = String(input.value || '').trim();
    if (!message) {
      setSteerFeedback('error', 'Write a steering message first.');
      input.focus();
      return;
    }
    const agentId = targetSel && targetSel.value ? targetSel.value : null;
    local.steerBusy = true;
    const send = q('#run-steer-send');
    if (send) send.disabled = true;
    setSteerFeedback('info', 'Sending steering message…');
    try {
      const body = { message };
      if (agentId) body.agent_id = agentId;
      const res = await api.post(`/api/runs/${enc(runId)}/steer`, body);
      input.value = '';
      local.steerBusy = false;
      setSteerFeedback('success', (res && res.message) || 'Steering message sent.');
      toast({ type: 'success', title: 'Steering message sent', message: (res && res.message) || '', timeout: 4000 });
      renderSteerBox();
      scheduleRefresh(350);
      if (local.transcriptMode === 'conversation') {
        setTimeout(() => { if (isCurrent(token)) refreshConversation(true, 0).catch(() => {}); }, 700);
      }
    } catch (err) {
      local.steerBusy = false;
      setSteerFeedback('error', (err && err.message) || 'Could not send the steering message.');
      renderSteerBox();
    }
  }

  // ---- actions ----
  async function doAction(btn, action, label) {
    await withBusy(btn, label, async () => {
      try {
        const res = await api.postNoBody(`/api/runs/${enc(runId)}/${action}`);
        const msg = String((res && res.message) || '');
        const titles = { pause: 'Pause requested', resume: 'Run resumed', cancel: 'Run cancelled' };
        let title = titles[action] || 'Run updated';
        let type = action === 'resume' ? 'success' : 'info';
        if (action === 'resume' && /remains frozen/i.test(msg)) { title = 'Resume requested — run stays frozen'; type = 'warning'; }
        toast({ type, title, message: msg || (res && res.status) || '' });
        await refresh();
        refreshShell();
      } catch (err) {
        toast({ type: 'error', title: `Could not ${action} run`, message: err.message });
      }
    });
  }

  function bindRunPage() {
    const pageEl = q('.run-page');
    if (!pageEl) return;
    const onClick = async (e) => {
      const tab = e.target.closest('[data-agent-tab], [data-session-id]');
      if (tab) {
        local.activeAgent = tab.getAttribute('data-agent-tab') || tab.getAttribute('data-session-id') || 'all';
        local.autoScroll = true;
        if (local.transcriptMode === 'conversation') {
          const aid = conversationAgentId();
          if (aid) local.activeAgent = aid;
        }
        renderRunAgents();
        if (local.transcriptMode === 'conversation') refreshConversation(!local.terminal).catch(() => {});
        return;
      }
      const modeBtn = e.target.closest('[data-transcript-mode]');
      if (modeBtn) {
        const mode = modeBtn.getAttribute('data-transcript-mode') || 'events';
        if (modeBtn.disabled || mode === local.transcriptMode) return;
        if (mode === 'conversation' && !conversationCapable()) return;
        local.transcriptMode = mode;
        local.transcriptModeTouched = true;
        local.autoScroll = true;
        if (mode === 'events') local.activeAgent = 'all';
        else { const aid = conversationAgentId(); if (aid) local.activeAgent = aid; }
        local.convRenderSig = '';
        renderRunAgents();
        if (mode === 'conversation') refreshConversation(!local.terminal).catch(() => {});
        return;
      }
      if (e.target.closest('[data-conv-retry]')) { await refreshConversation(true, 0); return; }
      const moreBtn = e.target.closest('[data-conv-more]');
      if (moreBtn) {
        const key = moreBtn.getAttribute('data-conv-more') || '';
        if (!key) return;
        local.convMore.add(key);
        const details = moreBtn.closest('details[data-conv-key]');
        const body = details ? details.querySelector(':scope > .conv-call-body') : null;
        if (body) { body.innerHTML = conversationCallBodyHTML(key); body.setAttribute('data-filled', '1'); }
        return;
      }
      if (e.target.closest('#run-jump-latest')) {
        const t = q('#run-transcript');
        if (t) { t.scrollTop = t.scrollHeight; local.autoScroll = true; }
        const jump = q('#run-jump-latest'); if (jump) jump.hidden = true;
        return;
      }
      const runTab = e.target.closest('[data-run-tab]');
      if (runTab) { await setRunTab(runTab.getAttribute('data-run-tab') || 'overview'); return; }
      if (e.target.closest('[data-ws-refresh]')) { await loadWorkspace(true); return; }
      const wsFile = e.target.closest('[data-ws-file]');
      if (wsFile) { await loadWsFile(wsFile.getAttribute('data-ws-file')); return; }
      const apprBtn = e.target.closest('[data-approval]');
      if (apprBtn) {
        const approvalId = apprBtn.getAttribute('data-approval');
        const approved = apprBtn.getAttribute('data-approve') === 'true';
        await withBusy(apprBtn, approved ? 'Approving…' : 'Denying…', async () => {
          try {
            await api.post(`/api/runs/${enc(runId)}/approvals/${enc(approvalId)}`, { approved, note: approved ? 'approved via UI' : 'denied via UI' });
            toast({ type: approved ? 'success' : 'info', title: approved ? 'Approval granted' : 'Approval denied' });
            await refresh();
          } catch (err) { toast({ type: 'error', title: 'Could not decide approval', message: err.message }); }
        });
        return;
      }
      const btn = e.target.closest('[data-run-action]');
      if (!btn) return;
      const action = btn.getAttribute('data-run-action');
      const run = local.detail && local.detail.run;
      if (!run) return;
      if (action === 'steer') {
        // The header shortcut opens the Transcript tab and focuses the native composer below
        // the transcript (no browser prompt).
        await setRunTab('transcript');
        renderSteerBox();
        const box = q('#run-steer-box');
        if (box && !box.hidden) {
          box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
          const ta = q('#run-steer-message');
          if (ta && !ta.disabled) ta.focus({ preventScroll: true });
          const send = q('#run-steer-send');
          if (send && !ta?.disabled && !String(ta?.value || '').trim()) setSteerFeedback('info', 'Write a steering message for the planner (default) or a chosen agent, then press Enter or Send.');
        } else {
          toast({ type: 'error', title: 'Steering unavailable', message: 'This run cannot be steered right now.' });
        }
        return;
      }
      if (action === 'add-tokens') { openAddTokensModal(run, () => { refresh(); }); return; }
      if (action === 'extend-wall') { openExtendWallModal(run, () => { refresh(); }); return; }
      if (action === 'upgrade-agents') {
        // Operator fallback for a hot cluster change: move outdated agent trees onto the
        // current cluster version (history copied, old agents superseded). The backend also
        // auto-upgrades on restart recovery and token/wall grants for active runs.
        await withBusy(btn, 'Upgrading…', async () => {
          try {
            const res = await api.post(`/api/runs/${enc(run.id)}/upgrade`, {});
            toast({ type: 'success', title: 'Agents upgraded', message: (res && res.message) || '' });
            await refresh();
          } catch (err) {
            toast({ type: 'error', title: 'Could not upgrade agents', message: err.message || 'Unknown error' });
          }
        });
        return;
      }
      if (action === 'pause') { await doAction(btn, 'pause', 'Pausing…'); return; }
      if (action === 'resume') { await doAction(btn, 'resume', 'Resuming…'); return; }
      if (action === 'cancel') {
        const ok = await confirmDialog({ kicker: 'CANCEL RUN', title: 'Cancel this run?', message: 'Running workers are signalled to stop. Finished intents keep their findings and evidence; pending intents are left unfinished.', confirmLabel: 'Cancel run', cancelLabel: 'Keep running', danger: true });
        if (!ok) return;
        await doAction(btn, 'cancel', 'Cancelling…');
        return;
      }
      if (action === 'fork') { openForkModal(run); return; }
      if (action === 'report') { openReportModal({ runId: run.id, runGoal: run.goal }); }
    };
    pageEl.addEventListener('click', onClick);
    // Mobile session selector (desktop uses the sessions sidebar; the select is hidden there).
    const sessionSelect = q('#run-session-select');
    const onSessionSelect = () => {
      if (!sessionSelect) return;
      local.activeAgent = sessionSelect.value || 'all';
      local.autoScroll = true;
      renderRunAgents();
      if (local.transcriptMode === 'conversation') refreshConversation(!local.terminal).catch(() => {});
    };
    if (sessionSelect) sessionSelect.addEventListener('change', onSessionSelect);
    // Steer composer: Enter sends, Shift+Enter adds a newline; the Send button mirrors it.
    const steerInput = q('#run-steer-message');
    const steerSend = q('#run-steer-send');
    const onSteerSend = () => { sendSteer(); };
    const onSteerKey = (e) => {
      if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); sendSteer(); }
    };
    const onSteerInput = () => {
      setSteerFeedback('', '');
      const send = q('#run-steer-send');
      if (send) send.disabled = local.terminal || local.steerBusy === true || !String((steerInput && steerInput.value) || '').trim();
    };
    if (steerSend) steerSend.addEventListener('click', onSteerSend);
    if (steerInput) { steerInput.addEventListener('keydown', onSteerKey); steerInput.addEventListener('input', onSteerInput); }
    cleanupFns.push(() => {
      if (sessionSelect) sessionSelect.removeEventListener('change', onSessionSelect);
      if (steerSend) steerSend.removeEventListener('click', onSteerSend);
      if (steerInput) { steerInput.removeEventListener('keydown', onSteerKey); steerInput.removeEventListener('input', onSteerInput); }
    });
    // Lazy-fill expanded tool-call bodies and remember open cards across re-renders.
    const onToggle = (e) => {
      const d = e.target;
      if (!d || d.tagName !== 'DETAILS' || !d.hasAttribute('data-conv-key')) return;
      const key = d.getAttribute('data-conv-key') || '';
      if (!key) return;
      if (d.open) {
        local.convOpen.add(key);
        if (d.classList.contains('conv-call')) {
          const body = d.querySelector(':scope > .conv-call-body');
          if (body && body.getAttribute('data-filled') !== '1') {
            body.innerHTML = conversationCallBodyHTML(key);
            body.setAttribute('data-filled', '1');
          }
        }
      } else {
        local.convOpen.delete(key);
      }
    };
    pageEl.addEventListener('toggle', onToggle, true);
    const t = q('#run-transcript');
    const onScroll = () => {
      if (!t) return;
      const near = t.scrollHeight - t.scrollTop - t.clientHeight < 56;
      local.autoScroll = near;
      const jump = q('#run-jump-latest');
      if (jump) jump.hidden = near || t.scrollHeight <= t.clientHeight + 4;
    };
    if (t) t.addEventListener('scroll', onScroll, { passive: true });
    const onVis = () => {
      if (document.hidden || !isCurrent(token) || local.terminal) return;
      refresh();
      if (local.tab === 'transcript' && local.transcriptMode === 'conversation') refreshConversation(true).catch(() => {});
    };
    document.addEventListener('visibilitychange', onVis);
    cleanupFns.push(() => { pageEl.removeEventListener('click', onClick); pageEl.removeEventListener('toggle', onToggle, true); if (t) t.removeEventListener('scroll', onScroll); document.removeEventListener('visibilitychange', onVis); });
  }

  // ---- initial load ----
  let initial;
  try {
    initial = await fetchAll();
  } catch (err) {
    if (!isCurrent(token)) return;
    view.innerHTML = `${backLink('#/runs', 'All runs')}<div class="panel">${errorState(err, { title: 'Could not load this run', hint: 'It may have been removed, or the API server is still starting.' })}</div>`;
    bindRetry(view, () => renderRoute());
    return;
  }
  if (!isCurrent(token)) return;
  applyLoaded(initial);
  renderShell();
  renderAll();
  bindRunPage();
  if (local.transcriptMode === 'conversation') refreshConversation(false).catch(() => {});
  state.pageEventHandler = onServerEvent;

  syncTimer = setInterval(async () => {
    if (!isCurrent(token) || document.hidden || !local.detail) return;
    updateLiveIndicator();
    if (local.terminal) return;
    local.syncTick++;
    if (!state.sse.connected) await pollEvents();
    if (local.syncTick % 2 === 0 || !state.sse.connected) await refresh();
    if (local.tab === 'transcript' && local.transcriptMode === 'conversation' && !local.terminal) refreshConversation(true).catch(() => {});
  }, 1700);
  onLeave(() => {
    if (syncTimer) clearInterval(syncTimer);
    if (refreshTimer) clearTimeout(refreshTimer);
    if (convTimer) clearTimeout(convTimer);
    for (const fn of cleanupFns) { try { fn(); } catch { /* noop */ } }
    cleanupFns = [];
  });
}


// ---------------------------------------------------------------------------
// 6h. Findings list + finding detail
// ---------------------------------------------------------------------------

function findingMatches(f, filters) {
  const needle = String(filters.q || '').trim().toLowerCase();
  if (filters.severity !== 'all' && f.severity !== filters.severity) return false;
  if (filters.cls !== 'all' && f.class !== filters.cls) return false;
  if (filters.status !== 'all' && f.status !== filters.status) return false;
  if (!needle) return true;
  const hay = [f.id, f.code, f.title, f.summary, f.root_cause, f.target, f.remediation, classLabel(f.class), ...(f.tags || [])].join(' ').toLowerCase();
  return needle.split(/\s+/).every((part) => hay.includes(part));
}

function findingCardHTML(f, q, selected = false) {
  const sev = SEVERITIES.includes(f.severity) ? f.severity : 'info';
  const id = String(f.id || '');
  const label = f.code || f.title || id;
  return `<div class="finding-card sev-${sev}${selected ? ' is-selected' : ''}">
    <span class="fc-stripe" aria-hidden="true"></span>
    <label class="fc-pick" title="Select for ZIP export">
      <input class="findings-pick" type="checkbox" data-finding-select="${esc(id)}"${selected ? ' checked' : ''} aria-label="Select finding ${esc(label)} for ZIP export">
    </label>
    <a class="fc-body" href="#/findings/${enc(id)}">
      <span class="fc-top">${sevBadge(f.severity)} ${f.code ? `<span class="code-chip">${esc(f.code)}</span>` : ''} ${classChip(f.class)} ${findingStatusPill(f.status)}</span>
      ${safeArray(f.asset_ids).length ? `<span class="fc-assets">${assetChipsForIds(f.asset_ids, { link: false })}</span>` : ''}
      <span class="fc-title">${highlight(f.title || f.id, q)}</span>
      <span class="fc-summary">${f.summary ? highlight(f.summary, q) : 'No summary recorded.'}</span>
      <span class="fc-foot">
        <span class="fc-meta">${icon('crosshair')} ${esc(truncate(f.target || 'unknown target', 34))}</span>
        <span class="fc-meta">${icon('archive')} ${safeArray(f.evidence_ids).length} evidence</span>
        <span class="fc-meta">${icon('spark')} ${esc(f.confidence || '—')} confidence</span>
        <span class="spacer"></span>
        <span class="fc-meta" title="${esc(f.updated_at || f.created_at || '')}">${esc(timeAgo(f.updated_at || f.created_at))}</span>
        <span class="fc-arrow">${icon('chevron-right')}</span>
      </span>
    </a>
    <a class="fc-md" href="/api/findings/${enc(id)}/export" title="Export this finding as Markdown" aria-label="Export finding ${esc(label)} as Markdown">${icon('download')}<span>MD</span></a>
  </div>`;
}

function findingRowHTML(f, q, selected = false) {
  const id = String(f.id || '');
  const label = f.code || f.title || id;
  return `<tr class="${selected ? 'is-selected' : ''}">
    <td class="td-pick"><input class="findings-pick" type="checkbox" data-finding-select="${esc(id)}"${selected ? ' checked' : ''} aria-label="Select finding ${esc(label)} for ZIP export"></td>
    <td>${sevBadge(f.severity)}</td>
    <td><a class="t-title" href="#/findings/${enc(f.id)}">${highlight(f.title || f.id, q)}</a><div class="t-target">${esc(f.target || 'unknown target')}</div>${safeArray(f.asset_ids).length ? `<div class="t-assets">${assetChipsForIds(f.asset_ids)}</div>` : ''}</td>
    <td>${f.code ? `<span class="t-code">${esc(f.code)}</span>` : '<span class="dim">—</span>'}</td>
    <td>${classChip(f.class)}</td>
    <td>${findingStatusPill(f.status)}</td>
    <td><span class="mono" style="font-size:10px;color:var(--muted)">${esc(f.confidence || '—')}</span></td>
    <td><span class="mono" style="font-size:10px">${safeArray(f.evidence_ids).length}</span></td>
    <td><span class="nowrap mono" style="font-size:10px;color:var(--muted)" title="${esc(f.updated_at || '')}">${esc(timeAgo(f.updated_at || f.created_at))}</span></td>
    <td class="td-export"><a class="icon-btn" href="/api/findings/${enc(id)}/export" title="Export this finding as Markdown" aria-label="Export finding ${esc(label)} as Markdown">${icon('download')}</a></td>
  </tr>`;
}

async function pageFindings(view, token) {
  const q = (sel) => view.querySelector(sel);
  const filters = {
    q: state.route.query.q || '',
    severity: SEVERITIES.includes(state.route.query.severity) ? state.route.query.severity : 'all',
    cls: state.route.query.class || 'all',
    status: FINDING_STATUSES.includes(state.route.query.status) ? state.route.query.status : 'all',
  };
  let all = [];
  let classKeys = Object.keys(CLASS_META);

  view.innerHTML = `${pageHead({
    kicker: 'FINDINGS',
    title: 'Findings',
    sub: 'Evidence-backed vulnerabilities proven against real Freenet contracts. Every finding carries root cause, exploit steps, target, remediation and links to content-addressed evidence.',
    actions: `<button class="btn btn-sm btn-secondary" type="button" id="findings-refresh-btn">${icon('refresh')} Refresh</button><a class="btn btn-sm btn-ghost" href="#/vectors">${icon('crosshair')} Attack Lab</a>`,
  })}
  <div class="filter-bar reveal">
    <div class="filter-search">${icon('search')}<input class="input" id="findings-search" type="search" placeholder="Search title, code, target, summary…" aria-label="Search findings" value="${esc(filters.q)}" autocomplete="off" spellcheck="false"></div>
    <select class="select filter-select" id="findings-class" aria-label="Filter by vector class"></select>
    <select class="select filter-select" id="findings-status" aria-label="Filter by triage status"><option value="all">All statuses</option>${FINDING_STATUSES.map((s) => `<option value="${s}"${filters.status === s ? ' selected' : ''}>${esc(FINDING_STATUS_META[s].label)}</option>`).join('')}</select>
    <span class="spacer" style="flex:1"></span>
    <span class="result-count" id="findings-count" aria-live="polite">loading…</span>
    <div class="view-toggle" role="group" aria-label="View mode">
      <button type="button" data-findings-view="cards" class="${state.findingsView === 'cards' ? 'is-active' : ''}" title="Card view" aria-label="Card view">${icon('layout')}</button>
      <button type="button" data-findings-view="table" class="${state.findingsView === 'table' ? 'is-active' : ''}" title="Table view" aria-label="Table view">${icon('list')}</button>
    </div>
  </div>
  <div class="chips-scroll reveal" id="findings-sev-chips" style="margin-bottom:10px" role="group" aria-label="Filter by severity"></div>
  <div class="findings-bulk reveal" id="findings-bulk">
    <label class="findings-bulk-all"><input class="findings-pick" type="checkbox" id="findings-select-all" data-findings-select-all><span>Select all visible</span></label>
    <span class="findings-bulk-count" id="findings-sel-count" aria-live="polite">0 selected</span>
    <span class="findings-bulk-hint">Each selected finding becomes its own Markdown file in one ZIP.</span>
    <span class="spacer"></span>
    <button class="btn btn-sm btn-ghost" type="button" id="findings-clear-sel" disabled>${icon('x')} Clear</button>
    <button class="btn btn-sm btn-primary" type="button" id="findings-zip-btn" disabled title="Select one or more findings to export as Markdown in a ZIP">${icon('download')} Export ZIP of MD</button>
  </div>
  <div id="findings-body"><div class="sk-grid" style="grid-template-columns:repeat(auto-fill,minmax(400px,1fr))">${Array.from({ length: 4 }, () => '<div class="sk" style="height:132px;border-radius:13px"></div>').join('')}</div></div>`;

  const searchInput = q('#findings-search');
  const classSel = q('#findings-class');
  const statusSel = q('#findings-status');
  const chipsEl = q('#findings-sev-chips');
  const bodyEl = q('#findings-body');
  const countEl = q('#findings-count');
  const bulkEl = q('#findings-bulk');
  const bulkCountEl = q('#findings-sel-count');
  const bulkClearBtn = q('#findings-clear-sel');
  const zipBtn = q('#findings-zip-btn');
  const selected = new Set();
  let exporting = false;

  function renderClassOptions() {
    const present = new Set(all.map((f) => f.class));
    const keys = classKeys.filter((k) => present.has(k));
    for (const k of present) if (!keys.includes(k)) keys.push(k);
    if (filters.cls !== 'all' && !keys.includes(filters.cls)) filters.cls = 'all';
    classSel.innerHTML = `<option value="all">All classes</option>` + keys.map((k) => `<option value="${esc(k)}"${filters.cls === k ? ' selected' : ''}>${esc(classLabel(k))}</option>`).join('');
    classSel.value = filters.cls;
  }

  function renderChips() {
    const counts = {};
    for (const f of all) counts[f.severity] = (counts[f.severity] || 0) + 1;
    const chips = [{ key: 'all', label: 'All severities', count: all.length, color: null }].concat(SEVERITIES.filter((s) => counts[s] || s !== 'info').map((s) => ({ key: s, label: SEV_META[s].label, count: counts[s] || 0, color: SEV_META[s].color })));
    chipsEl.innerHTML = chips.map((c) => `<button class="chip${filters.severity === c.key ? ' is-active' : ''}" type="button" data-findings-sev="${c.key}" aria-pressed="${filters.severity === c.key}">${c.color ? `<span class="sev-swatch" style="background:${c.color}"></span>` : ''}<span>${esc(c.label)}</span><span class="chip-count">${c.count}</span></button>`).join('');
  }

  function filteredItems() {
    return all
      .filter((f) => findingMatches(f, filters))
      .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || String(b.updated_at || b.created_at || '').localeCompare(String(a.updated_at || a.created_at || '')));
  }

  // Keep the bulk bar, the table header "select all" and every row/card
  // checkbox in sync with `selected` (the source of truth across re-renders).
  function syncBulk(items) {
    const list = items || filteredItems();
    const visibleIds = new Set(list.map((f) => f.id));
    const shownSelected = [...selected].filter((id) => visibleIds.has(id)).length;
    const hiddenSelected = selected.size - shownSelected;
    const allChecked = list.length > 0 && shownSelected === list.length;
    view.querySelectorAll('[data-findings-select-all]').forEach((cb) => {
      cb.checked = allChecked;
      cb.indeterminate = shownSelected > 0 && shownSelected < list.length;
      cb.disabled = list.length === 0;
      cb.setAttribute('aria-label', allChecked ? 'Clear selection of visible findings' : 'Select all visible findings');
    });
    if (bulkCountEl) bulkCountEl.textContent = selected.size
      ? `${selected.size} selected${hiddenSelected ? ` · ${hiddenSelected} outside current filters` : ''}`
      : '0 selected';
    if (bulkClearBtn) bulkClearBtn.disabled = selected.size === 0 || exporting;
    if (zipBtn) {
      zipBtn.disabled = selected.size === 0 || exporting;
      zipBtn.title = selected.size
        ? `Download ${selected.size} finding${selected.size === 1 ? '' : 's'} as ${selected.size === 1 ? 'a Markdown file' : 'Markdown files'} in one ZIP`
        : 'Select one or more findings to export as Markdown in a ZIP';
    }
    bodyEl.querySelectorAll('[data-finding-select]').forEach((cb) => {
      const on = selected.has(cb.getAttribute('data-finding-select'));
      cb.checked = on;
      const host = cb.closest('.finding-card, tr');
      if (host) host.classList.toggle('is-selected', on);
    });
  }

  function renderBody() {
    const items = filteredItems();
    countEl.textContent = `${items.length} of ${all.length} finding${all.length === 1 ? '' : 's'}`;
    if (!all.length) {
      bodyEl.innerHTML = `<div class="panel">${emptyState({ iconName: 'shield', title: 'No findings recorded yet', text: 'Run an exploit vector from the Attack Lab or launch an agent run. Proven exploits become findings with root cause, exploit steps and evidence here.', actions: [{ label: 'Open Attack Lab', href: '#/vectors', icon: 'crosshair' }, { label: 'New agent run', variant: 'btn-secondary', icon: 'plus', attrs: 'data-findings-newrun' }] })}</div>`;
    } else if (!items.length) {
      bodyEl.innerHTML = `<div class="panel">${emptyState({ iconName: 'filter', title: 'No findings match these filters', text: 'Try a broader search, another severity or clear the filters to see every finding.', actions: [{ label: 'Clear filters', icon: 'x', attrs: 'data-findings-clear' }], inline: true })}</div>`;
    } else if (state.findingsView === 'table') {
      bodyEl.innerHTML = `<div class="panel panel--flush reveal"><div class="table-wrap"><table class="data finding-table">
        <thead><tr><th class="th-pick"><input class="findings-pick" type="checkbox" data-findings-select-all aria-label="Select all visible findings"></th><th>Severity</th><th>Finding</th><th>Code</th><th>Class</th><th>Status</th><th>Conf.</th><th>Evid.</th><th>Updated</th><th class="th-export">Export</th></tr></thead>
        <tbody>${items.map((f) => findingRowHTML(f, filters.q, selected.has(f.id))).join('')}</tbody>
      </table></div></div>`;
    } else {
      bodyEl.innerHTML = `<div class="finding-cards reveal">${items.map((f) => findingCardHTML(f, filters.q, selected.has(f.id))).join('')}</div>`;
    }
    syncBulk(items);
  }

  async function load() {
    try {
      const [findings] = await Promise.all([api.get('/api/findings'), loadAssetIndex().catch(() => ({}))]);
      if (!isCurrent(token)) return;
      all = safeArray(findings);
      const liveIds = new Set(all.map((f) => f.id));
      for (const id of [...selected]) if (!liveIds.has(id)) selected.delete(id);
      renderClassOptions();
      renderChips();
      renderBody();
    } catch (err) {
      if (!isCurrent(token)) return;
      all = [];
      bodyEl.innerHTML = `<div class="panel">${errorState(err, { title: 'Could not load findings', hint: 'The API server may still be starting.' })}</div>`;
      bindRetry(bodyEl, () => load());
      countEl.textContent = '—';
      syncBulk([]);
    }
  }

  // ---- multi-select + ZIP export -------------------------------------------
  function onSelectionChange(e) {
    const toggleAll = e.target.closest('[data-findings-select-all]');
    if (toggleAll) {
      const items = filteredItems();
      if (toggleAll.checked) items.forEach((f) => selected.add(f.id));
      else items.forEach((f) => selected.delete(f.id));
      renderBody();
      return;
    }
    const cb = e.target.closest('[data-finding-select]');
    if (!cb) return;
    const id = cb.getAttribute('data-finding-select') || '';
    if (!id) return;
    if (cb.checked) selected.add(id); else selected.delete(id);
    const host = cb.closest('.finding-card, tr');
    if (host) host.classList.toggle('is-selected', cb.checked);
    syncBulk();
  }

  bulkEl.addEventListener('change', onSelectionChange);
  bodyEl.addEventListener('change', onSelectionChange);
  bulkClearBtn.addEventListener('click', () => { selected.clear(); renderBody(); });
  zipBtn.addEventListener('click', async () => {
    if (exporting || selected.size === 0) return;
    exporting = true;
    syncBulk();
    try {
      const result = await withBusy(zipBtn, 'Building ZIP…', async () => {
        const ids = Array.from(selected);
        let res;
        try {
          res = await fetch('/api/findings/export', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/zip' },
            body: JSON.stringify({ ids }),
          });
        } catch {
          throw new ApiError('Could not reach the server for the ZIP export', 0, '/api/findings/export');
        }
        if (!res.ok) {
          let msg = `${res.status} ${res.statusText || 'Export failed'}`;
          try { const j = await res.json(); if (j && j.error) msg = j.error; } catch { /* ignore */ }
          throw new ApiError(msg, res.status, '/api/findings/export');
        }
        const blob = await res.blob();
        const filename = filenameFromDisposition(res.headers.get('Content-Disposition')) || `loophole-findings-${ids.length}.zip`;
        downloadBlob(blob, filename);
        return { count: ids.length, filename, size: blob.size };
      });
      if (result) toast({ type: 'success', title: 'ZIP export ready', message: `${result.count} finding${result.count === 1 ? '' : 's'} · ${result.filename} · ${fmtBytes(result.size)}`, timeout: 5500, iconName: 'download' });
    } catch (err) {
      toast({ type: 'error', title: 'Could not export selected findings', message: err.message || 'Unknown error' });
    } finally {
      exporting = false;
      if (isCurrent(token)) syncBulk();
    }
  });

  // bindings
  searchInput.addEventListener('input', debounce(() => { filters.q = searchInput.value; renderBody(); }, 120));
  classSel.addEventListener('change', () => { filters.cls = classSel.value; renderBody(); });
  statusSel.addEventListener('change', () => { filters.status = statusSel.value; renderBody(); });
  chipsEl.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-findings-sev]');
    if (!btn) return;
    filters.severity = btn.getAttribute('data-findings-sev') || 'all';
    renderChips();
    renderBody();
  });
  view.querySelectorAll('[data-findings-view]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.findingsView = btn.getAttribute('data-findings-view') === 'table' ? 'table' : 'cards';
      storeSet('loophole.findingsView', state.findingsView);
      view.querySelectorAll('[data-findings-view]').forEach((b) => b.classList.toggle('is-active', b === btn));
      renderBody();
    });
  });
  bodyEl.addEventListener('click', (e) => {
    if (e.target.closest('[data-findings-newrun]')) { e.preventDefault(); openCreateRunModal(); }
    else if (e.target.closest('[data-findings-clear]')) {
      filters.q = ''; filters.severity = 'all'; filters.cls = 'all'; filters.status = 'all';
      searchInput.value = ''; statusSel.value = 'all'; classSel.value = 'all';
      renderChips(); renderBody();
    }
  });
  q('#findings-refresh-btn').addEventListener('click', async (e) => {
    await withBusy(e.currentTarget, 'Refreshing…', async () => { await load(); refreshShell(); });
  });

  const reloadSoon = debounce(() => { if (isCurrent(token)) load(); }, 550);
  state.pageEventHandler = (ev) => { if (ev.kind === 'finding') reloadSoon(); };
  onLeave(() => reloadSoon.cancel());

  await load();
}

// ---- finding detail --------------------------------------------------------

function findingExtras(f) {
  const d = asObject(f.details);
  const r = asObject(d.result);
  const obs = [...safeArray(r.observations), ...safeArray(d.observations)];
  const facts = [...safeArray(r.facts), ...safeArray(d.facts)];
  return { obs: Array.from(new Set(obs.filter(Boolean))), facts: Array.from(new Set(facts.filter(Boolean))) };
}

function evidenceGalleryHTML(evidence) {
  if (!evidence.length) {
    return emptyState({ iconName: 'archive', title: 'No evidence linked', text: 'This finding was recorded without evidence rows attached. Check the evidence table for blobs from the same run.', actions: [{ label: 'Open evidence', href: '#/evidence', variant: 'btn-secondary', icon: 'archive' }], inline: true });
  }
  return `<div class="ev-gallery">${evidence.map((e) => {
    const km = evidenceKind(e.kind);
    return `<div class="ev-card ek-${esc(e.kind || 'file')}">
      <div class="ev-card-kind">${icon(km.icon)}</div>
      <div class="ev-card-main">
        <div class="ev-card-top">${evidenceKindPill(e.kind)}<span class="ev-card-label">${esc(e.label || km.label)}</span></div>
        <div class="ev-card-meta">
          <span>${esc(e.content_type || 'application/octet-stream')}</span><span>·</span><span>${esc(fmtBytes(e.size))}</span>
          <span class="ev-sha">${icon('hash')} ${esc(shortId(e.sha256 || '', 16))}${e.sha256 ? copyBtn(e.sha256, 'Copy blake3 hash') : ''}</span>
          <span>·</span><span>${esc(timeAgo(e.created_at))}</span>
        </div>
        <div class="ev-card-actions">${evidenceInspectButton(e)} ${evidenceDownloadLink(e)}${e.run_id ? `<a class="btn btn-xs btn-ghost" href="#/runs/${enc(e.run_id)}">${icon('activity')} Run</a>` : ''}</div>
      </div>
    </div>`;
  }).join('')}</div>`;
}

async function pageFindingDetail(view, token, findingId) {
  const q = (sel) => view.querySelector(sel);
  if (!findingId) { view.innerHTML = `<div class="panel">${errorState(new Error('No finding id in the URL'), { title: 'Missing finding id', retry: false })}</div>`; return; }
  view.innerHTML = `${backLink('#/findings', 'All findings')}<div class="sk sk-panel" style="height:170px;margin-bottom:14px;border-radius:18px"></div><div class="fd-grid"><div class="fd-main"><div class="sk sk-tall"></div><div class="sk sk-panel" style="height:220px"></div></div><div class="fd-side"><div class="sk sk-panel" style="height:280px"></div></div></div>`;

  let finding = null;
  let evidence = [];
  let relatedVector = null;
  let findingAssets = [];
  let retests = [];
  let loadSeq = 0;

  async function fetchFinding() {
    const res = await api.get(`/api/findings/${enc(findingId)}`);
    let f; let ev;
    if (res && res.finding && typeof res.finding === 'object') { f = res.finding; ev = safeArray(res.evidence); }
    else { f = res; ev = safeArray(res && res.evidence); }
    if (!f || typeof f !== 'object' || !f.id) throw new ApiError('Finding not found', 404, `/api/findings/${findingId}`);
    if (!ev.length) {
      const evAll = await api.get('/api/evidence').catch(() => []);
      const ids = new Set(safeArray(f.evidence_ids));
      ev = safeArray(evAll).filter((e) => e.finding_id === f.id || ids.has(e.id));
    }
    let vec = null;
    if (f.vector_id) {
      const vecs = await api.get('/api/vectors').catch(() => []);
      vec = safeArray(vecs).find((v) => v.id === f.vector_id) || null;
    }
    let fassets = [];
    let rts = [];
    if (res && res.finding && typeof res.finding === 'object') {
      fassets = safeArray(res.assets);
      rts = safeArray(res.retests);
    }
    await loadAssetIndex().catch(() => ({}));
    return { finding: f, evidence: ev, vector: vec, assets: fassets, retests: rts };
  }

  // ---- code artifacts panel (lazy; never blocks the finding page) ----
  let findingArtifacts = [];
  let findingArtifactsTotal = 0;
  let findingArtifactsSeq = 0;
  function bindFindingArtifactRefreshButtons(root) {
    Array.from((root || view).querySelectorAll('[data-finding-artifact-refresh]')).forEach((b) => b.addEventListener('click', (e) => { e.preventDefault(); loadFindingArtifacts(); }));
  }
  function renderFindingArtifactsPanel() {
    const f = finding;
    const host = view.querySelector('#fd-artifacts-body');
    const countEl = view.querySelector('#fd-artifacts-count');
    if (countEl) countEl.textContent = `${fmtNum(findingArtifacts.length)}${findingArtifactsTotal > findingArtifacts.length ? ` of ${fmtNum(findingArtifactsTotal)}` : ''}`;
    if (!host || !f) return;
    if (!findingArtifacts.length) {
      host.innerHTML = emptyState({ iconName: 'code', title: 'No code artifacts linked yet', text: 'Attach the PoC, patch, decompiled code or notes that reproduce or fix this finding. Each artifact keeps immutable versions, a file tree and a ZIP download.', actions: [{ label: 'New artifact', icon: 'plus', href: `#/code-artifacts?new=1&finding_id=${enc(f.id)}` }, { label: 'Browse library', icon: 'code', variant: 'btn-secondary', href: `#/code-artifacts?finding_id=${enc(f.id)}` }], inline: true });
      return;
    }
    host.innerHTML = codeArtifactPanelRowsHTML(findingArtifacts);
  }
  async function loadFindingArtifacts() {
    const seq = ++findingArtifactsSeq;
    const f = finding;
    const fid = (f && f.id) || findingId;
    if (!fid) return;
    try {
      const res = await api.get(codeArtifactListPath({ finding_id: fid, limit: 200 }));
      if (seq !== findingArtifactsSeq || !isCurrent(token)) return;
      const norm = normalizeArtifactList(res);
      findingArtifacts = norm.artifacts;
      findingArtifactsTotal = norm.total;
      renderFindingArtifactsPanel();
    } catch (err) {
      if (seq !== findingArtifactsSeq || !isCurrent(token)) return;
      const host = view.querySelector('#fd-artifacts-body');
      const countEl = view.querySelector('#fd-artifacts-count');
      if (countEl) countEl.textContent = '—';
      if (!host) return;
      host.innerHTML = `<div class="empty empty--inline"><div class="empty-icon">${icon('code')}</div><div class="empty-title">Could not load code artifacts</div><p class="empty-text">${esc(err.message || 'Unknown error')}</p><div class="empty-actions"><button class="btn btn-xs btn-secondary" type="button" data-finding-artifact-refresh>${icon('refresh')} Retry</button></div></div>`;
      bindFindingArtifactRefreshButtons(host);
    }
  }
  const findingArtifactsSoon = debounce(() => { if (isCurrent(token)) loadFindingArtifacts(); }, 450);

  function renderFindingPage() {
    const f = finding;
    if (!f) return;
    const sev = SEVERITIES.includes(f.severity) ? f.severity : 'info';
    const extras = findingExtras(f);
    const steps = safeArray(f.exploit_steps);
    const ev = evidence;
    const vec = relatedVector;
    const runLink = f.run_id ? `#/runs/${enc(f.run_id)}` : null;
    const vecLink = f.vector_id ? `#/vectors?q=${enc(f.vector_id)}` : null;
    const skillLink = vec && vec.skill ? `#/skills/${enc(vec.skill)}` : null;
    const hasDetails = f.details && typeof f.details === 'object' && Object.keys(f.details).length > 0;
    const statusOptions = FINDING_STATUSES.map((s) => `<option value="${s}"${f.status === s ? ' selected' : ''}>${esc(FINDING_STATUS_META[s].label)}</option>`).join('');

    view.innerHTML = `${backLink('#/findings', 'All findings')}
      <article class="paper reveal">
        <section class="panel fd-head">
          <div class="fd-title-row">
            <div class="fd-title-main">
              <div class="kicker kicker--red">${icon('shield')} Finding ${f.code ? esc(f.code) : ''} ${runLink ? `<span class="dim">·</span> <a href="${runLink}" style="color:inherit;text-decoration:underline;text-decoration-color:var(--red-border);text-underline-offset:2px">${esc(shortId(f.run_id, 14))}</a>` : ''}</div>
              <h1 class="fd-title">${esc(f.title || f.id)}</h1>
              <div class="fd-meta">
                ${sevBadge(f.severity)} ${classChip(f.class)} ${findingStatusPill(f.status)} ${pill('confidence: ' + (f.confidence || '—'), 'gray', { iconName: 'spark' })}
                <span class="meta-item">${icon('crosshair')} ${esc(truncate(f.target || 'unknown target', 56))}</span>
                <span class="meta-item">${icon('clock')} updated ${esc(timeAgo(f.updated_at || f.created_at))}</span>
                <span class="meta-item" title="${esc(f.id)}">${icon('hash')} ${esc(f.id)}</span>
              </div>
            </div>
            <div class="fd-actions">
              <a class="btn btn-sm btn-secondary" id="fd-export-md" data-fd-export-md href="/api/findings/${enc(f.id)}/export" title="Download this finding as a Markdown file">${icon('download')} Export MD</a>
              <div class="triage"><label class="triage-label" for="fd-status-select">Triage</label><select class="select" id="fd-status-select" aria-label="Update finding status">${statusOptions}</select></div>
            </div>
          </div>
          ${f.summary ? `<p class="fd-summary">${esc(f.summary)}</p>` : ''}
        </section>
        <div class="fd-grid" style="margin-top:14px">
          <div class="fd-main">
            <section class="panel">
              <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('bug')} Anatomy</div><div class="panel-title">Root cause</div></div></div>
              ${f.root_cause ? `<div class="prose-block">${renderMarkdown(f.root_cause)}</div>` : '<p class="muted" style="font-size:12.5px">No root cause recorded.</p>'}
              ${hasDetails ? `<details class="detail-json"><summary>${icon('chevron-right')} Raw details JSON (oracle output, params, evidence drafts)</summary><pre class="code">${esc(truncate(safeJson(f.details), 12000))}</pre></details>` : ''}
            </section>
            <section class="panel">
              <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('terminal')} Reproduction</div><div class="panel-title">Exploit steps</div></div></div>
              ${steps.length ? `<ol class="steps-list">${steps.map((s) => `<li>${esc(s)}</li>`).join('')}</ol>` : '<p class="muted" style="font-size:12.5px">No exploit steps recorded for this finding.</p>'}
            </section>
            ${(extras.obs.length || extras.facts.length) ? `<section class="panel">
              <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('eye')} Observations</div><div class="panel-title">What the oracle saw</div></div></div>
              ${extras.obs.length ? `<ul class="obs-list">${extras.obs.map((o) => `<li>${esc(typeof o === 'string' ? o : safeJson(o))}</li>`).join('')}</ul>` : ''}
              ${extras.facts.length ? `<div class="detail-block-title" style="margin-top:${extras.obs.length ? '12px' : '0'}">${icon('spark')} Facts</div><ul class="obs-list is-facts">${extras.facts.map((o) => `<li>${esc(typeof o === 'string' ? o : safeJson(o))}</li>`).join('')}</ul>` : ''}
            </section>` : ''}
            <section class="panel" id="fd-evidence">
              <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('archive')} Evidence gallery</div><div class="panel-title">Evidence attached to this finding <span class="muted" style="font-weight:500;font-size:12px">· ${ev.length}</span></div><div class="panel-sub">Click Inspect to pretty-print requests/responses, view state hex or render images. Downloads are raw bytes.</div></div><div class="panel-actions"><a class="view-all" href="#/evidence">All evidence ${icon('arrow-right')}</a></div></div>
              ${evidenceGalleryHTML(ev)}
            </section>
            <section class="panel" id="fd-retests">
              <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('refresh')} Verification</div><div class="panel-title">Retests <span class="muted" style="font-weight:500;font-size:12px">· ${retests.length}</span></div><div class="panel-sub">Clean-room re-verification (a restricted loophole-retester agent sees only the retest context) and fix/regression retests (the finding's oracle re-run against a chosen/fixed asset version in a fresh lab testnet). Verdicts update this finding.</div></div><div class="panel-actions"><button class="btn btn-xs btn-secondary" type="button" id="fd-retest-clean">${icon('lock')} Clean-room retest</button><button class="btn btn-xs btn-secondary" type="button" id="fd-retest-fix">${icon('check')} Fix retest</button></div></div>
              ${retests.length ? `<div class="retest-list">${retests.map((r) => retestCardHTML(r, { showCancel: true, showTranscript: true })).join('')}</div>` : emptyState({ iconName: 'refresh', title: 'No retests yet', text: 'Start a clean-room retest for an independent re-verification, or a fix retest to re-run the oracle against a fixed/captured version. Auto clean-room retests can be enabled in Settings.', inline: true })}
            </section>
            <section class="panel" id="fd-artifacts">
              <div class="panel-head">
                <div class="panel-head-main"><div class="panel-kicker">${icon('code')} Code artifacts</div><div class="panel-title">Code artifacts <span class="muted" style="font-weight:500;font-size:12px">· <span id="fd-artifacts-count">…</span></span></div><div class="panel-sub">PoCs, patches, decompiled code and notes linked to this finding — each with immutable versions, a file tree and a ZIP export.</div></div>
                <div class="panel-actions"><a class="btn btn-xs btn-secondary" href="#/code-artifacts?new=1&finding_id=${enc(f.id)}">${icon('plus')} New artifact</a><a class="btn btn-xs btn-ghost" href="#/code-artifacts?finding_id=${enc(f.id)}">View all ${icon('arrow-right')}</a><button class="btn btn-xs btn-ghost" type="button" data-finding-artifact-refresh title="Refresh code artifacts">${icon('refresh')} Refresh</button></div>
              </div>
              <div id="fd-artifacts-body"><div class="dim" style="font-size:11.5px">Loading code artifacts…</div></div>
            </section>
          </div>
          <div class="fd-side">
            <section class="panel" id="fd-assets">
              <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('layers')} Contract assets</div><div class="panel-title">Linked assets <span class="muted" style="font-weight:500;font-size:12px">· ${findingAssets.length || safeArray(f.asset_ids).length}</span></div></div><div class="panel-actions"><button class="btn btn-xs btn-secondary" type="button" id="fd-link-asset">${icon('link')} Link asset</button></div></div>
              ${findingAssets.length ? `<div class="asset-links-list">${findingAssets.map((l) => {
                const link = asObject(l.link);
                const a = (l.asset && typeof l.asset === 'object' ? l.asset : null) || assetFor(link.asset_id) || null;
                const aid = (a && a.id) || link.asset_id || '';
                const v = l.version && typeof l.version === 'object' ? l.version : null;
                return `<div class="asset-link-row">
                  <span class="asset-link-main">${assetChipHTML(a || aid)} ${findingAssetRolePill(link.role)}</span>
                  <span class="asset-link-meta">${v ? `${assetSourcePill(v.source)} <span class="mono" style="font-size:10px" title="${esc(v.id)}">${esc(v.label || v.id)}</span>` : (link.version_id ? `<span class="mono dim" style="font-size:10px" title="${esc(link.version_id)}">version ${esc(shortId(link.version_id, 12))}</span>` : '')}${link.deployment_id ? ` <span class="mono dim" style="font-size:10px" title="${esc(link.deployment_id)}">deployment ${esc(shortId(link.deployment_id, 12))}</span>` : ''}</span>
                  <button class="icon-btn" type="button" data-fd-unlink-asset="${esc(aid)}" title="Unlink asset" aria-label="Unlink asset">${icon('x')}</button>
                </div>`;
              }).join('')}</div>` : (safeArray(f.asset_ids).length ? `<div class="cluster">${assetChipsForIds(f.asset_ids)}</div>` : emptyState({ iconName: 'layers', title: 'No assets linked', text: 'Link this finding to the contract asset/version it affects, or that fixes it.', actions: [{ label: 'Link asset', icon: 'link', attrs: 'data-fd-link-asset-inline' }], inline: true }))}
            </section>
            <section class="panel">
              <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('clock')} Provenance</div><div class="panel-title">Timeline &amp; source</div></div></div>
              <div class="prov-timeline">
                <div class="prov-row"><span class="prov-dot"></span><div><span class="prov-label">Finding recorded</span><span class="prov-time">${esc(fmtDateTime(f.created_at, true))} · ${esc(timeAgo(f.created_at))}</span></div></div>
                <div class="prov-row is-updated"><span class="prov-dot"></span><div><span class="prov-label">Last updated</span><span class="prov-time">${esc(fmtDateTime(f.updated_at, true))} · ${esc(timeAgo(f.updated_at))}</span></div></div>
                ${f.run_id ? `<div class="prov-row"><span class="prov-dot"></span><div><span class="prov-label">Source run</span><span class="prov-time"><a href="${runLink}">${esc(f.run_id)}</a></span></div></div>` : ''}
              </div>
              <div class="prov-kv kv">
                <div class="kv-row"><span class="kv-key">Finding ID</span><span class="kv-val mono">${esc(f.id)} ${copyBtn(f.id, 'Copy finding id')}</span></div>
                ${f.code ? `<div class="kv-row"><span class="kv-key">Code</span><span class="kv-val mono">${esc(f.code)}</span></div>` : ''}
                <div class="kv-row"><span class="kv-key">Vector</span><span class="kv-val">${f.vector_id ? `<a href="${vecLink}" class="mono" style="font-size:11px">${esc(vec ? vec.code + ' · ' : '')}${esc(f.vector_id)}</a>` : '<span class="dim">—</span>'}</span></div>
                <div class="kv-row"><span class="kv-key">Run</span><span class="kv-val">${f.run_id ? `<a href="${runLink}" class="mono" style="font-size:11px">${esc(shortId(f.run_id, 18))}</a>` : '<span class="dim">—</span>'}</span></div>
                <div class="kv-row"><span class="kv-key">Instance</span><span class="kv-val">${f.instance_id ? `<span class="mono" style="font-size:11px">${esc(f.instance_id)}</span>` : '<span class="dim">—</span>'}</span></div>
                <div class="kv-row"><span class="kv-key">Target</span><span class="kv-val">${esc(f.target || '—')}</span></div>
                <div class="kv-row"><span class="kv-key">Source</span><span class="kv-val">${esc(f.source || '—')}</span></div>
                <div class="kv-row"><span class="kv-key">Confidence</span><span class="kv-val">${esc(f.confidence || '—')}</span></div>
                <div class="kv-row"><span class="kv-key">Severity</span><span class="kv-val">${esc(SEV_META[sev].label)}</span></div>
              </div>
              <div class="cluster" style="margin-top:12px">
                ${runLink ? `<a class="btn btn-xs btn-secondary" href="${runLink}">${icon('activity')} Open run</a>` : ''}
                ${vecLink ? `<a class="btn btn-xs btn-secondary" href="${vecLink}">${icon('crosshair')} Vector</a>` : ''}
                ${skillLink ? `<a class="btn btn-xs btn-secondary" href="${skillLink}">${icon('book')} Playbook</a>` : ''}
                ${f.run_id ? `<a class="btn btn-xs btn-ghost" href="#/graph?run_id=${enc(f.run_id)}">${icon('graph')} Graph</a>` : ''}
              </div>
            </section>
            <section class="panel">
              <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('lock')} Fix guidance</div><div class="panel-title">Remediation</div></div></div>
              ${f.remediation ? `<div class="prose-block">${renderMarkdown(f.remediation)}</div>` : '<p class="muted" style="font-size:12.5px">No remediation recorded yet. Triage the finding to Confirmed, then add a fix note when the contract or host is patched.</p>'}
            </section>
            ${(f.tags && f.tags.length) ? `<section class="panel"><div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('hash')} Tags</div><div class="panel-title">Labels</div></div></div><div class="cluster">${f.tags.map((t) => `<span class="tag">${esc(t)}</span>`).join('')}</div></section>` : ''}
            <section class="panel">
              <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('send')} Deliver</div><div class="panel-title">Report &amp; share</div></div></div>
              <p class="hint" style="margin-bottom:10px">Export this finding as a Markdown file, generate a report from its run, or export the full report set from the Reports page.</p>
              <div class="cluster"><a class="btn btn-sm btn-secondary" data-fd-export-md href="/api/findings/${enc(f.id)}/export" title="Download this finding as a Markdown file">${icon('download')} Export MD</a><button class="btn btn-sm btn-secondary" type="button" id="fd-report-btn">${icon('file')} Generate report</button><a class="btn btn-sm btn-ghost" href="#/reports">${icon('arrow-right')} Reports</a></div>
            </section>
          </div>
        </div>
      </article>`;

    const statusSel = q('#fd-status-select');
    if (statusSel) {
      statusSel.addEventListener('change', async () => {
        const next = statusSel.value;
        const prev = f.status;
        statusSel.disabled = true;
        try {
          const updated = await api.patch(`/api/findings/${enc(f.id)}`, { status: next });
          finding = (updated && updated.id) ? { ...finding, ...updated } : { ...finding, status: next };
          toast({ type: 'success', title: 'Finding status updated', message: `${finding.code || finding.id} → ${(FINDING_STATUS_META[next] || {}).label || next}` });
          refreshShell();
          if (isCurrent(token)) renderFindingPage();
        } catch (err) {
          statusSel.value = prev;
          statusSel.disabled = false;
          toast({ type: 'error', title: 'Could not update status', message: err.message || 'Unknown error' });
        }
      });
    }
    q('#fd-report-btn')?.addEventListener('click', () => openReportModal({ runId: f.run_id || '', runGoal: f.title || '' }));
    // ---- retests + asset links ----
    q('#fd-retest-clean')?.addEventListener('click', () => startCleanRoomRetest(finding, () => reloadFindingSoon()));
    q('#fd-retest-fix')?.addEventListener('click', () => openRetestFixModal(finding, findingAssets, () => reloadFindingSoon()));
    q('#fd-link-asset')?.addEventListener('click', () => openFindingLinkAssetModal(finding, () => reloadFindingSoon()));
    q('#fd-assets')?.addEventListener('click', async (e) => {
      if (e.target.closest('[data-fd-link-asset-inline]')) { openFindingLinkAssetModal(finding, () => reloadFindingSoon()); return; }
      const un = e.target.closest('[data-fd-unlink-asset]');
      if (un) {
        const aid = un.getAttribute('data-fd-unlink-asset');
        if (!aid) return;
        const ok = await confirmDialog({ kicker: 'UNLINK ASSET', title: 'Unlink this asset from the finding?', message: 'The asset, its versions and the finding are kept; only the link is removed.', confirmLabel: 'Unlink', cancelLabel: 'Keep link', danger: true });
        if (!ok) return;
        try { await api.del(`/api/assets/${enc(aid)}/findings/${enc(f.id)}`); invalidateAssetIndex(); refreshShell(); toast({ type: 'success', title: 'Asset unlinked' }); reloadFindingSoon(); } catch (err) { toast({ type: 'error', title: 'Could not unlink asset', message: err.message || 'Unknown error' }); }
      }
    });
    q('#fd-retests')?.addEventListener('click', async (e) => {
      const cancel = e.target.closest('[data-retest-cancel]');
      if (cancel) {
        const rid = cancel.getAttribute('data-retest-cancel');
        const ok = await confirmDialog({ kicker: 'CANCEL RETEST', title: 'Cancel this retest?', message: 'The runner stops and records the retest as cancelled; the clean-room agent (if any) is cancelled.', confirmLabel: 'Cancel retest', cancelLabel: 'Keep running', danger: true });
        if (!ok) return;
        try { await api.post(`/api/retests/${enc(rid)}/cancel`, {}); toast({ type: 'success', title: 'Retest cancelled', message: shortId(rid, 16) }); reloadFindingSoon(); } catch (err) { toast({ type: 'error', title: 'Could not cancel retest', message: err.message || 'Unknown error' }); }
        return;
      }
      const tr = e.target.closest('[data-retest-transcript]');
      if (tr) openRetestTranscriptModal(tr.getAttribute('data-retest-transcript'));
    });
    bindFindingArtifactRefreshButtons(view);
    loadFindingArtifacts();
  }

  // Re-fetch finding + retests/assets and re-render without a full page navigation.
  async function reloadFindingNow() {
    try {
      const res = await fetchFinding();
      if (!isCurrent(token)) return;
      finding = res.finding; evidence = res.evidence; relatedVector = res.vector;
      findingAssets = res.assets || []; retests = res.retests || [];
      renderFindingPage();
    } catch { /* keep current view */ }
  }
  const reloadFindingSoon = debounce(() => { if (isCurrent(token)) reloadFindingNow(); }, 250);

  async function load() {
    const seq = ++loadSeq;
    try {
      const res = await fetchFinding();
      if (seq !== loadSeq || !isCurrent(token)) return;
      finding = res.finding; evidence = res.evidence; relatedVector = res.vector;
      findingAssets = res.assets || []; retests = res.retests || [];
      renderFindingPage();
    } catch (err) {
      if (!isCurrent(token)) return;
      view.innerHTML = `${backLink('#/findings', 'All findings')}<div class="panel">${errorState(err, { title: 'Could not load this finding', hint: 'It may have been removed, or the API server is still starting.' })}</div>`;
      bindRetry(view, () => renderRoute());
    }
  }

  const reloadSoon = debounce(async () => {
    if (!isCurrent(token)) return;
    try {
      const res = await fetchFinding();
      if (!isCurrent(token)) return;
      finding = res.finding; evidence = res.evidence; relatedVector = res.vector;
      findingAssets = res.assets || []; retests = res.retests || [];
      renderFindingPage();
    } catch { /* keep current view */ }
  }, 650);
  state.pageEventHandler = (ev) => {
    if (ev.kind === 'finding' && ev.data && ev.data.id === findingId) reloadSoon();
    else if (ev.kind === 'evidence' && finding && ev.run_id && finding.run_id && ev.run_id === finding.run_id) reloadSoon();
    else if (ev.kind === 'retest' || ev.kind === 'asset') reloadSoon();
    else if (ev.kind === 'code_artifact') findingArtifactsSoon();
  };
  const retestPoll = setInterval(() => { if (retests.some(isRetestActive)) reloadSoon(); }, 3500);
  onLeave(() => { clearInterval(retestPoll); reloadSoon.cancel(); reloadFindingSoon.cancel(); findingArtifactsSoon.cancel(); });

  await load();
}

// ---------------------------------------------------------------------------
// 6i. Evidence
// ---------------------------------------------------------------------------

function evidenceTileHTML(e) {
  const km = evidenceKind(e.kind);
  return `<article class="ev-tile reveal">
    <div class="ev-tile-top">${evidenceKindPill(e.kind)}<span class="mono" style="font-size:8.5px;color:var(--dim)">${esc(e.content_type || 'application/octet-stream')}</span></div>
    <div class="ev-tile-label" title="${esc(e.label || '')}">${esc(e.label || km.label)}</div>
    <div class="ev-tile-meta"><span>${icon('clock')} ${esc(timeAgo(e.created_at))}</span><span>·</span><span>${esc(fmtBytes(e.size))}</span><span>·</span><span class="ev-sha">${icon('hash')} ${esc(shortId(e.sha256 || '', 14))}${e.sha256 ? copyBtn(e.sha256, 'Copy blake3 hash') : ''}</span></div>
    <div class="ev-tile-foot">
      <div class="ev-tile-links">
        ${e.run_id ? `<a href="#/runs/${enc(e.run_id)}" title="Source run">${icon('activity')} run ${esc(shortId(e.run_id, 10))}</a>` : ''}
        ${e.finding_id ? `<a href="#/findings/${enc(e.finding_id)}" title="Linked finding">${icon('shield')} finding ${esc(shortId(e.finding_id, 10))}</a>` : ''}
      </div>
      <span class="spacer"></span>
      ${evidenceInspectButton(e, 'btn btn-xs btn-secondary')}
      ${evidenceDownloadLink(e, 'btn btn-xs btn-ghost')}
    </div>
  </article>`;
}

function evidenceRowHTML(e) {
  return `<tr>
    <td><div class="cell-main">${esc(e.label || evidenceKind(e.kind).label)}</div><div class="cell-sub mono">${esc(e.id)}</div></td>
    <td>${evidenceKindPill(e.kind)}</td>
    <td><span class="mono" style="font-size:10px">${esc(fmtBytes(e.size))}</span><div class="cell-sub">${esc(e.content_type || '')}</div></td>
    <td>${hashCopy(e.sha256 || '', shortId(e.sha256 || '', 16))}</td>
    <td><div class="cluster" style="gap:4px">${e.run_id ? `<a class="tag" href="#/runs/${enc(e.run_id)}" title="${esc(e.run_id)}">run ${esc(shortId(e.run_id, 9))}</a>` : ''}${e.finding_id ? `<a class="tag" href="#/findings/${enc(e.finding_id)}" title="${esc(e.finding_id)}">finding ${esc(shortId(e.finding_id, 9))}</a>` : ''}${!e.run_id && !e.finding_id ? '<span class="dim">—</span>' : ''}</div></td>
    <td><span class="nowrap mono" style="font-size:10px;color:var(--muted)" title="${esc(fmtDateTime(e.created_at, true))}">${esc(timeAgo(e.created_at))}</span></td>
    <td><div class="row-actions">${evidenceInspectButton(e, 'btn btn-xs btn-secondary')}<a class="icon-btn" href="/api/evidence/${enc(e.id)}/raw" download="${esc(e.id)}.bin" aria-label="Download evidence" title="Download raw">${icon('download')}</a></div></td>
  </tr>`;
}

async function pageEvidence(view, token, openId) {
  const q = (sel) => view.querySelector(sel);
  const filters = { q: state.route.query.q || '', kind: EVIDENCE_KINDS.includes(state.route.query.kind) ? state.route.query.kind : 'all' };
  let all = [];
  let deepLinkOpened = false;

  view.innerHTML = `${pageHead({
    kicker: 'EVIDENCE',
    title: 'Evidence',
    sub: 'Requests, responses, before/after state, WASM and notes are content-addressed with blake3 and stored under the data directory — inspect them raw, pretty-printed or as hex.',
    actions: `<button class="btn btn-sm btn-secondary" type="button" id="ev-refresh-btn">${icon('refresh')} Refresh</button><a class="btn btn-sm btn-ghost" href="#/findings">${icon('shield')} Findings</a>`,
  })}
  <div class="filter-bar reveal">
    <div class="filter-search">${icon('search')}<input class="input" id="ev-search" type="search" placeholder="Search label, kind, hash, run, finding…" aria-label="Search evidence" value="${esc(filters.q)}" autocomplete="off" spellcheck="false"></div>
    <span class="spacer" style="flex:1"></span>
    <span class="result-count" id="ev-count" aria-live="polite">loading…</span>
    <div class="view-toggle" role="group" aria-label="View mode">
      <button type="button" data-ev-layout="grid" class="${state.evidenceView === 'grid' ? 'is-active' : ''}" title="Grid view" aria-label="Grid view">${icon('layout')}</button>
      <button type="button" data-ev-layout="list" class="${state.evidenceView === 'list' ? 'is-active' : ''}" title="Table view" aria-label="Table view">${icon('list')}</button>
    </div>
  </div>
  <div class="chips-scroll reveal" id="ev-kind-chips" style="margin-bottom:14px" role="group" aria-label="Filter by evidence kind"></div>
  <div id="ev-body"><div class="ev-grid">${Array.from({ length: 6 }, () => '<div class="sk" style="height:140px;border-radius:13px"></div>').join('')}</div></div>`;

  const searchInput = q('#ev-search');
  const chipsEl = q('#ev-kind-chips');
  const bodyEl = q('#ev-body');
  const countEl = q('#ev-count');

  function renderChips() {
    const counts = {};
    for (const e of all) counts[e.kind] = (counts[e.kind] || 0) + 1;
    const chips = [{ key: 'all', label: 'All kinds', count: all.length, icon: 'archive' }].concat(EVIDENCE_KINDS.filter((k) => counts[k] || k === 'note').map((k) => ({ key: k, label: evidenceKind(k).label, count: counts[k] || 0, icon: evidenceKind(k).icon })));
    chipsEl.innerHTML = chips.map((c) => `<button class="chip${filters.kind === c.key ? ' is-active' : ''}" type="button" data-ev-kind="${c.key}" aria-pressed="${filters.kind === c.key}">${icon(c.icon)}<span>${esc(c.label)}</span><span class="chip-count">${c.count}</span></button>`).join('');
  }

  function renderBody() {
    const needle = filters.q.trim().toLowerCase();
    const items = all.filter((e) => {
      if (filters.kind !== 'all' && e.kind !== filters.kind) return false;
      if (!needle) return true;
      const hay = [e.id, e.label, e.kind, e.sha256, e.content_type, e.run_id, e.finding_id, e.path].join(' ').toLowerCase();
      return needle.split(/\s+/).every((part) => hay.includes(part));
    }).sort((a, b) => String(b.created_at || '').localeCompare(String(a.created_at || '')));
    countEl.textContent = `${items.length} of ${all.length} blob${all.length === 1 ? '' : 's'}`;
    if (!all.length) {
      bodyEl.innerHTML = `<div class="panel">${emptyState({ iconName: 'archive', title: 'No evidence captured yet', text: 'Evidence is recorded automatically when a vector or agent run executes: requests, responses, before/after state, transcript notes and WASM references.', actions: [{ label: 'Open Attack Lab', href: '#/vectors', icon: 'crosshair' }, { label: 'New agent run', variant: 'btn-secondary', icon: 'plus', attrs: 'data-ev-newrun' }] })}</div>`;
      return;
    }
    if (!items.length) {
      bodyEl.innerHTML = `<div class="panel">${emptyState({ iconName: 'filter', title: 'No evidence matches these filters', text: 'Try another kind, clear the search, or inspect all evidence.', actions: [{ label: 'Clear filters', icon: 'x', attrs: 'data-ev-clear' }], inline: true })}</div>`;
      return;
    }
    if (state.evidenceView === 'grid') {
      bodyEl.innerHTML = `<div class="ev-grid">${items.map(evidenceTileHTML).join('')}</div>`;
    } else {
      bodyEl.innerHTML = `<div class="panel panel--flush reveal"><div class="table-wrap"><table class="data">
        <thead><tr><th>Evidence</th><th>Kind</th><th>Size / type</th><th>blake3</th><th>Links</th><th>Captured</th><th style="text-align:right">Actions</th></tr></thead>
        <tbody>${items.map(evidenceRowHTML).join('')}</tbody>
      </table></div></div>`;
    }
  }

  async function load() {
    try {
      const evidence = await api.get('/api/evidence');
      if (!isCurrent(token)) return;
      all = safeArray(evidence);
      renderChips();
      renderBody();
      if (openId && !deepLinkOpened) {
        deepLinkOpened = true;
        const target = all.find((e) => e.id === openId);
        if (target) openEvidenceViewer(target);
        else toast({ type: 'error', title: 'Evidence not found', message: `No evidence item with id ${openId}.` });
      }
    } catch (err) {
      if (!isCurrent(token)) return;
      all = [];
      bodyEl.innerHTML = `<div class="panel">${errorState(err, { title: 'Could not load evidence', hint: 'The API server may still be starting.' })}</div>`;
      bindRetry(bodyEl, () => load());
      chipsEl.innerHTML = '';
      countEl.textContent = '—';
    }
  }

  searchInput.addEventListener('input', debounce(() => { filters.q = searchInput.value; renderBody(); }, 120));
  chipsEl.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-ev-kind]');
    if (!btn) return;
    filters.kind = btn.getAttribute('data-ev-kind') || 'all';
    renderChips();
    renderBody();
  });
  view.querySelectorAll('[data-ev-layout]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.evidenceView = btn.getAttribute('data-ev-layout') === 'grid' ? 'grid' : 'list';
      storeSet('loophole.evidenceView', state.evidenceView);
      view.querySelectorAll('[data-ev-layout]').forEach((b) => b.classList.toggle('is-active', b === btn));
      renderBody();
    });
  });
  bodyEl.addEventListener('click', (e) => {
    if (e.target.closest('[data-ev-newrun]')) { e.preventDefault(); openCreateRunModal(); }
    else if (e.target.closest('[data-ev-clear]')) {
      filters.q = ''; filters.kind = 'all';
      searchInput.value = '';
      renderChips(); renderBody();
    }
  });
  q('#ev-refresh-btn').addEventListener('click', async (e) => {
    await withBusy(e.currentTarget, 'Refreshing…', async () => { await load(); refreshShell(); });
  });

  const reloadSoon = debounce(() => { if (isCurrent(token)) load(); }, 700);
  state.pageEventHandler = (ev) => {
    if (ev.kind === 'evidence' || ev.kind === 'finding') reloadSoon();
  };
  onLeave(() => reloadSoon.cancel());

  await load();
}


// ---------------------------------------------------------------------------
// 6j. Graph explorer
// ---------------------------------------------------------------------------

function graphNodeLinks(nd) {
  const kind = String(nd.kind || '').toLowerCase();
  const data = asObject(nd.data);
  const rawId = String(nd.id || '');
  const eid = data.id != null ? String(data.id) : (rawId.includes(':') ? rawId.split(':').pop() : rawId);
  const links = [];
  if (kind === 'finding' && eid) links.push({ href: `#/findings/${enc(eid)}`, label: 'Open finding', icon: 'shield' });
  else if (kind === 'run' && eid) links.push({ href: `#/runs/${enc(eid)}`, label: 'Open run', icon: 'activity' });
  else if (kind === 'evidence' && eid) links.push({ href: `#/evidence/${enc(eid)}`, label: 'Inspect evidence', icon: 'archive' });
  else if (kind === 'vector' && eid) links.push({ href: `#/vectors?q=${enc(eid)}`, label: 'Open vector', icon: 'crosshair' });
  else if (kind === 'skill' && eid) links.push({ href: `#/skills/${enc(eid)}`, label: 'Open skill', icon: 'book' });
  else if (kind === 'testnet') links.push({ href: '#/testnet', label: 'Test network', icon: 'network' });
  else if (kind === 'asset' && eid) links.push({ href: `#/assets/${enc(eid)}`, label: 'Open asset', icon: 'layers' });
  else if (kind === 'contract' || kind === 'instance') links.push({ href: '#/contracts', label: 'Contracts', icon: 'box' });
  else if (kind === 'intent' || kind === 'goal') { const rid = data.run_id || nd.run_id || (kind === 'goal' ? eid : null); if (rid) links.push({ href: `#/runs/${enc(rid)}`, label: 'Open run', icon: 'activity' }); }
  return links;
}

async function pageGraph(view, token) {
  const q = (sel) => view.querySelector(sel);
  const g = {
    all: { nodes: [], edges: [] },
    visible: { nodes: [], edges: [] },
    layout: new Map(),
    runFilter: state.route.query.run_id || '',
    hidden: new Set(),
    selectedId: null,
    runs: [],
    transform: { k: 1, tx: 0, ty: 0 },
    loaded: false,
  };
  let drag = null;
  let suppressClick = false;

  view.innerHTML = `${pageHead({
    kicker: 'GRAPH',
    title: 'Graph explorer',
    sub: 'The dual graph: assets (testnets, nodes, contracts, instances) and exploration (goals, intents, agents, facts, findings, evidence, vectors). Force-laid client-side with no dependencies — click a node to inspect it.',
    actions: `<button class="btn btn-sm btn-secondary" type="button" id="graph-refresh-btn">${icon('refresh')} Refresh</button><button class="btn btn-sm btn-ghost" type="button" id="graph-view-runs">${icon('activity')} Runs</button>`,
  })}
  <div class="graph-layout reveal">
    <aside class="graph-side">
      <section class="panel">
        <div class="panel-head" style="margin-bottom:11px"><div class="panel-head-main"><div class="panel-kicker">${icon('filter')} Scope</div><div class="panel-title">Filters</div></div></div>
        <div class="field"><label class="field-label" for="graph-run-select">Run</label><select class="select" id="graph-run-select"><option value="">All runs</option></select><p class="hint">Filter the projection to one run, or explore every asset and exploration node together.</p></div>
        <div class="detail-block-title" style="margin-top:14px">${icon('layers')} Node kinds</div>
        <div class="graph-legend" id="graph-legend"><div class="gi-empty" style="padding:8px">Loading…</div></div>
        <div class="cluster" style="margin-top:9px">
          <button class="btn btn-xs btn-ghost" type="button" data-graph-show-all>${icon('check')} Show all</button>
          <button class="btn btn-xs btn-ghost" type="button" data-graph-hide-all>${icon('x')} Hide all</button>
        </div>
        <div class="graph-stats" id="graph-stats"></div>
        <div class="graph-hint">Click a node to inspect it. Drag the canvas to pan, scroll or use the buttons to zoom. Toggling a kind hides its nodes and drops edges into them.</div>
      </section>
      <section class="panel graph-inspector" id="graph-inspector" aria-live="polite"></section>
    </aside>
    <section class="panel graph-stage">
      <div class="graph-toolbar">
        <span class="run-badge" id="graph-badge">${icon('graph')} all runs</span>
        <span class="spacer"></span>
        <div class="graph-zoom" role="group" aria-label="Zoom controls">
          <button class="zoom-btn" type="button" data-graph-zoom="out" title="Zoom out" aria-label="Zoom out">−</button>
          <button class="zoom-btn" type="button" data-graph-zoom="reset" title="Reset view" aria-label="Reset view">${icon('refresh')}</button>
          <button class="zoom-btn" type="button" data-graph-zoom="in" title="Zoom in" aria-label="Zoom in">+</button>
        </div>
      </div>
      <div class="graph-canvas" id="graph-canvas"><div class="graph-empty"><div class="evv-loading">${spinner()}<span>Loading graph projection…</span></div></div></div>
    </section>
  </div>`;

  const canvas = q('#graph-canvas');
  const legendEl = q('#graph-legend');
  const inspectorEl = q('#graph-inspector');
  const runSel = q('#graph-run-select');
  const layoutEl = q('.graph-layout');

  function viewTransform() {
    const t = g.transform;
    return `translate(${t.tx.toFixed(2)} ${t.ty.toFixed(2)}) scale(${t.k.toFixed(4)})`;
  }
  function applyTransform() {
    const vp = canvas && canvas.querySelector('.graph-viewport');
    if (vp) vp.setAttribute('transform', viewTransform());
  }
  function zoomAt(mx, my, factor) {
    const t = g.transform;
    const k2 = Math.max(0.45, Math.min(4.5, t.k * factor));
    const ratio = k2 / t.k;
    t.tx = mx - (mx - t.tx) * ratio;
    t.ty = my - (my - t.ty) * ratio;
    t.k = k2;
    applyTransform();
  }
  function resetTransform() {
    g.transform = { k: 1, tx: 0, ty: 0 };
    applyTransform();
  }

  function renderLegend() {
    if (!legendEl) return;
    const counts = new Map();
    for (const n of g.all.nodes) {
      const k = String(n.kind || 'other').toLowerCase();
      counts.set(k, (counts.get(k) || 0) + 1);
    }
    const kinds = Array.from(counts.keys()).sort((a, b) => {
      const ia = GRAPH_KIND_ORDER.indexOf(a);
      const ib = GRAPH_KIND_ORDER.indexOf(b);
      return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) || a.localeCompare(b);
    });
    if (!kinds.length) {
      legendEl.innerHTML = `<div class="gi-empty" style="padding:8px">No node kinds to filter yet.</div>`;
      return;
    }
    legendEl.innerHTML = kinds.map((k) => {
      const m = graphKindMeta(k);
      const off = g.hidden.has(k);
      return `<button class="legend-item${off ? ' is-off' : ''}" type="button" data-graph-kind="${esc(k)}" aria-pressed="${!off}" title="${off ? 'Show' : 'Hide'} ${esc(m.label)} nodes">
        <span class="legend-dot" style="background:${m.color}"></span>
        <span class="legend-name">${esc(m.label)}</span>
        <span class="legend-count">${counts.get(k)}</span>
        <span class="legend-check">${off ? '' : icon('check')}</span>
      </button>`;
    }).join('');
  }

  function updateStats() {
    const statsEl = q('#graph-stats');
    if (statsEl) {
      const hiddenCount = g.all.nodes.length - g.visible.nodes.length;
      statsEl.innerHTML = `<span><b>${g.visible.nodes.length}</b> / ${g.all.nodes.length} nodes</span><span><b>${g.visible.edges.length}</b> edges</span>${hiddenCount ? `<span><b>${hiddenCount}</b> hidden</span>` : ''}`;
    }
    const badge = q('#graph-badge');
    if (badge) {
      if (g.runFilter) {
        const run = g.runs.find((r) => r.id === g.runFilter);
        badge.innerHTML = `${icon('activity')} run ${esc(shortId(g.runFilter, 14))}${run ? ` · ${esc(truncate(run.goal || '', 28))}` : ''}`;
        badge.title = g.runFilter;
      } else {
        badge.innerHTML = `${icon('graph')} all runs${g.runs.length ? ` · ${g.runs.length}` : ''}`;
        badge.title = 'Showing the whole graph';
      }
    }
  }

  function drawInspector() {
    if (!inspectorEl) return;
    const node = g.selectedId ? g.all.nodes.find((n) => n.id === g.selectedId) : null;
    if (!node) {
      inspectorEl.innerHTML = `<div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('eye')} Inspector</div><div class="panel-title">Node details</div></div></div><div class="gi-empty">${icon('crosshair')}<div>Select a node in the graph to inspect its kind, data and incident edges.</div></div>`;
      return;
    }
    const meta = graphKindMeta(node.kind);
    const data = asObject(node.data);
    const incident = g.all.edges.filter((e) => e.from === node.id || e.to === node.id);
    const links = graphNodeLinks(node);
    const dataStr = safeJson(data);
    const edgesHtml = incident.length
      ? incident.map((e) => {
        const outgoing = e.from === node.id;
        const otherId = outgoing ? e.to : e.from;
        const other = g.all.nodes.find((n) => n.id === otherId);
        const om = other ? graphKindMeta(other.kind) : null;
        return `<button class="gi-edge" type="button" data-gi-node="${esc(otherId)}" title="Select ${esc(other ? other.label || otherId : otherId)}"><span class="gi-dir">${outgoing ? '→' : '←'}</span><span class="gi-rel">${esc(e.relation || 'rel')}</span><span class="gi-neighbor">${esc(other ? (other.label || otherId) : otherId)}</span>${om ? `<span class="gi-neighbor-kind">${esc(om.label)}</span>` : ''}</button>`;
      }).join('')
      : '<div class="hint">No edges connect to this node.</div>';
    inspectorEl.innerHTML = `<div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('eye')} Inspector</div><div class="panel-title">Node details</div></div><div class="panel-actions"><button class="icon-btn" type="button" data-graph-clear title="Clear selection" aria-label="Clear selection">${icon('x')}</button></div></div>
      <div class="gi-head"><div style="min-width:0"><div class="gi-kind"><span class="gi-dot" style="background:${meta.color}"></span>${esc(meta.label)}</div><div class="gi-title" style="margin-top:6px">${esc(node.label || node.id)}</div><div class="gi-id">${esc(node.id)}</div></div></div>
      ${links.length ? `<div class="gi-actions">${links.map((l) => `<a class="btn btn-xs btn-secondary" href="${esc(l.href)}">${icon(l.icon)} ${esc(l.label)}</a>`).join('')}</div>` : ''}
      <div class="gi-kv kv">
        <div class="kv-row"><span class="kv-key">Kind</span><span class="kv-val mono">${esc(node.kind || '—')}</span></div>
        ${node.run_id ? `<div class="kv-row"><span class="kv-key">Run</span><span class="kv-val"><a class="mono" style="font-size:10.5px" href="#/runs/${enc(node.run_id)}">${esc(shortId(node.run_id, 18))}</a></span></div>` : ''}
        <div class="kv-row"><span class="kv-key">Created</span><span class="kv-val" title="${esc(fmtDateTime(node.created_at, true))}">${esc(timeAgo(node.created_at))}</span></div>
      </div>
      ${Object.keys(data).length ? `<details class="detail-json"${dataStr.length < 420 ? ' open' : ''}><summary>${icon('chevron-right')} Node data JSON</summary><pre class="code" style="max-height:220px;overflow:auto">${esc(truncate(dataStr, 5000))}</pre></details>` : ''}
      <div class="gi-edges"><div class="gi-edges-title">${icon('link')} ${incident.length} incident edge${incident.length === 1 ? '' : 's'}</div>${edgesHtml}</div>`;
  }

  function bindCanvas() {
    const svg = canvas && canvas.querySelector('svg.graph-svg');
    if (!svg) return;
    svg.addEventListener('pointerdown', (e) => {
      if (e.button !== 0) return;
      drag = { x: e.clientX, y: e.clientY, tx: g.transform.tx, ty: g.transform.ty, moved: false };
      const move = (ev) => {
        if (!drag) return;
        const rect = svg.getBoundingClientRect();
        if (!rect.width || !rect.height) return;
        const sx = 1000 / rect.width;
        const sy = 640 / rect.height;
        if (!drag.moved && Math.abs(ev.clientX - drag.x) + Math.abs(ev.clientY - drag.y) > 4) {
          drag.moved = true;
          suppressClick = true;
          svg.classList.add('is-dragging');
        }
        if (drag.moved) {
          g.transform.tx = drag.tx + (ev.clientX - drag.x) * sx;
          g.transform.ty = drag.ty + (ev.clientY - drag.y) * sy;
          applyTransform();
        }
      };
      const up = () => {
        window.removeEventListener('pointermove', move);
        window.removeEventListener('pointerup', up);
        window.removeEventListener('pointercancel', up);
        svg.classList.remove('is-dragging');
        drag = null;
        setTimeout(() => { suppressClick = false; }, 90);
      };
      window.addEventListener('pointermove', move);
      window.addEventListener('pointerup', up);
      window.addEventListener('pointercancel', up);
    });
    svg.addEventListener('click', (e) => {
      if (suppressClick) return;
      const nodeEl = e.target.closest('[data-graph-node]');
      if (nodeEl) {
        e.preventDefault();
        selectNode(nodeEl.getAttribute('data-graph-node'));
      } else if (g.selectedId) {
        g.selectedId = null;
        draw();
      }
    });
    svg.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        const nodeEl = e.target.closest('[data-graph-node]');
        if (nodeEl) { e.preventDefault(); selectNode(nodeEl.getAttribute('data-graph-node')); }
      } else if (e.key === 'Escape' && g.selectedId) { g.selectedId = null; draw(); }
    });
    svg.addEventListener('wheel', (e) => {
      e.preventDefault();
      const rect = svg.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      const mx = ((e.clientX - rect.left) / rect.width) * 1000;
      const my = ((e.clientY - rect.top) / rect.height) * 640;
      zoomAt(mx, my, e.deltaY < 0 ? 1.13 : 0.885);
    }, { passive: false });
  }

  function draw() {
    if (!canvas) return;
    const nodes = g.visible.nodes;
    const edges = g.visible.edges;
    if (!g.all.nodes.length) {
      const actions = g.runFilter
        ? [{ label: 'Open run', href: `#/runs/${enc(g.runFilter)}`, icon: 'activity', variant: 'btn-secondary' }, { label: 'Show all runs', icon: 'graph', attrs: 'data-graph-all-runs' }]
        : [{ label: 'Open Attack Lab', href: '#/vectors', icon: 'crosshair' }, { label: 'Start a run', href: '#/runs', icon: 'activity', variant: 'btn-secondary' }];
      canvas.innerHTML = `<div class="graph-empty">${emptyState({ iconName: 'graph', title: g.runFilter ? 'No graph nodes for this run' : 'No graph data yet', text: g.runFilter ? 'This run has not projected graph nodes yet. Pick another run or show all runs; nodes appear as the planner, workers and findings are recorded.' : 'Run a vector or start an agent run — the asset + exploration graph is projected from the event log and appears here.', actions })}</div>`;
      updateStats();
      drawInspector();
      return;
    }
    if (!nodes.length) {
      canvas.innerHTML = `<div class="graph-empty">${emptyState({ iconName: 'filter', title: 'All kinds are hidden', text: 'Enable at least one node kind in the legend to bring the graph back.', actions: [{ label: 'Show all kinds', icon: 'check', attrs: 'data-graph-show-all' }], inline: true })}</div>`;
      updateStats();
      drawInspector();
      return;
    }
    const selected = g.selectedId && nodes.some((n) => n.id === g.selectedId) ? g.selectedId : null;
    const neighbors = new Set();
    if (selected) {
      neighbors.add(selected);
      for (const e of edges) { if (e.from === selected) neighbors.add(e.to); if (e.to === selected) neighbors.add(e.from); }
    }
    const showAllLabels = nodes.length <= 34;
    const showEdgeLabels = edges.length <= 44;
    const pos = g.layout;
    const defs = '';
    let edgeSvg = '';
    for (const e of edges) {
      const a = pos.get(e.from);
      const b = pos.get(e.to);
      if (!a || !b) continue;
      const active = selected && (e.from === selected || e.to === selected);
      const dim = selected && !active;
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const len = Math.hypot(dx, dy) || 1;
      const lx = (a.x + b.x) / 2 + (-dy / len) * 7;
      const ly = (a.y + b.y) / 2 + (dx / len) * 7;
      const rel = truncate(e.relation || 'rel', 18);
      edgeSvg += `<g class="gedge${active ? ' is-active' : ''}${dim ? ' is-dim' : ''}"><line class="gedge-line" x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}"/>${(showEdgeLabels || active) ? `<text class="gedge-label" x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" text-anchor="middle">${esc(rel)}</text>` : ''}</g>`;
    }
    let nodeSvg = '';
    const ordered = nodes.slice().sort((a, b) => graphKindMeta(a.kind).r - graphKindMeta(b.kind).r);
    for (const nd of ordered) {
      const p = pos.get(nd.id);
      if (!p) continue;
      const meta = graphKindMeta(nd.kind);
      const r = meta.r;
      const isSel = nd.id === selected;
      const isNeighbor = !!selected && neighbors.has(nd.id) && !isSel;
      const dim = !!selected && !neighbors.has(nd.id);
      const important = ['goal', 'run', 'finding', 'testnet'].includes(String(nd.kind || '').toLowerCase());
      const label = truncate(nd.label || nd.id, 26);
      const showLabel = showAllLabels || isSel || isNeighbor || important;
      nodeSvg += `<g class="gnode${isSel ? ' is-selected' : ''}${isNeighbor ? ' is-neighbor' : ''}${dim ? ' is-dim' : ''}" data-graph-node="${esc(nd.id)}" transform="translate(${p.x.toFixed(1)},${p.y.toFixed(1)})" tabindex="0" role="button" aria-label="${esc(`${meta.label}: ${nd.label || nd.id}`)}">
        <circle class="gnode-halo" r="${(r + 6).toFixed(1)}"/>
        <circle class="gnode-circle" r="${r}" fill="${meta.color}" fill-opacity="${isSel ? '0.36' : '0.2'}" stroke="${meta.color}" style="color:${meta.color}"/>
        ${showLabel ? `<text class="gnode-label" y="${(r + 11.5).toFixed(1)}" text-anchor="middle">${esc(label)}</text>` : `<title>${esc(meta.label)}: ${esc(nd.label || nd.id)}</title>`}
      </g>`;
    }
    canvas.innerHTML = `<svg class="graph-svg" viewBox="0 0 1000 640" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Evidence graph with ${nodes.length} nodes and ${edges.length} edges">${defs}<g class="graph-viewport" transform="${viewTransform()}">${edgeSvg}${nodeSvg}</g></svg><div class="graph-tip" id="graph-tip" hidden></div>`;
    bindCanvas();
    updateStats();
    drawInspector();
  }

  function rebuild() {
    const visibleNodes = g.all.nodes.filter((n) => !g.hidden.has(String(n.kind || 'other').toLowerCase()));
    const ids = new Set(visibleNodes.map((n) => n.id));
    const visibleEdges = g.all.edges.filter((e) => ids.has(e.from) && ids.has(e.to));
    g.visible = { nodes: visibleNodes, edges: visibleEdges };
    if (g.selectedId && !visibleNodes.some((n) => n.id === g.selectedId)) g.selectedId = null;
    g.layout = visibleNodes.length ? layoutGraph(visibleNodes, visibleEdges, 1000, 640) : new Map();
    draw();
  }

  function selectNode(id) {
    if (!id) { g.selectedId = null; draw(); return; }
    const nd = g.all.nodes.find((n) => n.id === id);
    if (!nd) return;
    const k = String(nd.kind || 'other').toLowerCase();
    if (g.hidden.has(k)) {
      g.hidden.delete(k);
      g.selectedId = id;
      renderLegend();
      rebuild();
      return;
    }
    g.selectedId = id;
    draw();
  }

  function renderInspectorEmpty() { drawInspector(); }

  async function loadRuns() {
    try { g.runs = safeArray(await api.get('/api/runs?limit=100')); } catch { g.runs = []; }
    if (!isCurrent(token) || !runSel) return;
    let opts = `<option value="">All runs (${g.runs.length})</option>` + g.runs.map((r) => `<option value="${esc(r.id)}">${esc(truncate(r.goal || r.id, 46))} — ${esc(r.status)}</option>`).join('');
    if (g.runFilter && !g.runs.some((r) => r.id === g.runFilter)) opts += `<option value="${esc(g.runFilter)}">run ${esc(shortId(g.runFilter, 18))}</option>`;
    runSel.innerHTML = opts;
    runSel.value = g.runFilter;
  }

  async function loadGraph(showSkeleton = false) {
    if (showSkeleton && canvas) {
      canvas.innerHTML = `<div class="graph-empty"><div class="evv-loading">${spinner()}<span>Loading graph projection…</span></div></div>`;
    }
    try {
      const data = await api.get(`/api/graph${g.runFilter ? `?run_id=${enc(g.runFilter)}` : ''}`);
      if (!isCurrent(token)) return;
      const seenNodes = new Set();
      const cleanNodes = [];
      for (const nd of safeArray(data && data.nodes)) {
        if (!nd || !nd.id || seenNodes.has(nd.id)) continue;
        seenNodes.add(nd.id);
        cleanNodes.push(nd);
      }
      const seenEdges = new Set();
      const cleanEdges = [];
      for (const e of safeArray(data && data.edges)) {
        if (!e || !e.from || !e.to || e.from === e.to || !seenNodes.has(e.from) || !seenNodes.has(e.to)) continue;
        const key = e.id || `${e.from}|${e.to}|${e.relation || ''}`;
        if (seenEdges.has(key)) continue;
        seenEdges.add(key);
        cleanEdges.push(e);
      }
      g.all = { nodes: cleanNodes, edges: cleanEdges };
      const kinds = new Set(g.all.nodes.map((n) => String(n.kind || 'other').toLowerCase()));
      g.hidden = new Set(Array.from(g.hidden).filter((k) => kinds.has(k)));
      if (g.selectedId && !g.all.nodes.some((n) => n.id === g.selectedId)) g.selectedId = null;
      g.loaded = true;
      renderLegend();
      rebuild();
    } catch (err) {
      if (!isCurrent(token)) return;
      g.all = { nodes: [], edges: [] };
      if (canvas) {
        canvas.innerHTML = `<div class="graph-empty"><div style="max-width:560px;width:100%">${errorState(err, { title: 'Could not load the graph', hint: 'The API server may still be starting.' })}</div></div>`;
        bindRetry(canvas, () => loadGraph(true));
      }
      renderLegend();
      updateStats();
      drawInspector();
    }
  }

  // ---- bindings ----
  runSel?.addEventListener('change', () => {
    g.runFilter = runSel.value || '';
    g.selectedId = null;
    g.transform = { k: 1, tx: 0, ty: 0 };
    try { history.replaceState(null, '', g.runFilter ? `#/graph?run_id=${enc(g.runFilter)}` : '#/graph'); } catch { /* noop */ }
    state.route = { ...state.route, name: 'graph', id: null, query: g.runFilter ? { run_id: g.runFilter } : {} };
    loadGraph(true);
  });
  legendEl?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-graph-kind]');
    if (!btn) return;
    const k = btn.getAttribute('data-graph-kind') || '';
    if (g.hidden.has(k)) g.hidden.delete(k); else g.hidden.add(k);
    renderLegend();
    rebuild();
  });
  layoutEl?.addEventListener('click', (e) => {
    if (e.target.closest('[data-graph-show-all]')) {
      g.hidden.clear();
      renderLegend();
      rebuild();
      return;
    }
    if (e.target.closest('[data-graph-hide-all]')) {
      g.hidden = new Set(g.all.nodes.map((n) => String(n.kind || 'other').toLowerCase()));
      renderLegend();
      rebuild();
      return;
    }
    if (e.target.closest('[data-graph-clear]')) { g.selectedId = null; draw(); return; }
    if (e.target.closest('[data-graph-all-runs]')) {
      g.runFilter = '';
      g.selectedId = null;
      g.transform = { k: 1, tx: 0, ty: 0 };
      if (runSel) runSel.value = '';
      try { history.replaceState(null, '', '#/graph'); } catch { /* noop */ }
      state.route = { ...state.route, name: 'graph', id: null, query: {} };
      loadGraph(true);
      return;
    }
    const neighbor = e.target.closest('[data-gi-node]');
    if (neighbor) { selectNode(neighbor.getAttribute('data-gi-node')); }
  });
  view.querySelectorAll('[data-graph-zoom]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const z = btn.getAttribute('data-graph-zoom');
      if (z === 'in') zoomAt(500, 320, 1.2);
      else if (z === 'out') zoomAt(500, 320, 0.83);
      else resetTransform();
    });
  });
  q('#graph-refresh-btn')?.addEventListener('click', async (e) => {
    await withBusy(e.currentTarget, 'Refreshing…', async () => { await loadRuns(); await loadGraph(false); refreshShell(); });
  });
  q('#graph-view-runs')?.addEventListener('click', () => navigate('#/runs'));

  // tooltip (hover) — attached to the persistent canvas element
  canvas?.addEventListener('mousemove', (e) => {
    const tip = canvas.querySelector('#graph-tip');
    if (!tip || drag) { if (tip) tip.hidden = true; return; }
    const nodeEl = e.target.closest && e.target.closest('[data-graph-node]');
    if (!nodeEl) { tip.hidden = true; return; }
    const nd = g.all.nodes.find((n) => n.id === nodeEl.getAttribute('data-graph-node'));
    if (!nd) { tip.hidden = true; return; }
    const meta = graphKindMeta(nd.kind);
    const rect = canvas.getBoundingClientRect();
    tip.innerHTML = `<span class="tip-kind">${esc(meta.label)}</span>${esc(truncate(nd.label || nd.id, 46))}`;
    tip.hidden = false;
    tip.style.left = Math.max(76, Math.min(rect.width - 76, e.clientX - rect.left)) + 'px';
    tip.style.top = Math.max(30, e.clientY - rect.top) + 'px';
  });
  canvas?.addEventListener('mouseleave', () => {
    const tip = canvas.querySelector('#graph-tip');
    if (tip) tip.hidden = true;
  });

  const reloadSoon = debounce(() => { if (isCurrent(token) && g.loaded) loadGraph(false); }, 1100);
  state.pageEventHandler = (ev) => {
    const relevant = ev.kind === 'graph' || ev.kind === 'run' || ev.kind === 'finding' || ev.kind === 'evidence' || ev.kind === 'testnet'
      || (ev.kind === 'agent_event' && ['finding', 'fact', 'completed', 'failed', 'cancelled', 'spawned', 'plan'].includes(ev.data && ev.data.kind));
    if (!relevant) return;
    if (g.runFilter && ev.run_id && ev.run_id !== g.runFilter) return;
    reloadSoon();
  };
  onLeave(() => reloadSoon.cancel());

  await loadRuns();
  await loadGraph(true);
}

// ---------------------------------------------------------------------------
// 6k. Skills library
// ---------------------------------------------------------------------------

const SKILL_CAT_META = {
  offense: { tone: 'offense', icon: 'crosshair' },
  recon: { tone: 'recon', icon: 'eye' },
  evidence: { tone: 'evidence', icon: 'archive' },
  agent: { tone: 'agent', icon: 'cpu' },
  reporting: { tone: 'reporting', icon: 'file' },
  testnet: { tone: 'recon', icon: 'network' },
  host: { tone: 'offense', icon: 'server' },
  contract: { tone: 'offense', icon: 'box' },
};
function skillCatMeta(cat) {
  const k = String(cat || '').toLowerCase();
  return SKILL_CAT_META[k] || { tone: '', icon: 'book' };
}
function skillCatClass(cat) {
  const m = skillCatMeta(cat);
  return m.tone ? `cat-${m.tone}` : '';
}

function skillCardHTML(s) {
  const cat = skillCatMeta(s.category);
  const vecIds = safeArray(s.vector_ids);
  return `<article class="panel skill-card reveal">
    <div class="skill-card-top"><span class="skill-icon">${icon(cat.icon)}</span><span class="skill-cat ${skillCatClass(s.category)}">${esc(s.category || 'general')}</span>${s.version ? `<span class="skill-ver">v${esc(s.version)}</span>` : ''}</div>
    <h2 class="skill-title"><a href="#/skills/${enc(s.id)}">${esc(s.title || s.name || s.id)}</a></h2>
    <p class="skill-desc">${esc(s.description || 'No description recorded for this skill.')}</p>
    ${safeArray(s.tags).length ? `<div class="skill-tags">${s.tags.slice(0, 5).map((t) => `<span class="tag">${esc(t)}</span>`).join('')}</div>` : ''}
    ${vecIds.length ? `<div class="skill-vectors"><span class="muted mono" style="font-size:8.5px;letter-spacing:.08em;text-transform:uppercase">vectors</span>${vecIds.slice(0, 2).map((v) => `<span class="tag" title="${esc(v)}">${esc(v)}</span>`).join('')}${vecIds.length > 2 ? `<span class="tag">+${vecIds.length - 2}</span>` : ''}</div>` : ''}
    <div class="skill-foot"><span>${icon('clock')} ${esc(timeAgo(s.updated_at))}</span><span>·</span><span>${esc(s.id)}</span><span class="spacer"></span><a class="skill-open" href="#/skills/${enc(s.id)}">Open playbook ${icon('arrow-right')}</a></div>
  </article>`;
}

async function pageSkills(view, token) {
  const q = (sel) => view.querySelector(sel);
  const filters = { q: state.route.query.q || '', cat: state.route.query.category || 'all' };
  let all = [];

  view.innerHTML = `${pageHead({
    kicker: 'SKILLS',
    title: 'Skills library',
    sub: 'Operator playbooks: concrete preconditions, commands, API calls, evidence requirements, pitfalls and remediation. Skills link to the exploit vectors they exercise.',
    actions: `<button class="btn btn-sm btn-secondary" type="button" id="skills-reload-btn">${icon('refresh')} Reload skills</button><a class="btn btn-sm btn-ghost" href="#/vectors">${icon('crosshair')} Attack Lab</a>`,
  })}
  <div class="filter-bar reveal">
    <div class="filter-search">${icon('search')}<input class="input" id="skills-search" type="search" placeholder="Search skills, tags, vectors…" aria-label="Search skills" value="${esc(filters.q)}" autocomplete="off" spellcheck="false"></div>
    <span class="spacer" style="flex:1"></span>
    <span class="result-count" id="skills-count" aria-live="polite">loading…</span>
  </div>
  <div class="chips-scroll reveal" id="skills-cat-chips" style="margin-bottom:16px" role="group" aria-label="Filter by category"></div>
  <div id="skills-body"><div class="skill-grid">${Array.from({ length: 6 }, () => '<div class="sk" style="height:210px;border-radius:16px"></div>').join('')}</div></div>`;

  const searchInput = q('#skills-search');
  const chipsEl = q('#skills-cat-chips');
  const bodyEl = q('#skills-body');
  const countEl = q('#skills-count');

  function filtered() {
    const needle = filters.q.trim().toLowerCase();
    return all.filter((s) => {
      if (filters.cat !== 'all' && String(s.category || 'general') !== filters.cat) return false;
      if (!needle) return true;
      const hay = [s.id, s.name, s.title, s.description, s.category, ...(s.tags || []), ...(s.vector_ids || [])].join(' ').toLowerCase();
      return needle.split(/\s+/).every((p) => hay.includes(p));
    });
  }

  function renderCats() {
    const counts = new Map();
    for (const s of all) { const c = String(s.category || 'general'); counts.set(c, (counts.get(c) || 0) + 1); }
    const cats = Array.from(counts.keys()).sort();
    if (filters.cat !== 'all' && !counts.has(filters.cat)) filters.cat = 'all';
    chipsEl.innerHTML = [{ key: 'all', label: 'All categories', count: all.length }].concat(cats.map((c) => ({ key: c, label: c, count: counts.get(c) }))).map((c) => `<button class="chip${filters.cat === c.key ? ' is-active' : ''}" type="button" data-skill-cat="${esc(c.key)}" aria-pressed="${filters.cat === c.key}">${esc(c.label)}<span class="chip-count">${c.count}</span></button>`).join('');
  }

  function renderBody() {
    const items = filtered();
    countEl.textContent = `${items.length} of ${all.length} skill${all.length === 1 ? '' : 's'}`;
    if (!all.length) {
      bodyEl.innerHTML = `<div class="panel">${emptyState({ iconName: 'book', title: 'No skills installed', text: 'Add SKILL.md playbooks under the skills directory, then reload the catalog. Each skill can declare category, tags and vector ids.', actions: [{ label: 'Reload skills', icon: 'refresh', attrs: 'data-skills-reload' }] })}</div>`;
      return;
    }
    if (!items.length) {
      bodyEl.innerHTML = `<div class="panel">${emptyState({ iconName: 'filter', title: 'No skills match these filters', text: 'Try another category, clear the search, or reload the catalog if you just added files.', actions: [{ label: 'Clear filters', icon: 'x', attrs: 'data-skills-clear' }], inline: true })}</div>`;
      return;
    }
    bodyEl.innerHTML = `<div class="skill-grid">${items.map(skillCardHTML).join('')}</div>`;
  }

  async function load() {
    try {
      const skills = await api.get('/api/skills');
      if (!isCurrent(token)) return;
      all = safeArray(skills);
      renderCats();
      renderBody();
    } catch (err) {
      if (!isCurrent(token)) return;
      all = [];
      bodyEl.innerHTML = `<div class="panel">${errorState(err, { title: 'Could not load skills', hint: 'The API server may still be starting.' })}</div>`;
      bindRetry(bodyEl, () => load());
      countEl.textContent = '—';
      chipsEl.innerHTML = '';
    }
  }

  async function reloadSkills(btn) {
    await withBusy(btn, 'Reloading…', async () => {
      try {
        const res = await api.postNoBody('/api/skills/reload');
        toast({ type: 'success', title: 'Skills reloaded', message: `${res && res.count != null ? res.count : '?'} skill${res && res.count === 1 ? '' : 's'} loaded from disk` });
        await load();
        refreshShell();
      } catch (err) {
        toast({ type: 'error', title: 'Reload failed', message: err.message || 'Unknown error' });
      }
    });
  }

  searchInput.addEventListener('input', debounce(() => { filters.q = searchInput.value; renderBody(); }, 120));
  chipsEl.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-skill-cat]');
    if (!btn) return;
    filters.cat = btn.getAttribute('data-skill-cat') || 'all';
    renderCats();
    renderBody();
  });
  bodyEl.addEventListener('click', (e) => {
    const rb = e.target.closest('[data-skills-reload]');
    if (rb) { e.preventDefault(); reloadSkills(rb); return; }
    if (e.target.closest('[data-skills-clear]')) {
      filters.q = ''; filters.cat = 'all'; searchInput.value = '';
      renderCats(); renderBody();
    }
  });
  q('#skills-reload-btn').addEventListener('click', (e) => reloadSkills(e.currentTarget));

  await load();
}

async function pageSkillDetail(view, token, skillId) {
  const q = (sel) => view.querySelector(sel);
  if (!skillId) { view.innerHTML = `<div class="panel">${errorState(new Error('No skill id in the URL'), { title: 'Missing skill id', retry: false })}</div>`; return; }
  view.innerHTML = `${backLink('#/skills', 'All skills')}<div class="sk sk-panel" style="height:130px;margin-bottom:14px;border-radius:18px"></div><div class="skill-layout"><div class="sk sk-tall"></div><div class="sk sk-panel" style="height:260px"></div></div>`;

  let skill = null;
  let vectors = [];

  async function load() {
    try {
      const [s, vecs] = await Promise.all([
        api.get(`/api/skills/${enc(skillId)}`),
        api.get('/api/vectors').catch(() => []),
      ]);
      if (!isCurrent(token)) return;
      if (!s || typeof s !== 'object' || (!s.id && !s.name)) throw new ApiError('Skill not found', 404, `/api/skills/${skillId}`);
      skill = s;
      vectors = safeArray(vecs);
      renderSkill();
    } catch (err) {
      if (!isCurrent(token)) return;
      view.innerHTML = `${backLink('#/skills', 'All skills')}<div class="panel">${errorState(err, { title: 'Could not load this skill', hint: 'It may have been removed from the skills directory — go back and reload the library.' })}</div>`;
      bindRetry(view, () => renderRoute());
    }
  }

  function renderSkill() {
    const s = skill;
    const cat = skillCatMeta(s.category);
    const raw = String(s.body || '');
    let mdHtml = '';
    let toc = [];
    if (raw.trim()) {
      const tmp = document.createElement('div');
      tmp.innerHTML = renderMarkdown(raw);
      tmp.querySelectorAll('h1,h2,h3,h4').forEach((h, i) => { h.id = 'md-h-' + i; });
      toc = Array.from(tmp.querySelectorAll('h2,h3')).map((h) => ({ id: h.id, level: h.tagName.toLowerCase(), text: h.textContent || '' }));
      mdHtml = tmp.innerHTML;
    }
    const vecIds = safeArray(s.vector_ids);
    const related = vecIds.map((id) => ({ id, vec: vectors.find((v) => v.id === id) || null }));
    const tocHtml = toc.length
      ? toc.map((t) => `<button class="toc-link${t.level === 'h3' ? ' toc-h3' : ''}" type="button" data-scroll-to="${esc(t.id)}">${esc(t.text)}</button>`).join('')
      : '<div class="toc-empty">No section headings in this playbook.</div>';

    view.innerHTML = `${backLink('#/skills', 'All skills')}
      <article class="skill-layout reveal">
        <section class="panel skill-article">
          <header class="skill-head">
            <div class="kicker ${cat.tone === 'offense' ? 'kicker--red' : cat.tone === 'evidence' ? 'kicker--violet' : ''}">${icon(cat.icon)} ${esc(s.category || 'general')} playbook</div>
            <h1 class="skill-head-title">${esc(s.title || s.name || s.id)}</h1>
            ${s.description ? `<p class="skill-head-desc">${esc(s.description)}</p>` : ''}
            <div class="skill-head-meta">
              <span class="skill-cat ${skillCatClass(s.category)}">${esc(s.category || 'general')}</span>
              ${s.version ? `<span class="pill gray">v${esc(s.version)}</span>` : ''}
              <span>${icon('clock')} updated ${esc(timeAgo(s.updated_at))}</span>
              <span>·</span><span class="mono">${esc(s.id || s.name || '')}</span>
            </div>
          </header>
          ${raw.trim() ? `<div class="md">${mdHtml}</div>` : `<div class="empty empty--inline"><div class="empty-icon">${icon('book')}</div><div class="empty-title">No markdown body yet</div><p class="empty-text">This skill has metadata but no playbook content. Add prose to its SKILL.md and reload the library.</p></div>`}
        </section>
        <aside class="skill-side">
          <section class="panel">
            <div class="toc-title">${icon('list')} On this page</div>
            <nav class="toc" aria-label="Table of contents">${tocHtml}</nav>
          </section>
          <section class="panel">
            <div class="panel-head" style="margin-bottom:10px"><div class="panel-head-main"><div class="panel-kicker">${icon('book')} Playbook</div><div class="panel-title">Details</div></div></div>
            <div class="kv skill-meta-list">
              <div class="kv-row"><span class="kv-key">Skill ID</span><span class="kv-val mono">${esc(s.id || '—')} ${s.id ? copyBtn(s.id, 'Copy skill id') : ''}</span></div>
              <div class="kv-row"><span class="kv-key">Category</span><span class="kv-val">${esc(s.category || 'general')}</span></div>
              <div class="kv-row"><span class="kv-key">Version</span><span class="kv-val mono">${esc(s.version || '—')}</span></div>
              <div class="kv-row"><span class="kv-key">Path</span><span class="kv-val mono" title="${esc(s.path || '')}">${esc(truncate(s.path || '—', 30))}${s.path ? ' ' + copyBtn(s.path, 'Copy skill path') : ''}</span></div>
              <div class="kv-row"><span class="kv-key">Updated</span><span class="kv-val" title="${esc(fmtDateTime(s.updated_at, true))}">${esc(timeAgo(s.updated_at))}</span></div>
            </div>
            ${safeArray(s.tags).length ? `<div class="cluster" style="margin-top:10px">${s.tags.map((t) => `<span class="tag">${esc(t)}</span>`).join('')}</div>` : ''}
          </section>
          <section class="panel">
            <div class="panel-head" style="margin-bottom:10px"><div class="panel-head-main"><div class="panel-kicker">${icon('crosshair')} Linked</div><div class="panel-title">Related vectors <span class="muted" style="font-weight:500;font-size:12px">· ${related.length}</span></div></div></div>
            ${related.length ? `<div class="skill-vector-list">${related.map(({ id, vec }) => `<a href="#/vectors?q=${enc(id)}">${icon('crosshair')}<span><span class="mono">${esc(vec ? vec.code : id)}</span>${vec ? ` · ${esc(truncate(vec.name, 44))}` : ` · ${esc(id)}`}</span></a>`).join('')}</div>` : '<div class="hint">No vectors linked to this skill.</div>'}
            <div class="cluster" style="margin-top:11px"><a class="btn btn-xs btn-secondary" href="#/vectors" style="width:100%">${icon('crosshair')} Open Attack Lab</a></div>
          </section>
          <section class="panel">
            <div class="cluster"><button class="btn btn-xs btn-secondary" type="button" id="skill-reload-btn">${icon('refresh')} Reload skills</button><a class="btn btn-xs btn-ghost" href="#/skills">${icon('arrow-left')} Library</a></div>
          </section>
        </aside>
      </article>`;
    q('#skill-reload-btn')?.addEventListener('click', async (e) => {
      await withBusy(e.currentTarget, 'Reloading…', async () => {
        try {
          const res = await api.postNoBody('/api/skills/reload');
          toast({ type: 'success', title: 'Skills reloaded', message: `${res && res.count != null ? res.count : '?'} skill(s) loaded` });
          await load();
        } catch (err) { toast({ type: 'error', title: 'Reload failed', message: err.message }); }
      });
    });
  }

  await load();
}

// ---------------------------------------------------------------------------
// 6l. Reports
// ---------------------------------------------------------------------------

function openReportModal({ runId = '', runGoal = '' } = {}) {
  api.get('/api/runs?limit=100').catch(() => []).then((runsRaw) => {
    const runs = safeArray(runsRaw);
    const runOptions = [`<option value="">All findings (portfolio report)</option>`].concat(runs.map((r) => `<option value="${esc(r.id)}">${esc(truncate(r.goal || r.id, 56))} — ${esc(r.status)}</option>`));
    if (runId && !runs.some((r) => r.id === runId)) runOptions.push(`<option value="${esc(runId)}">${esc(truncate(runGoal || runId, 56))}</option>`);
    const modal = openModal({
      kicker: 'REPORTS',
      title: 'Generate report',
      subtitle: 'Assemble findings, evidence references and run context into a shareable deliverable. You can preview and download it from the Reports page.',
      size: 'md',
      body: `<form id="report-form" class="stack-sm" novalidate>
        <div class="field"><label class="field-label" for="report-title">Title <span class="field-optional">optional</span></label><input class="input" id="report-title" type="text" placeholder="Auto-generated title if left blank" maxlength="120" autocomplete="off"></div>
        <div class="field"><label class="field-label" for="report-run">Scope</label><select class="select" id="report-run">${runOptions.join('')}</select><p class="hint">All findings gives a portfolio report across runs; pick a run for a single-engagement report.</p></div>
        <div class="field">
          <div class="field-label" style="margin-bottom:6px">Format</div>
          <div class="segmented" role="radiogroup" aria-label="Report format">
            <label class="seg-opt"><input type="radio" name="report-format" value="md" checked><span>${icon('file')} Markdown</span></label>
            <label class="seg-opt"><input type="radio" name="report-format" value="json"><span>${icon('code')} JSON</span></label>
            <label class="seg-opt"><input type="radio" name="report-format" value="csv"><span>${icon('list')} CSV</span></label>
          </div>
          <p class="hint" style="margin-top:6px">Markdown is the human deliverable; JSON is for tooling; CSV is one row per finding for spreadsheets and ticketing.</p>
        </div>
        <div id="report-error" hidden></div>
      </form>`,
      footer: `<span class="foot-note">${icon('info')} Reports are written to the data directory and hashed with SHA-256.</span><button class="btn btn-secondary" type="button" data-report-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="report-form" id="report-submit">${icon('file')} Generate report</button>`,
      onMount: (m) => {
        const formEl = m.el.querySelector('#report-form');
        const errBox = m.el.querySelector('#report-error');
        const runSelect = m.el.querySelector('#report-run');
        if (runId) runSelect.value = runId;
        m.el.querySelector('[data-report-cancel]').addEventListener('click', () => m.close());
        const showErr = (msg) => { errBox.hidden = false; errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Could not generate report</span>${esc(msg)}</div></div>`; };
        formEl.addEventListener('submit', async (e) => {
          e.preventDefault();
          errBox.hidden = true;
          const body = { format: (m.el.querySelector('input[name="report-format"]:checked') || {}).value || 'md' };
          const title = m.el.querySelector('#report-title').value.trim();
          if (title) body.title = title;
          if (runSelect.value) body.run_id = runSelect.value;
          const btn = m.el.querySelector('#report-submit');
          m.setClosable(false);
          await withBusy(btn, 'Generating…', async () => {
            try {
              const rep = await api.post('/api/reports', body);
              toast({ type: 'success', title: 'Report generated', message: `${rep.title || rep.filename || 'report'} · ${fmtBytes(rep.size || 0)}`, timeout: 4500 });
              m.close();
              refreshShell();
              const id = rep && rep.id;
              if (id) { state._lastReportId = id; navigate(`#/reports/${enc(id)}`); }
              else navigate('#/reports');
            } catch (err) {
              m.setClosable(true);
              showErr(err.message || 'Generation failed.');
            }
          });
        });
      },
    });
    return modal;
  }).catch((err) => toast({ type: 'error', title: 'Could not open report form', message: err.message || 'Unknown error' }));
}

async function fetchReportText(rep) {
  let res;
  try { res = await fetch(`/api/reports/${enc(rep.id)}/download`); } catch { throw new ApiError('Could not reach the server for report content', 0, `/api/reports/${rep.id}/download`); }
  if (!res.ok) {
    let msg = `${res.status} ${res.statusText || 'Download failed'}`;
    try { const j = await res.json(); if (j && j.error) msg = j.error; } catch { /* ignore */ }
    throw new ApiError(msg, res.status, `/api/reports/${rep.id}/download`);
  }
  return res.text();
}

function parseCSV(text) {
  const rows = [];
  let row = [];
  let cur = '';
  let inQ = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inQ) {
      if (ch === '"') {
        if (text[i + 1] === '"') { cur += '"'; i++; } else inQ = false;
      } else cur += ch;
    } else if (ch === '"') inQ = true;
    else if (ch === ',') { row.push(cur); cur = ''; }
    else if (ch === '\n') { row.push(cur); cur = ''; rows.push(row); row = []; }
    else if (ch === '\r') { /* skip */ }
    else cur += ch;
  }
  if (cur !== '' || row.length) { row.push(cur); rows.push(row); }
  return rows.filter((r) => r.length && !(r.length === 1 && r[0] === ''));
}

async function pageReports(view, token, reportId) {
  const q = (sel) => view.querySelector(sel);
  let reports = [];
  let runs = [];
  let selectedId = reportId || null;
  let previewTab = 'preview';
  const previewCache = new Map();
  let loaded = false;

  view.innerHTML = `${pageHead({
    kicker: 'REPORTS',
    title: 'Reports',
    sub: 'Generate markdown, JSON or CSV deliverables from findings and runs, preview them inline, then download or hand them off. Reports are persisted under the data directory with a SHA-256 fingerprint.',
    actions: `<button class="btn btn-sm btn-primary" type="button" id="rep-new-btn">${icon('plus')} Generate report</button><button class="btn btn-sm btn-secondary" type="button" id="rep-refresh-btn">${icon('refresh')} Refresh</button>`,
  })}
  <div class="reports-layout reveal">
    <section class="panel" id="rep-list-panel"><div class="sk sk-line w-40"></div><div style="margin-top:14px" class="sk sk-row"></div><div class="sk sk-row"></div><div class="sk sk-row"></div></section>
    <section class="panel rep-preview-card" id="rep-preview"><div class="rep-loading">${spinner()} Loading reports…</div></section>
  </div>`;

  const listPanel = q('#rep-list-panel');
  const previewEl = q('#rep-preview');

  function sortedReports() {
    return reports.slice().sort((a, b) => String(b.created_at || '').localeCompare(String(a.created_at || '')));
  }

  function renderList() {
    if (!listPanel) return;
    const list = sortedReports();
    if (!list.length) {
      listPanel.innerHTML = `<div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('file')} Deliverables</div><div class="panel-title">Reports</div></div></div>${emptyState({ iconName: 'file', title: 'No reports yet', text: 'Generate a markdown, JSON or CSV report from all findings or a single run. The report appears here with an inline preview and download.', actions: [{ label: 'Generate report', icon: 'plus', attrs: 'data-rep-new' }], inline: true })}`;
      return;
    }
    listPanel.innerHTML = `<div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('file')} Deliverables</div><div class="panel-title">Reports <span class="muted" style="font-weight:500;font-size:12px">· ${list.length}</span></div></div></div>
      <div class="rep-list">${list.map((r) => {
        const fmt = ['md', 'json', 'csv'].includes(r.format) ? r.format : 'md';
        return `<button class="rep-item${r.id === selectedId ? ' is-active' : ''}" type="button" data-rep-id="${esc(r.id)}" aria-current="${r.id === selectedId ? 'true' : 'false'}">
          <span class="rep-item-top"><span class="rep-fmt fmt-${fmt}">${esc(fmt.toUpperCase())}</span><span class="rep-item-title">${esc(r.title || r.filename || r.id)}</span></span>
          <span class="rep-item-meta"><span>${esc(timeAgo(r.created_at))}</span><span>·</span><span>${esc(fmtBytes(r.size))}</span>${r.run_id ? `<span>·</span><span class="rep-run">run ${esc(shortId(r.run_id, 10))}</span>` : `<span>·</span><span>portfolio</span>`}</span>
        </button>`;
      }).join('')}</div>`;
  }

  async function renderPreview() {
    if (!previewEl) return;
    const rep = reports.find((r) => r.id === selectedId);
    if (!rep) {
      if (selectedId) {
        previewEl.innerHTML = `<div class="rep-empty">${emptyState({ iconName: 'file', title: 'Report not found', text: `No report with id "${selectedId}" exists in the data directory. It may have been removed.`, actions: [{ label: 'Show all reports', icon: 'list', attrs: 'data-rep-all' }], inline: true })}</div>`;
      } else {
        previewEl.innerHTML = `<div class="rep-empty">${emptyState({ iconName: 'file', title: 'No report selected', text: 'Generate a report to see a rendered markdown, JSON or CSV preview here — then download it or hand it to a stakeholder.', actions: [{ label: 'Generate report', icon: 'plus', attrs: 'data-rep-new' }], inline: true })}</div>`;
      }
      return;
    }
    const fmt = ['md', 'json', 'csv'].includes(rep.format) ? rep.format : 'md';
    const head = `<div class="rep-preview-head">
      <div style="min-width:0">
        <div class="panel-kicker">${icon('file')} ${fmt === 'md' ? 'Markdown report' : fmt === 'json' ? 'JSON export' : 'CSV export'}</div>
        <div class="rep-preview-title">${esc(rep.title || rep.filename || rep.id)}</div>
        <div class="rep-preview-meta"><span>${esc(fmtBytes(rep.size))}</span><span>·</span><span>${esc(fmtDateTime(rep.created_at, true))}</span><span>·</span><span class="ev-sha">${icon('hash')} ${esc(shortId(rep.sha256 || '', 16))}${rep.sha256 ? copyBtn(rep.sha256, 'Copy SHA-256', 'copy-btn') : ''}</span>${rep.run_id ? `<span>·</span><a href="#/runs/${enc(rep.run_id)}">run ${esc(shortId(rep.run_id, 12))}</a>` : '<span>·</span><span>all findings</span>'}</div>
      </div>
      <div class="rep-preview-actions">
        <a class="btn btn-sm btn-primary" href="/api/reports/${enc(rep.id)}/download" download="${esc(rep.filename || rep.id)}">${icon('download')} Download ${esc(fmt.toUpperCase())}</a>
        <button class="btn btn-sm btn-secondary" type="button" data-rep-copy>${icon('copy')} Copy raw</button>
      </div>
    </div>`;
    previewEl.innerHTML = `${head}<div class="rep-preview-body" id="rep-preview-body"><div class="rep-loading">${spinner()} Loading ${esc(rep.filename || 'report')}…</div></div>`;
    let entry = previewCache.get(rep.id);
    if (!entry) {
      try { entry = { text: await fetchReportText(rep) }; } catch (err) { entry = { error: err }; }
      previewCache.set(rep.id, entry);
    }
    if (!isCurrent(token) || selectedId !== rep.id) return;
    const bodyEl = q('#rep-preview-body');
    if (!bodyEl) return;
    if (entry.error) {
      bodyEl.innerHTML = errorState(entry.error, { title: 'Could not load report content', retry: false, hint: 'The file may be missing from the data directory.' });
      return;
    }
    const text = entry.text || '';
    rep._rawText = text;
    const tabs = fmt === 'md'
      ? `<div class="rep-tabs" role="tablist"><button class="rep-tab${previewTab === 'preview' ? ' is-active' : ''}" type="button" data-rep-tab="preview">Rendered</button><button class="rep-tab${previewTab === 'raw' ? ' is-active' : ''}" type="button" data-rep-tab="raw">Raw</button></div>`
      : fmt === 'csv'
        ? `<div class="rep-tabs" role="tablist"><button class="rep-tab${previewTab === 'preview' ? ' is-active' : ''}" type="button" data-rep-tab="preview">Table</button><button class="rep-tab${previewTab === 'raw' ? ' is-active' : ''}" type="button" data-rep-tab="raw">Raw</button></div>`
        : `<div class="rep-tabs" role="tablist"><button class="rep-tab${previewTab === 'preview' ? ' is-active' : ''}" type="button" data-rep-tab="preview">Pretty</button><button class="rep-tab${previewTab === 'raw' ? ' is-active' : ''}" type="button" data-rep-tab="raw">Raw</button></div>`;
    const tabsWrap = `<div class="spread" style="margin-bottom:10px">${tabs}<span class="result-count">${esc(rep.filename || '')}</span></div>`;
    let content = '';
    if (fmt === 'md') {
      content = previewTab === 'raw'
        ? `<pre class="rep-raw">${esc(text)}</pre>`
        : `<div style="padding:16px 18px;border-radius:5px;border:1px solid var(--line);background:var(--surface-inset)"><div class="md">${renderMarkdown(text)}</div></div>`;
    } else if (fmt === 'json') {
      let pretty = text;
      try { pretty = JSON.stringify(JSON.parse(text), null, 2); } catch { /* leave as-is */ }
      content = `<pre class="rep-raw">${esc(previewTab === 'raw' ? text : pretty)}</pre>`;
    } else {
      const rows = parseCSV(text);
      if (previewTab === 'raw' || rows.length < 1) content = `<pre class="rep-raw">${esc(text)}</pre>`;
      else {
        const header = rows[0];
        const rest = rows.slice(1);
        const shown = rest.slice(0, 400);
        content = `<div class="rep-csv-wrap"><table><thead><tr>${header.map((h) => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${shown.map((r) => `<tr>${header.map((_, i) => `<td>${esc(r[i] ?? '')}</td>`).join('')}</tr>`).join('')}</tbody></table></div>${rest.length > shown.length ? `<div class="hint" style="margin-top:8px">Showing first ${shown.length} of ${rest.length} rows — download the CSV for every row.</div>` : ''}`;
      }
    }
    bodyEl.innerHTML = tabsWrap + content;
  }

  function selectReport(id) {
    if (!id || selectedId === id) return;
    selectedId = id;
    previewTab = 'preview';
    try { history.replaceState(null, '', `#/reports/${enc(id)}`); } catch { /* noop */ }
    state.route = { ...state.route, name: 'report', id };
    renderList();
    renderPreview();
  }

  async function load() {
    try {
      const [reps, runsRaw] = await Promise.all([
        api.get('/api/reports'),
        api.get('/api/runs?limit=100').catch(() => []),
      ]);
      if (!isCurrent(token)) return;
      reports = safeArray(reps);
      runs = safeArray(runsRaw);
      loaded = true;
      if (!selectedId || !reports.some((r) => r.id === selectedId)) {
        if (reportId && reports.some((r) => r.id === reportId)) selectedId = reportId;
        else if (state._lastReportId && reports.some((r) => r.id === state._lastReportId)) selectedId = state._lastReportId;
        else if (!reportId) selectedId = sortedReports()[0] ? sortedReports()[0].id : null;
        else selectedId = reportId; // deep link to missing report -> not found state
      }
      renderList();
      await renderPreview();
    } catch (err) {
      if (!isCurrent(token)) return;
      listPanel.innerHTML = `<div class="panel" style="margin:4px">${errorState(err, { title: 'Could not load reports', hint: 'The API server may still be starting.' })}</div>`;
      bindRetry(listPanel, () => load());
      previewEl.innerHTML = '';
    }
  }

  // persistent listeners (innerHTML of both containers is replaced)
  listPanel.addEventListener('click', (e) => {
    const newBtn = e.target.closest('[data-rep-new]');
    if (newBtn) { e.preventDefault(); openReportModal(); return; }
    const item = e.target.closest('[data-rep-id]');
    if (item) selectReport(item.getAttribute('data-rep-id'));
  });
  previewEl.addEventListener('click', async (e) => {
    const newBtn = e.target.closest('[data-rep-new]');
    if (newBtn) { e.preventDefault(); openReportModal(); return; }
    if (e.target.closest('[data-rep-all]')) {
      selectedId = sortedReports()[0] ? sortedReports()[0].id : null;
      try { history.replaceState(null, '', selectedId ? `#/reports/${enc(selectedId)}` : '#/reports'); } catch { /* noop */ }
      state.route = { ...state.route, name: selectedId ? 'report' : 'reports', id: selectedId };
      renderList();
      await renderPreview();
      return;
    }
    const tab = e.target.closest('[data-rep-tab]');
    if (tab) { previewTab = tab.getAttribute('data-rep-tab') || 'preview'; await renderPreview(); return; }
    if (e.target.closest('[data-rep-copy]')) {
      const rep = reports.find((r) => r.id === selectedId);
      if (!rep) return;
      let text = rep._rawText != null ? rep._rawText : (previewCache.get(rep.id) || {}).text;
      if (text == null) { try { text = await fetchReportText(rep); rep._rawText = text; } catch { text = ''; } }
      copyText(text);
    }
  });
  q('#rep-new-btn')?.addEventListener('click', () => openReportModal());
  q('#rep-refresh-btn')?.addEventListener('click', async (e) => {
    await withBusy(e.currentTarget, 'Refreshing…', async () => {
      previewCache.clear();
      await load();
      refreshShell();
    });
  });

  await load();
}

// ---------------------------------------------------------------------------
// 6l-bis. Code artifacts (artifact library, detail, upload/version/edit modals)
// ---------------------------------------------------------------------------

const CODE_ARTIFACT_KINDS = ['code', 'decompiled', 'source', 'script', 'patch', 'notes', 'other'];
const CODE_ARTIFACT_KIND_META = {
  code: { label: 'Code', tone: 'cyan', icon: 'code' },
  decompiled: { label: 'Decompiled', tone: 'violet', icon: 'cpu' },
  source: { label: 'Source', tone: 'blue', icon: 'file' },
  script: { label: 'Script', tone: 'amber', icon: 'terminal' },
  patch: { label: 'Patch', tone: 'green', icon: 'branch' },
  notes: { label: 'Notes', tone: 'gray', icon: 'book' },
  other: { label: 'Other', tone: 'gray', icon: 'box' },
};
const CA_MAX_FILE_BYTES = 4 * 1024 * 1024;
const CA_MAX_TOTAL_BYTES = 16 * 1024 * 1024;
const CA_MAX_FILES = 200;
const CA_LINE_CAP = 2000;
const CA_BYTE_CAP = 300 * 1024;

function codeArtifactKindMeta(kind) {
  const k = String(kind || '').toLowerCase();
  return CODE_ARTIFACT_KIND_META[k] || { label: k || 'Code', tone: 'gray', icon: 'code' };
}
function codeArtifactKindPill(kind) {
  const m = codeArtifactKindMeta(kind);
  return pill(m.label, m.tone, { iconName: m.icon, cls: 'ca-kind-pill' });
}
function invalidateCodeArtifactCaches() {
  // Global search caches the artifact list for 20 s; refresh it after mutations.
  try { state.searchCache.at = 0; } catch { /* noop */ }
}
function codeArtifactListPath(params = {}) {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params || {})) {
    if (v == null || v === '' || v === 'all') continue;
    sp.set(k, String(v));
  }
  const qs = sp.toString();
  return `/api/code-artifacts${qs ? `?${qs}` : ''}`;
}
function normalizeArtifactList(res) {
  if (Array.isArray(res)) return { artifacts: res.filter((a) => a && typeof a === 'object'), total: res.length };
  const obj = asObject(res);
  const artifacts = safeArray(obj.artifacts).filter((a) => a && typeof a === 'object');
  const total = obj.total != null && Number.isFinite(Number(obj.total)) ? Number(obj.total) : artifacts.length;
  return { artifacts, total };
}
function codeArtifactZipURL(id, version = null) {
  if (version == null || version === '') return `/api/code-artifacts/${enc(id)}/download`;
  return `/api/code-artifacts/${enc(id)}/versions/${enc(version)}/download`;
}
function codeArtifactFileURL(id, version, path) {
  const encPath = String(path || '').split('/').map(enc).join('/');
  return `/api/code-artifacts/${enc(id)}/versions/${enc(version)}/files/${encPath}`;
}
function codeArtifactFileDownloadURL(id, version, path) {
  return `${codeArtifactFileURL(id, version, path)}?download=1`;
}
function normalizeArtifactPath(raw) {
  const input = String(raw || '').trim();
  if (!input) return '';
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(input)) return '';
  if (input.includes(':')) return '';
  let norm = input.replace(/\\/g, '/').replace(/^\/+/, '').replace(/\/+$/, '');
  if (!norm) return '';
  const parts = norm.split('/');
  if (parts.some((p) => !p || p === '.' || p === '..')) return '';
  if (parts.length > 32) return '';
  return parts.join('/');
}
function codeArtifactByteLength(str) {
  const s = String(str ?? '');
  try { return new TextEncoder().encode(s).length; } catch { return s.length; }
}

// ---- code artifact display helpers ----------------------------------------

function codeArtifactActorPill(by, role) {
  const isAgent = String(by || '').toLowerCase() === 'agent';
  if (isAgent) return pill(role ? `agent · ${role}` : 'agent', 'violet', { iconName: 'cpu' });
  return pill('operator', 'gray', { iconName: 'lock' });
}
function codeArtifactProvenanceHTML({ by = '', role = '', runId = '', agentId = '', at = '' } = {}) {
  const parts = [];
  parts.push(codeArtifactActorPill(by, role));
  if (agentId) parts.push(`<span class="ca-prov-agent mono" title="Agent ${esc(agentId)}">${icon('cpu')} ${esc(shortId(agentId, 14))}</span>`);
  if (runId) parts.push(`<a class="ca-run-link" href="#/runs/${enc(runId)}" title="${esc(runId)}">${icon('activity')} run ${esc(shortId(runId, 14))}</a>`);
  if (at) parts.push(`<span class="ca-prov-time" title="${esc(fmtDateTime(at, true))}">${icon('clock')} ${esc(timeAgo(at))}</span>`);
  return `<span class="ca-prov">${parts.join('<span class="sep">·</span>')}</span>`;
}
function codeArtifactAssetHTML(a) {
  if (!a || typeof a !== 'object') return '';
  const asset = a.asset && a.asset.id ? a.asset : (a.asset_id ? a.asset_id : null);
  if (!asset) return '';
  const ver = a.asset_version && typeof a.asset_version === 'object' ? a.asset_version : null;
  const bits = [assetChipHTML(asset)];
  if (ver) {
    if (ver.source) bits.push(assetSourcePill(ver.source));
    bits.push(`<span class="ca-ver-label mono" title="${esc(ver.id || '')}">${esc(truncate(ver.label || ver.id || 'version', 36))}</span>`);
  } else if (a.asset_version_id) {
    bits.push(`<span class="ca-ver-label mono" title="${esc(a.asset_version_id)}">version ${esc(shortId(a.asset_version_id, 12))}</span>`);
  }
  return `<span class="ca-link-pills">${bits.join('')}</span>`;
}
function codeArtifactFindingHTML(a) {
  if (!a || typeof a !== 'object') return '';
  const f = a.finding && a.finding.id ? a.finding : null;
  const fid = (f && f.id) || a.finding_id;
  if (!fid) return '';
  if (!f) {
    return `<a class="ca-finding-link" href="#/findings/${enc(fid)}" title="Open finding">${icon('shield')}<span class="ca-finding-title mono">${esc(shortId(fid, 16))}</span></a>`;
  }
  const sev = SEVERITIES.includes(f.severity) ? f.severity : 'info';
  return `<a class="ca-finding-link" href="#/findings/${enc(fid)}" title="${esc(f.title || fid)}">${sevBadge(sev)}${f.code ? `<span class="code-chip">${esc(f.code)}</span>` : ''}<span class="ca-finding-title">${esc(truncate(f.title || fid, 56))}</span></a>`;
}
function codeArtifactFilterLinksHTML(a) {
  const out = [];
  if (a && a.asset_id) out.push(`<a href="#/code-artifacts?asset_id=${enc(a.asset_id)}">${icon('layers')} All artifacts for this asset</a>`);
  if (a && a.finding_id) out.push(`<a href="#/code-artifacts?finding_id=${enc(a.finding_id)}">${icon('shield')} All artifacts for this finding</a>`);
  return out.length ? `<div class="ca-side-links">${out.join('')}</div>` : '';
}
function caVersionMetaHTML(vi, version, latest) {
  const v = asObject(vi);
  const isLatest = Number(version) === Number(latest);
  return `<div class="ca-version-meta">
    <span class="ca-ver-pill mono">v${esc(String(version))}${isLatest ? ' · latest' : ''}</span>
    ${codeArtifactProvenanceHTML({ by: v.created_by, role: v.agent_role, runId: v.run_id, agentId: v.agent_id, at: v.created_at })}
    ${v.message ? `<span class="ca-version-msg" title="${esc(v.message)}">${esc(v.message)}</span>` : ''}
  </div>`;
}
function codeArtifactPanelRowsHTML(items) {
  return `<div class="asset-links-list">${safeArray(items).map((a) => `<div class="asset-link-row">
    <a href="#/code-artifacts/${enc(a.id)}" class="asset-link-main">${codeArtifactKindPill(a.kind)}${a.language ? `<span class="ca-lang">${esc(a.language)}</span>` : ''}<span class="asset-link-title">${esc(a.name || a.id)}</span></a>
    <span class="asset-link-meta">${a.latest_version != null ? `<span class="mono">v${esc(String(a.latest_version))}</span>` : ''}<span>${icon('file')} ${fmtNum(Number(a.file_count) || 0)} file${Number(a.file_count) === 1 ? '' : 's'}</span><span>${esc(fmtBytes(Number(a.total_size) || 0))}</span><span>${esc(timeAgo(a.updated_at || a.created_at))}</span></span>
    <a class="icon-btn" href="${esc(codeArtifactZipURL(a.id))}" download title="Download latest ZIP" aria-label="Download ${esc(a.name || a.id)} ZIP">${icon('download')}</a>
  </div>`).join('')}</div>`;
}

// ---- file tree + bounded line-numbered code viewer -------------------------

function caBuildFileTree(files) {
  const root = { name: '', path: '', file: null, children: new Map() };
  for (const f of safeArray(files)) {
    const parts = String((f && f.path) || '').split('/').filter(Boolean);
    if (!parts.length) continue;
    let node = root;
    for (let i = 0; i < parts.length; i++) {
      const seg = parts[i];
      if (!node.children.has(seg)) node.children.set(seg, { name: seg, path: parts.slice(0, i + 1).join('/'), file: null, children: new Map() });
      const child = node.children.get(seg);
      if (i === parts.length - 1) child.file = f;
      node = child;
    }
  }
  return root;
}
function caFileTreeHTML(files, selectedPath) {
  const root = caBuildFileTree(files);
  const sortChildren = (node) => Array.from(node.children.values()).sort((a, b) => {
    const aDir = a.children.size > 0, bDir = b.children.size > 0;
    if (aDir !== bDir) return aDir ? -1 : 1;
    return a.name.localeCompare(b.name);
  });
  const fileBtn = (node) => {
    const active = node.path === selectedPath;
    return `<button class="ca-tree-file${active ? ' is-active' : ''}" type="button" data-ca-file="${esc(node.path)}" title="${esc(node.path)}" aria-current="${active ? 'true' : 'false'}">${icon('file')}<span class="ca-tree-name">${esc(node.name)}</span></button>`;
  };
  const renderNode = (node) => {
    const hasKids = node.children.size > 0;
    if (!hasKids) return node.file ? `<li class="ca-tree-node">${fileBtn(node)}</li>` : '';
    const kids = sortChildren(node).map(renderNode).join('');
    const head = node.file ? fileBtn(node) : `<div class="ca-tree-dir">${icon('folder')}<span>${esc(node.name)}</span></div>`;
    return `<li class="ca-tree-node">${head}<ul class="ca-tree-list">${kids}</ul></li>`;
  };
  const rows = sortChildren(root).map(renderNode).join('');
  return rows ? `<ul class="ca-tree-list" role="tree" aria-label="Files in this version">${rows}</ul>` : `<div class="ca-tree-empty">No files in this version.</div>`;
}
function caCodeLinesHTML(text) {
  const src = String(text ?? '');
  let shown = src;
  let truncatedBy = '';
  if (src.length > CA_BYTE_CAP) { shown = src.slice(0, CA_BYTE_CAP); truncatedBy = 'bytes'; }
  let lines = shown.split('\n');
  if (lines.length > CA_LINE_CAP) { lines = lines.slice(0, CA_LINE_CAP); truncatedBy = 'lines'; }
  if (truncatedBy === 'bytes' && src.slice(0, CA_BYTE_CAP).split('\n').length > CA_LINE_CAP) truncatedBy = 'lines';
  const html = lines.map((ln, i) => `<span class="ca-line"><span class="ca-ln" aria-hidden="true">${i + 1}</span><span class="ca-lc">${esc(ln)}</span></span>`).join('');
  return { html, truncated: !!truncatedBy, truncatedBy, lineCount: lines.length, totalLines: src.split('\n').length, totalChars: src.length };
}

function caVersionHistoryHTML(detail) {
  const versions = safeArray(detail.versions).slice().sort((a, b) => Number(b.version) - Number(a.version));
  const latest = Number(detail.latest_version);
  const current = Number(detail.version);
  if (!versions.length) return emptyState({ iconName: 'layers', title: 'No versions yet', text: 'Add a version to store files for this artifact.', inline: true });
  return `<div class="table-wrap"><table class="data ca-version-table">
    <thead><tr><th>Version</th><th>Message</th><th>Files</th><th>Size</th><th>Created / by</th><th>Download</th></tr></thead>
    <tbody>${versions.map((v) => `<tr class="${Number(v.version) === current ? 'is-selected' : ''}">
      <td><button class="btn btn-xs ${Number(v.version) === current ? 'btn-primary' : 'btn-secondary'}" type="button" data-ca-version-view="${esc(String(v.version))}" title="View v${esc(String(v.version))}">v${esc(String(v.version))}${Number(v.version) === latest ? ' · latest' : ''}</button></td>
      <td><div class="ca-version-row-msg">${v.message ? esc(v.message) : '<span class="dim">—</span>'}</div></td>
      <td class="mono">${esc(String(v.file_count ?? '—'))}</td>
      <td class="mono">${esc(fmtBytes(Number(v.total_size) || 0))}</td>
      <td><div class="ca-version-who">${codeArtifactProvenanceHTML({ by: v.created_by, role: v.agent_role, runId: v.run_id, agentId: v.agent_id, at: v.created_at })}</div></td>
      <td><div class="row-actions"><a class="btn btn-xs btn-ghost" href="${esc(codeArtifactZipURL(detail.artifact.id, v.version))}" download title="Download v${esc(String(v.version))} ZIP">${icon('download')} ZIP</a></div></td>
    </tr>`).join('')}</tbody>
  </table></div>`;
}

// ---- staged file input (multi-file upload + paste) -------------------------

function caFileArrayBuffer(file) {
  if (file && typeof file.arrayBuffer === 'function') return file.arrayBuffer();
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(new Error('Could not read the selected file'));
    reader.readAsArrayBuffer(file);
  });
}
async function caReadStagedFile(file) {
  let bytes;
  try { bytes = new Uint8Array(await caFileArrayBuffer(file)); } catch { throw new Error('Could not read the selected file'); }
  // Text files are sent as UTF-8 content; anything NUL-containing or invalid UTF-8 goes as base64.
  let text = null;
  if (!bytes.includes(0)) {
    try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { text = null; }
  }
  if (text != null) return { path: file.name || 'file', size: bytes.length, encoding: 'utf-8', content: text };
  const b64 = await fileToBase64(file);
  return { path: file.name || 'file', size: bytes.length, encoding: 'binary', content_base64: b64 };
}
function makeCodeArtifactStager({ listEl, fileInput, addPathEl = null, addContentEl = null, addTextBtn = null, onError = null, onClearError = null, onCount = null }) {
  let items = [];
  const err = (msg) => { if (typeof onError === 'function') onError(msg); };
  const clearErr = () => { if (typeof onClearError === 'function') onClearError(); };
  const total = () => items.reduce((n, it) => n + (Number(it.size) || 0), 0);
  const indexOfPath = (path) => items.findIndex((it) => it.path === path);
  const notify = () => { if (typeof onCount === 'function') onCount({ count: items.length, total: total() }); };
  const upsert = (item) => { const idx = indexOfPath(item.path); if (idx >= 0) items[idx] = item; else items.push(item); };
  function render() {
    if (!listEl) return;
    if (!items.length) {
      listEl.innerHTML = `<div class="ca-stage-empty">No files staged yet — choose files above or add a text file.</div>`;
    } else {
      listEl.innerHTML = `<div class="ca-stage-head"><span>${items.length} file${items.length === 1 ? '' : 's'} staged</span><span class="spacer"></span><span class="mono">${esc(fmtBytes(total()))} / ${esc(fmtBytes(CA_MAX_TOTAL_BYTES))}</span></div>` + items.map((it, i) => `<div class="ca-stage-row" data-ca-stage-row="${i}">
        <input class="input mono" type="text" data-ca-stage-path="${i}" value="${esc(it.path)}" aria-label="File path ${i + 1}" spellcheck="false" autocomplete="off">
        <span class="ca-stage-tag">${it.encoding === 'binary' ? 'binary' : 'text'}</span>
        <span class="ca-stage-size">${esc(fmtBytes(Number(it.size) || 0))}</span>
        <button class="icon-btn ca-stage-remove" type="button" data-ca-stage-remove="${i}" title="Remove ${esc(it.path)}" aria-label="Remove ${esc(it.path)}">${icon('x')}</button>
      </div>`).join('');
    }
    notify();
  }
  async function addFiles(fileList) {
    const files = Array.from(fileList || []);
    if (!files.length) return;
    clearErr();
    for (const file of files) {
      const size = Number(file.size) || 0;
      if (size > CA_MAX_FILE_BYTES) { err(`${file.name || 'File'} is ${fmtBytes(size)} — the per-file limit is ${fmtBytes(CA_MAX_FILE_BYTES)}.`); continue; }
      if (items.length >= CA_MAX_FILES) { err(`A version can contain at most ${CA_MAX_FILES} files.`); continue; }
      let item;
      try { item = await caReadStagedFile(file); } catch (e) { err(`Could not read ${file.name || 'the selected file'}: ${e.message || 'read error'}.`); continue; }
      const rawPath = file.webkitRelativePath || file.name || 'file';
      const path = normalizeArtifactPath(rawPath);
      if (!path) { err(`Skipped ${rawPath}: not a valid relative POSIX path.`); continue; }
      const existing = indexOfPath(path);
      const existingSize = existing >= 0 ? (Number(items[existing].size) || 0) : 0;
      if (total() - existingSize + item.size > CA_MAX_TOTAL_BYTES) { err(`Adding ${path} would exceed the ${fmtBytes(CA_MAX_TOTAL_BYTES)} per-version limit.`); continue; }
      item.path = path;
      upsert(item);
    }
    if (fileInput) fileInput.value = '';
    render();
  }
  function addPasted() {
    if (!addPathEl || !addContentEl) return false;
    clearErr();
    const path = normalizeArtifactPath(addPathEl.value);
    if (!path) { err(`Path "${addPathEl.value}" is not a valid relative POSIX path (no leading '/', '..', ':' or empty segments).`); return false; }
    const content = addContentEl.value;
    const size = codeArtifactByteLength(content);
    if (size > CA_MAX_FILE_BYTES) { err(`The pasted file is ${fmtBytes(size)} — the per-file limit is ${fmtBytes(CA_MAX_FILE_BYTES)}.`); return false; }
    const existing = indexOfPath(path);
    if (existing < 0 && items.length >= CA_MAX_FILES) { err(`A version can contain at most ${CA_MAX_FILES} files.`); return false; }
    const existingSize = existing >= 0 ? (Number(items[existing].size) || 0) : 0;
    if (total() - existingSize + size > CA_MAX_TOTAL_BYTES) { err(`Adding ${path} would exceed the ${fmtBytes(CA_MAX_TOTAL_BYTES)} per-version limit.`); return false; }
    upsert({ path, size, encoding: 'utf-8', content });
    addPathEl.value = '';
    addContentEl.value = '';
    render();
    return true;
  }
  function validatedItems() {
    const list = [];
    for (const it of items) {
      const path = normalizeArtifactPath(it.path);
      if (!path) return { error: `File path "${it.path || '(empty)'}" is not valid (relative POSIX path, no leading '/', '..' or ':').` };
      if (list.some((x) => x.path.toLowerCase() === path.toLowerCase())) return { error: `Duplicate file path "${it.path}".` };
      list.push({ ...it, path });
    }
    if (total() > CA_MAX_TOTAL_BYTES) return { error: `Total size exceeds ${fmtBytes(CA_MAX_TOTAL_BYTES)}.` };
    return { items: list };
  }
  function validate({ allowEmpty = false } = {}) {
    if (!items.length) return allowEmpty ? '' : 'Add at least one file.';
    const checked = validatedItems();
    return checked.error || '';
  }
  function payload() {
    const checked = validatedItems();
    if (checked.error || !checked.items) return [];
    return checked.items.map((it) => it.encoding === 'binary'
      ? { path: it.path, content_base64: it.content_base64, encoding: 'binary' }
      : { path: it.path, content: it.content ?? '', encoding: 'utf-8' });
  }
  function normalizedPaths() {
    const checked = validatedItems();
    return checked.items ? checked.items.map((it) => it.path) : [];
  }
  if (fileInput) fileInput.addEventListener('change', () => { addFiles(fileInput.files); });
  if (listEl) {
    listEl.addEventListener('input', (e) => {
      const inp = e.target.closest('[data-ca-stage-path]');
      if (!inp) return;
      const idx = Number(inp.getAttribute('data-ca-stage-path'));
      if (items[idx]) items[idx].path = inp.value;
    });
    listEl.addEventListener('click', (e) => {
      const rm = e.target.closest('[data-ca-stage-remove]');
      if (!rm) return;
      const idx = Number(rm.getAttribute('data-ca-stage-remove'));
      if (Number.isFinite(idx)) { items.splice(idx, 1); render(); }
    });
  }
  if (addTextBtn) addTextBtn.addEventListener('click', (e) => { e.preventDefault(); addPasted(); });
  render();
  return { addFiles, addPasted, validate, payload, normalizedPaths, render, count: () => items.length, total };
}

// ---- modal helpers: asset/finding selects ----------------------------------

async function caLoadAssetOptions() {
  const res = await api.get('/api/assets').catch(() => ({ assets: [] }));
  return safeArray(res && res.assets ? res.assets : res).filter((a) => a && a.id);
}
async function caLoadFindingOptions() {
  const res = await api.get('/api/findings').catch(() => []);
  return safeArray(res && res.findings ? res.findings : res).filter((f) => f && f.id);
}
function caAssetOptionsHTML(assets, selectedId = '') {
  const list = safeArray(assets).slice();
  if (selectedId && !list.some((a) => a.id === selectedId)) list.push({ id: selectedId, name: shortId(selectedId, 18), kind: '' });
  return `<option value="">— none —</option>` + list.map((a) => `<option value="${esc(a.id)}"${a.id === selectedId ? ' selected' : ''}>${esc(a.name || a.id)}${a.kind ? ` · ${esc(a.kind)}` : ''}</option>`).join('');
}
function caFindingOptionsHTML(findings, selectedId = '') {
  const list = safeArray(findings).slice();
  if (selectedId && !list.some((f) => f.id === selectedId)) list.push({ id: selectedId, title: shortId(selectedId, 18), code: '', status: '' });
  return `<option value="">— none —</option>` + list.map((f) => `<option value="${esc(f.id)}"${f.id === selectedId ? ' selected' : ''}>${esc((f.code ? f.code + ' · ' : '') + truncate(f.title || f.id, 78))}${f.status ? ` · ${esc(f.status)}` : ''}</option>`).join('');
}
async function caPopulateVersionSelect(assetId, verSel, selectedId = '', seqRef = null) {
  if (!verSel) return;
  const none = `<option value="">— none / unspecified —</option>`;
  if (!assetId) { verSel.innerHTML = none; return; }
  const seq = seqRef ? ++seqRef.value : 0;
  let versions = [];
  try { const d = await api.get(`/api/assets/${enc(assetId)}`); versions = safeArray(d && d.versions); } catch { versions = []; }
  if (seqRef && seq !== seqRef.value) return;
  let html = none + versions.map((v) => `<option value="${esc(v.id)}">${esc(v.label || v.id)} · ${esc(v.source || '')}</option>`).join('');
  if (selectedId) {
    if (!versions.some((v) => v.id === selectedId)) html += `<option value="${esc(selectedId)}">${esc(shortId(selectedId, 18))} · linked version</option>`;
  }
  verSel.innerHTML = html;
  if (selectedId) verSel.value = selectedId;
}

// ---- create / edit-metadata / add-version modals ---------------------------

function openCreateArtifactModal({ assetId = '', findingId = '', onDone = null } = {}) {
  Promise.all([caLoadAssetOptions(), caLoadFindingOptions()]).then(([assets, findings]) => {
    const modal = openModal({
      kicker: 'CODE ARTIFACTS',
      title: 'New code artifact',
      subtitle: 'Create a versioned, downloadable bundle of source, decompiled code, scripts, patches or notes. Upload files or paste a text file; optionally link a contract asset/version and a finding.',
      size: 'xl',
      body: `<form id="cac-create-form" class="stack-sm" novalidate>
        <div class="form-grid">
          <div class="field"><label class="field-label" for="cac-name">Name <span class="req">*</span></label><input class="input" id="cac-name" type="text" placeholder="e.g. Calliope eviction PoC" required autocomplete="off" maxlength="120"></div>
          <div class="field"><label class="field-label" for="cac-kind">Kind</label><select class="select" id="cac-kind">${CODE_ARTIFACT_KINDS.map((k) => `<option value="${esc(k)}">${esc(codeArtifactKindMeta(k).label)} (${esc(k)})</option>`).join('')}</select></div>
        </div>
        <div class="form-grid">
          <div class="field"><label class="field-label" for="cac-language">Language <span class="field-optional">optional</span></label><input class="input" id="cac-language" type="text" placeholder="e.g. JavaScript, Rust, WAT, Python, JSON" autocomplete="off" maxlength="40"></div>
          <div class="field"><label class="field-label" for="cac-tags">Tags <span class="field-optional">optional</span></label><input class="input" id="cac-tags" type="text" placeholder="comma separated, e.g. calliope, eviction" autocomplete="off"><p class="hint">Tags are searchable and shown as chips.</p></div>
        </div>
        <div class="field"><label class="field-label" for="cac-desc">Description <span class="field-optional">optional</span></label><textarea class="textarea" id="cac-desc" rows="2" placeholder="What does this code do, where did it come from, how is it used?"></textarea></div>
        <div class="form-grid">
          <div class="field"><label class="field-label" for="cac-asset">Contract asset <span class="field-optional">optional</span></label><select class="select" id="cac-asset">${caAssetOptionsHTML(assets, assetId)}</select></div>
          <div class="field"><label class="field-label" for="cac-asset-version">Asset version <span class="field-optional">optional</span></label><select class="select" id="cac-asset-version"><option value="">— none / unspecified —</option></select></div>
        </div>
        <div class="form-grid">
          <div class="field"><label class="field-label" for="cac-finding">Finding <span class="field-optional">optional</span></label><select class="select" id="cac-finding">${caFindingOptionsHTML(findings, findingId)}</select></div>
          <div class="field"><label class="field-label" for="cac-message">Initial version message <span class="field-optional">optional</span></label><input class="input" id="cac-message" type="text" placeholder="e.g. initial PoC" autocomplete="off" maxlength="200"></div>
        </div>
        <div class="field">
          <label class="field-label" for="cac-files">Files <span class="req">*</span></label>
          <input class="input" id="cac-files" type="file" multiple>
          <p class="hint">Text files are sent as UTF-8 and stay editable; binary files are stored as bytes. Limits: ${esc(fmtBytes(CA_MAX_FILE_BYTES))} per file, ${esc(fmtBytes(CA_MAX_TOTAL_BYTES))} per version, ${CA_MAX_FILES} files. File paths are editable below.</p>
          <div class="ca-stage" id="cac-staged"></div>
        </div>
        <div class="ca-paste">
          <div class="ca-paste-title">${icon('code')} Add a text file (paste code)</div>
          <div class="form-grid">
            <div class="field"><label class="field-label" for="cac-paste-path">File path</label><input class="input mono" id="cac-paste-path" type="text" placeholder="e.g. src/poc.js" autocomplete="off" spellcheck="false"></div>
            <div class="field"><label class="field-label" for="cac-paste-content">Content</label><textarea class="textarea mono" id="cac-paste-content" rows="4" placeholder="Paste file content…" spellcheck="false"></textarea></div>
          </div>
          <div class="cluster"><button class="btn btn-xs btn-secondary" type="button" id="cac-paste-add">${icon('plus')} Add text file</button><span class="hint">Staged in the upload list above; edit its path or remove it before creating.</span></div>
        </div>
        <div id="cac-error" hidden></div>
      </form>`,
      footer: `<span class="foot-note">${icon('info')} Files are content-addressed and immutable; creating a new version never overwrites v1.</span><button class="btn btn-secondary" type="button" data-ca-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="cac-create-form" id="cac-submit">${icon('upload')} Create artifact</button>`,
      onMount: (m) => {
        const errBox = m.el.querySelector('#cac-error');
        const showErr = (msg) => { errBox.hidden = false; errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Could not create the artifact</span>${esc(msg)}</div></div>`; };
        const clearErr = () => { errBox.hidden = true; errBox.innerHTML = ''; };
        const assetSel = m.el.querySelector('#cac-asset');
        const verSel = m.el.querySelector('#cac-asset-version');
        const findingSel = m.el.querySelector('#cac-finding');
        const verSeq = { value: 0 };
        const loadVersions = () => caPopulateVersionSelect(assetSel.value, verSel, '', verSeq);
        assetSel.addEventListener('change', () => { clearErr(); loadVersions(); });
        m.el.querySelector('#cac-files').addEventListener('change', clearErr);
        m.el.querySelector('[data-ca-cancel]').addEventListener('click', () => m.close());
        if (assetId) assetSel.value = assetId;
        if (findingId) findingSel.value = findingId;
        loadVersions();
        const stager = makeCodeArtifactStager({
          listEl: m.el.querySelector('#cac-staged'),
          fileInput: m.el.querySelector('#cac-files'),
          addPathEl: m.el.querySelector('#cac-paste-path'),
          addContentEl: m.el.querySelector('#cac-paste-content'),
          addTextBtn: m.el.querySelector('#cac-paste-add'),
          onError: showErr,
          onClearError: clearErr,
        });
        m.el.querySelector('#cac-create-form').addEventListener('submit', async (e) => {
          e.preventDefault();
          clearErr();
          const name = m.el.querySelector('#cac-name').value.trim();
          if (!name) { showErr('A name is required.'); return; }
          const files = stager.payload();
          const check = stager.validate();
          if (check) { showErr(check); return; }
          if (!files.length) { showErr('Add at least one file.'); return; }
          const body = {
            name,
            kind: m.el.querySelector('#cac-kind').value || 'code',
            description: m.el.querySelector('#cac-desc').value.trim(),
            language: m.el.querySelector('#cac-language').value.trim(),
            tags: parseTagsInput(m.el.querySelector('#cac-tags').value),
            files,
          };
          if (assetSel.value) body.asset_id = assetSel.value;
          if (verSel.value) body.asset_version_id = verSel.value;
          if (findingSel.value) body.finding_id = findingSel.value;
          const msg = m.el.querySelector('#cac-message').value.trim();
          if (msg) body.message = msg;
          m.setClosable(false);
          await withBusy(m.el.querySelector('#cac-submit'), 'Creating…', async () => {
            try {
              const detail = await api.post('/api/code-artifacts', body);
              invalidateCodeArtifactCaches();
              const id = detail && detail.artifact && detail.artifact.id;
              toast({ type: 'success', title: 'Code artifact created', message: `${name}${id ? ` · ${shortId(id, 14)}` : ''}${files.length ? ` · ${files.length} file${files.length === 1 ? '' : 's'}` : ''}`, timeout: 5000 });
              m.close();
              if (typeof onDone === 'function') onDone(detail);
              else if (id) navigate(`#/code-artifacts/${enc(id)}`);
            } catch (err) {
              m.setClosable(true);
              showErr(err.message || 'Could not create the artifact.');
            }
          });
        });
      },
    });
    return modal;
  }).catch((err) => toast({ type: 'error', title: 'Could not prepare the artifact form', message: err.message || 'Unknown error' }));
}

function openEditArtifactModal(summary, onDone) {
  const a = asObject(summary);
  if (!a.id) return;
  Promise.all([caLoadAssetOptions(), caLoadFindingOptions()]).then(([assets, findings]) => {
    openModal({
      kicker: 'CODE ARTIFACT METADATA',
      title: `Edit ${a.name || a.id}`,
      subtitle: 'Update the name, description, kind, language, tags and links to a contract asset/version or finding. Version contents are immutable and are not changed here.',
      size: 'lg',
      body: `<form id="ca-edit-form" class="stack-sm" novalidate>
        <div class="form-grid">
          <div class="field"><label class="field-label" for="ca-e-name">Name <span class="req">*</span></label><input class="input" id="ca-e-name" type="text" value="${esc(a.name || '')}" required autocomplete="off" maxlength="120"></div>
          <div class="field"><label class="field-label" for="ca-e-kind">Kind</label><select class="select" id="ca-e-kind">${CODE_ARTIFACT_KINDS.map((k) => `<option value="${esc(k)}"${String(a.kind || 'code') === k ? ' selected' : ''}>${esc(codeArtifactKindMeta(k).label)} (${esc(k)})</option>`).join('')}</select></div>
        </div>
        <div class="form-grid">
          <div class="field"><label class="field-label" for="ca-e-language">Language <span class="field-optional">optional</span></label><input class="input" id="ca-e-language" type="text" value="${esc(a.language || '')}" autocomplete="off" maxlength="40"></div>
          <div class="field"><label class="field-label" for="ca-e-tags">Tags <span class="field-optional">optional</span></label><input class="input" id="ca-e-tags" type="text" value="${esc(safeArray(a.tags).join(', '))}" placeholder="comma separated" autocomplete="off"><p class="hint">Clear the field to remove all tags.</p></div>
        </div>
        <div class="field"><label class="field-label" for="ca-e-desc">Description <span class="field-optional">optional</span></label><textarea class="textarea" id="ca-e-desc" rows="3">${esc(a.description || '')}</textarea><p class="hint">Clear the field to remove the description.</p></div>
        <div class="form-grid">
          <div class="field"><label class="field-label" for="ca-e-asset">Contract asset</label><select class="select" id="ca-e-asset">${caAssetOptionsHTML(assets, a.asset_id || '')}</select></div>
          <div class="field"><label class="field-label" for="ca-e-asset-version">Asset version</label><select class="select" id="ca-e-asset-version"><option value="">— none / unspecified —</option></select></div>
        </div>
        <div class="field"><label class="field-label" for="ca-e-finding">Finding</label><select class="select" id="ca-e-finding">${caFindingOptionsHTML(findings, a.finding_id || '')}</select><p class="hint">Leaving a link empty clears it; changing the asset clears its version unless a new version is chosen.</p></div>
        <div id="ca-e-error" hidden></div>
      </form>`,
      footer: `<span class="foot-note">${icon('info')} Use Add version on the artifact page to change file contents.</span><button class="btn btn-secondary" type="button" data-ca-e-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="ca-edit-form" id="ca-e-submit">${icon('check')} Save metadata</button>`,
      onMount: (m) => {
        const errBox = m.el.querySelector('#ca-e-error');
        const showErr = (msg) => { errBox.hidden = false; errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Could not update the artifact</span>${esc(msg)}</div></div>`; };
        const clearErr = () => { errBox.hidden = true; errBox.innerHTML = ''; };
        const assetSel = m.el.querySelector('#ca-e-asset');
        const verSel = m.el.querySelector('#ca-e-asset-version');
        const findingSel = m.el.querySelector('#ca-e-finding');
        const initialVersion = a.asset_version_id || '';
        // Seq-aware loader so an asset change cannot be overwritten by an older response.
        let localSeq = 0;
        async function loadVersionsSafe(selected = '') {
          const seq = ++localSeq;
          if (!assetSel.value) { verSel.innerHTML = `<option value="">— none / unspecified —</option>`; return; }
          let versions = [];
          try { const d = await api.get(`/api/assets/${enc(assetSel.value)}`); versions = safeArray(d && d.versions); } catch { versions = []; }
          if (seq !== localSeq) return;
          let html = `<option value="">— none / unspecified —</option>` + versions.map((v) => `<option value="${esc(v.id)}">${esc(v.label || v.id)} · ${esc(v.source || '')}</option>`).join('');
          if (selected && !versions.some((v) => v.id === selected)) html += `<option value="${esc(selected)}">${esc(shortId(selected, 18))} · linked version</option>`;
          verSel.innerHTML = html;
          if (selected) verSel.value = selected;
        }
        assetSel.addEventListener('change', () => { clearErr(); loadVersionsSafe(''); });
        m.el.querySelector('[data-ca-e-cancel]').addEventListener('click', () => m.close());
        loadVersionsSafe(initialVersion);
        m.el.querySelector('#ca-edit-form').addEventListener('submit', async (e) => {
          e.preventDefault();
          clearErr();
          const name = m.el.querySelector('#ca-e-name').value.trim();
          if (!name) { showErr('A name is required.'); return; }
          // Link fields are always sent. NOTE: the backend's Option<Option<String>> link
          // fields clear on an empty string (JSON null deserializes as "absent" with plain
          // serde); empty string is accepted by resolve_updated_links for explicit clears.
          const body = {
            name,
            description: m.el.querySelector('#ca-e-desc').value.trim(),
            kind: m.el.querySelector('#ca-e-kind').value || 'code',
            language: m.el.querySelector('#ca-e-language').value.trim(),
            tags: parseTagsInput(m.el.querySelector('#ca-e-tags').value),
            asset_id: assetSel.value || '',
            asset_version_id: verSel.value || '',
            finding_id: findingSel.value || '',
          };
          m.setClosable(false);
          await withBusy(m.el.querySelector('#ca-e-submit'), 'Saving…', async () => {
            try {
              const detail = await api.patch(`/api/code-artifacts/${enc(a.id)}`, body);
              invalidateCodeArtifactCaches();
              toast({ type: 'success', title: 'Artifact metadata updated', message: name });
              m.close();
              if (typeof onDone === 'function') onDone(detail);
            } catch (err) {
              m.setClosable(true);
              showErr(err.message || 'Could not update the artifact.');
            }
          });
        });
      },
    });
  }).catch((err) => toast({ type: 'error', title: 'Could not prepare the metadata form', message: err.message || 'Unknown error' }));
}

function openAddArtifactVersionModal(detail, selectedVersion, onDone) {
  if (!detail || !detail.artifact || !detail.artifact.id) return;
  const artifactId = detail.artifact.id;
  const latest = Number(detail.latest_version) || 1;
  const versions = safeArray(detail.versions).slice().sort((a, b) => Number(b.version) - Number(a.version));
  const baseDefault = Number(selectedVersion) || Number(detail.version) || latest;
  const versionOptions = versions.map((v) => `<option value="${esc(String(v.version))}"${Number(v.version) === baseDefault ? ' selected' : ''}>v${esc(String(v.version))}${Number(v.version) === latest ? ' (latest)' : ''} — ${esc(fmtDateTime(v.created_at))}${v.message ? ` · ${esc(truncate(v.message, 44))}` : ''}</option>`).join('');
  const modal = openModal({
    kicker: 'CODE ARTIFACT VERSION',
    title: `Add a version to ${detail.artifact.name || artifactId}`,
    subtitle: 'A version is an immutable full snapshot: the chosen base version plus file adds/replacements minus removed files. Identical content is rejected; at most 100 versions per artifact.',
    size: 'xl',
    body: `<form id="ca-ver-form" class="stack-sm" novalidate>
      <div class="form-grid">
        <div class="field"><label class="field-label" for="ca-ver-base">Base version</label><select class="select" id="ca-ver-base">${versionOptions}</select><p class="hint" id="ca-ver-base-hint"></p></div>
        <div class="field"><label class="field-label" for="ca-ver-message">Version message <span class="field-optional">optional</span></label><input class="input" id="ca-ver-message" type="text" placeholder="What changed?" autocomplete="off" maxlength="200"></div>
      </div>
      <div class="field">
        <label class="field-label" for="ca-ver-files">Add / replace files <span class="field-optional">optional</span></label>
        <input class="input" id="ca-ver-files" type="file" multiple>
        <p class="hint">Uploaded files are upserted onto the base version by path (existing paths are replaced). Limits: ${esc(fmtBytes(CA_MAX_FILE_BYTES))} per file, ${esc(fmtBytes(CA_MAX_TOTAL_BYTES))} total. File paths are editable below.</p>
        <div class="ca-stage" id="ca-ver-staged"></div>
      </div>
      <div class="field">
        <label class="field-label">Remove files from the base version <span class="field-optional">optional</span></label>
        <div id="ca-ver-remove"><div class="ca-stage-empty">Loading base files…</div></div>
      </div>
      <div id="ca-ver-error" hidden></div>
    </form>`,
    footer: `<span class="foot-note">${icon('info')} New versions are appended; the base version stays immutable and downloadable.</span><button class="btn btn-secondary" type="button" data-ca-ver-cancel>Cancel</button><button class="btn btn-primary" type="submit" form="ca-ver-form" id="ca-ver-submit">${icon('layers')} Add version</button>`,
    onMount: (m) => {
      const errBox = m.el.querySelector('#ca-ver-error');
      const showErr = (msg) => { errBox.hidden = false; errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Could not add the version</span>${esc(msg)}</div></div>`; };
      const clearErr = () => { errBox.hidden = true; errBox.innerHTML = ''; };
      const baseSel = m.el.querySelector('#ca-ver-base');
      const baseHint = m.el.querySelector('#ca-ver-base-hint');
      const removeHost = m.el.querySelector('#ca-ver-remove');
      let baseManifest = [];
      let manifestSeq = 0;
      function updateBaseHint() {
        const base = Number(baseSel.value);
        if (base === latest) baseHint.textContent = `Based on the latest version (v${latest}).`;
        else baseHint.textContent = `Based on v${base}; latest is v${latest}. Changes made in v${base + 1}${latest > base + 1 ? `–v${latest}` : ''} are not included unless you add them here.`;
      }
      function renderRemoveList() {
        if (!baseManifest.length) { removeHost.innerHTML = `<div class="ca-stage-empty">The base version has no files.</div>`; return; }
        removeHost.innerHTML = `<div class="ca-remove-list">${baseManifest.map((f) => `<label class="ca-remove-opt"><input type="checkbox" data-ca-remove-path="${esc(f.path)}"><span class="mono">${esc(f.path)}</span><span class="dim">${esc(fmtBytes(Number(f.size) || 0))}</span></label>`).join('')}</div><p class="hint" style="margin-top:5px">Checked files are removed in the new version. A path cannot be both added and removed.</p>`;
      }
      async function loadBaseManifest() {
        const base = Number(baseSel.value);
        const seq = ++manifestSeq;
        if (base === Number(detail.version)) {
          baseManifest = safeArray(detail.files);
          renderRemoveList();
          return;
        }
        removeHost.innerHTML = `<div class="ca-stage-empty">Loading v${esc(String(base))} files…</div>`;
        let files = [];
        try {
          const d = await api.get(`/api/code-artifacts/${enc(artifactId)}?version=${enc(base)}`);
          files = safeArray(d && d.files);
        } catch {
          if (seq === manifestSeq) removeHost.innerHTML = `<div class="hint">Could not load files for v${esc(String(base))}.</div>`;
          return;
        }
        if (seq !== manifestSeq) return;
        baseManifest = files;
        renderRemoveList();
      }
      const stager = makeCodeArtifactStager({
        listEl: m.el.querySelector('#ca-ver-staged'),
        fileInput: m.el.querySelector('#ca-ver-files'),
        onError: showErr,
        onClearError: clearErr,
      });
      m.el.querySelector('#ca-ver-files').addEventListener('change', clearErr);
      baseSel.addEventListener('change', () => { clearErr(); updateBaseHint(); loadBaseManifest(); });
      m.el.querySelector('[data-ca-ver-cancel]').addEventListener('click', () => m.close());
      updateBaseHint();
      loadBaseManifest();
      m.el.querySelector('#ca-ver-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        clearErr();
        const base = Number(baseSel.value);
        const removePaths = Array.from(m.el.querySelectorAll('[data-ca-remove-path]:checked')).map((cb) => cb.getAttribute('data-ca-remove-path') || '').filter(Boolean);
        const files = stager.payload();
        const check = stager.validate({ allowEmpty: true });
        if (check) { showErr(check); return; }
        if (!files.length && !removePaths.length) { showErr('No changes: add/replace at least one file or remove one from the base version.'); return; }
        const added = new Set(stager.normalizedPaths().map((p) => p.toLowerCase()));
        const conflict = removePaths.find((p) => added.has(String(p).toLowerCase()));
        if (conflict) { showErr(`"${conflict}" cannot be both added/replaced and removed in the same version.`); return; }
        const body = { base_version: base, files, remove_paths: removePaths };
        const msg = m.el.querySelector('#ca-ver-message').value.trim();
        if (msg) body.message = msg;
        m.setClosable(false);
        await withBusy(m.el.querySelector('#ca-ver-submit'), 'Adding version…', async () => {
          try {
            const res = await api.post(`/api/code-artifacts/${enc(artifactId)}/versions`, body);
            invalidateCodeArtifactCaches();
            const newVersion = res && res.version != null ? res.version : (res && res.latest_version);
            toast({ type: 'success', title: 'Version added', message: `${detail.artifact.name || artifactId} · v${newVersion != null ? newVersion : '?'}${msg ? ` · ${truncate(msg, 48)}` : ''}`, timeout: 5000 });
            m.close();
            if (typeof onDone === 'function') onDone(res);
          } catch (err) {
            m.setClosable(true);
            showErr(err.message || 'Could not add the version.');
          }
        });
      });
    },
  });
  return modal;
}

// ---- library list page -----------------------------------------------------

function codeArtifactCardHTML(a, q = '') {
  const id = String(a.id || '');
  const name = a.name || id;
  const tags = safeArray(a.tags);
  const latest = a.latest_version != null ? Number(a.latest_version) : null;
  const versionCount = Number(a.version_count) || 0;
  const latestMsg = a.latest_message || '';
  const latestAt = a.latest_created_at || a.updated_at || a.created_at;
  const latestBy = a.latest_created_by || a.created_by;
  const latestRole = a.latest_agent_role || a.created_agent_role;
  const latestRun = a.latest_run_id || a.created_run_id;
  const latestAgent = a.latest_agent_id || a.created_agent_id;
  return `<article class="panel ca-card reveal">
    <div class="ca-card-top">
      ${codeArtifactKindPill(a.kind)}
      ${a.language ? `<span class="ca-lang">${esc(a.language)}</span>` : ''}
      <a class="ca-card-name" href="#/code-artifacts/${enc(id)}">${highlight(name, q)}</a>
      <span class="ca-card-id mono" title="${esc(id)}">${esc(shortId(id, 12))}</span>
      <button class="icon-btn" type="button" data-copy="${esc(id)}" title="Copy artifact id" aria-label="Copy artifact id">${icon('copy')}</button>
    </div>
    ${a.description ? `<p class="ca-card-desc">${esc(truncate(a.description, 230))}</p>` : ''}
    <div class="ca-card-stats">
      <span>${icon('file')} ${fmtNum(Number(a.file_count) || 0)} file${Number(a.file_count) === 1 ? '' : 's'}</span>
      <span>${icon('layers')} v${esc(String(latest ?? 1))}${versionCount > 1 ? ` · ${fmtNum(versionCount)} versions` : ''}</span>
      <span>${icon('database')} ${esc(fmtBytes(Number(a.total_size) || 0))}</span>
      ${latestMsg ? `<span class="ca-card-msg" title="${esc(latestMsg)}">${icon('terminal')} ${esc(truncate(latestMsg, 44))}</span>` : ''}
    </div>
    ${(a.asset_id || a.finding_id) ? `<div class="ca-card-links">${codeArtifactAssetHTML(a)}${codeArtifactFindingHTML(a)}</div>` : ''}
    ${tags.length ? `<div class="cluster ca-card-tags">${tags.slice(0, 6).map((t) => `<span class="tag">${esc(t)}</span>`).join('')}${tags.length > 6 ? `<span class="tag">+${tags.length - 6}</span>` : ''}</div>` : ''}
    <div class="ca-card-prov">${codeArtifactProvenanceHTML({ by: latestBy, role: latestRole, runId: latestRun, agentId: latestAgent, at: latestAt })}</div>
    <div class="ca-card-foot">
      <a class="btn btn-xs btn-secondary" href="#/code-artifacts/${enc(id)}">${icon('code')} Open</a>
      <a class="btn btn-xs btn-ghost" href="${esc(codeArtifactZipURL(id))}" download title="Download latest version as ZIP">${icon('download')} Download ZIP</a>
      <button class="btn btn-xs btn-ghost" type="button" data-ca-card-edit="${esc(id)}">${icon('sliders')} Edit metadata</button>
      <button class="btn btn-xs btn-danger-ghost" type="button" data-ca-card-delete="${esc(id)}" aria-label="Delete ${esc(name)}">${icon('trash')}</button>
    </div>
  </article>`;
}

async function pageCodeArtifacts(view, token) {
  const q = (sel) => view.querySelector(sel);
  const query = asObject(state.route.query);
  const wantsNew = String(query.new || '') === '1';
  const prefill = { assetId: query.asset_id || '', findingId: query.finding_id || '' };
  const filters = {
    q: query.q || '',
    kind: CODE_ARTIFACT_KINDS.includes(query.kind) ? query.kind : 'all',
    language: query.language || 'all',
    // `new=1` deep links clear the query, so do not keep the prefill as a list filter.
    assetId: wantsNew ? '' : (query.asset_id || ''),
    findingId: wantsNew ? '' : (query.finding_id || ''),
  };
  let all = [];
  let total = 0;
  let loadedOnce = false;
  let loadSeq = 0;
  let languageCatalog = [];
  const filterLabels = { asset: null, finding: null };
  const activeFilterCount = () => (filters.q.trim() ? 1 : 0) + (filters.kind !== 'all' ? 1 : 0) + (filters.language !== 'all' ? 1 : 0) + (filters.assetId ? 1 : 0) + (filters.findingId ? 1 : 0);

  view.innerHTML = `${pageHead({
    kicker: 'CODE ARTIFACTS',
    title: 'Code artifacts',
    sub: 'A workbench-wide library of source, decompiled code, scripts, patches and notes linked to contract assets and findings. Every artifact keeps immutable versions, a searchable file tree and a ZIP export.',
    actions: `<button class="btn btn-sm btn-secondary" type="button" id="ca-refresh-btn">${icon('refresh')} Refresh</button><button class="btn btn-sm btn-primary" type="button" id="ca-new-btn">${icon('upload')} New artifact</button>`,
  })}
  <div class="filter-bar reveal">
    <div class="filter-search">${icon('search')}<input class="input" id="ca-search" type="search" placeholder="Search name, description, kind, language, tag, path…" aria-label="Search code artifacts" value="${esc(filters.q)}" autocomplete="off" spellcheck="false"></div>
    <select class="select filter-select" id="ca-kind" aria-label="Filter by artifact kind"><option value="all">All kinds</option>${CODE_ARTIFACT_KINDS.map((k) => `<option value="${esc(k)}"${filters.kind === k ? ' selected' : ''}>${esc(codeArtifactKindMeta(k).label)}</option>`).join('')}</select>
    <select class="select filter-select" id="ca-language" aria-label="Filter by language"><option value="all">All languages</option></select>
    <span class="spacer" style="flex:1"></span>
    <span class="result-count" id="ca-count" aria-live="polite">loading…</span>
  </div>
  <div class="chips-scroll reveal" id="ca-filter-chips" style="margin-bottom:12px" role="group" aria-label="Active filters"></div>
  <div id="ca-body"><div class="ca-card-grid">${Array.from({ length: 6 }, () => '<div class="sk" style="height:190px;border-radius:8px"></div>').join('')}</div></div>`;

  const searchInput = q('#ca-search');
  const kindSel = q('#ca-kind');
  const languageSel = q('#ca-language');
  const chipsEl = q('#ca-filter-chips');
  const bodyEl = q('#ca-body');
  const countEl = q('#ca-count');

  if (wantsNew) {
    try { history.replaceState(null, '', '#/code-artifacts'); } catch { /* noop */ }
    state.route = { ...state.route, name: 'codeArtifacts', id: null, query: {} };
  }

  function syncListUrl() {
    const sp = new URLSearchParams();
    if (filters.q.trim()) sp.set('q', filters.q.trim());
    if (filters.kind !== 'all') sp.set('kind', filters.kind);
    if (filters.language !== 'all') sp.set('language', filters.language);
    if (filters.assetId) sp.set('asset_id', filters.assetId);
    if (filters.findingId) sp.set('finding_id', filters.findingId);
    const qs = sp.toString();
    const hash = `#/code-artifacts${qs ? `?${qs}` : ''}`;
    if (location.hash !== hash) { try { history.replaceState(null, '', hash); } catch { /* noop */ } }
    state.route = { ...state.route, name: 'codeArtifacts', id: null, query: Object.fromEntries(sp.entries()) };
  }
  function addLanguage(lang) {
    const l = String(lang || '').trim();
    if (!l) return;
    if (!languageCatalog.some((x) => x.toLowerCase() === l.toLowerCase())) languageCatalog.push(l);
  }
  function renderLanguageOptions() {
    if (filters.language !== 'all') addLanguage(filters.language);
    languageCatalog.sort((a, b) => a.localeCompare(b));
    const current = filters.language;
    languageSel.innerHTML = `<option value="all">All languages</option>` + languageCatalog.map((l) => `<option value="${esc(l)}"${current.toLowerCase() === l.toLowerCase() ? ' selected' : ''}>${esc(l)}</option>`).join('');
    languageSel.value = current === 'all' ? 'all' : (languageCatalog.find((l) => l.toLowerCase() === current.toLowerCase()) || current);
  }
  function renderFilterChips() {
    const chips = [];
    if (filters.assetId) {
      const a = filterLabels.asset;
      const label = a ? (a.name || a.id) : shortId(filters.assetId, 16);
      chips.push(`<button class="chip is-active ca-filter-chip" type="button" data-ca-clear-filter="asset_id" aria-label="Remove asset filter">${icon('layers')}<span>asset: ${esc(label)}</span>${icon('x')}</button>`);
    }
    if (filters.findingId) {
      const f = filterLabels.finding;
      const label = f ? ((f.code ? f.code + ' · ' : '') + truncate(f.title || f.id || filters.findingId, 44)) : shortId(filters.findingId, 16);
      chips.push(`<button class="chip is-active ca-filter-chip" type="button" data-ca-clear-filter="finding_id" aria-label="Remove finding filter">${icon('shield')}<span>finding: ${esc(label)}</span>${icon('x')}</button>`);
    }
    if (filters.assetId || filters.findingId) {
      chips.push(`<button class="chip" type="button" data-ca-clear-filters>${icon('x')} Clear filters</button>`);
    }
    chipsEl.innerHTML = chips.join('');
  }
  async function resolveFilterLabels() {
    let changed = false;
    if (filters.assetId && !filterLabels.asset) {
      try {
        const res = await api.get(`/api/assets/${enc(filters.assetId)}`);
        const a = res && res.asset ? res.asset : res;
        if (a && a.id) { filterLabels.asset = { id: a.id, name: a.name, kind: a.kind }; changed = true; }
      } catch { /* ignore */ }
      if (!filterLabels.asset) { filterLabels.asset = { id: filters.assetId, name: shortId(filters.assetId, 16) }; changed = true; }
    }
    if (filters.findingId && !filterLabels.finding) {
      try {
        const res = await api.get(`/api/findings/${enc(filters.findingId)}`);
        const f = res && res.finding ? res.finding : res;
        if (f && f.id) { filterLabels.finding = { id: f.id, code: f.code, title: f.title, severity: f.severity }; changed = true; }
      } catch { /* ignore */ }
      if (!filterLabels.finding) { filterLabels.finding = { id: filters.findingId, title: shortId(filters.findingId, 16) }; changed = true; }
    }
    if (changed && isCurrent(token) && chipsEl) renderFilterChips();
  }
  function renderBody() {
    if (!bodyEl) return;
    if (!all.length) {
      if (!loadedOnce) return;
      if (activeFilterCount() > 0) {
        bodyEl.innerHTML = `<div class="panel">${emptyState({ iconName: 'filter', title: 'No code artifacts match these filters', text: 'Try a broader search, another kind or language, or clear the active filters to see the whole library.', actions: [{ label: 'Clear filters', icon: 'x', attrs: 'data-ca-clear-filters' }], inline: true })}</div>`;
      } else {
        bodyEl.innerHTML = `<div class="panel">${emptyState({ iconName: 'code', title: 'No code artifacts yet', text: 'Upload source files, decompiled output, scripts, patches or notes — alone or linked to a contract asset or finding. Pasted text files work too.', actions: [{ label: 'New artifact', icon: 'upload', attrs: 'data-ca-new' }] })}</div>`;
      }
      return;
    }
    const more = total > all.length ? `<div class="hint" style="margin-bottom:8px">Showing the first ${fmtNum(all.length)} of ${fmtNum(total)} artifacts — narrow the search or filters to see more.</div>` : '';
    bodyEl.innerHTML = `${more}<div class="ca-card-grid reveal">${all.map((a) => codeArtifactCardHTML(a, filters.q)).join('')}</div>`;
  }
  async function load() {
    const seq = ++loadSeq;
    try {
      const params = { limit: 500 };
      if (filters.q.trim()) params.q = filters.q.trim();
      if (filters.kind !== 'all') params.kind = filters.kind;
      if (filters.language !== 'all') params.language = filters.language;
      if (filters.assetId) params.asset_id = filters.assetId;
      if (filters.findingId) params.finding_id = filters.findingId;
      const res = await api.get(codeArtifactListPath(params));
      if (seq !== loadSeq || !isCurrent(token)) return;
      const norm = normalizeArtifactList(res);
      all = norm.artifacts;
      total = norm.total;
      loadedOnce = true;
      for (const a of all) addLanguage(a.language);
      if (filters.assetId && !filterLabels.asset) {
        const hit = all.find((x) => x.asset && x.asset.id === filters.assetId);
        if (hit) filterLabels.asset = hit.asset;
      }
      if (filters.findingId && !filterLabels.finding) {
        const hit = all.find((x) => x.finding && x.finding.id === filters.findingId);
        if (hit) filterLabels.finding = hit.finding;
      }
      renderLanguageOptions();
      renderFilterChips();
      countEl.textContent = `${all.length} of ${total} artifact${total === 1 ? '' : 's'}`;
      renderBody();
    } catch (err) {
      if (seq !== loadSeq || !isCurrent(token)) return;
      all = [];
      total = 0;
      loadedOnce = true;
      countEl.textContent = '—';
      renderFilterChips();
      bodyEl.innerHTML = `<div class="panel">${errorState(err, { title: 'Could not load code artifacts', hint: 'The API server may still be starting.' })}</div>`;
      bindRetry(bodyEl, () => load());
    }
  }
  async function openCreate() {
    openCreateArtifactModal({
      assetId: prefill.assetId,
      findingId: prefill.findingId,
      onDone: (detail) => {
        const id = detail && detail.artifact && detail.artifact.id;
        if (id) navigate(`#/code-artifacts/${enc(id)}`);
        else load();
      },
    });
    // The prefill is one-shot: a second "New artifact" opens an unlinked form.
    prefill.assetId = '';
    prefill.findingId = '';
  }
  function clearFilters() {
    filters.q = '';
    filters.kind = 'all';
    filters.language = 'all';
    filters.assetId = '';
    filters.findingId = '';
    searchInput.value = '';
    kindSel.value = 'all';
    languageSel.value = 'all';
    syncListUrl();
    renderLanguageOptions();
    renderFilterChips();
    load();
  }
  async function clearFilterKey(key) {
    if (key === 'asset_id') filters.assetId = '';
    else if (key === 'finding_id') filters.findingId = '';
    else return;
    syncListUrl();
    renderFilterChips();
    await load();
  }

  const loadSoon = debounce(() => { if (isCurrent(token)) load(); }, 500);
  searchInput.addEventListener('input', debounce(() => {
    filters.q = searchInput.value;
    syncListUrl();
    load();
  }, 220));
  kindSel.addEventListener('change', () => { filters.kind = kindSel.value || 'all'; syncListUrl(); load(); });
  languageSel.addEventListener('change', () => { filters.language = languageSel.value || 'all'; syncListUrl(); load(); });
  chipsEl.addEventListener('click', (e) => {
    const clearKey = e.target.closest('[data-ca-clear-filter]');
    if (clearKey) { e.preventDefault(); clearFilterKey(clearKey.getAttribute('data-ca-clear-filter')); return; }
    if (e.target.closest('[data-ca-clear-filters]')) { e.preventDefault(); clearFilters(); }
  });
  bodyEl.addEventListener('click', async (e) => {
    if (e.target.closest('[data-ca-new]')) { e.preventDefault(); openCreate(); return; }
    if (e.target.closest('[data-ca-clear-filters]')) { e.preventDefault(); clearFilters(); return; }
    const editBtn = e.target.closest('[data-ca-card-edit]');
    if (editBtn) {
      const a = all.find((x) => x.id === editBtn.getAttribute('data-ca-card-edit'));
      if (!a) return;
      openEditArtifactModal(a, () => { load(); });
      return;
    }
    const delBtn = e.target.closest('[data-ca-card-delete]');
    if (delBtn) {
      const id = delBtn.getAttribute('data-ca-card-delete');
      const a = all.find((x) => x.id === id);
      if (!a) return;
      const ok = await confirmDialog({
        kicker: 'DELETE CODE ARTIFACT',
        title: `Delete ${a.name || a.id}?`,
        message: `Removes ${Number(a.version_count) || 1} version(s), all stored file blobs and the links to its asset/finding. This cannot be undone.`,
        confirmLabel: 'Delete artifact',
        cancelLabel: 'Keep artifact',
        danger: true,
      });
      if (!ok) return;
      try {
        const res = await api.del(`/api/code-artifacts/${enc(id)}`);
        invalidateCodeArtifactCaches();
        toast({ type: 'success', title: 'Code artifact deleted', message: `${a.name || a.id}${res && res.versions_removed != null ? ` · ${res.versions_removed} version(s) removed` : ''}` });
        await load();
      } catch (err) {
        toast({ type: 'error', title: 'Could not delete code artifact', message: err.message || 'Unknown error' });
      }
    }
  });
  q('#ca-new-btn').addEventListener('click', () => openCreate());
  q('#ca-refresh-btn').addEventListener('click', async (e) => { await withBusy(e.currentTarget, 'Refreshing…', async () => { await load(); }); });
  state.pageEventHandler = (ev) => { if (ev && ev.kind === 'code_artifact') loadSoon(); };
  onLeave(() => loadSoon.cancel());

  syncListUrl();
  renderLanguageOptions();
  renderFilterChips();
  await load();
  if (filters.assetId || filters.findingId) resolveFilterLabels();
  if (wantsNew && isCurrent(token)) openCreate();
}

// ---- artifact detail page --------------------------------------------------

async function pageCodeArtifact(view, token, artifactId) {
  const q = (sel) => view.querySelector(sel);
  if (!artifactId) { view.innerHTML = `<div class="panel">${errorState(new Error('No artifact id in the URL'), { title: 'Missing artifact id', retry: false })}</div>`; return; }
  view.innerHTML = `${backLink('#/code-artifacts', 'All code artifacts')}<div class="sk sk-panel" style="height:170px;margin-bottom:14px;border-radius:18px"></div><div class="sk sk-tall"></div>`;

  let detail = null;
  let selectedVersion = null;
  let selectedPath = null;
  let fileState = null; // { key, loading, ...result }
  const fileCache = new Map(); // key `${version}:${path}` -> result
  let editing = null; // { path, content, original, message, dirty }
  let editorSaving = false;
  let deleting = false;
  let deferredReload = false;
  let loadSeq = 0;
  let fileSeq = 0;
  let filePromise = null;
  let filePromiseKey = '';
  let editGuardActive = false;
  let editGuardBusy = false;

  const qv = Number(state.route.query && state.route.query.version);
  const initialVersion = Number.isFinite(qv) && qv > 0 ? qv : null;

  // ---- state helpers ----
  function currentFile() {
    if (!detail || !selectedPath) return null;
    return safeArray(detail.files).find((f) => f.path === selectedPath) || null;
  }
  function fileKey() { return detail ? `${detail.version}:${selectedPath || ''}` : ''; }
  function loadedFile() {
    if (!detail || !selectedPath) return null;
    const key = fileKey();
    if (fileState && fileState.key === key) return fileState.loading ? null : fileState;
    return fileCache.get(key) || null;
  }
  function clearEditState() {
    editing = null;
    uninstallEditGuard();
  }
  async function confirmDiscardEdit() {
    if (!editing || !editing.dirty) return true;
    return confirmDialog({
      kicker: 'UNSAVED EDIT',
      title: 'Discard unsaved changes?',
      message: `Your edit to ${editing.path} has not been saved as a new version. Leaving this file discards those changes.`,
      confirmLabel: 'Discard changes',
      cancelLabel: 'Keep editing',
      danger: true,
    });
  }
  function syncVersionUrl(version) {
    if (!detail) return;
    const latest = Number(detail.latest_version);
    const v = Number(version);
    const nonLatest = Number.isFinite(v) && Number.isFinite(latest) && v !== latest;
    const want = nonLatest ? `#/code-artifacts/${enc(artifactId)}?version=${enc(v)}` : `#/code-artifacts/${enc(artifactId)}`;
    if (location.hash !== want) { try { history.replaceState(null, '', want); } catch { /* noop */ } }
    state.route = { ...state.route, name: 'codeArtifact', id: artifactId, query: nonLatest ? { version: String(v) } : {} };
  }
  async function fetchArtifact(version) {
    const v = version == null || version === '' ? null : Number(version);
    const path = v != null && Number.isFinite(v) && v > 0
      ? `/api/code-artifacts/${enc(artifactId)}?version=${enc(v)}`
      : `/api/code-artifacts/${enc(artifactId)}`;
    const d = await api.get(path);
    if (!d || !d.artifact || !d.artifact.id) throw new ApiError('Code artifact not found', 404, path);
    return d;
  }
  function applyDetail(d) {
    detail = d;
    selectedVersion = Number(d.version);
    syncVersionUrl(d.version);
    const files = safeArray(d.files);
    if (selectedPath && !files.some((f) => f.path === selectedPath)) selectedPath = null;
    if (!selectedPath && files.length) selectedPath = files[0].path;
    fileState = null;
    if (isCurrent(token)) {
      renderArtifactPage();
      ensureFileLoaded();
    }
  }
  async function loadDetail(version) {
    const seq = ++loadSeq;
    try {
      const d = await fetchArtifact(version);
      if (seq !== loadSeq || !isCurrent(token)) return;
      clearEditState();
      applyDetail(d);
    } catch (err) {
      if (seq !== loadSeq || !isCurrent(token)) return;
      const hint = err && err.status === 404 ? 'It may have been removed, or the version does not exist.' : 'It may have been removed, or the API server is still starting.';
      view.innerHTML = `${backLink('#/code-artifacts', 'All code artifacts')}<div class="panel">${errorState(err, { title: 'Could not load this code artifact', hint })}</div>`;
      bindRetry(view, () => renderRoute());
    }
  }

  async function ensureFileLoaded({ force = false } = {}) {
    if (!detail || !selectedPath) return;
    const file = currentFile();
    if (!file) return;
    const key = fileKey();
    const cached = fileCache.get(key);
    if (cached && !force) {
      if (!(fileState && fileState.key === key && fileState.loading !== true)) {
        fileState = { key, loading: false, ...cached };
        renderArtifactPage();
      }
      return;
    }
    if (filePromise && filePromiseKey === key && !force) { await filePromise; return; }
    fileState = { key, loading: true };
    renderArtifactPage();
    const seq = ++fileSeq;
    const artId = detail.artifact.id;
    const version = detail.version;
    const path = file.path;
    const encoding = file.encoding;
    const p = (async () => {
      let result;
      try {
        const res = await api.request(codeArtifactFileURL(artId, version, path), { raw: true });
        if (encoding === 'binary') {
          const buf = await res.arrayBuffer();
          const bytes = new Uint8Array(buf);
          const dump = hexDump(bytes);
          result = { kind: 'binary', dumpHtml: dump.html, truncated: dump.truncated, shown: dump.shown, size: bytes.length };
        } else {
          const text = await res.text();
          result = { kind: 'text', text };
        }
      } catch (err) {
        result = { error: err };
      }
      fileCache.set(key, result);
      if (seq === fileSeq && fileKey() === key) {
        fileState = { key, loading: false, ...result };
        if (isCurrent(token)) renderArtifactPage();
      }
    })();
    filePromise = p;
    filePromiseKey = key;
    try { await p; } finally { if (filePromise === p) { filePromise = null; filePromiseKey = ''; } }
  }

  // ---- edit guard (unsaved changes vs. links / unload) ----
  function onEditGuardBeforeUnload(e) {
    if (editing && editing.dirty) { e.preventDefault(); e.returnValue = ''; }
  }
  async function onEditGuardClick(e) {
    if (!editing || !editing.dirty || editGuardBusy) return;
    if (!e.target || typeof e.target.closest !== 'function') return;
    const a = e.target.closest('a[href]');
    const refreshBtn = e.target.closest('#refresh-btn');
    const searchItem = e.target.closest('.search-item');
    let href = '';
    let action = '';
    if (a) {
      const h = a.getAttribute('href') || '';
      if (!h.startsWith('#/') || h === location.hash) return;
      href = h;
      action = 'leave';
    } else if (refreshBtn) {
      action = 'refresh';
    } else if (searchItem) {
      action = 'search';
    } else {
      return;
    }
    e.preventDefault();
    e.stopPropagation();
    editGuardBusy = true;
    try {
      const ok = await confirmDialog({
        kicker: 'UNSAVED EDIT',
        title: 'Discard unsaved changes?',
        message: `Your edit to ${editing.path} has not been saved as a new version. ${action === 'refresh' ? 'Refreshing' : action === 'search' ? 'Opening another view' : 'Leaving'} this page discards those changes.`,
        confirmLabel: action === 'refresh' ? 'Discard & refresh' : action === 'search' ? 'Discard & open' : 'Discard & leave',
        cancelLabel: 'Keep editing',
        danger: true,
      });
      if (ok) {
        clearEditState();
        deferredReload = false;
        if (action === 'refresh') triggerRefresh();
        else if (action === 'search') {
          const idx = Number(searchItem.getAttribute('data-search-index'));
          const item = search.items[idx];
          if (item) goSearchItem(item);
        } else if (location.hash === href) renderRoute();
        else location.hash = href;
      }
    } finally {
      editGuardBusy = false;
    }
  }
  function installEditGuard() {
    if (editGuardActive) return;
    editGuardActive = true;
    document.addEventListener('click', onEditGuardClick, true);
    window.addEventListener('beforeunload', onEditGuardBeforeUnload);
  }
  function uninstallEditGuard() {
    if (!editGuardActive) return;
    editGuardActive = false;
    document.removeEventListener('click', onEditGuardClick, true);
    window.removeEventListener('beforeunload', onEditGuardBeforeUnload);
  }

  // ---- editing ----
  async function startEditing() {
    if (!detail || !selectedPath) return;
    const file = currentFile();
    if (!file) return;
    if (file.encoding !== 'utf-8') { toast({ type: 'info', title: 'Binary file', message: 'Only text files can be edited inline — add a new version to replace a binary file.' }); return; }
    if (Number(detail.version) !== Number(detail.latest_version)) {
      toast({ type: 'info', title: 'Viewing an older version', message: `Editing is only available on the latest version (v${detail.latest_version}). Use Edit latest, or add a version based on v${detail.version}.` });
      return;
    }
    if (editing && editing.path === selectedPath) { return; }
    if (editing) { if (!(await confirmDiscardEdit())) return; clearEditState(); }
    await ensureFileLoaded();
    const data = loadedFile();
    if (!data || data.error) {
      toast({ type: 'error', title: 'Could not load the file for editing', message: (data && data.error && data.error.message) || 'The raw file could not be read.' });
      return;
    }
    if (data.kind !== 'text') { toast({ type: 'info', title: 'Binary file', message: 'Only text files can be edited inline.' }); return; }
    editing = { path: selectedPath, content: data.text, original: data.text, message: `Edit ${selectedPath}`, dirty: false };
    installEditGuard();
    renderArtifactPage();
    requestAnimationFrame(() => {
      const ta = view.querySelector('#ca-editor');
      if (!ta) return;
      // Never steal focus the user already moved to the message field (or elsewhere in the view).
      const ae = document.activeElement;
      if (ae === ta) return;
      if (ae && ae !== document.body && view.contains(ae)) return;
      ta.focus({ preventScroll: false });
    });
  }
  async function cancelEdit() {
    if (!editing) return;
    if (editing.dirty) {
      const ok = await confirmDialog({
        kicker: 'DISCARD EDIT',
        title: 'Discard this edit?',
        message: `Your changes to ${editing.path} will be lost. They have not been saved as a new version.`,
        confirmLabel: 'Discard changes',
        cancelLabel: 'Keep editing',
        danger: true,
      });
      if (!ok) return;
    }
    const wasDeferred = deferredReload;
    deferredReload = false;
    clearEditState();
    renderArtifactPage();
    ensureFileLoaded();
    if (wasDeferred) refreshFromSse();
  }
  async function saveEdit() {
    if (!editing || editorSaving || !detail) return;
    if (!editing.dirty) { toast({ type: 'info', title: 'No changes to save', message: 'Edit the file content before saving a new version.' }); return; }
    const a = detail.artifact;
    const path = editing.path;
    const content = editing.content;
    const message = String(editing.message || '').trim();
    const baseVersion = Number(detail.latest_version);
    const errBox = view.querySelector('#ca-edit-error');
    const btn = view.querySelector('[data-ca-edit-save]');
    if (errBox) { errBox.hidden = true; errBox.innerHTML = ''; }
    editorSaving = true;
    try {
      await withBusy(btn, 'Saving…', async () => {
        try {
          const body = { base_version: baseVersion, files: [{ path, content }] };
          if (message) body.message = message;
          const res = await api.post(`/api/code-artifacts/${enc(a.id)}/versions`, body);
          invalidateCodeArtifactCaches();
          const newVersion = res && res.version != null ? res.version : (res && res.latest_version);
          clearEditState();
          selectedPath = path;
          toast({ type: 'success', title: 'Saved as a new version', message: `${a.name || a.id}${newVersion != null ? ` · v${newVersion}` : ''} · ${path}`, timeout: 5500, iconName: 'check' });
          if (res && res.artifact) applyDetail(res);
          else await loadDetail(newVersion);
          if (deferredReload) { deferredReload = false; refreshFromSse(); }
        } catch (err) {
          if (errBox) {
            errBox.hidden = false;
            errBox.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Could not save the new version</span>${esc(err.message || 'Unknown error')}</div></div>`;
          }
          toast({ type: 'error', title: 'Could not save the new version', message: err.message || 'Unknown error' });
        }
      });
    } finally {
      editorSaving = false;
    }
  }
  async function leaveEditForAction() {
    if (!editing) return true;
    if (editing.dirty && !(await confirmDiscardEdit())) return false;
    const wasDeferred = deferredReload;
    deferredReload = false;
    clearEditState();
    renderArtifactPage();
    ensureFileLoaded();
    if (wasDeferred) refreshFromSse();
    return true;
  }
  async function editLatest() {
    if (!detail || !selectedPath) return;
    const latest = Number(detail.latest_version);
    if (Number(selectedVersion) !== latest) {
      if (editing && editing.dirty && !(await confirmDiscardEdit())) return;
      clearEditState();
      await loadDetail(latest);
    }
    await startEditing();
  }
  async function switchVersion(version) {
    const v = Number(version);
    if (!Number.isFinite(v) || v < 1 || !detail || Number(detail.version) === v) return;
    if (editing) {
      if (!(await confirmDiscardEdit())) return false;
      clearEditState();
    }
    deferredReload = false;
    await loadDetail(v);
    return true;
  }
  async function deleteArtifact() {
    if (!detail) return;
    const a = detail.artifact;
    const ok = await confirmDialog({
      kicker: 'DELETE CODE ARTIFACT',
      title: `Delete ${a.name || a.id}?`,
      message: `Removes ${Number(a.version_count) || safeArray(detail.versions).length || 1} version(s), all stored file blobs and the links to its asset/finding. This cannot be undone.`,
      confirmLabel: 'Delete artifact',
      cancelLabel: 'Keep artifact',
      danger: true,
    });
    if (!ok) return;
    deleting = true;
    try {
      const res = await api.del(`/api/code-artifacts/${enc(a.id)}`);
      invalidateCodeArtifactCaches();
      deferredReload = false;
      clearEditState();
      toast({ type: 'success', title: 'Code artifact deleted', message: `${a.name || a.id}${res && res.versions_removed != null ? ` · ${res.versions_removed} version(s) removed` : ''}` });
      navigate('#/code-artifacts');
    } catch (err) {
      deleting = false;
      toast({ type: 'error', title: 'Could not delete code artifact', message: err.message || 'Unknown error' });
    }
  }
  async function refreshFromSse() {
    if (!isCurrent(token) || !detail) return;
    if (editing && editing.dirty) { deferredReload = true; return; }
    const seq = ++loadSeq;
    const wasLatest = Number(detail.version) === Number(detail.latest_version);
    try {
      const d = await fetchArtifact(wasLatest ? undefined : selectedVersion);
      if (seq !== loadSeq || !isCurrent(token)) return;
      const files = safeArray(d.files);
      if (editing && !files.some((f) => f.path === editing.path)) clearEditState();
      applyDetail(d);
    } catch (err) {
      if (seq !== loadSeq || !isCurrent(token)) return;
      if (err && err.status === 404) {
        deferredReload = false;
        clearEditState();
        toast({ type: 'error', title: 'Code artifact removed', message: 'It was deleted by another session.' });
        navigate('#/code-artifacts');
      }
    }
  }

  // ---- rendering ----
  function renderArtifactPage() {
    if (!detail || !detail.artifact) return;
    const a = detail.artifact;
    const version = Number(detail.version);
    const latest = Number(detail.latest_version);
    const vi = asObject(detail.version_info);
    const files = safeArray(detail.files);
    const versions = safeArray(detail.versions);
    const viewingLatest = version === latest;
    const file = selectedPath ? files.find((f) => f.path === selectedPath) || null : null;
    const loaded = loadedFile();
    const totalSize = Number(vi.total_size) || files.reduce((n, f) => n + (Number(f.size) || 0), 0);
    const tags = safeArray(a.tags);
    const assetLink = codeArtifactAssetHTML(a);
    const findingLink = codeArtifactFindingHTML(a);
    const versionOptions = versions.slice().sort((x, y) => Number(y.version) - Number(x.version)).map((v) => `<option value="${esc(String(v.version))}"${Number(v.version) === version ? ' selected' : ''}>v${esc(String(v.version))}${Number(v.version) === latest ? ' (latest)' : ''} — ${esc(fmtDateTime(v.created_at))}${v.message ? ` · ${esc(truncate(v.message, 44))}` : ''}</option>`).join('');

    // file viewer
    let viewer = '';
    if (editing && editing.path === selectedPath) {
      viewer = `<div class="ca-viewer-head">
          <span class="ca-path mono">${icon('file')} ${esc(editing.path)}</span>
          <span class="ca-key">editing v${esc(String(version))}</span>
          <span class="spacer"></span>
          <span class="ca-viewer-actions"><button class="btn btn-xs btn-secondary" type="button" data-ca-edit-cancel>${icon('x')} Cancel</button><button class="btn btn-xs btn-primary" type="button" data-ca-edit-save>${icon('check')} Save as new version</button></span>
        </div>
        <div class="ca-viewer-body">
          <textarea class="textarea mono ca-editor" id="ca-editor" spellcheck="false" autocomplete="off" aria-label="Edit ${esc(editing.path)}">${esc(editing.content)}</textarea>
          <div class="ca-editor-bar">
            <div class="field ca-editor-msg"><label class="field-label" for="ca-edit-message">Version message <span class="field-optional">optional</span></label><input class="input" id="ca-edit-message" type="text" placeholder="What changed?" value="${esc(editing.message || '')}" maxlength="200" autocomplete="off"></div>
            <span class="hint">Saving appends v${esc(String(latest + 1))} on top of v${esc(String(latest))}; v${esc(String(latest))} stays immutable.${editing.dirty ? '' : ' Make a change to enable saving.'}</span>
          </div>
          <div id="ca-edit-error" hidden></div>
        </div>`;
    } else if (!file) {
      viewer = `<div class="ca-viewer-placeholder">Select a file from the tree to view it.</div>`;
    } else {
      const downloadHref = codeArtifactFileDownloadURL(a.id, version, file.path);
      const headBase = `<span class="ca-path mono">${icon('file')} ${esc(file.path)}</span><span class="ca-key">${esc(fmtBytes(Number(file.size) || 0))}</span>${file.blake3 ? `<span class="copyable"><span class="ca-key mono" title="${esc(file.blake3)}">blake3 ${esc(shortId(file.blake3, 14))}</span>${copyBtn(file.blake3, 'Copy blake3 digest')}</span>` : ''}`;
      const downloadBtn = `<a class="icon-btn" href="${esc(downloadHref)}" download="${esc(String(file.path).split('/').pop() || 'file')}" title="Download raw file" aria-label="Download raw file">${icon('download')}</a>`;
      let actions = '';
      if (file.encoding === 'utf-8') {
        actions += `<button class="btn btn-xs btn-ghost" type="button" data-ca-copy-raw title="Copy raw text">${icon('copy')} Copy</button>`;
        actions += viewingLatest
          ? `<button class="btn btn-xs btn-secondary" type="button" data-ca-edit>${icon('sliders')} Edit</button>`
          : `<button class="btn btn-xs btn-secondary" type="button" data-ca-edit-latest title="Editing is only available on the latest version (v${esc(String(latest))})">${icon('sliders')} Edit latest</button>`;
      }
      actions += downloadBtn;
      const head = `<div class="ca-viewer-head">${headBase}<span class="spacer"></span><span class="ca-viewer-actions">${actions}</span></div>`;
      if (!loaded) {
        viewer = `${head}<div class="ca-viewer-body"><div class="evv-loading">${spinner()}<span>Loading ${esc(file.path)}…</span></div></div>`;
      } else if (loaded.error) {
        viewer = `${head}<div class="ca-viewer-body"><div class="empty empty--inline"><div class="empty-icon">${icon('alert')}</div><div class="empty-title">Could not load ${esc(file.path)}</div><p class="empty-text">${esc(loaded.error.message || 'Unknown error')}</p><div class="empty-actions"><button class="btn btn-xs btn-secondary" type="button" data-ca-retry-file>${icon('refresh')} Retry</button></div></div></div>`;
      } else if (loaded.kind === 'binary') {
        viewer = `${head}<div class="ca-viewer-body"><pre class="ca-pre ca-hex">${loaded.dumpHtml || ''}</pre></div><div class="ca-viewer-note">${icon('info')}<span>Binary file — shown as a hex dump${loaded.truncated ? ` (first ${esc(fmtBytes(Number(loaded.shown) || 0))} of ${esc(fmtBytes(Number(loaded.size) || Number(file.size) || 0))})` : ''}. Editing is disabled; download the raw bytes or add a new version to replace it.</span></div>`;
      } else {
        const code = caCodeLinesHTML(loaded.text);
        let notes = '';
        if (code.truncated) {
          notes += `<div class="ca-viewer-note">${icon('alert')}<span>Showing ${esc(fmtNum(code.lineCount))} of ${esc(fmtNum(code.totalLines))} line${code.totalLines === 1 ? '' : 's'}${code.truncatedBy === 'lines' ? ` (first ${fmtNum(CA_LINE_CAP)} lines)` : ` (first ${esc(fmtBytes(CA_BYTE_CAP))})`} — download the raw file for the full content.</span></div>`;
        }
        if (!viewingLatest) {
          notes += `<div class="ca-viewer-note">${icon('info')}<span>Viewing v${esc(String(version))} — editing is only available on the latest version (v${esc(String(latest))}). Use “Edit latest” to switch, or “Add version” to base a new version on v${esc(String(version))}.</span></div>`;
        }
        viewer = `${head}<div class="ca-viewer-body"><pre class="ca-pre" tabindex="0" aria-label="Contents of ${esc(file.path)}">${code.html}</pre></div>${notes}`;
      }
    }

    const filesPanel = `<section class="panel" id="artifact-files">
      <div class="panel-head">
        <div class="panel-head-main"><div class="panel-kicker">${icon('code')} Contents</div><div class="panel-title">Files <span class="muted" style="font-weight:500;font-size:12px">· ${files.length}</span></div><div class="panel-sub">Immutable snapshots: pick a version to view, copy or download its files. Editing a text file saves a new version on top of the latest.</div></div>
        <div class="panel-actions"><label class="ca-key" for="ca-version-select">Version</label><select class="select ca-version-select" id="ca-version-select" aria-label="Select artifact version">${versionOptions}</select></div>
      </div>
      ${caVersionMetaHTML(vi, version, latest)}
      <div class="ca-layout" style="margin-top:10px">
        <aside class="ca-tree" aria-label="File tree">${caFileTreeHTML(files, selectedPath)}</aside>
        <div class="ca-viewer" role="region" aria-label="File viewer">${viewer}</div>
      </div>
    </section>`;

    const versionsPanel = `<section class="panel" id="artifact-versions">
      <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('layers')} History</div><div class="panel-title">Versions <span class="muted" style="font-weight:500;font-size:12px">· ${versions.length}</span></div><div class="panel-sub">Every version is an immutable snapshot with its own message, digest and ZIP. Click a version to view it.</div></div><div class="panel-actions"><button class="btn btn-xs btn-secondary" type="button" data-ca-add-version>${icon('plus')} Add version</button></div></div>
      ${caVersionHistoryHTML(detail)}
    </section>`;

    const provPanel = `<section class="panel">
      <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('clock')} Provenance</div><div class="panel-title">Who &amp; when</div></div></div>
      <div class="ca-prov-list">
        <div class="ca-prov-block"><div class="ca-prov-block-title">${icon('plus')} Created</div>${codeArtifactProvenanceHTML({ by: a.created_by, role: a.created_agent_role, runId: a.created_run_id, agentId: a.created_agent_id, at: a.created_at })}</div>
        <div class="ca-prov-block"><div class="ca-prov-block-title">${icon('layers')} Latest version v${esc(String(latest))}</div>${codeArtifactProvenanceHTML({ by: a.latest_created_by, role: a.latest_agent_role, runId: a.latest_run_id, agentId: a.latest_agent_id, at: a.latest_created_at })}${a.latest_message ? `<div class="ca-prov-msg">${esc(a.latest_message)}</div>` : ''}</div>
        ${version !== latest ? `<div class="ca-prov-block"><div class="ca-prov-block-title">${icon('eye')} Viewing v${esc(String(version))}</div>${codeArtifactProvenanceHTML({ by: vi.created_by, role: vi.agent_role, runId: vi.run_id, agentId: vi.agent_id, at: vi.created_at })}${vi.message ? `<div class="ca-prov-msg">${esc(vi.message)}</div>` : ''}</div>` : ''}
      </div>
    </section>`;

    const linksPanel = `<section class="panel">
      <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('link')} Linked</div><div class="panel-title">Asset &amp; finding</div></div></div>
      ${(assetLink || findingLink) ? `<div class="ca-link-list">${a.asset_id ? `<div class="ca-link-row"><span class="ca-key">Asset</span><div>${assetLink}</div></div>` : ''}${a.finding_id ? `<div class="ca-link-row"><span class="ca-key">Finding</span><div>${findingLink}</div></div>` : ''}</div>` : '<p class="hint">Not linked to a contract asset or finding yet. Use Edit metadata to link one.</p>'}
      ${codeArtifactFilterLinksHTML(a)}
    </section>`;

    const identityPanel = `<section class="panel">
      <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('hash')} Identity</div><div class="panel-title">Metadata</div></div></div>
      <div class="prov-kv kv">
        <div class="kv-row"><span class="kv-key">Artifact ID</span><span class="kv-val mono">${esc(a.id)} ${copyBtn(a.id, 'Copy artifact id')}</span></div>
        <div class="kv-row"><span class="kv-key">Kind</span><span class="kv-val">${codeArtifactKindPill(a.kind)}</span></div>
        <div class="kv-row"><span class="kv-key">Language</span><span class="kv-val">${a.language ? esc(a.language) : '<span class="dim">—</span>'}</span></div>
        <div class="kv-row"><span class="kv-key">Version digest</span><span class="kv-val mono" title="${esc(vi.digest || '')}">${esc(shortId(vi.digest || '', 22) || '—')}${vi.digest ? ' ' + copyBtn(vi.digest, 'Copy version digest') : ''}</span></div>
        <div class="kv-row"><span class="kv-key">Created</span><span class="kv-val">${esc(fmtDateTime(a.created_at, true))}</span></div>
        <div class="kv-row"><span class="kv-key">Updated</span><span class="kv-val">${esc(fmtDateTime(a.updated_at || a.created_at, true))}</span></div>
      </div>
      ${tags.length ? `<div class="cluster" style="margin-top:10px">${tags.map((t) => `<span class="tag">${esc(t)}</span>`).join('')}</div>` : ''}
      <div class="ca-side-links" style="margin-top:10px"><a class="btn btn-xs btn-secondary" href="#/code-artifacts">${icon('arrow-left')} All code artifacts</a></div>
    </section>`;

    const header = `<section class="panel fd-head">
      <div class="fd-title-row">
        <div class="fd-title-main">
          <div class="kicker">${icon('code')} Code artifact${a.kind ? ` · ${esc(codeArtifactKindMeta(a.kind).label)}` : ''}</div>
          <h1 class="fd-title">${codeArtifactKindPill(a.kind)} ${esc(a.name || a.id)}</h1>
          <div class="fd-meta">
            <span class="meta-item">${icon('hash')} <span class="mono">${esc(a.id)}</span> ${copyBtn(a.id, 'Copy artifact id')}</span>
            ${a.language ? `<span class="meta-item">${icon('terminal')} ${esc(a.language)}</span>` : ''}
            <span class="meta-item">${icon('clock')} updated ${esc(timeAgo(a.updated_at || a.created_at))}</span>
            ${tags.map((t) => `<span class="tag">${esc(t)}</span>`).join('')}
          </div>
          ${a.description ? `<p class="fd-summary">${esc(a.description)}</p>` : ''}
        </div>
        <div class="fd-actions">
          <a class="btn btn-sm btn-secondary" href="${esc(codeArtifactZipURL(a.id, viewingLatest ? null : version))}" download title="${viewingLatest ? 'Download the latest version as a ZIP' : `Download v${version} as a ZIP`}">${icon('download')} Download ZIP</a>
          <button class="btn btn-sm btn-primary" type="button" data-ca-add-version>${icon('upload')} Add version</button>
          <button class="btn btn-sm btn-secondary" type="button" data-ca-edit-meta>${icon('sliders')} Edit metadata</button>
          <button class="btn btn-sm btn-danger-ghost" type="button" data-ca-delete>${icon('trash')} Delete</button>
        </div>
      </div>
      <div class="asset-detail-stats">
        <span class="run-stat"><span class="run-stat-val">${fmtNum(files.length)}</span><span class="run-stat-label">Files</span></span>
        <span class="run-stat"><span class="run-stat-val">${fmtNum(versions.length)}</span><span class="run-stat-label">Versions</span></span>
        <span class="run-stat"><span class="run-stat-val">${esc(fmtBytes(totalSize))}</span><span class="run-stat-label">Version size</span></span>
        <span class="run-stat"><span class="run-stat-val">v${esc(String(latest))}</span><span class="run-stat-label">Latest</span></span>
      </div>
    </section>`;

    view.innerHTML = `${backLink('#/code-artifacts', 'All code artifacts')}
      <article class="paper reveal">
        ${header}
        <div class="fd-grid" style="margin-top:14px">
          <div class="fd-main">${filesPanel}${versionsPanel}</div>
          <div class="fd-side">${provPanel}${linksPanel}${identityPanel}</div>
        </div>
      </article>`;
  }

  // ---- delegated handlers (view survives innerHTML replacement) ----
  async function onViewClick(e) {
    if (!detail) return;
    const t = e.target;
    if (!t || typeof t.closest !== 'function') return;
    const fileBtn = t.closest('[data-ca-file]');
    if (fileBtn) {
      const path = fileBtn.getAttribute('data-ca-file') || '';
      if (!path || path === selectedPath) return;
      if (editing) {
        if (!(await confirmDiscardEdit())) return;
        clearEditState();
      }
      const wasDeferred = deferredReload;
      deferredReload = false;
      selectedPath = path;
      fileState = null;
      renderArtifactPage();
      ensureFileLoaded();
      if (wasDeferred) refreshFromSse();
      return;
    }
    if (t.closest('[data-ca-edit]')) { await startEditing(); return; }
    if (t.closest('[data-ca-edit-latest]')) { await editLatest(); return; }
    if (t.closest('[data-ca-edit-save]')) { await saveEdit(); return; }
    if (t.closest('[data-ca-edit-cancel]')) { await cancelEdit(); return; }
    if (t.closest('[data-ca-copy-raw]')) {
      const data = loadedFile();
      if (data && data.kind === 'text') copyText(data.text);
      return;
    }
    if (t.closest('[data-ca-retry-file]')) {
      const key = fileKey();
      fileCache.delete(key);
      fileState = null;
      renderArtifactPage();
      ensureFileLoaded({ force: true });
      return;
    }
    if (t.closest('[data-ca-add-version]')) {
      if (!(await leaveEditForAction())) return;
      openAddArtifactVersionModal(detail, selectedVersion, (res) => {
        if (res && res.artifact) applyDetail(res);
        else loadDetail(selectedVersion);
      });
      return;
    }
    if (t.closest('[data-ca-edit-meta]')) {
      if (!(await leaveEditForAction())) return;
      const keepVersion = selectedVersion;
      openEditArtifactModal(detail.artifact, (res) => {
        if (res && res.artifact) {
          if (keepVersion != null && Number(keepVersion) !== Number(res.version)) loadDetail(keepVersion);
          else applyDetail(res);
        } else loadDetail(keepVersion);
      });
      return;
    }
    if (t.closest('[data-ca-delete]')) { await deleteArtifact(); return; }
    const verBtn = t.closest('[data-ca-version-view]');
    if (verBtn) {
      const v = Number(verBtn.getAttribute('data-ca-version-view'));
      if (Number.isFinite(v)) await switchVersion(v);
      return;
    }
  }
  async function onViewChange(e) {
    if (!detail) return;
    const sel = e.target && e.target.closest ? e.target.closest('#ca-version-select') : null;
    if (!sel) return;
    const v = Number(sel.value);
    if (!Number.isFinite(v) || v < 1 || v === Number(detail.version)) return;
    const ok = await switchVersion(v);
    if (!ok && isCurrent(token)) {
      // confirm dialog was cancelled: restore the selector to the version actually shown
      const sel2 = view.querySelector('#ca-version-select');
      if (sel2 && detail) sel2.value = String(detail.version);
    }
  }
  function onViewInput(e) {
    const t = e.target;
    if (!t || !t.id) return;
    if (t.id === 'ca-editor' && editing) {
      editing.content = t.value;
      editing.dirty = editing.content !== editing.original;
    } else if (t.id === 'ca-edit-message' && editing) {
      editing.message = t.value;
    }
  }

  const scheduleSseReload = debounce(() => { if (isCurrent(token)) refreshFromSse(); }, 450);
  view.addEventListener('click', onViewClick);
  view.addEventListener('change', onViewChange);
  view.addEventListener('input', onViewInput);
  state.pageEventHandler = (ev) => {
    if (!ev || ev.kind !== 'code_artifact') return;
    const d = asObject(ev.data);
    if (d.artifact_id && d.artifact_id !== artifactId) return;
    if (d.action === 'deleted') {
      // Our own delete click already handles the toast + navigation; avoid a duplicate.
      if (deleting) return;
      deferredReload = false;
      clearEditState();
      toast({ type: 'error', title: 'Code artifact removed', message: 'It was deleted by another session.' });
      navigate('#/code-artifacts');
      return;
    }
    scheduleSseReload();
  };
  onLeave(() => {
    view.removeEventListener('click', onViewClick);
    view.removeEventListener('change', onViewChange);
    view.removeEventListener('input', onViewInput);
    uninstallEditGuard();
    scheduleSseReload.cancel();
    loadSeq++;
    fileSeq++;
    filePromise = null;
    deferredReload = false;
  });

  await loadDetail(initialVersion);
}

// @@ASSET_UI_INSERT@@
// ---------------------------------------------------------------------------
// 6m. Settings
// ---------------------------------------------------------------------------

function maskSecretValue(key, value) {
  const k = String(key || '').toLowerCase();
  if (/(key|secret|token|password|passwd|auth)/.test(k) && value) return '••••••••';
  return value;
}
function normalizeRawSettings(raw) {
  const out = [];
  if (!raw) return out;
  if (Array.isArray(raw)) {
    for (const item of raw) {
      if (Array.isArray(item) && item.length >= 2) out.push([String(item[0]), String(item[1] ?? '')]);
      else if (item && typeof item === 'object') { const k = item.key ?? item.name ?? item.k ?? null; if (k != null) out.push([String(k), String(item.value ?? item.v ?? '')]); }
    }
  } else if (typeof raw === 'object') {
    for (const [k, v] of Object.entries(raw)) out.push([k, typeof v === 'string' ? v : safeJson(v)]);
  }
  return out;
}

async function pageSettings(view, token) {
  const q = (sel) => view.querySelector(sel);
  const headHtml = pageHead({
    kicker: 'SETTINGS',
    title: 'Settings',
    sub: 'LLM planner credentials, autonomy policy, testnet defaults and runtime paths. Mutable values are stored in the local database; environment variables provide the fallbacks.',
    actions: `<button class="btn btn-sm btn-secondary" type="button" id="settings-refresh-btn">${icon('refresh')} Refresh</button>`,
  });
  view.innerHTML = `${headHtml}
  <div class="sk-grid">${Array.from({ length: 3 }, () => '<div class="sk sk-panel" style="height:180px;border-radius:16px"></div>').join('')}</div>`;

  let data = null;
  let health = null;
  let dirty = false;

  function renderHealthCard(h) {
    const ok = !!(h && h.ok);
    const item = (label, value, mono = false) => `<div class="health-item"><div class="health-label">${esc(label)}</div><div class="health-value${mono ? ' mono' : ''}">${value}</div></div>`;
    return `<div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('activity')} Runtime</div><div class="panel-title">Health</div></div><div class="panel-actions"><button class="btn btn-xs btn-ghost" type="button" id="settings-health-btn">${icon('refresh')} Check</button></div></div>
      <div class="health-status"><span class="dot ${ok ? 'is-live' : 'is-bad'}"></span>${ok ? 'Server operational' : 'Server not responding'}</div>
      <div class="health-grid">
        ${item('Version', esc(h && h.version ? h.version : '—'))}
        ${item('Uptime', esc(h ? formatUptime(h.uptime_secs) : '—'))}
        ${item('LLM', h && h.llm_configured ? `ready · ${esc(h.llm_model || 'configured')}` : 'deterministic')}
        ${item('Autonomy', esc(h ? autonomyLabel(h.autonomy) : '—'))}
        ${item('Active testnets', esc(h ? String(h.active_testnets ?? 0) : '—'))}
        ${item('Resolved binary', esc(h && h.freenet_binary ? truncate(h.freenet_binary, 24) : '—'), true)}
      </div>`;
  }

  function renderSettings() {
    const s = (data && data.settings) || data || {};
    const raw = data && data.raw;
    const configured = s.llm_configured != null ? !!s.llm_configured : (health ? !!health.llm_configured : !!(s.llm_api_key && s.llm_api_key !== '********'));
    const h = health || { ok: true, version: '', uptime_secs: 0, llm_configured: configured, llm_model: s.llm_model || '', active_testnets: 0, autonomy: s.autonomy || 'full', freenet_binary: s.freenet_binary || '', data_dir: s.data_dir || '' };
    const autonomyOptions = [
      { value: 'full', icon: 'zap', title: 'Full', desc: 'Act autonomously. Destructive, state-writing vectors execute without prompting.' },
      { value: 'destructive_only', icon: 'shield', title: 'Destructive only', desc: 'Gate state-mutating vectors; read-only probes and evidence capture run automatically.' },
      { value: 'ask', icon: 'pause', title: 'Ask first', desc: 'Pause for operator confirmation before actions that mutate contract state.' },
    ];
    const rawRows = normalizeRawSettings(raw);
    const rawHtml = rawRows.length
      ? `<div class="table-wrap"><table class="data compact raw-table"><thead><tr><th>Key</th><th>Value</th></tr></thead><tbody>${rawRows.map(([k, v]) => `<tr><td><code>${esc(k)}</code></td><td><code>${esc(maskSecretValue(k, v))}</code></td></tr>`).join('')}</tbody></table></div>`
      : `<div class="hint">No database overrides yet — environment variables and built-in defaults are in effect. Values you save here become persisted overrides.</div>`;
    const apiBase = location.origin;
    const dot = (label, value, copy = true) => `<div class="api-item"><span class="api-key">${esc(label)}</span><span class="api-val" title="${esc(value)}">${esc(value)}</span>${copy ? copyBtn(value, 'Copy ' + label) : ''}</div>`;
    const unlimited = (v) => String(v ?? 'unlimited').toLowerCase() === 'unlimited' || String(v) === '0';
    const budgetField = (id, label, value, max, hint) => {
      const un = unlimited(value);
      return `<div class="field"><label class="field-label" for="${id}">${esc(label)}</label><div style="display:flex;gap:8px;align-items:center"><input class="input" id="${id}" type="number" min="0" max="${max}" step="1" value="${un ? '' : esc(String(value))}" placeholder="unlimited" ${un ? 'disabled' : ''}><label style="display:flex;gap:5px;align-items:center;white-space:nowrap;font-size:11px;color:var(--text-2)"><input type="checkbox" data-unlimited-for="${id}" ${un ? 'checked' : ''}> Unlimited</label></div><p class="hint">${hint}</p></div>`;
    };

    view.innerHTML = `${headHtml}<div class="settings-layout reveal">
      <form class="settings-form" id="settings-form" novalidate>
        <section class="panel settings-section">
          <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('spark')} Planner brain</div><div class="panel-title">LLM &amp; planner</div><div class="panel-sub">Optional OpenAI-compatible endpoint for LLM planning. Without a key the deterministic planner and workers still run end to end.</div></div><div class="panel-actions">${configured ? pill('configured', 'green', { dot: true }) : pill('not configured', 'gray', { dot: true })}</div></div>
          <div class="settings-grid">
            <div class="field"><label class="field-label" for="set-base-url">Base URL</label><input class="input mono" id="set-base-url" type="url" value="${esc(s.llm_base_url || '')}" placeholder="https://api.deepseek.com/v1" autocomplete="off" spellcheck="false"><p class="hint">OpenAI-compatible base URL — the server calls <span class="mono">/chat/completions</span>.</p></div>
            <div class="field"><label class="field-label" for="set-model">Model</label><input class="input mono" id="set-model" type="text" value="${esc(s.llm_model || '')}" placeholder="deepseek-chat" autocomplete="off" spellcheck="false"><p class="hint">Model id passed to the provider for planner and worker calls.</p></div>
            <div class="field span-all"><label class="field-label" for="set-api-key">API key</label><div class="pw-wrap"><input class="input mono" id="set-api-key" type="password" value="" placeholder="${configured ? '•••••••• configured — leave blank to keep the current key' : 'Paste an API key to enable LLM planning'}" autocomplete="new-password" spellcheck="false"><button class="icon-btn pw-toggle" type="button" data-pw-toggle aria-label="Show API key" title="Show / hide key">${icon('eye')}</button></div><p class="hint">The server masks this field when reading settings. Environment or <span class="mono">.env</span> values (<span class="mono">LOOPHOLE_LLM_API_KEY</span> / <span class="mono">DEEPSEEK_API_KEY</span>) apply until overridden here; only a newly typed value is sent on save — leave blank to keep the current key.</p></div>
          </div>
        </section>
        <section class="panel settings-section">
          <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('lock')} Policy</div><div class="panel-title">Autonomy</div><div class="panel-sub">How much the pipeline may do without asking. Applies to new runs and optionally gates destructive vectors.</div></div></div>
          <div class="radio-cards" role="radiogroup" aria-label="Autonomy policy">${autonomyOptions.map((o) => `<label class="radio-card"><input type="radio" name="autonomy" value="${o.value}"${(s.autonomy || 'full') === o.value ? ' checked' : ''}><span class="radio-card-inner"><span class="radio-card-title">${icon(o.icon)} ${esc(o.title)}</span><span class="radio-card-desc">${esc(o.desc)}</span></span></label>`).join('')}</div>
        </section>
        <section class="panel settings-section">
          <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('network')} Lab defaults</div><div class="panel-title">Testnet &amp; worker defaults</div><div class="panel-sub">Pre-filled values for new testnets and new agent runs.</div></div></div>
          <div class="settings-grid">
            <div class="field"><label class="field-label" for="set-gateways">Default gateways</label><input class="input" id="set-gateways" type="number" min="1" max="5" step="1" value="${esc(s.default_gateways ?? 1)}"><p class="hint">Gateway nodes per testnet (1–5).</p></div>
            <div class="field"><label class="field-label" for="set-peers">Default peers</label><input class="input" id="set-peers" type="number" min="0" max="12" step="1" value="${esc(s.default_peers ?? 2)}"><p class="hint">Regular peers per testnet (0–12).</p></div>
            <div class="field"><label class="field-label" for="set-workers">Default workers</label><input class="input" id="set-workers" type="number" min="1" max="16" step="1" value="${esc(s.default_workers ?? 3)}"><p class="hint">Vector pipeline: parallel worker agents for new vector runs. Autonomous runs have no subagent-spawn cap.</p></div>
            <div class="field"><label class="field-label" for="set-max-steps">Default max steps</label><input class="input" id="set-max-steps" type="number" min="1" max="512" step="1" value="${esc(s.default_max_steps ?? 64)}"><p class="hint">Step budget ceiling for new runs.</p></div>
          </div>
        </section>
        <section class="panel settings-section">
          <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('cpu')} Agent budgets</div><div class="panel-title">Autonomous agent budgets</div><div class="panel-sub">Per-agent-type token budgets (in the generated cluster HCL) and default run budgets for new autonomous runs. There is no subagent-spawn or tool-call cap — token budgets are the limit. <b>Worker and reverse workers default to Unlimited = no per-type cap</b>. By default worker budget bounding is disabled (a per-run toggle): each spawned worker/reverse reserves nothing from the planner tree and may spend up to all tokens available to the run; the supervisor still tops the planner tree up to at least the run token budget when that is finite, and the run token budget is the hard aggregate cap. With worker budget bounding enabled for a run, each child gets up to half of the planner's remaining tree budget (reserved from the tree). A finite worker/reverse value caps that worker in either mode. Changing these restarts the subagent-net sidecar when no autonomous run is active; per-run overrides (including the worker-budget toggle) are available on the run form.</div></div></div>
          <div class="settings-grid">
            ${budgetField('set-agent-goals', 'Goals agent tokens', s.agent_goals_token_budget, 5000000, 'Goal decomposition agent token budget.')}
            ${budgetField('set-agent-planner', 'Planner agent tokens', s.agent_planner_token_budget, 20000000, 'Planner tree token budget (a floor): at run start the supervisor tops the planner up to at least the run token budget when that is finite. In bounded mode workers inherit a share of it; in the default unbounded mode workers get their own per-type cap and reserve nothing from it. Set Unlimited for no tree cap; an unlimited run budget still leaves a finite planner cap unless this is Unlimited.')}
            ${budgetField('set-agent-worker', 'Worker agent tokens', s.agent_worker_token_budget, 10000000, 'Per-worker cap. Default Unlimited = no per-type cap: with worker budget bounding disabled (the default for new runs) a worker may use up to all tokens available to the run; with bounding enabled per run it gets up to half of the planner\'s remaining tree budget (reserved from the planner). Set a number to cap workers in either mode.')}
            ${budgetField('set-agent-reverse', 'Reverse worker tokens', s.agent_reverse_token_budget, 10000000, 'Per-reverse-worker cap. Default Unlimited = no per-type cap, like workers: unbounded by default (up to all tokens available to the run) or up to half of the planner\'s remaining tree budget when bounding is enabled per run. Set a number to cap reverse workers in either mode.')}
            ${budgetField('set-agent-retester', 'Retester agent tokens', s.agent_retester_token_budget, 10000000, 'Token budget for clean-room retester agents spawned by the retest runner (tenant retest:<id>).')}
            ${budgetField('set-run-tokens', 'Default run tokens', s.agent_default_token_budget, 20000000, 'Run-level hard token budget for new autonomous runs when the request omits it. The supervisor aligns the finite planner tree to it; worker budgets are unbounded by default (up to all tokens available to the run) or bounded to a planner-tree share per run.')}
            ${budgetField('set-run-wall', 'Default max wall seconds', s.agent_default_max_wall_secs, 28800, 'Wall-clock cap for a new autonomous run (pause time counts).')}
            ${budgetField('set-run-rounds', 'Default max re-prompts', s.agent_default_max_rounds, 50, 'Bounded supervisor `continue` re-prompts when the planner idles with open goals. 0/unlimited = keep re-prompting while budgets allow.')}
            <div class="field span-all"><label class="field-label" for="set-clean-room">Automatic clean-room retests</label><select class="select" id="set-clean-room">${CLEAN_ROOM_MODES.map((m) => `<option value="${esc(m.value)}"${String(s.clean_room_retest || 'off') === m.value ? ' selected' : ''}>${esc(m.label)}</option>`).join('')}</select><p class="hint">When a finding becomes confirmed, the workbench can spawn the restricted clean-room retester automatically: high/critical only, all confirmed findings, or off (default). This is separate from the manual Clean-room / Fix retest buttons on a finding; the retester only sees the redacted retest context.</p></div>
          </div>
        </section>
        <section class="panel settings-section">
          <div class="panel-head"><div class="panel-head-main"><div class="panel-kicker">${icon('terminal')} Runtime</div><div class="panel-title">Freenet runtime</div><div class="panel-sub">How the server resolves the Freenet binary used to spawn testnet nodes.</div></div></div>
          <div class="settings-grid">
            <div class="field"><label class="field-label" for="set-binary">Freenet binary</label><input class="input mono" id="set-binary" type="text" value="${esc(s.freenet_binary || '')}" placeholder="stdio → PATH lookup" autocomplete="off" spellcheck="false"><p class="hint"><span class="mono">stdio</span> resolves <span class="mono">freenet</span> from <span class="mono">PATH</span>; otherwise a path or binary name is used.</p></div>
            <div class="field"><label class="field-label">Resolved binary</label><div class="input mono" style="display:flex;align-items:center;height:31px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;background:var(--surface-inset);color:var(--text-2)" title="${esc(h.freenet_binary || '')}">${esc(h.freenet_binary || '—')}</div><p class="hint">Reported live by <span class="mono">/api/health</span> — read-only.</p></div>
          </div>
          <div id="health-card" style="margin-top:6px">${''}</div>
        </section>
        <div class="save-bar">
          <span class="save-state" id="save-state"><span class="dot is-idle"></span> No unsaved changes</span>
          <span class="spacer"></span>
          <button class="btn btn-sm btn-ghost" type="button" id="settings-discard" disabled>Discard</button>
          <button class="btn btn-sm btn-primary" type="submit" id="settings-save">${icon('check')} Save changes</button>
        </div>
      </form>
      <aside class="settings-side">
        <section class="panel health-card" id="health-card-side">${renderHealthCard(h)}</section>
        <section class="panel">
          <div class="panel-head" style="margin-bottom:10px"><div class="panel-head-main"><div class="panel-kicker">${icon('code')} Interfaces</div><div class="panel-title">API &amp; MCP</div></div></div>
          <div class="api-list">
            ${dot('REST', apiBase + '/api')}
            ${dot('SSE', apiBase + '/api/events')}
            ${dot('MCP', apiBase + '/mcp')}
            ${dot('Health', apiBase + '/api/health')}
          </div>
          <p class="hint" style="margin-top:9px">The MCP endpoint is a minimal Streamable-HTTP JSON-RPC surface (<span class="mono">initialize</span>, <span class="mono">tools/list</span>, <span class="mono">tools/call</span>) so an external agent can drive the pipeline. <a href="/mcp" target="_blank" rel="noopener">Inspect /mcp</a>.</p>
        </section>
        <section class="panel">
          <div class="panel-head" style="margin-bottom:10px"><div class="panel-head-main"><div class="panel-kicker">${icon('folder')} Filesystem</div><div class="panel-title">Data paths</div></div></div>
          <div class="kv">
            <div class="kv-row"><span class="kv-key">Data dir</span><span class="kv-val mono" title="${esc(s.data_dir || h.data_dir || '')}">${esc(truncate(s.data_dir || h.data_dir || '—', 28))} ${(s.data_dir || h.data_dir) ? copyBtn(s.data_dir || h.data_dir, 'Copy data dir') : ''}</span></div>
            <div class="kv-row"><span class="kv-key">Skills dir</span><span class="kv-val mono" title="${esc(s.skills_dir || '')}">${esc(truncate(s.skills_dir || '—', 28))} ${s.skills_dir ? copyBtn(s.skills_dir, 'Copy skills dir') : ''}</span></div>
            <div class="kv-row"><span class="kv-key">Assets dir</span><span class="kv-val mono" title="${esc(s.assets_dir || '')}">${esc(truncate(s.assets_dir || '—', 28))} ${s.assets_dir ? copyBtn(s.assets_dir, 'Copy assets dir') : ''}</span></div>
          </div>
          <p class="hint" style="margin-top:9px">Data paths come from the process configuration / environment and are not editable from the UI.</p>
        </section>
        <section class="panel">
          <div class="panel-head" style="margin-bottom:10px"><div class="panel-head-main"><div class="panel-kicker">${icon('database')} Overrides</div><div class="panel-title">Persisted settings</div></div></div>
          ${rawHtml}
        </section>
      </aside>
    </div>`;

    // health card duplication: fill inline slot with the same card content? keep only side card.
    const inlineSlot = q('#health-card');
    if (inlineSlot) inlineSlot.innerHTML = '';

    const formEl = q('#settings-form');
    const saveState = q('#save-state');
    const discardBtn = q('#settings-discard');
    const setSaveState = (kind) => {
      if (!saveState) return;
      if (kind === 'dirty') saveState.innerHTML = `<span class="dot is-warn"></span> Unsaved changes`;
      else if (kind === 'saved') saveState.innerHTML = `<span class="dot is-live"></span> Saved`;
      else saveState.innerHTML = `<span class="dot is-idle"></span> No unsaved changes`;
      saveState.classList.toggle('is-dirty', kind === 'dirty');
      saveState.classList.toggle('is-saved', kind === 'saved');
    };
    dirty = false;
    const markDirty = () => { if (!dirty) { dirty = true; setSaveState('dirty'); if (discardBtn) discardBtn.disabled = false; } };
    formEl.addEventListener('input', markDirty);
    formEl.addEventListener('change', markDirty);
    formEl.querySelectorAll('[data-unlimited-for]').forEach((cb) => {
      cb.addEventListener('change', () => {
        const inp = q('#' + cb.getAttribute('data-unlimited-for'));
        if (!inp) return;
        inp.disabled = cb.checked;
        if (cb.checked) inp.value = '';
        markDirty();
      });
    });

    // password visibility toggle
    const pwInput = q('#set-api-key');
    const pwToggle = q('[data-pw-toggle]');
    if (pwInput && pwToggle) {
      pwToggle.addEventListener('click', () => {
        const show = pwInput.type === 'password';
        pwInput.type = show ? 'text' : 'password';
        pwToggle.setAttribute('aria-label', show ? 'Hide API key' : 'Show API key');
      });
    }

    const refreshHealth = async () => {
      const btn = q('#settings-health-btn');
      await withBusy(btn, 'Checking…', async () => {
        try {
          const h2 = await api.get('/api/health');
          health = h2;
          const card = q('#health-card-side');
          if (card) card.innerHTML = renderHealthCard(h2);
          toast({ type: 'success', title: 'Health checked', message: h2 && h2.ok ? `Server operational · v${h2.version || ''}` : 'Server reported a problem', timeout: 2600 });
        } catch (err) {
          const card = q('#health-card-side');
          if (card) card.innerHTML = renderHealthCard(null);
          toast({ type: 'error', title: 'Health check failed', message: err.message || 'Unknown error' });
        }
      });
    };
    q('#settings-health-btn')?.addEventListener('click', refreshHealth);

    discardBtn?.addEventListener('click', async () => {
      dirty = false;
      await load();
      toast({ type: 'info', title: 'Changes discarded', message: 'Reloaded settings from the server.', timeout: 2400 });
    });

    formEl.addEventListener('submit', async (e) => {
      e.preventDefault();
      const num = (sel, name, min, max) => {
        const raw = q(sel)?.value ?? '';
        const n = Number(raw);
        if (!Number.isInteger(n) || n < min || n > max) throw new Error(`${name} must be a whole number between ${min} and ${max}.`);
        return n;
      };
      const budgetVal = (sel, name, max) => {
        const cb = formEl.querySelector(`[data-unlimited-for="${sel.slice(1)}"]`);
        const inp = q(sel);
        if ((cb && cb.checked) || !inp || inp.value === '') return 'unlimited';
        const n = Number(inp.value);
        if (!Number.isInteger(n) || n < 0 || n > max) throw new Error(`${name} must be a whole number between 0 and ${max}, or Unlimited.`);
        return String(n);
      };
      let payload;
      try {
        payload = {
          llm_base_url: q('#set-base-url').value.trim(),
          llm_model: q('#set-model').value.trim(),
          autonomy: (formEl.querySelector('input[name="autonomy"]:checked') || {}).value || 'full',
          default_gateways: num('#set-gateways', 'Default gateways', 1, 5),
          default_peers: num('#set-peers', 'Default peers', 0, 12),
          default_workers: num('#set-workers', 'Default workers', 1, 16),
          default_max_steps: num('#set-max-steps', 'Default max steps', 1, 512),
          freenet_binary: q('#set-binary').value.trim() || 'stdio',
          agent_goals_token_budget: budgetVal('#set-agent-goals', 'Goals agent tokens', 5000000),
          agent_planner_token_budget: budgetVal('#set-agent-planner', 'Planner agent tokens', 20000000),
          agent_worker_token_budget: budgetVal('#set-agent-worker', 'Worker agent tokens', 10000000),
          agent_reverse_token_budget: budgetVal('#set-agent-reverse', 'Reverse worker tokens', 10000000),
          agent_retester_token_budget: budgetVal('#set-agent-retester', 'Retester agent tokens', 10000000),
          clean_room_retest: q('#set-clean-room')?.value || 'off',
          agent_default_token_budget: budgetVal('#set-run-tokens', 'Default run tokens', 20000000),
          agent_default_max_wall_secs: budgetVal('#set-run-wall', 'Default max wall seconds', 28800),
          agent_default_max_rounds: budgetVal('#set-run-rounds', 'Default max re-prompts', 50),
        };
      } catch (err) {
        toast({ type: 'error', title: 'Check the highlighted values', message: err.message });
        return;
      }
      const keyVal = q('#set-api-key').value.trim();
      if (keyVal && keyVal !== '********') payload.llm_api_key = keyVal;
      const saveBtn = q('#settings-save');
      await withBusy(saveBtn, 'Saving…', async () => {
        try {
          const res = await api.put('/api/settings', payload);
          dirty = false;
          setSaveState('saved');
          if (res && res.settings) { data = { ...(data || {}), ...res, settings: res.settings }; }
          const applyNote = res && res.apply ? (res.apply.applies ? (res.apply.note || 'Cluster settings applied (sidecar restarted).') : (res.apply.reason || res.apply.error || 'Changes apply to new runs; restart the sidecar to apply cluster budgets.')) : '';
          toast({ type: 'success', title: 'Settings saved', message: applyNote || 'Changes apply to new runs and testnets immediately.', timeout: 4800 });
          refreshShell();
          // reload from the server so masked values / resolved settings are canonical
          await load(true);
          setSaveState('saved');
        } catch (err) {
          toast({ type: 'error', title: 'Could not save settings', message: err.message || 'Unknown error' });
        }
      });
    });
  }

  async function load(keepNotice = false) {
    try {
      const [s, h] = await Promise.all([
        api.get('/api/settings'),
        api.get('/api/health').catch(() => null),
      ]);
      if (!isCurrent(token)) return;
      data = s || {};
      health = h || null;
      renderSettings();
      if (keepNotice) {
        const saveState = q('#save-state');
        if (saveState) { saveState.innerHTML = `<span class="dot is-live"></span> Saved`; saveState.classList.add('is-saved'); }
      }
    } catch (err) {
      if (!isCurrent(token)) return;
      view.innerHTML = `<div class="panel">${errorState(err, { title: 'Could not load settings', hint: 'The API server may still be starting.' })}</div>`;
      bindRetry(view, () => load());
    }
  }

  q('#settings-refresh-btn')?.addEventListener('click', async (e) => {
    await withBusy(e.currentTarget, 'Refreshing…', async () => { await load(); refreshShell(); });
  });

  await load();
}


// ---------------------------------------------------------------------------
// 6n. Shared browser (headless Chromium: live view, input, testnet quick-open)
// ---------------------------------------------------------------------------

const BW_SPECIAL_KEYS = new Set(['Enter', 'Tab', 'Escape', 'Backspace', 'Delete', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'Home', 'End', 'PageUp', 'PageDown']);

// Browser testnet nodes expose both a WebSocket endpoint and an HTTP dashboard on the same
// loopback port (`ws://127.0.0.1:<port>/…` → `http://127.0.0.1:<port>/`).
function browserNodeHttpBase(node) {
  const raw = String((node && node.ws_url) || '').trim();
  if (!raw) return null;
  try {
    const u = new URL(raw);
    const port = u.port || (u.protocol === 'wss:' ? '443' : '80');
    let host = u.hostname;
    if (!host || host === 'localhost' || host === '[::1]' || host === '::1') host = '127.0.0.1';
    return `http://${host}:${port}`;
  } catch { return null; }
}
function browserNodePort(node) {
  const base = browserNodeHttpBase(node);
  if (!base) return '';
  try { return new URL(base).port; } catch { return ''; }
}
// URL bar validation: http/https/about:blank only. Bare hosts get a scheme
// (loopback / host:port → http, everything else → https); other schemes are rejected.
function browserNormalizeUrl(raw) {
  let v = String(raw == null ? '' : raw).trim();
  if (!v) return { error: 'Enter a URL to open.' };
  if (/^about:blank$/i.test(v)) return { url: 'about:blank' };
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(v) || /^(about|data|file|javascript|chrome|view-source|blob):/i.test(v);
  if (!hasScheme) {
    const local = /^(localhost|127\.0\.0\.1|\[::1\])(:|\/|$)/i.test(v);
    const hostPort = /^[^/\s:]+:\d+(\/|$)/.test(v);
    v = (local || hostPort ? 'http://' : 'https://') + v;
  }
  let u;
  try { u = new URL(v); } catch { return { error: 'That does not look like a valid URL. Enter an http:// or https:// address.' }; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    return { error: 'Only http://, https:// and about:blank can be opened in the shared browser.' };
  }
  if (!u.hostname) return { error: 'The URL is missing a host.' };
  return { url: u.href };
}
function browserSessionLabel(s) {
  if (!s || s.id === 'operator' || s.kind === 'operator') return 'Operator — shared operator tab';
  const name = String(s.label || (s.role ? `${s.role} agent` : 'Agent')).trim() || 'Agent';
  const lower = name.toLowerCase();
  const parts = [name];
  // The server label already carries role / short run / short agent for agent sessions; only
  // append the tokens the label does not already show (role, agent short id, run short id).
  if (s.role) {
    const role = String(s.role);
    if (!lower.includes(role.toLowerCase()) && !lower.includes(role.toLowerCase().replace(/_/g, ' '))) parts.push(`role ${role}`);
  }
  if (s.agent_id) {
    const aid = String(s.agent_id).replace(/^agent:/, '');
    if (!lower.includes(aid.slice(0, 8).toLowerCase())) parts.push(`agent ${shortId(aid, 8)}`);
  }
  if (s.run_id) {
    const rid = String(s.run_id);
    const raw = rid.replace(/^run_/, '');
    if (!lower.includes(raw.slice(0, 8).toLowerCase()) && !lower.includes(rid.slice(0, 8).toLowerCase())) parts.push(`run ${shortId(raw, 10)}`);
  }
  return parts.join(' · ');
}
function normalizeBrowserStatus(raw) {
  const src = asObject(raw);
  const sessions = safeArray(src.sessions).filter((s) => s && typeof s === 'object' && s.id).map((s) => ({
    id: String(s.id),
    kind: s.kind || (s.id === 'operator' ? 'operator' : 'agent'),
    label: s.label || '',
    run_id: s.run_id || '',
    agent_id: s.agent_id || '',
    role: s.role || '',
    url: s.url || '',
    title: s.title || '',
    created_at: s.created_at || '',
    last_used_at: s.last_used_at || '',
  }));
  const vp = asObject(src.viewport);
  return {
    enabled: src.enabled !== false,
    running: !!src.running,
    executable: typeof src.executable === 'string' && src.executable ? src.executable : null,
    version: typeof src.version === 'string' && src.version ? src.version : null,
    error: typeof src.error === 'string' && src.error ? src.error : null,
    viewport: { width: Number(vp.width) || 0, height: Number(vp.height) || 0 },
    sessions,
  };
}

async function pageBrowser(view, token) {
  const q = (sel) => view.querySelector(sel);
  view.innerHTML = `${pageHead({
    kicker: 'BROWSER',
    title: 'Shared browser',
    sub: 'One headless Chromium shared by the Operator and the agents. Watch or take over the Operator tab and any agent browser session on the live view, click, scroll and type directly into the remote page, and jump to running testnet node dashboards and deployed web contracts.',
    actions: `<button class="btn btn-sm btn-secondary" type="button" id="bw-refresh-btn">${icon('refresh')} Refresh</button><a class="btn btn-sm btn-ghost" href="#/testnet">${icon('network')} Test network</a>`,
  })}
  <div class="bw-layout reveal">
    <div class="bw-main">
      <section class="panel bw-toolbar-panel" aria-label="Browser controls">
        <div class="bw-toolbar">
          <div class="bw-row bw-row-session">
            <label class="bw-label" for="bw-session">Session</label>
            <select id="bw-session" class="select bw-session-select" aria-label="Browser session to view and control">
              <option value="operator">Operator — shared operator tab</option>
            </select>
            <span class="bw-agent-count" id="bw-agent-count" hidden></span>
            <button class="btn btn-xs btn-danger-ghost" type="button" id="bw-close-session" hidden title="Close this agent's browser page">${icon('x')} Close session</button>
            <span class="bw-session-hint">${icon('info')} Operator tab plus one page per agent</span>
          </div>
          <form class="bw-row bw-row-url" id="bw-url-form" novalidate autocomplete="off">
            <div class="bw-nav-group" role="group" aria-label="History navigation">
              <button class="icon-btn bw-nav-btn" type="button" id="bw-back" aria-label="Back" title="Back — browser history">${icon('arrow-left')}</button>
              <button class="icon-btn bw-nav-btn" type="button" id="bw-forward" aria-label="Forward" title="Forward — browser history">${icon('arrow-right')}</button>
              <button class="icon-btn bw-nav-btn" type="button" id="bw-reload" aria-label="Reload remote page" title="Reload the remote page">${icon('refresh')}</button>
            </div>
            <div class="bw-url-field">
              <span class="bw-url-icon" aria-hidden="true">${icon('globe')}</span>
              <input class="input mono bw-url-input" id="bw-url" type="url" name="url" inputmode="url" placeholder="https://example.com/  or  http://127.0.0.1:7509/" spellcheck="false" autocapitalize="off" autocomplete="off" aria-label="URL to open in the shared browser" aria-describedby="bw-url-error">
            </div>
            <button class="btn btn-sm btn-primary bw-go-btn" type="submit" id="bw-go">${icon('arrow-right')} Go</button>
          </form>
          <div class="form-error bw-url-error" id="bw-url-error" role="alert" hidden></div>
          <div class="bw-statusbar" id="bw-statusbar">
            <span class="bw-conn"><span class="dot is-idle" id="bw-conn-dot"></span><span class="bw-conn-label" id="bw-conn-label">connecting</span></span>
            <span class="bw-status-sep" aria-hidden="true">·</span>
            <span class="bw-status-url mono" id="bw-current-url" title="Current URL">—</span>
            <span class="bw-status-title" id="bw-page-title"></span>
            <span class="spacer"></span>
            <span class="bw-status-viewport mono" id="bw-viewport" title="Browser viewport">—</span>
          </div>
        </div>
      </section>
      <section class="panel bw-view-panel reveal" aria-labelledby="bw-view-title">
        <div class="bw-view-head">
          <div class="panel-kicker bw-view-kicker" id="bw-view-title">${icon('eye')} Live view</div>
          <span class="bw-view-session" id="bw-view-session">Operator</span>
          <span class="spacer"></span>
          <span class="bw-view-note">Click to click · scroll to scroll · click, then type to send keys</span>
        </div>
        <div class="bw-frame" id="bw-frame" tabindex="-1" role="application" aria-label="Shared Chromium live view. Click and scroll to interact; focus the frame and type to send keys to the remote page." aria-describedby="bw-hint" title="Click to click · scroll to scroll · click, then type to send keys. Right-click and Ctrl/Cmd shortcuts are not forwarded.">
          <img class="bw-img" id="bw-img" alt="Shared browser live view" draggable="false" hidden>
          <div class="bw-capture" id="bw-capture" hidden><span class="dot is-live"></span><span>Keyboard captured</span><button class="btn btn-xs btn-secondary" type="button" id="bw-release-keys" title="Stop sending keys to the remote page (Shift+Tab also leaves the frame)">Release keyboard</button></div>
          <div class="bw-overlay" id="bw-overlay" hidden></div>
        </div>
        <div class="bw-hintbar" id="bw-hint">
          <span class="bw-hint-item">${icon('crosshair')} Click the page to click there</span>
          <span class="bw-hint-item">${icon('sliders')} Scroll over the page to scroll</span>
          <span class="bw-hint-item">${icon('terminal')} Click the page, then type: single characters and Enter, Tab, Esc, Backspace, Delete, arrows, Home/End, PageUp/PageDown, Space are forwarded</span>
          <span class="bw-hint-item bw-hint-muted">${icon('lock')} Ctrl/Cmd/Alt shortcuts stay in the workbench · Shift+Tab leaves the frame · right-click is not forwarded</span>
        </div>
      </section>
    </div>
    <aside class="bw-side" aria-label="Browser side panels">
      <section class="panel bw-side-panel bw-testnets-panel reveal" aria-labelledby="bw-testnets-title">
        <div class="panel-head">
          <div class="panel-head-main">
            <div class="panel-kicker">${icon('network')} Quick open</div>
            <div class="panel-title" id="bw-testnets-title">Testnet quick-open</div>
            <div class="panel-sub">Open a running testnet node dashboard or a deployed web contract in the <strong>Operator</strong> tab (agent pages are never navigated).</div>
          </div>
          <div class="panel-actions"><button class="btn btn-xs btn-secondary" type="button" id="bw-testnets-refresh">${icon('refresh')} Refresh</button></div>
        </div>
        <div id="bw-testnets-body"><div class="sk sk-line w-30"></div><div class="sk sk-row"></div><div class="sk sk-row"></div></div>
        <div class="bw-side-note">${icon('info')}<span>Web contract routes (<code>/v1/contract/web/&lt;instance_id_b58&gt;/</code>) are served by the testnet node itself; node dashboards live at <code>/</code> on the node's HTTP port.</span></div>
      </section>
      <section class="panel bw-side-panel reveal" aria-labelledby="bw-runtime-title">
        <div class="panel-head">
          <div class="panel-head-main">
            <div class="panel-kicker">${icon('cpu')} Runtime</div>
            <div class="panel-title" id="bw-runtime-title">Browser runtime</div>
          </div>
        </div>
        <div class="bw-rt" id="bw-runtime"><div class="bw-rt-row"><span class="bw-rt-key">Status</span><span class="bw-rt-val dim">checking…</span></div></div>
        <p class="hint bw-rt-hint">${icon('info')}<span>Set <code>LOOPHOLE_CHROMIUM_BIN</code> to the Chrome/Chromium binary, <code>LOOPHOLE_BROWSER_DISABLED=1</code> to turn the feature off, and <code>LOOPHOLE_BROWSER_WIDTH</code> / <code>LOOPHOLE_BROWSER_HEIGHT</code> for the viewport. Restart the workbench after changing env.</span></p>
      </section>
      <section class="panel bw-side-panel bw-help reveal" aria-labelledby="bw-help-title">
        <div class="panel-head">
          <div class="panel-head-main">
            <div class="panel-kicker">${icon('info')} Notes</div>
            <div class="panel-title" id="bw-help-title">Using this browser</div>
          </div>
        </div>
        <ul class="bw-help-list">
          <li><b>Shared, one profile.</b> Agents and the Operator share one headless Chromium profile (cookies/localStorage per origin). Each agent gets its own page; pick it in the session selector to mirror its page, or take over and interact. Close an agent session to drop its page — its next browser tool call creates a new one.</li>
          <li><b>Egress is restricted.</b> The embedded browser sends traffic through the workbench egress proxy: public web is allowed, and loopback is limited to the ports of running testnet nodes. This workbench, the live node and other host services are blocked. Your normal browser can reach anything — this one cannot.</li>
          <li><b>Testnet apps.</b> Node dashboard: <code>http://127.0.0.1:&lt;port&gt;/</code> · web contract: <code>http://127.0.0.1:&lt;port&gt;/v1/contract/web/&lt;instance_id_b58&gt;/</code>. Use the quick-open panel or paste the address into the URL bar.</li>
          <li><b>Keyboard.</b> Click the frame to focus it (the capture badge shows keyboard is live), then type. Single characters and Enter, Tab, Esc, Backspace, Delete, arrows, Home/End, PageUp/PageDown and Space are forwarded to the focused remote element. Ctrl/Cmd/Alt chords and function keys stay with the workbench; Shift+Tab leaves the frame, as does clicking outside or <em>Release keyboard</em>.</li>
          <li><b>Input limits.</b> Right-click, file dialogs, paste via Ctrl+V, IME composition and hover-only menus are not forwarded. Use the agent tools (<code>browser_snapshot</code>, <code>browser_type</code>, …) or paste text into a focused field through the agent when you need those.</li>
        </ul>
      </section>
    </aside>
  </div>`;

  // ---- element refs --------------------------------------------------------
  const sessionSelect = q('#bw-session');
  const agentCountEl = q('#bw-agent-count');
  const closeBtn = q('#bw-close-session');
  const urlForm = q('#bw-url-form');
  const urlInput = q('#bw-url');
  const urlErrorEl = q('#bw-url-error');
  const goBtn = q('#bw-go');
  const backBtn = q('#bw-back');
  const forwardBtn = q('#bw-forward');
  const reloadBtn = q('#bw-reload');
  const connDot = q('#bw-conn-dot');
  const connLabel = q('#bw-conn-label');
  const curUrlEl = q('#bw-current-url');
  const pageTitleEl = q('#bw-page-title');
  const viewportEl = q('#bw-viewport');
  const viewSessionEl = q('#bw-view-session');
  const frameEl = q('#bw-frame');
  const imgEl = q('#bw-img');
  const captureEl = q('#bw-capture');
  const releaseBtn = q('#bw-release-keys');
  const overlayEl = q('#bw-overlay');
  const testnetsBody = q('#bw-testnets-body');
  const testnetsRefreshBtn = q('#bw-testnets-refresh');
  const runtimeEl = q('#bw-runtime');

  // ---- page state ----------------------------------------------------------
  let closed = false;
  let status = null;            // normalized /api/browser/status
  let statusError = null;
  let statusSeq = 0;
  let statusTimer = null;
  let currentSession = 'operator';
  let currentUrl = '';
  let currentTitle = '';
  let urlDirty = false;
  let sessionsSig = '';
  let stream = null;            // EventSource
  let streamSession = null;
  let streamConn = 'idle';      // idle | connecting | live | reconnecting
  let streamState = 'idle';     // idle | starting | running | error | missing
  let streamError = '';
  let streamAttempts = 0;
  let streamBlocked = false;
  let streamReconnectTimer = null;
  let streamOpenedAt = 0;
  let runningSince = 0;
  let lastFrameAt = 0;
  let frameWatchdog = null;
  let frame = null;             // last accepted frame metadata
  let frameW = 0;
  let frameH = 0;
  let overlaySig = '';
  let inputChain = Promise.resolve();
  let lastInputErr = { msg: '', at: 0 };
  const pendingScroll = { dy: 0, x: null, y: null, timer: null };
  let testnets = [];
  let instancesByTn = {};
  let testnetsSig = '';
  let testnetsLoaded = false;
  let testnetsSeq = 0;
  let testnetsTimer = null;
  let testnetsRenderedSig = '';
  const quickSel = {};          // testnet id → { contractId, nodeIndex }

  const statusSoon = debounce(() => { if (!closed && isCurrent(token)) refreshStatus(); }, 400);
  const testnetsSoon = debounce(() => { if (!closed && isCurrent(token)) loadTestnets(); }, 500);

  // ---- validation / URL bar ------------------------------------------------
  function showUrlError(message) {
    if (!urlErrorEl) return;
    urlErrorEl.hidden = false;
    urlErrorEl.innerHTML = `${icon('alert')}<span>${esc(message || 'Navigation failed.')}</span>`;
    urlInput.classList.add('is-invalid');
    urlInput.setAttribute('aria-invalid', 'true');
  }
  function clearUrlError() {
    if (!urlErrorEl) return;
    urlErrorEl.hidden = true;
    urlErrorEl.innerHTML = '';
    urlInput.classList.remove('is-invalid');
    urlInput.removeAttribute('aria-invalid');
  }
  function setUrlInput(value) {
    const v = String(value == null ? '' : value);
    if (urlInput.value !== v) urlInput.value = v;
  }
  function updateCurrentUrl(url, title) {
    currentUrl = String(url || '');
    currentTitle = String(title || '');
    if (curUrlEl) {
      curUrlEl.textContent = currentUrl || '—';
      curUrlEl.title = currentUrl || 'Current URL';
    }
    if (pageTitleEl) {
      pageTitleEl.textContent = currentTitle ? `— ${currentTitle}` : '';
      pageTitleEl.title = currentTitle;
    }
  }
  function updateUrlFromFrame() {
    if (!frame) return;
    if (urlDirty || document.activeElement === urlInput) return;
    setUrlInput(frame.url || '');
  }

  // ---- stream lifecycle ----------------------------------------------------
  function stopStream() {
    if (streamReconnectTimer) { clearTimeout(streamReconnectTimer); streamReconnectTimer = null; }
    if (stream) {
      const es = stream;
      stream = null;
      try { es.close(); } catch { /* noop */ }
    }
    streamSession = null;
    streamConn = 'idle';
  }
  function cancelPendingScroll() {
    if (pendingScroll.timer) { clearTimeout(pendingScroll.timer); pendingScroll.timer = null; }
    pendingScroll.dy = 0; pendingScroll.x = null; pendingScroll.y = null;
  }
  function resetStream() {
    stopStream();
    cancelPendingScroll();
    frame = null;
    streamState = 'idle';
    streamConn = 'idle';
    streamError = '';
    streamAttempts = 0;
    streamOpenedAt = 0;
    runningSince = 0;
    lastFrameAt = 0;
    overlaySig = '';
    if (imgEl) { imgEl.hidden = true; imgEl.removeAttribute('src'); imgEl.alt = 'Shared browser live view'; }
    if (captureEl) captureEl.hidden = true;
    frameEl.classList.remove('is-focused');
  }
  function streamAllowed() {
    if (closed) return false;
    if (!status || status.enabled === false) return false;
    // If a launch already failed (or status reports no executable), don't hammer the stream;
    // the overlay explains the state and Retry (or a fixed status) re-attempts.
    if (streamBlocked && !status.running && (status.error || !status.executable)) return false;
    return true;
  }
  function ensureStream() {
    if (closed || !isCurrent(token)) return;
    if (!streamAllowed()) {
      if (stream) stopStream();
      return;
    }
    if (stream && streamSession === currentSession) return;
    startStream();
  }
  function scheduleStreamReconnect() {
    if (streamReconnectTimer || closed) return;
    streamConn = 'reconnecting';
    const delay = Math.min(8000, 1500 * Math.pow(2, Math.min(3, streamAttempts++)));
    streamReconnectTimer = setTimeout(() => {
      streamReconnectTimer = null;
      if (closed || !isCurrent(token)) return;
      if (!streamAllowed()) { renderUi(); return; }
      if (!stream || streamSession !== currentSession) startStream();
      refreshStatus();
    }, delay);
  }
  // A stream that stays open but stops delivering frames (stalled proxy/SSE pipe) would leave
  // a stale last frame on screen; the watchdog reconnects it instead of waiting forever.
  function reconnectStalledStream() {
    if (closed || streamReconnectTimer) return;
    if (stream) {
      const es = stream;
      stream = null;
      try { es.close(); } catch { /* noop */ }
    }
    streamConn = 'reconnecting';
    streamAttempts = 0;
    renderUi();
    scheduleStreamReconnect();
    statusSoon();
  }
  function startStream() {
    if (closed || !isCurrent(token)) return;
    if (typeof EventSource === 'undefined') {
      streamState = 'error';
      streamError = 'This browser does not support EventSource, which the live view needs.';
      renderUi();
      return;
    }
    stopStream();
    cancelPendingScroll();
    const sess = currentSession;
    streamSession = sess;
    streamConn = 'connecting';
    streamState = 'idle';
    streamError = '';
    overlaySig = '';
    streamOpenedAt = Date.now();
    runningSince = 0;
    lastFrameAt = 0;
    let es;
    try { es = new EventSource(`/api/browser/stream?session=${enc(sess)}&fps=2`); }
    catch {
      streamSession = null;
      streamConn = 'reconnecting';
      scheduleStreamReconnect();
      renderUi();
      return;
    }
    stream = es;
    renderUi();
    es.addEventListener('frame', (e) => {
      if (stream !== es || closed || sess !== currentSession) return;
      let data;
      try { data = JSON.parse(e.data); } catch { return; }
      applyFramePayload(data);
    });
    es.addEventListener('status', (e) => {
      if (stream !== es || closed || sess !== currentSession) return;
      let data;
      try { data = JSON.parse(e.data); } catch { return; }
      applyStreamStatus(data);
    });
    es.onopen = () => {
      if (stream !== es || closed) return;
      streamConn = 'live';
      streamAttempts = 0;
      renderUi();
    };
    es.onerror = () => {
      if (stream !== es || closed) return;
      streamConn = 'reconnecting';
      renderUi();
      // readyState 2 (CLOSED): the server ended the stream (restart/404) — reconnect manually with backoff.
      // readyState 0/1: the browser retries on its own; `onopen` restores the live state.
      if (es.readyState === 2) {
        if (stream === es) {
          try { es.close(); } catch { /* noop */ }
          stream = null;
        }
        if (status && !status.running && (status.error || !status.executable)) {
          // No executable / known launch error: one failed attempt is enough — surface the
          // status-based guidance overlay instead of a reconnect loop.
          streamBlocked = true;
          streamConn = 'idle';
          renderUi();
          return;
        }
        scheduleStreamReconnect();
      }
    };
  }

  // ---- stream payloads -----------------------------------------------------
  function setFrameAspect(w, h) {
    const width = Number(w) || 0;
    const height = Number(h) || 0;
    if (!width || !height) return;
    if (width === frameW && height === frameH) return;
    frameW = width;
    frameH = height;
    frameEl.style.aspectRatio = `${width} / ${height}`;
    if (viewportEl) {
      viewportEl.textContent = `${width}×${height}`;
      viewportEl.title = `Browser viewport ${width}×${height} px`;
    }
  }
  function applyFramePayload(data) {
    if (!data || typeof data !== 'object') return;
    if (data.session && data.session !== currentSession) return;
    if (typeof data.data !== 'string' || !data.data) return;
    const vpW = status && status.viewport && status.viewport.width ? status.viewport.width : 0;
    const vpH = status && status.viewport && status.viewport.height ? status.viewport.height : 0;
    const w = Number(data.width) || frameW || vpW || 1440;
    const h = Number(data.height) || frameH || vpH || 900;
    setFrameAspect(w, h);
    const fmt = String(data.format || 'jpeg').toLowerCase();
    const mime = fmt === 'png' ? 'image/png' : 'image/jpeg';
    const url = typeof data.url === 'string' ? data.url : '';
    const title = typeof data.title === 'string' ? data.title : '';
    const staleStatus = !status || !status.running || !!status.error || streamBlocked;
    lastFrameAt = Date.now();
    frame = { width: w, height: h, url, title, ts: data.ts || null };
    streamConn = 'live';
    streamState = 'running';
    streamError = '';
    if (status && (!status.running || status.error || streamBlocked)) {
      // A frame means the browser is up: reflect that in the runtime panel immediately; the
      // next status poll confirms executable/version/sessions.
      status.running = true;
      status.error = null;
      streamBlocked = false;
      renderRuntime();
    }
    imgEl.alt = title ? `Shared browser live view: ${title}` : 'Shared browser live view';
    imgEl.src = `data:${mime};base64,${data.data}`;
    imgEl.hidden = false;
    updateUrlFromFrame();
    updateCurrentUrl(url, title);
    renderViewChrome();
    if (staleStatus) statusSoon();
    else maybeRefreshStatusFromFrame();
  }
  function applyStreamStatus(data) {
    if (!data || typeof data !== 'object') return;
    if (data.session && data.session !== currentSession) return;
    const st = String(data.state || '').toLowerCase();
    let staleStatus = false;
    if (st === 'starting') {
      streamState = 'starting';
      streamError = '';
      runningSince = 0;
      frame = null;
      imgEl.hidden = true;
    } else if (st === 'running') {
      streamState = 'running';
      streamError = '';
      runningSince = Date.now();
      if (status && (!status.running || status.error || streamBlocked)) {
        status.running = true;
        status.error = null;
        streamBlocked = false;
        staleStatus = true;
      }
    } else if (st === 'error') {
      streamState = 'error';
      streamError = String(data.error || 'The browser could not be started.');
      runningSince = 0;
    } else if (st === 'missing') {
      streamState = 'missing';
      streamError = '';
      runningSince = 0;
      frame = null;
      imgEl.hidden = true;
    } else {
      return;
    }
    renderUi();
    if (st === 'running') { if (staleStatus) statusSoon(); else maybeRefreshStatusFromFrame(); }
    if (st === 'error' || st === 'missing') statusSoon();
  }
  function maybeRefreshStatusFromFrame() {
    // Refresh status when a page comes alive (running/sessions may be stale) or when an
    // agent session shows up in the stream before the poll has listed it.
    if (!status || !status.running) { statusSoon(); return; }
    if (currentSession !== 'operator' && !safeArray(status.sessions).some((s) => s.id === currentSession)) statusSoon();
  }

  // ---- status + controls ---------------------------------------------------
  function sessionList() {
    const raw = status ? safeArray(status.sessions).filter((s) => s && s.id) : [];
    const operator = raw.find((s) => s.id === 'operator') || { id: 'operator', kind: 'operator', label: 'Operator' };
    const agents = raw.filter((s) => s.id !== 'operator').sort((a, b) => String(a.created_at || '').localeCompare(String(b.created_at || '')) || String(a.id).localeCompare(String(b.id)));
    return [operator, ...agents];
  }
  function syncSessions() {
    if (closed) return;
    const list = sessionList();
    const sig = list.map((s) => [s.id, s.kind || '', s.label || '', s.role || '', s.agent_id || '', s.run_id || ''].join('\u0001')).join('\u0002');
    if (sig !== sessionsSig) {
      sessionsSig = sig;
      sessionSelect.innerHTML = list.map((s) => `<option value="${esc(s.id)}">${esc(browserSessionLabel(s))}</option>`).join('');
    }
    const selectedGone = currentSession !== 'operator' && !list.some((s) => s.id === currentSession);
    if (selectedGone) {
      const gone = currentSession;
      currentSession = 'operator';
      urlDirty = false;
      clearUrlError();
      resetStream();
      sessionSelect.value = 'operator';
      const op = list.find((s) => s.id === 'operator');
      setUrlInput(op && op.url ? op.url : '');
      updateCurrentUrl(op && op.url ? op.url : '', op && op.title ? op.title : '');
      renderUi();
      ensureStream();
      statusSoon();
      toast({ type: 'info', title: 'Session closed', message: `Agent session ${shortId(gone, 18)} is no longer open — switched to Operator.` });
    }
    if (sessionSelect.value !== currentSession) sessionSelect.value = currentSession;
    const cur = list.find((s) => s.id === currentSession);
    sessionSelect.title = cur ? browserSessionLabel(cur) : '';
    const agents = list.filter((s) => s.id !== 'operator').length;
    if (agentCountEl) {
      agentCountEl.hidden = agents === 0;
      agentCountEl.textContent = agents ? `${agents} agent session${agents === 1 ? '' : 's'}` : '';
    }
    if (closeBtn) {
      const isAgent = currentSession !== 'operator';
      closeBtn.hidden = !isAgent;
      closeBtn.disabled = !isAgent;
      closeBtn.title = cur && isAgent ? `Close ${browserSessionLabel(cur)}` : 'Close agent browser session';
    }
    if (viewSessionEl) {
      viewSessionEl.textContent = cur ? browserSessionLabel(cur) : currentSession;
      viewSessionEl.title = cur ? `${browserSessionLabel(cur)} (${currentSession})` : currentSession;
    }
  }
  function canInteract() {
    if (closed || (status && status.enabled === false)) return false;
    return streamState === 'running' && !!frame;
  }
  function navAllowed() {
    if (closed) return false;
    if (streamState === 'missing' || streamState === 'error') return false;
    if (status && status.enabled === false) return false;
    if (streamState === 'running' || streamState === 'starting') return true;
    if (statusError && streamConn !== 'live') return false;
    if (!status) return false;
    return !!(status.running || status.executable);
  }
  function pageReady() {
    if (status && status.enabled === false) return false;
    if (streamState === 'running') return true;
    if (streamState === 'starting' || streamState === 'missing' || streamState === 'error') return false;
    return !!(status && status.running && navAllowed());
  }
  function syncCapture() {
    const focused = !closed && document.activeElement === frameEl && canInteract();
    if (captureEl) captureEl.hidden = !focused;
    frameEl.classList.toggle('is-focused', focused);
  }
  function updateControls() {
    if (!urlInput || !goBtn) return;
    const navOk = navAllowed();
    const ready = pageReady();
    const live = canInteract();
    urlInput.disabled = !navOk;
    goBtn.disabled = !navOk;
    backBtn.disabled = !ready;
    forwardBtn.disabled = !ready;
    reloadBtn.disabled = !ready;
    frameEl.classList.toggle('is-interactive', live);
    frameEl.tabIndex = live ? 0 : -1;
    if (!live && document.activeElement === frameEl) {
      try { frameEl.blur(); } catch { /* noop */ }
    }
    syncCapture();
  }
  function connInfo() {
    if (status && status.enabled === false) return { tone: 'is-idle', label: 'disabled' };
    if (streamState === 'error') return { tone: 'is-bad', label: 'error' };
    if (streamState === 'missing') return { tone: 'is-warn', label: 'no session' };
    if (streamState === 'starting') return { tone: 'is-warn', label: 'starting' };
    if (streamState === 'running' && streamConn === 'live') return { tone: 'is-live', label: 'live' };
    if (streamConn === 'reconnecting') return { tone: 'is-warn', label: 'reconnecting' };
    return { tone: streamState === 'running' ? 'is-live' : 'is-idle', label: streamState === 'running' ? 'live' : 'connecting' };
  }
  function renderStatusbar() {
    if (!connDot || !connLabel) return;
    const info = connInfo();
    connDot.className = `dot ${info.tone}`;
    connLabel.textContent = info.label;
    const vp = frame ? { width: frame.width, height: frame.height } : (status && status.viewport && status.viewport.width ? status.viewport : null);
    if (viewportEl) {
      viewportEl.textContent = vp && vp.width ? `${vp.width}×${vp.height}` : '—';
      viewportEl.title = vp && vp.width ? `Browser viewport ${vp.width}×${vp.height} px` : 'Browser viewport';
    }
  }
  const ENV_HINT = 'Set <code>LOOPHOLE_CHROMIUM_BIN</code> to the Chrome/Chromium executable (or install <code>google-chrome</code> / <code>chromium</code> on <code>PATH</code>) and restart the workbench.';
  function currentOverlay() {
    if (!status && statusError) {
      return { key: 'status-error', mode: 'error', iconName: 'alert', title: 'Browser API unavailable', text: statusError.message || 'Could not load /api/browser/status.', hintHtml: 'The API server may be starting, or this build may not expose <code>/api/browser/*</code>. Rebuild or restart the workbench, then retry.', actions: [{ label: 'Retry', icon: 'refresh', action: 'retry', variant: 'btn-primary' }] };
    }
    if (status && status.enabled === false) {
      return { key: 'disabled', mode: 'warn', iconName: 'alert', title: 'Shared browser is disabled', text: 'The browser feature is turned off for this workbench (LOOPHOLE_BROWSER_DISABLED). Agent browser tools and the live view are unavailable.', hintHtml: `Remove <code>LOOPHOLE_BROWSER_DISABLED</code> from the environment and restart the workbench. ${ENV_HINT}`, actions: [{ label: 'Retry', icon: 'refresh', action: 'retry', variant: 'btn-primary' }] };
    }
    if (streamState === 'error') {
      return { key: 'error', mode: 'error', iconName: 'alert', title: 'Browser unavailable', text: streamError || (status && status.error) || 'The browser could not be started.', hintHtml: ENV_HINT, actions: [{ label: 'Retry', icon: 'refresh', action: 'retry', variant: 'btn-primary' }] };
    }
    if (streamState === 'missing') {
      return {
        key: 'missing', mode: 'warn', iconName: 'alert', title: 'Session not found',
        text: `No browser page is open for "${currentSession}". It may have been closed, or the agent has not used a browser tool yet.`,
        hintHtml: 'Pick another session, or return to the Operator tab.',
        actions: currentSession !== 'operator'
          ? [{ label: 'View Operator', icon: 'browser', action: 'operator', variant: 'btn-primary' }]
          : [{ label: 'Retry', icon: 'refresh', action: 'retry', variant: 'btn-primary' }],
      };
    }
    if (streamState === 'starting') {
      return { key: 'starting', mode: 'loading', title: 'Starting shared browser…', text: 'Launching headless Chromium; the first launch can take a few seconds.' };
    }
    if (streamState === 'running' && frame) return null;
    if (streamState === 'running') {
      return { key: 'waiting', mode: 'loading', title: 'Waiting for the first frame…', text: 'The page is open; the first capture is on its way.' };
    }
    if (status && !status.running && status.error) {
      return { key: 'launch-error', mode: 'error', iconName: 'alert', title: 'Browser unavailable', text: status.error, hintHtml: ENV_HINT, actions: [{ label: 'Retry', icon: 'refresh', action: 'retry', variant: 'btn-primary' }] };
    }
    if (status && !status.running && !status.executable) {
      return { key: 'no-exec', mode: 'warn', iconName: 'alert', title: 'No Chromium executable found', text: 'The workbench could not find Chrome/Chromium to launch the shared browser.', hintHtml: ENV_HINT, actions: [{ label: 'Retry', icon: 'refresh', action: 'retry', variant: 'btn-primary' }] };
    }
    if (streamConn === 'reconnecting') {
      return { key: 'reconnecting', mode: 'loading', title: 'Reconnecting to the live view…', text: 'The browser stream dropped; retrying.' };
    }
    return { key: 'connecting', mode: 'loading', title: 'Connecting to the shared browser…', text: status && status.running ? 'Opening the live-view stream.' : 'Launching or attaching headless Chromium on first use.' };
  }
  function renderOverlay() {
    if (!overlayEl) return;
    const ov = currentOverlay();
    const sig = ov ? [ov.key, ov.title, ov.text || '', ov.hintHtml || '', (ov.actions || []).map((a) => a.action).join(',')].join('|') : 'none';
    if (sig === overlaySig) return;
    overlaySig = sig;
    if (!ov) {
      overlayEl.hidden = true;
      overlayEl.innerHTML = '';
      return;
    }
    overlayEl.hidden = false;
    overlayEl.className = `bw-overlay bw-overlay--${ov.mode || 'loading'}`;
    overlayEl.innerHTML = `<div class="bw-overlay-card">
      <div class="bw-overlay-icon">${ov.mode === 'loading' ? spinner('spinner-lg') : icon(ov.iconName || 'alert')}</div>
      <div class="bw-overlay-title">${esc(ov.title)}</div>
      ${ov.text ? `<p class="bw-overlay-text">${esc(ov.text)}</p>` : ''}
      ${ov.hintHtml ? `<p class="bw-overlay-hint">${ov.hintHtml}</p>` : ''}
      ${(ov.actions && ov.actions.length) ? `<div class="bw-overlay-actions">${ov.actions.map((a) => `<button class="btn btn-sm ${a.variant || 'btn-secondary'}" type="button" data-bw-overlay-action="${esc(a.action)}">${icon(a.icon || 'refresh')}<span>${esc(a.label)}</span></button>`).join('')}</div>` : ''}
    </div>`;
  }
  function runtimeRow(label, value) {
    return `<div class="bw-rt-row"><span class="bw-rt-key">${esc(label)}</span><span class="bw-rt-val">${value}</span></div>`;
  }
  function renderRuntime() {
    if (!runtimeEl) return;
    if (!status && statusError) {
      runtimeEl.innerHTML = `<div class="alert alert-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Status unavailable</span>${esc(statusError.message || 'Could not load /api/browser/status.')}</div></div>`;
      return;
    }
    if (!status) {
      runtimeEl.innerHTML = runtimeRow('Status', '<span class="dim">checking…</span>');
      return;
    }
    const cur = sessionList().find((s) => s.id === currentSession) || { id: currentSession, kind: 'operator' };
    const feature = status.enabled ? pill('enabled', 'green', { dot: true }) : pill('disabled', 'gray', { dot: true });
    const proc = !status.enabled
      ? pill('off', 'gray', { dot: true })
      : status.running
        ? pill('running', 'green', { dot: true })
        : status.error
          ? pill('launch failed', 'red', { dot: true })
          : pill('idle — launches on use', 'gray', { dot: true });
    const exe = status.executable
      ? `<span class="bw-rt-path mono" title="${esc(status.executable)}">${esc(truncate(status.executable, 30))}</span>${copyBtn(status.executable, 'Copy executable path')}`
      : '<span class="dim">not found</span>';
    const vp = frame ? `${frame.width}×${frame.height}` : (status.viewport && status.viewport.width ? `${status.viewport.width}×${status.viewport.height}` : '');
    const sessLabel = browserSessionLabel(cur);
    const err = status.error || (streamState === 'error' ? streamError : '');
    runtimeEl.innerHTML = [
      runtimeRow('Feature', feature),
      runtimeRow('Process', proc),
      runtimeRow('Session', `<span class="bw-rt-session" title="${esc(sessLabel)} (${esc(currentSession)})">${esc(truncate(sessLabel, 44))}</span>`),
      runtimeRow('Executable', exe),
      runtimeRow('Version', status.version ? `<span class="mono">${esc(status.version)}</span>` : '<span class="dim">—</span>'),
      runtimeRow('Viewport', vp ? `<span class="mono">${esc(vp)}</span>` : '<span class="dim">—</span>'),
      err ? `<div class="alert alert-error bw-rt-error">${icon('alert')}<div class="alert-body"><span class="alert-title">Browser error</span>${esc(err)}</div></div>` : '',
    ].join('');
  }
  function renderViewChrome() {
    renderStatusbar();
    renderOverlay();
    updateControls();
    syncCapture();
  }
  function renderUi() {
    renderStatusbar();
    renderOverlay();
    updateControls();
    renderRuntime();
  }

  // ---- status polling ------------------------------------------------------
  async function refreshStatus() {
    if (closed || !isCurrent(token)) return;
    const seq = ++statusSeq;
    let raw;
    try {
      raw = await api.get('/api/browser/status');
    } catch (err) {
      if (seq !== statusSeq || closed || !isCurrent(token)) return;
      if (err && err.name === 'AbortError') return;
      statusError = err || new Error('Could not load browser status.');
      renderUi();
      return;
    }
    if (seq !== statusSeq || closed || !isCurrent(token)) return;
    status = normalizeBrowserStatus(raw);
    statusError = null;
    if (status.running || (status.executable && !status.error) || status.enabled === false) streamBlocked = false;
    if (status.viewport && status.viewport.width) setFrameAspect(status.viewport.width, status.viewport.height);
    syncSessions();
    ensureStream();
    renderUi();
  }

  // ---- input (queued, ordered) ---------------------------------------------
  function queueInput(payload) {
    if (!canInteract()) return;
    const session = currentSession;
    inputChain = inputChain.then(async () => {
      if (closed || session !== currentSession || !canInteract()) return;
      try {
        await api.post('/api/browser/input', { session, ...payload });
      } catch (err) {
        const msg = (err && err.message) || 'Input failed';
        const now = Date.now();
        if (msg !== lastInputErr.msg || now - lastInputErr.at > 4000) {
          lastInputErr = { msg, at: now };
          toast({ type: 'error', title: 'Browser input failed', message: msg });
        }
      }
    });
  }
  function viewportPoint(e) {
    if (!imgEl || !frame) return null;
    const fw = frame.width || frameW || 0;
    const fh = frame.height || frameH || 0;
    if (!fw || !fh) return null;
    const r = imgEl.getBoundingClientRect();
    if (!r.width || !r.height) return null;
    const scale = Math.min(r.width / fw, r.height / fh);
    if (!scale) return null;
    const dw = fw * scale;
    const dh = fh * scale;
    const ox = r.left + (r.width - dw) / 2;
    const oy = r.top + (r.height - dh) / 2;
    const px = (e.clientX - ox) / scale;
    const py = (e.clientY - oy) / scale;
    if (px < -0.01 || py < -0.01 || px > fw + 0.01 || py > fh + 0.01) return null;
    return { x: Math.round(Math.max(0, Math.min(fw, px)) * 10) / 10, y: Math.round(Math.max(0, Math.min(fh, py)) * 10) / 10 };
  }
  function flushScroll() {
    pendingScroll.timer = null;
    const dy = pendingScroll.dy;
    const x = pendingScroll.x;
    const y = pendingScroll.y;
    pendingScroll.dy = 0; pendingScroll.x = null; pendingScroll.y = null;
    if (!dy) return;
    const payload = { action: 'scroll', dy: Math.round(dy) };
    if (x != null && y != null) { payload.x = Math.round(x * 10) / 10; payload.y = Math.round(y * 10) / 10; }
    queueInput(payload);
  }
  function onFrameKeydown(e) {
    if (closed || e.target !== frameEl) return;
    if (!canInteract()) return;
    // Shift+Tab leaves the frame so keyboard users can always reach workbench controls.
    if (e.key === 'Tab' && e.shiftKey) return;
    // Ctrl/Cmd/Alt chords stay with the workbench browser tab (copy/paste, tab switch, …).
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    // IME composition is not forwarded; plain single characters below are.
    if (e.isComposing || e.key === 'Process' || e.key === 'Dead') return;
    let key = null;
    if (BW_SPECIAL_KEYS.has(e.key)) key = e.key;
    else if (e.key === ' ' || e.key === 'Spacebar') key = 'Space';
    else if (typeof e.key === 'string' && e.key.length === 1) key = e.key;
    if (key == null) return;
    e.preventDefault();
    e.stopPropagation();
    queueInput({ action: 'key', key });
  }

  // ---- navigation / history ------------------------------------------------
  function applyNavigateResult(res, fallbackUrl) {
    const url = res && typeof res.url === 'string' && res.url ? res.url : fallbackUrl;
    const title = res && typeof res.title === 'string' ? res.title : '';
    urlDirty = false;
    setUrlInput(url);
    updateCurrentUrl(url, title);
    urlInput.classList.remove('is-invalid');
  }
  async function navigateToUrl(raw, { source = 'url', button = null } = {}) {
    if (!navAllowed()) {
      let msg = 'The shared browser is not available right now.';
      if (status && status.enabled === false) msg = 'The shared browser is disabled for this workbench.';
      else if (streamState === 'missing') msg = 'The selected session is not open.';
      showUrlError(msg);
      if (source !== 'url') toast({ type: 'warning', title: 'Cannot open URL', message: msg });
      return;
    }
    const parsed = browserNormalizeUrl(raw);
    if (parsed.error) { showUrlError(parsed.error); return; }
    clearUrlError();
    const session = currentSession;
    const run = async () => {
      try {
        // Best-effort warm-up: ensures the operator page exists (launches Chromium lazily).
        // Navigation errors below are authoritative, so a missing /session fallback is harmless.
        try { await api.post('/api/browser/session', { session }); } catch { /* navigate reports the real error */ }
        if (closed || session !== currentSession) return;
        const res = await api.post('/api/browser/navigate', { session, url: parsed.url });
        if (closed || session !== currentSession) return;
        applyNavigateResult(res, parsed.url);
        statusSoon();
      } catch (err) {
        if (closed || session !== currentSession) return;
        const msg = (err && err.message) || 'Navigation failed.';
        showUrlError(msg);
        if (source !== 'url') toast({ type: 'error', title: 'Could not open URL', message: msg });
        statusSoon();
      }
    };
    if (button) await withBusy(button, '', run);
    else await run();
  }
  async function runHistory(action, btn) {
    if (!pageReady()) return;
    const session = currentSession;
    const labels = { back: 'Back failed', forward: 'Forward failed', reload: 'Reload failed' };
    await withBusy(btn, '', async () => {
      try {
        const res = await api.post('/api/browser/history', { session, action });
        if (closed || session !== currentSession) return;
        const url = res && typeof res.url === 'string' && res.url ? res.url : null;
        const title = res && typeof res.title === 'string' ? res.title : '';
        if (url) {
          urlDirty = false;
          setUrlInput(url);
          updateCurrentUrl(url, title || currentTitle);
        } else if (title) {
          updateCurrentUrl(currentUrl, title);
        }
        clearUrlError();
        statusSoon();
      } catch (err) {
        toast({ type: 'error', title: labels[action] || 'History action failed', message: (err && err.message) || 'Unknown error' });
      }
    });
  }

  // ---- session switching ---------------------------------------------------
  function selectSession(id, { reason = 'select' } = {}) {
    if (closed) return;
    let next = id || 'operator';
    if (next !== 'operator' && !sessionList().some((s) => s.id === next)) next = 'operator';
    if (next === currentSession) { syncSessions(); renderUi(); return; }
    currentSession = next;
    urlDirty = false;
    clearUrlError();
    resetStream();
    const info = sessionList().find((s) => s.id === next);
    setUrlInput(info && info.url ? info.url : '');
    updateCurrentUrl(info && info.url ? info.url : '', info && info.title ? info.title : '');
    syncSessions();
    renderUi();
    ensureStream();
    statusSoon();
    if (reason === 'select') {
      try { sessionSelect.focus({ preventScroll: true }); } catch { /* noop */ }
    }
  }
  async function retryBrowser() {
    if (closed) return;
    clearUrlError();
    streamBlocked = false;
    resetStream();
    streamConn = 'connecting';
    overlaySig = '';
    renderUi();
    await refreshStatus();
    ensureStream();
    renderUi();
  }

  // ---- testnet quick-open --------------------------------------------------
  function renderTestnetsError(err) {
    if (!testnetsBody) return;
    testnetsSig = '';
    testnetsRenderedSig = '';
    testnetsBody.innerHTML = errorState(err, { title: 'Could not load testnets', retry: true, hint: 'The quick-open panel refreshes automatically once the API responds.' });
    bindRetry(testnetsBody, () => loadTestnets());
  }
  function renderTestnets() {
    if (!testnetsBody) return;
    if (!testnets.length) {
      testnetsBody.innerHTML = emptyState({
        iconName: 'network',
        title: 'No running testnet',
        text: 'Start a local testnet to open its node dashboards and web contracts here. Quick-open loads the address in the Operator session and updates as testnets change.',
        actions: [{ label: 'Open Test network', href: '#/testnet', variant: 'btn-secondary', icon: 'network' }],
        inline: true,
      });
      return;
    }
    testnetsBody.innerHTML = testnets.map((t, ti) => {
      const nodes = safeArray(t.nodes).slice().sort((a, b) => Number(a.index) - Number(b.index));
      const webInstances = safeArray(instancesByTn[t.id]).filter((x) => x && x.instance_id_b58);
      const sel = quickSel[t.id] || {};
      const defaultNode = nodes.find((n) => n.alive && String(n.role || '').toLowerCase().includes('gateway') && browserNodeHttpBase(n))
        || nodes.find((n) => n.alive && browserNodeHttpBase(n))
        || nodes.find((n) => browserNodeHttpBase(n))
        || null;
      const selectedNodeIdx = nodes.some((n) => browserNodeHttpBase(n) && Number(n.index) === Number(sel.nodeIndex)) ? Number(sel.nodeIndex) : (defaultNode ? Number(defaultNode.index) : -1);
      const selectedInstId = webInstances.some((x) => x.id === sel.contractId) ? sel.contractId : (webInstances[0] ? webInstances[0].id : '');
      const name = t.name || 'testnet';
      const nodeOptions = nodes.map((n) => {
        const base = browserNodeHttpBase(n);
        const p = browserNodePort(n);
        return `<option value="${esc(n.index)}"${Number(n.index) === selectedNodeIdx ? ' selected' : ''}${base ? '' : ' disabled'}>#${esc(n.index)} ${esc(n.role || 'node')}${p ? ` · :${esc(p)}` : ''}${n.alive ? '' : ' (down)'}</option>`;
      }).join('');
      const instOptions = webInstances.map((x) => `<option value="${esc(x.id)}"${x.id === selectedInstId ? ' selected' : ''}>${esc(x.name || 'contract')} · ${esc(x.kind || 'contract')} · ${esc(shortId(x.instance_id_b58, 10))}</option>`).join('');
      const nodeButtons = nodes.length
        ? nodes.map((n) => {
          const base = browserNodeHttpBase(n);
          const p = browserNodePort(n);
          return `<button class="bw-node-btn" type="button" data-bw-node-open="${ti}:${esc(n.index)}"${base ? '' : ' disabled'} aria-label="${esc(`Open node dashboard for ${n.role || 'node'} #${n.index}${p ? ` on port ${p}` : ''} in the Operator browser`)}" title="${esc(base ? `Open ${base}/ in the Operator browser` : 'This node reported no WebSocket URL')}">
            <span class="dot ${n.alive ? 'is-live' : 'is-idle'}"></span>
            <span class="bw-node-id">#${esc(n.index)} <span class="bw-node-role">${esc(n.role || 'node')}</span></span>
            <span class="bw-node-port mono">${p ? `:${esc(p)}` : 'no port'}</span>
            <span class="bw-node-open-label">Open node ${icon('arrow-up-right')}</span>
          </button>`;
        }).join('')
        : `<div class="hint">No nodes reported by the server for this testnet yet.</div>`;
      const contract = webInstances.length
        ? `<div class="bw-contract">
            <div class="bw-contract-label">Web contract</div>
            <select class="select bw-contract-select" data-bw-contract-select="${ti}" aria-label="Web contract on ${esc(name)}">${instOptions}</select>
            <div class="bw-contract-row">
              <select class="select bw-contract-node" data-bw-contract-node="${ti}" aria-label="Node serving the web contract on ${esc(name)}">${nodeOptions}</select>
              <button class="btn btn-sm btn-primary bw-contract-open" type="button" data-bw-contract-open="${ti}"${defaultNode ? '' : ' disabled'}>${icon('external')} Open contract</button>
            </div>
          </div>`
        : `<div class="bw-contract-empty">${icon('info')}<span>No web contract instances imported on this testnet. <a href="#/testnet">Import a contract</a> to open it here.</span></div>`;
      return `<div class="bw-tn" data-bw-tn-id="${esc(t.id)}">
        <div class="bw-tn-head">
          <div class="bw-tn-name" title="${esc(`${name} · ${t.id}`)}">${esc(name)} <span class="bw-tn-id mono">· ${esc(shortId(t.id, 10))}</span></div>
          ${pill('running', 'green', { dot: true })}
        </div>
        <div class="bw-tn-meta"><span>${nodes.length} node${nodes.length === 1 ? '' : 's'}</span><span aria-hidden="true">·</span><span>${webInstances.length} web contract${webInstances.length === 1 ? '' : 's'}</span></div>
        <div class="bw-node-list" role="group" aria-label="Open a node dashboard for ${esc(name)}">${nodeButtons}</div>
        ${contract}
      </div>`;
    }).join('');
  }
  function renderTestnetsIfChanged() {
    if (testnetsSig === testnetsRenderedSig) return;
    testnetsRenderedSig = testnetsSig;
    renderTestnets();
  }
  async function loadTestnets() {
    if (closed || !isCurrent(token)) return;
    const seq = ++testnetsSeq;
    try {
      const res = await api.get('/api/testnets');
      if (seq !== testnetsSeq || closed || !isCurrent(token)) return;
      const all = safeArray(res && res.testnets ? res.testnets : res).filter((t) => t && t.id);
      const running = all.filter((t) => t.status === 'running');
      const instEntries = await Promise.all(running.map(async (t) => {
        try {
          const r = await api.get(`/api/testnets/${enc(t.id)}/instances`);
          return [t.id, safeArray(r && r.instances ? r.instances : r)];
        } catch { return [t.id, instancesByTn[t.id] || []]; }
      }));
      if (seq !== testnetsSeq || closed || !isCurrent(token)) return;
      testnets = running;
      const nextInst = {};
      for (const [id, inst] of instEntries) nextInst[id] = inst;
      instancesByTn = nextInst;
      testnetsLoaded = true;
      const sig = JSON.stringify({
        t: running.map((t) => ({ id: t.id, name: t.name || '', nodes: safeArray(t.nodes).map((n) => ({ i: n.index, r: n.role || '', w: n.ws_url || '', a: !!n.alive })) })),
        i: running.map((t) => ({ id: t.id, inst: safeArray(nextInst[t.id]).filter((x) => x && x.instance_id_b58).map((x) => ({ id: x.id, n: x.name || '', k: x.kind || '', c: x.instance_id_b58 })) })),
      });
      testnetsSig = sig;
      renderTestnetsIfChanged();
    } catch (err) {
      if (seq !== testnetsSeq || closed || !isCurrent(token)) return;
      if (!testnetsLoaded) renderTestnetsError(err || new Error('Could not load testnets.'));
    }
  }
  async function quickOpenUrl(url, btn) {
    // Quick-open always targets the Operator tab so an agent's page is never navigated away.
    if (currentSession !== 'operator') selectSession('operator', { reason: 'quick-open' });
    await navigateToUrl(url, { source: 'quick', button: btn });
  }
  function onTestnetsChange(e) {
    const sel = e.target && e.target.closest ? e.target.closest('select') : null;
    if (!sel) return;
    const ci = sel.getAttribute('data-bw-contract-select');
    const ni = sel.getAttribute('data-bw-contract-node');
    const tn = testnets[Number(ci != null ? ci : ni)];
    if (!tn) return;
    const cur = quickSel[tn.id] || {};
    if (ci != null) cur.contractId = sel.value;
    if (ni != null) cur.nodeIndex = Number(sel.value);
    quickSel[tn.id] = cur;
  }
  async function onTestnetsClick(e) {
    if (closed) return;
    const nodeBtn = e.target.closest ? e.target.closest('[data-bw-node-open]') : null;
    if (nodeBtn) {
      const parts = String(nodeBtn.getAttribute('data-bw-node-open') || '').split(':');
      const tn = testnets[Number(parts[0])];
      const node = tn && safeArray(tn.nodes).find((n) => String(n.index) === String(parts[1]));
      const base = browserNodeHttpBase(node);
      if (!base) { toast({ type: 'warning', title: 'Node has no HTTP endpoint', message: 'This node reported no WebSocket URL, so its dashboard port is unknown.' }); return; }
      await quickOpenUrl(`${base}/`, nodeBtn);
      return;
    }
    const contractBtn = e.target.closest ? e.target.closest('[data-bw-contract-open]') : null;
    if (contractBtn) {
      const ti = Number(contractBtn.getAttribute('data-bw-contract-open'));
      const tn = testnets[ti];
      if (!tn) return;
      const instSel = testnetsBody.querySelector(`select[data-bw-contract-select="${ti}"]`);
      const nodeSel = testnetsBody.querySelector(`select[data-bw-contract-node="${ti}"]`);
      const inst = safeArray(instancesByTn[tn.id]).find((x) => x && x.id === (instSel ? instSel.value : '')) || null;
      const node = safeArray(tn.nodes).find((n) => String(n.index) === String(nodeSel ? nodeSel.value : '')) || null;
      const base = browserNodeHttpBase(node);
      if (!inst || !inst.instance_id_b58) { toast({ type: 'warning', title: 'No web contract selected', message: 'Pick an imported contract instance first.' }); return; }
      if (!base) { toast({ type: 'warning', title: 'Node has no HTTP endpoint', message: 'Pick a node with a known HTTP port.' }); return; }
      await quickOpenUrl(`${base}/v1/contract/web/${encodeURIComponent(inst.instance_id_b58)}/`, contractBtn);
      return;
    }
  }

  // ---- bindings ------------------------------------------------------------
  sessionSelect.addEventListener('change', () => {
    selectSession(sessionSelect.value || 'operator', { reason: 'select' });
  });
  closeBtn.addEventListener('click', async () => {
    if (currentSession === 'operator') return;
    const cur = sessionList().find((s) => s.id === currentSession);
    const label = cur ? browserSessionLabel(cur) : currentSession;
    const ok = await confirmDialog({
      kicker: 'CLOSE BROWSER SESSION',
      title: 'Close agent browser session?',
      message: `Closes the shared-browser page for "${label}". The agent's next browser tool call creates a new page.`,
      confirmLabel: 'Close session',
      danger: true,
    });
    if (!ok || closed) return;
    const closing = currentSession;
    await withBusy(closeBtn, 'Closing…', async () => {
      try {
        await api.post('/api/browser/close', { session: closing });
        if (closed) return;
        toast({ type: 'success', title: 'Browser session closed', message: shortId(closing, 30) });
        selectSession('operator', { reason: 'close' });
        await refreshStatus();
      } catch (err) {
        toast({ type: 'error', title: 'Could not close session', message: (err && err.message) || 'Unknown error' });
      }
    });
  });
  urlForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    await navigateToUrl(urlInput.value, { source: 'url', button: goBtn });
  });
  urlInput.addEventListener('input', () => {
    urlDirty = true;
    if (urlInput.classList.contains('is-invalid')) clearUrlError();
  });
  urlInput.addEventListener('blur', () => {
    // If the user abandoned an edit (did not press Go), restore the live URL once focus settles.
    setTimeout(() => {
      if (closed) return;
      const active = document.activeElement;
      if (active === urlInput || active === goBtn) return;
      urlDirty = false;
      setUrlInput(currentUrl);
    }, 0);
  });
  backBtn.addEventListener('click', () => runHistory('back', backBtn));
  forwardBtn.addEventListener('click', () => runHistory('forward', forwardBtn));
  reloadBtn.addEventListener('click', () => runHistory('reload', reloadBtn));
  q('#bw-refresh-btn')?.addEventListener('click', async (e) => {
    await withBusy(e.currentTarget, 'Refreshing…', async () => {
      await Promise.all([refreshStatus(), loadTestnets()]);
    });
  });
  testnetsRefreshBtn.addEventListener('click', async (e) => {
    await withBusy(e.currentTarget, 'Refreshing…', async () => { await loadTestnets(); });
  });
  testnetsBody.addEventListener('click', onTestnetsClick);
  testnetsBody.addEventListener('change', onTestnetsChange);

  overlayEl.addEventListener('click', (e) => {
    const btn = e.target.closest ? e.target.closest('[data-bw-overlay-action]') : null;
    if (!btn) return;
    const action = btn.getAttribute('data-bw-overlay-action');
    if (action === 'retry') retryBrowser();
    else if (action === 'operator') selectSession('operator', { reason: 'overlay' });
    else if (action === 'refresh') loadTestnets();
  });

  // frame interaction: click, wheel, keyboard
  frameEl.addEventListener('pointerdown', (e) => {
    if (closed || e.button !== 0) return;
    if (e.target.closest && e.target.closest('.bw-overlay, #bw-capture, button, a, input, select, textarea')) return;
    try { frameEl.focus({ preventScroll: true }); } catch { /* noop */ }
  });
  frameEl.addEventListener('click', (e) => {
    if (closed || !canInteract()) return;
    if (e.target !== imgEl) return;
    const pt = viewportPoint(e);
    if (!pt) return;
    queueInput({ action: 'click', x: pt.x, y: pt.y });
  });
  frameEl.addEventListener('contextmenu', (e) => {
    if (e.target === imgEl || (e.target.closest && e.target.closest('#bw-capture'))) e.preventDefault();
  });
  imgEl.addEventListener('dragstart', (e) => e.preventDefault());
  frameEl.addEventListener('wheel', (e) => {
    if (closed || !canInteract() || e.target !== imgEl) return;
    e.preventDefault();
    const pt = viewportPoint(e);
    let dy = Number(e.deltaY) || 0;
    if (e.deltaMode === 1) dy *= 16;
    else if (e.deltaMode === 2) dy *= Math.max(1, frame ? frame.height : 900);
    pendingScroll.dy += dy;
    if (pt) { pendingScroll.x = pt.x; pendingScroll.y = pt.y; }
    if (!pendingScroll.timer) pendingScroll.timer = setTimeout(flushScroll, 55);
  }, { passive: false });
  frameEl.addEventListener('keydown', onFrameKeydown);
  frameEl.addEventListener('focus', syncCapture);
  frameEl.addEventListener('blur', syncCapture);
  releaseBtn.addEventListener('mousedown', (e) => { e.preventDefault(); try { frameEl.blur(); } catch { /* noop */ } });
  releaseBtn.addEventListener('click', (e) => { e.preventDefault(); try { frameEl.blur(); } catch { /* noop */ } });

  // ---- SSE + polling -------------------------------------------------------
  state.pageEventHandler = (ev) => {
    if (!ev || closed) return;
    if (ev.kind === 'testnet' || ev.kind === 'instance' || ev.kind === 'contract') testnetsSoon();
  };
  // Frame watchdog: 2 fps frames normally arrive every ~500 ms. If a live stream delivers no
  // frame for 8 s (running) or stays silent for 20 s before its first status, reconnect it.
  frameWatchdog = setInterval(() => {
    if (closed || document.hidden || !stream || streamConn !== 'live') return;
    if (streamSession !== currentSession) return;
    const now = Date.now();
    const stalled = streamState === 'running'
      ? (lastFrameAt ? now - lastFrameAt > 8000 : runningSince ? now - runningSince > 8000 : false)
      : ((streamState === 'idle' || streamState === 'starting') && streamOpenedAt > 0 && now - streamOpenedAt > 20000);
    if (stalled) reconnectStalledStream();
  }, 2000);
  onLeave(() => {
    closed = true;
    if (statusTimer) { clearInterval(statusTimer); statusTimer = null; }
    if (testnetsTimer) { clearInterval(testnetsTimer); testnetsTimer = null; }
    if (frameWatchdog) { clearInterval(frameWatchdog); frameWatchdog = null; }
    cancelPendingScroll();
    statusSoon.cancel();
    testnetsSoon.cancel();
    stopStream();
  });

  // ---- initial load --------------------------------------------------------
  await refreshStatus();
  if (!closed && isCurrent(token)) {
    await loadTestnets();
    if (closed || !isCurrent(token)) return;
    statusTimer = setInterval(() => { if (!closed && !document.hidden) refreshStatus(); }, 3000);
    testnetsTimer = setInterval(() => { if (!closed && !document.hidden) loadTestnets(); }, 8000);
  }
}


// ---------------------------------------------------------------------------
// 7. Boot
// ---------------------------------------------------------------------------

async function boot() {
  if (!location.hash || location.hash === '#') {
    try { history.replaceState(null, '', '#/'); } catch { /* noop */ }
  }
  syncThemeUi();
  bindChrome();
  updateSseUi();
  const route = parseRoute();
  state.route = route;
  updateChrome(route);
  connectSSE();
  refreshShell();
  await renderRoute();
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot, { once: true });
else boot();

})();
