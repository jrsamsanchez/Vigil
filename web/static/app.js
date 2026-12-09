// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Vigil's web interface: plain JavaScript, no framework and no build step.
// It uses Signalith's design system (assets/css/app.css) and its page
// patterns: sidebar, topbar with breadcrumb, page head, KPI tiles, pills and
// a toolbar above a card-wrapped table, and an inspector on the right.
//
// Every value that comes from the API is untrusted (banners, titles, host
// names, notes): the DOM is built with createElement and textContent only,
// never innerHTML, so nothing from a scanned host can run in this page.

'use strict';

// ---------------------------------------------------------------- helpers

/** h builds an element. props: class, text, vars (CSS custom properties), on<event>, DOM properties, attributes. */
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  if (props) {
    for (const [k, v] of Object.entries(props)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = String(v);
      else if (k === 'vars') for (const [n, x] of Object.entries(v)) el.style.setProperty(n, x);
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else if (k === 'value' || k === 'checked' || k === 'disabled' || k === 'selected' || k === 'required' || k === 'multiple') el[k] = v;
      else el.setAttribute(k, v === true ? '' : String(v));
    }
  }
  add(el, kids);
  return el;
}

function add(el, kids) {
  for (const k of kids) {
    if (k === undefined || k === null || k === false) continue;
    if (Array.isArray(k)) add(el, k);
    else if (k instanceof Node) el.appendChild(k);
    else el.appendChild(document.createTextNode(String(k)));
  }
}

const SVGNS = 'http://www.w3.org/2000/svg';

/** icon draws a symbol from the sprite in index.html. */
function icon(name, cls = 'icon') {
  const s = document.createElementNS(SVGNS, 'svg');
  s.setAttribute('class', cls);
  s.setAttribute('aria-hidden', 'true');
  const u = document.createElementNS(SVGNS, 'use');
  u.setAttribute('href', `#${name.startsWith('logo') ? name : `i-${name}`}`);
  s.appendChild(u);
  return s;
}

const $ = (sel, root = document) => root.querySelector(sel);

function isZeroTime(t) {
  return !t || t.startsWith('0001-01-01');
}

function fmtDate(t) {
  if (isZeroTime(t)) return '—';
  const d = new Date(t);
  if (Number.isNaN(d.getTime())) return String(t);
  return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

function fmtDay(t) {
  if (isZeroTime(t)) return '—';
  const d = new Date(t);
  if (Number.isNaN(d.getTime())) return String(t);
  return d.toLocaleDateString(undefined, { dateStyle: 'medium' });
}

function ago(t) {
  if (isZeroTime(t)) return '—';
  const s = (Date.now() - new Date(t).getTime()) / 1000;
  if (Number.isNaN(s)) return String(t);
  if (s < 0) return fmtDate(t);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  if (s < 86400 * 14) return `${Math.floor(s / 86400)}d ago`;
  return fmtDay(t);
}

/** timeEl shows a relative time with the exact time as a tooltip. */
function timeEl(t) {
  return h('time', { datetime: isZeroTime(t) ? null : t, title: fmtDate(t) }, ago(t));
}

function duration(from, to) {
  if (isZeroTime(from)) return '—';
  const end = isZeroTime(to) ? Date.now() : new Date(to).getTime();
  let s = Math.max(0, Math.round((end - new Date(from).getTime()) / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  s %= 60;
  if (m < 60) return `${m}m ${s}s`;
  return `${Math.floor(m / 60)}h ${m % 60}m`;
}

function pct(x) {
  const p = (Number(x) || 0) * 100;
  return `${p < 10 ? p.toFixed(1) : p.toFixed(0)}%`;
}

function plural(n, one, many) {
  return `${Number(n).toLocaleString()} ${n === 1 ? one : many}`;
}

function lines(text) {
  return text.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
}

function hostPort(f) {
  const host = f.host || f.ip || '?';
  return Number(f.port) === 0 ? host : `${host}:${f.port}`;
}

function cap(s) {
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : s;
}

const CVE_RE = /^CVE-\d{4}-\d{4,}$/;

function cveLink(cve) {
  if (!cve) return null;
  if (!CVE_RE.test(cve)) return h('span', { class: 'mono' }, cve);
  return h('a', { href: `https://nvd.nist.gov/vuln/detail/${cve}`, target: '_blank', rel: 'noopener noreferrer', class: 'mono' }, cve,
    ' ', icon('external-link', 'icon icon--xs'));
}

/** chip is Signalith's entity chip. */
function chip(kind, text) {
  return h('span', { class: 'chip', 'data-kind': kind || null }, h('span', null, text));
}

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

function sevBadge(sev) {
  const s = SEVERITIES.includes(sev) ? sev : 'info';
  return h('span', { class: 'sev', 'data-sev': s }, s === 'info' ? 'Info' : cap(s));
}

function riskBand(score) {
  if (score >= 70) return 'critical';
  if (score >= 40) return 'high';
  if (score >= 20) return 'medium';
  return 'low';
}

/** riskEl is the number with a small meter, as Signalith's Risk column. */
function riskEl(score) {
  const n = Math.round(Number(score) || 0);
  return h('span', { class: 'risk', title: `Risk ${n} of 100: severity, known exploitation and EPSS together` },
    h('b', null, String(n)),
    h('span', { class: 'meter' }, h('span', { 'data-band': riskBand(n), vars: { '--w': `${Math.min(100, Math.max(0, n))}%` } })));
}

const CONFIDENCE = {
  version: ['Version', 'The version the service reported is in the affected range.'],
  version_only: ['Version only', 'The reported version looks affected, but the banner names a distribution build that may carry a backported fix. Check the installed package before acting.'],
  package: ['Package', 'An installed package is older than the version its advisory fixed the issue in (found by signing in to the host).'],
  confirmed: ['Confirmed', 'A safe check observed the weakness directly.'],
};

function confidenceEl(c) {
  const [label, tip] = CONFIDENCE[c] || [c || '—', ''];
  return h('span', { class: tip ? 'has-tip' : null, title: tip || null }, label);
}

function exploitEl(f) {
  if (f.kev) {
    return h('span', { class: 'exploit', 'data-level': 'known', title: 'Listed in CISA Known Exploited Vulnerabilities: attackers use it now.' },
      f.known_ransomware ? 'Known · ransomware' : 'Known exploited');
  }
  if (Number(f.epss) >= 0.10) {
    return h('span', { class: 'exploit', 'data-level': 'likely', title: 'EPSS: estimated chance of exploitation in the next 30 days.' }, `Likely · ${pct(f.epss)}`);
  }
  if (Number(f.epss) > 0) {
    return h('span', { class: 'exploit', 'data-level': 'low', title: 'EPSS: estimated chance of exploitation in the next 30 days.' }, `EPSS ${pct(f.epss)}`);
  }
  return h('span', { class: 'subtle' }, '—');
}

// Finding states and scan states use Signalith's status glyphs.
const STATE_LABEL = { open: 'Open', fixed: 'Fixed', accepted: 'Risk accepted', false_positive: 'False positive' };
const STATE_GLYPH = { open: 'new', fixed: 'resolved', accepted: 'closed', false_positive: 'closed' };

function stateEl(s) {
  return h('span', { class: 'status', 'data-status': STATE_GLYPH[s] || 'pending' }, STATE_LABEL[s] || s);
}

const SCAN_LABEL = { queued: 'Queued', running: 'Running', stopping: 'Stopping', done: 'Done', failed: 'Failed', stopped: 'Stopped' };
const SCAN_GLYPH = { queued: 'pending', running: 'in_progress', stopping: 'in_progress', done: 'resolved', failed: 'failed', stopped: 'closed' };
const ACTIVE_SCAN = new Set(['queued', 'running', 'stopping']);

function scanStatusEl(s) {
  return h('span', { class: 'status', 'data-status': SCAN_GLYPH[s] || 'pending' }, SCAN_LABEL[s] || s);
}

function scanProgress(sc) {
  if (sc.status === 'queued') return h('span', { class: 'cell-note' }, 'Waiting to start');
  if (!ACTIVE_SCAN.has(sc.status)) return null;
  const all = Number(sc.probes_all) || 0;
  const done = Number(sc.probes_done) || 0;
  if (all <= 0) return h('span', { class: 'cell-note' }, 'Preparing…');
  const p = Math.floor((done / all) * 100);
  return h('div', { class: 'progress', role: 'progressbar', 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': String(p), 'aria-label': 'Scan progress' },
    h('div', { class: 'progress__bar' }, h('span', { vars: { '--w': `${p}%` } })),
    h('span', { class: 'progress__text' }, `${p}% · ${done.toLocaleString()} of ${all.toLocaleString()} connections`));
}

const TONES = { error: ['danger', 'circle-alert'], warn: ['warning', 'triangle-alert'], ok: ['success', 'circle-check'], info: ['info', 'info'] };

function alertEl(kind, ...kids) {
  const [tone, ic] = TONES[kind] || TONES.info;
  return h('div', { class: 'alert', 'data-tone': tone, role: kind === 'error' ? 'alert' : null }, icon(ic), h('div', null, ...kids));
}

/** emptyEl is Signalith's empty state: one icon, one sentence, one action. */
function emptyEl(ic, title, text, ...actions) {
  return h('div', { class: 'empty' },
    h('div', { class: 'empty__icon' }, icon(ic)),
    h('div', { class: 'empty__title' }, title),
    text ? h('p', { class: 'empty__text' }, text) : null,
    actions.length ? h('div', { class: 'empty__actions' }, actions) : null);
}

function uid(prefix) {
  return `${prefix}-${Math.random().toString(36).slice(2, 9)}`;
}

function field(labelText, input, hint) {
  const id = input.id || uid('f');
  input.id = id;
  let hintEl = null;
  if (hint) {
    hintEl = h('p', { class: 'hint', id: `${id}-hint` }, hint);
    input.setAttribute('aria-describedby', hintEl.id);
  }
  return h('div', { class: 'field' }, h('label', { class: 'label', for: id }, labelText), input, hintEl);
}

function checkField(input, labelText, hint) {
  const id = input.id || uid('c');
  input.id = id;
  let hintEl = null;
  if (hint) {
    hintEl = h('p', { class: 'hint', id: `${id}-hint` }, hint);
    input.setAttribute('aria-describedby', hintEl.id);
  }
  return h('div', { class: 'check-field' }, h('label', { class: 'check', for: id }, input, h('span', null, labelText)), hintEl);
}

const input = (props) => h('input', { class: 'input', ...props });
const textarea = (props, extra = '') => h('textarea', { class: `textarea ${extra}`.trim(), ...props });
const select = (props, ...opts) => h('select', { class: 'select select--block', ...props }, ...opts);
const btn = (kind, label, props = {}, ic = null) =>
  h(props.href ? 'a' : 'button', { type: props.href ? null : (props.type || 'button'), class: `btn btn--${kind}${props.sm ? ' btn--sm' : ''}`, ...props, sm: null }, ic ? icon(ic) : null, label);

function kvList(rows) {
  const dl = h('dl', { class: 'kv' });
  for (const r of rows) {
    if (!r) continue;
    const [k, v] = r;
    if (v === null || v === undefined || v === '') continue;
    add(dl, [h('dt', null, k), h('dd', null, v)]);
  }
  return dl;
}

/** card is Signalith's card: a head with title, subtitle and actions, then the body. */
function card({ title, sub, actions, flush, cls } = {}, ...body) {
  return h('section', { class: `card${cls ? ` ${cls}` : ''}` },
    title ? h('div', { class: 'card__head' },
      h('div', null, h('h2', { class: 'card__title' }, title), sub ? h('p', { class: 'card__sub' }, sub) : null),
      actions ? h('div', { class: 'card__actions' }, actions) : null) : null,
    flush ? body : h('div', { class: 'card__body' }, body));
}

function table(head, rows, cls = '') {
  return h('div', { class: 'table-wrap' }, h('table', { class: `table ${cls}`.trim() },
    h('thead', null, h('tr', null, head.map(([label, c, col]) => h('th', { scope: 'col', class: c || null, 'data-col': col || null }, label)))),
    h('tbody', null, rows)));
}

function kpi(ic, label, value, foot, tone) {
  return h('div', { class: 'card kpi', 'data-tone': value > 0 ? tone : null },
    h('div', { class: 'kpi__label' }, icon(ic), label),
    h('div', { class: 'kpi__value num' }, Number(value).toLocaleString()),
    h('div', { class: 'kpi__foot' }, foot));
}

// ---------------------------------------------------------------- API

class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
    this.handled = false;
  }
}

const MUST_CHANGE = 'choose your own password first';

async function api(method, path, body) {
  const opt = { method, credentials: 'same-origin', headers: { Accept: 'application/json' } };
  if (method !== 'GET') {
    opt.headers['X-Vigil'] = '1';
    opt.headers['Content-Type'] = 'application/json';
    if (body !== undefined) opt.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(path, opt);
  } catch {
    throw new ApiError(0, 'Vigil did not answer. Check that it is still running, then try again.');
  }
  let data = null;
  if ((res.headers.get('Content-Type') || '').includes('application/json')) {
    try { data = await res.json(); } catch { data = null; }
  }
  if (!res.ok) {
    const msg = (data && typeof data.error === 'string' && data.error) || `Request failed (${res.status} ${res.statusText}).`;
    const err = new ApiError(res.status, msg);
    if (res.status === 401 && path !== '/api/login' && path !== '/api/password' && path !== '/api/me') {
      err.handled = true;
      signedOut(msg);
    } else if (res.status === 403 && msg === MUST_CHANGE) {
      err.handled = true;
      session.mustChange = true;
      route();
    }
    throw err;
  }
  return data;
}

/** optional fetches a route that may not exist in this build. */
async function optional(path) {
  try {
    return { data: await api('GET', path) };
  } catch (e) {
    if (e.status === 404 || e.status === 405) return { missing: true };
    throw e;
  }
}

// ---------------------------------------------------------------- session, notices, routing

const session = { user: null, mustChange: false, known: false };

let notice = null; // { kind, text, keep }

function setNotice(kind, text, keep = true) {
  notice = { kind, text, keep };
  drawNotice();
}

function drawNotice() {
  const area = $('#notice');
  area.replaceChildren();
  if (!notice) return;
  const a = alertEl(notice.kind, h('p', null, notice.text));
  a.appendChild(h('button', { type: 'button', class: 'btn btn--ghost btn--icon btn--sm', 'aria-label': 'Dismiss', onclick: () => { notice = null; drawNotice(); } }, icon('x')));
  area.appendChild(a);
}

function signedOut(msg) {
  session.user = null;
  session.mustChange = false;
  session.known = true;
  authMessage = msg && msg !== 'sign in first' ? ['warn', msg] : null;
  route();
}

let authMessage = null; // shown above the sign-in form

let generation = 0;
let timers = [];

/** View guards async work so that a page left behind does not draw over the next one. */
function newView() {
  generation++;
  for (const t of timers) clearTimeout(t);
  timers = [];
  const mine = generation;
  return {
    alive: () => mine === generation,
    later(ms, fn) {
      const t = setTimeout(() => { if (mine === generation) fn(); }, ms);
      timers.push(t);
    },
  };
}

function parseHash() {
  const raw = location.hash.replace(/^#\/?/, '');
  const parts = raw.split('/');
  const page = parts.shift() || 'findings';
  let arg = parts.join('/');
  try { arg = decodeURIComponent(arg); } catch { arg = ''; }
  return { page, arg };
}

const PAGES = {
  findings: pageFindings,
  hosts: pageHosts,
  scans: pageScans,
  scope: pageScope,
  logins: pageLogins,
  scanners: pageScanners,
  status: pageStatus,
  password: (v, main) => pagePassword(v, main),
};

const TITLES = { findings: 'Findings', hosts: 'Hosts', scans: 'Scans', scope: 'Scope', scanners: 'Scanners', logins: 'Logins', status: 'Status', password: 'Change password' };
const GROUPS = { findings: 'Monitor', hosts: 'Monitor', scans: 'Scan', scope: 'Scan', scanners: 'Scan', logins: 'Scan', status: 'Vigil', password: 'Account' };

/** route draws the page the address names. soft keeps notices, for refreshes. */
async function route(soft = false) {
  const v = newView();
  const main = $('#page');
  if (!soft) {
    if (notice && !notice.keep) notice = null;
    if (notice) notice.keep = false;
    drawNotice();
  }

  if (!session.known) {
    try {
      const me = await api('GET', '/api/me');
      session.user = me.user;
      session.mustChange = !!me.must_change;
    } catch {
      session.user = null;
    }
    session.known = true;
    if (!v.alive()) return;
  }

  const app = $('#app');
  const auth = $('#auth');
  if (!session.user || session.mustChange) {
    app.hidden = true;
    auth.hidden = false;
    if (!session.user) {
      document.title = 'Sign in · Vigil';
      pageSignIn(v, auth);
    } else {
      document.title = 'Choose your password · Vigil';
      pageChoosePassword(v, auth);
    }
    return;
  }
  auth.hidden = true;
  auth.replaceChildren();
  app.hidden = false;
  closeOverlays();
  drawUser();
  const { page, arg } = parseHash();
  const fn = PAGES[page] || pageFindings;
  const name = PAGES[page] ? page : 'findings';
  for (const a of document.querySelectorAll('.nav__item')) {
    if (a.dataset.page === name) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
  $('#crumb-group').textContent = GROUPS[name];
  $('#crumb-page').textContent = TITLES[name];
  document.title = `${TITLES[name]} · Vigil`;
  if (!soft) refreshShell();
  try {
    await fn(v, main, arg);
  } catch (e) {
    if (!v.alive() || e.handled) return;
    main.replaceChildren(pageHead(TITLES[name]), alertEl('error', h('p', null, e.message)));
  }
}

/** show replaces the page's contents once its data is ready. */
function show(v, main, ...kids) {
  if (!v.alive()) return false;
  main.replaceChildren();
  add(main, kids);
  return true;
}

function pageHead(title, desc, ...actions) {
  return h('div', { class: 'page-head' },
    h('div', null, h('h2', { class: 'page-head__title' }, title), desc ? h('p', { class: 'page-head__desc' }, desc) : null),
    actions.filter(Boolean).length ? h('div', { class: 'page-head__actions' }, actions) : null);
}

// ---------------------------------------------------------------- shell: user menu, theme, nav counts, health

function drawUser() {
  const u = session.user || '';
  const letter = (u.match(/[A-Za-z0-9]/) || ['?'])[0].toUpperCase();
  for (const id of ['user-avatar', 'user-avatar-lg']) $(`#${id}`).textContent = letter;
  $('#user-name').textContent = u;
  $('#user-menu-name').textContent = u;
}

function closeOverlays() {
  $('#user-menu').open = false;
  setNav(false);
  document.getElementById('app').removeAttribute('data-inspect');
}

function setNav(open) {
  const app = $('#app');
  if (open) app.setAttribute('data-nav-open', '');
  else app.removeAttribute('data-nav-open');
  $('#nav-toggle').setAttribute('aria-expanded', open ? 'true' : 'false');
}

const THEME_KEY = 'vigil.theme';

function currentTheme() {
  const t = document.documentElement.dataset.theme;
  if (t === 'light' || t === 'dark') return t;
  return matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

function setTheme(t) {
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
  else delete document.documentElement.dataset.theme;
  try {
    if (t) localStorage.setItem(THEME_KEY, t);
    else localStorage.removeItem(THEME_KEY);
  } catch { /* storage may be blocked */ }
  drawThemeSeg();
}

function drawThemeSeg() {
  const saved = document.documentElement.dataset.theme || '';
  for (const b of document.querySelectorAll('[data-set-theme]')) b.setAttribute('aria-pressed', b.dataset.setTheme === saved ? 'true' : 'false');
}

let shellAt = 0;

/** refreshShell updates the nav counts and the sidebar's health card, at most every 15 s. */
async function refreshShell(force = false) {
  if (!force && Date.now() - shellAt < 15000) return;
  shellAt = Date.now();
  try {
    const [open, scans, vdb, fl] = await Promise.all([api('GET', '/api/findings?state=open'), api('GET', '/api/scans'), optional('/api/vulndb'), optional('/api/scanners')]);
    const scn = $('#scanner-count');
    const offline = fl.data ? (fl.data.scanners || []).filter((x) => x.state === 'offline').length : 0;
    scn.hidden = !offline;
    scn.textContent = offline ? `${offline} offline` : '';
    const list = open || [];
    const oc = $('#open-count');
    oc.hidden = !list.length;
    oc.textContent = list.length.toLocaleString();
    if (list.some((f) => f.severity === 'critical' || f.kev)) oc.setAttribute('data-critical', '');
    else oc.removeAttribute('data-critical');
    const running = (scans || []).filter((s) => ACTIVE_SCAN.has(s.status)).length;
    const sc = $('#scan-count');
    sc.hidden = !running;
    sc.textContent = running ? `${running} running` : '';
    drawHealth(vdb, running);
  } catch { /* the page shows its own errors */ }
}

function drawHealth(vdb, running) {
  const card = $('#health-card');
  const pulse = $('#health-pulse');
  const title = $('#health-title');
  const meta = $('#health-meta');
  card.hidden = false;
  if (running) {
    pulse.dataset.state = '';
    title.textContent = running === 1 ? 'Scanning' : `${running} scans running`;
    meta.textContent = 'Findings update when it finishes';
    return;
  }
  if (!vdb || vdb.missing) {
    pulse.dataset.state = 'idle';
    title.textContent = 'Ready';
    meta.textContent = 'Network scans only';
    return;
  }
  const list = vdb.data || [];
  const failed = list.filter((d) => d.error);
  const synced = list.filter((d) => !isZeroTime(d.synced));
  if (failed.length) {
    pulse.dataset.state = 'warn';
    title.textContent = 'Vulnerability data';
    meta.textContent = `${plural(failed.length, 'source', 'sources')} failed to update`;
  } else if (!synced.length) {
    pulse.dataset.state = 'idle';
    title.textContent = 'Vulnerability data';
    meta.textContent = 'Not downloaded yet';
  } else {
    const last = synced.map((d) => d.synced).sort().pop();
    pulse.dataset.state = '';
    title.textContent = 'Vulnerability data';
    meta.textContent = `Updated ${ago(last)}`;
  }
}

// ---------------------------------------------------------------- sign in and passwords

/** authShell is Signalith's sign-in layout: the hero on the left, the form on the right. */
function authShell(form) {
  const floor = h('div', { class: 'stage__floor' });
  // A floor of quiet bars with one lit: the finding among the noise.
  let seed = 7;
  for (let i = 0; i < 64; i++) {
    seed = (seed * 9301 + 49297) % 233280;
    const hgt = 18 + Math.round((seed / 233280) * 34) + (i > 26 && i < 38 ? 10 : 0);
    floor.appendChild(h('i', { class: i === 32 ? 'lit' : null, vars: { '--h': `${i === 32 ? 92 : hgt}%` } }));
  }
  const markSvg = document.createElementNS(SVGNS, 'svg');
  markSvg.setAttribute('viewBox', '0 0 32 32');
  const use = document.createElementNS(SVGNS, 'use');
  use.setAttribute('href', '#logo-mark');
  markSvg.appendChild(use);

  return h('main', { class: 'auth' },
    h('section', { class: 'auth__hero', 'aria-label': 'About Vigil' },
      h('div', { class: 'auth__top' }, h('span', { class: 'brand' }, icon('logo-mark', 'brand__mark'), h('span', { class: 'brand__name' }, 'Vigil'))),
      h('div', { class: 'stage', 'aria-hidden': 'true' },
        h('div', { class: 'stage__mark' }, markSvg),
        h('div', { class: 'stage__beam' }),
        floor,
        h('div', { class: 'stage__tether' }),
        h('div', { class: 'stage__card' },
          h('div', { class: 'row' }, h('span', { class: 'sev', 'data-sev': 'critical' }, 'Critical'), h('span', { class: 'exploit', 'data-level': 'known' }, 'Known exploited'), h('span', { class: 'spacer' }), h('span', null, 'just now')),
          h('b', null, 'Apache HTTP Server 2.4.49 path traversal'),
          h('div', { class: 'row' }, chip('host', 'web-01:443'), chip(null, 'CVE-2021-41773')))),
      h('div', { class: 'auth__copy' },
        h('h2', { class: 'auth__title' }, 'Know what to ', h('em', null, 'patch first'), h('br'), 'on every network you run.'),
        h('p', { class: 'auth__lede' }, 'Find open ports, the software behind them and its known vulnerabilities, ranked by what attackers use. Safe checks only, on your own servers.')),
      h('div', { class: 'auth__legal' }, h('span', null, 'Open source'), h('span', null, 'Apache-2.0'), h('span', null, 'Works with Signalith'))),
    h('section', { class: 'auth__panel' },
      h('div', { class: 'auth__panel-top' },
        h('span', { class: 'brand' }, icon('logo-mark', 'brand__mark'), h('span', { class: 'brand__name' }, 'Vigil')),
        themeToggle()),
      h('div', { class: 'auth__form-wrap' }, form),
      h('div', { class: 'auth__foot' }, h('span', null, 'Only scan networks you own or have permission to scan.'))));
}

function themeToggle() {
  return h('button', { class: 'btn btn--ghost btn--icon theme-toggle', type: 'button', 'data-theme-toggle': '', 'aria-label': 'Switch between light and dark theme', title: 'Switch theme' },
    icon('moon', 'icon when-light'), icon('sun', 'icon when-dark'));
}

function passwordInput(props) {
  const inp = h('input', { class: 'input input--lg', type: 'password', ...props });
  const reveal = h('button', { class: 'btn btn--ghost btn--icon btn--sm', type: 'button', 'aria-pressed': 'false', 'aria-label': 'Show password', title: 'Show password' }, icon('eye'));
  reveal.addEventListener('click', () => {
    const on = inp.type === 'password';
    inp.type = on ? 'text' : 'password';
    reveal.setAttribute('aria-pressed', on ? 'true' : 'false');
    reveal.replaceChildren(icon(on ? 'eye-off' : 'eye'));
    inp.focus();
  });
  return { inp, wrap: h('div', { class: 'input-wrap' }, icon('lock'), inp, h('div', { class: 'input-end' }, reveal)) };
}

function authField(labelText, inp, wrap, hint) {
  inp.id = inp.id || uid('a');
  return h('div', { class: 'field' }, h('label', { class: 'label', for: inp.id }, labelText), wrap,
    hint ? h('p', { class: 'hint' }, hint) : null);
}

function pageSignIn(v, root) {
  const user = h('input', { class: 'input input--lg', type: 'text', name: 'username', autocomplete: 'username', required: true, value: 'vigiladmin', spellcheck: 'false', autocapitalize: 'none' });
  const pass = passwordInput({ name: 'password', autocomplete: 'current-password', required: true });
  const err = h('div');
  if (authMessage) err.appendChild(alertEl(authMessage[0], h('b', null, authMessage[0] === 'ok' ? 'You’re signed out.' : 'Sign in again.'), h('p', null, authMessage[1])));
  const submit = h('button', { type: 'submit', class: 'btn btn--primary btn--block auth__submit' }, h('span', null, 'Sign in'), icon('arrow-right'));
  const form = h('form', { class: 'auth__form', novalidate: true },
    h('div', null, h('h1', null, 'Sign in'), h('p', { class: 'sub' }, 'Use your Vigil account.')),
    err,
    authField('Username', user, h('div', { class: 'input-wrap' }, icon('user'), user)),
    authField('Password', pass.inp, pass.wrap),
    submit,
    h('p', { class: 'auth__help' }, 'The first account is ', h('code', null, 'vigiladmin'), '. Its generated password is printed when Vigil first starts; run ',
      h('code', null, 'vigil initial-password'), ' on the server to see it again.'));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    err.replaceChildren();
    submit.disabled = true;
    try {
      const r = await api('POST', '/api/login', { User: user.value.trim(), Password: pass.inp.value });
      session.user = r.user;
      session.mustChange = !!r.must_change;
      authMessage = null;
      notice = null;
      route();
    } catch (e) {
      const locked = e.status === 429 || /locked|too many/i.test(e.message);
      err.replaceChildren(alertEl(locked ? 'warn' : 'error',
        h('b', null, locked ? 'Sign-in is paused.' : 'That username and password don’t match.'), h('p', null, e.message)));
      submit.disabled = false;
      pass.inp.select();
    }
  });
  if (!v.alive()) return;
  root.replaceChildren(authShell(form));
  (user.value ? pass.inp : user).focus();
}

function passwordForm(forced, onDone, onCancel) {
  const cur = passwordInput({ autocomplete: 'current-password', required: true });
  const nw = passwordInput({ autocomplete: 'new-password', required: true, minlength: '12' });
  const again = passwordInput({ autocomplete: 'new-password', required: true, minlength: '12' });
  const err = h('div');
  const submit = h('button', { type: 'submit', class: `btn btn--primary${forced ? ' btn--block auth__submit' : ''}` },
    h('span', null, forced ? 'Save and continue' : 'Change password'), forced ? icon('arrow-right') : null);
  const fieldFn = forced ? authField : (l, inp, wrap, hint) => authField(l, inp, wrap, hint);
  const form = h('form', { class: forced ? 'auth__form' : 'form-stack', novalidate: true },
    h('input', { type: 'text', name: 'username', autocomplete: 'username', value: session.user || 'vigiladmin', hidden: true, readonly: true, tabindex: '-1', 'aria-hidden': 'true' }),
    forced ? h('div', null, h('h1', null, 'Choose your password'),
      h('p', { class: 'sub' }, 'The generated password works only until you choose your own. Vigil can start scans on your networks, so pick a long password you use nowhere else.')) : null,
    err,
    fieldFn(forced ? 'Generated password' : 'Current password', cur.inp, cur.wrap),
    fieldFn('New password', nw.inp, nw.wrap, 'At least 12 characters. A few unrelated words make a strong password that is easy to type.'),
    fieldFn('New password again', again.inp, again.wrap),
    forced ? [submit, h('button', { type: 'button', class: 'link-btn auth__help', onclick: signOut }, 'Sign out')]
      : h('div', { class: 'form-actions' }, submit, btn('ghost', 'Cancel', { href: '#/findings' })));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    err.replaceChildren();
    if (nw.inp.value.length < 12) {
      err.replaceChildren(alertEl('error', h('p', null, 'The new password must have at least 12 characters.')));
      nw.inp.focus();
      return;
    }
    if (nw.inp.value !== again.inp.value) {
      err.replaceChildren(alertEl('error', h('p', null, 'The two new passwords are not the same.')));
      again.inp.focus();
      return;
    }
    submit.disabled = true;
    try {
      await api('POST', '/api/password', { Current: cur.inp.value, New: nw.inp.value });
      session.mustChange = false;
      onDone();
    } catch (e) {
      if (e.status === 401 && !forced) { signedOut(e.message); return; }
      err.replaceChildren(alertEl('error', h('p', null, e.message)));
      submit.disabled = false;
    }
  });
  return { form, focus: () => cur.inp.focus() };
}

function pageChoosePassword(v, root) {
  const { form, focus } = passwordForm(true, () => {
    setNotice('ok', 'Your password is set. Start by setting the scope: the networks you may scan.');
    location.hash = '#/findings';
    route();
  });
  if (!v.alive()) return;
  root.replaceChildren(authShell(form));
  focus();
}

function pagePassword(v, main) {
  const { form, focus } = passwordForm(false, () => {
    setNotice('ok', 'Your password is changed.');
    location.hash = '#/findings';
  });
  show(v, main, pageHead('Change password', 'Other sessions of this account stay signed in until they expire.'),
    h('div', { class: 'grid-2' }, card({ title: 'New password' }, form)));
  focus();
}

async function signOut() {
  try { await api('POST', '/api/logout', {}); } catch { /* signed out either way */ }
  session.user = null;
  session.mustChange = false;
  authMessage = ['ok', 'Sign in again to continue.'];
  notice = null;
  route();
}

// ---------------------------------------------------------------- Findings

const findingFilters = { state: 'open', sev: '', q: '' };

async function pageFindings(v, main, selectedID) {
  const [open, scopeRes, scans] = await Promise.all([
    api('GET', '/api/findings?state=open'),
    api('GET', '/api/scope'),
    api('GET', '/api/scans'),
  ]);
  let list = open || [];
  if (findingFilters.state !== 'open') list = (await api('GET', `/api/findings?state=${encodeURIComponent(findingFilters.state)}`)) || [];
  if (!v.alive()) return;

  let selected = selectedID ? list.find((f) => f.id === selectedID) : null;
  if (selectedID && !selected) {
    const all = (await api('GET', '/api/findings?state=all')) || [];
    selected = all.find((f) => f.id === selectedID) || null;
  }

  const openList = open || [];
  const kev = openList.filter((f) => f.kev).length;
  const likely = openList.filter((f) => !f.kev && Number(f.epss) >= 0.10).length;
  const crit = openList.filter((f) => f.severity === 'critical').length;
  const hosts = new Set(openList.map((f) => f.ip || f.host)).size;

  const running = (scans || []).filter((s) => ACTIVE_SCAN.has(s.status));
  const runningEl = running.length ? alertEl('info', h('p', null,
    `${plural(running.length, 'scan is', 'scans are')} running. Findings appear here when a scan finishes. `,
    h('a', { href: '#/scans' }, 'See progress'))) : null;

  const stateSel = h('select', { class: 'select', 'aria-label': 'State' },
    [['open', 'Open'], ['accepted', 'Risk accepted'], ['false_positive', 'False positive'], ['fixed', 'Fixed'], ['all', 'All states']]
      .map(([val, label]) => h('option', { value: val, selected: findingFilters.state === val }, label)));
  const search = h('input', { class: 'input', type: 'search', value: findingFilters.q, placeholder: 'Search host, CVE, software', autocomplete: 'off', 'aria-label': 'Search findings' });
  const count = h('span', { class: 'toolbar__count', 'aria-live': 'polite' });
  const pills = h('div', { class: 'pills', role: 'group', 'aria-label': 'Severity' });

  const tableBox = h('div', { class: 'card' });
  const inspector = h('aside', { class: 'card inspector', 'aria-label': 'Finding details', hidden: true });
  const split = h('div', { class: 'split' }, h('div', { class: 'queue' }, tableBox), inspector);
  let selectedId = selected ? selected.id : '';

  function drawPills() {
    const counts = {};
    for (const f of list) counts[f.severity] = (counts[f.severity] || 0) + 1;
    const all = h('button', { class: 'pill', type: 'button', 'aria-pressed': String(!findingFilters.sev) },
      icon('inbox'), findingFilters.state === 'open' ? 'All open' : 'All', h('span', { class: 'num' }, list.length.toLocaleString()));
    all.addEventListener('click', () => { findingFilters.sev = ''; drawPills(); drawTable(); });
    const items = [all];
    for (const s of SEVERITIES) {
      const n = counts[s] || 0;
      if (!n && findingFilters.sev !== s) continue;
      const b = h('button', { class: 'pill', type: 'button', 'aria-pressed': String(findingFilters.sev === s) }, sevBadge(s), h('span', { class: 'num' }, n.toLocaleString()));
      b.addEventListener('click', () => { findingFilters.sev = findingFilters.sev === s ? '' : s; drawPills(); drawTable(); });
      items.push(b);
    }
    pills.replaceChildren(...items);
  }

  function openDetail(f, focus) {
    selectedId = f ? f.id : '';
    const url = f ? `#/findings/${encodeURIComponent(f.id)}` : '#/findings';
    history.replaceState(null, '', url);
    for (const tr of tableBox.querySelectorAll('tbody tr')) tr.setAttribute('aria-selected', tr.dataset.id === selectedId ? 'true' : 'false');
    const app = $('#app');
    if (!f) {
      inspector.hidden = true;
      app.removeAttribute('data-inspect');
      return;
    }
    inspector.replaceChildren();
    add(inspector, findingDetail(f, () => openDetail(null), async (state, note) => {
      await api('POST', '/api/findings/state', { ID: f.id, State: state, Note: note });
      setNotice('ok', state === 'open' ? 'The finding is open again.' : `Marked as ${STATE_LABEL[state].toLowerCase()}.`, false);
      shellAt = 0;
      route(true);
    }));
    inspector.hidden = false;
    app.setAttribute('data-inspect', '');
    if (focus) $('.inspector__title', inspector).focus();
  }

  function drawTable() {
    const q = findingFilters.q.toLowerCase();
    const rows = list.filter((f) => (!findingFilters.sev || f.severity === findingFilters.sev) &&
      (!q || [f.host, f.ip, f.title, f.cve, f.product, f.id].some((x) => x && String(x).toLowerCase().includes(q))));
    count.textContent = plural(rows.length, 'finding', 'findings');
    if (!list.length) {
      tableBox.replaceChildren(findingsEmpty(scopeRes, scans || [], findingFilters.state));
      return;
    }
    if (!rows.length) {
      tableBox.replaceChildren(emptyEl('search', 'No findings match', 'Clear the search or choose another severity.',
        btn('secondary', 'Clear filters', { onclick: () => { findingFilters.sev = ''; findingFilters.q = ''; search.value = ''; drawPills(); drawTable(); } })));
      return;
    }
    const showState = findingFilters.state !== 'open';
    const body = rows.map((f) => {
      const tr = h('tr', { tabindex: '0', 'data-id': f.id, 'aria-selected': f.id === selectedId ? 'true' : 'false', class: 'is-clickable' },
        h('td', { 'data-col': 'risk' }, riskEl(f.risk_score)),
        h('td', { 'data-col': 'sev' }, sevBadge(f.severity)),
        h('td', { 'data-col': 'title' },
          h('div', { class: 'cell-title', title: f.title || '' }, f.title || '(no title)'),
          h('div', { class: 'cell-sub' }, chip('host', hostPort(f)), f.cve ? chip(null, f.cve) : null,
            f.product ? chip(null, [f.product, f.product_version].filter(Boolean).join(' ')) : null)),
        h('td', { 'data-col': 'exp' }, exploitEl(f)),
        h('td', { 'data-col': 'conf', class: 'muted' }, confidenceEl(f.confidence)),
        showState ? h('td', { 'data-col': 'state' }, stateEl(f.state)) : null,
        h('td', { 'data-col': 'age', class: 'age' }, timeEl(f.last_seen)));
      tr.addEventListener('click', (ev) => { if (!ev.target.closest('a')) openDetail(f, false); });
      tr.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); openDetail(f, true); }
      });
      return tr;
    });
    tableBox.replaceChildren(table([
      ['Risk', null, 'risk'], ['Severity', null, 'sev'], ['Finding', null, 'title'], ['Exploited', null, 'exp'],
      ['Confidence', null, 'conf'], showState ? ['State', null, 'state'] : null, ['Last seen', null, 'age']].filter(Boolean), body));
  }

  stateSel.addEventListener('change', () => { findingFilters.state = stateSel.value; route(true); });
  search.addEventListener('input', () => { findingFilters.q = search.value; drawTable(); });

  drawPills();
  drawTable();
  show(v, main,
    pageHead('Findings', 'Weaknesses Vigil found, riskiest first. Risk weighs severity, known exploitation (CISA KEV) and the chance of exploitation (EPSS).',
      btn('secondary', 'New scan', { href: '#/scans/new' }, 'plus')),
    h('div', { class: 'page-body' },
      runningEl,
      h('div', { class: 'kpis kpis--4' },
        kpi('shield-alert', 'Open findings', openList.length, `on ${plural(hosts, 'host', 'hosts')}`),
        kpi('triangle-alert', 'Known exploited', kev, 'in CISA KEV: patch these first', 'danger'),
        kpi('activity', 'Likely exploited', likely, 'EPSS 10% or more in 30 days', 'warning'),
        kpi('circle-alert', 'Critical', crit, 'CVSS 9.0 or higher', 'danger')),
      h('div', { class: 'fnd-top' }, pills,
        h('div', { class: 'toolbar', role: 'search' },
          h('div', { class: 'input-wrap' }, icon('search'), search), stateSel, count)),
      split));
  if (selected) openDetail(selected, false);
}

function findingsEmpty(scopeRes, scans, state = 'open') {
  const noScope = !scopeRes || !(scopeRes.networks || []).length;
  if (noScope) {
    return emptyEl('crosshair', 'Start by setting the scope',
      'Tell Vigil which networks it may scan. It refuses every target outside them.',
      btn('primary', 'Set the scope', { href: '#/scope' }));
  }
  if (!scans.length) {
    return emptyEl('radar', 'No scans yet',
      'Run a scan to find open ports, the software behind them and its known vulnerabilities.',
      btn('primary', 'New scan', { href: '#/scans/new' }, 'plus'));
  }
  if (state === 'open') {
    const last = scans.find((s) => s.status === 'done');
    return emptyEl('circle-check', 'No open findings',
      last ? `The last scan finished ${ago(last.finished)}. Scan again after changes, or scan more hosts.` : 'No scan has finished yet.',
      btn('secondary', 'New scan', { href: '#/scans/new' }, 'plus'));
  }
  return emptyEl('inbox', 'No findings in this state', 'Choose another state to see more.');
}

function findingDetail(f, onClose, onState) {
  const hostLabel = f.ip && f.host && f.ip !== f.host ? `${f.host} (${f.ip})` : (f.host || f.ip);
  const details = kvList([
    ['Risk', `${Math.round(Number(f.risk_score) || 0)} of 100`],
    ['Severity', f.cvss ? `CVSS ${Number(f.cvss).toFixed(1)}` : cap(f.severity)],
    ['Host', h('span', { class: 'mono' }, hostLabel)],
    ['Port', Number(f.port) === 0 ? 'Whole host' : String(f.port)],
    ['Software', [f.product, f.product_version].filter(Boolean).join(' ')],
    ['CVE', cveLink(f.cve)],
    ['Exploited', exploitEl(f)],
    f.kev ? ['CISA due date', f.kev_due || '—'] : null,
    Number(f.epss) > 0 ? ['EPSS', `${pct(f.epss)} chance in 30 days · above ${pct(f.epss_percentile)} of CVEs`] : null,
    ['Confidence', [confidenceEl(f.confidence), CONFIDENCE[f.confidence] ? h('span', { class: 'subtle' }, CONFIDENCE[f.confidence][1]) : null]],
    ['CPE', f.cpe ? h('span', { class: 'mono' }, f.cpe) : null],
    ['Found by', f.source],
    ['First seen', fmtDate(f.first_seen)],
    ['Last seen', fmtDate(f.last_seen)],
    !isZeroTime(f.fixed_at) ? ['Fixed', fmtDate(f.fixed_at)] : null,
    f.scan_id ? ['Scan', h('a', { href: `#/scans/${encodeURIComponent(f.scan_id)}` }, f.scan_id)] : null,
  ]);

  const note = textarea({ rows: '3', value: f.note || '', placeholder: 'Say why, for the next person' });
  const err = h('div');
  const buttons = [];
  const act = (state, label, kind) => {
    const b = btn(kind, label);
    b.addEventListener('click', async () => {
      err.replaceChildren();
      for (const x of buttons) x.disabled = true;
      try {
        await onState(state, note.value);
      } catch (e) {
        if (!e.handled) err.replaceChildren(alertEl('error', h('p', null, e.message)));
        for (const x of buttons) x.disabled = false;
      }
    });
    buttons.push(b);
    return b;
  };
  if (f.state === 'open') {
    act('accepted', 'Accept risk', 'primary');
    act('false_positive', 'False positive', 'secondary');
  } else {
    act('open', 'Reopen', 'primary');
  }

  const section = (title, ...kids) => h('div', { class: 'section' }, h('div', { class: 'section-title' }, title), ...kids);
  return [
    h('div', { class: 'inspector__bar' },
      h('span', { class: 'mono', title: f.id }, hostPort(f)), h('span', { class: 'spacer' }),
      h('button', { type: 'button', class: 'btn btn--ghost btn--icon btn--sm', onclick: onClose, 'aria-label': 'Close details', title: 'Close' }, icon('x'))),
    h('div', { class: 'inspector__head' },
      h('h2', { class: 'inspector__title', tabindex: '-1' }, f.title || '(no title)'),
      h('div', { class: 'inspector__meta' }, sevBadge(f.severity), stateEl(f.state),
        f.changed_by ? h('span', null, `by ${f.changed_by}`) : null,
        h('span', null, 'Last seen ', timeEl(f.last_seen)))),
    h('div', { class: 'inspector__body' },
      f.note && f.state !== 'open' ? h('div', { class: 'callout' }, icon('info'), h('p', null, f.note)) : null,
      f.remediation ? section('How to fix', h('p', null, f.remediation)) : null,
      f.evidence ? section('Evidence', h('pre', { class: 'code-block' }, f.evidence)) : null,
      section('Details', details),
      section('Decision',
        f.state === 'fixed' ? h('p', null, 'The last scan that looked for this no longer found it. Reopen it if it is still there.') : null,
        err,
        field('Note', note, f.state === 'open'
          ? 'Accepted and false-positive findings stay hidden from Open until you reopen them.'
          : 'Optional.'))),
    h('div', { class: 'inspector__foot' }, buttons),
  ];
}

// ---------------------------------------------------------------- Hosts

async function pageHosts(v, main) {
  const [hosts, open, scopeRes, scans] = await Promise.all([
    api('GET', '/api/hosts'), api('GET', '/api/findings?state=open'), api('GET', '/api/scope'), api('GET', '/api/scans')]);
  const list = (hosts || []).slice().sort((a, b) =>
    (b.kev - a.kev) || (b.max_risk - a.max_risk) || (b.open_findings - a.open_findings) || String(a.ip).localeCompare(String(b.ip), undefined, { numeric: true }));
  const byIP = new Map();
  for (const f of open || []) {
    if (!byIP.has(f.ip)) byIP.set(f.ip, []);
    byIP.get(f.ip).push(f);
  }
  const head = pageHead('Hosts', 'Every host a scan found open ports on, worst first: known exploited findings, then the highest risk.');
  if (!list.length) {
    return show(v, main, head, h('div', { class: 'card' }, findingsEmpty(scopeRes, scans || [])));
  }

  const rows = [];
  list.forEach((host, i) => {
    const services = (host.services || []).slice().sort((a, b) => a.port - b.port);
    const detailId = `host-${i}`;
    const named = host.host && host.host !== host.ip;
    const toggle = h('button', { type: 'button', class: 'expander', 'aria-expanded': 'false', 'aria-controls': detailId },
      icon('chevron-right'), h('span', null, named ? host.host : host.ip));
    const exp = h('tr', { class: 'expand-row', id: detailId, hidden: true },
      h('td', { colspan: '5' }, hostDetail(services, byIP.get(host.ip) || [])));
    toggle.addEventListener('click', () => {
      const isOpen = toggle.getAttribute('aria-expanded') === 'true';
      toggle.setAttribute('aria-expanded', isOpen ? 'false' : 'true');
      exp.hidden = isOpen;
    });
    rows.push(h('tr', null,
      h('td', null, toggle, named ? h('span', { class: 'cell-note mono' }, host.ip) : null, hostOSName(services) ? h('span', { class: 'cell-note' }, hostOSName(services)) : null),
      h('td', null, h('div', { class: 'cell-sub' }, services.slice(0, 8).map((s) => chip(null, String(s.port))), services.length > 8 ? chip(null, `+${services.length - 8}`) : null)),
      h('td', { class: 'num' }, host.open_findings),
      h('td', { class: 'num' }, host.kev ? h('span', { class: 'exploit', 'data-level': 'known' }, host.kev) : h('span', { class: 'subtle' }, '0')),
      h('td', { class: 'num' }, host.max_risk ? riskEl(host.max_risk) : h('span', { class: 'subtle' }, '—'))));
    rows.push(exp);
  });
  show(v, main, head,
    card({ title: plural(list.length, 'host', 'hosts'), sub: 'Open a host to see its services and open findings.', flush: true },
      table([['Host'], ['Open ports'], ['Open findings', 'num'], ['Known exploited', 'num'], ['Highest risk', 'num']], rows)));
}

function tlsEl(t) {
  if (!t) return h('span', { class: 'subtle' }, '—');
  const exp = isZeroTime(t.not_after) ? null : new Date(t.not_after);
  const days = exp ? Math.floor((exp.getTime() - Date.now()) / 86400000) : null;
  let expEl = null;
  if (exp) {
    const tone = days < 0 ? 'danger' : days < 30 ? 'warning' : null;
    expEl = h('span', { class: 'cell-note', 'data-tone': tone }, days < 0 ? `expired ${fmtDay(t.not_after)}` : `expires ${fmtDay(t.not_after)}`);
  }
  const old = t.version === 'TLS 1.0' || t.version === 'TLS 1.1' || /SSL/.test(t.version || '');
  return h('span', { title: [t.subject && `Subject: ${t.subject}`, t.issuer && `Issuer: ${t.issuer}`].filter(Boolean).join('\n') || null },
    h('span', { class: old ? 'badge badge--warning' : 'badge' }, t.version || 'TLS'), expEl);
}

function bannerEl(b) {
  if (!b) return h('span', { class: 'subtle' }, '—');
  return h('span', { class: 'cell-mono', title: b }, b.length > 80 ? `${b.slice(0, 80)}…` : b);
}

function softwareEl(s) {
  const sw = [s.product, s.version].filter(Boolean).join(' ');
  const parts = (s.components || []).map((c) => [c.product, c.version].filter(Boolean).join(' ')).filter(Boolean);
  const note = [s.distro, parts.length ? `with ${parts.join(', ')}` : ''].filter(Boolean).join(' · ');
  return sw ? h('span', null, sw, note ? h('span', { class: 'cell-note' }, note) : null) : h('span', { class: 'subtle' }, 'not identified');
}

// hostOSName is the most specific operating system a host's services named.
function hostOSName(services) {
  let best = '';
  for (const s of services) {
    if (s.os && (!best || (s.os.includes(' ') && !best.includes(' ')))) best = s.os;
  }
  return best;
}

function hostDetail(services, findings) {
  const section = (title, n, ...kids) => h('div', { class: 'section' }, h('div', { class: 'section-title' }, title, h('span', { class: 'count' }, n)), ...kids);
  return [
    section('Services', services.length, services.length ? h('div', { class: 'card' }, table([['Port'], ['Software'], ['TLS'], ['Banner']],
      services.map((s) => h('tr', null,
        h('td', { class: 'cell-mono nowrap' }, `${s.port}/${s.protocol || 'tcp'}`),
        h('td', null, softwareEl(s)),
        h('td', null, tlsEl(s.tls)),
        h('td', null, bannerEl(s.banner)))), 'table--compact table--nested'))
      : h('p', { class: 'muted' }, 'No open ports in the last scan of this host.')),
    section('Open findings', findings.length, findings.length ? h('div', { class: 'card' }, table([['Risk'], ['Severity'], ['Finding'], ['Exploited']],
      findings.map((f) => h('tr', null,
        h('td', null, riskEl(f.risk_score)),
        h('td', null, sevBadge(f.severity)),
        h('td', null, h('a', { href: `#/findings/${encodeURIComponent(f.id)}` }, f.title || '(no title)'), h('span', { class: 'cell-note mono' }, hostPort(f))),
        h('td', null, exploitEl(f)))), 'table--compact table--nested'))
      : h('p', { class: 'muted' }, 'None.')),
  ];
}

// ---------------------------------------------------------------- Scans

async function pageScans(v, main, arg) {
  if (arg && arg !== 'new') return pageScan(v, main, arg);
  const [scans, scopeRes, creds, fl] = await Promise.all([api('GET', '/api/scans'), api('GET', '/api/scope'), optional('/api/credentials'), optional('/api/scanners')]);
  const listBox = h('div');
  const noScope = !scopeRes || !(scopeRes.networks || []).length;
  const fleet = fl.data || null;
  const form = scanForm(scopeRes, creds, noScope, refresh, fleet);

  function drawList(items) {
    if (!items.length) {
      listBox.replaceChildren(emptyEl('radar', 'No scans yet', noScope ? 'Set the scope, then start your first scan with the form above.' : 'Start your first scan with the form above.'));
      return;
    }
    const rows = items.map((sc) => {
      const req = sc.request || {};
      const targets = (req.targets || []).join(', ');
      const msg = sc.error ? h('span', { class: 'cell-note', 'data-tone': sc.status === 'failed' ? 'danger' : 'warning' }, sc.error) : null;
      let stop = null;
      if (sc.status === 'queued' || sc.status === 'running') {
        stop = btn('ghost', 'Stop', { sm: true }, 'ban');
        stop.addEventListener('click', async () => {
          stop.disabled = true;
          try {
            await api('POST', `/api/scans/${encodeURIComponent(sc.id)}/stop`, {});
            refresh();
          } catch (e) {
            if (!e.handled) setNotice('error', e.message);
            stop.disabled = false;
          }
        });
      }
      return h('tr', null,
        h('td', { class: 'nowrap' }, h('a', { href: `#/scans/${encodeURIComponent(sc.id)}` }, fmtDate(sc.created)),
          h('span', { class: 'cell-note' }, req.network ? `${req.network} · ` : '', `by ${sc.by || '—'}`, workersNote(sc, fleet))),
        h('td', null, h('span', { class: 'cell-mono', title: targets }, targets.length > 60 ? `${targets.slice(0, 60)}…` : targets)),
        h('td', null, scanStatusEl(sc.status), scanProgress(sc), msg),
        h('td', { class: 'num' }, sc.hosts ?? 0),
        h('td', { class: 'num' }, sc.open_ports ?? 0),
        h('td', { class: 'num' }, sc.findings ?? 0),
        h('td', { class: 'num' }, sc.kev ? h('span', { class: 'exploit', 'data-level': 'known' }, sc.kev) : h('span', { class: 'subtle' }, '0')),
        h('td', { class: 'age' }, duration(sc.started, sc.finished)),
        h('td', { class: 'num' }, stop));
    });
    listBox.replaceChildren(table([['Started'], ['Targets'], ['Status'], ['Hosts', 'num'], ['Open ports', 'num'], ['Findings', 'num'],
      ['Known exploited', 'num'], ['Duration'], [h('span', { class: 'sr-only' }, 'Actions')]], rows));
  }

  let polling = false;
  async function refresh() {
    try {
      const items = (await api('GET', '/api/scans')) || [];
      if (!v.alive()) return;
      drawList(items);
      schedule(items);
      shellAt = 0;
      refreshShell();
    } catch (e) {
      if (!e.handled && v.alive()) setNotice('error', e.message, false);
    }
  }
  function schedule(items) {
    if (polling) return;
    if (items.some((s) => ACTIVE_SCAN.has(s.status))) {
      polling = true;
      v.later(2000, () => { polling = false; refresh(); });
    }
  }

  drawList(scans || []);
  show(v, main,
    pageHead('Scans', 'Each scan checks the targets against the scope, finds open ports, identifies the software and looks up its known vulnerabilities.'),
    h('div', { class: 'page-body' },
      form,
      card({ title: 'Scan history', sub: 'The newest first. Running scans update by themselves.', flush: true }, listBox)));
  schedule(scans || []);
  if (arg === 'new') {
    const t = $('#scan-targets');
    if (t) { t.scrollIntoView({ block: 'center' }); t.focus(); }
  }
}

/** scannerNames maps scanner IDs to names. */
function scannerNames(fleet) {
  const m = new Map();
  for (const x of (fleet && fleet.scanners) || []) m.set(x.id, x.name);
  return m;
}

function workerName(id, names) {
  if (!id || id === 'local') return 'this server';
  return names.get(id) || 'a removed scanner';
}

/** workersNote says who scans, when it is not this server alone. */
function workersNote(sc, fleet) {
  const parts = sc.parts || [];
  const ids = new Set();
  for (const p of parts) for (const w of (p.worker ? [p.worker] : p.workers || [])) ids.add(w);
  if (!ids.size || (ids.size === 1 && ids.has('local'))) return null;
  const names = scannerNames(fleet);
  const list = [...ids].map((w) => workerName(w, names));
  return ` · ${list.length > 2 ? `${list.length} scanners` : list.join(' and ')}`;
}

const SCANNER_STATE = { ready: ['Ready', 'resolved'], busy: ['Scanning', 'in_progress'], offline: ['Offline', 'failed'] };

function scannerStateEl(x) {
  const [label, glyph] = SCANNER_STATE[x.state] || [x.state, 'pending'];
  return h('span', { class: 'status', 'data-status': glyph }, label);
}

function scanForm(scopeRes, creds, noScope, onStarted, fleet) {
  const targets = textarea({ id: 'scan-targets', rows: '4', required: true, spellcheck: 'false', placeholder: '192.168.1.0/24\n10.0.0.5\nserver.example.com' }, 'textarea--mono');
  const portsSel = select(null,
    h('option', { value: 'top' }, 'Common ports (recommended)'),
    h('option', { value: 'custom' }, 'Choose ports'));
  const portsCustom = input({ type: 'text', placeholder: '22,80,443,8000-8100', spellcheck: 'false', autocomplete: 'off' });
  const portsCustomField = field('Ports to scan', portsCustom, 'Ports and ranges separated by commas.');
  portsCustomField.hidden = true;
  portsSel.addEventListener('change', () => {
    portsCustomField.hidden = portsSel.value !== 'custom';
    if (!portsCustomField.hidden) portsCustom.focus();
  });
  const skip = textarea({ rows: '2', spellcheck: 'false', placeholder: '192.168.1.1' }, 'textarea--mono');
  const gentle = h('input', { type: 'checkbox' });
  const passive = h('input', { type: 'checkbox' });
  const network = input({ type: 'text', placeholder: 'Office LAN', autocomplete: 'off' });

  // Who scans, once scanners have joined.
  let byField = null;
  let bySel = null;
  const scanners = (fleet && fleet.scanners) || [];
  if (scanners.length) {
    const label = (x) => `${x.name}${x.networks.length ? ` · ${x.networks.length === 1 ? x.networks[0] : plural(x.networks.length, 'network', 'networks')}` : ''}${x.state === 'offline' ? ' · offline' : ''}`;
    bySel = select(null,
      h('option', { value: '' }, 'Automatic (recommended)'),
      h('option', { value: 'local' }, 'This server'),
      scanners.map((x) => h('option', { value: x.id }, label(x))));
    byField = field('Scanned by', bySel, 'Automatic: addresses in a scanner’s networks are scanned by that scanner; the rest is shared by this server and the scanners without networks.');
  }

  // Saved logins, when this build has them.
  let credPart;
  const credBoxes = [];
  if (creds.missing) {
    credPart = h('div', { class: 'field' }, h('span', { class: 'label' }, 'Logins'),
      h('p', { class: 'hint' }, 'Credentialed scans are not available in this build.'));
  } else {
    const list = creds.data || [];
    credPart = h('fieldset', { class: 'field' },
      h('legend', { class: 'label' }, 'Sign in to hosts (optional)'),
      list.length ? h('div', { class: 'choice-list' }, list.map((c) => {
        const cb = h('input', { type: 'checkbox', value: c.id });
        credBoxes.push(cb);
        return checkField(cb, `${c.name} · ${c.kind === 'winrm' ? 'Windows' : 'SSH'} · ${c.username}`);
      })) : null,
      h('p', { class: 'hint' }, list.length
        ? 'Vigil signs in with these to read installed software and updates. Without one, it sees only what the network shows.'
        : ['No saved logins. ', h('a', { href: '#/logins' }, 'Add a login'), ' to also read installed software and updates.']));
  }

  const err = h('div');
  const submit = btn('primary', 'Start scan', { type: 'submit', disabled: noScope }, 'play');
  const form = h('form', { class: 'form-stack' },
    noScope ? alertEl('warn', h('p', null, 'Set the scope first: list the networks you are allowed to scan. ', h('a', { href: '#/scope' }, 'Go to Scope'))) : null,
    err,
    h('div', { class: 'grid-2' },
      h('div', { class: 'form-stack' },
        field('Targets', targets, 'One per line: addresses, ranges such as 192.168.1.0/24, or host names. Each must be inside the scope.'),
        field('Do not scan', skip, 'Optional. Addresses or ranges to leave out, such as fragile devices.'),
        field('Network name', network, 'Optional label shown with the results, such as the site or VLAN.'),
        byField),
      h('div', { class: 'form-stack' },
        field('Ports', portsSel, 'Common ports covers the services most often exposed.'),
        portsCustomField,
        checkField(gentle, 'Gentle', 'One connection at a time, at most 20 per second, for printers, cameras and industrial devices.'),
        checkField(passive, 'Passive', 'Only read what services announce. Skips the checks that send a request.'),
        credPart)),
    h('div', { class: 'form-actions' }, submit, h('span', { class: 'subtle' }, 'Only scan networks you own or have permission to scan.')));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    err.replaceChildren();
    const t = lines(targets.value);
    if (!t.length) {
      err.replaceChildren(alertEl('error', h('p', null, 'Enter at least one target.')));
      targets.focus();
      return;
    }
    let ports = 'top';
    if (portsSel.value === 'custom') {
      ports = portsCustom.value.replace(/\s+/g, '');
      if (!ports) {
        err.replaceChildren(alertEl('error', h('p', null, 'Enter the ports to scan, or choose Common ports.')));
        portsCustom.focus();
        return;
      }
    }
    const body = { targets: t, ports, skip: lines(skip.value), gentle: gentle.checked, passive: passive.checked, network: network.value.trim() };
    const chosen = credBoxes.filter((c) => c.checked).map((c) => c.value);
    if (chosen.length) body.credentials = chosen;
    if (bySel && bySel.value) body.scanner = bySel.value;
    submit.disabled = true;
    try {
      await api('POST', '/api/scans', body);
      setNotice('ok', `Scan started on ${plural(t.length, 'target', 'targets')}. Its progress shows below.`, false);
      targets.value = '';
      skip.value = '';
      onStarted();
    } catch (e) {
      if (!e.handled) err.replaceChildren(alertEl('error', h('p', null, e.message)));
    }
    submit.disabled = false;
  });
  return card({ title: 'New scan', sub: 'Safe checks only: Vigil never exploits, guesses passwords or changes anything.' }, form);
}

async function pageScan(v, main, id) {
  const [r, fl] = await Promise.all([api('GET', `/api/scans/${encodeURIComponent(id)}`), optional('/api/scanners')]);
  if (!v.alive()) return;
  const names = scannerNames(fl.data);
  const sc = r.scan || {};
  const res = r.result || null;
  const req = sc.request || {};
  const warnings = res && res.warnings && res.warnings.length ? res.warnings : (sc.error ? [sc.error] : []);
  let stop = null;
  if (sc.status === 'queued' || sc.status === 'running') {
    stop = btn('danger', 'Stop scan', {}, 'ban');
    stop.addEventListener('click', async () => {
      stop.disabled = true;
      try {
        await api('POST', `/api/scans/${encodeURIComponent(sc.id)}/stop`, {});
        route(true);
      } catch (e) {
        if (!e.handled) setNotice('error', e.message);
        stop.disabled = false;
      }
    });
  }
  $('#crumb-page').textContent = `Scan ${fmtDate(sc.created)}`;
  const yesNo = (b) => (b ? 'Yes' : 'No');
  const findings = (res && res.findings) || [];
  const services = (res && res.services) || [];
  show(v, main,
    pageHead(`Scan ${fmtDate(sc.created)}`, h('span', { class: 'mono' }, sc.id), btn('secondary', 'All scans', { href: '#/scans' }), stop),
    h('div', { class: 'page-body' },
      warnings.map((w) => alertEl(sc.status === 'failed' ? 'error' : 'warn', h('p', null, w))),
      h('div', { class: 'kpis kpis--4' },
        kpi('server', 'Hosts with open ports', sc.hosts ?? 0, `${plural(sc.open_ports ?? 0, 'open port', 'open ports')}`),
        kpi('shield-alert', 'Findings', sc.findings ?? 0, res && res.cve_checked ? 'every CVE lookup succeeded' : 'CVE lookups off or incomplete'),
        kpi('triangle-alert', 'Known exploited', sc.kev ?? 0, 'in CISA KEV', 'danger'),
        kpi('history', 'Duration', 0, duration(sc.started, sc.finished))),
      h('div', { class: 'grid-2' },
        card({ title: 'Summary' }, kvList([
          ['Status', [scanStatusEl(sc.status), scanProgress(sc)]],
          ['Started by', sc.by || '—'],
          ['Started', fmtDate(sc.started)],
          ['Finished', fmtDate(sc.finished)],
          ['Duration', duration(sc.started, sc.finished)],
          res ? ['CVE lookups', res.cve_checked ? 'All succeeded' : 'Off or incomplete: CVEs may be missing'] : null,
        ])),
        card({ title: 'Request' }, kvList([
          ['Targets', h('span', { class: 'mono' }, (req.targets || []).join(', ') || '—')],
          ['Ports', req.ports === 'top' || !req.ports ? 'Common ports' : h('span', { class: 'mono' }, req.ports)],
          ['Not scanned', h('span', { class: 'mono' }, (req.skip || []).join(', ') || '—')],
          ['Network name', req.network || '—'],
          ['Gentle', yesNo(req.gentle)],
          ['Passive', yesNo(req.passive)],
          ['Logins', (req.credentials || []).length ? req.credentials.join(', ') : 'None (network only)'],
          req.scanner ? ['Scanned by', workerName(req.scanner, names)] : null,
        ]))),
      partsCard(sc, names),
      res ? [
        card({ title: 'Findings', sub: plural(findings.length, 'finding', 'findings'), flush: true },
          findings.length ? table([['Risk'], ['Severity'], ['Finding'], ['Exploited'], ['Confidence']],
            findings.map((f) => h('tr', null,
              h('td', null, riskEl(f.risk_score)),
              h('td', null, sevBadge(f.severity)),
              h('td', null, h('a', { href: `#/findings/${encodeURIComponent(f.id)}` }, f.title || '(no title)'),
                h('div', { class: 'cell-sub' }, chip('host', hostPort(f)), f.cve ? chip(null, f.cve) : null)),
              h('td', null, exploitEl(f)),
              h('td', { class: 'muted' }, confidenceEl(f.confidence)))))
            : emptyEl('circle-check', 'Nothing to report', 'This scan found no weaknesses.')),
        card({ title: 'Services', sub: plural(services.length, 'open port', 'open ports'), flush: true },
          services.length ? servicesByHost(services)
            : emptyEl('server', 'No open ports found', 'Check the targets and ports, and that no firewall drops Vigil’s connections.')),
      ] : (sc.status === 'done' ? alertEl('info', h('p', null, 'The detailed result of this scan is no longer available.')) : null)));
  if (ACTIVE_SCAN.has(sc.status)) v.later(2000, () => route(true));
}

/** partsCard lists the parts of a scan that scanners shared. */
function partsCard(sc, names) {
  const parts = sc.parts || [];
  if (parts.length < 2 && !parts.some((p) => p.worker && p.worker !== 'local') && !parts.some((p) => (p.workers || []).some((w) => w !== 'local'))) return null;
  const rows = parts.map((p) => {
    const targets = (p.targets || []).join(', ');
    const who = p.worker ? workerName(p.worker, names)
      : `waiting for ${(p.workers || []).map((w) => workerName(w, names)).join(' or ')}`;
    return h('tr', null,
      h('td', { class: 'cell-mono' }, p.id),
      h('td', null, h('span', { class: 'cell-mono', title: targets }, targets.length > 60 ? `${targets.slice(0, 60)}…` : targets)),
      h('td', null, who, p.attempts > 1 ? h('span', { class: 'cell-note' }, `attempt ${p.attempts}`) : null),
      h('td', null, scanStatusEl(p.status), scanProgress(p), p.error ? h('span', { class: 'cell-note', 'data-tone': 'danger' }, p.error) : null),
      h('td', { class: 'age' }, duration(p.started, p.finished)));
  });
  return card({ title: 'Parts', sub: 'How the scan was shared out. A part waits for one of its scanners when they are busy or offline.', flush: true },
    table([['Part'], ['Targets'], ['Scanned by'], ['Status'], ['Duration']], rows));
}

function servicesByHost(services) {
  return table([['Host'], ['Port'], ['Software'], ['TLS'], ['Banner']],
    services.map((s) => h('tr', null,
      h('td', null, h('span', { class: 'cell-mono' }, s.host && s.host !== s.ip ? `${s.host} (${s.ip})` : s.ip || s.host)),
      h('td', { class: 'cell-mono nowrap' }, `${s.port}/${s.protocol || 'tcp'}`),
      h('td', null, softwareEl(s)),
      h('td', null, tlsEl(s.tls)),
      h('td', null, bannerEl(s.banner)))));
}

// ---------------------------------------------------------------- Scope

async function pageScope(v, main) {
  const sc = (await api('GET', '/api/scope')) || {};
  const networks = textarea({ spellcheck: 'false', value: (sc.networks || []).join('\n'), placeholder: '192.168.1.0/24\n10.0.0.5' }, 'textarea--tall');
  const domains = textarea({ spellcheck: 'false', value: (sc.domains || []).join('\n'), placeholder: 'example.com\n*.example.com' }, 'textarea--tall');
  const auth = h('input', { type: 'checkbox', required: true, id: 'scope-auth' });
  const err = h('div');
  const submit = btn('primary', 'Save scope', { type: 'submit' });
  const form = h('form', { class: 'form-stack' },
    err,
    h('div', { class: 'grid-2' },
      field('Networks', networks, 'Required. One per line: an address such as 10.0.0.5 or a range such as 192.168.1.0/24.'),
      field('Domains', domains, 'Optional. example.com allows only that name; *.example.com allows its subdomains. A host name is scanned only at addresses inside the networks, whatever DNS says.')),
    h('div', { class: 'consent' }, checkField(auth, 'I own these networks or have written permission to scan them',
      'Scanning networks without permission can be illegal and can disturb the systems on them.')),
    h('div', { class: 'form-actions' }, submit,
      h('span', { class: 'subtle' }, isZeroTime(sc.updated) ? 'Not set yet.' : ['Last changed by ', sc.updated_by || '—', ' ', timeEl(sc.updated), '.'])));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    err.replaceChildren();
    if (!auth.checked) {
      err.replaceChildren(alertEl('error', h('p', null, 'Confirm that you own these networks or have written permission to scan them.')));
      auth.focus();
      return;
    }
    submit.disabled = true;
    try {
      await api('PUT', '/api/scope', { networks: lines(networks.value), domains: lines(domains.value), authorized: true });
      setNotice('ok', 'The scope is saved. Scans may now reach these networks.');
      route();
    } catch (e) {
      if (!e.handled) err.replaceChildren(alertEl('error', h('p', null, e.message)));
      submit.disabled = false;
    }
  });
  show(v, main,
    pageHead('Scope', 'The networks Vigil may scan. It refuses any target outside them before it sends a single packet.'),
    card({ title: 'Allowed targets' }, form));
}

// ---------------------------------------------------------------- Logins

async function pageLogins(v, main) {
  const creds = await optional('/api/credentials');
  if (!v.alive()) return;
  const head = pageHead('Logins', 'Accounts Vigil signs in with to read installed software and updates. Secrets are encrypted and never shown again after you save them.');
  if (creds.missing) {
    return show(v, main, head, h('div', { class: 'card' }, emptyEl('key-round', 'Saved logins are not available in this build', 'Scans still find open ports, software and its known vulnerabilities from the network.')));
  }
  const list = creds.data || [];
  const formBox = h('div');

  const rows = list.map((c) => {
    const edit = btn('ghost', 'Edit', { sm: true });
    edit.addEventListener('click', () => { drawForm(c); });
    const del = btn('ghost', 'Delete', { sm: true });
    del.addEventListener('click', async () => {
      if (!window.confirm(`Delete the login "${c.name}"? Vigil forgets its secret.`)) return;
      del.disabled = true;
      try {
        await api('DELETE', `/api/credentials/${encodeURIComponent(c.id)}`);
        setNotice('ok', `Deleted "${c.name}".`);
        route();
      } catch (e) {
        if (!e.handled) setNotice('error', e.message);
        del.disabled = false;
      }
    });
    const secret = [c.has_key ? 'SSH key' : null, c.has_password ? 'password' : null].filter(Boolean).join(' + ') || 'none';
    return h('tr', null,
      h('td', null, h('div', { class: 'cell-title' }, c.name), h('span', { class: 'cell-note' }, c.kind === 'winrm' ? 'Windows (WinRM)' : 'SSH')),
      h('td', null, h('span', { class: 'cell-mono' }, c.username)),
      h('td', null, secret, c.kind === 'winrm' && c.insecure_skip_verify ? h('span', { class: 'cell-note', 'data-tone': 'warning' }, 'certificate not checked') : null),
      h('td', { class: 'num' }, c.port ? c.port : h('span', { class: 'subtle' }, c.kind === 'winrm' ? '5986' : '22')),
      h('td', null, c.in_use ? h('span', { class: 'badge badge--accent' }, 'In use') : h('span', { class: 'subtle' }, '—')),
      h('td', { class: 'num nowrap' }, edit, del));
  });

  function drawForm(c) {
    formBox.replaceChildren(credForm(c, () => drawForm(null)));
    if (c) { formBox.scrollIntoView({ block: 'start' }); $('input', formBox).focus(); }
  }
  drawForm(null);

  show(v, main, head,
    h('div', { class: 'grid-2' },
      h('div', { class: 'page-body' },
        card({ title: 'Saved logins', sub: plural(list.length, 'login', 'logins'), flush: true },
          list.length ? table([['Name'], ['User'], ['Secret'], ['Port', 'num'], ['Scans'], [h('span', { class: 'sr-only' }, 'Actions')]], rows)
            : emptyEl('key-round', 'No saved logins', 'Add one to let scans read installed software. Scans without a login still work.')),
        h('div', { class: 'callout' }, icon('info'), h('div', null,
          h('b', null, 'Before you add a login'),
          h('p', null, 'Use a dedicated account that can only read: Vigil runs read-only commands to list packages and updates, and changes nothing. For Linux and macOS prefer an SSH key, since a password is sent to every host the scan signs in to. Windows needs WinRM over HTTPS (port 5986).')))),
      formBox));
}

function credForm(c, onCancel) {
  const editing = !!c;
  const name = input({ type: 'text', required: true, value: c ? c.name : '', autocomplete: 'off' });
  const kind = select(null,
    h('option', { value: 'ssh', selected: !c || c.kind === 'ssh' }, 'SSH (Linux, macOS, Unix)'),
    h('option', { value: 'winrm', selected: !!c && c.kind === 'winrm' }, 'Windows (WinRM over HTTPS)'));
  const username = input({ type: 'text', required: true, value: c ? c.username : '', autocomplete: 'off', spellcheck: 'false' });
  const key = textarea({ rows: '5', spellcheck: 'false', autocomplete: 'off', placeholder: '-----BEGIN OPENSSH PRIVATE KEY-----' }, 'textarea--mono');
  const passphrase = input({ type: 'password', autocomplete: 'new-password' });
  const password = input({ type: 'password', autocomplete: 'new-password' });
  const port = input({ type: 'number', min: '1', max: '65535', value: c && c.port ? String(c.port) : '' });
  const insecure = h('input', { type: 'checkbox', checked: !!(c && c.insecure_skip_verify) });
  const ca = textarea({ rows: '4', spellcheck: 'false', placeholder: '-----BEGIN CERTIFICATE-----' }, 'textarea--mono');
  const keep = editing ? ' Leave empty to keep the saved one.' : '';

  const sshPart = h('div', { class: 'form-stack' },
    field('Private key', key, `Paste the whole key file.${keep}`),
    field('Key passphrase', passphrase, `Only if the key has one.${keep}`));
  const winPart = h('div', { class: 'form-stack' },
    field('CA certificate (PEM)', ca, `Optional: the certificate authority that signed the hosts' WinRM certificates.${keep}`),
    checkField(insecure, 'Do not check the WinRM certificate', 'Only for testing. Anyone on the network path could read the password.'));
  const portField = field('Port', port, ' ');
  const portHint = $('.hint', portField);
  const passField = field('Password', password, ' ');
  const passHint = $('.hint', passField);

  function sync() {
    const win = kind.value === 'winrm';
    sshPart.hidden = win;
    winPart.hidden = !win;
    port.placeholder = win ? '5986' : '22';
    portHint.textContent = win ? 'Leave empty for 5986, WinRM over HTTPS.' : 'Leave empty for 22.';
    passHint.textContent = (win ? (editing ? 'WinRM signs in with a password. ' : 'Required for WinRM. ') : 'Prefer a key. ') + 'A password is sent to every host scanned with this login.' + keep;
  }
  kind.addEventListener('change', sync);
  sync();

  const err = h('div');
  const submit = btn('primary', editing ? 'Save changes' : 'Add login', { type: 'submit' });
  const form = h('form', { class: 'form-stack' },
    err,
    field('Name', name, 'For you, such as "Linux servers read-only".'),
    h('div', { class: 'form-grid' }, field('Kind', kind), field('User name', username)),
    sshPart, passField, portField, winPart,
    h('div', { class: 'form-actions' }, submit, editing ? btn('ghost', 'Cancel', { onclick: onCancel }) : null));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    err.replaceChildren();
    if (!name.value.trim() || !username.value.trim()) {
      err.replaceChildren(alertEl('error', h('p', null, 'Enter a name and a user name.')));
      return;
    }
    const win = kind.value === 'winrm';
    const body = { name: name.value.trim(), kind: kind.value, username: username.value.trim() };
    if (editing) body.id = c.id;
    if (!win && key.value.trim()) body.private_key = key.value;
    if (!win && passphrase.value) body.passphrase = passphrase.value;
    if (password.value) body.password = password.value;
    if (port.value) {
      const p = Number(port.value);
      if (!Number.isInteger(p) || p < 1 || p > 65535) {
        err.replaceChildren(alertEl('error', h('p', null, 'The port must be a number from 1 to 65535.')));
        return;
      }
      body.port = p;
    }
    if (win) {
      body.insecure_skip_verify = insecure.checked;
      if (ca.value.trim()) body.ca_pem = ca.value;
    }
    submit.disabled = true;
    try {
      await api('POST', '/api/credentials', body);
      setNotice('ok', editing ? `Saved "${body.name}".` : `Added "${body.name}". Choose it under "Sign in to hosts" when you start a scan.`);
      route();
    } catch (e) {
      if (!e.handled) err.replaceChildren(alertEl('error', h('p', null, e.message)));
      submit.disabled = false;
    }
  });
  return card({ title: editing ? `Edit "${c.name}"` : 'Add a login' }, form);
}

// ---------------------------------------------------------------- Scanners

/** platformLabel names an operating system the way people do. */
function platformLabel(os, arch) {
  const name = { linux: 'Linux', windows: 'Windows', darwin: 'macOS' }[os] || os || '';
  return arch ? `${name} ${arch}` : name;
}

async function pageScanners(v, main) {
  const r = await optional('/api/scanners');
  if (!v.alive()) return;
  const head = pageHead('Scanners',
    'Vigil scans alone by default. Add scanners to scan networks behind firewalls from inside them, or to share large scans out over more computers.',
    r.missing ? null : btn('primary', 'Add a scanner', { onclick: () => addScannerDialog(r.data) }, 'plus'));
  if (r.missing) {
    return show(v, main, head, h('div', { class: 'card' }, emptyEl('network', 'Scanners are not available in this build', 'This server scans everything itself.')));
  }
  const d = r.data || {};
  const list = d.scanners || [];
  const settings = d.settings || {};
  const editBox = h('div');

  // This server's own part in scanning.
  const local = h('input', { type: 'checkbox', checked: !!settings.local_scans });
  local.addEventListener('change', async () => {
    local.disabled = true;
    try {
      await api('PUT', '/api/scanners/settings', { local_scans: local.checked });
      setNotice('ok', local.checked ? 'This server scans again.' : 'This server no longer scans: scanners do all the scanning.', false);
      route(true);
    } catch (e) {
      if (!e.handled) setNotice('error', e.message, false);
      local.checked = !local.checked;
      local.disabled = false;
    }
  });

  const rows = list.map((x) => {
    const edit = btn('ghost', 'Edit', { sm: true });
    edit.addEventListener('click', () => drawEdit(x));
    const del = btn('ghost', 'Remove', { sm: true });
    del.addEventListener('click', async () => {
      if (!window.confirm(`Remove the scanner "${x.name}"? Its key stops working at once, and parts it is scanning go to other scanners. To use that computer again, join it with a new line.`)) return;
      del.disabled = true;
      try {
        await api('DELETE', `/api/scanners/${encodeURIComponent(x.id)}`);
        setNotice('ok', `Removed "${x.name}". You can now uninstall Vigil from ${x.hostname || 'that computer'}.`);
        route();
      } catch (e) {
        if (!e.handled) setNotice('error', e.message);
        del.disabled = false;
      }
    });
    const nets = x.networks.length
      ? h('div', { class: 'net-list' }, x.networks.map((n) => h('span', { class: 'net' },
        h('span', { class: 'cell-mono' }, n),
        x.reach && x.reach[n] === 'routed'
          ? h('span', { class: 'cell-note', 'data-tone': 'warning', title: 'The scanner has no address on this network: its scans cross routers and firewalls, which decide what it sees.' }, 'through a router')
          : h('span', { class: 'cell-note' }, 'on its network'))))
      : h('span', { class: 'muted' }, 'Shares the scans of every other network');
    return h('tr', null,
      h('td', null, h('div', { class: 'cell-title' }, x.name),
        h('span', { class: 'cell-note' }, [x.hostname, platformLabel(x.os, x.arch), x.version ? `Vigil ${x.version}` : null].filter(Boolean).join(' · '))),
      h('td', null, scannerStateEl(x),
        h('span', { class: 'cell-note' }, x.state === 'offline'
          ? (isZeroTime(x.last_seen) ? 'never connected' : ['last seen ', timeEl(x.last_seen)])
          : `${x.running ? `${plural(x.running, 'part', 'parts')} running · ` : ''}${plural(x.slots || 1, 'part', 'parts')} at once`)),
      h('td', null, nets),
      h('td', { class: 'nowrap' }, x.from ? h('span', { class: 'cell-mono' }, x.from) : h('span', { class: 'subtle' }, '—')),
      h('td', { class: 'num nowrap' }, edit, del));
  });

  function drawEdit(x) {
    const name = input({ type: 'text', required: true, value: x.name, autocomplete: 'off' });
    const nets = textarea({ rows: '5', spellcheck: 'false', value: x.networks.join('\n'), placeholder: '10.20.0.0/16\n192.168.50.0/24' }, 'textarea--mono');
    const err = h('div');
    const save = btn('primary', 'Save', { type: 'submit' });
    const cancel = btn('ghost', 'Cancel', { onclick: () => editBox.replaceChildren() });
    const form = h('form', { class: 'form-stack' }, err,
      field('Name', name),
      field('Networks (its zone)', nets, 'Optional. One per line, inside the scope. Addresses in these networks are scanned only by this scanner (or another with the same network). Leave empty to share the scans of every network no scanner has.'),
      h('div', { class: 'form-actions' }, save, cancel));
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      err.replaceChildren();
      save.disabled = true;
      try {
        await api('PUT', `/api/scanners/${encodeURIComponent(x.id)}`, { name: name.value.trim(), networks: lines(nets.value) });
        setNotice('ok', `Saved "${name.value.trim()}".`);
        route();
      } catch (e) {
        if (!e.handled) err.replaceChildren(alertEl('error', h('p', null, e.message)));
        save.disabled = false;
      }
    });
    editBox.replaceChildren(card({ title: `Edit ${x.name}` }, form));
    editBox.scrollIntoView({ block: 'start' });
    name.focus();
  }

  const online = list.filter((x) => x.state !== 'offline').length;
  show(v, main, head,
    h('div', { class: 'page-body' },
      list.length ? h('div', { class: 'kpis kpis--4' },
        kpi('network', 'Scanners', list.length, `${online} online`),
        kpi('circle-alert', 'Offline', list.length - online, 'parts wait for them, or go to others', 'warning'),
        kpi('radar', 'Scanning now', list.filter((x) => x.state === 'busy').length, 'scanners with a part running'),
        kpi('crosshair', 'Zones', list.filter((x) => x.networks.length).length, 'scanners with their own networks')) : null,
      card({ title: 'Scanners', sub: list.length ? 'Scanners ask this server for work over HTTPS; nothing connects to them.' : null, flush: true },
        list.length ? table([['Scanner'], ['State'], ['Networks'], ['Connects from'], [h('span', { class: 'sr-only' }, 'Actions')]], rows)
          : emptyEl('network', 'No scanners yet', 'This server scans every network itself. Add a scanner inside a network zone this server can’t reach, or to share big scans.',
            btn('primary', 'Add a scanner', { onclick: () => addScannerDialog(d) }, 'plus'))),
      editBox,
      card({ title: 'This server' }, h('div', { class: 'form-stack' },
        checkField(local, 'This server scans too',
          'It takes its share of every network no scanner has in its zone. Turn it off to leave all scanning to scanners without networks, for example when this server sits outside the networks.'),
        h('p', { class: 'hint' }, 'Every scan’s results come back to this server, which matches them to vulnerabilities with its own database, so scanners need no internet access.')))));
  if (list.length) v.later(10000, () => route(true));
}

/** addScannerDialog makes the line that joins a new scanner, and follows it. */
function addScannerDialog(d) {
  const server = d.server || {};
  const settings = d.settings || {};
  const st = { platform: server.os === 'windows' ? 'windows' : 'linux', made: null, timer: 0 };
  const dlg = h('dialog', { class: 'modal modal--wide', 'aria-labelledby': 'as-title' });
  const body = h('div', { class: 'modal__body' });
  const close = () => { clearInterval(st.timer); dlg.close(); };
  dlg.addEventListener('close', () => { clearInterval(st.timer); dlg.remove(); if (st.made) route(true); });
  add(dlg, [
    h('div', { class: 'modal__head' },
      h('div', { style: null }, h('h2', { class: 'modal__title', id: 'as-title' }, 'Add a scanner'),
        h('p', { class: 'modal__desc' }, 'Run one line on the new computer. It installs Vigil as a service that asks this server for work.')),
      h('button', { type: 'button', class: 'btn btn--ghost btn--icon btn--sm', 'aria-label': 'Close', onclick: close }, icon('x'))),
    body,
    h('div', { class: 'modal__foot' }, btn('secondary', 'Close', { onclick: close }))]);

  const origin = location.origin;
  const url = input({ type: 'url', value: settings.server_url || (/^https:\/\/(localhost|127\.|\[::1\])/.test(origin) ? '' : origin),
    placeholder: 'https://vigil.example.com:8443', spellcheck: 'false', autocomplete: 'off' });

  function codeBlock(text) {
    const copyBtn = btn('ghost', 'Copy', { sm: true }, 'copy');
    copyBtn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(text);
        copyBtn.lastChild.textContent = 'Copied';
      } catch {
        copyBtn.lastChild.textContent = 'Select and copy it';
      }
      setTimeout(() => { copyBtn.lastChild.textContent = 'Copy'; }, 2000);
    });
    return h('div', { class: 'cmd' }, h('pre', { class: 'cmd__text' }, text), h('div', { class: 'cmd__bar' }, copyBtn));
  }

  function draw() {
    const kids = [];
    if (server.loopback) {
      kids.push(alertEl('warn', h('p', null, 'This server listens on this computer only, so no scanner can reach it. Restart it with ',
        h('code', null, '--listen :8443'), ' (or VIGIL_LISTEN), and let the scanners reach that port through your firewalls.')));
    }
    const seg = h('div', { class: 'seg', role: 'radiogroup', 'aria-label': 'The new computer runs' },
      [['linux', 'Linux'], ['windows', 'Windows']].map(([id, label]) => {
        const b = h('button', { type: 'button', role: 'radio', 'aria-checked': String(st.platform === id) }, label);
        b.addEventListener('click', () => { st.platform = id; draw(); });
        return b;
      }));
    kids.push(h('div', { class: 'grid-2' },
      field('Address scanners reach this server at', url, 'As the new computer sees it: a name or address on your network, and the port.'),
      h('div', { class: 'field' }, h('span', { class: 'label' }, 'The new computer runs'), seg,
        h('p', { class: 'hint' }, st.platform === 'linux' ? 'With systemd: Debian, Ubuntu, RHEL, Rocky, Alma, Fedora, SUSE.' : 'Windows Server 2019 or later, or Windows 10 or 11.'))));
    if (!st.made) {
      const err = h('div');
      const make = btn('primary', 'Make the line', {}, 'key-round');
      make.addEventListener('click', async () => {
        err.replaceChildren();
        make.disabled = true;
        try {
          st.made = await api('POST', '/api/scanners/tokens', { server_url: url.value.trim() });
          st.timer = setInterval(watch, 2000);
          draw();
        } catch (e) {
          if (!e.handled) err.replaceChildren(alertEl('error', h('p', null, e.message)));
          make.disabled = false;
        }
      });
      kids.push(err, h('div', { class: 'form-actions' }, make, h('span', { class: 'subtle' }, 'The line holds a token that works once, for 60 minutes.')));
    } else {
      const ln = st.made.lines || {};
      const needs = st.platform === 'linux' ? ln.linux_needs_program : ln.windows_needs_program;
      kids.push(h('p', null, st.platform === 'windows' ? 'In PowerShell opened with Run as administrator on the new computer:' : 'In a terminal on the new computer (it asks for your sudo password):'));
      if (needs) {
        kids.push(alertEl('warn', h('p', null, `This server runs ${platformLabel(server.os, server.arch)}, so it can’t hand out the ${st.platform === 'windows' ? 'Windows' : 'Linux'} program: put vigil${st.platform === 'windows' ? '.exe' : ''} of the same version (${server.version || 'this version'}) on the new computer first, and run the line in its folder.`)));
      }
      kids.push(codeBlock(st.platform === 'windows' ? ln.windows : ln.linux));
      kids.push(h('p', { class: 'hint' }, needs ? 'It joins this server and installs the scanner as a service that starts with the computer.'
        : 'It downloads Vigil from this server, checks the download is the program this server runs, joins, and installs the scanner as a service that starts with the computer.',
      ` Works once, until ${fmtDate(st.made.expires)}. Anyone with it can add a scanner, so don’t share it.`));
      kids.push(h('details', { class: 'disclosure' }, h('summary', null, 'Another system, or no service'),
        h('div', { class: 'disclosure__body' }, h('p', { class: 'hint' }, 'With the vigil program on the computer, join it and run the scanner yourself (any system Vigil builds for):'),
          codeBlock(ln.manual))));
      kids.push(st.used ? (st.used.state === 'offline'
        ? alertEl('warn', h('p', null, h('b', null, `${st.used.name} joined`), ' but has not asked for work yet. Check that its service is running.'))
        : alertEl('ok', h('p', null, h('b', null, `${st.used.name} joined and is ready. `), 'It already takes its share of scans. To make it scan a network zone only, ',
          h('a', { href: '#/scanners', onclick: close }, 'edit it'), ' and list its networks.')))
        : h('div', { class: 'live' }, h('span', { class: 'pulse', 'aria-hidden': 'true' }), h('span', null, 'Waiting for the new scanner to use the line… This updates by itself.')));
    }
    body.replaceChildren(...kids);
  }

  async function watch() {
    try {
      const r = await api('GET', '/api/scanners');
      const tok = (r.tokens || []).find((t) => t.id === st.made.id);
      if (tok && tok.used_by) {
        const x = (r.scanners || []).find((s) => s.id === tok.used_by);
        if (x) {
          st.used = x;
          if (x.state !== 'offline') clearInterval(st.timer);
          draw();
        }
      }
    } catch { /* keep waiting */ }
  }

  draw();
  document.body.appendChild(dlg);
  dlg.showModal();
  url.focus();
}

// ---------------------------------------------------------------- Status

const STATUS_KEYS = {
  version: ['Version', (x) => String(x)],
  scanners: ['Scanners', (x) => (x ? [String(x), ' joined. ', h('a', { href: '#/scanners' }, 'See scanners')] : ['None: this server scans alone. ', h('a', { href: '#/scanners' }, 'Add a scanner')])],
  scanners_online: ['Scanners online', (x) => String(x)],
  this_server_scans: ['This server scans', (x) => (x ? 'Yes' : 'No: scanners do all the scanning')],
  data_folder: ['Data folder', (x) => h('span', { class: 'mono' }, String(x))],
  cve_lookups: ['CVE lookups', (x) => (x ? 'On: versions are matched to CVEs in the National Vulnerability Database'
    : 'Off: scans list ports and software without CVEs. Start Vigil without --no-cve to turn them on.')],
  nvd_api_key: ['NVD API key', (x) => (x ? 'Set'
    : ['Not set. Lookups are slower without one: ', h('a', { href: 'https://nvd.nist.gov/developers/request-an-api-key', target: '_blank', rel: 'noopener noreferrer' }, 'request a free key'), ' and set VIGIL_NVD_API_KEY.'])],
};

function genericValue(x) {
  if (x === null || x === undefined) return '—';
  if (typeof x === 'boolean') return x ? 'Yes' : 'No';
  if (typeof x === 'string' || typeof x === 'number') return String(x);
  return h('pre', { class: 'code-block' }, JSON.stringify(x, null, 2));
}

function labelFor(k) {
  return cap(String(k).replace(/_/g, ' '));
}

async function pageStatus(v, main) {
  const [st, vdb] = await Promise.all([api('GET', '/api/status'), optional('/api/vulndb')]);
  if (!v.alive()) return;
  const rows = [];
  for (const k of Object.keys(STATUS_KEYS)) {
    if (k in (st || {})) rows.push([STATUS_KEYS[k][0], STATUS_KEYS[k][1](st[k])]);
  }
  for (const [k, val] of Object.entries(st || {})) {
    if (!(k in STATUS_KEYS)) rows.push([labelFor(k), genericValue(val)]);
  }
  if (st && st.version) $('#user-menu-version').textContent = String(st.version);

  const dsBox = h('div');
  const sync = btn('secondary', 'Update now', { sm: true }, 'refresh-cw');
  sync.addEventListener('click', async () => {
    sync.disabled = true;
    try {
      await api('POST', '/api/vulndb/sync', {});
      setNotice('ok', 'Updating the data sources. This can take several minutes; this page refreshes by itself.', false);
      pollSources(60);
    } catch (e) {
      if (!e.handled) setNotice('error', e.message, false);
      sync.disabled = false;
    }
  });
  function drawSources(data) {
    if (data.missing) {
      sync.hidden = true;
      dsBox.replaceChildren(emptyEl('globe', 'Not available in this build', 'Local vulnerability databases are not part of this build.'));
      return;
    }
    const list = data.data || [];
    drawHealth(data, 0);
    dsBox.replaceChildren(list.length ? table([['Source'], ['Records', 'num'], ['Updated'], ['Problem'], ['Stored in']],
      list.map((d) => h('tr', null,
        h('td', null, h('span', { class: 'cell-title' }, d.name)),
        h('td', { class: 'num' }, Number(d.records || 0).toLocaleString()),
        h('td', { class: 'age' }, isZeroTime(d.synced) ? h('span', { class: 'subtle' }, 'never') : timeEl(d.synced)),
        h('td', null, d.error ? h('span', { class: 'cell-note', 'data-tone': 'danger' }, d.error)
          : isZeroTime(d.synced) ? h('span', { class: 'status', 'data-status': 'pending' }, 'Not downloaded') : h('span', { class: 'status', 'data-status': 'resolved' }, 'OK')),
        h('td', null, h('span', { class: 'cell-mono' }, d.location || '—')))))
      : emptyEl('cloud-download', 'No data sources yet', 'Update them to download vendor advisories for credentialed scans.'));
  }
  function pollSources(n) {
    if (n <= 0) return;
    v.later(3000, async () => {
      try { drawSources(await optional('/api/vulndb')); } catch { /* keep the last table */ }
      pollSources(n - 1);
    });
  }
  drawSources(vdb);

  show(v, main,
    pageHead('Status', 'How this Vigil is set up and where its vulnerability data comes from.'),
    h('div', { class: 'page-body' },
      h('div', { class: 'grid-2' },
        card({ title: 'This server' }, kvList(rows)),
        card({ title: 'How scanning works', sub: 'Vigil never exploits a weakness, never guesses passwords and never changes anything on the hosts it scans.' },
          h('ol', { class: 'steps' },
            h('li', null, h('b', null, 'Scope check. '), 'Every target is compared with the Scope page first. Anything outside it is refused before a single packet is sent, and ranges are capped so a typo cannot scan a whole /8.'),
            h('li', null, h('b', null, 'Open ports. '), 'Ordinary TCP connections to each port, with no special privileges, at most 500 new connections a second (Gentle: 20, one at a time).'),
            h('li', null, h('b', null, 'Identification. '), 'What each service announces (its banner, and its certificate over TLS) is matched against built-in fingerprints to name the product and version.'),
            h('li', null, h('b', null, 'Safe checks. '), 'Telnet, FTP without TLS, old TLS versions, expired certificates and an exposed Docker API. Two checks send one harmless request (Redis without a password, HTTP TRACE); Passive scans skip them.'),
            h('li', null, h('b', null, 'Known vulnerabilities. '), 'The product and version are matched against the National Vulnerability Database. A distribution build that may carry a backported fix is marked "Version only".'),
            h('li', null, h('b', null, 'Signing in (optional). '), 'With a saved login, Vigil runs read-only commands over SSH or WinRM to list installed packages and updates, and compares them with the vendors’ advisories.'),
            h('li', null, h('b', null, 'Ranking. '), 'CISA’s Known Exploited Vulnerabilities and FIRST’s EPSS turn each finding into a risk score from 0 to 100.'),
            h('li', null, h('b', null, 'Tracking. '), 'A finding is marked fixed only when a later scan looked for it again in the same way and did not find it.')))),
      card({ title: 'Vulnerability data', sub: 'Downloaded to this server, so scans need no outside lookups. Only product names are ever sent to the NVD.', actions: sync, flush: true }, dsBox)));
}

// ---------------------------------------------------------------- start

document.addEventListener('click', (ev) => {
  const t = ev.target.closest('[data-theme-toggle]');
  if (t) { setTheme(currentTheme() === 'dark' ? 'light' : 'dark'); return; }
  const s = ev.target.closest('[data-set-theme]');
  if (s) { setTheme(s.dataset.setTheme); return; }
  const menu = $('#user-menu');
  if (menu.open && !ev.target.closest('#user-menu')) menu.open = false;
  if (ev.target.closest('#user-menu .menu__item')) menu.open = false;
  if (ev.target.closest('[data-nav-close]') || ev.target.id === 'scrim') {
    setNav(false);
    const app = $('#app');
    if (app.hasAttribute('data-inspect')) {
      app.removeAttribute('data-inspect');
      const insp = $('.inspector');
      if (insp) insp.hidden = true;
      history.replaceState(null, '', '#/findings');
    }
  }
  if (ev.target.closest('.sidebar .nav__item')) setNav(false);
});
document.addEventListener('keydown', (ev) => {
  if (ev.key !== 'Escape') return;
  const menu = $('#user-menu');
  if (menu.open) { menu.open = false; $('summary', menu).focus(); return; }
  if ($('#app').hasAttribute('data-nav-open')) setNav(false);
});
$('#nav-toggle').addEventListener('click', () => setNav(!$('#app').hasAttribute('data-nav-open')));
$('#sign-out').addEventListener('click', signOut);
drawThemeSeg();
window.addEventListener('hashchange', () => route());
route();
