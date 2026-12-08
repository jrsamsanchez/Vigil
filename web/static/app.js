// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Vigil's web interface: plain JavaScript, no framework and no build step.
//
// Every value that comes from the API is untrusted (banners, titles, host
// names, notes): the DOM is built with createElement and textContent only,
// never innerHTML, so nothing from a scanned host can run in this page.

'use strict';

// ---------------------------------------------------------------- helpers

/** h builds an element. props: class, text, on<event>, DOM properties, attributes. */
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  if (props) {
    for (const [k, v] of Object.entries(props)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = String(v);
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
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  if (s < 86400 * 14) return `${Math.floor(s / 86400)} days ago`;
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
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  s %= 60;
  if (m < 60) return `${m} min ${s} s`;
  return `${Math.floor(m / 60)} h ${m % 60} min`;
}

function pct(x) {
  const p = (Number(x) || 0) * 100;
  return `${p < 10 ? p.toFixed(1) : p.toFixed(0)}%`;
}

function plural(n, one, many) {
  return `${n} ${n === 1 ? one : many}`;
}

function lines(text) {
  return text.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
}

function hostPort(f) {
  const host = f.host || f.ip || '?';
  return Number(f.port) === 0 ? `${host} (host)` : `${host}:${f.port}`;
}

const CVE_RE = /^CVE-\d{4}-\d{4,}$/;

function cveLink(cve) {
  if (!cve) return null;
  if (!CVE_RE.test(cve)) return h('span', { class: 'mono' }, cve);
  return h('a', { href: `https://nvd.nist.gov/vuln/detail/${cve}`, target: '_blank', rel: 'noopener noreferrer', class: 'mono' }, cve);
}

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

function sevBadge(sev) {
  const s = SEVERITIES.includes(sev) ? sev : 'info';
  return h('span', { class: `badge sev sev-${s}` }, s);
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
    return h('span', { class: 'exploit-known', title: 'Listed in CISA Known Exploited Vulnerabilities: attackers use it now.' },
      f.known_ransomware ? 'Known · ransomware' : 'Known');
  }
  if (Number(f.epss) >= 0.10) {
    return h('span', { class: 'exploit-likely', title: 'EPSS: estimated chance of exploitation in the next 30 days.' }, `Likely · EPSS ${pct(f.epss)}`);
  }
  if (Number(f.epss) > 0) {
    return h('span', { class: 'muted', title: 'EPSS: estimated chance of exploitation in the next 30 days.' }, `EPSS ${pct(f.epss)}`);
  }
  return h('span', { class: 'muted' }, '—');
}

const STATE_LABEL = { open: 'Open', fixed: 'Fixed', accepted: 'Risk accepted', false_positive: 'False positive' };

function stateEl(s) {
  return h('span', { class: `st st-${/^[a-z_]+$/.test(s) ? s : 'other'}` }, STATE_LABEL[s] || s);
}

const SCAN_LABEL = { queued: 'Queued', running: 'Running', stopping: 'Stopping', done: 'Done', failed: 'Failed', stopped: 'Stopped' };
const ACTIVE_SCAN = new Set(['queued', 'running', 'stopping']);

function scanStatusEl(s) {
  return h('span', { class: `st st-${/^[a-z_]+$/.test(s) ? s : 'other'}` }, SCAN_LABEL[s] || s);
}

function scanProgress(sc) {
  if (sc.status === 'queued') return h('div', { class: 'small muted' }, 'Waiting to start');
  if (!ACTIVE_SCAN.has(sc.status)) return null;
  const all = Number(sc.probes_all) || 0;
  const done = Number(sc.probes_done) || 0;
  if (all <= 0) return h('div', { class: 'small muted' }, 'Preparing…');
  const label = `${Math.floor((done / all) * 100)}%`;
  return h('div', { class: 'progress' },
    h('progress', { max: String(all), value: String(done), 'aria-label': `Scan progress ${label}` }),
    h('span', { class: 'small' }, `${label} · ${done.toLocaleString()} of ${all.toLocaleString()} connections`));
}

function alertEl(kind, ...kids) {
  return h('div', { class: `alert alert-${kind}`, role: kind === 'error' ? 'alert' : null }, ...kids);
}

function emptyEl(title, ...kids) {
  return h('div', { class: 'empty' }, h('strong', null, title), ...kids);
}

function field(labelText, input, hint) {
  const id = input.id || `f-${Math.random().toString(36).slice(2, 9)}`;
  input.id = id;
  let hintEl = null;
  if (hint) {
    hintEl = h('p', { class: 'hint', id: `${id}-hint` }, hint);
    input.setAttribute('aria-describedby', hintEl.id);
  }
  return h('div', { class: 'field' }, h('label', { for: id }, labelText), input, hintEl);
}

function checkField(input, labelText, hint) {
  const id = input.id || `c-${Math.random().toString(36).slice(2, 9)}`;
  input.id = id;
  let hintEl = null;
  if (hint) {
    hintEl = h('p', { class: 'hint', id: `${id}-hint` }, hint);
    input.setAttribute('aria-describedby', hintEl.id);
  }
  return h('div', { class: 'check' }, input, h('div', null, h('label', { for: id }, labelText), hintEl));
}

function kvTable(rows) {
  return h('table', { class: 'kv' }, h('tbody', null,
    rows.filter(Boolean).map(([k, v]) => h('tr', null, h('th', { scope: 'row' }, k), h('td', null, v)))));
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

/** optional fetches a route that may not exist in this build; null means not available. */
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
  area.appendChild(alertEl(notice.kind, h('span', null, notice.text),
    h('button', { type: 'button', class: 'btn btn-small', onclick: () => { notice = null; drawNotice(); } }, 'Dismiss')));
}

function signedOut(msg) {
  session.user = null;
  session.mustChange = false;
  session.known = true;
  if (msg && msg !== 'sign in first') setNotice('warn', msg);
  route();
}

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
  status: pageStatus,
  password: (v, main) => pageChoosePassword(v, main, false),
};

const TITLES = { findings: 'Findings', hosts: 'Hosts', scans: 'Scans', scope: 'Scope', logins: 'Logins', status: 'Status', password: 'Change password' };

/** route draws the page the address names. soft keeps notices, for refreshes. */
async function route(soft = false) {
  const v = newView();
  const main = $('#main');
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
    } catch (e) {
      session.user = null;
    }
    session.known = true;
    if (!v.alive()) return;
  }

  const top = $('#topbar');
  if (!session.user) {
    top.hidden = true;
    document.title = 'Sign in · Vigil';
    pageSignIn(v, main);
    return;
  }
  if (session.mustChange) {
    top.hidden = true;
    document.title = 'Choose your password · Vigil';
    pageChoosePassword(v, main, true);
    return;
  }
  top.hidden = false;
  $('#who').textContent = session.user;
  const { page, arg } = parseHash();
  const fn = PAGES[page] || pageFindings;
  const name = PAGES[page] ? page : 'findings';
  for (const a of document.querySelectorAll('.nav a')) {
    if (a.dataset.route === name) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
  document.title = `${TITLES[name]} · Vigil`;
  try {
    await fn(v, main, arg);
  } catch (e) {
    if (!v.alive() || e.handled) return;
    main.replaceChildren(h('h1', null, TITLES[name]), alertEl('error', e.message));
  }
}

/** show replaces the page's contents once its data is ready. */
function show(v, main, ...kids) {
  if (!v.alive()) return false;
  main.replaceChildren();
  add(main, kids);
  return true;
}

function pageHead(title, sub, ...right) {
  return h('div', { class: 'page-head' },
    h('div', null, h('h1', null, title), sub ? h('p', { class: 'sub' }, sub) : null),
    right.length ? h('div', { class: 'actions' }, ...right) : null);
}

// ---------------------------------------------------------------- sign in and passwords

function pageSignIn(v, main) {
  const user = h('input', { type: 'text', name: 'username', autocomplete: 'username', required: true, value: 'vigiladmin', spellcheck: 'false', autocapitalize: 'none' });
  const pass = h('input', { type: 'password', name: 'password', autocomplete: 'current-password', required: true });
  const err = h('div');
  const btn = h('button', { type: 'submit', class: 'btn btn-primary' }, 'Sign in');
  const form = h('form', { class: 'card', novalidate: false },
    h('h1', null, 'Sign in'),
    err,
    field('User name', user),
    field('Password', pass),
    h('div', { class: 'actions' }, btn));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    err.replaceChildren();
    btn.disabled = true;
    try {
      const r = await api('POST', '/api/login', { User: user.value.trim(), Password: pass.value });
      session.user = r.user;
      session.mustChange = !!r.must_change;
      notice = null;
      route();
    } catch (e) {
      err.replaceChildren(alertEl('error', e.message));
      btn.disabled = false;
      pass.select();
    }
  });
  show(v, main, h('div', { class: 'auth-wrap' },
    h('div', { class: 'brand-big' }, 'Vigil'),
    h('p', { class: 'muted' }, 'Finds known vulnerabilities on the networks you look after.'),
    form,
    h('div', { class: 'card small' },
      h('p', null, 'The administrator account is ', h('code', null, 'vigiladmin'), '.'),
      h('p', null, 'On first start, Vigil prints a generated password. To see it again, run ',
        h('code', null, 'vigil initial-password'), ' on the computer Vigil runs on. You choose your own password right after signing in.')),
    h('p', { class: 'hint' }, 'Only scan networks you own or have permission to scan.')));
  (user.value ? pass : user).focus();
}

function pageChoosePassword(v, main, forced) {
  const cur = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const nw = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: '12' });
  const again = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: '12' });
  const err = h('div');
  const btn = h('button', { type: 'submit', class: 'btn btn-primary' }, forced ? 'Save and continue' : 'Change password');
  const form = h('form', { class: 'card' },
    h('input', { type: 'text', name: 'username', autocomplete: 'username', value: session.user || 'vigiladmin', hidden: true, readonly: true, tabindex: '-1', 'aria-hidden': 'true' }),
    h('h1', null, forced ? 'Choose your password' : 'Change password'),
    forced ? h('p', null, 'The generated password works only until you choose your own. Vigil can start scans on your networks, so pick a long password you do not use anywhere else.') : null,
    err,
    field(forced ? 'Generated password' : 'Current password', cur),
    field('New password', nw, 'At least 12 characters. A few unrelated words make a strong password that is easy to type.'),
    field('New password again', again),
    h('div', { class: 'actions' }, btn,
      forced ? h('button', { type: 'button', class: 'btn', onclick: signOut }, 'Sign out')
        : h('a', { href: '#/findings', class: 'btn' }, 'Cancel')));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    err.replaceChildren();
    if (nw.value.length < 12) {
      err.replaceChildren(alertEl('error', 'The new password must have at least 12 characters.'));
      nw.focus();
      return;
    }
    if (nw.value !== again.value) {
      err.replaceChildren(alertEl('error', 'The two new passwords are not the same.'));
      again.focus();
      return;
    }
    btn.disabled = true;
    try {
      await api('POST', '/api/password', { Current: cur.value, New: nw.value });
      session.mustChange = false;
      setNotice('ok', 'Your password is changed.');
      if (location.hash === '#/findings') route();
      else location.hash = '#/findings';
    } catch (e) {
      if (e.status === 401) { signedOut(e.message); return; }
      err.replaceChildren(alertEl('error', e.message));
      btn.disabled = false;
    }
  });
  show(v, main, h('div', { class: 'auth-wrap' }, form));
  cur.focus();
}

async function signOut() {
  try { await api('POST', '/api/logout', {}); } catch { /* signed out either way */ }
  session.user = null;
  session.mustChange = false;
  setNotice('info', 'You are signed out.');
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
  const counter = (cls, n, label, tip) => h('div', { class: `counter ${cls}`, title: tip },
    h('div', { class: 'num' }, n.toLocaleString()), h('div', { class: 'lbl' }, label));

  const running = (scans || []).filter((s) => ACTIVE_SCAN.has(s.status));
  const runningEl = running.length ? alertEl('info',
    `${plural(running.length, 'scan is', 'scans are')} running. Findings appear here when a scan finishes. `,
    h('a', { href: '#/scans' }, 'See progress')) : null;

  const stateSel = h('select', { id: 'flt-state' },
    [['open', 'Open'], ['accepted', 'Risk accepted'], ['false_positive', 'False positive'], ['fixed', 'Fixed'], ['all', 'All']]
      .map(([val, label]) => h('option', { value: val, selected: findingFilters.state === val }, label)));
  const sevSel = h('select', { id: 'flt-sev' },
    h('option', { value: '' }, 'All severities'),
    SEVERITIES.map((s) => h('option', { value: s, selected: findingFilters.sev === s }, s[0].toUpperCase() + s.slice(1))));
  const search = h('input', { type: 'search', id: 'flt-q', value: findingFilters.q, placeholder: 'Host, address, CVE or text', autocomplete: 'off' });
  const count = h('span', { class: 'count', 'aria-live': 'polite' });

  const tableBox = h('div');
  const detailBox = h('aside', { class: 'detail', 'aria-label': 'Finding details', hidden: true });
  const split = h('div', { class: 'split' }, tableBox, detailBox);
  let selectedId = selected ? selected.id : '';

  function openDetail(f, focus) {
    selectedId = f ? f.id : '';
    const url = f ? `#/findings/${encodeURIComponent(f.id)}` : '#/findings';
    history.replaceState(null, '', url);
    for (const tr of tableBox.querySelectorAll('tr.clickable')) {
      tr.classList.toggle('selected', tr.dataset.id === selectedId);
      tr.setAttribute('aria-selected', tr.dataset.id === selectedId ? 'true' : 'false');
    }
    if (!f) {
      detailBox.hidden = true;
      split.classList.remove('has-detail');
      return;
    }
    detailBox.replaceChildren();
    add(detailBox, findingDetail(f, () => openDetail(null), async (state, note) => {
      await api('POST', '/api/findings/state', { ID: f.id, State: state, Note: note });
      setNotice('ok', state === 'open' ? 'The finding is open again.' : `Marked as ${STATE_LABEL[state].toLowerCase()}.`);
      route();
    }));
    detailBox.hidden = false;
    split.classList.add('has-detail');
    if (focus) $('h2', detailBox).focus();
  }

  function drawTable() {
    const q = findingFilters.q.toLowerCase();
    const rows = list.filter((f) => (!findingFilters.sev || f.severity === findingFilters.sev) &&
      (!q || [f.host, f.ip, f.title, f.cve, f.product, f.id].some((x) => x && String(x).toLowerCase().includes(q))));
    count.textContent = `${plural(rows.length, 'finding', 'findings')}`;
    if (!list.length) {
      tableBox.replaceChildren(findingsEmpty(scopeRes, scans || [], findingFilters.state));
      return;
    }
    if (!rows.length) {
      tableBox.replaceChildren(emptyEl('No findings match these filters.', h('p', null, 'Clear the search or choose another severity.')));
      return;
    }
    const body = h('tbody');
    for (const f of rows) {
      const tr = h('tr', { class: 'clickable', tabindex: '0', 'data-id': f.id, 'aria-selected': 'false' },
        h('td', { class: 'num risk' }, Math.round(Number(f.risk_score) || 0)),
        h('td', null, sevBadge(f.severity)),
        h('td', { class: 'mono nowrap' }, hostPort(f)),
        h('td', { class: 'title-cell' }, f.title || '(no title)', f.cve ? h('div', { class: 'small muted mono' }, f.cve) : null),
        h('td', { class: 'nowrap' }, exploitEl(f)),
        h('td', { class: 'nowrap' }, confidenceEl(f.confidence)),
        findingFilters.state !== 'open' ? h('td', { class: 'nowrap' }, stateEl(f.state)) : null,
        h('td', { class: 'nowrap' }, timeEl(f.last_seen)));
      tr.addEventListener('click', (ev) => { if (!ev.target.closest('a')) openDetail(f, false); });
      tr.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); openDetail(f, true); }
      });
      body.appendChild(tr);
    }
    tableBox.replaceChildren(h('div', { class: 'table-wrap' }, h('table', null,
      h('caption', { class: 'visually-hidden' }, 'Findings, riskiest first. Press Enter on a row to see details.'),
      h('thead', null, h('tr', null,
        h('th', { class: 'num', scope: 'col', title: '0 to 100: severity, known exploitation and EPSS together' }, 'Risk'),
        h('th', { scope: 'col' }, 'Severity'),
        h('th', { scope: 'col' }, 'Where'),
        h('th', { scope: 'col' }, 'Finding'),
        h('th', { scope: 'col' }, 'Exploited'),
        h('th', { scope: 'col' }, 'Confidence'),
        findingFilters.state !== 'open' ? h('th', { scope: 'col' }, 'State') : null,
        h('th', { scope: 'col' }, 'Last seen'))),
      body)));
    if (selectedId) {
      const tr = tableBox.querySelector(`tr[data-id="${CSS.escape(selectedId)}"]`);
      if (tr) tr.classList.add('selected');
    }
  }

  stateSel.addEventListener('change', () => { findingFilters.state = stateSel.value; route(); });
  sevSel.addEventListener('change', () => { findingFilters.sev = sevSel.value; drawTable(); });
  search.addEventListener('input', () => { findingFilters.q = search.value; drawTable(); });

  drawTable();
  show(v, main,
    pageHead('Findings', 'Weaknesses Vigil found, riskiest first. Risk weighs severity, known exploitation and the chance of exploitation (EPSS).'),
    runningEl,
    h('div', { class: 'counters' },
      counter('c-open', openList.length, 'Open', 'Open findings'),
      counter('c-kev', kev, 'Known exploited', 'Open findings listed in CISA Known Exploited Vulnerabilities'),
      counter('c-likely', likely, 'Likely exploited', 'Open findings not known exploited, with an EPSS of 10% or more'),
      counter('c-critical', crit, 'Critical', 'Open findings rated critical')),
    h('div', { class: 'filters', role: 'search' },
      field('State', stateSel), field('Severity', sevSel), field('Search', search), count),
    split);
  if (selected) openDetail(selected, false);
}

function findingsEmpty(scopeRes, scans, state = 'open') {
  const noScope = !scopeRes || (!(scopeRes.networks || []).length && !(scopeRes.domains || []).length);
  if (noScope) {
    return emptyEl('Start by setting the scope.',
      h('p', null, 'Tell Vigil which networks and domains you are allowed to scan. It refuses everything else.'),
      h('p', null, h('a', { class: 'btn btn-primary', href: '#/scope' }, 'Set the scope')));
  }
  if (!scans.length) {
    return emptyEl('No scans yet.',
      h('p', null, 'Run a scan to find open ports, the software behind them and its known vulnerabilities.'),
      h('p', null, h('a', { class: 'btn btn-primary', href: '#/scans/new' }, 'New scan')));
  }
  if (state === 'open') {
    const last = scans.find((s) => s.status === 'done');
    return emptyEl('No open findings.',
      last ? h('p', null, 'The last finished scan ended ', timeEl(last.finished), '. Scan again after changes, or scan more hosts.')
        : h('p', null, 'No scan has finished yet.'),
      h('p', null, h('a', { class: 'btn', href: '#/scans/new' }, 'New scan')));
  }
  return emptyEl('No findings in this state.', h('p', null, 'Choose another state to see more.'));
}

function findingDetail(f, onClose, onState) {
  const dl = h('dl');
  const row = (k, val) => { if (val !== null && val !== undefined && val !== '' && val !== false) add(dl, [h('dt', null, k), h('dd', null, val)]); };
  const hostLabel = f.ip && f.host && f.ip !== f.host ? `${f.host} (${f.ip})` : (f.host || f.ip);
  row('State', [stateEl(f.state), f.changed_by ? h('span', { class: 'muted' }, ` · by ${f.changed_by}`) : null]);
  row('Note', f.note);
  row('Risk', `${Math.round(Number(f.risk_score) || 0)} of 100`);
  row('Severity', [sevBadge(f.severity), f.cvss ? ` CVSS ${Number(f.cvss).toFixed(1)}` : null]);
  row('Host', hostLabel);
  row('Port', Number(f.port) === 0 ? 'Whole host' : String(f.port));
  row('Software', [f.product, f.product_version].filter(Boolean).join(' '));
  row('CVE', cveLink(f.cve));
  row('Exploited', exploitEl(f));
  if (f.kev) row('CISA due date', f.kev_due || '—');
  if (Number(f.epss) > 0) row('EPSS', `${pct(f.epss)} chance in 30 days · higher than ${pct(f.epss_percentile)} of CVEs`);
  row('Confidence', [confidenceEl(f.confidence), CONFIDENCE[f.confidence] ? h('div', { class: 'small muted' }, CONFIDENCE[f.confidence][1]) : null]);
  row('CPE', f.cpe ? h('span', { class: 'mono small' }, f.cpe) : null);
  row('Found by', f.source);
  row('First seen', fmtDate(f.first_seen));
  row('Last seen', fmtDate(f.last_seen));
  if (!isZeroTime(f.fixed_at)) row('Fixed', fmtDate(f.fixed_at));
  if (f.scan_id) row('Scan', h('a', { href: `#/scans/${encodeURIComponent(f.scan_id)}` }, f.scan_id));

  const note = h('textarea', { rows: '2', value: f.note || '' });
  const err = h('div');
  const buttons = [];
  const act = (state, label, cls) => {
    const b = h('button', { type: 'button', class: `btn ${cls || ''}` }, label);
    b.addEventListener('click', async () => {
      err.replaceChildren();
      for (const x of buttons) x.disabled = true;
      try {
        await onState(state, note.value);
      } catch (e) {
        if (!e.handled) err.replaceChildren(alertEl('error', e.message));
        for (const x of buttons) x.disabled = false;
      }
    });
    buttons.push(b);
    return b;
  };
  if (f.state === 'open') {
    act('accepted', 'Accept risk');
    act('false_positive', 'False positive');
  } else {
    act('open', 'Reopen');
  }

  return [
    h('button', { type: 'button', class: 'btn btn-small close', onclick: onClose, 'aria-label': 'Close details' }, 'Close'),
    h('h2', { tabindex: '-1' }, f.title || '(no title)'),
    dl,
    f.evidence ? [h('h3', null, 'Evidence'), h('pre', { class: 'evidence' }, f.evidence)] : null,
    f.remediation ? [h('h3', null, 'How to fix'), h('p', { class: 'prose' }, f.remediation)] : null,
    h('h3', null, 'Decision'),
    f.state === 'fixed' ? h('p', { class: 'hint' }, 'The last scan that looked for this no longer found it. Reopen it if it is still there.') : null,
    err,
    field('Note', note, f.state === 'open'
      ? 'Say why, for the next person. Accepted and false-positive findings stay hidden from Open until you reopen them.'
      : 'Optional.'),
    h('div', { class: 'actions' }, buttons),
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

  if (!list.length) {
    return show(v, main, pageHead('Hosts', 'Every host a scan found open ports on.'), findingsEmpty(scopeRes, scans || []));
  }

  const body = h('tbody');
  list.forEach((host, i) => {
    const services = (host.services || []).slice().sort((a, b) => a.port - b.port);
    const detailId = `host-${i}`;
    const btn = h('button', { type: 'button', class: 'linkish', 'aria-expanded': 'false', 'aria-controls': detailId }, host.host && host.host !== host.ip ? host.host : host.ip);
    const exp = h('tr', { class: 'expand-row', id: detailId, hidden: true },
      h('td', { colspan: '6' }, hostDetail(host, services, byIP.get(host.ip) || [])));
    btn.addEventListener('click', () => {
      const open = btn.getAttribute('aria-expanded') === 'true';
      btn.setAttribute('aria-expanded', open ? 'false' : 'true');
      exp.hidden = open;
    });
    body.appendChild(h('tr', null,
      h('td', null, btn, host.host && host.host !== host.ip ? h('div', { class: 'small muted mono' }, host.ip) : null),
      h('td', { class: 'num' }, services.length),
      h('td', { class: 'small' }, services.slice(0, 8).map((s) => s.port).join(', ') + (services.length > 8 ? ', …' : '')),
      h('td', { class: 'num' }, host.open_findings),
      h('td', { class: 'num' }, host.kev ? h('span', { class: 'exploit-known' }, host.kev) : '0'),
      h('td', { class: 'num risk' }, host.max_risk ? Math.round(host.max_risk) : '—')));
    body.appendChild(exp);
  });
  show(v, main,
    pageHead('Hosts', `${plural(list.length, 'host', 'hosts')}, worst first: known exploited findings, then highest risk. Select a host to see its services and open findings.`),
    h('div', { class: 'table-wrap' }, h('table', null,
      h('thead', null, h('tr', null,
        h('th', { scope: 'col' }, 'Host'), h('th', { class: 'num', scope: 'col' }, 'Open ports'), h('th', { scope: 'col' }, 'Ports'),
        h('th', { class: 'num', scope: 'col' }, 'Open findings'), h('th', { class: 'num', scope: 'col' }, 'Known exploited'),
        h('th', { class: 'num', scope: 'col' }, 'Highest risk'))),
      body)));
}

function tlsEl(t) {
  if (!t) return h('span', { class: 'muted' }, '—');
  const exp = isZeroTime(t.not_after) ? null : new Date(t.not_after);
  const days = exp ? Math.floor((exp.getTime() - Date.now()) / 86400000) : null;
  let expEl = null;
  if (exp) {
    const cls = days < 0 ? 'exploit-known' : days < 30 ? 'exploit-likely' : 'muted';
    expEl = h('div', { class: `small ${cls}` }, days < 0 ? `expired ${fmtDay(t.not_after)}` : `expires ${fmtDay(t.not_after)}`);
  }
  return h('span', { title: [t.subject && `Subject: ${t.subject}`, t.issuer && `Issuer: ${t.issuer}`].filter(Boolean).join('\n') || null }, t.version || 'TLS', expEl);
}

function servicesTable(services) {
  return h('table', { class: 'nested' },
    h('thead', null, h('tr', null,
      h('th', { scope: 'col', class: 'num' }, 'Port'), h('th', { scope: 'col' }, 'Software'), h('th', { scope: 'col' }, 'Distribution'),
      h('th', { scope: 'col' }, 'TLS'), h('th', { scope: 'col' }, 'Banner'))),
    h('tbody', null, services.map((s) => h('tr', null,
      h('td', { class: 'num mono' }, `${s.port}/${s.protocol || 'tcp'}`),
      h('td', null, [s.product, s.version].filter(Boolean).join(' ') || h('span', { class: 'muted' }, 'not identified')),
      h('td', null, s.distro || '—'),
      h('td', null, tlsEl(s.tls)),
      h('td', { class: 'mono small', title: s.banner || null }, s.banner ? (s.banner.length > 80 ? `${s.banner.slice(0, 80)}…` : s.banner) : '—')))));
}

function hostDetail(host, services, findings) {
  return [
    h('h3', null, 'Services'),
    services.length ? servicesTable(services) : h('p', { class: 'muted' }, 'No open ports in the last scan of this host.'),
    h('h3', null, 'Open findings'),
    findings.length ? h('table', { class: 'nested' },
      h('thead', null, h('tr', null, h('th', { class: 'num', scope: 'col' }, 'Risk'), h('th', { scope: 'col' }, 'Severity'),
        h('th', { scope: 'col' }, 'Port'), h('th', { scope: 'col' }, 'Finding'), h('th', { scope: 'col' }, 'Exploited'))),
      h('tbody', null, findings.map((f) => h('tr', null,
        h('td', { class: 'num risk' }, Math.round(Number(f.risk_score) || 0)),
        h('td', null, sevBadge(f.severity)),
        h('td', { class: 'mono' }, Number(f.port) === 0 ? 'host' : f.port),
        h('td', null, h('a', { href: `#/findings/${encodeURIComponent(f.id)}` }, f.title || '(no title)')),
        h('td', null, exploitEl(f))))))
      : h('p', { class: 'muted' }, 'None.'),
  ];
}

// ---------------------------------------------------------------- Scans

async function pageScans(v, main, arg) {
  if (arg && arg !== 'new') return pageScan(v, main, arg);
  const [scans, scopeRes, creds] = await Promise.all([api('GET', '/api/scans'), api('GET', '/api/scope'), optional('/api/credentials')]);
  const listBox = h('div');
  const noScope = !scopeRes || (!(scopeRes.networks || []).length && !(scopeRes.domains || []).length);
  const form = scanForm(scopeRes, creds, noScope, refresh);

  function drawList(items) {
    if (!items.length) {
      listBox.replaceChildren(emptyEl('No scans yet.', h('p', null, noScope ? 'Set the scope, then fill in the form above to start your first scan.' : 'Fill in the form above to start your first scan.')));
      return;
    }
    const body = h('tbody');
    for (const sc of items) {
      const req = sc.request || {};
      const targets = (req.targets || []).join(', ');
      const msg = sc.error ? h('div', { class: `small ${sc.status === 'failed' ? 'exploit-known' : 'exploit-likely'}` }, sc.error) : null;
      let actions = null;
      if (sc.status === 'queued' || sc.status === 'running') {
        actions = h('button', { type: 'button', class: 'btn btn-small btn-danger' }, 'Stop');
        actions.addEventListener('click', async () => {
          actions.disabled = true;
          try {
            await api('POST', `/api/scans/${encodeURIComponent(sc.id)}/stop`, {});
            refresh();
          } catch (e) {
            if (!e.handled) setNotice('error', e.message);
            actions.disabled = false;
          }
        });
      }
      body.appendChild(h('tr', null,
        h('td', { class: 'nowrap' }, h('a', { href: `#/scans/${encodeURIComponent(sc.id)}` }, fmtDate(sc.created)), h('div', { class: 'small muted' }, req.network ? `${req.network} · ` : '', `by ${sc.by || '—'}`)),
        h('td', { class: 'mono small', title: targets }, targets.length > 60 ? `${targets.slice(0, 60)}…` : targets),
        h('td', null, scanStatusEl(sc.status), scanProgress(sc), msg),
        h('td', { class: 'num' }, sc.hosts),
        h('td', { class: 'num' }, sc.open_ports),
        h('td', { class: 'num' }, sc.findings),
        h('td', { class: 'num' }, sc.kev ? h('span', { class: 'exploit-known' }, sc.kev) : '0'),
        h('td', { class: 'nowrap' }, duration(sc.started, sc.finished)),
        h('td', null, actions)));
    }
    listBox.replaceChildren(h('div', { class: 'table-wrap' }, h('table', null,
      h('thead', null, h('tr', null,
        h('th', { scope: 'col' }, 'Started'), h('th', { scope: 'col' }, 'Targets'), h('th', { scope: 'col' }, 'Status'),
        h('th', { class: 'num', scope: 'col' }, 'Hosts'), h('th', { class: 'num', scope: 'col' }, 'Open ports'),
        h('th', { class: 'num', scope: 'col' }, 'Findings'), h('th', { class: 'num', scope: 'col' }, 'Known exploited'),
        h('th', { scope: 'col' }, 'Duration'), h('th', { scope: 'col' }, h('span', { class: 'visually-hidden' }, 'Actions')))),
      body)));
  }

  let polling = false;
  async function refresh() {
    try {
      const items = (await api('GET', '/api/scans')) || [];
      if (!v.alive()) return;
      drawList(items);
      schedule(items);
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
  show(v, main, pageHead('Scans', 'Each scan checks the targets against the scope, finds open ports, identifies software and looks up its known vulnerabilities.'),
    form, h('h2', null, 'Scans'), listBox);
  schedule(scans || []);
  if (arg === 'new') {
    const t = $('#scan-targets');
    if (t) { t.scrollIntoView({ block: 'center' }); t.focus(); }
  }
}

function scanForm(scopeRes, creds, noScope, onStarted) {
  const targets = h('textarea', { id: 'scan-targets', rows: '4', required: true, spellcheck: 'false', placeholder: '192.168.1.0/24\n10.0.0.5\nserver.example.com' });
  const portsSel = h('select', null,
    h('option', { value: 'top' }, 'Common ports (recommended)'),
    h('option', { value: 'custom' }, 'Choose ports'));
  const portsCustom = h('input', { type: 'text', placeholder: '22,80,443,8000-8100', spellcheck: 'false', autocomplete: 'off' });
  const portsCustomField = field('Ports to scan', portsCustom, 'Ports and ranges separated by commas, such as 22,80,443,8000-8100.');
  portsCustomField.hidden = true;
  portsSel.addEventListener('change', () => {
    portsCustomField.hidden = portsSel.value !== 'custom';
    if (!portsCustomField.hidden) portsCustom.focus();
  });
  const skip = h('textarea', { rows: '2', spellcheck: 'false', placeholder: '192.168.1.1' });
  const gentle = h('input', { type: 'checkbox' });
  const passive = h('input', { type: 'checkbox' });
  const network = h('input', { type: 'text', placeholder: 'Office LAN', autocomplete: 'off' });

  // Saved logins, when this build has them.
  let credPart;
  const credBoxes = [];
  if (creds.missing) {
    credPart = h('div', { class: 'field' }, h('span', { class: 'label' }, 'Logins'),
      h('p', { class: 'hint' }, 'Credentialed scans are not available in this build.'));
  } else {
    const list = creds.data || [];
    credPart = h('fieldset', { class: 'field plain' },
      h('legend', { class: 'label' }, 'Logins (optional)'),
      list.length ? h('div', { class: 'cred-list' }, list.map((c) => {
        const cb = h('input', { type: 'checkbox', value: c.id });
        credBoxes.push(cb);
        return checkField(cb, `${c.name} (${c.kind === 'winrm' ? 'Windows' : 'SSH'}, ${c.username})`);
      })) : null,
      h('p', { class: 'hint' }, list.length
        ? 'Vigil signs in with these to read installed software and updates. Without a login, it sees only what the network shows.'
        : ['No saved logins. ', h('a', { href: '#/logins' }, 'Add a login'), ' to also read installed software and updates.']));
  }

  const err = h('div');
  const btn = h('button', { type: 'submit', class: 'btn btn-primary', disabled: noScope }, 'Start scan');
  const form = h('form', { class: 'card', 'aria-labelledby': 'new-scan-h' },
    h('h2', { id: 'new-scan-h' }, 'New scan'),
    noScope ? alertEl('warn', 'Set the scope first: list the networks and domains you are allowed to scan. ', h('a', { href: '#/scope' }, 'Go to Scope')) : null,
    err,
    h('div', { class: 'grid-2' },
      h('div', null,
        field('Targets', targets, 'One per line: addresses, ranges such as 192.168.1.0/24, or host names. Each must be inside the scope.'),
        field('Do not scan', skip, 'Optional. Addresses or ranges to leave out, one per line, such as fragile devices.')),
      h('div', null,
        field('Ports', portsSel, 'Common ports covers the services most often exposed. Choosing ports is slower for large ranges.'),
        portsCustomField,
        field('Network name', network, 'Optional label shown with the results, such as the site or VLAN.'),
        checkField(gentle, 'Gentle', 'One connection at a time, at most 20 per second. Use for printers, cameras and industrial devices.'),
        checkField(passive, 'Passive', 'Only read what services announce. Skips the checks that send a request, such as asking Redis whether it needs a password.'),
        credPart)),
    h('p', { class: 'hint' }, 'Only scan networks you own or have permission to scan.'),
    h('div', { class: 'actions' }, btn));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    err.replaceChildren();
    const t = lines(targets.value);
    if (!t.length) {
      err.replaceChildren(alertEl('error', 'Enter at least one target.'));
      targets.focus();
      return;
    }
    let ports = 'top';
    if (portsSel.value === 'custom') {
      ports = portsCustom.value.replace(/\s+/g, '');
      if (!ports) {
        err.replaceChildren(alertEl('error', 'Enter the ports to scan, or choose Common ports.'));
        portsCustom.focus();
        return;
      }
    }
    const body = { targets: t, ports, skip: lines(skip.value), gentle: gentle.checked, passive: passive.checked, network: network.value.trim() };
    const chosen = credBoxes.filter((c) => c.checked).map((c) => c.value);
    if (chosen.length) body.credentials = chosen;
    btn.disabled = true;
    try {
      await api('POST', '/api/scans', body);
      setNotice('ok', `Scan started on ${plural(t.length, 'target', 'targets')}. Its progress shows below.`, false);
      targets.value = '';
      skip.value = '';
      onStarted();
    } catch (e) {
      if (!e.handled) err.replaceChildren(alertEl('error', e.message));
    }
    btn.disabled = false;
  });
  return form;
}

async function pageScan(v, main, id) {
  const r = await api('GET', `/api/scans/${encodeURIComponent(id)}`);
  if (!v.alive()) return;
  const sc = r.scan || {};
  const res = r.result || null;
  const req = sc.request || {};
  const warnings = res && res.warnings && res.warnings.length ? res.warnings : (sc.error ? [sc.error] : []);
  let stop = null;
  if (sc.status === 'queued' || sc.status === 'running') {
    stop = h('button', { type: 'button', class: 'btn btn-danger' }, 'Stop scan');
    stop.addEventListener('click', async () => {
      stop.disabled = true;
      try {
        await api('POST', `/api/scans/${encodeURIComponent(sc.id)}/stop`, {});
        route();
      } catch (e) {
        if (!e.handled) setNotice('error', e.message);
        stop.disabled = false;
      }
    });
  }
  const yesNo = (b) => (b ? 'Yes' : 'No');
  show(v, main,
    pageHead(`Scan ${fmtDate(sc.created)}`, sc.id, h('a', { href: '#/scans', class: 'btn' }, 'All scans'), stop),
    warnings.map((w) => alertEl(sc.status === 'failed' ? 'error' : 'warn', w)),
    h('div', { class: 'grid-2' },
      h('div', { class: 'card' }, h('h2', null, 'Summary'), kvTable([
        ['Status', [scanStatusEl(sc.status), scanProgress(sc)]],
        ['Started by', sc.by || '—'],
        ['Started', fmtDate(sc.started)],
        ['Finished', fmtDate(sc.finished)],
        ['Duration', duration(sc.started, sc.finished)],
        ['Hosts with open ports', String(sc.hosts ?? 0)],
        ['Open ports', String(sc.open_ports ?? 0)],
        ['Findings', String(sc.findings ?? 0)],
        ['Known exploited', String(sc.kev ?? 0)],
        res ? ['CVE lookups', res.cve_checked ? 'All succeeded' : 'Off or incomplete: CVEs may be missing'] : null,
      ])),
      h('div', { class: 'card' }, h('h2', null, 'Request'), kvTable([
        ['Targets', h('span', { class: 'mono' }, (req.targets || []).join(', ') || '—')],
        ['Ports', req.ports === 'top' || !req.ports ? 'Common ports' : h('span', { class: 'mono' }, req.ports)],
        ['Not scanned', h('span', { class: 'mono' }, (req.skip || []).join(', ') || '—')],
        ['Network name', req.network || '—'],
        ['Gentle', yesNo(req.gentle)],
        ['Passive', yesNo(req.passive)],
        ['Logins', (req.credentials || []).length ? req.credentials.join(', ') : 'None (network only)'],
      ]))),
    res ? [
      h('h2', null, `Findings (${(res.findings || []).length})`),
      (res.findings || []).length ? h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, h('th', { class: 'num', scope: 'col' }, 'Risk'), h('th', { scope: 'col' }, 'Severity'),
          h('th', { scope: 'col' }, 'Where'), h('th', { scope: 'col' }, 'Finding'), h('th', { scope: 'col' }, 'Exploited'), h('th', { scope: 'col' }, 'Confidence'))),
        h('tbody', null, res.findings.map((f) => h('tr', null,
          h('td', { class: 'num risk' }, Math.round(Number(f.risk_score) || 0)),
          h('td', null, sevBadge(f.severity)),
          h('td', { class: 'mono nowrap' }, hostPort(f)),
          h('td', null, h('a', { href: `#/findings/${encodeURIComponent(f.id)}` }, f.title || '(no title)'), f.cve ? h('div', { class: 'small muted mono' }, f.cve) : null),
          h('td', null, exploitEl(f)),
          h('td', null, confidenceEl(f.confidence)))))))
        : h('p', { class: 'muted' }, 'This scan found nothing to report.'),
      h('h2', null, `Services (${(res.services || []).length})`),
      (res.services || []).length ? h('div', { class: 'table-wrap' }, servicesByHost(res.services))
        : h('p', { class: 'muted' }, 'No open ports found. Check the targets and ports, and that no firewall drops Vigil\'s connections.'),
    ] : (sc.status === 'done' ? h('p', { class: 'muted' }, 'The detailed result of this scan is no longer available.') : null));
  if (ACTIVE_SCAN.has(sc.status)) v.later(2000, () => route(true));
}

function servicesByHost(services) {
  const t = h('table', null,
    h('thead', null, h('tr', null, h('th', { scope: 'col' }, 'Host'), h('th', { scope: 'col', class: 'num' }, 'Port'), h('th', { scope: 'col' }, 'Software'),
      h('th', { scope: 'col' }, 'Distribution'), h('th', { scope: 'col' }, 'TLS'), h('th', { scope: 'col' }, 'Banner'))),
    h('tbody', null, services.map((s) => h('tr', null,
      h('td', { class: 'mono' }, s.host && s.host !== s.ip ? `${s.host} (${s.ip})` : s.ip || s.host),
      h('td', { class: 'num mono' }, `${s.port}/${s.protocol || 'tcp'}`),
      h('td', null, [s.product, s.version].filter(Boolean).join(' ') || h('span', { class: 'muted' }, 'not identified')),
      h('td', null, s.distro || '—'),
      h('td', null, tlsEl(s.tls)),
      h('td', { class: 'mono small', title: s.banner || null }, s.banner ? (s.banner.length > 80 ? `${s.banner.slice(0, 80)}…` : s.banner) : '—')))));
  return t;
}

// ---------------------------------------------------------------- Scope

async function pageScope(v, main) {
  const sc = (await api('GET', '/api/scope')) || {};
  const networks = h('textarea', { class: 'tall', spellcheck: 'false', value: (sc.networks || []).join('\n'), placeholder: '192.168.1.0/24\n10.0.0.5' });
  const domains = h('textarea', { class: 'tall', spellcheck: 'false', value: (sc.domains || []).join('\n'), placeholder: 'example.com\n*.example.com' });
  const auth = h('input', { type: 'checkbox', required: true });
  const err = h('div');
  const btn = h('button', { type: 'submit', class: 'btn btn-primary' }, 'Save scope');
  const form = h('form', { class: 'card' },
    err,
    h('div', { class: 'grid-2' },
      field('Networks', networks, 'One per line: an address such as 10.0.0.5 or a range such as 192.168.1.0/24.'),
      field('Domains', domains, 'One per line. example.com allows only that name; *.example.com allows its subdomains. A host name is scanned only at addresses inside the networks above, so list the networks your domains resolve to.')),
    h('div', { class: 'check required-check' }, auth,
      h('div', null, h('label', { for: (auth.id = 'scope-auth') }, 'I own these networks or have written permission to scan them'),
        h('p', { class: 'hint' }, 'Scanning networks without permission can be illegal and can disturb the systems on them.'))),
    h('div', { class: 'actions' }, btn,
      h('span', { class: 'muted' }, isZeroTime(sc.updated) ? 'Not set yet.' : ['Last changed by ', sc.updated_by || '—', ' ', timeEl(sc.updated), '.'])));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    err.replaceChildren();
    if (!auth.checked) {
      err.replaceChildren(alertEl('error', 'Confirm that you own these networks or have written permission to scan them.'));
      auth.focus();
      return;
    }
    btn.disabled = true;
    try {
      await api('PUT', '/api/scope', { networks: lines(networks.value), domains: lines(domains.value), authorized: true });
      setNotice('ok', 'The scope is saved. Scans may now reach these networks and domains.');
      route();
    } catch (e) {
      if (!e.handled) err.replaceChildren(alertEl('error', e.message));
      btn.disabled = false;
    }
  });
  show(v, main,
    pageHead('Scope', 'The networks and domains Vigil may scan. Vigil refuses any target outside them before it sends a single packet.'),
    form);
}

// ---------------------------------------------------------------- Logins

async function pageLogins(v, main) {
  const creds = await optional('/api/credentials');
  if (!v.alive()) return;
  const head = pageHead('Logins', 'Saved accounts Vigil signs in with to read installed software and updates. Secrets are never shown again after you save them.');
  if (creds.missing) {
    return show(v, main, head, emptyEl('Saved logins are not available in this build.', h('p', null, 'Scans still find open ports, software and its known vulnerabilities from the network.')));
  }
  const list = creds.data || [];
  const formBox = h('div');

  const guidance = h('div', { class: 'card small guidance' },
    h('h2', null, 'Before you add a login'),
    h('ul', null,
      h('li', null, 'Use a dedicated account that can only read. Vigil runs read-only commands to list packages and updates; it never changes anything.'),
      h('li', null, 'For Linux and macOS, prefer an SSH key. A password is sent to every host the scan signs in to, so a compromised host could keep it.'),
      h('li', null, 'Windows needs WinRM over HTTPS (port 5986) and an account that can read the registry and the list of installed updates.')));

  const body = h('tbody');
  for (const c of list) {
    const edit = h('button', { type: 'button', class: 'btn btn-small' }, 'Edit');
    edit.addEventListener('click', () => { drawForm(c); });
    const del = h('button', { type: 'button', class: 'btn btn-small btn-danger' }, 'Delete');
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
    body.appendChild(h('tr', null,
      h('td', null, c.name),
      h('td', null, c.kind === 'winrm' ? 'Windows (WinRM)' : 'SSH'),
      h('td', { class: 'mono' }, c.username),
      h('td', null, secret, c.kind === 'winrm' && c.insecure_skip_verify ? h('div', { class: 'small exploit-likely' }, 'certificate not checked') : null),
      h('td', { class: 'num' }, c.port ? c.port : h('span', { class: 'muted' }, c.kind === 'winrm' ? '5986' : '22')),
      h('td', null, c.in_use ? 'Yes' : 'No'),
      h('td', { class: 'nowrap' }, edit, ' ', del)));
  }

  function drawForm(c) {
    formBox.replaceChildren(credForm(c, () => drawForm(null)));
    if (c) { formBox.scrollIntoView({ block: 'start' }); $('input', formBox).focus(); }
  }
  drawForm(null);

  show(v, main, head,
    h('div', { class: 'grid-2' },
      h('div', null,
        list.length ? h('div', { class: 'table-wrap' }, h('table', null,
          h('thead', null, h('tr', null, h('th', { scope: 'col' }, 'Name'), h('th', { scope: 'col' }, 'Kind'), h('th', { scope: 'col' }, 'User'),
            h('th', { scope: 'col' }, 'Secret'), h('th', { scope: 'col', class: 'num' }, 'Port'), h('th', { scope: 'col' }, 'In use'),
            h('th', { scope: 'col' }, h('span', { class: 'visually-hidden' }, 'Actions')))),
          body))
          : emptyEl('No saved logins.', h('p', null, 'Add one with the form to let scans read installed software. Scans without a login still work.')),
        guidance),
      formBox));
}

function credForm(c, onCancel) {
  const editing = !!c;
  const name = h('input', { type: 'text', required: true, value: c ? c.name : '', autocomplete: 'off' });
  const kind = h('select', null,
    h('option', { value: 'ssh', selected: !c || c.kind === 'ssh' }, 'SSH (Linux, macOS, Unix)'),
    h('option', { value: 'winrm', selected: !!c && c.kind === 'winrm' }, 'Windows (WinRM over HTTPS)'));
  const username = h('input', { type: 'text', required: true, value: c ? c.username : '', autocomplete: 'off', spellcheck: 'false' });
  const key = h('textarea', { rows: '5', spellcheck: 'false', autocomplete: 'off', placeholder: '-----BEGIN OPENSSH PRIVATE KEY-----' });
  const passphrase = h('input', { type: 'password', autocomplete: 'new-password' });
  const password = h('input', { type: 'password', autocomplete: 'new-password' });
  const port = h('input', { type: 'number', min: '1', max: '65535', value: c && c.port ? String(c.port) : '' });
  const insecure = h('input', { type: 'checkbox', checked: !!(c && c.insecure_skip_verify) });
  const ca = h('textarea', { rows: '4', spellcheck: 'false', placeholder: '-----BEGIN CERTIFICATE-----' });
  const keep = editing ? ' Leave empty to keep the saved one.' : '';

  const sshPart = h('div', null,
    field('Private key', key, `Paste the whole key file.${keep}`),
    field('Key passphrase', passphrase, `Only if the key has one.${keep}`));
  const winPart = h('div', null,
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
  const btn = h('button', { type: 'submit', class: 'btn btn-primary' }, editing ? 'Save changes' : 'Add login');
  const form = h('form', { class: 'card' },
    h('h2', null, editing ? `Edit "${c.name}"` : 'Add a login'),
    err,
    field('Name', name, 'For you, such as "Linux servers read-only".'),
    h('div', { class: 'field-row' }, field('Kind', kind), field('User name', username)),
    sshPart, passField, portField, winPart,
    h('div', { class: 'actions' }, btn, editing ? h('button', { type: 'button', class: 'btn', onclick: onCancel }, 'Cancel') : null));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    err.replaceChildren();
    if (!name.value.trim() || !username.value.trim()) {
      err.replaceChildren(alertEl('error', 'Enter a name and a user name.'));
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
        err.replaceChildren(alertEl('error', 'The port must be a number from 1 to 65535.'));
        return;
      }
      body.port = p;
    }
    if (win) {
      body.insecure_skip_verify = insecure.checked;
      if (ca.value.trim()) body.ca_pem = ca.value;
    }
    btn.disabled = true;
    try {
      await api('POST', '/api/credentials', body);
      setNotice('ok', editing ? `Saved "${body.name}".` : `Added "${body.name}". Choose it under Logins when you start a scan.`);
      route();
    } catch (e) {
      if (!e.handled) err.replaceChildren(alertEl('error', e.message));
      btn.disabled = false;
    }
  });
  return form;
}

// ---------------------------------------------------------------- Status

const STATUS_KEYS = {
  version: ['Version', (x) => String(x)],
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
  return h('pre', { class: 'evidence' }, JSON.stringify(x, null, 2));
}

function labelFor(k) {
  const s = String(k).replace(/_/g, ' ');
  return s.charAt(0).toUpperCase() + s.slice(1);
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

  const dsBox = h('div');
  function drawSources(data) {
    if (data.missing) {
      dsBox.replaceChildren(h('p', { class: 'muted' }, 'Local vulnerability databases are not available in this build.'));
      return;
    }
    const list = data.data || [];
    const sync = h('button', { type: 'button', class: 'btn' }, 'Update now');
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
    dsBox.replaceChildren(
      list.length ? h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, h('th', { scope: 'col' }, 'Source'), h('th', { scope: 'col', class: 'num' }, 'Records'),
          h('th', { scope: 'col' }, 'Updated'), h('th', { scope: 'col' }, 'Problem'), h('th', { scope: 'col' }, 'Stored in'))),
        h('tbody', null, list.map((d) => h('tr', null,
          h('td', null, d.name),
          h('td', { class: 'num' }, Number(d.records || 0).toLocaleString()),
          h('td', { class: 'nowrap' }, isZeroTime(d.synced) ? h('span', { class: 'muted' }, 'never') : timeEl(d.synced)),
          h('td', null, d.error ? h('span', { class: 'exploit-known' }, d.error) : '—'),
          h('td', { class: 'mono small' }, d.location || '—'))))))
        : h('p', { class: 'muted' }, 'No data sources yet. Update them to download vendor advisories for credentialed scans.'),
      h('div', { class: 'actions' }, sync));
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
    h('div', { class: 'card' }, h('h2', null, 'This server'), kvTable(rows)),
    h('div', { class: 'card' }, h('h2', null, 'Data sources'), dsBox),
    h('div', { class: 'card prose' },
      h('h2', null, 'How scanning works'),
      h('ol', null,
        h('li', null, h('strong', null, 'Scope check. '), 'Every target is compared with the Scope page first. Anything outside it is refused before a single packet is sent, and ranges are capped so a typo cannot scan a whole /8.'),
        h('li', null, h('strong', null, 'Open ports. '), 'Vigil opens ordinary TCP connections to each port, as any program would. It needs no special privileges and limits itself to 500 new connections a second (Gentle: 20, one at a time).'),
        h('li', null, h('strong', null, 'Identification. '), 'It reads what each service announces (its banner, and its certificate when it speaks TLS) and matches it against built-in fingerprints to name the product and version.'),
        h('li', null, h('strong', null, 'Safe checks. '), 'It looks for common weaknesses such as Telnet, FTP without TLS, old TLS versions, expired certificates and an exposed Docker API. Two checks send one harmless request (Redis without a password, HTTP TRACE); Passive scans skip them.'),
        h('li', null, h('strong', null, 'Known vulnerabilities. '), 'The product and version are looked up in the National Vulnerability Database. When the banner names a distribution build that may carry a backported fix, the finding says "Version only".'),
        h('li', null, h('strong', null, 'Signing in (optional). '), 'With a saved login, Vigil signs in over SSH or WinRM, runs read-only commands to list installed packages and updates, and compares them with the vendors\' advisories.'),
        h('li', null, h('strong', null, 'Ranking. '), 'Each finding is weighed with CISA\'s Known Exploited Vulnerabilities list and FIRST\'s EPSS, the chance of exploitation in the next 30 days, into a risk score from 0 to 100.'),
        h('li', null, h('strong', null, 'Tracking. '), 'Findings are compared with earlier scans. A finding is marked fixed only when a later scan looked for it again in the same way and did not find it.')),
      h('p', null, 'Vigil never exploits a weakness, never guesses passwords and never changes anything on the hosts it scans.')));
}

// ---------------------------------------------------------------- start

$('#signout').addEventListener('click', signOut);
window.addEventListener('hashchange', () => route());
route();
