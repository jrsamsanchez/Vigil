// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0
// Vigil website: theme switch, nav, product tour, install tabs, copy buttons,
// the hero's floor of hosts and reveal-on-scroll. No dependencies. Adapted from
// Signalith's site/assets/site.js, so both websites behave the same.
'use strict';

const root = document.documentElement;
const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;

// Theme -----------------------------------------------------------------------
function currentTheme() {
  return root.dataset.theme || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
}
document.querySelectorAll('[data-theme-toggle]').forEach((b) => b.addEventListener('click', () => {
  const next = currentTheme() === 'dark' ? 'light' : 'dark';
  root.dataset.theme = next;
  try { localStorage.setItem('vigil.theme', next); } catch (_) { /* ignore */ }
}));

// Nav: solid once scrolled past the top, menu on phones ----------------------
const nav = document.querySelector('[data-nav]');
const menuBtn = document.querySelector('[data-menu]');
const mobile = document.getElementById('mobile-nav');
const onScroll = () => nav.classList.toggle('is-scrolled', scrollY > 24);
addEventListener('scroll', onScroll, { passive: true });
onScroll();
function setMenu(open) {
  mobile.hidden = !open;
  menuBtn.setAttribute('aria-expanded', String(open));
  nav.classList.toggle('is-open', open);
}
menuBtn.addEventListener('click', () => setMenu(mobile.hidden));
mobile.addEventListener('click', (e) => { if (e.target.closest('a')) setMenu(false); });
addEventListener('keydown', (e) => { if (e.key === 'Escape' && !mobile.hidden) { setMenu(false); menuBtn.focus(); } });

// Nav: mark the link of the section on screen ----------------------------------
const spy = new Map();
document.querySelectorAll('.nav__links a[href^="#"]').forEach((a) => {
  const sec = document.getElementById(a.getAttribute('href').slice(1));
  if (sec) spy.set(sec, a);
});
if ('IntersectionObserver' in window && spy.size) {
  const seen = new Set();
  const mark = () => {
    // the last section in page order that crosses the middle band of the window
    let on = null;
    spy.forEach((a, sec) => { if (seen.has(sec)) on = a; });
    spy.forEach((a) => { if (a === on) a.setAttribute('aria-current', 'true'); else a.removeAttribute('aria-current'); });
  };
  const so = new IntersectionObserver((entries) => {
    entries.forEach((e) => { if (e.isIntersecting) seen.add(e.target); else seen.delete(e.target); });
    mark();
  }, { rootMargin: '-45% 0px -45% 0px' });
  spy.forEach((a, sec) => so.observe(sec));
}

// Tabs (shared by the tour and the install steps) -----------------------------
function tabs(list, onSelect) {
  const items = [...list.querySelectorAll('[role="tab"]')];
  const select = (tab, focus) => {
    items.forEach((t) => {
      const on = t === tab;
      t.setAttribute('aria-selected', String(on));
      t.tabIndex = on ? 0 : -1;
    });
    if (focus) tab.focus();
    if (list.scrollWidth > list.clientWidth) list.scrollTo({ left: tab.offsetLeft - (list.clientWidth - tab.offsetWidth) / 2, behavior: reduced ? 'auto' : 'smooth' });
    onSelect(tab);
  };
  items.forEach((t, i) => {
    t.addEventListener('click', () => select(t));
    t.addEventListener('keydown', (e) => {
      const d = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
      if (d) { e.preventDefault(); select(items[(i + d + items.length) % items.length], true); }
      if (e.key === 'Home') { e.preventDefault(); select(items[0], true); }
      if (e.key === 'End') { e.preventDefault(); select(items[items.length - 1], true); }
    });
  });
}

const tourList = document.querySelector('.tour__tabs');
const tourImg = document.querySelector('[data-tour-img]');
const tourCap = document.querySelector('[data-tour-cap]');
const tourPanel = document.getElementById('p-tour');
const alts = {
  findings: 'The Vigil Findings page: findings ranked by risk, known exploited first, with the inspector open on a critical Apache HTTP Server CVE.',
  hosts: 'The Vigil Hosts page: every host with open ports, its open findings, known exploited count and highest risk.',
  scans: 'The Vigil Scans page: the new scan form with saved logins to sign in with, and the scan history.',
  scope: 'The Vigil Scope page: the networks and domains Vigil may scan.',
  logins: 'The Vigil Logins page: saved SSH and WinRM logins for credentialed scans, encrypted on the server.',
  status: 'The Vigil Status page: the vulnerability data sources (NVD, CISA KEV, EPSS, Microsoft and distribution advisories) and when each was updated.',
  signin: 'The Vigil sign-in page.',
};
// warm the cache so switching is instant
if (tourList) addEventListener('load', () => Object.keys(alts).forEach((k) => { const i = new Image(); i.src = `assets/shots/${k}.webp`; }));
if (tourList) tabs(tourList, (tab) => {
  const k = tab.dataset.shot;
  tourPanel.setAttribute('aria-labelledby', tab.id);
  tourCap.textContent = tab.dataset.cap;
  tourImg.classList.add('is-loading');
  const done = () => tourImg.classList.remove('is-loading');
  tourImg.addEventListener('load', done, { once: true });
  tourImg.srcset = `assets/shots/${k}-720.webp 720w, assets/shots/${k}.webp 1440w`;
  tourImg.src = `assets/shots/${k}.webp`;
  tourImg.alt = alts[k];
  if (tourImg.complete) done();
});

const startList = document.querySelector('.start__tabs');
if (startList) tabs(startList, (tab) => {
  document.querySelectorAll('.start__panel').forEach((p) => { p.hidden = p.id !== tab.getAttribute('aria-controls'); });
});

// Copy buttons ------------------------------------------------------------------
document.querySelectorAll('.copy').forEach((b) => b.addEventListener('click', async () => {
  const text = b.parentElement.querySelector('code').innerText;
  try {
    await navigator.clipboard.writeText(text);
  } catch (_) {
    const r = document.createRange(); r.selectNodeContents(b.parentElement.querySelector('code'));
    const s = getSelection(); s.removeAllRanges(); s.addRange(r); return;
  }
  const use = b.querySelector('use');
  const label = b.dataset.label || (b.dataset.label = b.getAttribute('aria-label'));
  b.classList.add('is-done'); use.setAttribute('href', '#i-check'); b.setAttribute('aria-label', 'Copied');
  setTimeout(() => { b.classList.remove('is-done'); use.setAttribute('href', '#i-copy'); b.setAttribute('aria-label', label); }, 1600);
}));

// Hero floor: a row of quiet hosts with one lit bar, the finding to fix first ----------------
const floor = document.querySelector('[data-floor]');
if (floor) {
  const n = 56, lit = 28;
  const bars = [];
  for (let i = 0; i < n; i++) {
    const b = document.createElement('i');
    if (i === lit) b.className = 'lit';
    b.style.setProperty('--h', i === lit ? '100%' : `${18 + Math.round(Math.random() * 38)}%`);
    floor.appendChild(b); bars.push(b);
  }
  if (!reduced) {
    setInterval(() => {
      if (document.hidden) return;
      for (let k = 0; k < 6; k++) {
        const i = Math.floor(Math.random() * n);
        if (i !== lit) bars[i].style.setProperty('--h', `${18 + Math.round(Math.random() * 38)}%`);
      }
    }, 900);
  }
}

// Reveal on scroll ------------------------------------------------------------
const revealables = document.querySelectorAll('.section__head, .card, .soon__item, .split > *, .flow, .built, .start, .facts__in > div, .mod-row, .learn-teaser');
if ('IntersectionObserver' in window && !reduced) {
  const io = new IntersectionObserver((entries) => entries.forEach((e) => {
    if (e.isIntersecting) { e.target.classList.add('is-in'); io.unobserve(e.target); }
  }), { rootMargin: '0px 0px -8% 0px' });
  revealables.forEach((el, i) => {
    el.setAttribute('data-reveal', '');
    if (el.classList.contains('card')) el.style.transitionDelay = `${(i % 3) * 70}ms`;
    io.observe(el);
  });
}
