// SPDX-License-Identifier: MIT
// RegWatch web UI. Data is only ever inserted with textContent.
'use strict';

const $ = (id) => document.getElementById(id);

function el(tag, attrs, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') n.className = v;
    else if (k === 'text') n.textContent = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else if (k in n && typeof v !== 'string') n[k] = v;
    else n.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return n;
}

async function api(method, path, body) {
  const opt = { method, headers: { Accept: 'application/json' }, cache: 'no-store' };
  if (body !== undefined) {
    opt.headers['Content-Type'] = 'application/json';
    opt.body = JSON.stringify(body);
  }
  const res = await fetch(path, opt);
  let data = null;
  try { data = await res.json(); } catch (e) { /* not JSON */ }
  if (!res.ok) {
    const err = new Error((data && data.error) || res.status + ' ' + res.statusText);
    err.status = res.status;
    err.field = data && data.field;
    throw err;
  }
  return data;
}

// ---- formatting -----------------------------------------------------------

const pad = (n) => String(n).padStart(2, '0');
function when(iso) {
  if (!iso || iso.startsWith('0001-')) return '-';
  const d = new Date(iso);
  return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
}
function ago(iso, now) {
  if (!iso || iso.startsWith('0001-')) return '-';
  let s = Math.max(0, Math.round(((now || Date.now()) - new Date(iso)) / 1000));
  if (s < 60) return s + ' s';
  if (s < 3600) return Math.round(s / 60) + ' min';
  if (s < 86400) return (s / 3600).toFixed(1).replace(/\.0$/, '') + ' h';
  return Math.round(s / 86400) + ' d';
}
const base = (p) => (p || '').split(/[\\/]/).pop();

// ---- theme ----------------------------------------------------------------

function setupTheme() {
  const btn = $('theme-button');
  const menu = $('theme-options');
  const names = { auto: 'Auto', light: 'Light', dark: 'Dark' };
  const show = () => {
    const t = document.documentElement.getAttribute('data-theme') || 'auto';
    $('theme-label').textContent = names[t];
    for (const b of menu.querySelectorAll('button')) {
      b.setAttribute('role', 'menuitemradio');
      b.setAttribute('aria-checked', String(b.dataset.themeChoice === t));
    }
  };
  btn.addEventListener('click', (e) => {
    e.stopPropagation();
    menu.hidden = !menu.hidden;
    btn.setAttribute('aria-expanded', String(!menu.hidden));
  });
  menu.addEventListener('click', (e) => {
    const t = e.target.dataset.themeChoice;
    if (!t) return;
    document.documentElement.setAttribute('data-theme', t);
    try { localStorage.setItem('regwatch-theme', t); } catch (err) { /* storage blocked */ }
    menu.hidden = true;
    show();
  });
  document.addEventListener('click', () => { menu.hidden = true; btn.setAttribute('aria-expanded', 'false'); });
  show();
}

// ---- navigation -----------------------------------------------------------

const pages = ['overview', 'reports', 'log', 'session', 'detection', 'noise', 'folders'];
function route() {
  let p = location.hash.slice(1);
  if (!pages.includes(p)) p = 'overview';
  for (const id of pages) $('page-' + id).hidden = id !== p;
  for (const a of document.querySelectorAll('.side nav a')) a.classList.toggle('active', a.dataset.page === p);
  if (p === 'log') loadLog();
  if (p === 'reports') loadReports();
}

// ---- status and reports ---------------------------------------------------

let status = null;
let reportList = [];

function trend(id, cls, text) {
  const n = $(id);
  n.className = 'trend ' + cls;
  n.textContent = text;
}

function secs(x) {
  return x < 60 ? x.toFixed(1) + ' s' : Math.floor(x / 60) + ' min ' + Math.round(x % 60) + ' s';
}

function fact(dl, label, value) {
  dl.append(el('dt', { text: label }), el('dd', {}, value));
}

function renderStatus() {
  const s = status;
  const now = new Date(s.now).getTime();
  const dot = $('status-dot');
  let text;
  if (!s.healthy) { dot.className = 'dot bad'; text = 'Problem: ' + s.health_reason; }
  else if (s.active_session) { dot.className = 'dot warn'; text = 'Monitoring an install'; }
  else { dot.className = 'dot good'; text = 'Watching for installs'; }
  $('status-text').textContent = text;
  $('top-updated').textContent = 'Updated ' + new Date().toLocaleTimeString();
  $('side-version').textContent = 'regwatch ' + s.version + (s.commit ? ' (' + s.commit.slice(0, 7) + ')' : '');

  const banner = $('health-banner');
  banner.hidden = s.healthy;
  banner.textContent = s.healthy ? '' : 'The watcher is not healthy: ' + s.health_reason + '. See the log.';

  $('kpi-state').textContent = !s.healthy ? 'Problem' : s.active_session ? 'Session running' : 'Watching';
  if (!s.healthy) trend('kpi-state-trend', 'bad', 'needs attention');
  else trend('kpi-state-trend', 'good', 'up ' + ago(s.started, now));

  $('kpi-reports').textContent = s.stored_reports;
  const day = reportList.filter((r) => now - new Date(r.started) < 86400e3).length;
  trend('kpi-reports-trend', day ? 'good' : 'flat', day ? '↑ ' + day + ' in 24 h' : 'none in 24 h');

  $('kpi-sessions').textContent = s.sessions;
  trend('kpi-sessions-trend', 'flat', s.process_starts + ' process starts seen');

  $('kpi-errors').textContent = s.errors;
  if (s.errors) trend('kpi-errors-trend', 'bad', '↑ last ' + ago(s.last_error_at, now) + ' ago');
  else trend('kpi-errors-trend', 'good', 'none');

  const act = $('active-session');
  act.replaceChildren();
  if (s.active_session) {
    fact(act, 'Session', s.active_session);
    fact(act, 'Rule', s.active_rule || '-');
    fact(act, 'Running for', ago(s.active_since, now));
    fact(act, 'Processes', String(s.active_processes));
  } else {
    act.append(el('dt', { text: 'None' }), el('dd', { class: 'muted', text: 'The next install starts one.' }));
  }
  if (s.settings_pending) fact(act, 'Settings', 'saved, applied when the session ends');

  const svc = $('service-facts');
  svc.replaceChildren();
  fact(svc, 'Version', s.version + (s.commit ? ' (' + s.commit.slice(0, 12) + ')' : ''));
  fact(svc, 'Mode', s.mode || '-');
  fact(svc, 'Started', when(s.started));
  fact(svc, 'Reports in', el('span', { class: 'image', text: s.report_dir }));
  fact(svc, 'Settings', s.settings_file ? el('span', { class: 'image', text: s.settings_file }) : 'not saved (memory only)');
  if (s.folder_warm_up_running) fact(svc, 'Folder warm-up', 'running');
  else if (s.last_folder_warm_up_at) {
    fact(svc, 'Folder warm-up', ago(s.last_folder_warm_up_at, now) + ' ago: ' +
      s.last_folder_warm_up_folders.toLocaleString() + ' folders in ' + secs(s.last_folder_warm_up_seconds));
  }
  if (s.last_error) fact(svc, 'Last error', el('span', { class: 'image', text: s.last_error }));
  $('nav-reports').textContent = s.stored_reports;
}

function chips(r) {
  const s = r.summary;
  const c = [];
  if (s.keys_added) c.push(el('span', { class: 'chip add', title: 'keys added', text: '+' + s.keys_added + ' keys' }));
  if (s.values_added) c.push(el('span', { class: 'chip add', title: 'values added', text: '+' + s.values_added + ' values' }));
  if (s.values_changed) c.push(el('span', { class: 'chip chg', title: 'values changed', text: '~' + s.values_changed }));
  if (s.keys_deleted + s.values_deleted) c.push(el('span', { class: 'chip del', title: 'keys and values deleted', text: '−' + (s.keys_deleted + s.values_deleted) }));
  const f = r.folders;
  if (f && f.added) c.push(el('span', { class: 'chip add', title: 'new folders (cleanup.ps1 removes them)', text: '+' + f.added + (f.added === 1 ? ' folder' : ' folders') }));
  if (f && f.deleted) c.push(el('span', { class: 'chip del', title: 'deleted folders', text: '−' + f.deleted + (f.deleted === 1 ? ' folder' : ' folders') }));
  if (!c.length) c.push(el('span', { class: 'chip off', text: 'no changes' }));
  return el('div', { class: 'chips' }, c);
}

function reportLinks(r) {
  const p = '/reports/' + encodeURIComponent(r.id) + '/';
  return el('div', { class: 'links' },
    el('a', { href: p + 'report.html', target: '_blank', rel: 'noopener', text: 'Open' }),
    el('a', { href: p + 'report.json', target: '_blank', rel: 'noopener', text: 'JSON' }),
    el('a', { href: p + 'undo.reg', text: 'undo.reg' }),
    r.folders && el('a', { href: p + 'cleanup.ps1', text: 'cleanup.ps1' }));
}

function reportTable(list, full) {
  if (!list.length) return el('div', { class: 'empty', text: 'No reports yet. Run an installer and it shows up here.' });
  const head = el('tr', {}, el('th', { text: 'Started' }), el('th', { text: 'Installer' }), el('th', { text: 'Rule' }),
    el('th', { text: 'Changes' }), full && el('th', { class: 'num', text: 'Filtered' }), full && el('th', { class: 'num', text: 'Warnings' }), el('th', { text: '' }));
  const rows = list.map((r) => el('tr', {},
    el('td', { class: 'when', text: when(r.started) }),
    el('td', { class: 'image', title: r.root || '', text: base(r.root) || '-' }),
    el('td', { class: 'rule-col', text: r.rule || 'manual' }),
    el('td', { class: 'chips-col' }, chips(r)),
    full && el('td', { class: 'num', text: r.filtered }),
    full && el('td', { class: 'num', text: r.warnings }),
    el('td', { class: 'links-col' }, reportLinks(r))));
  return el('table', { class: 'reports' }, el('thead', {}, head), el('tbody', {}, rows));
}

async function loadReports() {
  try {
    const d = await api('GET', '/api/reports');
    reportList = d.reports || [];
    $('latest-reports').replaceChildren(reportTable(reportList.slice(0, 5), false));
    $('report-table').replaceChildren(reportTable(reportList, true));
  } catch (e) {
    $('report-table').replaceChildren(el('div', { class: 'empty', text: 'Could not load reports: ' + e.message }));
  }
}

async function loadStatus() {
  try {
    const before = status && status.reports;
    status = await api('GET', '/api/status');
    if (before !== undefined && before !== status.reports) await loadReports();
    renderStatus();
  } catch (e) {
    $('status-dot').className = 'dot bad';
    $('status-text').textContent = 'Service not reachable';
  }
}

async function loadLog() {
  try {
    const d = await api('GET', '/api/log');
    const pre = $('log-lines');
    pre.replaceChildren(...d.lines.slice().reverse().map((l) => el('div', { class: /error|failed|FAILED/.test(l.text) ? 'e' : '' },
      el('span', { class: 't', text: when(l.time) + ':' + pad(new Date(l.time).getSeconds()) + '  ' }), l.text)));
    if (!d.lines.length) pre.textContent = 'No log lines yet.';
  } catch (e) { /* shown by the status line */ }
}

// ---- settings -------------------------------------------------------------

let saved = null; // {revision, settings}
let draft = null;

const clone = (o) => JSON.parse(JSON.stringify(o));
const dirty = () => saved && JSON.stringify(saved.settings) !== JSON.stringify(draft);

function updateSavebar(msg, cls) {
  const bar = $('savebar');
  bar.hidden = !dirty() && !msg;
  bar.className = 'savebar' + (cls ? ' ' + cls : '');
  $('save-msg').textContent = msg || 'Unsaved changes';
  $('save').disabled = !dirty();
  $('discard').disabled = !dirty();
}

function changed() {
  for (const n of document.querySelectorAll('.invalid')) n.classList.remove('invalid');
  updateSavebar();
}

function renderSessionForm() {
  for (const r of document.querySelectorAll('input[name=end_when]')) r.checked = r.value === draft.end_when;
  $('f-grace').value = draft.grace;
  $('f-max').value = draft.max_duration;
  $('f-retention').value = draft.retention_days;
  $('f-keep').checked = draft.keep_hives;
  $('f-reglog').checked = draft.registry_log;
}

function bindSessionForm() {
  for (const r of document.querySelectorAll('input[name=end_when]')) {
    r.addEventListener('change', () => { draft.end_when = r.value; changed(); });
  }
  $('f-grace').addEventListener('input', (e) => { draft.grace = e.target.value.trim(); changed(); });
  $('f-max').addEventListener('input', (e) => { draft.max_duration = e.target.value.trim(); changed(); });
  $('f-retention').addEventListener('input', (e) => { draft.retention_days = Math.trunc(Number(e.target.value)); changed(); });
  $('f-keep').addEventListener('change', (e) => { draft.keep_hives = e.target.checked; changed(); });
  $('f-reglog').addEventListener('change', (e) => { draft.registry_log = e.target.checked; changed(); });
}

function moveButtons(list, i, rerender) {
  const mv = (d) => () => {
    const j = i + d;
    [list[i], list[j]] = [list[j], list[i]];
    rerender();
    changed();
  };
  return el('div', { class: 'ops' },
    el('button', { type: 'button', class: 'btn icon', title: 'Move up', 'aria-label': 'Move up', disabled: i === 0, onclick: mv(-1), text: '↑' }),
    el('button', { type: 'button', class: 'btn icon', title: 'Move down', 'aria-label': 'Move down', disabled: i === list.length - 1, onclick: mv(1), text: '↓' }),
    el('button', { type: 'button', class: 'btn icon', title: 'Delete rule', 'aria-label': 'Delete rule', onclick: () => { list.splice(i, 1); rerender(); changed(); }, text: '✕' }));
}

function textInput(obj, key, placeholder, label) {
  return el('input', { type: 'text', name: key, value: obj[key] || '', placeholder, spellcheck: 'false', 'aria-label': label,
    oninput: (e) => { obj[key] = e.target.value; changed(); } });
}

function renderDetection() {
  const box = $('detection-rules');
  const rules = draft.detection_rules;
  const head = el('div', { class: 'rule detect head' }, el('span', { text: 'On' }), el('span', { text: 'Name' }), el('span', { text: 'Action' }),
    el('span', { text: 'Image' }), el('span', { text: 'Command line (regexp)' }), el('span', { text: 'Parent' }), el('span', { text: '' }));
  const rows = rules.map((r, i) => {
    const sel = el('select', { name: 'action', 'aria-label': 'Action', class: 'act-' + r.action,
      onchange: (e) => { r.action = e.target.value; e.target.className = 'act-' + r.action; changed(); } },
    ['track', 'join', 'ignore'].map((a) => el('option', { value: a, selected: r.action === a, text: a })));
    const row = el('div', { class: 'rule detect' + (r.enabled ? '' : ' disabled'), 'data-index': i },
      el('input', { type: 'checkbox', checked: r.enabled, title: 'Enabled', 'aria-label': 'Enabled',
        onchange: (e) => { r.enabled = e.target.checked; row.classList.toggle('disabled', !r.enabled); changed(); } }),
      textInput(r, 'name', 'name', 'Name'), sel, textInput(r, 'image', 'setup*.exe', 'Image pattern'),
      textInput(r, 'command_line', 'any', 'Command line regexp'), textInput(r, 'parent', 'any', 'Parent pattern'),
      moveButtons(rules, i, renderDetection));
    return row;
  });
  box.replaceChildren(head, ...rows);
  $('nav-detection').textContent = rules.filter((r) => r.enabled).length;
}

function renderNoise() {
  const box = $('noise-rules');
  const rules = draft.noise_rules;
  const head = el('div', { class: 'rule noise head' }, el('span', { text: 'Name' }), el('span', { text: 'Key pattern' }),
    el('span', { text: 'Value pattern' }), el('span', { text: '' }));
  box.replaceChildren(head, ...rules.map((r, i) => el('div', { class: 'rule noise', 'data-index': i },
    textInput(r, 'name', 'name', 'Name'), textInput(r, 'key', 'HKLM\\SOFTWARE\\**\\Cache', 'Key pattern'),
    textInput(r, 'value', 'any value', 'Value pattern'), moveButtons(rules, i, renderNoise))));
  $('nav-noise').textContent = rules.length;
}

function lines(v) { return v.split('\n').map((l) => l.trim()).filter((l) => l); }

function renderFolderForm() {
  const f = draft.folders;
  $('f-folders').checked = f.enabled;
  $('f-folder-roots').value = (f.roots || []).join('\n');
  $('f-folder-exclude').value = (f.exclude || []).join('\n');
  $('f-folder-limit').value = f.limit;
  $('f-folder-warm').value = f.warm_up;
  $('f-folder-log').checked = f.log;
  $('nav-folders').textContent = f.enabled ? 'on' : 'off';
}

function bindFolderForm() {
  $('f-folders').addEventListener('change', (e) => { draft.folders.enabled = e.target.checked; $('nav-folders').textContent = e.target.checked ? 'on' : 'off'; changed(); });
  $('f-folder-roots').addEventListener('input', (e) => { draft.folders.roots = lines(e.target.value); changed(); });
  $('f-folder-exclude').addEventListener('input', (e) => { draft.folders.exclude = lines(e.target.value); changed(); });
  $('f-folder-limit').addEventListener('input', (e) => { draft.folders.limit = e.target.value.trim(); changed(); });
  $('f-folder-warm').addEventListener('input', (e) => { draft.folders.warm_up = e.target.value.trim(); changed(); });
  $('f-folder-log').addEventListener('change', (e) => { draft.folders.log = e.target.checked; changed(); });
}

function renderFolderNoise() {
  const box = $('folder-noise-rules');
  const rules = draft.folder_noise_rules;
  const head = el('div', { class: 'rule fnoise head' }, el('span', { text: 'Name' }), el('span', { text: 'Folder pattern' }), el('span', { text: '' }));
  box.replaceChildren(head, ...rules.map((r, i) => el('div', { class: 'rule fnoise', 'data-index': i },
    textInput(r, 'name', 'name', 'Name'), textInput(r, 'path', '?:\\ProgramData\\Vendor\\Cache\\**', 'Folder pattern'),
    moveButtons(rules, i, renderFolderNoise))));
}

function renderSettings() {
  renderSessionForm();
  renderDetection();
  renderNoise();
  renderFolderForm();
  renderFolderNoise();
  updateSavebar();
}

function markInvalid(field) {
  if (!field) return;
  const lists = { detection_rules: ['detection-rules', 'detection'], noise_rules: ['noise-rules', 'noise'], folder_noise_rules: ['folder-noise-rules', 'folders'] };
  const m = /^(detection_rules|noise_rules|folder_noise_rules)\[(\d+)\]$/.exec(field);
  if (m) {
    const [box, page] = lists[m[1]];
    const row = $(box).querySelector('[data-index="' + m[2] + '"]');
    location.hash = page;
    if (row) { row.classList.add('invalid'); row.scrollIntoView({ block: 'center' }); }
    return;
  }
  const f = document.querySelector('[data-field="' + field + '"]');
  if (f) { f.classList.add('invalid'); location.hash = f.closest('section.page').id.slice('page-'.length); }
}

async function loadSettings() {
  const d = await api('GET', '/api/settings');
  saved = { revision: d.revision, settings: d.settings };
  draft = clone(d.settings);
  renderSettings();
}

async function save() {
  $('save').disabled = true;
  try {
    const d = await api('PUT', '/api/settings', { revision: saved.revision, settings: draft });
    saved = { revision: d.revision, settings: d.settings };
    draft = clone(d.settings);
    renderSettings();
    const pending = status && status.active_session;
    updateSavebar(pending ? 'Saved. Applied when the running session ends.' : 'Saved and applied.', 'ok');
    setTimeout(() => updateSavebar(), 3500);
    loadStatus();
  } catch (e) {
    updateSavebar(e.status === 409 ? 'Someone else changed the settings. Discard to load theirs.' : 'Not saved: ' + e.message, 'error');
    markInvalid(e.field);
    $('save').disabled = false;
  }
}

function setupSettings() {
  bindSessionForm();
  bindFolderForm();
  $('save').addEventListener('click', save);
  $('discard').addEventListener('click', () => loadSettings().catch(() => {}));
  $('reset-defaults').addEventListener('click', async () => {
    draft = await api('GET', '/api/settings/defaults');
    renderSettings();
  });
  $('add-detection').addEventListener('click', () => {
    draft.detection_rules.push({ name: 'new-rule', enabled: true, action: 'track', image: '' });
    renderDetection();
    changed();
    const rows = $('detection-rules').querySelectorAll('input[name=image]');
    rows[rows.length - 1].focus();
  });
  $('add-noise').addEventListener('click', () => {
    draft.noise_rules.push({ name: 'new-rule', key: '' });
    renderNoise();
    changed();
    const rows = $('noise-rules').querySelectorAll('input[name=key]');
    rows[rows.length - 1].focus();
  });
  $('add-folder-noise').addEventListener('click', () => {
    draft.folder_noise_rules.push({ name: 'new-rule', path: '' });
    renderFolderNoise();
    changed();
    const rows = $('folder-noise-rules').querySelectorAll('input[name=path]');
    rows[rows.length - 1].focus();
  });
  window.addEventListener('beforeunload', (e) => { if (dirty()) e.preventDefault(); });
}

// ---- start ----------------------------------------------------------------

document.addEventListener('DOMContentLoaded', async () => {
  setupTheme();
  setupSettings();
  window.addEventListener('hashchange', route);
  route();
  await loadReports();
  await loadStatus();
  loadSettings().catch((e) => updateSavebar('Could not load settings: ' + e.message, 'error'));
  setInterval(loadStatus, 3000);
  setInterval(() => { if (location.hash === '#log') loadLog(); }, 3000);
  setInterval(loadReports, 15000);
});
