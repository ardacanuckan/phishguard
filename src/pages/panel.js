import { t, describe } from '../lib/messages.js';
import { analyzeFile } from '../lib/file-analyzer.js';
import { analyzeUrl } from '../lib/url-analyzer.js';
import { loadSettings, makeCtx } from '../lib/settings.js';

const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...children) => {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.filter(Boolean));
  return node;
};
const MAX_BYTES = 50 * 1024 * 1024;

$('title').textContent = t('panel.title');
$('drop-text').textContent = t('panel.drop');
$('drop-hint').textContent = t('panel.drop_hint');
$('clear').textContent = t('panel.clear');
$('empty').textContent = t('panel.empty');

let manual = []; // files dropped into the panel (kept only while it is open)
let downloads = [];

const fmtSize = (n) => (n == null ? '' : n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);
const STATUS_TEXT = { blocked: 'panel.paused', released: 'panel.resumed', cancelled: 'panel.cancelled', removed: 'panel.removed', completed: 'panel.completed' };

function card(scan) {
  if (scan.status === 'scanning') {
    return el('div', { className: 'scan' }, el('div', { className: 'name' }, scan.name), el('div', { className: 'state' }, el('span', { className: 'spinner' }), t('panel.scanning')));
  }
  const level = scan.level || 'clean';
  const node = el('div', { className: 'scan ' + level });
  node.dataset.level = level;
  node.append(
    el('div', { className: 'top' }, el('div', { className: 'name' }, scan.name), el('span', { className: 'pill ' + level }, t('panel.' + level))),
    el('div', { className: 'meta muted' }, [scan.type, fmtSize(scan.size), scan.source ? `${t('panel.from')} ${scan.source}` : ''].filter(Boolean).join(' · ')),
  );
  if (scan.reasons?.length) node.append(el('ul', { className: 'reasons' }, ...scan.reasons.map((r) => el('li', {}, r.text))));
  if (level === 'clean') node.append(el('div', { className: 'meta muted' }, t('panel.clean_note')));
  if (scan.partial) node.append(el('div', { className: 'meta muted' }, t('panel.partial')));
  if (STATUS_TEXT[scan.status]) node.append(el('div', { className: 'state' }, t(STATUS_TEXT[scan.status])));

  const act = (action) => () => chrome.runtime.sendMessage({ type: 'pg:downloadAction', scanId: scan.id, action });
  if (scan.status === 'blocked' && scan.canRetry) {
    node.append(el('div', { className: 'row' }, el('button', { onclick: act('allow') }, t('panel.keep'))));
  } else if (scan.status === 'completed' && level !== 'clean') {
    node.append(el('div', { className: 'row' }, el('button', { className: 'danger', onclick: act('delete') }, t('panel.delete'))));
  }
  const extra = el('details', {}, el('summary', {}, 'SHA-256'));
  if (scan.sha256) extra.append(el('code', {}, scan.sha256));
  if (scan.urls?.length) extra.append(el('div', { className: 'muted', style: 'margin-top:6px' }, t('panel.links')), ...scan.urls.map((u) => el('div', {}, el('code', {}, u))));
  if (scan.sha256 || scan.urls?.length) node.append(extra);
  return node;
}

function render() {
  const all = [...manual, ...downloads].sort((a, b) => b.ts - a.ts);
  $('list').replaceChildren(...all.map(card));
  $('empty').hidden = all.length > 0;
}

async function loadDownloads() {
  downloads = (await chrome.storage.session.get('scans')).scans || [];
  render();
}
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'session' && changes.scans) loadDownloads();
});

async function scanLocal(file) {
  const scan = { id: 'local-' + crypto.randomUUID(), ts: Date.now(), name: file.name, status: 'scanning' };
  manual.unshift(scan);
  render();
  try {
    const ctx = makeCtx(await loadSettings());
    const meta = { name: file.name, mime: file.type };
    const bytes = new Uint8Array(await file.slice(0, MAX_BYTES).arrayBuffer());
    const result = await analyzeFile(bytes, meta, { analyzeUrl: (u) => analyzeUrl(u, ctx) });
    if (file.size > MAX_BYTES) {
      result.partial = true;
      result.findings.push({ code: 'file.too_large', weight: 0, params: { limit: MAX_BYTES / 1048576 } });
    }
    Object.assign(scan, {
      status: 'local', level: result.level, type: result.type, size: file.size, sha256: result.sha256, partial: result.partial,
      reasons: result.findings.map((f) => ({ text: describe(f), weight: f.weight })), urls: (result.urls || []).slice(0, 20),
    });
  } catch (e) {
    Object.assign(scan, { status: 'local', level: 'caution', reasons: [{ text: 'The file could not be analysed: ' + e.message }] });
  }
  render();
}

const drop = $('drop');
drop.addEventListener('click', () => $('file').click());
drop.addEventListener('keydown', (e) => (e.key === 'Enter' || e.key === ' ') && $('file').click());
$('file').addEventListener('change', (e) => {
  [...e.target.files].forEach(scanLocal);
  e.target.value = '';
});
for (const type of ['dragenter', 'dragover']) {
  document.addEventListener(type, (e) => {
    e.preventDefault();
    drop.classList.add('over');
  });
}
document.addEventListener('dragleave', () => drop.classList.remove('over'));
document.addEventListener('drop', (e) => {
  e.preventDefault();
  drop.classList.remove('over');
  [...(e.dataTransfer?.files || [])].forEach(scanLocal);
});
$('clear').addEventListener('click', async () => {
  manual = [];
  const keep = downloads.filter((s) => s.status === 'scanning');
  await chrome.storage.session.set({ scans: keep });
  loadDownloads();
});
loadDownloads();
