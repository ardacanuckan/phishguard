// Download-hold check against a plain Chromium (no automation layer overriding downloads):
// starts the browser itself and talks raw DevTools protocol.
import { spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, existsSync, readdirSync } from 'node:fs';
import { tmpdir, homedir } from 'node:os';
import { join } from 'node:path';
import { startServer, PORT } from '../test-site/server.mjs';
import { EXT_DIR } from './browser.mjs';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const cache = join(homedir(), 'Library/Caches/ms-playwright');
const build = readdirSync(cache).filter((d) => /^chromium-\d+$/.test(d)).sort().reverse()[0];
const exe = process.env.CHROMIUM_PATH || join(cache, build, 'chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing');

const profile = mkdtempSync(join(tmpdir(), 'phishguard-dl-'));
const dlDir = join(profile, 'downloads');
mkdirSync(join(profile, 'Default'), { recursive: true });
mkdirSync(dlDir);
writeFileSync(join(profile, 'Default', 'Preferences'), JSON.stringify({ download: { default_directory: dlDir, prompt_for_download: false }, safebrowsing: { enabled: false }, profile: { default_content_setting_values: { automatic_downloads: 1 } } }));

const DEBUG_PORT = 9377;
const server = await startServer();
const chrome = spawn(exe, [
  `--user-data-dir=${profile}`, `--remote-debugging-port=${DEBUG_PORT}`, '--headless=new', '--no-first-run', '--no-default-browser-check',
  `--disable-extensions-except=${EXT_DIR}`, `--load-extension=${EXT_DIR}`, 'about:blank',
], { stdio: 'ignore' });

let seq = 0;
async function cdp(wsUrl) {
  const ws = new WebSocket(wsUrl);
  await new Promise((res, rej) => ((ws.onopen = res), (ws.onerror = rej)));
  const waiting = new Map();
  ws.onmessage = (e) => {
    const m = JSON.parse(e.data);
    if (m.id && waiting.has(m.id)) waiting.get(m.id)(m);
  };
  const call = (method, params = {}) => new Promise((resolve) => {
    const id = ++seq;
    waiting.set(id, resolve);
    ws.send(JSON.stringify({ id, method, params }));
  });
  const evaluate = async (expression) => (await call('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, userGesture: true })).result?.result?.value;
  return { call, evaluate, close: () => ws.close() };
}
const targets = async () => (await fetch(`http://127.0.0.1:${DEBUG_PORT}/json`)).json();

const results = [];
const check = (name, ok, detail = '') => {
  results.push(ok);
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  — ' + detail : ''}`);
};

try {
  let list = [];
  const ours = (t) => t.type === 'service_worker' && t.url.endsWith('/src/background.js');
  for (let i = 0; i < 40 && !list.some(ours); i++) {
    await sleep(250);
    list = await targets().catch(() => []);
  }
  const sw = await cdp(list.find(ours).webSocketDebuggerUrl);
  const tab = await (await fetch(`http://127.0.0.1:${DEBUG_PORT}/json/new?http://files.localhost:${PORT}/downloads.html`, { method: 'PUT' })).json();
  const page = await cdp(tab.webSocketDebuggerUrl);
  await sleep(1500);

  const scanOf = async (suffix) => {
    for (let i = 0; i < 60; i++) {
      const s = await sw.evaluate(`chrome.storage.session.get('scans').then(r => JSON.stringify((r.scans||[]).find(s => s.url.endsWith(${JSON.stringify(suffix)}) && s.status !== 'scanning') || null))`);
      if (s && s !== 'null') return JSON.parse(s);
      await sleep(250);
    }
    return null;
  };
  const click = (file) => page.evaluate(`document.querySelector('a[href$="${file}"]').click()`);
  const dlState = async (id) => JSON.parse(await sw.evaluate(`chrome.downloads.search({id:${id}}).then(l => JSON.stringify(l[0] ? {state:l[0].state, paused:l[0].paused, exists:l[0].exists} : null))`));

  await click('Quarterly_Report_2026.pdf');
  const good = await scanOf('Quarterly_Report_2026.pdf');
  await sleep(1500);
  check('clean download is scanned and released', good?.level === 'clean' && good?.status === 'released' && existsSync(join(dlDir, 'Quarterly_Report_2026.pdf')), good ? `${good.name}: ${good.level}/${good.status}` : 'no scan');

  await click('Invoice_8841.pdf');
  const bad = await scanOf('Invoice_8841.pdf');
  await sleep(2500);
  const held = bad && (await dlState(bad.downloadId));
  check('dangerous download is stopped and never reaches the folder', bad?.level === 'danger' && bad?.status === 'blocked' && held?.state === 'interrupted' && !existsSync(join(dlDir, 'Invoice_8841.pdf')),
    bad ? `${bad.level}/${bad.status}, chrome state ${JSON.stringify(held)}, folder: ${readdirSync(dlDir).join(', ')}` : 'no scan');

  await click('Invoice_2026.pdf.exe');
  const exeScan = await scanOf('Invoice_2026.pdf.exe');
  await sleep(1000);
  check('double-extension program is stopped under its real name', exeScan?.level === 'danger' && exeScan?.name === 'Invoice_2026.pdf.exe' && !existsSync(join(dlDir, 'Invoice_2026.pdf.exe')), exeScan ? `${exeScan.name}: ${exeScan.reasons[0]?.text}` : 'no scan');

  // "Download anyway" in the scanner window must fetch the file after all.
  const panelTarget = (await targets()).find((t) => t.url.includes('panel.html'));
  if (panelTarget && bad) {
    const panel = await cdp(panelTarget.webSocketDebuggerUrl);
    const cards = await panel.evaluate(`JSON.stringify([...document.querySelectorAll('.scan')].map(c => [c.querySelector('.name').textContent, c.dataset.level, [...c.querySelectorAll('button')].map(b => b.textContent)]))`);
    check('scanner window lists the verdicts', /Invoice_8841\.pdf","danger",\["Download anyway"\]/.test(cards), cards);
    await panel.evaluate(`[...document.querySelectorAll('.scan')].find(c => c.querySelector('.name').textContent === 'Invoice_8841.pdf').querySelector('button').click()`);
    await sleep(2500);
    check('"Download anyway" saves the file', existsSync(join(dlDir, 'Invoice_8841.pdf')), readdirSync(dlDir).join(', '));
  }
  const panels = (await targets()).filter((t) => t.url.includes('panel.html'));
  check('scanner window opened by itself', panels.length === 1, `${panels.length} panel window(s)`);
} catch (e) {
  check('download e2e completed', false, e.stack);
} finally {
  chrome.kill();
  server.close();
}
console.log(`\n${results.filter(Boolean).length}/${results.length} checks passed`);
process.exit(results.every(Boolean) ? 0 : 1);
