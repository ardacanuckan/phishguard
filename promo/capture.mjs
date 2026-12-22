// Captures sharp (2x) screenshots of the demo scenarios for the promo video.
// Needs the demo site on port 8377 (npm run demo, or npm run site).
import { launch } from '../scripts/browser.mjs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { writeFileSync } from 'node:fs';

const OUT = fileURLToPath(new URL('./shots/', import.meta.url));
const site = (host, path) => `http://${host}:8377${path}`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const { context, worker } = await launch({ headless: true });
const sessions = new Map();

async function open(url, w = 1280, h = 800) {
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: 2, mobile: false });
  await page.goto(url, { waitUntil: 'commit' }).catch(() => {});
  sessions.set(page, cdp);
  return page;
}
// Playwright's own screenshot ignores the 2x override, so capture through the protocol.
const snap = async (page, name) => {
  const { data } = await sessions.get(page).send('Page.captureScreenshot', { format: 'png' });
  writeFileSync(join(OUT, name + '.png'), Buffer.from(data, 'base64'));
};

try {
  let p = await open(site('webmail.localhost', '/mail.html'));
  await sleep(3500);
  await snap(p, 'mail');
  console.log('mail boxes', JSON.stringify(await p.evaluate(() => [...document.querySelectorAll('a[data-phishguard]')].map((a) => { const r = a.getBoundingClientRect(); return [a.id, a.dataset.phishguard, Math.round(r.x), Math.round(r.y), Math.round(r.width)]; }))));
  await p.close();

  p = await open('http://127.0.0.1:8377/ms-login.html');
  await sleep(1500);
  await snap(p, 'clone');
  await p.close();

  for (const [name, host, path] of [['blocked-homograph', 'nеtflіх.localhost', '/ms-login.html'], ['blocked-clone', 'sharedocs-portal.localhost', '/ms-login.html']]) {
    p = await open(site(host, path));
    await p.waitForURL((u) => u.href.includes('blocked.html'), { timeout: 8000 });
    await p.waitForSelector('#reasons li');
    await sleep(600);
    await snap(p, name);
    await p.close();
  }

  p = await open(site('new-vendor-portal.localhost', '/plain-login.html'));
  await sleep(2500);
  await snap(p, 'login-plain');
  await p.click('input[type=password]');
  await sleep(1800);
  await snap(p, 'lock');
  await p.close();

  p = await open(site('verify-human-check.localhost', '/clickfix.html'));
  await sleep(800);
  await snap(p, 'clickfix-before');
  await p.click('#robot');
  await sleep(1500);
  await snap(p, 'clickfix');
  await p.close();

  p = await open(site('files.localhost', '/downloads.html'));
  await sleep(800);
  await snap(p, 'downloads');
  for (const f of ['Quarterly_Report_2026.pdf', 'Invoice_8841.pdf', 'Invoice_2026.pdf.exe']) {
    await p.click(`a[href$="${f}"]`).catch((e) => console.log('no link', f));
    await sleep(2500);
  }
  await sleep(2000);
  const panel = context.pages().find((x) => x.url().includes('panel.html'));
  if (panel) {
    const cdp = await context.newCDPSession(panel);
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 440, height: 800, deviceScaleFactor: 2, mobile: false });
    sessions.set(panel, cdp);
    // Playwright's download handling saves files itself; show the state a normal browser reaches
    // (verified by scripts/e2e-downloads.mjs): risky files are stopped before they are saved.
    await worker.evaluate(async () => {
      const { scans = [] } = await chrome.storage.session.get('scans');
      for (const s of scans) if (s.level !== 'clean') Object.assign(s, { status: 'blocked', canRetry: true });
      await chrome.storage.session.set({ scans });
    });
    await panel.reload();
    await sleep(1000);
    await snap(panel, 'panel');
  } else console.log('no panel window');
  console.log((await worker.evaluate(() => chrome.storage.session.get('scans'))).scans?.map((s) => `${s.name} ${s.level} ${s.status}`));
} finally {
  await context.close();
}
