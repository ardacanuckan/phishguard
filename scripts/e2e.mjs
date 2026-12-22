// End-to-end check: loads the extension into Chromium and walks through every demo scenario.
import { launch } from './browser.mjs';
import { startServer, PORT } from '../test-site/server.mjs';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const shots = process.env.SHOTS_DIR;
if (shots) mkdirSync(shots, { recursive: true });
const server = await startServer();
const { context, worker, extensionId } = await launch({ headless: process.env.HEADED !== '1' });
const blockedPrefix = `chrome-extension://${extensionId}/src/pages/blocked.html`;
const site = (host, path) => `http://${host}:${PORT}${path}`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const results = [];
const check = (name, ok, detail = '') => {
  results.push({ name, ok });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  — ' + detail : ''}`);
};
const shot = async (page, name) => shots && page.screenshot({ path: join(shots, name + '.png') }).catch(() => {});
const session = () => worker.evaluate(() => chrome.storage.session.get(null));

async function expectBlocked(name, url, brand) {
  const page = await context.newPage();
  await page.goto(url, { waitUntil: 'commit' }).catch(() => {});
  let ok = false;
  try {
    await page.waitForURL((u) => u.href.startsWith(blockedPrefix), { timeout: 8000 });
    await page.waitForSelector('#reasons li', { timeout: 5000 });
    ok = (await page.textContent('#imitates')).includes(brand);
  } catch {}
  check(name, ok, ok ? await page.textContent('#reasons li') : 'ended at ' + page.url());
  await shot(page, name.replace(/\W+/g, '-').toLowerCase());
  await page.close();
}

try {
  await expectBlocked('homograph domain is blocked before load', site('nеtflіх.localhost', '/ms-login.html'), 'Netflix');
  await expectBlocked('embedded real domain is blocked before load', site('login.microsoftonline.com.secure-auth.localhost', '/ms-login.html'), 'Microsoft');
  await expectBlocked('Microsoft sign-in clone is blocked by content', site('sharedocs-portal.localhost', '/ms-login.html'), 'Microsoft');
  await expectBlocked('fake PayPal card form is blocked by content', site('checkout-secure.localhost', '/pay.html'), 'PayPal');
  await expectBlocked('typo domain with login form is blocked', site('netfllix.localhost', '/plain-login.html'), 'Netflix');

  // Caution banner (typo domain, no form): the page must stay, verdict must be "caution".
  {
    const page = await context.newPage();
    await page.goto(site('netfllix.localhost', '/article.html'));
    await sleep(2500);
    const tabs = Object.entries(await session()).filter(([k]) => k.startsWith('tab:')).map(([, v]) => v);
    const v = tabs.find((t) => t.host === 'netfllix.localhost');
    check('typo domain without form shows caution, not a block', page.url().includes('article.html') && v?.level === 'caution', v?.reasons?.[0]);
    await shot(page, 'caution-banner');
    await page.close();
  }
  // Password lock on a site this browser has never used.
  {
    const page = await context.newPage();
    await page.goto(site('new-vendor-portal.localhost', '/plain-login.html'));
    await sleep(2500);
    const knownNow = async () => !!(await worker.evaluate(() => chrome.storage.local.get('known'))).known?.['new-vendor-portal.localhost'];
    // The page tries to swallow the events first; the lock must still win.
    await page.evaluate(() => { for (const t of ['focusin', 'keydown', 'beforeinput']) window.addEventListener(t, (e) => e.stopImmediatePropagation(), true); });
    await page.click('input[type=password]');
    await page.keyboard.type('hunter 2');
    await sleep(300);
    check('password field is held on a never-used site', (await page.inputValue('input[type=password]')) === '' && !(await knownNow()));
    await shot(page, 'password-lock');
    await sleep(1600); // the confirm button unlocks after a short reading delay
    await page.keyboard.press('Tab'); // dialog → "I know this site, continue"
    await page.keyboard.press('Enter');
    await sleep(600);
    await page.click('input[type=password]');
    await page.keyboard.type('hunter2');
    check('typing works after confirming the address', (await page.inputValue('input[type=password]')) === 'hunter2' && (await knownNow()));
    await page.close();
  }
  // Fake "verify you are human" page that copies a hidden command.
  {
    const incidents = async () => ((await worker.evaluate(() => chrome.storage.local.get('incidents'))).incidents || []).filter((i) => i.kind === 'clipboard');
    const page = await context.newPage();
    await page.goto(site('verify-human-check.localhost', '/clickfix.html'));
    await page.click('#robot');
    await sleep(1200);
    const hit = await incidents();
    check('hidden clipboard command is stopped and logged', hit.length === 1 && hit[0].reason.includes('powershell'), hit[0]?.reason);
    await shot(page, 'clickfix');
    await page.close();
    const docs = await context.newPage();
    await docs.goto(site('docs-example.localhost', '/docs.html'));
    await docs.click('#copy');
    await sleep(800);
    check('visible install command on a docs page can still be copied', (await docs.textContent('#state')) === 'copied' && (await incidents()).length === 1);
    await docs.evaluate(() => window.dispatchEvent(new CustomEvent('phishguard:clipboard', { detail: 'powershell -c forged' })));
    await sleep(600);
    check('a page cannot fake a clipboard report', (await incidents()).length === 1);
    await docs.close();
  }
  // Webmail: links and the look-alike sender address.
  {
    const page = await context.newPage();
    await page.goto(site('webmail.localhost', '/mail.html'));
    await sleep(3000);
    const marks = await page.evaluate(() => Object.fromEntries([...document.querySelectorAll('li[id]')].map((li) => [li.id, li.querySelector('a').dataset.phishguard || 'none'])));
    const want = { 'l-homograph': 'danger', 'l-mismatch': 'danger', 'l-embedded': 'danger', 'l-safelink': 'danger', 'l-ok': 'none' };
    check('mail links are classified correctly', JSON.stringify(marks) === JSON.stringify(want), JSON.stringify(marks));
    check('look-alike sender address is highlighted', await page.evaluate(() => CSS.highlights.has('phishguard-mail') && CSS.highlights.get('phishguard-mail').size === 1));
    await page.click('#l-homograph a');
    await sleep(500);
    check('clicking a phishing link does not navigate', page.url().includes('mail.html'));
    await shot(page, 'webmail');
    await page.close();
  }
  await expectBlocked('fake form hidden in a srcdoc frame is blocked', site('doc-viewer-share.localhost', '/srcdoc.html'), 'Microsoft');
  // A fake form embedded from another site: only that frame is blanked, the page around it stays.
  {
    const page = await context.newPage();
    await page.goto(site('teamblog.localhost', '/embed.html'));
    await sleep(3000);
    const frame = page.frames().find((f) => f.url().includes('sharedocs-portal'));
    const gone = frame ? await frame.evaluate(() => document.querySelectorAll('input').length === 0) : false;
    check('embedded fake form is blanked in place', page.url().includes('embed.html') && (await page.isVisible('#keep')) && gone);
    await shot(page, 'embedded-frame');
    await page.close();
  }
  // Ordinary pages stay untouched.
  {
    const page = await context.newPage();
    await page.goto(site('demo.localhost', '/'));
    await sleep(1500);
    check('ordinary page is not blocked', page.url().includes('demo.localhost'));
    await page.close();
  }
  // Scanner panel: drop files in manually.
  {
    const page = await context.newPage();
    await page.goto(`chrome-extension://${extensionId}/src/pages/panel.html`);
    const files = ['Quarterly_Report_2026.pdf', 'Invoice_8841.pdf', 'Payment_Advice.pdf', 'Q4-report.docm', 'Invoice_2026.pdf.exe', 'Payroll_Q4.zip'];
    await page.setInputFiles('#file', files.map((f) => fileURLToPath(new URL('../test-site/files/' + f, import.meta.url))));
    await page.waitForFunction((n) => document.querySelectorAll('.scan[data-level]').length === n, files.length, { timeout: 10000 }).catch(() => {});
    const got = await page.evaluate(() => Object.fromEntries([...document.querySelectorAll('.scan[data-level]')].map((c) => [c.querySelector('.name').textContent, c.dataset.level])));
    const want = { 'Quarterly_Report_2026.pdf': 'clean', 'Invoice_8841.pdf': 'danger', 'Payment_Advice.pdf': 'danger', 'Q4-report.docm': 'danger', 'Invoice_2026.pdf.exe': 'danger', 'Payroll_Q4.zip': 'caution' };
    check('scanner panel rates dropped files', Object.entries(want).every(([k, v]) => got[k] === v), JSON.stringify(got));
    await shot(page, 'panel-manual');
    await page.close();
  }
  // Downloads from a page. (This harness overrides Chromium's download handling, so the
  // "stopped before saving" behaviour is covered separately by scripts/e2e-downloads.mjs.)
  {
    const page = await context.newPage();
    await page.goto(site('files.localhost', '/downloads.html'));
    const waitScan = async (file) => {
      for (let i = 0; i < 40; i++) {
        const s = ((await session()).scans || []).find((x) => x.url.endsWith(file) && x.status !== 'scanning');
        if (s) return s;
        await sleep(250);
      }
      return null;
    };
    await page.click('a[href$="Invoice_8841.pdf"]');
    const bad = await waitScan('Invoice_8841.pdf');
    check('malicious download is detected', bad?.level === 'danger' && ['blocked', 'completed'].includes(bad?.status), bad ? `${bad.level}/${bad.status}: ${bad.reasons?.[0]?.text}` : 'no scan recorded');
    await page.click('a[href$="Quarterly_Report_2026.pdf"]');
    const good = await waitScan('Quarterly_Report_2026.pdf');
    check('clean download is released', good?.level === 'clean' && good?.status === 'released', good ? `${good.level}/${good.status}` : 'no scan recorded');
    await sleep(800);
    const panel = context.pages().find((p) => p.url().includes('panel.html'));
    check('scanner window opened by itself', !!panel);
    if (panel) await shot(panel, 'panel-downloads');
    await page.close();
  }
} catch (e) {
  check('e2e run completed', false, e.stack);
} finally {
  await context.close();
  server.close();
}
const failed = results.filter((r) => !r.ok).length;
console.log(`\n${results.length - failed}/${results.length} checks passed`);
process.exit(failed ? 1 : 0);
