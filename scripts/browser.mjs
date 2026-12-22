// Launches a Chromium with the unpacked extension loaded (used by the e2e test and the demo).
import { chromium } from 'playwright-core';
import { readdirSync, existsSync, mkdtempSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const EXT_DIR = fileURLToPath(new URL('..', import.meta.url)).replace(/\/$/, '');

export function findChromium() {
  if (process.env.CHROMIUM_PATH) return process.env.CHROMIUM_PATH;
  const cache = join(homedir(), 'Library/Caches/ms-playwright');
  const builds = existsSync(cache) ? readdirSync(cache).filter((d) => /^chromium-\d+$/.test(d)).sort().reverse() : [];
  for (const b of builds) {
    for (const arch of ['chrome-mac-arm64', 'chrome-mac', 'chrome-mac-x64']) {
      for (const app of ['Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing', 'Chromium.app/Contents/MacOS/Chromium']) {
        const p = join(cache, b, arch, app);
        if (existsSync(p)) return p;
      }
    }
  }
  throw new Error('No Chromium found. Run "npx playwright install chromium" or set CHROMIUM_PATH.');
}

export async function launch({ headless = false, profile } = {}) {
  const userDataDir = profile || mkdtempSync(join(tmpdir(), 'phishguard-profile-'));
  const context = await chromium.launchPersistentContext(userDataDir, {
    executablePath: findChromium(),
    headless: false,
    viewport: null,
    acceptDownloads: true,
    args: [
      ...(headless ? ['--headless=new'] : []),
      `--disable-extensions-except=${EXT_DIR}`,
      `--load-extension=${EXT_DIR}`,
      '--no-first-run',
      '--no-default-browser-check',
      '--window-size=1280,860',
    ],
  });
  const worker = context.serviceWorkers()[0] || (await context.waitForEvent('serviceworker', { timeout: 15000 }));
  const extensionId = new URL(worker.url()).host;
  return { context, worker, extensionId };
}
