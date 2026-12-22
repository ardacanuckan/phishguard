// Renders promo/video.html frame by frame and encodes it with ffmpeg.
// Usage: node promo/render.mjs            → promo/phishguard-launch.mp4
//        node promo/render.mjs 7.5 13.5   → still images of those moments (for checking)
import { chromium } from 'playwright-core';
import { mkdirSync, rmSync, readdirSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = fileURLToPath(new URL('.', import.meta.url));
const FPS = 30;
function findChromium() {
  if (process.env.CHROMIUM_PATH) return process.env.CHROMIUM_PATH;
  const cache = join(homedir(), 'Library/Caches/ms-playwright');
  for (const b of readdirSync(cache).filter((d) => /^chromium-\d+$/.test(d)).sort().reverse()) {
    for (const arch of ['chrome-mac-arm64', 'chrome-mac', 'chrome-mac-x64']) {
      const p = join(cache, b, arch, 'Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing');
      if (existsSync(p)) return p;
    }
  }
  throw new Error('No Chromium found; set CHROMIUM_PATH.');
}
const browser = await chromium.launch({ executablePath: findChromium(), args: ['--headless=new', '--hide-scrollbars'] });
const page = await browser.newPage({ viewport: { width: 1920, height: 1080 } });
await page.goto(pathToFileURL(join(here, 'video.html')).href);
await page.evaluate(() => Promise.all([...document.images].map((i) => i.decode().catch(() => {}))));
const stage = { x: 0, y: 0, width: 1920, height: 1080 };

const stills = process.argv.slice(2).map(Number);
if (stills.length) {
  const out = process.env.STILLS_DIR || join(here, 'stills');
  mkdirSync(out, { recursive: true });
  for (const t of stills) {
    await page.evaluate((x) => window.render(x), t);
    await page.screenshot({ path: join(out, `t${t.toFixed(1)}.jpg`), type: 'jpeg', quality: 80, clip: stage });
  }
  console.log('stills in', out);
} else {
  const frames = join(tmpdir(), 'phishguard-frames');
  rmSync(frames, { recursive: true, force: true });
  mkdirSync(frames, { recursive: true });
  const total = Math.round((await page.evaluate(() => window.DURATION)) * FPS);
  for (let f = 0; f < total; f++) {
    await page.evaluate((x) => window.render(x), f / FPS);
    await page.screenshot({ path: join(frames, String(f).padStart(5, '0') + '.jpg'), type: 'jpeg', quality: 96, clip: stage });
    if (f % 150 === 0) console.log(`frame ${f}/${total}`);
  }
  const out = join(here, 'phishguard-launch.mp4');
  execFileSync('ffmpeg', ['-y', '-loglevel', 'error', '-framerate', String(FPS), '-i', join(frames, '%05d.jpg'), '-c:v', 'libx264', '-preset', 'slow', '-crf', '17', '-pix_fmt', 'yuv420p', '-movflags', '+faststart', out]);
  rmSync(frames, { recursive: true, force: true });
  console.log('wrote', out);
}
await browser.close();
