// Renders icons/logo.svg to the PNG sizes the manifest uses.
import { chromium } from 'playwright-core';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { findChromium } from './browser.mjs';

const dir = fileURLToPath(new URL('../icons/', import.meta.url));
const svg = readFileSync(dir + 'logo.svg', 'utf8');
const browser = await chromium.launch({ executablePath: findChromium() });
const page = await browser.newPage();
for (const size of [16, 32, 48, 128]) {
  await page.setViewportSize({ width: size, height: size });
  await page.setContent(`<style>html,body{margin:0;background:transparent}svg{display:block;width:${size}px;height:${size}px}</style>${svg}`);
  await page.screenshot({ path: `${dir}icon${size}.png`, omitBackground: true });
}
await browser.close();
console.log('icons written');
