// Writes the inert test samples to test-site/files/ and prints how the analyzer rates each one.
import { mkdir, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { SAMPLES } from '../test/fixtures.mjs';
import { analyzeFile } from '../src/lib/file-analyzer.js';
import { analyzeUrl } from '../src/lib/url-analyzer.js';
import { buildBrandIndex } from '../src/lib/brands.js';

const ctx = { index: buildBrandIndex() };

const outDir = fileURLToPath(new URL('../test-site/files/', import.meta.url));
await mkdir(outDir, { recursive: true });

const rows = [];
for (const s of SAMPLES) {
  const bytes = await s.make();
  await writeFile(outDir + s.file, bytes);
  const r = await analyzeFile(bytes, { name: s.file }, { analyzeUrl: (u) => analyzeUrl(u, ctx) });
  rows.push({ file: s.file, level: r.level, expect: s.expect, ok: r.level === s.expect ? 'ok' : 'MISMATCH', score: r.score, findings: r.findings.map((f) => f.code).join(', ') });
}
console.log(`Wrote ${rows.length} samples to ${outDir}`);
console.table(rows);
if (rows.some((r) => r.ok !== 'ok')) process.exitCode = 1;
