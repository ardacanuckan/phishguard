// Zips the files the browser needs into dist/phishguard-<version>.zip.
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const { version } = JSON.parse(readFileSync(root + 'manifest.json', 'utf8'));
const out = `dist/phishguard-${version}.zip`;
mkdirSync(root + 'dist', { recursive: true });
rmSync(root + out, { force: true });
execFileSync('zip', ['-r', '-q', out, 'manifest.json', 'src', 'icons', '-x', '*.DS_Store'], { cwd: root });
console.log('wrote', out);
