// Local demo site. Every *.localhost name resolves to this machine in Chromium-based browsers,
// so the scenarios can use realistic look-alike hostnames without touching DNS.
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { extname, join, normalize } from 'node:path';

const root = fileURLToPath(new URL('.', import.meta.url));
const TYPES = { '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript', '.png': 'image/png', '.svg': 'image/svg+xml' };
export const PORT = Number(process.env.PORT || 8377);

export function startServer(port = PORT) {
  const server = createServer(async (req, res) => {
    try {
      const path = decodeURIComponent(new URL(req.url, 'http://x').pathname);
      const rel = normalize(path === '/' ? '/index.html' : path).replace(/^([/\\]|\.\.)+/, '');
      const body = await readFile(join(root, rel));
      const headers = { 'Cache-Control': 'no-store' };
      if (rel.startsWith('files')) {
        headers['Content-Type'] = 'application/octet-stream';
        headers['Content-Disposition'] = `attachment; filename="${rel.split(/[/\\]/).pop()}"`;
      } else headers['Content-Type'] = TYPES[extname(rel)] || 'application/octet-stream';
      res.writeHead(200, headers).end(body);
    } catch {
      res.writeHead(404, { 'Content-Type': 'text/plain' }).end('not found');
    }
  });
  return new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve(server)));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  await startServer();
  console.log(`PhishGuard demo site: http://demo.localhost:${PORT}/`);
}
