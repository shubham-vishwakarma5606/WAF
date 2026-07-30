/**
 * Static server for the console.
 *
 * This was previously a `node -e` one-liner inside package.json. The nested
 * quoting was broken, so `npm run console` printed a banner and served nothing
 * — which nobody noticed, because every console test executes the modules
 * directly in Node rather than over HTTP. A file is harder to get wrong and
 * can serve the screens/ subdirectory, which the one-liner also could not.
 */
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '../packages/console');
const PORT = Number(process.env.PORT || 3000);

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js':   'text/javascript; charset=utf-8',
  '.css':  'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg':  'image/svg+xml'
};

http.createServer((req, res) => {
  const rel = decodeURIComponent((req.url === '/' ? '/index.html' : req.url).split('?')[0]);
  const file = path.join(ROOT, rel);

  // never serve outside the console directory
  if (!file.startsWith(ROOT)) {
    res.writeHead(403); return res.end('forbidden');
  }

  fs.readFile(file, (err, buf) => {
    if (err) {
      res.writeHead(404, { 'content-type': 'text/plain' });
      return res.end(`not found: ${rel}`);
    }
    res.writeHead(200, {
      'content-type': TYPES[path.extname(file)] || 'application/octet-stream',
      'cache-control': 'no-cache'
    });
    res.end(buf);
  });
}).listen(PORT, () => {
  console.log(`console on http://127.0.0.1:${PORT}`);
  console.log(`serving ${ROOT}`);
});
