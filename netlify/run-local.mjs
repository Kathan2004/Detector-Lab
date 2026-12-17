// Local-only runner so the probe can be tried without netlify-cli.
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
process.env.PROBE_ENABLED = '1';
const { default: probe } = await import('./functions/probe.mjs');
// Also serves dist/ (run `npm run build` first) so the page and the function share one origin, like Netlify.
const csp = (readFileSync('dist/_headers', 'utf8').match(/Content-Security-Policy: (.+)/) || [])[1];
createServer(async (rq, rs) => {
  if (rq.method === 'GET' && (rq.url === '/' || rq.url === '/index.html')) {
    rs.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'content-security-policy': csp });
    return rs.end(readFileSync('dist/index.html'));
  }
  const chunks = [];
  for await (const c of rq) chunks.push(c);
  const res = await probe(new Request('http://localhost' + rq.url, { method: rq.method, headers: Object.entries(rq.headers).filter(([, v]) => typeof v === 'string'), body: rq.method === 'POST' ? Buffer.concat(chunks) : undefined }));
  rs.writeHead(res.status, Object.fromEntries(res.headers));
  rs.end(await res.text());
}).listen(+process.env.PORT || 8788, '127.0.0.1', () => console.log('site and probe on http://localhost:' + (process.env.PORT || 8788) + '/ (function at /.netlify/functions/probe and /probe)'));
