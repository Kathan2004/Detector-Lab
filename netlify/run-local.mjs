// Local-only runner so the probe can be tried without netlify-cli.
import { createServer } from 'node:http';
process.env.PROBE_ENABLED = '1';
const { default: probe } = await import('./functions/probe.mjs');
createServer(async (rq, rs) => {
  const chunks = [];
  for await (const c of rq) chunks.push(c);
  const res = await probe(new Request('http://localhost' + rq.url, { method: rq.method, body: rq.method === 'POST' ? Buffer.concat(chunks) : undefined }));
  rs.writeHead(res.status, Object.fromEntries(res.headers));
  rs.end(await res.text());
}).listen(8788, '127.0.0.1', () => console.log('probe on http://localhost:8788/probe'));
