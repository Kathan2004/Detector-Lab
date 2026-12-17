import { isIP } from 'node:net';
import dns from 'node:dns';
import https from 'node:https';

const METHODS = ['GET', 'POST', 'HEAD'];
const BAD_HEADERS = ['host', 'cookie', 'authorization'];
const MARKERS = /Attention Required|cf-error-details|challenge-platform/i;

const v4 = n => [n >>> 8 & 255, n & 255];

// Expands an IPv6 text form to 8 numeric groups (handles :: and a trailing dotted IPv4).
function groups6(s) {
  s = s.split('%')[0];
  const m = s.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  if (m) { const [a, b, c, d] = m[2].split('.').map(Number); s = m[1] + ((a << 8) | b).toString(16) + ':' + ((c << 8) | d).toString(16); }
  const [head, tail] = s.split('::');
  const h = head ? head.split(':') : [], t = tail ? tail.split(':') : [];
  return [...h, ...Array(tail === undefined ? 0 : 8 - h.length - t.length).fill('0'), ...t].map(x => parseInt(x, 16));
}

export function isBlockedIp(ip) {
  if (isIP(ip) === 4) {
    const [a, b, c] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 192 && b === 0 && c === 0) || (a === 198 && (b === 18 || b === 19));
  }
  const g = groups6(ip.toLowerCase());
  const lead0 = n => g.slice(0, n).every(x => x === 0);
  const embedded = i => isBlockedIp([...v4(g[i]), ...v4(g[i + 1])].join('.'));
  if (lead0(5) && g[5] === 0xffff) return embedded(6);            // ::ffff:a.b.c.d (mapped)
  if (lead0(6)) return embedded(6);                               // ::a.b.c.d (compatible), :: and ::1
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every(x => x === 0)) return embedded(6); // NAT64
  if (g[0] === 0x2002) return embedded(1);                        // 6to4
  return (g[0] & 0xfe00) === 0xfc00 || (g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xff00) === 0xff00;
}

// Runs at connect time, so the address that is checked is the address that is connected to (no DNS rebinding window).
export function safeLookup(host, opts, cb) {
  dns.lookup(host, { ...opts, all: true }, (err, addrs) => {
    if (err) return cb(err);
    if (!addrs.length || addrs.some(a => isBlockedIp(a.address))) return cb(new Error('blocked address'));
    if (opts && opts.all) return cb(null, addrs);
    cb(null, addrs[0].address, addrs[0].family);
  });
}

export function classify({ status, headers, body = '' }) {
  const h = n => headers.get(n);
  const cloudflare = !!h('cf-ray');
  // run locally behind a corporate proxy, the proxy can answer before the site is reached
  if (!cloudflare && /zscaler/i.test(h('server') || '')) return 'blocked-by-zscaler';
  if (!cloudflare) return 'not-on-cloudflare';
  const cfServer = /cloudflare/i.test(h('server') || '');
  if (h('cf-mitigated') || ([403, 429, 503].includes(status) && cfServer && MARKERS.test(body))) {
    return 'blocked-by-cloudflare';
  }
  return status >= 400 ? 'origin-error' : 'passed';
}

// Returns an error string or the cleaned request.
export function validate(input) {
  const { url, method = 'GET', headers = {}, body = '' } = input || {};
  let u;
  try { u = new URL(url); } catch { return { error: 'invalid url' }; }
  if (u.protocol !== 'https:') return { error: 'https only' };
  if (u.port && u.port !== '443') return { error: 'port 443 only' };
  if (u.username || u.password) return { error: 'credentials in url not allowed' };
  const host = u.hostname.toLowerCase().replace(/\.$/, '');
  if (isIP(host.replace(/^\[|\]$/g, ''))) return { error: 'use a hostname, not an IP' };
  if (!METHODS.includes(method)) return { error: 'method must be GET, POST or HEAD' };
  if (typeof headers !== 'object' || headers === null || Array.isArray(headers)) return { error: 'headers must be an object' };
  const names = Object.keys(headers);
  if (names.length > 10) return { error: 'max 10 headers' };
  if (names.some(n => BAD_HEADERS.includes(n.toLowerCase()))) return { error: 'Host, Cookie and Authorization headers are not allowed' };
  if (typeof body !== 'string' || Buffer.byteLength(body) > 8192) return { error: 'body max 8 KB' };
  return { u, host, method, headers, body };
}

// shortcut: per-instance memory, resets on cold start; use Netlify Blobs if abused
const hits = new Map();
let all = [];
export const rateBuckets = () => hits.size;
export function rateLimited(key, now = Date.now()) {
  for (const [k, v] of hits) if (v.every(t => now - t >= 60000)) hits.delete(k); // map stays bounded by the global cap
  all = all.filter(t => now - t < 60000);
  const recent = (hits.get(key) || []).filter(t => now - t < 60000);
  if (all.length >= 60 || recent.length >= 10) return true;
  all.push(now);
  hits.set(key, [...recent, now]);
  return false;
}

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });

const MAX_BODY = 65536;
function send(v) {
  return new Promise((resolve, reject) => {
    const r = https.request({ hostname: v.host, port: 443, path: v.u.pathname + v.u.search, method: v.method, headers: v.headers,
      servername: v.host, lookup: safeLookup, timeout: 10000, signal: AbortSignal.timeout(10000) }, res => {
      const chunks = []; let n = 0;
      const done = () => { res.destroy(); resolve({ status: res.statusCode, headers: { get: k => res.headers[k.toLowerCase()] ?? null }, body: Buffer.concat(chunks).toString('utf8').slice(0, MAX_BODY) }); };
      if (v.method === 'HEAD') return done();
      res.on('data', c => { chunks.push(c); n += c.length; if (n >= MAX_BODY) done(); });
      res.on('end', done);
      res.on('error', reject);
    });
    r.on('timeout', () => r.destroy(Object.assign(new Error('timeout'), { name: 'TimeoutError' })));
    r.on('error', reject);
    r.end(v.method === 'POST' ? v.body : undefined);
  });
}

export default async (req, context) => {
  // Disabled unless explicitly switched on, so a push to main never exposes an open probe.
  if (process.env.PROBE_ENABLED !== '1') return json({ error: 'probe disabled' }, 404);
  if (req.method !== 'POST') return json({ error: 'POST only' }, 405);
  // JSON-only and same-origin: a cross-site form post cannot set this content type or pass Sec-Fetch-Site.
  if (!/^application\/json\b/i.test(req.headers.get('content-type') || '')) return json({ error: 'content-type must be application/json' }, 415);
  const site = req.headers.get('sec-fetch-site');
  if (site && site !== 'same-origin') return json({ error: 'cross-site request refused' }, 403);
  let input;
  try { input = await req.json(); } catch { return json({ error: 'invalid JSON' }, 400); }

  const v = validate(input);
  if (v.error) return json({ error: v.error }, 400);

  const client = context?.ip || req.headers.get('x-nf-client-connection-ip') || 'anon';
  if (rateLimited(`${client}|${v.host}`)) return json({ error: 'rate limit: 10 probes per host per minute' }, 429);

  const t0 = Date.now();
  try {
    const res = await send(v);
    const verdict = classify(res);
    return json({
      status: res.status,
      cfRay: res.headers.get('cf-ray'),
      cfMitigated: res.headers.get('cf-mitigated'),
      server: res.headers.get('server'),
      cloudflare: !!res.headers.get('cf-ray'),
      verdict,
      ms: Date.now() - t0,
    });
  } catch (e) {
    if (/blocked address/.test(e.message)) return json({ error: 'host resolves to a blocked address' }, 400);
    if (e.code === 'ENOTFOUND') return json({ error: 'host does not resolve' }, 400);
    return json({ error: e.name === 'TimeoutError' || e.name === 'AbortError' ? 'request timed out after 10 s' : 'request failed' }, 502);
  }
};
