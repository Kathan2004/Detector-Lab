import { isIP } from 'node:net';
import dns from 'node:dns/promises';

const METHODS = ['GET', 'POST', 'HEAD'];
const BAD_HEADERS = ['host', 'cookie', 'authorization'];
const MARKERS = /Attention Required|cf-error-details|challenge-platform/i;

export function isBlockedIp(ip) {
  if (isIP(ip) === 4) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
  const s = ip.toLowerCase();
  const mapped = s.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return isBlockedIp(mapped[1]);
  const first = parseInt(s.split(':')[0] || '0', 16);
  return s === '::' || s === '::1' || (first & 0xfe00) === 0xfc00 ||
    (first & 0xffc0) === 0xfe80 || (first & 0xff00) === 0xff00;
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
  if (isIP(u.hostname.replace(/^\[|\]$/g, ''))) return { error: 'use a hostname, not an IP' };
  if (!METHODS.includes(method)) return { error: 'method must be GET, POST or HEAD' };
  if (typeof headers !== 'object' || headers === null || Array.isArray(headers)) return { error: 'headers must be an object' };
  const names = Object.keys(headers);
  if (names.length > 10) return { error: 'max 10 headers' };
  if (names.some(n => BAD_HEADERS.includes(n.toLowerCase()))) return { error: 'Host, Cookie and Authorization headers are not allowed' };
  if (typeof body !== 'string' || Buffer.byteLength(body) > 8192) return { error: 'body max 8 KB' };
  return { u, method, headers, body };
}

// shortcut: per-instance memory, resets on cold start; use Netlify Blobs if abused
const hits = new Map();
export function rateLimited(host, now = Date.now()) {
  const recent = (hits.get(host) || []).filter(t => now - t < 60000);
  if (recent.length >= 10) { hits.set(host, recent); return true; }
  recent.push(now);
  hits.set(host, recent);
  return false;
}

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });

export default async (req) => {
  // Disabled unless explicitly switched on, so a push to main never exposes an open probe.
  if (process.env.PROBE_ENABLED !== '1') return json({ error: 'probe disabled' }, 404);
  if (req.method !== 'POST') return json({ error: 'POST only' }, 405);
  let input;
  try { input = await req.json(); } catch { return json({ error: 'invalid JSON' }, 400); }

  const v = validate(input);
  if (v.error) return json({ error: v.error }, 400);
  const host = v.u.hostname.toLowerCase();

  if (rateLimited(host)) return json({ error: 'rate limit: 10 probes per host per minute' }, 429);

  // shortcut: fetch resolves DNS again, so a rebinding race is possible; pin the IP if abused
  let addrs;
  try { addrs = await dns.lookup(host, { all: true }); } catch { return json({ error: 'host does not resolve' }, 400); }
  if (!addrs.length || addrs.some(a => isBlockedIp(a.address))) return json({ error: 'host resolves to a blocked address' }, 400);

  const t0 = Date.now();
  try {
    const res = await fetch(v.u, {
      method: v.method,
      headers: v.headers,
      body: v.method === 'POST' ? v.body : undefined,
      redirect: 'manual',
      signal: AbortSignal.timeout(10000),
    });
    const body = v.method === 'HEAD' ? '' : (await res.text()).slice(0, 65536);
    const verdict = classify({ status: res.status, headers: res.headers, body });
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
    return json({ error: e.name === 'TimeoutError' ? 'request timed out after 10 s' : 'request failed' }, 502);
  }
};
