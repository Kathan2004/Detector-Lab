// Builds dist/ for Netlify: copies the app and writes security headers.
// The Content-Security-Policy allows only the exact inline scripts in the page,
// pinned by SHA-256, so any injected or edited script is refused by the browser.
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';

const SRC = process.env.BUILD_SRC || 'src/index.html';
const OUT = process.env.BUILD_OUT || 'dist';
const html = readFileSync(SRC, 'utf8');

// Guard: the app must stay self-contained. No remote scripts, styles, fonts or fetches.
const remote = html.match(/<(?:(?:script|img|iframe|embed|source|video|audio|input|object)\b[^>]*\b(?:src|data)|link\b[^>]*\bhref|form\b[^>]*\baction|a\b[^>]*\bping)\s*=\s*["']?(?:https?:)?\/\/[^"'\s>]*/gi) || [];
if (remote.length) { // plain <a href> links (the GitHub source link) are not resource loads and stay allowed
  console.error('Remote resource found, the app must not load anything from the network:\n' + remote.join('\n'));
  process.exit(1);
}
// The only allowed network call: one fetch to this site's own probe function (the "Send to my site" button).
const PROBE_CALL = "fetch('/.netlify/functions/probe'";
if (html.split(PROBE_CALL).length > 2) {
  console.error('More than one call to the probe function. Only a single fetch is allowed.');
  process.exit(1);
}
const NET = /\bfetch\s*\(|\[\s*['\"`]fetch['\"`]\s*\]|XMLHttpRequest|sendBeacon|\b(?:WebSocket|EventSource|RTCPeerConnection)\b|\bnew\s+Request\b|(?<![\w.])import\s*\(|\bwindow\.open\b|\blocation\s*=(?!=)|\blocation\.(?:href|assign|replace)\b|\b(?:window|document|top|self|parent)\.location\b/;
if (NET.test(html.replace(PROBE_CALL, ''))) {
  console.error('Network API found in the app. The only allowed call is the one fetch to /.netlify/functions/probe.');
  process.exit(1);
}

const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1]);
if (!scripts.length) { console.error('No inline scripts found'); process.exit(1); }
const hashes = scripts.map(s => `'sha256-${createHash('sha256').update(s, 'utf8').digest('base64')}'`);

const csp = [
  "default-src 'none'",
  `script-src ${hashes.join(' ')}`,
  "style-src 'unsafe-inline'",      // style attributes are written by the app's own renderer
  "img-src data:",                  // favicon and the grain texture are inline SVG
  "worker-src blob: data:",         // regex runs in a worker so a hostile pattern cannot freeze the page
  "connect-src 'self'",             // only this site's own probe function (the one allowed fetch, see guard above)
  "font-src 'none'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
  "manifest-src 'none'",
  "upgrade-insecure-requests",
].join('; ');

const headers = `/*
  Content-Security-Policy: ${csp}
  Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: no-referrer
  Cross-Origin-Opener-Policy: same-origin
  Cross-Origin-Resource-Policy: same-origin
  Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=(), clipboard-read=(), interest-cohort=(), browsing-topics=()
  Cache-Control: public, max-age=0, must-revalidate
`;

rmSync(OUT, { recursive: true, force: true });
mkdirSync(OUT, { recursive: true });
writeFileSync(`${OUT}/index.html`, html);
writeFileSync(`${OUT}/_headers`, headers);
writeFileSync(`${OUT}/robots.txt`, 'User-agent: *\nAllow: /\n');
mkdirSync(`${OUT}/.well-known`, { recursive: true });
const exp = new Date(Date.now() + 365 * 864e5).toISOString().replace(/\.\d+Z$/, 'Z');
writeFileSync(`${OUT}/.well-known/security.txt`,
  `Contact: https://github.com/Kathan2004/Detector-Lab/security/advisories/new\nExpires: ${exp}\nPreferred-Languages: en\nPolicy: https://github.com/Kathan2004/Detector-Lab/blob/main/SECURITY.md\n`);
console.log(`Built ${OUT}/ with ${scripts.length} script hash(es):\n  ${hashes.join('\n  ')}`);
