#!/usr/bin/env node
// Detector Lab live checks: send a real request, then ask the product what it did with it.
import { pathToFileURL } from 'node:url';
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { createInterface } from 'node:readline/promises';
import { classify } from '../netlify/functions/probe.mjs';

const HELP = `detector-lab live-check: see what Cloudflare and Zscaler really do with a request.
Runs on your machine with your own keys. Use synthetic test values only.

  cf  <url> [-X method] [-H 'Name: value']... [-d body] [--wait 90]
  zia -d <text> | --file <path> [--url https://httpbin.org/post] [--wait 300]
  zia --find <runId> [--since 30]
  zia --close <incidentId> [--yes]

cf: sends the request and prints status, cf-ray, cf-mitigated, server and a verdict.
  With CF_API_TOKEN (permissions: Zone Analytics Read, Zone WAF Read) it also finds the zone,
  polls firewall events for the Ray ID and prints rule, action, expression and what Cloudflare saw.
  Without it you get the HTTP verdict only. Events exist only when a rule matched.

zia: posts text through whatever your machine uses (Zscaler Client Connector tunnel mode needs
  nothing; with a proxy set HTTPS_PROXY and NODE_USE_ENV_PROXY=1), adds ?live_check=<runId>, then
  searches ZWA inline incidents for the run id and prints action, rule, engines and dictionaries.
  Env: ZWA_BASE_URL (e.g. https://api.us1.zsworkflow.net), ZWA_KEY_ID, ZWA_KEY_SECRET.
  A matching test creates a real incident. --close marks one as False Positive (asks first).

Examples:
  CF_API_TOKEN=... node cli/live-check.mjs cf 'https://example.com/?q=test' -H 'X-Test: 1'
  node cli/live-check.mjs zia -d 'synthetic card 4111 1111 1111 1111'
  node cli/live-check.mjs zia --find lc1a2b3c4d5e --since 60
`;

export function parseArgs(argv) {
  const [cmd, ...rest] = argv;
  const a = { cmd, H: [], wait: undefined, since: 30, url: undefined, pos: [] };
  const val = { '-X': 'X', '-d': 'd', '--wait': 'wait', '--file': 'file', '--url': 'url', '--find': 'find', '--since': 'since', '--close': 'close' };
  for (let i = 0; i < rest.length; i++) {
    const t = rest[i];
    if (t === '-H') a.H.push(rest[++i]);
    else if (t === '--yes') a.yes = true;
    else if (val[t]) a[val[t]] = rest[++i];
    else if (t.startsWith('-')) throw new Error(`unknown option ${t}`);
    else a.pos.push(t);
  }
  if ('close' in a && !/^(?!-)[\w-]+$/.test(a.close ?? '')) throw new Error('--close needs an incident id (letters, digits, - and _)');
  for (const k of ['wait', 'since']) if (a[k] !== undefined) a[k] = Number(a[k]);
  if (a.wait !== undefined && !(a.wait >= 0)) throw new Error('--wait must be a number');
  return a;
}

export function parseHeaders(list) {
  const out = {};
  for (const h of list) {
    const i = h?.indexOf(':');
    if (!(i > 0)) throw new Error(`bad header "${h}", use 'Name: value'`);
    out[h.slice(0, i).trim()] = h.slice(i + 1).trim();
  }
  return out;
}

export const newRunId = () => 'lc' + randomBytes(5).toString('hex');
export function withRunId(url, run) {
  const u = new URL(url);
  u.searchParams.set('live_check', run);
  return u.toString();
}

// a.b.example.com -> b.example.com -> example.com (never the bare TLD)
export function zoneCandidates(host) {
  const l = host.split('.');
  return l.slice(0, -1).map((_, i) => l.slice(i).join('.'));
}

export function formatIncident(x) {
  const mp = x.matchingPolicies || {};
  const out = [`Incident  ${x.internalId || x.id}  transaction ${x.transactionId}  ${x.createdAt || ''}`.trimEnd(),
    `  Action  ${(x.sourceActions || []).join(', ') || '-'}   severity ${x.severity ?? '-'}   type ${x.sourceType ?? '-'}`,
    `  Rule    ${(mp.rules || []).map(r => `${r.name} (${r.id})`).join('; ') || '-'}`];
  for (const g of mp.engines || []) if (g.assignedToHitRule) out.push(`  Engine  ${g.name}`);
  for (const d of [...(mp.dictionaries || [])].sort((p, q) => (q.matchCount || 0) - (p.matchCount || 0))) {
    out.push(`  Dict    ${d.name}: ${d.matchCount} match(es)${d.assignedToHitRule ? '' : '  (not in the hit rule)'}`);
  }
  return out.join('\n');
}

const iso = t => new Date(t).toISOString().replace(/\.\d+Z$/, 'Z');
const sleep = ms => new Promise(r => setTimeout(r, ms));
const need = k => process.env[k] || (console.error(`Set ${k} in the environment.`), process.exit(2));

async function send(url, method, headers, body) {
  const t0 = new Date();
  const res = await fetch(url, { method, headers: { 'User-Agent': 'detector-lab-live-check/1.0', ...headers },
    body: method === 'GET' || method === 'HEAD' ? undefined : body, redirect: 'manual', signal: AbortSignal.timeout(60000) });
  const text = (await res.text()).slice(0, 20000);
  const cfRay = res.headers.get('cf-ray');
  const zscaler = !cfRay && /zscaler/i.test(res.headers.get('server') || '');
  const mit = res.headers.get('cf-mitigated');
  console.log(`\nRequest   ${method} ${url}\nResponse  HTTP ${res.status}  server=${res.headers.get('server') || '-'}  cf-ray=${cfRay || '-'}${mit ? `  cf-mitigated=${mit}` : ''}`);
  if (zscaler) console.log('Verdict   Blocked by Zscaler before it reached the site (Zscaler block page).');
  else console.log(`Verdict   ${classify({ status: res.status, headers: res.headers, body: text })}`);
  return { t0, res, zscaler, ray: (cfRay || '').split('-')[0] };
}

async function json(url, init) {
  const r = await fetch(url, { ...init, signal: AbortSignal.timeout(60000) });
  const t = await r.text();
  let body = t; try { body = JSON.parse(t); } catch {}
  return { status: r.status, body };
}

// ---------------- Cloudflare ----------------
const API = 'https://api.cloudflare.com/client/v4';
const CFQ = `query($z:String!,$ray:String!,$since:Time!){viewer{zones(filter:{zoneTag:$z}){
 firewallEventsAdaptive(filter:{rayName:$ray,datetime_geq:$since},limit:20,orderBy:[datetime_ASC]){
  datetime action source ruleId rulesetId description kind clientRequestHTTPHost clientRequestHTTPMethodName
  clientRequestPath clientRequestQuery edgeResponseStatus}}}}`;

async function cf(a) {
  const url = a.pos[0];
  if (!url) throw new Error('cf needs a url');
  const method = (a.X || (a.d ? 'POST' : 'GET')).toUpperCase();
  const wait = a.wait ?? 90;
  const { t0, res, zscaler, ray } = await send(url, method, parseHeaders(a.H), a.d);
  const token = process.env.CF_API_TOKEN;
  if (!token) return console.log('\nSet CF_API_TOKEN (Zone Analytics Read + Zone WAF Read) to also see the firewall event, rule and expression for this Ray ID.');
  if (zscaler || !ray) return;
  const H = { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };
  let zone;
  for (const name of zoneCandidates(new URL(url).hostname)) {
    const r = await json(`${API}/zones?name=${name}`, { headers: H });
    if (r.status === 401 || r.status === 403) return console.log(`\nCloudflare API refused the token (HTTP ${r.status}).`);
    if (r.body?.result?.length) { zone = r.body.result[0]; break; }
  }
  if (!zone) return console.log('\nThis host is not in any zone the token can read.');
  console.log(`Zone      ${zone.name}  (Ray ${ray}; looking up firewall events, up to ${wait}s)`);
  const since = iso(t0.getTime() - 120000);
  const end = Date.now() + wait * 1000;
  let ev = [];
  do {
    if (Date.now() < end) await sleep(10000);
    const r = await json(`${API}/graphql`, { method: 'POST', headers: H, body: JSON.stringify({ query: CFQ, variables: { z: zone.id, ray, since } }) });
    if (r.body?.errors) throw new Error('GraphQL error: ' + JSON.stringify(r.body.errors).slice(0, 400));
    ev = r.body?.data?.viewer?.zones?.[0]?.firewallEventsAdaptive || [];
  } while (!ev.length && Date.now() < end);
  if (!ev.length) return console.log(`Verdict   ${res.status < 400 ? 'Allowed' : `HTTP ${res.status}`}: no firewall event for Ray ${ray} after ${wait}s (no WAF, rate-limit or bot rule matched, or the token cannot read events).`);
  const rules = {};
  for (const x of ev) if (x.rulesetId && !rules[x.rulesetId]) {
    const r = await json(`${API}/zones/${zone.id}/rulesets/${x.rulesetId}`, { headers: H });
    rules[x.rulesetId] = Object.fromEntries((r.body?.result?.rules || []).map(q => [q.id, q]));
  }
  for (const x of ev) {
    const rule = rules[x.rulesetId]?.[x.ruleId] || {};
    console.log(`\nEvent     ${x.action.toUpperCase()}  by ${x.source}  rule ${x.ruleId}\n  Rule    ${rule.description || x.description || '-'}` +
      (rule.expression ? `\n  Expr    ${rule.expression}` : '') +
      `\n  Saw     ${x.clientRequestHTTPMethodName} host=${x.clientRequestHTTPHost} path=${x.clientRequestPath} query=${x.clientRequestQuery || '-'}  -> HTTP ${x.edgeResponseStatus}`);
  }
  const final = ev.filter(x => !['log', 'skip'].includes(x.action));
  const last = final.at(-1) || ev.at(-1);
  console.log(`\nVerdict   ${last.action.toUpperCase()} by ${last.source} rule ${last.ruleId}${final.length ? '' : ' (log/skip only: the request was not stopped)'}`);
}

// ---------------- Zscaler (ZWA) ----------------
async function zwaToken(base) {
  const r = await json(`${base}/v1/auth/api-key/token`, { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ key_id: need('ZWA_KEY_ID'), key_secret: need('ZWA_KEY_SECRET') }) });
  const t = r.body?.token || r.body?.access_token;
  if (!t) throw new Error(`ZWA token request failed (HTTP ${r.status})`);
  return { Authorization: `Bearer ${t}`, Product: 'DLP', 'Content-Type': 'application/json' };
}

async function zwaFind(base, run, since, wait) {
  let tok = await zwaToken(base), tokAt = Date.now();
  const end = Date.now() + wait * 1000;
  for (;;) {
    if (Date.now() - tokAt > 240000) { tok = await zwaToken(base); tokAt = Date.now(); } // tokens last 300 s
    const body = JSON.stringify({ fields: [{ name: 'sourceDLPType', value: ['INLINE'] }], timeRange: { startTime: iso(since), endTime: iso(Date.now()) } });
    const hits = [];
    for (let page = 0; page < 5; page++) { // 0-based, newest first
      const r = await json(`${base}/dlp/v1/incidents/search?page=${page}&pageSize=100`, { method: 'POST', headers: tok, body });
      if (r.status !== 200) { console.log(`  ZWA search HTTP ${r.status}, retrying`); break; }
      hits.push(...(r.body.incidents || []).filter(x => (x.applicationInfo?.url || '').includes(run)));
      if (page + 1 >= (r.body.cursor?.totalPages || 0)) break;
    }
    if (hits.length || Date.now() > end) return hits;
    await sleep(30000); // search allows 20 calls a minute
  }
}

async function zia(a) {
  const base = need('ZWA_BASE_URL').replace(/\/$/, '');
  if (a.close) {
    if (!a.yes) {
      const rl = createInterface({ input: process.stdin, output: process.stdout });
      const ans = await rl.question(`Close incident ${a.close} as False Positive? [y/N] `); rl.close();
      if (!/^y/i.test(ans)) return console.log('Not closed.');
    }
    const r = await json(`${base}/dlp/v1/incidents/${a.close}/close`, { method: 'POST', headers: await zwaToken(base), body: JSON.stringify({
      resolutionLabel: { key: 'Resolution', value: 'False Positive' }, resolutionCode: 'FALSE_POSITIVE',
      notes: 'Synthetic test sent by Detector Lab live-check, not a user action.' }) });
    return console.log(`Close ${a.close}: HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 200)}`);
  }
  const wait = a.wait ?? 300;
  let run, since;
  if (a.find) { run = a.find; since = Date.now() - a.since * 60000; }
  else {
    const text = a.file ? readFileSync(a.file, 'utf8') : a.d;
    if (!text) throw new Error('Give the text to send with -d or --file.');
    run = newRunId();
    const { t0, res, zscaler } = await send(withRunId(a.url || 'https://httpbin.org/post', run), 'POST', { 'Content-Type': 'text/plain' }, text);
    since = t0.getTime() - 60000;
    if (!zscaler) console.log(`Note      Not blocked inline (HTTP ${res.status}). An allow-and-log rule can still have matched; checking ZWA.`);
    console.log(`Run id    ${run}  (searching ZWA inline incidents, up to ${wait}s)`);
  }
  const hits = await zwaFind(base, run, since, wait);
  if (!hits.length) return console.log(`\nNo ZWA incident for ${run} yet. Either no DLP rule matched or ZWA has not indexed it (can take minutes). Look again: node cli/live-check.mjs zia --find ${run} --since 30`);
  for (const x of hits) console.log('\n' + formatIncident(x));
  console.log('\nClose test incidents when done: node cli/live-check.mjs zia --close <incident id>');
}

async function main() {
  const argv = process.argv.slice(2);
  if (!argv.length || argv.includes('--help') || argv.includes('-h')) return console.log(HELP);
  if (process.env.HTTPS_PROXY && !process.env.NODE_USE_ENV_PROXY) console.error('Note: Node ignores HTTPS_PROXY unless NODE_USE_ENV_PROXY=1 is also set.');
  const a = parseArgs(argv);
  if (a.cmd === 'cf') await cf(a);
  else if (a.cmd === 'zia') await zia(a);
  else throw new Error(`unknown command "${a.cmd}", see --help`);
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  main().catch(e => { console.error(e.message); process.exit(1); });
}
