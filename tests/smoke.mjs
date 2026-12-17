// End-to-end checks against the built site with the production CSP enforced.
// Run: npm test   (set CHROMIUM_PATH to use an existing Chromium binary)
import { chromium } from 'playwright';
import { serve } from './serve.mjs';
import { deflateRawSync } from 'node:zlib';

const server = await serve();
const BASE = `http://127.0.0.1:${server.address().port}/`;
const browser = await chromium.launch(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {});
let failed = 0;

async function page(init) {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const p = await ctx.newPage();
  p.errors = [];
  p.on('pageerror', e => p.errors.push(String(e)));
  p.on('console', m => { if (m.type() === 'error') p.errors.push(m.text()); });
  if (init) await p.addInitScript(init);
  await p.addInitScript(() => document.addEventListener('securitypolicyviolation', e =>
    console.error(`CSP violation: ${e.violatedDirective} ${e.blockedURI}`)));
  return p;
}
async function test(name, fn) {
  const p = await page(fn.init);
  try {
    await fn(p);
    if (p.errors.length) throw new Error('Console errors: ' + p.errors.join(' | '));
    console.log(`  ok    ${name}`);
  } catch (e) {
    failed++;
    console.log(`  FAIL  ${name}\n        ${String(e.message || e).split('\n')[0]}`);
  } finally { await p.context().close(); }
}
const expect = (cond, msg) => { if (!cond) throw new Error(msg); };
async function drag(p, from, to) {
  const a = await p.locator(from).boundingBox(), b = await p.locator(to).boundingBox();
  await p.mouse.move(a.x + a.width / 2, a.y + a.height / 2); await p.mouse.down();
  await p.mouse.move(b.x + b.width / 2, b.y + b.height / 2, { steps: 12 }); await p.mouse.up();
  await p.waitForTimeout(400);
}

const BLOCK_WORKERS = () => { window.Worker = function () { throw new DOMException('Workers blocked by the host', 'SecurityError'); }; };

const add = async (p, ...v) => { for (const x of v) { await p.selectOption('#addsel', x); await p.waitForTimeout(150); } };

console.log(`Testing ${BASE}`);

await test('security headers are served', async p => {
  const r = await p.goto(BASE);
  const h = r.headers();
  expect(/script-src 'sha256-/.test(h['content-security-policy'] || ''), 'CSP with script hashes missing');
  expect(/connect-src 'self'(;|$)/.test(h['content-security-policy']), "connect-src must be 'self'");
  for (const k of ['strict-transport-security', 'x-content-type-options', 'referrer-policy', 'permissions-policy', 'x-frame-options'])
    expect(h[k], `${k} missing`);
});

await test('workbench starts blank, and Your own pattern clears a library pattern', async p => {
  await p.goto(BASE); await p.waitForTimeout(800);
  expect(await p.inputValue('#wpat') === '' && await p.inputValue('#wyes') === '', 'workbench should start blank');
  await p.click('[data-lib=card]'); await p.waitForTimeout(300);
  await p.click('[data-lib=""]'); await p.waitForTimeout(300);
  expect(await p.inputValue('#wpat') === '' && await p.inputValue('#wyes') === '' && await p.inputValue('#wval') === 'none', 'own pattern should clear cases and check');
});

await test('workbench runs the card pattern in a worker', async p => {
  await p.goto(BASE); await p.waitForTimeout(500); await p.click('[data-lib=card]'); await p.waitForTimeout(2500);
  expect((await p.innerText('#wvh')).startsWith('Ready to use'), 'verdict: ' + await p.innerText('#wvh'));
  expect(await p.innerText('#ws4') === 'Safe', 'backtracking: ' + await p.innerText('#ws4'));
});

await test('risky pattern is caught as catastrophic backtracking', async p => {
  await p.goto(BASE); await p.waitForTimeout(800);
  await p.click('[data-lib=risky]'); await p.waitForTimeout(3500);
  expect(await p.innerText('#ws4') === 'Hangs', 'expected Hangs, got ' + await p.innerText('#ws4'));
});

await test('works when the host blocks web workers', Object.assign(async p => {
  await p.goto(BASE); await p.waitForTimeout(500); await p.click('[data-lib=card]'); await p.waitForTimeout(1500);
  expect((await p.innerText('#wvh')).startsWith('Ready to use'), 'verdict: ' + await p.innerText('#wvh'));
  await p.click('[data-lib=risky]'); await p.waitForTimeout(1500);
  expect(await p.innerText('#ws4') === 'Hangs', 'fallback should predict the hang');
}, { init: BLOCK_WORKERS }));

await test('policy simulator verdicts on the samples', async p => {
  await p.goto(BASE + '#policy'); await p.waitForTimeout(500);
  expect((await p.innerText('#vh')).startsWith('Add a detector'), 'policy should start with no detectors');
  await add(p, 'b:card', 'b:aadhaar', 'b:pan', 'b:mobile');
  await p.click('[data-p=refund]'); await p.waitForTimeout(200);
  expect((await p.innerText('#vh')).startsWith('Block'), 'refund should block');
  await p.click('[data-p=noise]'); await p.waitForTimeout(200);
  expect((await p.innerText('#vh')).startsWith('Allow'), 'look-alikes should be allowed');
});

await test('a counted value inside a filtered one is still redacted', async p => {
  await p.goto(BASE + '#policy'); await p.waitForTimeout(400);
  await add(p, 'b:pan', 'b:email');
  await p.fill('#doc', 'Vendor BNZPM2501F@corp.example.com'); await p.waitForTimeout(300);
  const marks = await p.$$eval('#hl mark', m => m.map(x => x.className + ':' + x.textContent));
  expect(marks.includes('c:BNZPM2501F'), 'PAN should be marked as counted, got ' + marks.join(','));
});

await test('a hostile custom detector is paused, the page stays responsive', async p => {
  await p.goto(BASE + '#policy'); await p.waitForTimeout(400);
  await p.fill('#doc', 'access review complete for the quarterly audit cycle team!');
  await add(p, 'n'); await p.fill('#dets [data-k=re]', '^(\\w+\\s?)+$'); await p.waitForTimeout(1200);
  expect((await p.innerText('#dets .err')).startsWith('Paused'), 'custom detector should be paused');
});

await test('several custom detectors run together, then remove cleanly', async p => {
  await p.goto(BASE + '#policy'); await p.waitForTimeout(400);
  await p.fill('#doc', 'EMP-123456 and EMP-654321 joined; policy POL/2026/0042 renewed.');
  await add(p, 'n'); await p.fill('#dets [data-k=re] >> nth=0', 'EMP-\\d{6}');
  await add(p, 'n'); await p.fill('#dets [data-k=re] >> nth=1', 'POL/\\d{4}/\\d{4}'); await p.waitForTimeout(1200);
  const marks = await p.$$eval('#hl mark', m => m.map(x => x.textContent));
  expect(marks.join('|') === 'EMP-123456|EMP-654321|POL/2026/0042', 'marks: ' + marks.join('|'));
  expect((await p.innerText('#vh')).startsWith('Block'), 'two custom detectors over threshold should block');
  await p.click('#dets [data-rm] >> nth=0'); await p.click('#dets [data-rm] >> nth=0'); await p.waitForTimeout(300);
  expect((await p.innerText('#vh')).startsWith('Add a detector'), 'removing both should empty the policy');
});

await test('cloudflare rules: the example rule matches a scanner and not a visitor', async p => {
  await p.goto(BASE + '#cloudflare'); await p.waitForTimeout(500);
  expect(await p.innerText('#cfvh') === 'MATCH', 'example should match, got ' + await p.innerText('#cfvh'));
  expect((await p.innerText('#cftr')).includes('contains'), 'trace should list the sub-expressions');
  await p.click('[data-cs=browser]'); await p.waitForTimeout(300);
  expect(await p.innerText('#cfvh') === 'NO MATCH', 'visitor should not match, got ' + await p.innerText('#cfvh'));
  await p.click('[data-cs=internal]'); await p.waitForTimeout(300);
  expect(await p.innerText('#cfvh') === 'NO MATCH', 'internal IP should not match');
});

await test('cloudflare rules: Send to my site says not enabled when the function is absent', async p => {
  await p.goto(BASE + '#cloudflare'); await p.waitForTimeout(400);
  await p.click('#cfsend'); await p.waitForTimeout(500);
  expect(/not enabled on this deployment/.test(await p.textContent('#cfpmsg')), 'not-enabled message missing');
  expect(await p.isHidden('#cfptab'), 'result table should stay hidden');
  p.errors = p.errors.filter(e => !/404/.test(e)); // the expected 404 is logged by the browser, a CSP violation would not match
});

await test('cloudflare rules: Send to my site renders a probe result', async p => {
  await p.route('**/.netlify/functions/probe', r => r.fulfill({ status: 200, contentType: 'application/json',
    body: JSON.stringify({ status: 403, verdict: 'blocked-by-cloudflare', cfRay: 'abc', cfMitigated: 'challenge', server: 'cloudflare', cloudflare: true, ms: 42 }) }));
  await p.goto(BASE + '#cloudflare'); await p.waitForTimeout(400);
  await p.click('#cfsend'); await p.waitForSelector('#cfptab:not([hidden])');
  expect(await p.textContent('#cfpv') === 'blocked-by-cloudflare' && await p.textContent('#cfps') === '403' && await p.textContent('#cfpr') === 'abc', 'result not rendered');
});

await test('cloudflare rules: a look-ahead pattern is flagged as rejected by the Rust regex engine', async p => {
  await p.goto(BASE + '#cloudflare'); await p.waitForTimeout(400);
  await p.fill('#cfrule', 'http.request.uri.path matches "^/admin(?=/)"'); await p.waitForTimeout(400);
  expect((await p.innerText('#cfwarn')).includes('Look-ahead'), 'expected a look-ahead warning: ' + await p.innerText('#cfwarn'));
  expect((await p.innerText('#cfwarn')).includes('Business or Enterprise'), 'expected the plan note');
});

await test('cloudflare rules: a syntax error shows its position', async p => {
  await p.goto(BASE + '#cloudflare'); await p.waitForTimeout(400);
  await p.fill('#cfrule', 'http.host eq "a" and (http.user_agent contains "x"'); await p.waitForTimeout(400);
  expect(await p.innerText('#cfvh') === 'ERROR', 'expected ERROR');
  expect(/Error at position 21/.test(await p.innerText('#cfvs')), 'position missing: ' + await p.innerText('#cfvs'));
  await p.fill('#cfrule', 'http.nope eq "a"'); await p.waitForTimeout(400);
  expect(/Error at position 0: Unknown field/.test(await p.innerText('#cfvs')), 'unknown field: ' + await p.innerText('#cfvs'));
});

await test('cloudflare rules: evaluator semantics', async p => {
  await p.goto(BASE + '#cloudflare'); await p.waitForTimeout(400);
  const r = await p.evaluate(() => {
    const q = { method: 'POST', url: 'https://Shop.example.com:8443/a/b?x=1&x=2&y=%41', hdr: 'User-Agent: Curl/8\nX-Test: one\nX-Test: two', ip: '10.1.2.3', body: 'hello' };
    const t = s => { const o = cfEval(s, q); return o.err ? 'E:' + o.err.pos : o.v; };
    return [t('http.host eq "shop.example.com"'), t('http.request.full_uri eq "https://Shop.example.com:8443/a/b?x=1&x=2&y=%41"'),
      t('any(http.request.uri.args["x"][*] eq "2")'), t('http.request.uri.args["y"][0] eq "A"'), t('lower(http.user_agent) eq "curl/8"'),
      t('any(http.request.headers["x-test"][*] eq "two")'), t('all(http.request.headers["x-test"][*] eq "one")'),
      t('ip.src in {10.0.0.0/8 192.168.0.0/16}'), t('ip.src in {192.168.0.0/16}'), t('len(http.request.body.raw) ge 5 and ssl'),
      t('not (http.request.method eq "GET") xor false'), t('http.user_agent wildcard "curl*"'), t('http.user_agent strict wildcard "curl*"'),
      t('http.request.uri.path matches r"^/a/\\w$"'), t('http.request.uri.path eq r#"/a/b"#'), t('starts_with(http.request.uri.path, "/a")'), t('http.host bogus "x"')];
  });
  const want = [true, true, true, true, true, true, false, true, false, true, true, true, false, true, true, true, 'E:10'];
  expect(JSON.stringify(r) === JSON.stringify(want), 'got ' + JSON.stringify(r));
});

await test('cloudflare rules: ranges, inline flags, POSIX and Unicode classes, url_decode, host, wildcard', async p => {
  await p.goto(BASE + '#cloudflare'); await p.waitForTimeout(400);
  const r = await p.evaluate(() => {
    const q = { method: 'GET', url: 'https://u:p@A.com/Caf%C3%A9%ZZ%41?x=a+b', hdr: 'User-Agent: x', ip: '10.1.2.3', body: '' };
    const t = s => { const o = cfEval(s, q); return o.err ? 'E:' + o.err.msg : o.v; };
    const tp = (s, v) => t('http.request.uri.path matches r"' + s + '"') ;
    const q2 = u => cfEval('http.request.uri.path matches r"' + u[0] + '"', { method: 'GET', url: 'https://a.com' + u[1], hdr: '', ip: '1.1.1.1', body: '' }).v;
    return [t('len(http.request.uri.path) in {1..40}'), t('len(http.request.uri.path) in {1..3 99}'), t('http.host eq "a.com"'),
      q2(['foo(?i)bar', '/fooBAR']), q2(['(?i:abc)d', '/ABCd']), q2(['a(?-i)b', '/ab']),
      q2(['^/[[:alpha:]]+$', '/abc']), q2(['^/[[:alpha:]]+$', '/ab1']), q2(['^/[[:digit:][:upper:]]+$', '/A1']),
      q2(['^/\\p{L}+$', '/%C3%A9'.replace('%C3%A9', 'é')]), q2(['^/\\pL+$', '/ab']), q2(['^/\\P{L}+$', '/12']), q2(['^/\\p{Greek}\\-$', '/α-']),
      t('url_decode(http.request.uri.path) eq "/Café%ZZA"'), t('url_decode(http.request.uri.query, "r") eq "x=a b"'), t('url_decode(http.request.uri.path, "q") eq "x"'),
      t('lower(http.request.uri.path) eq "/caf%c3%a9%zz%41"'), t('upper("é") eq "é"'), t('http.request.uri.path wildcard r"/caf*"'),
      t('http.request.uri.path wildcard r"\\\\*"')];
  });
  const want = [true, false, true, true, true, true, true, false, true, true, true, true, true, true, true, 'E', true, true, true, false];
  expect(r.every((x, i) => i === 15 ? String(x).startsWith('E:url_decode()') : x === want[i]), 'got ' + JSON.stringify(r));
  const w = await p.evaluate(() => cfEval('http.host eq "a" or http.request.uri.path matches r"(?R)x"', { method: 'GET', url: 'https://a/', hdr: '', ip: '1.1.1.1', body: '' }).warn.some(x => x.k === 'warn' && /Recursion/.test(x.msg)));
  expect(w, 'recursion should warn');
  const wd = await p.evaluate(() => { const a = cfParse('http.host wildcard r"a\\\\*"'); return [a.ast.re.test('a\\b'), a.ast.re.test('a\\'), a.ast.re.test('a*')]; });
  expect(JSON.stringify(wd) === '[true,true,false]', 'wildcard \\\\* got ' + JSON.stringify(wd));
});

await test('product checks: recursion, \\g backreferences, trailing pipe after escaped backslash', async p => {
  await p.goto(BASE); await p.waitForTimeout(500);
  const r = await p.evaluate(() => {
    const v = (src, name) => productCheck(src, 'g').find(x => x.product.startsWith(name));
    const msg = (src, name) => v(src, name).issues.map(x => x.rule).join();
    return { r1: msg('a(?R)b', 'Cloudflare WAF'), r2: msg('(a)(?1)', 'Zscaler'), r3: msg('(?P<n>a)(?P>n)', 'Google'), r4: msg('(?<n>a)(?&n)', 'Cloudflare DLP'),
      g1: msg('(a)\\g1', 'Zscaler'), g2: msg('(a)\\g{1}', 'Zscaler'), g3: msg('(a)\\g{-1}', 'Zscaler'), flag: msg('(?i)ab', 'Zscaler'),
      lw: msg('abc\\\\|', 'Netskope').includes('lw'), lwEsc: msg('abc\\|', 'Netskope').includes('lw') };
  });
  const ok = r.r1.includes('rec') && r.r2.includes('rec') && r.r3.includes('rec') && r.r4.includes('rec') && [r.g1, r.g2, r.g3].every(x => x.includes('br')) && !r.flag.includes('rec') && r.lw && !r.lwEsc;
  expect(ok, 'got ' + JSON.stringify(r));
});

await test('product checks: lookahead, length cap and unbounded repeat verdicts', async p => {
  await p.goto(BASE); await p.waitForTimeout(500);
  const r = await p.evaluate(() => {
    const v = (src, name) => productCheck(src, 'g').find(x => x.product.startsWith(name));
    const la = '^(?=.*\\d)[A-Z]{3}\\d{4}$', long = 'a'.repeat(220);
    return {
      zsLa: v(la, 'Zscaler').ok, goLa: v(la, 'Google').ok, pcreLa: v(la, 'ModSecurity').ok,
      awsLong: v(long, 'AWS').ok, zsLong: v(long, 'Zscaler').ok,
      cfd: v('\\d+', 'Cloudflare DLP').ok, cfdBounded: v('\\d{1,12}', 'Cloudflare DLP').ok,
      zsBig: v('[a-z]{1,32}[a-z]+', 'Zscaler').ok, zsSmall: v('[a-z]{1,16}[a-z]+', 'Zscaler').ok,
      zsBr: v('(a)\\1', 'Zscaler').ok, escaped: v('\\(\\?=x\\)[(?=]', 'Zscaler').ok, flagOk: v('(?i)abc(?<n>d)', 'Zscaler').ok,
      pvGroup: v('(ab)+x', 'Microsoft Purview').ok, nsLead: v('-abc', 'Netskope').ok, empty: productCheck('', '').every(x => x.ok === 'ok')
    };
  });
  const want = { zsLa: 'no', goLa: 'no', pcreLa: 'ok', awsLong: 'no', zsLong: 'ok', cfd: 'no', cfdBounded: 'ok', zsBig: 'no', zsSmall: 'ok', zsBr: 'no', escaped: 'ok', flagOk: 'ok', pvGroup: 'no', nsLead: 'no', empty: true };
  expect(JSON.stringify(r) === JSON.stringify(want), 'got ' + JSON.stringify(r));
});

await test('product checks: the Engines tab lists verdicts with sources', async p => {
  await p.goto(BASE); await p.waitForTimeout(500);
  await p.fill('#wpat', '^(?=.*\\d)[A-Z]{3}\\d{4}$'); await p.waitForTimeout(500);
  await p.click('#wt-e'); await p.waitForTimeout(300);
  const row = n => p.locator('#wprod tr', { hasText: n });
  expect((await row('Zscaler ZIA').innerText()).includes('Rejected'), 'Zscaler should be Rejected');
  expect((await row('Google').innerText()).includes('Rejected'), 'Google should be Rejected');
  expect((await row('ModSecurity').innerText()).includes('Works'), 'PCRE should Work');
  const rels = await p.$$eval('#wprod a', a => a.map(x => x.rel + '|' + x.target));
  expect(rels.length > 3 && rels.every(r => r === 'noopener noreferrer|_blank'), 'source links need rel=noopener noreferrer');
});

// Zscaler-style dictionaries and engine expressions in the Policy simulator.
const zSetup = async (p, text) => {
  await p.goto(BASE + '#policy'); await p.waitForTimeout(800);
  await p.fill('#doc', text); await p.fill('#zdl [data-z="0"] [data-zk=re]', 'EMP-\\d{4}'); await p.waitForTimeout(900);
};
const zVer = p => p.innerText('#zver');

await test('dictionary ALL and UNIQUE counts differ on a repeated value', async p => {
  await zSetup(p, 'EMP-1111 EMP-1111 EMP-2222');
  expect((await zVer(p)).includes('D1.S = 3'), 'ALL should count 3: ' + await zVer(p));
  await p.selectOption('#zdl [data-zk=pu]', 'U'); await p.waitForTimeout(900);
  expect((await zVer(p)).includes('D1.S = 2'), 'UNIQUE should count 2: ' + await zVer(p));
  expect(await p.locator('#doc ~ #hl mark.c2, #hl mark.c2').count() === 3, 'dictionary matches should be highlighted');
  await p.evaluate(() => { Object.defineProperty(navigator, 'clipboard', { value: { writeText: async t => { window.__c = t; } }, configurable: true }); });
  await p.click('#zdl [data-zcopy]'); await p.waitForTimeout(200);
  const js = await p.evaluate(() => window.__c);
  expect(/"dictionaryType": "PATTERNS_AND_PHRASES"/.test(js) && /PATTERN_COUNT_TYPE_UNIQUE/.test(js), 'JSON export shape');
});

await test('pattern with any phrase counts only when a phrase is present', async p => {
  await zSetup(p, 'EMP-1111 here');
  await p.selectOption('#zdl [data-zk=mode]', 'MATCH_CUSTOM_ANY_PATTERN_WITH_ANY_PHRASE');
  await p.fill('#zdl [data-zk=ph]', 'Confidential'); await p.waitForTimeout(900);
  expect((await zVer(p)).includes('D1.S = 0'), 'no phrase should give 0: ' + await zVer(p));
  await p.fill('#doc', 'EMP-1111 here, CONFIDENTIAL'); await p.waitForTimeout(900);
  expect((await zVer(p)).includes('D1.S = 1'), 'phrase present should give 1: ' + await zVer(p));
  await p.fill('#zdl [data-zk=prox]', '3'); await p.waitForTimeout(900);
  expect((await zVer(p)).includes('D1.S = 0'), 'phrase too far for proximity 3: ' + await zVer(p));
});

await test('engine expression with AND NOT evaluates, and a malformed one reports a position', async p => {
  await zSetup(p, 'EMP-1111 EMP-2222');
  await p.click('#zadd'); await p.fill('#zdl [data-z="1"] [data-zk=ph]', 'secret'); await p.waitForTimeout(900);
  await p.fill('#zex', '(D1.S > 1) AND NOT (D2.S > 0)'); await p.waitForTimeout(300);
  expect((await zVer(p)).includes('Engine verdict: MATCH'), 'should match: ' + await zVer(p));
  await p.fill('#doc', 'EMP-1111 EMP-2222 secret'); await p.waitForTimeout(900);
  expect((await zVer(p)).includes('NO MATCH'), 'D2 present should fail NOT: ' + await zVer(p));
  await p.fill('#zex', '(D1.S > 1 AND'); await p.waitForTimeout(300);
  expect(/error at position \d+/.test(await p.innerText('#zerr')), 'malformed expression needs a position: ' + await p.innerText('#zerr'));
});

await test('dictionary pattern with a lookahead shows the Zscaler rejection', async p => {
  await zSetup(p, 'EMP-1111');
  await p.fill('#zdl [data-zk=re]', 'EMP(?=-)\\d+'); await p.waitForTimeout(900);
  expect(/Zscaler would reject/.test(await p.innerText('#zdl [data-ze="0"]')), 'rejection text missing');
});

// Microsoft Purview sensitive information type emulator.
const pvSetup = async (p, text) => {
  await p.goto(BASE + '#policy'); await p.evaluate(() => localStorage.removeItem('dlp-detector-lab-purview-v1'));
  await p.goto(BASE + '#policy'); await p.waitForTimeout(800);
  await p.fill('#doc', text); await p.waitForTimeout(900);
};
const pvVer = p => p.innerText('#pvv');

await test('purview: Luhn card with a keyword in proximity is High, without it is Low', async p => {
  await pvSetup(p, 'card 4111 1111 1111 1111');
  expect(/Highest confidence High \(85\)/.test(await pvVer(p)), 'keyword should give High: ' + await pvVer(p));
  await p.fill('#doc', 'number 4111 1111 1111 1111'); await p.waitForTimeout(900);
  expect(/Highest confidence Low \(65\)/.test(await pvVer(p)), 'no keyword should give Low: ' + await pvVer(p));
  await p.fill('#doc', 'card 4111 1111 1111 1112'); await p.waitForTimeout(900);
  expect(/0 instances/.test(await p.innerText('#pvn')) || /0 instance/.test(await p.innerText('#pvn')), 'Luhn failure should not count: ' + await p.innerText('#pvn'));
});

await test('purview: a keyword outside patternsProximity does not count', async p => {
  await pvSetup(p, 'card' + ' x'.repeat(200) + ' 4111 1111 1111 1111');
  expect(/Highest confidence Low/.test(await pvVer(p)), 'keyword 400 chars away is outside 300: ' + await pvVer(p));
  await p.fill('#pvb [data-pk=prox]', '500'); await p.waitForTimeout(900);
  expect(/Highest confidence High/.test(await pvVer(p)), 'proximity 500 should include it: ' + await pvVer(p));
});

await test('purview: Any minMatches=2 needs two distinct supporting elements', async p => {
  await pvSetup(p, 'card card 4111 1111 1111 1111');
  await p.click('#pvb [data-padds]'); await p.fill('#pvb [data-ps="1"] [data-pk=sv]', 'expiry');
  await p.fill('#pvb [data-pp="0"] [data-pk=preq]', ''); await p.fill('#pvb [data-pp="0"] [data-pk=pany]', 'S1, S2');
  await p.fill('#pvb [data-pp="0"] [data-pk=pamin]', '2'); await p.waitForTimeout(900);
  expect(/Highest confidence Low/.test(await pvVer(p)), 'one element twice is not two matches: ' + await pvVer(p));
  await p.fill('#doc', 'card expiry 4111 1111 1111 1111'); await p.waitForTimeout(900);
  expect(/Highest confidence High/.test(await pvVer(p)), 'two distinct elements should give High: ' + await pvVer(p));
});

await test('purview: a primary regex with two capturing groups shows the rejection', async p => {
  await pvSetup(p, 'card 4111 1111 1111 1111');
  await p.fill('#pvb [data-pk=re]', '(\\d{4}) (\\d{4})'); await p.waitForTimeout(900);
  expect(/Rejected/.test(await p.innerText('#pve')), 'rejection text missing: ' + await p.innerText('#pve'));
});

await test('purview: exported XML parses and has the right Entity and Pattern counts', async p => {
  await pvSetup(p, 'card 4111 1111 1111 1111');
  await p.fill('#pvb [data-ps="0"] [data-pk=sv]', 'card & <id>'); await p.waitForTimeout(300);
  await p.evaluate(() => { Object.defineProperty(navigator, 'clipboard', { value: { writeText: async t => { window.__c = t; } }, configurable: true }); });
  await p.click('#pvb [data-pcopy]'); await p.waitForTimeout(200);
  const r = await p.evaluate(() => { const x = window.__c.replace(/^<!--[\s\S]*?-->\s*/, ''); const d = new DOMParser().parseFromString(x, 'application/xml');
    return { err: !!d.querySelector('parsererror'), e: d.getElementsByTagName('Entity').length, p: d.getElementsByTagName('Pattern').length, t: d.getElementsByTagName('Term')[0]?.textContent, id: d.getElementsByTagName('IdMatch').length }; });
  expect(!r.err && r.e === 1 && r.p === 2 && r.id === 2 && r.t === 'card & <id>', 'XML shape: ' + JSON.stringify(r));
});

await test('every lesson accepts its own answer', async p => {
  await p.goto(BASE + '#learn'); await p.waitForTimeout(600);
  const n = await p.$$eval('#llist [data-l]', x => x.length);
  for (let i = 0; i < n; i++) {
    await p.click(`#llist [data-l="${i}"]`); await p.click('#lans'); await p.waitForTimeout(1800);
    expect(await p.isVisible('#lwon'), `lesson ${i + 1} answer did not pass`);
  }
});

await test('selectors slide by dragging', async p => {
  await p.goto(BASE); await p.waitForTimeout(1200);
  await drag(p, '#wt-m', '#wt-d');
  expect(await p.getAttribute('#wt-d', 'aria-selected') === 'true', 'tab drag failed');
  await p.click('[data-lib=card]'); await p.waitForTimeout(400);
  await drag(p, '[data-lib=card]', '[data-lib=iban]');
  expect(await p.getAttribute('[data-lib=iban]', 'aria-current') === 'true', 'library drag failed');
  await drag(p, '#nv-workbench', '#nv-policy');
  expect(await p.evaluate(() => location.hash) === '#policy', 'nav drag failed');
});


// ---- shareable links ----
const b64u = b => Buffer.from(b).toString('base64url');
async function shareLink(p, sel) {
  await p.evaluate(() => { Object.defineProperty(navigator, 'clipboard', { value: { writeText: async t => { window.__c = t; } }, configurable: true }); });
  await p.click(sel);
  await p.waitForFunction(s => document.querySelector(s).nextElementSibling.textContent === 'Link copied', sel);
  return p.evaluate(() => window.__c);
}
async function openShared(link) {
  const q = await page(); await q.goto(link); await q.waitForTimeout(900); return q;
}
const bannerText = q => q.textContent('#shbn');
const stored = (q, k) => q.evaluate(k => localStorage.getItem(k), k);

await test('share link round-trips the workbench without touching saved state', async p => {
  await p.goto(BASE); await p.waitForTimeout(800);
  await p.fill('#wpat', '\\bAB\\d{3}\\b'); await p.check('#wf-i');
  await p.fill('#wtext', 'ref AB123 and ab456'); await p.click('#wt-t'); await p.fill('#wyes', 'AB123\nab456'); await p.fill('#wno', 'AB12');
  await p.waitForTimeout(500);
  const link = await shareLink(p, '[data-sh=workbench]');
  expect(/#workbench\/s=[zu][A-Za-z0-9_-]+$/.test(link), 'link shape: ' + link.slice(0, 60));
  const q = await openShared(link);
  try {
    expect(await q.inputValue('#wpat') === '\\bAB\\d{3}\\b' && await q.isChecked('#wf-i'), 'pattern or flag not restored');
    expect(await q.inputValue('#wtext') === 'ref AB123 and ab456' && await q.inputValue('#wyes') === 'AB123\nab456' && await q.inputValue('#wno') === 'AB12', 'text or lists not restored');
    expect(/Loaded from a shared link/.test(await bannerText(q)) && await q.isVisible('#shbn'), 'banner missing');
    expect(await stored(q, 'dlp-lab-wb-v1') === null, 'shared state was saved without an edit');
    await q.click('#wt-t'); await q.fill('#wno', 'AB1'); await q.waitForTimeout(500);
    expect(await stored(q, 'dlp-lab-wb-v1') !== null, 'edit after a shared link did not save');
    await q.click('#shbx'); expect(!await q.isVisible('#shbn'), 'banner did not dismiss');
    expect(q.errors.length === 0, 'errors: ' + q.errors.join('|'));
  } finally { await q.context().close(); }
});

await test('share link round-trips the Cloudflare rule and sample request', async p => {
  await p.goto(BASE + '#cloudflare'); await p.waitForTimeout(600);
  await p.fill('#cfrule', 'http.host eq "shared.example.org"'); await p.fill('#cfurl', 'https://shared.example.org/x?y=1'); await p.fill('#cfip', '192.0.2.77');
  await p.waitForTimeout(400);
  const link = await shareLink(p, '[data-m=cf] .shr');
  expect(link.includes('#cloudflare/s='), 'link shape');
  const q = await openShared(link);
  try {
    expect(await q.inputValue('#cfrule') === 'http.host eq "shared.example.org"' && await q.inputValue('#cfurl') === 'https://shared.example.org/x?y=1' && await q.inputValue('#cfip') === '192.0.2.77', 'fields not restored');
    expect(await q.textContent('#cfvh') === 'NOT RUN' && await q.isVisible('#cfrun'), 'shared rule ran without pressing Run');
    await q.click('#cfrun'); await q.waitForTimeout(300);
    expect(await q.textContent('#cfvh') === 'MATCH', 'rule did not evaluate on the shared request');
    expect(/Loaded from a shared link/.test(await bannerText(q)), 'banner missing');
    expect(await stored(q, 'dlp-lab-cf-v1') === null, 'shared state was saved without an edit');
    expect(await q.evaluate(() => location.hash.startsWith('#cloudflare/')) && await q.isVisible('#v-cloudflare'), 'routing broke on the share fragment');
  } finally { await q.context().close(); }
});

// ---- AWS WAF mode ----
const awSet = async (p, rule, req) => {
  await p.goto(BASE + '#waf-aws'); await p.waitForTimeout(400);
  if (req) { for (const [id, v] of Object.entries(req)) await p.fill(id, v); }
  await p.fill('#awrule', typeof rule === 'string' ? rule : JSON.stringify(rule)); await p.waitForTimeout(400);
};
const BM = { ByteMatchStatement: { SearchString: '<script', FieldToMatch: { QueryString: {} }, PositionalConstraint: 'CONTAINS',
  TextTransformations: [{ Priority: 1, Type: 'LOWERCASE' }, { Priority: 0, Type: 'URL_DECODE' }] } };
await test('aws waf: ByteMatch CONTAINS with URL_DECODE then LOWERCASE matches an encoded mixed-case attack, not a benign request', async p => {
  await awSet(p, BM, { '#cfurl': 'https://www.example.com/s?q=%3CScRiPt%3Ealert(1)' });
  expect(await p.innerText('#cfvh') === 'MATCH', 'attack should match: ' + await p.innerText('#cfvs'));
  expect((await p.innerText('#cftr')).includes('URL_DECODE'), 'trace should list the transformations');
  await p.fill('#cfurl', 'https://www.example.com/s?q=shoes'); await p.waitForTimeout(400);
  expect(await p.innerText('#cfvh') === 'NO MATCH', 'benign should not match');
});
await test('aws waf: RegexMatch on SingleHeader user-agent', async p => {
  await awSet(p, { RegexMatchStatement: { RegexString: 'sqlmap/\\d', FieldToMatch: { SingleHeader: { Name: 'User-Agent' } }, TextTransformations: [{ Priority: 0, Type: 'NONE' }] } }, { '#cfhdr': 'User-Agent: sqlmap/1.7.2' });
  expect(await p.innerText('#cfvh') === 'MATCH', 'ua should match');
  await p.fill('#cfhdr', 'User-Agent: Mozilla/5.0'); await p.waitForTimeout(400);
  expect(await p.innerText('#cfvh') === 'NO MATCH', 'browser ua should not match');
});
await test('aws waf: NOT(IPSet) with CIDR', async p => {
  await awSet(p, { NotStatement: { Statement: { IPSetReferenceStatement: { Addresses: ['10.0.0.0/8'] } } } }, { '#cfip': '10.1.2.3' });
  expect(await p.innerText('#cfvh') === 'NO MATCH', 'internal ip is inside the set, NOT is false');
  await p.fill('#cfip', '203.0.113.9'); await p.waitForTimeout(400);
  expect(await p.innerText('#cfvh') === 'MATCH', 'outside ip should match NOT');
});
await test('aws waf: SizeConstraint on body', async p => {
  await awSet(p, { SizeConstraintStatement: { FieldToMatch: { Body: { OversizeHandling: 'CONTINUE' } }, ComparisonOperator: 'GT', Size: 10, TextTransformations: [{ Priority: 0, Type: 'NONE' }] } }, { '#cfbody': '0123456789ABC' });
  expect(await p.innerText('#cfvh') === 'MATCH', 'body of 13 bytes is over 10');
  await p.fill('#cfbody', 'short'); await p.waitForTimeout(400);
  expect(await p.innerText('#cfvh') === 'NO MATCH', 'short body should not match');
});
await test('aws waf: invalid JSON shows a position, unknown statements and a long regex are explained', async p => {
  await awSet(p, '{"ByteMatchStatement": {');
  expect(await p.innerText('#cfvh') === 'ERROR' && /Error at position \d+: Invalid JSON/.test(await p.innerText('#cfvs')), 'json position: ' + await p.innerText('#cfvs'));
  await p.fill('#awrule', '{"FooStatement":{}}'); await p.waitForTimeout(400);
  expect(/Unknown statement type "FooStatement"/.test(await p.innerText('#cfvs')), 'unknown: ' + await p.innerText('#cfvs'));
  await p.fill('#awrule', '{"GeoMatchStatement":{"CountryCodes":["US"]}}'); await p.waitForTimeout(400);
  expect(/not emulated/.test(await p.innerText('#cfvs')), 'geo: ' + await p.innerText('#cfvs'));
  await p.fill('#awrule', JSON.stringify({ RegexMatchStatement: { RegexString: 'a'.repeat(201), FieldToMatch: { UriPath: {} }, TextTransformations: [{ Priority: 0, Type: 'NONE' }] } })); await p.waitForTimeout(400);
  expect(/AWS WAF would reject/.test(await p.innerText('#cfvs')) && /200/.test(await p.innerText('#cfvs')), 'regex cap: ' + await p.innerText('#cfvs'));
});
await test('aws waf: share link round-trips the AWS mode', async p => {
  await awSet(p, BM, { '#cfurl': 'https://shared.example.org/s?q=%3Cscript%3E' });
  const link = await shareLink(p, '[data-m=aws] .shr');
  const q = await openShared(link);
  try {
    expect(await q.isVisible('#awrule') && (await q.inputValue('#awrule')).includes('ByteMatchStatement') && await q.inputValue('#cfurl') === 'https://shared.example.org/s?q=%3Cscript%3E', 'AWS state not restored');
    await q.click('#cfrun'); await q.waitForTimeout(300);
    expect(await q.textContent('#cfvh') === 'MATCH', 'shared AWS rule did not evaluate');
    expect(await q.isHidden('#cfrule'), 'Cloudflare editor should be hidden in AWS mode');
  } finally { await q.context().close(); }
  const r = await page(); await r.goto(BASE + '#cloudflare'); await r.waitForTimeout(400);
  try { expect(await r.isVisible('#cfrule') && await r.isHidden('#awrule'), 'Cloudflare stays the default'); } finally { await r.context().close(); }
});

// ---- Azure WAF mode ----
const azSet = async (p, rule, req) => {
  await p.goto(BASE + '#waf-azure'); await p.waitForTimeout(400);
  if (req) { for (const [id, v] of Object.entries(req)) await p.fill(id, v); }
  await p.fill('#azrule', typeof rule === 'string' ? rule : JSON.stringify(rule)); await p.waitForTimeout(400);
};
const azRule = (o = {}) => ({ name: 'r', priority: 1, ruleType: 'MatchRule', action: 'Block', matchConditions: [{ matchVariables: [{ variableName: 'QueryString' }], operator: 'Contains', negationConditon: false, matchValues: ['<script'], transforms: ['UrlDecode', 'Lowercase'] }], ...o });
await test('azure waf: Contains with UrlDecode and Lowercase matches an encoded mixed-case payload, not a benign one', async p => {
  await azSet(p, azRule(), { '#cfurl': 'https://www.example.com/s?q=%3CScRiPt%3Ealert(1)' });
  expect(await p.innerText('#cfvh') === 'MATCH' && /Block/.test(await p.innerText('#cfvs')), 'attack should match: ' + await p.innerText('#cfvs'));
  expect((await p.innerText('#cftr')).includes('UrlDecode gives'), 'trace should list the transforms');
  await p.fill('#cfurl', 'https://www.example.com/s?q=shoes'); await p.waitForTimeout(400);
  expect(await p.innerText('#cfvh') === 'NO MATCH', 'benign should not match');
});
await test('azure waf: RequestHeaders selector User-Agent with Regex', async p => {
  await azSet(p, azRule({ matchConditions: [{ matchVariables: [{ variableName: 'RequestHeaders', selector: 'user-agent' }], operator: 'Regex', matchValues: ['sqlmap/\\d'] }] }), { '#cfhdr': 'User-Agent: sqlmap/1.7.2' });
  expect(await p.innerText('#cfvh') === 'MATCH', 'ua should match: ' + await p.innerText('#cfvs'));
  await p.fill('#cfhdr', 'User-Agent: Mozilla/5.0'); await p.waitForTimeout(400);
  expect(await p.innerText('#cfvh') === 'NO MATCH', 'browser ua should not match');
});
await test('azure waf: negation on IPMatch', async p => {
  await azSet(p, azRule({ matchConditions: [{ matchVariables: [{ variableName: 'RemoteAddr' }], operator: 'IPMatch', negationCondition: true, matchValues: ['10.0.0.0/8'] }] }), { '#cfip': '10.1.2.3' });
  expect(await p.innerText('#cfvh') === 'NO MATCH', 'internal ip is in the range, negated is false');
  await p.fill('#cfip', '203.0.113.9'); await p.waitForTimeout(400);
  expect(await p.innerText('#cfvh') === 'MATCH', 'outside ip should match the negation');
});
await test('azure waf: in a policy the lower priority number wins; Log does not stop evaluation', async p => {
  const any = { matchVariables: [{ variableName: 'RequestMethod' }], operator: 'Any' };
  await azSet(p, { customRules: [azRule({ name: 'late', priority: 50, action: 'Block', matchConditions: [any] }), azRule({ name: 'early', priority: 5, action: 'Allow', matchConditions: [any] })] });
  expect(await p.innerText('#cfvh') === 'MATCH' && /"early"/.test(await p.innerText('#cfvs')) && /Allow/.test(await p.innerText('#cfvs')), 'early should win: ' + await p.innerText('#cfvs'));
  await p.fill('#azrule', JSON.stringify({ customRules: [azRule({ name: 'lg', priority: 1, action: 'Log', matchConditions: [any] }), azRule({ name: 'blk', priority: 2, action: 'Block', matchConditions: [any] })] })); await p.waitForTimeout(400);
  expect(/"blk"/.test(await p.innerText('#cfvs')) && /Logged by: lg/.test(await p.innerText('#cfvs')), 'log then block: ' + await p.innerText('#cfvs'));
});
await test('azure waf: Any operator needs the component to exist', async p => {
  await azSet(p, azRule({ matchConditions: [{ matchVariables: [{ variableName: 'RequestHeaders', selector: 'X-Debug' }], operator: 'Any' }] }), { '#cfhdr': 'User-Agent: a' });
  expect(await p.innerText('#cfvh') === 'NO MATCH', 'header absent');
  await p.fill('#cfhdr', 'User-Agent: a\nx-debug: 1'); await p.waitForTimeout(400);
  expect(await p.innerText('#cfvh') === 'MATCH', 'header present');
});
await test('azure waf: invalid JSON shows a position; unknown operator is explained', async p => {
  await azSet(p, '{"name": ');
  expect(await p.innerText('#cfvh') === 'ERROR' && /Error at position \d+: Invalid JSON/.test(await p.innerText('#cfvs')), 'json position: ' + await p.innerText('#cfvs'));
  await p.fill('#azrule', JSON.stringify(azRule({ matchConditions: [{ matchVariables: [{ variableName: 'QueryString' }], operator: 'Foo', matchValues: ['x'] }] }))); await p.waitForTimeout(400);
  expect(/operator must be one of/.test(await p.innerText('#cfvs')), 'operator: ' + await p.innerText('#cfvs'));
});
await test('azure waf: share link round-trips the Azure mode and holds until Run', async p => {
  await azSet(p, azRule(), { '#cfurl': 'https://shared.example.org/s?q=%3Cscript%3E' });
  const link = await shareLink(p, '[data-m=azure] .shr');
  const q = await openShared(link);
  try {
    expect(await q.isVisible('#azrule') && (await q.inputValue('#azrule')).includes('matchConditions') && await q.inputValue('#cfurl') === 'https://shared.example.org/s?q=%3Cscript%3E', 'Azure state not restored');
    expect(await q.textContent('#cfvh') === 'NOT RUN', 'shared rule should wait for Run');
    await q.click('#cfrun'); await q.waitForTimeout(300);
    expect(await q.textContent('#cfvh') === 'MATCH', 'shared Azure rule did not evaluate');
    expect(await q.isHidden('#awrule') && await q.isHidden('#cfrule'), 'other editors should be hidden');
  } finally { await q.context().close(); }
});

await test('share link round-trips the policy simulator with a temporary custom detector and the Zscaler and Purview panels', async p => {
  await p.goto(BASE + '#policy'); await p.waitForTimeout(800);
  await add(p, 'b:card', 'n');
  await p.fill('#doc', 'order 4111 1111 1111 1111 and QQ-777'); await p.fill('#d-c1 [data-k=re]', 'QQ-\\d{3}'); await p.fill('#d-c1 [data-k=name]', 'Shared custom');
  await p.fill('#zex', 'D1.S > 4'); await p.fill('#pvb [data-pk=name]', 'Shared entity');
  await p.waitForTimeout(500);
  const link = await shareLink(p, '[data-sh=policy]');
  const q = await openShared(link);
  try {
    expect(await q.inputValue('#doc') === 'order 4111 1111 1111 1111 and QQ-777', 'text not restored');
    expect(await q.locator('#d-card').count() === 1 && await q.locator('[data-c]').count() === 1, 'detectors not restored');
    expect(await q.inputValue('#d-c1 [data-k=name]') === 'Shared custom' && await q.inputValue('#d-c1 [data-k=re]') === 'QQ-\\d{3}', 'custom detector not restored');
    expect(await q.inputValue('#zex') === 'D1.S > 4' && await q.inputValue('#pvb [data-pk=name]') === 'Shared entity', 'Zscaler or Purview state not restored');
    expect(/Loaded from a shared link/.test(await bannerText(q)), 'banner missing');
    for (const k of ['dlp-detector-lab-v1', 'dlp-detector-lab-zia-v1', 'dlp-detector-lab-purview-v1']) expect(await stored(q, k) === null, k + ' was saved without an edit');
  } finally { await q.context().close(); }
});

await test('tampered, garbage and oversized links are refused and the page still works', async p => {
  const bad = {
    garbage: 'zAAAA', tampered: 'u' + b64u('{"src":'), notjson: 'u' + b64u('hello'), badtype: 'u' + b64u(JSON.stringify({ src: 42 })),
    badflags: 'u' + b64u(JSON.stringify({ fl: 'x' })), badval: 'u' + b64u(JSON.stringify({ val: 'constructor' })),
    toolong: 'u' + b64u(JSON.stringify({ src: 'a'.repeat(70000) })),
    bomb: 'z' + b64u(deflateRawSync(JSON.stringify({ text: 'a'.repeat(5_000_000) }))),
  };
  for (const [k, v] of Object.entries(bad)) {
    await p.goto('about:blank'); await p.goto(BASE + '#workbench/s=' + v); await p.waitForTimeout(500);
    expect(/This shared link could not be read/.test(await bannerText(p)), k + ': no error shown');
    await p.fill('#wpat', '\\d+'); await p.fill('#wtext', 'a 12'); await p.waitForTimeout(300);
    expect(/12/.test(await p.textContent('#wrows')) && await stored(p, 'dlp-lab-wb-v1') !== undefined, k + ': page stopped working');
  }
  await p.goto(BASE + '#workbench'); await p.waitForTimeout(500);
  await p.fill('#wtext', 'x'.repeat(70000)); await p.click('[data-sh=workbench]');
  await p.waitForFunction(() => /Too much data/.test(document.querySelector('[data-sh=workbench]').nextElementSibling.textContent));
});


// ---- review fixes ----
const ZK = 'dlp-detector-lab-zia-v1', PK = 'dlp-detector-lab-purview-v1', SK = 'dlp-detector-lab-v1';
const seed = (text, z, pv) => `localStorage.setItem(${JSON.stringify(SK)}, ${JSON.stringify(JSON.stringify({ text }))});` + (z ? `localStorage.setItem(${JSON.stringify(ZK)}, ${JSON.stringify(JSON.stringify(z))});` : '') + (pv ? `localStorage.setItem(${JSON.stringify(PK)}, ${JSON.stringify(JSON.stringify(pv))});` : '');
const zd = (o) => Object.assign({ name: 'D', mode: 'MATCH_CUSTOM_ANY_PATTERN_WITH_ANY_PHRASE', prox: 1, pats: [{ re: 'x', u: false }], phr: [] }, o);
const withInit = (init, fn) => { fn.init = init; return fn; };
const stubClip = p => p.evaluate(() => { Object.defineProperty(navigator, 'clipboard', { value: { writeText: async t => { window.__c = t; } }, configurable: true }); });

{ const T = 'x'.repeat(1000) + 'a'.repeat(2000) + 'y'.repeat(57000);
  await test('zscaler proximity scan is linear: 50 phrases, 2000 occurrences, 1000 matches finish under 1 s', withInit(
    () => { const T = 'x'.repeat(1000) + 'a'.repeat(2000) + 'y'.repeat(57000); localStorage.setItem('dlp-detector-lab-v1', JSON.stringify({ text: T }));
      localStorage.setItem('dlp-detector-lab-zia-v1', JSON.stringify({ expr: 'D1.S > 0', dicts: [{ name: 'D', mode: 'MATCH_CUSTOM_ANY_PATTERN_WITH_ANY_PHRASE', prox: 1, pats: [{ re: 'x', u: false }], phr: Array.from({ length: 50 }, () => ({ t: 'a', u: false })) }] })); },
    async p => {
      await p.goto(BASE + '#policy');
      const t0 = Date.now();
      await p.waitForFunction(() => /D1\.S = (at least )?2\b/.test(document.querySelector('#zver').textContent), null, { timeout: 5000 });
      const ms = Date.now() - t0, v = await p.textContent('#zver');
      expect(ms < 1000, 'took ' + ms + ' ms');
      expect(/D1\.S = (at least )?2\b/.test(v), 'wrong count: ' + v);
    })); }

await test('zscaler and purview case folding keeps offsets after a character that grows when lower-cased', withInit(
  seed('İİİİ conf XX', { expr: 'D1.S > 0', dicts: [zd({ pats: [{ re: 'XX', u: false }], phr: [{ t: 'conf', u: false }] })] }), async p => {
    await p.goto(BASE + '#policy'); await p.waitForTimeout(900);
    expect(/D1\.S = 1\b/.test(await p.textContent('#zver')), 'proximity lost after the dotted capital I: ' + await p.textContent('#zver'));
  }));

await test('zscaler: 1000-match cap is shown, phrases and patterns are trimmed in the JSON, whitespace-only patterns are skipped', withInit(
  seed('x'.repeat(1500), { expr: 'D1.S > 0', dicts: [zd({ mode: 'MATCH_ANY_CUSTOM_PHRASE_PATTERN_DICTIONARY', prox: 0, pats: [{ re: 'x', u: false }, { re: '   ', u: false }], phr: [{ t: '  hi  ', u: false }] })] }), async p => {
    await p.goto(BASE + '#policy'); await p.waitForTimeout(1200);
    expect(/at least 1,000 \(stopped\)/.test(await p.textContent('#zver')), 'cap missing in verdict: ' + await p.textContent('#zver'));
    await stubClip(p); await p.click('#zdl [data-zcopy]'); await p.waitForTimeout(200);
    const j = JSON.parse(await p.evaluate(() => window.__c));
    expect(j.patterns.length === 1 && j.phrases.length === 1 && j.phrases[0].phrase === 'hi', 'JSON not trimmed: ' + JSON.stringify(j));
  }));

await test('purview: cap is shown, out-of-range S9 makes a pattern unsatisfiable, XML comment and control characters are sanitised', withInit(
  seed('x'.repeat(1500), null, { name: 'a---b\u0001c', prox: 300, re: 'x', val: '', sup: [{ k: 'kw', v: 'zz', min: 1 }], pat: [{ c: 'High', req: 'S9', any: '', amin: 1, amax: '' }, { c: 'Low', req: '', any: '', amin: 1, amax: '' }], n: 1, lvl: 'Low' }), async p => {
    await p.goto(BASE + '#policy'); await p.waitForTimeout(1200);
    expect(/at least/.test(await p.textContent('#pvn')), 'cap missing: ' + await p.textContent('#pvn'));
    expect(/Highest confidence Low/.test(await p.textContent('#pvv')), 'S9 pattern was satisfied: ' + (await p.textContent('#pvv')).slice(0, 120));
    await stubClip(p); await p.click('#pvb [data-pcopy]'); await p.waitForTimeout(200);
    const x = await p.evaluate(() => window.__c);
    const c = /<Rules>\s*<!--([\s\S]*?)-->/.exec(x);
    expect(c && !/--/.test(c[1]) && c[1].includes('a- - -b') && !/[\u0000-\u0008]/.test(x), 'comment or control characters: ' + JSON.stringify(c && c[1]));
  }));

await test('removing a dictionary renumbers expression references and warns about the removed one', async p => {
  await p.goto(BASE + '#policy'); await p.waitForTimeout(600);
  await p.click('#zadd'); await p.click('#zadd');
  await p.fill('#zex', 'D1.S > 0 AND D3.S >= 0'); await p.click('#zdl [data-zrm="1"]'); await p.waitForTimeout(300);
  expect(await p.inputValue('#zex') === 'D1.S > 0 AND D2.S >= 0' && (await p.textContent('#znote')) === '', 'renumber without reference: ' + await p.inputValue('#zex'));
  await p.click('#zadd'); await p.fill('#zex', 'D1.S > 0 AND D2.S > 0 AND D3.S > 0'); await p.click('#zdl [data-zrm="1"]'); await p.waitForTimeout(300);
  expect(await p.inputValue('#zex') === 'D1.S > 0 AND D2.S > 0 AND D2.S > 0' && /D2 was removed; the expression still referred to it/.test(await p.textContent('#znote')), 'removed reference not flagged: ' + await p.inputValue('#zex') + ' / ' + await p.textContent('#znote'));
  await p.fill('#zex', 'D1.S > 0'); await p.waitForTimeout(100);
  expect(await p.textContent('#znote') === '', 'note should clear on edit');
});

await test('removing a purview supporting element renumbers pattern references and says where it was dropped', async p => {
  await p.goto(BASE + '#policy'); await p.waitForTimeout(600);
  await p.click('#pvb [data-padds]'); await p.click('#pvb [data-padds]');
  await p.fill('#pvb [data-pp="0"] [data-pk=preq]', 'S1, S3'); await p.fill('#pvb [data-pp="0"] [data-pk=pany]', 'S2');
  await p.click('#pvb [data-prms="1"]'); await p.waitForTimeout(300);
  expect(await p.inputValue('#pvb [data-pp="0"] [data-pk=preq]') === 'S1, S2' && await p.inputValue('#pvb [data-pp="0"] [data-pk=pany]') === '', 'references not renumbered: ' + await p.inputValue('#pvb [data-pp="0"] [data-pk=preq]'));
  expect(/S2 was removed and dropped from pattern 1/.test(await p.textContent('#pvnote')), 'note missing: ' + await p.textContent('#pvnote'));
});

// ---- shared WAF rules never run on load ----
const evil = { rule: 'http.request.uri.path matches "^(a+)+$"', url: 'https://x.example/' + 'a'.repeat(28) + '!', mode: 'cf' };
await test('a shared WAF link does not evaluate on load; it waits for Run', async p => {
  await p.goto('about:blank'); await p.goto(BASE + '#cloudflare/s=u' + b64u(JSON.stringify(evil))); await p.waitForTimeout(800);
  expect(await p.textContent('#cfvh') === 'NOT RUN' && await p.isVisible('#cfrun') && /Shared rules run when you press Run/.test(await p.textContent('#cfvs')), 'rule ran or note missing: ' + await p.textContent('#cfvh'));
  expect((await p.textContent('#cftr')).trim() === '', 'trace shown before Run');
  await p.fill('#cfip', '192.0.2.1'); await p.waitForTimeout(400);
  expect(await p.textContent('#cfvh') === 'NOT RUN', 'editing another field ran the shared rule');
  await p.click('#cfrun'); await p.waitForTimeout(300);
  expect(await p.textContent('#cfvh') !== 'NOT RUN' && !await p.isVisible('#cfrun'), 'Run did not evaluate');
});

await test('wildcard matcher: 30 stars on a 4000-character URL is fast and correct, with case rules', async p => {
  await p.goto(BASE + '#cloudflare'); await p.waitForTimeout(500);
  const run = async (rule, url) => { await p.fill('#cfurl', url); await p.fill('#cfrule', rule); await p.waitForFunction(() => document.querySelector('#cfvh').textContent !== 'Testing', null, { timeout: 3000 }); await p.waitForTimeout(350); return p.textContent('#cfvh'); };
  const stars = '*a'.repeat(30) + '*b', u = 'https://x.example/' + 'a'.repeat(4000);
  let t = Date.now();
  expect(await run('http.request.uri.path wildcard "' + stars + '"', u) === 'NO MATCH', 'should not match without a b');
  expect(await run('http.request.uri.path wildcard "' + stars + '"', u + 'b') === 'MATCH', 'should match with a trailing b');
  expect(Date.now() - t < 2500, 'too slow: ' + (Date.now() - t));
  expect(await run('http.request.uri.path wildcard "/*A*"', 'https://x.example/xay') === 'MATCH', 'wildcard is case-insensitive');
  expect(await run('http.request.uri.path strict wildcard "/*A*"', 'https://x.example/xay') === 'NO MATCH', 'swildcard is case-sensitive');
  expect(await run('http.request.uri.path wildcard "/a\\\\*b"', 'https://x.example/a*b') === 'MATCH' && await run('http.request.uri.path wildcard "/a\\\\*b"', 'https://x.example/axb') === 'NO MATCH', 'escaped star is literal');
});

await test('share link: clicking a tab does not overwrite saved state; typing does', async p => {
  await p.goto(BASE + '#workbench'); await p.waitForTimeout(500);
  await p.fill('#wpat', '\\d+'); await p.waitForTimeout(500);
  const before = await stored(p, 'dlp-lab-wb-v1');
  expect(before !== null, 'own state not saved');
  await p.fill('#wpat', '\\bQQ\\b'); await p.waitForTimeout(400);
  const lk = await shareLink(p, '[data-sh=workbench]');
  // put the first state back as the saved one, then open the link in the same browser context
  await p.fill('#wpat', '\\d+'); await p.waitForTimeout(500);
  const saved = await stored(p, 'dlp-lab-wb-v1');
  await p.goto('about:blank'); await p.goto(lk); await p.waitForTimeout(800);
  expect(await p.inputValue('#wpat') === '\\bQQ\\b', 'link not applied');
  await p.click('#wt-t'); await p.waitForTimeout(500);
  expect(await stored(p, 'dlp-lab-wb-v1') === saved, 'clicking a tab overwrote saved state');
  await p.fill('#wno', 'zz'); await p.waitForTimeout(500);
  expect(await stored(p, 'dlp-lab-wb-v1') !== saved, 'typing did not save');
});

await test('share link refuses state it could not decode again, with a reason', async p => {
  await p.goto(BASE + '#policy'); await p.waitForTimeout(600);
  await p.fill('#zdl [data-zk=name]', 'n'.repeat(200)); await p.waitForTimeout(200);
  await p.click('[data-sh=policy]');
  await p.waitForFunction(() => /Too much data to share: /.test(document.querySelector('[data-sh=policy]').nextElementSibling.textContent), null, { timeout: 3000 });
});

await test('plain hash routes still work', async p => {
  for (const v of ['policy', 'cloudflare', 'learn', 'workbench']) {
    await p.goto('about:blank'); await p.goto(BASE + '#' + v); await p.waitForTimeout(300);
    expect(await p.isVisible('#v-' + v), '#' + v + ' did not open');
  }
});

// ---- WAF review fixes: worker timeout, CIDR validation, JSON depth, all elements, Azure actions, byte sizes ----
const WQ = { method: 'GET', url: 'https://a.com/', hdr: '', ip: '1.1.1.1', body: '' };
await test('waf: a catastrophic regex is stopped by the worker timeout and the page stays responsive', async p => {
  await awSet(p, { RegexMatchStatement: { RegexString: '\\w*\\w*\\w*\\w*!', FieldToMatch: { SingleHeader: { Name: 'x' } }, TextTransformations: [{ Priority: 0, Type: 'NONE' }] } }, { '#cfhdr': 'x: ' + 'a'.repeat(2500) });
  await p.waitForFunction(() => document.querySelector('#cfvh').textContent === 'ERROR', null, { timeout: 5000 });
  expect(/Stopped: a regex took too long/.test(await p.innerText('#cfvs')), 'message: ' + await p.innerText('#cfvs'));
  await p.fill('#cfhdr', 'x: ab!'); await p.waitForFunction(() => document.querySelector('#cfvh').textContent === 'MATCH', null, { timeout: 5000 });
});
await test('waf: cfIp rejects bad prefix lengths, accepts IPv4-mapped IPv6, and a stray exception becomes ERROR', async p => {
  await p.goto(BASE + '#cloudflare'); await p.waitForTimeout(300);
  const r = await p.evaluate(() => ({ bad: ['10.0.0.0/abc', '10.0.0.0/8.5', '10.0.0.0/', '10.0.0.0/-1', '10.0.0.0/8/8', '::1/x'].map(x => cfIp(x)),
    ok: cfIp('10.0.0.0/8') && cfIp('::ffff:1.2.3.4').v === 4 && cfEval('ip.src in {1.2.3.0/24}', { method: 'GET', url: 'https://a.com/', hdr: '', ip: '::ffff:1.2.3.4', body: '' }).v === true,
    ev: cfEval('ip.src in {10.0.0.0/abc}', { method: 'GET', url: 'https://a.com/', hdr: '', ip: '1.1.1.1', body: '' }).err.msg }));
  expect(r.bad.every(x => x === null), 'bad prefixes accepted: ' + JSON.stringify(r.bad));
  expect(r.ok, 'valid forms'); expect(/Unexpected character|not a valid IP/.test(r.ev), 'cf msg: ' + r.ev);
  await p.evaluate(() => { window.__old = cfEval; });
  await p.fill('#cfurl', 'https://a.com/' + '%'.repeat(3)); await p.waitForTimeout(400);
  expect(await p.innerText('#cfvh') !== 'Testing', 'verdict stuck');
});
await test('waf: 8,192 nested JSON brackets follow InvalidFallbackBehavior instead of overflowing', async p => {
  await p.goto(BASE + '#cloudflare'); await p.waitForTimeout(300);
  const r = await p.evaluate(() => { const body = '['.repeat(8192) + ']'.repeat(8192), o = fb => awEval(JSON.stringify({ ByteMatchStatement: { SearchString: 'x', PositionalConstraint: 'CONTAINS', FieldToMatch: { JsonBody: { MatchScope: 'ALL', MatchPattern: { All: {} }, InvalidFallbackBehavior: fb } }, TextTransformations: [{ Priority: 0, Type: 'NONE' }] } }), { ...{ method: 'POST', url: 'https://a.com/', hdr: '', ip: '1.1.1.1' }, body });
    return { m: o('MATCH'), n: o('NO_MATCH') }; });
  expect(!r.m.err && r.m.v === true && !r.n.err && r.n.v === false, 'depth fallback: ' + JSON.stringify([r.m.err, r.m.v, r.n.v]));
});
await test('waf: elements past 25 are still tested; only the trace is capped', async p => {
  await p.goto(BASE + '#cloudflare'); await p.waitForTimeout(300);
  const r = await p.evaluate(() => { const args = Array.from({ length: 30 }, (_, i) => 'a' + i + '=' + (i === 29 ? 'needle' : 'x')).join('&'), q = { method: 'GET', url: 'https://a.com/?' + args, hdr: '', ip: '1.1.1.1', body: '' };
    const aw = awEval(JSON.stringify({ ByteMatchStatement: { SearchString: 'needle', PositionalConstraint: 'EXACTLY', FieldToMatch: { AllQueryArguments: {} }, TextTransformations: [{ Priority: 0, Type: 'NONE' }] } }), q);
    const az = azEval(JSON.stringify({ name: 'r', priority: 1, ruleType: 'MatchRule', action: 'Block', matchConditions: [{ matchVariables: [{ variableName: 'QueryString' }, { variableName: 'RequestHeaders' }], operator: 'Any' }] }), q);
    const az2 = azEval(JSON.stringify({ name: 'r', priority: 1, ruleType: 'MatchRule', action: 'Block', matchConditions: [{ matchVariables: [{ variableName: 'RequestCookies' }], operator: 'Equal', matchValues: ['needle'] }] }), { ...q, hdr: 'Cookie: ' + Array.from({ length: 30 }, (_, i) => 'c' + i + '=' + (i === 29 ? 'needle' : 'x')).join('; ') });
    return { aw: [aw.v, aw.trace.filter(t => /^arg /.test(t.x)).length, aw.trace[0].note], az2: [az2.v, az2.trace.find(t => /^Condition/.test(t.x)).note, az.v] }; });
  expect(r.aw[0] === true && r.aw[1] === 25 && /5 more elements tested, not shown/.test(r.aw[2]), 'aws: ' + JSON.stringify(r.aw));
  expect(r.az2[0] === true && /5 more elements tested, not shown/.test(r.az2[1]), 'azure: ' + JSON.stringify(r.az2));
});
await test('azure waf: AnomalyScoring continues like Log; Front Door enabledState Disabled is skipped', async p => {
  await p.goto(BASE + '#cloudflare'); await p.waitForTimeout(300);
  const r = await p.evaluate(() => { const c = [{ matchVariables: [{ variableName: 'RequestMethod' }], operator: 'Equal', matchValues: ['GET'] }], R = rs => azEval(JSON.stringify(rs), { method: 'GET', url: 'https://a.com/', hdr: '', ip: '1.1.1.1', body: '' });
    return { a: R([{ name: 'a', priority: 1, ruleType: 'MatchRule', action: 'AnomalyScoring', matchConditions: c }, { name: 'b', priority: 2, ruleType: 'MatchRule', action: 'Block', matchConditions: c }]),
      only: R([{ name: 'a', priority: 1, ruleType: 'MatchRule', action: 'AnomalyScoring', matchConditions: c }]),
      d: R([{ name: 'a', priority: 1, enabledState: 'Disabled', ruleType: 'MatchRule', action: 'Block', matchConditions: c }]),
      fd: R([{ name: 'a', priority: 150, enabledState: 'Enabled', ruleType: 'MatchRule', action: 'Block', matchConditions: c }]).warn.some(w => /1 to 100/.test(w.msg)),
      unk: R([{ name: 'a', priority: 1, ruleType: 'MatchRule', action: 'Frobnicate', matchConditions: c }]).warn.some(w => /ending evaluation/.test(w.msg)) }; });
  expect(r.a.act === 'Block' && /b/.test(r.a.sum) && /Logged by: a/.test(r.a.sum), 'anomaly then block: ' + r.a.sum);
  expect(r.only.act === '' && /Only Log rules matched/.test(r.only.sum), 'only anomaly: ' + r.only.sum);
  expect(r.d.v === false, 'disabled rule must not fire'); expect(!r.fd, 'priority warning is App Gateway only'); expect(r.unk, 'unknown action warning');
});
await test('aws waf: SizeConstraint after BASE64_DECODE counts the binary bytes', async p => {
  await p.goto(BASE + '#cloudflare'); await p.waitForTimeout(300);
  const v = await p.evaluate(() => ['BASE64_DECODE', 'HEX_DECODE'].map(t => awEval(JSON.stringify({ SizeConstraintStatement: { FieldToMatch: { Body: {} }, ComparisonOperator: 'EQ', Size: 2, TextTransformations: [{ Priority: 0, Type: t }] } }), { method: 'POST', url: 'https://a.com/', hdr: '', ip: '1.1.1.1', body: t === 'HEX_DECODE' ? 'fffe' : '//4=' }).v));
  expect(v[0] === true && v[1] === true, 'binary sizes: ' + JSON.stringify(v));
});

await browser.close(); server.close();
if (failed) { console.log(`\n${failed} test(s) failed`); process.exit(1); }
console.log('\nAll tests passed');
