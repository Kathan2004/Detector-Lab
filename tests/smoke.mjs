// End-to-end checks against the built site with the production CSP enforced.
// Run: npm test   (set CHROMIUM_PATH to use an existing Chromium binary)
import { chromium } from 'playwright';
import { serve } from './serve.mjs';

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

console.log(`Testing ${BASE}`);

await test('security headers are served', async p => {
  const r = await p.goto(BASE);
  const h = r.headers();
  expect(/script-src 'sha256-/.test(h['content-security-policy'] || ''), 'CSP with script hashes missing');
  expect(/connect-src 'none'/.test(h['content-security-policy']), 'connect-src must be none');
  for (const k of ['strict-transport-security', 'x-content-type-options', 'referrer-policy', 'permissions-policy', 'x-frame-options'])
    expect(h[k], `${k} missing`);
});

await test('workbench runs the card pattern in a worker', async p => {
  await p.goto(BASE); await p.waitForTimeout(2500);
  expect((await p.innerText('#wvh')).startsWith('Ready to use'), 'verdict: ' + await p.innerText('#wvh'));
  expect(await p.innerText('#ws4') === 'Safe', 'backtracking: ' + await p.innerText('#ws4'));
});

await test('risky pattern is caught as catastrophic backtracking', async p => {
  await p.goto(BASE); await p.waitForTimeout(800);
  await p.click('[data-lib=risky]'); await p.waitForTimeout(3500);
  expect(await p.innerText('#ws4') === 'Hangs', 'expected Hangs, got ' + await p.innerText('#ws4'));
});

await test('works when the host blocks web workers', Object.assign(async p => {
  await p.goto(BASE); await p.waitForTimeout(1500);
  expect((await p.innerText('#wvh')).startsWith('Ready to use'), 'verdict: ' + await p.innerText('#wvh'));
  await p.click('[data-lib=risky]'); await p.waitForTimeout(1500);
  expect(await p.innerText('#ws4') === 'Hangs', 'fallback should predict the hang');
}, { init: BLOCK_WORKERS }));

await test('policy simulator verdicts on the samples', async p => {
  await p.goto(BASE + '#policy'); await p.waitForTimeout(500);
  await p.click('[data-p=refund]'); await p.waitForTimeout(200);
  expect((await p.innerText('#vh')).startsWith('Block'), 'refund should block');
  await p.click('[data-p=noise]'); await p.waitForTimeout(200);
  expect((await p.innerText('#vh')).startsWith('Allow'), 'look-alikes should be allowed');
});

await test('a counted value inside a filtered one is still redacted', async p => {
  await p.goto(BASE + '#policy'); await p.waitForTimeout(400);
  await p.fill('#doc', 'Vendor BNZPM2501F@corp.example.com'); await p.waitForTimeout(300);
  const marks = await p.$$eval('#hl mark', m => m.map(x => x.className + ':' + x.textContent));
  expect(marks.includes('c:BNZPM2501F'), 'PAN should be marked as counted, got ' + marks.join(','));
});

await test('a hostile custom detector is paused, the page stays responsive', async p => {
  await p.goto(BASE + '#policy'); await p.waitForTimeout(400);
  await p.fill('#doc', 'access review complete for the quarterly audit cycle team!');
  await p.fill('#c-re', '^(\\w+\\s?)+$'); await p.check('#c-on'); await p.waitForTimeout(1200);
  expect((await p.innerText('#c-err')).startsWith('Paused'), 'custom detector should be paused');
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
  await drag(p, '[data-lib=card]', '[data-lib=iban]');
  expect(await p.getAttribute('[data-lib=iban]', 'aria-current') === 'true', 'library drag failed');
  await drag(p, '#nv-workbench', '#nv-policy');
  expect(await p.evaluate(() => location.hash) === '#policy', 'nav drag failed');
});

await browser.close(); server.close();
if (failed) { console.log(`\n${failed} test(s) failed`); process.exit(1); }
console.log('\nAll tests passed');
