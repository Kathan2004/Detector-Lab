import test from 'node:test';
import assert from 'node:assert/strict';
import probe, { isBlockedIp, classify, validate, rateLimited, rateBuckets, safeLookup } from '../netlify/functions/probe.mjs';

test('SSRF blocklist', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '169.254.169.254', '172.16.0.1', '192.168.1.1', '100.64.0.1', '100.127.255.255',
    '224.0.0.1', '0.0.0.0', '::1', '::', 'fc00::1', 'fd12::1', 'fe80::1', 'ff02::1', '::ffff:127.0.0.1']) {
    assert.equal(isBlockedIp(ip), true, ip);
  }
  for (const ip of ['1.1.1.1', '8.8.8.8', '100.128.0.1', '172.32.0.1', '2606:4700::1111', '::ffff:8.8.8.8']) {
    assert.equal(isBlockedIp(ip), false, ip);
  }
});

const h = o => ({ get: n => o[n.toLowerCase()] ?? null });
test('verdicts', () => {
  assert.equal(classify({ status: 200, headers: h({}) }), 'not-on-cloudflare');
  assert.equal(classify({ status: 403, headers: h({ server: 'Zscaler/6.2' }) }), 'blocked-by-zscaler');
  assert.equal(classify({ status: 200, headers: h({ 'cf-ray': 'a' }) }), 'passed');
  assert.equal(classify({ status: 302, headers: h({ 'cf-ray': 'a' }) }), 'passed');
  assert.equal(classify({ status: 200, headers: h({ 'cf-ray': 'a', 'cf-mitigated': 'challenge' }) }), 'blocked-by-cloudflare');
  assert.equal(classify({ status: 403, headers: h({ 'cf-ray': 'a', server: 'cloudflare' }), body: '<title>Attention Required! | Cloudflare</title>' }), 'blocked-by-cloudflare');
  assert.equal(classify({ status: 403, headers: h({ 'cf-ray': 'a', server: 'cloudflare' }), body: 'forbidden by app' }), 'origin-error');
  assert.equal(classify({ status: 500, headers: h({ 'cf-ray': 'a', server: 'cloudflare' }), body: 'oops' }), 'origin-error');
});

test('input validation', () => {
  assert.equal(validate({ url: 'https://example.com/x' }).error, undefined);
  for (const bad of [
    { url: 'http://example.com' }, { url: 'https://example.com:8443' }, { url: 'https://127.0.0.1' },
    { url: 'https://[::1]/' }, { url: 'nope' }, { url: 'https://a.com', method: 'PUT' },
    { url: 'https://a.com', headers: { Host: 'x' } }, { url: 'https://a.com', headers: { cookie: 'x' } },
    { url: 'https://a.com', headers: Object.fromEntries(Array.from({ length: 11 }, (_, i) => ['h' + i, 'v'])) },
    { url: 'https://a.com', body: 'x'.repeat(8193) }, { url: 'https://u:p@a.com' },
  ]) assert.ok(validate(bad).error, JSON.stringify(bad).slice(0, 60));
});

test('rate limit: 10 per host per minute', () => {
  const t = 1e6;
  for (let i = 0; i < 10; i++) assert.equal(rateLimited('r.test', t), false);
  assert.equal(rateLimited('r.test', t), true);
  assert.equal(rateLimited('r.test', t + 61000), false);
});

test('SSRF blocklist: IPv6 with embedded IPv4 and extra v4 ranges', () => {
  for (const ip of ['::ffff:7f00:1', '::ffff:10.0.0.1', '::ffff:a9fe:a9fe', '::7f00:1', '::127.0.0.1', '::a00:1',
    '64:ff9b::7f00:1', '64:ff9b::169.254.169.254', '2002:7f00:1::', '2002:a9fe:a9fe::1', '192.0.0.8', '198.18.0.1', '198.19.255.1', '::ffff:198.18.0.1']) {
    assert.equal(isBlockedIp(ip), true, ip);
  }
  for (const ip of ['::ffff:808:808', '::808:808', '64:ff9b::808:808', '2002:808:808::1', '192.0.1.1', '198.20.0.1', '2001:4860:4860::8888']) {
    assert.equal(isBlockedIp(ip), false, ip);
  }
});

test('connect-time lookup refuses blocked addresses', async () => {
  const err = await new Promise(r => safeLookup('localhost', {}, e => r(e)));
  assert.match(err.message, /blocked address/);
});

test('host is normalised', () => {
  assert.equal(validate({ url: 'https://Example.COM./x' }).host, 'example.com');
});

test('rate limit is per client and host, has a global cap and drops expired buckets', () => {
  const t = 5e6;
  for (let i = 0; i < 10; i++) rateLimited('c1|h.test', t);
  assert.equal(rateLimited('c1|h.test', t), true);
  assert.equal(rateLimited('c2|h.test', t), false);
  for (let i = 0; i < 57; i++) rateLimited(`c|h${i}`, t);   // 11 so far + 57 = global cap of 60 reached
  assert.equal(rateLimited('c3|other', t), true);
  rateLimited('late|x', t + 61000);
  assert.equal(rateBuckets(), 1);
});

test('request must be same-origin JSON', async () => {
  process.env.PROBE_ENABLED = '1';
  const mk = h => new Request('http://localhost/p', { method: 'POST', headers: h, body: '{"url":"nope"}' });
  assert.equal((await probe(mk({ 'content-type': 'text/plain' }))).status, 415);
  assert.equal((await probe(mk({ 'content-type': 'application/json', 'sec-fetch-site': 'cross-site' }))).status, 403);
  assert.equal((await probe(mk({ 'content-type': 'application/json', 'sec-fetch-site': 'same-origin' }))).status, 400);
  assert.equal((await probe(mk({ 'content-type': 'application/json' }))).status, 400);
});
