import test from 'node:test';
import assert from 'node:assert/strict';
import { isBlockedIp, classify, validate, rateLimited } from '../netlify/functions/probe.mjs';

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
