import test from 'node:test';
import assert from 'node:assert/strict';
import { parseArgs, parseHeaders, withRunId, zoneCandidates, formatIncident, newRunId } from '../cli/live-check.mjs';

test('parseArgs cf', () => {
  const a = parseArgs(['cf', 'https://x.test/', '-X', 'POST', '-H', 'A: 1', '-H', 'B: 2', '-d', 'body', '--wait', '0']);
  assert.deepEqual([a.cmd, a.pos[0], a.X, a.d, a.wait, a.H.length], ['cf', 'https://x.test/', 'POST', 'body', 0, 2]);
});
test('parseArgs zia and unknown option', () => {
  const a = parseArgs(['zia', '--find', 'lcabc', '--since', '60', '--yes']);
  assert.deepEqual([a.find, a.since, a.yes], ['lcabc', 60, true]);
  assert.throws(() => parseArgs(['cf', '--nope']), /unknown option/);
});
test('parseHeaders keeps colons in values', () => {
  assert.deepEqual(parseHeaders(['X-A:  1', 'Referer: https://a.test:8080/']), { 'X-A': '1', Referer: 'https://a.test:8080/' });
  assert.throws(() => parseHeaders(['nocolon']), /bad header/);
});
test('withRunId appends or extends the query', () => {
  const run = newRunId();
  assert.match(run, /^lc[0-9a-f]{10}$/);
  assert.equal(withRunId('https://h.test/p', 'lc1'), 'https://h.test/p?live_check=lc1');
  assert.equal(withRunId('https://h.test/p?a=1', 'lc1'), 'https://h.test/p?a=1&live_check=lc1');
});
test('zoneCandidates walk up and stop before the TLD', () => {
  assert.deepEqual(zoneCandidates('a.b.example.com'), ['a.b.example.com', 'b.example.com', 'example.com']);
});
test('formatIncident prints rule, hit engines and sorted dictionaries', () => {
  const out = formatIncident({ internalId: 'I1', transactionId: 'T1', sourceActions: ['BLOCK'], severity: 'HIGH', sourceType: 'WEB',
    matchingPolicies: { rules: [{ name: 'R', id: 5 }], engines: [{ name: 'E1', assignedToHitRule: true }, { name: 'E2' }],
      dictionaries: [{ name: 'D1', matchCount: 1, assignedToHitRule: true }, { name: 'D2', matchCount: 9 }] } });
  assert.match(out, /Incident  I1  transaction T1/);
  assert.match(out, /Action  BLOCK/);
  assert.match(out, /Rule    R \(5\)/);
  assert.match(out, /Engine  E1/);
  assert.doesNotMatch(out, /E2/);
  assert.ok(out.indexOf('D2') < out.indexOf('D1'));
  assert.match(out, /D2: 9 match\(es\)  \(not in the hit rule\)/);
});

test('--close rejects option-like and odd ids', () => {
  assert.equal(parseArgs(['zia', '--close', 'inc-123_x']).close, 'inc-123_x');
  for (const bad of ['--yes', '-x', 'a/b', 'a b', '../x']) assert.throws(() => parseArgs(['zia', '--close', bad]), /--close needs/, bad);
  assert.throws(() => parseArgs(['zia', '--close']), /--close needs/);
});
