import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const base = readFileSync('src/index.html', 'utf8');
const build = extra => {
  const d = mkdtempSync(join(tmpdir(), 'guard-'));
  writeFileSync(join(d, 'index.html'), base.replace('</script>', extra + '\n</script>'));
  return spawnSync('node', ['scripts/build.mjs'], { env: { ...process.env, BUILD_SRC: join(d, 'index.html'), BUILD_OUT: join(d, 'out') }, encoding: 'utf8' });
};

test('the real source builds (one allowed probe fetch)', () => assert.equal(build('').status, 0));
test('any other fetch fails the build', () => assert.equal(build("fetch('https://example.com/x');").status, 1));
test('a second probe fetch fails the build', () => assert.equal(build("fetch('/.netlify/functions/probe', {});").status, 1));
test('XHR still fails the build', () => assert.equal(build('new XMLHttpRequest();').status, 1));

for (const [name, code] of [
  ['location assignment', "location = 'https://x.test';"], ['location.href', "var u = location.href;"], ['window.location', "window.location.assign('/x');"],
  ['window.open', "window.open('/x');"], ['RTCPeerConnection', 'new RTCPeerConnection();'], ['EventSource', "new EventSource('/e');"],
  ['WebSocket', "new WebSocket('wss://x');"], ['dynamic import', "import('/x.js');"], ["['fetch']", "window['fetch']('/x');"],
  ['fetch spacing', "fetch ('/x');"], ['new Request', "new Request('/x');"], ['sendBeacon', "navigator.sendBeacon('/x');"],
]) test(`guard blocks ${name}`, () => assert.equal(build(code).status, 1));
for (const [name, tag] of [
  ['img src', '<img src="https://x.test/a.png">'], ['protocol-relative script', '<script src=//x.test/a.js></script>'],
  ['link preload', '<link rel="preload" href="https://x.test/a">'], ['iframe', "<iframe src='https://x.test'></iframe>"],
  ['form action', '<form action="https://x.test"></form>'], ['a ping', '<a href="/" ping="https://x.test">x</a>'],
]) test(`guard blocks ${name}`, () => assert.equal(build(tag).status, 1));
test('plain external <a href> and location.hash stay allowed', () => assert.equal(build("location.hash='#x'; var l='<a href=\"https://github.com/x\">g</a>';").status, 0));
