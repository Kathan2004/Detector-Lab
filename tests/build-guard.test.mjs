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
