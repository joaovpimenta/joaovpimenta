import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkControlPlane, checkDirectory } from './quality-self-check.mjs';

function metrics(file, name, cyclo) {
  return [file, 'function | fields | cyclo | cognitive | lines | loc', `${name} | 0 | ${cyclo} | 0 | 1 | 1`, ''].join('\n');
}

function lcov(name, hits) {
  const lines = Array.from({ length: 20 }, (_, i) => `DA:${i + 1},${Number(i < hits)}`);
  return [`SF:scripts/${name}`, ...lines, 'end_of_record', ''].join('\n');
}

const input = {
  junit: '<testsuite tests="1"/>',
  coverage: lcov('quality-gate.mjs', 19) + lcov('quality-self-check.mjs', 18),
  diff: '+++ b/scripts/quality-gate.mjs\n@@ -0,0 +1,20 @@\n' + '+line\n'.repeat(20),
  metrics: metrics('before.mjs', 'existing', 20)
    + metrics('quality-gate.mjs', 'existing', 19)
    + metrics('quality-self-check.mjs', 'checkControlPlane', 10),
};

test('accept the exact 90/95 thresholds and complexity 10, including a smaller existing hotspot', () => {
  assert.deepEqual(checkControlPlane(input), {
    tests: 1, aboveLimit: 1,
    files: [
      { file: 'scripts/quality-gate.mjs', total: 95, diff: 95 },
      { file: 'scripts/quality-self-check.mjs', total: 90, diff: null },
    ],
  });
  assert.ok(checkControlPlane({ ...input, diff: '' }).files.every(row => row.diff === null));
});

test('reject skipped, empty, failed or malformed JUnit evidence', () => {
  for (const junit of ['<testsuite tests="2" skipped="1"/>', '<testsuite tests="0"/>',
    '<testsuite tests="1" errors="1"/>', '<testsuite tests="1" failures="1"/>', 'not xml']) {
    assert.throws(() => checkControlPlane({ ...input, junit }), /JUnit/);
  }
});

test('one file cannot compensate for another file or an uncovered addition', () => {
  const perfect = lcov('quality-gate.mjs', 20);
  const run = coverage => checkControlPlane({ ...input, coverage });
  assert.throws(() => run(perfect), /quality-self-check.*coverage/);
  assert.throws(() => run(perfect + lcov('quality-self-check.mjs', 17)), /90%/);
  assert.throws(() => run(lcov('quality-gate.mjs', 18) + lcov('quality-self-check.mjs', 20)), /95%/);
  assert.throws(() => checkControlPlane({ ...input, diff: '+++ b/scripts/quality-gate.mjs\n@@ -0,0 +21 @@\n+line\n' }), /missing/);
});

test('new, repeated, growing and unmeasured functions cannot borrow a legacy allowance', () => {
  const run = metrics => checkControlPlane({ ...input, metrics });
  assert.throws(() => run(input.metrics + metrics('quality-gate.mjs', 'other', 11)), /other/);
  assert.throws(() => run(input.metrics + metrics('quality-gate.mjs', 'existing', 11)), /existing/);
  assert.throws(() => run(input.metrics.replace('| 19 |', '| 21 |')), /existing/);
  assert.throws(() => run(input.metrics.replace('| 10 |', '| 11 |')), /checkControlPlane/);
  assert.throws(() => run(input.metrics.replace('quality-gate.mjs', 'other.mjs')), /quality-gate.mjs/);
  assert.throws(() => run(''), /before.mjs/);
});

test('the CI contract needs all four input files even when no lines were added', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'controller-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, 'controller.xml'), input.junit);
  writeFileSync(join(dir, 'controller.lcov'), input.coverage);
  writeFileSync(join(dir, 'controller.metrics'), input.metrics);
  assert.throws(() => checkDirectory(dir), /controller\.diff/);
  writeFileSync(join(dir, 'controller.diff'), '');
  assert.deepEqual(checkDirectory(dir), checkControlPlane({ ...input, diff: '' }));
});
