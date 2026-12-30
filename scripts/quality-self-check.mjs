import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  computeCoverageMetrics, parseJunitXml, parseLcov, parseMetricsOutput, parseUnifiedDiffAddedLines,
} from './quality-gate.mjs';

const targets = ['quality-gate.mjs', 'quality-self-check.mjs'];

function fileCoverage(file, lcov, changes) {
  const lines = lcov.files.get(file);
  assert.ok(lines?.size, `${file}: missing line coverage`);
  const added = changes.get(file) ?? new Set();
  const report = computeCoverageMetrics({ files: new Map([[file, lines]]) }, new Map([[file, added]]));
  assert.equal(report.diffLinesFound, added.size, `${file}: missing coverage data for added lines`);
  assert.ok(report.totalPct >= 90, `${file}: need 90% total coverage`);
  assert.ok(!added.size || report.diffPct >= 95, `${file}: need 95% coverage on added lines`);
  return { file, total: report.totalPct, diff: report.diffPct };
}

function checkComplexity(raw) {
  const { functionFiles, cyclomaticViolations } = parseMetricsOutput(raw, 0, 10);
  for (const file of ['before.mjs', ...targets]) {
    assert.ok(functionFiles.includes(file), `No functions measured for ${file}`);
  }

  // Each existing over-limit function can match at most one occurrence in the evaluator.
  const previous = new Map();
  for (const fn of cyclomaticViolations) {
    if (fn.file === 'before.mjs') previous.set(fn.name, fn.cyclo);
  }
  const current = cyclomaticViolations.filter(fn => targets.includes(fn.file));
  for (const fn of current) {
    const ceiling = fn.file === 'quality-gate.mjs' ? previous.get(fn.name) ?? 10 : 10;
    assert.ok(fn.cyclo <= ceiling, `${fn.file} ${fn.name}: cyclomatic complexity ${fn.cyclo} exceeds ${ceiling}`);
    previous.delete(fn.name);
  }
  return current.length;
}

export function checkControlPlane({ junit, coverage, diff, metrics }) {
  const suite = parseJunitXml(junit);
  assert.ok(suite?.total > 0 && suite.total === suite.passed, 'JUnit must contain only executed, passing tests');
  const lcov = parseLcov(coverage);
  const changes = parseUnifiedDiffAddedLines(diff);
  return {
    tests: suite.total,
    aboveLimit: checkComplexity(metrics),
    files: targets.map(name => fileCoverage(`scripts/${name}`, lcov, changes)),
  };
}

export function checkDirectory(directory) {
  const read = (file) => readFileSync(resolve(directory, file), 'utf8');
  return checkControlPlane({
    junit: read('controller.xml'), coverage: read('controller.lcov'),
    diff: read('controller.diff'), metrics: read('controller.metrics'),
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  console.log(checkDirectory(process.argv[2]));
}
