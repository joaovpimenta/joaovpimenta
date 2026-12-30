import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  COVERAGE_REQUIRED_VARS,
  REQUIRED_PROJECT_VARS,
  computeCoverageMetrics,
  detectAndParseCoverage,
  discoverTestReports,
  evaluateQualityGate,
  formatConfigErrorSummary,
  formatMarkdownSummary,
  mergeCoverageMaps,
  parseCoberturaXml,
  parseJacocoXml,
  parseJunitXml,
  parseLcov,
  parseMetricsOutput,
  parseSarif,
  parseUnifiedDiffAddedLines,
  redactText,
  sanitizeSarif,
  validateProjectVariables,
} from './quality-gate.mjs';

function sarif(results = []) {
  return JSON.stringify({
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: 'qlty' } },
        results,
      },
    ],
  });
}

function finding({ ruleId, level = 'warning', message = 'Issue', file = 'src/app.ts', line = 10, taxa = [] }) {
  return {
    ruleId,
    level,
    message: { text: message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: file },
          region: { startLine: line },
        },
      },
    ],
    taxa: taxa.map((id) => ({ id })),
  };
}

test('passes when check and smells are clean', () => {
  const report = evaluateQualityGate({
    scope: 'pr',
    enforcement: 'standard',
    qltyVersion: '0.672.0',
    baseRef: 'origin/main',
    configValidateExit: 0,
    checkExit: 0,
    checkSarifRaw: sarif([]),
    smellsEnabled: true,
    smellsExit: 0,
    smellsSarifRaw: sarif([]),
    metricsEnabled: false,
  });

  assert.equal(report.passed, true);
  assert.equal(report.outcome, 'PASS');
  assert.equal(report.counts.total, 0);
});

test('fails standard gate on high-confidence error finding from blocking analyzer', () => {
  const report = evaluateQualityGate({
    scope: 'pr',
    enforcement: 'standard',
    configValidateExit: 0,
    checkExit: 1,
    checkSarifRaw: sarif([
      finding({
        ruleId: 'actionlint:expression',
        level: 'error',
        message: 'property "foo" is not defined',
        file: '.github/workflows/ci.yml',
        line: 22,
      }),
    ]),
    smellsEnabled: true,
    smellsExit: 0,
    smellsSarifRaw: sarif([]),
    metricsEnabled: false,
  });

  assert.equal(report.passed, false);
  assert.equal(report.outcome, 'FAIL');
  assert.equal(report.counts.blocking, 1);
  assert.equal(report.counts.advisory, 0);
});

test('keeps advisory smells visible without blocking in standard mode', () => {
  const report = evaluateQualityGate({
    scope: 'pr',
    enforcement: 'standard',
    configValidateExit: 0,
    checkExit: 0,
    checkSarifRaw: sarif([]),
    smellsEnabled: true,
    smellsExit: 0,
    smellsSarifRaw: sarif([
      finding({
        ruleId: 'qlty:function-complexity',
        level: 'warning',
        message: 'Function with high complexity (count = 16): renderScene',
        file: 'engine/src/scene.ts',
        line: 40,
        taxa: ['structure'],
      }),
      finding({
        ruleId: 'qlty:nested-control-flow',
        level: 'warning',
        message: 'Deeply nested control flow (count = 4)',
        file: 'engine/src/scene.ts',
        line: 52,
        taxa: ['structure'],
      }),
    ]),
    metricsEnabled: false,
  });

  assert.equal(report.passed, true);
  assert.equal(report.outcome, 'PASS');
  assert.equal(report.counts.blocking, 0);
  assert.equal(report.counts.advisory, 2);
});

test('blocks maintainability smells when blockSmells or strict mode is enabled', () => {
  const smells = sarif([
    finding({
      ruleId: 'qlty:function-complexity',
      level: 'warning',
      message: 'Function with high complexity (count = 16): complexFn',
      taxa: ['structure'],
    }),
  ]);

  const strictReport = evaluateQualityGate({
    scope: 'pr',
    enforcement: 'strict',
    configValidateExit: 0,
    checkExit: 0,
    checkSarifRaw: sarif([]),
    smellsEnabled: true,
    smellsExit: 0,
    smellsSarifRaw: smells,
    metricsEnabled: false,
  });

  assert.equal(strictReport.passed, false);
  assert.equal(strictReport.outcome, 'FAIL');
  assert.equal(strictReport.counts.blocking, 1);
});

test('treats configured advisory plugins as non-blocking while still blocking secrets', () => {
  const report = evaluateQualityGate({
    scope: 'pr',
    enforcement: 'standard',
    advisoryPlugins: ['osv-scanner', 'zizmor'],
    configValidateExit: 0,
    checkExit: 1,
    checkSarifRaw: sarif([
      finding({
        ruleId: 'osv-scanner:CVE-2026-112949',
        level: 'warning',
        message: 'Existing dependency vulnerability',
        file: 'pnpm-lock.yaml',
        line: 1,
      }),
      finding({
        ruleId: 'zizmor:zizmor/unpinned-uses',
        level: 'error',
        message: 'Unpinned action reference',
        file: '.github/workflows/ci.yml',
        line: 10,
      }),
    ]),
    smellsEnabled: false,
    metricsEnabled: false,
  });

  assert.equal(report.passed, true);
  assert.equal(report.counts.advisory, 2);
  assert.equal(report.counts.blocking, 0);
});

test('blocks and redacts exposed secret findings in both JSON and Markdown summary', () => {
  const fakeToken = 'ghp_1234567890abcdefghijklmnopQRSTUV';
  const report = evaluateQualityGate({
    scope: 'pr',
    enforcement: 'standard',
    configValidateExit: 0,
    checkExit: 1,
    checkSarifRaw: sarif([
      finding({
        ruleId: 'gitleaks:github-pat',
        level: 'error',
        message: `GitHub Personal Access Token detected: ${fakeToken}`,
        file: 'scripts/leak.ts',
        line: 3,
        taxa: ['secret'],
      }),
    ]),
    smellsEnabled: false,
    metricsEnabled: false,
  });

  const md = formatMarkdownSummary(report);
  assert.equal(report.passed, false);
  assert.equal(report.counts.secrets, 1);
  assert.equal(report.counts.blocking, 1);
  assert.ok(!md.includes(fakeToken), 'Markdown summary must never contain raw secret');
  assert.ok(!JSON.stringify(report).includes(fakeToken), 'JSON report must never contain raw secret');
  assert.match(md, /REDACTED/);
});

test('report-only mode reports findings without failing, but still fails closed on tool crashes', () => {
  const findingsReport = evaluateQualityGate({
    scope: 'full',
    enforcement: 'report-only',
    configValidateExit: 0,
    checkExit: 1,
    checkSarifRaw: sarif([
      finding({ ruleId: 'actionlint:expression', level: 'error', message: 'Syntax error' }),
    ]),
    smellsEnabled: false,
    metricsEnabled: false,
  });
  assert.equal(findingsReport.passed, true);
  assert.equal(findingsReport.counts.advisory, 1);

  const crashReport = evaluateQualityGate({
    scope: 'full',
    enforcement: 'report-only',
    configValidateExit: 0,
    checkExit: 99,
    checkSarifRaw: '',
    smellsEnabled: false,
    metricsEnabled: false,
  });
  assert.equal(crashReport.passed, false);
  assert.equal(crashReport.outcome, 'ERROR');
  assert.ok(crashReport.systemErrors.length >= 1);
});

test('fails closed on invalid TOML config, malformed SARIF, or missing smells report', () => {
  const invalidConfig = evaluateQualityGate({
    scope: 'pr',
    enforcement: 'standard',
    configValidateExit: 2,
    checkExit: 0,
    checkSarifRaw: sarif([]),
    smellsEnabled: false,
    metricsEnabled: false,
  });
  assert.equal(invalidConfig.passed, false);
  assert.equal(invalidConfig.outcome, 'ERROR');

  const malformedSarif = evaluateQualityGate({
    scope: 'pr',
    enforcement: 'standard',
    configValidateExit: 0,
    checkExit: 0,
    checkSarifRaw: '{not-valid-json',
    smellsEnabled: true,
    smellsExit: 0,
    smellsSarifRaw: undefined,
    metricsEnabled: false,
  });
  assert.equal(malformedSarif.passed, false);
  assert.equal(malformedSarif.outcome, 'ERROR');
  assert.equal(malformedSarif.systemErrors.length, 2);
});

test('parses qlty metrics --functions output and flags cyclomatic complexity violations', () => {
  const sample = `
lab/src/harness/LabHarness.tsx

 function   | fields | cyclo | cognitive | lines | loc
------------+--------+-------+-----------+-------+-----
 LabHarness |      0 |    18 |        19 |   114 | 109
 navigate   |      0 |     1 |         0 |     4 |   4

engine/src/components/sequence/SequenceInput.tsx

 function      | fields | cyclo | cognitive | lines | loc
---------------+--------+-------+-----------+-------+-----
 SequenceInput |      0 |    13 |        22 |    66 |  61
`;

  const parsed = parseMetricsOutput(sample, 5, 10);
  assert.equal(parsed.totalFunctions, 3);
  assert.equal(parsed.overCyclo10, 2);
  assert.equal(parsed.overCognitive15, 2);
  assert.equal(parsed.cyclomaticViolations.length, 2);
  assert.equal(parsed.cyclomaticViolations[0].name, 'LabHarness');
  assert.equal(parsed.topHotspots[0].name, 'SequenceInput');

  const blocked = evaluateQualityGate({
    scope: 'pr',
    enforcement: 'standard',
    configValidateExit: 0,
    checkExit: 0,
    checkSarifRaw: sarif([]),
    smellsEnabled: false,
    metricsEnabled: true,
    metricsExit: 0,
    metricsRaw: sample,
    maxCyclomatic: 10,
  });
  assert.equal(blocked.passed, false);
  assert.equal(blocked.outcome, 'FAIL');
  assert.equal(blocked.gateViolations[0].category, 'cyclomatic');
  assert.match(formatMarkdownSummary(blocked), /Cyclomatic Complexity Violations \(> 10\)/);

  const advisory = evaluateQualityGate({
    scope: 'pr',
    enforcement: 'report-only',
    configValidateExit: 0,
    checkExit: 0,
    checkSarifRaw: sarif([]),
    smellsEnabled: false,
    metricsEnabled: true,
    metricsExit: 0,
    metricsRaw: sample,
    maxCyclomatic: 10,
  });
  assert.equal(advisory.passed, true);
});

test('parses LCOV, JaCoCo XML, and Cobertura XML coverage formats accurately', () => {
  const lcov = parseLcov(`
TN:
SF:/home/runner/work/are/are/src/math.ts
DA:1,1
DA:2,1
DA:3,0
LF:3
LH:2
end_of_record
`);
  assert.equal(lcov.format, 'lcov');
  assert.equal(lcov.files.get('src/math.ts').get(1), 1);
  assert.equal(lcov.files.get('src/math.ts').get(3), 0);

  const jacoco = parseJacocoXml(`
<report name="demo">
  <package name="com/example/service">
    <sourcefile name="OrderService.java">
      <line nr="10" mi="0" ci="4" mb="0" cb="0"/>
      <line nr="11" mi="3" ci="0" mb="0" cb="0"/>
    </sourcefile>
  </package>
</report>
`);
  assert.equal(jacoco.format, 'jacoco');
  assert.equal(jacoco.files.get('com/example/service/OrderService.java').get(10), 4);
  assert.equal(jacoco.files.get('com/example/service/OrderService.java').get(11), 0);

  const cobertura = parseCoberturaXml(`
<coverage version="1">
  <packages>
    <package name="app">
      <classes>
        <class name="calc.py" filename="app/calc.py">
          <lines>
            <line number="5" hits="2"/>
            <line number="6" hits="0"/>
          </lines>
        </class>
      </classes>
    </package>
  </packages>
</coverage>
`);
  assert.equal(cobertura.format, 'cobertura');
  assert.equal(cobertura.files.get('app/calc.py').get(5), 2);
  assert.equal(cobertura.files.get('app/calc.py').get(6), 0);

  assert.equal(detectAndParseCoverage('SF:src/a.js\nDA:1,1\nend_of_record\n', 'lcov.info').format, 'lcov');
});

test('computes total and diff coverage accurately including JaCoCo package suffix matching', () => {
  const jacoco = parseJacocoXml(`
<report name="java-app">
  <package name="com/acme/billing">
    <sourcefile name="Invoice.java">
      <line nr="1" mi="0" ci="2"/>
      <line nr="2" mi="0" ci="2"/>
      <line nr="3" mi="0" ci="2"/>
      <line nr="4" mi="0" ci="2"/>
      <line nr="5" mi="0" ci="2"/>
      <line nr="6" mi="0" ci="2"/>
      <line nr="7" mi="0" ci="2"/>
      <line nr="8" mi="0" ci="2"/>
      <line nr="9" mi="0" ci="2"/>
      <line nr="10" mi="3" ci="0"/>
    </sourcefile>
  </package>
</report>
`);

  const diff = `
diff --git a/src/main/java/com/acme/billing/Invoice.java b/src/main/java/com/acme/billing/Invoice.java
--- a/src/main/java/com/acme/billing/Invoice.java
+++ b/src/main/java/com/acme/billing/Invoice.java
@@ -8,0 +9,2 @@
+    return total;
+    logUnreachable();
`;

  const added = parseUnifiedDiffAddedLines(diff);
  const metrics = computeCoverageMetrics(mergeCoverageMaps([jacoco]), added);
  assert.equal(metrics.totalPct, 90);
  assert.equal(metrics.diffLinesFound, 2);
  assert.equal(metrics.diffLinesHit, 1);
  assert.equal(metrics.diffPct, 50);
  assert.deepEqual(metrics.uncoveredDiffLines, [
    { file: 'src/main/java/com/acme/billing/Invoice.java', line: 10 },
  ]);
});

test('parses JUnit XML without double-counting testsuites and enforces coverage + test thresholds', () => {
  const junit = parseJunitXml(`
<testsuites tests="4" failures="0" errors="0" skipped="1">
  <testsuite name="suiteA" tests="2" failures="0" errors="0" skipped="0"/>
  <testsuite name="suiteB" tests="2" failures="0" errors="0" skipped="1"/>
</testsuites>
`);
  assert.deepEqual(junit, {
    suites: 2,
    total: 4,
    failures: 0,
    errors: 0,
    skipped: 1,
    passed: 3,
  });

  const cov = parseLcov(`
SF:src/a.ts
DA:1,1
DA:2,1
DA:3,1
DA:4,1
DA:5,1
DA:6,1
DA:7,1
DA:8,1
DA:9,1
DA:10,0
end_of_record
`);
  const diff = `
+++ b/src/a.ts
@@ -1,0 +1,2 @@
+a
+b
`;

  const passReport = evaluateQualityGate({
    scope: 'pr',
    enforcement: 'standard',
    configValidateExit: 0,
    checkExit: 0,
    checkSarifRaw: sarif([]),
    smellsEnabled: false,
    metricsEnabled: false,
    coverageMode: 'required',
    minCoverageTotal: 90,
    minCoverageDiff: 90,
    minTests: 3, // Four reported, one skipped.
    allowSkippedTests: true,
    coverageReports: [cov],
    junitReports: [junit],
    diffRaw: diff,
  });
  assert.equal(passReport.passed, true);
  assert.equal(passReport.coverage.totalPct, 90);
  assert.equal(passReport.coverage.diffPct, 100);
  assert.match(formatMarkdownSummary(passReport), /Total line coverage/);

  const failSkipped = evaluateQualityGate({
    scope: 'pr',
    enforcement: 'standard',
    configValidateExit: 0,
    checkExit: 0,
    checkSarifRaw: sarif([]),
    smellsEnabled: false,
    metricsEnabled: false,
    coverageMode: 'required',
    minCoverageTotal: 95,
    minCoverageDiff: 90,
    minTests: 10,
    allowSkippedTests: false,
    coverageReports: [cov],
    junitReports: [junit],
    diffRaw: diff,
  });
  assert.equal(failSkipped.passed, false);
  assert.equal(failSkipped.outcome, 'FAIL');
  assert.equal(failSkipped.gateViolations.length, 3);
});

test('fails closed when QLTY_COVERAGE_MODE=required and coverage or JUnit reports are missing', () => {
  const report = evaluateQualityGate({
    scope: 'pr',
    enforcement: 'standard',
    configValidateExit: 0,
    checkExit: 0,
    checkSarifRaw: sarif([]),
    smellsEnabled: false,
    metricsEnabled: false,
    coverageMode: 'required',
    minCoverageTotal: 90,
    minCoverageDiff: 90,
    minTests: 1,
    coverageReports: [],
    junitReports: [],
  });
  assert.equal(report.passed, false);
  assert.equal(report.outcome, 'ERROR');
  assert.equal(report.systemErrors.length, 2);
  assert.match(report.systemErrors[0], /A esteira precisa ser corrigida/i);
});

test('redactText masks common credential formats in arbitrary messages', () => {
  const input = 'Found AKIAIOSFODNN7EXAMPLE and Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.abcdef123456 and password="supersecretvalue"';
  const redacted = redactText(input);
  assert.ok(!redacted.includes('AKIAIOSFODNN7EXAMPLE'));
  assert.ok(!redacted.includes('supersecretvalue'));
  assert.ok(!redacted.includes('eyJhbGciOiJIUzI1NiJ9'));
});

test('parseSarif handles UTF-8 BOM and UTF-16LE buffers cleanly', () => {
  const raw = sarif([finding({ ruleId: 'eslint:complexity', level: 'error', message: 'Complexity 11' })]);
  const utf8Bom = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(raw, 'utf8')]);
  const utf16le = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(raw, 'utf16le')]);

  assert.equal(parseSarif(utf8Bom).length, 1);
  assert.equal(parseSarif(utf16le).length, 1);
});

test('sanitizeSarif scrubs secret values, snippets, and secret partialFingerprints', () => {
  const fakeSecret = 'ghp_1234567890abcdefghijklmnopQRSTUV';
  const raw = JSON.stringify({
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: 'qlty' } },
        results: [
          {
            ruleId: 'gitleaks:github-pat',
            level: 'error',
            message: { text: `Leaked token: ${fakeSecret}` },
            partialFingerprints: { primary: 'abc123' },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: 'src/config.ts' },
                  region: { startLine: 1, snippet: { text: `const t = "${fakeSecret}"` } },
                },
              },
            ],
            taxa: [{ id: 'secret' }],
          },
        ],
      },
    ],
  });

  const clean = sanitizeSarif(raw);
  assert.ok(clean);
  assert.ok(!clean.includes(fakeSecret));
  const parsed = JSON.parse(clean);
  assert.equal(parsed.runs[0].results[0].partialFingerprints, undefined);
  assert.equal(parsed.runs[0].results[0].locations[0].physicalLocation.region.snippet, undefined);
});

test('validateProjectVariables fails with explicit pipeline fix justification when required vars are missing', () => {
  const result = validateProjectVariables({});
  assert.equal(result.valid, false);
  assert.equal(result.config, null);
  assert.match(result.justification, /A esteira precisa ser corrigida/i);
  assert.equal(result.problems.length, 8);
  for (const name of [
    'QLTY_SCOPE',
    'QLTY_ENFORCEMENT',
    'QLTY_VERSION',
    'QLTY_POLICY_REF',
    'QLTY_ENABLE_SMELLS',
    'QLTY_ENABLE_METRICS',
    'QLTY_MAX_CYCLOMATIC',
    'QLTY_COVERAGE_MODE',
  ]) {
    assert.ok(result.problems.some((p) => p.includes(name)), `Expected missing var ${name} to be reported`);
  }

  const summary = formatConfigErrorSummary(result);
  assert.match(summary, /A esteira precisa ser corrigida/i);
  assert.match(summary, /QLTY_MIN_COVERAGE_TOTAL/);
});

test('validateProjectVariables enforces coverage variables when QLTY_COVERAGE_MODE=required and rejects inconsistent cyclomatic config', () => {
  const missingCov = validateProjectVariables({
    QLTY_SCOPE: 'pr',
    QLTY_ENFORCEMENT: 'standard',
    QLTY_VERSION: '0.672.0',
    QLTY_POLICY_REF: 'qlty-v0.3.0',
    QLTY_ENABLE_SMELLS: 'true',
    QLTY_ENABLE_METRICS: 'false',
    QLTY_MAX_CYCLOMATIC: '10',
    QLTY_COVERAGE_MODE: 'required',
  });
  assert.equal(missingCov.valid, false);
  assert.equal(missingCov.problems.length, 4);
  assert.ok(missingCov.problems.some((p) => p.includes('QLTY_ENABLE_METRICS=true')));
  assert.ok(missingCov.problems.some((p) => p.includes('QLTY_MIN_COVERAGE_TOTAL')));
  assert.ok(missingCov.problems.some((p) => p.includes('QLTY_MIN_COVERAGE_DIFF')));
  assert.ok(missingCov.problems.some((p) => p.includes('QLTY_MIN_TESTS')));
});

test('validateProjectVariables resolves valid project variables and applies optional overrides', () => {
  const result = validateProjectVariables(
    {
      QLTY_SCOPE: 'pr',
      QLTY_ENFORCEMENT: 'standard',
      QLTY_VERSION: '0.672.0',
      QLTY_POLICY_REF: 'qlty-v0.3.0',
      QLTY_ENABLE_SMELLS: 'true',
      QLTY_ENABLE_METRICS: 'true',
      QLTY_MAX_CYCLOMATIC: '10',
      QLTY_COVERAGE_MODE: 'required',
      QLTY_MIN_COVERAGE_TOTAL: '90',
      QLTY_MIN_COVERAGE_DIFF: '90',
      QLTY_MIN_TESTS: '5',
      QLTY_ADVISORY_PLUGINS: 'osv-scanner, zizmor',
    },
    { scopeOverride: 'full', enforcementOverride: 'report-only' },
  );

  assert.equal(result.valid, true);
  assert.equal(result.justification, null);
  assert.deepEqual(result.config, {
    scope: 'full',
    enforcement: 'report-only',
    qltyVersion: '0.672.0',
    policyRef: 'qlty-v0.3.0',
    enableSmells: true,
    enableMetrics: true,
    maxCyclomatic: 10,
    coverageMode: 'required',
    minCoverageTotal: 90,
    minCoverageDiff: 90,
    minTests: 5,
    blockSmells: false,
    allowSkippedTests: true,
    diffFailOnEmpty: false,
    advisoryPlugins: 'osv-scanner,zizmor',
    artifactRetentionDays: 7,
  });
});

const exampleVariables = Object.fromEntries(
  [...REQUIRED_PROJECT_VARS, ...COVERAGE_REQUIRED_VARS].map(({ name, example }) => [name, example]),
);

test('all invalid project settings are reported together, without returning partial limits', () => {
  const keys = [
    ...Object.keys(exampleVariables), 'QLTY_BLOCK_SMELLS', 'QLTY_ALLOW_SKIPPED_TESTS',
    'QLTY_COVERAGE_DIFF_FAIL_ON_EMPTY', 'QLTY_ARTIFACT_RETENTION_DAYS', 'QLTY_ADVISORY_PLUGINS',
  ].filter(name => name !== 'QLTY_COVERAGE_MODE');
  const invalid = Object.fromEntries(keys.map(name => [name, '??']));
  const report = validateProjectVariables(
    { ...exampleVariables, ...invalid },
    { scopeOverride: 'unknown', enforcementOverride: 'unknown' },
  );
  assert.equal(report.valid, false);
  assert.equal(report.config, null);
  assert.deepEqual(report.problems.map(problem => problem.split('`')[1]),
    [...keys, 'scope_override', 'enforcement_override']);
  assert.equal(validateProjectVariables({ QLTY_COVERAGE_MODE: 'required' }).problems.length, 10);
  assert.equal(validateProjectVariables({ ...exampleVariables, QLTY_COVERAGE_MODE: '?' }).valid, false);
});

test('optional settings accept boundary values while an invalid mandatory value still rejects an override', () => {
  const vars = {
    ...exampleVariables, QLTY_MIN_COVERAGE_TOTAL: '0.00', QLTY_MIN_COVERAGE_DIFF: '100.00',
    QLTY_BLOCK_SMELLS: ' true ', QLTY_ALLOW_SKIPPED_TESTS: 'false', QLTY_COVERAGE_DIFF_FAIL_ON_EMPTY: 'true',
    QLTY_ARTIFACT_RETENTION_DAYS: '90', QLTY_MAX_CYCLOMATIC: '1',
  };
  const { config } = validateProjectVariables(vars);
  assert.equal(config.artifactRetentionDays, 90);
  assert.equal(config.minCoverageTotal, 0);
  assert.equal(config.minCoverageDiff, 100);
  assert.equal(config.blockSmells, true);
  assert.equal(config.allowSkippedTests, false);
  assert.equal(config.diffFailOnEmpty, true);
  assert.equal(config.maxCyclomatic, 1);
  assert.equal(validateProjectVariables({ ...vars, QLTY_SCOPE: '' }, { scopeOverride: 'pr' }).valid, false);
  assert.equal(validateProjectVariables({ ...vars, QLTY_ARTIFACT_RETENTION_DAYS: '91' }).valid, false);
  assert.equal(validateProjectVariables({ ...vars, QLTY_MIN_TESTS: '0' }).valid, false);
});

test('discoverTestReports auto-detects mixed LCOV, JaCoCo, and JUnit files in a directory', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qlty-reports-'));
  try {
    fs.mkdirSync(path.join(tmpDir, 'nested'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'lcov.info'), 'SF:src/a.ts\nDA:1,1\nend_of_record\n', 'utf8');
    fs.writeFileSync(
      path.join(tmpDir, 'nested', 'TEST-App.xml'),
      '<testsuite name="App" tests="3" failures="0" errors="0" skipped="0"/>',
      'utf8',
    );
    const found = discoverTestReports(tmpDir);
    assert.equal(found.coverageReports.length, 1);
    assert.equal(found.junitReports.length, 1);
    assert.equal(found.junitReports[0].total, 3);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI fails closed with pipeline fix justification when required QUALITY_* env vars are absent', () => {
  const scriptPath = path.join(path.dirname(fileURLToPath(import.meta.url)), 'quality-gate.mjs');
  const res = spawnSync(process.execPath, [scriptPath], {
    env: { PATH: process.env.PATH },
    encoding: 'utf8',
  });

  assert.equal(res.status, 1);
  assert.match(res.stderr, /A esteira precisa ser corrigida/i);
  assert.match(res.stderr, /QUALITY_SCOPE/);
  assert.match(res.stderr, /QUALITY_COVERAGE_MODE/);
});

const metricHeader = 'function | fields | cyclo | cognitive | lines | loc';
function withMetrics(raw, overrides = {}) {
  return evaluateQualityGate({
    scope: 'pr', enforcement: 'strict', configValidateExit: 0, checkExit: 0, checkSarifRaw: sarif(),
    metricsEnabled: true, metricsExit: 0, metricsRaw: raw, maxCyclomatic: 10, ...overrides,
  });
}

test('recognizes colored Qlty tables, enforces cyclomatic complexity, and accepts files without functions', () => {
  const table = ['src/a.ts', '', metricHeader, '--------+--------+-------+-----------+-------+-----',
    ' safe | 0 | 10 | 1 | 15 | 12 ', ' complex | 0 | 11 | 1 | 15 | 12 '];
  const colored = table.map((line) => line.split('|').map((cell) => `\x1b[0m${cell}\x1b[0m`).join('|')).join('\n');
  const report = withMetrics(colored);
  assert.equal(report.metrics.totalFunctions, 2);
  assert.deepEqual(report.metrics.cyclomaticViolations.map((entry) => entry.name), ['complex']);
  assert.equal(report.outcome, 'FAIL');
  assert.equal(withMetrics('').outcome, 'PASS');
  assert.equal(withMetrics(table.slice(0, 5).join('\n')).outcome, 'PASS');
});

test('unreadable or truncated metrics cannot certify complexity even with exit 0', () => {
  const header = `src/a.ts\n\n${metricHeader}\n`;
  for (const raw of [undefined, 'unexpected output', header, header + 'safe | 0 | 1 | 1 | 1 | 1\nbad | 0 | 1x | 0 | 3 | 2']) {
    const report = withMetrics(raw);
    assert.equal(report.outcome, 'ERROR');
    assert.match(report.systemErrors.join(' '), /metrics/i);
  }
});

function measuredGate(overrides = {}) {
  return withMetrics('', {
    coverageMode: 'required', minTests: 1, minCoverageTotal: 90, minCoverageDiff: 95,
    coverageReports: [parseLcov('SF:src/a.ts\nDA:1,1\nend_of_record\n')],
    junitReports: [parseJunitXml('<testsuite tests="1"/>')],
    diffRaw: '+++ b/src/a.ts\n@@ -0,0 +1 @@\n+one\n',
    ...overrides,
  });
}

test('JUnit counts sibling suites and direct test cases once, not parent totals', () => {
  const result = parseJunitXml(`<testsuites tests="5">
    <testsuite tests="4" skipped="1">
      <testcase name="x > y"/>
      <testsuite tests="2" skipped="1"/>
      <testsuite tests="1"><testcase><failure/></testcase></testsuite>
    </testsuite>
    <testsuite tests="1" errors="1"/>
    <![CDATA[<testsuite tests="999"/>]]>
  </testsuites>`);
  assert.equal(result.total, 5);
  assert.equal(result.failures, 1);
  assert.equal(result.errors, 1);
  assert.equal(result.skipped, 1);
  assert.equal(result.passed, 2);
  assert.equal(parseJunitXml('<testsuites tests="3" />').total, 3);
  assert.equal(parseJunitXml('<coverage/>'), null);
  assert.equal(parseJunitXml('<testsuite tests="2">'), null);
});

test('permitted skips are not executions and never satisfy the minimum', () => {
  const opts = { junitReports: [parseJunitXml('<testsuite tests="1" skipped="1"/>')], allowSkippedTests: true };
  const report = measuredGate({ ...opts, enforcement: 'standard' });
  assert.equal(report.passed, false);
  assert.deepEqual(report.gateViolations.map((v) => v.category), ['test-count']);
  assert.match(formatMarkdownSummary(report), /Tests executed \(JUnit\) \| 0 .*FAIL/);
  const advisory = measuredGate({ ...opts, enforcement: 'report-only' });
  assert.equal(advisory.passed, true);
  assert.equal(advisory.gateViolations[0].blocking, false);
});

function coveredLines(hit, count) {
  const lines = new Map();
  for (let n = 1; n <= count; n++) lines.set(n, Number(n <= hit));
  return [{ format: 'lcov', files: new Map([['src/a.ts', lines]]) }];
}

test('coverage is compared before rounding and the summary explains a blocked empty diff', () => {
  const report = measuredGate({ coverageReports: coveredLines(18000, 20001) });
  assert.equal(report.outcome, 'FAIL');
  assert.match(formatMarkdownSummary(report), /Total line coverage .*FAIL/);
  const close = measuredGate({
    coverageReports: coveredLines(19000, 20001), diffRaw: '+++ b/src/a.ts\n@@ -0,0 +1,20001 @@\n' + '+line\n'.repeat(20001),
  });
  assert.equal(close.outcome, 'FAIL');
  assert.match(formatMarkdownSummary(close), /New-code .*FAIL/);
  const docs = '+++ b/README.md\n@@ -0,0 +1 @@\n+Heading';
  const empty = measuredGate({ diffRaw: docs, diffFailOnEmpty: true });
  assert.equal(empty.outcome, 'FAIL');
  assert.match(formatMarkdownSummary(empty), /New-code .*FAIL/);
  assert.equal(measuredGate({ diffRaw: docs }).outcome, 'PASS');
});

test('strict rejects a partial diff report, preserving exclusions and the standard rollout', () => {
  const extra = '+++ b/src/b.ts\n@@ -0,0 +1 @@\n+two\n';
  const opts = {
    metricsRaw: `src/b.ts\n\n${metricHeader}\nrun | 0 | 2 | 1 | 1 | 1\n`,
    diffRaw: '+++ b/src/a.ts\n@@ -0,0 +1 @@\n+one\n' + extra,
  };
  const report = measuredGate(opts);
  assert.equal(report.outcome, 'FAIL');
  assert.match(formatMarkdownSummary(report), /src\/b\.ts/);
  assert.match(formatMarkdownSummary(report), /New-code .*FAIL/);
  assert.equal(measuredGate({ ...opts, enforcement: 'standard' }).outcome, 'PASS');
  assert.equal(measuredGate({ ...opts, diffRaw: opts.diffRaw.replace('src/b.ts', 'tests/b.test.ts') }).outcome, 'PASS');
  assert.equal(measuredGate({ ...opts, coverageReports: [parseLcov(
    'SF:src/a.ts\nDA:1,1\nend_of_record\nSF:src/b.ts\nDA:1,1\nend_of_record\n',
  )] }).outcome, 'PASS');
});

test('strict floors are 90% total, 95% diff, cyclomatic 10 and zero skips, preserving stricter limits', () => {
  const thresholds = {
    minCoverageTotal: 70, minCoverageDiff: 90, maxCyclomatic: 15,
    diffRaw: '+++ b/src/a.ts\n@@ -0,0 +1,20 @@\n' + '+line\n'.repeat(20), coverageReports: coveredLines(19, 20),
  };
  const boundary = measuredGate(thresholds);
  assert.equal(boundary.passed, true);
  assert.deepEqual(boundary.coverage.thresholds, { total: 90, diff: 95 });
  assert.equal(boundary.metrics.maxCyclomatic, 10);
  assert.equal(measuredGate({ ...thresholds, minCoverageTotal: 98 }).outcome, 'FAIL');
  assert.equal(measuredGate({ ...thresholds, minCoverageDiff: 96 }).outcome, 'FAIL');
  const below = { ...thresholds, coverageReports: coveredLines(18, 20) };
  assert.equal(measuredGate(below).outcome, 'FAIL');
  assert.equal(measuredGate({ ...below, enforcement: 'standard' }).outcome, 'PASS');
  const skipped = [parseJunitXml('<testsuite tests="2" skipped="1"/>')];
  assert.equal(measuredGate({ junitReports: skipped }).outcome, 'FAIL');
  assert.equal(measuredGate({ metricsEnabled: false, maxCyclomatic: null }).outcome, 'ERROR');
  assert.equal(measuredGate({ diffRaw: undefined }).outcome, 'ERROR');
});

function strictCli(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qlty-strict-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const write = (name, text) => {
    const filename = path.join(dir, name);
    fs.writeFileSync(filename, text);
    return filename;
  };
  const files = ['src/a.ts', 'src/b.ts'];
  const env = {
    PATH: process.env.PATH, NODE_V8_COVERAGE: process.env.NODE_V8_COVERAGE,
    QUALITY_SCOPE: 'pr', QUALITY_ENFORCEMENT: 'strict', QUALITY_QLTY_VERSION: '0.672.0',
    QUALITY_WORKSPACE_ROOT: dir, QUALITY_TEST_REPORTS_DIR: dir,
    QUALITY_CHECK_EXIT: '0', QUALITY_CHECK_SARIF: write('check.sarif', sarif()),
    QUALITY_SMELLS_ENABLED: 'true', QUALITY_SMELLS_EXIT: '0', QUALITY_SMELLS_SARIF: write('smells.sarif', sarif()),
    QUALITY_METRICS_ENABLED: 'true', QUALITY_METRICS_EXIT: '0', QUALITY_MAX_CYCLOMATIC: '20',
    QUALITY_METRICS_FILE: write('metrics.txt', files.map((f) => `${f}\n\n${metricHeader}\nrun | 0 | 3 | 1 | 2 | 2\n`).join('\n')),
    QUALITY_COVERAGE_MODE: 'required', QUALITY_MIN_COVERAGE_TOTAL: '80', QUALITY_MIN_COVERAGE_DIFF: '80',
    QUALITY_MIN_TESTS: '1', QUALITY_DIFF_FILE: write('pr.diff', files.map((f) => `+++ b/${f}\n@@ -0,0 +1 @@\n+x\n`).join('')),
    QUALITY_REPORT_PATH: path.join(dir, 'gate.json'), QUALITY_SUMMARY_PATH: path.join(dir, 'summary.md'),
    QUALITY_SANITIZED_CHECK_SARIF: path.join(dir, 'clean.sarif'), QUALITY_SANITIZED_SMELLS_SARIF: path.join(dir, 'clean-smells.sarif'),
  };
  const run = () => spawnSync(process.execPath, [fileURLToPath(new URL('./quality-gate.mjs', import.meta.url))], { env, encoding: 'utf8' });
  write('tests.xml', '<testsuite tests="1" />');
  const coverage = files.map((file) => `SF:${dir}/${file}\nDA:1,1\nend_of_record\n`);
  return { run, write, env, coverage, report: () => JSON.parse(fs.readFileSync(env.QUALITY_REPORT_PATH, 'utf8')) };
}

test('strict CLI reports a missing source and succeeds when both measured files are included', (t) => {
  const { run, write, env, coverage } = strictCli(t);
  write('lcov.info', coverage[0]);
  assert.equal(run().status, 1);
  assert.match(fs.readFileSync(env.QUALITY_SUMMARY_PATH, 'utf8'), /src\/b\.ts/);
  write('lcov.info', coverage.join(''));
  const ok = run();
  assert.equal(ok.status, 0, ok.stderr);
  const report = JSON.parse(fs.readFileSync(env.QUALITY_REPORT_PATH, 'utf8'));
  assert.equal(report.outcome, 'PASS');
  assert.equal(report.coverage.thresholds.diff, 95);
  assert.equal(report.metrics.maxCyclomatic, 10);
});

test('zero instrumented lines is a tool error, and failures remain independent of the minimum', () => {
  const report = measuredGate({
    coverageReports: [{ format: 'lcov', files: new Map() }],
    junitReports: [parseJunitXml('<testsuite tests="1" failures="1"/>')],
  });
  assert.equal(report.outcome, 'ERROR');
  assert.match(report.systemErrors.join(' '), /0 linhas instrumentadas/);
  assert.equal(report.testSuite.executed, 1);
  assert.ok(report.gateViolations.some((v) => v.category === 'test-failures'));
});

test('strict preflight requires metrics when the coverage policy is active, including overrides', () => {
  const config = { QLTY_SCOPE: 'pr', QLTY_ENFORCEMENT: 'standard', QLTY_VERSION: '0.672.0',
    QLTY_POLICY_REF: 'qlty-v0.3.0', QLTY_ENABLE_SMELLS: 'true', QLTY_ENABLE_METRICS: 'false',
    QLTY_MAX_CYCLOMATIC: 'off', QLTY_COVERAGE_MODE: 'required', QLTY_MIN_COVERAGE_TOTAL: '90',
    QLTY_MIN_COVERAGE_DIFF: '90', QLTY_MIN_TESTS: '1' };
  assert.equal(validateProjectVariables(config).valid, true);
  assert.equal(validateProjectVariables({ ...config, QLTY_MAX_CYCLOMATIC: '101' }).valid, false);
  const override = validateProjectVariables(config, { enforcementOverride: 'strict' });
  assert.equal(override.valid, false);
  assert.match(override.problems.join(' '), /QLTY_ENABLE_METRICS/);
  assert.equal(validateProjectVariables({ ...config, QLTY_ENFORCEMENT: 'strict', QLTY_COVERAGE_MODE: 'none' }).valid, true);
});

test('counts only added lines in a contextual diff and refuses truncated evidence', () => {
  const diffRaw = '--- a/src/a.ts\n+++ b/src/a.ts\n@@ -1,3 +1,4 @@\n first\n-old\n+new\n+++ counter\n last';
  const changed = parseUnifiedDiffAddedLines(diffRaw);
  assert.deepEqual([...changed.get('src/a.ts')], [2, 3]);
  for (const broken of ['error generating diff', '+++ b/src/a.ts\n@@ -0,0 +1,2 @@\n+first\n', '+++ b/a\n@@ invalid']) {
    assert.equal(measuredGate({ diffRaw: broken }).outcome, 'ERROR');
  }
  const rename = 'diff --git a/a.md b/b.md\nsimilarity index 100%\nrename from a.md\nrename to b.md';
  assert.equal(measuredGate({ diffRaw: rename }).outcome, 'PASS');
  assert.equal(measuredGate({ diffRaw: '--- a/src/a.ts\n+++ /dev/null\n@@ -1 +0,0 @@\n-gone\n' }).outcome, 'PASS');
});

test('a successful suite must not hide a second, truncated JUnit report in the CLI', (t) => {
  const { run, write, coverage, env, report } = strictCli(t);
  write('lcov.info', coverage.join(''));
  write('other.xml', '<testsuite tests="2" failures="1"><testcase><failure/>');
  assert.equal(run().status, 1);
  assert.equal(report().outcome, 'ERROR');
  assert.match(report().systemErrors.join(' '), /JUnit/);

  env.QUALITY_ENFORCEMENT = 'standard';
  assert.equal(run().status, 0);
  env.QUALITY_ENFORCEMENT = 'strict';
  write('other.xml', '<testsuite tests="2"><testcase/><testcase/></testsuite>');
  assert.equal(run().status, 0);
  assert.equal(report().testSuite.executed, 3);
});

test('strict discovery identifies incomplete coverage and test reports alongside valid ones', (t) => {
  const { write, coverage, env } = strictCli(t);
  write('lcov.info', coverage.join(''));
  const batch = () => measuredGate({ enforcement: 'strict', scope: 'full', ...discoverTestReports(env.QUALITY_TEST_REPORTS_DIR) });
  for (const [name, body, format] of [
    ['1-TEST-Module.xml', '', 'JUnit'],
    ['2-report.xml', '<report name="core">', 'JaCoCo'],
    ['3-part.info', 'TN:\n', 'LCOV'],
    ['4-part.info', coverage[0] + 'SF', 'LCOV'],
    ['5-part.info', coverage[0] + 'TN:pending\n', 'LCOV'],
    ['junit.xml', '<testsuite tests="2"><testcase/></testsuite>', 'JUnit'],
    ['module.lcov', 'SF:src/a.ts\nDA:1,1\n', 'LCOV'],
    ['part.info', 'SF:src/a.ts\nDA:1,1\n' + coverage[1], 'LCOV'],
    ['part.info', 'SF:src/a.ts\nDA:2,\nend_of_record\n', 'LCOV'],
    ['lcov-part.info', '', 'LCOV'],
    ['jacoco.xml', '<report><package name="x"><sourcefile name="Y.java"><line nr="1" ci="1"/></sourcefile></package>', 'JaCoCo'],
    ['coverage.xml', '<coverage><class filename="a.py"><line number="1" hits="1"/></class>', 'Cobertura'],
  ]) {
    const file = write(name, body);
    const report = batch();
    assert.equal(report.outcome, 'ERROR', name);
    assert.ok(report.systemErrors.some(error => error.includes(format)), name);
    fs.unlinkSync(file);
  }
  write('metadata.xml', '<meta><!-- <testsuite> --><other/></meta>');
  write('build.info', 'version=1');
  write('suite.xml', '<testsuite tests="1"><testcase><system-out><![CDATA[<report>]]></system-out></testcase></testsuite>');
  write('part.lcov', 'TN:\r\nSF:src/a.ts\r\nDA:1,1,checksum\r\nend_of_record\r\n');
  write('jacoco.xml', '<?xml version="1.0"?><report><package name="x"><sourcefile name="Y.java"><line nr="1" ci="1"/></sourcefile></package></report>');
  write('coverage.xml', '<coverage><class filename="a.py"><line number="1" hits="1"/></class></coverage>');
  assert.equal(batch().outcome, 'PASS');
});

test('rejects truncated JUnit cases and inconsistent totals without excluding aggregate-only reports', () => {
  assert.equal(parseJunitXml('<testsuite tests="1"><testcase></testsuite>'), null);
  assert.equal(parseJunitXml('<testsuite tests="100"><testcase/></testsuite>'), null);
  assert.equal(parseJunitXml('<testsuite tests="2" skipped="3"/>'), null);
  assert.equal(parseJunitXml('<testsuite tests="2"><testcase/><testcase/></testsuite>').passed, 2);
});

test('preserves every failing tool and all independent limits in one report', () => {
  const report = measuredGate({
    checkExit: 2, checkSarifRaw: undefined, smellsEnabled: true, smellsExit: 2, smellsSarifRaw: 'malformed',
    metricsRaw: ['src/a.ts', metricHeader, 'run | 0 | 11 | 1 | 1 | 1'].join('\n'),
    coverageReports: [parseLcov('SF:src/a.ts\nDA:1,0\nend_of_record\n')],
    junitReports: [parseJunitXml('<testsuite tests="2" failures="1" skipped="1"/>')],
    minTests: 2,
  });
  assert.equal(report.outcome, 'ERROR');
  assert.equal(report.passed, false);
  assert.deepEqual(report.checks, {
    configValidate: 'pass', check: 'error', smells: 'error', metrics: 'ran', coverage: 'ran', tests: 'ran',
  });
  assert.equal(report.systemErrors.length, 4);
  assert.deepEqual(report.gateViolations.map(({ category }) => category), [
    'cyclomatic', 'coverage-total', 'coverage-diff', 'test-count', 'test-failures', 'test-skipped',
  ]);
  assert.equal(report.counts.blockingGateViolations, 6);
});

test('missing metrics, coverage and JUnit reports surface separately from disabled checks', () => {
  const invalid = measuredGate({ metricsExit: undefined, coverageReports: [], junitReports: [] });
  assert.equal(invalid.systemErrors.length, 3);
  assert.equal(invalid.checks.metrics, 'error');
  assert.equal(invalid.checks.coverage, 'error');
  assert.equal(invalid.checks.tests, 'error');
  const inactive = measuredGate({
    enforcement: 'standard', coverageMode: 'none', metricsEnabled: false, maxCyclomatic: null,
  });
  assert.equal(inactive.outcome, 'PASS');
  assert.equal(inactive.checks.metrics, 'skipped');
  assert.equal(inactive.checks.coverage, 'skipped');
  assert.equal(inactive.checks.tests, 'skipped');
});

test('parsing and sanitization agree on driver fallback, rule prefix and secret taxon', () => {
  const results = [
    finding({ ruleId: 'unprefixed', message: 'private-by-driver' }),
    finding({ ruleId: 'demo:public', message: 'visible' }),
    finding({ ruleId: 'demo:label', message: 'private-by-label', taxa: ['SeCrEt'] }),
  ];
  const raw = JSON.stringify({ runs: [{ tool: { driver: { name: 'GitLeaks' } }, results }] });
  const findings = parseSarif(raw);
  assert.deepEqual(findings.map(f => [f.plugin, f.isSecret]), [['gitleaks', true], ['demo', false], ['demo', true]]);
  const clean = sanitizeSarif(raw);
  assert.doesNotMatch(clean, /private-by-/);
  assert.deepEqual(JSON.parse(clean).runs[0].results.map(r => r.message.text), findings.map(f => f.message));
  assert.equal(findings[1].message, 'visible');
});

test('the summary caps each findings table separately and keeps the complete JSON counts', () => {
  const set = (plugin, count) => Array.from({ length: count }, (_, n) =>
    finding({ ruleId: `${plugin}:id-${n + 1}`, level: 'error' }));
  const report = measuredGate({ checkExit: 1, checkSarifRaw: sarif([...set('demo', 26), ...set('ripgrep', 16)]) });
  const summary = formatMarkdownSummary(report);
  assert.equal(report.blockingFindings.length, 26);
  assert.equal(report.advisoryFindings.length, 16);
  assert.match(summary, /Showing first 25 of 26 blocking findings/);
  assert.match(summary, /Showing first 15 of 16 advisory findings/);
  assert.match(summary, /demo:id-25/);
  assert.match(summary, /ripgrep:id-15/);
  assert.doesNotMatch(summary, /demo:id-26|ripgrep:id-16/);
});

test('CLI lists every invalid limit before evaluating or emitting a findings report', (t) => {
  const { run, env } = strictCli(t);
  const invalid = {
    QUALITY_MAX_CYCLOMATIC: '101', QUALITY_BLOCK_SMELLS: '1', QUALITY_ALLOW_SKIPPED_TESTS: 'yes',
    QUALITY_COVERAGE_DIFF_FAIL_ON_EMPTY: 'no', QUALITY_MIN_COVERAGE_TOTAL: '101',
    QUALITY_MIN_COVERAGE_DIFF: '', QUALITY_MIN_TESTS: '0',
  };
  Object.assign(env, invalid);
  const cli = run();
  assert.equal(cli.status, 1);
  const summary = fs.readFileSync(env.QUALITY_SUMMARY_PATH, 'utf8');
  for (const key of Object.keys(invalid)) {
    assert.ok(cli.stderr.includes(key), key);
    assert.ok(summary.includes(key), key);
  }
  assert.equal(fs.existsSync(env.QUALITY_REPORT_PATH), false);
});

test('CLI without coverage preserves the compact summary and ignores absent optional outputs', (t) => {
  const { run, env } = strictCli(t);
  env.QUALITY_COVERAGE_MODE = 'none';
  env.GITHUB_STEP_SUMMARY = env.QUALITY_SUMMARY_PATH;
  delete env.QUALITY_SUMMARY_PATH;
  delete env.QUALITY_SANITIZED_CHECK_SARIF;
  delete env.QUALITY_SANITIZED_SMELLS_SARIF;
  const cli = run();
  assert.equal(cli.status, 0, cli.stderr);
  const report = JSON.parse(fs.readFileSync(env.QUALITY_REPORT_PATH, 'utf8'));
  const summary = fs.readFileSync(env.GITHUB_STEP_SUMMARY, 'utf8');
  assert.equal(summary, formatMarkdownSummary(report) + '\n');
  assert.doesNotMatch(summary, /Coverage & Test Suite/);
});
