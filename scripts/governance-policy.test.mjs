import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  AGENTS_END_MARKER,
  AGENTS_START_MARKER,
  buildDependabotConfig,
  buildMainBranchRulesetPayload,
  computeQualityVariablePlan,
  detectRepoStack,
  evaluateGovernanceAutoMergeEligibility,
  isSensitivePath,
  issueScanScope,
  reconcileAgentsMd,
  resolveRequiredStatusChecks,
  shouldGovernRepo,
} from './governance-policy.mjs';

const qualityDefaults = JSON.parse(fs.readFileSync('governance/quality-defaults.json', 'utf8'));
const agentsTemplate = fs.readFileSync('governance/defaults/AGENTS.md', 'utf8');

test('shouldGovernRepo ignores forks by default unless opted in via topic, and respects governance-ignore', () => {
  const baseRepo = {
    full_name: 'joaovpimenta/demo',
    archived: false,
    disabled: false,
    fork: false,
    topics: [],
    owner: { login: 'joaovpimenta', type: 'User' },
    permissions: { push: true, admin: true },
  };

  assert.equal(shouldGovernRepo(baseRepo), true);
  assert.equal(shouldGovernRepo({ ...baseRepo, fork: true }), false);
  assert.equal(shouldGovernRepo({ ...baseRepo, fork: true, topics: ['governance-managed'] }), true);
  assert.equal(shouldGovernRepo({ ...baseRepo, topics: ['governance-ignore'] }), false);
  assert.equal(shouldGovernRepo({ ...baseRepo, archived: true }), false);
});

test('detectRepoStack identifies web, java maven/gradle, android, python, and shell-static without repos.json', () => {
  const web = detectRepoStack(['package.json', 'pnpm-lock.yaml'], {
    packageJson: { scripts: { 'test:coverage': 'vitest run --coverage' } },
  });
  assert.equal(web.stack, 'web');
  assert.equal(web.packageManager, 'pnpm');
  assert.deepEqual(web.ecosystems, ['github-actions', 'npm']);
  assert.equal(web.stackVariables.QLTY_WEB_TEST_CMD, 'pnpm run test:coverage');

  const javaMaven = detectRepoStack(['pom.xml', 'src']);
  assert.equal(javaMaven.stack, 'java');
  assert.equal(javaMaven.stackVariables.QLTY_JAVA_BUILD_TOOL, 'maven');
  assert.deepEqual(javaMaven.ecosystems, ['github-actions', 'maven']);

  const android = detectRepoStack(['build.gradle.kts', 'settings.gradle.kts', 'app'], { gradleHasAndroid: true });
  assert.equal(android.stack, 'android');
  assert.deepEqual(android.ecosystems, ['github-actions', 'gradle']);

  const py = detectRepoStack(['pyproject.toml']);
  assert.equal(py.stack, 'python');
  assert.deepEqual(py.ecosystems, ['github-actions', 'pip']);

  const staticRepo = detectRepoStack(['README.md', 'index.html']);
  assert.equal(staticRepo.stack, 'shell-static');
  assert.deepEqual(staticRepo.ecosystems, ['github-actions']);
});

test('computeQualityVariablePlan always syncs platform vars and only creates missing policy vars', () => {
  const webStack = detectRepoStack(['package.json', 'pnpm-lock.yaml']);
  const plan = computeQualityVariablePlan(
    {
      QLTY_VERSION: '0.671.0',
      QLTY_POLICY_REF: 'qlty-v0.2.0',
      QLTY_MIN_COVERAGE_TOTAL: '65',
      CUSTOM_APP_VAR: 'keep-me',
    },
    webStack,
    qualityDefaults,
  );

  assert.deepEqual(
    plan.update.map((item) => item.name).sort(),
    ['QLTY_POLICY_REF', 'QLTY_VERSION'],
  );
  assert.ok(!plan.update.some((item) => item.name === 'QLTY_MIN_COVERAGE_TOTAL'), 'Must never overwrite per-repo coverage threshold');
  assert.ok(!plan.create.some((item) => item.name === 'QLTY_MIN_COVERAGE_TOTAL'));
  assert.ok(plan.create.some((item) => item.name === 'QLTY_MIN_COVERAGE_DIFF' && item.value === '90'));
  assert.ok(plan.create.some((item) => item.name === 'QLTY_MAX_CYCLOMATIC' && item.value === '10'));
  assert.ok(plan.create.some((item) => item.name === 'QLTY_WEB_PACKAGE_MANAGER' && item.value === 'pnpm'));

  const staticStack = detectRepoStack(['README.md']);
  const staticPlan = computeQualityVariablePlan({}, staticStack, qualityDefaults);
  assert.ok(staticPlan.create.some((item) => item.name === 'QLTY_COVERAGE_MODE' && item.value === 'none'));
  assert.ok(!staticPlan.create.some((item) => item.name === 'QLTY_MIN_COVERAGE_TOTAL'));
});

test('buildDependabotConfig enforces weekly limit 1 and grouped minor/patch updates', () => {
  const yaml = buildDependabotConfig({ ecosystems: ['github-actions', 'npm'] });
  assert.match(yaml, /^# managed-by: development-hq-governance/);
  assert.match(yaml, /package-ecosystem: "github-actions"/);
  assert.match(yaml, /package-ecosystem: "npm"/);
  assert.match(yaml, /interval: "weekly"/);
  assert.match(yaml, /open-pull-requests-limit: 1/);
  assert.match(yaml, /- "minor"/);
  assert.match(yaml, /- "patch"/);
  assert.ok(!yaml.includes('- "major"'));
});

test('reconcileAgentsMd creates with frontmatter, updates bounded section non-destructively, and never clobbers custom files', () => {
  const created = reconcileAgentsMd(null, agentsTemplate);
  assert.equal(created.action, 'create');
  assert.match(created.content, /managed_by: development-hq-governance/);
  assert.match(created.content, /reminder:/);

  const customWithMarkers = `---\nmanaged_by: development-hq-governance\npolicy_version: 0.9.0\n---\n\n# My Repo\n\n${AGENTS_START_MARKER}\nold text\n${AGENTS_END_MARKER}\n\n## Custom Project Notes\nKeep this intact.\n`;
  const updated = reconcileAgentsMd(customWithMarkers, agentsTemplate);
  assert.equal(updated.action, 'update');
  assert.match(updated.content, /policy_version: 1\.0\.0/);
  assert.match(updated.content, /90% de cobertura geral/);
  assert.match(updated.content, /## Custom Project Notes\nKeep this intact\./);

  const customUntagged = '# My completely custom AGENTS.md\nDo not touch.\n';
  const conflict = reconcileAgentsMd(customUntagged, agentsTemplate);
  assert.equal(conflict.action, 'conflict');
  assert.equal(conflict.content, customUntagged);
});

test('evaluateGovernanceAutoMergeEligibility enforces owner authorship, same repo, and blocks sensitive files in safe-only mode', () => {
  const repo = { full_name: 'joaovpimenta/are', owner: { login: 'joaovpimenta' }, topics: [] };
  const ownerPr = {
    draft: false,
    user: { login: 'joaovpimenta' },
    head: { repo: { full_name: 'joaovpimenta/are' } },
  };
  const ownerCommits = [{ author: { login: 'joaovpimenta' }, committer: { login: 'web-flow' } }];

  // Safe templates only -> eligible
  const ok = evaluateGovernanceAutoMergeEligibility({
    mode: 'safe-only',
    repo,
    pr: ownerPr,
    changedFiles: ['.github/ISSUE_TEMPLATE/work-item.yml', '.github/PULL_REQUEST_TEMPLATE.md', 'AGENTS.md'],
    commits: ownerCommits,
  });
  assert.equal(ok.eligible, true);

  // Workflow file changed -> blocked in safe-only
  const workflowBlocked = evaluateGovernanceAutoMergeEligibility({
    mode: 'safe-only',
    repo,
    pr: ownerPr,
    changedFiles: ['.github/workflows/governance.yml', 'AGENTS.md'],
    commits: ownerCommits,
  });
  assert.equal(workflowBlocked.eligible, false);
  assert.match(workflowBlocked.reason, /sensitive/i);

  // Sensitive config (.qlty/qlty.toml or package.json) -> blocked
  assert.equal(isSensitivePath('.qlty/qlty.toml'), true);
  assert.equal(isSensitivePath('package.json'), true);
  assert.equal(isSensitivePath('.github/dependabot.yml'), false);
  assert.equal(isSensitivePath('AGENTS.md'), false);

  // Non-owner PR author -> blocked even in 'all' mode
  const outsider = evaluateGovernanceAutoMergeEligibility({
    mode: 'all',
    repo,
    pr: { ...ownerPr, user: { login: 'someone-else' } },
    changedFiles: ['AGENTS.md'],
    commits: ownerCommits,
  });
  assert.equal(outsider.eligible, false);
  assert.match(outsider.reason, /owner/i);

  // External fork PR -> blocked
  const forkPr = evaluateGovernanceAutoMergeEligibility({
    mode: 'safe-only',
    repo,
    pr: { ...ownerPr, head: { repo: { full_name: 'outsider/are' } } },
    changedFiles: ['AGENTS.md'],
    commits: ownerCommits,
  });
  assert.equal(forkPr.eligible, false);
  assert.match(forkPr.reason, /fork/i);

  // Commit authored by non-owner inside owner PR -> blocked
  const mixedCommits = evaluateGovernanceAutoMergeEligibility({
    mode: 'safe-only',
    repo,
    pr: ownerPr,
    changedFiles: ['AGENTS.md'],
    commits: [
      { author: { login: 'joaovpimenta' }, committer: { login: 'joaovpimenta' } },
      { author: { login: 'other-dev' }, committer: { login: 'joaovpimenta' } },
    ],
  });
  assert.equal(mixedCommits.eligible, false);
  assert.match(mixedCommits.reason, /not authored by repository owner/i);

  // Opt-out topic -> blocked
  const optedOut = evaluateGovernanceAutoMergeEligibility({
    mode: 'safe-only',
    repo: { ...repo, topics: ['governance-no-automerge'] },
    pr: ownerPr,
    changedFiles: ['AGENTS.md'],
    commits: ownerCommits,
  });
  assert.equal(optedOut.eligible, false);
});

test('buildMainBranchRulesetPayload and resolveRequiredStatusChecks produce solo-friendly ruleset', () => {
  assert.deepEqual(resolveRequiredStatusChecks({ hasQltyConfig: true }), ['qlty-quality']);
  assert.deepEqual(
    resolveRequiredStatusChecks({
      hasQltyConfig: true,
      existingVars: { QLTY_REQUIRED_CHECKS: 'ci-gate, qlty-quality' },
    }),
    ['ci-gate', 'qlty-quality'],
  );
  assert.deepEqual(resolveRequiredStatusChecks({ hasQltyConfig: false }), []);

  const payload = buildMainBranchRulesetPayload({ requiredChecks: ['ci-gate', 'qlty-quality'] });
  assert.equal(payload.enforcement, 'active');
  assert.deepEqual(payload.conditions.ref_name.include, ['~DEFAULT_BRANCH']);
  assert.equal(payload.rules.length, 4);
  const prRule = payload.rules.find((r) => r.type === 'pull_request');
  assert.equal(prRule.parameters.required_approving_review_count, 0);
  const checksRule = payload.rules.find((r) => r.type === 'required_status_checks');
  assert.deepEqual(
    checksRule.parameters.required_status_checks.map((c) => c.context),
    ['ci-gate', 'qlty-quality'],
  );
});

test('the incremental window and full history remain independent of open backfill', () => {
  const opts = { lookbackMinutes: 60 };
  assert.deepEqual(issueScanScope(opts, Date.parse('2026-12-29T15:05:00Z')), {
    label: 'INCREMENTAL 60m', filters: { state: 'all', since: '2026-12-29T14:05:00.000Z' },
  });
  for (const backfillOpen of [true, false]) {
    assert.deepEqual(issueScanScope({ ...opts, retrofitHistory: true, backfillOpen }), {
      label: 'FULL HISTORY', filters: { state: 'all' },
    });
  }
});

test('backfill reconciles every open issue, keeps manual labels and leaves PRs for ingestion', async (t) => {
  const repo = { full_name: 'demo/site', owner: { login: 'demo' }, permissions: { push: true }, size: 0 };
  const taxonomy = JSON.parse(fs.readFileSync('governance/taxonomy.json', 'utf8'));
  const labels = [...taxonomy.type, ...taxonomy.area, ...taxonomy.policyLabels].map(d => ({ ...d, name: d.label }));
  const complete = { labels: ['type:task', 'area:frontend', 'maintainer'] };
  const page1 = Array.from({ length: 99 }, (_, i) => ({ ...complete, number: i + 1, node_id: `i${i}` }));
  page1.push({ number: 100, node_id: 'pr', pull_request: {} });
  const old = { number: 10001, node_id: 'old', labels: ['manual'], updated_at: '2000-01-01T00:00:00Z' };
  const closed = { number: 10002, node_id: 'closed', state: 'closed' };
  const queries = [], writes = [], log = [];
  const lookup = new Map([
    ['/user/repos', [repo]], ['/repos/demo/site/labels', labels],
    ['/repos/demo/.github', { private: true }],
  ]);
  t.mock.property(process, 'env', { GH_TOKEN: 'test-only', PROJECT_OWNER: 'demo', BACKFILL_OPEN: 'true', DRY_RUN: 'true' });
  t.mock.method(console, 'log', line => log.push(line));
  t.mock.method(globalThis, 'fetch', async (input, init) => {
    const { pathname, searchParams } = new URL(input);
    if (pathname === '/graphql' && JSON.parse(init.body).query.startsWith('query')) {
      return Response.json({ data: { user: { projectV2: { id: 'demo' } }, node: { items: { nodes: [] } } } });
    }
    if (init.method && init.method !== 'GET') {
      writes.push([init.method, pathname, JSON.parse(init.body)]);
      return Response.json({});
    }
    if (pathname === '/repos/demo/site/issues') {
      queries.push([searchParams.get('state'), searchParams.get('page'), searchParams.has('since')]);
      const page = Number(searchParams.get('page'));
      if (page === 1) return Response.json(page1);
      if (page <= 100) {
        return Response.json(Array.from({ length: 100 }, (_, i) => ({
          node_id: `pr-${page}-${i}`, number: (page - 1) * 100 + i + 1, pull_request: {},
        })));
      }
      return Response.json(searchParams.get('state') === 'open' ? [old] : [old, closed]);
    }
    assert.ok(lookup.has(pathname), pathname);
    return Response.json(lookup.get(pathname));
  });
  await import('./governance-reconcile.mjs?dry-run');
  await import('./development-hq-sync.mjs?dry-run');
  assert.equal(queries.length, 202);
  queries.forEach((query, i) => assert.deepEqual(query, ['open', String(i % 101 + 1), false]));
  assert.equal(log.filter(line => line === 'Scope: OPEN BACKFILL').length, 2);
  assert.ok(log.includes('Issues scanned: 100'));
  assert.ok(log.includes('Issues normalized: 1'));
  assert.ok(log.includes('Would add: 10001'));
  assert.deepEqual(writes, []);

  process.env.DRY_RUN = 'false';
  await import('./governance-reconcile.mjs?apply');
  assert.deepEqual(writes, [['PUT', '/repos/demo/site/issues/10001/labels', { labels: ['manual', 'policy:needs-triage'] }]]);
  old.labels = writes[0][2].labels;
  log.length = 0;
  await import('./governance-reconcile.mjs?repeat');
  assert.equal(writes.length, 1);
  assert.ok(log.includes('Issues normalized: 0'));
  assert.ok(log.includes('Errors: 0'));
});
