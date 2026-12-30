import fs from 'node:fs';
import path from 'node:path';
import { stripVTControlCharacters } from 'node:util';
import { pathToFileURL } from 'node:url';

const SECRET_PLUGINS = new Set(['gitleaks', 'trufflehog']);
const ALWAYS_ADVISORY_PLUGINS = new Set(['ripgrep']);
const DEFAULT_SMELL_BLOCK_RULES = new Set([
  'qlty:function-complexity',
  'qlty:nested-control-flow',
  'qlty:identical-code',
  'qlty:similar-code',
  'qlty:boolean-logic',
  'qlty:function-parameters',
  'qlty:return-statements',
  'qlty:file-complexity',
]);

const SECRET_PATTERNS = [
  {
    pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacement: '[REDACTED]',
  },
  {
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b/g,
    replacement: '[REDACTED]',
  },
  {
    pattern: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
    replacement: '[REDACTED]',
  },
  {
    pattern: /\bAKIA[0-9A-Z]{16}\b/g,
    replacement: '[REDACTED]',
  },
  {
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    replacement: '[REDACTED]',
  },
  {
    pattern: /\bBearer\s+[A-Za-z0-9._~+/-]{12,}=*\b/gi,
    replacement: 'Bearer [REDACTED]',
  },
  {
    pattern: /((?:api[_-]?key|secret|token|password|passwd|pwd)\s*[:=]\s*["']?)[^\s"',;]{6,}(["']?)/gi,
    replacement: '$1[REDACTED]$2',
  },
];

export function redactText(input) {
  if (!input) return '';
  let text = String(input);
  for (const { pattern, replacement } of SECRET_PATTERNS) {
    text = text.replace(pattern, replacement);
  }
  return text;
}

export function stripBomAndDecode(buffer) {
  if (!Buffer.isBuffer(buffer)) {
    return String(buffer ?? '').replace(/^\uFEFF/, '');
  }
  if (buffer.length >= 2 && buffer[0] === 0xff && buffer[1] === 0xfe) {
    return buffer.subarray(2).toString('utf16le');
  }
  if (buffer.length >= 3 && buffer[0] === 0xef && buffer[1] === 0xbb && buffer[2] === 0xbf) {
    return buffer.subarray(3).toString('utf8');
  }
  return buffer.toString('utf8');
}

export function normalizeRepoPath(filePath, workspaceRoot = '') {
  let normalized = String(filePath || '')
    .trim()
    .replace(/\\/g, '/')
    .replace(/^\.\//, '');

  if (workspaceRoot) {
    const cleanRoot = String(workspaceRoot)
      .trim()
      .replace(/\\/g, '/')
      .replace(/\/+$/, '');
    if (cleanRoot && normalized.startsWith(`${cleanRoot}/`)) {
      normalized = normalized.slice(cleanRoot.length + 1);
    }
  }

  // Handle GitHub Actions runner paths like /home/runner/work/repo/repo/src/...
  const runnerMatch = normalized.match(/^\/home\/runner\/work\/[^/]+\/[^/]+\/(.+)$/);
  if (runnerMatch) {
    normalized = runnerMatch[1];
  }

  return normalized.replace(/^\/+/, '');
}

export function parseSarif(rawContent, label = 'SARIF') {
  const text = stripBomAndDecode(rawContent).trim();
  if (!text) {
    throw new Error(`${label} report is empty.`);
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw new Error(`${label} report is not valid JSON: ${error.message}`);
  }
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.runs)) {
    throw new Error(`${label} report is missing a valid "runs" array.`);
  }

  const findings = [];
  for (const run of parsed.runs) {
    const driverName = String(run?.tool?.driver?.name || 'unknown').toLowerCase();
    for (const result of run?.results || []) {
      const ruleId = String(result?.ruleId || 'unknown');
      const [prefix] = ruleId.includes(':') ? ruleId.split(':', 2) : [driverName];
      const plugin = prefix.toLowerCase();
      const level = normalizeLevel(result?.level);
      const categories = (result?.taxa || [])
        .map((taxon) => String(taxon?.id || '').toLowerCase())
        .filter(Boolean);
      const location = result?.locations?.[0]?.physicalLocation;
      const file = String(location?.artifactLocation?.uri || '');
      const line = Number.isInteger(location?.region?.startLine) ? location.region.startLine : null;
      const isSecret = isSecretFinding(plugin, ruleId, categories);
      const rawMessage = String(result?.message?.text || '');
      const message = isSecret
        ? '[REDACTED secret finding — inspect locally; raw secret value suppressed]'
        : redactText(rawMessage).replace(/\s+/g, ' ').trim();

      findings.push({
        plugin,
        ruleId,
        level,
        categories,
        file,
        line,
        message,
        isSecret,
      });
    }
  }

  return findings;
}

export function sanitizeSarif(rawContent) {
  const text = stripBomAndDecode(rawContent).trim();
  if (!text) return null;
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.runs)) return null;

  for (const run of parsed.runs) {
    const driverName = String(run?.tool?.driver?.name || 'unknown').toLowerCase();
    for (const result of run?.results || []) {
      const ruleId = String(result?.ruleId || 'unknown');
      const [prefix] = ruleId.includes(':') ? ruleId.split(':', 2) : [driverName];
      const plugin = prefix.toLowerCase();
      const categories = (result?.taxa || [])
        .map((taxon) => String(taxon?.id || '').toLowerCase())
        .filter(Boolean);
      const isSecret = isSecretFinding(plugin, ruleId, categories);

      if (result.message && typeof result.message.text === 'string') {
        result.message.text = isSecret
          ? '[REDACTED secret finding — inspect locally; raw secret value suppressed]'
          : redactText(result.message.text);
      }

      for (const loc of result.locations || []) {
        const region = loc?.physicalLocation?.region;
        if (region && region.snippet) {
          delete region.snippet;
        }
      }
      if (result.partialFingerprints && isSecret) {
        delete result.partialFingerprints;
      }
    }
  }
  return `${JSON.stringify(parsed, null, 2)}\n`;
}

function normalizeLevel(level) {
  const value = String(level || 'warning').toLowerCase();
  if (value === 'error' || value === 'warning' || value === 'note') return value;
  return 'warning';
}

function isSecretFinding(plugin, ruleId, categories) {
  if (SECRET_PLUGINS.has(plugin)) return true;
  if (categories.includes('secret')) return true;
  if (plugin === 'trivy' && /secret/i.test(ruleId)) return true;
  return false;
}

// Qlty 0.672.0 emits ANSI even to a file. A function-free run has empty stdout.
function readMetricRows(rawText) {
  if (rawText == null) throw new Error('Missing qlty metrics report.');
  const text = stripVTControlCharacters(stripBomAndDecode(rawText));
  const lines = text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  const rows = [];
  let index = 0;
  while (index < lines.length) {
    const file = lines[index++];
    const header = lines[index++]?.replace(/\s+/g, '').toLowerCase();
    if (header !== 'function|fields|cyclo|cognitive|lines|loc') {
      throw new Error('Invalid qlty metrics header.');
    }
    if (/^-+\+-+/.test(lines[index])) index++;
    const start = rows.length;
    while (lines[index]?.includes('|')) {
      rows.push(parseMetricRow(file, lines[index++]));
    }
    if (rows.length === start) throw new Error('Truncated qlty metrics table.');
  }
  return rows;
}

function parseMetricRow(file, line) {
  const cells = line.split('|').map((cell) => cell.trim());
  const numbers = cells.splice(-5);
  if (!cells.length || !numbers.every((n) => /^\d+$/.test(n))) {
    throw new Error('Invalid qlty metrics row.');
  }
  const [, cyclo, cognitive, lines, loc] = numbers.map(Number);
  return { file, name: cells.join('|'), cyclo, cognitive, lines, loc };
}

export function parseMetricsOutput(rawText, topN = 10, maxCyclomatic = null) {
  const functions = readMetricRows(rawText);
  functions.sort((a, b) => (b.cognitive - a.cognitive) || (b.cyclo - a.cyclo) || (b.loc - a.loc));
  const cyclomaticLimit = Number.isFinite(maxCyclomatic) ? maxCyclomatic : null;
  const cyclomaticViolations = cyclomaticLimit !== null
    ? functions
      .filter((fn) => fn.cyclo > cyclomaticLimit)
      .sort((a, b) => (b.cyclo - a.cyclo) || (b.cognitive - a.cognitive))
    : [];

  return {
    totalFunctions: functions.length,
    functionFiles: [...new Set(functions.map((item) => item.file))],
    overCyclo10: functions.filter((fn) => fn.cyclo > 10).length,
    overCognitive15: functions.filter((fn) => fn.cognitive > 15).length,
    maxCyclomatic: cyclomaticLimit,
    cyclomaticViolations,
    topHotspots: functions.slice(0, topN),
  };
}

// ---------------------------------------------------------------------------
// Coverage parsers (LCOV, JaCoCo XML, Cobertura XML) + Unified Diff + JUnit
// ---------------------------------------------------------------------------

function mergeLineHit(filesMap, fileKey, lineNumber, hits) {
  if (!fileKey || !Number.isInteger(lineNumber) || lineNumber <= 0) return;
  let lineMap = filesMap.get(fileKey);
  if (!lineMap) {
    lineMap = new Map();
    filesMap.set(fileKey, lineMap);
  }
  const prev = lineMap.get(lineNumber) ?? 0;
  lineMap.set(lineNumber, Math.max(prev, hits));
}

function parseXmlAttrs(attrString) {
  const attrs = {};
  const attrRe = /([A-Za-z0-9_:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let match;
  while ((match = attrRe.exec(attrString)) !== null) {
    attrs[match[1]] = match[2] ?? match[3] ?? '';
  }
  return attrs;
}

export function parseLcov(rawContent, workspaceRoot = '') {
  const text = stripBomAndDecode(rawContent || '');
  const files = new Map();
  let currentFile = null;

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith('SF:')) {
      currentFile = normalizeRepoPath(line.slice(3), workspaceRoot);
      if (currentFile && !files.has(currentFile)) {
        files.set(currentFile, new Map());
      }
      continue;
    }
    if (line === 'end_of_record') {
      currentFile = null;
      continue;
    }
    if (currentFile && line.startsWith('DA:')) {
      const parts = line.slice(3).split(',');
      const lineNumber = Number.parseInt(parts[0], 10);
      const hits = Number.parseInt(parts[1], 10);
      if (Number.isInteger(lineNumber) && Number.isFinite(hits)) {
        mergeLineHit(files, currentFile, lineNumber, Math.max(0, hits));
      }
    }
  }

  return { format: 'lcov', files };
}

export function parseJacocoXml(rawContent, workspaceRoot = '') {
  const text = stripBomAndDecode(rawContent || '');
  const files = new Map();

  const packageRe = /<package\b([^>]*)>([\s\S]*?)<\/package>/gi;
  let pkgMatch;
  while ((pkgMatch = packageRe.exec(text)) !== null) {
    const pkgAttrs = parseXmlAttrs(pkgMatch[1]);
    const pkgName = String(pkgAttrs.name || '').replace(/^\/+|\/+$/g, '');
    const pkgBody = pkgMatch[2];

    const sourceFileRe = /<sourcefile\b([^>]*)>([\s\S]*?)<\/sourcefile>/gi;
    let sfMatch;
    while ((sfMatch = sourceFileRe.exec(pkgBody)) !== null) {
      const sfAttrs = parseXmlAttrs(sfMatch[1]);
      const sfName = String(sfAttrs.name || '').trim();
      if (!sfName) continue;
      const key = normalizeRepoPath(pkgName ? `${pkgName}/${sfName}` : sfName, workspaceRoot);
      if (!files.has(key)) files.set(key, new Map());

      const lineRe = /<line\b([^>]*)\/?>/gi;
      let lineMatch;
      while ((lineMatch = lineRe.exec(sfMatch[2])) !== null) {
        const lineAttrs = parseXmlAttrs(lineMatch[1]);
        const nr = Number.parseInt(lineAttrs.nr, 10);
        const ci = Number.parseInt(lineAttrs.ci ?? '0', 10);
        const mi = Number.parseInt(lineAttrs.mi ?? '0', 10);
        if (Number.isInteger(nr) && (ci > 0 || mi > 0)) {
          mergeLineHit(files, key, nr, ci > 0 ? ci : 0);
        }
      }
    }
  }

  return { format: 'jacoco', files };
}

export function parseCoberturaXml(rawContent, workspaceRoot = '') {
  const text = stripBomAndDecode(rawContent || '');
  const files = new Map();

  const classRe = /<class\b([^>]*)>([\s\S]*?)<\/class>/gi;
  let classMatch;
  while ((classMatch = classRe.exec(text)) !== null) {
    const classAttrs = parseXmlAttrs(classMatch[1]);
    const filename = normalizeRepoPath(classAttrs.filename || '', workspaceRoot);
    if (!filename) continue;
    if (!files.has(filename)) files.set(filename, new Map());

    const lineRe = /<line\b([^>]*)\/?>/gi;
    let lineMatch;
    while ((lineMatch = lineRe.exec(classMatch[2])) !== null) {
      const lineAttrs = parseXmlAttrs(lineMatch[1]);
      const nr = Number.parseInt(lineAttrs.number, 10);
      const hits = Number.parseInt(lineAttrs.hits ?? '0', 10);
      if (Number.isInteger(nr) && Number.isFinite(hits)) {
        mergeLineHit(files, filename, nr, Math.max(0, hits));
      }
    }
  }

  return { format: 'cobertura', files };
}

export function detectAndParseCoverage(rawContent, fileName = '', workspaceRoot = '') {
  const text = stripBomAndDecode(rawContent || '').trim();
  if (!text) return null;

  const lower = String(fileName || '').toLowerCase();
  if (lower.endsWith('.info') || /^TN:|^SF:/m.test(text)) {
    const parsed = parseLcov(text, workspaceRoot);
    if (parsed.files.size > 0) return parsed;
  }

  if (/<report\b/i.test(text) && /<sourcefile\b/i.test(text)) {
    const parsed = parseJacocoXml(text, workspaceRoot);
    if (parsed.files.size > 0) return parsed;
  }

  if (/<coverage\b/i.test(text) && /<class\b/i.test(text)) {
    const parsed = parseCoberturaXml(text, workspaceRoot);
    if (parsed.files.size > 0) return parsed;
  }

  return null;
}

export function mergeCoverageMaps(parsedReports) {
  const merged = new Map();
  const formats = new Set();
  for (const report of parsedReports || []) {
    if (!report || !(report.files instanceof Map)) continue;
    if (report.format) formats.add(report.format);
    for (const [fileKey, lineMap] of report.files.entries()) {
      if (!merged.has(fileKey)) merged.set(fileKey, new Map());
      for (const [lineNumber, hits] of lineMap.entries()) {
        mergeLineHit(merged, fileKey, lineNumber, hits);
      }
    }
  }
  return {
    formats: [...formats],
    files: merged,
  };
}

function diffLineKind(line = '') {
  if (line.startsWith('\\ ')) return null; // "No newline at end of file"
  if (!['+', '-', ' '].includes(line[0])) throw new Error('Incomplete diff hunk.');
  return line[0];
}

function readHunk(lines, index, added) {
  const header = lines[index].match(/^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/);
  if (!header) throw new Error('Invalid diff hunk header.');
  const [, oldLength = 1, start, newLength = 1] = header;
  let oldCount = Number(oldLength);
  let lineNumber = Number(start);
  let newCount = Number(newLength);
  while (oldCount > 0 || newCount > 0) {
    const kind = diffLineKind(lines[++index]);
    if (!kind) continue;
    if (kind === '+') added.add(lineNumber);
    if (kind !== '+') oldCount--;
    if (kind !== '-') {
      newCount--;
      lineNumber++;
    }
  }
  if (oldCount || newCount) throw new Error('Inconsistent diff hunk counts.');
  return index;
}

function diffTarget(line, workspaceRoot) {
  const target = line.slice(4).trim();
  return target === '/dev/null' ? null : normalizeRepoPath(target.replace(/^b\//, ''), workspaceRoot);
}

export function parseUnifiedDiffAddedLines(diffText, workspaceRoot = '') {
  const text = stripBomAndDecode(diffText);
  const lines = text.split(/\r?\n/);
  const files = new Map();
  let currentFile;
  let sawHunk = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.startsWith('+++ ')) {
      currentFile = diffTarget(line, workspaceRoot);
      if (!files.has(currentFile)) files.set(currentFile, new Set());
    } else if (line.startsWith('@@')) {
      if (currentFile === undefined) throw new Error('Missing diff file header.');
      i = readHunk(lines, i, files.get(currentFile));
      sawHunk = true;
    }
  }
  files.delete(null); // Deleted files have no lines on the new side.
  // Renames, mode changes, empty files and binary files may have no hunks.
  if (text.trim() && !sawHunk && !/^(?:rename to |copy to |new (?:file )?mode |deleted file mode |Binary files |GIT binary patch)/m.test(text)) {
    throw new Error('Unrecognized diff format.');
  }
  return files;
}

function findCoverageForDiffFile(diffFile, coverageFilesMap) {
  if (coverageFilesMap.has(diffFile)) {
    return coverageFilesMap.get(diffFile);
  }
  // Suffix fallback for JaCoCo/Kover XML where paths are `com/example/Foo.java`
  // while git diff reports `src/main/java/com/example/Foo.java` or `app/src/main/kotlin/...`
  let bestMatch = null;
  let bestLen = -1;
  for (const [covFile, lineMap] of coverageFilesMap.entries()) {
    if (diffFile.endsWith(`/${covFile}`) && covFile.length > bestLen) {
      bestMatch = lineMap;
      bestLen = covFile.length;
    } else if (covFile.endsWith(`/${diffFile}`) && diffFile.length > bestLen) {
      bestMatch = lineMap;
      bestLen = diffFile.length;
    }
  }
  return bestMatch;
}

export function computeCoverageMetrics(mergedCoverage, diffAddedByFile = null) {
  let totalLinesFound = 0;
  let totalLinesHit = 0;
  const filesMap = mergedCoverage?.files || new Map();

  for (const lineMap of filesMap.values()) {
    for (const hits of lineMap.values()) {
      totalLinesFound++;
      if (hits > 0) totalLinesHit++;
    }
  }

  const totalPct = totalLinesFound > 0 ? (100 * totalLinesHit) / totalLinesFound : null;

  let diffLinesFound = 0;
  let diffLinesHit = 0;
  const uncoveredDiffLines = [];

  if (diffAddedByFile instanceof Map && diffAddedByFile.size > 0) {
    for (const [diffFile, lineSet] of diffAddedByFile.entries()) {
      const covLines = findCoverageForDiffFile(diffFile, filesMap);
      if (!covLines) continue;
      for (const lineNumber of [...lineSet].sort((a, b) => a - b)) {
        if (!covLines.has(lineNumber)) continue;
        diffLinesFound++;
        if (covLines.get(lineNumber) > 0) {
          diffLinesHit++;
        } else {
          uncoveredDiffLines.push({ file: diffFile, line: lineNumber });
        }
      }
    }
  }

  const diffPct = diffLinesFound > 0 ? (100 * diffLinesHit) / diffLinesFound : null;

  return {
    formats: mergedCoverage?.formats || [],
    filesTracked: filesMap.size,
    totalLinesFound,
    totalLinesHit,
    totalPct,
    diffLinesFound,
    diffLinesHit,
    diffPct,
    uncoveredDiffLines,
  };
}

function displayCoverage(pct, min) {
  const formatted = pct.toFixed(2);
  return pct < min && Number(formatted) >= min ? `<${min}%` : `${formatted}%`;
}

function emptySuite(attrs = {}) {
  return { attrs, suites: 0, total: 0, failures: 0, errors: 0, skipped: 0 };
}

function junitCounter(suite, key) {
  const fallback = key === 'skipped' ? suite.attrs.disabled : 0;
  const count = Number(suite.attrs[key] ?? fallback ?? 0);
  return count < 0 ? NaN : Math.max(suite[key], count);
}

function validSuiteCount(suite, total) {
  return Number.isSafeInteger(total) && total >= 0 && !suite.openCase
    && (!suite.total || suite.total === total);
}

// <testsuite> can contain both direct test cases and child suites. The parent's
// counters include those descendants. Use its total only for summary-only XML.
function finishSuite(parent, suite) {
  const total = Number(suite.attrs.tests ?? suite.total);
  if (!validSuiteCount(suite, total)) return false;
  parent.suites += suite.suites || 1;
  parent.total += total;
  for (const key of ['failures', 'errors', 'skipped']) {
    const result = junitCounter(suite, key);
    if (!Number.isSafeInteger(result) || result > total) return false;
    parent[key] += result;
  }
  return true;
}

function applyJunitTag(stack, [, closing, tag, attrs, selfClosing]) {
  const current = stack.at(-1);
  if (tag.startsWith('testsuite')) {
    if (!closing) stack.push({ ...emptySuite(parseXmlAttrs(attrs)), tag });
    if (!closing && !selfClosing) return true;
    const suite = stack.pop();
    return suite.tag === tag && finishSuite(stack.at(-1), suite);
  }
  if (tag === 'testcase') {
    if (Boolean(current.openCase) !== Boolean(closing)) return false;
    current.openCase = !closing && !selfClosing;
  }
  if (!closing) {
    const key = { testcase: 'total', failure: 'failures', error: 'errors', skipped: 'skipped' }[tag];
    current[key]++;
  }
  return true;
}

export function parseJunitXml(rawContent) {
  const text = stripBomAndDecode(rawContent || '').replace(/<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>/g, '');
  const stack = [emptySuite()];
  const tags = /<(\/?)(testsuites?|testcase|failure|error|skipped)\b((?:"[^"]*"|'[^']*'|[^'"><])*?)(\/?)>/g;
  for (const match of text.matchAll(tags)) {
    if (!applyJunitTag(stack, match)) return null;
  }
  const [{ suites, total, failures, errors, skipped }] = stack;
  if (!suites || stack.length !== 1) return null;
  return { suites, total, failures, errors, skipped, passed: Math.max(0, total - failures - errors - skipped) };
}

// An interrupted producer can leave a plausible prefix alongside a valid
// report from another module. Do not let the latter certify the entire batch.
function completeLcov(text) {
  const records = text.replace(/^[ \t]*#.*$/gm, '').trim().split(/^[ \t]*end_of_record[ \t]*\r?$/m);
  const tail = records.pop();
  return !tail && records.length > 0 && records.every(validSourceRecord);
}

function validSourceRecord(record) {
  let source = false;
  for (const raw of record.split(/\r?\n/)) {
    const line = raw.trim();
    if (line.startsWith('SF:')) {
      if (source || !line.slice(3).trim()) return false;
      source = true;
    } else if (line.startsWith('DA:')) {
      if (!source || !/^DA:[1-9]\d*,\d+(?:,.*)?$/.test(line)) return false;
    }
  }
  return source;
}

// The stack workflows prefix each artifact with its index. Ignore unrelated
// metadata, including other XML and .info files copied from coverage folders.
function expectedReport(name, text) {
  const file = name.replace(/^\d+-/, '');
  if (/\.lcov$|^lcov.*\.info$/i.test(file) || /^(?:SF|TN):/m.test(text)) return 'LCOV';
  if (/<testsuites?\b/i.test(text) || /^(?:TEST-|.*junit).*\.xml$/i.test(file)) return 'JUnit';
  if (/<(?:report|sourcefile)\b/i.test(text) || /(?:jacoco|kover).*\.xml$/i.test(file)) return 'JaCoCo';
  if (/<coverage\b/i.test(text) || /^(?:coverage|cobertura).*\.xml$/i.test(file)) return 'Cobertura';
  return null;
}

function readReport(name, content, workspaceRoot) {
  const raw = stripBomAndDecode(content);
  const xml = name.toLowerCase().endsWith('.xml');
  const text = xml ? raw.replace(/<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>/g, '') : raw;
  const coverage = detectAndParseCoverage(text, name, workspaceRoot);
  if (!coverage) {
    const junit = xml && parseJunitXml(text);
    return junit ? { junit } : { invalid: expectedReport(name, text) };
  }
  const invalid = {
    lcov: () => !completeLcov(text) && 'LCOV',
    jacoco: () => !/<\/report\s*>/i.test(text) && 'JaCoCo',
    cobertura: () => !/<\/coverage\s*>/i.test(text) && 'Cobertura',
  };
  return { coverage, invalid: invalid[coverage.format]() };
}

function* reportFiles(rootDir) {
  const stack = [rootDir];
  while (stack.length) {
    const current = stack.pop();
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const file = path.join(current, entry.name);
      if (entry.isDirectory()) stack.push(file);
      if (entry.isFile() && /\.(?:info|lcov|xml)$/i.test(entry.name)) yield file;
    }
  }
}

export function discoverTestReports(rootDir, workspaceRoot = '') {
  const reports = { coverageReports: [], junitReports: [], coverageFiles: [], junitFiles: [] };
  if (!rootDir || !fs.existsSync(rootDir)) return reports;
  const invalid = new Set();
  for (const file of reportFiles(rootDir)) {
    const name = path.relative(rootDir, file).replace(/\\/g, '/');
    const { coverage, junit, invalid: format } = readReport(path.basename(file), fs.readFileSync(file), workspaceRoot);
    if (format) invalid.add(format);
    if (coverage) {
      reports.coverageReports.push(coverage);
      reports.coverageFiles.push(name);
    }
    if (junit) {
      reports.junitReports.push(junit);
      reports.junitFiles.push(name);
    }
  }
  if (invalid.size) reports.invalidReports = [...invalid].sort();
  return reports;
}

export function mergeJunitReports(reports) {
  if (!reports || reports.length === 0) return null;
  const agg = { suites: 0, total: 0, passed: 0, failures: 0, errors: 0, skipped: 0 };
  for (const r of reports) {
    if (!r) continue;
    agg.suites += r.suites || 0;
    agg.total += r.total || 0;
    agg.passed += r.passed || 0;
    agg.failures += r.failures || 0;
    agg.errors += r.errors || 0;
    agg.skipped += r.skipped || 0;
  }
  return { ...agg, executed: Math.max(0, agg.total - agg.skipped) };
}

// ---------------------------------------------------------------------------
// Gate classification & evaluation
// ---------------------------------------------------------------------------

export function classifyFinding(finding, options = {}) {
  const enforcement = options.enforcement || 'standard';
  const advisoryPlugins = options.advisoryPlugins || new Set();
  const blockSmells = Boolean(options.blockSmells);

  if (enforcement === 'report-only') {
    return { blocking: false, reason: 'report-only mode' };
  }

  if (finding.isSecret) {
    return { blocking: true, reason: 'exposed secret finding' };
  }

  if (advisoryPlugins.has(finding.plugin) || ALWAYS_ADVISORY_PLUGINS.has(finding.plugin)) {
    return { blocking: false, reason: `advisory plugin (${finding.plugin})` };
  }

  if (finding.plugin === 'qlty') {
    const shouldBlockSmell = (blockSmells || enforcement === 'strict') && DEFAULT_SMELL_BLOCK_RULES.has(finding.ruleId);
    return {
      blocking: shouldBlockSmell,
      reason: shouldBlockSmell ? 'maintainability smell gate' : 'advisory maintainability smell',
    };
  }

  if (finding.level === 'error') {
    return { blocking: true, reason: 'high-confidence error finding' };
  }

  if (enforcement === 'strict' && finding.level === 'warning') {
    return { blocking: true, reason: 'strict mode warning finding' };
  }

  return { blocking: false, reason: `non-blocking ${finding.level} finding` };
}

function effectiveLimits(input) {
  const strict = input.enforcement === 'strict' && input.coverageMode === 'required';
  const floor = (value, minimum) => strict ? Math.max(value ?? 0, minimum) : value ?? null;
  return {
    maxCyclomatic: strict ? Math.min(input.maxCyclomatic ?? 10, 10) : input.maxCyclomatic ?? null,
    minCoverageTotal: floor(input.minCoverageTotal, 90),
    minCoverageDiff: floor(input.minCoverageDiff, 95),
    minTests: floor(input.minTests, 1),
    allowSkippedTests: !strict && input.allowSkippedTests !== false,
  };
}

// The CI runs metrics --functions --exclude-tests. Match the complete set of
// measured files, not just the top ten hotspots. Preserve JVM package paths.
function missingCoverage(input, metrics, diff, merged) {
  if (input.enforcement !== 'strict' || !diff || !metrics) return [];
  const paths = metrics.functionFiles.map((file) => normalizeRepoPath(file, input.workspaceRoot));
  return paths.filter((file) => diff.get(file)?.size && !findCoverageForDiffFile(file, merged.files)?.size);
}

function readCoverageDiff(input, systemErrors) {
  if (input.scope === 'full') return null;
  if (input.enforcement === 'strict' && !stripBomAndDecode(input.diffRaw).trim()) {
    systemErrors.push('Diff do PR ausente. Não foi possível validar a cobertura de código novo.');
    return null;
  }
  try {
    return parseUnifiedDiffAddedLines(input.diffRaw, input.workspaceRoot);
  } catch (error) {
    systemErrors.push(error.message);
    return null;
  }
}

function checkCoverage(input, metrics, limits, systemErrors, violations) {
  const { minCoverageTotal: total, minCoverageDiff: diff } = limits;
  const merged = mergeCoverageMaps(input.coverageReports);
  const changed = readCoverageDiff(input, systemErrors);
  const result = computeCoverageMetrics(merged, changed);
  result.thresholds = { total, diff };
  const blocking = input.enforcement !== 'report-only';
  if (!result.totalLinesFound) {
    systemErrors.push('Relatório de cobertura encontrado, mas com 0 linhas instrumentadas.');
  } else if (total !== null && result.totalPct < total) {
    violations.push({
      category: 'coverage-total', blocking,
      message: `Cobertura geral (${displayCoverage(result.totalPct, total)}) abaixo do mínimo exigido (${total}%).`,
    });
  }
  if (input.scope === 'full' || diff === null) return result;
  if (!changed) {
    result.diffUnavailable = true;
    return result;
  }

  const missing = missingCoverage(input, metrics, changed, merged);
  if (missing.length) {
    violations.push({
      category: 'coverage-diff', blocking,
      message: `Arquivos alterados com funções medidas pelo Qlty e sem cobertura no relatório (${missing.length}): ${missing.slice(0, 10).join(', ')}.`,
    });
  }
  const reason = diffCoverageFailure(result, diff, input.diffFailOnEmpty);
  if (reason) violations.push({ category: 'coverage-diff', blocking, message: reason });
  return result;
}

function diffCoverageFailure(result, diff, failOnEmpty) {
  if (result.diffLinesFound === 0) {
    return failOnEmpty ? 'Nenhuma linha executável alterada correspondeu à cobertura (QLTY_COVERAGE_DIFF_FAIL_ON_EMPTY=true).' : null;
  }
  if (result.diffPct >= diff) return null;
  return `Cobertura de código novo (${displayCoverage(result.diffPct, diff)}) abaixo do mínimo exigido (${diff}%) em ${result.diffLinesFound} linha(s) executável(is) alterada(s).`;
}

const analysisCompleted = (exit) => [0, 1].includes(exit);

function readFindings(command, exit, report, errors) {
  if (!analysisCompleted(exit)) {
    errors.push(`qlty ${command} failed to complete cleanly (exit code ${exit ?? 'missing'}).`);
  }
  if (report === undefined) {
    errors.push(`qlty ${command} SARIF report was not provided.`);
    return [];
  }
  try {
    return parseSarif(report, `qlty ${command} SARIF`);
  } catch (error) {
    errors.push(error.message);
    return [];
  }
}

function collectFindings(input, errors) {
  if (input.configValidateExit !== undefined && input.configValidateExit !== 0) {
    errors.push(`qlty config validate failed with exit code ${input.configValidateExit}.`);
  }
  const findings = readFindings('check', input.checkExit, input.checkSarifRaw, errors);
  if (input.smellsEnabled) {
    return findings.concat(readFindings('smells', input.smellsExit, input.smellsSarifRaw, errors));
  }
  return findings;
}

function checkComplexity(input, maxCyclomatic, errors, violations) {
  if (!input.metricsEnabled) {
    if (maxCyclomatic !== null) errors.push('QLTY_MAX_CYCLOMATIC is set, but QLTY_ENABLE_METRICS is false.');
    return null;
  }
  if (input.metricsExit !== 0) {
    errors.push(`qlty metrics failed with exit code ${input.metricsExit ?? 'missing'}.`);
    return null;
  }
  let metrics;
  try {
    metrics = parseMetricsOutput(input.metricsRaw, 10, maxCyclomatic);
  } catch (error) {
    errors.push(error.message);
    return null;
  }
  const worst = metrics.cyclomaticViolations[0];
  if (worst) {
    violations.push({
      category: 'cyclomatic',
      blocking: input.enforcement !== 'report-only',
      message: `${metrics.cyclomaticViolations.length} function(s) exceed QLTY_MAX_CYCLOMATIC=${maxCyclomatic} (worst: ${worst.name} cyclo=${worst.cyclo}).`,
    });
  }
  return metrics;
}

function checkTestSuite(input, limits, errors, violations) {
  const { minTests, allowSkippedTests } = limits;
  if (minTests === null) return null;
  if (!input.junitReports?.length) {
    errors.push('A esteira precisa ser corrigida: QLTY_MIN_TESTS está ativo, mas nenhum relatório JUnit XML foi encontrado.');
    return null;
  }
  const suite = mergeJunitReports(input.junitReports);
  const blocking = input.enforcement !== 'report-only';
  if (suite.executed < minTests) {
    violations.push({
      category: 'test-count', blocking,
      message: `Quantidade de testes executados (${suite.executed}) abaixo do mínimo exigido (QLTY_MIN_TESTS=${minTests}).`,
    });
  }
  if (suite.failures > 0 || suite.errors > 0) {
    violations.push({
      category: 'test-failures', blocking,
      message: `Relatório JUnit contém ${suite.failures} falha(s) e ${suite.errors} erro(s).`,
    });
  }
  if (!allowSkippedTests && suite.skipped > 0) {
    violations.push({
      category: 'test-skipped', blocking,
      message: `Relatório JUnit contém ${suite.skipped} teste(s) ignorado(s) (QLTY_ALLOW_SKIPPED_TESTS=false).`,
    });
  }
  return { ...suite, minTests, allowSkippedTests };
}

function checkReports(input, limits, errors, violations) {
  const metrics = checkComplexity(input, limits.maxCyclomatic, errors, violations);
  if (input.coverageMode !== 'required') return { metrics, coverage: null, testSuite: null };
  if (input.enforcement === 'strict' && input.invalidReports?.length) {
    errors.push(`A esteira precisa ser corrigida: relatório incompleto ou inválido (${input.invalidReports.join(', ')}).`);
  }

  let coverage = null;
  if (!input.coverageReports?.length) {
    errors.push('A esteira precisa ser corrigida: QLTY_COVERAGE_MODE=required, mas nenhum relatório de cobertura (LCOV, JaCoCo XML ou Cobertura XML) foi encontrado.');
  } else {
    coverage = checkCoverage(input, metrics, limits, errors, violations);
  }
  const testSuite = checkTestSuite(input, limits, errors, violations);
  return { metrics, coverage, testSuite };
}

function checkStatuses(input, limits, reports) {
  const status = (enabled, ran) => enabled ? (ran ? 'ran' : 'error') : 'skipped';
  const required = input.coverageMode === 'required';
  return {
    configValidate: input.configValidateExit === 0 ? 'pass' : 'fail',
    check: status(true, analysisCompleted(input.checkExit)),
    smells: status(input.smellsEnabled, analysisCompleted(input.smellsExit)),
    metrics: status(input.metricsEnabled, reports.metrics),
    coverage: status(required, reports.coverage),
    tests: status(required && limits.minTests !== null, reports.testSuite),
  };
}

function summarizeFindings(findings, gateViolations, options) {
  const blockingFindings = [];
  const advisoryFindings = [];
  const byPlugin = {};
  const byLevel = { error: 0, warning: 0, note: 0 };
  for (const item of findings) {
    const gate = classifyFinding(item, options);
    const group = gate.blocking ? blockingFindings : advisoryFindings;
    group.push({ ...item, gate });
    const bucket = byPlugin[item.plugin] ??= { total: 0, blocking: 0, advisory: 0 };
    bucket.total++;
    bucket[gate.blocking ? 'blocking' : 'advisory']++;
    byLevel[item.level] = (byLevel[item.level] || 0) + 1;
  }
  const blockingGateViolations = gateViolations.filter((item) => item.blocking).length;
  const counts = {
    total: findings.length,
    blocking: blockingFindings.length + blockingGateViolations,
    blockingFindings: blockingFindings.length,
    blockingGateViolations,
    advisory: advisoryFindings.length,
    secrets: findings.filter((item) => item.isSecret).length,
    byLevel,
    byPlugin,
  };
  return { counts, blockingFindings, advisoryFindings };
}

export function evaluateQualityGate(input) {
  const limits = effectiveLimits(input);
  const systemErrors = [];
  const gateViolations = [];
  const findings = collectFindings(input, systemErrors);
  const reports = checkReports(input, limits, systemErrors, gateViolations);
  const enforcement = input.enforcement || 'standard';
  const summary = summarizeFindings(findings, gateViolations, {
    enforcement,
    advisoryPlugins: new Set((input.advisoryPlugins || []).map((item) => String(item).trim().toLowerCase()).filter(Boolean)),
    blockSmells: Boolean(input.blockSmells),
  });
  const outcome = systemErrors.length ? 'ERROR' : summary.counts.blocking ? 'FAIL' : 'PASS';
  return {
    passed: outcome === 'PASS',
    outcome,
    scope: input.scope || 'pr',
    enforcement,
    qltyVersion: input.qltyVersion || 'unknown',
    baseRef: input.baseRef || null,
    checks: checkStatuses(input, limits, reports),
    counts: summary.counts,
    systemErrors,
    gateViolations,
    blockingFindings: summary.blockingFindings,
    advisoryFindings: summary.advisoryFindings,
    ...reports,
  };
}

export function formatMarkdownSummary(report) {
  const lines = [];
  const badge = report.outcome === 'PASS' ? 'PASS' : report.outcome === 'ERROR' ? 'ERROR (fail-closed)' : 'FAIL';
  lines.push(`## Qlty Code Quality Gate — ${badge}`);
  lines.push('');
  lines.push(`- **Scope:** \`${report.scope}\`${report.baseRef ? ` (base \`${report.baseRef}\`)` : ''}`);
  lines.push(`- **Enforcement:** \`${report.enforcement}\``);
  lines.push(`- **Qlty CLI:** \`${report.qltyVersion}\``);
  lines.push(
    `- **Stages:** config=\`${report.checks.configValidate}\`, check=\`${report.checks.check}\`, smells=\`${report.checks.smells}\`, metrics=\`${report.checks.metrics}\`, coverage=\`${report.checks.coverage}\`, tests=\`${report.checks.tests}\``,
  );
  lines.push(
    `- **Findings:** ${report.counts.total} static (${report.counts.blocking} total blocking, ${report.counts.advisory} advisory, ${report.counts.secrets} secret)`,
  );
  lines.push('');

  if (report.systemErrors.length > 0) {
    lines.push('### System / Tool Errors (Fail-Closed)');
    lines.push('');
    for (const err of report.systemErrors) {
      lines.push(`- ${redactText(err)}`);
    }
    lines.push('');
  }

  if (report.gateViolations && report.gateViolations.length > 0) {
    lines.push('### Threshold Gate Violations');
    lines.push('');
    lines.push('| Category | Mode | Detail |');
    lines.push('|---|---|---|');
    for (const v of report.gateViolations) {
      lines.push(`| \`${escapeMd(v.category)}\` | ${v.blocking ? 'blocking' : 'advisory'} | ${escapeMd(v.message)} |`);
    }
    lines.push('');
  }

  if (report.coverage || report.testSuite) {
    lines.push('### Coverage & Test Suite');
    lines.push('');
    lines.push('| Metric | Value | Threshold | Status |');
    lines.push('|---|---:|---:|---|');
    if (report.coverage) {
      const totalVal = report.coverage.totalPct !== null
        ? `${displayCoverage(report.coverage.totalPct, report.coverage.thresholds?.total)} (${report.coverage.totalLinesHit}/${report.coverage.totalLinesFound})`
        : 'N/A';
      const totalMin = report.coverage.thresholds?.total;
      const totalOk = totalMin === null || (report.coverage.totalPct !== null && report.coverage.totalPct >= totalMin);
      lines.push(`| Total line coverage | ${totalVal} | ${totalMin !== null ? `>= ${totalMin}%` : '-'} | ${totalOk ? 'PASS' : 'FAIL'} |`);

      const diffMin = report.coverage.thresholds?.diff;
      const diffVal = report.coverage.diffLinesFound > 0
        ? `${displayCoverage(report.coverage.diffPct, diffMin)} (${report.coverage.diffLinesHit}/${report.coverage.diffLinesFound})`
        : 'N/A (0 executable diff lines)';
      const diffFailed = report.coverage.diffUnavailable || report.gateViolations.some((item) => item.category === 'coverage-diff');
      const diffStatus = diffFailed ? 'FAIL' : report.coverage.diffLinesFound ? 'PASS' : 'N/A';
      lines.push(`| New-code (diff) coverage | ${diffVal} | ${diffMin !== null ? `>= ${diffMin}%` : '-'} | ${diffStatus} |`);
    }
    if (report.testSuite) {
      const testOk = report.testSuite.executed >= (report.testSuite.minTests ?? 0)
        && report.testSuite.failures === 0
        && report.testSuite.errors === 0
        && (report.testSuite.allowSkippedTests || report.testSuite.skipped === 0);
      lines.push(
        `| Tests executed (JUnit) | ${report.testSuite.executed} (${report.testSuite.passed} passed, ${report.testSuite.failures} failed, ${report.testSuite.errors} errors, ${report.testSuite.skipped} skipped) | >= ${report.testSuite.minTests ?? 0} | ${testOk ? 'PASS' : 'FAIL'} |`,
      );
    }
    lines.push('');

    if (report.coverage?.uncoveredDiffLines?.length > 0) {
      lines.push('#### Uncovered New / Modified Lines (Top 25)');
      lines.push('');
      for (const item of report.coverage.uncoveredDiffLines.slice(0, 25)) {
        lines.push(`- \`${escapeMd(item.file)}:${item.line}\``);
      }
      if (report.coverage.uncoveredDiffLines.length > 25) {
        lines.push(`- _...and ${report.coverage.uncoveredDiffLines.length - 25} more uncovered diff lines._`);
      }
      lines.push('');
    }
  }

  const pluginEntries = Object.entries(report.counts.byPlugin).sort((a, b) => b[1].total - a[1].total);
  if (pluginEntries.length > 0) {
    lines.push('### Findings by Analyzer');
    lines.push('');
    lines.push('| Analyzer | Total | Blocking | Advisory |');
    lines.push('|---|---:|---:|---:|');
    for (const [plugin, stats] of pluginEntries) {
      lines.push(`| \`${plugin}\` | ${stats.total} | ${stats.blocking} | ${stats.advisory} |`);
    }
    lines.push('');
  }

  if (report.blockingFindings.length > 0) {
    lines.push('### Blocking Findings');
    lines.push('');
    lines.push('| Location | Rule | Level | Message |');
    lines.push('|---|---|---|---|');
    for (const item of report.blockingFindings.slice(0, 25)) {
      const loc = item.file ? `${item.file}${item.line ? `:${item.line}` : ''}` : '-';
      lines.push(`| \`${escapeMd(loc)}\` | \`${escapeMd(item.ruleId)}\` | ${item.level} | ${escapeMd(item.message)} |`);
    }
    if (report.blockingFindings.length > 25) {
      lines.push('');
      lines.push(`_Showing first 25 of ${report.blockingFindings.length} blocking findings. Inspect the uploaded SARIF artifact for the complete list._`);
    }
    lines.push('');
  }

  if (report.advisoryFindings.length > 0) {
    lines.push('### Advisory Findings (Top 15)');
    lines.push('');
    lines.push('| Location | Rule | Level | Message |');
    lines.push('|---|---|---|---|');
    for (const item of report.advisoryFindings.slice(0, 15)) {
      const loc = item.file ? `${item.file}${item.line ? `:${item.line}` : ''}` : '-';
      lines.push(`| \`${escapeMd(loc)}\` | \`${escapeMd(item.ruleId)}\` | ${item.level} | ${escapeMd(item.message)} |`);
    }
    if (report.advisoryFindings.length > 15) {
      lines.push('');
      lines.push(`_Showing first 15 of ${report.advisoryFindings.length} advisory findings._`);
    }
    lines.push('');
  }

  if (report.metrics?.cyclomaticViolations?.length > 0) {
    lines.push(`### Cyclomatic Complexity Violations (> ${report.metrics.maxCyclomatic})`);
    lines.push('');
    lines.push('| File | Function | Cyclomatic | Cognitive | LOC |');
    lines.push('|---|---|---:|---:|---:|');
    for (const fn of report.metrics.cyclomaticViolations.slice(0, 20)) {
      lines.push(`| \`${escapeMd(fn.file)}\` | \`${escapeMd(fn.name)}\` | ${fn.cyclo} | ${fn.cognitive} | ${fn.loc} |`);
    }
    lines.push('');
  }

  if (report.metrics && report.metrics.topHotspots.length > 0) {
    lines.push('### Complexity Hotspots');
    lines.push('');
    lines.push(
      `Analyzed **${report.metrics.totalFunctions}** functions — **${report.metrics.overCyclo10}** with cyclomatic > 10, **${report.metrics.overCognitive15}** with cognitive > 15.`,
    );
    lines.push('');
    lines.push('| File | Function | Cyclomatic | Cognitive | LOC |');
    lines.push('|---|---|---:|---:|---:|');
    for (const fn of report.metrics.topHotspots) {
      lines.push(`| \`${escapeMd(fn.file)}\` | \`${escapeMd(fn.name)}\` | ${fn.cyclo} | ${fn.cognitive} | ${fn.loc} |`);
    }
    lines.push('');
  }

  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// Project variable validation (fail-closed)
// ---------------------------------------------------------------------------

const VALID_SCOPES = new Set(['pr', 'full']);
const VALID_ENFORCEMENTS = new Set(['report-only', 'standard', 'strict']);
const VALID_BOOLEANS = new Set(['true', 'false']);
const VALID_COVERAGE_MODES = new Set(['required', 'none']);
const SEMVER_RE = /^[0-9]+\.[0-9]+\.[0-9]+$/;
const POLICY_REF_RE = /^[A-Za-z0-9._/-]+$/;
const ADVISORY_PLUGINS_RE = /^[A-Za-z0-9_,-]+$/;
const PERCENT_RE = /^(?:100(?:\.0{1,2})?|[0-9]{1,2}(?:\.[0-9]{1,2})?)$/;

export const REQUIRED_PROJECT_VARS = [
  { name: 'QLTY_SCOPE', accepted: '`pr` ou `full`', example: 'pr' },
  { name: 'QLTY_ENFORCEMENT', accepted: '`report-only`, `standard` ou `strict`', example: 'standard' },
  { name: 'QLTY_VERSION', accepted: 'SemVer sem `v`', example: '0.672.0' },
  { name: 'QLTY_POLICY_REF', accepted: 'Tag ou SHA em `joaovpimenta/joaovpimenta`', example: 'qlty-v0.3.0' },
  { name: 'QLTY_ENABLE_SMELLS', accepted: '`true` ou `false`', example: 'true' },
  { name: 'QLTY_ENABLE_METRICS', accepted: '`true` ou `false`', example: 'true' },
  { name: 'QLTY_MAX_CYCLOMATIC', accepted: 'Inteiro `1..100` ou `off`', example: '10' },
  { name: 'QLTY_COVERAGE_MODE', accepted: '`required` ou `none`', example: 'required' },
];

export const COVERAGE_REQUIRED_VARS = [
  { name: 'QLTY_MIN_COVERAGE_TOTAL', accepted: 'Número `0..100` (%)', example: '90' },
  { name: 'QLTY_MIN_COVERAGE_DIFF', accepted: 'Número `0..100` (%)', example: '90' },
  { name: 'QLTY_MIN_TESTS', accepted: 'Inteiro `>= 1`', example: '1' },
];

function validateCyclomatic(read, enableMetrics, problems) {
  const maxCyclomaticRaw = read('QLTY_MAX_CYCLOMATIC');
  let maxCyclomatic = null;
  if (!maxCyclomaticRaw) {
    problems.push('Variável obrigatória ausente: `QLTY_MAX_CYCLOMATIC` (esperado: inteiro `1..100` ou `off`).');
  } else if (maxCyclomaticRaw !== 'off') {
    if (!/^[0-9]+$/.test(maxCyclomaticRaw) || Number(maxCyclomaticRaw) < 1 || Number(maxCyclomaticRaw) > 100) {
      problems.push(`Valor inválido em \`QLTY_MAX_CYCLOMATIC\`: \`${maxCyclomaticRaw}\` (esperado: inteiro \`1..100\` ou \`off\`).`);
    } else {
      maxCyclomatic = Number(maxCyclomaticRaw);
      if (enableMetrics === 'false') {
        problems.push('Configuração inconsistente: `QLTY_MAX_CYCLOMATIC` ativo exige `QLTY_ENABLE_METRICS=true`.');
      }
    }
  }
  return maxCyclomatic;
}

function readChoice(read, problems, name, choices, expected, fallback) {
  const value = read(name);
  if (!value && fallback === undefined) {
    problems.push(`Variável obrigatória ausente: \`${name}\` (esperado: ${expected}).`);
  } else if (value && !choices.has(value)) {
    problems.push(`Valor inválido em \`${name}\`: \`${value}\` (esperado: ${expected}).`);
  }
  return value || fallback;
}

function validateToolchain(read, problems) {
  const qltyVersion = read('QLTY_VERSION');
  if (!qltyVersion) {
    problems.push('Variável obrigatória ausente: `QLTY_VERSION` (esperado: versão SemVer sem `v`, ex.: `0.672.0`).');
  } else if (!SEMVER_RE.test(qltyVersion)) {
    problems.push(`Valor inválido em \`QLTY_VERSION\`: \`${qltyVersion}\` (esperado: \`X.Y.Z\`, ex.: \`0.672.0\`).`);
  }

  const policyRef = read('QLTY_POLICY_REF');
  if (!policyRef) {
    problems.push('Variável obrigatória ausente: `QLTY_POLICY_REF` (esperado: tag ou SHA, ex.: `qlty-v0.3.0`).');
  } else if (!POLICY_REF_RE.test(policyRef)) {
    problems.push(`Valor inválido em \`QLTY_POLICY_REF\`: \`${policyRef}\`.`);
  }
  return { qltyVersion, policyRef };
}

function readPercent(read, problems, name) {
  const value = read(name);
  if (!value) {
    problems.push(`Variável obrigatória ausente (com \`QLTY_COVERAGE_MODE=required\`): \`${name}\` (esperado: \`0..100\`, ex.: \`90\`).`);
  } else if (!PERCENT_RE.test(value)) {
    problems.push(`Valor inválido em \`${name}\`: \`${value}\` (esperado: número \`0..100\`).`);
  }
  return Number(value);
}

function coverageSettings(read, problems, coverageMode) {
  if (coverageMode !== 'required') return { minCoverageTotal: null, minCoverageDiff: null, minTests: null };
  const minCoverageTotal = readPercent(read, problems, 'QLTY_MIN_COVERAGE_TOTAL');
  const minCoverageDiff = readPercent(read, problems, 'QLTY_MIN_COVERAGE_DIFF');
  const rawMinTests = read('QLTY_MIN_TESTS');
  if (!rawMinTests) {
    problems.push('Variável obrigatória ausente (com `QLTY_COVERAGE_MODE=required`): `QLTY_MIN_TESTS` (esperado: inteiro `>= 1`, ex.: `1`).');
  } else if (!/^[0-9]+$/.test(rawMinTests) || Number(rawMinTests) < 1) {
    problems.push(`Valor inválido em \`QLTY_MIN_TESTS\`: \`${rawMinTests}\` (esperado: inteiro \`>= 1\`).`);
  }
  return { minCoverageTotal, minCoverageDiff, minTests: Number(rawMinTests) };
}

function retentionDays(read, problems) {
  const value = read('QLTY_ARTIFACT_RETENTION_DAYS');
  if (!value) return 7;
  if (!/^[0-9]+$/.test(value) || Number(value) < 1 || Number(value) > 90) {
    problems.push(`Valor inválido em \`QLTY_ARTIFACT_RETENTION_DAYS\`: \`${value}\` (esperado: inteiro entre \`1\` e \`90\`).`);
  }
  return Number(value);
}

function validateOverrides(overrides, problems) {
  const scopeOverride = String(overrides.scopeOverride ?? '').trim();
  if (scopeOverride && !VALID_SCOPES.has(scopeOverride)) {
    problems.push(`Valor inválido em \`scope_override\`: \`${scopeOverride}\` (esperado: \`pr\` ou \`full\`).`);
  }
  const enforcementOverride = String(overrides.enforcementOverride ?? '').trim();
  if (enforcementOverride && !VALID_ENFORCEMENTS.has(enforcementOverride)) {
    problems.push(`Valor inválido em \`enforcement_override\`: \`${enforcementOverride}\` (esperado: \`report-only\`, \`standard\` ou \`strict\`).`);
  }
  return { scopeOverride, enforcementOverride };
}

export function validateProjectVariables(varsMap = {}, overrides = {}) {
  const read = (key) => String(varsMap[key] ?? '').trim();
  const problems = [];
  const flag = (name, fallback) => readChoice(read, problems, name, VALID_BOOLEANS, '`true` ou `false`', fallback);
  const scope = readChoice(read, problems, 'QLTY_SCOPE', VALID_SCOPES, '`pr` ou `full`');
  const enforcement = readChoice(read, problems, 'QLTY_ENFORCEMENT', VALID_ENFORCEMENTS, '`report-only`, `standard` ou `strict`');
  const { qltyVersion, policyRef } = validateToolchain(read, problems);
  const enableSmells = flag('QLTY_ENABLE_SMELLS');
  const enableMetrics = flag('QLTY_ENABLE_METRICS');
  const maxCyclomatic = validateCyclomatic(read, enableMetrics, problems);
  const coverageMode = readChoice(read, problems, 'QLTY_COVERAGE_MODE', VALID_COVERAGE_MODES, '`required` ou `none`');
  const { minCoverageTotal, minCoverageDiff, minTests } = coverageSettings(read, problems, coverageMode);
  const blockSmells = flag('QLTY_BLOCK_SMELLS', 'false');
  const allowSkippedTests = flag('QLTY_ALLOW_SKIPPED_TESTS', 'true');
  const diffFailOnEmpty = flag('QLTY_COVERAGE_DIFF_FAIL_ON_EMPTY', 'false');
  const artifactRetentionDays = retentionDays(read, problems);
  const advisoryPlugins = read('QLTY_ADVISORY_PLUGINS').replace(/\s+/g, '');
  if (advisoryPlugins && !ADVISORY_PLUGINS_RE.test(advisoryPlugins)) {
    problems.push(`Valor inválido em \`QLTY_ADVISORY_PLUGINS\`: \`${advisoryPlugins}\` (esperado: lista CSV de plugins).`);
  }

  // Validate the repository values before applying workflow overrides.
  const { scopeOverride, enforcementOverride } = validateOverrides(overrides, problems);
  const effectiveEnforcement = enforcementOverride || enforcement;
  if (effectiveEnforcement === 'strict' && coverageMode === 'required' && enableMetrics === 'false') {
    problems.push('QLTY_ENABLE_METRICS=true é necessário em modo strict com cobertura obrigatória.');
  }
  if (problems.length) {
    return {
      valid: false,
      justification: 'A esteira precisa ser corrigida: variáveis de ambiente obrigatórias do Qlty estão ausentes ou inválidas neste repositório.',
      problems,
      config: null,
    };
  }
  return {
    valid: true,
    justification: null,
    problems,
    config: {
      scope: scopeOverride || scope,
      enforcement: effectiveEnforcement,
      qltyVersion,
      policyRef,
      enableSmells: enableSmells === 'true',
      enableMetrics: enableMetrics === 'true',
      maxCyclomatic,
      coverageMode,
      minCoverageTotal,
      minCoverageDiff,
      minTests,
      blockSmells: blockSmells === 'true',
      allowSkippedTests: allowSkippedTests === 'true',
      diffFailOnEmpty: diffFailOnEmpty === 'true',
      advisoryPlugins,
      artifactRetentionDays,
    },
  };
}

export function formatConfigErrorSummary(validation) {
  const lines = [
    '## Qlty Code Quality Gate — ERRO DE CONFIGURAÇÃO (A esteira precisa ser corrigida)',
    '',
    validation.justification,
    '',
    'Configure as variáveis em **Settings → Secrets and variables → Actions → Variables** (ou via `gh variable set`).',
    '',
    '### Problemas encontrados',
    '',
    ...validation.problems.map((problem) => `- ${problem}`),
    '',
    '### Variáveis obrigatórias do projeto',
    '',
    '| Variável | Valores aceitos | Exemplo |',
    '|---|---|---|',
    ...REQUIRED_PROJECT_VARS.map((item) => `| \`${item.name}\` | ${item.accepted} | \`${item.example}\` |`),
    '',
    '### Obrigatórias quando `QLTY_COVERAGE_MODE=required`',
    '',
    '| Variável | Valores aceitos | Exemplo |',
    '|---|---|---|',
    ...COVERAGE_REQUIRED_VARS.map((item) => `| \`${item.name}\` | ${item.accepted} | \`${item.example}\` |`),
    '',
  ];
  return lines.join('\n');
}

function escapeMd(value) {
  return String(value || '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function readOptionalFile(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return undefined;
  return fs.readFileSync(filePath);
}

function intEnv(name, fallback = undefined) {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function numEnv(name, fallback = null) {
  const raw = process.env[name];
  if (raw === undefined || raw === '' || raw === 'off') return fallback;
  const parsed = Number(raw);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function requiredChoiceEnv(name, allowed, errors) {
  const value = String(process.env[name] ?? '').trim();
  if (!value) {
    errors.push(`Variável obrigatória ausente na execução do gate: \`${name}\`.`);
    return '';
  }
  if (allowed && !allowed.has(value)) {
    errors.push(`Valor inválido em \`${name}\`: \`${value}\`.`);
  }
  return value;
}

function runCli() {
  const envErrors = [];
  const scope = requiredChoiceEnv('QUALITY_SCOPE', VALID_SCOPES, envErrors);
  const enforcement = requiredChoiceEnv('QUALITY_ENFORCEMENT', VALID_ENFORCEMENTS, envErrors);
  const qltyVersion = requiredChoiceEnv('QUALITY_QLTY_VERSION', null, envErrors);
  const smellsEnabledRaw = requiredChoiceEnv('QUALITY_SMELLS_ENABLED', VALID_BOOLEANS, envErrors);
  const metricsEnabledRaw = requiredChoiceEnv('QUALITY_METRICS_ENABLED', VALID_BOOLEANS, envErrors);
  const coverageMode = requiredChoiceEnv('QUALITY_COVERAGE_MODE', VALID_COVERAGE_MODES, envErrors);

  const maxCyclomaticRaw = String(process.env.QUALITY_MAX_CYCLOMATIC ?? '').trim();
  if (!maxCyclomaticRaw) {
    envErrors.push('Variável obrigatória ausente na execução do gate: `QUALITY_MAX_CYCLOMATIC` (`1..100` ou `off`).');
  } else if (maxCyclomaticRaw !== 'off' && (!/^[0-9]+$/.test(maxCyclomaticRaw) || Number(maxCyclomaticRaw) < 1 || Number(maxCyclomaticRaw) > 100)) {
    envErrors.push(`Valor inválido em \`QUALITY_MAX_CYCLOMATIC\`: \`${maxCyclomaticRaw}\`.`);
  }

  const blockSmellsRaw = String(process.env.QUALITY_BLOCK_SMELLS ?? 'false').trim();
  if (!VALID_BOOLEANS.has(blockSmellsRaw)) {
    envErrors.push(`Valor inválido em \`QUALITY_BLOCK_SMELLS\`: \`${blockSmellsRaw}\`.`);
  }

  const allowSkippedRaw = String(process.env.QUALITY_ALLOW_SKIPPED_TESTS ?? 'true').trim();
  if (!VALID_BOOLEANS.has(allowSkippedRaw)) {
    envErrors.push(`Valor inválido em \`QUALITY_ALLOW_SKIPPED_TESTS\`: \`${allowSkippedRaw}\`.`);
  }

  const diffFailOnEmptyRaw = String(process.env.QUALITY_COVERAGE_DIFF_FAIL_ON_EMPTY ?? 'false').trim();
  if (!VALID_BOOLEANS.has(diffFailOnEmptyRaw)) {
    envErrors.push(`Valor inválido em \`QUALITY_COVERAGE_DIFF_FAIL_ON_EMPTY\`: \`${diffFailOnEmptyRaw}\`.`);
  }

  let minCoverageTotal = null;
  let minCoverageDiff = null;
  let minTests = null;
  if (coverageMode === 'required') {
    const rawTotal = String(process.env.QUALITY_MIN_COVERAGE_TOTAL ?? '').trim();
    const rawDiff = String(process.env.QUALITY_MIN_COVERAGE_DIFF ?? '').trim();
    const rawTests = String(process.env.QUALITY_MIN_TESTS ?? '').trim();
    if (!rawTotal || !PERCENT_RE.test(rawTotal)) {
      envErrors.push(`Variável obrigatória ausente ou inválida: \`QUALITY_MIN_COVERAGE_TOTAL\` (\`${rawTotal || 'vazio'}\`).`);
    } else {
      minCoverageTotal = Number(rawTotal);
    }
    if (!rawDiff || !PERCENT_RE.test(rawDiff)) {
      envErrors.push(`Variável obrigatória ausente ou inválida: \`QUALITY_MIN_COVERAGE_DIFF\` (\`${rawDiff || 'vazio'}\`).`);
    } else {
      minCoverageDiff = Number(rawDiff);
    }
    if (!rawTests || !/^[0-9]+$/.test(rawTests) || Number(rawTests) < 1) {
      envErrors.push(`Variável obrigatória ausente ou inválida: \`QUALITY_MIN_TESTS\` (\`${rawTests || 'vazio'}\`).`);
    } else {
      minTests = Number(rawTests);
    }
  }

  if (envErrors.length > 0) {
    const justification =
      'A esteira precisa ser corrigida: variáveis de ambiente obrigatórias do Qlty estão ausentes ou inválidas.';
    console.error(`::error title=Esteira precisa ser corrigida::${justification}`);
    for (const err of envErrors) {
      console.error(`::error title=Variável obrigatória ausente ou inválida::${err}`);
    }
    const summaryPath = process.env.QUALITY_SUMMARY_PATH || process.env.GITHUB_STEP_SUMMARY;
    if (summaryPath) {
      fs.appendFileSync(
        summaryPath,
        `${formatConfigErrorSummary({ valid: false, justification, problems: envErrors })}\n`,
        'utf8',
      );
    }
    process.exitCode = 1;
    return;
  }

  const workspaceRoot = process.env.QUALITY_WORKSPACE_ROOT || process.env.GITHUB_WORKSPACE || '';
  const discovered = coverageMode === 'required'
    ? discoverTestReports(process.env.QUALITY_TEST_REPORTS_DIR || '', workspaceRoot)
    : { coverageReports: [], junitReports: [], coverageFiles: [], junitFiles: [] };

  const checkSarifRaw = readOptionalFile(process.env.QUALITY_CHECK_SARIF);
  const smellsSarifRaw = readOptionalFile(process.env.QUALITY_SMELLS_SARIF);
  const diffRaw = readOptionalFile(process.env.QUALITY_DIFF_FILE);

  const report = evaluateQualityGate({
    scope,
    enforcement,
    qltyVersion,
    baseRef: process.env.QUALITY_BASE_REF || null,
    advisoryPlugins: (process.env.QUALITY_ADVISORY_PLUGINS || '').split(','),
    blockSmells: blockSmellsRaw === 'true',
    maxCyclomatic: numEnv('QUALITY_MAX_CYCLOMATIC', null),
    coverageMode,
    minCoverageTotal,
    minCoverageDiff,
    minTests,
    allowSkippedTests: allowSkippedRaw === 'true',
    diffFailOnEmpty: diffFailOnEmptyRaw === 'true',
    workspaceRoot,
    coverageReports: discovered.coverageReports,
    junitReports: discovered.junitReports,
    invalidReports: discovered.invalidReports,
    diffRaw,
    configValidateExit: intEnv('QUALITY_CONFIG_VALIDATE_EXIT', 0),
    checkExit: intEnv('QUALITY_CHECK_EXIT'),
    checkSarifRaw,
    smellsEnabled: smellsEnabledRaw === 'true',
    smellsExit: intEnv('QUALITY_SMELLS_EXIT'),
    smellsSarifRaw,
    metricsEnabled: metricsEnabledRaw === 'true',
    metricsExit: intEnv('QUALITY_METRICS_EXIT', 0),
    metricsRaw: readOptionalFile(process.env.QUALITY_METRICS_FILE),
  });

  const markdown = formatMarkdownSummary(report);
  const summaryPath = process.env.QUALITY_SUMMARY_PATH || process.env.GITHUB_STEP_SUMMARY;
  if (summaryPath) {
    fs.appendFileSync(summaryPath, `${markdown}\n`, 'utf8');
  }

  const reportPath = process.env.QUALITY_REPORT_PATH;
  if (reportPath) {
    fs.mkdirSync(path.dirname(reportPath), { recursive: true });
    fs.writeFileSync(reportPath, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
  }

  const sanitizedCheckPath = process.env.QUALITY_SANITIZED_CHECK_SARIF;
  if (sanitizedCheckPath && checkSarifRaw) {
    const clean = sanitizeSarif(checkSarifRaw);
    if (clean) {
      fs.mkdirSync(path.dirname(sanitizedCheckPath), { recursive: true });
      fs.writeFileSync(sanitizedCheckPath, clean, 'utf8');
    }
  }

  const sanitizedSmellsPath = process.env.QUALITY_SANITIZED_SMELLS_SARIF;
  if (sanitizedSmellsPath && smellsSarifRaw) {
    const clean = sanitizeSarif(smellsSarifRaw);
    if (clean) {
      fs.mkdirSync(path.dirname(sanitizedSmellsPath), { recursive: true });
      fs.writeFileSync(sanitizedSmellsPath, clean, 'utf8');
    }
  }

  console.log(
    `Qlty Gate: ${report.outcome} (scope=${report.scope}, enforcement=${report.enforcement}, blocking=${report.counts.blocking}, advisory=${report.counts.advisory}, errors=${report.systemErrors.length})`,
  );

  if (!report.passed) {
    process.exitCode = 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  runCli();
}
