import {
  DETECTION_RULES,
  SEVERITY_ORDER,
  scanLinesWithRegex,
  truncateSnippet,
} from './rules.js';

export { DETECTION_RULES, SEVERITY_ORDER };

const SEVERITY_WEIGHTS = {
  CRITICAL: 45,
  HIGH: 30,
  MEDIUM: 15,
  LOW: 5,
};

const MAX_MATCHES_PER_RULE_PER_FILE = 5;

export const SUSPICIOUS_BINARY_EXTENSIONS = new Set([
  '.exe',
  '.dll',
  '.dmg',
  '.pkg',
  '.so',
  '.elf',
  '.scr',
  '.vbs',
  '.msi',
]);

export function getConfidenceLevel(confidence) {
  if (typeof confidence !== 'number' || Number.isNaN(confidence)) {
    return 'Medium';
  }
  if (confidence >= 0.8) {
    return 'High';
  }
  if (confidence >= 0.5) {
    return 'Medium';
  }
  return 'Low';
}

export function formatBytes(bytes) {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) {
    return 'unknown size';
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function getExtension(lowerName) {
  const dotIdx = lowerName.lastIndexOf('.');
  if (dotIdx <= 0) {
    return '';
  }
  return lowerName.slice(dotIdx);
}

function encodeGitHubBlobUrl({ owner, repo, branch, filePath, line = null }) {
  const encOwner = encodeURIComponent(owner);
  const encRepo = encodeURIComponent(repo);
  const encBranch = branch.split('/').map(encodeURIComponent).join('/');
  const encPath = filePath.split('/').map(encodeURIComponent).join('/');
  const baseUrl = `https://github.com/${encOwner}/${encRepo}/blob/${encBranch}/${encPath}`;
  return typeof line === 'number' && line >= 1 ? `${baseUrl}#L${line}` : baseUrl;
}

function scanContentWithRegex(content, lines, regex) {
  const flags = regex.flags.includes('g') ? regex.flags : `${regex.flags}g`;
  const globalRegex = new RegExp(regex.source, flags);
  const hits = [];
  const seenLines = new Set();

  let match;
  while ((match = globalRegex.exec(content)) !== null) {
    const prefix = content.slice(0, match.index);
    const line = prefix.split(/\r?\n/).length;
    if (!seenLines.has(line)) {
      seenLines.add(line);
      hits.push({
        line,
        snippet: truncateSnippet(lines[line - 1] || match[0]),
      });
      if (hits.length >= MAX_MATCHES_PER_RULE_PER_FILE) {
        break;
      }
    }
    if (match[0].length === 0) {
      globalRegex.lastIndex += 1;
    }
  }
  return hits;
}

export function detectSuspiciousBinaries({ owner, repo, branch, tree = [] }) {
  const findings = [];

  for (const entry of tree) {
    if (!entry || entry.type !== 'blob' || typeof entry.path !== 'string') {
      continue;
    }

    const segments = entry.path.toLowerCase().split('/');
    if (segments.includes('.git')) {
      continue;
    }

    const fileName = segments[segments.length - 1];
    const ext = getExtension(fileName);
    if (!ext || !SUSPICIOUS_BINARY_EXTENSIONS.has(ext)) {
      continue;
    }

    const size = typeof entry.size === 'number' ? entry.size : null;
    const description =
      'Compiled binaries, installers, or Windows script executables committed directly to source control cannot be statically audited as text and may conceal malware.';
    const recommendation =
      'Verify why this binary is committed to the repo; prefer building from audited source or removing it.';

    findings.push({
      ruleId: 'SUSPICIOUS_BINARY',
      ruleName: `Unexpected Binary / Executable (${ext})`,
      category: 'Suspicious Binary',
      severity: 'HIGH',
      confidence: 0.85,
      confidenceLabel: getConfidenceLevel(0.85),
      description,
      recommendation,
      filePath: entry.path,
      size,
      line: 1,
      isBinary: true,
      snippet: `Committed binary file (${formatBytes(size)}) — contents not downloaded.`,
      githubUrl: encodeGitHubBlobUrl({
        owner,
        repo,
        branch,
        filePath: entry.path,
      }),
    });
  }

  return findings;
}

function compareFindings(a, b) {
  const sevDiff = SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity);
  if (sevDiff !== 0) {
    return sevDiff;
  }
  const confDiff = (b.confidence ?? 0) - (a.confidence ?? 0);
  if (confDiff !== 0) {
    return confDiff;
  }
  return a.filePath.localeCompare(b.filePath);
}

export function scanFiles({
  owner,
  repo,
  branch,
  files = [],
  tree = [],
  binaryFindings = null,
  rules = DETECTION_RULES,
}) {
  const resolvedBinaryFindings = Array.isArray(binaryFindings)
    ? binaryFindings
    : detectSuspiciousBinaries({ owner, repo, branch, tree });

  const findings = [...resolvedBinaryFindings];
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  let scannedFileCount = 0;
  let skippedFileCount = 0;

  for (const finding of resolvedBinaryFindings) {
    if (counts[finding.severity] !== undefined) {
      counts[finding.severity] += 1;
    }
  }

  for (const file of files) {
    if (typeof file.content !== 'string') {
      skippedFileCount += 1;
      continue;
    }
    scannedFileCount += 1;
    const lines = file.content.split(/\r?\n/);

    for (const rule of rules) {
      if (typeof rule.fileFilter === 'function' && !rule.fileFilter(file.path)) {
        continue;
      }

      let matches;
      if (typeof rule.detect === 'function') {
        matches = rule.detect({
          content: file.content,
          lines,
          filePath: file.path,
        });
      } else if (rule.matchTarget === 'content') {
        matches = scanContentWithRegex(file.content, lines, rule.pattern);
      } else {
        matches = scanLinesWithRegex(lines, rule.pattern);
      }

      for (const match of matches) {
        counts[rule.severity] += 1;
        findings.push({
          ruleId: rule.id,
          ruleName: rule.name,
          category: rule.category,
          severity: rule.severity,
          confidence: rule.confidence,
          confidenceLabel: getConfidenceLevel(rule.confidence),
          description: rule.description,
          recommendation: rule.recommendation,
          filePath: file.path,
          line: match.line,
          isBinary: false,
          snippet: match.snippet,
          githubUrl: encodeGitHubBlobUrl({
            owner,
            repo,
            branch,
            filePath: file.path,
            line: match.line,
          }),
        });
      }
    }
  }

  findings.sort(compareFindings);

  const rawScore = findings.reduce(
    (sum, item) => sum + (SEVERITY_WEIGHTS[item.severity] ?? 0) * (item.confidence ?? 0.5),
    0
  );
  const riskScore = Math.min(100, Math.round(rawScore));

  const hasConfidentCritical = findings.some(
    (f) => f.severity === 'CRITICAL' && f.confidence >= 0.5
  );
  const hasConfidentHigh = findings.some(
    (f) => f.severity === 'HIGH' && f.confidence >= 0.5
  );
  const hasConfidentMedium = findings.some(
    (f) => f.severity === 'MEDIUM' && f.confidence >= 0.5
  );

  let verdict = 'CLEAN';
  let verdictTitle = 'No Static Findings Detected';
  let verdictSummary =
    'No suspicious patterns or committed binaries matched across the repository. Review manually before executing.';

  if (hasConfidentCritical || riskScore >= 70) {
    verdict = 'CRITICAL';
    verdictTitle = 'Critical Risk Signals Detected';
    verdictSummary =
      'High-confidence critical indicators (such as reverse shells, crypto miners, or obfuscated command execution) were detected.';
  } else if (hasConfidentHigh || riskScore >= 35) {
    verdict = 'HIGH';
    verdictTitle = 'High Risk Signals Detected';
    verdictSummary =
      'High-severity patterns (such as install hooks, persistence, suspicious binaries, exfiltration endpoints, or prompt injections) were found.';
  } else if (hasConfidentMedium || riskScore >= 12) {
    verdict = 'MEDIUM';
    verdictTitle = 'Medium Risk Signals Detected';
    verdictSummary =
      'Moderately risky capabilities (such as unsafe deserialization, .env access, or AI config commands) were detected and warrant manual review.';
  } else if (findings.length > 0) {
    verdict = 'LOW';
    verdictTitle = 'Low Risk Signals Detected';
    verdictSummary =
      'Only low-severity or low-confidence indicators (such as generic eval() calls or long lines) were matched.';
  }

  return {
    findings,
    counts,
    riskScore,
    verdict,
    verdictTitle,
    verdictSummary,
    scannedFileCount,
    skippedFileCount,
  };
}
