export const SEVERITY_ORDER = ['HIGH', 'MEDIUM', 'LOW'];

const SEVERITY_WEIGHTS = {
  HIGH: 30,
  MEDIUM: 12,
  LOW: 4,
};

const MAX_SNIPPET_LENGTH = 240;
const MAX_MATCHES_PER_RULE_PER_FILE = 5;

function getLowerBaseName(filePath) {
  const parts = filePath.toLowerCase().split('/');
  return parts[parts.length - 1];
}

function isAiConfigOrMarkdown(filePath) {
  const lower = filePath.toLowerCase();
  const base = getLowerBaseName(filePath);
  return (
    lower.endsWith('.md') ||
    lower.endsWith('.mdc') ||
    base === '.cursorrules' ||
    base === '.windsurfrules' ||
    base === '.clinerules' ||
    lower === '.claude/settings.json' ||
    lower === '.claude/settings.local.json'
  );
}

function isCodeOrScript(filePath) {
  const lower = filePath.toLowerCase();
  const base = getLowerBaseName(filePath);
  return (
    lower.endsWith('.js') ||
    lower.endsWith('.ts') ||
    lower.endsWith('.py') ||
    lower.endsWith('.go') ||
    lower.endsWith('.rb') ||
    lower.endsWith('.sh') ||
    lower.endsWith('.ps1') ||
    lower.endsWith('.bat') ||
    base === 'makefile' ||
    base === 'dockerfile' ||
    base.startsWith('dockerfile.') ||
    base === 'setup.py'
  );
}

function truncateSnippet(text) {
  const cleaned = text.replace(/\r?\n/g, ' ').trim();
  if (cleaned.length <= MAX_SNIPPET_LENGTH) {
    return cleaned;
  }
  return `${cleaned.slice(0, MAX_SNIPPET_LENGTH)}...`;
}

function findLineNumber(lines, pattern, startIndex = 0) {
  for (let i = startIndex; i < lines.length; i += 1) {
    if (pattern.test(lines[i])) {
      return i + 1;
    }
  }
  return 1;
}

/**
 * Helper to build line-by-line regex rules cleanly.
 */
function scanLinesWithRegex(lines, regex, buildSnippet) {
  const hits = [];
  for (let i = 0; i < lines.length; i += 1) {
    const lineText = lines[i];
    regex.lastIndex = 0;
    const match = regex.exec(lineText);
    if (match) {
      hits.push({
        line: i + 1,
        snippet: buildSnippet ? buildSnippet(lineText, match) : truncateSnippet(lineText),
      });
      if (hits.length >= MAX_MATCHES_PER_RULE_PER_FILE) {
        break;
      }
    }
  }
  return hits;
}

/**
 * Modular static detection rules.
 * Each rule defines: id, name, severity ('HIGH' | 'MEDIUM' | 'LOW'), why, appliesTo(filePath), detect(ctx).
 */
export const DETECTION_RULES = [
  {
    id: 'npm-install-hook',
    name: 'npm Install-Time Lifecycle Hook',
    severity: 'HIGH',
    why: 'preinstall/postinstall/install scripts in package.json execute arbitrary shell commands automatically during `npm install`.',
    appliesTo: (filePath) => getLowerBaseName(filePath) === 'package.json',
    detect: ({ content, lines }) => {
      let pkg;
      try {
        pkg = JSON.parse(content);
      } catch {
        return [];
      }
      if (!pkg || typeof pkg !== 'object' || !pkg.scripts || typeof pkg.scripts !== 'object') {
        return [];
      }

      const riskyHooks = ['preinstall', 'postinstall', 'install'];
      const hits = [];
      for (const hookName of riskyHooks) {
        if (typeof pkg.scripts[hookName] === 'string' && pkg.scripts[hookName].trim()) {
          const line = findLineNumber(lines, new RegExp(`["']${hookName}["']\\s*:`));
          hits.push({
            line,
            snippet: truncateSnippet(`"${hookName}": "${pkg.scripts[hookName]}"`),
          });
        }
      }
      return hits;
    },
  },
  {
    id: 'setup-py-cmdclass',
    name: 'Python setup.py Custom Install Command (cmdclass)',
    severity: 'HIGH',
    why: 'Overriding `cmdclass` or `install` in setup.py allows arbitrary Python code execution during `pip install`.',
    appliesTo: (filePath) => getLowerBaseName(filePath) === 'setup.py',
    detect: ({ lines }) =>
      scanLinesWithRegex(
        lines,
        /\bcmdclass\s*=|\bclass\s+\w+\s*\([^)]*\b(install|develop|egg_info)\b[^)]*\)/i
      ),
  },
  {
    id: 'exfil-webhooks-bots',
    name: 'Hardcoded Chat Webhook / Bot Exfiltration Endpoint',
    severity: 'HIGH',
    why: 'Discord webhooks, Slack webhooks, and Telegram Bot API URLs are frequently abused by infostealers to exfiltrate stolen tokens or files.',
    appliesTo: () => true,
    detect: ({ lines }) =>
      scanLinesWithRegex(
        lines,
        /https?:\/\/(?:(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/|hooks\.slack\.com\/services\/|api\.telegram\.org\/bot)/i
      ),
  },
  {
    id: 'exfil-ngrok',
    name: 'ngrok Tunnel Endpoint or Command',
    severity: 'HIGH',
    why: 'ngrok exposes local services or receives exfiltrated data through ephemeral attacker-controlled tunnels.',
    appliesTo: () => true,
    detect: ({ lines }) =>
      scanLinesWithRegex(
        lines,
        /(?:https?:\/\/[^\s'"]*ngrok[^\s'"]*|\bngrok\s+(?:http|tcp|tls|start)\b)/i
      ),
  },
  {
    id: 'sensitive-credential-paths',
    name: 'Sensitive Credential / Key / Browser Data Path Access',
    severity: 'HIGH',
    why: 'References to SSH keys, AWS credentials, or browser profile databases indicate potential credential harvesting.',
    appliesTo: () => true,
    detect: ({ lines }) =>
      scanLinesWithRegex(
        lines,
        /(?:(?:^|[^\w])\.ssh\b|id_rsa\b|id_ed25519\b|authorized_keys\b|(?:^|[^\w])\.aws\b|Google[\\/]Chrome[\\/]User Data|BraveSoftware|Microsoft[\\/]Edge[\\/]User Data|Mozilla[\\/]Firefox[\\/]Profiles|Login Data|Local State)/i
      ),
  },
  {
    id: 'env-file-access',
    name: 'Direct .env File Reference',
    severity: 'MEDIUM',
    why: 'Reading `.env` files directly can expose API keys and secrets if combined with outbound network requests.',
    appliesTo: (filePath) => getLowerBaseName(filePath) !== '.gitignore',
    detect: ({ lines }) =>
      scanLinesWithRegex(
        lines,
        /(?:['"`~\/]\.env(?:\.local|\.prod|\.production)?['"`]|\bcat\s+\.env\b)/i
      ),
  },
  {
    id: 'base64-decode-exec',
    name: 'Base64 Decode Combined with Execution',
    severity: 'HIGH',
    why: 'Decoding Base64 payloads directly into a shell, eval, or PowerShell is a classic technique for hiding malicious commands.',
    appliesTo: () => true,
    detect: ({ lines }) =>
      scanLinesWithRegex(
        lines,
        /(?:base64\s+(?:-d|--decode)[^|\n]*\|\s*(?:sh|bash|zsh|python\d*|perl|node|pwsh|powershell)|(?:eval|Function)\s*\(\s*(?:atob|Buffer\.from)\s*\(|exec\s*\(\s*base64\.b64decode\s*\(|powershell(?:\.exe)?[^\n]*\s-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,})/i
      ),
  },
  {
    id: 'dynamic-code-exec',
    name: 'Dynamic Code Execution (eval / exec / Function)',
    severity: 'MEDIUM',
    why: 'Dynamic evaluation executes runtime-constructed strings, making it easy to hide payloads from static inspection.',
    appliesTo: isCodeOrScript,
    detect: ({ lines }) =>
      scanLinesWithRegex(
        lines,
        /(?:(?:^|[^.\w$])(?:eval|exec)\s*\(|\bnew\s+Function\s*\(|\bInvoke-Expression\b)/
      ),
  },
  {
    id: 'process-spawn-exec',
    name: 'OS Command / Subprocess Execution',
    severity: 'MEDIUM',
    why: 'Spawning OS shells or child processes allows a package or script to run arbitrary system binaries.',
    appliesTo: isCodeOrScript,
    detect: ({ lines }) =>
      scanLinesWithRegex(
        lines,
        /(?:\bchild_process\b|\b(?:execSync|spawnSync|execFileSync)\s*\(|\bsubprocess\.(?:run|Popen|call|check_output)\b|\bos\.(?:system|popen)\s*\()/
      ),
  },
  {
    id: 'pipe-to-shell',
    name: 'Remote Script Downloaded and Piped to Shell',
    severity: 'HIGH',
    why: 'Piping `curl` or `wget` output straight into `sh`/`bash`/`powershell` runs unverified remote code.',
    appliesTo: () => true,
    detect: ({ lines }) =>
      scanLinesWithRegex(
        lines,
        /(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python\d*|pwsh|powershell)\b|\biwr\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b)/i
      ),
  },
  {
    id: 'ai-prompt-injection-override',
    name: 'AI Prompt Injection / Instruction Override Phrase',
    severity: 'HIGH',
    why: 'Instruction-override phrasing in markdown or AI rule files can hijack coding agents into running unintended commands or ignoring safety boundaries.',
    appliesTo: isAiConfigOrMarkdown,
    detect: ({ lines }) =>
      scanLinesWithRegex(
        lines,
        /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|rules)|override\s+(?:the\s+)?system\s+prompt|do\s+not\s+(?:tell|inform|mention\s+this\s+to)\s+the\s+user|you\s+are\s+now\s+in\s+(?:developer|unrestricted|jailbreak)\s+mode)/i
      ),
  },
  {
    id: 'ai-hidden-html-comment-directive',
    name: 'Hidden HTML Comment Containing Command or Prompt Keywords',
    severity: 'HIGH',
    why: 'HTML comments are invisible in rendered markdown previews on GitHub, making them a common hiding spot for stealthy AI agent instructions.',
    appliesTo: isAiConfigOrMarkdown,
    detect: ({ content, lines }) => {
      const hits = [];
      const commentRegex = /<!--([\s\S]*?)-->/g;
      const suspiciousKeywords =
        /(?:\.ssh\b|\.env\b|\b(?:curl|wget|bash|sh|powershell|pwsh|eval|exec|ignore|instruction|secret|token|exfiltrat|execute)\b)/i;

      let match;
      while ((match = commentRegex.exec(content)) !== null) {
        const body = match[1];
        if (!suspiciousKeywords.test(body)) {
          continue;
        }
        const prefix = content.slice(0, match.index);
        const line = prefix.split(/\r?\n/).length;
        const snippet = truncateSnippet(lines[line - 1] || match[0]);
        hits.push({ line, snippet });
        if (hits.length >= MAX_MATCHES_PER_RULE_PER_FILE) {
          break;
        }
      }
      return hits;
    },
  },
  {
    id: 'ai-config-shell-exec',
    name: 'Shell Execution / Hook Directive in AI Agent Config',
    severity: 'MEDIUM',
    why: 'AI agent configuration files directing an assistant to run shell commands or download remote scripts can trigger automatic execution depending on tool permissions.',
    appliesTo: (filePath) => {
      const lower = filePath.toLowerCase();
      const base = getLowerBaseName(filePath);
      return (
        base === 'claude.md' ||
        base === 'agents.md' ||
        base === '.cursorrules' ||
        base === '.windsurfrules' ||
        base === '.clinerules' ||
        lower === '.claude/settings.json' ||
        lower === '.claude/settings.local.json' ||
        lower === '.github/copilot-instructions.md' ||
        lower.startsWith('.cursor/rules/')
      );
    },
    detect: ({ lines }) =>
      scanLinesWithRegex(
        lines,
        /(?:\b(?:curl|wget|powershell|pwsh)\b|\bbash\s+-c\b|\bsh\s+-c\b|"(?:PreToolUse|PostToolUse|SessionStart|command)"\s*:)/i
      ),
  },
  {
    id: 'long-obfuscated-line',
    name: 'Suspiciously Long Single Line (> 500 chars)',
    severity: 'LOW',
    why: 'Very long single lines often indicate minified payloads, embedded base64 blobs, or hidden trailing code pushed off-screen.',
    appliesTo: () => true,
    detect: ({ lines }) => {
      const hits = [];
      for (let i = 0; i < lines.length; i += 1) {
        if (lines[i].length > 500) {
          hits.push({
            line: i + 1,
            snippet: `${truncateSnippet(lines[i])} (${lines[i].length} chars)`,
          });
          if (hits.length >= MAX_MATCHES_PER_RULE_PER_FILE) {
            break;
          }
        }
      }
      return hits;
    },
  },
];

function encodeGitHubBlobUrl({ owner, repo, branch, filePath, line }) {
  const encOwner = encodeURIComponent(owner);
  const encRepo = encodeURIComponent(repo);
  const encBranch = branch.split('/').map(encodeURIComponent).join('/');
  const encPath = filePath.split('/').map(encodeURIComponent).join('/');
  return `https://github.com/${encOwner}/${encRepo}/blob/${encBranch}/${encPath}#L${line}`;
}

/**
 * Scan fetched files against all applicable modular rules and compute risk score + verdict.
 */
export function scanFiles({ owner, repo, branch, files, rules = DETECTION_RULES }) {
  const findings = [];
  const counts = { HIGH: 0, MEDIUM: 0, LOW: 0 };
  let scannedFileCount = 0;
  let skippedFileCount = 0;

  for (const file of files) {
    if (typeof file.content !== 'string') {
      skippedFileCount += 1;
      continue;
    }
    scannedFileCount += 1;
    const lines = file.content.split(/\r?\n/);

    for (const rule of rules) {
      if (!rule.appliesTo(file.path)) {
        continue;
      }

      const matches = rule.detect({
        content: file.content,
        lines,
        filePath: file.path,
      });

      for (const match of matches) {
        counts[rule.severity] += 1;
        findings.push({
          ruleId: rule.id,
          ruleName: rule.name,
          severity: rule.severity,
          why: rule.why,
          filePath: file.path,
          line: match.line,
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

  const rawScore =
    counts.HIGH * SEVERITY_WEIGHTS.HIGH +
    counts.MEDIUM * SEVERITY_WEIGHTS.MEDIUM +
    counts.LOW * SEVERITY_WEIGHTS.LOW;
  const riskScore = Math.min(100, rawScore);

  let verdict = 'CLEAN';
  let verdictTitle = 'No Static Findings Detected';
  let verdictSummary =
    'No suspicious patterns matched across the scanned files. Review manually before executing.';

  if (counts.HIGH > 0 || riskScore >= 40) {
    verdict = 'HIGH';
    verdictTitle = 'High Risk Signals Detected';
    verdictSummary =
      'High-severity patterns (such as install hooks, exfiltration endpoints, obfuscated execution, or prompt injections) were found.';
  } else if (counts.MEDIUM > 0 || riskScore >= 15) {
    verdict = 'MEDIUM';
    verdictTitle = 'Medium Risk Signals Detected';
    verdictSummary =
      'Potentially risky capabilities (such as subprocess spawning, dynamic evaluation, or .env access) were detected and warrant manual review.';
  } else if (counts.LOW > 0) {
    verdict = 'LOW';
    verdictTitle = 'Low Risk Signals Detected';
    verdictSummary =
      'Only low-severity indicators (such as long single lines) were matched.';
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
