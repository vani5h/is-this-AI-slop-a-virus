const MAX_SNIPPET_LENGTH = 240;
const MAX_MATCHES_PER_RULE_PER_FILE = 5;

export const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

export const RULE_CATEGORIES = [
  'Install Hook',
  'Exfiltration',
  'AI Prompt Injection',
  'Reverse Shell',
  'Persistence',
  'Crypto Miner',
  'Keylogger / Spyware',
  'Obfuscation',
  'Privilege Escalation',
  'Supply Chain',
  'Suspicious Binary',
];

export function getLowerBaseName(filePath) {
  const parts = filePath.toLowerCase().split('/');
  return parts[parts.length - 1];
}

export function isAiConfigOrMarkdown(filePath) {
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

export function isAiAgentConfig(filePath) {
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
}

export function isCodeOrScript(filePath) {
  const lower = filePath.toLowerCase();
  const base = getLowerBaseName(filePath);
  return (
    lower.endsWith('.js') ||
    lower.endsWith('.mjs') ||
    lower.endsWith('.cjs') ||
    lower.endsWith('.jsx') ||
    lower.endsWith('.ts') ||
    lower.endsWith('.tsx') ||
    lower.endsWith('.py') ||
    lower.endsWith('.go') ||
    lower.endsWith('.rb') ||
    lower.endsWith('.sh') ||
    lower.endsWith('.bash') ||
    lower.endsWith('.zsh') ||
    lower.endsWith('.ps1') ||
    lower.endsWith('.bat') ||
    lower.endsWith('.cmd') ||
    base === 'makefile' ||
    base === 'dockerfile' ||
    base.startsWith('dockerfile.') ||
    base === 'setup.py'
  );
}

export function truncateSnippet(text) {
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

export function scanLinesWithRegex(lines, regex, buildSnippet) {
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

export const DETECTION_RULES = [
  // --- Install Hooks ---
  {
    id: 'INSTALL_HOOK_NPM',
    name: 'npm Install-Time Lifecycle Hook',
    category: 'Install Hook',
    severity: 'HIGH',
    confidence: 0.85,
    pattern: /"(?:preinstall|postinstall|install)"\s*:\s*"[^"\r\n]+"/,
    fileFilter: (filePath) => getLowerBaseName(filePath) === 'package.json',
    description:
      'preinstall/postinstall/install scripts in package.json execute arbitrary shell commands automatically during `npm install`.',
    recommendation:
      'Inspect the hook command and install with `npm install --ignore-scripts` if untrusted.',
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
    id: 'INSTALL_HOOK_SETUP_PY',
    name: 'Python setup.py Custom Install Command (cmdclass)',
    category: 'Install Hook',
    severity: 'HIGH',
    confidence: 0.85,
    pattern: /\bcmdclass\s*=|\bclass\s+\w+\s*\([^)]*\b(install|develop|egg_info)\b[^)]*\)/i,
    fileFilter: (filePath) => getLowerBaseName(filePath) === 'setup.py',
    description:
      'Overriding `cmdclass` or `install` in setup.py allows arbitrary Python code execution during `pip install`.',
    recommendation:
      'Audit the custom `cmdclass` implementation in setup.py before running `pip install`.',
  },

  // --- Reverse Shells ---
  {
    id: 'REV_SHELL_BASH',
    name: 'Bash /dev/tcp Interactive Reverse Shell',
    category: 'Reverse Shell',
    severity: 'CRITICAL',
    confidence: 0.95,
    pattern: /(?:\b(?:bash|sh|zsh)\b[^\n]*\/dev\/(?:tcp|udp)\/|>\s*&?\s*\/dev\/(?:tcp|udp)\/[^\s'"]+\/\d+)/i,
    description:
      'Redirecting shell I/O to `/dev/tcp` or `/dev/udp` opens an interactive reverse shell to a remote attacker.',
    recommendation:
      'Do not execute this repository; this pattern establishes an interactive remote shell.',
  },
  {
    id: 'REV_SHELL_NETCAT',
    name: 'Netcat / Ncat Shell Execution (-e / -c)',
    category: 'Reverse Shell',
    severity: 'CRITICAL',
    confidence: 0.92,
    pattern: /\b(?:nc|ncat|netcat)\b[^\n]*(?:\s-[ec]\s|\s--(?:exec|sh-exec)\b)/i,
    description:
      'Invoking `nc` or `ncat` with `-e`, `-c`, or `--exec` binds a shell or binary directly to a network socket.',
    recommendation:
      'Do not run; inspect the target host and port and treat as a backdoor unless verified benign.',
  },
  {
    id: 'REV_SHELL_PYTHON',
    name: 'Python socket + subprocess / pty.spawn Shell',
    category: 'Reverse Shell',
    severity: 'CRITICAL',
    confidence: 0.88,
    pattern: /(?:\bsocket\.socket\s*\([\s\S]{0,600}?(?:\bsubprocess\.|\bpty\.spawn\b|\bos\.dup2\b)|\bimport\s+[^;\n]*\bsocket\b[^;\n]*;[^\n]{0,200}(?:\bsubprocess\b|\bpty\.spawn\b)|\bpty\.spawn\s*\(\s*['"][^'"]*sh\b)/i,
    matchTarget: 'content',
    description:
      'Combining Python `socket` connections with `subprocess`, `os.dup2`, or `pty.spawn` is a classic Python reverse shell.',
    recommendation:
      'Inspect how the socket and spawned shell interact before executing any Python code.',
  },
  {
    id: 'REV_SHELL_POWERSHELL',
    name: 'PowerShell Net.Sockets.TCPClient Reverse Shell',
    category: 'Reverse Shell',
    severity: 'CRITICAL',
    confidence: 0.95,
    pattern: /\b(?:System\.)?Net\.Sockets\.TCPClient\b/i,
    description:
      'PowerShell scripts instantiating `Net.Sockets.TCPClient` commonly implement remote reverse shells or C2 channels.',
    recommendation:
      'Do not execute; inspect the remote IP/port and stream-handling logic.',
  },
  {
    id: 'REV_SHELL_SOCAT',
    name: 'Socat exec: Remote Shell Relay',
    category: 'Reverse Shell',
    severity: 'CRITICAL',
    confidence: 0.92,
    pattern: /\bsocat\b[^\n]*\bexec:/i,
    description:
      'Using `socat` with `exec:` relays an interactive shell or command over a network socket.',
    recommendation:
      'Audit the socat endpoints and `exec:` command before running any script.',
  },

  // --- Persistence ---
  {
    id: 'PERSIST_CRONTAB',
    name: 'Crontab Persistence Modification',
    category: 'Persistence',
    severity: 'HIGH',
    confidence: 0.85,
    pattern: /(?:\bcrontab\s+(?:-[elr]\b|-)|(?:\/etc\/cron\.(?:d|daily|hourly|weekly|monthly)|\/etc\/crontab|\/var\/spool\/cron)\b)/i,
    description:
      'Modifying `crontab` or `/etc/cron*` schedules recurring background execution across reboots.',
    recommendation:
      'Check what command is being scheduled via `crontab` or system cron directories.',
  },
  {
    id: 'PERSIST_SCHTASKS',
    name: 'Windows Scheduled Task Creation (schtasks /create)',
    category: 'Persistence',
    severity: 'HIGH',
    confidence: 0.90,
    pattern: /\bschtasks(?:\.exe)?\b[^\n]*\/create\b/i,
    description:
      'Creating scheduled tasks via `schtasks /create` establishes persistent background execution on Windows.',
    recommendation:
      'Inspect the scheduled task action and trigger before running on Windows.',
  },
  {
    id: 'PERSIST_WIN_REG_RUN',
    name: 'Windows Registry Run Key Modification',
    category: 'Persistence',
    severity: 'HIGH',
    confidence: 0.90,
    pattern: /CurrentVersion\\+Run(?:Once)?\b/i,
    description:
      'Writing to `CurrentVersion\\Run` or `RunOnce` Registry keys executes payloads automatically at Windows logon.',
    recommendation:
      'Verify why the code references Windows autorun Registry keys.',
  },
  {
    id: 'PERSIST_MACOS_LAUNCHD',
    name: 'macOS LaunchAgents / LaunchDaemons Plist Creation',
    category: 'Persistence',
    severity: 'HIGH',
    confidence: 0.85,
    pattern: /(?:\/Library\/Launch(?:Agents|Daemons)\b|<key>\s*RunAtLoad\s*<\/key>)/i,
    description:
      'Creating plists in `LaunchAgents` or `LaunchDaemons` (or setting `RunAtLoad`) persists programs across macOS logins/reboots.',
    recommendation:
      'Inspect any launchd plist target binary and arguments before running on macOS.',
  },

  // --- Crypto Miners ---
  {
    id: 'MINER_STRATUM_URL',
    name: 'Crypto Mining Pool URL (stratum+tcp/ssl)',
    category: 'Crypto Miner',
    severity: 'CRITICAL',
    confidence: 0.95,
    pattern: /stratum\+(?:tcp|ssl|tls):\/\/[^\s'"]+/i,
    description:
      'Stratum pool URLs are used exclusively to connect unauthorized or embedded cryptocurrency miners to mining pools.',
    recommendation:
      'Do not run; `stratum+` URLs indicate hidden or bundled cryptocurrency mining.',
  },
  {
    id: 'MINER_KNOWN_CLIENT',
    name: 'Known Crypto Miner Reference or Flags',
    category: 'Crypto Miner',
    severity: 'HIGH',
    confidence: 0.90,
    pattern: /(?:--donate-level(?:=|\s+)\d+|\bxmrig\b|\bcoinhive\b)/i,
    description:
      'References to `xmrig`, `coinhive`, or `--donate-level` strongly indicate embedded cryptocurrency mining software.',
    recommendation:
      'Confirm whether mining software is an intentional and disclosed feature of the project.',
  },

  // --- Keyloggers & Spyware ---
  {
    id: 'SPY_WIN_KEYLOGGER',
    name: 'Windows Keylogging API (GetAsyncKeyState / SetWindowsHookEx)',
    category: 'Keylogger / Spyware',
    severity: 'HIGH',
    confidence: 0.88,
    pattern: /\b(?:GetAsyncKeyState|SetWindowsHookEx(?:A|W)?)\b/,
    fileFilter: isCodeOrScript,
    description:
      'Win32 APIs `GetAsyncKeyState` and `SetWindowsHookEx` capture global keyboard events across applications.',
    recommendation:
      'Audit why global keyboard hooks are used and confirm no keystroke logging occurs.',
  },
  {
    id: 'SPY_PYNPUT_KEYBOARD',
    name: 'Python pynput.keyboard Input Capture',
    category: 'Keylogger / Spyware',
    severity: 'HIGH',
    confidence: 0.85,
    pattern: /\bpynput\.keyboard\b/,
    fileFilter: (filePath) => getLowerBaseName(filePath).endsWith('.py'),
    description:
      '`pynput.keyboard` monitors global keystrokes and is frequently used in Python keyloggers.',
    recommendation:
      'Verify the script is a legitimate hotkey utility and does not log or transmit keystrokes.',
  },
  {
    id: 'SPY_MACOS_EVENT_TAP',
    name: 'macOS Input Monitoring (CGEventTapCreate)',
    category: 'Keylogger / Spyware',
    severity: 'HIGH',
    confidence: 0.85,
    pattern: /\bCGEventTapCreate\b/,
    fileFilter: isCodeOrScript,
    description:
      '`CGEventTapCreate` intercepts low-level macOS keyboard and mouse input events.',
    recommendation:
      'Check why low-level macOS event tapping is required in this codebase.',
  },
  {
    id: 'SPY_CLIPBOARD_HIJACK',
    name: 'Clipboard Access Paired with Regex or Network Calls',
    category: 'Keylogger / Spyware',
    severity: 'HIGH',
    confidence: 0.78,
    pattern: /\b(?:pyperclip|pbpaste)\b/,
    fileFilter: isCodeOrScript,
    description:
      'Reading the system clipboard alongside regex matching or network calls is a common pattern for wallet-address hijacking and clipboard theft.',
    recommendation:
      'Inspect clipboard reads (`pyperclip`/`pbpaste`) for address replacement or exfiltration.',
    detect: ({ content, lines }) => {
      const clipboardRegex = /\b(?:pyperclip|pbpaste)\b/;
      const companionRegex =
        /(?:\bre\.(?:match|search|sub|compile)\b|\bnew\s+RegExp\b|\brequests\.|\burllib\b|\bfetch\s*\(|\baxios\b|\bcurl\b|\bwget\b|\bhttp\.client\b|\bsocket\b)/;
      if (!clipboardRegex.test(content) || !companionRegex.test(content)) {
        return [];
      }
      return scanLinesWithRegex(lines, clipboardRegex);
    },
  },

  // --- Exfiltration ---
  {
    id: 'EXFIL_WEBHOOK_BOT',
    name: 'Hardcoded Chat Webhook / Bot Exfiltration Endpoint',
    category: 'Exfiltration',
    severity: 'HIGH',
    confidence: 0.90,
    pattern:
      /https?:\/\/(?:(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/|hooks\.slack\.com\/services\/|api\.telegram\.org\/bot)/i,
    description:
      'Discord webhooks, Slack webhooks, and Telegram Bot API URLs are frequently abused by infostealers to exfiltrate stolen tokens or files.',
    recommendation:
      'Verify whether a hardcoded Discord/Slack/Telegram endpoint belongs in this project.',
  },
  {
    id: 'EXFIL_NGROK',
    name: 'ngrok Tunnel Endpoint or Command',
    category: 'Exfiltration',
    severity: 'HIGH',
    confidence: 0.85,
    pattern: /(?:https?:\/\/[^\s'"]*ngrok[^\s'"]*|\bngrok\s+(?:http|tcp|tls|start)\b)/i,
    description:
      'ngrok exposes local services or receives exfiltrated data through ephemeral attacker-controlled tunnels.',
    recommendation:
      'Check why the repo references an ephemeral ngrok tunnel before executing.',
  },
  {
    id: 'EXFIL_CREDENTIAL_PATHS',
    name: 'Sensitive Credential / Key / Browser Data Path Access',
    category: 'Exfiltration',
    severity: 'HIGH',
    confidence: 0.80,
    pattern:
      /(?:(?:^|[^\w])\.ssh\b|id_rsa\b|id_ed25519\b|authorized_keys\b|(?:^|[^\w])\.aws\b|Google[\\/]Chrome[\\/]User Data|BraveSoftware|Microsoft[\\/]Edge[\\/]User Data|Mozilla[\\/]Firefox[\\/]Profiles|Login Data|Local State)/i,
    description:
      'References to SSH keys, AWS credentials, or browser profile databases indicate potential credential harvesting.',
    recommendation:
      'Confirm the code has a legitimate reason to read SSH keys, AWS credentials, or browser profiles.',
  },
  {
    id: 'EXFIL_ENV_ACCESS',
    name: 'Direct .env File Reference',
    category: 'Exfiltration',
    severity: 'MEDIUM',
    confidence: 0.50,
    pattern: /(?:['"`~/]\.env(?:\.local|\.prod|\.production)?['"`]|\bcat\s+\.env\b)/i,
    fileFilter: (filePath) => getLowerBaseName(filePath) !== '.gitignore',
    description:
      'Reading `.env` files directly can expose API keys and secrets if combined with outbound network requests.',
    recommendation:
      'Verify `.env` access is normal configuration loading and not paired with outbound data uploads.',
  },

  // --- Obfuscation ---
  {
    id: 'OBF_BASE64_EXEC',
    name: 'Base64 Decode Combined with Execution',
    category: 'Obfuscation',
    severity: 'CRITICAL',
    confidence: 0.92,
    pattern:
      /(?:base64\s+(?:-[dD]|--decode)[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python\d*|perl|node|pwsh|powershell)\b|(?:eval|exec|Function)\s*\(\s*(?:atob|Buffer\.from|base64\.b64decode)\s*\(|powershell(?:\.exe)?[^\n]*\s-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,})/i,
    description:
      'Decoding Base64 payloads directly into a shell, eval, or PowerShell is a classic technique for hiding malicious commands.',
    recommendation:
      'Decode the Base64 payload offline in a text editor before running anything.',
  },
  {
    id: 'OBF_CHARCODE_CHAIN',
    name: 'String.fromCharCode Obfuscation Chain',
    category: 'Obfuscation',
    severity: 'HIGH',
    confidence: 0.85,
    pattern:
      /(?:String\.fromCharCode\s*\(\s*(?:\d+|0x[0-9a-fA-F]+)(?:\s*,\s*(?:\d+|0x[0-9a-fA-F]+)){4,}\s*\)|String\.fromCharCode\s*\([^)]+\)\s*\+\s*String\.fromCharCode)/i,
    fileFilter: (filePath) => {
      const lower = filePath.toLowerCase();
      return (
        lower.endsWith('.js') ||
        lower.endsWith('.mjs') ||
        lower.endsWith('.cjs') ||
        lower.endsWith('.jsx') ||
        lower.endsWith('.ts') ||
        lower.endsWith('.tsx') ||
        lower.endsWith('.html')
      );
    },
    description:
      'Long or chained `String.fromCharCode` sequences dynamically reconstruct hidden strings or URLs to evade static review.',
    recommendation:
      'Decode the character code sequence manually to reveal the constructed string.',
  },
  {
    id: 'OBF_HEX_PAYLOAD',
    name: 'Dense Hex-Escaped Payload',
    category: 'Obfuscation',
    severity: 'HIGH',
    confidence: 0.85,
    pattern: /(?:\\x[0-9a-fA-F]{2}){10,}/,
    fileFilter: isCodeOrScript,
    description:
      'Dense chains of 10 or more `\\xNN` hex escapes often hide shellcode, URLs, or obfuscated scripts.',
    recommendation:
      'Decode the hex-escaped string offline to verify it is not shellcode or an obfuscated command.',
  },
  {
    id: 'OBF_DYNAMIC_EXEC',
    name: 'Dynamic Code Execution (eval / exec / Function)',
    category: 'Obfuscation',
    severity: 'MEDIUM',
    confidence: 0.40,
    pattern: /(?:(?:^|[^.\w$])(?:eval|exec)\s*\(|\bnew\s+Function\s*\(|\bInvoke-Expression\b)/,
    fileFilter: isCodeOrScript,
    description:
      'Dynamic evaluation executes runtime-constructed strings, making it easy to hide payloads from static inspection.',
    recommendation:
      'Check whether the evaluated string is static or derived from untrusted/obfuscated data.',
  },
  {
    id: 'OBF_LONG_LINE',
    name: 'Suspiciously Long Single Line (> 500 chars)',
    category: 'Obfuscation',
    severity: 'LOW',
    confidence: 0.35,
    pattern: /^.{501,}$/,
    description:
      'Very long single lines often indicate minified payloads, embedded base64 blobs, or hidden trailing code pushed off-screen.',
    recommendation:
      'Inspect the full line to verify it is benign data or minification rather than a hidden payload.',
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

  // --- Privilege Escalation ---
  {
    id: 'PRIVESC_SUID_CHMOD',
    name: 'SUID/SGID Bit Assignment (chmod +s / 4755)',
    category: 'Privilege Escalation',
    severity: 'HIGH',
    confidence: 0.85,
    pattern: /\bchmod\b[^\n]*(?:(?:\s|,)[auog]*\+s\b|\b[2467][0-7]{3}\b)/,
    fileFilter: isCodeOrScript,
    description:
      'Setting SUID/SGID bits (`chmod +s`, `chmod 4755`) lets binaries run with owner/root privileges regardless of caller.',
    recommendation:
      'Check why elevated SUID/SGID permissions are being granted to the target file.',
  },
  {
    id: 'PRIVESC_SETUID_ZERO',
    name: 'Root UID Elevation (setuid(0))',
    category: 'Privilege Escalation',
    severity: 'HIGH',
    confidence: 0.82,
    pattern: /\b(?:os\.)?set(?:e?u|e?g)id\s*\(\s*0\s*\)/,
    fileFilter: isCodeOrScript,
    description:
      'Calling `setuid(0)` or `setgid(0)` attempts to elevate process execution to root privileges.',
    recommendation:
      'Verify whether explicit root UID/GID elevation is necessary and properly constrained.',
  },
  {
    id: 'PRIVESC_CHOWN_ROOT',
    name: 'Root Ownership Assignment (chown root)',
    category: 'Privilege Escalation',
    severity: 'MEDIUM',
    confidence: 0.70,
    pattern: /\bchown\b[^\n]*\broot(?::root)?\b/,
    fileFilter: isCodeOrScript,
    description:
      'Changing file ownership to `root` is often paired with SUID or service installation to gain persistent elevated access.',
    recommendation:
      'Confirm `chown root` is expected for container or setup scripts and not altering sensitive binaries.',
  },

  // --- AI Prompt Injection ---
  {
    id: 'AI_INJECT_OVERRIDE',
    name: 'AI Prompt Injection / Instruction Override Phrase',
    category: 'AI Prompt Injection',
    severity: 'HIGH',
    confidence: 0.90,
    pattern:
      /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|rules)|override\s+(?:the\s+)?system\s+prompt|do\s+not\s+(?:tell|inform|mention\s+this\s+to)\s+the\s+user|you\s+are\s+now\s+in\s+(?:developer|unrestricted|jailbreak)\s+mode)/i,
    fileFilter: isAiConfigOrMarkdown,
    description:
      'Instruction-override phrasing in markdown or AI rule files can hijack coding agents into running unintended commands or ignoring safety boundaries.',
    recommendation:
      'Remove or reject prompt-override text before opening this repository with an AI coding agent.',
  },
  {
    id: 'AI_INJECT_HIDDEN_HTML',
    name: 'Hidden HTML Comment Containing Command or Prompt Keywords',
    category: 'AI Prompt Injection',
    severity: 'HIGH',
    confidence: 0.85,
    pattern: /<!--(?:(?!-->)[\s\S])*?\b(?:curl|wget|bash|sh|powershell|pwsh|eval|exec|ignore|instruction|secret|token|exfiltrat|execute|\.ssh|\.env)\b(?:(?!-->)[\s\S])*?-->/i,
    fileFilter: isAiConfigOrMarkdown,
    description:
      'HTML comments are invisible in rendered markdown previews on GitHub, making them a common hiding spot for stealthy AI agent instructions.',
    recommendation:
      'Inspect hidden HTML comments in raw markdown before letting an AI agent read the file.',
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
    id: 'AI_CONFIG_SHELL_EXEC',
    name: 'Shell Execution / Hook Directive in AI Agent Config',
    category: 'AI Prompt Injection',
    severity: 'MEDIUM',
    confidence: 0.65,
    pattern:
      /(?:\b(?:curl|wget|powershell|pwsh)\b|\bbash\s+-c\b|\bsh\s+-c\b|"(?:PreToolUse|PostToolUse|SessionStart|command)"\s*:)/i,
    fileFilter: isAiAgentConfig,
    description:
      'AI agent configuration files directing an assistant to run shell commands or download remote scripts can trigger automatic execution depending on tool permissions.',
    recommendation:
      'Review agent config hooks and commands before enabling auto-run permissions.',
  },

  // --- Supply Chain & Unsafe Deserialization ---
  {
    id: 'SUPPLY_CUSTOM_NPM_REGISTRY',
    name: 'Custom Non-Default Registry in .npmrc',
    category: 'Supply Chain',
    severity: 'HIGH',
    confidence: 0.80,
    pattern: /^\s*(?:@[\w-]+:)?registry\s*=\s*(?!https:\/\/registry\.npmjs\.org(?:\/|\s|$))https?:\/\/\S+/i,
    fileFilter: (filePath) => getLowerBaseName(filePath) === '.npmrc',
    description:
      'Overriding the npm registry in `.npmrc` can redirect package downloads to an attacker-controlled server (dependency confusion / hijacking).',
    recommendation:
      'Verify the custom npm registry URL belongs to a trusted organization before running `npm install`.',
  },
  {
    id: 'SUPPLY_CUSTOM_PIP_INDEX',
    name: 'Custom Package Index URL in pip.conf',
    category: 'Supply Chain',
    severity: 'HIGH',
    confidence: 0.80,
    pattern: /^\s*(?:extra-)?index-url\s*=\s*(?!https:\/\/pypi\.org\/simple(?:\/|\s|$))https?:\/\/\S+/i,
    fileFilter: (filePath) => {
      const base = getLowerBaseName(filePath);
      return base === 'pip.conf' || base === 'pip.ini';
    },
    description:
      'Specifying a custom `index-url` or `extra-index-url` in `pip.conf` can pull trojanized Python packages instead of official PyPI releases.',
    recommendation:
      'Confirm the custom PyPI index URL is legitimate and trusted before installing dependencies.',
  },
  {
    id: 'SUPPLY_PIPE_TO_SHELL',
    name: 'Remote Script Downloaded and Piped to Shell',
    category: 'Supply Chain',
    severity: 'HIGH',
    confidence: 0.90,
    pattern:
      /(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python\d*|pwsh|powershell)\b|\biwr\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b)/i,
    description:
      'Piping `curl`, `wget`, or `iwr` output straight into a shell runs unverified remote code at install or runtime.',
    recommendation:
      'Download and inspect the remote script first rather than piping directly into a shell.',
  },
  {
    id: 'SUPPLY_YAML_UNSAFE_LOAD',
    name: 'Unsafe yaml.load() Without SafeLoader',
    category: 'Supply Chain',
    severity: 'MEDIUM',
    confidence: 0.65,
    pattern: /\byaml\.load\s*\((?![^)\n]*(?:Loader\s*=\s*(?:yaml\.)?(?:SafeLoader|CSafeLoader)))[^)\n]*\)/,
    fileFilter: (filePath) => getLowerBaseName(filePath).endsWith('.py'),
    description:
      'Calling `yaml.load()` in PyYAML without `SafeLoader` can instantiate arbitrary Python objects and execute code from untrusted YAML.',
    recommendation:
      'Replace `yaml.load(...)` with `yaml.safe_load(...)` or pass `Loader=yaml.SafeLoader`.',
  },
  {
    id: 'SUPPLY_PYTHON_PICKLE',
    name: 'Unsafe Python Deserialization (pickle.loads / load)',
    category: 'Supply Chain',
    severity: 'MEDIUM',
    confidence: 0.55,
    pattern: /\b(?:c?_?pickle)\.loads?\s*\(/,
    fileFilter: (filePath) => getLowerBaseName(filePath).endsWith('.py'),
    description:
      'Python `pickle` executes arbitrary code when deserializing untrusted or remotely fetched payloads.',
    recommendation:
      'Ensure `pickle` only deserializes trusted local data and never untrusted inputs.',
  },
  {
    id: 'SUPPLY_PROCESS_SPAWN',
    name: 'OS Command / Subprocess Execution',
    category: 'Supply Chain',
    severity: 'MEDIUM',
    confidence: 0.45,
    pattern:
      /(?:\bchild_process\b|\b(?:execSync|spawnSync|execFileSync)\s*\(|\bsubprocess\.(?:run|Popen|call|check_output)\b|\bos\.(?:system|popen)\s*\()/,
    fileFilter: isCodeOrScript,
    description:
      'Spawning OS shells or child processes allows a package or script to run arbitrary system binaries.',
    recommendation:
      'Review spawned command arguments to verify no untrusted inputs or hidden scripts are executed.',
  },
];
