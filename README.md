<div align="center">
  
# is-this-AI-slop-a-virus

**IT IS NOT A GUARANTEE THAT THERE IS NO MALWARE. Rather, if it flags something malicious, then there was a low-effort malware. A clean result only means no obvious threats were found.**

This is merely a tool to quickly check if AI slop repo contains a low effort attempt to hide malicious code in there, not a high-level security measure.

Live site: https://vani5h.github.io/is-this-AI-slop-a-virus/

</div>

---

Client-side static triage scanner for public GitHub repositories. Checks install hooks, reverse shells, persistence, credential/exfiltration patterns, obfuscated execution, supply-chain tampering, suspicious binaries, and AI prompt injections before you clone or run a repo.


> Static scanning and AI triage are heuristic aids, not a full security audit. Obfuscated code, runtime downloads, or files beyond the 50-file cap won't all be caught. Always inspect untrusted repos in an isolated environment.

## How it works

- **Static frontend:** Plain HTML, CSS, and vanilla ES modules hosted on GitHub Pages with no build step.
- **GitHub API usage:** Fetches the file tree once via the GitHub REST API, then pulls file contents from `raw.githubusercontent.com`, so you don't have to download or upload any files of interest.
- **Optional GitHub PAT:** Kept only in memory and `sessionStorage` for the current tab to raise the GitHub rate limit from 60 to 5,000 requests/hour.
- **Tree-level binary triage:** Flags unexpected executables, installers, and shared libraries (`.exe`, `.dll`, `.dmg`, `.pkg`, `.so`, `.elf`, `.scr`, `.vbs`, `.msi`) straight from the repository tree without downloading their contents.
- **Prioritized 50-file scan:** Skips binary downloads, `node_modules/`, `dist/`, `.git/`, `__pycache__/`, `.venv/`, `venv/`, and lockfiles, scanning high-risk files first:
  1. Manifests and scripts (`package.json`, `setup.py`, `pyproject.toml`, `Makefile`, `Dockerfile*`, `.npmrc`, `pip.conf`, `pip.ini`, `.sh`, `.bash`, `.zsh`, `.ps1`, `.bat`, `.cmd`, `.plist`)
  2. AI agent configs (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.cursor/rules/`, `.claude/settings.json`, `.claude/settings.local.json`, `.github/copilot-instructions.md`)
  3. Source files (`.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.tsx`, `.py`, `.go`, `.rb`)
  4. Root `README.md` (if slots remain)
- **Triage output & confidence scoring:** Computes a confidence-weighted risk score (`0–100`) and overall verdict (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `NO FINDINGS`), groups findings by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) with category and confidence badges (`High`, `Medium`, `Low`), a toggle to hide low-confidence findings (`< 0.5`), direct GitHub line links, and next-step remediation notes. Builds a ready-to-paste **Copy for AI Audit** prompt and optionally runs Gemini triage through the Cloudflare Worker in `worker/`.

## Checks

- **Install hooks:** `preinstall`/`postinstall`/`install` in `package.json`, `cmdclass` overrides in `setup.py`
- **Reverse shells:** Bash `/dev/tcp` & `/dev/udp`, `nc`/`ncat` (`-e`/`-c`), Python `socket` + `subprocess`/`pty.spawn`, PowerShell `Net.Sockets.TCPClient`, `socat exec:`
- **Persistence:** `crontab` / `/etc/cron*`, `schtasks /create`, Windows Registry `Run`/`RunOnce`, macOS `LaunchAgents`/`LaunchDaemons` (`RunAtLoad`)
- **Crypto miners:** `stratum+tcp`/`ssl`/`tls` pool URLs, `xmrig`, `coinhive`, `--donate-level`
- **Keyloggers & spyware:** Win32 `GetAsyncKeyState`/`SetWindowsHookEx`, Python `pynput.keyboard`, macOS `CGEventTapCreate`, clipboard reads (`pyperclip`/`pbpaste`) paired with regex or network calls
- **Exfiltration & credentials:** Discord/Slack/Telegram webhooks, `ngrok`, `.ssh`, `.aws`, browser profile paths, `.env` reads
- **Obfuscation & dynamic execution:** Base64 decode + execution (shell, `eval`, PowerShell `-enc`), `String.fromCharCode` chains, dense `\xNN` hex payloads, `eval`/`exec`/`Function`/`Invoke-Expression`, >500-char lines
- **Privilege escalation:** SUID/SGID `chmod` (`+s` / `4755`), `setuid(0)`/`setgid(0)`, `chown root`
- **Prompt injection:** Instruction overrides, hidden HTML comments in markdown, shell/hook directives in AI agent config files
- **Supply chain & deserialization:** Custom registries/indexes in `.npmrc` and `pip.conf`/`pip.ini`, `curl`/`wget`/`iwr` piped to shell, unsafe `yaml.load()`, Python `pickle`, OS command/subprocess execution (`child_process`, `subprocess`, `os.system`)
- **Suspicious binaries:** Committed binaries/installers flagged from the GitHub tree with file size and direct link
