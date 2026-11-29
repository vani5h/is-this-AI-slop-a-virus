<div align="center">
  
# is-this-AI-slop-a-virus

**IT IS NOT A GUARANTEE THAT THERE IS NO MALWARE. Rather, if it flags something malicious, then there was a low-effort malware. A clean result only means no obvious threats were found.**

This is merely a tool to quickly check if AI slop repo contains a low effort attempt to hide malicious code in there, not a high-level security measure.

Live site: https://vani5h.github.io/is-this-AI-slop-a-virus/

</div>

---

Client-side static triage scanner for public GitHub repositories. Checks install hooks, credential/exfiltration patterns, obfuscated execution, and prompt injections before you clone or run a repo.


> Static scanning and AI triage are heuristic aids, not a full security audit. Obfuscated code, runtime downloads, or files beyond the 50-file cap won't all be caught. Always inspect untrusted repos in an isolated environment.

## How it works

- **Static frontend:** Plain HTML, CSS, and vanilla ES modules hosted on GitHub Pages with no build step.
- **GitHub API usage:** Fetches the file tree once via the GitHub REST API, then pulls file contents from `raw.githubusercontent.com`, so you don't have to download or upload any files of interest.
- **Optional GitHub PAT:** Kept only in memory and `sessionStorage` for the current tab to raise the GitHub rate limit from 60 to 5,000 requests/hour.
- **Prioritized 50-file scan:** Skips binaries, `node_modules/`, `dist/`, `.git/`, `.venv/`, and lockfiles, scanning high-risk files first:
  1. Manifests and scripts (`package.json`, `setup.py`, `pyproject.toml`, `Makefile`, `Dockerfile*`, `.sh`, `.ps1`, `.bat`)
  2. AI agent configs (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.cursor/rules/`, `.claude/settings.json`, `.github/copilot-instructions.md`)
  3. Source files (`.js`, `.ts`, `.py`, `.go`, `.rb`)
  4. Root `README.md` (if slots remain)
- **Triage output:** Groups findings by severity (`HIGH`, `MEDIUM`, `LOW`) with direct GitHub line links, builds a ready-to-paste **Copy for AI Audit** prompt, and optionally runs Gemini triage through the Cloudflare Worker in `worker/`.

## Checks

- **Install hooks:** `preinstall`/`postinstall`/`install` in `package.json`, `cmdclass` overrides in `setup.py`
- **Exfiltration & credentials:** Discord/Slack/Telegram webhooks, `ngrok`, `.ssh`, `.aws`, browser profile paths, `.env` reads
- **Execution & obfuscation:** `curl`/`wget` piped to shell, Base64 decode + exec, `eval`/`exec`/`Function`, `child_process`/`subprocess`, >500-char lines
- **Prompt injection:** Instruction overrides, hidden HTML comments in markdown, shell directives in AI config files
