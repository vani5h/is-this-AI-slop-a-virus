# is-this-AI-slop-a-virus

A 100% static, zero-build client-side security triage scanner for public GitHub repositories—built for GitHub Pages, with an optional Cloudflare Worker + Gemini AI triage proxy and a one-click **Copy for AI Audit** prompt generator.

**Live App:** [https://vani5h.github.io/is-this-AI-slop-a-virus/](https://vani5h.github.io/is-this-AI-slop-a-virus/)

> [!WARNING]
> **Triage Disclaimer:** Static pattern matching and AI triage are **triage aids**, not a security audit or guarantee of safety. Obfuscated payloads, files beyond the 50-file scan cap, or dynamic runtime behavior can evade static checks. Always review untrusted code in an isolated environment before cloning or running it.

---

## Features

- **Zero-Build Static Frontend:** Plain HTML5, CSS3, and vanilla ES Modules (`<script type="module">`) with no bundler or runtime dependencies.
- **API-Quota Friendly Scanning:** Uses the GitHub Git Trees API once per scan for file discovery, then downloads raw file contents directly from `raw.githubusercontent.com`.
- **Optional Session-Only GitHub PAT:** Paste a GitHub Personal Access Token (stored strictly in memory and `sessionStorage`, never `localStorage` or cookies) to raise GitHub REST API limits from 60 to 5,000 requests/hour.
- **Smart File Prioritization (50-File Cap):** Skips binaries, media/archives, `node_modules/`, `dist/`, `.git/`, `.venv/`, and lockfiles, scanning high-risk targets first:
  1. **Manifests & Scripts:** `package.json`, `setup.py`, `pyproject.toml`, `Makefile`, `Dockerfile*`, `.sh`, `.ps1`, `.bat`
  2. **AI Agent Configs:** `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.cursor/rules/`, `.claude/settings.json`, `.github/copilot-instructions.md`
  3. **Source Code:** `.js`, `.ts`, `.py`, `.go`, `.rb`
  4. **Documentation:** Root `README.md` (if slots remain)
- **Built-in AI Triage (`/worker`):** Optional Cloudflare Worker (`POST /audit`) with a strict 15 KB payload limit and origin allowlist that sends prioritized findings to `gemini-3.5-flash-lite` using a server-side `GEMINI_API_KEY` secret. Falls back cleanly to **Copy for AI Audit** on `429` or network errors.
- **Offline "Copy for AI Audit":** Formats flagged snippets and `#L<line>` GitHub links into a ready-to-paste Markdown prompt for ChatGPT, Gemini, or Claude.

## What the Static Scanner Checks

| Category | Examples | Severity |
| --- | --- | --- |
| **Install Hooks** | `preinstall` / `postinstall` / `install` in `package.json`, `cmdclass` in `setup.py` | `HIGH` |
| **Exfiltration & Credentials** | Discord/Slack/Telegram webhooks, `ngrok`, `.ssh`, `.aws`, browser profile paths, `.env` access | `HIGH` / `MEDIUM` |
| **Execution & Obfuscation** | `curl`/`wget` piped to shell, Base64 decode-and-execute, `eval`/`exec`/`Function`, `child_process`/`subprocess`, >500-char lines | `HIGH` / `MEDIUM` / `LOW` |
| **AI Prompt Injection** | Instruction-override phrases, hidden HTML comments in markdown, shell directives in AI agent configs | `HIGH` / `MEDIUM` |

---

## Project Structure

```text
.
├── index.html            # Static app shell
├── styles.css            # Stylesheet
├── src/
│   ├── app.js            # UI orchestration & Worker URL configuration
│   ├── github.js         # GitHub URL parser, Trees API, & raw file fetcher
│   ├── prioritizer.js    # Exclusion filters & 50-file tiered prioritization
│   ├── scanner.js        # Declarative static rules & risk scoring
│   └── ai-audit.js       # Cloudflare Worker client & Markdown prompt builder
└── worker/
    ├── index.js          # Cloudflare Worker POST /audit proxy for Gemini
    └── wrangler.toml     # Wrangler configuration & ALLOWED_ORIGIN setting
```

---

## Running Locally

Serve the repository root over HTTP (required for browser ES Modules):

```bash
# Using Node.js
npx serve .

# Or using Python
python -m http.server 8080
```

Then open the local URL printed in your terminal (for example, `http://localhost:8080`). `localhost` and `127.0.0.1` origins are automatically allowed by the Cloudflare Worker for local testing.

---

## Setting Up the Cloudflare Worker (`/worker`)

The built-in **Run AI Triage** button uses a lightweight Cloudflare Worker so your `GEMINI_API_KEY` stays server-side as a Cloudflare secret and is never exposed in the browser.

1. **Configure allowed origin:** Edit [`worker/wrangler.toml`](worker/wrangler.toml) and set `ALLOWED_ORIGIN` to your GitHub Pages origin (without a trailing slash or repo path):

   ```toml
   [vars]
   ALLOWED_ORIGIN = "https://vani5h.github.io"
   ```

2. **Authenticate Wrangler with Cloudflare:**

   ```bash
   cd worker
   npx wrangler login
   ```

3. **Add your Gemini API key as a Worker secret:**

   ```bash
   npx wrangler secret put GEMINI_API_KEY
   ```

   Paste your Gemini API key when prompted.

4. **Deploy the Worker:**

   ```bash
   npx wrangler deploy
   ```

   Wrangler will output your deployed Worker URL (e.g. `https://is-this-ai-slop-a-virus-audit.<your-subdomain>.workers.dev`).

5. **Connect the frontend to your Worker:** Copy that URL (with `/audit` appended) into `AI_AUDIT_WORKER_URL` at the top of [`src/app.js`](src/app.js):

   ```js
   const AI_AUDIT_WORKER_URL = 'https://is-this-ai-slop-a-virus-audit.<your-subdomain>.workers.dev/audit';
   ```

   Commit and push `src/app.js` (and `worker/wrangler.toml`) to update your GitHub Pages site.

---

## Deploying to GitHub Pages

1. Push the repository to GitHub on `main`.
2. Open **Settings → Pages** in your GitHub repository.
3. Under **Build and deployment**, choose **Deploy from a branch**, select `main` and `/ (root)`, then click **Save**.
