import { parseGitHubRepoUrl, fetchRepoTree, fetchRawFiles } from './github.js';
import { prioritizeFiles, MAX_SCAN_FILES } from './prioritizer.js';
import {
  scanFiles,
  detectSuspiciousBinaries,
  formatBytes,
  getConfidenceLevel,
  SEVERITY_ORDER,
} from './scanner.js';
import {
  requestAiTriage,
  formatAuditMarkdownPrompt,
  copyTextToClipboard,
} from './ai-audit.js';

const AI_AUDIT_WORKER_URL = 'https://is-this-ai-slop-a-virus-audit.pkayden0920.workers.dev/audit';

const SESSION_TOKEN_KEY = 'gh_triage_pat';

const elements = {
  form: document.getElementById('scan-form'),
  repoUrlInput: document.getElementById('repo-url'),
  tokenInput: document.getElementById('github-token'),
  clearTokenBtn: document.getElementById('clear-token-btn'),
  scanBtn: document.getElementById('scan-btn'),
  cancelBtn: document.getElementById('cancel-btn'),
  progressSection: document.getElementById('progress-section'),
  progressStatus: document.getElementById('progress-status'),
  progressCount: document.getElementById('progress-count'),
  progressBarContainer: document.getElementById('progress-bar-container'),
  progressBarFill: document.getElementById('progress-bar-fill'),
  progressDetail: document.getElementById('progress-detail'),
  errorBanner: document.getElementById('error-banner'),
  truncationBanner: document.getElementById('truncation-banner'),
  resultsSection: document.getElementById('results-section'),
  verdictBadge: document.getElementById('verdict-badge'),
  verdictTitle: document.getElementById('verdict-title'),
  verdictSummary: document.getElementById('verdict-summary'),
  riskScoreValue: document.getElementById('risk-score-value'),
  scanMeta: document.getElementById('scan-meta'),
  runAiTriageBtn: document.getElementById('run-ai-triage-btn'),
  copyAiAuditBtn: document.getElementById('copy-ai-audit-btn'),
  aiTriageSection: document.getElementById('ai-triage-section'),
  aiTriageStatus: document.getElementById('ai-triage-status'),
  aiTriageContent: document.getElementById('ai-triage-content'),
  findingsToolbar: document.getElementById('findings-toolbar'),
  hideLowConfidenceToggle: document.getElementById('hide-low-confidence-toggle'),
  findingsFilterSummary: document.getElementById('findings-filter-summary'),
  findingsContainer: document.getElementById('findings-container'),
};

let activeController = null;
let inMemoryToken = '';
let lastScanContext = null;
let copyResetTimer = null;

function loadSessionToken() {
  try {
    const saved = sessionStorage.getItem(SESSION_TOKEN_KEY);
    if (saved) {
      inMemoryToken = saved;
      elements.tokenInput.value = saved;
    }
  } catch {
  }
}

function saveSessionToken(value) {
  inMemoryToken = value;
  try {
    if (value) {
      sessionStorage.setItem(SESSION_TOKEN_KEY, value);
    } else {
      sessionStorage.removeItem(SESSION_TOKEN_KEY);
    }
  } catch {
  }
}

function setScanningState(isScanning) {
  elements.scanBtn.disabled = isScanning;
  elements.repoUrlInput.disabled = isScanning;
  elements.cancelBtn.hidden = !isScanning;
  elements.progressSection.hidden = !isScanning;
}

function updateProgress({ status, completed = 0, total = 0, detail = '' }) {
  elements.progressStatus.textContent = status;
  elements.progressCount.textContent = total > 0 ? `${completed} / ${total}` : '';
  const pct = total > 0 ? Math.round((completed / total) * 100) : 0;
  elements.progressBarFill.style.width = `${pct}%`;
  elements.progressBarContainer.setAttribute('aria-valuenow', String(pct));
  elements.progressDetail.textContent = detail;
}

function showError(message) {
  elements.errorBanner.textContent = message;
  elements.errorBanner.hidden = false;
}

function hideMessages() {
  elements.errorBanner.hidden = true;
  elements.errorBanner.textContent = '';
  elements.truncationBanner.hidden = true;
  elements.truncationBanner.textContent = '';
}

function resetAiTriagePanel() {
  elements.aiTriageSection.hidden = true;
  elements.aiTriageStatus.hidden = true;
  elements.aiTriageStatus.textContent = '';
  elements.aiTriageStatus.className = 'ai-status-box';
  elements.aiTriageContent.replaceChildren();
  elements.runAiTriageBtn.disabled = false;
  elements.runAiTriageBtn.textContent = 'Run AI Triage';
}

function showTruncationNotice({ prioritization, treeTruncated }) {
  const parts = [];
  if (prioritization.truncated) {
    parts.push(
      `Scan capped at the first ${MAX_SCAN_FILES} prioritized files (${prioritization.omittedCandidates} lower-priority source files were omitted).`
    );
  }
  if (treeTruncated) {
    parts.push(
      'GitHub marked the repository file tree as truncated because it exceeds the single-request tree limit.'
    );
  }

  if (parts.length > 0) {
    elements.truncationBanner.textContent = `Notice: ${parts.join(' ')}`;
    elements.truncationBanner.hidden = false;
  }
}

function isSafeGitHubUrl(url) {
  return typeof url === 'string' && url.startsWith('https://github.com/');
}

function getAiVerdictBadgeClass(verdict) {
  const normalized = verdict.toLowerCase();
  if (normalized.includes('malicious')) {
    return 'sev-HIGH';
  }
  if (normalized.includes('suspicious')) {
    return 'sev-MEDIUM';
  }
  return 'sev-CLEAN';
}

function renderAiTriageResult(result) {
  elements.aiTriageContent.replaceChildren();

  const headerRow = document.createElement('div');
  headerRow.className = 'ai-verdict-row';

  const badge = document.createElement('span');
  badge.className = `severity-badge ${getAiVerdictBadgeClass(result.verdict)}`;
  badge.textContent = result.verdict;

  const heading = document.createElement('h3');
  heading.className = 'ai-verdict-heading';
  heading.textContent = 'AI Security Triage Assessment';

  headerRow.appendChild(badge);
  headerRow.appendChild(heading);
  elements.aiTriageContent.appendChild(headerRow);

  if (result.summary) {
    const summaryEl = document.createElement('p');
    summaryEl.className = 'ai-summary-text';
    summaryEl.textContent = result.summary;
    elements.aiTriageContent.appendChild(summaryEl);
  }

  if (result.omittedCount > 0) {
    const capNote = document.createElement('p');
    capNote.className = 'field-hint';
    capNote.textContent = `Note: Analyzed the top ${result.includedCount} flagged snippets to stay under the 15 KB request cap (${result.omittedCount} omitted; use "Copy for AI Audit" to include all findings).`;
    elements.aiTriageContent.appendChild(capNote);
  }

  if (result.explanations.length > 0) {
    const list = document.createElement('ul');
    list.className = 'ai-explanation-list';

    for (const item of result.explanations) {
      const li = document.createElement('li');
      li.className = 'ai-explanation-item';

      const loc = document.createElement('span');
      loc.className = 'ai-explanation-loc mono';
      const pathText = typeof item.filePath === 'string' ? item.filePath : 'snippet';
      const lineText = typeof item.line === 'number' ? `:${item.line}` : '';
      loc.textContent = `${pathText}${lineText}`;

      const text = document.createElement('p');
      text.className = 'ai-explanation-text';
      text.textContent = typeof item.explanation === 'string' ? item.explanation : '';

      li.appendChild(loc);
      li.appendChild(text);
      list.appendChild(li);
    }

    elements.aiTriageContent.appendChild(list);
  }
}

function renderFindingsList() {
  elements.findingsContainer.replaceChildren();

  if (!lastScanContext) {
    elements.findingsToolbar.hidden = true;
    return;
  }

  const allFindings = lastScanContext.findings;
  if (allFindings.length === 0) {
    elements.findingsToolbar.hidden = true;
    const emptyCard = document.createElement('div');
    emptyCard.className = 'card empty-findings';
    emptyCard.textContent = 'No matching static rules or suspicious binaries triggered.';
    elements.findingsContainer.appendChild(emptyCard);
    return;
  }

  elements.findingsToolbar.hidden = false;
  const hideLow = elements.hideLowConfidenceToggle.checked;
  const lowConfidenceCount = allFindings.filter((f) => (f.confidence ?? 0.5) < 0.5).length;
  const visibleFindings = hideLow
    ? allFindings.filter((f) => (f.confidence ?? 0.5) >= 0.5)
    : allFindings;

  if (hideLow && lowConfidenceCount > 0) {
    elements.findingsFilterSummary.textContent = `Showing ${visibleFindings.length} of ${allFindings.length} findings (${lowConfidenceCount} low-confidence hidden)`;
  } else {
    elements.findingsFilterSummary.textContent = `Showing ${visibleFindings.length} of ${allFindings.length} findings`;
  }

  if (visibleFindings.length === 0) {
    const emptyFiltered = document.createElement('div');
    emptyFiltered.className = 'card empty-findings';
    emptyFiltered.textContent =
      'All findings are low-confidence and currently hidden by the filter above.';
    elements.findingsContainer.appendChild(emptyFiltered);
    return;
  }

  for (const severity of SEVERITY_ORDER) {
    const groupFindings = visibleFindings.filter((f) => f.severity === severity);
    if (groupFindings.length === 0) {
      continue;
    }

    const groupSection = document.createElement('section');
    groupSection.className = 'severity-group';

    const header = document.createElement('h3');
    header.className = 'severity-group-header';

    const badge = document.createElement('span');
    badge.className = `severity-badge sev-${severity}`;
    badge.textContent = severity;

    const countSpan = document.createElement('span');
    countSpan.className = 'group-count';
    countSpan.textContent = `${groupFindings.length} finding${groupFindings.length === 1 ? '' : 's'}`;

    header.appendChild(badge);
    header.appendChild(countSpan);
    groupSection.appendChild(header);

    for (const finding of groupFindings) {
      const card = document.createElement('article');
      card.className = `finding-card border-${severity}`;

      const cardHeader = document.createElement('div');
      cardHeader.className = 'finding-header';

      const titleWrap = document.createElement('div');
      titleWrap.className = 'finding-title-wrap';

      const ruleEl = document.createElement('span');
      ruleEl.className = 'finding-rule';
      ruleEl.textContent = finding.ruleName;
      titleWrap.appendChild(ruleEl);

      if (finding.category) {
        const categoryEl = document.createElement('span');
        categoryEl.className = 'meta-badge category-badge';
        categoryEl.textContent = finding.category;
        titleWrap.appendChild(categoryEl);
      }

      const confLevel = finding.confidenceLabel || getConfidenceLevel(finding.confidence);
      const confEl = document.createElement('span');
      confEl.className = `meta-badge conf-${confLevel}`;
      confEl.textContent = `Confidence: ${confLevel}`;
      if (typeof finding.confidence === 'number') {
        confEl.title = `Confidence score: ${finding.confidence.toFixed(2)}`;
      }
      titleWrap.appendChild(confEl);

      const linkEl = document.createElement('a');
      linkEl.className = 'finding-link';
      linkEl.textContent = finding.isBinary
        ? `${finding.filePath} (${formatBytes(finding.size)})`
        : `${finding.filePath}:${finding.line}`;
      if (isSafeGitHubUrl(finding.githubUrl)) {
        linkEl.href = finding.githubUrl;
        linkEl.target = '_blank';
        linkEl.rel = 'noopener noreferrer';
      }

      cardHeader.appendChild(titleWrap);
      cardHeader.appendChild(linkEl);

      const descEl = document.createElement('p');
      descEl.className = 'finding-why';
      descEl.textContent = finding.description || finding.why || '';

      card.appendChild(cardHeader);
      card.appendChild(descEl);

      if (finding.recommendation) {
        const recEl = document.createElement('p');
        recEl.className = 'finding-recommendation';
        const labelEl = document.createElement('strong');
        labelEl.textContent = 'Next step: ';
        recEl.appendChild(labelEl);
        recEl.appendChild(document.createTextNode(finding.recommendation));
        card.appendChild(recEl);
      }

      const snippetEl = document.createElement('pre');
      snippetEl.className = 'finding-snippet';
      const codeEl = document.createElement('code');
      codeEl.textContent = finding.snippet;
      snippetEl.appendChild(codeEl);

      card.appendChild(snippetEl);
      groupSection.appendChild(card);
    }

    elements.findingsContainer.appendChild(groupSection);
  }
}

function renderResults({ repoUrl, owner, repo, branch, rateLimit, prioritization, scanResult }) {
  lastScanContext = {
    repoUrl,
    owner,
    repo,
    branch,
    findings: scanResult.findings,
    verdictTitle: scanResult.verdictTitle,
  };

  resetAiTriagePanel();

  elements.copyAiAuditBtn.hidden = false;
  elements.runAiTriageBtn.hidden = scanResult.findings.length === 0;

  elements.verdictBadge.className = `severity-badge sev-${scanResult.verdict}`;
  elements.verdictBadge.textContent = scanResult.verdict === 'CLEAN' ? 'NO FINDINGS' : scanResult.verdict;
  elements.verdictTitle.textContent = scanResult.verdictTitle;
  elements.verdictSummary.textContent = scanResult.verdictSummary;
  elements.riskScoreValue.textContent = String(scanResult.riskScore);

  elements.scanMeta.replaceChildren();
  const metaItems = [
    `Repo: ${owner}/${repo} (${branch})`,
    `Files scanned: ${scanResult.scannedFileCount} / ${prioritization.selected.length}`,
    `Critical: ${scanResult.counts.CRITICAL ?? 0}`,
    `High: ${scanResult.counts.HIGH ?? 0}`,
    `Medium: ${scanResult.counts.MEDIUM ?? 0}`,
    `Low: ${scanResult.counts.LOW ?? 0}`,
  ];
  if (rateLimit && rateLimit.remaining !== null && rateLimit.limit !== null) {
    metaItems.push(`GitHub API remaining: ${rateLimit.remaining}/${rateLimit.limit}`);
  }

  for (const text of metaItems) {
    const span = document.createElement('span');
    span.textContent = text;
    elements.scanMeta.appendChild(span);
  }

  renderFindingsList();
  elements.resultsSection.hidden = false;
}

async function handleRunAiTriage() {
  if (!lastScanContext || lastScanContext.findings.length === 0) {
    return;
  }

  elements.runAiTriageBtn.disabled = true;
  elements.runAiTriageBtn.textContent = 'Running AI Triage...';
  elements.aiTriageSection.hidden = false;
  elements.aiTriageContent.replaceChildren();
  elements.aiTriageStatus.className = 'ai-status-box ai-status-loading';
  elements.aiTriageStatus.textContent = 'Analyzing flagged snippets with Gemini AI triage...';
  elements.aiTriageStatus.hidden = false;

  try {
    const result = await requestAiTriage({
      workerUrl: AI_AUDIT_WORKER_URL,
      owner: lastScanContext.owner,
      repo: lastScanContext.repo,
      findings: lastScanContext.findings,
    });

    elements.aiTriageStatus.hidden = true;
    renderAiTriageResult(result);
  } catch (err) {
    elements.aiTriageStatus.className = 'ai-status-box ai-status-fallback';
    elements.aiTriageStatus.textContent =
      err?.message ||
      'AI Triage is currently unavailable. Please use the "Copy for AI Audit" button instead.';
    elements.aiTriageStatus.hidden = false;
  } finally {
    elements.runAiTriageBtn.disabled = false;
    elements.runAiTriageBtn.textContent = 'Run AI Triage';
  }
}

async function handleCopyForAiAudit() {
  if (!lastScanContext) {
    return;
  }

  const promptText = formatAuditMarkdownPrompt(lastScanContext);
  try {
    await copyTextToClipboard(promptText);
    elements.copyAiAuditBtn.textContent = 'Copied!';
    if (copyResetTimer) {
      clearTimeout(copyResetTimer);
    }
    copyResetTimer = setTimeout(() => {
      elements.copyAiAuditBtn.textContent = 'Copy for AI Audit';
      copyResetTimer = null;
    }, 2000);
  } catch {
    showError('Could not access clipboard. Please allow clipboard permissions and try again.');
  }
}

async function handleScanSubmit(event) {
  event.preventDefault();
  hideMessages();
  elements.resultsSection.hidden = true;
  lastScanContext = null;

  let parsed;
  try {
    parsed = parseGitHubRepoUrl(elements.repoUrlInput.value);
  } catch (err) {
    showError(err.message);
    return;
  }

  const normalizedRepoUrl = `https://github.com/${parsed.owner}/${parsed.repo}`;
  const token = elements.tokenInput.value.trim() || inMemoryToken;
  saveSessionToken(token);

  activeController = new AbortController();
  const { signal } = activeController;

  setScanningState(true);
  updateProgress({
    status: `Fetching file tree for ${parsed.owner}/${parsed.repo}...`,
    completed: 0,
    total: 0,
    detail: 'Querying GitHub REST API',
  });

  try {
    const treeResult = await fetchRepoTree({
      owner: parsed.owner,
      repo: parsed.repo,
      branch: parsed.branch,
      token,
      signal,
    });

    const binaryFindings = detectSuspiciousBinaries({
      owner: parsed.owner,
      repo: parsed.repo,
      branch: treeResult.branch,
      tree: treeResult.tree,
    });

    const prioritization = prioritizeFiles(treeResult.tree, MAX_SCAN_FILES);

    if (prioritization.selected.length === 0) {
      setScanningState(false);
      showTruncationNotice({
        prioritization,
        treeTruncated: treeResult.treeTruncated,
      });
      const scanResult =
        binaryFindings.length > 0
          ? scanFiles({
              owner: parsed.owner,
              repo: parsed.repo,
              branch: treeResult.branch,
              files: [],
              binaryFindings,
            })
          : {
              findings: [],
              counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 },
              riskScore: 0,
              verdict: 'CLEAN',
              verdictTitle: 'No Prioritized Files Found',
              verdictSummary:
                'No manifests, scripts, AI config files, suspicious binaries, or supported source files were found in this repository.',
              scannedFileCount: 0,
              skippedFileCount: 0,
            };
      renderResults({
        repoUrl: normalizedRepoUrl,
        owner: parsed.owner,
        repo: parsed.repo,
        branch: treeResult.branch,
        rateLimit: treeResult.rateLimit,
        prioritization,
        scanResult,
      });
      return;
    }

    updateProgress({
      status: 'Fetching prioritized raw files...',
      completed: 0,
      total: prioritization.selected.length,
      detail: `Selected ${prioritization.selected.length} prioritized files`,
    });

    const fetchedFiles = await fetchRawFiles({
      owner: parsed.owner,
      repo: parsed.repo,
      branch: treeResult.branch,
      files: prioritization.selected,
      concurrency: 6,
      signal,
      onProgress: ({ completed, total, currentPath }) => {
        updateProgress({
          status: 'Scanning repository files...',
          completed,
          total,
          detail: currentPath,
        });
      },
    });

    const scanResult = scanFiles({
      owner: parsed.owner,
      repo: parsed.repo,
      branch: treeResult.branch,
      files: fetchedFiles,
      binaryFindings,
    });

    showTruncationNotice({
      prioritization,
      treeTruncated: treeResult.treeTruncated,
    });

    renderResults({
      repoUrl: normalizedRepoUrl,
      owner: parsed.owner,
      repo: parsed.repo,
      branch: treeResult.branch,
      rateLimit: treeResult.rateLimit,
      prioritization,
      scanResult,
    });
  } catch (err) {
    if (err?.name === 'AbortError') {
      showError('Scan cancelled.');
    } else {
      showError(err?.message || 'Unexpected error while scanning repository.');
    }
  } finally {
    activeController = null;
    setScanningState(false);
  }
}

elements.tokenInput.addEventListener('input', () => {
  saveSessionToken(elements.tokenInput.value.trim());
});

elements.clearTokenBtn.addEventListener('click', () => {
  elements.tokenInput.value = '';
  saveSessionToken('');
});

elements.cancelBtn.addEventListener('click', () => {
  if (activeController) {
    activeController.abort();
  }
});

elements.runAiTriageBtn.addEventListener('click', handleRunAiTriage);
elements.copyAiAuditBtn.addEventListener('click', handleCopyForAiAudit);
elements.hideLowConfidenceToggle.addEventListener('change', renderFindingsList);
elements.form.addEventListener('submit', handleScanSubmit);

loadSessionToken();
