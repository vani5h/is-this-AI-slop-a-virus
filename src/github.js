const GITHUB_API_BASE = 'https://api.github.com';
const RAW_GITHUB_BASE = 'https://raw.githubusercontent.com';
const MAX_RAW_BYTES = 512 * 1024; // 512 KB per file to prevent browser lag

/**
 * Parse a public GitHub repository URL into { owner, repo, branch }.
 * Supports forms like:
 *   https://github.com/owner/repo
 *   https://github.com/owner/repo.git
 *   https://github.com/owner/repo/tree/main
 */
export function parseGitHubRepoUrl(rawUrl) {
  const trimmed = (rawUrl || '').trim();
  if (!trimmed) {
    throw new Error('Please enter a GitHub repository URL.');
  }

  let normalized = trimmed;
  if (!/^https?:\/\//i.test(normalized)) {
    normalized = `https://${normalized}`;
  }

  let url;
  try {
    url = new URL(normalized);
  } catch {
    throw new Error('Invalid URL format. Example: https://github.com/owner/repo');
  }

  const host = url.hostname.toLowerCase();
  if (host !== 'github.com' && host !== 'www.github.com') {
    throw new Error('Only github.com repository URLs are supported.');
  }

  const parts = url.pathname.split('/').filter(Boolean);
  if (parts.length < 2) {
    throw new Error('URL must include both owner and repository name (e.g., https://github.com/owner/repo).');
  }

  const owner = parts[0];
  const repo = parts[1].replace(/\.git$/i, '');

  if (!owner || !repo) {
    throw new Error('Could not determine repository owner and name from URL.');
  }

  let branch = null;
  if (parts.length >= 4 && parts[2] === 'tree') {
    branch = decodeURIComponent(parts.slice(3).join('/'));
  }

  return { owner, repo, branch };
}

function buildApiHeaders(token) {
  const headers = {
    Accept: 'application/vnd.github+json',
  };
  if (token && token.trim()) {
    headers.Authorization = `Bearer ${token.trim()}`;
  }
  return headers;
}

function extractRateLimit(headers) {
  const remaining = headers.get('X-RateLimit-Remaining');
  const limit = headers.get('X-RateLimit-Limit');
  const reset = headers.get('X-RateLimit-Reset');
  if (remaining === null && limit === null) {
    return null;
  }
  return {
    remaining: remaining !== null ? Number(remaining) : null,
    limit: limit !== null ? Number(limit) : null,
    resetAt: reset !== null ? new Date(Number(reset) * 1000) : null,
  };
}

async function handleApiError(response, contextLabel) {
  const rateLimit = extractRateLimit(response.headers);
  let apiMessage = '';

  try {
    const body = await response.json();
    if (body && typeof body.message === 'string') {
      apiMessage = body.message;
    }
  } catch {
    // Ignore JSON parse failures on error responses
  }

  if (response.status === 401) {
    throw new Error('GitHub rejected the Personal Access Token (401 Unauthorized). Check or clear your token.');
  }

  if (response.status === 404) {
    throw new Error(
      `Repository or branch not found (${contextLabel}). Make sure the repository exists and is public.`
    );
  }

  if (response.status === 403 || response.status === 429) {
    if (rateLimit && rateLimit.remaining === 0 && rateLimit.resetAt) {
      const resetTime = rateLimit.resetAt.toLocaleTimeString();
      throw new Error(
        `GitHub API rate limit exceeded (resets around ${resetTime}). Add a Personal Access Token to raise the limit to 5,000 req/hr.`
      );
    }
    throw new Error(`GitHub API access denied (${response.status}): ${apiMessage || contextLabel}`);
  }

  throw new Error(`GitHub API error (${response.status}) while ${contextLabel}: ${apiMessage || response.statusText}`);
}

/**
 * Fetch repository metadata (default branch) and recursive git tree.
 */
export async function fetchRepoTree({ owner, repo, branch, token, signal }) {
  const headers = buildApiHeaders(token);
  const encOwner = encodeURIComponent(owner);
  const encRepo = encodeURIComponent(repo);

  let targetBranch = branch;
  let rateLimit = null;

  if (!targetBranch) {
    const repoResp = await fetch(`${GITHUB_API_BASE}/repos/${encOwner}/${encRepo}`, {
      headers,
      signal,
    });
    rateLimit = extractRateLimit(repoResp.headers) || rateLimit;
    if (!repoResp.ok) {
      await handleApiError(repoResp, 'fetching repository metadata');
    }
    const repoData = await repoResp.json();
    if (repoData.private) {
      throw new Error('This repository is private. Only public repositories are supported.');
    }
    targetBranch = repoData.default_branch || 'main';
  }

  const treeUrl = `${GITHUB_API_BASE}/repos/${encOwner}/${encRepo}/git/trees/${encodeURIComponent(
    targetBranch
  )}?recursive=1`;

  const treeResp = await fetch(treeUrl, { headers, signal });
  rateLimit = extractRateLimit(treeResp.headers) || rateLimit;
  if (!treeResp.ok) {
    await handleApiError(treeResp, `fetching file tree for branch "${targetBranch}"`);
  }

  const treeData = await treeResp.json();
  return {
    branch: targetBranch,
    tree: Array.isArray(treeData.tree) ? treeData.tree : [],
    treeTruncated: Boolean(treeData.truncated),
    rateLimit,
  };
}

function encodeRepoPath(path) {
  return path
    .split('/')
    .map((segment) => encodeURIComponent(segment))
    .join('/');
}

/**
 * Fetch raw file contents via raw.githubusercontent.com with bounded concurrency.
 */
export async function fetchRawFiles({
  owner,
  repo,
  branch,
  files,
  concurrency = 6,
  signal,
  onProgress,
}) {
  const total = files.length;
  const results = new Array(total);
  let nextIndex = 0;
  let completed = 0;

  const encOwner = encodeURIComponent(owner);
  const encRepo = encodeURIComponent(repo);
  const encBranch = encodeURIComponent(branch);

  async function worker() {
    while (true) {
      if (signal?.aborted) {
        throw new DOMException('Scan aborted', 'AbortError');
      }

      const idx = nextIndex;
      nextIndex += 1;
      if (idx >= total) {
        return;
      }

      const file = files[idx];
      let content = null;
      let skipReason = null;

      if (typeof file.size === 'number' && file.size > MAX_RAW_BYTES) {
        skipReason = `exceeds ${Math.round(MAX_RAW_BYTES / 1024)} KB size cap`;
      } else {
        const rawUrl = `${RAW_GITHUB_BASE}/${encOwner}/${encRepo}/${encBranch}/${encodeRepoPath(
          file.path
        )}`;

        try {
          const resp = await fetch(rawUrl, { signal });
          if (!resp.ok) {
            skipReason = `HTTP ${resp.status}`;
          } else {
            const text = await resp.text();
            if (text.includes('\u0000')) {
              skipReason = 'binary content detected';
            } else {
              content = text;
            }
          }
        } catch (err) {
          if (err?.name === 'AbortError') {
            throw err;
          }
          skipReason = err?.message || 'network error';
        }
      }

      results[idx] = {
        ...file,
        content,
        skipReason,
      };

      completed += 1;
      if (onProgress) {
        onProgress({
          completed,
          total,
          currentPath: file.path,
        });
      }
    }
  }

  const workerCount = Math.min(concurrency, Math.max(1, total));
  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  return results;
}
