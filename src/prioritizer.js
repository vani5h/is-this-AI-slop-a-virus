export const MAX_SCAN_FILES = 50;

const SKIP_DIRS = new Set([
  'node_modules',
  'dist',
  '.git',
  '__pycache__',
  '.venv',
  'venv',
]);

const LOCKFILES = new Set([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'npm-shrinkwrap.json',
  'bun.lockb',
  'bun.lock',
  'cargo.lock',
  'poetry.lock',
  'pipfile.lock',
  'composer.lock',
  'gemfile.lock',
  'go.sum',
  'uv.lock',
  'pdm.lock',
  'flake.lock',
]);

const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.tiff', '.avif',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.dat', '.class', '.jar', '.war',
  '.pyc', '.pyo', '.pyd', '.o', '.a', '.lib', '.wasm',
  '.zip', '.tar', '.gz', '.bz2', '.xz', '.7z', '.rar', '.tgz',
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
  '.woff', '.woff2', '.ttf', '.otf', '.eot',
  '.mp3', '.mp4', '.wav', '.ogg', '.flac', '.avi', '.mov', '.mkv', '.webm',
  '.sqlite', '.sqlite3', '.db', '.pack', '.idx',
]);

const TIER1_EXACT_NAMES = new Set([
  'package.json',
  'setup.py',
  'pyproject.toml',
  'makefile',
  'dockerfile',
]);

const TIER1_EXTENSIONS = new Set(['.sh', '.ps1', '.bat']);

const TIER2_EXACT_PATHS = new Set([
  '.claude/settings.json',
  '.claude/settings.local.json',
  '.github/copilot-instructions.md',
]);

const TIER2_EXACT_NAMES = new Set([
  'claude.md',
  'agents.md',
  '.cursorrules',
  '.windsurfrules',
  '.clinerules',
]);

const TIER3_EXTENSIONS = new Set(['.js', '.ts', '.py', '.go', '.rb']);

function getExtension(lowerName) {
  const dotIdx = lowerName.lastIndexOf('.');
  if (dotIdx <= 0) {
    return '';
  }
  return lowerName.slice(dotIdx);
}

function shouldSkipPath(path) {
  const lowerPath = path.toLowerCase();
  const segments = lowerPath.split('/');
  const fileName = segments[segments.length - 1];

  for (let i = 0; i < segments.length - 1; i += 1) {
    if (SKIP_DIRS.has(segments[i])) {
      return true;
    }
  }

  if (LOCKFILES.has(fileName)) {
    return true;
  }

  const ext = getExtension(fileName);
  if (ext && BINARY_EXTENSIONS.has(ext)) {
    return true;
  }

  return false;
}

/**
 * Assign priority tier (1 = highest, 4 = root README fallback, null = not prioritized).
 */
function classifyPriority(path) {
  const lowerPath = path.toLowerCase();
  const segments = lowerPath.split('/');
  const fileName = segments[segments.length - 1];
  const ext = getExtension(fileName);

  // Tier 1: Manifests & scripts
  if (
    TIER1_EXACT_NAMES.has(fileName) ||
    fileName.startsWith('dockerfile.') ||
    TIER1_EXTENSIONS.has(ext)
  ) {
    return { tier: 1, category: 'Manifest / Script' };
  }

  // Tier 2: AI agent config files
  if (
    TIER2_EXACT_PATHS.has(lowerPath) ||
    TIER2_EXACT_NAMES.has(fileName) ||
    lowerPath.startsWith('.cursor/rules/')
  ) {
    return { tier: 2, category: 'AI Agent Config' };
  }

  // Tier 3: Source code
  if (TIER3_EXTENSIONS.has(ext)) {
    return { tier: 3, category: 'Source Code' };
  }

  // Tier 4: Root README.md (commonly targeted for prompt injection if slots remain)
  if (lowerPath === 'readme.md') {
    return { tier: 4, category: 'Documentation' };
  }

  return null;
}

/**
 * Filter and prioritize repository tree entries up to MAX_SCAN_FILES.
 */
export function prioritizeFiles(treeEntries, maxFiles = MAX_SCAN_FILES) {
  const candidates = [];
  let totalBlobs = 0;
  let skippedNoise = 0;

  for (const entry of treeEntries) {
    if (!entry || entry.type !== 'blob' || typeof entry.path !== 'string') {
      continue;
    }
    totalBlobs += 1;

    if (shouldSkipPath(entry.path)) {
      skippedNoise += 1;
      continue;
    }

    const match = classifyPriority(entry.path);
    if (!match) {
      continue;
    }

    const depth = entry.path.split('/').length;
    candidates.push({
      path: entry.path,
      size: typeof entry.size === 'number' ? entry.size : null,
      tier: match.tier,
      category: match.category,
      depth,
    });
  }

  candidates.sort((a, b) => {
    if (a.tier !== b.tier) {
      return a.tier - b.tier;
    }
    if (a.depth !== b.depth) {
      return a.depth - b.depth;
    }
    return a.path.localeCompare(b.path);
  });

  const selected = candidates.slice(0, maxFiles);
  return {
    selected,
    totalBlobs,
    totalCandidates: candidates.length,
    skippedNoise,
    truncated: candidates.length > maxFiles,
    omittedCandidates: Math.max(0, candidates.length - maxFiles),
  };
}
