/**
 * DiffSpec Core Analyzer — zero-dependency, edge-compatible (Node 22 + Cloudflare Workers).
 * Parses unified git diffs into behavioral contracts, risk hotspots, and a bounded risk score.
 */

const MAX_DIFF_BYTES = 512 * 1024; // 512 KiB

const HOTSPOT_RULES = [
  {
    category: 'security',
    severity: 'critical',
    weight: 28,
    pattern: /\b(eval|Function)\s*\(|child_process|execSync\s*\(|spawnSync\s*\(/,
    reason: 'Dynamic code execution or synchronous shell command execution introduced.'
  },
  {
    category: 'security',
    severity: 'critical',
    weight: 30,
    pattern: /(AKIA[0-9A-Z]{16}|sk-[a-zA-Z0-9]{20,}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----)/,
    reason: 'Potential hardcoded secret or private key material in diff.'
  },
  {
    category: 'security',
    severity: 'high',
    weight: 20,
    pattern: /dangerouslySetInnerHTML|\.innerHTML\s*=|rejectUnauthorized\s*:\s*false/,
    reason: 'Unsafe DOM injection sink or disabled TLS certificate verification.'
  },
  {
    category: 'security',
    severity: 'high',
    weight: 18,
    pattern: /\b(?:SELECT|INSERT|UPDATE|DELETE)\s+[^$\r\n]*\$\{[^}\r\n]*\}|["'`]\s*\+\s*\w+\s*\+\s*["'`]/i,
    reason: 'Potential SQL/query string interpolation instead of parameterized binding.'
  },
  {
    category: 'auth_access',
    severity: 'high',
    weight: 16,
    pattern: /Access-Control-Allow-Origin['":\s]+\*|verify\s*:\s*false|skipAuth|bypassAuth/i,
    reason: 'Permissive CORS wildcard or authentication bypass pattern.'
  },
  {
    category: 'error_handling',
    severity: 'medium',
    weight: 10,
    pattern: /catch(?:\s*\([^)]*\))?\s*\{\s*\}/,
    reason: 'Empty catch block silently swallows errors.'
  },
  {
    category: 'concurrency_io',
    severity: 'medium',
    weight: 8,
    pattern: /\b(readFileSync|writeFileSync|appendFileSync)\b/,
    reason: 'Synchronous filesystem I/O can block the event loop.'
  }
];

const CONTRACT_PATTERNS = [
  { kind: 'export_fn', regex: /^\s*export\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(/ },
  { kind: 'export_const', regex: /^\s*export\s+(?:const|let|class)\s+([A-Za-z_$][\w$]*)/ },
  { kind: 'route', regex: /^\s*(?:app|router)\.(get|post|put|patch|delete)\s*\(\s*['"`]([^'"`]+)['"`]/i },
  { kind: 'python_def', regex: /^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/ }
];

export class DiffSpecError extends Error {
  constructor(message, status = 400, code = 'INVALID_DIFF') {
    super(message);
    this.name = 'DiffSpecError';
    this.status = status;
    this.code = code;
  }
}

export function analyzeDiff(diffText, options = {}) {
  if (typeof diffText !== 'string') {
    throw new DiffSpecError('`diff` must be a string.', 400, 'INVALID_TYPE');
  }
  const trimmed = diffText.trim();
  if (!trimmed) {
    throw new DiffSpecError('`diff` cannot be empty.', 400, 'EMPTY_DIFF');
  }
  if (diffText.length > MAX_DIFF_BYTES) {
    throw new DiffSpecError(
      `Diff exceeds maximum allowed size of ${MAX_DIFF_BYTES} bytes.`,
      413,
      'DIFF_TOO_LARGE'
    );
  }
  const byteLength = new TextEncoder().encode(diffText).length;
  if (byteLength > MAX_DIFF_BYTES) {
    throw new DiffSpecError(
      `Diff exceeds maximum allowed size of ${MAX_DIFF_BYTES} bytes.`,
      413,
      'DIFF_TOO_LARGE'
    );
  }

  const lines = diffText.split(/\r?\n/);
  let currentFile = 'unknown';
  let currentLine = 0;
  let filesSet = new Set();
  let insertions = 0;
  let deletions = 0;
  let hunks = 0;

  const hotspots = [];
  const contracts = [];
  const seenHotspots = new Set();

  for (const rawLine of lines) {
    if (rawLine.startsWith('diff --git ')) {
      const match = rawLine.match(/^diff --git a\/(.+?) b\/(.+)$/);
      if (match) {
        currentFile = match[2];
        filesSet.add(currentFile);
      }
      continue;
    }

    if (rawLine.startsWith('+++ b/')) {
      currentFile = rawLine.slice(6).trim() || currentFile;
      filesSet.add(currentFile);
      continue;
    }

    if (rawLine.startsWith('@@ ')) {
      hunks += 1;
      const hunkMatch = rawLine.match(/@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
      currentLine = hunkMatch ? parseInt(hunkMatch[1], 10) : 1;
      continue;
    }

    if (rawLine.startsWith('+') && !rawLine.startsWith('+++')) {
      insertions += 1;
      const code = rawLine.slice(1);
      if (currentFile !== 'unknown') filesSet.add(currentFile);

      for (const rule of HOTSPOT_RULES) {
        if (rule.pattern.test(code)) {
          const dedupeKey = `${currentFile}:${currentLine}:${rule.category}:${rule.reason}`;
          if (!seenHotspots.has(dedupeKey)) {
            seenHotspots.add(dedupeKey);
            hotspots.push({
              file: currentFile,
              line: currentLine,
              category: rule.category,
              severity: rule.severity,
              reason: rule.reason,
              weight: rule.weight
            });
          }
        }
      }

      for (const cp of CONTRACT_PATTERNS) {
        const m = code.match(cp.regex);
        if (m) {
          const symbol = cp.kind === 'route' ? `${m[1].toUpperCase()} ${m[2]}` : m[1];
          contracts.push({
            file: currentFile,
            symbol,
            change_type: 'added_or_modified',
            summary: `Added/modified ${cp.kind.replace('_', ' ')} \`${symbol}\` at line ${currentLine}.`
          });
        }
      }

      currentLine += 1;
      continue;
    }

    if (rawLine.startsWith('-') && !rawLine.startsWith('---')) {
      deletions += 1;
      const code = rawLine.slice(1);
      for (const cp of CONTRACT_PATTERNS) {
        const m = code.match(cp.regex);
        if (m) {
          const symbol = cp.kind === 'route' ? `${m[1].toUpperCase()} ${m[2]}` : m[1];
          contracts.push({
            file: currentFile,
            symbol,
            change_type: 'removed',
            summary: `Removed ${cp.kind.replace('_', ' ')} \`${symbol}\` (potential breaking change).`
          });
          hotspots.push({
            file: currentFile,
            line: currentLine,
            category: 'breaking_api',
            severity: 'medium',
            reason: `Removed public symbol or route \`${symbol}\`.`,
            weight: 12
          });
        }
      }
      continue;
    }

    if (!rawLine.startsWith('\\')) {
      currentLine += 1;
    }
  }

  const rawScore = hotspots.reduce((sum, h) => sum + (h.weight || 0), 0) +
    Math.min(15, Math.floor((insertions + deletions) / 80));
  const risk_score = Math.min(100, rawScore);

  let risk_level = 'low';
  if (risk_score >= 70) risk_level = 'critical';
  else if (risk_score >= 40) risk_level = 'high';
  else if (risk_score >= 15) risk_level = 'medium';

  const cleanHotspots = hotspots.map(({ weight, ...rest }) => rest);

  return {
    risk_score,
    risk_level,
    stats: {
      files_changed: filesSet.size || (insertions + deletions > 0 ? 1 : 0),
      insertions,
      deletions,
      hunks
    },
    hotspots: cleanHotspots,
    contracts
  };
}
