function normalizeDotPath(path: string): string {
  return path
    .replace(/\[([^\]]+)\]/g, '.$1')
    .replace(/^\.+/, '')
    .toLowerCase();
}

function escapeRegexLiteral(segment: string): string {
  return segment.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^.]*');
}

function compileGlobPattern(pattern: string): RegExp {
  const normalized = normalizeDotPath(pattern);
  const rawSegments = normalized.split('.').filter(Boolean);

  // Collapse consecutive '**' segments
  const segments: string[] = [];
  for (const seg of rawSegments) {
    if (seg === '**' && segments[segments.length - 1] === '**') continue;
    segments.push(seg);
  }

  if (segments.length === 0) {
    return /^$/;
  }
  if (segments.length === 1 && segments[0] === '**') {
    return /^.*$/;
  }

  let regexBody = '';
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i]!;
    const prev = i > 0 ? segments[i - 1] : undefined;

    if (seg === '**') {
      if (i === 0) {
        regexBody += '(?:.+\\.)?';
      } else if (i === segments.length - 1) {
        regexBody += '(?:\\..+)?';
      } else {
        regexBody += '(?:\\..+)?';
      }
    } else {
      if (i > 0 && prev !== '**') {
        regexBody += '\\.';
      } else if (i > 0 && prev === '**' && i > 1) {
        regexBody += '\\.';
      }
      regexBody += escapeRegexLiteral(seg);
    }
  }

  return new RegExp(`^${regexBody}$`);
}

export interface PathMatcher {
  matches(path: string): boolean;
}

/**
 * Compiles exact dot paths and wildcard globs (`*`, `[*]`, `**`) into a fast matcher.
 */
export function createPathMatcher(patterns: ReadonlyArray<string>): PathMatcher {
  const exactPaths = new Set<string>();
  const globRegexes: RegExp[] = [];

  for (const pattern of patterns) {
    const trimmed = pattern.trim();
    if (!trimmed) continue;
    if (trimmed.includes('*')) {
      globRegexes.push(compileGlobPattern(trimmed));
    } else {
      exactPaths.add(trimmed.toLowerCase());
      exactPaths.add(normalizeDotPath(trimmed));
    }
  }

  return {
    matches(path: string): boolean {
      if (!path) return false;
      if (exactPaths.size === 0 && globRegexes.length === 0) return false;
      const lower = path.toLowerCase();
      if (exactPaths.has(lower)) return true;
      const normalized = normalizeDotPath(lower);
      if (exactPaths.has(normalized)) return true;
      return globRegexes.some((rx) => rx.test(normalized));
    },
  };
}
