import {
  createDefaultRules,
  INLINE_API_KEY_PATTERNS,
  INLINE_BEARER_PATTERN,
  INLINE_EMAIL_PATTERN,
  INLINE_JWT_PATTERN,
  SENSITIVE_QUERY_PARAM_PATTERN,
} from './default-rules';
import { applyRuleMask, DEFAULT_REDACTED_TEXT, maskEmail } from './maskers';
import type {
  KeyMatcher,
  SanitizeReport,
  SanitizerOptions,
  SanitizerRule,
  SanitizeStats,
} from './types';

const DEFAULT_MAX_DEPTH = 20;
const CIRCULAR_LABEL = '[Circular]';
const MAX_DEPTH_LABEL = '[MaxDepthExceeded]';

function matchesKeyPattern(key: string, matchers: ReadonlyArray<KeyMatcher>): boolean {
  const lower = key.toLowerCase();
  return matchers.some((matcher) =>
    typeof matcher === 'string' ? matcher.toLowerCase() === lower : matcher.test(key),
  );
}

function matchesAnyRegex(value: string, patterns: ReadonlyArray<RegExp>): boolean {
  return patterns.some((pattern) => {
    const clean = pattern.global ? new RegExp(pattern.source, pattern.flags.replace('g', '')) : pattern;
    return clean.test(value);
  });
}

function toGlobalRegex(pattern: RegExp): RegExp {
  const flags = pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`;
  return new RegExp(pattern.source, flags);
}

interface MutableStats {
  totalFieldsScanned: number;
  redactedCount: number;
  ruleHits: Record<string, number>;
}

function recordHit(stats: MutableStats, ruleName: string): void {
  stats.redactedCount += 1;
  stats.ruleHits[ruleName] = (stats.ruleHits[ruleName] ?? 0) + 1;
}

/**
 * Reusable, zero-dependency Log Sanitizer supporting key rules, inline string detection,
 * Error sanitization, circular references, and custom masking rules.
 */
export class LogSanitizer {
  private readonly replacement: string;
  private readonly emailMask: boolean;
  private readonly sanitizeStrings: boolean;
  private readonly maxDepth: number;
  private readonly allowKeys: ReadonlyArray<KeyMatcher>;
  private readonly denyKeys: ReadonlyArray<KeyMatcher>;
  private readonly redactPaths: ReadonlySet<string>;
  private readonly rules: ReadonlyArray<SanitizerRule>;
  private readonly hashSecret?: string;

  constructor(options: SanitizerOptions = {}) {
    this.replacement = options.replacement ?? DEFAULT_REDACTED_TEXT;
    this.emailMask = options.emailMask ?? true;
    this.sanitizeStrings = options.sanitizeStrings ?? true;
    this.maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
    this.allowKeys = options.allowKeys ?? [];
    this.denyKeys = options.denyKeys ?? [];
    this.redactPaths = new Set((options.redactPaths ?? []).map((p) => p.toLowerCase()));
    this.hashSecret = options.hashSecret;

    const defaults = options.includeDefaultRules === false ? [] : createDefaultRules(this.emailMask);
    // Custom rules run first so developers can override default masks cleanly.
    this.rules = [...(options.rules ?? []), ...defaults];
  }

  sanitize<T>(input: T): T {
    return this.sanitizeWithReport(input).data;
  }

  sanitizeWithReport<T>(input: T): SanitizeReport<T> {
    const stats: MutableStats = {
      totalFieldsScanned: 0,
      redactedCount: 0,
      ruleHits: {},
    };
    const seen = new WeakMap<object, unknown>();
    const data = this.walkValue(input, undefined, '', 0, seen, stats) as T;
    return {
      data,
      stats: {
        totalFieldsScanned: stats.totalFieldsScanned,
        redactedCount: stats.redactedCount,
        ruleHits: { ...stats.ruleHits },
      },
    };
  }

  sanitizeString(text: string): string {
    const stats: MutableStats = { totalFieldsScanned: 1, redactedCount: 0, ruleHits: {} };
    return this.scrubStringValue(text, undefined, '', stats);
  }

  private walkValue(
    value: unknown,
    key: string | undefined,
    path: string,
    depth: number,
    seen: WeakMap<object, unknown>,
    stats: MutableStats,
  ): unknown {
    stats.totalFieldsScanned += 1;

    if (depth > this.maxDepth) {
      return MAX_DEPTH_LABEL;
    }

    if (key && matchesKeyPattern(key, this.allowKeys)) {
      return value;
    }

    if (path && this.redactPaths.has(path.toLowerCase())) {
      recordHit(stats, 'redact-path');
      return this.replacement;
    }

    if (key && this.denyKeys.length > 0 && matchesKeyPattern(key, this.denyKeys)) {
      recordHit(stats, 'deny-key');
      return this.replacement;
    }

    const matchedKeyRule = key ? this.findKeyRule(key) : undefined;

    if (value === null || value === undefined) {
      if (matchedKeyRule && value !== undefined && value !== null) {
        recordHit(stats, matchedKeyRule.name);
        return this.replacement;
      }
      return value;
    }

    if (typeof value === 'string') {
      if (matchedKeyRule) {
        recordHit(stats, matchedKeyRule.name);
        return applyRuleMask(
          value,
          matchedKeyRule,
          { key, path, ruleName: matchedKeyRule.name, replacement: this.replacement },
          this.hashSecret,
        );
      }
      return this.scrubStringValue(value, key, path, stats);
    }

    if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') {
      if (matchedKeyRule) {
        recordHit(stats, matchedKeyRule.name);
        return matchedKeyRule.replacement ?? this.replacement;
      }
      return value;
    }

    if (value instanceof Date) {
      return matchedKeyRule ? this.replacement : new Date(value.getTime());
    }

    if (typeof Buffer !== 'undefined' && Buffer.isBuffer(value)) {
      if (matchedKeyRule) {
        recordHit(stats, matchedKeyRule.name);
        return this.replacement;
      }
      return `<Buffer ${value.length} bytes>`;
    }

    if (typeof value === 'object') {
      if (seen.has(value)) {
        return CIRCULAR_LABEL;
      }

      if (matchedKeyRule && !(value instanceof Error)) {
        recordHit(stats, matchedKeyRule.name);
        return this.replacement;
      }

      if (Array.isArray(value)) {
        const out: unknown[] = [];
        seen.set(value, out);
        for (let i = 0; i < value.length; i += 1) {
          const itemPath = path ? `${path}[${i}]` : `[${i}]`;
          out.push(this.walkValue(value[i], undefined, itemPath, depth + 1, seen, stats));
        }
        return out;
      }

      if (value instanceof Error) {
        return this.sanitizeError(value, path, depth, seen, stats);
      }

      if (value instanceof Map) {
        const out: Record<string, unknown> = {};
        seen.set(value, out);
        for (const [k, v] of value.entries()) {
          const strKey = String(k);
          const childPath = path ? `${path}.${strKey}` : strKey;
          out[strKey] = this.walkValue(v, strKey, childPath, depth + 1, seen, stats);
        }
        return out;
      }

      const out: Record<string, unknown> = {};
      seen.set(value, out);
      for (const [childKey, childVal] of Object.entries(value as Record<string, unknown>)) {
        const childPath = path ? `${path}.${childKey}` : childKey;
        out[childKey] = this.walkValue(childVal, childKey, childPath, depth + 1, seen, stats);
      }
      return out;
    }

    return value;
  }

  private sanitizeError(
    error: Error,
    path: string,
    depth: number,
    seen: WeakMap<object, unknown>,
    stats: MutableStats,
  ): Record<string, unknown> {
    const out: Record<string, unknown> = {
      name: error.name,
      message: this.scrubStringValue(error.message, 'message', `${path}.message`, stats),
    };
    seen.set(error, out);
    if (error.stack) {
      out['stack'] = this.scrubStringValue(error.stack, 'stack', `${path}.stack`, stats);
    }
    const withCause = error as Error & { cause?: unknown };
    if (withCause.cause !== undefined) {
      out['cause'] = this.walkValue(withCause.cause, 'cause', `${path}.cause`, depth + 1, seen, stats);
    }
    for (const [k, v] of Object.entries(error)) {
      const childPath = path ? `${path}.${k}` : k;
      out[k] = this.walkValue(v, k, childPath, depth + 1, seen, stats);
    }
    return out;
  }

  private findKeyRule(key: string): SanitizerRule | undefined {
    return this.rules.find(
      (rule) => rule.keyPatterns && matchesKeyPattern(key, rule.keyPatterns),
    );
  }

  private scrubStringValue(
    text: string,
    key: string | undefined,
    path: string,
    stats: MutableStats,
  ): string {
    if (!this.sanitizeStrings) return text;

    // 1. Check explicit custom value-pattern rules first
    for (const rule of this.rules) {
      if (!rule.valuePatterns || !matchesAnyRegex(text, rule.valuePatterns)) continue;

      // Exact full-string secret match vs inline substring inside a larger log sentence
      if (rule.mode === 'custom' || rule.mode === 'hash' || rule.mode === 'partial' || rule.mode === 'last4') {
        recordHit(stats, rule.name);
        return applyRuleMask(
          text,
          rule,
          { key, path, ruleName: rule.name, replacement: this.replacement },
          this.hashSecret,
        );
      }
    }

    let result = text;

    // 2. Scrub Bearer headers inline
    if (INLINE_BEARER_PATTERN.test(result)) {
      recordHit(stats, 'inline-bearer');
      result = result.replace(toGlobalRegex(INLINE_BEARER_PATTERN), `Bearer ${this.replacement}`);
    }

    // 3. Scrub JWT tokens inline
    if (INLINE_JWT_PATTERN.test(result)) {
      recordHit(stats, 'inline-jwt');
      result = result.replace(toGlobalRegex(INLINE_JWT_PATTERN), this.replacement);
    }

    // 4. Scrub known vendor API keys inline
    for (const pattern of INLINE_API_KEY_PATTERNS) {
      if (pattern.test(result)) {
        recordHit(stats, 'inline-api-key');
        result = result.replace(toGlobalRegex(pattern), this.replacement);
      }
    }

    // 5. Scrub sensitive URL query params (?token=..., ?api_key=...)
    if (SENSITIVE_QUERY_PARAM_PATTERN.test(result)) {
      recordHit(stats, 'url-query-secret');
      result = result.replace(
        toGlobalRegex(SENSITIVE_QUERY_PARAM_PATTERN),
        (_, prefix: string) => `${prefix}${this.replacement}`,
      );
    }

    // 6. Mask inline emails if enabled
    if (this.emailMask && INLINE_EMAIL_PATTERN.test(result)) {
      recordHit(stats, 'inline-email');
      result = result.replace(toGlobalRegex(INLINE_EMAIL_PATTERN), (match) => maskEmail(match));
    }

    // 7. Apply any extra user-provided inline valuePatterns
    for (const rule of this.rules) {
      if (
        !rule.valuePatterns ||
        rule.name === 'token-auth' ||
        rule.name === 'api-key' ||
        rule.name === 'email'
      ) {
        continue;
      }
      for (const pattern of rule.valuePatterns) {
        const nonGlobal = pattern.global
          ? new RegExp(pattern.source, pattern.flags.replace('g', ''))
          : pattern;
        if (nonGlobal.test(result)) {
          recordHit(stats, rule.name);
          result = result.replace(toGlobalRegex(pattern), (m) =>
            applyRuleMask(
              m,
              rule,
              { key, path, ruleName: rule.name, replacement: this.replacement },
              this.hashSecret,
            ),
          );
        }
      }
    }

    return result;
  }
}

export function createSanitizer(options: SanitizerOptions = {}): LogSanitizer {
  return new LogSanitizer(options);
}

export function sanitizeLog<T>(input: T, options?: SanitizerOptions): T {
  return new LogSanitizer(options).sanitize(input);
}

export function sanitizeString(text: string, options?: SanitizerOptions): string {
  return new LogSanitizer(options).sanitizeString(text);
}

export type { SanitizeReport, SanitizeStats };
export type { SanitizerOptions, SanitizerRule } from './types';
