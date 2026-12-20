import {
  createDefaultRules,
  INLINE_API_KEY_PATTERNS,
  INLINE_BASIC_AUTH_PATTERN,
  INLINE_BEARER_PATTERN,
  INLINE_EMAIL_PATTERN,
  INLINE_JWT_PATTERN,
  INLINE_PEM_PRIVATE_KEY_PATTERN,
  INLINE_URL_CREDENTIALS_PATTERN,
  SENSITIVE_QUERY_PARAM_PATTERN,
} from './default-rules';
import { applyRuleMask, DEFAULT_REDACTED_TEXT, maskEmail } from './maskers';
import { createPathMatcher, type PathMatcher } from './path-matcher';
import { createPresetRules } from './presets';
import type {
  KeyMatcher,
  RedactionEvent,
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

function toGlobalRegex(pattern: RegExp): RegExp {
  const flags = pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`;
  return new RegExp(pattern.source, flags);
}

function toNonGlobalRegex(pattern: RegExp): RegExp {
  return pattern.global ? new RegExp(pattern.source, pattern.flags.replace('g', '')) : pattern;
}

interface MutableStats {
  totalFieldsScanned: number;
  redactedCount: number;
  ruleHits: Record<string, number>;
}

/**
 * Reusable, zero-dependency Log Sanitizer supporting key rules, compliance presets,
 * glob path matching, inline secret detection, rich runtime objects, Error sanitization,
 * circular references, and audit hooks.
 */
export class LogSanitizer {
  private readonly replacement: string;
  private readonly emailMask: boolean;
  private readonly includeDefaultRules: boolean;
  private readonly sanitizeStrings: boolean;
  private readonly maxDepth: number;
  private readonly allowKeys: ReadonlyArray<KeyMatcher>;
  private readonly allowPathMatcher: PathMatcher;
  private readonly denyKeys: ReadonlyArray<KeyMatcher>;
  private readonly redactPathMatcher: PathMatcher;
  private readonly customRules: ReadonlyArray<SanitizerRule>;
  private readonly presetRules: ReadonlyArray<SanitizerRule>;
  private readonly rules: ReadonlyArray<SanitizerRule>;
  private readonly hashSecret?: string;
  private readonly onRedact?: (event: RedactionEvent) => void;

  constructor(options: SanitizerOptions = {}) {
    this.replacement = options.replacement ?? DEFAULT_REDACTED_TEXT;
    this.emailMask = options.emailMask ?? true;
    this.includeDefaultRules = options.includeDefaultRules ?? true;
    this.sanitizeStrings = options.sanitizeStrings ?? true;
    this.maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
    this.allowKeys = options.allowKeys ?? [];
    this.allowPathMatcher = createPathMatcher(options.allowPaths ?? []);
    this.denyKeys = options.denyKeys ?? [];
    this.redactPathMatcher = createPathMatcher(options.redactPaths ?? []);
    this.hashSecret = options.hashSecret;
    this.onRedact = options.onRedact;

    this.customRules = options.rules ?? [];
    this.presetRules = options.presets ? createPresetRules(options.presets) : [];
    const defaults = this.includeDefaultRules ? createDefaultRules(this.emailMask) : [];
    // Custom rules run first, then compliance presets, then default rules.
    this.rules = [...this.customRules, ...this.presetRules, ...defaults];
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

  private recordHit(stats: MutableStats, ruleName: string, event: RedactionEvent): void {
    stats.redactedCount += 1;
    stats.ruleHits[ruleName] = (stats.ruleHits[ruleName] ?? 0) + 1;
    this.onRedact?.(event);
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

    if (path && this.allowPathMatcher.matches(path)) {
      return value;
    }

    if (key && matchesKeyPattern(key, this.allowKeys)) {
      return value;
    }

    if (path && this.redactPathMatcher.matches(path)) {
      this.recordHit(stats, 'redact-path', { path, key, ruleName: 'redact-path', mode: 'path' });
      return this.replacement;
    }

    if (key && this.denyKeys.length > 0 && matchesKeyPattern(key, this.denyKeys)) {
      this.recordHit(stats, 'deny-key', { path, key, ruleName: 'deny-key', mode: 'deny-key' });
      return this.replacement;
    }

    const matchedKeyRule = key ? this.findKeyRule(key) : undefined;

    if (value === null || value === undefined) {
      return value;
    }

    if (typeof value === 'string') {
      if (matchedKeyRule) {
        this.recordHit(stats, matchedKeyRule.name, {
          path,
          key,
          ruleName: matchedKeyRule.name,
          mode: matchedKeyRule.mode ?? 'redact',
        });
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
        this.recordHit(stats, matchedKeyRule.name, {
          path,
          key,
          ruleName: matchedKeyRule.name,
          mode: matchedKeyRule.mode ?? 'redact',
        });
        return matchedKeyRule.replacement ?? this.replacement;
      }
      return value;
    }

    if (value instanceof Date) {
      if (matchedKeyRule) {
        this.recordHit(stats, matchedKeyRule.name, {
          path,
          key,
          ruleName: matchedKeyRule.name,
          mode: matchedKeyRule.mode ?? 'redact',
        });
        return this.replacement;
      }
      return new Date(value.getTime());
    }

    if (value instanceof RegExp) {
      if (matchedKeyRule) {
        this.recordHit(stats, matchedKeyRule.name, {
          path,
          key,
          ruleName: matchedKeyRule.name,
          mode: matchedKeyRule.mode ?? 'redact',
        });
        return this.replacement;
      }
      return value.toString();
    }

    if (typeof Buffer !== 'undefined' && Buffer.isBuffer(value)) {
      if (matchedKeyRule) {
        this.recordHit(stats, matchedKeyRule.name, {
          path,
          key,
          ruleName: matchedKeyRule.name,
          mode: matchedKeyRule.mode ?? 'redact',
        });
        return this.replacement;
      }
      return `<Buffer ${value.length} bytes>`;
    }

    if (value instanceof ArrayBuffer) {
      if (matchedKeyRule) {
        this.recordHit(stats, matchedKeyRule.name, {
          path,
          key,
          ruleName: matchedKeyRule.name,
          mode: matchedKeyRule.mode ?? 'redact',
        });
        return this.replacement;
      }
      return `<ArrayBuffer ${value.byteLength} bytes>`;
    }

    if (ArrayBuffer.isView(value)) {
      if (matchedKeyRule) {
        this.recordHit(stats, matchedKeyRule.name, {
          path,
          key,
          ruleName: matchedKeyRule.name,
          mode: matchedKeyRule.mode ?? 'redact',
        });
        return this.replacement;
      }
      return `<${value.constructor.name} ${value.byteLength} bytes>`;
    }

    if (typeof URL !== 'undefined' && value instanceof URL) {
      if (matchedKeyRule) {
        this.recordHit(stats, matchedKeyRule.name, {
          path,
          key,
          ruleName: matchedKeyRule.name,
          mode: matchedKeyRule.mode ?? 'redact',
        });
        return this.replacement;
      }
      return this.scrubStringValue(value.href, key, path, stats);
    }

    if (typeof URLSearchParams !== 'undefined' && value instanceof URLSearchParams) {
      if (matchedKeyRule) {
        this.recordHit(stats, matchedKeyRule.name, {
          path,
          key,
          ruleName: matchedKeyRule.name,
          mode: matchedKeyRule.mode ?? 'redact',
        });
        return this.replacement;
      }
      return this.sanitizeKeyValueEntries(value.entries(), path, depth, seen, stats, true);
    }

    if (typeof Headers !== 'undefined' && value instanceof Headers) {
      if (matchedKeyRule) {
        this.recordHit(stats, matchedKeyRule.name, {
          path,
          key,
          ruleName: matchedKeyRule.name,
          mode: matchedKeyRule.mode ?? 'redact',
        });
        return this.replacement;
      }
      return this.sanitizeKeyValueEntries(value.entries(), path, depth, seen, stats, false);
    }

    if (typeof value === 'object') {
      if (seen.has(value)) {
        return CIRCULAR_LABEL;
      }

      if (matchedKeyRule && !(value instanceof Error)) {
        this.recordHit(stats, matchedKeyRule.name, {
          path,
          key,
          ruleName: matchedKeyRule.name,
          mode: matchedKeyRule.mode ?? 'redact',
        });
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

      if (value instanceof Set) {
        const out: unknown[] = [];
        seen.set(value, out);
        let index = 0;
        for (const item of value) {
          const itemPath = path ? `${path}[${index}]` : `[${index}]`;
          out.push(this.walkValue(item, undefined, itemPath, depth + 1, seen, stats));
          index += 1;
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

  private sanitizeKeyValueEntries(
    entries: IterableIterator<[string, string]>,
    path: string,
    depth: number,
    seen: WeakMap<object, unknown>,
    stats: MutableStats,
    preserveMultiValue: boolean,
  ): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    for (const [entryKey, entryVal] of entries) {
      const childPath = path ? `${path}.${entryKey}` : entryKey;
      const sanitizedVal = this.walkValue(entryVal, entryKey, childPath, depth + 1, seen, stats);
      if (preserveMultiValue && Object.prototype.hasOwnProperty.call(out, entryKey)) {
        const existing = out[entryKey];
        out[entryKey] = Array.isArray(existing) ? [...existing, sanitizedVal] : [existing, sanitizedVal];
      } else {
        out[entryKey] = sanitizedVal;
      }
    }
    return out;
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

  private applyInlineRule(
    text: string,
    rule: SanitizerRule,
    key: string | undefined,
    path: string,
    stats: MutableStats,
  ): string {
    if (!rule.valuePatterns || rule.valuePatterns.length === 0) {
      return text;
    }
    let result = text;
    for (const pattern of rule.valuePatterns) {
      if (!toNonGlobalRegex(pattern).test(result)) continue;
      let hitRecorded = false;
      result = result.replace(toGlobalRegex(pattern), (match) => {
        if (rule.validate && !rule.validate(match)) {
          return match;
        }
        if (!hitRecorded) {
          hitRecorded = true;
          this.recordHit(stats, rule.name, {
            path,
            key,
            ruleName: rule.name,
            mode: rule.mode ?? 'redact',
          });
        }
        return applyRuleMask(
          match,
          rule,
          { key, path, ruleName: rule.name, replacement: this.replacement },
          this.hashSecret,
        );
      });
    }
    return result;
  }

  private scrubStringValue(
    text: string,
    key: string | undefined,
    path: string,
    stats: MutableStats,
  ): string {
    if (!this.sanitizeStrings) return text;

    let result = text;

    // 1. Custom user value-pattern rules run first so they can override built-in scrubbers.
    for (const rule of this.customRules) {
      result = this.applyInlineRule(result, rule, key, path, stats);
    }

    // 2. Built-in inline secret, credential, URL, and email scrubbers
    if (this.includeDefaultRules) {
      if (INLINE_PEM_PRIVATE_KEY_PATTERN.test(result)) {
        this.recordHit(stats, 'inline-pem-key', {
          path,
          key,
          ruleName: 'inline-pem-key',
          mode: 'inline',
        });
        result = result.replace(toGlobalRegex(INLINE_PEM_PRIVATE_KEY_PATTERN), this.replacement);
      }

      if (INLINE_BEARER_PATTERN.test(result)) {
        this.recordHit(stats, 'inline-bearer', {
          path,
          key,
          ruleName: 'inline-bearer',
          mode: 'inline',
        });
        result = result.replace(toGlobalRegex(INLINE_BEARER_PATTERN), `Bearer ${this.replacement}`);
      }

      if (INLINE_BASIC_AUTH_PATTERN.test(result)) {
        this.recordHit(stats, 'inline-basic-auth', {
          path,
          key,
          ruleName: 'inline-basic-auth',
          mode: 'inline',
        });
        result = result.replace(
          toGlobalRegex(INLINE_BASIC_AUTH_PATTERN),
          `Basic ${this.replacement}`,
        );
      }

      if (INLINE_JWT_PATTERN.test(result)) {
        this.recordHit(stats, 'inline-jwt', {
          path,
          key,
          ruleName: 'inline-jwt',
          mode: 'inline',
        });
        result = result.replace(toGlobalRegex(INLINE_JWT_PATTERN), this.replacement);
      }

      for (const pattern of INLINE_API_KEY_PATTERNS) {
        if (pattern.test(result)) {
          this.recordHit(stats, 'inline-api-key', {
            path,
            key,
            ruleName: 'inline-api-key',
            mode: 'inline',
          });
          result = result.replace(toGlobalRegex(pattern), this.replacement);
        }
      }

      if (INLINE_URL_CREDENTIALS_PATTERN.test(result)) {
        this.recordHit(stats, 'url-credentials', {
          path,
          key,
          ruleName: 'url-credentials',
          mode: 'inline',
        });
        result = result.replace(
          toGlobalRegex(INLINE_URL_CREDENTIALS_PATTERN),
          (_, scheme: string, user: string) => `${scheme}${user}:${this.replacement}@`,
        );
      }

      if (SENSITIVE_QUERY_PARAM_PATTERN.test(result)) {
        this.recordHit(stats, 'url-query-secret', {
          path,
          key,
          ruleName: 'url-query-secret',
          mode: 'inline',
        });
        result = result.replace(
          toGlobalRegex(SENSITIVE_QUERY_PARAM_PATTERN),
          (_, prefix: string) => `${prefix}${this.replacement}`,
        );
      }

      if (this.emailMask && INLINE_EMAIL_PATTERN.test(result)) {
        this.recordHit(stats, 'inline-email', {
          path,
          key,
          ruleName: 'inline-email',
          mode: 'email',
        });
        result = result.replace(toGlobalRegex(INLINE_EMAIL_PATTERN), (match) => maskEmail(match));
      }
    }

    // 3. Compliance preset inline rules
    for (const rule of this.presetRules) {
      result = this.applyInlineRule(result, rule, key, path, stats);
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

export type {
  PresetName,
  RedactionEvent,
  SanitizeReport,
  SanitizeStats,
  SanitizeStreamOptions,
  StreamParseMode,
} from './types';
export type { SanitizerOptions, SanitizerRule } from './types';
