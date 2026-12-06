import { LogSanitizer } from '../core/sanitizer';
import type { SanitizerOptions } from '../core/types';

export type WinstonLogInfo = Record<string | symbol, unknown>;

export interface WinstonLogformTransform {
  transform(info: WinstonLogInfo, opts?: unknown): WinstonLogInfo;
}

export type WinstonFormatFactory = (
  transform: (info: WinstonLogInfo, opts?: unknown) => WinstonLogInfo | boolean,
) => (opts?: unknown) => WinstonLogformTransform;

/**
 * Sanitizes a Winston `TransformableInfo` object while preserving internal Logform Symbol properties
 * (`Symbol.for('level')`, `Symbol.for('message')`, `Symbol.for('splat')`).
 */
export function sanitizeWinstonInfo(
  info: WinstonLogInfo,
  sanitizer: LogSanitizer,
): WinstonLogInfo {
  const sanitized = sanitizer.sanitize({ ...info }) as WinstonLogInfo;
  for (const sym of Object.getOwnPropertySymbols(info)) {
    const val = info[sym];
    sanitized[sym] = sym === Symbol.for('splat') ? sanitizer.sanitize(val) : val;
  }
  return sanitized;
}

/**
 * Returns a Logform-compatible Winston format instance that masks sensitive fields without
 * requiring `winston` as a hard dependency.
 * Usage: `winston.createLogger({ format: winston.format.combine(createWinstonSanitizer(), winston.format.json()) })`
 */
export function createWinstonSanitizer(
  options: SanitizerOptions = {},
): WinstonLogformTransform {
  const sanitizer = new LogSanitizer(options);
  return {
    transform(info: WinstonLogInfo): WinstonLogInfo {
      return sanitizeWinstonInfo(info, sanitizer);
    },
  };
}

/**
 * Adapts the sanitizer directly into a `winston.format` wrapper when `winston.format` is passed in.
 */
export function createWinstonFormat(
  winstonFormat: WinstonFormatFactory,
  options: SanitizerOptions = {},
): WinstonLogformTransform {
  const sanitizer = new LogSanitizer(options);
  return winstonFormat((info) => sanitizeWinstonInfo(info, sanitizer))();
}
