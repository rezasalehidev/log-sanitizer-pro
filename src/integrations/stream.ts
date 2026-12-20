import { Transform, type TransformCallback } from 'node:stream';
import { LogSanitizer } from '../core/sanitizer';
import type {
  SanitizeReport,
  SanitizeStats,
  SanitizeStreamOptions,
  StreamParseMode,
} from '../core/types';

function sanitizeLineInternal(
  line: string,
  sanitizer: LogSanitizer,
  mode: StreamParseMode,
): SanitizeReport<string> {
  const trimmed = line.trim();
  if (!trimmed) {
    return {
      data: line,
      stats: { totalFieldsScanned: 0, redactedCount: 0, ruleHits: {} },
    };
  }

  const shouldTryJson =
    mode === 'json' ||
    (mode === 'auto' && (trimmed.startsWith('{') || trimmed.startsWith('[')));

  if (shouldTryJson) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      const report = sanitizer.sanitizeWithReport(parsed);
      return {
        data: JSON.stringify(report.data),
        stats: report.stats,
      };
    } catch {
      // Fall back to plain string scrubbing for malformed or partial JSON log lines.
    }
  }

  const report = sanitizer.sanitizeWithReport(line);
  return {
    data: String(report.data),
    stats: report.stats,
  };
}

/**
 * Sanitizes a single log line (JSON / NDJSON or plain text) and returns the scrubbed string.
 */
export function sanitizeLine(
  line: string,
  sanitizer: LogSanitizer,
  mode: StreamParseMode = 'auto',
): string {
  return sanitizeLineInternal(line, sanitizer, mode).data;
}

/**
 * Node.js `Transform` stream that scrubs NDJSON and plain-text logs line-by-line
 * with constant memory and chunk-boundary buffering.
 */
export class SanitizeTransformStream extends Transform {
  private readonly sanitizer: LogSanitizer;
  private readonly mode: StreamParseMode;
  private remainder = '';
  private totalFieldsScanned = 0;
  private redactedCount = 0;
  private readonly ruleHits: Record<string, number> = {};

  constructor(options: SanitizeStreamOptions = {}) {
    super({ encoding: 'utf8' });
    const { mode = 'auto', ...sanitizerOptions } = options;
    this.mode = mode;
    this.sanitizer = new LogSanitizer(sanitizerOptions);
  }

  getStats(): SanitizeStats {
    return {
      totalFieldsScanned: this.totalFieldsScanned,
      redactedCount: this.redactedCount,
      ruleHits: { ...this.ruleHits },
    };
  }

  private processLine(line: string): string {
    const report = sanitizeLineInternal(line, this.sanitizer, this.mode);
    this.totalFieldsScanned += report.stats.totalFieldsScanned;
    this.redactedCount += report.stats.redactedCount;
    for (const [ruleName, count] of Object.entries(report.stats.ruleHits)) {
      this.ruleHits[ruleName] = (this.ruleHits[ruleName] ?? 0) + count;
    }
    return report.data;
  }

  override _transform(
    chunk: Buffer | string,
    _encoding: BufferEncoding,
    callback: TransformCallback,
  ): void {
    try {
      const text = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);
      const combined = this.remainder + text;
      const lines = combined.split(/\r?\n/);
      this.remainder = lines.pop() ?? '';

      if (lines.length > 0) {
        const sanitizedChunk = lines.map((line) => `${this.processLine(line)}\n`).join('');
        this.push(sanitizedChunk);
      }
      callback();
    } catch (err) {
      callback(err instanceof Error ? err : new Error(String(err)));
    }
  }

  override _flush(callback: TransformCallback): void {
    try {
      if (this.remainder.length > 0) {
        const sanitized = this.processLine(this.remainder);
        this.remainder = '';
        this.push(sanitized);
      }
      callback();
    } catch (err) {
      callback(err instanceof Error ? err : new Error(String(err)));
    }
  }
}

/**
 * Creates a Node.js `Transform` stream for scrubbing NDJSON or plain-text log streams.
 * Usage: `process.stdin.pipe(createSanitizeStream({ presets: ['gdpr'] })).pipe(process.stdout)`
 */
export function createSanitizeStream(
  options: SanitizeStreamOptions = {},
): SanitizeTransformStream {
  return new SanitizeTransformStream(options);
}
