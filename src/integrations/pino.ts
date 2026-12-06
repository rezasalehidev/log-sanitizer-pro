import { LogSanitizer } from '../core/sanitizer';
import type { SanitizerOptions } from '../core/types';

export interface PinoHooks {
  logMethod(
    this: unknown,
    inputArgs: unknown[],
    method: (...args: unknown[]) => void,
  ): void;
}

export interface PinoFormatters {
  log(obj: Record<string, unknown>): Record<string, unknown>;
}

export interface PinoSerializers {
  req(request: unknown): unknown;
  res(response: unknown): unknown;
  err(error: unknown): unknown;
}

/**
 * Creates a Pino `hooks` object that sanitizes every log argument before formatting.
 * Usage: `pino({ hooks: createPinoHooks() })`
 */
export function createPinoHooks(options: SanitizerOptions = {}): PinoHooks {
  const sanitizer = new LogSanitizer(options);
  return {
    logMethod(inputArgs: unknown[], method: (...args: unknown[]) => void): void {
      const sanitizedArgs = inputArgs.map((arg) => sanitizer.sanitize(arg));
      method.apply(this, sanitizedArgs);
    },
  };
}

/**
 * Creates a Pino `formatters` object that redacts all sensitive log fields.
 * Usage: `pino({ formatters: createPinoFormatters() })`
 */
export function createPinoFormatters(options: SanitizerOptions = {}): PinoFormatters {
  const sanitizer = new LogSanitizer(options);
  return {
    log(obj: Record<string, unknown>): Record<string, unknown> {
      return sanitizer.sanitize(obj);
    },
  };
}

/**
 * Creates Pino `serializers` (`req`, `res`, `err`) that strip auth headers, cookies, and inline secrets.
 * Usage: `pino({ serializers: createPinoSerializers() })`
 */
export function createPinoSerializers(options: SanitizerOptions = {}): PinoSerializers {
  const sanitizer = new LogSanitizer(options);
  return {
    req(request: unknown): unknown {
      return sanitizer.sanitize(request);
    },
    res(response: unknown): unknown {
      return sanitizer.sanitize(response);
    },
    err(error: unknown): unknown {
      return sanitizer.sanitize(error);
    },
  };
}
