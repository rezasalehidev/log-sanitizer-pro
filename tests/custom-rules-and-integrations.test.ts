import { describe, expect, it, vi } from 'vitest';
import { createSanitizer } from '../src/core/sanitizer';
import {
  createPinoFormatters,
  createPinoHooks,
  createPinoSerializers,
} from '../src/integrations/pino';
import { createWinstonSanitizer } from '../src/integrations/winston';

describe('custom rules, Pino & Winston integrations', () => {
  it('supports custom rules (partial, last4, hash, and custom transform callbacks)', () => {
    const sanitizer = createSanitizer({
      hashSecret: 'audit-salt',
      rules: [
        {
          name: 'national-id',
          keyPatterns: ['nationalId'],
          mode: 'partial',
        },
        {
          name: 'audit-user',
          keyPatterns: ['internalId'],
          mode: 'hash',
        },
        {
          name: 'otp-prefix',
          keyPatterns: ['otp'],
          mode: 'custom',
          maskFn: (val) => `OTP(${val.length} digits)`,
        },
      ],
    });

    const out = sanitizer.sanitize({
      nationalId: '001234567890',
      internalId: 'user-99',
      otp: '482910',
      cardNumber: '4111-1111-1111-9876',
    });

    expect(out.nationalId).toBe('0012****7890');
    expect(out.internalId).toMatch(/^\[REDACTED:[a-f0-9]{10}\]$/);
    expect(out.otp).toBe('OTP(6 digits)');
    expect(out.cardNumber).toBe('************9876');
  });

  it('integrates seamlessly with Pino hooks, formatters, and serializers', () => {
    const hooks = createPinoHooks();
    const formatters = createPinoFormatters();
    const serializers = createPinoSerializers();

    const underlyingLog = vi.fn();
    hooks.logMethod.call(
      null,
      [{ email: 'reza@dev.io', password: '123', apiKey: 'sk_live_secret1234567890' }, 'User login'],
      underlyingLog,
    );

    expect(underlyingLog).toHaveBeenCalledWith(
      {
        email: 'r***@dev.io',
        password: '[REDACTED]',
        apiKey: '[REDACTED]',
      },
      'User login',
    );

    expect(formatters.log({ token: 'abc', safe: true })).toEqual({
      token: '[REDACTED]',
      safe: true,
    });

    expect(
      serializers.req({
        method: 'POST',
        headers: { authorization: 'Bearer hidden', host: 'api.local' },
      }),
    ).toEqual({
      method: 'POST',
      headers: { authorization: '[REDACTED]', host: 'api.local' },
    });
  });

  it('integrates with Winston while preserving Logform Symbol keys', () => {
    const LEVEL = Symbol.for('level');
    const SPLAT = Symbol.for('splat');
    const fmt = createWinstonSanitizer();

    const info = fmt.transform({
      level: 'info',
      message: 'Login user@example.com',
      password: '123',
      token: 'secret-tok',
      [LEVEL]: 'info',
      [SPLAT]: [{ apiKey: 'key-123' }],
    });

    expect(info['message']).toBe('Login u***@example.com');
    expect(info['password']).toBe('[REDACTED]');
    expect(info['token']).toBe('[REDACTED]');
    expect(info[LEVEL]).toBe('info');
    expect(info[SPLAT]).toEqual([{ apiKey: '[REDACTED]' }]);
  });
});
