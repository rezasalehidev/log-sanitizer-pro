import { describe, expect, it } from 'vitest';
import { LogSanitizer, sanitizeLog, sanitizeString } from '../src/core/sanitizer';

describe('LogSanitizer core', () => {
  it('redacts passwords and tokens while masking emails without mutating source input', () => {
    const input = {
      email: 'user@example.com',
      password: '123456',
      token: 'secret-token',
      userId: 42,
    };
    const snapshotBefore = { ...input };

    const clean = sanitizeLog(input);

    expect(clean).toEqual({
      email: 'u***@example.com',
      password: '[REDACTED]',
      token: '[REDACTED]',
      userId: 42,
    });
    expect(input).toEqual(snapshotBefore);
  });

  it('scrubs inline API keys, JWTs, Bearer headers, and sensitive URL query params inside strings', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6y';
    const awsKey = 'AKIA1234567890ABCDEF';
    const openaiKey = 'sk-proj-abc1234567890defghijklmn';
    const raw = `Auth failed for user@example.com using Bearer ${jwt} with ${awsKey} and ${openaiKey} at https://api.site.com/cb?token=topsecret123&page=2`;

    const cleaned = sanitizeString(raw);

    expect(cleaned).toContain('u***@example.com');
    expect(cleaned).not.toContain(jwt);
    expect(cleaned).not.toContain(awsKey);
    expect(cleaned).not.toContain(openaiKey);
    expect(cleaned).not.toContain('topsecret123');
    expect(cleaned).toContain('Bearer [REDACTED]');
    expect(cleaned).toContain('?token=[REDACTED]&page=2');
  });

  it('handles nested objects, arrays, Error instances, circular refs, allowKeys, and redactPaths', () => {
    const circular: Record<string, unknown> = { name: 'node', password: 'secret' };
    circular['self'] = circular;

    const err = new Error('Login failed for admin@site.com with Bearer secret_token_123456');
    (err as unknown as Record<string, unknown>)['config'] = {
      headers: { Authorization: 'Bearer top_secret_xyz', 'x-api-key': 'live_key_999' },
    };

    const sanitizer = new LogSanitizer({
      allowKeys: ['tokenType'],
      redactPaths: ['user.ssn'],
    });

    const report = sanitizer.sanitizeWithReport({
      tokenType: 'Bearer',
      user: { ssn: '123-45-6789', name: 'Reza' },
      circular,
      err,
    });

    const data = report.data as Record<string, unknown>;
    expect(data['tokenType']).toBe('Bearer');
    expect((data['user'] as Record<string, unknown>)['ssn']).toBe('[REDACTED]');
    expect((data['circular'] as Record<string, unknown>)['password']).toBe('[REDACTED]');
    expect((data['circular'] as Record<string, unknown>)['self']).toBe('[Circular]');
    expect((data['err'] as Record<string, unknown>)['message']).toContain('a***@site.com');
    expect(
      ((data['err'] as Record<string, Record<string, Record<string, unknown>>>)['config']?.['headers'])?.[
        'Authorization'
      ],
    ).toBe('[REDACTED]');
    expect(report.stats.redactedCount).toBeGreaterThanOrEqual(4);
  });
});
