import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { describe, expect, it } from 'vitest';
import { executeCli, parseCliArgs } from '../src/cli';
import {
  createPathMatcher,
  createSanitizeStream,
  createSanitizer,
  type RedactionEvent,
  sanitizeLine,
} from '../src/index';

describe('glob paths, allowPaths, onRedact, rich objects, stream, and CLI', () => {
  it('supports wildcard glob patterns in redactPaths and allowPaths', () => {
    const matcher = createPathMatcher(['users[*].ssn', '**.internalSecret', 'headers.x-*']);
    expect(matcher.matches('users[0].ssn')).toBe(true);
    expect(matcher.matches('users[12].ssn')).toBe(true);
    expect(matcher.matches('users[0].name')).toBe(false);
    expect(matcher.matches('internalSecret')).toBe(true);
    expect(matcher.matches('a.b[0].internalSecret')).toBe(true);
    expect(matcher.matches('headers.x-custom-token')).toBe(true);

    const sanitizer = createSanitizer({
      redactPaths: ['users[*].ssn', '**.internalNote', 'meta.*.secret'],
      allowPaths: ['audit.actor.email', 'users[0].publicTag'],
    });

    const out = sanitizer.sanitize({
      audit: {
        actor: { email: 'auditor@company.com' },
        internalNote: 'hidden',
      },
      users: [
        { ssn: '111-11-1111', email: 'alice@example.com', publicTag: 'vip' },
        { ssn: '222-22-2222', email: 'bob@example.com' },
      ],
      meta: {
        billing: { secret: 'abc' },
      },
    });

    expect(out.audit.actor.email).toBe('auditor@company.com');
    expect(out.audit.internalNote).toBe('[REDACTED]');
    expect(out.users[0]?.ssn).toBe('[REDACTED]');
    expect(out.users[0]?.email).toBe('a***@example.com');
    expect(out.users[1]?.ssn).toBe('[REDACTED]');
    expect(out.meta.billing.secret).toBe('[REDACTED]');
  });

  it('invokes onRedact audit hook without exposing raw secret values', () => {
    const events: RedactionEvent[] = [];
    const sanitizer = createSanitizer({
      redactPaths: ['profile.taxId'],
      denyKeys: ['internalFlag'],
      onRedact: (evt) => events.push(evt),
    });

    sanitizer.sanitize({
      password: 'top-secret-password',
      profile: { taxId: '99-9999' },
      internalFlag: true,
      note: 'Bearer abcdefghijklmnop',
    });

    expect(events).toEqual([
      { path: 'password', key: 'password', ruleName: 'password-secret', mode: 'redact' },
      { path: 'profile.taxId', key: 'taxId', ruleName: 'redact-path', mode: 'path' },
      { path: 'internalFlag', key: 'internalFlag', ruleName: 'deny-key', mode: 'deny-key' },
      { path: 'note', key: 'note', ruleName: 'inline-bearer', mode: 'inline' },
    ]);
  });

  it('sanitizes URL, URLSearchParams, Headers, Set, RegExp, and TypedArrays cleanly', () => {
    const circularSet = new Set<unknown>(['user@example.com']);
    circularSet.add(circularSet);

    const payload = {
      endpoint: new URL('https://svc:myPass@api.example.com/v1/cb?token=secret123&page=2'),
      query: new URLSearchParams([
        ['api_key', 'live_secret'],
        ['tag', 'a'],
        ['tag', 'b'],
      ]),
      headers: new Headers({
        authorization: 'Bearer my_bearer_token_123456',
        'x-api-key': 'secret_api_key',
        'content-type': 'application/json',
      }),
      tags: circularSet,
      pattern: /token=[a-z]+/i,
      rawBuffer: new Uint8Array([1, 2, 3, 4]),
      arrayBuffer: new ArrayBuffer(8),
    };

    const out = createSanitizer().sanitize(payload) as unknown as Record<string, unknown>;

    expect(out['endpoint']).toBe('https://svc:[REDACTED]@api.example.com/v1/cb?token=[REDACTED]&page=2');
    expect(out['query']).toEqual({ api_key: '[REDACTED]', tag: ['a', 'b'] });
    expect(out['headers']).toEqual({
      authorization: '[REDACTED]',
      'x-api-key': '[REDACTED]',
      'content-type': 'application/json',
    });
    expect(out['tags']).toEqual(['u***@example.com', '[Circular]']);
    expect(out['pattern']).toBe('/token=[a-z]+/i');
    expect(out['rawBuffer']).toBe('<Uint8Array 4 bytes>');
    expect(out['arrayBuffer']).toBe('<ArrayBuffer 8 bytes>');
  });

  it('processes chunked NDJSON and plain text via createSanitizeStream and collects stats', async () => {
    const stream = createSanitizeStream({ presets: ['gdpr'] });
    const chunks = [
      '{"email":"alice@example.com","pass',
      'word":"123456","ip":"192.168.1.9"}\nPlain line ',
      'with Bearer super_secret_token_999\n',
      '{"ssn":"123-45-6789"}',
    ];

    const outputChunks: string[] = [];
    await new Promise<void>((resolve, reject) => {
      stream.on('data', (chunk: string | Buffer) => {
        outputChunks.push(typeof chunk === 'string' ? chunk : chunk.toString('utf8'));
      });
      stream.on('end', resolve);
      stream.on('error', reject);
      Readable.from(chunks).pipe(stream);
    });

    const lines = outputChunks.join('').split('\n');
    expect(JSON.parse(lines[0]!)).toEqual({
      email: 'a***@example.com',
      password: '[REDACTED]',
      ip: '192.168.1.***',
    });
    expect(lines[1]).toBe('Plain line with Bearer [REDACTED]');
    expect(JSON.parse(lines[2]!)).toEqual({ ssn: '[REDACTED]' });

    const stats = stream.getStats();
    expect(stats.redactedCount).toBe(5);
    expect(stats.ruleHits['password-secret']).toBe(1);
    expect(stats.ruleHits['gdpr-ssn-national-id']).toBe(1);

    const directSanitizer = createSanitizer();
    expect(sanitizeLine('{"token":"abc"}', directSanitizer, 'json')).toBe('{"token":"[REDACTED]"}');
    expect(sanitizeLine('{"token":"abc"}', directSanitizer, 'text')).toBe('{"token":"abc"}');
  });

  it('parses new CLI flags and writes sanitized file output cleanly', async () => {
    const parsed = parseCliArgs([
      'app.log',
      '--preset',
      'gdpr,pci',
      '--redact-path',
      'users.*.ssn',
      '--allow-key',
      'tokenType',
      '--mode',
      'auto',
      '--replacement',
      '***',
      '--stats',
      '-o',
      'out.log',
    ]);

    expect(parsed).toMatchObject({
      filePath: 'app.log',
      outputPath: 'out.log',
      replacement: '***',
      presets: ['gdpr', 'pci'],
      redactPaths: ['users.*.ssn'],
      allowKeys: ['tokenType'],
      mode: 'auto',
      showStats: true,
    });

    expect(() => parseCliArgs(['--preset', 'unknown'])).toThrow(/Unknown preset/);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'log-sanitizer-pro-'));
    const inputFile = path.join(tmpDir, 'input.ndjson');
    const outputFile = path.join(tmpDir, 'output.ndjson');
    fs.writeFileSync(
      inputFile,
      '{"email":"test@site.com","password":"secret","users":[{"ssn":"111-11-1111"}]}\n',
      'utf8',
    );

    try {
      await executeCli([inputFile, '--redact-path', 'users.*.ssn', '-o', outputFile]);
      const result = fs.readFileSync(outputFile, 'utf8').trim();
      expect(JSON.parse(result)).toEqual({
        email: 't***@site.com',
        password: '[REDACTED]',
        users: [{ ssn: '[REDACTED]' }],
      });
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
