import { describe, expect, it } from 'vitest';
import {
  createPresetRules,
  createSanitizer,
  isValidLuhn,
  maskIpAddress,
  sanitizeLog,
  sanitizeString,
} from '../src/index';

describe('compliance presets & expanded secret detection', () => {
  it('masks IPv4, IPv6, phones, SSNs, and personal info under gdpr preset', () => {
    const sanitizer = createSanitizer({ presets: ['gdpr'] });

    const out = sanitizer.sanitize({
      ipAddress: '192.168.10.42',
      phone: '+1-555-234-5678',
      ssn: '123-45-6789',
      postalCode: '90210',
      note: 'User connected from 10.0.4.99, call (415) 890-1234, SSN 987-65-4321',
    });

    expect(out.ipAddress).toBe('192.168.10.***');
    expect(out.phone).toBe('*******5678');
    expect(out.ssn).toBe('[REDACTED]');
    expect(out.postalCode).toBe('[REDACTED]');
    expect(out.note).toContain('10.0.4.***');
    expect(out.note).toContain('******1234');
    expect(out.note).not.toContain('987-65-4321');
    expect(maskIpAddress('2001:0db8:85a3:0000:0000:8a2e:0370:7334')).toBe('2001:0db8:****');
    expect(maskIpAddress('invalid-ip')).toBe('[REDACTED]');
  });

  it('validates Luhn checksums for inline cards under pci preset without false positives', () => {
    expect(isValidLuhn('4111-1111-1111-1111')).toBe(true);
    expect(isValidLuhn('4111-1111-1111-1112')).toBe(false);
    expect(isValidLuhn('0000000000000000')).toBe(false);

    const sanitizer = createSanitizer({ presets: ['pci'] });
    const out = sanitizer.sanitize({
      cvv: '842',
      iban: 'DE89370400440532013000',
      requestId: '1700000000000123', // non-Luhn 16-digit ID
      message: 'Charged 4111-1111-1111-1111 for trace 1700000000000123',
    });

    expect(out.cvv).toBe('[REDACTED]');
    expect(out.iban).toBe('[REDACTED]');
    expect(out.requestId).toBe('1700000000000123');
    expect(out.message).toBe('Charged ************1111 for trace 1700000000000123');
  });

  it('supports hipaa and strict presets without duplicate rules', () => {
    const strictRules = createPresetRules(['strict', 'gdpr']);
    const names = strictRules.map((r) => r.name);
    expect(new Set(names).size).toBe(names.length);

    const hipaaOut = sanitizeLog(
      {
        patientName: 'Jane Doe',
        mrn: 'MRN-88412',
        diagnosis: 'Hypertension',
        ssn: '123-45-6789',
        safeCode: 'OK',
      },
      { presets: ['hipaa'] },
    );

    expect(hipaaOut.patientName).toBe('[REDACTED]');
    expect(hipaaOut.mrn).toBe('[REDACTED]');
    expect(hipaaOut.diagnosis).toBe('[REDACTED]');
    expect(hipaaOut.ssn).toBe('[REDACTED]');
    expect(hipaaOut.safeCode).toBe('OK');

    const strictOut = sanitizeLog(
      {
        mrn: 'MRN-1',
        cvv: '123',
        ip: '172.16.0.9',
      },
      { presets: ['strict'] },
    );
    expect(strictOut.mrn).toBe('[REDACTED]');
    expect(strictOut.cvv).toBe('[REDACTED]');
    expect(strictOut.ip).toBe('172.16.0.***');
  });

  it('scrubs URL userinfo credentials, Basic auth, PEM keys, and new vendor API keys', () => {
    const pem =
      '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890\n-----END RSA PRIVATE KEY-----';
    const raw = [
      'DB: postgres://admin:s3cr3tPass@db.internal:5432/prod',
      'Redis: redis://:redisPass@cache.local:6379',
      'Auth: Basic dXNlcjpwYXNzd29yZA==',
      `Key: ${pem}`,
      'Anthropic: sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456',
      'GitLab: glpat-abcdef1234567890abcdef',
      'HF: hf_abcdefghijklmnopqrstuvwxyz1234',
      'SendGrid: SG.abcdefghijklmnop1234.qrstuvwxyz5678901234',
      'URL: https://app.test/oauth?client_secret=supersecret&state=ok#frag',
    ].join(' | ');

    const cleaned = sanitizeString(raw);

    expect(cleaned).toContain('postgres://admin:[REDACTED]@db.internal:5432/prod');
    expect(cleaned).toContain('redis://:[REDACTED]@cache.local:6379');
    expect(cleaned).toContain('Basic [REDACTED]');
    expect(cleaned).not.toContain('MIIEowIBAAKCAQEA1234567890');
    expect(cleaned).not.toContain('sk-ant-api03');
    expect(cleaned).not.toContain('glpat-abcdef');
    expect(cleaned).not.toContain('hf_abcdef');
    expect(cleaned).not.toContain('SG.abcdefghijklmnop1234');
    expect(cleaned).toContain('?client_secret=[REDACTED]&state=ok#frag');
  });

  it('preserves surrounding text on inline custom partial rules and respects includeDefaultRules: false', () => {
    const customOnly = createSanitizer({
      includeDefaultRules: false,
      rules: [
        {
          name: 'company-key',
          valuePatterns: [/\bCMP_[A-Za-z0-9]{16,}\b/],
          mode: 'partial',
        },
      ],
    });

    const out = customOnly.sanitize({
      password: 'not-redacted-when-defaults-disabled',
      log: 'Calling endpoint with CMP_1234567890abcdef and user@example.com',
    });

    expect(out.password).toBe('not-redacted-when-defaults-disabled');
    expect(out.log).toBe('Calling endpoint with CMP_****cdef and user@example.com');
  });
});
