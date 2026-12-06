import { createHash, createHmac } from 'node:crypto';
import type { MaskContext, MaskMode, SanitizerRule } from './types';

export const DEFAULT_REDACTED_TEXT = '[REDACTED]';
export const MASKED_EMAIL_STARS = '***';
const DEFAULT_VISIBLE_PREFIX = 4;
const DEFAULT_VISIBLE_SUFFIX = 4;

export function maskEmail(email: string): string {
  const atIndex = email.indexOf('@');
  if (atIndex <= 0 || atIndex === email.length - 1) {
    return DEFAULT_REDACTED_TEXT;
  }
  const local = email.slice(0, atIndex);
  const domain = email.slice(atIndex + 1);
  return `${local[0] ?? ''}${MASKED_EMAIL_STARS}@${domain}`;
}

export function maskLastFour(value: string): string {
  const digits = value.replace(/\D/g, '');
  if (digits.length < 4) return DEFAULT_REDACTED_TEXT;
  const tail = digits.slice(-4);
  const maskedCount = Math.max(4, digits.length - 4);
  return `${'*'.repeat(maskedCount)}${tail}`;
}

export function maskPartial(
  value: string,
  visibleStart = DEFAULT_VISIBLE_PREFIX,
  visibleEnd = DEFAULT_VISIBLE_SUFFIX,
): string {
  if (value.length <= visibleStart + visibleEnd + 2) {
    return DEFAULT_REDACTED_TEXT;
  }
  const head = value.slice(0, visibleStart);
  const tail = visibleEnd > 0 ? value.slice(-visibleEnd) : '';
  return `${head}****${tail}`;
}

export function maskSha256(value: string, secret?: string): string {
  const digest = secret
    ? createHmac('sha256', secret).update(value).digest('hex').slice(0, 10)
    : createHash('sha256').update(value).digest('hex').slice(0, 10);
  return `[REDACTED:${digest}]`;
}

export function applyRuleMask(
  rawValue: string,
  rule: SanitizerRule,
  ctx: MaskContext,
  hashSecret?: string,
): string {
  const mode: MaskMode = rule.mode ?? 'redact';
  const fallbackReplacement = rule.replacement ?? ctx.replacement;

  switch (mode) {
    case 'custom':
      return rule.maskFn ? rule.maskFn(rawValue, ctx) : fallbackReplacement;
    case 'email':
      return maskEmail(rawValue);
    case 'last4':
      return maskLastFour(rawValue);
    case 'partial':
      return maskPartial(rawValue);
    case 'hash':
      return maskSha256(rawValue, hashSecret);
    case 'redact':
    default:
      return fallbackReplacement;
  }
}
