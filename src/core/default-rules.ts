import type { SanitizerRule } from './types';

export const PASSWORD_KEY_PATTERNS: ReadonlyArray<string | RegExp> = [
  /pass(?:word|wd|phrase)?/i,
  /^(?:pwd|pin|cvv|cvc)$/i,
  /secret/i,
  /private[_-]?key/i,
  /client[_-]?secret/i,
];

export const TOKEN_KEY_PATTERNS: ReadonlyArray<string | RegExp> = [
  /token/i,
  /^authorization$/i,
  /^auth$/i,
  /^bearer$/i,
  /^set-cookie$/i,
  /^cookie$/i,
  /session[_-]?id/i,
  /^jwt$/i,
  /csrf/i,
];

export const API_KEY_PATTERNS: ReadonlyArray<string | RegExp> = [
  /api[_-]?key/i,
  /x-api-key/i,
  /access[_-]?key/i,
  /secret[_-]?key/i,
  /webhook[_-]?secret/i,
];

export const EMAIL_KEY_PATTERNS: ReadonlyArray<string | RegExp> = [/^e?mail$/i, /email$/i];

export const CARD_KEY_PATTERNS: ReadonlyArray<string | RegExp> = [
  /card[_-]?number/i,
  /credit[_-]?card/i,
  /pan$/i,
];

// Pattern matchers for inline value detection (kept non-global so .test() never mutates lastIndex)
export const INLINE_JWT_PATTERN =
  /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/;

export const INLINE_BEARER_PATTERN = /Bearer\s+[A-Za-z0-9._~+/=-]{12,}/i;

export const INLINE_API_KEY_PATTERNS: ReadonlyArray<RegExp> = [
  /\bAKIA[0-9A-Z]{16}\b/, // AWS Access Key ID
  /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/, // GitHub Classic Token
  /\bgithub_pat_[A-Za-z0-9_]{22,}\b/, // GitHub Fine-grained PAT
  /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/, // OpenAI API Key
  /\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b/, // Stripe Live/Test Key
  /\bAIza[0-9A-Za-z\-_]{35}\b/, // Google API Key
  /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/, // Slack Token
  /\bnpm_[A-Za-z0-9]{20,}\b/, // npm Access Token
];

export const INLINE_EMAIL_PATTERN = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/;

export const SENSITIVE_QUERY_PARAM_PATTERN =
  /([?&](?:token|access_token|refresh_token|api_key|apikey|secret|password|auth|sig|signature)=)([^&\s]+)/i;

export function createDefaultRules(emailMask = true): ReadonlyArray<SanitizerRule> {
  const rules: SanitizerRule[] = [
    {
      name: 'password-secret',
      keyPatterns: PASSWORD_KEY_PATTERNS,
      mode: 'redact',
    },
    {
      name: 'token-auth',
      keyPatterns: TOKEN_KEY_PATTERNS,
      valuePatterns: [INLINE_JWT_PATTERN, INLINE_BEARER_PATTERN],
      mode: 'redact',
    },
    {
      name: 'api-key',
      keyPatterns: API_KEY_PATTERNS,
      valuePatterns: INLINE_API_KEY_PATTERNS,
      mode: 'redact',
    },
    {
      name: 'payment-card',
      keyPatterns: CARD_KEY_PATTERNS,
      mode: 'last4',
    },
  ];

  if (emailMask) {
    rules.push({
      name: 'email',
      keyPatterns: EMAIL_KEY_PATTERNS,
      valuePatterns: [INLINE_EMAIL_PATTERN],
      mode: 'email',
    });
  }

  return rules;
}
