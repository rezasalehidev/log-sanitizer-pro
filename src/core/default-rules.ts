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

export const INLINE_BASIC_AUTH_PATTERN = /\bBasic\s+[A-Za-z0-9+/=]{8,}\b/i;

export const INLINE_URL_CREDENTIALS_PATTERN =
  /\b([a-z][a-z0-9+.-]*:\/\/)([^:@/\s]*):([^@/\s]+)@/i;

export const INLINE_PEM_PRIVATE_KEY_PATTERN =
  /-----BEGIN (?:[A-Z0-9 ]{1,32} )?PRIVATE KEY-----[\s\S]{1,8192}?-----END (?:[A-Z0-9 ]{1,32} )?PRIVATE KEY-----/;

export const INLINE_API_KEY_PATTERNS: ReadonlyArray<RegExp> = [
  /\bAKIA[0-9A-Z]{16}\b/, // AWS Access Key ID
  /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/, // GitHub Classic Token
  /\bgithub_pat_[A-Za-z0-9_]{22,}\b/, // GitHub Fine-grained PAT
  /\bglpat-[A-Za-z0-9_-]{20,}\b/, // GitLab Personal Access Token
  /\bsk-ant-[A-Za-z0-9_-]{20,}\b/, // Anthropic API Key
  /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/, // OpenAI API Key
  /\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b/, // Stripe Live/Test Key
  /\bAIza[0-9A-Za-z\-_]{35}\b/, // Google API Key
  /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/, // Slack Token
  /\bnpm_[A-Za-z0-9]{20,}\b/, // npm Access Token
  /\bhf_[A-Za-z0-9]{20,}\b/, // HuggingFace Token
  /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/, // SendGrid API Key
];

export const INLINE_EMAIL_PATTERN = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/;

export const SENSITIVE_QUERY_PARAM_PATTERN =
  /([?&](?:token|access_token|refresh_token|api_key|apikey|client_secret|private_key|secret|password|passwd|pwd|auth|sig|signature|session_id|jwt)=)([^&\s#]+)/i;

export function createDefaultRules(emailMask = true): ReadonlyArray<SanitizerRule> {
  const rules: SanitizerRule[] = [
    {
      name: 'password-secret',
      keyPatterns: PASSWORD_KEY_PATTERNS,
      valuePatterns: [INLINE_PEM_PRIVATE_KEY_PATTERN],
      mode: 'redact',
    },
    {
      name: 'token-auth',
      keyPatterns: TOKEN_KEY_PATTERNS,
      valuePatterns: [INLINE_JWT_PATTERN, INLINE_BEARER_PATTERN, INLINE_BASIC_AUTH_PATTERN],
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
