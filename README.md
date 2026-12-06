<div align="center">

# log-sanitizer-pro

**Zero-dependency Log Sanitizer for Node.js, Pino, and Winston**

Auto-redact Passwords & Tokens · Mask Emails (`u***@example.com`) · Scrub AWS / OpenAI / GitHub / Stripe API Keys · Pino & Winston Ready · Custom Rules

[![npm version](https://img.shields.io/badge/npm-log--sanitizer--pro-10b981?style=flat-square)](https://www.npmjs.com/package/log-sanitizer-pro)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-4f46e5?style=flat-square)](#-features)
[![Node.js](https://img.shields.io/badge/Node.js-18.18%2B-0f172a?style=flat-square)](https://nodejs.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-slate?style=flat-square)](./LICENSE)

</div>

---

## Visual Preview

![Log Sanitizer Before and After + Pino & Winston Setup](./docs/screenshots/log-sanitizer-overview.jpg)

![Built-In Rules, Custom Masking Modes & Vendor Key Detection](./docs/screenshots/log-sanitizer-rules-and-cli.jpg)

---

## Features

- **Passwords, Secrets & Tokens** — Automatically redacts `password`, `pwd`, `secret`, `clientSecret`, `privateKey`, `token`, `accessToken`, `refreshToken`, `authorization`, `cookie`, `pin`, `cvv`.
- **Smart Email Masking** — Masks `user@example.com` into `u***@example.com` (works in both object keys and inline log sentences, configurable via `emailMask`).
- **API Key & JWT Auto-Detection** — Scrubs inline JWTs (`eyJ...`), `Bearer` tokens, AWS (`AKIA...`), OpenAI (`sk-...`), GitHub (`ghp_/github_pat_...`), Stripe (`sk_live_...`), Google (`AIza...`), Slack (`xoxb-...`), and npm (`npm_...`) tokens even inside free-form log strings and URL query params (`?token=...`).
- **Pino & Winston Ready** — Drop-in `createPinoHooks()`, `createPinoFormatters()`, `createPinoSerializers()`, and `createWinstonSanitizer()` with zero peer dependency bloat.
- **Custom Rules & Path Control** — Add `partial`, `last4`, HMAC `hash`, or custom `maskFn` transforms, plus `redactPaths`, `denyKeys`, and `allowKeys`.
- **Immutable, Error-Safe & Circular-Safe** — Never mutates source objects; sanitizes `Error` messages, stacks, `cause`, headers, and circular references safely.

---

## Installation

```bash
npm install log-sanitizer-pro
```

---

## Quick Start

```typescript
import { sanitizeLog } from 'log-sanitizer-pro';

const safe = sanitizeLog({
  email: 'user@example.com',
  password: '123456',
  token: 'secret-token',
});

console.log(safe);
// {
//   email: 'u***@example.com',
//   password: '[REDACTED]',
//   token: '[REDACTED]'
// }
```

---

## Pino Integration

```typescript
import pino from 'pino';
import { createPinoHooks, createPinoSerializers } from 'log-sanitizer-pro';

export const logger = pino({
  hooks: createPinoHooks(),
  serializers: createPinoSerializers(),
});

logger.info({ email: 'user@example.com', password: 'secret' }, 'User signed in');
```

## Winston Integration

```typescript
import winston from 'winston';
import { createWinstonSanitizer } from 'log-sanitizer-pro';

export const logger = winston.createLogger({
  format: winston.format.combine(
    createWinstonSanitizer(),
    winston.format.json(),
  ),
  transports: [new winston.transports.Console()],
});
```

---

## Custom Rules Example

```typescript
import { createSanitizer } from 'log-sanitizer-pro';

const sanitizer = createSanitizer({
  allowKeys: ['tokenType'],          // Keep non-sensitive metadata
  redactPaths: ['user.ssn'],         // Redact exact nested dot paths
  hashSecret: process.env.LOG_SALT,  // Pseudonymize consistently across logs
  rules: [
    { name: 'national-id', keyPatterns: ['nationalId'], mode: 'partial' },
    { name: 'audit-user', keyPatterns: ['customerId'], mode: 'hash' },
    {
      name: 'otp',
      keyPatterns: ['otp'],
      mode: 'custom',
      maskFn: (val) => `OTP(${val.length} digits)`,
    },
  ],
});
```

---

## CLI Usage (Scrub `.log` / NDJSON Files or Stdin)

```bash
npx log-sanitizer-pro app.log > clean.log
cat production.ndjson | npx log-sanitizer-pro --no-email-mask
```

---

## Documentation Guides

- [**Getting Started**](./docs/getting-started.md) — Core API, string/URL scrubbing, `Error` sanitization, audit stats
- [**Pino & Winston Guide**](./docs/pino-and-winston.md) — Hooks, formatters, HTTP `req`/`res`/`err` serializers, Symbol preservation
- [**Custom Rules & Masking Modes**](./docs/custom-rules.md) — `redact`, `email`, `last4`, `partial`, HMAC `hash`, `custom`, `allowKeys`, `redactPaths`

---

## Development

```bash
pnpm install
pnpm run typecheck
pnpm test
pnpm run build
```

## License

MIT © [Reza Salehi](./LICENSE)
