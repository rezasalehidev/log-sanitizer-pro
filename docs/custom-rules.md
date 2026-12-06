# Custom Rules & Masking Modes

![Built-In Rules, Custom Masking Modes & Vendor Key Detection](./screenshots/log-sanitizer-rules-and-cli.jpg)

## Masking Modes

| Mode | Behavior | Example |
| :--- | :--- | :--- |
| `'redact'` | Replaces entire value with `replacement` (`'[REDACTED]'`) | `'123456'` -> `'[REDACTED]'` |
| `'email'` | Keeps first local char + domain | `'user@example.com'` -> `'u***@example.com'` |
| `'last4'` | Keeps last 4 digits cleanly for payment cards | `'4111-1111-1111-9876'` -> `'************9876'` |
| `'partial'` | Keeps 4 prefix & 4 suffix characters | `'001234567890'` -> `'0012****7890'` |
| `'hash'` | Deterministic SHA-256 / HMAC tag (`hashSecret`) | `'cust_88412'` -> `'[REDACTED:3f8b12a9c0]'` |
| `'custom'` | Calls your custom `maskFn(value, ctx)` | `'482910'` -> `'OTP(6 digits)'` |

## Full Custom Configuration Example

```typescript
import { createSanitizer } from 'log-sanitizer-pro';

export const sanitizer = createSanitizer({
  replacement: '***',
  emailMask: true,
  allowKeys: ['passwordUpdatedAt', 'tokenType'],
  denyKeys: ['internalNote'],
  redactPaths: ['request.body.pin', 'user.ssn'],
  hashSecret: process.env.LOG_HASH_SECRET,
  rules: [
    {
      name: 'company-api-key',
      valuePatterns: [/\bCMP_[A-Za-z0-9]{16,}\b/],
      mode: 'partial',
    },
    {
      name: 'custom-phone',
      keyPatterns: ['phone', 'mobile'],
      mode: 'custom',
      maskFn: (val) => `${val.slice(0, 4)}***${val.slice(-2)}`,
    },
  ],
});
```
