# Getting Started

## 1. Install

```bash
npm install log-sanitizer-pro
```

## 2. Sanitize Objects, Errors & Strings

```typescript
import { sanitizeLog, sanitizeString, LogSanitizer } from 'log-sanitizer-pro';

// Objects & nested arrays
const cleanObj = sanitizeLog({
  email: 'user@example.com',
  password: '123456',
  token: 'secret-token',
});

// Plain log lines & URL query secrets
const cleanLine = sanitizeString(
  'GET https://api.app.com/auth?token=abc123&page=1 failed for user@example.com',
);
// "GET https://api.app.com/auth?token=[REDACTED]&page=1 failed for u***@example.com"
```

## 3. Error & Stack Trace Redaction

If an HTTP client error attaches Axios/Fetch `config.headers.Authorization` or includes tokens inside `err.message`, `sanitizeLog(err)` cleans `message`, `stack`, `cause`, and custom attached objects safely without throwing on circular references:

```typescript
const cleanError = sanitizeLog(err);
```

## 4. Redaction Audit Stats (`sanitizeWithReport`)

```typescript
const sanitizer = new LogSanitizer();
const { data, stats } = sanitizer.sanitizeWithReport(payload);
console.log(stats);
// { totalFieldsScanned: 12, redactedCount: 3, ruleHits: { 'password-secret': 1, 'token-auth': 1, email: 1 } }
```
