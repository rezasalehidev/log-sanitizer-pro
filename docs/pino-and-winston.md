# Pino & Winston Integration Guide

## 1. Pino Integration

`log-sanitizer-pro` integrates via Pino's native `hooks`, `formatters`, or `serializers` without requiring `pino` as a dependency:

### Option A: Sanitize All Log Arguments (`createPinoHooks`)

```typescript
import pino from 'pino';
import { createPinoHooks, createPinoSerializers } from 'log-sanitizer-pro';

export const logger = pino({
  hooks: createPinoHooks({
    allowKeys: ['tokenType'],
  }),
  serializers: createPinoSerializers(),
});

logger.info({ email: 'reza@example.com', password: 'secret' }, 'Auth attempt');
```

### Option B: Sanitize Log Object in `formatters`

```typescript
import pino from 'pino';
import { createPinoFormatters } from 'log-sanitizer-pro';

export const logger = pino({
  formatters: createPinoFormatters(),
});
```

---

## 2. Winston Integration

`createWinstonSanitizer()` preserves Winston's internal Logform Symbol properties (`Symbol.for('level')`, `Symbol.for('message')`, `Symbol.for('splat')`) cleanly:

```typescript
import winston from 'winston';
import { createWinstonSanitizer } from 'log-sanitizer-pro';

export const logger = winston.createLogger({
  format: winston.format.combine(
    createWinstonSanitizer({
      redactPaths: ['meta.headers.cookie'],
    }),
    winston.format.timestamp(),
    winston.format.json(),
  ),
  transports: [new winston.transports.Console()],
});
```
