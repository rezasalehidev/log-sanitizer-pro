export {
  API_KEY_PATTERNS,
  CARD_KEY_PATTERNS,
  createDefaultRules,
  EMAIL_KEY_PATTERNS,
  INLINE_API_KEY_PATTERNS,
  INLINE_BEARER_PATTERN,
  INLINE_EMAIL_PATTERN,
  INLINE_JWT_PATTERN,
  PASSWORD_KEY_PATTERNS,
  SENSITIVE_QUERY_PARAM_PATTERN,
  TOKEN_KEY_PATTERNS,
} from './core/default-rules';
export {
  applyRuleMask,
  DEFAULT_REDACTED_TEXT,
  MASKED_EMAIL_STARS,
  maskEmail,
  maskLastFour,
  maskPartial,
  maskSha256,
} from './core/maskers';
export { createSanitizer, LogSanitizer, sanitizeLog, sanitizeString } from './core/sanitizer';
export type {
  KeyMatcher,
  MaskContext,
  MaskMode,
  MaskTransformFn,
  SanitizeReport,
  SanitizerOptions,
  SanitizerRule,
  SanitizeStats,
} from './core/types';
export {
  createPinoFormatters,
  createPinoHooks,
  createPinoSerializers,
  type PinoFormatters,
  type PinoHooks,
  type PinoSerializers,
} from './integrations/pino';
export {
  createWinstonFormat,
  createWinstonSanitizer,
  sanitizeWinstonInfo,
  type WinstonFormatFactory,
  type WinstonLogformTransform,
  type WinstonLogInfo,
} from './integrations/winston';
