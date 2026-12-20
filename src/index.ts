export {
  API_KEY_PATTERNS,
  CARD_KEY_PATTERNS,
  createDefaultRules,
  EMAIL_KEY_PATTERNS,
  INLINE_API_KEY_PATTERNS,
  INLINE_BASIC_AUTH_PATTERN,
  INLINE_BEARER_PATTERN,
  INLINE_EMAIL_PATTERN,
  INLINE_JWT_PATTERN,
  INLINE_PEM_PRIVATE_KEY_PATTERN,
  INLINE_URL_CREDENTIALS_PATTERN,
  PASSWORD_KEY_PATTERNS,
  SENSITIVE_QUERY_PARAM_PATTERN,
  TOKEN_KEY_PATTERNS,
} from './core/default-rules';
export {
  applyRuleMask,
  DEFAULT_REDACTED_TEXT,
  isValidLuhn,
  MASKED_EMAIL_STARS,
  maskEmail,
  maskIpAddress,
  maskLastFour,
  maskPartial,
  maskSha256,
} from './core/maskers';
export { createPathMatcher, type PathMatcher } from './core/path-matcher';
export {
  createPresetRules,
  INLINE_IPV4_PATTERN,
  INLINE_PCI_CARD_PATTERN,
  INLINE_PHONE_PATTERN,
  INLINE_SSN_PATTERN,
  RULE_PRESETS,
} from './core/presets';
export { createSanitizer, LogSanitizer, sanitizeLog, sanitizeString } from './core/sanitizer';
export type {
  KeyMatcher,
  MaskContext,
  MaskMode,
  MaskTransformFn,
  PresetName,
  RedactionEvent,
  SanitizeReport,
  SanitizerOptions,
  SanitizerRule,
  SanitizeStats,
  SanitizeStreamOptions,
  StreamParseMode,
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
  createSanitizeStream,
  sanitizeLine,
  SanitizeTransformStream,
} from './integrations/stream';
export {
  createWinstonFormat,
  createWinstonSanitizer,
  sanitizeWinstonInfo,
  type WinstonFormatFactory,
  type WinstonLogformTransform,
  type WinstonLogInfo,
} from './integrations/winston';
