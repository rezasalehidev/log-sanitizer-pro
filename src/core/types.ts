export type MaskMode = 'redact' | 'email' | 'partial' | 'last4' | 'hash' | 'custom';

export type PresetName = 'gdpr' | 'pci' | 'hipaa' | 'strict';

export type KeyMatcher = string | RegExp;

export interface MaskContext {
  readonly key?: string;
  readonly path: string;
  readonly ruleName: string;
  readonly replacement: string;
}

export type MaskTransformFn = (value: string, ctx: MaskContext) => string;

export interface SanitizerRule {
  readonly name: string;
  readonly keyPatterns?: ReadonlyArray<KeyMatcher>;
  readonly valuePatterns?: ReadonlyArray<RegExp>;
  readonly validate?: (match: string) => boolean;
  readonly mode?: MaskMode;
  readonly replacement?: string;
  readonly maskFn?: MaskTransformFn;
}

export interface RedactionEvent {
  readonly path: string;
  readonly key?: string;
  readonly ruleName: string;
  readonly mode: MaskMode | 'path' | 'deny-key' | 'inline';
}

export interface SanitizerOptions {
  readonly rules?: ReadonlyArray<SanitizerRule>;
  readonly presets?: ReadonlyArray<PresetName>;
  readonly includeDefaultRules?: boolean;
  readonly replacement?: string;
  readonly emailMask?: boolean;
  readonly allowKeys?: ReadonlyArray<KeyMatcher>;
  readonly allowPaths?: ReadonlyArray<string>;
  readonly denyKeys?: ReadonlyArray<KeyMatcher>;
  readonly redactPaths?: ReadonlyArray<string>;
  readonly sanitizeStrings?: boolean;
  readonly maxDepth?: number;
  readonly hashSecret?: string;
  readonly onRedact?: (event: RedactionEvent) => void;
}

export interface SanitizeStats {
  readonly totalFieldsScanned: number;
  readonly redactedCount: number;
  readonly ruleHits: Readonly<Record<string, number>>;
}

export interface SanitizeReport<T = unknown> {
  readonly data: T;
  readonly stats: SanitizeStats;
}

export type StreamParseMode = 'auto' | 'json' | 'text';

export interface SanitizeStreamOptions extends SanitizerOptions {
  readonly mode?: StreamParseMode;
}
