import { isValidLuhn, maskIpAddress } from './maskers';
import type { PresetName, SanitizerRule } from './types';

export const INLINE_SSN_PATTERN = /\b\d{3}-\d{2}-\d{4}\b/;
export const INLINE_PHONE_PATTERN =
  /(?:\+\d{1,3}[-.\s])?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/;
export const INLINE_IPV4_PATTERN =
  /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/;
export const INLINE_PCI_CARD_PATTERN = /\b(?:\d{4}[ -]?){3}\d{1,4}\b|\b\d{13,19}\b/;

const GDPR_RULES: ReadonlyArray<SanitizerRule> = [
  {
    name: 'gdpr-ssn-national-id',
    keyPatterns: [
      /^ssn$/i,
      /social[_-]?security/i,
      /national[_-]?id/i,
      /tax[_-]?id/i,
      /^passport(?:number)?$/i,
      /driver[_-]?license/i,
    ],
    valuePatterns: [INLINE_SSN_PATTERN],
    mode: 'redact',
  },
  {
    name: 'gdpr-phone',
    keyPatterns: [/^phone(?:number)?$/i, /^mobile(?:number)?$/i, /^telephone$/i, /^tel$/i],
    valuePatterns: [INLINE_PHONE_PATTERN],
    mode: 'last4',
  },
  {
    name: 'gdpr-ip-address',
    keyPatterns: [
      /^ip(?:address)?$/i,
      /^client[_-]?ip$/i,
      /^remote[_-]?addr(?:ess)?$/i,
      /^x-forwarded-for$/i,
    ],
    valuePatterns: [INLINE_IPV4_PATTERN],
    mode: 'custom',
    maskFn: (value) => maskIpAddress(value),
  },
  {
    name: 'gdpr-personal-info',
    keyPatterns: [
      /^(?:street|home)[_-]?address$/i,
      /^(?:address|postal[_-]?code|zip[_-]?code)$/i,
      /^(?:dob|date[_-]?of[_-]?birth|birth[_-]?date)$/i,
    ],
    mode: 'redact',
  },
];

const PCI_RULES: ReadonlyArray<SanitizerRule> = [
  {
    name: 'pci-card-pan',
    keyPatterns: [/card[_-]?number/i, /credit[_-]?card/i, /^pan$/i, /^cc[_-]?num(?:ber)?$/i],
    valuePatterns: [INLINE_PCI_CARD_PATTERN],
    validate: isValidLuhn,
    mode: 'last4',
  },
  {
    name: 'pci-sensitive-auth',
    keyPatterns: [
      /^cvv2?$/i,
      /^cvc2?$/i,
      /^cid$/i,
      /card[_-]?(?:expiry|expiration|exp)/i,
      /track[_-]?(?:1|2|data)/i,
      /^iban$/i,
      /routing[_-]?number/i,
      /bank[_-]?account/i,
    ],
    mode: 'redact',
  },
];

const HIPAA_RULES: ReadonlyArray<SanitizerRule> = [
  {
    name: 'hipaa-phi',
    keyPatterns: [
      /^mrn$/i,
      /medical[_-]?record/i,
      /patient[_-]?(?:id|name)/i,
      /^diagnosis$/i,
      /^prescription$/i,
      /^medication$/i,
      /insurance[_-]?id/i,
      /health[_-]?plan/i,
      /^npi$/i,
      /^(?:dob|date[_-]?of[_-]?birth|birth[_-]?date)$/i,
    ],
    mode: 'redact',
  },
  {
    name: 'hipaa-ssn',
    keyPatterns: [/^ssn$/i, /social[_-]?security/i],
    valuePatterns: [INLINE_SSN_PATTERN],
    mode: 'redact',
  },
];

export const RULE_PRESETS: Readonly<Record<Exclude<PresetName, 'strict'>, ReadonlyArray<SanitizerRule>>> = {
  gdpr: GDPR_RULES,
  pci: PCI_RULES,
  hipaa: HIPAA_RULES,
};

/**
 * Resolves one or more compliance preset names (`gdpr`, `pci`, `hipaa`, `strict`)
 * into a deduplicated array of SanitizerRule objects.
 */
export function createPresetRules(
  presets: ReadonlyArray<PresetName>,
): ReadonlyArray<SanitizerRule> {
  const expanded: PresetName[] = [];
  for (const preset of presets) {
    if (preset === 'strict') {
      expanded.push('gdpr', 'pci', 'hipaa');
    } else {
      expanded.push(preset);
    }
  }

  const seenNames = new Set<string>();
  const resolved: SanitizerRule[] = [];
  for (const name of expanded) {
    if (name === 'strict') continue;
    const rules = RULE_PRESETS[name];
    for (const rule of rules) {
      if (!seenNames.has(rule.name)) {
        seenNames.add(rule.name);
        resolved.push(rule);
      }
    }
  }
  return resolved;
}
