/**
 * NexusClaw Deterministic Checksum PII Engine
 * Zero external dependencies (Node.js built-in node:crypto only).
 *
 * Supported entities (9):
 *   CN_ID, CN_PHONE, BANK_CARD, IBAN, US_SSN, EMAIL, JP_MYNUMBER, TW_ID, DE_STEUER_ID
 *
 * Key properties:
 *   - Unicode ZWSP / BiDi / Fullwidth evasion normalization with exact original-span mapping
 *   - Industrial BOM/SKU/Part/Serial hard-negative preservation anchored with leading \b
 *     so "SSN: 123-45-6789" is NEVER suppressed by the "SN" serial-number prefix rule
 *   - Ephemeral HMAC-SHA256 typed vault tokens: [<ENTITY_TYPE>_<8hex>]
 *   - Role-based unmasking / masking / tokenized resolution with audit receipt hashes
 */

import { createHmac, randomBytes, createHash } from 'node:crypto';

export const SUPPORTED_ENTITIES = Object.freeze([
  'CN_ID',
  'CN_PHONE',
  'BANK_CARD',
  'IBAN',
  'US_SSN',
  'EMAIL',
  'JP_MYNUMBER',
  'TW_ID',
  'DE_STEUER_ID',
]);

export const ENTITY_TOKEN_REGEX =
  /\[(?:CN_ID|CN_PHONE|BANK_CARD|IBAN|US_SSN|EMAIL|JP_MYNUMBER|TW_ID|DE_STEUER_ID)_[0-9a-f]{8}\]/g;

// Invisible / BiDi / soft-hyphen evasion characters stripped during normalized scanning
const STRIP_CHAR_RE = /[\u00AD\u061C\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/;

// Unicode dash homoglyphs mapped to ASCII '-'
const DASH_HOMOGLYPH_RE = /[\u2010-\u2015\u2212\uFE58\uFE63\uFF0D]/;

// Leading \b ensures "SSN: " is NEVER matched by "SN" (since 'S' precedes 'SN' with no word boundary!)
const BOM_SKU_PREFIX_RE =
  /\b(?:BOM|SKU|PN|SN|S\/N|PART(?:[-_\s]*(?:NO\.?|NUM|CODE|ID))?|MODEL|MAT(?:_?CODE|ERIAL)?|BATCH|LOT|ITEM(?:[-_\s]*CODE)?|ORDER|PO|WO|INV(?:OICE)?|REF|DRAWING|DWG|SPEC|CAD|ERP|MES|ASSET|TAG|BARCODE|EAN|UPC|GTIN)[-_:#/\s]{1,4}(?:[A-Z]{1,6}[-_/])?(?:\d{2,4}[-_/])?$/i;

const BOM_SKU_SUFFIX_RE = /^-(?:REV\w*|V\d+|BOM|SKU|MM|CM|KG|PCS|UNIT)\b/i;

const DE_TAX_CONTEXT_RE = /\b(?:Steuer[-_\s]*ID|Steuerliche\s+IdNr\.?|IdNr\.?|SteuerID|DE[-_\s]*TIN)\s*[:#-]?\s*$/i;

const CN_PROVINCES = new Set([
  11, 12, 13, 14, 15, 21, 22, 23, 31, 32, 33, 34, 35, 36, 37,
  41, 42, 43, 44, 45, 46, 50, 51, 52, 53, 54, 61, 62, 63, 64, 65,
  71, 81, 82, 91,
]);

const CN_ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
const CN_ID_CHECK_DIGITS = '10X98765432';

const JP_MYNUMBER_WEIGHTS = [6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2];

const TW_LETTER_MAP = {
  A: 10, B: 11, C: 12, D: 13, E: 14, F: 15, G: 16, H: 17, I: 34,
  J: 18, K: 19, L: 20, M: 21, N: 22, O: 35, P: 23, Q: 24, R: 25,
  S: 26, T: 27, U: 28, V: 29, W: 32, X: 30, Y: 31, Z: 33,
};

const IBAN_LENGTHS = {
  AT: 20, BE: 16, BG: 22, CH: 21, CY: 28, CZ: 24, DE: 22, DK: 18,
  EE: 20, ES: 24, FI: 18, FR: 27, GB: 22, GR: 27, HR: 21, HU: 28,
  IE: 22, IS: 26, IT: 27, LI: 21, LT: 20, LU: 20, LV: 21, MC: 27,
  MT: 31, NL: 18, NO: 15, PL: 28, PT: 25, RO: 24, SE: 24, SI: 19,
  SK: 24, SM: 27, TR: 26, AE: 23, SA: 24, SG: 20,
};

/**
 * Normalize Unicode evasion characters (ZWSP, BiDi overrides, fullwidth ASCII, dash homoglyphs)
 * while maintaining an exact normalized-index -> original-index map.
 */
export function normalizeWithMap(text) {
  let normalized = '';
  const origIdx = [];
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (STRIP_CHAR_RE.test(ch)) {
      continue;
    }
    const code = ch.charCodeAt(0);
    let out = ch;
    if (code >= 0xff01 && code <= 0xff5e) {
      out = String.fromCharCode(code - 0xfee0);
    } else if (code === 0x3000) {
      out = ' ';
    } else if (DASH_HOMOGLYPH_RE.test(ch)) {
      out = '-';
    }
    normalized += out;
    origIdx.push(i);
  }
  return { normalized, origIdx };
}

export function isValidCnId(raw) {
  const s = raw.toUpperCase();
  if (!/^[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dX]$/.test(s)) {
    return false;
  }
  const prov = Number(s.slice(0, 2));
  if (!CN_PROVINCES.has(prov)) return false;

  const year = Number(s.slice(6, 10));
  const month = Number(s.slice(10, 12));
  const day = Number(s.slice(12, 14));
  const dt = new Date(Date.UTC(year, month - 1, day));
  if (
    dt.getUTCFullYear() !== year ||
    dt.getUTCMonth() + 1 !== month ||
    dt.getUTCDate() !== day
  ) {
    return false;
  }

  let sum = 0;
  for (let i = 0; i < 17; i++) {
    sum += Number(s[i]) * CN_ID_WEIGHTS[i];
  }
  return CN_ID_CHECK_DIGITS[sum % 11] === s[17];
}

export function isValidCnPhone(raw) {
  return /^1[3-9]\d{9}$/.test(raw);
}

export function isValidLuhnBankCard(raw) {
  const digits = raw.replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(digits)) return false;
  if (/^(\d)\1+$/.test(digits)) return false;

  // Validate major payment network IIN prefixes to minimize non-card false positives
  const p2 = Number(digits.slice(0, 2));
  const p4 = Number(digits.slice(0, 4));
  const validIin =
    digits[0] === '4' || // Visa
    (p2 >= 51 && p2 <= 55) || // MasterCard
    (p4 >= 2221 && p4 <= 2720) || // MasterCard 2-series
    p2 === 62 || // UnionPay
    p2 === 34 || p2 === 37 || // Amex
    p4 === 6011 || p2 === 65 || // Discover
    (p4 >= 3528 && p4 <= 3589) || // JCB
    (p2 === 36 || p2 === 38 || (Number(digits.slice(0, 3)) >= 300 && Number(digits.slice(0, 3)) <= 305)); // Diners
  if (!validIin) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export function isValidIban(raw) {
  const compact = raw.replace(/\s+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(compact)) return false;
  const cc = compact.slice(0, 2);
  if (Object.prototype.hasOwnProperty.call(IBAN_LENGTHS, cc)) {
    if (compact.length !== IBAN_LENGTHS[cc]) return false;
  } else if (compact.length < 15 || compact.length > 34) {
    return false;
  }

  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const val = code - 55; // A=10 .. Z=35
      remainder = (remainder * 100 + val) % 97;
    } else {
      return false;
    }
  }
  return remainder === 1;
}

export function isValidUsSsn(raw) {
  const m = /^(\d{3})-(\d{2})-(\d{4})$/.exec(raw);
  if (!m) return false;
  const area = Number(m[1]);
  const group = Number(m[2]);
  const serial = Number(m[3]);
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0 || serial === 0) return false;
  return true;
}

export function isValidEmail(raw) {
  return /^[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/.test(raw) && !raw.includes('..');
}

export function isValidJpMyNumber(raw) {
  if (!/^\d{12}$/.test(raw)) return false;
  if (/^(\d)\1+$/.test(raw)) return false;
  let sum = 0;
  for (let i = 0; i < 11; i++) {
    sum += (raw.charCodeAt(i) - 48) * JP_MYNUMBER_WEIGHTS[i];
  }
  const rem = sum % 11;
  const check = rem <= 1 ? 0 : 11 - rem;
  return check === raw.charCodeAt(11) - 48;
}

export function isValidTwId(raw) {
  const s = raw.toUpperCase();
  if (!/^[A-Z][1289]\d{8}$/.test(s)) return false;
  const code = TW_LETTER_MAP[s[0]];
  if (!code) return false;
  const n1 = Math.floor(code / 10);
  const n2 = code % 10;
  const weights = [8, 7, 6, 5, 4, 3, 2, 1, 1];
  let sum = n1 + n2 * 9;
  for (let i = 0; i < 9; i++) {
    sum += (s.charCodeAt(i + 1) - 48) * weights[i];
  }
  return sum % 10 === 0;
}

export function isValidDeSteuerId(raw) {
  if (!/^[1-9]\d{10}$/.test(raw)) return false;
  // BZSt frequency rule on first 10 digits:
  // Either 9 distinct digits (one appears twice) or 8 distinct digits (one appears 3 times, not 3 in a row)
  const counts = new Map();
  for (let i = 0; i < 10; i++) {
    const ch = raw[i];
    counts.set(ch, (counts.get(ch) || 0) + 1);
    if (i >= 2 && raw[i] === raw[i - 1] && raw[i] === raw[i - 2]) {
      return false;
    }
  }
  const freqValues = [...counts.values()].sort((a, b) => b - a);
  const validFreq =
    (counts.size === 9 && freqValues[0] === 2) ||
    (counts.size === 8 && freqValues[0] === 3 && freqValues[1] === 1);
  if (!validFreq) return false;

  // ISO 7064 Mod 11, 10 check digit
  let product = 10;
  for (let i = 0; i < 10; i++) {
    let sum = ((raw.charCodeAt(i) - 48) + product) % 10;
    if (sum === 0) sum = 10;
    product = (2 * sum) % 11;
  }
  const check = (11 - product) % 10;
  return check === raw.charCodeAt(10) - 48;
}

/**
 * Mask a raw PII value according to entity type for frontline_agent / regional_manager roles.
 */
export function maskPiiValue(entityType, rawValue) {
  const clean = rawValue.trim();
  switch (entityType) {
    case 'CN_PHONE': {
      const d = clean.replace(/\D/g, '');
      return d.length === 11 ? `${d.slice(0, 3)}****${d.slice(7)}` : '***********';
    }
    case 'CN_ID': {
      const s = clean.replace(/[^0-9A-Za-z]/g, '');
      return s.length === 18 ? `${s.slice(0, 6)}********${s.slice(14)}` : '******************';
    }
    case 'BANK_CARD': {
      const d = clean.replace(/\D/g, '');
      return d.length >= 8 ? `${d.slice(0, 4)}${'*'.repeat(d.length - 8)}${d.slice(-4)}` : '****';
    }
    case 'IBAN': {
      const s = clean.replace(/\s+/g, '');
      return s.length >= 8 ? `${s.slice(0, 4)}${'*'.repeat(s.length - 8)}${s.slice(-4)}` : '****';
    }
    case 'US_SSN': {
      const d = clean.replace(/\D/g, '');
      return d.length === 9 ? `***-**-${d.slice(5)}` : '***-**-****';
    }
    case 'EMAIL': {
      const atIdx = clean.indexOf('@');
      if (atIdx <= 0) return '***@***';
      const local = clean.slice(0, atIdx);
      const domain = clean.slice(atIdx + 1);
      const prefix = local.length > 2 ? local.slice(0, 2) : local.slice(0, 1);
      return `${prefix}***@${domain}`;
    }
    case 'JP_MYNUMBER': {
      const d = clean.replace(/\D/g, '');
      return d.length === 12 ? `********${d.slice(8)}` : '************';
    }
    case 'TW_ID': {
      const s = clean.replace(/[^0-9A-Za-z]/g, '');
      return s.length === 10 ? `${s.slice(0, 2)}*****${s.slice(7)}` : '**********';
    }
    case 'DE_STEUER_ID': {
      const d = clean.replace(/\D/g, '');
      return d.length === 11 ? `${d.slice(0, 2)}******${d.slice(8)}` : '***********';
    }
    default:
      return '****';
  }
}

function isBomSkuHardNegative(normalized, start, end, entityType) {
  if (entityType === 'EMAIL') return false;
  const prefix = normalized.slice(Math.max(0, start - 36), start);
  if (BOM_SKU_PREFIX_RE.test(prefix)) {
    return true;
  }
  const suffix = normalized.slice(end, Math.min(normalized.length, end + 16));
  if (BOM_SKU_SUFFIX_RE.test(suffix)) {
    return true;
  }
  return false;
}

const MATCHER_SPECS = [
  {
    type: 'EMAIL',
    regex: /\b[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+\b/g,
    validate: (raw) => isValidEmail(raw),
  },
  {
    type: 'IBAN',
    regex: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g,
    validate: (raw) => isValidIban(raw),
  },
  {
    type: 'CN_ID',
    regex: /(?<![0-9A-Za-z])[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?![0-9A-Za-z])/g,
    validate: (raw) => isValidCnId(raw),
  },
  {
    type: 'US_SSN',
    regex: /(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)/g,
    validate: (raw) => isValidUsSsn(raw),
  },
  {
    type: 'TW_ID',
    regex: /(?<![0-9A-Za-z])[A-Z][1289]\d{8}(?![0-9A-Za-z])/g,
    validate: (raw) => isValidTwId(raw),
  },
  {
    type: 'BANK_CARD',
    regex: /(?<!\d)(?:\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{3,7}|\d{4}[ -]?\d{6}[ -]?\d{5}|\d{13,19})(?!\d)/g,
    validate: (raw) => isValidLuhnBankCard(raw),
  },
  {
    type: 'JP_MYNUMBER',
    regex: /(?<!\d)\d{12}(?!\d)/g,
    validate: (raw) => isValidJpMyNumber(raw),
  },
  {
    type: 'DE_STEUER_ID',
    regex: /(?<!\d)[1-9]\d{10}(?!\d)/g,
    validate: (raw, normalized, start) => {
      if (!isValidDeSteuerId(raw)) return false;
      // Avoid hijacking CN mobile numbers unless explicit German tax context is present
      if (isValidCnPhone(raw)) {
        const prefix = normalized.slice(Math.max(0, start - 24), start);
        return DE_TAX_CONTEXT_RE.test(prefix);
      }
      return true;
    },
  },
  {
    type: 'CN_PHONE',
    regex: /(?<!\d)1[3-9]\d{9}(?!\d)/g,
    validate: (raw) => isValidCnPhone(raw),
  },
];

/**
 * Per-request ephemeral PII tokenization vault.
 * Guarantees identical raw PII within one request maps to the same typed vault token,
 * never leaks raw PII upstream, and resolves tokens strictly per role policy.
 */
export class PiiVault {
  constructor(options = {}) {
    this.secretKey = options.secretKey || randomBytes(16);
    this.enabledEntities = new Set(options.entities || SUPPORTED_ENTITIES);
    this.preserveBomSku = options.preserveBomSku !== false;
    this.normalizeUnicode = options.normalizeUnicode !== false;

    this.tokenToEntry = new Map(); // token -> { entityType, raw, masked }
    this.rawKeyToToken = new Map(); // `${entityType}:${canonicalRaw}` -> token
    this.entityCounts = new Map(); // entityType -> count of occurrences redacted
    this.totalRedacted = 0;
    this.restoredTokens = [];
    this.maskedTokens = [];
  }

  _mintToken(entityType, canonicalRaw) {
    const mapKey = `${entityType}:${canonicalRaw}`;
    const existing = this.rawKeyToToken.get(mapKey);
    if (existing) return existing;

    const digest = createHmac('sha256', this.secretKey)
      .update(mapKey)
      .digest('hex')
      .slice(0, 8);
    const token = `[${entityType}_${digest}]`;
    const masked = maskPiiValue(entityType, canonicalRaw);
    this.rawKeyToToken.set(mapKey, token);
    this.tokenToEntry.set(token, { entityType, raw: canonicalRaw, masked });
    return token;
  }

  /**
   * Scan and tokenize a string, returning the sanitized text and match metadata.
   */
  redactText(text) {
    if (typeof text !== 'string' || text.length === 0) {
      return { text, matches: [] };
    }

    const { normalized, origIdx } = this.normalizeUnicode
      ? normalizeWithMap(text)
      : { normalized: text, origIdx: Array.from({ length: text.length }, (_, i) => i) };

    const accepted = [];

    const overlaps = (start, end) =>
      accepted.some((m) => !(end <= m.normStart || start >= m.normEnd));

    for (const spec of MATCHER_SPECS) {
      if (!this.enabledEntities.has(spec.type)) continue;
      spec.regex.lastIndex = 0;
      let match;
      while ((match = spec.regex.exec(normalized)) !== null) {
        const rawCandidate = match[0];
        const normStart = match.index;
        const normEnd = normStart + rawCandidate.length;

        if (overlaps(normStart, normEnd)) continue;
        if (this.preserveBomSku && isBomSkuHardNegative(normalized, normStart, normEnd, spec.type)) {
          continue;
        }
        if (!spec.validate(rawCandidate, normalized, normStart)) continue;

        const origStart = origIdx[normStart];
        const origEnd = origIdx[normEnd - 1] + 1;
        accepted.push({
          type: spec.type,
          rawCandidate,
          normStart,
          normEnd,
          origStart,
          origEnd,
        });
      }
    }

    if (accepted.length === 0) {
      return { text, matches: [] };
    }

    accepted.sort((a, b) => a.origStart - b.origStart);

    let out = '';
    let cursor = 0;
    const matches = [];
    for (const item of accepted) {
      out += text.slice(cursor, item.origStart);
      const token = this._mintToken(item.type, item.rawCandidate);
      out += token;
      cursor = item.origEnd;

      this.totalRedacted += 1;
      this.entityCounts.set(item.type, (this.entityCounts.get(item.type) || 0) + 1);
      matches.push({ entityType: item.type, token });
    }
    out += text.slice(cursor);

    return { text: out, matches };
  }

  hasToken(token) {
    return this.tokenToEntry.has(token);
  }

  /**
   * Resolve a single vault token according to the role's pii_restore_mode:
   *   - "masked": partial masked form (e.g., 138****5678)
   *   - "restored": original raw PII value (admin_compliance only, tracked for audit receipt)
   *   - "tokenized": keep vault token intact (external_readonly)
   */
  resolveToken(token, restoreMode) {
    const entry = this.tokenToEntry.get(token);
    if (!entry) return token;

    if (restoreMode === 'restored') {
      this.restoredTokens.push(token);
      return entry.raw;
    }
    if (restoreMode === 'masked') {
      this.maskedTokens.push(token);
      return entry.masked;
    }
    return token;
  }

  /**
   * Non-streaming text restoration across all vault tokens in a response string.
   */
  restoreText(text, restoreMode) {
    if (typeof text !== 'string' || text.length === 0 || this.tokenToEntry.size === 0) {
      return text;
    }
    if (restoreMode === 'tokenized') return text;
    return text.replace(ENTITY_TOKEN_REGEX, (token) => this.resolveToken(token, restoreMode));
  }

  /**
   * Generate a deterministic SHA-256 compliance audit receipt whenever raw PII is restored.
   * Receipt hashes requestId + role + restored token identifiers (NEVER raw PII).
   */
  buildRestoreReceipt(requestId, role) {
    if (this.restoredTokens.length === 0) return null;
    const payload = JSON.stringify({
      requestId,
      role,
      restoredCount: this.restoredTokens.length,
      tokens: this.restoredTokens,
    });
    return `rcpt_${createHash('sha256').update(payload).digest('hex').slice(0, 24)}`;
  }

  getSummary() {
    const entityTypes = [...this.entityCounts.keys()].sort();
    const countsByType = Object.fromEntries(this.entityCounts.entries());
    return {
      totalRedacted: this.totalRedacted,
      uniqueEntities: this.tokenToEntry.size,
      entityTypes,
      countsByType,
      restoredCount: this.restoredTokens.length,
      maskedCount: this.maskedTokens.length,
    };
  }
}
