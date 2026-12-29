/**
 * Zero-Dependency Strict YAML Policy Loader with Atomic Hot-Reload & Rollback
 * Uses Node.js built-ins only (node:fs, node:crypto, node:events).
 *
 * Capabilities:
 *   - Strict YAML subset parser (maps, nested maps, lists of scalars, lists of maps,
 *     inline arrays, quoted strings with escape decoding, numbers, booleans, comments)
 *   - Strict schema & regex compilation validator
 *   - Atomic policy swap on reloadPolicy(); rolls back cleanly to last-known-good policy
 *     if file read, YAML parse, or validation fails
 *   - Deterministic SHA-256 policyHash for audit headers & /health
 *   - Optional fs.watch hot-reload with debounce for standalone server mode
 */

import { readFileSync, watch } from 'node:fs';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { SUPPORTED_ENTITIES } from './pii-engine.mjs';

const VALID_RESTORE_MODES = new Set(['masked', 'restored', 'tokenized']);
const VALID_PROTOCOLS = new Set(['openai', 'dashscope', 'anthropic']);
const VALID_MODES = new Set(['enforce', 'audit']);
const SUPPORTED_ENTITY_SET = new Set(SUPPORTED_ENTITIES);

export class YamlParseError extends Error {
  constructor(lineNo, message) {
    super(`YAML parse error at line ${lineNo}: ${message}`);
    this.name = 'YamlParseError';
    this.lineNo = lineNo;
  }
}

export class PolicyValidationError extends Error {
  constructor(message) {
    super(`Policy validation error: ${message}`);
    this.name = 'PolicyValidationError';
  }
}

function stripInlineComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '\\' && inDouble) {
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (ch === '#' && !inSingle && !inDouble) {
      if (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t') {
        return line.slice(0, i);
      }
    }
  }
  return line;
}

function parseScalar(raw, lineNo) {
  const s = raw.trim();
  if (s === '') return '';

  if (s.startsWith('"')) {
    if (s.length < 2 || !s.endsWith('"')) {
      throw new YamlParseError(lineNo, `Unclosed double-quoted string: ${s}`);
    }
    try {
      return JSON.parse(s);
    } catch (err) {
      throw new YamlParseError(lineNo, `Invalid double-quoted string escape: ${err.message}`);
    }
  }

  if (s.startsWith("'")) {
    if (s.length < 2 || !s.endsWith("'")) {
      throw new YamlParseError(lineNo, `Unclosed single-quoted string: ${s}`);
    }
    return s.slice(1, -1).replace(/''/g, "'");
  }

  if (s.startsWith('[')) {
    if (!s.endsWith(']')) {
      throw new YamlParseError(lineNo, `Unclosed inline array: ${s}`);
    }
    const inner = s.slice(1, -1).trim();
    if (inner === '') return [];
    const items = [];
    let current = '';
    let inSingle = false;
    let inDouble = false;
    for (let i = 0; i < inner.length; i++) {
      const ch = inner[i];
      if (ch === '\\' && inDouble) {
        current += ch + (inner[i + 1] || '');
        i += 1;
        continue;
      }
      if (ch === "'" && !inDouble) inSingle = !inSingle;
      else if (ch === '"' && !inSingle) inDouble = !inDouble;
      else if (ch === ',' && !inSingle && !inDouble) {
        items.push(parseScalar(current, lineNo));
        current = '';
        continue;
      }
      current += ch;
    }
    if (inSingle || inDouble) {
      throw new YamlParseError(lineNo, `Unclosed quote inside inline array: ${s}`);
    }
    items.push(parseScalar(current, lineNo));
    return items;
  }

  if (s === 'true') return true;
  if (s === 'false') return false;
  if (s === 'null' || s === '~') return null;
  if (/^-?\d+(?:\.\d+)?$/.test(s)) return Number(s);

  // Guard against broken inline braces/brackets that indicate corrupted YAML
  if (s.startsWith('{') && !s.endsWith('}')) {
    throw new YamlParseError(lineNo, `Unclosed inline map: ${s}`);
  }
  return s;
}

function splitKeyValue(text, lineNo) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '\\' && inDouble) {
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === ':' && !inSingle && !inDouble) {
      const next = text[i + 1];
      if (next === undefined || next === ' ') {
        const key = text.slice(0, i).trim();
        if (!key) throw new YamlParseError(lineNo, 'Empty mapping key');
        const val = text.slice(i + 1).trim();
        return { key: key.replace(/^['"]|['"]$/g, ''), val };
      }
    }
  }
  throw new YamlParseError(lineNo, `Expected "key: value" mapping entry, got: "${text}"`);
}

function preprocessYamlLines(yamlText) {
  if (typeof yamlText !== 'string' || yamlText.trim().length === 0) {
    throw new YamlParseError(1, 'YAML document is empty');
  }
  const rawLines = yamlText.replace(/\r\n/g, '\n').split('\n');
  const lines = [];
  for (let i = 0; i < rawLines.length; i++) {
    const lineNo = i + 1;
    const raw = rawLines[i];
    if (/^\s*\t/.test(raw)) {
      throw new YamlParseError(lineNo, 'Tab characters are not permitted for YAML indentation');
    }
    const stripped = stripInlineComment(raw);
    if (stripped.trim().length === 0) continue;
    const indent = stripped.length - stripped.trimStart().length;
    lines.push({ indent, text: stripped.trim(), lineNo });
  }
  if (lines.length === 0) {
    throw new YamlParseError(1, 'YAML document contains only comments/whitespace');
  }
  return lines;
}

function parseBlock(lines, startIdx, baseIndent) {
  if (startIdx >= lines.length) return { value: null, nextIdx: startIdx };
  const first = lines[startIdx];
  if (first.indent !== baseIndent) {
    throw new YamlParseError(
      first.lineNo,
      `Unexpected indentation ${first.indent} (expected ${baseIndent})`
    );
  }
  if (first.text === '-' || first.text.startsWith('- ')) {
    return parseSequence(lines, startIdx, baseIndent);
  }
  return parseMapping(lines, startIdx, baseIndent);
}

function parseSequence(lines, startIdx, baseIndent) {
  const arr = [];
  let idx = startIdx;

  while (idx < lines.length) {
    const line = lines[idx];
    if (line.indent < baseIndent) break;
    if (line.indent > baseIndent) {
      throw new YamlParseError(line.lineNo, `Unexpected sequence indentation ${line.indent}`);
    }
    if (line.text !== '-' && !line.text.startsWith('- ')) {
      break;
    }

    const rest = line.text.slice(1).trim();
    if (rest === '') {
      idx += 1;
      if (idx < lines.length && lines[idx].indent > baseIndent) {
        const child = parseBlock(lines, idx, lines[idx].indent);
        arr.push(child.value);
        idx = child.nextIdx;
      } else {
        arr.push(null);
      }
      continue;
    }

    // Check if sequence item starts an inline object: "- id: foo"
    const looksLikeMapping = /^[A-Za-z0-9_.-]+\s*:(?:\s|$)/.test(rest);
    if (looksLikeMapping) {
      const { key, val } = splitKeyValue(rest, line.lineNo);
      const itemObj = {};
      idx += 1;
      if (val !== '') {
        itemObj[key] = parseScalar(val, line.lineNo);
      } else if (idx < lines.length && lines[idx].indent > baseIndent + 2) {
        const child = parseBlock(lines, idx, lines[idx].indent);
        itemObj[key] = child.value;
        idx = child.nextIdx;
      } else {
        itemObj[key] = null;
      }

      // Absorb subsequent properties indented deeper than the '-' marker
      if (idx < lines.length && lines[idx].indent > baseIndent) {
        const propIndent = lines[idx].indent;
        const extra = parseMapping(lines, idx, propIndent);
        Object.assign(itemObj, extra.value);
        idx = extra.nextIdx;
      }
      arr.push(itemObj);
      continue;
    }

    arr.push(parseScalar(rest, line.lineNo));
    idx += 1;
  }

  return { value: arr, nextIdx: idx };
}

function parseMapping(lines, startIdx, baseIndent) {
  const obj = {};
  let idx = startIdx;

  while (idx < lines.length) {
    const line = lines[idx];
    if (line.indent < baseIndent) break;
    if (line.indent > baseIndent) {
      throw new YamlParseError(line.lineNo, `Unexpected mapping indentation ${line.indent}`);
    }
    if (line.text === '-' || line.text.startsWith('- ')) {
      throw new YamlParseError(line.lineNo, 'Unexpected sequence marker inside mapping');
    }

    const { key, val } = splitKeyValue(line.text, line.lineNo);
    idx += 1;

    if (val !== '') {
      obj[key] = parseScalar(val, line.lineNo);
    } else if (idx < lines.length && lines[idx].indent > baseIndent) {
      const child = parseBlock(lines, idx, lines[idx].indent);
      obj[key] = child.value;
      idx = child.nextIdx;
    } else {
      obj[key] = null;
    }
  }

  return { value: obj, nextIdx: idx };
}

export function parseStrictYaml(yamlText) {
  const lines = preprocessYamlLines(yamlText);
  const root = parseBlock(lines, 0, lines[0].indent);
  if (root.nextIdx < lines.length) {
    const stray = lines[root.nextIdx];
    throw new YamlParseError(stray.lineNo, `Trailing unparsed YAML content: "${stray.text}"`);
  }
  return root.value;
}

export function validateAndCompilePolicy(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new PolicyValidationError('Policy root must be a YAML mapping');
  }
  if (typeof raw.version !== 'string' || raw.version.trim() === '') {
    throw new PolicyValidationError('Missing or invalid "version" string');
  }
  if (!VALID_MODES.has(raw.mode)) {
    throw new PolicyValidationError(`Invalid "mode": ${raw.mode} (must be enforce or audit)`);
  }
  if (typeof raw.fail_closed !== 'boolean') {
    throw new PolicyValidationError('"fail_closed" must be a boolean');
  }

  const maxBodyBytes = raw.max_body_bytes ?? 2 * 1024 * 1024;
  if (typeof maxBodyBytes !== 'number' || !Number.isFinite(maxBodyBytes) || maxBodyBytes < 1024) {
    throw new PolicyValidationError('"max_body_bytes" must be a finite number >= 1024');
  }

  if (!raw.protocols || typeof raw.protocols !== 'object' || Array.isArray(raw.protocols)) {
    throw new PolicyValidationError('Missing "protocols" mapping');
  }

  if (!raw.roles || typeof raw.roles !== 'object' || Array.isArray(raw.roles) || Object.keys(raw.roles).length === 0) {
    throw new PolicyValidationError('Missing or empty "roles" mapping');
  }

  const normalizedRoles = {};
  for (const [roleName, cfg] of Object.entries(raw.roles)) {
    if (!cfg || typeof cfg !== 'object') {
      throw new PolicyValidationError(`Role "${roleName}" must be a mapping`);
    }
    if (!VALID_RESTORE_MODES.has(cfg.pii_restore_mode)) {
      throw new PolicyValidationError(
        `Role "${roleName}" has invalid pii_restore_mode "${cfg.pii_restore_mode}"`
      );
    }
    if (!Array.isArray(cfg.allowed_protocols) || cfg.allowed_protocols.length === 0) {
      throw new PolicyValidationError(`Role "${roleName}" must specify non-empty allowed_protocols`);
    }
    for (const p of cfg.allowed_protocols) {
      if (!VALID_PROTOCOLS.has(p)) {
        throw new PolicyValidationError(`Role "${roleName}" references unknown protocol "${p}"`);
      }
    }
    const rpm = cfg.rate_limit_rpm ?? raw.rate_limits?.default_rpm ?? 600;
    if (typeof rpm !== 'number' || !Number.isFinite(rpm) || rpm <= 0) {
      throw new PolicyValidationError(`Role "${roleName}" has invalid rate_limit_rpm "${rpm}"`);
    }
    normalizedRoles[roleName] = {
      pii_restore_mode: cfg.pii_restore_mode,
      admin_access: Boolean(cfg.admin_access),
      allowed_protocols: [...cfg.allowed_protocols],
      rate_limit_rpm: rpm,
    };
  }

  if (!raw.pii || typeof raw.pii !== 'object') {
    throw new PolicyValidationError('Missing "pii" configuration');
  }
  const entities = Array.isArray(raw.pii.entities) ? raw.pii.entities : [...SUPPORTED_ENTITIES];
  for (const ent of entities) {
    if (!SUPPORTED_ENTITY_SET.has(ent)) {
      throw new PolicyValidationError(`Unsupported PII entity type "${ent}"`);
    }
  }

  const rateLimits = {
    window_seconds: Number(raw.rate_limits?.window_seconds ?? 60),
    default_rpm: Number(raw.rate_limits?.default_rpm ?? 600),
  };
  if (!Number.isFinite(rateLimits.window_seconds) || rateLimits.window_seconds <= 0) {
    throw new PolicyValidationError('rate_limits.window_seconds must be > 0');
  }
  if (!Number.isFinite(rateLimits.default_rpm) || rateLimits.default_rpm <= 0) {
    throw new PolicyValidationError('rate_limits.default_rpm must be > 0');
  }

  const compiledBlocked = [];
  if (raw.blocked_patterns !== undefined && raw.blocked_patterns !== null) {
    if (!Array.isArray(raw.blocked_patterns)) {
      throw new PolicyValidationError('"blocked_patterns" must be a sequence');
    }
    for (const item of raw.blocked_patterns) {
      if (!item || typeof item !== 'object' || typeof item.id !== 'string' || typeof item.pattern !== 'string') {
        throw new PolicyValidationError('Each blocked_patterns entry must include string "id" and "pattern"');
      }
      let regex;
      try {
        regex = new RegExp(item.pattern, 'i');
      } catch (err) {
        throw new PolicyValidationError(`Invalid regex in blocked pattern "${item.id}": ${err.message}`);
      }
      compiledBlocked.push({
        id: item.id,
        pattern: item.pattern,
        reason: item.reason || `Blocked by policy rule ${item.id}`,
        regex,
      });
    }
  }

  const canonical = {
    version: raw.version,
    mode: raw.mode,
    fail_closed: raw.fail_closed,
    max_body_bytes: maxBodyBytes,
    upstreams: {
      openai: raw.upstreams?.openai || 'https://api.openai.com',
      dashscope: raw.upstreams?.dashscope || 'https://dashscope.aliyuncs.com',
      anthropic: raw.upstreams?.anthropic || 'https://api.anthropic.com',
    },
    protocols: {
      openai: raw.protocols.openai !== false,
      dashscope: raw.protocols.dashscope !== false,
      anthropic: raw.protocols.anthropic !== false,
    },
    pii: {
      enabled: raw.pii.enabled !== false,
      normalize_unicode: raw.pii.normalize_unicode !== false,
      preserve_bom_sku: raw.pii.preserve_bom_sku !== false,
      entities,
    },
    roles: normalizedRoles,
    rate_limits: rateLimits,
    blocked_patterns: compiledBlocked.map(({ id, pattern, reason }) => ({ id, pattern, reason })),
  };

  const policyHash = createHash('sha256')
    .update(JSON.stringify(canonical))
    .digest('hex')
    .slice(0, 16);

  return {
    ...canonical,
    compiledBlockedPatterns: compiledBlocked,
    policyHash,
  };
}

/**
 * PolicyLoader with atomic hot-reload and automatic last-known-good rollback.
 */
export class PolicyLoader extends EventEmitter {
  constructor(policyPath) {
    super();
    this.policyPath = policyPath;
    this.currentPolicy = null;
    this.reloadCount = 0;
    this.rollbackCount = 0;
    this.lastReloadAt = null;
    this.lastError = null;
    this._watcher = null;
    this._debounceTimer = null;

    // Initial load must succeed synchronously (fail-closed startup)
    const initial = this._loadAndValidateFromDisk(this.policyPath);
    this.currentPolicy = initial;
    this.lastReloadAt = new Date().toISOString();
  }

  _loadAndValidateFromDisk(filePath) {
    const rawText = readFileSync(filePath, 'utf8');
    const parsed = parseStrictYaml(rawText);
    return validateAndCompilePolicy(parsed);
  }

  getPolicy() {
    return this.currentPolicy;
  }

  /**
   * Atomically reload policy from disk. If parsing or validation fails,
   * rolls back immediately to the last-known-good policy without downtime.
   */
  reloadPolicy(overridePath) {
    const targetPath = overridePath || this.policyPath;
    const previousHash = this.currentPolicy.policyHash;
    try {
      const candidate = this._loadAndValidateFromDisk(targetPath);
      this.currentPolicy = candidate;
      this.reloadCount += 1;
      this.lastReloadAt = new Date().toISOString();
      this.lastError = null;
      const result = {
        ok: true,
        rolledBack: false,
        previousPolicyHash: previousHash,
        activePolicyHash: candidate.policyHash,
        version: candidate.version,
        reloadCount: this.reloadCount,
        reloadedAt: this.lastReloadAt,
      };
      this.emit('reload', result);
      return result;
    } catch (err) {
      // Atomic rollback: keep this.currentPolicy untouched!
      this.rollbackCount += 1;
      this.lastError = err.message;
      const result = {
        ok: false,
        rolledBack: true,
        previousPolicyHash: previousHash,
        activePolicyHash: this.currentPolicy.policyHash,
        rollbackCount: this.rollbackCount,
        error: err.message,
      };
      this.emit('rollback', result);
      return result;
    }
  }

  startWatching(debounceMs = 150) {
    if (this._watcher) return;
    this._watcher = watch(this.policyPath, () => {
      if (this._debounceTimer) clearTimeout(this._debounceTimer);
      this._debounceTimer = setTimeout(() => {
        this.reloadPolicy();
      }, debounceMs);
    });
    if (typeof this._watcher.unref === 'function') {
      this._watcher.unref();
    }
  }

  stopWatching() {
    if (this._debounceTimer) {
      clearTimeout(this._debounceTimer);
      this._debounceTimer = null;
    }
    if (this._watcher) {
      this._watcher.close();
      this._watcher = null;
    }
  }
}
