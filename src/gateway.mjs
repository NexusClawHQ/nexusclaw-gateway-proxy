/**
 * NexusClaw Production AI Governance Reverse Proxy Gateway
 * 100% Zero External Runtime Dependencies (Node.js built-ins only).
 *
 * Composable architecture:
 *   - createGatewayHandler(options) produces:
 *       handler(req, res)  -> attach directly to http.createServer(handler)
 *       dispatch(reqSpec)  -> sandbox-safe in-process HTTP dispatcher executing the exact same handler
 *   - Supports real HTTP/HTTPS upstream forwarding (createHttpUpstreamTransport)
 *     and deterministic split-chunk SSE simulation (createSimulatedUpstreamTransport)
 */

import http from 'node:http';
import https from 'node:https';
import { Readable } from 'node:stream';
import { randomUUID, createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { PiiVault, ENTITY_TOKEN_REGEX } from './pii-engine.mjs';
import { resolveProtocolByPath, getProtocolAdapter } from './protocols.mjs';
import { PolicyLoader } from './policy-loader.mjs';
import { SqliteAuditLedger } from './audit-ledger.mjs';
import { MetricsRegistry } from './metrics.mjs';

const PROXY_VERSION = '1.0.0';

/**
 * Simple fixed-window per-role rate limiter (zero external state).
 */
class RoleRateLimiter {
  constructor() {
    this.windows = new Map(); // role -> { windowStartMs, count }
  }

  check(role, limitPerWindow, windowSeconds) {
    const now = Date.now();
    const windowMs = windowSeconds * 1000;
    let entry = this.windows.get(role);
    if (!entry || now - entry.windowStartMs >= windowMs) {
      entry = { windowStartMs: now, count: 0 };
      this.windows.set(role, entry);
    }
    entry.count += 1;
    if (entry.count > limitPerWindow) {
      const retryAfterSec = Math.max(1, Math.ceil((entry.windowStartMs + windowMs - now) / 1000));
      return { allowed: false, remaining: 0, retryAfterSec };
    }
    return { allowed: true, remaining: Math.max(0, limitPerWindow - entry.count), retryAfterSec: 0 };
  }

  reset() {
    this.windows.clear();
  }
}

/**
 * Split a string so every vault token [<ENTITY>_<8hex>] is deliberately sliced
 * across 3 to 5 irregular chunks (e.g. "[CN_PH", "ONE_a1b", "2c3d4]") for SSE testing.
 */
export function splitTextWithBrokenVaultTokens(text) {
  const chunks = [];
  let cursor = 0;
  ENTITY_TOKEN_REGEX.lastIndex = 0;
  let match;
  while ((match = ENTITY_TOKEN_REGEX.exec(text)) !== null) {
    const start = match.index;
    const token = match[0];
    if (start > cursor) {
      chunks.push(text.slice(cursor, start));
    }
    // Deliberately split token across irregular boundaries: e.g. "[CN_PH" | "ONE_a1b" | "2c3d4]"
    const cut1 = Math.min(6, Math.max(2, Math.floor(token.length * 0.3)));
    const cut2 = Math.min(token.length - 2, Math.max(cut1 + 2, Math.floor(token.length * 0.65)));
    chunks.push(token.slice(0, cut1));
    chunks.push(token.slice(cut1, cut2));
    chunks.push(token.slice(cut2));
    cursor = start + token.length;
  }
  if (cursor < text.length) {
    chunks.push(text.slice(cursor));
  }
  return chunks.length > 0 ? chunks : [text];
}

function extractPrimaryPromptText(protocol, sanitizedBody) {
  if (protocol === 'openai') {
    const msgs = Array.isArray(sanitizedBody.messages) ? sanitizedBody.messages : [];
    const parts = [];
    for (const m of msgs) {
      if (typeof m.content === 'string') parts.push(m.content);
      else if (Array.isArray(m.content)) {
        for (const p of m.content) {
          if (p && typeof p.text === 'string') parts.push(p.text);
        }
      }
      if (Array.isArray(m.tool_calls)) {
        for (const tc of m.tool_calls) {
          if (tc?.function?.arguments) parts.push(tc.function.arguments);
        }
      }
    }
    return parts.join(' ');
  }
  if (protocol === 'dashscope') {
    const parts = [];
    if (typeof sanitizedBody.input?.prompt === 'string') parts.push(sanitizedBody.input.prompt);
    if (Array.isArray(sanitizedBody.input?.messages)) {
      for (const m of sanitizedBody.input.messages) {
        if (typeof m.content === 'string') parts.push(m.content);
        else if (Array.isArray(m.content)) {
          for (const p of m.content) {
            if (p && typeof p.text === 'string') parts.push(p.text);
          }
        }
      }
    }
    return parts.join(' ');
  }
  if (protocol === 'anthropic') {
    const parts = [];
    if (typeof sanitizedBody.system === 'string') parts.push(sanitizedBody.system);
    if (Array.isArray(sanitizedBody.messages)) {
      for (const m of sanitizedBody.messages) {
        if (typeof m.content === 'string') parts.push(m.content);
        else if (Array.isArray(m.content)) {
          for (const p of m.content) {
            if (p && typeof p.text === 'string') parts.push(p.text);
          }
        }
      }
    }
    return parts.join(' ');
  }
  return '';
}

/**
 * Deterministic in-process upstream simulator for --demo-upstream, unit tests, and 10k stress benchmark.
 * Echoes vault tokens verbatim (splitting them across irregular SSE chunks in streaming mode)
 * so the gateway's pre-model redaction & post-model RBAC restoration can be verified end-to-end.
 */
export function createSimulatedUpstreamTransport(options = {}) {
  const onInspect = typeof options.onInspect === 'function' ? options.onInspect : null;

  return async function simulatedUpstream({ protocol, body, stream, meta }) {
    if (onInspect) {
      onInspect({ protocol, body, stream, meta });
    }

    const promptText = extractPrimaryPromptText(protocol, body);
    const replyText = `Verified ticket context: ${promptText} | status=ok`;
    const model = meta.model || 'simulated-llm';

    if (protocol === 'openai') {
      if (stream) {
        const chunks = splitTextWithBrokenVaultTokens(replyText);
        const sseFrames = chunks.map((piece) => {
          const frameObj = {
            id: 'chatcmpl-sim-001',
            object: 'chat.completion.chunk',
            created: 1767000000,
            model,
            choices: [{ index: 0, delta: { content: piece }, finish_reason: null }],
          };
          return `data: ${JSON.stringify(frameObj)}\n\n`;
        });
        sseFrames.push(
          `data: ${JSON.stringify({
            id: 'chatcmpl-sim-001',
            object: 'chat.completion.chunk',
            created: 1767000000,
            model,
            choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
          })}\n\n`
        );
        sseFrames.push('data: [DONE]\n\n');
        return {
          status: 200,
          headers: { 'content-type': 'text/event-stream; charset=utf-8' },
          isStream: true,
          streamChunks: sseFrames,
        };
      }

      const hasToolCalls =
        Array.isArray(body.messages) &&
        body.messages.some((m) => Array.isArray(m.tool_calls) && m.tool_calls.length > 0);
      const responseObj = {
        id: 'chatcmpl-sim-001',
        object: 'chat.completion',
        created: 1767000000,
        model,
        choices: [
          {
            index: 0,
            message: {
              role: 'assistant',
              content: replyText,
              ...(hasToolCalls
                ? {
                    tool_calls: body.messages.find((m) => Array.isArray(m.tool_calls)).tool_calls,
                  }
                : {}),
            },
            finish_reason: 'stop',
          },
        ],
        usage: { prompt_tokens: 48, completion_tokens: 32, total_tokens: 80 },
      };
      return {
        status: 200,
        headers: { 'content-type': 'application/json; charset=utf-8' },
        isStream: false,
        bodyText: JSON.stringify(responseObj),
      };
    }

    if (protocol === 'dashscope') {
      if (stream) {
        const chunks = splitTextWithBrokenVaultTokens(replyText);
        const sseFrames = chunks.map((piece, idx) => {
          const isLast = idx === chunks.length - 1;
          const frameObj = {
            request_id: 'dashscope-sim-001',
            output: {
              finish_reason: isLast ? 'stop' : 'null',
              choices: [
                {
                  finish_reason: isLast ? 'stop' : 'null',
                  message: { role: 'assistant', content: piece },
                },
              ],
            },
          };
          return `id: ${idx + 1}\nevent: result\ndata: ${JSON.stringify(frameObj)}\n\n`;
        });
        return {
          status: 200,
          headers: { 'content-type': 'text/event-stream; charset=utf-8' },
          isStream: true,
          streamChunks: sseFrames,
        };
      }

      const responseObj = {
        request_id: 'dashscope-sim-001',
        output: {
          text: replyText,
          finish_reason: 'stop',
          choices: [
            {
              finish_reason: 'stop',
              message: { role: 'assistant', content: replyText },
            },
          ],
        },
        usage: { input_tokens: 44, output_tokens: 28, total_tokens: 72 },
      };
      return {
        status: 200,
        headers: { 'content-type': 'application/json; charset=utf-8' },
        isStream: false,
        bodyText: JSON.stringify(responseObj),
      };
    }

    if (protocol === 'anthropic') {
      if (stream) {
        const chunks = splitTextWithBrokenVaultTokens(replyText);
        const sseFrames = [
          `event: message_start\ndata: ${JSON.stringify({
            type: 'message_start',
            message: { id: 'msg_sim_001', type: 'message', role: 'assistant', model, content: [] },
          })}\n\n`,
          `event: content_block_start\ndata: ${JSON.stringify({
            type: 'content_block_start',
            index: 0,
            content_block: { type: 'text', text: '' },
          })}\n\n`,
          ...chunks.map(
            (piece) =>
              `event: content_block_delta\ndata: ${JSON.stringify({
                type: 'content_block_delta',
                index: 0,
                delta: { type: 'text_delta', text: piece },
              })}\n\n`
          ),
          `event: content_block_stop\ndata: ${JSON.stringify({
            type: 'content_block_stop',
            index: 0,
          })}\n\n`,
          `event: message_stop\ndata: ${JSON.stringify({ type: 'message_stop' })}\n\n`,
        ];
        return {
          status: 200,
          headers: { 'content-type': 'text/event-stream; charset=utf-8' },
          isStream: true,
          streamChunks: sseFrames,
        };
      }

      const responseObj = {
        id: 'msg_sim_001',
        type: 'message',
        role: 'assistant',
        model,
        content: [{ type: 'text', text: replyText }],
        stop_reason: 'end_turn',
        usage: { input_tokens: 46, output_tokens: 30 },
      };
      return {
        status: 200,
        headers: { 'content-type': 'application/json; charset=utf-8' },
        isStream: false,
        bodyText: JSON.stringify(responseObj),
      };
    }

    throw new Error(`Unsupported protocol in simulated upstream: ${protocol}`);
  };
}

/**
 * Real production HTTP/HTTPS upstream transport using Node.js built-in node:http / node:https.
 */
export function createHttpUpstreamTransport(upstreamOverrides = {}) {
  return function httpUpstream({ protocol, path, headers, body, stream, policy }) {
    const baseUrl =
      upstreamOverrides[protocol] ||
      process.env[`UPSTREAM_${protocol.toUpperCase()}_URL`] ||
      policy.upstreams?.[protocol];
    if (!baseUrl) {
      return Promise.reject(new Error(`No upstream URL configured for protocol "${protocol}"`));
    }

    const target = new URL(path, baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`);
    const client = target.protocol === 'https:' ? https : http;
    const serialized = JSON.stringify(body);

    const forwardHeaders = {
      'content-type': 'application/json',
      'content-length': Buffer.byteLength(serialized),
      'user-agent': `nexusclaw-gateway-proxy/${PROXY_VERSION}`,
    };
    const passThroughKeys = [
      'authorization',
      'x-api-key',
      'anthropic-version',
      'anthropic-beta',
      'x-dashscope-sse',
      'accept',
    ];
    for (const key of passThroughKeys) {
      if (headers[key]) forwardHeaders[key] = headers[key];
    }

    return new Promise((resolvePromise, rejectPromise) => {
      const req = client.request(
        {
          protocol: target.protocol,
          hostname: target.hostname,
          port: target.port || (target.protocol === 'https:' ? 443 : 80),
          path: `${target.pathname}${target.search}`,
          method: 'POST',
          headers: forwardHeaders,
          timeout: 60000,
        },
        (upstreamRes) => {
          const contentType = String(upstreamRes.headers['content-type'] || '').toLowerCase();
          const isSse = stream || contentType.includes('text/event-stream');
          if (isSse) {
            resolvePromise({
              status: upstreamRes.statusCode || 200,
              headers: upstreamRes.headers,
              isStream: true,
              readableStream: upstreamRes,
            });
            return;
          }
          const chunks = [];
          upstreamRes.on('data', (c) => chunks.push(c));
          upstreamRes.on('end', () => {
            resolvePromise({
              status: upstreamRes.statusCode || 200,
              headers: upstreamRes.headers,
              isStream: false,
              bodyText: Buffer.concat(chunks).toString('utf8'),
            });
          });
          upstreamRes.on('error', rejectPromise);
        }
      );

      req.on('error', rejectPromise);
      req.on('timeout', () => {
        req.destroy(new Error('Upstream request timeout'));
      });
      req.write(serialized);
      req.end();
    });
  };
}

function readRequestBody(req, maxBytes) {
  return new Promise((resolvePromise, rejectPromise) => {
    const chunks = [];
    let total = 0;
    let rejected = false;

    req.on('data', (chunk) => {
      if (rejected) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > maxBytes) {
        rejected = true;
        const err = new Error(`Payload exceeds max_body_bytes (${maxBytes})`);
        err.code = 'PAYLOAD_TOO_LARGE';
        rejectPromise(err);
        return;
      }
      chunks.push(buf);
    });

    req.on('end', () => {
      if (!rejected) {
        resolvePromise(Buffer.concat(chunks).toString('utf8'));
      }
    });

    req.on('error', (err) => {
      if (!rejected) rejectPromise(err);
    });
  });
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

/**
 * Create the composable NexusClaw Gateway Handler + in-process dispatcher.
 */
export function createGatewayHandler(options = {}) {
  const startedAt = Date.now();
  const defaultPolicyPath = fileURLToPath(new URL('../config/policy.yaml', import.meta.url));
  const policyLoader = options.policyLoader || new PolicyLoader(options.policyPath || defaultPolicyPath);
  const auditLedger = options.auditLedger || new SqliteAuditLedger(options.dbPath || ':memory:');
  const metrics = options.metrics || new MetricsRegistry();
  const rateLimiter = new RoleRateLimiter();
  const disableRateLimit = Boolean(options.disableRateLimit);
  const upstreamTransport =
    options.upstreamTransport ||
    (options.demoUpstream
      ? createSimulatedUpstreamTransport({ onInspect: options.onUpstreamInspect })
      : createHttpUpstreamTransport(options.upstreams));

  // Sync policyLoader events to Prometheus reload counters
  const onReload = () => metrics.incPolicyReload('success');
  const onRollback = () => metrics.incPolicyReload('rollback');
  policyLoader.on('reload', onReload);
  policyLoader.on('rollback', onRollback);

  async function handler(req, res) {
    const reqStart = performance.now();
    const method = (req.method || 'GET').toUpperCase();
    const parsedUrl = new URL(req.url || '/', 'http://localhost');
    const pathname = parsedUrl.pathname;
    const headers = req.headers || {};
    const requestId = String(headers['x-request-id'] || `req_${randomUUID().replace(/-/g, '').slice(0, 16)}`);
    const policy = policyLoader.getPolicy();

    // 1. GET /health
    if (method === 'GET' && pathname === '/health') {
      const chain = auditLedger.verifyChain();
      return sendJson(res, 200, {
        status: chain.valid ? 'ok' : 'degraded',
        service: 'nexusclaw-gateway-proxy',
        version: PROXY_VERSION,
        policy_hash: policy.policyHash,
        policy_version: policy.version,
        policy_reloads: policyLoader.reloadCount,
        policy_rollbacks: policyLoader.rollbackCount,
        audit_chain_valid: chain.valid,
        audit_rows: chain.totalRows,
        audit_head_hash: chain.headHash,
        uptime_ms: Date.now() - startedAt,
      });
    }

    // 2. GET /metrics (Prometheus exposition format)
    if (method === 'GET' && pathname === '/metrics') {
      const text = metrics.toPrometheusText();
      res.writeHead(200, {
        'content-type': 'text/plain; version=0.0.4; charset=utf-8',
        'content-length': Buffer.byteLength(text),
      });
      res.end(text);
      return;
    }

    // 3. GET /admin/audit/verify (fail-closed admin RBAC)
    if (method === 'GET' && pathname === '/admin/audit/verify') {
      const role = String(headers['x-nexusclaw-role'] || '').trim();
      const roleCfg = policy.roles[role];
      if (!roleCfg || !roleCfg.admin_access) {
        metrics.incBlocked('admin_unauthorized');
        return sendJson(
          res,
          403,
          {
            error: {
              code: 'FORBIDDEN_ADMIN',
              message: 'Admin endpoint requires X-NexusClaw-Role with admin_access privileges',
            },
          },
          { 'x-nexusclaw-request-id': requestId, 'x-nexusclaw-policy-hash': policy.policyHash }
        );
      }
      const result = auditLedger.verifyChain();
      return sendJson(res, result.valid ? 200 : 409, result, {
        'x-nexusclaw-request-id': requestId,
        'x-nexusclaw-policy-hash': policy.policyHash,
      });
    }

    // 4. POST /admin/policy/reload (atomic hot-reload with rollback, fail-closed admin RBAC)
    if (method === 'POST' && pathname === '/admin/policy/reload') {
      const role = String(headers['x-nexusclaw-role'] || '').trim();
      const roleCfg = policy.roles[role];
      if (!roleCfg || !roleCfg.admin_access) {
        metrics.incBlocked('admin_unauthorized');
        return sendJson(
          res,
          403,
          {
            error: {
              code: 'FORBIDDEN_ADMIN',
              message: 'Policy reload requires X-NexusClaw-Role with admin_access privileges',
            },
          },
          { 'x-nexusclaw-request-id': requestId, 'x-nexusclaw-policy-hash': policy.policyHash }
        );
      }
      // Drain any optional body cleanly
      try {
        await readRequestBody(req, 65536);
      } catch {
        // ignore drain errors
      }
      const reloadResult = policyLoader.reloadPolicy();
      return sendJson(res, reloadResult.ok ? 200 : 422, reloadResult, {
        'x-nexusclaw-request-id': requestId,
        'x-nexusclaw-policy-hash': reloadResult.activePolicyHash,
      });
    }

    // 5. Proxy routes: OpenAI, DashScope, Anthropic
    const protocol = resolveProtocolByPath(pathname);
    if (!protocol || method !== 'POST') {
      return sendJson(res, 404, {
        error: {
          code: 'NOT_FOUND',
          message: `Route ${method} ${pathname} not found`,
        },
      });
    }

    const adapter = getProtocolAdapter(protocol);
    const roleHeader = String(headers['x-nexusclaw-role'] || '').trim();
    const roleLabel = roleHeader || 'missing';

    const finishBlocked = ({ statusCode, code, message, decision, blockReason, model = 'unknown', extraHeaders = {} }) => {
      const latencyMs = performance.now() - reqStart;
      auditLedger.record({
        requestId,
        protocol,
        role: roleLabel,
        model,
        piiCount: 0,
        entityTypes: [],
        decision,
        latencyMs,
      });
      metrics.incBlocked(blockReason);
      metrics.incRequest({ protocol, role: roleLabel, decision, stream: false });
      metrics.observeLatency(protocol, latencyMs);
      return sendJson(
        res,
        statusCode,
        { error: { code, message, request_id: requestId } },
        {
          'x-nexusclaw-request-id': requestId,
          'x-nexusclaw-policy-hash': policy.policyHash,
          'x-nexusclaw-role': roleLabel,
          'x-nexusclaw-decision': decision,
          ...extraHeaders,
        }
      );
    };

    // Fail-closed Role Verification
    const roleCfg = roleHeader ? policy.roles[roleHeader] : null;
    if (!roleCfg) {
      return finishBlocked({
        statusCode: 403,
        code: 'UNAUTHORIZED_ROLE',
        message: roleHeader
          ? `Unknown X-NexusClaw-Role "${roleHeader}" rejected fail-closed`
          : 'Missing required X-NexusClaw-Role header (fail-closed)',
        decision: 'BLOCK_AUTH',
        blockReason: roleHeader ? 'unknown_role' : 'missing_role',
      });
    }

    // Protocol Governance Check
    if (!policy.protocols[protocol] || !roleCfg.allowed_protocols.includes(protocol)) {
      return finishBlocked({
        statusCode: 403,
        code: 'PROTOCOL_FORBIDDEN',
        message: `Role "${roleHeader}" is not permitted to access protocol "${protocol}"`,
        decision: 'BLOCK_POLICY',
        blockReason: 'protocol_denied',
      });
    }

    // Per-role Rate Limiting
    if (!disableRateLimit) {
      const rl = rateLimiter.check(
        roleHeader,
        roleCfg.rate_limit_rpm,
        policy.rate_limits.window_seconds
      );
      if (!rl.allowed) {
        return finishBlocked({
          statusCode: 429,
          code: 'RATE_LIMIT_EXCEEDED',
          message: `Role "${roleHeader}" exceeded ${roleCfg.rate_limit_rpm} req/${policy.rate_limits.window_seconds}s`,
          decision: 'BLOCK_RATE_LIMIT',
          blockReason: 'rate_limit',
          extraHeaders: { 'retry-after': String(rl.retryAfterSec) },
        });
      }
    }

    // Read & Validate Request JSON Body
    let rawBody;
    try {
      rawBody = await readRequestBody(req, policy.max_body_bytes);
    } catch (err) {
      if (err.code === 'PAYLOAD_TOO_LARGE') {
        return finishBlocked({
          statusCode: 413,
          code: 'PAYLOAD_TOO_LARGE',
          message: err.message,
          decision: 'BLOCK_POLICY',
          blockReason: 'payload_too_large',
        });
      }
      return finishBlocked({
        statusCode: 400,
        code: 'BODY_READ_ERROR',
        message: err.message,
        decision: 'BLOCK_INVALID_JSON',
        blockReason: 'body_read_error',
      });
    }

    let parsedBody;
    try {
      parsedBody = JSON.parse(rawBody);
      if (!parsedBody || typeof parsedBody !== 'object' || Array.isArray(parsedBody)) {
        throw new Error('Request payload must be a JSON object');
      }
    } catch (err) {
      return finishBlocked({
        statusCode: 400,
        code: 'INVALID_JSON',
        message: `Malformed JSON payload rejected fail-closed: ${err.message}`,
        decision: 'BLOCK_INVALID_JSON',
        blockReason: 'invalid_json',
      });
    }

    const meta = adapter.extractMeta(parsedBody, headers);

    // Pre-Model Deterministic PII Vault Redaction
    const vault = new PiiVault({
      entities: policy.pii.enabled ? policy.pii.entities : [],
      preserveBomSku: policy.pii.preserve_bom_sku,
      normalizeUnicode: policy.pii.normalize_unicode,
    });
    const { sanitizedBody, inspectedTexts } = adapter.redactRequest(parsedBody, vault);

    // Blocked Prompt / Tool Pattern Inspection
    if (policy.mode === 'enforce' && policy.compiledBlockedPatterns.length > 0) {
      const combinedText = inspectedTexts.join('\n');
      for (const rule of policy.compiledBlockedPatterns) {
        if (rule.regex.test(combinedText)) {
          return finishBlocked({
            statusCode: 403,
            code: 'POLICY_BLOCKED_PATTERN',
            message: `${rule.reason} (${rule.id})`,
            decision: 'BLOCK_POLICY',
            blockReason: `pattern_${rule.id}`,
            model: meta.model,
          });
        }
      }
    }

    // Forward sanitized body to upstream
    let upstreamRes;
    try {
      upstreamRes = await upstreamTransport({
        protocol,
        path: pathname,
        headers,
        body: sanitizedBody,
        stream: meta.stream,
        meta,
        policy,
      });
    } catch (err) {
      const latencyMs = performance.now() - reqStart;
      auditLedger.record({
        requestId,
        protocol,
        role: roleHeader,
        model: meta.model,
        piiCount: vault.totalRedacted,
        entityTypes: vault.getSummary().entityTypes,
        decision: 'ERROR_UPSTREAM',
        latencyMs,
      });
      metrics.incRequest({ protocol, role: roleHeader, decision: 'ERROR_UPSTREAM', stream: meta.stream });
      metrics.observeLatency(protocol, latencyMs);
      return sendJson(
        res,
        502,
        {
          error: {
            code: 'UPSTREAM_ERROR',
            message: `Upstream request failed: ${err.message}`,
            request_id: requestId,
          },
        },
        { 'x-nexusclaw-request-id': requestId, 'x-nexusclaw-policy-hash': policy.policyHash }
      );
    }

    const piiSummary = vault.getSummary();
    for (const [entType, cnt] of Object.entries(piiSummary.countsByType)) {
      metrics.incPiiRedacted(entType, cnt);
    }

    // Streaming SSE Response Path
    if (upstreamRes.isStream) {
      const transformer = adapter.createStreamTransformer(vault, roleCfg.pii_restore_mode);
      const preStreamReceipt =
        roleCfg.pii_restore_mode === 'restored' && vault.totalRedacted > 0
          ? `rcpt_${createHash('sha256')
              .update(`${requestId}:${roleHeader}:${[...vault.tokenToEntry.keys()].join(',')}`)
              .digest('hex')
              .slice(0, 24)}`
          : null;

      const decision =
        vault.totalRedacted === 0
          ? 'ALLOW'
          : roleCfg.pii_restore_mode === 'restored'
          ? 'ALLOW_RESTORED'
          : 'ALLOW_REDACTED';

      const resHeaders = {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-cache, no-transform',
        connection: 'keep-alive',
        'x-accel-buffering': 'no',
        'x-nexusclaw-request-id': requestId,
        'x-nexusclaw-policy-hash': policy.policyHash,
        'x-nexusclaw-role': roleHeader,
        'x-nexusclaw-pii-redacted': String(vault.totalRedacted),
        'x-nexusclaw-decision': decision,
      };
      if (preStreamReceipt) {
        resHeaders['x-nexusclaw-restore-receipt'] = preStreamReceipt;
      }

      res.writeHead(upstreamRes.status || 200, resHeaders);

      if (Array.isArray(upstreamRes.streamChunks)) {
        for (const chunk of upstreamRes.streamChunks) {
          const transformed = transformer.pushChunk(chunk);
          if (transformed) res.write(transformed);
        }
        const flushed = transformer.flush();
        if (flushed) res.write(flushed);
        res.end();
      } else if (upstreamRes.readableStream) {
        await new Promise((resolveStream, rejectStream) => {
          upstreamRes.readableStream.setEncoding('utf8');
          upstreamRes.readableStream.on('data', (chunk) => {
            const transformed = transformer.pushChunk(chunk);
            if (transformed) res.write(transformed);
          });
          upstreamRes.readableStream.on('end', () => {
            const flushed = transformer.flush();
            if (flushed) res.write(flushed);
            res.end();
            resolveStream();
          });
          upstreamRes.readableStream.on('error', (err) => {
            res.end();
            rejectStream(err);
          });
        });
      } else {
        res.end();
      }

      const latencyMs = performance.now() - reqStart;
      auditLedger.record({
        requestId,
        protocol,
        role: roleHeader,
        model: meta.model,
        piiCount: vault.totalRedacted,
        entityTypes: piiSummary.entityTypes,
        decision,
        latencyMs,
      });
      metrics.incRequest({ protocol, role: roleHeader, decision, stream: true });
      metrics.observeLatency(protocol, latencyMs);
      return;
    }

    // Non-Streaming JSON Response Path
    let restoredBodyText = upstreamRes.bodyText || '';
    try {
      const upstreamJson = JSON.parse(restoredBodyText);
      const restoredObj = adapter.restoreResponse(upstreamJson, vault, roleCfg.pii_restore_mode);
      restoredBodyText = JSON.stringify(restoredObj);
    } catch {
      // Upstream returned non-JSON error body; still sanitize/restore raw tokens safely
      restoredBodyText = vault.restoreText(restoredBodyText, roleCfg.pii_restore_mode);
    }

    const receipt = vault.buildRestoreReceipt(requestId, roleHeader);
    const decision =
      vault.totalRedacted === 0
        ? 'ALLOW'
        : receipt
        ? 'ALLOW_RESTORED'
        : 'ALLOW_REDACTED';

    const latencyMs = performance.now() - reqStart;
    auditLedger.record({
      requestId,
      protocol,
      role: roleHeader,
      model: meta.model,
      piiCount: vault.totalRedacted,
      entityTypes: piiSummary.entityTypes,
      decision,
      latencyMs,
    });
    metrics.incRequest({ protocol, role: roleHeader, decision, stream: false });
    metrics.observeLatency(protocol, latencyMs);

    const resHeaders = {
      'content-type': 'application/json; charset=utf-8',
      'content-length': Buffer.byteLength(restoredBodyText),
      'x-nexusclaw-request-id': requestId,
      'x-nexusclaw-policy-hash': policy.policyHash,
      'x-nexusclaw-role': roleHeader,
      'x-nexusclaw-pii-redacted': String(vault.totalRedacted),
      'x-nexusclaw-decision': decision,
    };
    if (receipt) {
      resHeaders['x-nexusclaw-restore-receipt'] = receipt;
    }
    res.writeHead(upstreamRes.status || 200, resHeaders);
    res.end(restoredBodyText);
  }

  /**
   * Sandbox-safe in-process HTTP request/response dispatcher.
   * Executes the exact same handler(req, res) without opening a loopback TCP socket.
   */
  async function dispatch({ method = 'GET', url = '/', headers = {}, body = null }) {
    const normalizedHeaders = {};
    for (const [k, v] of Object.entries(headers)) {
      normalizedHeaders[k.toLowerCase()] = v;
    }

    const payloadBuf =
      body === null || body === undefined
        ? null
        : Buffer.isBuffer(body)
        ? body
        : typeof body === 'string'
        ? Buffer.from(body, 'utf8')
        : Buffer.from(JSON.stringify(body), 'utf8');

    const req = new Readable({
      read() {
        if (payloadBuf) this.push(payloadBuf);
        this.push(null);
      },
    });
    req.method = method.toUpperCase();
    req.url = url;
    req.headers = normalizedHeaders;

    let statusCode = 200;
    const resHeaders = {};
    const outChunks = [];

    const res = {
      setHeader(name, value) {
        resHeaders[name.toLowerCase()] = String(value);
      },
      getHeader(name) {
        return resHeaders[name.toLowerCase()];
      },
      writeHead(code, hdrs = {}) {
        statusCode = code;
        for (const [k, v] of Object.entries(hdrs)) {
          resHeaders[k.toLowerCase()] = String(v);
        }
      },
      write(chunk) {
        outChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8'));
        return true;
      },
      end(chunk) {
        if (chunk !== undefined && chunk !== null) {
          outChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8'));
        }
      },
    };

    await handler(req, res);

    const bodyText = Buffer.concat(outChunks).toString('utf8');
    return {
      status: statusCode,
      headers: resHeaders,
      body: bodyText,
      json() {
        return JSON.parse(bodyText);
      },
    };
  }

  function close() {
    policyLoader.off('reload', onReload);
    policyLoader.off('rollback', onRollback);
    policyLoader.stopWatching();
    auditLedger.close();
  }

  return {
    handler,
    dispatch,
    policyLoader,
    auditLedger,
    metrics,
    rateLimiter,
    close,
  };
}
