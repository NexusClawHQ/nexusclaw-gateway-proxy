/**
 * Multi-Protocol AI Governance Upstream Adapters
 * Zero external dependencies.
 *
 * Supported protocols:
 *   1. OpenAI-compatible:  POST /v1/chat/completions
 *      (OpenAI, DeepSeek, vLLM, Ollama, Qwen OpenAI-compat; JSON + SSE, multimodal arrays, tool_calls)
 *   2. Alibaba DashScope:  POST /api/v1/services/aigc/text-generation/generation
 *      (input.messages / input.prompt, output.choices / output.text, JSON + SSE)
 *   3. Anthropic Messages: POST /v1/messages
 *      (system, messages[] content blocks, content[].text, Anthropic SSE event: content_block_delta)
 */

import { SseFrameParser, StreamingTokenRestorer, formatSseFrame } from './sse-stream-filter.mjs';

export const PROTOCOL_ROUTES = Object.freeze({
  '/v1/chat/completions': 'openai',
  '/api/v1/services/aigc/text-generation/generation': 'dashscope',
  '/v1/messages': 'anthropic',
});

export function resolveProtocolByPath(pathname) {
  return PROTOCOL_ROUTES[pathname] || null;
}

function deepClone(obj) {
  return structuredClone(obj);
}

/**
 * Recursively redact all string values inside a structured JSON object (e.g. tool_use.input).
 */
function redactUnknownValue(val, vault, inspectCollector) {
  if (typeof val === 'string') {
    inspectCollector.push(val);
    return vault.redactText(val).text;
  }
  if (Array.isArray(val)) {
    return val.map((item) => redactUnknownValue(item, vault, inspectCollector));
  }
  if (val && typeof val === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] = redactUnknownValue(v, vault, inspectCollector);
    }
    return out;
  }
  return val;
}

function restoreUnknownValue(val, vault, restoreMode) {
  if (typeof val === 'string') {
    return vault.restoreText(val, restoreMode);
  }
  if (Array.isArray(val)) {
    return val.map((item) => restoreUnknownValue(item, vault, restoreMode));
  }
  if (val && typeof val === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] = restoreUnknownValue(v, vault, restoreMode);
    }
    return out;
  }
  return val;
}

function redactContentArray(parts, vault, inspectCollector) {
  return parts.map((part) => {
    if (typeof part === 'string') {
      inspectCollector.push(part);
      return vault.redactText(part).text;
    }
    if (!part || typeof part !== 'object') return part;
    const copy = { ...part };
    if (typeof copy.text === 'string') {
      inspectCollector.push(copy.text);
      copy.text = vault.redactText(copy.text).text;
    }
    if (copy.type === 'tool_use' && copy.input !== undefined) {
      copy.input = redactUnknownValue(copy.input, vault, inspectCollector);
    }
    if (copy.type === 'tool_result' && copy.content !== undefined) {
      if (typeof copy.content === 'string') {
        inspectCollector.push(copy.content);
        copy.content = vault.redactText(copy.content).text;
      } else if (Array.isArray(copy.content)) {
        copy.content = redactContentArray(copy.content, vault, inspectCollector);
      }
    }
    return copy;
  });
}

function restoreContentArray(parts, vault, restoreMode) {
  return parts.map((part) => {
    if (typeof part === 'string') {
      return vault.restoreText(part, restoreMode);
    }
    if (!part || typeof part !== 'object') return part;
    const copy = { ...part };
    if (typeof copy.text === 'string') {
      copy.text = vault.restoreText(copy.text, restoreMode);
    }
    if (typeof copy.thinking === 'string') {
      copy.thinking = vault.restoreText(copy.thinking, restoreMode);
    }
    if (copy.type === 'tool_use' && copy.input !== undefined) {
      copy.input = restoreUnknownValue(copy.input, vault, restoreMode);
    }
    return copy;
  });
}

// ============================================================================
// 1. OpenAI Adapter (/v1/chat/completions)
// ============================================================================

const openaiAdapter = {
  protocol: 'openai',
  path: '/v1/chat/completions',

  extractMeta(body) {
    return {
      model: typeof body.model === 'string' && body.model ? body.model : 'unknown',
      stream: body.stream === true,
    };
  },

  redactRequest(body, vault) {
    const sanitized = deepClone(body);
    const inspectedTexts = [];

    if (Array.isArray(sanitized.messages)) {
      for (const msg of sanitized.messages) {
        if (!msg || typeof msg !== 'object') continue;
        if (typeof msg.content === 'string') {
          inspectedTexts.push(msg.content);
          msg.content = vault.redactText(msg.content).text;
        } else if (Array.isArray(msg.content)) {
          msg.content = redactContentArray(msg.content, vault, inspectedTexts);
        }

        if (Array.isArray(msg.tool_calls)) {
          for (const tc of msg.tool_calls) {
            if (tc && tc.function && typeof tc.function.arguments === 'string') {
              inspectedTexts.push(tc.function.arguments);
              tc.function.arguments = vault.redactText(tc.function.arguments).text;
            }
          }
        }

        if (msg.function_call && typeof msg.function_call.arguments === 'string') {
          inspectedTexts.push(msg.function_call.arguments);
          msg.function_call.arguments = vault.redactText(msg.function_call.arguments).text;
        }
      }
    }

    return { sanitizedBody: sanitized, inspectedTexts };
  },

  restoreResponse(body, vault, restoreMode) {
    const restored = deepClone(body);
    if (Array.isArray(restored.choices)) {
      for (const choice of restored.choices) {
        const msg = choice && choice.message;
        if (!msg || typeof msg !== 'object') continue;
        if (typeof msg.content === 'string') {
          msg.content = vault.restoreText(msg.content, restoreMode);
        } else if (Array.isArray(msg.content)) {
          msg.content = restoreContentArray(msg.content, vault, restoreMode);
        }
        if (typeof msg.reasoning_content === 'string') {
          msg.reasoning_content = vault.restoreText(msg.reasoning_content, restoreMode);
        }
        if (Array.isArray(msg.tool_calls)) {
          for (const tc of msg.tool_calls) {
            if (tc && tc.function && typeof tc.function.arguments === 'string') {
              tc.function.arguments = vault.restoreText(tc.function.arguments, restoreMode);
            }
          }
        }
      }
    }
    return restored;
  },

  createStreamTransformer(vault, restoreMode) {
    const parser = new SseFrameParser();
    const restorers = new Map();
    let lastChunkMeta = { id: 'chatcmpl-flush', object: 'chat.completion.chunk', created: Math.floor(Date.now() / 1000), model: 'unknown' };

    const getRestorer = (key) => {
      let r = restorers.get(key);
      if (!r) {
        r = new StreamingTokenRestorer(vault, restoreMode);
        restorers.set(key, r);
      }
      return r;
    };

    const flushPendingFrames = () => {
      let extra = '';
      for (const [key, restorer] of restorers.entries()) {
        const leftover = restorer.flush();
        if (!leftover) continue;
        const [choiceIdxStr, field] = key.split(':');
        const index = Number(choiceIdxStr) || 0;
        const delta = field === 'reasoning' ? { reasoning_content: leftover } : { content: leftover };
        const synth = {
          id: lastChunkMeta.id,
          object: lastChunkMeta.object,
          created: lastChunkMeta.created,
          model: lastChunkMeta.model,
          choices: [{ index, delta, finish_reason: null }],
        };
        extra += formatSseFrame({ data: JSON.stringify(synth) });
      }
      return extra;
    };

    const processFrame = (frame) => {
      if (frame.data === null) return formatSseFrame(frame);
      if (frame.data.trim() === '[DONE]') {
        return flushPendingFrames() + formatSseFrame({ data: '[DONE]' });
      }
      let parsed;
      try {
        parsed = JSON.parse(frame.data);
      } catch {
        return formatSseFrame(frame);
      }

      if (parsed.id) lastChunkMeta.id = parsed.id;
      if (parsed.model) lastChunkMeta.model = parsed.model;
      if (parsed.created) lastChunkMeta.created = parsed.created;

      if (Array.isArray(parsed.choices)) {
        for (const choice of parsed.choices) {
          const idx = choice.index ?? 0;
          const delta = choice.delta;
          if (delta && typeof delta === 'object') {
            if (typeof delta.content === 'string') {
              delta.content = getRestorer(`${idx}:content`).push(delta.content);
            }
            if (typeof delta.reasoning_content === 'string') {
              delta.reasoning_content = getRestorer(`${idx}:reasoning`).push(delta.reasoning_content);
            }
            if (Array.isArray(delta.tool_calls)) {
              for (const tc of delta.tool_calls) {
                const tcIdx = tc.index ?? 0;
                if (tc.function && typeof tc.function.arguments === 'string') {
                  tc.function.arguments = getRestorer(`${idx}:tool_${tcIdx}`).push(tc.function.arguments);
                }
              }
            }
          }
          // If this choice has finish_reason, flush its buffered text right into this frame
          if (choice.finish_reason !== null && choice.finish_reason !== undefined) {
            const contentRestorer = restorers.get(`${idx}:content`);
            if (contentRestorer) {
              const tail = contentRestorer.flush();
              if (tail) {
                choice.delta = choice.delta || {};
                choice.delta.content = (choice.delta.content || '') + tail;
              }
            }
          }
        }
      }

      return formatSseFrame({
        ...frame,
        data: JSON.stringify(parsed),
      });
    };

    return {
      pushChunk(chunk) {
        const frames = parser.push(chunk);
        let out = '';
        for (const f of frames) out += processFrame(f);
        return out;
      },
      flush() {
        const frames = parser.flush();
        let out = '';
        for (const f of frames) out += processFrame(f);
        out += flushPendingFrames();
        return out;
      },
      getStats() {
        let tokensResolved = 0;
        let splitTokensResolved = 0;
        for (const r of restorers.values()) {
          tokensResolved += r.tokensResolved;
          splitTokensResolved += r.splitTokensResolved;
        }
        return { tokensResolved, splitTokensResolved };
      },
    };
  },
};

// ============================================================================
// 2. Alibaba DashScope Adapter (/api/v1/services/aigc/text-generation/generation)
// ============================================================================

const dashscopeAdapter = {
  protocol: 'dashscope',
  path: '/api/v1/services/aigc/text-generation/generation',

  extractMeta(body, headers = {}) {
    const sseHeader = String(headers['x-dashscope-sse'] || '').toLowerCase() === 'enable';
    const acceptSse = String(headers['accept'] || '').toLowerCase().includes('text/event-stream');
    const incremental = Boolean(body.parameters && body.parameters.incremental_output === true);
    return {
      model: typeof body.model === 'string' && body.model ? body.model : 'qwen-plus',
      stream: body.stream === true || sseHeader || acceptSse || incremental,
    };
  },

  redactRequest(body, vault) {
    const sanitized = deepClone(body);
    const inspectedTexts = [];

    if (sanitized.input && typeof sanitized.input === 'object') {
      if (typeof sanitized.input.prompt === 'string') {
        inspectedTexts.push(sanitized.input.prompt);
        sanitized.input.prompt = vault.redactText(sanitized.input.prompt).text;
      }
      if (Array.isArray(sanitized.input.messages)) {
        for (const msg of sanitized.input.messages) {
          if (!msg || typeof msg !== 'object') continue;
          if (typeof msg.content === 'string') {
            inspectedTexts.push(msg.content);
            msg.content = vault.redactText(msg.content).text;
          } else if (Array.isArray(msg.content)) {
            msg.content = redactContentArray(msg.content, vault, inspectedTexts);
          }
        }
      }
    }

    return { sanitizedBody: sanitized, inspectedTexts };
  },

  restoreResponse(body, vault, restoreMode) {
    const restored = deepClone(body);
    if (restored.output && typeof restored.output === 'object') {
      if (typeof restored.output.text === 'string') {
        restored.output.text = vault.restoreText(restored.output.text, restoreMode);
      }
      if (Array.isArray(restored.output.choices)) {
        for (const choice of restored.output.choices) {
          const msg = choice && choice.message;
          if (!msg || typeof msg !== 'object') continue;
          if (typeof msg.content === 'string') {
            msg.content = vault.restoreText(msg.content, restoreMode);
          } else if (Array.isArray(msg.content)) {
            msg.content = restoreContentArray(msg.content, vault, restoreMode);
          }
          if (Array.isArray(msg.tool_calls)) {
            for (const tc of msg.tool_calls) {
              if (tc && tc.function && typeof tc.function.arguments === 'string') {
                tc.function.arguments = vault.restoreText(tc.function.arguments, restoreMode);
              }
            }
          }
        }
      }
    }
    return restored;
  },

  createStreamTransformer(vault, restoreMode) {
    const parser = new SseFrameParser();
    const restorers = new Map();
    let lastRequestId = 'dashscope-flush';

    const getRestorer = (key) => {
      let r = restorers.get(key);
      if (!r) {
        r = new StreamingTokenRestorer(vault, restoreMode);
        restorers.set(key, r);
      }
      return r;
    };

    const flushPendingFrames = () => {
      let extra = '';
      const textRestorer = restorers.get('output_text');
      const textTail = textRestorer ? textRestorer.flush() : '';
      const choiceRestorer = restorers.get('choice:0');
      const choiceTail = choiceRestorer ? choiceRestorer.flush() : '';
      if (textTail || choiceTail) {
        const payload = {
          request_id: lastRequestId,
          output: {},
        };
        if (textTail) payload.output.text = textTail;
        if (choiceTail) {
          payload.output.choices = [{ finish_reason: 'stop', message: { role: 'assistant', content: choiceTail } }];
        }
        extra += formatSseFrame({ event: 'result', data: JSON.stringify(payload) });
      }
      return extra;
    };

    const processFrame = (frame) => {
      if (frame.data === null) return formatSseFrame(frame);
      if (frame.data.trim() === '[DONE]') {
        return flushPendingFrames() + formatSseFrame({ data: '[DONE]' });
      }
      let parsed;
      try {
        parsed = JSON.parse(frame.data);
      } catch {
        return formatSseFrame(frame);
      }

      if (parsed.request_id) lastRequestId = parsed.request_id;
      const outObj = parsed.output;
      if (outObj && typeof outObj === 'object') {
        if (typeof outObj.text === 'string') {
          outObj.text = getRestorer('output_text').push(outObj.text);
          if (outObj.finish_reason && outObj.finish_reason !== 'null') {
            outObj.text += getRestorer('output_text').flush();
          }
        }
        if (Array.isArray(outObj.choices)) {
          outObj.choices.forEach((choice, idx) => {
            if (choice && choice.message && typeof choice.message.content === 'string') {
              const r = getRestorer(`choice:${idx}`);
              choice.message.content = r.push(choice.message.content);
              if (choice.finish_reason && choice.finish_reason !== 'null') {
                choice.message.content += r.flush();
              }
            }
          });
        }
      }

      return formatSseFrame({
        ...frame,
        data: JSON.stringify(parsed),
      });
    };

    return {
      pushChunk(chunk) {
        const frames = parser.push(chunk);
        let out = '';
        for (const f of frames) out += processFrame(f);
        return out;
      },
      flush() {
        const frames = parser.flush();
        let out = '';
        for (const f of frames) out += processFrame(f);
        out += flushPendingFrames();
        return out;
      },
      getStats() {
        let tokensResolved = 0;
        let splitTokensResolved = 0;
        for (const r of restorers.values()) {
          tokensResolved += r.tokensResolved;
          splitTokensResolved += r.splitTokensResolved;
        }
        return { tokensResolved, splitTokensResolved };
      },
    };
  },
};

// ============================================================================
// 3. Anthropic Messages Adapter (/v1/messages)
// ============================================================================

const anthropicAdapter = {
  protocol: 'anthropic',
  path: '/v1/messages',

  extractMeta(body) {
    return {
      model: typeof body.model === 'string' && body.model ? body.model : 'claude-sonnet-4-20250514',
      stream: body.stream === true,
    };
  },

  redactRequest(body, vault) {
    const sanitized = deepClone(body);
    const inspectedTexts = [];

    if (typeof sanitized.system === 'string') {
      inspectedTexts.push(sanitized.system);
      sanitized.system = vault.redactText(sanitized.system).text;
    } else if (Array.isArray(sanitized.system)) {
      sanitized.system = redactContentArray(sanitized.system, vault, inspectedTexts);
    }

    if (Array.isArray(sanitized.messages)) {
      for (const msg of sanitized.messages) {
        if (!msg || typeof msg !== 'object') continue;
        if (typeof msg.content === 'string') {
          inspectedTexts.push(msg.content);
          msg.content = vault.redactText(msg.content).text;
        } else if (Array.isArray(msg.content)) {
          msg.content = redactContentArray(msg.content, vault, inspectedTexts);
        }
      }
    }

    return { sanitizedBody: sanitized, inspectedTexts };
  },

  restoreResponse(body, vault, restoreMode) {
    const restored = deepClone(body);
    if (Array.isArray(restored.content)) {
      restored.content = restoreContentArray(restored.content, vault, restoreMode);
    }
    return restored;
  },

  createStreamTransformer(vault, restoreMode) {
    const parser = new SseFrameParser();
    const restorers = new Map();

    const getRestorer = (key) => {
      let r = restorers.get(key);
      if (!r) {
        r = new StreamingTokenRestorer(vault, restoreMode);
        restorers.set(key, r);
      }
      return r;
    };

    const flushBlock = (index) => {
      let extra = '';
      const textR = restorers.get(`block:${index}:text`);
      if (textR) {
        const tail = textR.flush();
        if (tail) {
          extra += formatSseFrame({
            event: 'content_block_delta',
            data: JSON.stringify({
              type: 'content_block_delta',
              index,
              delta: { type: 'text_delta', text: tail },
            }),
          });
        }
      }
      const jsonR = restorers.get(`block:${index}:json`);
      if (jsonR) {
        const tail = jsonR.flush();
        if (tail) {
          extra += formatSseFrame({
            event: 'content_block_delta',
            data: JSON.stringify({
              type: 'content_block_delta',
              index,
              delta: { type: 'input_json_delta', partial_json: tail },
            }),
          });
        }
      }
      const thinkR = restorers.get(`block:${index}:thinking`);
      if (thinkR) {
        const tail = thinkR.flush();
        if (tail) {
          extra += formatSseFrame({
            event: 'content_block_delta',
            data: JSON.stringify({
              type: 'content_block_delta',
              index,
              delta: { type: 'thinking_delta', thinking: tail },
            }),
          });
        }
      }
      return extra;
    };

    const processFrame = (frame) => {
      if (frame.data === null) return formatSseFrame(frame);
      let parsed;
      try {
        parsed = JSON.parse(frame.data);
      } catch {
        return formatSseFrame(frame);
      }

      const eventType = frame.event || parsed.type;
      const idx = parsed.index ?? 0;

      if (eventType === 'content_block_delta' && parsed.delta && typeof parsed.delta === 'object') {
        if (parsed.delta.type === 'text_delta' && typeof parsed.delta.text === 'string') {
          parsed.delta.text = getRestorer(`block:${idx}:text`).push(parsed.delta.text);
        } else if (parsed.delta.type === 'input_json_delta' && typeof parsed.delta.partial_json === 'string') {
          parsed.delta.partial_json = getRestorer(`block:${idx}:json`).push(parsed.delta.partial_json);
        } else if (parsed.delta.type === 'thinking_delta' && typeof parsed.delta.thinking === 'string') {
          parsed.delta.thinking = getRestorer(`block:${idx}:thinking`).push(parsed.delta.thinking);
        }
        return formatSseFrame({
          ...frame,
          event: frame.event || 'content_block_delta',
          data: JSON.stringify(parsed),
        });
      }

      if (eventType === 'content_block_stop') {
        return flushBlock(idx) + formatSseFrame(frame);
      }

      return formatSseFrame(frame);
    };

    return {
      pushChunk(chunk) {
        const frames = parser.push(chunk);
        let out = '';
        for (const f of frames) out += processFrame(f);
        return out;
      },
      flush() {
        const frames = parser.flush();
        let out = '';
        for (const f of frames) out += processFrame(f);
        // Flush any block whose content_block_stop wasn't seen
        const flushedIndices = new Set();
        for (const key of restorers.keys()) {
          const idx = Number(key.split(':')[1]) || 0;
          if (!flushedIndices.has(idx)) {
            flushedIndices.add(idx);
            out += flushBlock(idx);
          }
        }
        return out;
      },
      getStats() {
        let tokensResolved = 0;
        let splitTokensResolved = 0;
        for (const r of restorers.values()) {
          tokensResolved += r.tokensResolved;
          splitTokensResolved += r.splitTokensResolved;
        }
        return { tokensResolved, splitTokensResolved };
      },
    };
  },
};

export const ADAPTERS = Object.freeze({
  openai: openaiAdapter,
  dashscope: dashscopeAdapter,
  anthropic: anthropicAdapter,
});

export function getProtocolAdapter(protocol) {
  return ADAPTERS[protocol] || null;
}
