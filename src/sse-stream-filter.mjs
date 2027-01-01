/**
 * Chunk-Boundary-Safe SSE Streaming Lookahead Token Restorer & SSE Frame Parser
 * Zero external dependencies.
 *
 * Guarantees:
 *   1. Normal text without '[' streams immediately with zero stalling.
 *   2. Typed vault tokens split across arbitrary chunk boundaries (e.g. "[CN_PH", "ONE_a1b", "2c3d4]")
 *      are lookahead-buffered (max 23 chars) and resolved atomically per X-NexusClaw-Role policy.
 *   3. Non-token brackets (e.g. "[1, 2]", "[Note]", "[[CN_PHONE_...]]") are released cleanly
 *      without deadlocking or dropping characters.
 *   4. Raw SSE byte/string frames split across TCP segments are reassembled cleanly on \n\n / \r\n\r\n.
 */

import { SUPPORTED_ENTITIES } from './pii-engine.mjs';

const ENTITY_PREFIXES = SUPPORTED_ENTITIES.map((e) => `${e}_`);
const MAX_TOKEN_BODY_LEN = Math.max(...ENTITY_PREFIXES.map((p) => p.length)) + 8; // without '[' and ']'
const HEX_RE = /^[0-9a-f]*$/;

/**
 * Returns true if `candidate` (starting with '[' and containing no ']')
 * could still become a valid vault token [<ENTITY>_<8hex>] when more chunks arrive.
 */
export function isPotentialTokenPrefix(candidate) {
  if (!candidate || candidate[0] !== '[') return false;
  const body = candidate.slice(1);
  if (body.length === 0) return true;
  if (body.length > MAX_TOKEN_BODY_LEN) return false;

  for (let i = 0; i < ENTITY_PREFIXES.length; i++) {
    const prefix = ENTITY_PREFIXES[i];
    if (body.length <= prefix.length) {
      if (prefix.startsWith(body)) return true;
    } else if (body.startsWith(prefix)) {
      const hexPart = body.slice(prefix.length);
      if (hexPart.length <= 8 && HEX_RE.test(hexPart)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Stateful lookahead token restorer for streaming LLM delta strings.
 */
export class StreamingTokenRestorer {
  constructor(vault, restoreMode) {
    this.vault = vault;
    this.restoreMode = restoreMode;
    this.pending = '';
    this.tokensResolved = 0;
    this.splitTokensResolved = 0;
    this._pendingChunkCount = 0;
  }

  /**
   * Feed a delta string chunk and return the immediately safe-to-emit output string.
   */
  push(chunk) {
    if (typeof chunk !== 'string' || chunk.length === 0) return '';

    // Fast path: tokenized mode or empty vault needs zero lookahead
    if (this.restoreMode === 'tokenized' || !this.vault || this.vault.tokenToEntry.size === 0) {
      return chunk;
    }

    const hadPending = this.pending.length > 0;
    this.pending += chunk;
    if (hadPending) {
      this._pendingChunkCount += 1;
    } else {
      this._pendingChunkCount = 1;
    }

    let output = '';

    while (this.pending.length > 0) {
      const openIdx = this.pending.indexOf('[');
      if (openIdx === -1) {
        output += this.pending;
        this.pending = '';
        this._pendingChunkCount = 0;
        break;
      }

      if (openIdx > 0) {
        output += this.pending.slice(0, openIdx);
        this.pending = this.pending.slice(openIdx);
        this._pendingChunkCount = 1;
      }

      // Now this.pending starts with '['
      const closeIdx = this.pending.indexOf(']');
      if (closeIdx !== -1) {
        const candidate = this.pending.slice(0, closeIdx + 1);
        if (this.vault.hasToken(candidate)) {
          output += this.vault.resolveToken(candidate, this.restoreMode);
          this.tokensResolved += 1;
          if (this._pendingChunkCount > 1) {
            this.splitTokensResolved += 1;
          }
          this.pending = this.pending.slice(closeIdx + 1);
          this._pendingChunkCount = this.pending.length > 0 ? 1 : 0;
          continue;
        }
        // Not a vault token (could be "[foo [CN_PHONE_...]]" or "[1]"): emit '[' and re-scan
        output += '[';
        this.pending = this.pending.slice(1);
        continue;
      }

      // No closing ']' yet: check whether this.pending is a valid token prefix
      if (isPotentialTokenPrefix(this.pending)) {
        // Hold in buffer until more chunks arrive or flush() is called
        break;
      }

      // Impossible to become a vault token: release '[' and continue scanning remainder
      output += '[';
      this.pending = this.pending.slice(1);
    }

    return output;
  }

  /**
   * Flush any remaining buffered prefix when the stream closes.
   */
  flush() {
    if (!this.pending) return '';
    const remaining = this.pending;
    this.pending = '';
    this._pendingChunkCount = 0;
    return remaining;
  }
}

/**
 * Incremental Server-Sent Events (SSE) frame parser resilient to arbitrary TCP chunk splits.
 */
export class SseFrameParser {
  constructor() {
    this.buffer = '';
    this.decoder = new TextDecoder('utf-8');
    this._decoderPending = false;
  }

  /**
   * Append text to the frame buffer and normalize CRLF line endings.
   */
  _appendText(text) {
    if (!text) return;
    this.buffer = (this.buffer + text).replace(/\r\n/g, '\n');
  }

  /**
   * Feed a raw UTF-8 chunk (string, Buffer, Uint8Array, or ArrayBuffer) and return
   * complete parsed SSE frame objects. Byte chunks are decoded incrementally with
   * TextDecoder({ stream: true }) so multi-byte characters split across arbitrary
   * 1-byte or 2-byte TCP slices are reassembled without U+FFFD replacement chars.
   */
  push(chunk) {
    if (chunk === null || chunk === undefined) return [];
    let text;
    if (typeof chunk === 'string') {
      if (this._decoderPending) {
        text = this.decoder.decode() + chunk;
        this._decoderPending = false;
      } else {
        text = chunk;
      }
    } else if (chunk instanceof Uint8Array || ArrayBuffer.isView(chunk) || chunk instanceof ArrayBuffer) {
      text = this.decoder.decode(chunk, { stream: true });
      this._decoderPending = true;
    } else {
      text = String(chunk);
    }
    this._appendText(text);
    const frames = [];

    let sepIdx;
    while ((sepIdx = this.buffer.indexOf('\n\n')) !== -1) {
      const rawBlock = this.buffer.slice(0, sepIdx);
      this.buffer = this.buffer.slice(sepIdx + 2);
      if (rawBlock.trim().length === 0) continue;
      frames.push(parseSseBlock(rawBlock));
    }

    return frames;
  }

  /**
   * Flush any trailing unterminated SSE frame and pending decoder bytes at EOF.
   */
  flush() {
    if (this._decoderPending) {
      this._appendText(this.decoder.decode());
      this._decoderPending = false;
    }
    if (this.buffer.trim().length === 0) {
      this.buffer = '';
      return [];
    }
    const frame = parseSseBlock(this.buffer);
    this.buffer = '';
    return [frame];
  }
}

function parseSseBlock(block) {
  const lines = block.split('\n');
  let event = null;
  let id = null;
  let retry = null;
  const dataLines = [];
  const comments = [];

  for (const line of lines) {
    if (line.startsWith(':')) {
      comments.push(line.slice(1));
      continue;
    }
    const colonIdx = line.indexOf(':');
    let field;
    let value;
    if (colonIdx === -1) {
      field = line;
      value = '';
    } else {
      field = line.slice(0, colonIdx);
      value = line.slice(colonIdx + 1);
      if (value.startsWith(' ')) value = value.slice(1);
    }
    if (field === 'event') event = value;
    else if (field === 'id') id = value;
    else if (field === 'retry') retry = value;
    else if (field === 'data') dataLines.push(value);
  }

  return {
    event,
    id,
    retry,
    data: dataLines.length > 0 ? dataLines.join('\n') : null,
    comments,
  };
}

/**
 * Serialize a parsed SSE frame back to wire format.
 */
export function formatSseFrame(frame) {
  let out = '';
  if (frame.comments && frame.comments.length > 0) {
    for (const c of frame.comments) out += `:${c}\n`;
  }
  if (frame.id !== null && frame.id !== undefined) out += `id: ${frame.id}\n`;
  if (frame.event !== null && frame.event !== undefined) out += `event: ${frame.event}\n`;
  if (frame.retry !== null && frame.retry !== undefined) out += `retry: ${frame.retry}\n`;
  if (frame.data !== null && frame.data !== undefined) {
    const lines = String(frame.data).split('\n');
    for (const line of lines) {
      out += `data: ${line}\n`;
    }
  }
  return `${out}\n`;
}
