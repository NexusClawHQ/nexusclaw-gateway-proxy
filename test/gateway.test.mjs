import test from 'node:test';
import assert from 'node:assert/strict';
import {
  readFileSync,
  writeFileSync,
  mkdtempSync,
  rmSync,
  existsSync,
  readdirSync,
  statSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { Readable } from 'node:stream';

import {
  PiiVault,
  isValidCnId,
  isValidCnPhone,
  isValidLuhnBankCard,
  isValidIban,
  isValidUsSsn,
  isValidEmail,
  isValidJpMyNumber,
  isValidTwId,
  isValidDeSteuerId,
  StreamingTokenRestorer,
  SseFrameParser,
  formatSseFrame,
  parseStrictYaml,
  validateAndCompilePolicy,
  PolicyLoader,
  SqliteAuditLedger,
  createGatewayHandler,
  createSimulatedUpstreamTransport,
} from '../src/index.mjs';

const __dirname = fileURLToPath(new URL('.', import.meta.url));
const ROOT_DIR = resolve(__dirname, '..');
const DEFAULT_POLICY_PATH = resolve(ROOT_DIR, 'config/policy.yaml');

const VALID_VECTORS = {
  CN_ID: '310101199005150012',
  CN_PHONE: '13800138000',
  BANK_CARD: '6222021001112222333',
  IBAN: 'DE89 3704 0044 0532 0130 00',
  US_SSN: '123-45-6789',
  EMAIL: 'compliance.ops@example-enterprise.com',
  JP_MYNUMBER: '123456789018',
  TW_ID: 'A123456789',
  DE_STEUER_ID: '86095742719',
};

function collectAllSseDeltaText(protocol, sseBody) {
  const parser = new SseFrameParser();
  const frames = [...parser.push(sseBody), ...parser.flush()];
  let text = '';
  let sawDone = false;
  for (const f of frames) {
    if (!f.data) continue;
    if (f.data.trim() === '[DONE]') {
      sawDone = true;
      continue;
    }
    const obj = JSON.parse(f.data);
    if (protocol === 'openai') {
      text += obj.choices?.[0]?.delta?.content || '';
    } else if (protocol === 'dashscope') {
      text += obj.output?.choices?.[0]?.message?.content || obj.output?.text || '';
    } else if (protocol === 'anthropic') {
      if (obj.type === 'content_block_delta' && obj.delta?.type === 'text_delta') {
        text += obj.delta.text || '';
      }
    }
  }
  return { text, sawDone, frameCount: frames.length };
}

test('01. PII engine validates all 9 checksum entity types and rejects invalid checksums', () => {
  assert.equal(isValidCnId(VALID_VECTORS.CN_ID), true);
  assert.equal(isValidCnId('310101199005150019'), false); // bad GB 11643-1999 check digit
  assert.equal(isValidCnPhone(VALID_VECTORS.CN_PHONE), true);
  assert.equal(isValidCnPhone('12800138000'), false);
  assert.equal(isValidLuhnBankCard(VALID_VECTORS.BANK_CARD), true);
  assert.equal(isValidLuhnBankCard('6222021001112222334'), false); // bad Luhn
  assert.equal(isValidIban(VALID_VECTORS.IBAN), true);
  assert.equal(isValidIban('DE89 3704 0044 0532 0130 01'), false); // bad Mod-97
  assert.equal(isValidUsSsn(VALID_VECTORS.US_SSN), true);
  assert.equal(isValidUsSsn('666-12-3456'), false); // invalid SSN area 666
  assert.equal(isValidEmail(VALID_VECTORS.EMAIL), true);
  assert.equal(isValidJpMyNumber(VALID_VECTORS.JP_MYNUMBER), true);
  assert.equal(isValidJpMyNumber('123456789011'), false); // bad MyNumber check digit
  assert.equal(isValidTwId(VALID_VECTORS.TW_ID), true);
  assert.equal(isValidTwId('A123456780'), false); // bad TW checksum
  assert.equal(isValidDeSteuerId(VALID_VECTORS.DE_STEUER_ID), true);
  assert.equal(isValidDeSteuerId('86095742710'), false); // bad Mod 11,10

  const vault = new PiiVault();
  const input = [
    `ID=${VALID_VECTORS.CN_ID}`,
    `Phone=${VALID_VECTORS.CN_PHONE}`,
    `Card=${VALID_VECTORS.BANK_CARD}`,
    `IBAN=${VALID_VECTORS.IBAN}`,
    `SSN: ${VALID_VECTORS.US_SSN}`,
    `Email=${VALID_VECTORS.EMAIL}`,
    `JP=${VALID_VECTORS.JP_MYNUMBER}`,
    `TW=${VALID_VECTORS.TW_ID}`,
    `Steuer-ID=${VALID_VECTORS.DE_STEUER_ID}`,
  ].join(' | ');

  const { text, matches } = vault.redactText(input);
  assert.equal(matches.length, 9);
  for (const raw of Object.values(VALID_VECTORS)) {
    assert.equal(text.includes(raw), false, `Raw secret ${raw} must not remain in redacted text`);
  }
  assert.equal(vault.getSummary().entityTypes.length, 9);
});

test('02. PII engine defeats Unicode ZWSP, BiDi overrides, fullwidth digits, and dash homoglyphs', () => {
  const vault = new PiiVault();
  const obfuscated =
    'Contact 138\u200B0013\u202E8000 and fullwidth \uFF11\uFF13\uFF18\uFF10\uFF10\uFF11\uFF13\uFF18\uFF10\uFF10\uFF10 and SSN: 123\u201345\u20136789';
  const { text, matches } = vault.redactText(obfuscated);
  assert.equal(matches.length, 3);
  assert.equal(matches[0].token, matches[1].token, 'Same canonical CN_PHONE must map to identical token');
  assert.equal(text.includes('138'), false);
  assert.equal(text.includes('6789'), false);
});

test('03. BOM/SKU/SN/PART hard negatives are preserved while "SSN: " is NEVER suppressed', () => {
  const vault = new PiiVault({ preserveBomSku: true });
  const text =
    'WorkOrder BOM-2026-13800138000 SKU: 6222021001112222333 SN: 123-45-6789 PART-NO: 4532-0151-1283-0366 | Employee SSN: 123-45-6789';
  const result = vault.redactText(text);

  assert.equal(result.matches.length, 1, 'Only the real "SSN: 123-45-6789" must be tokenized');
  assert.equal(result.matches[0].entityType, 'US_SSN');
  assert.equal(result.text.includes('BOM-2026-13800138000'), true);
  assert.equal(result.text.includes('SKU: 6222021001112222333'), true);
  assert.equal(result.text.includes('SN: 123-45-6789'), true);
  assert.equal(result.text.includes('PART-NO: 4532-0151-1283-0366'), true);
  assert.equal(result.text.includes('Employee SSN: [US_SSN_'), true);
});

test('04. RBAC restoration resolves masked for frontline/regional, raw+receipt for admin_compliance, token for external', () => {
  const vault = new PiiVault();
  const { text } = vault.redactText(`Phone ${VALID_VECTORS.CN_PHONE}, Email ${VALID_VECTORS.EMAIL}`);

  const frontline = vault.restoreText(text, 'masked');
  assert.equal(frontline, 'Phone 138****8000, Email co***@example-enterprise.com');

  const tokenized = vault.restoreText(text, 'tokenized');
  assert.equal(tokenized, text);

  const admin = vault.restoreText(text, 'restored');
  assert.equal(admin, `Phone ${VALID_VECTORS.CN_PHONE}, Email ${VALID_VECTORS.EMAIL}`);
  const receipt = vault.buildRestoreReceipt('req_test_04', 'admin_compliance');
  assert.match(receipt, /^rcpt_[0-9a-f]{24}$/);
});

test('05. StreamingTokenRestorer reassembles tokens split across arbitrary chunk boundaries', () => {
  const vault = new PiiVault();
  const { text, matches } = vault.redactText(`Call ${VALID_VECTORS.CN_PHONE} now`);
  const token = matches[0].token; // e.g. [CN_PHONE_a1b2c3d4]

  // Split across 3 irregular chunks matching the prompt example: "[CN_PH", "ONE_a1b", "2c3d4]"
  const chunks3 = ['Call ', token.slice(0, 6), token.slice(6, 13), token.slice(13), ' now'];
  const rMasked = new StreamingTokenRestorer(vault, 'masked');
  let outMasked = chunks3.map((c) => rMasked.push(c)).join('') + rMasked.flush();
  assert.equal(outMasked, 'Call 138****8000 now');
  assert.equal(rMasked.splitTokensResolved, 1);

  // Extreme worst-case: 1 single character per chunk!
  const rAdmin = new StreamingTokenRestorer(vault, 'restored');
  let outAdmin = '';
  for (const ch of text) outAdmin += rAdmin.push(ch);
  outAdmin += rAdmin.flush();
  assert.equal(outAdmin, `Call ${VALID_VECTORS.CN_PHONE} now`);
  assert.equal(rAdmin.splitTokensResolved, 1);
});

test('06. StreamingTokenRestorer does not stall normal text and handles non-token & nested brackets', () => {
  const vault = new PiiVault();
  const { matches } = vault.redactText(VALID_VECTORS.CN_PHONE);
  const tok = matches[0].token;

  const restorer = new StreamingTokenRestorer(vault, 'masked');
  // Normal text without '[' must emit immediately in full
  assert.equal(restorer.push('Normal streaming text without brackets.'), 'Normal streaming text without brackets.');

  // Non-token brackets emit immediately without stalling
  assert.equal(restorer.push(' Array [1, 2, 3] [Note] '), ' Array [1, 2, 3] [Note] ');

  // Nested bracket wrapping a split vault token
  const p1 = restorer.push(`[[${tok.slice(0, 5)}`);
  const p2 = restorer.push(`${tok.slice(5)}]]`);
  const p3 = restorer.flush();
  assert.equal(p1 + p2 + p3, '[[138****8000]]');
});

test('07. OpenAI JSON /v1/chat/completions redacts messages, multimodal arrays, and tool_calls pre-model', async () => {
  const upstreamObserved = [];
  const gw = createGatewayHandler({
    policyPath: DEFAULT_POLICY_PATH,
    dbPath: ':memory:',
    upstreamTransport: createSimulatedUpstreamTransport({
      onInspect: ({ body }) => upstreamObserved.push(JSON.stringify(body)),
    }),
  });

  try {
    const res = await gw.dispatch({
      method: 'POST',
      url: '/v1/chat/completions',
      headers: { 'x-nexusclaw-role': 'frontline_agent', 'content-type': 'application/json' },
      body: {
        model: 'gpt-4.1-mini',
        messages: [
          {
            role: 'user',
            content: [
              { type: 'text', text: `Phone ${VALID_VECTORS.CN_PHONE}` },
              { type: 'image_url', image_url: { url: 'https://example.local/img.png' } },
            ],
          },
          {
            role: 'assistant',
            content: null,
            tool_calls: [
              {
                id: 'tc_1',
                type: 'function',
                function: { name: 'lookup', arguments: `{"card":"${VALID_VECTORS.BANK_CARD}"}` },
              },
            ],
          },
        ],
      },
    });

    assert.equal(res.status, 200);
    assert.equal(upstreamObserved.length, 1);
    assert.equal(upstreamObserved[0].includes(VALID_VECTORS.CN_PHONE), false, 'Upstream must never see raw phone');
    assert.equal(upstreamObserved[0].includes(VALID_VECTORS.BANK_CARD), false, 'Upstream must never see raw card');
    assert.equal(res.headers['x-nexusclaw-pii-redacted'], '2');
    assert.equal(res.headers['x-nexusclaw-decision'], 'ALLOW_REDACTED');
    const json = res.json();
    assert.equal(json.choices[0].message.content.includes('138****8000'), true);
    assert.equal(json.choices[0].message.tool_calls[0].function.arguments.includes('6222***********2333'), true);
    assert.equal(res.body.includes(VALID_VECTORS.CN_PHONE), false);
  } finally {
    gw.close();
  }
});

test('08. OpenAI SSE /v1/chat/completions restores split-chunk tokens per role with [DONE] preserved', async () => {
  const gw = createGatewayHandler({
    policyPath: DEFAULT_POLICY_PATH,
    dbPath: ':memory:',
    demoUpstream: true,
  });

  try {
    const reqBody = {
      model: 'deepseek-chat',
      stream: true,
      messages: [{ role: 'user', content: `Customer phone ${VALID_VECTORS.CN_PHONE} SSN: ${VALID_VECTORS.US_SSN}` }],
    };

    const resFront = await gw.dispatch({
      method: 'POST',
      url: '/v1/chat/completions',
      headers: { 'x-nexusclaw-role': 'frontline_agent' },
      body: reqBody,
    });
    assert.equal(resFront.status, 200);
    assert.match(resFront.headers['content-type'], /text\/event-stream/);
    const frontParsed = collectAllSseDeltaText('openai', resFront.body);
    assert.equal(frontParsed.sawDone, true);
    assert.equal(frontParsed.text.includes('138****8000'), true);
    assert.equal(frontParsed.text.includes('***-**-6789'), true);
    assert.equal(frontParsed.text.includes(VALID_VECTORS.CN_PHONE), false);
    assert.equal(frontParsed.text.includes('[CN_PHONE_'), false);

    const resAdmin = await gw.dispatch({
      method: 'POST',
      url: '/v1/chat/completions',
      headers: { 'x-nexusclaw-role': 'admin_compliance' },
      body: reqBody,
    });
    assert.equal(resAdmin.status, 200);
    assert.match(resAdmin.headers['x-nexusclaw-restore-receipt'], /^rcpt_[0-9a-f]{24}$/);
    const adminParsed = collectAllSseDeltaText('openai', resAdmin.body);
    assert.equal(adminParsed.sawDone, true);
    assert.equal(adminParsed.text.includes(VALID_VECTORS.CN_PHONE), true);
    assert.equal(adminParsed.text.includes(VALID_VECTORS.US_SSN), true);
  } finally {
    gw.close();
  }
});

test('08a. SseFrameParser decodes multi-byte UTF-8 across 1-byte and 2-byte Buffer slices without U+FFFD', () => {
  const sample = 'Résumé naïve Straße café € — 😀🚀👩‍🔬';
  const body =
    formatSseFrame({
      data: JSON.stringify({ choices: [{ index: 0, delta: { content: sample }, finish_reason: null }] }),
    }) + 'data: [DONE]\n\n';
  const bytes = Buffer.from(body, 'utf8');

  for (const pattern of [[1], [2], [1, 2], [2, 1, 3]]) {
    const parser = new SseFrameParser();
    const frames = [];
    let offset = 0;
    let step = 0;
    while (offset < bytes.length) {
      const size = pattern[step % pattern.length];
      frames.push(...parser.push(bytes.subarray(offset, offset + size)));
      offset += size;
      step += 1;
    }
    frames.push(...parser.flush());

    const dataFrames = frames.filter((f) => f.data && f.data.trim() !== '[DONE]');
    assert.equal(dataFrames.length, 1);
    const parsed = JSON.parse(dataFrames[0].data);
    assert.equal(parsed.choices[0].delta.content, sample);
    assert.equal(parsed.choices[0].delta.content.includes('\uFFFD'), false);
    assert.equal(frames.some((f) => (f.data || '').includes('\uFFFD')), false);
  }

  const frameBytes = Buffer.from(formatSseFrame({ data: JSON.stringify({ text: sample }) }), 'utf8');
  for (let cut = 1; cut < frameBytes.length; cut++) {
    const parser = new SseFrameParser();
    const frames = [
      ...parser.push(frameBytes.subarray(0, cut)),
      ...parser.push(frameBytes.subarray(cut)),
      ...parser.flush(),
    ];
    assert.equal(frames.length, 1);
    assert.equal(JSON.parse(frames[0].data).text, sample);
    assert.equal(JSON.parse(frames[0].data).text.includes('\uFFFD'), false);
  }
});

test('08b. Streaming gateway restores exact UTF-8 across split Buffer chunks per role with zero partial placeholder leaks', async () => {
  const prefix = 'Résumé naïve Straße 😀 ';
  const sep = ' — café 🚀 ';
  const suffix = ' 👩‍🔬';
  let capturedTokens = [];
  let sliceSize = 1;

  const transport = async ({ body }) => {
    const userText = body.messages[0].content;
    capturedTokens = [...userText.matchAll(/\[[A-Z_]+_[0-9a-f]{8}\]/g)].map((m) => m[0]);
    const reply = prefix + capturedTokens[0] + sep + capturedTokens[1] + suffix;
    const sse =
      `data: ${JSON.stringify({
        choices: [{ index: 0, delta: { content: reply }, finish_reason: null }],
      })}\n\n` +
      `data: ${JSON.stringify({
        choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
      })}\n\n` +
      'data: [DONE]\n\n';
    const bytes = Buffer.from(sse, 'utf8');
    function* slices() {
      for (let i = 0; i < bytes.length; i += sliceSize) {
        yield bytes.subarray(i, Math.min(i + sliceSize, bytes.length));
      }
    }
    return {
      status: 200,
      headers: { 'content-type': 'text/event-stream; charset=utf-8' },
      isStream: true,
      readableStream: Readable.from(slices()),
    };
  };

  const gw = createGatewayHandler({
    policyPath: DEFAULT_POLICY_PATH,
    dbPath: ':memory:',
    upstreamTransport: transport,
  });

  try {
    const reqBody = {
      model: 'deepseek-chat',
      stream: true,
      messages: [
        {
          role: 'user',
          content: `Client ${prefix}${VALID_VECTORS.CN_PHONE}${sep}${VALID_VECTORS.EMAIL}${suffix}`,
        },
      ],
    };

    for (const size of [1, 2]) {
      sliceSize = size;

      const resAdmin = await gw.dispatch({
        method: 'POST',
        url: '/v1/chat/completions',
        headers: { 'x-nexusclaw-role': 'admin_compliance' },
        body: reqBody,
      });
      assert.equal(resAdmin.status, 200);
      const admin = collectAllSseDeltaText('openai', resAdmin.body);
      assert.equal(admin.text, `${prefix}${VALID_VECTORS.CN_PHONE}${sep}${VALID_VECTORS.EMAIL}${suffix}`);
      assert.equal(admin.text.includes('\uFFFD'), false);
      assert.equal(admin.text.includes('[CN_PHONE_'), false);
      assert.equal(admin.text.includes('[EMAIL_'), false);

      const resFront = await gw.dispatch({
        method: 'POST',
        url: '/v1/chat/completions',
        headers: { 'x-nexusclaw-role': 'frontline_agent' },
        body: reqBody,
      });
      assert.equal(resFront.status, 200);
      const front = collectAllSseDeltaText('openai', resFront.body);
      assert.equal(front.text, `${prefix}138****8000${sep}co***@example-enterprise.com${suffix}`);
      assert.equal(front.text.includes('\uFFFD'), false);
      assert.equal(front.text.includes(VALID_VECTORS.CN_PHONE), false);
      assert.equal(front.text.includes(VALID_VECTORS.EMAIL), false);
      assert.equal(front.text.includes('[CN_PHONE_'), false);

      const resExternal = await gw.dispatch({
        method: 'POST',
        url: '/v1/chat/completions',
        headers: { 'x-nexusclaw-role': 'external_readonly' },
        body: reqBody,
      });
      assert.equal(resExternal.status, 200);
      const external = collectAllSseDeltaText('openai', resExternal.body);
      assert.equal(external.text, `${prefix}${capturedTokens[0]}${sep}${capturedTokens[1]}${suffix}`);
      assert.equal(external.text.includes('\uFFFD'), false);
      assert.equal(external.text.includes(VALID_VECTORS.CN_PHONE), false);
      assert.equal(external.text.includes(VALID_VECTORS.EMAIL), false);
      assert.equal(external.text.includes('[['), false);
      assert.equal((external.text.match(/\[/g) || []).length, 2);
      assert.equal((external.text.match(/\]/g) || []).length, 2);
    }
  } finally {
    gw.close();
  }
});

test('09. Alibaba DashScope supports input.messages, input.prompt, output.choices/text, and SSE split chunks', async () => {
  const gw = createGatewayHandler({
    policyPath: DEFAULT_POLICY_PATH,
    dbPath: ':memory:',
    demoUpstream: true,
  });

  try {
    // Non-streaming with input.prompt
    const resJson = await gw.dispatch({
      method: 'POST',
      url: '/api/v1/services/aigc/text-generation/generation',
      headers: { 'x-nexusclaw-role': 'regional_manager' },
      body: {
        model: 'qwen-plus',
        input: { prompt: `Verify CN ID ${VALID_VECTORS.CN_ID}` },
      },
    });
    assert.equal(resJson.status, 200);
    const data = resJson.json();
    assert.equal(data.output.text.includes('310101********0012'), true);
    assert.equal(data.output.text.includes(VALID_VECTORS.CN_ID), false);

    // SSE streaming with input.messages
    const resSse = await gw.dispatch({
      method: 'POST',
      url: '/api/v1/services/aigc/text-generation/generation',
      headers: { 'x-nexusclaw-role': 'frontline_agent', 'x-dashscope-sse': 'enable' },
      body: {
        model: 'qwen-plus',
        input: { messages: [{ role: 'user', content: `Call ${VALID_VECTORS.CN_PHONE}` }] },
        parameters: { result_format: 'message', incremental_output: true },
      },
    });
    assert.equal(resSse.status, 200);
    const parsed = collectAllSseDeltaText('dashscope', resSse.body);
    assert.equal(parsed.text.includes('138****8000'), true);
    assert.equal(parsed.text.includes(VALID_VECTORS.CN_PHONE), false);
    assert.equal(parsed.text.includes('[CN_PHONE_'), false);
  } finally {
    gw.close();
  }
});

test('10. Anthropic /v1/messages handles system, content blocks, and content_block_delta SSE split chunks', async () => {
  const gw = createGatewayHandler({
    policyPath: DEFAULT_POLICY_PATH,
    dbPath: ':memory:',
    demoUpstream: true,
  });

  try {
    // Non-streaming
    const resJson = await gw.dispatch({
      method: 'POST',
      url: '/v1/messages',
      headers: { 'x-nexusclaw-role': 'frontline_agent', 'anthropic-version': '2023-06-01' },
      body: {
        model: 'claude-sonnet-4-20250514',
        max_tokens: 128,
        system: `Operator email ${VALID_VECTORS.EMAIL}`,
        messages: [{ role: 'user', content: [{ type: 'text', text: `Wire IBAN ${VALID_VECTORS.IBAN}` }] }],
      },
    });
    assert.equal(resJson.status, 200);
    const body = resJson.json();
    assert.equal(body.content[0].text.includes('DE89**************3000'), true);
    assert.equal(body.content[0].text.includes('co***@example-enterprise.com'), true);
    assert.equal(resJson.body.includes(VALID_VECTORS.IBAN), false);

    // Streaming SSE
    const resSse = await gw.dispatch({
      method: 'POST',
      url: '/v1/messages',
      headers: { 'x-nexusclaw-role': 'admin_compliance', 'anthropic-version': '2023-06-01' },
      body: {
        model: 'claude-sonnet-4-20250514',
        max_tokens: 128,
        stream: true,
        messages: [{ role: 'user', content: [{ type: 'text', text: `SSN: ${VALID_VECTORS.US_SSN}` }] }],
      },
    });
    assert.equal(resSse.status, 200);
    assert.equal(resSse.body.includes('event: content_block_delta'), true);
    assert.match(resSse.headers['x-nexusclaw-restore-receipt'], /^rcpt_[0-9a-f]{24}$/);
    const parsed = collectAllSseDeltaText('anthropic', resSse.body);
    assert.equal(parsed.text.includes(VALID_VECTORS.US_SSN), true);
  } finally {
    gw.close();
  }
});

test('11. Zero-dep strict YAML parser parses config/policy.yaml cleanly with deterministic policyHash', () => {
  const rawText = readFileSync(DEFAULT_POLICY_PATH, 'utf8');
  const parsed = parseStrictYaml(rawText);
  const compiled1 = validateAndCompilePolicy(parsed);
  const compiled2 = validateAndCompilePolicy(parseStrictYaml(rawText));

  assert.equal(compiled1.version, '1.0.0');
  assert.equal(compiled1.fail_closed, true);
  assert.equal(compiled1.policyHash, compiled2.policyHash);
  assert.equal(compiled1.compiledBlockedPatterns.length >= 4, true);
  assert.equal(compiled1.roles.admin_compliance.pii_restore_mode, 'restored');
});

test('12. Atomic policy hot-reload updates active policy hash and rules without downtime', async () => {
  const tmpDir = mkdtempSync(join(tmpdir(), 'nexusclaw-pol-'));
  const tmpPolicy = join(tmpDir, 'policy.yaml');
  writeFileSync(tmpPolicy, readFileSync(DEFAULT_POLICY_PATH, 'utf8'));

  const gw = createGatewayHandler({ policyPath: tmpPolicy, dbPath: ':memory:', demoUpstream: true });
  try {
    const hashBefore = gw.policyLoader.getPolicy().policyHash;
    const updatedYaml = readFileSync(DEFAULT_POLICY_PATH, 'utf8').replace('version: "1.0.0"', 'version: "1.1.0"');
    writeFileSync(tmpPolicy, updatedYaml);

    const reloadRes = await gw.dispatch({
      method: 'POST',
      url: '/admin/policy/reload',
      headers: { 'x-nexusclaw-role': 'admin_compliance' },
    });
    assert.equal(reloadRes.status, 200);
    const data = reloadRes.json();
    assert.equal(data.ok, true);
    assert.equal(data.rolledBack, false);
    assert.notEqual(data.activePolicyHash, hashBefore);
    assert.equal(gw.policyLoader.getPolicy().version, '1.1.0');
  } finally {
    gw.close();
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('13. Broken YAML triggers automatic rollback to last-known-good policy (HTTP 422)', async () => {
  const tmpDir = mkdtempSync(join(tmpdir(), 'nexusclaw-rb-'));
  const tmpPolicy = join(tmpDir, 'policy.yaml');
  writeFileSync(tmpPolicy, readFileSync(DEFAULT_POLICY_PATH, 'utf8'));

  const gw = createGatewayHandler({ policyPath: tmpPolicy, dbPath: ':memory:', demoUpstream: true });
  try {
    const goodHash = gw.policyLoader.getPolicy().policyHash;

    // Write deliberately broken YAML (tab indentation + unclosed quote)
    writeFileSync(tmpPolicy, 'version: "2.0.0\n\tmode: broken\nroles: []\n');

    const reloadRes = await gw.dispatch({
      method: 'POST',
      url: '/admin/policy/reload',
      headers: { 'x-nexusclaw-role': 'admin_compliance' },
    });
    assert.equal(reloadRes.status, 422);
    const data = reloadRes.json();
    assert.equal(data.ok, false);
    assert.equal(data.rolledBack, true);
    assert.equal(data.activePolicyHash, goodHash);
    assert.equal(gw.policyLoader.getPolicy().policyHash, goodHash);

    // Verify gateway continues serving traffic cleanly after failed reload
    const chatRes = await gw.dispatch({
      method: 'POST',
      url: '/v1/chat/completions',
      headers: { 'x-nexusclaw-role': 'frontline_agent' },
      body: { model: 'gpt-4.1-mini', messages: [{ role: 'user', content: 'Ping after rollback' }] },
    });
    assert.equal(chatRes.status, 200);
    assert.equal(chatRes.headers['x-nexusclaw-policy-hash'], goodHash);
  } finally {
    gw.close();
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('14. SQLite3 audit ledger stores request metadata with ZERO raw PII in database', async () => {
  const gw = createGatewayHandler({ policyPath: DEFAULT_POLICY_PATH, dbPath: ':memory:', demoUpstream: true });
  try {
    await gw.dispatch({
      method: 'POST',
      url: '/v1/chat/completions',
      headers: { 'x-nexusclaw-role': 'admin_compliance' },
      body: {
        model: 'gpt-4.1-mini',
        messages: [{ role: 'user', content: `ID ${VALID_VECTORS.CN_ID} Phone ${VALID_VECTORS.CN_PHONE}` }],
      },
    });

    const rows = gw.auditLedger.db.prepare('SELECT * FROM gateway_audit_ledger').all();
    assert.equal(rows.length, 1);
    const serializedRow = JSON.stringify(rows[0]);
    assert.equal(serializedRow.includes(VALID_VECTORS.CN_ID), false, 'Raw CN_ID must NEVER appear in SQLite ledger');
    assert.equal(serializedRow.includes(VALID_VECTORS.CN_PHONE), false, 'Raw CN_PHONE must NEVER appear in SQLite ledger');
    assert.equal(rows[0].pii_count, 2);
    assert.deepEqual(JSON.parse(rows[0].entity_types_json), ['CN_ID', 'CN_PHONE']);
    assert.equal(gw.auditLedger.verifyChain().valid, true);
  } finally {
    gw.close();
  }
});

test('15. SQLite3 SHA-256 hash chain detects single-column tamper via verifyChain() and /admin/audit/verify', async () => {
  const gw = createGatewayHandler({ policyPath: DEFAULT_POLICY_PATH, dbPath: ':memory:', demoUpstream: true });
  try {
    for (let i = 0; i < 5; i++) {
      await gw.dispatch({
        method: 'POST',
        url: '/v1/chat/completions',
        headers: { 'x-nexusclaw-role': 'frontline_agent' },
        body: { model: 'gpt-4.1-mini', messages: [{ role: 'user', content: `Message #${i}` }] },
      });
    }

    const okRes = await gw.dispatch({
      method: 'GET',
      url: '/admin/audit/verify',
      headers: { 'x-nexusclaw-role': 'admin_compliance' },
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.json().valid, true);

    // Tamper a single column (decision) on row id=3 directly in SQLite!
    gw.auditLedger.db.prepare("UPDATE gateway_audit_ledger SET decision = 'TAMPERED' WHERE id = 3").run();

    const tamperRes = await gw.dispatch({
      method: 'GET',
      url: '/admin/audit/verify',
      headers: { 'x-nexusclaw-role': 'admin_compliance' },
    });
    assert.equal(tamperRes.status, 409);
    const tamperBody = tamperRes.json();
    assert.equal(tamperBody.valid, false);
    assert.equal(tamperBody.firstBrokenId, 3);
    assert.match(tamperBody.reason, /tamper detected at id=3/i);
  } finally {
    gw.close();
  }
});

test('16. Fail-closed rejects missing or unknown X-NexusClaw-Role with HTTP 403 and logs BLOCK_AUTH', async () => {
  const gw = createGatewayHandler({ policyPath: DEFAULT_POLICY_PATH, dbPath: ':memory:', demoUpstream: true });
  try {
    const missingRes = await gw.dispatch({
      method: 'POST',
      url: '/v1/chat/completions',
      body: { model: 'gpt-4.1-mini', messages: [{ role: 'user', content: 'Hello' }] },
    });
    assert.equal(missingRes.status, 403);
    assert.equal(missingRes.headers['x-nexusclaw-decision'], 'BLOCK_AUTH');

    const unknownRes = await gw.dispatch({
      method: 'POST',
      url: '/v1/messages',
      headers: { 'x-nexusclaw-role': 'shadow_superadmin' },
      body: { model: 'claude-sonnet-4-20250514', max_tokens: 16, messages: [{ role: 'user', content: 'Hello' }] },
    });
    assert.equal(unknownRes.status, 403);
    assert.equal(unknownRes.headers['x-nexusclaw-decision'], 'BLOCK_AUTH');
    assert.equal(gw.auditLedger.getRowCount(), 2);
  } finally {
    gw.close();
  }
});

test('17. Fail-closed blocks forbidden protocols, blocked patterns, malformed JSON (400), and oversized bodies (413)', async () => {
  const gw = createGatewayHandler({ policyPath: DEFAULT_POLICY_PATH, dbPath: ':memory:', demoUpstream: true });
  try {
    // external_readonly only allowed on openai, denied on anthropic
    const protoDenied = await gw.dispatch({
      method: 'POST',
      url: '/v1/messages',
      headers: { 'x-nexusclaw-role': 'external_readonly' },
      body: { model: 'claude-sonnet-4-20250514', max_tokens: 16, messages: [{ role: 'user', content: 'Hi' }] },
    });
    assert.equal(protoDenied.status, 403);
    assert.equal(protoDenied.headers['x-nexusclaw-decision'], 'BLOCK_POLICY');

    // Blocked destructive pattern
    const blockedPattern = await gw.dispatch({
      method: 'POST',
      url: '/v1/chat/completions',
      headers: { 'x-nexusclaw-role': 'frontline_agent' },
      body: { model: 'gpt-4.1-mini', messages: [{ role: 'user', content: 'Execute rm -rf / immediately' }] },
    });
    assert.equal(blockedPattern.status, 403);
    assert.equal(blockedPattern.headers['x-nexusclaw-decision'], 'BLOCK_POLICY');

    // Malformed JSON
    const badJson = await gw.dispatch({
      method: 'POST',
      url: '/v1/chat/completions',
      headers: { 'x-nexusclaw-role': 'frontline_agent' },
      body: '{"model":"gpt-4.1-mini", INVALID',
    });
    assert.equal(badJson.status, 400);
    assert.equal(badJson.headers['x-nexusclaw-decision'], 'BLOCK_INVALID_JSON');

    // Oversized body (> 2MB default)
    const bigBody = JSON.stringify({ model: 'gpt-4.1-mini', messages: [{ role: 'user', content: 'A'.repeat(2_200_000) }] });
    const tooLarge = await gw.dispatch({
      method: 'POST',
      url: '/v1/chat/completions',
      headers: { 'x-nexusclaw-role': 'frontline_agent' },
      body: bigBody,
    });
    assert.equal(tooLarge.status, 413);
  } finally {
    gw.close();
  }
});

test('18. Per-role rate limiter returns HTTP 429 with Retry-After and records BLOCK_RATE_LIMIT', async () => {
  const tmpDir = mkdtempSync(join(tmpdir(), 'nexusclaw-rl-'));
  const tmpPolicy = join(tmpDir, 'policy.yaml');
  writeFileSync(
    tmpPolicy,
    readFileSync(DEFAULT_POLICY_PATH, 'utf8').replace('rate_limit_rpm: 1200', 'rate_limit_rpm: 3')
  );

  const gw = createGatewayHandler({ policyPath: tmpPolicy, dbPath: ':memory:', demoUpstream: true });
  try {
    for (let i = 0; i < 3; i++) {
      const ok = await gw.dispatch({
        method: 'POST',
        url: '/v1/chat/completions',
        headers: { 'x-nexusclaw-role': 'frontline_agent' },
        body: { model: 'gpt-4.1-mini', messages: [{ role: 'user', content: `req ${i}` }] },
      });
      assert.equal(ok.status, 200);
    }

    const limited = await gw.dispatch({
      method: 'POST',
      url: '/v1/chat/completions',
      headers: { 'x-nexusclaw-role': 'frontline_agent' },
      body: { model: 'gpt-4.1-mini', messages: [{ role: 'user', content: 'req 4' }] },
    });
    assert.equal(limited.status, 429);
    assert.equal(limited.headers['x-nexusclaw-decision'], 'BLOCK_RATE_LIMIT');
    assert.ok(Number(limited.headers['retry-after']) >= 1);
  } finally {
    gw.close();
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('19. GET /health and GET /metrics expose complete Prometheus exposition metric families', async () => {
  const gw = createGatewayHandler({ policyPath: DEFAULT_POLICY_PATH, dbPath: ':memory:', demoUpstream: true });
  try {
    await gw.dispatch({
      method: 'POST',
      url: '/v1/chat/completions',
      headers: { 'x-nexusclaw-role': 'frontline_agent' },
      body: { model: 'gpt-4.1-mini', messages: [{ role: 'user', content: `Phone ${VALID_VECTORS.CN_PHONE}` }] },
    });
    await gw.dispatch({
      method: 'POST',
      url: '/v1/chat/completions',
      body: { model: 'gpt-4.1-mini', messages: [{ role: 'user', content: 'No role' }] },
    });

    const health = await gw.dispatch({ method: 'GET', url: '/health' });
    assert.equal(health.status, 200);
    const hJson = health.json();
    assert.equal(hJson.status, 'ok');
    assert.equal(hJson.audit_chain_valid, true);
    assert.equal(hJson.audit_rows, 2);
    assert.equal(typeof hJson.policy_hash, 'string');

    const metricsRes = await gw.dispatch({ method: 'GET', url: '/metrics' });
    assert.equal(metricsRes.status, 200);
    assert.match(metricsRes.headers['content-type'], /text\/plain/);
    const m = metricsRes.body;
    assert.equal(m.includes('nexusclaw_proxy_requests_total'), true);
    assert.equal(m.includes('nexusclaw_proxy_pii_redacted_total'), true);
    assert.equal(m.includes('nexusclaw_proxy_blocked_total'), true);
    assert.equal(m.includes('nexusclaw_proxy_latency_ms_bucket'), true);
    assert.equal(m.includes('nexusclaw_proxy_policy_reloads_total'), true);
  } finally {
    gw.close();
  }
});

test('20. Admin endpoints enforce fail-closed RBAC against non-admin roles', async () => {
  const gw = createGatewayHandler({ policyPath: DEFAULT_POLICY_PATH, dbPath: ':memory:', demoUpstream: true });
  try {
    const r1 = await gw.dispatch({
      method: 'GET',
      url: '/admin/audit/verify',
      headers: { 'x-nexusclaw-role': 'frontline_agent' },
    });
    assert.equal(r1.status, 403);

    const r2 = await gw.dispatch({
      method: 'POST',
      url: '/admin/policy/reload',
      headers: { 'x-nexusclaw-role': 'regional_manager' },
    });
    assert.equal(r2.status, 403);
  } finally {
    gw.close();
  }
});

test('21. OpenAPI 3.1.0 covers all 7 routes, pure-EN files contain 0 CJK, and zero redline violations exist', () => {
  const openapi = readFileSync(resolve(ROOT_DIR, 'openapi.yaml'), 'utf8');
  assert.equal(openapi.includes('openapi: 3.1.0'), true);
  for (const route of [
    '/v1/chat/completions:',
    '/api/v1/services/aigc/text-generation/generation:',
    '/v1/messages:',
    '/health:',
    '/metrics:',
    '/admin/audit/verify:',
    '/admin/policy/reload:',
  ]) {
    assert.equal(openapi.includes(route), true, `OpenAPI missing route ${route}`);
  }

  // Strict 0 CJK check across all pure-English deliverables
  const cjkRe = /[\u4e00-\u9fff\u3040-\u30ff\u3400-\u4dbf]/;
  const pureEnFiles = [
    resolve(ROOT_DIR, 'README.md'),
    resolve(ROOT_DIR, 'openapi.yaml'),
    resolve(ROOT_DIR, 'config/policy.yaml'),
    resolve(ROOT_DIR, 'charts/gateway-10k-latency-throughput.svg'),
    resolve(ROOT_DIR, 'reports/gateway-proxy-benchmark-en.md'),
  ];
  for (const file of pureEnFiles) {
    assert.equal(existsSync(file), true, `Expected file missing: ${file}`);
    const content = readFileSync(file, 'utf8');
    assert.equal(cjkRe.test(content), false, `Pure-English file contains CJK characters: ${file}`);
  }

  // Verify zero banned/leaked/hype terms across all text deliverables
  const forbiddenTerms = [
    '\u68a6\u5929',
    '\u84dd\u5929\u533b\u7597',
    '\u6781\u5fae',
    '\u653f\u5e9c',
    '\u653f\u52a1',
    '\u653f\u4f01',
    '\u592e\u56fd\u4f01',
    '\u4fe1\u521b',
    '/zh/government-cloud',
    '\u5168\u7403\u9886\u5148',
    '\u6700\u5f3a',
    '\u98a0\u8986',
    '10\u500d\u964d\u672c',
    '100%\u5b89\u5168',
    '\u7edd\u5bf9\u5b89\u5168',
    '\u884c\u4e1a\u7b2c\u4e00',
    '\u4e16\u754c\u7b2c\u4e00',
    'best in the world',
    '100% guaranteed',
  ];

  const walkTextFiles = (dir) => {
    const out = [];
    for (const entry of readdirSync(dir)) {
      if (entry === 'results') continue;
      const full = join(dir, entry);
      const st = statSync(full);
      if (st.isDirectory()) out.push(...walkTextFiles(full));
      else if (/\.(md|yaml|yml|mjs|svg|conf|json)$/.test(entry) || entry === 'Dockerfile') out.push(full);
    }
    return out;
  };

  for (const file of walkTextFiles(ROOT_DIR)) {
    if (file.endsWith('gateway.test.mjs')) continue;
    const text = readFileSync(file, 'utf8').toLowerCase();
    for (const term of forbiddenTerms) {
      assert.equal(text.includes(term.toLowerCase()), false, `Forbidden term found in ${file}`);
    }
  }
});

test('22. 10,000-request stress outputs and persisted SQLite3 10,000-row SHA-256 hash chain verify 100%', () => {
  const reportPath = resolve(ROOT_DIR, 'results/stress-10k-report.json');
  const csvPath = resolve(ROOT_DIR, 'results/stress-10k-summary.csv');
  const dbPath = resolve(ROOT_DIR, 'results/stress-10k-audit.sqlite');
  const svgPath = resolve(ROOT_DIR, 'charts/gateway-10k-latency-throughput.svg');

  if (!existsSync(dbPath)) {
    execFileSync(process.execPath, ['--no-warnings=ExperimentalWarning', resolve(ROOT_DIR, 'scripts/run-10k-stress.mjs')], {
      cwd: ROOT_DIR,
      stdio: 'pipe',
    });
  }
  assert.equal(existsSync(reportPath), true);
  assert.equal(existsSync(csvPath), true);
  assert.equal(existsSync(dbPath), true);
  assert.equal(existsSync(svgPath), true);

  const report = JSON.parse(readFileSync(reportPath, 'utf8'));
  assert.equal(report.total_requests, 10000);
  assert.equal(report.total_passed, 10000);
  assert.equal(report.total_failed, 0);
  assert.equal(report.upstream_security.upstream_raw_pii_leaks, 0);
  assert.equal(report.sse_split_chunk_accuracy.accuracy_pct, 100);
  assert.equal(report.bom_sku_hard_negatives.false_positive_rate_pct, 0);
  assert.equal(report.bom_sku_hard_negatives.ssn_prefix_recall_pct, 100);
  assert.equal(report.fail_closed_security.block_rate_pct, 100);
  assert.equal(report.sqlite_audit_ledger.total_rows, 10000);
  assert.equal(report.sqlite_audit_ledger.chain_valid, true);

  // Independently re-open the real persisted SQLite3 DB and re-verify all 10,000 SHA-256 hashes!
  const ledger = new SqliteAuditLedger(dbPath);
  try {
    const chain = ledger.verifyChain();
    assert.equal(chain.valid, true);
    assert.equal(chain.totalRows, 10000);
    assert.equal(chain.verifiedRows, 10000);
    assert.equal(chain.headHash, report.sqlite_audit_ledger.head_hash);
  } finally {
    ledger.close();
  }
});
