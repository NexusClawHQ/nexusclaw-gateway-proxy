# NexusClaw Gateway Proxy — 10,000-Request Stress & Governance Benchmark Report

## 1. Objective Applicability Boundaries

Before evaluating latency or throughput numbers, teams should confirm whether a reverse proxy governance gateway fits their stage:

- **When NOT to deploy this gateway**: For 1-2 week proof-of-concept prototypes, personal productivity workflows, or small single-developer internal scripts without sensitive customer data or multi-role audit obligations, direct calls to provider SDKs or lightweight workflow builders (Dify, Coze, n8n) minimize operational overhead and are the better choice.
- **When this gateway IS appropriate**: When multiple enterprise roles (`frontline_agent`, `regional_manager`, `admin_compliance`, `external_readonly`) share OpenAI-compatible, Alibaba DashScope, or Anthropic LLM endpoints across production workloads (such as ERP/after-sales copilots at a leading custom furniture enterprise or quality/compliance workflows at a medical device manufacturer), and security teams require deterministic pre-model PII tokenization, zero external runtime supply-chain dependencies, chunk-boundary-safe SSE masking, and tamper-evident audit logging.

## 2. Benchmark Environment & Methodology

- **Runtime**: Node.js `v24.10.0` (0 external runtime dependencies; built-in `node:sqlite`, `node:crypto`, `node:http`, `node:stream`)
- **Execution Harness**: `scripts/run-10k-stress.mjs` invoking the composable `createGatewayHandler()` request/response handler directly in-process (the identical handler attached to `http.createServer` in `bin/nexusclaw-proxy.mjs`), paired with a deterministic upstream simulator that intentionally splits every vault token across 3 irregular SSE chunks (for example, `"[CN_PH"`, `"ONE_a1b"`, `"2c3d4]"`).
- **Persistence**: Every one of the 10,000 requests writes a real SHA-256 hash-chained metadata row to the persisted SQLite3 WAL database (`results/stress-10k-audit.sqlite`).
- **Scope Note**: Measured latencies represent pure gateway governance overhead (auth, JSON validation, Unicode normalization, 9-entity checksum PII vaulting, blocked-pattern scanning, SSE lookahead token restoration, Prometheus counter updates, and SQLite3 WAL hash-chain commit). External LLM inference RTT (typically 300 ms to 3,000 ms) is excluded so gateway overhead is isolated cleanly.

## 3. Aggregate Results (`results/stress-10k-report.json`)

| Metric | Value | Notes |
| --- | --- | --- |
| Total Requests | 10,000 | 10,000 passed / 0 failed (100.0%) |
| Total Elapsed Time | 928.03 ms | Includes all 10,000 persisted SQLite3 inserts |
| Aggregate Throughput | 10,775.53 req/s | Single-process Node.js event loop |
| Latency — Min / Mean | 0.029 ms / 0.088 ms | Sub-millisecond governance overhead |
| Latency — p50 / p95 / p99 | 0.072 ms / 0.121 ms / 0.353 ms | Sub-millisecond even at 99th percentile |
| Latency — Max | 3.922 ms | WAL checkpoint / V8 GC tail spike |
| Upstream Raw PII Leaks | 0 / 9,000 forwarded | Verified by inspecting every serialized upstream request body |
| SSE Split-Chunk Accuracy | 3,500 / 3,500 (100.0%) | 0 partial bracket leaks, 0 unauthorized raw leaks |
| BOM/SKU Hard-Negative FP Rate | 0 / 1,000 (0.0%) | `BOM-2026-...`, `SKU: ...`, `SN: ...`, `PART-...` preserved |
| `"SSN: "` Prefix Recall | 500 / 500 (100.0%) | Leading `\b` prevents `"SN"` rule from suppressing `"SSN: "` |
| Fail-Closed Security Blocks | 1,000 / 1,000 (100.0%) | 400 auth, 300 blocked patterns, 300 malformed JSON |
| SQLite3 10,000-Row Chain Verify | 32.457 ms | 10,000 / 10,000 SHA-256 rows valid (3.72 MB DB file) |

## 4. Cohort Breakdown (`results/stress-10k-summary.csv`)

| Workload Cohort | Protocol | Mode | Count | Pass Rate | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Effective Throughput |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openai_json_pii` | OpenAI | JSON | 2,500 | 100.0% | 0.068 | 0.116 | 0.328 | 3.922 | 12,094.98 req/s |
| `openai_sse_split_tokens` | OpenAI | SSE | 2,000 | 100.0% | 0.090 | 0.178 | 0.425 | 1.674 | 9,050.11 req/s |
| `dashscope_json_and_sse` | DashScope | Mixed | 1,800 | 100.0% | 0.072 | 0.102 | 0.244 | 1.726 | 11,819.17 req/s |
| `anthropic_json_and_sse` | Anthropic | Mixed | 1,700 | 100.0% | 0.075 | 0.113 | 0.217 | 2.195 | 11,015.58 req/s |
| `bom_sku_hard_negatives` | OpenAI | JSON | 1,000 | 100.0% | 0.058 | 0.088 | 0.170 | 2.146 | 13,203.33 req/s |
| `fail_closed_security` | Mixed | JSON | 1,000 | 100.0% | 0.047 | 0.118 | 0.554 | 2.375 | 13,835.59 req/s |

![Gateway 10k Latency and Throughput](../charts/gateway-10k-latency-throughput.svg)

## 5. Key Engineering Observations & Operational Caveats

1. **Streaming Overhead vs. Non-Streaming**: Deliberately split SSE streams (`openai_sse_split_tokens`) average `0.110 ms` per request (`p99: 0.425 ms`), adding roughly `0.027 ms` over non-streaming OpenAI JSON (`0.083 ms` mean). Because `StreamingTokenRestorer` only buffers valid bracketed vault token prefixes (bounded to 23 characters) and passes non-bracket text immediately, TTFT impact is negligible compared to model generation latency.
2. **Real Bug Caught During Initial Stress Execution**: An early draft of `BLOCK_SHELL_DESTRUCTIVE` used a trailing `\b` after `rm -rf /`. Because `/` is a non-word character, `rm -rf / on production host` had no word boundary between `/` and the following space, dropping block enforcement on that cohort to 90%. Removing the invalid trailing `\b` immediately restored 100.0% block enforcement across all 1,000 adversarial payloads.
3. **Production Deployment Limitations to Plan For**:
   - SQLite3 WAL provides fast local tamper-evident logging for single-node or sidecar deployments, with full 10,000-row verification completing in `32.457 ms`. For horizontally scaled multi-replica gateway clusters, ship signed audit segments periodically to centralized append-only object storage or a shared database, and enforce rate limits at the shared edge proxy (NGINX/Kong/Envoy) alongside local per-instance limits.
   - Deterministic checksum tokenization is specifically scoped to structured PII formats and does not replace semantic NLP/DLP classifiers for unstructured free-text secrets such as unpublished financial projections or arbitrary street addresses.

## 6. Reproducibility

```bash
npm run all
```

All outputs (`results/stress-10k-report.json`, `results/stress-10k-summary.csv`, `results/stress-10k-audit.sqlite`, `charts/gateway-10k-latency-throughput.svg`) and all 22 automated assertions (`test/gateway.test.mjs`) execute offline with zero external dependencies.
