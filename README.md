# nexusclaw-gateway-proxy (v1.0.0)

[![CI](https://github.com/NexusClawHQ/nexusclaw-gateway-proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/NexusClawHQ/nexusclaw-gateway-proxy/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/NexusClawHQ/nexusclaw-gateway-proxy?label=release)](https://github.com/NexusClawHQ/nexusclaw-gateway-proxy/releases/tag/v1.0.0) [![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE) [![Good First Issues](https://img.shields.io/github/issues/NexusClawHQ/nexusclaw-gateway-proxy/good%20first%20issue?label=good%20first%20issues&color=7057ff)](https://github.com/NexusClawHQ/nexusclaw-gateway-proxy/issues?q=is%3Aopen+is%3Aissue+label%3A%22good+first+issue%22) [![Gateway-Bench](https://img.shields.io/badge/live-Gateway-Bench-0f766e.svg)](https://nexusclawhq.github.io/reports/gateway-proxy-10k-en.html)

> **Live Portal & Docs**: [https://nexusclawhq.github.io/reports/gateway-proxy-10k-en.html](https://nexusclawhq.github.io/reports/gateway-proxy-10k-en.html) · **All 6 Repos & 281-Page Knowledge Hub**: [https://nexusclawhq.github.io/](https://nexusclawhq.github.io/)

<!-- ORG-CALLOUT:nexusclaw-gateway-proxy -->
> **Part of the [NexusClaw AI-Native Enterprise Organizational Operating System](https://nexusclawhq.github.io/)**
>
> **Why this repo exists inside the Org OS**: When digital employees run autonomously across sales, design, regional BI, and after-sales teams, leadership needs a single verifiable boundary between internal business objects and external foundation models. `nexusclaw-gateway-proxy` is the **zero-dependency org-wide model traffic perimeter** underneath the Org OS—enforcing pre-model PII vaulting, chunk-boundary-safe SSE token restoration, hot-reloaded governance policy, and a tamper-evident SQLite3 SHA-256 audit ledger (`10,775.53 req/s`, P50 `0.072 ms`, `0` upstream raw PII leaks across 10,000 stress requests) across OpenAI, DashScope, and Anthropic traffic.
>
> **Explore the full Org OS**: [Org-OS Main Portal](https://nexusclawhq.github.io/) | [Org-OS Whitepaper & 75 FAQs](https://nexusclawhq.github.io/org-os/) | [10-Role Day-in-the-Life Theater](https://nexusclawhq.github.io/roles/) | [CEO/COO Wait-Cost Calculator (#21-#22)](https://nexusclawhq.github.io/tools-v10/)
<!-- /ORG-CALLOUT:nexusclaw-gateway-proxy -->

> **Objective Applicability Boundary**: If your team only needs a 1-2 week prototype, single-user prompt script, or non-sensitive automation, lightweight platforms such as **Dify**, **Coze**, or **n8n** are simpler to deploy. Use `nexusclaw-gateway-proxy` when enterprise engineering teams need a zero-dependency reverse proxy enforcing pre-model PII vaulting, chunk-boundary-safe SSE token restoration, hot-reloaded YAML governance policies, Prometheus telemetry, and a tamper-evident SQLite3 SHA-256 audit ledger across OpenAI, DashScope, and Anthropic protocols.

## Verified 10,000-Request Stress Benchmark Metrics

Measured on Node.js v24.10.0 (`0` runtime dependencies, real persisted SQLite3 audit chain):

| Metric | Measured Value |
| --- | --- |
| Total stress requests | **10,000 / 10,000 passed (100.0%)** |
| Aggregate throughput | **10,775.53 req/s** (`928.03 ms` total wall time) |
| Overall latency (P50 / P95 / P99) | **0.072 ms / 0.121 ms / 0.353 ms** |
| Upstream raw PII leaks (9,000 forwarded requests) | **0** |
| Split-chunk SSE token restoration accuracy (3,500 streams) | **100.0%** (0 partial-bracket leaks) |
| Industrial BOM/SKU hard-negative false positives (1,000 requests) | **0.0%** |
| Fail-closed security block rate (1,000 auth/policy/malformed requests) | **100.0%** |
| SQLite3 SHA-256 audit chain integrity | **10,000 / 10,000 rows verified** |

## Repository Structure

- `bin/nexusclaw-proxy.mjs`: CLI server launcher (`--demo-upstream` supported for offline demos).
- `src/`: Multi-protocol adapters (OpenAI, DashScope, Anthropic), PII vault engine, chunk-safe SSE stream filter, strict YAML policy loader with hot-reload rollback, Prometheus exporter, and SQLite3 SHA-256 ledger.
- `config/policy.yaml` & `openapi.yaml`: Default fail-closed YAML policy and OpenAPI 3.1 contract.
- `deploy/`: Production `Dockerfile`, `docker-compose.yml`, `nginx-sidecar.conf`, `envoy-filter.yaml`, and `kong-upstream.yaml`.
- `scripts/`, `charts/`, `reports/`, `results/`: Reproducible 10k stress runner and SVG charts (the 3.7 MB generated `stress-10k-audit.sqlite` binary is intentionally omitted from git and automatically regenerated in under 1 second during `npm test` or `npm run stress`).

## Standalone Quickstart

Requires Node.js >= 22.5 (zero `npm install` required).

```bash
# Run complete 22-test suite (auto-regenerates & verifies 10,000-row SQLite3 hash chain if absent)
npm test

# Run standalone 10,000-request stress benchmark
npm run stress

# Start local proxy with built-in simulated upstream
npm run start:demo
```

## License

Apache License 2.0. See [LICENSE](./LICENSE).
