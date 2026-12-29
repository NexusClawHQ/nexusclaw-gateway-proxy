# Changelog — nexusclaw-gateway-proxy

All notable changes to `nexusclaw-gateway-proxy` are documented in this file.

## [1.0.0] - 2026-12-29

### Highlights

- Zero-dependency multi-protocol AI governance reverse proxy supporting OpenAI, DashScope, and Anthropic (JSON + SSE streaming).
- Measured 10,775.53 req/s (0.072 ms P50) with 0 upstream raw PII leaks and 100% split-chunk SSE restoration accuracy across 10,000 stress requests.
- Persisted SQLite3 SHA-256 tamper-evident audit ledger, Prometheus metrics, YAML hot-reload rollback, and Docker/Envoy/Kong/Nginx deployment configs.

### Governance & Supply Chain

- Apache-2.0 licensed with zero external runtime dependencies.
- Clean-room isolated tarball verification passed with SHA-256 checksum manifest.
