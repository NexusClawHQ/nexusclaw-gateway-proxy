/**
 * Zero-Dependency Prometheus Exposition Metrics Registry
 * Emits standard Prometheus text format (version 0.0.4).
 *
 * Exported metric families:
 *   - nexusclaw_proxy_requests_total{protocol,role,decision,stream}
 *   - nexusclaw_proxy_pii_redacted_total{entity_type}
 *   - nexusclaw_proxy_blocked_total{reason}
 *   - nexusclaw_proxy_latency_ms_bucket{protocol,le} (+ _sum, _count)
 *   - nexusclaw_proxy_policy_reloads_total{status}
 */

export const LATENCY_BUCKETS = Object.freeze([0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 25, 50, 100, 250, 500, 1000]);

function escapeLabelValue(val) {
  return String(val).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
}

function formatLabels(labels) {
  const keys = Object.keys(labels);
  if (keys.length === 0) return '';
  return `{${keys.map((k) => `${k}="${escapeLabelValue(labels[k])}"`).join(',')}}`;
}

export class MetricsRegistry {
  constructor() {
    this.requestsTotal = new Map();
    this.piiRedactedTotal = new Map();
    this.blockedTotal = new Map();
    this.policyReloadsTotal = new Map([
      ['success', 0],
      ['rollback', 0],
    ]);
    this.latencyByProtocol = new Map(); // protocol -> { buckets: number[], count, sum }
  }

  incRequest({ protocol, role, decision, stream }) {
    const key = `${protocol}\0${role}\0${decision}\0${stream ? 'true' : 'false'}`;
    this.requestsTotal.set(key, (this.requestsTotal.get(key) || 0) + 1);
  }

  incPiiRedacted(entityType, count = 1) {
    if (count <= 0) return;
    this.piiRedactedTotal.set(entityType, (this.piiRedactedTotal.get(entityType) || 0) + count);
  }

  incBlocked(reason) {
    this.blockedTotal.set(reason, (this.blockedTotal.get(reason) || 0) + 1);
  }

  incPolicyReload(status) {
    const k = status === 'success' ? 'success' : 'rollback';
    this.policyReloadsTotal.set(k, (this.policyReloadsTotal.get(k) || 0) + 1);
  }

  observeLatency(protocol, latencyMs) {
    if (!Number.isFinite(latencyMs)) return;
    const value = latencyMs < 0 ? 0 : latencyMs;
    let hist = this.latencyByProtocol.get(protocol);
    if (!hist) {
      hist = {
        buckets: new Array(LATENCY_BUCKETS.length).fill(0),
        count: 0,
        sum: 0,
      };
      this.latencyByProtocol.set(protocol, hist);
    }
    for (let i = 0; i < LATENCY_BUCKETS.length; i++) {
      if (value <= LATENCY_BUCKETS[i]) {
        hist.buckets[i] += 1;
      }
    }
    hist.count += 1;
    hist.sum += value;
  }

  toPrometheusText() {
    const lines = [];

    lines.push('# HELP nexusclaw_proxy_requests_total Total AI governance proxy requests processed.');
    lines.push('# TYPE nexusclaw_proxy_requests_total counter');
    for (const [key, val] of this.requestsTotal.entries()) {
      const [protocol, role, decision, stream] = key.split('\0');
      lines.push(
        `nexusclaw_proxy_requests_total${formatLabels({ protocol, role, decision, stream })} ${val}`
      );
    }

    lines.push('# HELP nexusclaw_proxy_pii_redacted_total Total PII entities detected and tokenized pre-model.');
    lines.push('# TYPE nexusclaw_proxy_pii_redacted_total counter');
    for (const [entityType, val] of this.piiRedactedTotal.entries()) {
      lines.push(`nexusclaw_proxy_pii_redacted_total${formatLabels({ entity_type: entityType })} ${val}`);
    }

    lines.push('# HELP nexusclaw_proxy_blocked_total Total requests blocked fail-closed by gateway governance.');
    lines.push('# TYPE nexusclaw_proxy_blocked_total counter');
    for (const [reason, val] of this.blockedTotal.entries()) {
      lines.push(`nexusclaw_proxy_blocked_total${formatLabels({ reason })} ${val}`);
    }

    lines.push('# HELP nexusclaw_proxy_latency_ms Gateway end-to-end processing latency in milliseconds.');
    lines.push('# TYPE nexusclaw_proxy_latency_ms histogram');
    for (const [protocol, hist] of this.latencyByProtocol.entries()) {
      for (let i = 0; i < LATENCY_BUCKETS.length; i++) {
        lines.push(
          `nexusclaw_proxy_latency_ms_bucket${formatLabels({ protocol, le: LATENCY_BUCKETS[i] })} ${hist.buckets[i]}`
        );
      }
      lines.push(`nexusclaw_proxy_latency_ms_bucket${formatLabels({ protocol, le: '+Inf' })} ${hist.count}`);
      lines.push(`nexusclaw_proxy_latency_ms_sum${formatLabels({ protocol })} ${hist.sum.toFixed(3)}`);
      lines.push(`nexusclaw_proxy_latency_ms_count${formatLabels({ protocol })} ${hist.count}`);
    }

    lines.push('# HELP nexusclaw_proxy_policy_reloads_total Total YAML policy hot-reload attempts by status.');
    lines.push('# TYPE nexusclaw_proxy_policy_reloads_total counter');
    for (const [status, val] of this.policyReloadsTotal.entries()) {
      lines.push(`nexusclaw_proxy_policy_reloads_total${formatLabels({ status })} ${val}`);
    }

    return `${lines.join('\n')}\n`;
  }
}
