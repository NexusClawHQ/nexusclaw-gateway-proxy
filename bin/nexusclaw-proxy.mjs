#!/usr/bin/env node
/**
 * NexusClaw AI Governance Reverse Proxy Gateway CLI Server
 * Zero external runtime dependencies (Node.js built-ins only).
 *
 * Usage:
 *   node --no-warnings=ExperimentalWarning bin/nexusclaw-proxy.mjs [options]
 *
 * Options:
 *   --port <number>       HTTP listening port (default: env PORT or 8787)
 *   --host <string>       Bind interface (default: env HOST or 0.0.0.0)
 *   --policy <path>       Path to policy.yaml (default: ./config/policy.yaml)
 *   --db <path>           SQLite audit ledger path (default: ./data/audit-ledger.sqlite)
 *   --watch               Enable fs.watch live YAML policy hot-reload
 *   --demo-upstream       Use built-in deterministic upstream simulator (offline demo)
 */

import http from 'node:http';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createGatewayHandler } from '../src/gateway.mjs';

const __dirname = fileURLToPath(new URL('.', import.meta.url));

function parseArgs(argv) {
  const args = {
    port: Number(process.env.PORT || 8787),
    host: process.env.HOST || '0.0.0.0',
    policyPath: process.env.NEXUSCLAW_POLICY_PATH || resolve(__dirname, '../config/policy.yaml'),
    dbPath: process.env.NEXUSCLAW_AUDIT_DB || resolve(__dirname, '../data/audit-ledger.sqlite'),
    watch: process.env.NEXUSCLAW_POLICY_WATCH === 'true',
    demoUpstream: process.env.NEXUSCLAW_DEMO_UPSTREAM === 'true',
  };

  for (let i = 2; i < argv.length; i++) {
    const flag = argv[i];
    if (flag === '--port' && argv[i + 1]) args.port = Number(argv[++i]);
    else if (flag === '--host' && argv[i + 1]) args.host = argv[++i];
    else if (flag === '--policy' && argv[i + 1]) args.policyPath = resolve(argv[++i]);
    else if (flag === '--db' && argv[i + 1]) args.dbPath = argv[++i] === ':memory:' ? ':memory:' : resolve(argv[++i]);
    else if (flag === '--watch') args.watch = true;
    else if (flag === '--demo-upstream') args.demoUpstream = true;
    else if (flag === '--help' || flag === '-h') {
      console.log(
        'Usage: nexusclaw-proxy [--port 8787] [--host 0.0.0.0] [--policy config/policy.yaml] [--db data/audit.sqlite] [--watch] [--demo-upstream]'
      );
      process.exit(0);
    }
  }
  return args;
}

const config = parseArgs(process.argv);

const gateway = createGatewayHandler({
  policyPath: config.policyPath,
  dbPath: config.dbPath,
  demoUpstream: config.demoUpstream,
});

if (config.watch) {
  gateway.policyLoader.startWatching(150);
  gateway.policyLoader.on('reload', (ev) => {
    console.log(`[nexusclaw-proxy] Policy hot-reloaded -> hash=${ev.activePolicyHash} (reloads=${ev.reloadCount})`);
  });
  gateway.policyLoader.on('rollback', (ev) => {
    console.error(`[nexusclaw-proxy] Policy reload failed, rolled back to hash=${ev.activePolicyHash}: ${ev.error}`);
  });
}

const server = http.createServer((req, res) => {
  gateway.handler(req, res).catch((err) => {
    if (!res.headersSent) {
      const payload = JSON.stringify({
        error: { code: 'INTERNAL_GATEWAY_ERROR', message: err.message },
      });
      res.writeHead(500, {
        'content-type': 'application/json; charset=utf-8',
        'content-length': Buffer.byteLength(payload),
      });
      res.end(payload);
    } else {
      res.end();
    }
  });
});

server.listen(config.port, config.host, () => {
  const pol = gateway.policyLoader.getPolicy();
  console.log(
    JSON.stringify({
      event: 'gateway_started',
      listen: `http://${config.host}:${config.port}`,
      policy_path: config.policyPath,
      policy_hash: pol.policyHash,
      audit_db: config.dbPath,
      mode: config.demoUpstream ? 'demo-upstream' : 'live-http-upstream',
      watch_policy: config.watch,
    })
  );
});

function shutdown(signal) {
  console.log(`[nexusclaw-proxy] Received ${signal}, shutting down gracefully...`);
  server.close(() => {
    gateway.close();
    process.exit(0);
  });
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
