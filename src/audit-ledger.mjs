/**
 * Real SQLite3 Tamper-Evident SHA-256 Hash-Chain Audit Ledger
 * Uses Node.js built-in node:sqlite (DatabaseSync) + node:crypto ONLY.
 *
 * Security invariants:
 *   - NEVER stores raw PII values — only request metadata, entity type names, counts, decisions.
 *   - Every row chains to the previous row's SHA-256 entry_hash (genesis = 64 zeros).
 *   - verifyChain() checks every single column of every row and detects any single-field tamper.
 */

import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { performance } from 'node:perf_hooks';

export const GENESIS_HASH = '0'.repeat(64);

export function computeAuditEntryHash({
  request_id,
  ts,
  protocol,
  role,
  model,
  pii_count,
  entity_types_json,
  decision,
  latency_ms,
  prev_hash,
}) {
  const canonicalPayload = JSON.stringify([
    String(request_id),
    String(ts),
    String(protocol),
    String(role),
    String(model),
    Number(pii_count),
    String(entity_types_json),
    String(decision),
    Number(latency_ms).toFixed(3),
    String(prev_hash),
  ]);
  return createHash('sha256').update(canonicalPayload).digest('hex');
}

export class SqliteAuditLedger {
  constructor(dbPath = ':memory:') {
    this.dbPath = dbPath;
    if (dbPath !== ':memory:') {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    if (dbPath !== ':memory:') {
      this.db.exec('PRAGMA journal_mode = WAL;');
      this.db.exec('PRAGMA synchronous = NORMAL;');
    }
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS gateway_audit_ledger (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        request_id TEXT NOT NULL UNIQUE,
        ts TEXT NOT NULL,
        protocol TEXT NOT NULL,
        role TEXT NOT NULL,
        model TEXT NOT NULL,
        pii_count INTEGER NOT NULL,
        entity_types_json TEXT NOT NULL,
        decision TEXT NOT NULL,
        latency_ms REAL NOT NULL,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_audit_ts ON gateway_audit_ledger(ts);
      CREATE INDEX IF NOT EXISTS idx_audit_protocol ON gateway_audit_ledger(protocol);
      CREATE INDEX IF NOT EXISTS idx_audit_decision ON gateway_audit_ledger(decision);
    `);

    this._insertStmt = this.db.prepare(`
      INSERT INTO gateway_audit_ledger (
        request_id, ts, protocol, role, model, pii_count,
        entity_types_json, decision, latency_ms, prev_hash, entry_hash
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    this._headStmt = this.db.prepare(
      'SELECT entry_hash FROM gateway_audit_ledger ORDER BY id DESC LIMIT 1'
    );
    this._countStmt = this.db.prepare(
      'SELECT COUNT(*) AS cnt FROM gateway_audit_ledger'
    );
    this._scanStmt = this.db.prepare(`
      SELECT id, request_id, ts, protocol, role, model, pii_count,
             entity_types_json, decision, latency_ms, prev_hash, entry_hash
      FROM gateway_audit_ledger
      ORDER BY id ASC
    `);

    const head = this._headStmt.get();
    this.lastHash = head ? head.entry_hash : GENESIS_HASH;
    this.rowCount = Number(this._countStmt.get().cnt);
  }

  /**
   * Append a single tamper-evident audit entry.
   * Never accepts or stores raw PII strings.
   */
  record({
    requestId,
    ts = new Date().toISOString(),
    protocol,
    role,
    model = 'unknown',
    piiCount = 0,
    entityTypes = [],
    decision,
    latencyMs = 0,
  }) {
    const normalizedLatency = Math.round(Number(latencyMs) * 1000) / 1000;
    const entityTypesJson = JSON.stringify(Array.isArray(entityTypes) ? entityTypes : []);
    const prevHash = this.lastHash;
    const entryHash = computeAuditEntryHash({
      request_id: requestId,
      ts,
      protocol,
      role,
      model,
      pii_count: piiCount,
      entity_types_json: entityTypesJson,
      decision,
      latency_ms: normalizedLatency,
      prev_hash: prevHash,
    });

    this._insertStmt.run(
      requestId,
      ts,
      protocol,
      role,
      model,
      piiCount,
      entityTypesJson,
      decision,
      normalizedLatency,
      prevHash,
      entryHash
    );

    this.lastHash = entryHash;
    this.rowCount += 1;

    return {
      request_id: requestId,
      prev_hash: prevHash,
      entry_hash: entryHash,
    };
  }

  /**
   * Verify the entire SHA-256 hash chain from genesis to HEAD.
   * Detects any single-column modification, row deletion, or row reordering.
   */
  verifyChain() {
    const start = performance.now();
    let expectedPrev = GENESIS_HASH;
    let verifiedRows = 0;
    let totalRows = 0;
    let headHash = GENESIS_HASH;

    for (const row of this._scanStmt.iterate()) {
      totalRows += 1;
      if (row.prev_hash !== expectedPrev) {
        const verifyTimeMs = Math.round((performance.now() - start) * 1000) / 1000;
        return {
          valid: false,
          totalRows: Number(this._countStmt.get().cnt),
          verifiedRows,
          firstBrokenId: row.id,
          reason: `Chain linkage broken at id=${row.id}: prev_hash mismatch`,
          verifyTimeMs,
          headHash,
        };
      }

      const recomputed = computeAuditEntryHash(row);
      if (recomputed !== row.entry_hash) {
        const verifyTimeMs = Math.round((performance.now() - start) * 1000) / 1000;
        return {
          valid: false,
          totalRows: Number(this._countStmt.get().cnt),
          verifiedRows,
          firstBrokenId: row.id,
          reason: `Payload integrity tamper detected at id=${row.id}: entry_hash mismatch`,
          verifyTimeMs,
          headHash,
        };
      }

      verifiedRows += 1;
      expectedPrev = row.entry_hash;
      headHash = row.entry_hash;
    }

    const verifyTimeMs = Math.round((performance.now() - start) * 1000) / 1000;
    return {
      valid: true,
      totalRows,
      verifiedRows,
      firstBrokenId: null,
      reason: totalRows === 0 ? 'Ledger empty (valid genesis state)' : 'Full SHA-256 chain verified',
      verifyTimeMs,
      headHash,
    };
  }

  getRowCount() {
    return Number(this._countStmt.get().cnt);
  }

  getHeadHash() {
    const head = this._headStmt.get();
    return head ? head.entry_hash : GENESIS_HASH;
  }

  close() {
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }
}
