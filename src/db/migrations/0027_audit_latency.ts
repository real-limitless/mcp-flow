/**
 * 0027_audit_latency (issue #96).
 * Adds per-request latency indexes on mcpflow_call_audit and nullable
 * gateway_latency_ms, backend_latency_ms, and outcome columns + indexes on
 * audit_events (when that table exists). Older rows keep NULL and read cleanly.
 */
import type { DatabaseSync } from "node:sqlite";

export const MIGRATION_0027 = `
CREATE INDEX mcpflow_call_audit_latency
  ON mcpflow_call_audit (workspace_id, latency_ms DESC, audit_id DESC)
  WHERE latency_ms IS NOT NULL;

CREATE INDEX mcpflow_call_audit_backend_latency
  ON mcpflow_call_audit (workspace_id, backend_latency_ms DESC, audit_id DESC)
  WHERE backend_latency_ms IS NOT NULL;
`;

export function applyAuditEventsLatencyColumns(db: DatabaseSync): void {
  const table = db
    .prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'audit_events'`)
    .get() as { name: string } | undefined;
  if (!table) return;
  const cols = new Set(
    (db.prepare(`PRAGMA table_info(audit_events)`).all() as Array<{ name: string }>).map(
      (c) => c.name,
    ),
  );
  if (!cols.has("gateway_latency_ms")) {
    db.exec(
      `ALTER TABLE audit_events ADD COLUMN gateway_latency_ms INTEGER CHECK (gateway_latency_ms IS NULL OR gateway_latency_ms >= 0)`,
    );
  }
  if (!cols.has("backend_latency_ms")) {
    db.exec(
      `ALTER TABLE audit_events ADD COLUMN backend_latency_ms INTEGER CHECK (backend_latency_ms IS NULL OR backend_latency_ms >= 0)`,
    );
  }
  if (!cols.has("outcome")) {
    db.exec(
      `ALTER TABLE audit_events ADD COLUMN outcome TEXT CHECK (outcome IS NULL OR outcome IN ('ok', 'error', 'timeout', 'denied'))`,
    );
  }
  db.exec(
    `CREATE INDEX IF NOT EXISTS idx_audit_ws_gw_lat ON audit_events(workspace_id, gateway_latency_ms DESC, ts DESC)`,
  );
  db.exec(
    `CREATE INDEX IF NOT EXISTS idx_audit_ws_be_lat ON audit_events(workspace_id, backend_latency_ms DESC, ts DESC)`,
  );
  db.exec(
    `CREATE INDEX IF NOT EXISTS idx_audit_ws_backend_ts ON audit_events(workspace_id, backend_slug, ts DESC)`,
  );
  db.exec(
    `CREATE INDEX IF NOT EXISTS idx_audit_ws_outcome_ts ON audit_events(workspace_id, outcome, ts DESC)`,
  );
}

/** Manual rollback for mcpflow_call_audit indexes. */
export const MIGRATION_0027_DOWN = `
DROP INDEX IF EXISTS mcpflow_call_audit_backend_latency;
DROP INDEX IF EXISTS mcpflow_call_audit_latency;
`;

export function rollbackAuditEventsLatencyColumns(db: DatabaseSync): void {
  const table = db
    .prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'audit_events'`)
    .get() as { name: string } | undefined;
  if (!table) return;
  db.exec(`DROP INDEX IF EXISTS idx_audit_ws_outcome_ts`);
  db.exec(`DROP INDEX IF EXISTS idx_audit_ws_backend_ts`);
  db.exec(`DROP INDEX IF EXISTS idx_audit_ws_be_lat`);
  db.exec(`DROP INDEX IF EXISTS idx_audit_ws_gw_lat`);
  const cols = new Set(
    (db.prepare(`PRAGMA table_info(audit_events)`).all() as Array<{ name: string }>).map(
      (c) => c.name,
    ),
  );
  if (cols.has("outcome")) db.exec(`ALTER TABLE audit_events DROP COLUMN outcome`);
  if (cols.has("backend_latency_ms")) db.exec(`ALTER TABLE audit_events DROP COLUMN backend_latency_ms`);
  if (cols.has("gateway_latency_ms")) db.exec(`ALTER TABLE audit_events DROP COLUMN gateway_latency_ms`);
}
