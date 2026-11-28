/** 0027_audit_latency: migration up/down, idempotency, legacy NULL rows, and CHECK guards. */
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import {
  MIGRATION_0027_DOWN,
  applyAuditEventsLatencyColumns,
  rollbackAuditEventsLatencyColumns,
} from "../src/db/migrations/0027_audit_latency.js";
import { runMigrations } from "../src/db/migrations/index.js";
import { Store } from "../src/db/store.js";
import { openAt, rollback } from "./helpers/migration-seed.js";

const ID = "0027_audit_latency";
const dirs: string[] = [];

afterEach(() => {
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

describe("0027_audit_latency", () => {
  it("up creates mcpflow_call_audit latency indexes even without audit_events, and down/up round-trips cleanly", () => {
    const d = openAt();
    const idxs = (
      d.prepare(`SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'mcpflow_call_audit'`).all() as Array<{ name: string }>
    ).map((r) => r.name);
    expect(idxs).toContain("mcpflow_call_audit_latency");
    expect(idxs).toContain("mcpflow_call_audit_backend_latency");

    // Idempotent hook when audit_events does not exist yet
    expect(() => applyAuditEventsLatencyColumns(d)).not.toThrow();

    // Down removes indexes cleanly, and re-running migrations restores them
    rollback(d, ID, MIGRATION_0027_DOWN);
    const afterDown = (
      d.prepare(`SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'mcpflow_call_audit'`).all() as Array<{ name: string }>
    ).map((r) => r.name);
    expect(afterDown).not.toContain("mcpflow_call_audit_latency");
    expect(afterDown).not.toContain("mcpflow_call_audit_backend_latency");

    expect(runMigrations(d)).toEqual([ID]);
    const restored = (
      d.prepare(`SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'mcpflow_call_audit'`).all() as Array<{ name: string }>
    ).map((r) => r.name);
    expect(restored).toContain("mcpflow_call_audit_latency");
    expect(restored).toContain("mcpflow_call_audit_backend_latency");
    d.close();
  });

  it("upgrades an older audit_events table without latency columns while preserving legacy NULL rows", () => {
    const dir = mkdtempSync(join(tmpdir(), "mcp-flow-m0027-"));
    dirs.push(dir);
    const dbPath = join(dir, "legacy.db");

    // Simulate a pre-0027 database with audit_events lacking latency/outcome columns
    const raw = new DatabaseSync(dbPath);
    raw.exec(`
      CREATE TABLE workspaces (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        policy_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE TABLE audit_events (
        id TEXT PRIMARY KEY,
        ts TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        key_id TEXT,
        action TEXT NOT NULL,
        tool TEXT,
        backend_slug TEXT,
        placement TEXT,
        device_id TEXT,
        ip TEXT,
        detail_json TEXT,
        detail_enc TEXT
      );
    `);
    raw
      .prepare(`INSERT INTO workspaces (id, name, policy_json, created_at) VALUES (?, ?, ?, ?)`)
      .run("ws_legacy", "default", JSON.stringify({ allowEdgeBare: false }), "2026-01-01T00:00:00.000Z");
    raw
      .prepare(
        `INSERT INTO audit_events (id, ts, workspace_id, action, tool, backend_slug, detail_json)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        "aud_legacy_1",
        "2026-01-01T00:01:00.000Z",
        "ws_legacy",
        "tools/call",
        "gh__list",
        "gh",
        JSON.stringify({ durationMs: 42, isError: false }),
      );
    raw.close();

    // Opening Store runs migrations automatically
    const store = new Store(dbPath, Buffer.alloc(32, 3).toString("base64"));
    const cols = (
      store.db.prepare(`PRAGMA table_info(audit_events)`).all() as Array<{ name: string }>
    ).map((c) => c.name);
    expect(cols).toContain("gateway_latency_ms");
    expect(cols).toContain("backend_latency_ms");
    expect(cols).toContain("outcome");

    // Legacy row reads cleanly with null latency/outcome
    const events = store.listAudit("ws_legacy");
    expect(events).toHaveLength(1);
    expect(events[0]!.id).toBe("aud_legacy_1");
    expect(events[0]!.gatewayLatencyMs).toBeNull();
    expect(events[0]!.backendLatencyMs).toBeNull();
    expect(events[0]!.outcome).toBeNull();

    // Idempotent re-apply does not throw
    expect(() => applyAuditEventsLatencyColumns(store.db)).not.toThrow();

    // SQLite CHECK constraints reject negative latency and unknown outcome
    expect(() =>
      store.db
        .prepare(
          `INSERT INTO audit_events (id, ts, workspace_id, action, gateway_latency_ms) VALUES ('aud_neg1', '2026-01-02T00:00:00Z', 'ws_legacy', 'tools/call', -1)`,
        )
        .run(),
    ).toThrow();
    expect(() =>
      store.db
        .prepare(
          `INSERT INTO audit_events (id, ts, workspace_id, action, backend_latency_ms) VALUES ('aud_neg2', '2026-01-02T00:00:00Z', 'ws_legacy', 'tools/call', -5)`,
        )
        .run(),
    ).toThrow();
    expect(() =>
      store.db
        .prepare(
          `INSERT INTO audit_events (id, ts, workspace_id, action, outcome) VALUES ('aud_badout', '2026-01-02T00:00:00Z', 'ws_legacy', 'tools/call', 'bogus')`,
        )
        .run(),
    ).toThrow();

    // Rollback helper drops audit_events indexes cleanly
    rollbackAuditEventsLatencyColumns(store.db);
    const idxsAfter = (
      store.db.prepare(`SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'audit_events'`).all() as Array<{ name: string }>
    ).map((r) => r.name);
    expect(idxsAfter).not.toContain("idx_audit_ws_gw_lat");
    expect(idxsAfter).not.toContain("idx_audit_ws_be_lat");

    store.close();
  });
});
