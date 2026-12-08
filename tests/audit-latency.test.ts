/**
 * Issue #96: per-request gateway and backend latency tracking across audit storage,
 * tools/call (success, error, timeout, denied), tools/list, REST APIs, MCP admin tools,
 * sorting/filtering, and secret redaction.
 */
import { createServer, type Server as HttpServer } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { createApp } from "../src/api/app.js";
import { loadConfig } from "../src/config.js";
import { Store } from "../src/db/store.js";
import { UpstreamPool } from "../src/mcp/upstream.js";
import { handleAdminTool } from "../src/mcp/admin-tools.js";
import { seal } from "../src/crypto.js";
import type { AuditEvent } from "../src/types.js";

const master = Buffer.alloc(32, 8).toString("base64");
const ADMIN = "test-admin-token-latency-0123456789";
const dirs: string[] = [];
const closers: Array<() => Promise<void>> = [];

afterEach(async () => {
  while (closers.length) await closers.pop()!();
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function listen(server: HttpServer): Promise<string> {
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") throw new Error("no addr");
      resolve(`http://127.0.0.1:${addr.port}/mcp`);
    });
  });
}

function closeHttp(server: HttpServer): Promise<void> {
  server.closeAllConnections?.();
  return new Promise((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
}

async function startStubMcp(opts: {
  listDelayMs?: number;
  handlers: Record<string, (args: Record<string, unknown>) => Promise<{ content: Array<{ type: "text"; text: string }>; isError?: boolean }>>;
}): Promise<string> {
  const httpServer = createServer(async (req, res) => {
    if (req.method !== "POST" || req.url !== "/mcp") {
      res.statusCode = 404;
      res.end();
      return;
    }
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    const body = chunks.length
      ? JSON.parse(Buffer.concat(chunks).toString("utf8"))
      : undefined;
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    const mcp = new Server(
      { name: "stub-latency", version: "0.0.1" },
      { capabilities: { tools: {} } },
    );
    mcp.setRequestHandler(ListToolsRequestSchema, async () => {
      if (opts.listDelayMs) await sleep(opts.listDelayMs);
      return {
        tools: Object.keys(opts.handlers).map((name) => ({
          name,
          description: `stub ${name}`,
          inputSchema: { type: "object", properties: {} },
        })),
      };
    });
    mcp.setRequestHandler(CallToolRequestSchema, async (request) => {
      const fn = opts.handlers[request.params.name];
      if (!fn) {
        return { isError: true, content: [{ type: "text", text: `unknown tool ${request.params.name}` }] };
      }
      return fn((request.params.arguments ?? {}) as Record<string, unknown>);
    });
    try {
      await mcp.connect(transport);
      await transport.handleRequest(req, res, body);
    } finally {
      res.on("close", () => {
        void transport.close();
        void mcp.close();
      });
    }
  });
  const url = await listen(httpServer);
  closers.push(() => closeHttp(httpServer));
  return url;
}

async function mcpRpc(
  app: ReturnType<typeof createApp>,
  token: string,
  method: string,
  params: Record<string, unknown>,
  id: number,
): Promise<Record<string, unknown>> {
  const res = await app.request("http://127.0.0.1/mcp", {
    method: "POST",
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  expect(res.status).toBe(200);
  const text = await res.text();
  // Streamable HTTP may return JSON or SSE "data: {...}"
  if (text.trim().startsWith("{")) return JSON.parse(text) as Record<string, unknown>;
  const dataLine = text
    .split("\n")
    .map((l) => l.trim())
    .find((l) => l.startsWith("data:"));
  if (!dataLine) throw new Error(`unexpected MCP response: ${text}`);
  return JSON.parse(dataLine.slice("data:".length).trim()) as Record<string, unknown>;
}

describe("per-request audit latency (#96)", () => {
  it("records backend and gateway latency on success, error, timeout, denied, and tools/list, supports filtering/sorting, and redacts secrets", async () => {
    const dir = mkdtempSync(join(tmpdir(), "mcp-flow-latency-"));
    dirs.push(dir);
    const dbPath = join(dir, "t.db");
    const cfg = loadConfig({
      dbPath,
      masterKeyRaw: master,
      adminToken: ADMIN,
      allowPrivateUpstreams: true,
    });
    const store = new Store(dbPath, master);
    const pool = new UpstreamPool(store, {
      allowPrivateUrls: true,
      callTimeoutMs: 120,
    });
    closers.push(async () => {
      await pool.closeAll();
      store.close();
    });

    const UPSTREAM_SECRET = "FAKELATENCYHEADERSECRET999";
    const ARG_SECRET = "FAKELATENCYARGSECRET888";

    const slowUrl = await startStubMcp({
      listDelayMs: 25,
      handlers: {
        fast: async () => {
          await sleep(10);
          return { content: [{ type: "text", text: "ok-fast" }] };
        },
        slow: async () => {
          await sleep(60);
          return { content: [{ type: "text", text: "ok-slow" }] };
        },
        fail: async () => {
          await sleep(25);
          return { isError: true, content: [{ type: "text", text: "backend exploded" }] };
        },
        hang: async () => {
          await sleep(400);
          return { content: [{ type: "text", text: "too-late" }] };
        },
      },
    });

    const ws = store.ensureWorkspace(cfg.workspaceName);
    store.createBackend(ws.id, {
      slug: "demo",
      placement: { mode: "remote" },
      transport: "streamable-http",
      url: slowUrl,
      headersEnc: seal(store.masterKey, { Authorization: `Bearer ${UPSTREAM_SECRET}` }),
      enabled: true,
    });

    const limitedKey = store.createApiKey(ws.id, "limited-agent", {
      toolPrefixAllowlist: ["demo__"],
    });
    const app = createApp(store, cfg, pool);

    // 1. tools/list
    const listRes = await mcpRpc(app, limitedKey.token, "tools/list", {}, 1);
    expect((listRes.result as { tools: unknown[] }).tools.length).toBeGreaterThanOrEqual(4);

    // 2. fast success call (with a secret in args to test redaction)
    await mcpRpc(
      app,
      limitedKey.token,
      "tools/call",
      { name: "demo__fast", arguments: { api_key: ARG_SECRET, note: `Bearer ${ARG_SECRET}` } },
      2,
    );

    // 3. slow success call
    await mcpRpc(app, limitedKey.token, "tools/call", { name: "demo__slow", arguments: {} }, 3);

    // 4. backend error call
    await mcpRpc(app, limitedKey.token, "tools/call", { name: "demo__fail", arguments: {} }, 4);

    // 5. backend timeout call (callTimeoutMs=120, handler sleeps 400ms)
    await mcpRpc(app, limitedKey.token, "tools/call", { name: "demo__hang", arguments: {} }, 5);

    // 6. denied call (outside scope)
    await mcpRpc(app, limitedKey.token, "tools/call", { name: "other__forbidden", arguments: {} }, 6);

    const events = store.listAudit(ws.id, { limit: 50 });

    const listEv = events.find((e) => e.action === "tools/list");
    expect(listEv).toBeDefined();
    expect(listEv!.outcome).toBe("ok");
    expect(listEv!.gatewayLatencyMs).toBeGreaterThanOrEqual(15);
    expect(listEv!.backendLatencyMs).toBeGreaterThanOrEqual(15);
    expect(listEv!.gatewayLatencyMs!).toBeGreaterThanOrEqual(listEv!.backendLatencyMs!);
    const listDetail = listEv!.detail as { backends?: Array<{ slug: string; latencyMs: number; source: string }> };
    expect(listDetail.backends?.some((b) => b.slug === "demo" && b.latencyMs >= 15)).toBe(true);

    const byTool = (tool: string): AuditEvent => {
      const ev = events.find((e) => e.action === "tools/call" && e.tool === tool);
      expect(ev, `missing audit event for ${tool}`).toBeDefined();
      return ev!;
    };

    const fastEv = byTool("demo__fast");
    expect(fastEv.outcome).toBe("ok");
    expect(fastEv.backendSlug).toBe("demo");
    expect(fastEv.backendLatencyMs).toBeGreaterThanOrEqual(5);
    expect(fastEv.gatewayLatencyMs).toBeGreaterThanOrEqual(fastEv.backendLatencyMs!);

    const slowEv = byTool("demo__slow");
    expect(slowEv.outcome).toBe("ok");
    expect(slowEv.backendLatencyMs).toBeGreaterThanOrEqual(45);
    expect(slowEv.gatewayLatencyMs).toBeGreaterThanOrEqual(slowEv.backendLatencyMs!);

    const failEv = byTool("demo__fail");
    expect(failEv.outcome).toBe("error");
    expect(failEv.backendLatencyMs).toBeGreaterThanOrEqual(15);
    expect(failEv.gatewayLatencyMs).toBeGreaterThanOrEqual(failEv.backendLatencyMs!);

    const hangEv = byTool("demo__hang");
    expect(hangEv.outcome).toBe("timeout");
    expect(hangEv.backendLatencyMs).toBeGreaterThanOrEqual(90);
    expect(hangEv.gatewayLatencyMs).toBeGreaterThanOrEqual(hangEv.backendLatencyMs!);

    const deniedEv = events.find((e) => e.action === "tools/call" && e.outcome === "denied");
    expect(deniedEv).toBeDefined();
    expect(deniedEv!.outcome).toBe("denied");
    expect(deniedEv!.gatewayLatencyMs).toBeGreaterThanOrEqual(0);
    expect(deniedEv!.backendLatencyMs).toBeNull();

    // REST GET /v1/audit filtering and sorting
    const restHeaders = { authorization: `Bearer ${ADMIN}` };

    const slowSortedRes = await app.request(
      "http://127.0.0.1/v1/audit?sort=backend_latency_desc&backend_slug=demo",
      { headers: restHeaders },
    );
    expect(slowSortedRes.status).toBe(200);
    const slowSorted = ((await slowSortedRes.json()) as { events: AuditEvent[] }).events;
    expect(slowSorted.length).toBeGreaterThanOrEqual(4);
    // Slowest backend call (hang ~120ms) should be first, then slow (~60ms)
    expect(slowSorted[0]!.tool).toBe("demo__hang");
    for (let i = 1; i < slowSorted.length; i++) {
      expect(slowSorted[i - 1]!.backendLatencyMs ?? -1).toBeGreaterThanOrEqual(
        slowSorted[i]!.backendLatencyMs ?? -1,
      );
    }

    const timeoutOnlyRes = await app.request("http://127.0.0.1/v1/audit?outcome=timeout", {
      headers: restHeaders,
    });
    expect(timeoutOnlyRes.status).toBe(200);
    const timeoutOnly = ((await timeoutOnlyRes.json()) as { events: AuditEvent[] }).events;
    expect(timeoutOnly.map((e) => e.tool)).toEqual(["demo__hang"]);

    const minLatRes = await app.request(
      "http://127.0.0.1/v1/audit?min_backend_latency_ms=45&sort=latency_desc",
      { headers: restHeaders },
    );
    expect(minLatRes.status).toBe(200);
    const minLat = ((await minLatRes.json()) as { events: AuditEvent[] }).events;
    expect(minLat.length).toBeGreaterThanOrEqual(2);
    expect(minLat.every((e) => (e.backendLatencyMs ?? 0) >= 45)).toBe(true);
    expect(minLat.some((e) => e.tool === "demo__fast")).toBe(false);

    // MCP admin tool mf_admin_list_audit filtering & sorting
    const mcpAuditRes = await handleAdminTool(
      "mf_admin_list_audit",
      { backend_slug: "demo", outcome: "error", sort: "backend_latency_desc" },
      { store, pool, cfg, auth: { kind: "admin", workspaceId: ws.id } },
    );
    const mcpAuditText = (mcpAuditRes.content[0] as { text: string }).text;
    const mcpAuditParsed = JSON.parse(mcpAuditText) as { events: AuditEvent[] };
    expect(mcpAuditParsed.events).toHaveLength(1);
    expect(mcpAuditParsed.events[0]!.tool).toBe("demo__fail");
    expect(mcpAuditParsed.events[0]!.outcome).toBe("error");
    expect(mcpAuditParsed.events[0]!.backendLatencyMs).toBeGreaterThanOrEqual(15);

    // Secret redaction check:
    // - Upstream header secret must NEVER appear anywhere in audit rows or API/MCP responses.
    // - Tool argument secrets must be redacted in cleartext audit_events.detail_json and all non-encrypted columns.
    const allAuditJson = JSON.stringify(events);
    expect(allAuditJson).not.toContain(UPSTREAM_SECRET);
    expect(mcpAuditText).not.toContain(UPSTREAM_SECRET);
    const rawSqlRows = store.db
      .prepare(
        `SELECT action, backend_slug, tool, placement, device_id, gateway_latency_ms, backend_latency_ms, outcome, detail_json
         FROM audit_events`,
      )
      .all();
    const rawSqlJson = JSON.stringify(rawSqlRows);
    expect(rawSqlJson).not.toContain(UPSTREAM_SECRET);
    expect(rawSqlJson).not.toContain(ARG_SECRET);
  }, 20_000);

  it("supports latency filtering and sorting on mcpflow_call_audit (/v1/audit/calls and mf_admin_query_audit)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "mcp-flow-call-lat-"));
    dirs.push(dir);
    const dbPath = join(dir, "t.db");
    const cfg = loadConfig({ dbPath, masterKeyRaw: master, adminToken: ADMIN });
    const store = new Store(dbPath, master);
    const pool = new UpstreamPool(store);
    closers.push(async () => {
      await pool.closeAll();
      store.close();
    });

    const ws = store.ensureWorkspace(cfg.workspaceName);
    const insert = store.db.prepare(`
      INSERT INTO mcpflow_call_audit
        (event_type, call_id, workspace_id, agent_id, backend_slug, tool, qualified_tool,
         policy_decision, final_outcome, result_status, latency_ms, backend_latency_ms)
      VALUES ('completion', ?, ?, 'ag_1', ?, ?, ?, 'allow', 'executed', ?, ?, ?)
    `);
    insert.run("call_a", ws.id, "gh", "list", "gh__list", "ok", 40, 20);
    insert.run("call_b", ws.id, "gh", "search", "gh__search", "ok", 250, 210);
    insert.run("call_c", ws.id, "db", "query", "db__query", "timeout", 5000, 4980);
    insert.run("call_d", ws.id, "gh", "null_lat", "gh__null_lat", "ok", null, null);

    const app = createApp(store, cfg, pool);
    const headers = { authorization: `Bearer ${ADMIN}` };

    const sortedRes = await app.request(
      "http://127.0.0.1/v1/audit/calls?event_type=completion&sort=backend_latency_desc",
      { headers },
    );
    expect(sortedRes.status).toBe(200);
    const sorted = (await sortedRes.json()) as {
      rows: Array<{ call_id: string; backend_latency_ms: number | null; result_status: string | null }>;
    };
    expect(sorted.rows.map((r) => r.call_id)).toEqual(["call_c", "call_b", "call_a", "call_d"]);

    const filteredRes = await app.request(
      "http://127.0.0.1/v1/audit/calls?min_backend_latency_ms=100&result_status=timeout",
      { headers },
    );
    expect(filteredRes.status).toBe(200);
    const filtered = (await filteredRes.json()) as { rows: Array<{ call_id: string }> };
    expect(filtered.rows.map((r) => r.call_id)).toEqual(["call_c"]);

    // MCP admin tool mf_admin_query_audit
    const mcpQuery = await handleAdminTool(
      "mf_admin_query_audit",
      { event_type: "completion", min_latency_ms: 100, sort: "latency_desc" },
      { store, pool, cfg, auth: { kind: "admin", workspaceId: ws.id } },
    );
    const parsed = JSON.parse((mcpQuery.content[0] as { text: string }).text) as {
      rows: Array<{ call_id: string }>;
    };
    expect(parsed.rows.map((r) => r.call_id)).toEqual(["call_c", "call_b"]);
  });
});
