import { existsSync, readFileSync } from "node:fs";
import { bodyLimit } from "hono/body-limit";
import { registerReadEndpoints } from "./read-endpoints.js";
import { policyApprovalsRouter } from "./policy-approvals.js";
import { callAuditFilterFrom, exportCallAudit, queryCallAudit } from "../audit/call-audit.js";
import { readCallPayload } from "../audit/call-payload.js";
import {
  acceptClientSessionId,
  agentAuthContext,
  newAgentSessionId,
} from "../identity/auth-context.js";
import { MintAgentError, mintAgentKey, type MintAgentRequest } from "../identity/mint-agent.js";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Hono, type Context } from "hono";
import { cors } from "hono/cors";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { installFromGallery } from "../catalog/install.js";
import { readEntryFile } from "../catalog/shard.js";
import {
  defaultCatalogDir,
  filterLocalGallery,
  filterLocalIndex,
  loadLocalGallery,
  loadLocalIndex,
  searchRegistryLive,
  syncCatalog,
} from "../catalog/sync.js";
import type { McpGalleryEntry } from "../catalog/types.js";
import type { Config } from "../config.js";
import { globalApprovalWaiters } from "../authz/waiters.js";
import {
  parseAuthzRequirement,
  requirementNeedsMfa,
} from "../authz/types.js";
import { otpauthQrDataUrl } from "../authz/qr.js";
import { generateTotpSecret, otpauthUrl } from "../authz/totp.js";
import { operatorSubject, verifyOperatorTotp } from "../authz/operator.js";
import { hashToken, seal, safeEqualStr } from "../crypto.js";
import { cookieMutationError, publicOrigin, readPortalCookie } from "../portal/cookies.js";
import {
  adminTokenAccepted,
  createPortal,
  registerPortalRoutes,
  registerPortalSetup,
  sessionAuth,
  type PortalHooks,
} from "../portal/http.js";
import { backendUpdateAuditDetail } from "../audit/backend-update.js";
import type { Store } from "../db/store.js";
import { toPublicBackend } from "../db/store.js";
import { parseEnvMode } from "../db/env-patch.js";
import {
  assertPlacementValue,
  assertSandboxValue,
  BackendInputError,
  placementForWrite,
} from "../db/secret-input.js";
import type { EdgeHub } from "../edge/hub.js";
import type { EdgeRouter } from "../edge/router.js";
import { clientIp } from "../http/client-ip.js";
import { createGatewayServer } from "../mcp/gateway.js";
import {
  buildScopesFromArgs,
  mergeApiKeyScopes,
} from "../mcp/admin-tools.js";
import { globalSessionProjects } from "../mcp/session-project.js";
import { forgetMcpSession, sessionIdOwnedByOther } from "../mcp/session-tools.js";
import { UpstreamPool } from "../mcp/upstream.js";
import {
  assertBackendShape,
  assertPlacementAllowed,
  PlacementError,
  supportedPlacementModes,
} from "../placement.js";
import { connectionRequested, withSidecarHealth } from "../egress/sidecar.js";
import { assertSafeUrl, SsrfError } from "../ssrf.js";
import { assertOauthBackendConfig } from "../oauth/policy.js";
import { resolveRedirectUri } from "../oauth/origin.js";
import {
  completeOauthCallback,
  pollOauthDevice,
  revokeOauthGrant,
  startOauthAuthorization,
} from "../oauth/flow.js";
import {
  authorizationServerMetadata,
  clientSecretOk,
  consentPage,
  issuerOrigin,
  mintAuthCode,
  normalizeOauthScope,
  pkceS256,
  redirectAllowed,
  registrationRedirectsOk,
  resourceMetadata,
  validCodeVerifier,
  wwwAuthenticate,
} from "../oauth/downstream.js";
import {
  authenticateAccess,
  consumeAuthCode,
  CODE_TTL_SECONDS,
  ensurePublicClient,
  getClient,
  insertClient,
  insertGrant,
  listGrants,
  revokeGrant,
  rotateGrant,
  saveAuthCode,
} from "../db/downstream-oauth.js";
import type {
  ApiKeyScopes,
  AuthContext,
  CreateBackendInput,
  CreateProjectInput,
  DeviceCapabilities,
  TransportKind,
  UpdateBackendInput,
  UpdateProjectInput,
  WorkspacePolicy,
} from "../types.js";
import { DEFAULT_PLACEMENT, isAdminScopes } from "../types.js";
import { redactLog } from "../log/redact-lines.js";
import { registerSecretRoutes } from "../secrets/http.js";
import { registerSecretUploadRoutes } from "../secrets/upload-http.js";

type Variables = {
  auth: AuthContext;
  /** Set only when the admin caller is a human admin AGENT (not the env token or a legacy scopes.admin key) */
  humanAdmin?: string;
  /** Env admin token or a pre-cutover bootstrap session. */
  bootstrap?: boolean;
  /** Google user allowed to change Google settings, users, and workspaces. */
  platformAdmin?: boolean;
};

function placementSandboxError(body: {
  placement?: unknown;
  sandbox?: unknown;
}): string | null {
  try {
    assertPlacementValue(body.placement);
    assertSandboxValue(body.sandbox);
    return null;
  } catch (err) {
    if (err instanceof BackendInputError) return err.message;
    throw err;
  }
}

function bearer(header: string | undefined): string | null {
  if (!header) return null;
  const m = /^Bearer\s+(.+)$/i.exec(header.trim());
  return m ? m[1]!.trim() : null;
}

function requestOrigin(
  c: { req: { url: string; header: (name: string) => string | undefined } },
  trustProxy: boolean,
): string {
  if (trustProxy) {
    const proto = c.req.header("x-forwarded-proto")?.split(",")[0]?.trim();
    const host = (c.req.header("x-forwarded-host") || c.req.header("host"))
      ?.split(",")[0]
      ?.trim();
    if (
      (proto === "http" || proto === "https") &&
      host &&
      !/[/\\\s]/.test(host)
    ) {
      return `${proto}://${host}`;
    }
  }
  return new URL(c.req.url).origin;
}

function oauthDoneHtml(ok: boolean): string {
  const title = ok ? "Connected" : "Authorization failed";
  const body = ok
    ? "The backend is connected. You can close this window."
    : "Authorization did not complete. Return to the admin UI and try again.";
  const payload = JSON.stringify({ type: "mcp-flow-oauth", ok });
  return `<!doctype html><meta charset="utf-8"><title>${title}</title><p>${body}</p><script>if(window.opener){window.opener.postMessage(${payload},window.location.origin)}</script>`;
}

function findEntryById(
  catalogDir: string,
  id: string,
): McpGalleryEntry | undefined {
  const fromFile = readEntryFile(catalogDir, id);
  if (fromFile) return fromFile;
  return loadLocalGallery(catalogDir).find((e) => e.id === id);
}

function resolveAdminDir(): string | null {
  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    join(here, "../admin"),
    join(here, "../../src/admin"),
    join(process.cwd(), "src/admin"),
    join(process.cwd(), "dist/admin"),
    join(process.cwd(), "admin"),
  ];
  for (const dir of candidates) {
    if (existsSync(join(dir, "index.html"))) return dir;
  }
  return null;
}

export function createApp(
  store: Store,
  cfg: Config,
  pool: UpstreamPool,
  edge?: { edgeHub?: EdgeHub | null; edgeRouter?: EdgeRouter | null },
  hooks?: PortalHooks,
) {
  const app = new Hono<{ Variables: Variables }>();
  const catalogDir = defaultCatalogDir(process.cwd());
  const edgeHub = edge?.edgeHub ?? null;
  const edgeRouter = edge?.edgeRouter ?? null;
  const edgeEnabled = Boolean(edgeHub);
  const portal = createPortal(store, cfg);

  const adminCsp = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'";

  app.use(
    "*",
    cors({
      origin: "*",
      allowMethods: ["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
      allowHeaders: [
        "Content-Type",
        "Authorization",
        "mcp-session-id",
        "Last-Event-ID",
        "mcp-protocol-version",
      ],
      exposeHeaders: ["mcp-session-id", "mcp-protocol-version"],
    }),
  );

  app.get("/health", (c) =>
    c.json({
      ok: true,
      service: "mcp-flow",
      version: "0.1.0",
      placementModes: supportedPlacementModes({ edgeEnabled }),
    }),
  );

  // Static admin UI (local branch / built package)
  const adminDir = resolveAdminDir();
  app.get("/admin", (c) => c.redirect("/admin/"));
  app.get("/admin/", (c) => {
    if (!adminDir) {
      return c.json(
        {
          error: "admin UI not found",
          hint: "Run from repo: npm run dev  (or npm run build && npm start). npx of an old publish has no /admin.",
        },
        404,
      );
    }
    try {
      const html = readFileSync(join(adminDir, "index.html"), "utf8");
      c.header("Content-Security-Policy", adminCsp);
      c.header("Cache-Control", "no-cache");
      return c.html(html);
    } catch {
      return c.text("admin UI not found", 404);
    }
  });
  registerPortalRoutes(app, {
    store,
    cfg,
    portal,
    hooks,
    requestOrigin: (c) => requestOrigin(c, cfg.trustProxy),
  });

  const adminStatic: Record<string, string> = {
    "app.js": "application/javascript; charset=utf-8",
    "sw.js": "application/javascript; charset=utf-8",
    "styles.css": "text/css; charset=utf-8",
    "manifest.webmanifest": "application/manifest+json; charset=utf-8",
    "icon.svg": "image/svg+xml",
    "icon-192.png": "image/png",
    "icon-512.png": "image/png",
  };
  app.get("/admin/:file", (c) => {
    const file = c.req.param("file");
    const type = adminStatic[file];
    if (!type || !adminDir) return c.text("not found", 404);
    try {
      const buf = readFileSync(join(adminDir, file));
      const headers: Record<string, string> = {
        "Content-Type": type,
        "Content-Security-Policy": adminCsp,
      };
      if (file === "sw.js" || file === "app.js" || file === "styles.css") {
        headers["Cache-Control"] = "no-cache";
      }
      if (file === "sw.js") {
        headers["Service-Worker-Allowed"] = "/admin/";
      }
      return c.body(buf, 200, headers);
    } catch {
      return c.text("not found", 404);
    }
  });

  const admin = new Hono<{ Variables: Variables }>();

  admin.use("*", async (c, next) => {
    const cookie = readPortalCookie(c);
    if (cookie) {
      const session = portal.resolveSession(cookie);
      const mapped = session ? sessionAuth(portal, session) : null;
      if (!session || !mapped || mapped.mfaPending) return c.json({ error: "unauthorized" }, 401);
      if (c.req.method !== "GET" && c.req.method !== "HEAD") {
        const csrf = cookieMutationError(c, requestOrigin(c, cfg.trustProxy), [publicOrigin(cfg.publicUrl)]);
        if (csrf) return c.json({ error: csrf === "origin" ? "origin not allowed" : "csrf" }, 403);
      }
      c.set("auth", mapped.auth);
      if (mapped.humanAdmin) c.set("humanAdmin", mapped.humanAdmin);
      if (mapped.bootstrap) c.set("bootstrap", true);
      if (mapped.platformAdmin) c.set("platformAdmin", true);
      await next();
      return;
    }

    const token = bearer(c.req.header("authorization"));
    if (!token) return c.json({ error: "unauthorized" }, 401);

    // Bootstrap env admin token. Refused everywhere once platform logins are enabled.
    if (cfg.adminToken && safeEqualStr(token, cfg.adminToken)) {
      if (!adminTokenAccepted(portal, cfg, token)) return c.json({ error: "unauthorized" }, 401);
      const ws = store.ensureWorkspace(cfg.workspaceName);
      c.set("auth", { kind: "admin", workspaceId: ws.id });
      c.set("bootstrap", true);
      await next();
      return;
    }

    // T1.3 agent key or session of a human admin agent (agent.is_admin)
    const agentRes = token.startsWith("mf_sess_")
      ? store.identity.resolveSession(token)
      : store.identity.resolveKey(token, clientIp(c));
    if (agentRes.status === "ok" || agentRes.status === "forbidden") {
      // QA V3-F2: authenticated but not a human admin -> 403 (401 stays for missing/bad tokens)
      if (!agentRes.agent.isAdmin || agentRes.agent.kind !== "human") return c.json({ error: "forbidden" }, 403);
      c.set("auth", agentAuthContext(agentRes.agent, { mcpSessionId: null }));
      c.set("humanAdmin", agentRes.agent.agentId);
      await next();
      return;
    }
    if (agentRes.status !== "unknown") return c.json({ error: "unauthorized" }, 401);

    // Operator agent key (scopes.admin)
    const key = store.authenticateApiKey(token);
    if (key && isAdminScopes(key.scopes)) {
      c.set("auth", {
        kind: "api_key",
        workspaceId: key.workspaceId,
        keyId: key.keyId,
        keyName: key.keyName,
        scopes: key.scopes,
      });
      await next();
      return;
    }
    if (key) return c.json({ error: "forbidden" }, 403); // valid legacy key without scopes.admin

    const grant = authenticateAccess(store.db, token);
    if (grant && isAdminScopes(grant.scopes)) {
      c.set("auth", {
        kind: "api_key",
        workspaceId: grant.workspaceId,
        keyId: grant.keyId,
        keyName: grant.keyName,
        scopes: grant.scopes,
      });
      await next();
      return;
    }

    return c.json({ error: "unauthorized" }, 401);
  });

  registerPortalSetup(admin, { store, cfg, portal });

  admin.get("/workspace", (c) => {
    const auth = c.get("auth");
    const ws = store.getWorkspace(auth.workspaceId);
    let oauthRedirectUri: string | null = null;
    try {
      oauthRedirectUri = resolveRedirectUri({
        publicUrl: cfg.publicUrl,
        requestOrigin: requestOrigin(c, cfg.trustProxy),
      }).redirectUri;
    } catch {
      oauthRedirectUri = null;
    }
    return c.json({
      workspace: ws,
      placementModes: supportedPlacementModes({ edgeEnabled }),
      oauthRedirectUri,
    });
  });

  admin.patch("/workspace/policy", async (c) => {
    const auth = c.get("auth");
    const body = (await c.req.json()) as WorkspacePolicy;
    const ws = store.updateWorkspacePolicy(auth.workspaceId, {
      allowEdgeBare: Boolean(body.allowEdgeBare),
    });
    if (!ws) return c.json({ error: "not found" }, 404);
    store.writeAudit({
      workspaceId: auth.workspaceId,
      action: "workspace.policy",
      detail: { policy: ws.policy },
      ip: clientIp(c),
    });
    return c.json({ workspace: ws });
  });

  admin.post("/keys", async (c) => {
    const auth = c.get("auth");
    const body = (await c.req.json().catch(() => ({}))) as {
      name?: string;
      scopes?: ApiKeyScopes | null;
      toolPrefixAllowlist?: string[];
      admin?: boolean;
      projects?: string[];
      defaultProject?: string | null;
      dynamicTools?: boolean;
      dynamicToolsHot?: string[];
    };
    const requestedName = body.name?.trim() || "";
    let scopes: ApiKeyScopes | null =
      body.scopes !== undefined
        ? body.scopes
        : buildScopesFromArgs({
            admin: body.admin === true,
            toolPrefixAllowlist: body.toolPrefixAllowlist,
            projects: body.projects,
            defaultProject: body.defaultProject ?? undefined,
            dynamicTools: body.dynamicTools === true,
            dynamicToolsHot: body.dynamicToolsHot,
          });
    // Only env admin or existing admin keys reach here — both may grant admin
    if (scopes?.admin !== true && body.admin === true) {
      scopes = { ...(scopes ?? {}), admin: true };
    }
    if (body.projects?.length) {
      scopes = { ...(scopes ?? {}), projects: body.projects.map(String) };
    }
    if (body.defaultProject != null && String(body.defaultProject).trim()) {
      scopes = {
        ...(scopes ?? {}),
        defaultProject: String(body.defaultProject).trim(),
      };
    }
    if (body.dynamicTools === true) {
      scopes = { ...(scopes ?? {}), dynamicTools: true };
    }
    if (body.dynamicToolsHot?.length) {
      scopes = {
        ...(scopes ?? {}),
        dynamicToolsHot: body.dynamicToolsHot.map(String),
      };
    }
    // Legacy refusal is on: this route must not write api_keys. Those keys are
    // rejected by /mcp. Write an agent key (mcpflow_api_key) instead.
    if (cfg.refuseLegacyMcpKeys) {
      return respondMint(c, {
        name: requestedName || undefined,
        admin: scopes?.admin === true,
        projects: scopes?.projects,
        toolPrefixAllowlist: scopes?.toolPrefixAllowlist,
        dynamicTools: scopes?.dynamicTools === true,
        dynamicToolsHot: scopes?.dynamicToolsHot,
        defaultProject: scopes?.defaultProject,
      });
    }
    const name = requestedName || "default";
    const created = store.createApiKey(auth.workspaceId, name, scopes);
    store.writeAudit({
      workspaceId: auth.workspaceId,
      keyId: auth.keyId,
      action: "key.create",
      detail: { keyId: created.id, name: created.name, scopes },
      ip: clientIp(c),
    });
    return c.json({ key: created }, 201);
  });

  admin.get("/keys", (c) => {
    const auth = c.get("auth");
    return c.json({ keys: store.listApiKeys(auth.workspaceId) });
  });

  admin.patch("/keys/:id", async (c) => {
    const auth = c.get("auth");
    const body = (await c.req.json()) as {
      name?: string;
      scopes?: ApiKeyScopes | null;
      toolPrefixAllowlist?: string[] | null;
      admin?: boolean;
      projects?: string[] | null;
      defaultProject?: string | null;
      dynamicTools?: boolean;
      dynamicToolsHot?: string[] | null;
    };
    if (typeof body.name === "string") {
      try {
        const renamed = store.renameApiKey(auth.workspaceId, c.req.param("id"), body.name);
        if (!renamed) return c.json({ error: "not found" }, 404);
      } catch (err) {
        return c.json({ error: err instanceof Error ? err.message : String(err) }, 400);
      }
    }
    let scopes: ApiKeyScopes | null;
    if (body.scopes !== undefined) scopes = body.scopes;
    else if (
      body.toolPrefixAllowlist !== undefined ||
      body.admin !== undefined ||
      body.projects !== undefined ||
      body.defaultProject !== undefined ||
      body.dynamicTools !== undefined ||
      body.dynamicToolsHot !== undefined
    ) {
      const existing = store
        .listApiKeys(auth.workspaceId)
        .find((k) => k.id === c.req.param("id"));
      scopes = mergeApiKeyScopes(existing?.scopes, {
        admin: body.admin,
        toolPrefixAllowlist: body.toolPrefixAllowlist,
        projects: body.projects,
        defaultProject: body.defaultProject,
        dynamicTools: body.dynamicTools,
        dynamicToolsHot: body.dynamicToolsHot,
      });
    } else if (typeof body.name === "string") {
      const key = store.listApiKeys(auth.workspaceId).find((row) => row.id === c.req.param("id"));
      if (!key) return c.json({ error: "not found" }, 404);
      store.writeAudit({
        workspaceId: auth.workspaceId,
        keyId: auth.keyId,
        action: "key.update",
        detail: { keyId: key.id, name: key.name },
        ip: clientIp(c),
      });
      return c.json({ key });
    } else {
      return c.json(
        {
          error:
            "name, scopes, toolPrefixAllowlist, admin, projects, defaultProject, dynamicTools, or dynamicToolsHot required",
        },
        400,
      );
    }
    const key = store.updateApiKeyScopes(
      auth.workspaceId,
      c.req.param("id"),
      scopes,
    );
    if (!key) return c.json({ error: "not found" }, 404);
    store.writeAudit({
      workspaceId: auth.workspaceId,
      keyId: auth.keyId,
      action: "key.update",
      detail: { keyId: key.id, scopes },
      ip: clientIp(c),
    });
    return c.json({ key });
  });

  admin.delete("/keys/:id", (c) => {
    const auth = c.get("auth");
    const id = c.req.param("id");
    const existing = store.listApiKeys(auth.workspaceId).find((key) => key.id === id);
    if (!existing) return c.json({ error: "not found" }, 404);
    if (existing.revokedAt) {
      const removed = store.deleteRevokedApiKey(auth.workspaceId, id);
      if (!removed) return c.json({ error: "not found" }, 404);
      store.writeAudit({
        workspaceId: auth.workspaceId,
        action: "key.delete",
        detail: { keyId: id, name: existing.name },
        ip: clientIp(c),
      });
      return c.json({ ok: true });
    }
    const ok = store.revokeApiKey(auth.workspaceId, id);
    if (!ok) return c.json({ error: "not found" }, 404);
    store.writeAudit({
      workspaceId: auth.workspaceId,
      action: "key.revoke",
      detail: { keyId: id },
      ip: clientIp(c),
    });
    return c.json({ ok: true });
  });

  admin.patch("/agents/:id", async (c) => {
    const auth = c.get("auth");
    const body = (await c.req.json().catch(() => ({}))) as { name?: string };
    if (typeof body.name !== "string" || !body.name.trim()) {
      return c.json({ error: "name required" }, 400);
    }
    try {
      const agent = store.identity.renameAgent(auth.workspaceId, c.req.param("id"), body.name);
      if (!agent) return c.json({ error: "not found" }, 404);
      store.writeAudit({
        workspaceId: auth.workspaceId,
        keyId: auth.keyId,
        action: "agent.rename",
        detail: { agentId: agent.id, name: agent.name },
        ip: clientIp(c),
      });
      return c.json({ agent });
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : String(err) }, 400);
    }
  });

  admin.delete("/agents/:id", (c) => {
    const auth = c.get("auth");
    const id = c.req.param("id");
    const by =
      c.get("humanAdmin") ??
      store.identity.ensureBootstrapAdmin(auth.workspaceId, {
        name: "bootstrap-admin",
        owner: "admin",
      });
    try {
      const ok = store.identity.retireAgent(auth.workspaceId, id, by);
      if (!ok) return c.json({ error: "not found" }, 404);
      store.writeAudit({
        workspaceId: auth.workspaceId,
        keyId: auth.keyId,
        action: "agent.delete",
        detail: { agentId: id },
        ip: clientIp(c),
      });
      return c.json({ ok: true });
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : String(err) }, 400);
    }
  });

  function respondMint(c: Context<{ Variables: Variables }>, body: MintAgentRequest) {
    const auth = c.get("auth");
    try {
      const minted = mintAgentKey(store, {
        workspaceId: auth.workspaceId,
        createdByAgentId: c.get("humanAdmin") ?? null,
        body,
      });
      store.writeAudit({
        workspaceId: auth.workspaceId,
        keyId: auth.keyId,
        action: "key.create",
        detail: {
          keyId: minted.key.id,
          agentId: minted.agent.id,
          name: minted.agent.name,
          projects: minted.key.scopes.projects,
          toolPrefixCount: minted.key.scopes.toolPrefixAllowlist?.length ?? 0,
          via: "agent",
        },
        ip: clientIp(c),
      });
      return c.json({ agent: minted.agent, key: minted.key }, 201);
    } catch (err) {
      if (err instanceof MintAgentError) return c.json({ error: err.message }, err.status);
      throw err;
    }
  }

  admin.post("/agents", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as MintAgentRequest & {
      scopes?: ApiKeyScopes | null;
    };
    const scopes = body.scopes ?? undefined;
    return respondMint(c, {
      ...body,
      agentId: undefined,
      admin: body.admin === true || scopes?.admin === true,
      projects: body.projects ?? scopes?.projects,
      toolPrefixAllowlist: body.toolPrefixAllowlist ?? scopes?.toolPrefixAllowlist,
      dynamicTools: body.dynamicTools === true || scopes?.dynamicTools === true,
      dynamicToolsHot: body.dynamicToolsHot ?? scopes?.dynamicToolsHot,
      defaultProject: body.defaultProject ?? scopes?.defaultProject ?? undefined,
    });
  });

  admin.post("/agents/:id/keys", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as MintAgentRequest;
    return respondMint(c, { ...body, agentId: c.req.param("id") });
  });

  admin.delete("/agents/:agentId/keys/:keyId", (c) => {
    const auth = c.get("auth");
    const agentId = c.req.param("agentId");
    const keyId = c.req.param("keyId");
    const row = store.db
      .prepare(
        `SELECT k.id FROM mcpflow_api_key k
           JOIN mcpflow_agent a ON a.id = k.agent_id
          WHERE k.id = ? AND a.id = ? AND a.workspace_id = ?`,
      )
      .get(keyId, agentId, auth.workspaceId) as { id: string } | undefined;
    if (!row) return c.json({ error: "not found" }, 404);
    const by =
      c.get("humanAdmin") ??
      store.identity.ensureBootstrapAdmin(auth.workspaceId, {
        name: "bootstrap-admin",
        owner: "admin",
      });
    const ok = store.identity.revokeKey(keyId, by, "revoked via admin API");
    if (!ok) return c.json({ error: "not found" }, 404);
    store.writeAudit({
      workspaceId: auth.workspaceId,
      keyId: auth.keyId,
      action: "key.revoke",
      detail: { keyId, agentId, via: "agent" },
      ip: clientIp(c),
    });
    return c.json({ ok: true });
  });

  function gatewayOrigin(c: {
    req: { url: string; header: (name: string) => string | undefined };
  }): string {
    return issuerOrigin(cfg.publicUrl, requestOrigin(c, cfg.trustProxy));
  }

  admin.get("/oauth/connector", (c) => {
    const auth = c.get("auth");
    const origin = gatewayOrigin(c);
    const client = ensurePublicClient(store.db, auth.workspaceId);
    return c.json({
      clientId: client.id,
      clientSecret: null,
      tokenEndpointAuthMethod: "none",
      authorizationEndpoint: `${origin}/oauth/authorize`,
      tokenEndpoint: `${origin}/oauth/token`,
      registrationEndpoint: `${origin}/oauth/register`,
      resource: `${origin}/mcp`,
      scopes: ["mcp", "mcp:admin"],
      resourceMetadata: `${origin}/.well-known/oauth-protected-resource/mcp`,
    });
  });

  admin.get("/oauth/grants", (c) => {
    const auth = c.get("auth");
    return c.json({ grants: listGrants(store.db, auth.workspaceId) });
  });

  admin.delete("/oauth/grants/:id", (c) => {
    const auth = c.get("auth");
    const id = c.req.param("id");
    const ok = revokeGrant(store.db, auth.workspaceId, id);
    if (!ok) return c.json({ error: "not found" }, 404);
    store.writeAudit({
      workspaceId: auth.workspaceId,
      keyId: auth.keyId,
      action: "oauth.grant.revoke",
      detail: { grantId: id },
      ip: clientIp(c),
    });
    return c.json({ ok: true });
  });

  admin.get("/connections", async (c) => {
    const auth = c.get("auth");
    const connections = await withSidecarHealth(store.listSidecars(auth.workspaceId));
    return c.json({ connections });
  });

  admin.get("/connections/:id", async (c) => {
    const auth = c.get("auth");
    const row = store.getSidecar(auth.workspaceId, c.req.param("id"));
    if (!row) return c.json({ error: "not found" }, 404);
    const [connection] = await withSidecarHealth([row]);
    return c.json({ connection });
  });

  admin.post("/connections", async (c) => {
    const auth = c.get("auth");
    const body = (await c.req.json()) as {
      slug?: string;
      displayName?: string;
      kind?: "tailscale" | "generic";
      httpProxy?: string | null;
      socksProxy?: string | null;
      scope?: "gateway" | "device";
      deviceId?: string | null;
      enabled?: boolean;
    };
    if (!body.slug) return c.json({ error: "slug required" }, 400);
    if (!body.displayName) return c.json({ error: "displayName required" }, 400);
    try {
      const created = store.createSidecar(auth.workspaceId, {
        slug: body.slug,
        displayName: body.displayName,
        kind: body.kind,
        httpProxy: body.httpProxy,
        socksProxy: body.socksProxy,
        scope: body.scope,
        deviceId: body.deviceId,
        enabled: body.enabled,
      });
      store.writeAudit({
        workspaceId: auth.workspaceId,
        keyId: auth.keyId,
        action: "connection.create",
        detail: { slug: created.slug, kind: created.kind, scope: created.scope },
        ip: clientIp(c),
      });
      const [connection] = await withSidecarHealth([created]);
      return c.json({ connection }, 201);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : String(err) }, 400);
    }
  });

  admin.patch("/connections/:id", async (c) => {
    const auth = c.get("auth");
    const body = (await c.req.json()) as {
      displayName?: string;
      kind?: "tailscale" | "generic";
      httpProxy?: string | null;
      socksProxy?: string | null;
      scope?: "gateway" | "device";
      deviceId?: string | null;
      enabled?: boolean;
    };
    try {
      const updated = store.updateSidecar(auth.workspaceId, c.req.param("id"), body);
      if (!updated) return c.json({ error: "not found" }, 404);
      store.writeAudit({
        workspaceId: auth.workspaceId,
        keyId: auth.keyId,
        action: "connection.update",
        detail: {
          slug: updated.slug,
          ...(body.displayName !== undefined ? { displayName: updated.displayName } : {}),
          ...(body.httpProxy !== undefined || body.socksProxy !== undefined
            ? { endpoints: true }
            : {}),
          ...(body.scope !== undefined ? { scope: updated.scope } : {}),
          ...(body.enabled !== undefined ? { enabled: updated.enabled } : {}),
        },
        ip: clientIp(c),
      });
      const [connection] = await withSidecarHealth([updated]);
      return c.json({ connection });
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : String(err) }, 400);
    }
  });

  admin.delete("/connections/:id", (c) => {
    const auth = c.get("auth");
    const existing = store.getSidecar(auth.workspaceId, c.req.param("id"));
    if (!existing) return c.json({ error: "not found" }, 404);
    try {
      store.deleteSidecar(auth.workspaceId, existing.id);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : String(err) }, 400);
    }
    store.writeAudit({
      workspaceId: auth.workspaceId,
      keyId: auth.keyId,
      action: "connection.delete",
      detail: { slug: existing.slug },
      ip: clientIp(c),
    });
    return c.json({ ok: true });
  });

  admin.get("/backends", (c) => {
    const auth = c.get("auth");
    return c.json({ backends: store.listBackends(auth.workspaceId) });
  });

  admin.get("/backends/:id", (c) => {
    const auth = c.get("auth");
    const b = store.getBackendPublic(auth.workspaceId, c.req.param("id"));
    if (!b) return c.json({ error: "not found" }, 404);
    return c.json({ backend: b });
  });

  function validateBackendWrite(
    workspaceId: string,
    transport: TransportKind,
    body: CreateBackendInput | UpdateBackendInput,
    placement = body.placement ?? { ...DEFAULT_PLACEMENT },
  ): string | null {
    try {
      const command =
        "command" in body
          ? body.command
          : undefined;
      const image = "image" in body ? body.image : undefined;
      const url = "url" in body ? body.url : undefined;
      assertBackendShape({
        transport,
        url: url as string | null | undefined,
        image: image as string | null | undefined,
        command: command as string[] | null | undefined,
      });
      const ws = store.getWorkspace(workspaceId);
      const deviceId = placement.deviceId;
      const device = deviceId
        ? store.getDevice(workspaceId, deviceId)
        : null;
      assertPlacementAllowed(placement, {
        transport,
        policy: ws?.policy,
        edgeEnabled,
        deviceExists: Boolean(device),
        deviceBare: Boolean(device?.capabilities.bare),
        deviceSandbox: Boolean(
          device && device.capabilities.sandbox !== "none",
        ),
      });
      assertOauthBackendConfig({
        transport,
        placementMode: placement.mode,
        auth: body.auth,
        apiKey: body.apiKey,
        headers: body.headers === null ? {} : body.headers,
      });
      return null;
    } catch (err) {
      return err instanceof PlacementError || err instanceof Error
        ? err.message
        : String(err);
    }
  }

  admin.post("/backends", async (c) => {
    const auth = c.get("auth");
    const body = (await c.req.json()) as CreateBackendInput;
    if (!body.slug) return c.json({ error: "slug required" }, 400);

    const transport = (body.transport ?? "streamable-http") as TransportKind;
    if (
      (transport === "streamable-http" || transport === "sse") &&
      body.url
    ) {
      try {
        await assertSafeUrl(body.url, cfg.allowPrivateUrls, {
          viaSidecar: connectionRequested(body.connectionId),
        });
      } catch (err) {
        const msg = err instanceof SsrfError ? err.message : "invalid url";
        return c.json({ error: msg }, 400);
      }
    }

    const shapeErr = placementSandboxError(body);
    if (shapeErr) return c.json({ error: shapeErr }, 400);
    const placement = placementForWrite(
      body.placement ?? { ...DEFAULT_PLACEMENT },
      { ...DEFAULT_PLACEMENT },
    );
    const verr = validateBackendWrite(
      auth.workspaceId,
      transport,
      body,
      placement,
    );
    if (verr) return c.json({ error: verr }, 400);

    try {
      const backend = store.createBackend(auth.workspaceId, {
        ...body,
        transport,
        placement,
      });
      store.writeAudit({
        workspaceId: auth.workspaceId,
        action: "backend.create",
        backendSlug: backend.slug,
        placement: backend.placement.mode,
        deviceId: backend.placement.deviceId ?? null,
        ip: clientIp(c),
      });
      return c.json({ backend }, 201);
    } catch (err) {
      return c.json(
        { error: err instanceof Error ? err.message : String(err) },
        400,
      );
    }
  });

  admin.patch("/backends/:id", async (c) => {
    const auth = c.get("auth");
    const body = (await c.req.json()) as UpdateBackendInput;
    const existing = store.getBackend(auth.workspaceId, c.req.param("id"));
    if (!existing) return c.json({ error: "not found" }, 404);
    if (parseEnvMode(body.envMode) === "invalid") {
      return c.json({ error: "envMode must be merge or replace" }, 400);
    }

    if (body.url) {
      const viaSidecar =
        body.connectionId === null
          ? false
          : body.connectionId !== undefined
            ? connectionRequested(body.connectionId)
            : connectionRequested(existing.connectionId);
      try {
        await assertSafeUrl(body.url, cfg.allowPrivateUrls, { viaSidecar });
      } catch (err) {
        const msg = err instanceof SsrfError ? err.message : "invalid url";
        return c.json({ error: msg }, 400);
      }
    }

    const transport = (body.transport ?? existing.transport) as TransportKind;
    const storedPlacement = JSON.parse(existing.placementJson) as typeof DEFAULT_PLACEMENT;
    const fallbackPlacement =
      storedPlacement && typeof storedPlacement.mode === "string"
        ? storedPlacement
        : { ...DEFAULT_PLACEMENT };
    const placement =
      body.placement == null
        ? fallbackPlacement
        : placementForWrite(body.placement, fallbackPlacement);
    const merged: UpdateBackendInput = {
      ...body,
      url: body.url !== undefined ? body.url : existing.url,
      image: body.image !== undefined ? body.image : existing.image,
      command:
        body.command !== undefined
          ? body.command
          : existing.commandJson
            ? (JSON.parse(existing.commandJson) as string[])
            : null,
    };
    const shapeErr = placementSandboxError(body);
    if (shapeErr) return c.json({ error: shapeErr }, 400);
    const verr = validateBackendWrite(
      auth.workspaceId,
      transport,
      merged,
      placement,
    );
    if (verr) return c.json({ error: verr }, 400);

    let backend;
    try {
      backend = store.updateBackend(auth.workspaceId, c.req.param("id"), body);
    } catch (err) {
      return c.json(
        { error: err instanceof Error ? err.message : String(err) },
        400,
      );
    }
    if (!backend) return c.json({ error: "not found" }, 404);
    pool.invalidate(existing.id);
    store.writeAudit({
      workspaceId: auth.workspaceId,
      action: "backend.update",
      backendSlug: backend.slug,
      placement: backend.placement.mode,
      deviceId: backend.placement.deviceId ?? null,
      detail: backendUpdateAuditDetail(body, { previousUrl: existing.url }),
      ip: clientIp(c),
    });
    return c.json({ backend });
  });

  admin.delete("/backends/:id", (c) => {
    const auth = c.get("auth");
    const existing = store.getBackend(auth.workspaceId, c.req.param("id"));
    const ok = store.deleteBackend(auth.workspaceId, c.req.param("id"));
    if (!ok) return c.json({ error: "not found" }, 404);
    if (existing) pool.invalidate(existing.id);
    store.writeAudit({
      workspaceId: auth.workspaceId,
      action: "backend.delete",
      backendSlug: existing?.slug,
      ip: clientIp(c),
    });
    return c.json({ ok: true });
  });

  admin.post("/backends/:id/test", async (c) => {
    const auth = c.get("auth");
    const backend = store.getBackend(auth.workspaceId, c.req.param("id"));
    if (!backend) return c.json({ error: "not found" }, 404);
    const result = await pool.testBackend(backend);
    store.writeAudit({
      workspaceId: auth.workspaceId,
      action: "backend.test",
      backendSlug: backend.slug,
      detail: { ok: result.ok, toolCount: result.toolCount },
      ip: clientIp(c),
    });
    return c.json(result, result.ok ? 200 : 502);
  });

  admin.post("/backends/:id/oauth/start", async (c) => {
    const auth = c.get("auth");
    const backend = store.getBackend(auth.workspaceId, c.req.param("id"));
    if (!backend) return c.json({ error: "not found" }, 404);
    try {
      const { redirectUri, derived } = resolveRedirectUri({
        publicUrl: cfg.publicUrl,
        requestOrigin: requestOrigin(c, cfg.trustProxy),
      });
      const started = await startOauthAuthorization({
        store,
        backend,
        redirectUri,
        allowPrivateUrls: cfg.allowPrivateUrls,
        keyId: auth.keyId,
        ip: clientIp(c),
      });
      return c.json({
        ...started,
        redirectOrigin: derived ? "derived" : "configured",
      });
    } catch (err) {
      return c.json(
        { error: err instanceof Error ? err.message : String(err) },
        400,
      );
    }
  });

  admin.post("/backends/:id/oauth/device/poll", async (c) => {
    const auth = c.get("auth");
    const backend = store.getBackend(auth.workspaceId, c.req.param("id"));
    if (!backend) return c.json({ error: "not found" }, 404);
    try {
      const result = await pollOauthDevice({
        store,
        backend,
        allowPrivateUrls: cfg.allowPrivateUrls,
        keyId: auth.keyId,
        ip: clientIp(c),
      });
      if (result.status === "connected") pool.invalidate(backend.id);
      return c.json(result, result.status === "error" ? 400 : 200);
    } catch (err) {
      return c.json(
        { error: err instanceof Error ? err.message : String(err) },
        400,
      );
    }
  });

  admin.post("/backends/:id/oauth/revoke", async (c) => {
    const auth = c.get("auth");
    const backend = store.getBackend(auth.workspaceId, c.req.param("id"));
    if (!backend) return c.json({ error: "not found" }, 404);
    try {
      await revokeOauthGrant({
        store,
        backend,
        allowPrivateUrls: cfg.allowPrivateUrls,
        keyId: auth.keyId,
        ip: clientIp(c),
      });
    } catch (err) {
      return c.json(
        { error: err instanceof Error ? err.message : String(err) },
        400,
      );
    }
    pool.invalidate(backend.id);
    const pub = store.getBackendPublic(auth.workspaceId, backend.id);
    return c.json({ backend: pub });
  });

  // Devices
  admin.get("/devices", (c) => {
    const auth = c.get("auth");
    const devices = store.listDevices(auth.workspaceId).map((d) => ({
      ...d,
      status: edgeHub?.isOnline(d.id) ? "online" : d.status,
    }));
    return c.json({ devices });
  });

  admin.post("/devices", async (c) => {
    const auth = c.get("auth");
    const body = (await c.req.json().catch(() => ({}))) as {
      name?: string;
      tags?: string[];
      capabilities?: DeviceCapabilities;
    };
    const enrolled = store.enrollDevice(auth.workspaceId, {
      name: body.name?.trim() || "edge-device",
      tags: body.tags,
      capabilities: body.capabilities,
    });
    store.writeAudit({
      workspaceId: auth.workspaceId,
      action: "device.enroll",
      deviceId: enrolled.id,
      detail: { name: enrolled.name },
      ip: clientIp(c),
    });
    return c.json({ device: enrolled }, 201);
  });

  admin.patch("/devices/:id", async (c) => {
    const auth = c.get("auth");
    const body = (await c.req.json()) as {
      name?: string;
      tags?: string[];
      capabilities?: DeviceCapabilities;
    };
    const device = store.updateDevice(auth.workspaceId, c.req.param("id"), body);
    if (!device) return c.json({ error: "not found" }, 404);
    return c.json({ device });
  });

  admin.delete("/devices/:id", (c) => {
    const auth = c.get("auth");
    const id = c.req.param("id");
    const ok = store.revokeDevice(auth.workspaceId, id);
    if (!ok) return c.json({ error: "not found" }, 404);
    if (edgeHub?.isOnline(id)) edgeHub.detach(id);
    store.writeAudit({
      workspaceId: auth.workspaceId,
      action: "device.revoke",
      deviceId: id,
      ip: clientIp(c),
    });
    return c.json({ ok: true });
  });

  // Catalog
  admin.get("/catalog/search", async (c) => {
    const q = c.req.query("q")?.trim() ?? "";
    const live = c.req.query("live") !== "0";
    let entries: McpGalleryEntry[] = [];
    let source: "live" | "local" | "local-index" = "local";
    try {
      if (live && q) {
        entries = await searchRegistryLive(q, { limit: 25 });
        source = "live";
      } else {
        const index = loadLocalIndex(catalogDir);
        if (index.length) {
          const rows = filterLocalIndex(index, q || "");
          entries = rows.map((r) => ({
            id: r.id,
            title: r.title,
            description: r.summary,
            summary: r.summary,
            transport: r.transport,
            flags: r.flags,
            version: r.version,
            status: r.status,
            endpointUrl: r.endpointUrl,
            provenance: "official-registry" as const,
          }));
          source = "local-index";
        } else {
          entries = filterLocalGallery(loadLocalGallery(catalogDir), q || "");
          source = "local";
        }
      }
    } catch (err) {
      const index = loadLocalIndex(catalogDir);
      if (index.length) {
        entries = filterLocalIndex(index, q).map((r) => ({
          id: r.id,
          title: r.title,
          description: r.summary,
          summary: r.summary,
          transport: r.transport,
          flags: r.flags,
          version: r.version,
          status: r.status,
          endpointUrl: r.endpointUrl,
          provenance: "official-registry" as const,
        }));
        source = "local-index";
      } else {
        entries = filterLocalGallery(loadLocalGallery(catalogDir), q);
        source = "local";
      }
      return c.json({
        entries,
        source,
        warning: err instanceof Error ? err.message : String(err),
      });
    }
    return c.json({ entries, source });
  });

  admin.get("/catalog/entries/:id", async (c) => {
    const id = decodeURIComponent(c.req.param("id"));
    let entry = findEntryById(catalogDir, id);
    if (!entry) {
      try {
        const live = await searchRegistryLive(id, { limit: 10 });
        entry = live.find((e) => e.id === id) ?? live[0];
      } catch {
        /* ignore */
      }
    }
    if (!entry) return c.json({ error: "not found" }, 404);
    return c.json({ entry });
  });

  admin.post("/catalog/sync", async (c) => {
    const auth = c.get("auth");
    const body = (await c.req.json().catch(() => ({}))) as {
      maxPages?: number;
    };
    try {
      const result = await syncCatalog({
        catalogDir,
        maxPages: body.maxPages ?? 5,
        latestOnly: true,
      });
      store.writeAudit({
        workspaceId: auth.workspaceId,
        action: "catalog.sync",
        detail: { total: result.meta.counts.total },
        ip: clientIp(c),
      });
      return c.json({ meta: result.meta });
    } catch (err) {
      return c.json(
        { error: err instanceof Error ? err.message : String(err) },
        502,
      );
    }
  });

  admin.post("/catalog/install", async (c) => {
    const auth = c.get("auth");
    const body = (await c.req.json()) as {
      id?: string;
      slug?: string;
      enable?: boolean;
      headers?: Record<string, string>;
      env?: Record<string, string>;
      entry?: McpGalleryEntry;
    };

    let entry = body.entry;
    if (!entry && body.id) {
      entry = findEntryById(catalogDir, body.id);
      if (!entry) {
        try {
          const live = await searchRegistryLive(body.id, { limit: 15 });
          entry =
            live.find((e) => e.id === body.id) ??
            (live.length === 1 ? live[0] : undefined);
        } catch {
          /* ignore */
        }
      }
    }
    if (!entry) {
      return c.json({ error: "gallery entry required (id or entry)" }, 400);
    }

    try {
      const result = await installFromGallery(store, auth.workspaceId, {
        entry,
        slug: body.slug,
        enable: body.enable,
        headers: body.headers,
        env: body.env,
        allowPrivateUrls: cfg.allowPrivateUrls,
      });
      store.writeAudit({
        workspaceId: auth.workspaceId,
        action: "catalog.install",
        backendSlug: result.backend.slug,
        placement: result.backend.placement.mode,
        detail: { galleryId: entry.id, warnings: result.warnings },
        ip: clientIp(c),
      });
      return c.json(result, 201);
    } catch (err) {
      return c.json(
        { error: err instanceof Error ? err.message : String(err) },
        400,
      );
    }
  });

  registerReadEndpoints(admin, store, pool);

  // T3.3: per-call audit log (mcpflow_call_audit), admin only
  admin.get("/audit/calls", (c) => {
    const auth = c.get("auth");
    const q = c.req.query();
    const filter = callAuditFilterFrom(q);
    const format = q.format;
    if (format === "csv" || format === "json") {
      const out = exportCallAudit(store.db, auth.workspaceId, filter, format, q.max_rows ? Number(q.max_rows) : undefined);
      store.writeAudit({
        workspaceId: auth.workspaceId,
        keyId: auth.keyId,
        action: "audit.export",
        detail: { via: "rest", format, rows: out.rows, truncated: out.truncated },
        ip: clientIp(c),
      });
      return new Response(out.body, {
        headers: {
          "content-type": out.contentType,
          "content-disposition": `attachment; filename="call-audit.${format}"`,
          "x-mcp-flow-truncated": String(out.truncated),
        },
      });
    }
    const page = queryCallAudit(store.db, auth.workspaceId, filter, {
      limit: q.limit ? Number(q.limit) : undefined,
      cursor: q.cursor ? Number(q.cursor) : undefined,
      sort: q.sort || undefined,
    });
    return c.json({ rows: page.rows, next_cursor: page.nextCursor });
  });

  // A1: scrubbed call payload. Human admin agent only.
  // Break-glass, legacy api_key, and OAuth grants are refused — do not widen M53-1.
  admin.get("/audit/call-payload", (c) => {
    const callId = c.req.query("call_id") ?? "";
    const phase = c.req.query("phase");
    if (!callId) return c.json({ error: "call_id required" }, 400);
    if (phase !== "request" && phase !== "result") return c.json({ error: "phase must be request or result" }, 400);
    // humanAdmin is set only for a human admin agent. Break-glass, legacy api_key, and OAuth grants are refused.
    const auth = c.get("auth");
    const actor = c.get("humanAdmin");
    if (!actor) return c.json({ error: "call payload reads require a human admin agent" }, 403);
    try {
      const out = readCallPayload(store.db, store.policyKeys, {
        workspaceId: auth.workspaceId,
        callId,
        phase,
        actor,
      });
      return c.json({
        call_id: out.callId,
        phase: out.phase,
        truncated: out.truncated,
        plaintext_suspected: out.plaintextSuspected,
        body: out.body,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : "refused";
      return c.json({ error: msg }, msg.includes("not found") ? 404 : 403);
    }
  });

  admin.get("/audit", (c) => {
    const auth = c.get("auth");
    const q = c.req.query();
    const parseNum = (v?: string) => {
      if (v == null || v === "") return undefined;
      const n = Number(v);
      return Number.isFinite(n) ? n : undefined;
    };
    const events = store.listAudit(auth.workspaceId, {
      limit: parseNum(q.limit) ?? 50,
      before: q.before || undefined,
      backendSlug: q.backend_slug || q.backend || undefined,
      outcome: q.outcome || undefined,
      minLatencyMs: parseNum(q.min_latency_ms),
      maxLatencyMs: parseNum(q.max_latency_ms),
      minBackendLatencyMs: parseNum(q.min_backend_latency_ms),
      maxBackendLatencyMs: parseNum(q.max_backend_latency_ms),
      sort: q.sort || undefined,
    });
    return c.json({ events });
  });

  // Projects (collections)
  admin.get("/projects", (c) => {
    const auth = c.get("auth");
    return c.json({ projects: store.listProjects(auth.workspaceId) });
  });

  admin.get("/projects/:id", (c) => {
    const auth = c.get("auth");
    const p = store.getProject(auth.workspaceId, c.req.param("id"));
    if (!p) return c.json({ error: "not found" }, 404);
    return c.json({ project: p });
  });

  admin.post("/projects", async (c) => {
    const auth = c.get("auth");
    const body = (await c.req.json()) as CreateProjectInput;
    if (!body.slug) return c.json({ error: "slug required" }, 400);
    try {
      const project = store.createProject(auth.workspaceId, body);
      store.writeAudit({
        workspaceId: auth.workspaceId,
        keyId: auth.keyId,
        action: "project.create",
        detail: { slug: project.slug },
        ip: clientIp(c),
      });
      return c.json({ project }, 201);
    } catch (err) {
      return c.json(
        { error: err instanceof Error ? err.message : String(err) },
        400,
      );
    }
  });

  admin.patch("/projects/:id", async (c) => {
    const auth = c.get("auth");
    const body = (await c.req.json()) as UpdateProjectInput;
    try {
      const project = store.updateProject(
        auth.workspaceId,
        c.req.param("id"),
        body,
      );
      if (!project) return c.json({ error: "not found" }, 404);
      store.writeAudit({
        workspaceId: auth.workspaceId,
        keyId: auth.keyId,
        action: "project.update",
        detail: { slug: project.slug },
        ip: clientIp(c),
      });
      return c.json({ project });
    } catch (err) {
      return c.json(
        { error: err instanceof Error ? err.message : String(err) },
        400,
      );
    }
  });

  admin.delete("/projects/:id", (c) => {
    const auth = c.get("auth");
    try {
      const existing = store.getProject(auth.workspaceId, c.req.param("id"));
      const ok = store.deleteProject(auth.workspaceId, c.req.param("id"));
      if (!ok) return c.json({ error: "not found" }, 404);
      store.writeAudit({
        workspaceId: auth.workspaceId,
        keyId: auth.keyId,
        action: "project.delete",
        detail: { slug: existing?.slug },
        ip: clientIp(c),
      });
      return c.json({ ok: true });
    } catch (err) {
      return c.json(
        { error: err instanceof Error ? err.message : String(err) },
        400,
      );
    }
  });

  admin.get("/authz/rules", (c) => {
    const auth = c.get("auth");
    return c.json({ rules: store.listAuthzRules(auth.workspaceId) });
  });

  admin.post("/authz/rules", async (c) => {
    const auth = c.get("auth");
    const body = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    try {
      const rule = store.createAuthzRule(auth.workspaceId, {
        name: String(body.name ?? ""),
        enabled: body.enabled !== false,
        priority: typeof body.priority === "number" ? body.priority : undefined,
        match: (body.match ?? {}) as Record<string, unknown>,
        requirement: parseAuthzRequirement(body.requirement) ?? undefined,
        ttlSeconds: body.ttlSeconds as number | undefined,
        mfaReuseSeconds: body.mfaReuseSeconds as number | undefined,
      });
      return c.json({ rule }, 201);
    } catch (err) {
      return c.json(
        { error: err instanceof Error ? err.message : String(err) },
        400,
      );
    }
  });

  admin.patch("/authz/rules/:id", async (c) => {
    const auth = c.get("auth");
    const body = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    try {
      const rule = store.updateAuthzRule(auth.workspaceId, c.req.param("id"), {
        name: body.name !== undefined ? String(body.name) : undefined,
        enabled: body.enabled !== undefined ? Boolean(body.enabled) : undefined,
        priority: typeof body.priority === "number" ? body.priority : undefined,
        match:
          body.match !== undefined
            ? (body.match as Record<string, unknown>)
            : undefined,
        requirement: parseAuthzRequirement(body.requirement) ?? undefined,
        ttlSeconds: body.ttlSeconds as number | undefined,
        mfaReuseSeconds: body.mfaReuseSeconds as number | undefined,
      });
      if (!rule) return c.json({ error: "not found" }, 404);
      return c.json({ rule });
    } catch (err) {
      return c.json(
        { error: err instanceof Error ? err.message : String(err) },
        400,
      );
    }
  });

  admin.delete("/authz/rules/:id", (c) => {
    const auth = c.get("auth");
    const ok = store.deleteAuthzRule(auth.workspaceId, c.req.param("id"));
    if (!ok) return c.json({ error: "not found" }, 404);
    return c.json({ ok: true });
  });

  admin.get("/approvals", (c) => {
    const auth = c.get("auth");
    const statusRaw = c.req.query("status");
    const status =
      statusRaw === "pending" ||
      statusRaw === "approved" ||
      statusRaw === "denied" ||
      statusRaw === "expired" ||
      statusRaw === "all"
        ? statusRaw
        : "pending";
    const approvals = store.listApprovals(auth.workspaceId, { status });
    return c.json({
      approvals,
      pendingCount: store.countPendingApprovals(auth.workspaceId),
      waiting: globalApprovalWaiters.workspacePending(auth.workspaceId),
    });
  });

  admin.post("/approvals/:id/decision", async (c) => {
    const auth = c.get("auth");
    const id = c.req.param("id");
    const body = (await c.req.json().catch(() => ({}))) as {
      decision?: string;
      totp?: string;
    };
    const decision =
      body.decision === "approve" || body.decision === "deny"
        ? body.decision
        : null;
    if (!decision) {
      return c.json({ error: 'decision must be "approve" or "deny"' }, 400);
    }

    const approval = store.getApproval(auth.workspaceId, id, { redact: true });
    if (!approval) return c.json({ error: "not found" }, 404);
    if (approval.status !== "pending") {
      return c.json(
        { error: "approval is not pending", status: approval.status },
        409,
      );
    }

    if (decision === "approve" && requirementNeedsMfa(approval.requirement)) {
      const op = operatorSubject(auth);
      const mfa = store.getOperatorMfa(auth.workspaceId, op);
      if (!mfa.enrolled) {
        return c.json(
          {
            error: "enroll MFA first",
            enroll: "/v1/operators/mfa/begin",
          },
          400,
        );
      }
      const totp = String(body.totp ?? "").trim();
      if (!totp) return c.json({ error: "totp required" }, 400);
      const verified = verifyOperatorTotp(
        store,
        auth.workspaceId,
        op,
        totp,
      );
      if (!verified.ok) {
        const status = verified.error === "locked" ? 429 : 401;
        return c.json({ error: verified.error === "locked" ? "totp locked" : "invalid totp" }, status);
      }
    }

    const nextStatus = decision === "approve" ? "approved" : "denied";
    const updated = store.decideApproval(auth.workspaceId, id, {
      status: nextStatus,
      decidedByKeyId: auth.keyId ?? null,
      mfaSatisfied: decision === "approve" && requirementNeedsMfa(approval.requirement),
    });
    if (!updated) {
      return c.json(
        { error: "approval is not pending", status: "expired" },
        409,
      );
    }

    const unblocked = globalApprovalWaiters.resolve(
      id,
      nextStatus === "approved" ? "approved" : "denied",
    );
    store.writeAudit({
      workspaceId: auth.workspaceId,
      keyId: auth.keyId ?? null,
      action: nextStatus === "approved" ? "authz.approve" : "authz.deny",
      tool: approval.tool,
      backendSlug: approval.backendSlug,
      detail: {
        approvalId: id,
        decision: nextStatus,
        unblocked,
        requirement: approval.requirement,
      },
      ip: clientIp(c),
    });
    return c.json({
      approval: store.getApproval(auth.workspaceId, id, { redact: true }),
      unblocked,
    });
  });

  admin.get("/operators/mfa", (c) => {
    const auth = c.get("auth");
    const op = operatorSubject(auth);
    return c.json(store.getOperatorMfa(auth.workspaceId, op));
  });

  admin.post("/operators/mfa/begin", async (c) => {
    const auth = c.get("auth");
    const op = operatorSubject(auth);
    const body = (await c.req.json().catch(() => ({}))) as {
      replace?: boolean;
      totp?: string;
    };
    const current = store.getOperatorMfa(auth.workspaceId, op);
    if (current.enrolled && !body.replace) {
      return c.json(
        {
          error: "already enrolled",
          hint: 'POST with { "replace": true, "totp": "123456" } to rotate',
        },
        409,
      );
    }
    if (current.enrolled && body.replace) {
      const totp = String(body.totp ?? "").trim();
      if (!totp) return c.json({ error: "totp required to replace" }, 400);
      const verified = verifyOperatorTotp(
        store,
        auth.workspaceId,
        op,
        totp,
      );
      if (!verified.ok) {
        const status = verified.error === "locked" ? 429 : 401;
        return c.json({ error: verified.error === "locked" ? "totp locked" : "invalid totp" }, status);
      }
    }
    const { base32 } = generateTotpSecret();
    store.upsertOperatorMfaPending(
      auth.workspaceId,
      op,
      seal(store.masterKey, { base32 }),
    );
    const account =
      auth.kind === "admin"
        ? "env-admin"
        : (auth.keyName ?? auth.keyId ?? "operator");
    const uri = otpauthUrl({
      issuer: "mcp-flow",
      account,
      base32,
    });
    const qrDataUrl = await otpauthQrDataUrl(uri);
    return c.json({
      pending: true,
      secret: base32,
      otpauthUrl: uri,
      qrDataUrl,
    });
  });

  admin.post("/operators/mfa/confirm", async (c) => {
    const auth = c.get("auth");
    const op = operatorSubject(auth);
    const body = (await c.req.json().catch(() => ({}))) as { totp?: string };
    const totp = String(body.totp ?? "").trim();
    if (!totp) return c.json({ error: "totp required" }, 400);
    const verified = verifyOperatorTotp(store, auth.workspaceId, op, totp, {
      requireEnrolled: false,
    });
    if (!verified.ok) {
      if (verified.error === "not_enrolled") {
        return c.json({ error: "call /v1/operators/mfa/begin first" }, 400);
      }
      const status = verified.error === "locked" ? 429 : 401;
      return c.json({ error: verified.error === "locked" ? "totp locked" : "invalid totp" }, status);
    }
    store.markOperatorMfaEnrolled(auth.workspaceId, op);
    return c.json({ enrolled: true });
  });

  admin.post("/operators/mfa/disable", async (c) => {
    const auth = c.get("auth");
    const op = operatorSubject(auth);
    const body = (await c.req.json().catch(() => ({}))) as { totp?: string };
    const current = store.getOperatorMfa(auth.workspaceId, op);
    if (!current.enrolled && !current.pending) {
      return c.json({ ok: true, enrolled: false });
    }
    const totp = String(body.totp ?? "").trim();
    if (current.enrolled) {
      if (!totp) return c.json({ error: "totp required" }, 400);
      const verified = verifyOperatorTotp(store, auth.workspaceId, op, totp);
      if (!verified.ok) {
        const status = verified.error === "locked" ? 429 : 401;
        return c.json({ error: verified.error === "locked" ? "totp locked" : "invalid totp" }, status);
      }
    }
    store.deleteOperatorMfa(auth.workspaceId, op);
    return c.json({ ok: true, enrolled: false });
  });

  admin.get("/push/vapid", (c) => {
    const auth = c.get("auth");
    const vapid = store.getPushVapid(auth.workspaceId);
    return c.json({
      publicKey: vapid.publicKey,
      subject: vapid.subject,
    });
  });

  admin.get("/push/subscriptions", (c) => {
    const auth = c.get("auth");
    return c.json({
      subscriptions: store.listPushSubscriptionsPublic(auth.workspaceId),
    });
  });

  admin.post("/push/subscriptions", async (c) => {
    const auth = c.get("auth");
    const body = (await c.req.json().catch(() => ({}))) as {
      endpoint?: string;
      keys?: { p256dh?: string; auth?: string };
    };
    try {
      const sub = store.upsertPushSubscription({
        workspaceId: auth.workspaceId,
        operatorKeyId: operatorSubject(auth),
        endpoint: String(body.endpoint ?? ""),
        p256dh: String(body.keys?.p256dh ?? ""),
        auth: String(body.keys?.auth ?? ""),
      });
      return c.json({ subscription: sub }, 201);
    } catch (err) {
      return c.json(
        { error: err instanceof Error ? err.message : String(err) },
        400,
      );
    }
  });

  admin.delete("/push/subscriptions/:id", (c) => {
    const auth = c.get("auth");
    const ok = store.deletePushSubscription(auth.workspaceId, c.req.param("id"));
    if (!ok) return c.json({ error: "not found" }, 404);
    return c.json({ ok: true });
  });

  app.post("/v1/approvals/:id/push-decision", async (c) => {
    const id = c.req.param("id");
    const body = (await c.req.json().catch(() => ({}))) as {
      decision?: string;
      token?: string;
    };
    const decision =
      body.decision === "approve" || body.decision === "deny"
        ? body.decision
        : null;
    if (!decision) {
      return c.json({ error: 'decision must be "approve" or "deny"' }, 400);
    }
    const token = String(body.token ?? "").trim();
    if (!token) return c.json({ error: "token required" }, 400);
    const looked = store.lookupPushDecision(id, token);
    if (!looked.ok) {
      const status =
        looked.error === "not_found"
          ? 404
          : looked.error === "not_pending"
            ? 409
            : 401;
      return c.json({ error: looked.error }, status);
    }
    if (
      decision === "approve" &&
      requirementNeedsMfa(looked.approval.requirement)
    ) {
      return c.json(
        {
          error: "mfa_required",
          url: `/admin/#approvals/${id}`,
        },
        400,
      );
    }
    const nextStatus = decision === "approve" ? "approved" : "denied";
    const updated = store.decideApproval(looked.approval.workspaceId, id, {
      status: nextStatus,
      decidedByKeyId: null,
    });
    if (!updated) {
      return c.json({ error: "not_pending", status: "expired" }, 409);
    }
    const unblocked = globalApprovalWaiters.resolve(
      id,
      nextStatus === "approved" ? "approved" : "denied",
    );
    store.writeAudit({
      workspaceId: looked.approval.workspaceId,
      keyId: null,
      action: nextStatus === "approved" ? "authz.approve" : "authz.deny",
      tool: looked.approval.tool,
      backendSlug: looked.approval.backendSlug,
      detail: {
        approvalId: id,
        decision: nextStatus,
        unblocked,
        via: "web_push",
        requirement: looked.approval.requirement,
      },
      ip: clientIp(c),
    });
    return c.json({
      ok: true,
      approval: store.getApproval(looked.approval.workspaceId, id, {
        redact: true,
      }),
      unblocked,
    });
  });

  app.get("/oauth/callback", async (c) => {
    const result = await completeOauthCallback({
      store,
      code: c.req.query("code"),
      state: c.req.query("state"),
      oauthError: c.req.query("error"),
      allowPrivateUrls: cfg.allowPrivateUrls,
    });
    const target = result.ok
      ? `/oauth/callback/done?result=ok&backend=${encodeURIComponent(result.slug)}`
      : "/oauth/callback/done?result=error";
    c.header("Referrer-Policy", "no-referrer");
    c.header("Cache-Control", "no-store");
    return c.redirect(target, 303);
  });

  app.get("/oauth/callback/done", (c) => {
    c.header("Referrer-Policy", "no-referrer");
    c.header("Cache-Control", "no-store");
    return c.html(oauthDoneHtml(c.req.query("result") === "ok"));
  });

  function oauthJson(
    c: { json: (body: unknown, status?: number) => Response },
    status: number,
    error: string,
    description?: string,
  ) {
    return c.json(
      {
        error,
        ...(description ? { error_description: description } : {}),
      },
      status,
    );
  }

  app.get("/.well-known/oauth-protected-resource", (c) => {
    return c.json(resourceMetadata(gatewayOrigin(c)));
  });
  app.get("/.well-known/oauth-protected-resource/mcp", (c) => {
    return c.json(resourceMetadata(gatewayOrigin(c)));
  });
  app.get("/.well-known/oauth-authorization-server", (c) => {
    return c.json(authorizationServerMetadata(gatewayOrigin(c)));
  });

  app.post("/oauth/register", async (c) => {
    const body = (await c.req.json().catch(() => null)) as {
      client_name?: string;
      redirect_uris?: string[];
      token_endpoint_auth_method?: string;
    } | null;
    const redirects = Array.isArray(body?.redirect_uris) ? body.redirect_uris : [];
    if (!registrationRedirectsOk(redirects)) {
      return oauthJson(c, 400, "invalid_redirect_uri", "redirect_uris must be https or loopback http");
    }
    const method = body?.token_endpoint_auth_method ?? "none";
    if (!["none", "client_secret_post", "client_secret_basic"].includes(method)) {
      return oauthJson(c, 400, "invalid_client_metadata", "unsupported token_endpoint_auth_method");
    }
    let secret: string | null = null;
    let secretHash: string | null = null;
    if (method !== "none") {
      const minted = mintAuthCode();
      secret = minted.code;
      secretHash = minted.hash;
    }
    const client = insertClient(store.db, {
      workspaceId: null,
      name: (body?.client_name || "connector").slice(0, 80),
      secretHash,
      redirectUris: redirects,
    });
    return c.json(
      {
        client_id: client.id,
        ...(secret ? { client_secret: secret } : {}),
        client_name: client.name,
        redirect_uris: client.redirectUris,
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: method,
        client_id_issued_at: Math.floor(Date.now() / 1000),
      },
      201,
    );
  });

  function formValue(body: Record<string, unknown>, key: string): string {
    const value = body[key];
    return typeof value === "string" ? value : "";
  }

  app.get("/oauth/authorize", (c) => {
    const clientId = c.req.query("client_id") ?? "";
    const redirectUri = c.req.query("redirect_uri") ?? "";
    const challenge = c.req.query("code_challenge") ?? "";
    const method = c.req.query("code_challenge_method") ?? "";
    const responseType = c.req.query("response_type") ?? "";
    const client = clientId ? getClient(store.db, clientId) : null;
    if (
      responseType !== "code" ||
      method !== "S256" ||
      !challenge ||
      !client ||
      !redirectAllowed(client.redirectUris, redirectUri)
    ) {
      return c.html(
        `<!doctype html><meta charset="utf-8"><title>mcp-flow</title><p>This authorization request is not allowed.</p>`,
        400,
      );
    }
    const scope = normalizeOauthScope(c.req.query("scope")).scope;
    c.header("Cache-Control", "no-store");
    c.header("Referrer-Policy", "no-referrer");
    return c.html(
      consentPage({
        clientName: client.name,
        clientId: client.id,
        redirectUri,
        scope,
        state: c.req.query("state") ?? "",
        codeChallenge: challenge,
        resource: c.req.query("resource") ?? "",
      }),
    );
  });

  app.post("/oauth/authorize", async (c) => {
    const body = (await c.req.parseBody()) as Record<string, unknown>;
    const clientId = formValue(body, "client_id");
    const redirectUri = formValue(body, "redirect_uri");
    const challenge = formValue(body, "code_challenge");
    const state = formValue(body, "state");
    const decision = formValue(body, "decision");
    const adminToken = formValue(body, "admin_token");
    const client = getClient(store.db, clientId);
    if (!client || !redirectAllowed(client.redirectUris, redirectUri) || !challenge) {
      return c.html(
        `<!doctype html><meta charset="utf-8"><p>This authorization request is not allowed.</p>`,
        400,
      );
    }
    const requested = normalizeOauthScope(formValue(body, "scope"));
    let scope = requested.scope;
    let scopes = requested.scopes;
    const back = (error: string) =>
      c.html(
        consentPage({
          clientName: client.name,
          clientId,
          redirectUri,
          scope,
          state,
          codeChallenge: challenge,
          resource: formValue(body, "resource"),
          error,
        }),
        401,
      );
    const credential = adminToken.trim().replace(/^bearer\s+/i, "").trim();
    let approver: { workspaceId: string; keyId: string | null } | null = null;
    if (adminTokenAccepted(portal, cfg, credential)) {
      approver = {
        workspaceId: store.ensureWorkspace(cfg.workspaceName).id,
        keyId: null,
      };
    } else if (cfg.adminToken && safeEqualStr(credential, cfg.adminToken)) {
      return back("The admin token is retired. Paste an agent key (mf_…) from Keys.");
    } else {
      const key = store.authenticateApiKey(credential);
      if (key) {
        approver = { workspaceId: key.workspaceId, keyId: key.keyId };
        // The connector cannot outrank the key that approved it.
        scopes = key.scopes;
        scope = key.scopes?.admin ? "mcp mcp:admin" : "mcp";
      }
    }
    if (!approver) {
      return back(
        "That key was not accepted. Paste an agent key (mf_…) from Keys, or the admin token.",
      );
    }
    const location = new URL(redirectUri);
    if (decision !== "allow") {
      location.searchParams.set("error", "access_denied");
      if (state) location.searchParams.set("state", state);
      c.header("Referrer-Policy", "no-referrer");
      return c.redirect(location.href, 303);
    }
    const minted = mintAuthCode();
    saveAuthCode(store.db, {
      codeHash: minted.hash,
      clientId,
      workspaceId: approver.workspaceId,
      redirectUri,
      codeChallenge: challenge,
      scope,
      scopes,
      expiresAt: new Date(Date.now() + CODE_TTL_SECONDS * 1000).toISOString(),
    });
    store.writeAudit({
      workspaceId: approver.workspaceId,
      keyId: approver.keyId,
      action: "oauth.grant.create",
      detail: { clientId, scope },
      ip: clientIp(c),
    });
    location.searchParams.set("code", minted.code);
    if (state) location.searchParams.set("state", state);
    c.header("Referrer-Policy", "no-referrer");
    c.header("Cache-Control", "no-store");
    return c.redirect(location.href, 303);
  });

  app.post("/oauth/token", async (c) => {
    const body = (await c.req.parseBody()) as Record<string, unknown>;
    const grantType = formValue(body, "grant_type");
    let clientId = formValue(body, "client_id");
    let secret = formValue(body, "client_secret");
    const basic = c.req.header("authorization");
    if (basic?.toLowerCase().startsWith("basic ")) {
      const decoded = Buffer.from(basic.slice(6).trim(), "base64").toString("utf8");
      const idx = decoded.indexOf(":");
      if (idx > 0) {
        clientId = decoded.slice(0, idx);
        secret = decoded.slice(idx + 1);
      }
    }
    const client = clientId ? getClient(store.db, clientId) : null;
    if (!client || !clientSecretOk(client.secretHash, secret || null)) {
      return oauthJson(c, 401, "invalid_client");
    }
    if (grantType === "refresh_token") {
      const next = rotateGrant(store.db, formValue(body, "refresh_token"));
      if (!next) return oauthJson(c, 400, "invalid_grant");
      c.header("Cache-Control", "no-store");
      return c.json({
        access_token: next.accessToken,
        token_type: "Bearer",
        expires_in: next.expiresIn,
        refresh_token: next.refreshToken,
        scope: next.scope,
      });
    }
    if (grantType !== "authorization_code") {
      return oauthJson(c, 400, "unsupported_grant_type");
    }
    const verifier = formValue(body, "code_verifier");
    const redirectUri = formValue(body, "redirect_uri");
    if (!validCodeVerifier(verifier)) {
      return oauthJson(c, 400, "invalid_grant", "code_verifier is invalid");
    }
    const code = consumeAuthCode(store.db, hashToken(formValue(body, "code")));
    if (
      !code ||
      code.clientId !== client.id ||
      code.redirectUri !== redirectUri ||
      code.codeChallenge !== pkceS256(verifier)
    ) {
      return oauthJson(c, 400, "invalid_grant");
    }
    const issued = insertGrant(store.db, {
      workspaceId: code.workspaceId,
      clientId: client.id,
      name: client.name,
      scope: code.scope,
      scopes: code.scopes,
    });
    c.header("Cache-Control", "no-store");
    return c.json({
      access_token: issued.accessToken,
      token_type: "Bearer",
      expires_in: issued.expiresIn,
      refresh_token: issued.refreshToken,
      scope: code.scope,
    });
  });

  app.route("/v1/policy/approvals", policyApprovalsRouter(store));
  registerSecretUploadRoutes(app, store.projectSecrets);
  registerSecretRoutes(admin, store.secrets);

  app.route("/v1", admin);

  // MCP Streamable HTTP — agent API keys or project session tokens
  // Security T2.5 R-3: bound request bodies before anything (auth, progress peek, transport) reads them
  app.use(
    "/mcp",
    bodyLimit({
      maxSize: mcpMaxBodyBytes(),
      onError: (c) => c.json({ jsonrpc: "2.0", error: { code: -32600, message: "request body too large" }, id: null }, 413),
    }),
  );
  app.all("/mcp", async (c) => {
    const token = bearer(c.req.header("authorization"));
    const origin = gatewayOrigin(c);
    if (!token) {
      c.header("WWW-Authenticate", wwwAuthenticate(origin));
      return c.json({ error: "missing bearer token" }, 401);
    }

    const mcpSessionId =
      c.req.header("mcp-session-id") ||
      c.req.header("x-mcp-flow-session") ||
      null;

    let auth: AuthContext;

    // T1.3: per-agent identity first (mcpflow_* tables); legacy keys fall through.
    const agentRes = token.startsWith("mf_sess_")
      ? store.identity.resolveSession(token)
      : store.identity.resolveKey(token, clientIp(c));
    if (agentRes.status === "unauthorized") {
      return c.json({ error: "invalid api key" }, 401);
    }
    if (agentRes.status === "forbidden") {
      return c.json({ error: "agent has no permitted projects" }, 403);
    }

    // Security M-5 (cutover flag, default off): legacy shared keys / legacy project sessions refused on /mcp
    if (agentRes.status === "unknown" && cfg.refuseLegacyMcpKeys) {
      const legacy = store.authenticateProjectSession(token) ?? store.authenticateApiKey(token);
      if (legacy) {
        // QA V5-F1: the refusal leaves a trail (key id + name, never the secret)
        try {
          store.writeAudit({
            workspaceId: legacy.workspaceId,
            keyId: legacy.keyId ?? null,
            action: "mcp.legacy_key_refused",
            detail: { via: "projectSessionId" in legacy ? "legacy_project_session" : "legacy_api_key", key_name: legacy.keyName ?? null },
            ip: clientIp(c),
          });
        } catch (err) {
          console.error(`[mcp-flow] audit write failed for mcp.legacy_key_refused: ${redactLog(err)}`);
        }
        return c.json({ error: "legacy keys are not accepted on /mcp; use an agent key" }, 403);
      }
      return c.json({ error: "invalid api key" }, 401);
    }
    const sess =
      agentRes.status === "unknown" ? store.authenticateProjectSession(token) : null;
    /** Set when the gateway minted a fresh agent session id the client must echo back. */
    let issuedSessionId: string | null = null;
    if (agentRes.status === "ok") {
      const agent = agentRes.agent;
      let agentSid: string;
      if (acceptClientSessionId(agent, mcpSessionId)) {
        agentSid = mcpSessionId!;
      } else {
        agentSid = newAgentSessionId(agent);
        issuedSessionId = agentSid;
      }
      let projectId: string | null = null;
      let projectSlug: string | null = null;
      if (agent.sessionProject) {
        const p = store.getProjectBySlug(agent.workspaceId, agent.sessionProject);
        if (!p) return c.json({ error: "session project not found" }, 403);
        projectId = p.id;
        projectSlug = p.slug;
      } else {
        const sticky = globalSessionProjects.get(agentSid);
        if (
          sticky &&
          sticky.keyId === agent.keyId &&
          agent.effectiveProjects.includes(sticky.projectSlug)
        ) {
          projectId = sticky.projectId;
          projectSlug = sticky.projectSlug;
        }
      }
      auth = agentAuthContext(agent, { mcpSessionId: agentSid, projectId, projectSlug });
    } else if (sess) {
      auth = {
        kind: "project_session",
        workspaceId: sess.workspaceId,
        keyId: sess.keyId,
        keyName: sess.keyName,
        scopes: sess.scopes,
        projectId: sess.projectId,
        projectSlug: sess.projectSlug,
        projectSessionId: sess.projectSessionId,
        mcpSessionId,
      };
    } else {
      const key =
        store.authenticateApiKey(token) ?? authenticateAccess(store.db, token);
      if (!key) {
        c.header("WWW-Authenticate", wwwAuthenticate(origin));
        return c.json({ error: "invalid api key" }, 401);
      }
      // Resolve sticky project from MCP session or key fallback
      const sticky =
        globalSessionProjects.get(mcpSessionId) ||
        (key.keyId
          ? globalSessionProjects.get(`key:${key.keyId}`)
          : null);
      auth = {
        kind: "api_key",
        workspaceId: key.workspaceId,
        keyId: key.keyId,
        keyName: key.keyName,
        scopes: key.scopes,
        mcpSessionId: mcpSessionId || (key.keyId ? `key:${key.keyId}` : null),
        projectId:
          sticky && sticky.keyId === key.keyId ? sticky.projectId : null,
        projectSlug:
          sticky && sticky.keyId === key.keyId ? sticky.projectSlug : null,
      };
    }

    // Security R5-2: a session id already bound (sticky project / tool set) by another key is refused,
    // never re-bound. The client reconnects without Mcp-Session-Id and gets a fresh id.
    if (auth.mcpSessionId && sessionIdOwnedByOther(auth.mcpSessionId, auth.keyId)) {
      return c.json({ error: "Mcp-Session-Id is bound to another key; reconnect without it to get a fresh session id" }, 409);
    }

    // A tools/call that carries a progressToken gets an SSE response so hold progress
    // notifications can reach the client; everything else keeps plain JSON responses.
    let wantsStream = false;
    let isInitialize = false;
    if (c.req.method === "POST") {
      try {
        const peek = (await c.req.raw.clone().json()) as unknown;
        const msgs = Array.isArray(peek) ? peek : [peek];
        isInitialize = msgs.some((m) => (m as { method?: string })?.method === "initialize");
        wantsStream = msgs.some((m) => {
          const msg = m as { method?: string; params?: { _meta?: { progressToken?: unknown } } };
          return msg?.method === "tools/call" && msg.params?._meta?.progressToken !== undefined;
        });
      } catch {
        wantsStream = false;
      }
    }
    const transport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: !wantsStream,
    });
    const server = createGatewayServer({
      store,
      pool,
      auth,
      cfg,
      edgeHub,
      edgeRouter,
      ip: clientIp(c),
      abortSignal: c.req.raw.signal,
      // Security T2.5 H-2: configured origin only, never the request's Host header
      approveBaseUrl: cfg.publicUrl || null,
    });
    await server.connect(transport);
    const response = await transport.handleRequest(c.req.raw);
    if (c.req.method === "DELETE") forgetMcpSession(mcpSessionId, auth.keyId);

    // QA V5-F1: audit each successful MCP connect (initialize), with who connected and how
    if (isInitialize && response.status < 400) {
      try {
        store.writeAudit({
          workspaceId: auth.workspaceId,
          keyId: auth.keyId ?? null,
          action: "mcp.connect",
          detail: {
            auth_kind: auth.kind,
            key_name: auth.keyName ?? null,
            project: auth.projectSlug ?? null,
            via: agentRes.status === "ok" ? (agentRes.agent.sessionId ? "agent_session" : "agent_key") : sess ? "legacy_project_session" : "legacy_api_key",
          },
          ip: clientIp(c),
        });
      } catch (err) {
        console.error(`[mcp-flow] audit write failed for mcp.connect: ${redactLog(err)}`);
      }
    }

    const cleanup = () => {
      void transport.close().catch(() => undefined);
      void server.close().catch(() => undefined);
    };

    // Fresh per-client agent session id (T1.1 §3.5); clients echo it as Mcp-Session-Id.
    // Copy headers: the node adaptor may cache the original Response's init.
    const outHeaders = new Headers(response.headers);
    if (issuedSessionId) outHeaders.set("mcp-session-id", issuedSessionId);

    if (!response.body) {
      cleanup();
      return issuedSessionId
        ? new Response(null, {
            status: response.status,
            statusText: response.statusText,
            headers: outHeaders,
          })
        : response;
    }

    const reader = response.body.getReader();
    const stream = new ReadableStream<Uint8Array>({
      async pull(controller) {
        try {
          const { done, value } = await reader.read();
          if (done) {
            controller.close();
            cleanup();
            return;
          }
          controller.enqueue(value);
        } catch (err) {
          cleanup();
          controller.error(err);
        }
      },
      cancel() {
        void reader.cancel().catch(() => undefined);
        cleanup();
      },
    });

    return new Response(stream, {
      status: response.status,
      statusText: response.statusText,
      headers: outHeaders,
    });
  });

  app.notFound((c) => c.json({ error: "not found" }, 404));

  return app;
}

export type AppType = ReturnType<typeof createApp>;

export { toPublicBackend };

/** Max /mcp request body (bytes), MCP_FLOW_MAX_BODY_BYTES, default 4 MiB, clamped 64 KiB..64 MiB. */
export function mcpMaxBodyBytes(): number {
  const n = Number(process.env.MCP_FLOW_MAX_BODY_BYTES ?? "");
  if (Number.isFinite(n) && n >= 65_536 && n <= 67_108_864) return Math.floor(n);
  return 4 * 1024 * 1024;
}
