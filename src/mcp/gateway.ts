import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  type CallToolResult,
  type Tool,
} from "@modelcontextprotocol/sdk/types.js";
import {
  catalogAuditName,
  redactAdminToolAuditArgs,
  undispatchedToolAudit,
} from "../audit/redact-admin-args.js";
import { toolCallAuditDetail } from "../audit/sanitize.js";
import type { Config } from "../config.js";
import type { Store } from "../db/store.js";
import { toPublicBackend } from "../db/store.js";
import type { EdgeHub } from "../edge/hub.js";
import type { EdgeRouter } from "../edge/router.js";
import { CONTROL_PLANE_MODES, supportedPlacementModes } from "../placement.js";
import type { AuditOutcome, AuthContext, Project } from "../types.js";
import {
  clampToolSearchLimit,
  clampToolSearchOffset,
  dynamicToolsCap,
  isAdminScopes,
  isDynamicTools,
  keyMayUseProject,
  resolveDefaultProjectSlug,
  toolAllowedByProject,
  toolAllowedByScopes,
  toolEnabledInWorkingSet,
  toolMatchesHotPrefix,
} from "../types.js";
import {
  asPlacementMode,
  runAuthzGate,
} from "../authz/gate.js";
import type { AuthzEvalContext } from "../authz/match.js";
import {
  ADMIN_META_TOOLS,
  handleAdminTool,
  unknownAdminArgumentMessage,
} from "./admin-tools.js";
import {
  DYNAMIC_INSTRUCTIONS,
  DYNAMIC_META_TOOLS,
  searchCatalogTools,
  stringList,
} from "./dynamic-tools.js";
import { callSecretTool, isSecretTool, isSecretWriteTool, secretToolError, secretToolResult } from "../secrets/tools.js";
import { ENV_META_TOOLS, isEnvTool, callEnvTool, envToolError, envToolResult } from "../secrets/env-tools.js";
import { PROJECT_SECRET_TOOLS, isProjectSecretTool, callProjectSecretTool } from "../secrets/project-tools.js";
import { globalSessionProjects } from "./session-project.js";
import { globalSessionToolSets } from "./session-tools.js";
import {
  BackendUnavailableError,
  namespaceTool,
  parseNamespacedTool,
  UpstreamPool,
  type NamespacedTool,
  type ToolListTiming,
  type UpstreamCallResult,
} from "./upstream.js";
import type { EnforceMeasurement } from "../policy/enforcer.js";

const META_TOOLS: Tool[] = [
  {
    name: "mf_pending_result",
    description:
      "Read the outcome of a call that returned approval_pending (same agent, any of its keys). Returns not_ready while it is still held. The result stays readable until it expires (24 h after it is stored); every read is audited.",
    inputSchema: {
      type: "object",
      properties: { pending_call_id: { type: "string" } },
      required: ["pending_call_id"],
      additionalProperties: false,
    },
  },
  {
    name: "mf_pending_status",
    description:
      "Status of a call held for human approval (pending_call_id from a policy result). Agent keys only.",
    inputSchema: {
      type: "object",
      properties: { pending_call_id: { type: "string" } },
      required: ["pending_call_id"],
      additionalProperties: false,
    },
  },
  {
    name: "mf_list_backends",
    description:
      "List MCP backends in the active project (secrets redacted).",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "mf_list_tools",
    description:
      "List or search namespaced tools (slug__tool) for the active project. Returns the full in-scope catalog by default (name, description, backend, enabled) — not input schemas, so this does not hit harness tools/list caps. Use q/backend to filter; offset if hasMore. With dynamicTools, enable matches via mf_enable_tools then mf_call_tool.",
    inputSchema: {
      type: "object",
      properties: {
        q: {
          type: "string",
          description: "Search name, description, or backend slug",
        },
        backend: {
          type: "string",
          description: "Filter by backend slug",
        },
        limit: {
          type: "number",
          description:
            "Max results in this page (default: entire catalog up to 5000). Pass a smaller number to shortlist.",
        },
        offset: {
          type: "number",
          description: "Skip this many matches (page when hasMore is true)",
        },
        all: {
          type: "boolean",
          description: "Return the full in-scope catalog (up to 5000 per call)",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "mf_status",
    description: "Gateway status for the current API key / workspace / project.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "mf_list_projects",
    description:
      "List projects (tool collections) this key may use. Call mf_use_project to switch.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "mf_use_project",
    description:
      "Activate a project for this chat/session. Returns sessionToken (optional bearer) and binds MCP session. Re-list tools after switching.",
    inputSchema: {
      type: "object",
      properties: {
        project: {
          type: "string",
          description: "Project slug (e.g. default, webdevelopment)",
        },
        mintSessionToken: {
          type: "boolean",
          description: "If true, mint short-lived mf_sess_* bound to this project",
        },
      },
      required: ["project"],
      additionalProperties: false,
    },
  },
  {
    name: "mf_current_project",
    description: "Show the active project and its backend membership.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "mf_use_device",
    description:
      "Pin subsequent edge tool calls for this key to a device id (session sticky). Pass empty deviceId to clear.",
    inputSchema: {
      type: "object",
      properties: {
        deviceId: {
          type: "string",
          description: "Device id or empty to clear sticky",
        },
      },
      additionalProperties: false,
    },
  },
];

function textResult(data: unknown, isError = false): CallToolResult {
  return {
    isError,
    content: [
      {
        type: "text",
        text:
          typeof data === "string" ? data : JSON.stringify(data, null, 2),
      },
    ],
  };
}

function filterTools(
  tools: Tool[],
  auth: AuthContext,
  project: Project | null,
  slugs?: Iterable<string>,
): Tool[] {
  return tools.filter(
    (t) =>
      toolAllowedByScopes(t.name, auth.scopes) &&
      toolAllowedByProject(t.name, project, slugs),
  );
}

function stickySessionId(auth: AuthContext): string | null {
  if (auth.mcpSessionId) return auth.mcpSessionId;
  return auth.keyId ? `key:${auth.keyId}` : null;
}

function workingSetFor(auth: AuthContext): Set<string> {
  return globalSessionToolSets.get(stickySessionId(auth), auth.keyId);
}

function resolveActiveProject(
  store: Store,
  auth: AuthContext,
): Project | null {
  store.ensureDefaultProject(auth.workspaceId);

  // 1) Explicit project from mf_sess_* or pre-resolved auth
  if (auth.projectId) {
    return store.getProject(auth.workspaceId, auth.projectId);
  }

  // 2) MCP session sticky
  const sticky = globalSessionProjects.get(auth.mcpSessionId);
  if (sticky && sticky.keyId === auth.keyId) {
    return store.getProject(auth.workspaceId, sticky.projectId);
  }

  // 3) Key / workspace default
  const def = store.getDefaultProject(auth.workspaceId);
  const slug = resolveDefaultProjectSlug(auth.scopes, def?.slug ?? null);
  if (slug) {
    const p = store.getProjectBySlug(auth.workspaceId, slug);
    if (p && keyMayUseProject(auth.scopes, p.slug)) return p;
  }
  if (auth.agentId) {
    // Agents never fall back to a project outside key ∩ agent projects (T1.1 §3.4).
    const allowed = auth.effectiveProjects ?? [];
    if (def && allowed.includes(def.slug)) return def;
    for (const s of allowed) {
      const p = store.getProjectBySlug(auth.workspaceId, s);
      if (p) return p;
    }
    return null;
  }
  return def;
}

export interface GatewayDeps {
  store: Store;
  pool: UpstreamPool;
  auth: AuthContext;
  cfg: Config;
  edgeHub?: EdgeHub | null;
  edgeRouter?: EdgeRouter | null;
  /** Client IP for audit */
  ip?: string | null;
  /** Client disconnect / abort for held tools/call */
  abortSignal?: AbortSignal;
  /** Origin for Admin approve deep links */
  approveBaseUrl?: string | null;
}

export function createGatewayServer(deps: GatewayDeps): Server {
  const { store, pool: upstream, auth: ctx, cfg } = deps;
  const ip = deps.ip ?? null;
  const edgeHub = deps.edgeHub ?? null;
  const edgeRouter = deps.edgeRouter ?? null;
  const adminTools = isAdminScopes(ctx.scopes) ? ADMIN_META_TOOLS : [];
  const dynamic = isDynamicTools(ctx.scopes);
  const listCap = dynamicToolsCap();

  const server = new Server(
    { name: "mcp-flow", version: "0.1.0" },
    {
      capabilities: { tools: { listChanged: true } },
      ...(dynamic ? { instructions: DYNAMIC_INSTRUCTIONS } : {}),
    },
  );

  // QA v5.5 item 2: tools.listChanged is advertised, so tell this client when a backend of its
  // workspace finishes a late init (it was left out of an earlier listing) or its tool set changes.
  // Delivered on the client's standalone GET SSE stream; a request-scoped server is closed (and
  // unsubscribed) when its response ends.
  const unsubscribeToolsChanged = upstream.onToolsChanged?.((workspaceId) => {
    if (workspaceId !== ctx.workspaceId) return;
    void server.sendToolListChanged().catch(() => undefined);
  });
  const priorOnClose = server.onclose;
  server.onclose = () => {
    unsubscribeToolsChanged?.();
    priorOnClose?.();
  };

  const edgeEnabled = Boolean(edgeHub);

  interface AgentPolicyCallOutcome {
    result: CallToolResult;
    backendSlug: string | null;
    placement: string | null;
    deviceId: string | null;
    backendLatencyMs: number | null;
    outcome: AuditOutcome;
  }

  /**
   * T2.2: per-agent policy enforcement before any byte reaches a backend or edge device.
   * Matches on the routing-resolved (backend slug, backend tool), never on the caller's spelling.
   * Legacy (non-agent) keys keep the existing authz gate until the T1.4 cutover.
   */
  const agentPolicyCall = async (
    qualified: string,
    callArgs: Record<string, unknown>,
    project: Project | null,
    startedAtMs: number,
    hold: { asyncApproval?: boolean; idempotencyKey?: string | null; onProgress?: (p: { pendingCallId: string; elapsedMs: number; expiresAt: string }) => void } = {},
  ): Promise<AgentPolicyCallOutcome> => {
    const who = {
      workspaceId: ctx.workspaceId, agentId: ctx.agentId!, agentName: ctx.agentName ?? "",
      keyId: ctx.keyId!, keyPrefix: ctx.keyPrefix ?? null, projectId: project?.slug,
    };
    const elapsedSinceStart = () => Math.max(0, Date.now() - startedAtMs);
    // PM: per-agent rate limit first, so no refusal path can be used to flood the audit log either
    const limited = store.policy.rateLimit(who, qualified, callArgs);
    if (limited) {
      return {
        result: limited,
        backendSlug: null,
        placement: null,
        deviceId: null,
        backendLatencyMs: null,
        outcome: "denied",
      };
    }
    if (!project) {
      return {
        result: store.policy.refuseBeforePolicy(who, "no_active_project", qualified, callArgs, {
          latencyMs: elapsedSinceStart(),
        }),
        backendSlug: null,
        placement: null,
        deviceId: null,
        backendLatencyMs: null,
        outcome: "error",
      };
    }
    // QA T2.5 F1: resolve the caller's string EXACTLY against the live catalog. No trimming, case
    // folding or Unicode normalization: anything not byte-identical to a listed tool is refused.
    const parsed = parseNamespacedTool(qualified, upstream.backendSlugs(ctx.workspaceId));
    const backend = parsed ? store.getBackend(ctx.workspaceId, parsed.slug) : null;
    if (!parsed || !backend || backend.slug !== parsed.slug) {
      return {
        result: store.policy.refuseBeforePolicy(who, "unknown_backend", qualified, callArgs, {
          latencyMs: elapsedSinceStart(),
        }),
        backendSlug: null,
        placement: null,
        deviceId: null,
        backendLatencyMs: null,
        outcome: "error",
      };
    }
    // V53-F4: resolve against the target backend only, so a stuck backend elsewhere in the
    // workspace never delays this call; a stuck target gets a typed backend_unavailable refusal.
    const preInfo = upstream.resolveCallContext(ctx.workspaceId, qualified);
    const listStart = Date.now();
    let catalog: NamespacedTool[];
    try {
      catalog = await upstream.listBackendTools(ctx.workspaceId, backend);
    } catch (err) {
      const listElapsed = Math.max(0, Date.now() - listStart);
      if (err instanceof BackendUnavailableError) {
        const res = store.policy.refuseBeforePolicy(
          { ...who, backendSlug: backend.slug },
          "backend_unavailable",
          qualified,
          callArgs,
          { latencyMs: elapsedSinceStart(), backendLatencyMs: listElapsed },
        );
        const first = res.content[0] as { type: string; text: string };
        try {
          const payload = JSON.parse(first.text) as Record<string, unknown>;
          if (payload.reason === "backend_unavailable") {
            payload.backend = backend.slug;
            payload.retry_after_ms = err.retryAfterMs;
            first.text = JSON.stringify(payload);
          }
        } catch {
          /* keep the refusal as written */
        }
        return {
          result: res,
          backendSlug: backend.slug,
          placement: preInfo.placement,
          deviceId: preInfo.deviceId,
          backendLatencyMs: listElapsed,
          outcome: err.cause === "init_timeout" || err.cause === "starting" ? "timeout" : "error",
        };
      }
      catalog = [];
    }
    const entry = catalog.find((t) => t.name === qualified);
    const canonical = entry ? parseNamespacedTool(entry.name, upstream.backendSlugs(ctx.workspaceId)) : null;
    if (!entry || !canonical || canonical.slug !== backend.slug || namespaceTool(canonical.slug, canonical.tool) !== qualified) {
      return {
        result: store.policy.refuseBeforePolicy(
          { ...who, backendSlug: backend.slug },
          "unknown_tool",
          qualified,
          callArgs,
          { latencyMs: elapsedSinceStart() },
        ),
        backendSlug: backend.slug,
        placement: preInfo.placement,
        deviceId: preInfo.deviceId,
        backendLatencyMs: null,
        outcome: "error",
      };
    }
    // from here on only the catalog's own name is used for policy and dispatch
    const routed = entry.name;
    const info = upstream.resolveCallContext(ctx.workspaceId, routed);
    parsed.tool = canonical.tool;
    let measured: EnforceMeasurement | null = null;
    const result = await store.policy.enforce({
      ctx: {
        workspaceId: ctx.workspaceId,
        agentId: ctx.agentId!,
        agentName: ctx.agentName ?? "",
        keyId: ctx.keyId!,
        keyPrefix: ctx.keyPrefix ?? null,
        sessionId: ctx.projectSessionId ?? null,
        projectId: project.slug,
        backendSlug: backend.slug,
        tool: parsed.tool,
        qualifiedTool: routed,
        placement: info.placement,
        deviceId: info.deviceId,
      },
      args: callArgs,
      signal: deps.abortSignal,
      approveBaseUrl: deps.approveBaseUrl ?? null,
      asyncApproval: hold.asyncApproval,
      idempotencyKey: hold.idempotencyKey,
      onProgress: hold.onProgress,
      startedAtMs,
      onMeasured: (m) => {
        measured = m;
      },
      dispatch: (frozen) => upstream.callTool(ctx.workspaceId, routed, frozen),
    });
    const finalOutcome: AuditOutcome =
      (measured as EnforceMeasurement | null)?.outcome ??
      (result.isError ? "error" : "ok");
    return {
      result,
      backendSlug: backend.slug,
      placement: info.placement,
      deviceId: info.deviceId,
      backendLatencyMs: (measured as EnforceMeasurement | null)?.backendLatencyMs ?? null,
      outcome: finalOutcome,
    };
  };

  /** QA T2.5 F2: every refused upstream-call attempt by an agent also lands in mcpflow_call_audit. */
  const agentEarlyRefuse = (qualified: string, callArgs: Record<string, unknown>, project: Project | null) => {
    if (!ctx.agentId || !ctx.keyId || qualified.startsWith("mf_")) return;
    const parsed = parseNamespacedTool(qualified, upstream.backendSlugs(ctx.workspaceId));
    const backend = parsed ? store.getBackend(ctx.workspaceId, parsed.slug) : null;
    store.policy.refuseBeforePolicy(
      { workspaceId: ctx.workspaceId, agentId: ctx.agentId, agentName: ctx.agentName ?? "", keyId: ctx.keyId,
        keyPrefix: ctx.keyPrefix ?? null, projectId: project?.slug, backendSlug: backend?.slug },
      !project ? "no_active_project" : backend && backend.slug === parsed?.slug ? "unknown_tool" : "unknown_backend",
      qualified, callArgs,
    );
  };

  const activeProject = (): Project | null =>
    resolveActiveProject(store, ctx);

  const catalogInScopeWithTiming = async (
    project: Project | null,
  ): Promise<{ tools: NamespacedTool[]; timing: ToolListTiming }> => {
    // QA v5.5 note A: only the project's backends are listed (and waited on); toolAllowedByProject
    // below would drop the others anyway
    const { tools: all, timing } = await upstream.listNamespacedToolsWithTiming(
      ctx.workspaceId,
      project ? new Set(project.backendSlugs) : undefined,
    );
    const wsSlugs = upstream.backendSlugs(ctx.workspaceId);
    const inScope = all.filter(
      (t) =>
        toolAllowedByScopes(t.name, ctx.scopes) &&
        toolAllowedByProject(t.name, project, wsSlugs),
    );
    // PM-approved: agents don't see tools policy would deny for every possible args.
    // Display only; enforcement still runs on every call.
    if (!ctx.agentId || !project) return { tools: inScope, timing };
    return {
      tools: store.policy.hideAlwaysDenied(inScope, {
        workspaceId: ctx.workspaceId, agentId: ctx.agentId, projectId: project.slug,
      }),
      timing,
    };
  };

  const catalogInScope = async (
    project: Project | null,
  ): Promise<NamespacedTool[]> => {
    const { tools } = await catalogInScopeWithTiming(project);
    return tools;
  };

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    const started = Date.now();
    const project = activeProject();
    const { tools: upstreamTools, timing } = await catalogInScopeWithTiming(project);
    const listedUpstream = dynamic
      ? (() => {
          const working = workingSetFor(ctx);
          return upstreamTools
            .filter((t) =>
              toolEnabledInWorkingSet(t.name, working, ctx.scopes),
            )
            .sort((a, b) => a.name.localeCompare(b.name))
            .slice(0, listCap);
        })()
      : upstreamTools;
    const metas = dynamic
      ? [...META_TOOLS, ...DYNAMIC_META_TOOLS, ...ENV_META_TOOLS, ...PROJECT_SECRET_TOOLS]
      : [...META_TOOLS, ...ENV_META_TOOLS, ...PROJECT_SECRET_TOOLS];
    const tools: Tool[] = filterTools(
      [
        ...metas,
        ...adminTools,
        ...listedUpstream.map(
          ({ upstreamName: _u, backendSlug: _s, backendId: _b, ...tool }) =>
            tool,
        ),
      ],
      ctx,
      project,
      upstream.backendSlugs(ctx.workspaceId),
    );
    const degraded = upstream
      .toolListHealth(ctx.workspaceId)
      .filter((row) => row.status === "degraded")
      .map((row) => row.slug);
    const gatewayLatencyMs = Math.max(0, Date.now() - started);
    const listOutcome: AuditOutcome = timing.timedOut
      ? "timeout"
      : degraded.length > 0
        ? "error"
        : "ok";
    store.writeAudit({
      workspaceId: ctx.workspaceId,
      keyId: ctx.keyId,
      action: "tools/list",
      gatewayLatencyMs,
      backendLatencyMs: timing.backendLatencyMs,
      outcome: listOutcome,
      detail: {
        count: tools.length,
        project: project?.slug ?? null,
        dynamicTools: dynamic,
        degraded,
        gatewayLatencyMs,
        ...(timing.backendLatencyMs !== null ? { backendLatencyMs: timing.backendLatencyMs } : {}),
        outcome: listOutcome,
        backends: timing.backends,
      },
      ip,
    });
    return { tools };
  });

  server.setRequestHandler(CallToolRequestSchema, async (request, extra) => {
    // hold UX: MCP progress notifications (when the client sent a progressToken) and the
    // opt-in approval_pending early return (_meta["mcp-flow/approval"] = "async")
    const meta = (request.params._meta ?? {}) as Record<string, unknown>;
    const progressToken = meta.progressToken as string | number | undefined;
    const holdOpts = (asyncApproval: boolean, idempotencyKey?: unknown) => ({
      asyncApproval,
      idempotencyKey: idempotencyKey == null ? undefined : String(idempotencyKey),
      onProgress:
        progressToken === undefined
          ? undefined
          : (p: { pendingCallId: string; elapsedMs: number; expiresAt: string }) => {
              const total = Math.max(p.elapsedMs, Date.parse(p.expiresAt) - (Date.now() - p.elapsedMs));
              void extra
                .sendNotification({
                  method: "notifications/progress",
                  params: {
                    progressToken,
                    progress: Math.floor(p.elapsedMs / 1000),
                    total: Math.ceil(total / 1000),
                    message: `waiting for human approval (pending_call_id ${p.pendingCallId}, expires ${p.expiresAt})`,
                  },
                })
                .catch(() => undefined);
            },
    });
    const wantsAsync = meta["mcp-flow/approval"] === "async";
    const name = request.params.name;
    const args = (request.params.arguments ?? {}) as Record<string, unknown>;
    const started = Date.now();
    const project = activeProject();
    let catalogNames: Set<string> | null = null;
    const loadCatalog = (): Set<string> => {
      if (catalogNames) return catalogNames;
      const names = new Set<string>([
        ...META_TOOLS.map((tool) => tool.name),
        ...DYNAMIC_META_TOOLS.map((tool) => tool.name),
        ...ADMIN_META_TOOLS.map((tool) => tool.name),
        ...ENV_META_TOOLS.map((tool) => tool.name),
        ...PROJECT_SECRET_TOOLS.map((tool) => tool.name),
      ]);
      for (const toolName of upstream.knownToolNames(ctx.workspaceId)) {
        names.add(toolName);
      }
      catalogNames = names;
      return names;
    };

    /**
     * upstream: the call reached a real backend tool; keep args for the content sanitizer.
     * admin: an exact mf_admin_* handler ran; keep the schema projection.
     * collapsed: rejected or not dispatched. Name is a catalog tool or "[invalid]".
     */
    type AuditKind = "upstream" | "admin" | "collapsed";
    const auditCall = async (
      result: CallToolResult,
      extra?: {
        meta?: boolean;
        backendSlug?: string | null;
        placement?: string | null;
        deviceId?: string | null;
        denied?: boolean;
        reason?: string;
        backendLatencyMs?: number | null;
        outcome?: AuditOutcome;
      },
      kind: AuditKind = "collapsed",
    ) => {
      const catalog = kind === "collapsed" ? loadCatalog() : null;
      const recordedTool =
        kind === "collapsed" ? catalogAuditName(name, catalog!) : name;
      const recordedArgs =
        kind === "upstream"
          ? args
          : kind === "admin"
            ? redactAdminToolAuditArgs(name, args)
            : undispatchedToolAudit(
                /^mf_call_tool$/i.test(name) ? args.name : name,
                catalog!,
              );
      const gatewayLatencyMs = Math.max(0, Date.now() - started);
      const backendLatencyMs =
        typeof extra?.backendLatencyMs === "number" && Number.isFinite(extra.backendLatencyMs)
          ? Math.max(0, Math.round(extra.backendLatencyMs))
          : null;
      const outcome: AuditOutcome =
        extra?.outcome ??
        (extra?.denied
          ? "denied"
          : result.isError
            ? /timed? ?out|timeout|device_timeout/i.test(JSON.stringify(result.content ?? ""))
              ? "timeout"
              : "error"
            : "ok");
      store.writeAudit({
        workspaceId: ctx.workspaceId,
        keyId: ctx.keyId,
        action: "tools/call",
        tool: recordedTool,
        backendSlug: extra?.backendSlug ?? null,
        placement: extra?.placement ?? null,
        deviceId: extra?.deviceId ?? null,
        gatewayLatencyMs,
        backendLatencyMs,
        outcome,
        detail: toolCallAuditDetail({
          meta: extra?.meta,
          denied: extra?.denied,
          reason: extra?.reason,
          arguments: recordedArgs,
          result,
          durationMs: gatewayLatencyMs,
          gatewayLatencyMs,
          backendLatencyMs,
          outcome,
        }),
        ip,
      });
    };

    const finishUpstream = async (
      outcome: UpstreamCallResult,
      extra?: {
        meta?: boolean;
        backendSlug?: string | null;
        placement?: string | null;
        deviceId?: string | null;
      },
    ): Promise<CallToolResult> => {
      const backendLatencyMs = outcome.backendLatencyMs ?? null;
      if (!outcome.sent) {
        const result = textResult("tool not found", true);
        await auditCall(result, {
          ...extra,
          backendLatencyMs,
          outcome: outcome.timedOut ? "timeout" : "error",
        });
        return result;
      }
      const { sent: _sent, backendLatencyMs: _bl, timedOut, ...result } = outcome;
      const callOutcome: AuditOutcome = timedOut
        ? "timeout"
        : result.isError
          ? /timed? ?out|timeout|device_timeout/i.test(JSON.stringify(result.content ?? ""))
            ? "timeout"
            : "error"
          : "ok";
      await auditCall(
        result,
        {
          ...extra,
          backendLatencyMs,
          outcome: callOutcome,
        },
        "upstream",
      );
      return result;
    };

    if (!toolAllowedByScopes(name, ctx.scopes)) {
      const result = textResult("Tool not allowed by API key scopes", true);
      await auditCall(result, { denied: true, reason: "scope" });
      agentEarlyRefuse(name, args, project);
      return result;
    }

    if (!toolAllowedByProject(name, project, upstream.backendSlugs(ctx.workspaceId))) {
      const result = textResult(
        `Tool not in active project (${project?.slug ?? "none"}). Use mf_use_project or mf_list_projects.`,
        true,
      );
      await auditCall(result, { denied: true, reason: "project" });
      agentEarlyRefuse(name, args, project);
      return result;
    }

    if (name === "mf_list_backends") {
      let backends = store.listBackends(ctx.workspaceId);
      if (project) {
        const allow = new Set(project.backendSlugs);
        backends = backends.filter((b) => allow.has(b.slug));
      }
      const toolLists = new Map(
        upstream.toolListHealth(ctx.workspaceId).map((row) => [row.slug, row]),
      );
      const payload = {
        project: project?.slug ?? null,
        backends: backends.map((b) => {
          const deviceId = b.placement.deviceId;
          const device = deviceId
            ? store.getDevice(ctx.workspaceId, deviceId)
            : null;
          const listed = toolLists.get(b.slug);
          return {
            slug: b.slug,
            title: b.title,
            transport: b.transport,
            enabled: b.enabled,
            placement: b.placement,
            hasHeaders: b.hasHeaders,
            hasEnv: b.hasEnv,
            url: b.url,
            toolList: {
              status: listed?.status ?? "cold",
              reason: listed?.reason ?? null,
            },
            runsOn: device
              ? {
                  deviceId: device.id,
                  name: device.name,
                  status: edgeHub?.isOnline(device.id)
                    ? "online"
                    : device.status,
                }
              : b.placement.mode === "central-sandbox"
                ? { host: "central" }
                : b.placement.mode === "remote"
                  ? { host: "remote" }
                  : null,
          };
        }),
      };
      const result = textResult(payload);
      await auditCall(result, { meta: true });
      return result;
    }

    if (name === "mf_list_tools") {
      const catalog = await catalogInScope(project);
      const working = workingSetFor(ctx);
      const wantAll = args.all === true;
      const limit = clampToolSearchLimit(wantAll ? undefined : args.limit);
      const offset = clampToolSearchOffset(args.offset);
      const page = searchCatalogTools(
        catalog.map((t) => ({
          name: t.name,
          description: t.description,
          backend: t.backendSlug,
        })),
        {
          q: typeof args.q === "string" ? args.q : undefined,
          backend: typeof args.backend === "string" ? args.backend : undefined,
          limit,
          offset,
        },
      );
      const payload = {
        project: project?.slug ?? null,
        dynamicTools: dynamic,
        total: page.total,
        offset: page.offset,
        limit: page.limit,
        hasMore: page.hasMore,
        tools: page.tools.map((t) => ({
          name: t.name,
          description: t.description,
          backend: t.backend,
          enabled: toolEnabledInWorkingSet(t.name, working, ctx.scopes),
        })),
      };
      const result = textResult(payload);
      await auditCall(result, { meta: true });
      return result;
    }

    if (name === "mf_list_projects") {
      const all = store.listProjects(ctx.workspaceId);
      const projects = all.filter((p) => keyMayUseProject(ctx.scopes, p.slug));
      const payload = {
        active: project
          ? { id: project.id, slug: project.slug, title: project.title }
          : null,
        projects: projects.map((p) => ({
          id: p.id,
          slug: p.slug,
          title: p.title,
          description: p.description,
          backendSlugs: p.backendSlugs,
          isDefault: p.isDefault,
          active: project?.id === p.id,
        })),
      };
      const result = textResult(payload);
      await auditCall(result, { meta: true });
      return result;
    }

    if (name === "mf_current_project") {
      const result = textResult({
        project: project
          ? {
              id: project.id,
              slug: project.slug,
              title: project.title,
              backendSlugs: project.backendSlugs,
              isDefault: project.isDefault,
            }
          : null,
        mcpSessionId: ctx.mcpSessionId ?? null,
      });
      await auditCall(result, { meta: true });
      return result;
    }

    if (name === "mf_use_project") {
      const slug = String(args.project ?? "")
        .trim()
        .toLowerCase();
      if (!slug) {
        const result = textResult("project slug required", true);
        await auditCall(result, { meta: true });
        return result;
      }
      if (ctx.agentId && !(ctx.effectiveProjects ?? []).includes(slug)) {
        // T1.1 §3.4: project outside key ∩ agent projects -> 403
        const result = textResult(
          { error: "forbidden", status: 403, message: `project not permitted for agent: ${slug}` },
          true,
        );
        auditCall(result, { meta: true });
        return result;
      }
      if (!keyMayUseProject(ctx.scopes, slug)) {
        const result = textResult("key cannot use project", true);
        await auditCall(result, { meta: true });
        return result;
      }
      const target = store.getProjectBySlug(ctx.workspaceId, slug);
      if (!target) {
        const result = textResult("project not found", true);
        await auditCall(result, { meta: true });
        return result;
      }
      // Bind MCP session sticky when we have a session id
      const sid = stickySessionId(ctx);
      if (sid && ctx.keyId) {
        globalSessionProjects.set(sid, {
          projectId: target.id,
          projectSlug: target.slug,
          keyId: ctx.keyId,
        });
        // mutate auth for remainder of this request
        ctx.projectId = target.id;
        ctx.projectSlug = target.slug;
        if (!ctx.mcpSessionId) ctx.mcpSessionId = sid;
      }

      let sessionToken: string | undefined;
      let sessionMeta: Record<string, unknown> | undefined;
      const mint =
        args.mintSessionToken !== false && Boolean(ctx.keyId);
      if (mint && ctx.keyId && ctx.agentId) {
        const sess = store.identity.createSession(
          {
            agentId: ctx.agentId,
            keyId: ctx.keyId,
            keyExpiresAt: ctx.keyExpiresAt ?? new Date().toISOString(),
            effectiveProjects: ctx.effectiveProjects ?? [],
          },
          target.slug,
        );
        sessionToken = sess.token;
        sessionMeta = {
          sessionId: sess.sessionId,
          expiresAt: sess.expiresAt,
          token: sess.token,
        };
      } else if (mint && ctx.keyId) {
        const sess = store.createProjectSession(
          ctx.workspaceId,
          ctx.keyId,
          target.id,
        );
        sessionToken = sess.token;
        sessionMeta = {
          sessionId: sess.id,
          expiresAt: sess.expiresAt,
          token: sess.token,
        };
      }

      store.writeAudit({
        workspaceId: ctx.workspaceId,
        keyId: ctx.keyId,
        action: "project.use",
        detail: {
          project: target.slug,
          mcpSessionId: sid,
          mintedSessionToken: Boolean(sessionToken),
        },
        ip,
      });

      const result = textResult({
        ok: true,
        project: {
          id: target.id,
          slug: target.slug,
          title: target.title,
          backendSlugs: target.backendSlugs,
        },
        mcpSessionId: sid,
        sessionToken: sessionToken ?? null,
        session: sessionMeta ?? null,
        note: sessionToken
          ? "Optional: use sessionToken as Bearer for project-scoped /mcp calls. Re-run tools/list."
          : "Project bound to this session. Re-run tools/list to refresh available tools.",
      });
      await auditCall(result, { meta: true });
      return result;
    }

    if (name === "mf_status") {
      const backends = store.listBackends(ctx.workspaceId);
      const enabled = backends.filter((b) => b.enabled);
      const devices = store.listDevices(ctx.workspaceId);
      const online = edgeHub
        ? devices.filter((d) => edgeHub.isOnline(d.id)).length
        : 0;
      const payload = {
        ok: true,
        workspaceId: ctx.workspaceId,
        keyId: ctx.keyId ?? null,
        keyName: ctx.keyName ?? null,
        scopes: ctx.scopes ?? null,
        agent: ctx.agentId
          ? {
              id: ctx.agentId,
              name: ctx.agentName ?? null,
              owner: ctx.agentOwner ?? null,
              kind: ctx.agentKind ?? null,
              keyId: ctx.keyId ?? null,
              keyPrefix: ctx.keyPrefix ?? null,
              keyExpiresAt: ctx.keyExpiresAt ?? null,
              effectiveProjects: ctx.effectiveProjects ?? [],
            }
          : null,
        project: project
          ? { slug: project.slug, backendSlugs: project.backendSlugs }
          : null,
        backends: {
          total: backends.length,
          enabled: enabled.length,
          inProject: project
            ? backends.filter((b) => project.backendSlugs.includes(b.slug))
                .length
            : backends.length,
        },
        devices: {
          total: devices.length,
          online,
        },
        stickyDeviceId: edgeRouter?.sticky.get(ctx.keyId) ?? null,
        placementModesSupported: supportedPlacementModes({ edgeEnabled }),
        policy: store.getWorkspace(ctx.workspaceId)?.policy ?? null,
        dynamicTools: dynamic
          ? {
              enabled: true,
              enabledCount: workingSetFor(ctx).size,
              enabledCap: listCap,
              tools: [...workingSetFor(ctx)].sort(),
              hotPrefixes: ctx.scopes?.dynamicToolsHot ?? [],
            }
          : { enabled: false, enabledCount: 0, enabledCap: listCap, tools: [] },
      };
      const result = textResult(payload);
      await auditCall(result, { meta: true });
      return result;
    }

    if (name === "mf_use_device") {
      if (!edgeRouter) {
        const result = textResult("edge routing not enabled", true);
        await auditCall(result, { meta: true });
        return result;
      }
      const deviceId = String(args.deviceId ?? "").trim();
      if (!deviceId) {
        if (ctx.keyId) edgeRouter.sticky.clear(ctx.keyId);
        const result = textResult({ ok: true, stickyDeviceId: null });
        await auditCall(result, { meta: true });
        return result;
      }
      const d = store.getDevice(ctx.workspaceId, deviceId);
      if (!d) {
        const result = textResult("device not found", true);
        await auditCall(result, { meta: true });
        return result;
      }
      if (ctx.keyId) edgeRouter.sticky.set(ctx.keyId, d.id);
      const result = textResult({ ok: true, stickyDeviceId: d.id });
      await auditCall(result, { meta: true });
      return result;
    }

    if (name === "mf_get_tool_schema") {
      const toolName = String(args.name ?? "").trim();
      if (!toolName) {
        const result = textResult("name required", true);
        await auditCall(result, { meta: true });
        return result;
      }
      if (!toolAllowedByScopes(toolName, ctx.scopes)) {
        const result = textResult(
          "Tool not allowed by API key scopes",
          true,
        );
        await auditCall(result, { meta: true });
        return result;
      }
      if (!toolAllowedByProject(toolName, project, upstream.backendSlugs(ctx.workspaceId))) {
        const result = textResult(
          `Tool not in active project (${project?.slug ?? "none"}). Use mf_use_project or mf_list_projects.`,
          true,
        );
        await auditCall(result, { meta: true });
        return result;
      }
      const catalog = await catalogInScope(project);
      const hit = catalog.find((t) => t.name === toolName);
      if (!hit) {
        const result = textResult("tool not found", true);
        await auditCall(result, { meta: true });
        return result;
      }
      const result = textResult({
        name: hit.name,
        description: hit.description,
        backend: hit.backendSlug,
        inputSchema: hit.inputSchema,
        enabled: toolEnabledInWorkingSet(
          hit.name,
          workingSetFor(ctx),
          ctx.scopes,
        ),
      });
      await auditCall(result, { meta: true });
      return result;
    }

    if (name === "mf_enable_tools" || name === "mf_disable_tools") {
      if (!dynamic) {
        const result = textResult(
          "dynamicTools is not enabled on this API key",
          true,
        );
        await auditCall(result, { meta: true });
        return result;
      }
      const sid = stickySessionId(ctx);
      if (!sid || !ctx.keyId) {
        const result = textResult("no session or key to bind working set", true);
        await auditCall(result, { meta: true });
        return result;
      }
      const catalog = await catalogInScope(project);
      const names = stringList(args.names);
      const backends = stringList(args.backends);
      const prefixes = stringList(args.prefixes);

      if (name === "mf_disable_tools") {
        if (args.all === true) {
          const enabled = [...globalSessionToolSets.clear(sid, ctx.keyId)].sort();
          const result = textResult({
            ok: true,
            enabled,
            enabledCount: enabled.length,
            enabledCap: listCap,
            note: "Hot prefixes on the key stay enabled.",
          });
          await auditCall(result, { meta: true });
          return result;
        }
        const working = workingSetFor(ctx);
        const toRemove = new Set<string>();
        for (const n of names) {
          if (working.has(n)) toRemove.add(n);
        }
        const wsSlugs = upstream.backendSlugs(ctx.workspaceId);
        for (const toolName of working) {
          const parsed = parseNamespacedTool(toolName, wsSlugs);
          if (parsed && backends.includes(parsed.slug)) toRemove.add(toolName);
          if (prefixes.some((p) => p.length > 0 && toolName.startsWith(p))) {
            toRemove.add(toolName);
          }
        }
        if (!names.length && !backends.length && !prefixes.length) {
          const result = textResult(
            "names, backends, prefixes, or all:true required",
            true,
          );
          await auditCall(result, { meta: true });
          return result;
        }
        const enabled = [
          ...globalSessionToolSets.remove(sid, ctx.keyId, toRemove),
        ].sort();
        const removed = [...toRemove].sort();
        const result = textResult({
          ok: true,
          removed,
          removedCount: removed.length,
          enabled,
          enabledCount: enabled.length,
          enabledCap: listCap,
        });
        await auditCall(result, { meta: true });
        return result;
      }

      const toAdd = new Set<string>();
      const missing: string[] = [];
      for (const n of names) {
        if (catalog.some((t) => t.name === n)) toAdd.add(n);
        else missing.push(n);
      }
      for (const b of backends) {
        const hits = catalog.filter((t) => t.backendSlug === b);
        if (!hits.length) missing.push(`backend:${b}`);
        else for (const t of hits) toAdd.add(t.name);
      }
      for (const p of prefixes) {
        const hits = catalog.filter((t) => t.name.startsWith(p));
        if (!hits.length) missing.push(`prefix:${p}`);
        else for (const t of hits) toAdd.add(t.name);
      }
      if (!toAdd.size && !missing.length) {
        const result = textResult(
          "names, backends, or prefixes required",
          true,
        );
        await auditCall(result, { meta: true });
        return result;
      }
      if (missing.length) {
        const result = textResult(
          {
            error: "unknown or out-of-scope tools",
            missing: missing.length,
          },
          true,
        );
        await auditCall(result, { meta: true });
        return result;
      }
      const working = workingSetFor(ctx);
      const next = new Set(working);
      for (const n of toAdd) next.add(n);
      const effective = catalog.filter(
        (t) => next.has(t.name) || toolMatchesHotPrefix(t.name, ctx.scopes),
      );
      if (effective.length > listCap) {
        const result = textResult(
          `enabling these tools would exceed the working-set cap (${listCap}); disable others first`,
          true,
        );
        await auditCall(result, { meta: true });
        return result;
      }
      const enabled = [...globalSessionToolSets.add(sid, ctx.keyId, toAdd)].sort();
      const result = textResult({
        ok: true,
        added: [...toAdd].sort(),
        enabled,
        enabledCount: enabled.length,
        enabledCap: listCap,
        note: "Re-run tools/list if the harness honors list changes; otherwise use mf_call_tool.",
      });
      await auditCall(result, { meta: true });
      return result;
    }

    if (name === "mf_call_tool") {
      // no trimming: the exact-name resolver decides (QA T2.5 F1)
      if (typeof args.name !== "string") {
        const result = textResult("name required", true);
        await auditCall(result, { meta: true });
        return result;
      }
      const innerName = args.name;
      const innerArgs =
        args.arguments && typeof args.arguments === "object" && !Array.isArray(args.arguments)
          ? (args.arguments as Record<string, unknown>)
          : {};
      if (!innerName) {
        const result = textResult("name required", true);
        await auditCall(result, { meta: true });
        return result;
      }
      if (/^mf_/i.test(innerName)) {
        const result = textResult(
          "mf_call_tool is for namespaced upstream tools (slug__tool)",
          true,
        );
        await auditCall(result, { meta: true });
        return result;
      }
      if (!toolAllowedByScopes(innerName, ctx.scopes)) {
        agentEarlyRefuse(innerName, innerArgs, project);
        const result = textResult(
          "Tool not allowed by API key scopes",
          true,
        );
        await auditCall(result, { meta: true });
        return result;
      }
      if (!toolAllowedByProject(innerName, project, upstream.backendSlugs(ctx.workspaceId))) {
        agentEarlyRefuse(innerName, innerArgs, project);
        const result = textResult(
          `Tool not in active project (${project?.slug ?? "none"}). Use mf_use_project or mf_list_projects.`,
          true,
        );
        await auditCall(result, { meta: true });
        return result;
      }
      if (
        dynamic &&
        !toolEnabledInWorkingSet(innerName, workingSetFor(ctx), ctx.scopes)
      ) {
        const result = textResult(
          "Tool not enabled for this key (dynamicTools). Search with mf_list_tools then mf_enable_tools.",
          true,
        );
        await auditCall(result, { meta: true });
        return result;
      }
      if (ctx.agentId) {
        const pol = await agentPolicyCall(
          innerName,
          innerArgs,
          project,
          started,
          holdOpts(wantsAsync || args.async_approval === true, args.idempotency_key ?? meta["mcp-flow/idempotency_key"]),
        );
        await auditCall(pol.result, {
          meta: true,
          backendSlug: pol.backendSlug,
          placement: pol.placement,
          deviceId: pol.deviceId,
          backendLatencyMs: pol.backendLatencyMs,
          outcome: pol.outcome,
          denied: pol.outcome === "denied",
        });
        return pol.result;
      }
      const parsedInner = parseNamespacedTool(innerName, upstream.backendSlugs(ctx.workspaceId));
      const innerCtxInfo = upstream.resolveCallContext(ctx.workspaceId, innerName);
      const checkInnerStart = Date.now();
      try {
        if (!(await upstream.toolIsCallable(ctx.workspaceId, innerName))) {
          const result = textResult("tool not found", true);
          await auditCall(result, {
            meta: true,
            backendSlug: innerCtxInfo.backendSlug ?? parsedInner?.slug ?? null,
            placement: innerCtxInfo.placement,
            deviceId: innerCtxInfo.deviceId,
          });
          return result;
        }
      } catch (err) {
        if (err instanceof BackendUnavailableError) {
          const result = textResult(err.message, true);
          await auditCall(result, {
            meta: true,
            backendSlug: innerCtxInfo.backendSlug ?? parsedInner?.slug ?? null,
            placement: innerCtxInfo.placement,
            deviceId: innerCtxInfo.deviceId,
            backendLatencyMs: Math.max(0, Date.now() - checkInnerStart),
            outcome: err.cause === "init_timeout" || err.cause === "starting" ? "timeout" : "error",
          });
          return result;
        }
        throw err;
      }
      const parsed = parsedInner;
      const ctxInfo = innerCtxInfo;
      const innerCtx: AuthzEvalContext = {
        tool: innerName,
        keyId: ctx.keyId,
        backendSlug: ctxInfo.backendSlug,
        placement: asPlacementMode(ctxInfo.placement),
      };
      const gate = await runAuthzGate({
        store,
        workspaceId: ctx.workspaceId,
        keyId: ctx.keyId,
        tool: innerName,
        contexts: [
          {
            tool: "mf_call_tool",
            keyId: ctx.keyId,
            backendSlug: null,
            placement: null,
          },
          innerCtx,
        ],
        args: innerArgs,
        abortSignal: deps.abortSignal,
        approveBaseUrl: deps.approveBaseUrl,
        ip,
      });
      if (!gate.proceed) {
        await auditCall(gate.result, {
          meta: true,
          backendSlug: ctxInfo.backendSlug ?? parsed?.slug ?? null,
          placement: ctxInfo.placement,
          deviceId: ctxInfo.deviceId,
        });
        return gate.result;
      }
      return finishUpstream(
        await upstream.callTool(ctx.workspaceId, innerName, gate.frozenArgs),
        {
          meta: true,
          backendSlug: ctxInfo.backendSlug ?? parsed?.slug ?? null,
          placement: ctxInfo.placement,
          deviceId: ctxInfo.deviceId,
        },
      );
    }

    if (ADMIN_META_TOOLS.some((tool) => tool.name === name)) {
      if (!isAdminScopes(ctx.scopes)) {
        const result = textResult("admin key required", true);
        await auditCall(result, { meta: true, denied: true, reason: "admin_required" });
        return result;
      }
      const unknownArg = unknownAdminArgumentMessage(name, args);
      if (unknownArg) {
        const result = textResult(unknownArg, true);
        await auditCall(result, { meta: true });
        return result;
      }
      const adminGate = await runAuthzGate({
        store,
        workspaceId: ctx.workspaceId,
        keyId: ctx.keyId,
        tool: name,
        contexts: [
          {
            tool: name,
            keyId: ctx.keyId,
            backendSlug: null,
            placement: null,
          },
        ],
        args,
        abortSignal: deps.abortSignal,
        approveBaseUrl: deps.approveBaseUrl,
        ip,
      });
      if (!adminGate.proceed) {
        await auditCall(adminGate.result, { meta: true });
        return adminGate.result;
      }
      if (isSecretWriteTool(name)) {
        if (!ctx.agentId || !ctx.keyId || ctx.agentKind !== "human") {
          const result = textResult("human admin required", true);
          await auditCall(result, { meta: true, denied: true, reason: "human_admin_required" });
          return result;
        }
        try {
          const body = callSecretTool(store.secrets, name, adminGate.frozenArgs, {
            workspaceId: ctx.workspaceId,
            keyId: ctx.keyId,
            agentId: ctx.agentId,
            agentKind: ctx.agentKind,
            admin: true,
            allowedProjects: ctx.effectiveProjects ?? [],
            activeProject: project?.slug ?? ctx.projectSlug ?? null,
          });
          const result = secretToolResult(body);
          await auditCall(result, { meta: true }, "admin");
          return result;
        } catch (err) {
          const failed = secretToolError(err);
          const result = secretToolResult(failed.message, true);
          await auditCall(result, { meta: true, denied: true, reason: "secret" });
          return result;
        }
      }
      if (isEnvTool(name)) {
        if (!ctx.agentId || !ctx.keyId) {
          const result = textResult("env tools require an agent key", true);
          await auditCall(result, { meta: true, denied: true, reason: "agent_key_required" });
          return result;
        }
        try {
          const body = await callEnvTool(
            {
              store,
              secrets: store.secrets,
              projectSecrets: store.projectSecrets,
              envGrants: store.envGrants,
              envTemplates: store.envTemplates,
              fileTemplates: store.fileTemplates,
              protectedTargets: cfg.protectedTargets,
              provisionTargets: cfg.envProvisionTargets,
              callTool: (n, a) => upstream.callTool(ctx.workspaceId, n, a),
            },
            name,
            adminGate.frozenArgs,
            {
              workspaceId: ctx.workspaceId,
              keyId: ctx.keyId,
              agentId: ctx.agentId,
              agentKind: ctx.agentKind ?? null,
              admin: Boolean(ctx.scopes?.admin),
              allowedProjects: ctx.effectiveProjects ?? [],
              activeProject: project?.slug ?? ctx.projectSlug ?? null,
            },
          );
          const result = envToolResult(body);
          await auditCall(result, { meta: true }, "admin");
          return result;
        } catch (err) {
          const failed = envToolError(err);
          const result = envToolResult(failed.message, true);
          await auditCall(result, { meta: true, denied: true, reason: "env" });
          return result;
        }
      }
      const result = await handleAdminTool(name, adminGate.frozenArgs, {
        store,
        pool: upstream,
        cfg,
        auth: ctx,
        edgeHub,
        ip,
        edgeEnabled,
      });
      await auditCall(result, { meta: true }, "admin");
      return result;
    }

    if (name === "mf_pending_result") {
      const pid = String(args.pending_call_id ?? "");
      const r = ctx.agentId ? store.policy.takeAsyncResult(pid, ctx.agentId) : "gone";
      const result =
        r === "not_ready"
          ? textResult({ pending_call_id: pid, status: "not_ready" })
          : r === "gone"
            ? textResult("no result for this pending call (unknown pending_call_id, or not yours)", true)
            : r;
      auditCall(result, { meta: true });
      return result;
    }

    if (name === "mf_pending_status") {
      const pid = String(args.pending_call_id ?? "");
      const st = ctx.agentId ? store.policy.pendingStatus(pid, ctx.agentId) : null;
      const result = st
        ? textResult({
            pending_call_id: pid, status: st.status, expires_at: st.expiresAt, outcome: st.outcome,
            final_outcome: st.finalOutcome, result_status: st.resultStatus, dispatched: st.dispatched,
            ...(st.cancelReason ? { cancel_reason: st.cancelReason } : {}),
          })
        : textResult("pending call not found for this agent", true);
      await auditCall(result, { meta: true });
      return result;
    }

    if (isEnvTool(name)) {
      if (!ctx.agentId || !ctx.keyId) {
        const result = textResult("env tools require an agent key", true);
        await auditCall(result, { meta: true, denied: true, reason: "agent_key_required" });
        return result;
      }
      try {
        const body = await callEnvTool(
          {
            store,
            secrets: store.secrets,
            projectSecrets: store.projectSecrets,
            envGrants: store.envGrants,
            envTemplates: store.envTemplates,
            fileTemplates: store.fileTemplates,
            protectedTargets: cfg.protectedTargets,
            provisionTargets: cfg.envProvisionTargets,
            callTool: (n, a) => upstream.callTool(ctx.workspaceId, n, a),
          },
          name,
          args,
          {
            workspaceId: ctx.workspaceId,
            keyId: ctx.keyId,
            agentId: ctx.agentId,
            agentKind: ctx.agentKind ?? null,
            admin: Boolean(ctx.scopes?.admin),
            allowedProjects: ctx.effectiveProjects ?? [],
            activeProject: project?.slug ?? ctx.projectSlug ?? null,
          },
        );
        const result = envToolResult(body);
        await auditCall(result, { meta: true }, "collapsed");
        return result;
      } catch (err) {
        const failed = envToolError(err);
        const result = envToolResult(failed.message, true);
        await auditCall(result, { meta: true, denied: true, reason: "env" });
        return result;
      }
    }

    if (isProjectSecretTool(name)) {
      if (!ctx.agentId || !ctx.keyId) {
        const result = textResult("secret tools require an agent key", true);
        await auditCall(result, { meta: true, denied: true, reason: "agent_key_required" });
        return result;
      }
      try {
        const body = await callProjectSecretTool(
          {
            store,
            secrets: store.secrets,
            projectSecrets: store.projectSecrets,
            envTemplates: store.envTemplates,
            protectedTargets: cfg.protectedTargets,
            callTool: (n, a) => upstream.callTool(ctx.workspaceId, n, a),
          },
          name,
          args,
          {
            workspaceId: ctx.workspaceId,
            keyId: ctx.keyId,
            agentId: ctx.agentId,
            agentKind: ctx.agentKind ?? null,
            admin: Boolean(ctx.scopes?.admin),
            allowedProjects: ctx.effectiveProjects ?? [],
          },
        );
        const result = envToolResult(body);
        await auditCall(result, { meta: true }, "collapsed");
        return result;
      } catch (err) {
        const failed = envToolError(err);
        const result = envToolResult(failed.message, true);
        await auditCall(result, { meta: true, denied: true, reason: "project_secret" });
        return result;
      }
    }

    if (isSecretTool(name)) {
      if (!ctx.agentId || !ctx.keyId) {
        const result = textResult("secret tools require an agent key", true);
        await auditCall(result, { meta: true, denied: true, reason: "agent_key_required" });
        return result;
      }
      try {
        const body = callSecretTool(store.secrets, name, args, {
          workspaceId: ctx.workspaceId,
          keyId: ctx.keyId,
          agentId: ctx.agentId,
          agentKind: ctx.agentKind ?? null,
          admin: Boolean(ctx.scopes?.admin),
          allowedProjects: ctx.effectiveProjects ?? [],
          activeProject: project?.slug ?? ctx.projectSlug ?? null,
        });
        const result = secretToolResult(body);
        await auditCall(result, { meta: true }, "collapsed");
        return result;
      } catch (err) {
        const failed = secretToolError(err);
        const result = secretToolResult(failed.message, true);
        await auditCall(result, { meta: true, denied: true, reason: "secret" });
        return result;
      }
    }

    if (/^mf_admin_/i.test(name)) {
      const result = textResult("Unknown admin tool", true);
      await auditCall(result, { meta: true });
      return result;
    }

    if (/^mf_/i.test(name)) {
      const result = textResult("Unknown meta tool", true);
      await auditCall(result, { meta: true });
      return result;
    }

    if (
      dynamic &&
      !toolEnabledInWorkingSet(name, workingSetFor(ctx), ctx.scopes)
    ) {
      const result = textResult(
        "Tool not enabled for this key (dynamicTools). Search with mf_list_tools then mf_enable_tools.",
        true,
      );
      agentEarlyRefuse(name, args, project);
      await auditCall(result, { denied: true, reason: "dynamic_working_set" });
      return result;
    }

    if (ctx.agentId) {
      const pol = await agentPolicyCall(name, args, project, started, holdOpts(wantsAsync, meta["mcp-flow/idempotency_key"]));
      await auditCall(pol.result, {
        backendSlug: pol.backendSlug,
        placement: pol.placement,
        deviceId: pol.deviceId,
        backendLatencyMs: pol.backendLatencyMs,
        outcome: pol.outcome,
        denied: pol.outcome === "denied",
      });
      return pol.result;
    }

    const parsedDirect = parseNamespacedTool(name, upstream.backendSlugs(ctx.workspaceId));
    const directCtxInfo = upstream.resolveCallContext(ctx.workspaceId, name);
    const checkDirectStart = Date.now();
    try {
      if (!(await upstream.toolIsCallable(ctx.workspaceId, name))) {
        const result = textResult("tool not found", true);
        await auditCall(result, {
          backendSlug: directCtxInfo.backendSlug ?? parsedDirect?.slug ?? null,
          placement: directCtxInfo.placement,
          deviceId: directCtxInfo.deviceId,
        });
        return result;
      }
    } catch (err) {
      if (err instanceof BackendUnavailableError) {
        const result = textResult(err.message, true);
        await auditCall(result, {
          backendSlug: directCtxInfo.backendSlug ?? parsedDirect?.slug ?? null,
          placement: directCtxInfo.placement,
          deviceId: directCtxInfo.deviceId,
          backendLatencyMs: Math.max(0, Date.now() - checkDirectStart),
          outcome: err.cause === "init_timeout" || err.cause === "starting" ? "timeout" : "error",
        });
        return result;
      }
      throw err;
    }
    const parsed = parsedDirect;
    const ctxInfo = directCtxInfo;
    const gate = await runAuthzGate({
      store,
      workspaceId: ctx.workspaceId,
      keyId: ctx.keyId,
      tool: name,
      contexts: [
        {
          tool: name,
          keyId: ctx.keyId,
          backendSlug: ctxInfo.backendSlug,
          placement: asPlacementMode(ctxInfo.placement),
        },
      ],
      args,
      abortSignal: deps.abortSignal,
      approveBaseUrl: deps.approveBaseUrl,
      ip,
    });
    if (!gate.proceed) {
      await auditCall(gate.result, {
        backendSlug: ctxInfo.backendSlug ?? parsed?.slug ?? null,
        placement: ctxInfo.placement,
        deviceId: ctxInfo.deviceId,
      });
      return gate.result;
    }
    return finishUpstream(
      await upstream.callTool(ctx.workspaceId, name, gate.frozenArgs),
      {
        backendSlug: ctxInfo.backendSlug ?? parsed?.slug ?? null,
        placement: ctxInfo.placement,
        deviceId: ctxInfo.deviceId,
      },
    );
  });

  return server;
}

export async function smokeListTools(
  store: Store,
  pool: UpstreamPool,
  workspaceId: string,
): Promise<{ tools: string[]; backends: ReturnType<typeof toPublicBackend>[] }> {
  const tools = await pool.listNamespacedTools(workspaceId);
  return {
    tools: tools.map((t) => t.name),
    backends: store.listBackends(workspaceId),
  };
}

export { CONTROL_PLANE_MODES };
