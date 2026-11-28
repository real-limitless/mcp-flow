/**
 * Operator MCP tools (mf_admin_* and secret writes) — only for keys with scopes.admin.
 * Secret create/rotate/delete also require a human admin row in the secrets store.
 */
import { redactSecrets } from "../audit/sanitize.js";
import { callAuditFilterFrom, exportCallAudit, queryCallAudit } from "../audit/call-audit.js";
import type { CallToolResult, Tool } from "@modelcontextprotocol/sdk/types.js";
import { installFromGallery } from "../catalog/install.js";
import { readEntryFile } from "../catalog/shard.js";
import {
  defaultCatalogDir,
  loadLocalGallery,
  searchRegistryLive,
} from "../catalog/sync.js";
import { backendUpdateAuditDetail } from "../audit/backend-update.js";
import type { Config } from "../config.js";
import { parseEnvMode } from "../db/env-patch.js";
import {
  assertPlacementValue,
  assertSandboxValue,
  placementForWrite,
} from "../db/secret-input.js";
import type { Store } from "../db/store.js";
import { MintAgentError, mintAgentKey, type MintAgentRequest } from "../identity/mint-agent.js";
import type { EdgeHub } from "../edge/hub.js";
import type { McpGalleryEntry } from "../catalog/types.js";
import {
  assertBackendShape,
  assertPlacementAllowed,
  PlacementError,
  supportedPlacementModes,
} from "../placement.js";
import { connectionRequested } from "../egress/sidecar.js";
import { assertSafeUrl, SsrfError } from "../ssrf.js";
import { assertOauthBackendConfig } from "../oauth/policy.js";
import { resolveRedirectUri } from "../oauth/origin.js";
import {
  revokeOauthGrant,
  startOauthAuthorization,
} from "../oauth/flow.js";
import type {
  ApiKeyScopes,
  AuthContext,
  CreateBackendInput,
  DeviceCapabilities,
  TransportKind,
  UpdateBackendInput,
  WorkspacePolicy,
} from "../types.js";
import { SECRET_WRITE_TOOLS } from "../secrets/tools.js";
import { ENV_ADMIN_TOOLS } from "../secrets/env-tools.js";
import { DEFAULT_PLACEMENT, isAdminScopes, scopesHasFields } from "../types.js";
import type { UpstreamPool } from "./upstream.js";

export const ADMIN_META_TOOLS: Tool[] = [
  {
    name: "mf_admin_status",
    description:
      "Operator status: workspace, policy, placement modes, backend/device counts. Requires admin key.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "mf_admin_list_backends",
    description: "List backends (secrets redacted). Requires admin key.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "mf_admin_get_backend",
    description: "Get one backend by id or slug. Requires admin key.",
    inputSchema: {
      type: "object",
      properties: { idOrSlug: { type: "string" } },
      required: ["idOrSlug"],
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_create_backend",
    description:
      "Create a backend (remote URL, stdio command, oci image, edge placement). Headers/env sealed. Requires admin key.",
    inputSchema: {
      type: "object",
      properties: {
        slug: { type: "string" },
        title: { type: "string" },
        transport: {
          type: "string",
          enum: ["streamable-http", "sse", "stdio", "oci"],
        },
        url: { type: "string" },
        image: { type: "string" },
        command: { type: "array", items: { type: "string" } },
        headers: { type: "object", additionalProperties: { type: "string" } },
        apiKey: {
          type: "string",
          description:
            "Sealed as Authorization. Raw tokens get a Bearer prefix.",
        },
        auth: {
          type: "object",
          description:
            "OAuth 2.1 for a remote HTTP/SSE backend. Do not combine with apiKey or an Authorization header.",
          properties: {
            type: { type: "string", enum: ["oauth"] },
            clientId: { type: "string" },
            clientSecret: { type: "string" },
            scopes: { type: "array", items: { type: "string" } },
          },
          required: ["type"],
          additionalProperties: false,
        },
        env: { type: "object", additionalProperties: { type: "string" } },
        enabled: { type: "boolean" },
        toolAllowlist: { type: "array", items: { type: "string" } },
        placement: {
          type: "object",
          properties: {
            mode: {
              type: "string",
              enum: ["remote", "central-sandbox", "edge-sandbox", "edge-bare"],
            },
            deviceId: { type: ["string", "null"] },
            deviceTags: {
              type: ["array", "null"],
              items: { type: "string" },
            },
            affinity: {
              type: ["string", "null"],
              enum: ["harness-local", "pinned", "any-online", null],
            },
          },
          additionalProperties: false,
        },
        sandbox: {
          type: ["object", "null"],
          properties: {
            memory: { type: ["string", "null"] },
            cpus: { type: ["string", "null"] },
            networkMode: { type: ["string", "null"] },
          },
          additionalProperties: false,
        },
      },
      required: ["slug"],
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_update_backend",
    description:
      "Patch backend by id or slug. env and headers merge per key by default (omit a key to keep it, null or unsetEnv to delete it, envMode or headerMode replace to swap the map). A URL change of scheme, host, or port clears sealed headers, apiKey, and OAuth tokens unless this update supplies replacements. Secret values are write-only. Requires admin key.",
    inputSchema: {
      type: "object",
      properties: {
        idOrSlug: { type: "string" },
        enabled: { type: "boolean" },
        title: { type: "string" },
        transport: { type: "string" },
        url: {
          type: ["string", "null"],
          description:
            "Changing scheme, host, or port clears sealed headers, apiKey, and OAuth tokens unless this update supplies replacements.",
        },
        image: { type: ["string", "null"] },
        command: { type: ["array", "null"], items: { type: "string" } },
        headers: {
          type: ["object", "null"],
          additionalProperties: { type: ["string", "null"] },
          description:
            "Per-key merge by default. Null deletes that header. Empty string keeps the sealed value. Authorization is kept unless cleared or replaced. An origin change drops every header this update does not set.",
        },
        headerMode: {
          type: "string",
          enum: ["merge", "replace"],
          description:
            "merge (default) keeps omitted headers. replace swaps the whole header map.",
        },
        apiKey: { type: ["string", "null"] },
        auth: {
          type: "object",
          properties: {
            type: { type: "string", enum: ["oauth", "static"] },
            clientId: { type: "string" },
            clientSecret: { type: "string" },
            scopes: { type: "array", items: { type: "string" } },
          },
          required: ["type"],
          additionalProperties: false,
        },
        env: {
          type: ["object", "null"],
          additionalProperties: { type: ["string", "null"] },
          description:
            "Per-key merge by default. Null deletes that key. Empty string keeps the sealed value.",
        },
        envMode: {
          type: "string",
          enum: ["merge", "replace"],
          description:
            "merge (default) keeps omitted keys. replace swaps the whole env map.",
        },
        unsetEnv: {
          type: "array",
          items: { type: "string" },
          description: "Env names to delete. Ignored when envMode is replace.",
        },
        toolAllowlist: { type: ["array", "null"], items: { type: "string" } },
        placement: { type: ["object", "null"] },
        sandbox: { type: ["object", "null"] },
      },
      required: ["idOrSlug"],
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_delete_backend",
    description: "Delete backend by id or slug. Requires admin key.",
    inputSchema: {
      type: "object",
      properties: { idOrSlug: { type: "string" } },
      required: ["idOrSlug"],
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_test_backend",
    description: "Probe backend tools/list. Requires admin key.",
    inputSchema: {
      type: "object",
      properties: { idOrSlug: { type: "string" } },
      required: ["idOrSlug"],
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_oauth_start",
    description:
      "Start OAuth consent for a remote backend. Returns the authorization URL for an admin to open. Does not complete the browser step. Requires admin key.",
    inputSchema: {
      type: "object",
      properties: { idOrSlug: { type: "string" } },
      required: ["idOrSlug"],
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_oauth_revoke",
    description:
      "Revoke the OAuth grant for a backend and keep the client registration. Requires admin key.",
    inputSchema: {
      type: "object",
      properties: { idOrSlug: { type: "string" } },
      required: ["idOrSlug"],
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_list_keys",
    description: "List agent API keys (no secrets). Requires admin key.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "mf_admin_create_agent",
    description:
      "Create an agent and mint one agent key (mcpflow_api_key). Token shown once. Pass projects and toolPrefixAllowlist to scope it. Pass agentId to mint another key for an existing agent (at most two live keys). Requires admin key.",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string" },
        agentId: { type: "string", description: "Existing agent id. Omit to create an agent." },
        admin: { type: "boolean", description: "Human admin agent. Operator tools and /v1." },
        kind: { type: "string", enum: ["grokbot", "cloud_agent", "human", "service"] },
        projects: { type: "array", items: { type: "string" }, description: "Project slugs. Omit to bind every current project." },
        toolPrefixAllowlist: { type: "array", items: { type: "string" } },
        ttlDays: { type: "integer", minimum: 1, maximum: 365 },
      },
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_create_key",
    description:
      "Mint an API key. Token shown once. When legacy keys are refused on /mcp, this writes an agent key (same as mf_admin_create_agent) and does not write the legacy key table. Set admin:true only as operator. Requires admin key.",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string" },
        admin: { type: "boolean", description: "Operator key (mf_admin_*)" },
        toolPrefixAllowlist: {
          type: "array",
          items: { type: "string" },
        },
        projects: {
          type: "array",
          items: { type: "string" },
          description: "Project slugs this key may use (empty = all)",
        },
        defaultProject: {
          type: "string",
          description: "Default project slug when no session switch",
        },
        dynamicTools: {
          type: "boolean",
          description:
            "Hide upstream tools from tools/list; agent discovers/enables on demand",
        },
        dynamicToolsHot: {
          type: "array",
          items: { type: "string" },
          description: "Prefixes always enabled in dynamic mode (e.g. github__)",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_update_key_scopes",
    description:
      "Patch scopes on an existing key (merges with current scopes). Use clear to wipe. Requires admin key.",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string" },
        admin: { type: "boolean" },
        toolPrefixAllowlist: {
          type: "array",
          items: { type: "string" },
        },
        projects: {
          type: "array",
          items: { type: "string" },
        },
        defaultProject: { type: "string" },
        dynamicTools: { type: "boolean" },
        dynamicToolsHot: {
          type: "array",
          items: { type: "string" },
        },
        clear: { type: "boolean", description: "Clear all scopes (full tool access, non-admin)" },
      },
      required: ["id"],
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_revoke_key",
    description: "Revoke an agent API key. Requires admin key.",
    inputSchema: {
      type: "object",
      properties: { id: { type: "string" } },
      required: ["id"],
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_list_devices",
    description: "List edge devices. Requires admin key.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "mf_admin_enroll_device",
    description:
      "Enroll edge device; returns one-time device token. Requires admin key.",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string" },
        tags: { type: "array", items: { type: "string" } },
        bare: { type: "boolean" },
        sandbox: { type: "string", enum: ["docker", "podman", "none"] },
      },
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_revoke_device",
    description: "Revoke edge device. Requires admin key.",
    inputSchema: {
      type: "object",
      properties: { id: { type: "string" } },
      required: ["id"],
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_set_policy",
    description: "Update workspace policy (e.g. allowEdgeBare). Requires admin key.",
    inputSchema: {
      type: "object",
      properties: { allowEdgeBare: { type: "boolean" } },
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_query_audit",
    description:
      "Query the append-only per-call audit log (agent, decision, outcome, latency). Supports latency filters and sorting. Admin only.",
    inputSchema: {
      type: "object",
      properties: {
        from: { type: "string", description: "ISO time, inclusive" },
        to: { type: "string", description: "ISO time, exclusive" },
        agent_id: { type: "string" },
        key_id: { type: "string" },
        project_id: { type: "string" },
        backend_slug: { type: "string" },
        tool: { type: "string" },
        event_type: { type: "string", enum: ["decision", "completion", "lifecycle", "result_read", "result_purge"] },
        policy_decision: { type: "string", enum: ["allow", "deny", "require_approval"] },
        final_outcome: { type: "string" },
        result_status: { type: "string", enum: ["ok", "error", "timeout", "not_dispatched"] },
        call_id: { type: "string" },
        pending_call_id: { type: "string" },
        min_latency_ms: { type: "number", description: "Minimum gateway latency in ms" },
        max_latency_ms: { type: "number", description: "Maximum gateway latency in ms" },
        min_backend_latency_ms: { type: "number", description: "Minimum backend latency in ms" },
        max_backend_latency_ms: { type: "number", description: "Maximum backend latency in ms" },
        sort: { type: "string", enum: ["audit_id_desc", "latency_desc", "backend_latency_desc"] },
        limit: { type: "number", description: "1-500, default 100" },
        cursor: { type: "number" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_export_audit",
    description: "Export the per-call audit log as CSV or JSON (oldest first, max 10000 rows, redacted). Admin only.",
    inputSchema: {
      type: "object",
      properties: {
        from: { type: "string", description: "ISO time, inclusive" },
        to: { type: "string", description: "ISO time, exclusive" },
        agent_id: { type: "string" },
        key_id: { type: "string" },
        project_id: { type: "string" },
        backend_slug: { type: "string" },
        tool: { type: "string" },
        event_type: { type: "string", enum: ["decision", "completion", "lifecycle", "result_read", "result_purge"] },
        policy_decision: { type: "string", enum: ["allow", "deny", "require_approval"] },
        final_outcome: { type: "string" },
        result_status: { type: "string", enum: ["ok", "error", "timeout", "not_dispatched"] },
        call_id: { type: "string" },
        pending_call_id: { type: "string" },
        min_latency_ms: { type: "number" },
        max_latency_ms: { type: "number" },
        min_backend_latency_ms: { type: "number" },
        max_backend_latency_ms: { type: "number" },
        format: { type: "string", enum: ["csv", "json"] },
        max_rows: { type: "number" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_list_audit",
    description: "Recent audit events with gateway and backend latency. Supports filtering and sorting. Requires admin key.",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "number" },
        before: { type: "string" },
        backend_slug: { type: "string" },
        outcome: { type: "string", enum: ["ok", "error", "timeout", "denied"] },
        min_latency_ms: { type: "number", description: "Minimum gateway latency in ms" },
        max_latency_ms: { type: "number", description: "Maximum gateway latency in ms" },
        min_backend_latency_ms: { type: "number", description: "Minimum backend latency in ms" },
        max_backend_latency_ms: { type: "number", description: "Maximum backend latency in ms" },
        sort: { type: "string", enum: ["ts_desc", "latency_desc", "backend_latency_desc"] },
      },
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_catalog_search",
    description: "Search local catalog / live registry. Requires admin key.",
    inputSchema: {
      type: "object",
      properties: {
        q: { type: "string" },
        limit: { type: "number" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_catalog_install",
    description:
      "Install gallery entry as backend (remote or central-sandbox). Requires admin key.",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string", description: "Gallery entry id" },
        slug: { type: "string" },
        enable: { type: "boolean" },
        headers: { type: "object", additionalProperties: { type: "string" } },
        env: { type: "object", additionalProperties: { type: "string" } },
      },
      required: ["id"],
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_list_projects",
    description: "List projects (tool collections). Requires admin key.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "mf_admin_create_project",
    description:
      "Create a project collection of backend slugs. Requires admin key.",
    inputSchema: {
      type: "object",
      properties: {
        slug: { type: "string" },
        title: { type: "string" },
        description: { type: "string" },
        backendSlugs: { type: "array", items: { type: "string" } },
        isDefault: { type: "boolean" },
      },
      required: ["slug"],
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_update_project",
    description: "Update project membership/title. Requires admin key.",
    inputSchema: {
      type: "object",
      properties: {
        idOrSlug: { type: "string" },
        title: { type: "string" },
        description: { type: "string" },
        backendSlugs: { type: "array", items: { type: "string" } },
        isDefault: { type: "boolean" },
      },
      required: ["idOrSlug"],
      additionalProperties: false,
    },
  },
  {
    name: "mf_admin_delete_project",
    description: "Delete a non-default project. Requires admin key.",
    inputSchema: {
      type: "object",
      properties: { idOrSlug: { type: "string" } },
      required: ["idOrSlug"],
      additionalProperties: false,
    },
  },
  ...SECRET_WRITE_TOOLS,
  ...ENV_ADMIN_TOOLS,
];

function textResult(data: unknown, isError = false): CallToolResult {
  return {
    isError,
    content: [
      {
        type: "text",
        text: typeof data === "string" ? data : JSON.stringify(data, null, 2),
      },
    ],
  };
}

function findEntryById(
  catalogDir: string,
  id: string,
): import("../catalog/types.js").McpGalleryEntry | undefined {
  const fromFile = readEntryFile(catalogDir, id);
  if (fromFile) return fromFile;
  return loadLocalGallery(catalogDir).find((e) => e.id === id);
}

export function buildScopesFromArgs(args: {
  admin?: boolean;
  toolPrefixAllowlist?: string[];
  projects?: string[];
  defaultProject?: string | null;
  dynamicTools?: boolean;
  dynamicToolsHot?: string[];
  clear?: boolean;
}): ApiKeyScopes | null {
  if (args.clear) return null;
  const scopes: ApiKeyScopes = {};
  if (args.admin === true) scopes.admin = true;
  if (args.toolPrefixAllowlist?.length) {
    scopes.toolPrefixAllowlist = args.toolPrefixAllowlist.map(String);
  }
  if (args.projects?.length) {
    scopes.projects = args.projects.map(String);
  }
  if (typeof args.defaultProject === "string" && args.defaultProject.trim()) {
    scopes.defaultProject = args.defaultProject.trim();
  }
  if (args.dynamicTools === true) scopes.dynamicTools = true;
  if (args.dynamicToolsHot?.length) {
    scopes.dynamicToolsHot = args.dynamicToolsHot.map(String).filter(Boolean);
  }
  return scopesHasFields(scopes) ? scopes : null;
}

/** Partial scope patch used by REST PATCH /v1/keys and mf_admin_update_key_scopes. */
export function mergeApiKeyScopes(
  prev: ApiKeyScopes | null | undefined,
  patch: {
    admin?: boolean;
    toolPrefixAllowlist?: string[] | null;
    projects?: string[] | null;
    defaultProject?: string | null;
    dynamicTools?: boolean;
    dynamicToolsHot?: string[] | null;
  },
): ApiKeyScopes | null {
  const adminFlag =
    patch.admin !== undefined ? patch.admin === true : Boolean(prev?.admin);
  const prefixes =
    patch.toolPrefixAllowlist !== undefined
      ? patch.toolPrefixAllowlist === null
        ? undefined
        : patch.toolPrefixAllowlist
      : prev?.toolPrefixAllowlist;
  const projects =
    patch.projects !== undefined
      ? patch.projects === null
        ? undefined
        : patch.projects
      : prev?.projects;
  const defaultProject =
    patch.defaultProject !== undefined
      ? patch.defaultProject
      : prev?.defaultProject ?? undefined;
  const dynamicTools =
    patch.dynamicTools !== undefined
      ? patch.dynamicTools === true
      : Boolean(prev?.dynamicTools);
  const dynamicToolsHot =
    patch.dynamicToolsHot !== undefined
      ? patch.dynamicToolsHot === null
        ? undefined
        : patch.dynamicToolsHot
      : prev?.dynamicToolsHot;
  let scopes = buildScopesFromArgs({
    admin: adminFlag,
    toolPrefixAllowlist: prefixes ?? undefined,
    projects: projects ?? undefined,
    defaultProject:
      defaultProject === null ? undefined : defaultProject ?? undefined,
    dynamicTools,
    dynamicToolsHot: dynamicToolsHot ?? undefined,
  });
  if (patch.admin === false && scopes) {
    delete scopes.admin;
  }
  if (patch.dynamicTools === false && scopes) {
    delete scopes.dynamicTools;
  }
  if (
    patch.projects !== undefined &&
    Array.isArray(patch.projects) &&
    patch.projects.length === 0 &&
    scopes
  ) {
    delete scopes.projects;
  }
  if (scopes && !scopesHasFields(scopes)) {
    scopes = null;
  }
  return scopes;
}

export interface AdminToolDeps {
  store: Store;
  pool: UpstreamPool;
  cfg: Config;
  auth: AuthContext;
  edgeHub?: EdgeHub | null;
  ip?: string | null;
  edgeEnabled: boolean;
}

function validateBackendWrite(
  deps: AdminToolDeps,
  transport: TransportKind,
  body: CreateBackendInput | UpdateBackendInput,
  placement = body.placement ?? { ...DEFAULT_PLACEMENT },
): string | null {
  try {
    const command = "command" in body ? body.command : undefined;
    const image = "image" in body ? body.image : undefined;
    const url = "url" in body ? body.url : undefined;
    assertBackendShape({
      transport,
      url: url as string | null | undefined,
      image: image as string | null | undefined,
      command: command as string[] | null | undefined,
    });
    const ws = deps.store.getWorkspace(deps.auth.workspaceId);
    const deviceId = placement.deviceId;
    const device = deviceId
      ? deps.store.getDevice(deps.auth.workspaceId, deviceId)
      : null;
    assertPlacementAllowed(placement, {
      transport,
      policy: ws?.policy,
      edgeEnabled: deps.edgeEnabled,
      deviceExists: Boolean(device),
      deviceBare: Boolean(device?.capabilities.bare),
      deviceSandbox: Boolean(device && device.capabilities.sandbox !== "none"),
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

/** Top-level inputSchema property names, or null when the tool is not an admin tool. */
export function adminToolPropertyNames(tool: string): ReadonlySet<string> | null {
  const found = ADMIN_META_TOOLS.find(
    (item) => item.name === tool || item.name === tool.toLowerCase(),
  );
  if (!found) return null;
  const properties = (
    found.inputSchema as { properties?: Record<string, unknown> } | undefined
  )?.properties;
  return new Set(Object.keys(properties ?? {}));
}

/**
 * MCP error text when args include a top-level key the tool schema does not
 * define. The text is a count, so a secret pasted as a key name is not logged.
 */
export function unknownAdminArgumentMessage(
  tool: string,
  args: Record<string, unknown>,
): string | null {
  const allowed = adminToolPropertyNames(tool);
  if (!allowed) return null;
  const unknown = Object.keys(args).filter((key) => !allowed.has(key));
  if (!unknown.length) return null;
  return `unknown argument (${unknown.length})`;
}

function finishAgentMint(
  deps: AdminToolDeps,
  args: Record<string, unknown>,
  audit: (action: string, detail?: Record<string, unknown>) => void,
): CallToolResult {
  const body: MintAgentRequest = {
    name: typeof args.name === "string" ? args.name : undefined,
    agentId: typeof args.agentId === "string" ? args.agentId : undefined,
    admin: args.admin === true,
    kind: typeof args.kind === "string" ? (args.kind as MintAgentRequest["kind"]) : undefined,
    projects: Array.isArray(args.projects) ? (args.projects as string[]) : undefined,
    toolPrefixAllowlist: Array.isArray(args.toolPrefixAllowlist)
      ? (args.toolPrefixAllowlist as string[])
      : undefined,
    ttlDays: typeof args.ttlDays === "number" ? args.ttlDays : undefined,
    dynamicTools: args.dynamicTools === true,
    dynamicToolsHot: Array.isArray(args.dynamicToolsHot) ? (args.dynamicToolsHot as string[]) : undefined,
    defaultProject: typeof args.defaultProject === "string" ? args.defaultProject : undefined,
  };
  try {
    const minted = mintAgentKey(deps.store, {
      workspaceId: deps.auth.workspaceId,
      createdByAgentId: deps.auth.agentId ?? null,
      body,
    });
    audit("key.create", {
      via: "mf_admin",
      keyId: minted.key.id,
      agentId: minted.agent.id,
      name: minted.agent.name,
      projects: minted.key.scopes.projects,
      toolPrefixCount: minted.key.scopes.toolPrefixAllowlist?.length ?? 0,
    });
    return textResult({
      agent: minted.agent,
      key: minted.key,
      note: "token shown once — store it securely",
    });
  } catch (err) {
    if (err instanceof MintAgentError) return textResult(err.message, true);
    throw err;
  }
}

export async function handleAdminTool(
  name: string,
  args: Record<string, unknown>,
  deps: AdminToolDeps,
): Promise<CallToolResult> {
  if (!isAdminScopes(deps.auth.scopes) && deps.auth.kind !== "admin") {
    return textResult("admin key required for " + name, true);
  }
  const unknownArg = unknownAdminArgumentMessage(name, args);
  if (unknownArg) return textResult(unknownArg, true);

  const { store, pool, cfg, auth } = deps;
  const wsId = auth.workspaceId;
  const ip = deps.ip ?? null;
  const edgeHub = deps.edgeHub ?? null;
  const catalogDir = defaultCatalogDir(process.cwd());

  const audit = (
    action: string,
    detail?: Record<string, unknown>,
    extra?: { backendSlug?: string; deviceId?: string | null },
  ) => {
    store.writeAudit({
      workspaceId: wsId,
      keyId: auth.keyId,
      action: action as never,
      backendSlug: extra?.backendSlug,
      deviceId: extra?.deviceId ?? null,
      detail: detail ?? {},
      ip,
    });
  };

  try {
    switch (name) {
      case "mf_admin_status": {
        const ws = store.getWorkspace(wsId);
        const backends = store.listBackends(wsId);
        const devices = store.listDevices(wsId);
        return textResult({
          ok: true,
          workspace: ws,
          placementModes: supportedPlacementModes({
            edgeEnabled: deps.edgeEnabled,
          }),
          backends: {
            total: backends.length,
            enabled: backends.filter((b) => b.enabled).length,
          },
          devices: {
            total: devices.length,
            online: edgeHub
              ? devices.filter((d) => edgeHub.isOnline(d.id)).length
              : 0,
          },
          keyId: auth.keyId ?? null,
          admin: true,
        });
      }

      case "mf_admin_list_backends":
        return textResult({ backends: store.listBackends(wsId) });

      case "mf_admin_get_backend": {
        const id = String(args.idOrSlug ?? "");
        const b = store.getBackendPublic(wsId, id);
        if (!b) return textResult("not found", true);
        return textResult({ backend: b });
      }

      case "mf_admin_create_backend": {
        const body = args as unknown as CreateBackendInput;
        if (!body.slug) return textResult("slug required", true);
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
            return textResult(
              err instanceof SsrfError ? err.message : "invalid url",
              true,
            );
          }
        }
        assertPlacementValue(body.placement);
        assertSandboxValue(body.sandbox);
        const placement = placementForWrite(
          body.placement ?? { ...DEFAULT_PLACEMENT },
          { ...DEFAULT_PLACEMENT },
        );
        const verr = validateBackendWrite(deps, transport, body, placement);
        if (verr) return textResult(verr, true);
        let backend;
        try {
          backend = store.createBackend(wsId, {
            ...body,
            transport,
            placement,
          });
        } catch (err) {
          return textResult(
            err instanceof Error ? err.message : String(err),
            true,
          );
        }
        audit(
          "backend.create",
          { via: "mf_admin" },
          {
            backendSlug: backend.slug,
            deviceId: backend.placement.deviceId ?? null,
          },
        );
        return textResult({ backend });
      }

      case "mf_admin_update_backend": {
        const idOrSlug = String(args.idOrSlug ?? "");
        const existing = store.getBackend(wsId, idOrSlug);
        if (!existing) return textResult("not found", true);
        const body = { ...args } as UpdateBackendInput & { idOrSlug?: string };
        delete (body as { idOrSlug?: string }).idOrSlug;
        assertPlacementValue(body.placement);
        assertSandboxValue(body.sandbox);
        if (parseEnvMode(body.envMode) === "invalid") {
          return textResult("envMode must be merge or replace", true);
        }
        if (
          args.headerMode !== undefined &&
          args.headerMode !== "merge" &&
          args.headerMode !== "replace"
        ) {
          return textResult("headerMode must be merge or replace", true);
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
            return textResult(
              err instanceof SsrfError ? err.message : "invalid url",
              true,
            );
          }
        }
        const transport = (body.transport ??
          existing.transport) as TransportKind;
        const storedPlacement = JSON.parse(
          existing.placementJson,
        ) as typeof DEFAULT_PLACEMENT;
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
        const verr = validateBackendWrite(deps, transport, merged, placement);
        if (verr) return textResult(verr, true);
        let backend;
        try {
          backend = store.updateBackend(wsId, existing.id, body);
        } catch (err) {
          return textResult(
            err instanceof Error ? err.message : String(err),
            true,
          );
        }
        if (!backend) return textResult("not found", true);
        pool.invalidate(existing.id);
        audit(
          "backend.update",
          {
            via: "mf_admin",
            ...backendUpdateAuditDetail(body, { previousUrl: existing.url }),
          },
          { backendSlug: backend.slug },
        );
        return textResult({ backend });
      }

      case "mf_admin_delete_backend": {
        const idOrSlug = String(args.idOrSlug ?? "");
        const existing = store.getBackend(wsId, idOrSlug);
        const ok = store.deleteBackend(wsId, idOrSlug);
        if (!ok) return textResult("not found", true);
        if (existing) pool.invalidate(existing.id);
        audit(
          "backend.delete",
          { via: "mf_admin" },
          { backendSlug: existing?.slug },
        );
        return textResult({ ok: true });
      }

      case "mf_admin_oauth_start": {
        const idOrSlug = String(args.idOrSlug ?? "");
        const backend = store.getBackend(wsId, idOrSlug);
        if (!backend) return textResult("not found", true);
        try {
          const { redirectUri, derived } = resolveRedirectUri({
            publicUrl: cfg.publicUrl,
            fallbackOrigin: `http://127.0.0.1:${cfg.port}`,
          });
          const started = await startOauthAuthorization({
            store,
            backend,
            redirectUri,
            allowPrivateUrls: cfg.allowPrivateUrls,
            keyId: auth.keyId,
            ip,
          });
          return textResult({
            ...started,
            redirectOrigin: derived ? "derived" : "configured",
            note: "Open authorizationUrl in a browser. The running gateway accepts the redirect.",
          });
        } catch (err) {
          return textResult(
            err instanceof Error ? err.message : String(err),
            true,
          );
        }
      }

      case "mf_admin_oauth_revoke": {
        const idOrSlug = String(args.idOrSlug ?? "");
        const backend = store.getBackend(wsId, idOrSlug);
        if (!backend) return textResult("not found", true);
        try {
          await revokeOauthGrant({
            store,
            backend,
            allowPrivateUrls: cfg.allowPrivateUrls,
            keyId: auth.keyId,
            ip,
          });
        } catch (err) {
          return textResult(
            err instanceof Error ? err.message : String(err),
            true,
          );
        }
        pool.invalidate(backend.id);
        return textResult({
          backend: store.getBackendPublic(wsId, backend.id),
        });
      }

      case "mf_admin_test_backend": {
        const idOrSlug = String(args.idOrSlug ?? "");
        const backend = store.getBackend(wsId, idOrSlug);
        if (!backend) return textResult("not found", true);
        const result = await pool.testBackend(backend);
        audit(
          "backend.test",
          { via: "mf_admin", ok: result.ok, toolCount: result.toolCount },
          { backendSlug: backend.slug },
        );
        return textResult(result, !result.ok);
      }

      case "mf_admin_list_keys":
        return textResult({ keys: store.listApiKeys(wsId) });

      case "mf_admin_create_agent":
        return finishAgentMint(deps, args, audit);

      case "mf_admin_create_key": {
        if (cfg.refuseLegacyMcpKeys) return finishAgentMint(deps, args, audit);
        const name = String(args.name ?? "default").trim() || "default";
        const scopes = buildScopesFromArgs({
          admin: args.admin === true,
          toolPrefixAllowlist: Array.isArray(args.toolPrefixAllowlist)
            ? (args.toolPrefixAllowlist as string[])
            : undefined,
          projects: Array.isArray(args.projects)
            ? (args.projects as string[])
            : undefined,
          defaultProject:
            typeof args.defaultProject === "string"
              ? args.defaultProject
              : undefined,
          dynamicTools: args.dynamicTools === true,
          dynamicToolsHot: Array.isArray(args.dynamicToolsHot)
            ? (args.dynamicToolsHot as string[])
            : undefined,
        });
        const created = store.createApiKey(wsId, name, scopes);
        audit("key.create", {
          via: "mf_admin",
          keyId: created.id,
          name: created.name,
          scopes,
        });
        return textResult({
          key: created,
          note: "token shown once — store it securely",
        });
      }

      case "mf_admin_update_key_scopes": {
        const id = String(args.id ?? "");
        const existing = store.listApiKeys(wsId).find((k) => k.id === id);
        if (!existing) return textResult("not found", true);
        const hasPatch =
          args.clear === true ||
          args.admin !== undefined ||
          args.toolPrefixAllowlist !== undefined ||
          args.projects !== undefined ||
          args.defaultProject !== undefined ||
          args.dynamicTools !== undefined ||
          args.dynamicToolsHot !== undefined;
        if (!hasPatch) {
          return textResult(
            "pass at least one scope field (dynamicTools, admin, …) or clear",
            true,
          );
        }
        const scopes =
          args.clear === true
            ? null
            : mergeApiKeyScopes(existing.scopes, {
                admin:
                  typeof args.admin === "boolean" ? args.admin : undefined,
                toolPrefixAllowlist: Array.isArray(args.toolPrefixAllowlist)
                  ? (args.toolPrefixAllowlist as string[])
                  : undefined,
                projects: Array.isArray(args.projects)
                  ? (args.projects as string[])
                  : undefined,
                defaultProject:
                  typeof args.defaultProject === "string"
                    ? args.defaultProject
                    : args.defaultProject === null
                      ? null
                      : undefined,
                dynamicTools:
                  typeof args.dynamicTools === "boolean"
                    ? args.dynamicTools
                    : undefined,
                dynamicToolsHot: Array.isArray(args.dynamicToolsHot)
                  ? (args.dynamicToolsHot as string[])
                  : undefined,
              });
        const key = store.updateApiKeyScopes(wsId, id, scopes);
        if (!key) return textResult("not found", true);
        audit("key.update", { via: "mf_admin", keyId: id, scopes });
        return textResult({ key });
      }

      case "mf_admin_revoke_key": {
        const id = String(args.id ?? "");
        if (auth.keyId && id === auth.keyId) {
          return textResult("refusing to revoke the calling key", true);
        }
        const ok = store.revokeApiKey(wsId, id);
        if (!ok) return textResult("not found", true);
        audit("key.revoke", { via: "mf_admin", keyId: id });
        return textResult({ ok: true });
      }

      case "mf_admin_list_devices": {
        const devices = store.listDevices(wsId).map((d) => ({
          ...d,
          status: edgeHub?.isOnline(d.id) ? "online" : d.status,
        }));
        return textResult({ devices });
      }

      case "mf_admin_enroll_device": {
        const caps: DeviceCapabilities = {
          sandbox: (args.sandbox as DeviceCapabilities["sandbox"]) || "docker",
          bare: Boolean(args.bare),
        };
        const enrolled = store.enrollDevice(wsId, {
          name: String(args.name ?? "edge").trim() || "edge",
          tags: Array.isArray(args.tags) ? (args.tags as string[]) : [],
          capabilities: caps,
        });
        audit("device.enroll", {
          via: "mf_admin",
          deviceId: enrolled.id,
        });
        return textResult({
          device: enrolled,
          note: "device token shown once on device.token",
        });
      }

      case "mf_admin_revoke_device": {
        const id = String(args.id ?? "");
        const ok = store.revokeDevice(wsId, id);
        if (!ok) return textResult("not found", true);
        audit("device.revoke", { via: "mf_admin", deviceId: id });
        return textResult({ ok: true });
      }

      case "mf_admin_set_policy": {
        const policy: WorkspacePolicy = {
          allowEdgeBare: Boolean(args.allowEdgeBare),
        };
        const ws = store.updateWorkspacePolicy(wsId, policy);
        if (!ws) return textResult("not found", true);
        audit("workspace.policy", { via: "mf_admin", policy: ws.policy });
        return textResult({ workspace: ws });
      }

      case "mf_admin_query_audit": {
        const out = queryCallAudit(store.db, wsId, callAuditFilterFrom(args), {
          limit: args.limit == null ? undefined : Number(args.limit),
          cursor: args.cursor == null ? undefined : Number(args.cursor),
          sort: typeof args.sort === "string" ? args.sort : undefined,
        });
        return textResult({ rows: out.rows, next_cursor: out.nextCursor });
      }

      case "mf_admin_export_audit": {
        const format = args.format === "json" ? "json" : "csv";
        const out = exportCallAudit(
          store.db,
          wsId,
          callAuditFilterFrom(args),
          format,
          args.max_rows == null ? undefined : Number(args.max_rows),
        );
        audit("audit.export", { via: "mf_admin", format, rows: out.rows, truncated: out.truncated });
        return {
          content: [
            { type: "text", text: JSON.stringify({ format, rows: out.rows, truncated: out.truncated }) },
            { type: "text", text: out.body },
          ],
        };
      }

      case "mf_admin_list_audit": {
        const num = (v: unknown) => {
          if (v == null || v === "") return undefined;
          const n = Number(v);
          return Number.isFinite(n) ? n : undefined;
        };
        const events = store.listAudit(wsId, {
          limit: num(args.limit) ?? 40,
          before: typeof args.before === "string" ? args.before : undefined,
          backendSlug: typeof args.backend_slug === "string" && args.backend_slug ? args.backend_slug : undefined,
          outcome: typeof args.outcome === "string" && args.outcome ? args.outcome : undefined,
          minLatencyMs: num(args.min_latency_ms),
          maxLatencyMs: num(args.max_latency_ms),
          minBackendLatencyMs: num(args.min_backend_latency_ms),
          maxBackendLatencyMs: num(args.max_backend_latency_ms),
          sort: typeof args.sort === "string" ? args.sort : undefined,
        });
        return textResult({ events });
      }

      case "mf_admin_catalog_search": {
        const q = String(args.q ?? "").trim();
        const limit = Math.min(Number(args.limit ?? 20), 50);
        let entries: McpGalleryEntry[] = [];
        try {
          entries = await searchRegistryLive(q || "mcp", { limit });
        } catch {
          const local = loadLocalGallery(catalogDir);
          const ql = q.toLowerCase();
          entries = local
            .filter(
              (e) =>
                !ql ||
                e.id.toLowerCase().includes(ql) ||
                (e.title ?? "").toLowerCase().includes(ql) ||
                (e.summary ?? "").toLowerCase().includes(ql),
            )
            .slice(0, limit);
        }
        return textResult({
          entries: entries.map((e) => ({
            id: e.id,
            title: e.title,
            transport: e.transport,
            endpointUrl: e.endpointUrl,
            summary: e.summary,
          })),
        });
      }

      case "mf_admin_catalog_install": {
        const id = String(args.id ?? "");
        let entry = findEntryById(catalogDir, id);
        if (!entry) {
          try {
            const live = await searchRegistryLive(id, { limit: 15 });
            entry =
              live.find((e) => e.id === id) ??
              (live.length === 1 ? live[0] : undefined);
          } catch {
            /* ignore */
          }
        }
        if (!entry) return textResult("gallery entry not found", true);
        const result = await installFromGallery(store, wsId, {
          entry,
          slug: typeof args.slug === "string" ? args.slug : undefined,
          enable: args.enable !== false,
          headers: (args.headers as Record<string, string>) ?? undefined,
          env: (args.env as Record<string, string>) ?? undefined,
          allowPrivateUrls: cfg.allowPrivateUrls,
        });
        audit(
          "catalog.install",
          {
            via: "mf_admin",
            galleryId: entry.id,
            warnings: result.warnings,
          },
          { backendSlug: result.backend.slug },
        );
        return textResult(result);
      }

      case "mf_admin_list_projects":
        return textResult({ projects: store.listProjects(wsId) });

      case "mf_admin_create_project": {
        const project = store.createProject(wsId, {
          slug: String(args.slug ?? ""),
          title: typeof args.title === "string" ? args.title : undefined,
          description:
            typeof args.description === "string" ? args.description : undefined,
          backendSlugs: Array.isArray(args.backendSlugs)
            ? (args.backendSlugs as string[])
            : [],
          isDefault: args.isDefault === true,
        });
        audit("project.create", { via: "mf_admin", slug: project.slug });
        return textResult({ project });
      }

      case "mf_admin_update_project": {
        const project = store.updateProject(wsId, String(args.idOrSlug ?? ""), {
          title: typeof args.title === "string" ? args.title : undefined,
          description:
            typeof args.description === "string" ? args.description : undefined,
          backendSlugs: Array.isArray(args.backendSlugs)
            ? (args.backendSlugs as string[])
            : undefined,
          isDefault:
            args.isDefault === undefined ? undefined : args.isDefault === true,
        });
        if (!project) return textResult("not found", true);
        audit("project.update", { via: "mf_admin", slug: project.slug });
        return textResult({ project });
      }

      case "mf_admin_delete_project": {
        const idOrSlug = String(args.idOrSlug ?? "");
        const existing = store.getProject(wsId, idOrSlug);
        const ok = store.deleteProject(wsId, idOrSlug);
        if (!ok) return textResult("not found", true);
        audit("project.delete", { via: "mf_admin", slug: existing?.slug });
        return textResult({ ok: true });
      }

      default:
        return textResult("Unknown admin tool", true);
    }
  } catch (err) {
    // Security T2.5 L-9: redact and cap; full detail stays in the server log
    return textResult(adminErrorText(name, err), true);
  }
}

/** Security T2.5 L-9: redacted, capped error text for admin tools; full (redacted) detail is logged. */
export function adminErrorText(tool: string, err: unknown): string {
  const msg = redactSecrets(err instanceof Error ? err.message : String(err));
  console.error(`[mcp-flow] admin tool ${tool} failed: ${msg}`);
  return msg.length > 300 ? `${msg.slice(0, 300)}…` : msg;
}
