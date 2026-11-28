export type PlacementMode =
  | "remote"
  | "central-sandbox"
  | "edge-sandbox"
  | "edge-bare";

export type TransportKind =
  | "streamable-http"
  | "sse"
  | "stdio"
  | "oci";

export type Affinity = "harness-local" | "pinned" | "any-online";

export interface Placement {
  mode: PlacementMode;
  deviceId?: string;
  deviceTags?: string[];
  affinity?: Affinity;
}

export interface WorkspacePolicy {
  /** Enterprise default false — host process on edge devices */
  allowEdgeBare?: boolean;
}

export const DEFAULT_WORKSPACE_POLICY: WorkspacePolicy = {
  allowEdgeBare: false,
};

export interface Workspace {
  id: string;
  name: string;
  createdAt: string;
  policy: WorkspacePolicy;
  /** Set when the bootstrap admin or a platform admin disables this workspace. */
  disabledAt?: string | null;
}

export type DeviceSandboxCap = "docker" | "podman" | "none";

export interface DeviceCapabilities {
  sandbox: DeviceSandboxCap;
  bare: boolean;
}

export type DeviceStatus = "online" | "offline";

export interface Device {
  id: string;
  workspaceId: string;
  name: string;
  tags: string[];
  capabilities: DeviceCapabilities;
  status: DeviceStatus;
  lastSeen: string | null;
  createdAt: string;
  /** Hashed device credential — never returned on public list as hash */
  tokenHash?: string;
}

export interface DevicePublic {
  id: string;
  workspaceId: string;
  name: string;
  tags: string[];
  capabilities: DeviceCapabilities;
  status: DeviceStatus;
  lastSeen: string | null;
  createdAt: string;
}

export interface DeviceEnrolled extends DevicePublic {
  /** Shown once at enrollment */
  token: string;
}

/** Optional runtime limits for central/edge sandbox */
export interface SandboxConfig {
  /** e.g. "512m" */
  memory?: string;
  /** e.g. "1.0" */
  cpus?: string;
  /** docker/podman network mode; default bridge */
  networkMode?: string;
}

/** VPN/sidecar product. `generic` is any later proxy-shaped VPN. */
export type SidecarConnectionKind = "tailscale" | "generic";

/** Where the proxy is reachable from. */
export type SidecarConnectionScope = "gateway" | "device";

export type SidecarHealth = "online" | "offline" | "unknown";

/** Operator-named egress path. Proxy URLs have no credentials. */
export interface SidecarConnectionPublic {
  id: string;
  workspaceId: string;
  slug: string;
  displayName: string;
  kind: SidecarConnectionKind;
  httpProxy: string | null;
  socksProxy: string | null;
  scope: SidecarConnectionScope;
  deviceId: string | null;
  enabled: boolean;
  /** Filled by list/probe. Store writes leave this `unknown`. */
  health: SidecarHealth;
  createdAt: string;
  updatedAt: string;
}

/** Shown on a backend. Proxy URLs stay on the connection resource. */
export interface SidecarConnectionSummary {
  id: string;
  slug: string;
  displayName: string;
  kind: SidecarConnectionKind;
  scope: SidecarConnectionScope;
}

export interface CreateSidecarInput {
  slug: string;
  displayName: string;
  kind?: SidecarConnectionKind;
  httpProxy?: string | null;
  socksProxy?: string | null;
  scope?: SidecarConnectionScope;
  deviceId?: string | null;
  enabled?: boolean;
}

export interface UpdateSidecarInput {
  displayName?: string;
  kind?: SidecarConnectionKind;
  httpProxy?: string | null;
  socksProxy?: string | null;
  scope?: SidecarConnectionScope;
  deviceId?: string | null;
  enabled?: boolean;
}

/** null/undefined scopes = full workspace tool access (non-admin) */
export interface ApiKeyScopes {
  /** Match tool names by prefix, e.g. "yh-finance__", "mf_" */
  toolPrefixAllowlist?: string[];
  /**
   * Operator key: may call mf_admin_* tools and (when dual-auth is on) /v1/* REST.
   * Only mintable by env admin token or another admin key.
   */
  admin?: boolean;
  /**
   * Project slugs this key may activate. Empty/undefined = all projects.
   */
  projects?: string[];
  /** Default project slug when no session has selected one */
  defaultProject?: string;
  /**
   * Opt-in: hide namespaced upstream tools from tools/list. The agent
   * searches with mf_list_tools, then mf_enable_tools / mf_call_tool.
   */
  dynamicTools?: boolean;
  /**
   * Prefixes always treated as enabled when dynamicTools is on
   * (e.g. "github__") — Anthropic-style hot tools.
   */
  dynamicToolsHot?: string[];
}

export function isAdminScopes(
  scopes: ApiKeyScopes | null | undefined,
): boolean {
  return Boolean(scopes?.admin);
}

/** Working-set listing / enable cap (stay under typical 200-tool harness limits). */
export const DYNAMIC_TOOLS_LIST_CAP = 32;
/** Absolute ceiling; listing/enable never exceed this. */
export const DYNAMIC_TOOLS_HARD_CAP = 128;
/**
 * mf_list_tools page size when `limit` is omitted: the full in-scope catalog
 * (names + descriptions, not schemas). Native tools/list stays at LIST_CAP.
 */
export const DYNAMIC_LIST_DEFAULT_LIMIT = 5000;
/** Hard cap per mf_list_tools call. Page with `offset` if the catalog is larger. */
export const DYNAMIC_LIST_MAX_LIMIT = 5000;

export function isDynamicTools(
  scopes: ApiKeyScopes | null | undefined,
): boolean {
  return Boolean(scopes?.dynamicTools);
}

export function scopesHasFields(
  scopes: ApiKeyScopes | null | undefined,
): boolean {
  if (!scopes) return false;
  return Boolean(
    scopes.admin ||
      scopes.dynamicTools ||
      scopes.toolPrefixAllowlist?.length ||
      scopes.projects?.length ||
      scopes.defaultProject ||
      scopes.dynamicToolsHot?.length,
  );
}

export function toolMatchesHotPrefix(
  toolName: string,
  scopes: ApiKeyScopes | null | undefined,
): boolean {
  const hot = scopes?.dynamicToolsHot;
  if (!hot?.length) return false;
  return hot.some((p) => toolName.startsWith(p));
}

/**
 * Visibility/invoke gate for namespaced tools when dynamicTools is on.
 * Meta tools always pass. When the flag is off, every in-scope tool is enabled.
 */
export function toolEnabledInWorkingSet(
  toolName: string,
  working: ReadonlySet<string>,
  scopes: ApiKeyScopes | null | undefined,
): boolean {
  if (/^mf_/i.test(toolName)) return true;
  if (!isDynamicTools(scopes)) return true;
  if (working.has(toolName)) return true;
  return toolMatchesHotPrefix(toolName, scopes);
}

export function dynamicToolsCap(): number {
  return Math.min(DYNAMIC_TOOLS_LIST_CAP, DYNAMIC_TOOLS_HARD_CAP);
}

export function clampToolSearchLimit(raw: unknown): number {
  if (raw == null || raw === "" || raw === true || raw === "all") {
    return DYNAMIC_LIST_MAX_LIMIT;
  }
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 1) return DYNAMIC_LIST_MAX_LIMIT;
  return Math.min(Math.floor(n), DYNAMIC_LIST_MAX_LIMIT);
}

export function clampToolSearchOffset(raw: unknown): number {
  const n = Number(raw ?? 0);
  if (!Number.isFinite(n) || n < 0) return 0;
  return Math.min(Math.floor(n), 1_000_000);
}

/** Named collection of backends for multi-project tool views */
export interface Project {
  id: string;
  workspaceId: string;
  slug: string;
  title: string;
  description: string | null;
  /** Backend slugs included in this project */
  backendSlugs: string[];
  /** Extra tool prefixes (optional fine filter) */
  toolPrefixAllowlist: string[] | null;
  isDefault: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface CreateProjectInput {
  slug: string;
  title?: string;
  description?: string | null;
  backendSlugs?: string[];
  toolPrefixAllowlist?: string[] | null;
  isDefault?: boolean;
}

export interface UpdateProjectInput {
  /** Lowercase slug. The default project's slug stays `default`. */
  slug?: string;
  title?: string;
  description?: string | null;
  backendSlugs?: string[];
  toolPrefixAllowlist?: string[] | null;
  isDefault?: boolean;
}

/** Short-lived project session (mf_sess_*) */
export interface ProjectSessionPublic {
  id: string;
  keyId: string;
  projectId: string;
  projectSlug: string;
  expiresAt: string;
  createdAt: string;
}

export interface ProjectSessionCreated extends ProjectSessionPublic {
  /** Shown once */
  token: string;
}

export interface ApiKeyRecord {
  id: string;
  workspaceId: string;
  name: string;
  tokenHash: string;
  prefix: string;
  scopes: ApiKeyScopes | null;
  createdAt: string;
  revokedAt: string | null;
}

export interface ApiKeyPublic {
  id: string;
  workspaceId: string;
  name: string;
  prefix: string;
  scopes: ApiKeyScopes | null;
  createdAt: string;
  revokedAt: string | null;
}

export interface ApiKeyCreated extends ApiKeyPublic {
  /** Shown once at creation — never stored plaintext */
  token: string;
}

export interface BackendRecord {
  id: string;
  workspaceId: string;
  slug: string;
  title: string;
  transport: TransportKind;
  url: string | null;
  image: string | null;
  commandJson: string | null;
  headersEnc: string | null;
  envEnc: string | null;
  enabled: boolean;
  toolAllowlistJson: string | null;
  placementJson: string;
  sandboxJson: string | null;
  /** Selected sidecar connection, or null for the normal network path. */
  connectionId: string | null;
  createdAt: string;
  updatedAt: string;
}

/** Shown on backend list/get. Never includes tokens or a client secret. */
export type OauthAuthStatus = "connected" | "expiring" | "needs_reauth";

export interface BackendAuthPublic {
  type: "static" | "oauth";
  status?: OauthAuthStatus;
  clientId?: string | null;
  /** True when a client secret is sealed — the secret is never returned */
  hasClientSecret?: boolean;
  scope?: string | null;
  issuer?: string | null;
  redirectUri?: string | null;
  expiresAt?: string | null;
  /** Sanitized status text. Never a token, verifier, or client secret. */
  lastError?: string | null;
  /**
   * Device-code login in progress (RFC 8628). The device code itself stays sealed.
   * Shown so an admin can finish consent on a provider that rejects the public redirect.
   */
  device?: {
    userCode: string;
    verificationUri: string;
    verificationUriComplete: string | null;
    expiresAt: string;
  } | null;
}

export interface BackendOauthInput {
  type: "oauth";
  clientId?: string;
  clientSecret?: string;
  /** Space-joined when stored. Omit to let discovery choose scopes. */
  scopes?: string[];
}

export interface BackendPublic {
  id: string;
  workspaceId: string;
  slug: string;
  title: string;
  transport: TransportKind;
  url: string | null;
  image: string | null;
  command: string[] | null;
  /** True when sealed headers exist — values never returned */
  hasHeaders: boolean;
  /** Sealed header names. Values are never returned. */
  headerNames: string[];
  /** True when sealed env exists — values never returned */
  hasEnv: boolean;
  /** Sealed env names. Values are never returned. */
  envKeys: string[];
  enabled: boolean;
  toolAllowlist: string[] | null;
  placement: Placement;
  sandbox: SandboxConfig | null;
  /** Null means this backend uses the normal network path. */
  connectionId: string | null;
  /** Display fields for the selected connection. Null when none is selected. */
  connection: SidecarConnectionSummary | null;
  /** Static headers, or an OAuth grant. Secret values are never included. */
  auth: BackendAuthPublic;
  createdAt: string;
  updatedAt: string;
}

export interface CreateBackendInput {
  slug: string;
  title?: string;
  transport?: TransportKind;
  url?: string;
  image?: string;
  command?: string[];
  headers?: Record<string, string>;
  /**
   * Convenience for remote HTTP MCP: sealed as Authorization (replaces
   * headers.Authorization if both are sent). Raw tokens get a Bearer prefix.
   */
  apiKey?: string;
  /**
   * OAuth 2.1 authorization-code for a remote HTTP/SSE backend.
   * Mutually exclusive with apiKey and an Authorization header.
   */
  auth?: BackendOauthInput;
  env?: Record<string, string>;
  enabled?: boolean;
  toolAllowlist?: string[];
  placement?: Placement;
  sandbox?: SandboxConfig | null;
  /**
   * Sidecar connection id or slug. Omit to leave unset on create.
   * Null or "" keeps the normal network path.
   */
  connectionId?: string | null;
}

export interface UpdateBackendInput {
  /** Tool prefix (`slug__tool`). Project membership and policy backend matches follow. */
  slug?: string;
  title?: string;
  transport?: TransportKind;
  /**
   * Upstream URL. Changing scheme, host, or port drops sealed headers, the
   * stored apiKey, and OAuth tokens unless this update supplies new headers
   * or a new apiKey. OAuth tokens are always dropped on an origin change.
   */
  url?: string | null;
  image?: string | null;
  command?: string[] | null;
  /**
   * Header patch. Default `headerMode` is `merge`: non-blank values set that
   * header and every other header stays sealed, including Authorization.
   * `null` deletes one header. Blank keeps it. `headerMode: "replace"` swaps
   * the map. `headers: null` clears every header.
   */
  headers?: Record<string, string | null> | null;
  /** `merge` (default) or `replace`. */
  headerMode?: "merge" | "replace";
  /** Merge into Authorization (Bearer prefixed). Does not clear other headers. A blank value keeps the sealed key. */
  apiKey?: string | null;
  /**
   * Env patch. Default `envMode` is `merge`: non-empty values set that key and
   * every other key stays sealed. `null` deletes one key. `""` keeps it.
   * `envMode: "replace"` swaps the whole map. `env: null` clears every key.
   * Values are write-only and are never returned.
   */
  env?: Record<string, string | null> | null;
  /** `merge` (default) or `replace`. */
  envMode?: "merge" | "replace";
  /** Env names to delete. Ignored when `env` is null or `envMode` is `replace`. */
  unsetEnv?: string[];
  /** `oauth` configures a grant. `static` drops it and keeps header auth. */
  auth?: BackendOauthInput | { type: "static" };
  enabled?: boolean;
  toolAllowlist?: string[] | null;
  placement?: Placement;
  sandbox?: SandboxConfig | null;
  /**
   * Sidecar connection id or slug. Null clears it (normal network path).
   * Omit to leave the current selection unchanged.
   */
  connectionId?: string | null;
}

export interface AuthContext {
  kind: "admin" | "api_key" | "project_session";
  workspaceId: string;
  keyId?: string;
  keyName?: string;
  scopes?: ApiKeyScopes | null;
  /** Active project when bound via session token or MCP session sticky */
  projectId?: string | null;
  projectSlug?: string | null;
  /** MCP transport session id when present */
  mcpSessionId?: string | null;
  /** Project session row id when auth is mf_sess_* */
  projectSessionId?: string | null;
  /** T1.3: resolved agent (null/undefined for legacy keys) */
  agentId?: string | null;
  agentName?: string | null;
  agentOwner?: string | null;
  agentKind?: string | null;
  keyPrefix?: string | null;
  keyExpiresAt?: string | null;
  /** key.projects ∩ agent.projects (project slugs) */
  effectiveProjects?: string[] | null;
}

export type AuditAction =
  | "tools/call"
  | "tools/list"
  | "backend.create"
  | "backend.update"
  | "backend.delete"
  | "backend.test"
  | "key.create"
  | "key.revoke"
  | "key.update"
  | "catalog.install"
  | "catalog.sync"
  | "device.enroll"
  | "device.revoke"
  | "device.connect"
  | "bare_exec"
  | "workspace.policy"
  | "project.create"
  | "project.update"
  | "project.delete"
  | "project.use"
  | "authz.pending"
  | "authz.approve"
  | "authz.deny"
  | "authz.timeout"
  | "oauth.authorize"
  | "oauth.reauth"
  | "oauth.refresh_failure"
  | "oauth.revoke"
  | "connection.create"
  | "connection.update"
  | "connection.delete";

export type AuditOutcome = "ok" | "error" | "timeout" | "denied";
export type AuditSort = "ts_desc" | "latency_desc" | "backend_latency_desc";

export interface AuditListOptions {
  limit?: number;
  before?: string;
  backendSlug?: string;
  outcome?: AuditOutcome | string;
  minLatencyMs?: number;
  maxLatencyMs?: number;
  minBackendLatencyMs?: number;
  maxBackendLatencyMs?: number;
  sort?: AuditSort | string;
}

export interface AuditEvent {
  id: string;
  ts: string;
  workspaceId: string;
  /** Actor that performed the action (`audit_events.key_id`). */
  keyId: string | null;
  /** Joined from `api_keys` at list time; null if env/system or key missing. */
  keyName: string | null;
  /** Joined token prefix (e.g. `mf_ab12`); never the secret. */
  keyPrefix: string | null;
  action: AuditAction | string;
  backendSlug: string | null;
  tool: string | null;
  placement: string | null;
  deviceId: string | null;
  /** Total gateway latency in ms (client receipt to response); null for legacy/non-request events. */
  gatewayLatencyMs: number | null;
  /** Backend MCP server latency in ms (request sent to response/error/timeout); null when no backend call ran. */
  backendLatencyMs: number | null;
  /** Request outcome (`ok`, `error`, `timeout`, `denied`), or null for legacy/admin events. */
  outcome: AuditOutcome | null;
  detail: Record<string, unknown> | null;
  ip: string | null;
}

export const DEFAULT_PLACEMENT: Placement = { mode: "remote" };

/** Always allowed even when scopes restrict tools */
export const ALWAYS_ALLOWED_META_TOOLS = new Set([
  "mf_status",
  "mf_list_projects",
  "mf_use_project",
  "mf_current_project",
  "mf_list_backends",
  "mf_list_tools",
  "mf_get_tool_schema",
  "mf_enable_tools",
  "mf_disable_tools",
  "mf_call_tool",
]);

export function toolAllowedByScopes(
  toolName: string,
  scopes: ApiKeyScopes | null | undefined,
): boolean {
  // Admin tools only for operator keys. Secret writes are admin-class (human admin in the store).
  if (/^mf_admin_/i.test(toolName) || /^mf_secret_(create|rotate|delete|list)$/i.test(toolName)) {
    return isAdminScopes(scopes);
  }
  // Env tools and project secret tools are authorized internally, but a key with a
  // toolPrefixAllowlist must still name them (or a matching prefix such as "mf_env_",
  // "mf_secret_file_", or "mf_project_secret_") to call them. mf_secret_resync is
  // named on its own. Keys with no allowlist already pass below.
  if (ALWAYS_ALLOWED_META_TOOLS.has(toolName)) return true;
  if (!scopes?.toolPrefixAllowlist?.length) return true;
  // Admin keys may still use other mf_* metas when prefixes are set
  if (isAdminScopes(scopes) && /^mf_/i.test(toolName)) return true;
  return scopes.toolPrefixAllowlist.some((p) => toolName.startsWith(p));
}

/**
 * Filter upstream tools by active project (backend membership).
 * Meta tools (mf_*) always pass here — scopes handle admin.
 */
export function toolAllowedByProject(
  toolName: string,
  project: Project | null | undefined,
  /** The workspace's backend slugs (QA v5.6 check 6); defaults to the project's own. */
  workspaceSlugs?: Iterable<string>,
): boolean {
  if (/^mf_/i.test(toolName)) return true;
  if (!project) return true;
  const slug = splitQualifiedToolName(toolName, workspaceSlugs ?? project.backendSlugs)?.slug ?? "";
  if (!project.backendSlugs.length) return false;
  if (!project.backendSlugs.includes(slug)) return false;
  if (project.toolPrefixAllowlist?.length) {
    return project.toolPrefixAllowlist.some((p) => toolName.startsWith(p));
  }
  return true;
}

/** Whether a key may activate a project slug */
export function keyMayUseProject(
  scopes: ApiKeyScopes | null | undefined,
  projectSlug: string,
): boolean {
  if (isAdminScopes(scopes)) return true;
  const allowed = scopes?.projects;
  if (!allowed?.length) return true;
  return allowed.includes(projectSlug);
}

export function resolveDefaultProjectSlug(
  scopes: ApiKeyScopes | null | undefined,
  workspaceDefaultSlug: string | null,
): string | null {
  if (scopes?.defaultProject) return scopes.defaultProject;
  return workspaceDefaultSlug;
}

/**
 * QA v5.6 check 6: "__" separates backend slug and tool name, and slugs created before that rule
 * may contain "__" themselves (backends "a" and "a__b"). A qualified name resolves to the LONGEST
 * known slug it starts with (followed by "__" and a non-empty tool name), so "a__b__echo" is backend
 * "a__b", tool "echo", never backend "a", tool "b__echo". Without a slug list (or no slug matches)
 * the first "__" splits, as before.
 */
export function splitQualifiedToolName(
  name: string,
  slugs?: Iterable<string>,
): { slug: string; tool: string } | null {
  if (slugs) {
    let best = "";
    for (const s of slugs) {
      if (s && s.length > best.length && name.length > s.length + 2 && name.startsWith(`${s}__`)) best = s;
    }
    if (best) return { slug: best, tool: name.slice(best.length + 2) };
  }
  const idx = name.indexOf("__");
  if (idx <= 0) return null;
  return { slug: name.slice(0, idx), tool: name.slice(idx + 2) };
}

/** Slug pairs where one is a "__"-prefix of the other ("a", "a__b"): the shorter one's tools named "b__*" are shadowed. */
export function overlappingSlugs(slugs: Iterable<string>): Array<[shorter: string, longer: string]> {
  const all = [...new Set(slugs)].sort();
  const out: Array<[string, string]> = [];
  for (const a of all) for (const b of all) if (a !== b && b.startsWith(`${a}__`)) out.push([a, b]);
  return out;
}

/**
 * Startup warnings for legacy backend slugs (QA v5.6 check 6): every slug pair where one is a
 * "__"-prefix of the other. Slugs are validated identifiers, so naming them is safe.
 */
export function slugClashWarnings(slugs: Iterable<string>): string[] {
  return overlappingSlugs(slugs).map(
    ([a, b]) =>
      `[mcp-flow] WARNING backend slugs "${a}" and "${b}" clash ("__" separates backend and tool): ` +
      `names starting "${b}__" resolve to the longer slug "${b}", so tools of "${a}" named ` +
      `"${b.slice(a.length + 2)}__*" are not listed or callable. Rename one of these backends.`,
  );
}

