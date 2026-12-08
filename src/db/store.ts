import { DatabaseSync } from "node:sqlite";
import webpush from "web-push";
import {
  deriveMasterKey,
  hashToken,
  mintApiToken,
  mintSessionToken,
  newId,
  seal,
  unseal,
  safeEqualStr,
} from "../crypto.js";
import type {
  ApiKeyCreated,
  ApiKeyPublic,
  ApiKeyRecord,
  ApiKeyScopes,
  AuditAction,
  AuditEvent,
  AuditListOptions,
  AuditOutcome,
  BackendPublic,
  BackendRecord,
  CreateBackendInput,
  CreateProjectInput,
  DeviceCapabilities,
  DeviceEnrolled,
  DevicePublic,
  Placement,
  Project,
  ProjectSessionCreated,
  SandboxConfig,
  UpdateBackendInput,
  UpdateProjectInput,
  Workspace,
  WorkspacePolicy,
} from "../types.js";
import {
  EXACT_ADMIN_TOOL_NAMES,
  redactAdminToolAuditArgs,
} from "../audit/redact-admin-args.js";
import { redactSecrets, sanitizeForAudit } from "../audit/sanitize.js";
import { applyEnvPatch } from "./env-patch.js";
import { applyConnectionPragmas, runMigrations } from "./migrations/index.js";
import { AgentDirectory } from "../identity/agents.js";
import { ensureBootKeyring, loadPolicyKeys } from "../crypto/keyring.js";
import { FileKekProvider, type KekProvider } from "../crypto/kek.js";
import { SecretDirectory } from "../secrets/directory.js";
import { EnvGrantDirectory } from "../secrets/env-grants.js";
import { EnvTemplateDirectory } from "../secrets/env-templates.js";
import { FileTemplateDirectory } from "../secrets/file-templates.js";
import { ProjectSecretDirectory } from "../secrets/project-scope.js";
import { parseProtectedTargets, type ProtectedTargets } from "../secrets/protected.js";
import { verifyAutoVacuumOnStartup } from "../secrets/purge.js";
import { containsSecretRef, LegacySecretRefError } from "../audit/secret-ref.js";
import { type PolicyKeys } from "../identity/dev-keys.js";
import { PolicyEnforcer } from "../policy/enforcer.js";
import {
  applyHeaderPatch,
  compactEnvRecord,
  pickKnownKeys,
  placementForWrite,
  PLACEMENT_KEYS,
  SANDBOX_KEYS,
  validateCreateSecrets,
  validateUpdateSecrets,
} from "./secret-input.js";
import {
  compactSecretRecord,
  normalizeUpstreamHeaders,
  withAuthorizationToken,
} from "../headers.js";
import { assertOauthBackendConfig } from "../oauth/policy.js";
import {
  authPublicByWorkspace,
  authPublicForBackend,
  clearOauthTokens,
  deleteOauthBackend,
  getOauthRow,
  insertOauthBackend,
  upsertOauthSettings,
} from "./oauth-store.js";
import { urlOriginChanged } from "./url-origin.js";
import {
  authzMatchHasConstraint,
  clampAuthzTtl,
  parseAuthzRequirement,
  type Approval,
  type ApprovalStatus,
  type AuthzMatch,
  type AuthzRequirement,
  type AuthzRule,
  type CreateAuthzRuleInput,
  type UpdateAuthzRuleInput,
} from "../authz/types.js";
import { normalizeMatch } from "../authz/match.js";
import { mintDecideToken, hashDecideToken } from "../authz/decide-token.js";
import {
  DEFAULT_PLACEMENT,
  DEFAULT_WORKSPACE_POLICY,
  type SidecarConnectionPublic,
  type CreateSidecarInput,
  type UpdateSidecarInput,
} from "../types.js";
import {
  assertConnectionForPlacement,
  createSidecar,
  deleteSidecar,
  egressForBackend,
  getSidecar,
  listSidecars,
  resolveConnectionId,
  seedSidecarConnections,
  sidecarSummary,
  updateSidecar,
  type SidecarSeedResult,
} from "./sidecars.js";
import type { EgressProxy } from "../egress/sidecar.js";

function sealSecretMap(
  masterKey: Buffer,
  rec: Record<string, string> | null | undefined,
  kind: "headers" | "env" = "env",
): string | null {
  const compact =
    kind === "headers"
      ? normalizeUpstreamHeaders(rec)
      : compactEnvRecord(rec ?? undefined);
  return compact ? seal(masterKey, compact) : null;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS workspaces (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  policy_json TEXT
);

CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id),
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  prefix TEXT NOT NULL,
  scopes_json TEXT,
  created_at TEXT NOT NULL,
  revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS backends (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id),
  slug TEXT NOT NULL,
  title TEXT NOT NULL,
  transport TEXT NOT NULL,
  url TEXT,
  image TEXT,
  command_json TEXT,
  headers_enc TEXT,
  env_enc TEXT,
  enabled INTEGER NOT NULL DEFAULT 0,
  tool_allowlist_json TEXT,
  placement_json TEXT NOT NULL,
  sandbox_json TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(workspace_id, slug)
);

CREATE TABLE IF NOT EXISTS audit_events (
  id TEXT PRIMARY KEY,
  ts TEXT NOT NULL,
  workspace_id TEXT NOT NULL,
  key_id TEXT,
  action TEXT NOT NULL,
  backend_slug TEXT,
  tool TEXT,
  placement TEXT,
  device_id TEXT,
  gateway_latency_ms INTEGER CHECK (gateway_latency_ms IS NULL OR gateway_latency_ms >= 0),
  backend_latency_ms INTEGER CHECK (backend_latency_ms IS NULL OR backend_latency_ms >= 0),
  outcome TEXT CHECK (outcome IS NULL OR outcome IN ('ok', 'error', 'timeout', 'denied')),
  detail_json TEXT,
  detail_enc TEXT,
  ip TEXT
);

CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id),
  name TEXT NOT NULL,
  tags_json TEXT NOT NULL DEFAULT '[]',
  capabilities_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'offline',
  last_seen TEXT,
  token_hash TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id),
  slug TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT,
  backend_slugs_json TEXT NOT NULL DEFAULT '[]',
  tool_prefix_json TEXT,
  is_default INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(workspace_id, slug)
);

CREATE TABLE IF NOT EXISTS project_sessions (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  key_id TEXT NOT NULL,
  project_id TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  prefix TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS authz_rules (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  priority INTEGER NOT NULL DEFAULT 0,
  match_json TEXT NOT NULL,
  requirement TEXT NOT NULL,
  ttl_seconds INTEGER NOT NULL,
  mfa_reuse_seconds INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  key_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  arguments_json TEXT,
  backend_slug TEXT,
  status TEXT NOT NULL,
  requirement TEXT NOT NULL,
  mfa_satisfied_at TEXT,
  decided_by_key_id TEXT,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  decided_at TEXT,
  decide_token_hash TEXT
);

CREATE TABLE IF NOT EXISTS operator_mfa (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  operator_key_id TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'totp',
  secret_enc TEXT NOT NULL,
  enrolled_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(workspace_id, operator_key_id)
);

CREATE TABLE IF NOT EXISTS push_vapid (
  workspace_id TEXT PRIMARY KEY,
  public_key TEXT NOT NULL,
  private_enc TEXT NOT NULL,
  subject TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS push_subscriptions (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  operator_key_id TEXT NOT NULL DEFAULT '',
  endpoint TEXT NOT NULL,
  p256dh TEXT NOT NULL,
  auth TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(endpoint)
);

CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(token_hash);
CREATE INDEX IF NOT EXISTS idx_backends_ws ON backends(workspace_id);
CREATE INDEX IF NOT EXISTS idx_audit_ws_ts ON audit_events(workspace_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_devices_ws ON devices(workspace_id);
CREATE INDEX IF NOT EXISTS idx_devices_token ON devices(token_hash);
CREATE INDEX IF NOT EXISTS idx_projects_ws ON projects(workspace_id);
CREATE INDEX IF NOT EXISTS idx_project_sessions_hash ON project_sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_authz_rules_ws ON authz_rules(workspace_id);
CREATE INDEX IF NOT EXISTS idx_approvals_ws_status ON approvals(workspace_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_operator_mfa_ws ON operator_mfa(workspace_id, operator_key_id);
CREATE INDEX IF NOT EXISTS idx_push_subs_ws ON push_subscriptions(workspace_id);

CREATE TABLE IF NOT EXISTS backend_oauth (
  backend_id TEXT PRIMARY KEY REFERENCES backends(id) ON DELETE CASCADE,
  status TEXT NOT NULL,
  client_id TEXT,
  scope TEXT,
  issuer TEXT,
  redirect_uri TEXT NOT NULL DEFAULT '',
  token_expires_at TEXT,
  pending_state_hash TEXT,
  pending_expires_at TEXT,
  last_error TEXT,
  secrets_enc TEXT,
  updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_backend_oauth_state
  ON backend_oauth(pending_state_hash)
  WHERE pending_state_hash IS NOT NULL;

CREATE TABLE IF NOT EXISTS oauth_clients (
  id TEXT PRIMARY KEY,
  workspace_id TEXT,
  name TEXT NOT NULL,
  secret_hash TEXT,
  redirect_uris_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS oauth_codes (
  code_hash TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  scope TEXT NOT NULL,
  scopes_json TEXT,
  expires_at TEXT NOT NULL,
  used_at TEXT
);

CREATE TABLE IF NOT EXISTS oauth_grants (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  name TEXT NOT NULL,
  access_hash TEXT NOT NULL UNIQUE,
  refresh_hash TEXT UNIQUE,
  access_prefix TEXT NOT NULL,
  scope TEXT NOT NULL,
  scopes_json TEXT,
  expires_at TEXT NOT NULL,
  refresh_expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_oauth_grants_ws ON oauth_grants(workspace_id, created_at DESC);
`;

function nowIso(): string {
  return new Date().toISOString();
}

function parseScopes(raw: unknown): ApiKeyScopes | null {
  if (raw == null || raw === "") return null;
  try {
    const s = JSON.parse(String(raw)) as ApiKeyScopes;
    if (!s || typeof s !== "object") return null;
    if (s.toolPrefixAllowlist && !Array.isArray(s.toolPrefixAllowlist)) {
      return null;
    }
    const out: ApiKeyScopes = {};
    if (Array.isArray(s.toolPrefixAllowlist) && s.toolPrefixAllowlist.length) {
      out.toolPrefixAllowlist = s.toolPrefixAllowlist.map(String);
    }
    if (s.admin === true) out.admin = true;
    if (Array.isArray(s.projects) && s.projects.length) {
      out.projects = s.projects.map(String);
    }
    if (typeof s.defaultProject === "string" && s.defaultProject.trim()) {
      out.defaultProject = s.defaultProject.trim();
    }
    if (s.dynamicTools === true) out.dynamicTools = true;
    if (Array.isArray(s.dynamicToolsHot) && s.dynamicToolsHot.length) {
      out.dynamicToolsHot = s.dynamicToolsHot.map(String).filter(Boolean);
    }
    if (
      !out.toolPrefixAllowlist &&
      !out.admin &&
      !out.projects &&
      !out.defaultProject &&
      !out.dynamicTools &&
      !out.dynamicToolsHot?.length
    ) {
      return null;
    }
    return out;
  } catch {
    return null;
  }
}

function rowProject(r: Record<string, unknown>): Project {
  let backendSlugs: string[] = [];
  try {
    const raw = r.backend_slugs_json;
    backendSlugs = raw ? (JSON.parse(String(raw)) as string[]) : [];
  } catch {
    backendSlugs = [];
  }
  let toolPrefixAllowlist: string[] | null = null;
  try {
    const raw = r.tool_prefix_json;
    if (raw != null && raw !== "") {
      const p = JSON.parse(String(raw)) as string[];
      if (Array.isArray(p) && p.length) toolPrefixAllowlist = p.map(String);
    }
  } catch {
    toolPrefixAllowlist = null;
  }
  return {
    id: String(r.id),
    workspaceId: String(r.workspace_id),
    slug: String(r.slug),
    title: String(r.title),
    description: r.description == null ? null : String(r.description),
    backendSlugs,
    toolPrefixAllowlist,
    isDefault: Boolean(r.is_default),
    createdAt: String(r.created_at),
    updatedAt: String(r.updated_at),
  };
}

function rowKey(r: Record<string, unknown>): ApiKeyRecord {
  return {
    id: String(r.id),
    workspaceId: String(r.workspace_id),
    name: String(r.name),
    tokenHash: String(r.token_hash),
    prefix: String(r.prefix),
    scopes: parseScopes(r.scopes_json),
    createdAt: String(r.created_at),
    revokedAt: r.revoked_at == null ? null : String(r.revoked_at),
  };
}

function parsePolicy(raw: unknown): WorkspacePolicy {
  if (raw == null || raw === "") return { ...DEFAULT_WORKSPACE_POLICY };
  try {
    const p = JSON.parse(String(raw)) as WorkspacePolicy;
    if (!p || typeof p !== "object") return { ...DEFAULT_WORKSPACE_POLICY };
    return {
      allowEdgeBare: Boolean(p.allowEdgeBare),
    };
  } catch {
    return { ...DEFAULT_WORKSPACE_POLICY };
  }
}

function parseSandbox(raw: unknown): SandboxConfig | null {
  if (raw == null || raw === "") return null;
  try {
    const picked = pickKnownKeys(JSON.parse(String(raw)), SANDBOX_KEYS);
    if (!picked || !Object.keys(picked).length) return null;
    return picked as SandboxConfig;
  } catch {
    return null;
  }
}

function rowBackend(r: Record<string, unknown>): BackendRecord {
  return {
    id: String(r.id),
    workspaceId: String(r.workspace_id),
    slug: String(r.slug),
    title: String(r.title),
    transport: r.transport as BackendRecord["transport"],
    url: r.url == null ? null : String(r.url),
    image: r.image == null ? null : String(r.image),
    commandJson: r.command_json == null ? null : String(r.command_json),
    headersEnc: r.headers_enc == null ? null : String(r.headers_enc),
    envEnc: r.env_enc == null ? null : String(r.env_enc),
    enabled: Boolean(r.enabled),
    toolAllowlistJson:
      r.tool_allowlist_json == null ? null : String(r.tool_allowlist_json),
    placementJson: String(r.placement_json),
    sandboxJson: r.sandbox_json == null ? null : String(r.sandbox_json),
    connectionId:
      r.connection_id == null || r.connection_id === "" ? null : String(r.connection_id),
    createdAt: String(r.created_at),
    updatedAt: String(r.updated_at),
  };
}

function rowWorkspace(r: Record<string, unknown>): Workspace {
  return {
    id: String(r.id),
    name: String(r.name),
    createdAt: String(r.created_at),
    policy: parsePolicy(r.policy_json),
    disabledAt: r.disabled_at == null || r.disabled_at === "" ? null : String(r.disabled_at),
  };
}

function rowDevice(r: Record<string, unknown>): DevicePublic {
  let tags: string[] = [];
  try {
    tags = JSON.parse(String(r.tags_json ?? "[]")) as string[];
  } catch {
    tags = [];
  }
  let capabilities: DeviceCapabilities = { sandbox: "none", bare: false };
  try {
    capabilities = JSON.parse(
      String(r.capabilities_json),
    ) as DeviceCapabilities;
  } catch {
    /* default */
  }
  return {
    id: String(r.id),
    workspaceId: String(r.workspace_id),
    name: String(r.name),
    tags,
    capabilities,
    status: r.status === "online" ? "online" : "offline",
    lastSeen: r.last_seen == null ? null : String(r.last_seen),
    createdAt: String(r.created_at),
  };
}

function nullableStr(v: unknown): string | null {
  if (v == null || v === "") return null;
  return String(v);
}

function parseAuditJson(raw: unknown): Record<string, unknown> | null {
  if (raw == null || raw === "") return null;
  try {
    const value = JSON.parse(String(raw)) as unknown;
    if (value && typeof value === "object" && !Array.isArray(value)) {
      return value as Record<string, unknown>;
    }
  } catch {
    return null;
  }
  return null;
}

/** Portal view of an audit row. The sealed original wins; older rows stay on the redacted copy. */
function revealAuditDetail(
  masterKey: Buffer,
  r: Record<string, unknown>,
): Record<string, unknown> | null {
  const enc = r.detail_enc;
  if (typeof enc === "string" && enc) {
    try {
      const value = unseal<unknown>(masterKey, enc);
      if (value && typeof value === "object" && !Array.isArray(value)) {
        return value as Record<string, unknown>;
      }
    } catch {
      /* wrong key or a corrupt blob: show the redacted copy */
    }
  }
  return parseAuditJson(r.detail_json);
}

const AUDIT_OUTCOMES = new Set<AuditOutcome>(["ok", "error", "timeout", "denied"]);

function auditLatencyMs(v: unknown): number | null {
  if (typeof v !== "number" || !Number.isFinite(v)) return null;
  return Math.max(0, Math.round(v));
}

function auditOutcome(v: unknown): AuditOutcome | null {
  if (typeof v !== "string") return null;
  return AUDIT_OUTCOMES.has(v as AuditOutcome) ? (v as AuditOutcome) : null;
}

function mapAuditRow(
  r: Record<string, unknown>,
  masterKey: Buffer,
): AuditEvent {
  return {
    id: String(r.id),
    ts: String(r.ts),
    workspaceId: String(r.workspace_id),
    keyId: r.key_id == null ? null : String(r.key_id),
    keyName: nullableStr(r.key_name),
    keyPrefix: nullableStr(r.key_prefix),
    action: String(r.action),
    backendSlug: r.backend_slug == null ? null : String(r.backend_slug),
    tool: r.tool == null ? null : String(r.tool),
    placement: r.placement == null ? null : String(r.placement),
    deviceId: r.device_id == null ? null : String(r.device_id),
    gatewayLatencyMs: r.gateway_latency_ms == null ? null : Number(r.gateway_latency_ms),
    backendLatencyMs: r.backend_latency_ms == null ? null : Number(r.backend_latency_ms),
    outcome: auditOutcome(r.outcome),
    detail: revealAuditDetail(masterKey, r),
    ip: r.ip == null ? null : String(r.ip),
  };
}

function clampPriority(raw: unknown, fallback = 0): number {
  const n = Number(raw ?? fallback);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(1000, Math.max(-1000, Math.floor(n)));
}

function clampMfaReuse(raw: unknown): number {
  const n = Number(raw ?? 0);
  if (!Number.isFinite(n) || n < 0) return 0;
  return Math.min(3600, Math.floor(n));
}

function rowAuthzRule(r: Record<string, unknown>): AuthzRule {
  let match: AuthzMatch = {};
  try {
    match = normalizeMatch(
      r.match_json ? JSON.parse(String(r.match_json)) : {},
    );
  } catch {
    match = {};
  }
  const requirement =
    parseAuthzRequirement(r.requirement) ?? "notify_approve";
  return {
    id: String(r.id),
    workspaceId: String(r.workspace_id),
    name: String(r.name),
    enabled: Boolean(r.enabled),
    priority: Number(r.priority) || 0,
    match,
    requirement,
    ttlSeconds: clampAuthzTtl(r.ttl_seconds),
    mfaReuseSeconds: clampMfaReuse(r.mfa_reuse_seconds),
    createdAt: String(r.created_at),
    updatedAt: String(r.updated_at),
  };
}

/**
 * audit_events identifier columns (action, tool, placement, device_id): embedded
 * secrets redacted, control characters replaced, length capped. They are not covered by the
 * detail sanitizer and can carry caller-supplied text (a tool name like "x?token=...").
 */
function auditIdent(v: string | null | undefined, max = 256): string | null {
  if (v == null) return null;
  const raw = String(v);
  if (EXACT_ADMIN_TOOL_NAMES.has(raw) && raw.length <= max) return raw;
  const s = redactSecrets(raw.slice(0, max * 4)).replace(/[\u0000-\u001f\u007f]/g, "?");
  return s.length > max ? `${s.slice(0, max)}…` : s;
}

/**
 * audit_events.key_id: an API key id (key_ + lowercase alphanumerics, as newId("key") mints
 * key_<24 hex>) or "[invalid]". Never free text, so a token passed by mistake is not stored.
 */
function auditKeyId(v: string | null | undefined): string | null {
  if (v == null || v === "") return v ?? null;
  return /^key_[0-9a-z]{1,32}$/.test(String(v)) ? String(v) : "[invalid]";
}

/** audit_events.backend_slug: a backend slug ([a-z][a-z0-9_-]{0,63}) or "[invalid]". */
function auditSlug(v: string | null | undefined): string | null {
  if (v == null || v === "") return null;
  return /^[a-z][a-z0-9_-]{0,63}$/.test(String(v)) ? String(v) : "[invalid]";
}

/** audit_events.ip: an IPv4/IPv6 literal (optional %zone) or "[invalid]"; never free text. */
function auditIp(v: string | null | undefined): string | null {
  if (v == null || v === "") return null;
  const s = String(v).trim();
  return s.length <= 80 && /^[0-9A-Fa-f:.]{2,45}(?:%[A-Za-z0-9_.-]{1,32})?$/.test(s) ? s : "[invalid]";
}

function parseArgsJson(raw: unknown): Record<string, unknown> | null {
  if (raw == null || raw === "") return null;
  try {
    const v = JSON.parse(String(raw));
    if (v && typeof v === "object" && !Array.isArray(v)) {
      return v as Record<string, unknown>;
    }
    return { value: v };
  } catch {
    return null;
  }
}

function remainingSeconds(expiresAt: string, status: ApprovalStatus): number {
  if (status !== "pending") return 0;
  const ms = Date.parse(expiresAt) - Date.now();
  if (!Number.isFinite(ms)) return 0;
  return Math.max(0, Math.ceil(ms / 1000));
}

/**
 * approvals.arguments_json at rest. New rows hold the raw call arguments sealed with the master
 * key ("enc:v1:" + seal(...)). Once the approval resolves they are replaced by the
 * audit-sanitized JSON, marked "san:v1:" so the gate can tell a retired row from a legacy one.
 * Rows written before this change hold plain JSON and are read as is (never rewritten here).
 */
const APPROVAL_ARGS_ENC_PREFIX = "enc:v1:";
const APPROVAL_ARGS_SAN_PREFIX = "san:v1:";

type ApprovalArgsState = "none" | "legacy" | "sealed" | "retired" | "unreadable";

function sealApprovalArgs(
  masterKey: Buffer,
  args: Record<string, unknown> | null,
): string | null {
  return args ? APPROVAL_ARGS_ENC_PREFIX + seal(masterKey, args) : null;
}

function isSealedApprovalArgs(raw: unknown): raw is string {
  return typeof raw === "string" && raw.startsWith(APPROVAL_ARGS_ENC_PREFIX);
}

function asArgsObject(v: unknown): Record<string, unknown> {
  return v && typeof v === "object" && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : { value: v };
}

function readApprovalArgs(
  masterKey: Buffer,
  raw: unknown,
): { state: ApprovalArgsState; args: Record<string, unknown> | null } {
  if (raw == null || raw === "") return { state: "none", args: null };
  const text = String(raw);
  if (text.startsWith(APPROVAL_ARGS_ENC_PREFIX)) {
    try {
      return {
        state: "sealed",
        args: asArgsObject(unseal<unknown>(masterKey, text.slice(APPROVAL_ARGS_ENC_PREFIX.length))),
      };
    } catch {
      // wrong master key or a corrupt blob: never surface ciphertext as arguments
      return { state: "unreadable", args: null };
    }
  }
  if (text.startsWith(APPROVAL_ARGS_SAN_PREFIX)) {
    const args = parseArgsJson(text.slice(APPROVAL_ARGS_SAN_PREFIX.length));
    return args ? { state: "retired", args } : { state: "unreadable", args: null };
  }
  const args = parseArgsJson(text);
  return args ? { state: "legacy", args } : { state: "unreadable", args: null };
}

export type ConsumedApprovalArgs =
  | { ok: true; args: Record<string, unknown> | null }
  | { ok: false; reason: "not_approved" | "unreadable" | "retired" };

function rowApproval(
  r: Record<string, unknown>,
  redactArgs: boolean,
  masterKey: Buffer,
): Approval {
  const status = String(r.status) as ApprovalStatus;
  const args = readApprovalArgs(masterKey, r.arguments_json).args;
  const redacted =
    redactArgs && args
      ? (sanitizeForAudit(
          redactAdminToolAuditArgs(String(r.tool), args),
        ) as Record<string, unknown>)
      : args;
  const requirement =
    parseAuthzRequirement(r.requirement) ?? "notify_approve";
  const expiresAt = String(r.expires_at);
  return {
    id: String(r.id),
    workspaceId: String(r.workspace_id),
    ruleId: String(r.rule_id),
    keyId: String(r.key_id),
    keyName: nullableStr(r.key_name),
    keyPrefix: nullableStr(r.key_prefix),
    tool: String(r.tool),
    arguments: redacted,
    backendSlug: r.backend_slug == null ? null : String(r.backend_slug),
    status,
    requirement,
    mfaSatisfiedAt:
      r.mfa_satisfied_at == null ? null : String(r.mfa_satisfied_at),
    decidedByKeyId:
      r.decided_by_key_id == null ? null : String(r.decided_by_key_id),
    expiresAt,
    createdAt: String(r.created_at),
    decidedAt: r.decided_at == null ? null : String(r.decided_at),
  };
}

export function toPublicApproval(
  a: Approval,
  extras?: { ruleName?: string | null },
): Approval & { remainingSeconds: number; ruleName: string | null } {
  return {
    ...a,
    arguments: a.arguments
      ? (sanitizeForAudit(a.arguments) as Record<string, unknown>)
      : null,
    remainingSeconds: remainingSeconds(a.expiresAt, a.status),
    ruleName: extras?.ruleName ?? null,
  };
}

export interface PushSubscriptionPublic {
  id: string;
  endpointHint: string;
  createdAt: string;
}

function endpointHint(endpoint: string): string {
  try {
    const u = new URL(endpoint);
    const tail = u.pathname.slice(-10);
    return `${u.host}…${tail}`;
  } catch {
    return `${endpoint.slice(0, 24)}…`;
  }
}

const PUSH_SUB_CAP = 20;

function toPublicKey(k: ApiKeyRecord): ApiKeyPublic {
  return {
    id: k.id,
    workspaceId: k.workspaceId,
    name: k.name,
    prefix: k.prefix,
    scopes: k.scopes,
    createdAt: k.createdAt,
    revokedAt: k.revokedAt,
  };
}

function parsePlacement(json: string): Placement {
  try {
    const picked = pickKnownKeys(JSON.parse(json), PLACEMENT_KEYS);
    if (!picked || typeof picked.mode !== "string" || !picked.mode) {
      return { ...DEFAULT_PLACEMENT };
    }
    return picked as unknown as Placement;
  } catch {
    return { ...DEFAULT_PLACEMENT };
  }
}

export function toPublicBackend(
  b: BackendRecord,
  auth: BackendPublic["auth"] = { type: "static" },
  connection: BackendPublic["connection"] = null,
): BackendPublic {
  return {
    id: b.id,
    workspaceId: b.workspaceId,
    slug: b.slug,
    title: b.title,
    transport: b.transport,
    url: b.url,
    image: b.image,
    command: b.commandJson ? (JSON.parse(b.commandJson) as string[]) : null,
    hasHeaders: Boolean(b.headersEnc),
    headerNames: [],
    hasEnv: Boolean(b.envEnc),
    envKeys: [],
    enabled: b.enabled,
    toolAllowlist: b.toolAllowlistJson
      ? (JSON.parse(b.toolAllowlistJson) as string[])
      : null,
    placement: parsePlacement(b.placementJson),
    sandbox: parseSandbox(b.sandboxJson),
    connectionId: b.connectionId,
    connection,
    auth,
    createdAt: b.createdAt,
    updatedAt: b.updatedAt,
  };
}

function jsonStringArray(raw: unknown): string[] | null {
  if (typeof raw !== "string" || !raw) return null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return null;
    return parsed.map((item) => String(item));
  } catch {
    return null;
  }
}

function replaceExact(
  values: string[],
  from: string,
  to: string,
): { next: string[]; changed: boolean } {
  let changed = false;
  const next = values.map((item) => {
    if (item !== from) return item;
    changed = true;
    return to;
  });
  return { next, changed };
}

function replaceToolPrefix(
  values: string[],
  from: string,
  to: string,
): { next: string[]; changed: boolean } {
  const oldPrefix = `${from}__`;
  const newPrefix = `${to}__`;
  let changed = false;
  const next = values.map((item) => {
    if (item !== oldPrefix && !item.startsWith(oldPrefix)) return item;
    changed = true;
    return newPrefix + item.slice(oldPrefix.length);
  });
  return { next, changed };
}

function bumpIdentityEpoch(db: DatabaseSync): void {
  try {
    db.prepare(`UPDATE mcpflow_identity_epoch SET epoch = epoch + 1 WHERE id = 1`).run();
  } catch {
    /* identity epoch is absent on a partial database */
  }
}

function backendSlugOrKeep(raw: string | undefined, current: string): string {
  if (raw === undefined) return current;
  const slug = raw.trim().toLowerCase();
  if (!/^[a-z][a-z0-9_-]{0,63}$/.test(slug)) {
    throw new Error(
      "slug must be lowercase alphanumeric/underscore/hyphen, start with a letter",
    );
  }
  if (slug.includes("__")) {
    throw new Error('slug must not contain "__" (it separates backend and tool names)');
  }
  return slug;
}

function projectSlugOrKeep(raw: string | undefined, current: string): string {
  if (raw === undefined) return current;
  const slug = raw.trim().toLowerCase();
  if (!/^[a-z][a-z0-9_-]{0,63}$/.test(slug)) {
    throw new Error("project slug must be lowercase alphanumeric/underscore/hyphen");
  }
  return slug;
}

/** Point stored slug references at a renamed backend. Audit history is left as history. */
function rewriteBackendSlugRefs(
  db: DatabaseSync,
  workspaceId: string,
  from: string,
  to: string,
): void {
  if (from === to) return;
  const projects = db
    .prepare(
      `SELECT id, backend_slugs_json, tool_prefix_json FROM projects WHERE workspace_id = ?`,
    )
    .all(workspaceId) as Array<Record<string, unknown>>;
  const updateProject = db.prepare(
    `UPDATE projects SET backend_slugs_json = ?, tool_prefix_json = ?, updated_at = ? WHERE id = ?`,
  );
  for (const row of projects) {
    const slugs = replaceExact(jsonStringArray(row.backend_slugs_json) ?? [], from, to);
    const prefixes = jsonStringArray(row.tool_prefix_json);
    const prefixSwap = prefixes
      ? replaceToolPrefix(prefixes, from, to)
      : { next: [] as string[], changed: false };
    if (!slugs.changed && !prefixSwap.changed) continue;
    updateProject.run(
      JSON.stringify(slugs.next),
      prefixSwap.changed && prefixSwap.next.length ? JSON.stringify(prefixSwap.next) : prefixes ? JSON.stringify(prefixes) : null,
      nowIso(),
      String(row.id),
    );
  }
  const legacy = db
    .prepare(
      `SELECT id, scopes_json FROM api_keys WHERE workspace_id = ? AND scopes_json IS NOT NULL`,
    )
    .all(workspaceId) as Array<{ id: string; scopes_json: string }>;
  const updateLegacy = db.prepare(`UPDATE api_keys SET scopes_json = ? WHERE id = ?`);
  for (const key of legacy) {
    let scopes: Record<string, unknown>;
    try {
      scopes = JSON.parse(key.scopes_json) as Record<string, unknown>;
    } catch {
      continue;
    }
    const list = Array.isArray(scopes.toolPrefixAllowlist)
      ? scopes.toolPrefixAllowlist.map(String)
      : null;
    const hot = Array.isArray(scopes.dynamicToolsHot)
      ? scopes.dynamicToolsHot.map(String)
      : null;
    const swapped = list ? replaceToolPrefix(list, from, to) : { next: [], changed: false };
    const hotSwap = hot ? replaceToolPrefix(hot, from, to) : { next: [], changed: false };
    if (!swapped.changed && !hotSwap.changed) continue;
    if (swapped.changed) scopes.toolPrefixAllowlist = swapped.next;
    if (hotSwap.changed) scopes.dynamicToolsHot = hotSwap.next;
    updateLegacy.run(JSON.stringify(scopes), key.id);
  }
  try {
    const versions = db
      .prepare(
        `SELECT v.rule_id, v.version, v.match_backends, v.match_tools
           FROM mcpflow_policy_rule_version v
           JOIN mcpflow_policy_rule r ON r.id = v.rule_id
          WHERE r.workspace_id = ?`,
      )
      .all(workspaceId) as Array<Record<string, unknown>>;
    const updateRule = db.prepare(
      `UPDATE mcpflow_policy_rule_version SET match_backends = ?, match_tools = ? WHERE rule_id = ? AND version = ?`,
    );
    for (const row of versions) {
      const backends = replaceExact(jsonStringArray(row.match_backends) ?? [], from, to);
      const tools = replaceToolPrefix(jsonStringArray(row.match_tools) ?? [], from, to);
      if (!backends.changed && !tools.changed) continue;
      updateRule.run(
        JSON.stringify(backends.next),
        JSON.stringify(tools.next),
        String(row.rule_id),
        Number(row.version),
      );
    }
    const agentKeys = db
      .prepare(
        `SELECT k.id, k.tool_prefix_allowlist AS list
           FROM mcpflow_api_key k
           JOIN mcpflow_agent a ON a.id = k.agent_id
          WHERE a.workspace_id = ? AND k.tool_prefix_allowlist IS NOT NULL`,
      )
      .all(workspaceId) as Array<{ id: string; list: string }>;
    const updateAgentKey = db.prepare(
      `UPDATE mcpflow_api_key SET tool_prefix_allowlist = ? WHERE id = ?`,
    );
    for (const key of agentKeys) {
      const list = jsonStringArray(key.list);
      if (!list) continue;
      const swapped = replaceToolPrefix(list, from, to);
      if (!swapped.changed) continue;
      updateAgentKey.run(JSON.stringify(swapped.next), key.id);
    }
    db.prepare(
      `UPDATE mcpflow_project_env_target SET backend_slug = ?
        WHERE workspace_id = ? AND backend_slug = ?`,
    ).run(to, workspaceId, from);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (!/no such table/i.test(message)) throw err;
  }
}

/** Point stored slug references at a renamed project. */
function rewriteProjectSlugRefs(
  db: DatabaseSync,
  workspaceId: string,
  from: string,
  to: string,
): void {
  if (from === to) return;
  db.exec("PRAGMA defer_foreign_keys = ON");
  const agents = db
    .prepare(
      `SELECT ap.agent_id FROM mcpflow_agent_project ap
         JOIN mcpflow_agent a ON a.id = ap.agent_id
        WHERE a.workspace_id = ? AND ap.project_id = ?`,
    )
    .all(workspaceId, from) as Array<{ agent_id: string }>;
  const insertMembership = db.prepare(
    `INSERT OR IGNORE INTO mcpflow_agent_project (agent_id, project_id) VALUES (?, ?)`,
  );
  for (const row of agents) insertMembership.run(row.agent_id, to);
  db.prepare(
    `DELETE FROM mcpflow_api_key_project
      WHERE project_id = ?
        AND agent_id IN (SELECT id FROM mcpflow_agent WHERE workspace_id = ?)
        AND EXISTS (
          SELECT 1 FROM mcpflow_api_key_project kept
           WHERE kept.key_id = mcpflow_api_key_project.key_id AND kept.project_id = ?
        )`,
  ).run(from, workspaceId, to);
  db.prepare(
    `UPDATE mcpflow_api_key_project SET project_id = ?
      WHERE project_id = ? AND agent_id IN (SELECT id FROM mcpflow_agent WHERE workspace_id = ?)`,
  ).run(to, from, workspaceId);
  db.prepare(
    `UPDATE mcpflow_session SET project_id = ?
      WHERE project_id = ? AND agent_id IN (SELECT id FROM mcpflow_agent WHERE workspace_id = ?)`,
  ).run(to, from, workspaceId);
  db.prepare(
    `DELETE FROM mcpflow_agent_project
      WHERE project_id = ? AND agent_id IN (SELECT id FROM mcpflow_agent WHERE workspace_id = ?)`,
  ).run(from, workspaceId);
  try {
    db.prepare(
      `UPDATE project_sessions SET project_id = ? WHERE workspace_id = ? AND project_id = ?`,
    ).run(to, workspaceId, from);
  } catch {
    /* legacy session table is optional */
  }
  try {
    db.prepare(
      `UPDATE mcpflow_secret SET project_id = ? WHERE workspace_id = ? AND project_id = ?`,
    ).run(to, workspaceId, from);
    db.prepare(
      `UPDATE mcpflow_project_env_target SET project_id = ? WHERE workspace_id = ? AND project_id = ?`,
    ).run(to, workspaceId, from);
    db.prepare(
      `UPDATE mcpflow_secret_upload SET project_id = ? WHERE workspace_id = ? AND project_id = ?`,
    ).run(to, workspaceId, from);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (!/no such table/i.test(message)) throw err;
  }
  const legacy = db
    .prepare(
      `SELECT id, scopes_json FROM api_keys WHERE workspace_id = ? AND scopes_json IS NOT NULL`,
    )
    .all(workspaceId) as Array<{ id: string; scopes_json: string }>;
  const updateLegacy = db.prepare(`UPDATE api_keys SET scopes_json = ? WHERE id = ?`);
  for (const key of legacy) {
    let scopes: Record<string, unknown>;
    try {
      scopes = JSON.parse(key.scopes_json) as Record<string, unknown>;
    } catch {
      continue;
    }
    let changed = false;
    if (Array.isArray(scopes.projects)) {
      const swapped = replaceExact(scopes.projects.map(String), from, to);
      if (swapped.changed) {
        scopes.projects = swapped.next;
        changed = true;
      }
    }
    if (scopes.defaultProject === from) {
      scopes.defaultProject = to;
      changed = true;
    }
    if (changed) updateLegacy.run(JSON.stringify(scopes), key.id);
  }
  try {
    const versions = db
      .prepare(
        `SELECT v.rule_id, v.version, v.match_projects
           FROM mcpflow_policy_rule_version v
           JOIN mcpflow_policy_rule r ON r.id = v.rule_id
          WHERE r.workspace_id = ?`,
      )
      .all(workspaceId) as Array<Record<string, unknown>>;
    const updateRule = db.prepare(
      `UPDATE mcpflow_policy_rule_version SET match_projects = ? WHERE rule_id = ? AND version = ?`,
    );
    for (const row of versions) {
      const projects = replaceExact(jsonStringArray(row.match_projects) ?? [], from, to);
      if (!projects.changed) continue;
      updateRule.run(JSON.stringify(projects.next), String(row.rule_id), Number(row.version));
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (!/no such table/i.test(message)) throw err;
  }
}

export class Store {
  readonly db: DatabaseSync;
  readonly masterKey: Buffer;
  private readonly backendRetiredListeners = new Set<
    (workspaceId: string, slug: string, backendId?: string) => void
  >();

  readonly identity: AgentDirectory;
  readonly policy: PolicyEnforcer;
  readonly policyKeys: PolicyKeys;
  readonly secrets: SecretDirectory;
  readonly projectSecrets: ProjectSecretDirectory;
  readonly envGrants: EnvGrantDirectory;
  readonly envTemplates: EnvTemplateDirectory;
  readonly fileTemplates: FileTemplateDirectory;
  readonly protectedTargets: ProtectedTargets;
  /** Secrets §0.5: mode read at open. New databases are INCREMENTAL (A1). */
  readonly autoVacuum: ReturnType<typeof verifyAutoVacuumOnStartup>;

  constructor(
    dbPath: string,
    masterKeyRaw: string,
    opts: {
      policyDevKeyRaw?: string;
      journalSizeLimitBytes?: number;
      rateLimitPerMin?: number;
      production?: boolean;
      keyringDir?: string | null;
      kekFile?: string | null;
      kek?: KekProvider | null;
      kekProvider?: "file" | "kms" | "invalid";
      protectedTargets?: ProtectedTargets;
      env?: NodeJS.ProcessEnv;
      projectSecretQuota?: number;
      secretUploadTtlSec?: number;
      projectSecretProductionApproval?: boolean;
      publicUrl?: string;
    } = {},
  ) {
    this.masterKey = deriveMasterKey(masterKeyRaw);
    this.db = new DatabaseSync(dbPath);
    applyConnectionPragmas(this.db, { journalSizeLimitBytes: opts.journalSizeLimitBytes });
    this.db.exec(SCHEMA);
    this.migrate();
    runMigrations(this.db);
    const production = opts.production === true;
    if (production && opts.policyDevKeyRaw) {
      throw new Error("production refuses a derived or dev policy key");
    }
    if (production) {
      ensureBootKeyring({
        production,
        keyringDir: opts.keyringDir,
        kekFile: opts.kekFile,
        dbPath,
        env: opts.env,
      });
    }
    this.policyKeys = loadPolicyKeys({
      production,
      keyringDir: opts.keyringDir,
      kekFile: opts.kekFile,
      devMaterial: production ? null : (opts.policyDevKeyRaw || `dev:${masterKeyRaw}`),
      env: opts.env,
    });
    this.identity = new AgentDirectory(this.db, this.policyKeys);
    this.policy = new PolicyEnforcer({ db: this.db, keys: this.policyKeys, rateLimitPerMin: opts.rateLimitPerMin });
    this.autoVacuum = verifyAutoVacuumOnStartup(this.db);
    const kekProvider = opts.kekProvider ?? "file";
    const kek = opts.kek !== undefined
      ? opts.kek
      : kekProvider === "file" && opts.kekFile
        ? new FileKekProvider(opts.kekFile)
        : null;
    const protectedTargets = opts.protectedTargets ?? parseProtectedTargets(undefined);
    this.protectedTargets = protectedTargets;
    this.secrets = new SecretDirectory(this.db, this.policyKeys, kek, protectedTargets, (event) => {
      this.writeAudit(event);
    });
    this.projectSecrets = new ProjectSecretDirectory(
      this.db,
      this.secrets,
      protectedTargets,
      {
        quota: opts.projectSecretQuota ?? 32,
        uploadTtlSec: opts.secretUploadTtlSec ?? 900,
        productionApproval: opts.projectSecretProductionApproval ?? true,
        publicUrl: opts.publicUrl ?? "",
      },
      (event) => {
        this.writeAudit(event);
      },
    );
    this.envGrants = new EnvGrantDirectory(this.db, protectedTargets);
    this.envTemplates = new EnvTemplateDirectory(this.db);
    this.fileTemplates = new FileTemplateDirectory(this.db);
  }

  private migrate(): void {
    const keyCols = this.db
      .prepare(`PRAGMA table_info(api_keys)`)
      .all() as Array<{ name: string }>;
    if (!keyCols.some((c) => c.name === "scopes_json")) {
      this.db.exec(`ALTER TABLE api_keys ADD COLUMN scopes_json TEXT`);
    }

    const wsCols = this.db
      .prepare(`PRAGMA table_info(workspaces)`)
      .all() as Array<{ name: string }>;
    if (!wsCols.some((c) => c.name === "policy_json")) {
      this.db.exec(`ALTER TABLE workspaces ADD COLUMN policy_json TEXT`);
    }

    const beCols = this.db
      .prepare(`PRAGMA table_info(backends)`)
      .all() as Array<{ name: string }>;
    if (!beCols.some((c) => c.name === "sandbox_json")) {
      this.db.exec(`ALTER TABLE backends ADD COLUMN sandbox_json TEXT`);
    }

    const audCols = this.db
      .prepare(`PRAGMA table_info(audit_events)`)
      .all() as Array<{ name: string }>;
    if (!audCols.some((c) => c.name === "device_id")) {
      this.db.exec(`ALTER TABLE audit_events ADD COLUMN device_id TEXT`);
    }
    if (!audCols.some((c) => c.name === "detail_enc")) {
      this.db.exec(`ALTER TABLE audit_events ADD COLUMN detail_enc TEXT`);
    }

    // Ensure schema tables exist on older DBs (CREATE IF NOT EXISTS in SCHEMA)
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS projects (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        slug TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT,
        backend_slugs_json TEXT NOT NULL DEFAULT '[]',
        tool_prefix_json TEXT,
        is_default INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(workspace_id, slug)
      );
      CREATE TABLE IF NOT EXISTS project_sessions (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        key_id TEXT NOT NULL,
        project_id TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        prefix TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        revoked_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_projects_ws ON projects(workspace_id);
      CREATE INDEX IF NOT EXISTS idx_project_sessions_hash ON project_sessions(token_hash);
      CREATE TABLE IF NOT EXISTS authz_rules (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        name TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        priority INTEGER NOT NULL DEFAULT 0,
        match_json TEXT NOT NULL,
        requirement TEXT NOT NULL,
        ttl_seconds INTEGER NOT NULL,
        mfa_reuse_seconds INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS approvals (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        key_id TEXT NOT NULL,
        tool TEXT NOT NULL,
        arguments_json TEXT,
        backend_slug TEXT,
        status TEXT NOT NULL,
        requirement TEXT NOT NULL,
        mfa_satisfied_at TEXT,
        decided_by_key_id TEXT,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        decided_at TEXT
      );
      CREATE TABLE IF NOT EXISTS operator_mfa (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        operator_key_id TEXT NOT NULL DEFAULT '',
        kind TEXT NOT NULL DEFAULT 'totp',
        secret_enc TEXT NOT NULL,
        enrolled_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(workspace_id, operator_key_id)
      );
      CREATE INDEX IF NOT EXISTS idx_authz_rules_ws ON authz_rules(workspace_id);
      CREATE INDEX IF NOT EXISTS idx_approvals_ws_status ON approvals(workspace_id, status, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_operator_mfa_ws ON operator_mfa(workspace_id, operator_key_id);
      CREATE TABLE IF NOT EXISTS push_vapid (
        workspace_id TEXT PRIMARY KEY,
        public_key TEXT NOT NULL,
        private_enc TEXT NOT NULL,
        subject TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS push_subscriptions (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        operator_key_id TEXT NOT NULL DEFAULT '',
        endpoint TEXT NOT NULL,
        p256dh TEXT NOT NULL,
        auth TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(endpoint)
      );
      CREATE INDEX IF NOT EXISTS idx_push_subs_ws ON push_subscriptions(workspace_id);
    `);

    const apprCols = this.db
      .prepare(`PRAGMA table_info(approvals)`)
      .all() as Array<{ name: string }>;
    if (
      apprCols.length &&
      !apprCols.some((c) => c.name === "decide_token_hash")
    ) {
      this.db.exec(`ALTER TABLE approvals ADD COLUMN decide_token_hash TEXT`);
    }
  }

  close(): void {
    this.policy.close();
    this.db.close();
  }

  ensureWorkspace(name: string): Workspace {
    const existing = this.db
      .prepare(
        "SELECT id, name, created_at, policy_json FROM workspaces WHERE name = ?",
      )
      .get(name) as Record<string, unknown> | undefined;
    if (existing) {
      const ws = rowWorkspace(existing);
      this.ensureDefaultProject(ws.id);
      return ws;
    }
    const ws: Workspace = {
      id: newId("ws"),
      name,
      createdAt: nowIso(),
      policy: { ...DEFAULT_WORKSPACE_POLICY },
      disabledAt: null,
    };
    this.db
      .prepare(
        "INSERT INTO workspaces (id, name, created_at, policy_json) VALUES (?, ?, ?, ?)",
      )
      .run(
        ws.id,
        ws.name,
        ws.createdAt,
        JSON.stringify(ws.policy),
      );
    this.ensureDefaultProject(ws.id);
    return ws;
  }

  getWorkspace(id: string): Workspace | null {
    const row = this.db
      .prepare(
        "SELECT id, name, created_at, policy_json FROM workspaces WHERE id = ?",
      )
      .get(id) as Record<string, unknown> | undefined;
    if (!row) return null;
    return rowWorkspace(row);
  }

  updateWorkspacePolicy(
    workspaceId: string,
    policy: WorkspacePolicy,
  ): Workspace | null {
    const existing = this.getWorkspace(workspaceId);
    if (!existing) return null;
    const next: WorkspacePolicy = {
      allowEdgeBare: Boolean(policy.allowEdgeBare),
    };
    this.db
      .prepare(`UPDATE workspaces SET policy_json = ? WHERE id = ?`)
      .run(JSON.stringify(next), workspaceId);
    return this.getWorkspace(workspaceId);
  }

  /** True when the workspace row has been disabled. A missing column reads as false. */
  workspaceDisabled(id: string): boolean {
    try {
      const row = this.db
        .prepare(`SELECT disabled_at FROM workspaces WHERE id = ?`)
        .get(id) as { disabled_at: string | null } | undefined;
      return Boolean(row?.disabled_at);
    } catch {
      return false;
    }
  }

  createApiKey(
    workspaceId: string,
    name: string,
    scopes?: ApiKeyScopes | null,
  ): ApiKeyCreated {
    const { token, prefix, hash } = mintApiToken();
    const rec: ApiKeyRecord = {
      id: newId("key"),
      workspaceId,
      name,
      tokenHash: hash,
      prefix,
      scopes: scopes ?? null,
      createdAt: nowIso(),
      revokedAt: null,
    };
    this.db
      .prepare(
        `INSERT INTO api_keys (id, workspace_id, name, token_hash, prefix, scopes_json, created_at, revoked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
      )
      .run(
        rec.id,
        rec.workspaceId,
        rec.name,
        rec.tokenHash,
        rec.prefix,
        rec.scopes ? JSON.stringify(rec.scopes) : null,
        rec.createdAt,
      );
    return { ...toPublicKey(rec), token };
  }

  renameApiKey(workspaceId: string, id: string, name: string): ApiKeyPublic | null {
    const next = name.trim();
    if (!next || next.length > 128 || /[\r\n]/.test(next)) {
      throw new Error("name must be 1–128 characters on one line");
    }
    const res = this.db
      .prepare(
        `UPDATE api_keys SET name = ? WHERE id = ? AND workspace_id = ?`,
      )
      .run(next, id, workspaceId);
    if (Number(res.changes) === 0) return null;
    const row = this.db
      .prepare(`SELECT * FROM api_keys WHERE id = ?`)
      .get(id) as Record<string, unknown> | undefined;
    return row ? toPublicKey(rowKey(row)) : null;
  }

  /** Remove a legacy key that is already revoked. Active keys stay until revoke. */
  deleteRevokedApiKey(workspaceId: string, id: string): boolean {
    const res = this.db
      .prepare(
        `DELETE FROM api_keys WHERE id = ? AND workspace_id = ? AND revoked_at IS NOT NULL`,
      )
      .run(id, workspaceId);
    return Number(res.changes) > 0;
  }

  updateApiKeyScopes(
    workspaceId: string,
    id: string,
    scopes: ApiKeyScopes | null,
  ): ApiKeyPublic | null {
    const res = this.db
      .prepare(
        `UPDATE api_keys SET scopes_json = ?
         WHERE id = ? AND workspace_id = ? AND revoked_at IS NULL`,
      )
      .run(scopes ? JSON.stringify(scopes) : null, id, workspaceId);
    if (Number(res.changes) === 0) return null;
    const row = this.db
      .prepare(`SELECT * FROM api_keys WHERE id = ?`)
      .get(id) as Record<string, unknown> | undefined;
    return row ? toPublicKey(rowKey(row)) : null;
  }

  listApiKeys(workspaceId: string): ApiKeyPublic[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM api_keys WHERE workspace_id = ? ORDER BY created_at DESC`,
      )
      .all(workspaceId) as Record<string, unknown>[];
    return rows.map((r) => toPublicKey(rowKey(r)));
  }

  revokeApiKey(workspaceId: string, id: string): boolean {
    const res = this.db
      .prepare(
        `UPDATE api_keys SET revoked_at = ?
         WHERE id = ? AND workspace_id = ? AND revoked_at IS NULL`,
      )
      .run(nowIso(), id, workspaceId);
    return Number(res.changes) > 0;
  }

  authenticateApiKey(token: string): {
    workspaceId: string;
    keyId: string;
    keyName: string;
    scopes: ApiKeyScopes | null;
  } | null {
    const hash = hashToken(token);
    const row = this.db
      .prepare(
        `SELECT id, workspace_id, name, revoked_at, scopes_json FROM api_keys WHERE token_hash = ?`,
      )
      .get(hash) as Record<string, unknown> | undefined;
    if (!row || row.revoked_at != null) return null;
    return {
      workspaceId: String(row.workspace_id),
      keyId: String(row.id),
      keyName: String(row.name),
      scopes: parseScopes(row.scopes_json),
    };
  }

  writeAudit(input: {
    workspaceId: string;
    keyId?: string | null;
    action: AuditAction | string;
    backendSlug?: string | null;
    tool?: string | null;
    placement?: string | null;
    deviceId?: string | null;
    gatewayLatencyMs?: number | null;
    backendLatencyMs?: number | null;
    outcome?: AuditOutcome | null;
    detail?: Record<string, unknown> | null;
    ip?: string | null;
  }): void {
    let detailJson: string | null = null;
    let detailEnc: string | null = null;
    if (input.detail) {
      try {
        detailEnc = seal(this.masterKey, input.detail);
      } catch {
        detailEnc = null;
      }
      const safe = sanitizeForAudit(input.detail);
      detailJson = JSON.stringify(safe ?? null);
    }
    this.db
      .prepare(
        `INSERT INTO audit_events (
          id, ts, workspace_id, key_id, action, backend_slug, tool, placement,
          device_id, gateway_latency_ms, backend_latency_ms, outcome,
          detail_json, detail_enc, ip
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        newId("aud"),
        nowIso(),
        input.workspaceId,
        auditKeyId(input.keyId),
        auditIdent(input.action) ?? "",
        auditSlug(input.backendSlug),
        auditIdent(input.tool),
        auditIdent(input.placement),
        auditIdent(input.deviceId),
        auditLatencyMs(input.gatewayLatencyMs),
        auditLatencyMs(input.backendLatencyMs),
        auditOutcome(input.outcome),
        detailJson,
        detailEnc,
        auditIp(input.ip),
      );
  }

  listAudit(
    workspaceId: string,
    opts: AuditListOptions = {},
  ): AuditEvent[] {
    const rawLimit = Number(opts.limit ?? 50);
    const limit = Math.min(Math.max(Number.isFinite(rawLimit) ? Math.floor(rawLimit) : 50, 1), 500);
    const select = `SELECT
          a.id, a.ts, a.workspace_id, a.key_id, a.action, a.backend_slug, a.tool,
          a.placement, a.device_id, a.gateway_latency_ms, a.backend_latency_ms, a.outcome,
          a.detail_json, a.detail_enc, a.ip,
          k.name AS key_name, k.prefix AS key_prefix
        FROM audit_events a
        LEFT JOIN api_keys k ON k.id = a.key_id`;
    const clauses = ["a.workspace_id = ?"];
    const params: Array<string | number> = [workspaceId];
    if (opts.before) {
      clauses.push("a.ts < ?");
      params.push(opts.before);
    }
    if (opts.backendSlug) {
      clauses.push("a.backend_slug = ?");
      params.push(opts.backendSlug);
    }
    if (opts.outcome) {
      clauses.push("a.outcome = ?");
      params.push(opts.outcome);
    }
    if (typeof opts.minLatencyMs === "number" && Number.isFinite(opts.minLatencyMs)) {
      clauses.push("a.gateway_latency_ms >= ?");
      params.push(Math.max(0, Math.floor(opts.minLatencyMs)));
    }
    if (typeof opts.maxLatencyMs === "number" && Number.isFinite(opts.maxLatencyMs)) {
      clauses.push("a.gateway_latency_ms <= ?");
      params.push(Math.max(0, Math.floor(opts.maxLatencyMs)));
    }
    if (typeof opts.minBackendLatencyMs === "number" && Number.isFinite(opts.minBackendLatencyMs)) {
      clauses.push("a.backend_latency_ms >= ?");
      params.push(Math.max(0, Math.floor(opts.minBackendLatencyMs)));
    }
    if (typeof opts.maxBackendLatencyMs === "number" && Number.isFinite(opts.maxBackendLatencyMs)) {
      clauses.push("a.backend_latency_ms <= ?");
      params.push(Math.max(0, Math.floor(opts.maxBackendLatencyMs)));
    }
    const orderBy =
      opts.sort === "latency_desc"
        ? "ORDER BY a.gateway_latency_ms IS NULL ASC, a.gateway_latency_ms DESC, a.ts DESC, a.id DESC"
        : opts.sort === "backend_latency_desc"
          ? "ORDER BY a.backend_latency_ms IS NULL ASC, a.backend_latency_ms DESC, a.ts DESC, a.id DESC"
          : "ORDER BY a.ts DESC, a.id DESC";
    const rows = this.db
      .prepare(`${select} WHERE ${clauses.join(" AND ")} ${orderBy} LIMIT ?`)
      .all(...params, limit) as Record<string, unknown>[];
    return rows.map((r) => mapAuditRow(r, this.masterKey));
  }

  createBackend(
    workspaceId: string,
    input: CreateBackendInput,
  ): BackendPublic {
    const slug = input.slug.trim().toLowerCase();
    if (!/^[a-z][a-z0-9_-]{0,63}$/.test(slug)) {
      throw new Error(
        "slug must be lowercase alphanumeric/underscore/hyphen, start with a letter",
      );
    }
    // QA v5.5 note B: "__" separates backend and tool in namespaced names (slug__tool), so a slug
    // containing it could collide with another backend's tool and misroute legacy calls
    if (slug.includes("__")) {
      throw new Error('slug must not contain "__" (it separates backend and tool names)');
    }
    validateCreateSecrets(input);
    const placement = placementForWrite(
      input.placement ?? { ...DEFAULT_PLACEMENT },
      { ...DEFAULT_PLACEMENT },
    );
    const transport = input.transport ?? "streamable-http";
    assertOauthBackendConfig({
      transport,
      placementMode: placement.mode,
      auth: input.auth,
      apiKey: input.apiKey,
      headers: input.headers,
    });
    const ts = nowIso();
    const sandboxPicked =
      input.sandbox != null ? pickKnownKeys(input.sandbox, SANDBOX_KEYS) : undefined;
    const sandboxJson =
      input.sandbox !== undefined && input.sandbox !== null
        ? sandboxPicked && Object.keys(sandboxPicked).length
          ? JSON.stringify(sandboxPicked)
          : null
        : null;
    const connectionId = resolveConnectionId(this.db, workspaceId, input.connectionId);
    assertConnectionForPlacement(this.db, workspaceId, connectionId, placement, slug);
    const rec: BackendRecord = {
      id: newId("be"),
      workspaceId,
      slug,
      title: input.title?.trim() || slug,
      transport,
      url: input.url ?? null,
      image: input.image ?? null,
      commandJson: input.command ? JSON.stringify(input.command) : null,
      headersEnc: sealSecretMap(
        this.masterKey,
        withAuthorizationToken(input.headers, input.apiKey),
        "headers",
      ),
      envEnc: sealSecretMap(this.masterKey, input.env, "env"),
      enabled: input.enabled ?? false,
      toolAllowlistJson: input.toolAllowlist
        ? JSON.stringify(input.toolAllowlist)
        : null,
      placementJson: JSON.stringify(placement),
      sandboxJson,
      connectionId,
      createdAt: ts,
      updatedAt: ts,
    };
    this.db.exec("BEGIN");
    try {
      this.db
        .prepare(
          `INSERT INTO backends (
            id, workspace_id, slug, title, transport, url, image, command_json,
            headers_enc, env_enc, enabled, tool_allowlist_json, placement_json,
            sandbox_json, connection_id, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          rec.id,
          rec.workspaceId,
          rec.slug,
          rec.title,
          rec.transport,
          rec.url,
          rec.image,
          rec.commandJson,
          rec.headersEnc,
          rec.envEnc,
          rec.enabled ? 1 : 0,
          rec.toolAllowlistJson,
          rec.placementJson,
          rec.sandboxJson,
          rec.connectionId,
          rec.createdAt,
          rec.updatedAt,
        );
      if (input.auth?.type === "oauth") {
        insertOauthBackend(this.oauthConn(), rec.id, input.auth);
      }
      this.addBackendToDefaultProject(workspaceId, slug);
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
    return this.publish(rec);
  }

  private oauthConn() {
    return { db: this.db, masterKey: this.masterKey };
  }

  listBackends(workspaceId: string): BackendPublic[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM backends WHERE workspace_id = ? ORDER BY slug ASC`,
      )
      .all(workspaceId) as Record<string, unknown>[];
    const auth = authPublicByWorkspace(this.oauthConn(), workspaceId);
    return rows.map((r) => {
      const backend = rowBackend(r);
      return this.publish(backend, auth.get(backend.id) ?? { type: "static" });
    });
  }

  getBackend(
    workspaceId: string,
    idOrSlug: string,
  ): BackendRecord | null {
    const row = this.db
      .prepare(
        `SELECT * FROM backends WHERE workspace_id = ? AND (id = ? OR slug = ?)`,
      )
      .get(workspaceId, idOrSlug, idOrSlug) as
      | Record<string, unknown>
      | undefined;
    return row ? rowBackend(row) : null;
  }

  getBackendById(id: string): BackendRecord | null {
    const row = this.db
      .prepare(`SELECT * FROM backends WHERE id = ?`)
      .get(id) as Record<string, unknown> | undefined;
    return row ? rowBackend(row) : null;
  }

  getBackendPublic(
    workspaceId: string,
    idOrSlug: string,
  ): BackendPublic | null {
    const b = this.getBackend(workspaceId, idOrSlug);
    return b ? this.publish(b) : null;
  }

  /** Public view plus sealed key names. Values are never included. */
  private publish(
    rec: BackendRecord,
    auth: BackendPublic["auth"] = authPublicForBackend(this.oauthConn(), rec.id),
  ): BackendPublic {
    return {
      ...toPublicBackend(
        rec,
        auth,
        sidecarSummary(this.db, rec.workspaceId, rec.connectionId),
      ),
      envKeys: Object.keys(this.decryptEnv(rec)).sort(),
      headerNames: Object.keys(this.decryptHeaders(rec)).sort(),
    };
  }

  updateBackend(
    workspaceId: string,
    idOrSlug: string,
    input: UpdateBackendInput,
  ): BackendPublic | null {
    const existing = this.getBackend(workspaceId, idOrSlug);
    if (!existing) return null;
    validateUpdateSecrets(input);

    const nextSlug = backendSlugOrKeep(input.slug, existing.slug);
    if (nextSlug !== existing.slug) {
      const taken = this.db
        .prepare(`SELECT id FROM backends WHERE workspace_id = ? AND slug = ?`)
        .get(workspaceId, nextSlug) as { id: string } | undefined;
      if (taken && taken.id !== existing.id) throw new Error("slug already exists");
    }
    const title =
      input.title ??
      (nextSlug !== existing.slug && existing.title === existing.slug
        ? nextSlug
        : existing.title);
    const transport = input.transport ?? existing.transport;
    const url =
      input.url !== undefined ? input.url : existing.url;
    const image =
      input.image !== undefined ? input.image : existing.image;
    const commandJson =
      input.command !== undefined
        ? input.command
          ? JSON.stringify(input.command)
          : null
        : existing.commandJson;
    let headersEnc = existing.headersEnc;
    let nextHeaders = this.decryptHeaders(existing);
    const apiKeySets =
      typeof input.apiKey === "string" && input.apiKey.trim() !== "";
    const originsDiffer = urlOriginChanged(existing.url, url);
    if (originsDiffer) {
      // Headers and apiKey authenticate the previous origin. A scheme, host,
      // or port change drops them. Only values re-supplied in this update
      // are sealed for the new origin. A blank "keep" does not count.
      nextHeaders = {};
      headersEnc = null;
    }
    if (input.headers !== undefined || apiKeySets) {
      if (input.headers === null && !apiKeySets) {
        headersEnc = null;
        nextHeaders = {};
      } else {
        const patched =
          input.headers === undefined
            ? nextHeaders
            : (applyHeaderPatch(nextHeaders, {
                headers: input.headers,
                headerMode: input.headerMode,
              }).next ?? {});
        const sealedHeaders = withAuthorizationToken(
          patched,
          apiKeySets ? input.apiKey : undefined,
        );
        nextHeaders = sealedHeaders ?? {};
        headersEnc = sealSecretMap(this.masterKey, sealedHeaders, "headers");
      }
    }
    let envEnc = existing.envEnc;
    const envPatch = applyEnvPatch(this.decryptEnv(existing), input);
    if (envPatch.next !== undefined) {
      envEnc =
        envPatch.next === null
          ? null
          : sealSecretMap(this.masterKey, envPatch.next, "env");
    }
    const enabled =
      input.enabled !== undefined ? input.enabled : existing.enabled;
    const toolAllowlistJson =
      input.toolAllowlist !== undefined
        ? input.toolAllowlist
          ? JSON.stringify(input.toolAllowlist)
          : null
        : existing.toolAllowlistJson;
    const placementJson =
      input.placement != null
        ? JSON.stringify(
            placementForWrite(
              input.placement,
              parsePlacement(existing.placementJson),
            ),
          )
        : existing.placementJson;
    const sandboxPicked =
      input.sandbox != null ? pickKnownKeys(input.sandbox, SANDBOX_KEYS) : undefined;
    const sandboxJson =
      input.sandbox !== undefined
        ? input.sandbox
          ? sandboxPicked && Object.keys(sandboxPicked).length
            ? JSON.stringify(sandboxPicked)
            : null
          : null
        : existing.sandboxJson;
    const connectionId =
      input.connectionId !== undefined
        ? resolveConnectionId(this.db, workspaceId, input.connectionId)
        : existing.connectionId;
    assertConnectionForPlacement(
      this.db,
      workspaceId,
      connectionId,
      parsePlacement(placementJson),
      existing.slug,
    );
    const updatedAt = nowIso();
    const placement = input.placement ?? parsePlacement(existing.placementJson);
    const keepingOauth =
      !input.auth && Boolean(getOauthRow(this.db, existing.id));
    if (input.auth?.type === "oauth" || keepingOauth) {
      assertOauthBackendConfig({
        transport,
        placementMode: placement.mode,
        auth:
          input.auth?.type === "oauth"
            ? input.auth
            : { type: "oauth" },
        apiKey: input.apiKey,
        headers: nextHeaders,
      });
    }

    this.db.exec("BEGIN");
    try {
      this.db
        .prepare(
          `UPDATE backends SET
            slug = ?, title = ?, transport = ?, url = ?, image = ?, command_json = ?,
            headers_enc = ?, env_enc = ?, enabled = ?, tool_allowlist_json = ?,
            placement_json = ?, sandbox_json = ?, connection_id = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(
          nextSlug,
          title,
          transport,
          url,
          image,
          commandJson,
          headersEnc,
          envEnc,
          enabled ? 1 : 0,
          toolAllowlistJson,
          placementJson,
          sandboxJson,
          connectionId,
          updatedAt,
          existing.id,
        );
      if (input.auth?.type === "static") {
        deleteOauthBackend(this.db, existing.id);
      } else if (input.auth?.type === "oauth") {
        upsertOauthSettings(this.oauthConn(), existing.id, input.auth);
      }
      if (
        originsDiffer &&
        input.auth?.type !== "static" &&
        getOauthRow(this.db, existing.id)
      ) {
        // Tokens are bound to the previous origin and cannot be re-supplied
        // on this update. Client id and client secret stay; the grant must
        // be authorized again.
        clearOauthTokens(
          this.oauthConn(),
          existing.id,
          "upstream origin changed",
        );
      }
      if (nextSlug !== existing.slug) {
        rewriteBackendSlugRefs(this.db, workspaceId, existing.slug, nextSlug);
      }
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
    this.emitBackendRetired(workspaceId, existing.slug, existing.id);
    return this.getBackendPublic(workspaceId, existing.id);
  }

  /** Drop cached upstream tool names when a backend is updated, disabled, or deleted. */
  onBackendRetired(listener: (workspaceId: string, slug: string, backendId?: string) => void): void {
    this.backendRetiredListeners.add(listener);
  }

  private emitBackendRetired(workspaceId: string, slug: string, backendId?: string): void {
    for (const listener of this.backendRetiredListeners) listener(workspaceId, slug, backendId);
  }

  listSidecars(workspaceId: string): SidecarConnectionPublic[] {
    return listSidecars(this.db, workspaceId);
  }

  getSidecar(workspaceId: string, idOrSlug: string): SidecarConnectionPublic | null {
    return getSidecar(this.db, workspaceId, idOrSlug);
  }

  createSidecar(workspaceId: string, input: CreateSidecarInput): SidecarConnectionPublic {
    return createSidecar(this.db, workspaceId, input);
  }

  updateSidecar(
    workspaceId: string,
    idOrSlug: string,
    input: UpdateSidecarInput,
  ): SidecarConnectionPublic | null {
    return updateSidecar(this.db, workspaceId, idOrSlug, input);
  }

  deleteSidecar(workspaceId: string, idOrSlug: string): boolean {
    return deleteSidecar(this.db, workspaceId, idOrSlug);
  }

  /** Null when this backend did not select a connection. Throws if the selection cannot be used. */
  egressFor(backend: BackendRecord): EgressProxy | null {
    return egressForBackend(this.db, backend);
  }

  seedSidecars(workspaceId: string, raw: string | undefined): SidecarSeedResult {
    return seedSidecarConnections(this.db, workspaceId, raw);
  }

  deleteBackend(workspaceId: string, idOrSlug: string): boolean {
    const existing = this.getBackend(workspaceId, idOrSlug);
    if (!existing) return false;
    const res = this.db
      .prepare(`DELETE FROM backends WHERE id = ? AND workspace_id = ?`)
      .run(existing.id, workspaceId);
    const deleted = Number(res.changes) > 0;
    if (deleted) this.emitBackendRetired(workspaceId, existing.slug, existing.id);
    return deleted;
  }

  listEnabledBackends(workspaceId: string): BackendRecord[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM backends WHERE workspace_id = ? AND enabled = 1 ORDER BY slug ASC`,
      )
      .all(workspaceId) as Record<string, unknown>[];
    return rows.map(rowBackend);
  }

  decryptHeaders(b: BackendRecord): Record<string, string> {
    if (!b.headersEnc) return {};
    const rec = unseal<Record<string, string>>(this.masterKey, b.headersEnc);
    return normalizeUpstreamHeaders(rec) ?? {};
  }

  decryptEnv(b: BackendRecord): Record<string, string> {
    if (!b.envEnc) return {};
    return unseal<Record<string, string>>(this.masterKey, b.envEnc);
  }

  /** Merge into sealed headers (does not remove unspecified keys). */
  mergeBackendHeaders(
    workspaceId: string,
    idOrSlug: string,
    partial: Record<string, string>,
  ): BackendPublic | null {
    const existing = this.getBackend(workspaceId, idOrSlug);
    if (!existing) return null;
    const current = this.decryptHeaders(existing);
    return this.updateBackend(workspaceId, existing.id, {
      headers: compactSecretRecord({ ...current, ...partial }) ?? {},
      headerMode: "replace",
    });
  }

  /** Header names only — never values (for TUI/status). */
  listBackendHeaderNames(
    workspaceId: string,
    idOrSlug: string,
  ): string[] | null {
    const existing = this.getBackend(workspaceId, idOrSlug);
    if (!existing) return null;
    return Object.keys(this.decryptHeaders(existing)).sort();
  }

  // --- Devices (P4+) ---

  enrollDevice(
    workspaceId: string,
    input: {
      name: string;
      tags?: string[];
      capabilities?: DeviceCapabilities;
    },
  ): DeviceEnrolled {
    const { token, hash } = mintApiToken();
    const id = newId("dev");
    const createdAt = nowIso();
    const capabilities: DeviceCapabilities = input.capabilities ?? {
      sandbox: "docker",
      bare: false,
    };
    const tags = input.tags ?? [];
    this.db
      .prepare(
        `INSERT INTO devices (
          id, workspace_id, name, tags_json, capabilities_json, status,
          last_seen, token_hash, created_at
        ) VALUES (?, ?, ?, ?, ?, 'offline', NULL, ?, ?)`,
      )
      .run(
        id,
        workspaceId,
        input.name.trim() || id,
        JSON.stringify(tags),
        JSON.stringify(capabilities),
        hash,
        createdAt,
      );
    const pub = this.getDevice(workspaceId, id)!;
    return { ...pub, token };
  }

  listDevices(workspaceId: string): DevicePublic[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM devices WHERE workspace_id = ? ORDER BY name ASC`,
      )
      .all(workspaceId) as Record<string, unknown>[];
    return rows.map(rowDevice);
  }

  getDevice(workspaceId: string, id: string): DevicePublic | null {
    const row = this.db
      .prepare(`SELECT * FROM devices WHERE workspace_id = ? AND id = ?`)
      .get(workspaceId, id) as Record<string, unknown> | undefined;
    return row ? rowDevice(row) : null;
  }

  updateDevice(
    workspaceId: string,
    id: string,
    input: {
      name?: string;
      tags?: string[];
      capabilities?: DeviceCapabilities;
      status?: "online" | "offline";
      lastSeen?: string | null;
    },
  ): DevicePublic | null {
    const existing = this.getDevice(workspaceId, id);
    if (!existing) return null;
    const name = input.name ?? existing.name;
    const tags = input.tags ?? existing.tags;
    const capabilities = input.capabilities ?? existing.capabilities;
    const status = input.status ?? existing.status;
    const lastSeen =
      input.lastSeen !== undefined ? input.lastSeen : existing.lastSeen;
    this.db
      .prepare(
        `UPDATE devices SET name = ?, tags_json = ?, capabilities_json = ?,
         status = ?, last_seen = ? WHERE id = ? AND workspace_id = ?`,
      )
      .run(
        name,
        JSON.stringify(tags),
        JSON.stringify(capabilities),
        status,
        lastSeen,
        id,
        workspaceId,
      );
    return this.getDevice(workspaceId, id);
  }

  revokeDevice(workspaceId: string, id: string): boolean {
    const res = this.db
      .prepare(`DELETE FROM devices WHERE id = ? AND workspace_id = ?`)
      .run(id, workspaceId);
    return Number(res.changes) > 0;
  }

  authenticateDevice(token: string): {
    workspaceId: string;
    deviceId: string;
    name: string;
  } | null {
    const hash = hashToken(token);
    const row = this.db
      .prepare(
        `SELECT id, workspace_id, name FROM devices WHERE token_hash = ?`,
      )
      .get(hash) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      workspaceId: String(row.workspace_id),
      deviceId: String(row.id),
      name: String(row.name),
    };
  }

  touchDeviceOnline(deviceId: string): void {
    this.db
      .prepare(
        `UPDATE devices SET status = 'online', last_seen = ? WHERE id = ?`,
      )
      .run(nowIso(), deviceId);
  }

  markDeviceOffline(deviceId: string): void {
    this.db
      .prepare(`UPDATE devices SET status = 'offline' WHERE id = ?`)
      .run(deviceId);
  }

  // --- Projects (collections) ---

  ensureDefaultProject(workspaceId: string): Project {
    const existing = this.getProjectBySlug(workspaceId, "default");
    if (existing) return existing;
    const slugs = this.listBackends(workspaceId).map((b) => b.slug);
    return this.createProject(workspaceId, {
      slug: "default",
      title: "Default",
      description: "All backends (auto-maintained membership for new backends)",
      backendSlugs: slugs,
      isDefault: true,
    });
  }

  private addBackendToDefaultProject(
    workspaceId: string,
    slug: string,
  ): void {
    const def = this.getDefaultProject(workspaceId);
    if (!def) return;
    if (def.backendSlugs.includes(slug)) return;
    this.updateProject(workspaceId, def.id, {
      backendSlugs: [...def.backendSlugs, slug],
    });
  }

  listProjects(workspaceId: string): Project[] {
    this.ensureDefaultProject(workspaceId);
    const rows = this.db
      .prepare(
        `SELECT * FROM projects WHERE workspace_id = ? ORDER BY is_default DESC, slug ASC`,
      )
      .all(workspaceId) as Record<string, unknown>[];
    return rows.map(rowProject);
  }

  getProject(workspaceId: string, idOrSlug: string): Project | null {
    const byId = this.db
      .prepare(`SELECT * FROM projects WHERE workspace_id = ? AND id = ?`)
      .get(workspaceId, idOrSlug) as Record<string, unknown> | undefined;
    if (byId) return rowProject(byId);
    return this.getProjectBySlug(workspaceId, idOrSlug);
  }

  getProjectBySlug(workspaceId: string, slug: string): Project | null {
    const row = this.db
      .prepare(
        `SELECT * FROM projects WHERE workspace_id = ? AND slug = ?`,
      )
      .get(workspaceId, slug) as Record<string, unknown> | undefined;
    return row ? rowProject(row) : null;
  }

  getDefaultProject(workspaceId: string): Project | null {
    const row = this.db
      .prepare(
        `SELECT * FROM projects WHERE workspace_id = ? AND is_default = 1 LIMIT 1`,
      )
      .get(workspaceId) as Record<string, unknown> | undefined;
    if (row) return rowProject(row);
    return this.getProjectBySlug(workspaceId, "default");
  }

  createProject(workspaceId: string, input: CreateProjectInput): Project {
    const slug = input.slug.trim().toLowerCase();
    if (!/^[a-z][a-z0-9_-]{0,63}$/.test(slug)) {
      throw new Error(
        "project slug must be lowercase alphanumeric/underscore/hyphen",
      );
    }
    const ts = nowIso();
    const id = newId("proj");
    const isDefault = Boolean(input.isDefault);
    if (isDefault) {
      this.db
        .prepare(
          `UPDATE projects SET is_default = 0 WHERE workspace_id = ?`,
        )
        .run(workspaceId);
    }
    this.db
      .prepare(
        `INSERT INTO projects (
          id, workspace_id, slug, title, description, backend_slugs_json,
          tool_prefix_json, is_default, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        workspaceId,
        slug,
        input.title?.trim() || slug,
        input.description ?? null,
        JSON.stringify(input.backendSlugs ?? []),
        input.toolPrefixAllowlist?.length
          ? JSON.stringify(input.toolPrefixAllowlist)
          : null,
        isDefault ? 1 : 0,
        ts,
        ts,
      );
    return this.getProject(workspaceId, id)!;
  }

  updateProject(
    workspaceId: string,
    idOrSlug: string,
    input: UpdateProjectInput,
  ): Project | null {
    const existing = this.getProject(workspaceId, idOrSlug);
    if (!existing) return null;
    const nextSlug = projectSlugOrKeep(input.slug, existing.slug);
    if (nextSlug !== existing.slug) {
      if (existing.slug === "default") throw new Error("cannot rename the default project");
      const taken = this.getProjectBySlug(workspaceId, nextSlug);
      if (taken && taken.id !== existing.id) throw new Error("slug already exists");
    }
    const title = input.title ?? existing.title;
    const description =
      input.description !== undefined ? input.description : existing.description;
    const backendSlugs =
      input.backendSlugs !== undefined
        ? input.backendSlugs
        : existing.backendSlugs;
    const toolPrefix =
      input.toolPrefixAllowlist !== undefined
        ? input.toolPrefixAllowlist
        : existing.toolPrefixAllowlist;
    const isDefault =
      input.isDefault !== undefined ? input.isDefault : existing.isDefault;
    const nested = this.db.isTransaction;
    if (!nested) this.db.exec("BEGIN IMMEDIATE");
    try {
      if (input.isDefault === true) {
        this.db
          .prepare(`UPDATE projects SET is_default = 0 WHERE workspace_id = ?`)
          .run(workspaceId);
      }
      if (nextSlug !== existing.slug) {
        rewriteProjectSlugRefs(this.db, workspaceId, existing.slug, nextSlug);
        bumpIdentityEpoch(this.db);
        this.identity.bumpVersion();
      }
      this.db
        .prepare(
          `UPDATE projects SET slug = ?, title = ?, description = ?, backend_slugs_json = ?,
           tool_prefix_json = ?, is_default = ?, updated_at = ?
           WHERE id = ? AND workspace_id = ?`,
        )
        .run(
          nextSlug,
          title,
          description,
          JSON.stringify(backendSlugs),
          toolPrefix?.length ? JSON.stringify(toolPrefix) : null,
          isDefault ? 1 : 0,
          nowIso(),
          existing.id,
          workspaceId,
        );
      if (!nested) this.db.exec("COMMIT");
    } catch (err) {
      if (!nested) {
        try {
          this.db.exec("ROLLBACK");
        } catch {
          /* already rolled back */
        }
      }
      throw err;
    }
    return this.getProject(workspaceId, existing.id);
  }

  deleteProject(workspaceId: string, idOrSlug: string): boolean {
    const existing = this.getProject(workspaceId, idOrSlug);
    if (!existing) return false;
    if (existing.slug === "default" || existing.isDefault) {
      throw new Error("cannot delete the default project");
    }
    const res = this.db
      .prepare(`DELETE FROM projects WHERE id = ? AND workspace_id = ?`)
      .run(existing.id, workspaceId);
    return Number(res.changes) > 0;
  }

  /** Mint short-lived mf_sess_* bound to key + project */
  createProjectSession(
    workspaceId: string,
    keyId: string,
    projectId: string,
    ttlMs = 12 * 60 * 60 * 1000,
  ): ProjectSessionCreated {
    const project = this.getProject(workspaceId, projectId);
    if (!project) throw new Error("project not found");
    const { token, prefix, hash } = mintSessionToken();
    const id = newId("mss");
    const createdAt = nowIso();
    const expiresAt = new Date(Date.now() + ttlMs).toISOString();
    this.db
      .prepare(
        `INSERT INTO project_sessions (
          id, workspace_id, key_id, project_id, token_hash, prefix,
          expires_at, created_at, revoked_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
      )
      .run(
        id,
        workspaceId,
        keyId,
        project.id,
        hash,
        prefix,
        expiresAt,
        createdAt,
      );
    return {
      id,
      keyId,
      projectId: project.id,
      projectSlug: project.slug,
      expiresAt,
      createdAt,
      token,
    };
  }

  authenticateProjectSession(token: string): {
    workspaceId: string;
    keyId: string;
    keyName: string;
    scopes: ApiKeyScopes | null;
    projectId: string;
    projectSlug: string;
    projectSessionId: string;
  } | null {
    if (!token.startsWith("mf_sess_")) return null;
    const hash = hashToken(token);
    const row = this.db
      .prepare(
        `SELECT s.*, k.name AS key_name, k.scopes_json, k.revoked_at AS key_revoked,
                p.slug AS project_slug
         FROM project_sessions s
         JOIN api_keys k ON k.id = s.key_id
         JOIN projects p ON p.id = s.project_id
         WHERE s.token_hash = ?`,
      )
      .get(hash) as Record<string, unknown> | undefined;
    if (!row || row.revoked_at != null || row.key_revoked != null) return null;
    if (String(row.expires_at) < nowIso()) return null;
    return {
      workspaceId: String(row.workspace_id),
      keyId: String(row.key_id),
      keyName: String(row.key_name),
      scopes: parseScopes(row.scopes_json),
      projectId: String(row.project_id),
      projectSlug: String(row.project_slug),
      projectSessionId: String(row.id),
    };
  }

  listAuthzRules(workspaceId: string): AuthzRule[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM authz_rules WHERE workspace_id = ? ORDER BY priority DESC, name ASC`,
      )
      .all(workspaceId) as Record<string, unknown>[];
    return rows.map(rowAuthzRule);
  }

  getAuthzRule(workspaceId: string, id: string): AuthzRule | null {
    const row = this.db
      .prepare(`SELECT * FROM authz_rules WHERE id = ? AND workspace_id = ?`)
      .get(id, workspaceId) as Record<string, unknown> | undefined;
    return row ? rowAuthzRule(row) : null;
  }

  createAuthzRule(workspaceId: string, input: CreateAuthzRuleInput): AuthzRule {
    const name = String(input.name ?? "").trim();
    if (!name) throw new Error("name required");
    const match = normalizeMatch(input.match);
    if (!authzMatchHasConstraint(match)) {
      throw new Error(
        "authz rule match must include tools, prefixes, backends, placements, or keyIds",
      );
    }
    const requirement = parseAuthzRequirement(input.requirement) ?? "notify_approve";
    const now = nowIso();
    const rec: AuthzRule = {
      id: newId("azr"),
      workspaceId,
      name,
      enabled: input.enabled !== false,
      priority: clampPriority(input.priority, 0),
      match,
      requirement,
      ttlSeconds: clampAuthzTtl(input.ttlSeconds),
      mfaReuseSeconds: clampMfaReuse(input.mfaReuseSeconds),
      createdAt: now,
      updatedAt: now,
    };
    this.db
      .prepare(
        `INSERT INTO authz_rules (
          id, workspace_id, name, enabled, priority, match_json, requirement,
          ttl_seconds, mfa_reuse_seconds, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        rec.id,
        rec.workspaceId,
        rec.name,
        rec.enabled ? 1 : 0,
        rec.priority,
        JSON.stringify(rec.match),
        rec.requirement,
        rec.ttlSeconds,
        rec.mfaReuseSeconds,
        rec.createdAt,
        rec.updatedAt,
      );
    return rec;
  }

  updateAuthzRule(
    workspaceId: string,
    id: string,
    input: UpdateAuthzRuleInput,
  ): AuthzRule | null {
    const existing = this.getAuthzRule(workspaceId, id);
    if (!existing) return null;
    const name =
      input.name !== undefined ? String(input.name).trim() : existing.name;
    if (!name) throw new Error("name required");
    const match =
      input.match !== undefined ? normalizeMatch(input.match) : existing.match;
    if (!authzMatchHasConstraint(match)) {
      throw new Error(
        "authz rule match must include tools, prefixes, backends, placements, or keyIds",
      );
    }
    const requirement =
      input.requirement !== undefined
        ? (parseAuthzRequirement(input.requirement) ?? existing.requirement)
        : existing.requirement;
    const updated: AuthzRule = {
      ...existing,
      name,
      enabled:
        input.enabled !== undefined ? Boolean(input.enabled) : existing.enabled,
      priority:
        input.priority !== undefined
          ? clampPriority(input.priority, existing.priority)
          : existing.priority,
      match,
      requirement,
      ttlSeconds:
        input.ttlSeconds !== undefined
          ? clampAuthzTtl(input.ttlSeconds)
          : existing.ttlSeconds,
      mfaReuseSeconds:
        input.mfaReuseSeconds !== undefined
          ? clampMfaReuse(input.mfaReuseSeconds)
          : existing.mfaReuseSeconds,
      updatedAt: nowIso(),
    };
    this.db
      .prepare(
        `UPDATE authz_rules SET
          name = ?, enabled = ?, priority = ?, match_json = ?, requirement = ?,
          ttl_seconds = ?, mfa_reuse_seconds = ?, updated_at = ?
         WHERE id = ? AND workspace_id = ?`,
      )
      .run(
        updated.name,
        updated.enabled ? 1 : 0,
        updated.priority,
        JSON.stringify(updated.match),
        updated.requirement,
        updated.ttlSeconds,
        updated.mfaReuseSeconds,
        updated.updatedAt,
        id,
        workspaceId,
      );
    return updated;
  }

  deleteAuthzRule(workspaceId: string, id: string): boolean {
    const res = this.db
      .prepare(`DELETE FROM authz_rules WHERE id = ? AND workspace_id = ?`)
      .run(id, workspaceId);
    return Number(res.changes) > 0;
  }

  createApproval(input: {
    workspaceId: string;
    ruleId: string;
    keyId: string;
    tool: string;
    arguments: Record<string, unknown> | null;
    backendSlug: string | null;
    requirement: AuthzRequirement;
    ttlSeconds: number;
  }): { approval: Approval; decideToken: string | null } {
    if (containsSecretRef(input.arguments) || containsSecretRef(input.tool)) {
      throw new LegacySecretRefError();
    }
    const now = nowIso();
    const ttl = clampAuthzTtl(input.ttlSeconds);
    const expiresAt = new Date(Date.now() + ttl * 1000).toISOString();
    const id = newId("appr");
    const minted = mintDecideToken();
    this.db
      .prepare(
        `INSERT INTO approvals (
          id, workspace_id, rule_id, key_id, tool, arguments_json, backend_slug,
          status, requirement, mfa_satisfied_at, decided_by_key_id, expires_at,
          created_at, decided_at, decide_token_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, NULL, NULL, ?, ?, NULL, ?)`,
      )
      .run(
        id,
        input.workspaceId,
        input.ruleId,
        input.keyId,
        input.tool,
        sealApprovalArgs(this.masterKey, input.arguments),
        input.backendSlug,
        input.requirement,
        expiresAt,
        now,
        minted.hash,
      );
    return {
      approval: this.getApproval(input.workspaceId, id, { redact: false })!,
      decideToken: minted.token,
    };
  }

  getApproval(
    workspaceId: string,
    id: string,
    opts: { redact?: boolean } = {},
  ): Approval | null {
    const row = this.db
      .prepare(
        `SELECT a.*, k.name AS key_name, k.prefix AS key_prefix
         FROM approvals a
         LEFT JOIN api_keys k ON k.id = a.key_id
         WHERE a.id = ? AND a.workspace_id = ?`,
      )
      .get(id, workspaceId) as Record<string, unknown> | undefined;
    if (!row) return null;
    return rowApproval(row, opts.redact !== false, this.masterKey);
  }

  listApprovals(
    workspaceId: string,
    opts: { status?: ApprovalStatus | "all"; limit?: number } = {},
  ): Array<
    Approval & { remainingSeconds: number; ruleName: string | null }
  > {
    this.expireOverdueApprovals(workspaceId);
    const limit = Math.min(Math.max(opts.limit ?? 50, 1), 200);
    const status = opts.status && opts.status !== "all" ? opts.status : null;
    const rows = (
      status
        ? (this.db
            .prepare(
              `SELECT a.*, k.name AS key_name, k.prefix AS key_prefix, r.name AS rule_name
               FROM approvals a
               LEFT JOIN api_keys k ON k.id = a.key_id
               LEFT JOIN authz_rules r ON r.id = a.rule_id
               WHERE a.workspace_id = ? AND a.status = ?
               ORDER BY a.created_at DESC LIMIT ?`,
            )
            .all(workspaceId, status, limit) as Record<string, unknown>[])
        : (this.db
            .prepare(
              `SELECT a.*, k.name AS key_name, k.prefix AS key_prefix, r.name AS rule_name
               FROM approvals a
               LEFT JOIN api_keys k ON k.id = a.key_id
               LEFT JOIN authz_rules r ON r.id = a.rule_id
               WHERE a.workspace_id = ?
               ORDER BY a.created_at DESC LIMIT ?`,
            )
            .all(workspaceId, limit) as Record<string, unknown>[])
    );
    return rows.map((r) => {
      const a = rowApproval(r, true, this.masterKey);
      return toPublicApproval(a, {
        ruleName: r.rule_name == null ? null : String(r.rule_name),
      });
    });
  }

  countPendingApprovals(workspaceId: string): number {
    this.expireOverdueApprovals(workspaceId);
    const row = this.db
      .prepare(
        `SELECT COUNT(*) AS n FROM approvals WHERE workspace_id = ? AND status = 'pending'`,
      )
      .get(workspaceId) as { n: number | bigint };
    return Number(row.n);
  }

  /** Run fn in one write transaction (BEGIN IMMEDIATE); nested calls join the outer one. */
  private inTx<T>(fn: () => T): T {
    if (this.txDepth > 0) return fn();
    this.db.exec("BEGIN IMMEDIATE");
    this.txDepth++;
    try {
      const out = fn();
      this.txDepth--;
      this.db.exec("COMMIT");
      return out;
    } catch (err) {
      this.txDepth--;
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // already rolled back
      }
      throw err;
    }
  }

  private txDepth = 0;

  decideApproval(
    workspaceId: string,
    id: string,
    input: {
      status: Extract<ApprovalStatus, "approved" | "denied">;
      decidedByKeyId?: string | null;
      mfaSatisfied?: boolean;
    },
  ): Approval | null {
    const now = nowIso();
    const changed = this.inTx(() => {
      const res = this.db
        .prepare(
          `UPDATE approvals SET
             status = ?, decided_by_key_id = ?, decided_at = ?,
             mfa_satisfied_at = CASE WHEN ? = 1 THEN ? ELSE mfa_satisfied_at END,
             decide_token_hash = NULL
           WHERE id = ? AND workspace_id = ? AND status = 'pending'`,
        )
        .run(
          input.status,
          input.decidedByKeyId ?? null,
          now,
          input.mfaSatisfied ? 1 : 0,
          input.mfaSatisfied ? now : null,
          id,
          workspaceId,
        );
      if (Number(res.changes) === 0) return false;
      // approved arguments are still needed by the waiting gate (consumeApprovedArguments)
      if (input.status === "denied") this.retireSealedArgs(workspaceId, id);
      return true;
    });
    if (!changed) return null;
    return this.getApproval(workspaceId, id, { redact: false });
  }

  /**
   * Replace a resolved approval's sealed raw arguments with their audit-sanitized form, so raw
   * values do not outlive the decision. Only rows sealed by this version are touched; plain
   * legacy rows, pending approvals and blobs that cannot be opened are left alone. Returns true
   * when a row was rewritten. Callers hold the transaction.
   */
  private retireSealedArgs(workspaceId: string, id: string): boolean {
    const row = this.db
      .prepare(
        `SELECT tool, arguments_json FROM approvals
         WHERE id = ? AND workspace_id = ? AND status != 'pending'`,
      )
      .get(id, workspaceId) as
      | { tool: unknown; arguments_json: unknown }
      | undefined;
    if (!row || !isSealedApprovalArgs(row.arguments_json)) return false;
    const read = readApprovalArgs(this.masterKey, row.arguments_json);
    if (read.state !== "sealed" || !read.args) return false;
    const safe =
      APPROVAL_ARGS_SAN_PREFIX +
      JSON.stringify(
        sanitizeForAudit(
          redactAdminToolAuditArgs(String(row.tool ?? ""), read.args),
        ),
      );
    const res = this.db
      .prepare(
        `UPDATE approvals SET arguments_json = ?
         WHERE id = ? AND workspace_id = ? AND arguments_json = ?`,
      )
      .run(safe, id, workspaceId, row.arguments_json);
    return Number(res.changes) > 0;
  }

  retireApprovalArguments(workspaceId: string, id: string): boolean {
    return this.inTx(() => this.retireSealedArgs(workspaceId, id));
  }

  /**
   * The gate's read of an approved call's frozen arguments, retired in the same transaction.
   * Fails closed: a blob that cannot be opened, or one already retired, is never dispatched.
   */
  consumeApprovedArguments(workspaceId: string, id: string): ConsumedApprovalArgs {
    return this.inTx((): ConsumedApprovalArgs => {
      const row = this.db
        .prepare(
          `SELECT status, arguments_json FROM approvals WHERE id = ? AND workspace_id = ?`,
        )
        .get(id, workspaceId) as { status: unknown; arguments_json: unknown } | undefined;
      if (!row || String(row.status) !== "approved") return { ok: false, reason: "not_approved" };
      const read = readApprovalArgs(this.masterKey, row.arguments_json);
      if (read.state === "unreadable") return { ok: false, reason: "unreadable" };
      if (read.state === "retired") return { ok: false, reason: "retired" };
      if (read.state === "sealed") this.retireSealedArgs(workspaceId, id);
      return { ok: true, args: read.args };
    });
  }

  /**
   * Startup sweep: retire sealed arguments left on rows that are no longer pending (for example
   * an approval decided while its gate was gone). Legacy plaintext rows are never touched.
   * Only the serving gateway runs this; CLI stores must not, a live gate may still need them.
   */
  sweepResolvedSealedApprovalArgs(): number {
    return this.inTx(() => {
      const rows = this.db
        .prepare(
          `SELECT id, workspace_id FROM approvals
           WHERE status != 'pending' AND arguments_json LIKE '${APPROVAL_ARGS_ENC_PREFIX}%'`,
        )
        .all() as Array<{ id: string; workspace_id: string }>;
      let n = 0;
      for (const r of rows) if (this.retireSealedArgs(String(r.workspace_id), String(r.id))) n++;
      return n;
    });
  }

  expireApproval(workspaceId: string, id: string): Approval | null {
    const now = nowIso();
    const changed = this.inTx(() => {
      const res = this.db
        .prepare(
          `UPDATE approvals SET status = 'expired', decided_at = ?
           WHERE id = ? AND workspace_id = ? AND status = 'pending'`,
        )
        .run(now, id, workspaceId);
      if (Number(res.changes) === 0) return false;
      this.retireSealedArgs(workspaceId, id);
      return true;
    });
    if (!changed) return null;
    return this.getApproval(workspaceId, id, { redact: false });
  }

  expireOverdueApprovals(workspaceId: string): number {
    const now = nowIso();
    return this.inTx(() => {
      const sealed = this.db
        .prepare(
          `SELECT id FROM approvals
           WHERE workspace_id = ? AND status = 'pending' AND expires_at < ?
             AND arguments_json LIKE '${APPROVAL_ARGS_ENC_PREFIX}%'`,
        )
        .all(workspaceId, now) as Array<{ id: string }>;
      const res = this.db
        .prepare(
          `UPDATE approvals SET status = 'expired', decided_at = ?
           WHERE workspace_id = ? AND status = 'pending' AND expires_at < ?`,
        )
        .run(now, workspaceId, now);
      for (const r of sealed) this.retireSealedArgs(workspaceId, String(r.id));
      return Number(res.changes);
    });
  }

  getOperatorMfa(
    workspaceId: string,
    operatorKeyId: string,
  ): { enrolled: boolean; pending: boolean } {
    const row = this.db
      .prepare(
        `SELECT enrolled_at FROM operator_mfa WHERE workspace_id = ? AND operator_key_id = ?`,
      )
      .get(workspaceId, operatorKeyId) as
      | { enrolled_at: string | null }
      | undefined;
    if (!row) return { enrolled: false, pending: false };
    return {
      enrolled: Boolean(row.enrolled_at),
      pending: !row.enrolled_at,
    };
  }

  upsertOperatorMfaPending(
    workspaceId: string,
    operatorKeyId: string,
    secretEnc: string,
  ): void {
    const now = nowIso();
    const existing = this.db
      .prepare(
        `SELECT id FROM operator_mfa WHERE workspace_id = ? AND operator_key_id = ?`,
      )
      .get(workspaceId, operatorKeyId) as { id: string } | undefined;
    if (existing) {
      this.db
        .prepare(
          `UPDATE operator_mfa SET secret_enc = ?, enrolled_at = NULL, updated_at = ?
           WHERE id = ?`,
        )
        .run(secretEnc, now, existing.id);
      return;
    }
    this.db
      .prepare(
        `INSERT INTO operator_mfa (
          id, workspace_id, operator_key_id, kind, secret_enc, enrolled_at, created_at, updated_at
        ) VALUES (?, ?, ?, 'totp', ?, NULL, ?, ?)`,
      )
      .run(newId("mfa"), workspaceId, operatorKeyId, secretEnc, now, now);
  }

  markOperatorMfaEnrolled(
    workspaceId: string,
    operatorKeyId: string,
  ): boolean {
    const now = nowIso();
    const res = this.db
      .prepare(
        `UPDATE operator_mfa SET enrolled_at = ?, updated_at = ?
         WHERE workspace_id = ? AND operator_key_id = ?`,
      )
      .run(now, now, workspaceId, operatorKeyId);
    return Number(res.changes) > 0;
  }

  getOperatorMfaSecretEnc(
    workspaceId: string,
    operatorKeyId: string,
  ): { secretEnc: string; enrolled: boolean } | null {
    const row = this.db
      .prepare(
        `SELECT secret_enc, enrolled_at FROM operator_mfa
         WHERE workspace_id = ? AND operator_key_id = ?`,
      )
      .get(workspaceId, operatorKeyId) as
      | { secret_enc: string; enrolled_at: string | null }
      | undefined;
    if (!row) return null;
    return { secretEnc: String(row.secret_enc), enrolled: Boolean(row.enrolled_at) };
  }

  deleteOperatorMfa(workspaceId: string, operatorKeyId: string): boolean {
    const res = this.db
      .prepare(
        `DELETE FROM operator_mfa WHERE workspace_id = ? AND operator_key_id = ?`,
      )
      .run(workspaceId, operatorKeyId);
    return Number(res.changes) > 0;
  }

  getPushVapid(workspaceId: string): {
    publicKey: string;
    privateKey: string;
    subject: string;
  } {
    const row = this.db
      .prepare(
        `SELECT public_key, private_enc, subject FROM push_vapid WHERE workspace_id = ?`,
      )
      .get(workspaceId) as
      | { public_key: string; private_enc: string; subject: string }
      | undefined;
    if (row) {
      const privateKey = unseal<string>(this.masterKey, String(row.private_enc));
      return {
        publicKey: String(row.public_key),
        privateKey,
        subject: String(row.subject),
      };
    }
    const keys = webpush.generateVAPIDKeys();
    const subject = "mailto:mcp-flow@localhost";
    this.db
      .prepare(
        `INSERT INTO push_vapid (workspace_id, public_key, private_enc, subject, created_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(
        workspaceId,
        keys.publicKey,
        seal(this.masterKey, keys.privateKey),
        subject,
        nowIso(),
      );
    return {
      publicKey: keys.publicKey,
      privateKey: keys.privateKey,
      subject,
    };
  }

  listPushSubscriptions(workspaceId: string): Array<{
    id: string;
    endpoint: string;
    p256dh: string;
    auth: string;
    createdAt: string;
  }> {
    const rows = this.db
      .prepare(
        `SELECT id, endpoint, p256dh, auth, created_at FROM push_subscriptions
         WHERE workspace_id = ? ORDER BY created_at DESC`,
      )
      .all(workspaceId) as Record<string, unknown>[];
    return rows.map((r) => ({
      id: String(r.id),
      endpoint: String(r.endpoint),
      p256dh: String(r.p256dh),
      auth: String(r.auth),
      createdAt: String(r.created_at),
    }));
  }

  listPushSubscriptionsPublic(workspaceId: string): PushSubscriptionPublic[] {
    return this.listPushSubscriptions(workspaceId).map((s) => ({
      id: s.id,
      endpointHint: endpointHint(s.endpoint),
      createdAt: s.createdAt,
    }));
  }

  upsertPushSubscription(input: {
    workspaceId: string;
    operatorKeyId: string;
    endpoint: string;
    p256dh: string;
    auth: string;
    /** T2.4: human approver agent that owns this device (agt_…); null = workspace operator device */
    agentId?: string | null;
  }): PushSubscriptionPublic {
    const endpoint = String(input.endpoint ?? "").trim();
    const p256dh = String(input.p256dh ?? "").trim();
    const auth = String(input.auth ?? "").trim();
    if (!endpoint.startsWith("https://") && !endpoint.startsWith("http://")) {
      throw new Error("invalid push endpoint");
    }
    if (!p256dh || !auth) throw new Error("push keys required");
    const existing = this.db
      .prepare(`SELECT id FROM push_subscriptions WHERE endpoint = ?`)
      .get(endpoint) as { id: string } | undefined;
    const now = nowIso();
    if (existing) {
      this.db
        .prepare(
          `UPDATE push_subscriptions SET workspace_id = ?, operator_key_id = ?, agent_id = ?,
           p256dh = ?, auth = ?, created_at = ? WHERE id = ?`,
        )
        .run(
          input.workspaceId,
          input.operatorKeyId,
          input.agentId ?? null,
          p256dh,
          auth,
          now,
          existing.id,
        );
      return {
        id: existing.id,
        endpointHint: endpointHint(endpoint),
        createdAt: now,
      };
    }
    const count = this.listPushSubscriptions(input.workspaceId).length;
    if (count >= PUSH_SUB_CAP) {
      throw new Error(`at most ${PUSH_SUB_CAP} push subscriptions per workspace`);
    }
    const id = newId("psub");
    this.db
      .prepare(
        `INSERT INTO push_subscriptions (
          id, workspace_id, operator_key_id, agent_id, endpoint, p256dh, auth, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.workspaceId,
        input.operatorKeyId,
        input.agentId ?? null,
        endpoint,
        p256dh,
        auth,
        now,
      );
    return { id, endpointHint: endpointHint(endpoint), createdAt: now };
  }

  /** T2.4: subscriptions owned by the given human approver agents. */
  listApproverPushSubscriptions(
    workspaceId: string,
    agentIds: string[],
  ): Array<{ id: string; agentId: string; endpoint: string; p256dh: string; auth: string }> {
    if (!agentIds.length) return [];
    const rows = this.db
      .prepare(
        `SELECT id, agent_id, endpoint, p256dh, auth FROM push_subscriptions
          WHERE workspace_id = ? AND agent_id IN (SELECT value FROM json_each(?))`,
      )
      .all(workspaceId, JSON.stringify(agentIds)) as Record<string, unknown>[];
    return rows.map((r) => ({
      id: String(r.id),
      agentId: String(r.agent_id),
      endpoint: String(r.endpoint),
      p256dh: String(r.p256dh),
      auth: String(r.auth),
    }));
  }

  /** Link an existing subscription to a human approver agent (trigger rejects non-humans). */
  setPushSubscriptionAgent(workspaceId: string, id: string, agentId: string | null): boolean {
    const res = this.db
      .prepare(`UPDATE push_subscriptions SET agent_id = ? WHERE id = ? AND workspace_id = ?`)
      .run(agentId, id, workspaceId);
    return Number(res.changes) > 0;
  }

  deletePushSubscription(workspaceId: string, id: string): boolean {
    const res = this.db
      .prepare(
        `DELETE FROM push_subscriptions WHERE id = ? AND workspace_id = ?`,
      )
      .run(id, workspaceId);
    return Number(res.changes) > 0;
  }

  deletePushSubscriptionByEndpoint(
    workspaceId: string,
    endpoint: string,
  ): boolean {
    const res = this.db
      .prepare(
        `DELETE FROM push_subscriptions WHERE workspace_id = ? AND endpoint = ?`,
      )
      .run(workspaceId, endpoint);
    return Number(res.changes) > 0;
  }

  lookupPushDecision(
    id: string,
    token: string,
  ):
    | { ok: true; approval: Approval }
    | {
        ok: false;
        error: "not_found" | "invalid_token" | "not_pending";
      } {
    const row = this.db
      .prepare(
        `SELECT a.*, k.name AS key_name, k.prefix AS key_prefix, a.decide_token_hash AS decide_token_hash
         FROM approvals a
         LEFT JOIN api_keys k ON k.id = a.key_id
         WHERE a.id = ?`,
      )
      .get(id) as Record<string, unknown> | undefined;
    if (!row) return { ok: false, error: "not_found" };
    const stored = String(row.decide_token_hash ?? "");
    const got = hashDecideToken(token);
    if (!stored || !safeEqualStr(stored, got)) {
      return { ok: false, error: "invalid_token" };
    }
    const approval = rowApproval(row, true, this.masterKey);
    if (approval.status !== "pending") {
      return { ok: false, error: "not_pending" };
    }
    return { ok: true, approval };
  }
}
