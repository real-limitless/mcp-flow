import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { ListingClient } from "./listing-client.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import type { CallToolResult, Tool } from "@modelcontextprotocol/sdk/types.js";
import { DEFAULT_BACKEND_INIT_HARD_TIMEOUT_MS, DEFAULT_BACKEND_INIT_TIMEOUT_MS } from "../config.js";
import { type Store } from "../db/store.js";
import { toPublicBackend } from "../db/store.js";
import { spawnFingerprint } from "./runtime-fingerprint.js";
import type { BackendRecord, Placement } from "../types.js";
import { splitQualifiedToolName } from "../types.js";
import { connectOci } from "./runners/oci.js";
import {
  armStdioReap,
  connectStdioCommand,
  disarmStdioReap,
  isLiving,
  killLiveStdio,
} from "./runners/stdio.js";
import type { EdgeRouter } from "../edge/router.js";
import { redactLog } from "../log/redact-lines.js";
import { applySidecarEnv, ociNetworkMode } from "../egress/sidecar.js";
import { createSafeFetch } from "../oauth/fetch.js";
import { getOauthRow } from "../db/oauth-store.js";
import {
  NeedsReauthError,
  StoreOauthProvider,
} from "../oauth/provider.js";

export interface NamespacedTool extends Tool {
  /** Original upstream tool name */
  upstreamName: string;
  backendSlug: string;
  backendId: string;
}

export function namespaceTool(slug: string, name: string): string {
  return `${slug}__${name}`;
}

/** tools/call result plus whether a request was sent to the backend and its measured latency. */
export type UpstreamCallResult = CallToolResult & {
  sent: boolean;
  /** Elapsed ms from sending the request to the backend until response/error/timeout arrived. */
  backendLatencyMs?: number;
  /** True when the upstream call failed due to a timeout. */
  timedOut?: boolean;
};

export interface ToolListBackendTiming {
  slug: string;
  source: "cache" | "fetch" | "degraded";
  latencyMs: number;
  timedOut: boolean;
}

export interface ToolListTiming {
  /** Wall-clock ms spent fetching from upstream backends (null when 0 backends or all cache hits). */
  backendLatencyMs: number | null;
  timedOut: boolean;
  backends: ToolListBackendTiming[];
}

/**
 * Split "slug__tool". Pass the workspace's backend slugs so a legacy slug containing "__" resolves to
 * the longest matching backend (QA v5.6 check 6); without them the first "__" splits.
 */
export function parseNamespacedTool(
  namespaced: string,
  slugs?: Iterable<string>,
): { slug: string; tool: string } | null {
  return splitQualifiedToolName(namespaced, slugs);
}

interface PooledClient {
  backendId: string;
  client: Client;
  transport: Transport;
  tools: Tool[];
  fetchedAt: number;
  dispose?: () => Promise<void>;
  placementMode: string;
  deviceId?: string;
  /** Transport closed or failed. The pool entry must not be reused. */
  dead: boolean;
  /** Env, command, image, and sandbox this process was started with. */
  spawnFingerprint?: string;
}

/** Re-list tools on the open client after this age. Do not reconnect. */
const TOOL_CACHE_MS = 30_000;
/** Background warm refreshes open clients at half the listing TTL so a session never fans out. */
const TOOL_CACHE_REFRESH_MS = Math.floor(TOOL_CACHE_MS / 2);

export interface ToolListHealth {
  slug: string;
  status: "ready" | "degraded" | "cold";
  /** Why the last list left this backend out or stale. Null when ready or not yet listed. */
  reason: string | null;
  ageMs: number | null;
}

interface ToolListCacheEntry {
  workspaceId: string;
  slug: string;
  fingerprint: string;
  tools: NamespacedTool[];
  fetchedAt: number;
  status: "ready" | "degraded";
  reason?: string;
  /** Listings before this instant do not wait on the backend again. */
  blockedUntil: number;
}

/** A tools/list waiter gave up. The fetch keeps running and may fill the cache later. */
class ListTimeout extends Error {
  constructor(readonly slug: string, readonly waitMs: number) {
    super(`not ready after ${waitMs} ms`);
    this.name = "ListTimeout";
  }
}

function toolListFingerprint(backend: BackendRecord): string {
  return [
    backend.updatedAt,
    backend.enabled ? "1" : "0",
    backend.transport,
    backend.url ?? "",
    backend.commandJson ?? "",
    backend.image ?? "",
    backend.toolAllowlistJson ?? "",
    backend.placementJson,
    backend.connectionId ?? "",
  ].join("\n");
}

/**
 * How long closeAll waits for an in-flight connect before killing the spawn. A slow npx install or a
 * hung initialize cannot stretch shutdown past the budget: 7 s max grace + this + the 1 s group kill
 * leaves >= 1 s of the 10 s stop budget (V53 headroom; asserted in server.ts and tests).
 */
export const INFLIGHT_CLOSE_DEADLINE_MS = 500;

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

const TRANSPORT_ERRNO = new Set([
  "ECONNRESET",
  "ECONNREFUSED",
  "EPIPE",
  "ETIMEDOUT",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "ECONNABORTED",
  "EAI_AGAIN",
]);

/**
 * Socket and stdio disconnects. Not tool errors.
 * JSON-RPC -32000 is also used for ordinary request failures, so the code
 * alone is not enough — the message has to say the connection died.
 */
export function isTransportOrConnectionError(err: unknown): boolean {
  if (typeof err === "string") return transportMessage(err);
  if (!err || typeof err !== "object") return false;
  const code = (err as { code?: unknown }).code;
  if (typeof code === "string") {
    if (TRANSPORT_ERRNO.has(code) || code.startsWith("UND_ERR_")) return true;
  }
  const message = err instanceof Error ? err.message : String(err);
  return transportMessage(message);
}

function publicUpstreamError(err: unknown): string {
  if (err instanceof NeedsReauthError) return err.message;
  return redactLog(err instanceof Error ? err : String(err));
}

function transportMessage(message: string): boolean {
  return /connection closed|not connected|econnreset|econnrefused|\bepipe\b|socket hang up|fetch failed|broken pipe|other side closed|process exited/i.test(
    message,
  );
}

/** The SDK rejects with this before Protocol.request writes to the transport. */
function isPreWriteRejection(err: unknown): boolean {
  const message = err instanceof Error ? err.message : String(err);
  return /not connected/i.test(message);
}

function sameRpcId(left: unknown, right: unknown): boolean {
  if (typeof left === "number" && typeof right === "number") return left === right;
  if (typeof left === "string" && typeof right === "string") return left === right;
  if (
    (typeof left === "number" && typeof right === "string") ||
    (typeof left === "string" && typeof right === "number")
  ) {
    return String(left) === String(right);
  }
  return false;
}

/**
 * The child acknowledged this JSON-RPC id. A resolved stdin write is not
 * enough: the peer can accept the bytes and exit before reading them.
 */
function messageAcksRequest(message: unknown, requestId: string | number): boolean {
  if (!message || typeof message !== "object") return false;
  const msg = message as {
    id?: unknown;
    method?: unknown;
    params?: { progressToken?: unknown };
  };
  if (sameRpcId(msg.id, requestId)) return true;
  return (
    msg.method === "notifications/progress" &&
    sameRpcId(msg.params?.progressToken, requestId)
  );
}

/**
 * V53-F4: a backend that did not finish initialize + tools/list within the init timeout, or is in
 * the fail-fast cooldown after one. Typed so the gateway returns backend_unavailable instead of
 * waiting (QA v5.3/v5.4: one hung backend made every agent call wait ~60 s).
 */
export type BackendUnavailableCause =
  /** still initializing past the caller wait; the init continues in the background */
  | "starting"
  /** the attempt hit the hard ceiling and was killed; backing off */
  | "init_timeout"
  /** the process exited / errored during init; backing off */
  | "init_failed"
  /** in the backoff window after init_timeout / init_failed */
  | "cooling_down";

export class BackendUnavailableError extends Error {
  readonly code = "backend_unavailable";
  constructor(
    readonly backendSlug: string,
    readonly cause_: BackendUnavailableCause,
    readonly retryAfterMs: number,
  ) {
    super(
      cause_ === "starting"
        ? `backend ${backendSlug} is still starting; retry in ${retryAfterMs} ms (backend_unavailable)`
        : cause_ === "init_timeout"
          ? `backend ${backendSlug} did not initialize in time (backend_unavailable)`
          : cause_ === "init_failed"
            ? `backend ${backendSlug} failed to start; retry in ${retryAfterMs} ms (backend_unavailable)`
            : `backend ${backendSlug} is unavailable after a failed start; retry in ${retryAfterMs} ms (backend_unavailable)`,
    );
    this.name = "BackendUnavailableError";
  }
}

/** SDK / transport request timeout (McpError RequestTimeout -32001 or timeout error). */
export function isRequestTimeout(err: unknown): boolean {
  const code = (err as { code?: unknown } | null)?.code;
  const name = err instanceof Error ? err.name : "";
  const message = err instanceof Error ? err.message : String(err);
  return (
    code === -32001 ||
    code === "ETIMEDOUT" ||
    name === "TimeoutError" ||
    /request timed out|timed? ?out|device_timeout/i.test(message)
  );
}

export interface UpstreamPoolOptions {
  /**
   * How long a caller waits for a backend that is still starting (ms), and the bound for a
   * tools/list refresh on an open client. Past it the caller gets backend_unavailable ("starting");
   * the init itself is NOT cut off (QA v5.5: a 25 s cold start must come up, not loop).
   */
  initTimeoutMs?: number;
  /** Absolute ceiling for one init attempt (ms); past it the spawn is killed and the backend backs off. */
  initHardTimeoutMs?: number;
  /** How long a workspace listing waits for one backend before omitting it from that listing (ms). */
  listWaitMs?: number;
  /** First backoff after a hard-ceiling timeout (ms); doubles per consecutive failure up to stuckBackoffMaxMs. */
  stuckCooldownMs?: number;
  stuckBackoffMaxMs?: number;
  /** First backoff after a process exit / error during init (ms); doubles up to crashBackoffMaxMs. */
  crashBackoffMs?: number;
  crashBackoffMaxMs?: number;
  /** Optional per-call timeout passed to upstream MCP tools/call requests (ms). */
  callTimeoutMs?: number;
}

export const DEFAULT_LIST_WAIT_MS = 5_000;
export const DEFAULT_STUCK_COOLDOWN_MS = 30_000;
export const DEFAULT_STUCK_BACKOFF_MAX_MS = 600_000;
export const DEFAULT_CRASH_BACKOFF_MS = 1_000;
export const DEFAULT_CRASH_BACKOFF_MAX_MS = 60_000;
/** retry_after_ms suggested to a caller that gave up on a backend that is still starting. */
export const STARTING_RETRY_MS = 5_000;

/** Exponential backoff: base * 2^(failures-1), capped. */
export function backoffMs(failures: number, base: number, max: number): number {
  return Math.min(max, base * 2 ** Math.min(Math.max(failures, 1) - 1, 30));
}

interface BackendHealth {
  failures: number;
  until: number;
  cause: "init_timeout" | "init_failed";
}

function parsePlacement(backend: BackendRecord): Placement {
  try {
    return JSON.parse(backend.placementJson) as Placement;
  } catch {
    return { mode: "remote" };
  }
}

export class UpstreamPool {
  private allowPrivateUrls: boolean;
  private pool = new Map<string, PooledClient>();
  /** In-flight connect, one per backend. Removed when the attempt settles. */
  private inflight = new Map<string, Promise<PooledClient>>();
  private refreshInflight = new Map<string, Promise<void>>();
  private closingEntries = new WeakMap<PooledClient, Promise<void>>();
  /** Close already started; getClient waits so a replacement cannot overlap. */
  private retiring = new Map<string, Promise<void>>();
  private edgeRouter: EdgeRouter | null = null;
  private closing = false;
  private drain: Promise<void> | null = null;
  /** Bumped by closeAll so a connect that finishes late cannot rejoin the pool. */
  private generation = 0;
  /**
   * Tool names already learned from a tools/list or an open client.
   * Read-only lookups must not connect or spawn a backend.
   */
  private knownNames = new Map<string, Set<string>>();

  private readonly initTimeoutMs: number;
  private readonly initHardTimeoutMs: number;
  private readonly listWaitMs: number;
  private readonly stuckCooldownMs: number;
  private readonly stuckBackoffMaxMs: number;
  private readonly crashBackoffMs: number;
  private readonly crashBackoffMaxMs: number;
  private readonly callTimeoutMs?: number;
  /** QA v5.5: backendId -> consecutive init failures and the end of the current backoff window. */
  private health = new Map<string, BackendHealth>();
  /** Start time of the in-flight init attempt (callers wait until start + initTimeoutMs at most). */
  private attemptStart = new Map<string, number>();
  /** Backends whose current attempt was given up on by a caller or omitted from a listing. */
  private lateAttempt = new Set<string>();
  private toolsChangedListeners = new Set<(workspaceId: string, backendSlug: string) => void>();
  /** Last record seen per pooled backend id (workspace + slug for tools-changed events). */
  private backendRecords = new Map<string, BackendRecord>();
  /** Number of init attempts started per backend id (tests / diagnostics). */
  readonly spawnCount = new Map<string, number>();
  /** Namespaced tools served to sessions. Refreshed in the background. */
  private toolLists = new Map<string, ToolListCacheEntry>();
  private maintenance: ReturnType<typeof setInterval> | null = null;
  private warmChain: Promise<void> = Promise.resolve();

  constructor(
    private store: Store,
    opts: UpstreamPoolOptions & { allowPrivateUrls?: boolean } = {},
  ) {
    this.allowPrivateUrls = opts.allowPrivateUrls ?? false;
    this.initTimeoutMs = opts.initTimeoutMs ?? DEFAULT_BACKEND_INIT_TIMEOUT_MS;
    // config clamps hard >= soft; a pool built with hard < soft simply fails callers at the hard ceiling
    this.initHardTimeoutMs = opts.initHardTimeoutMs ?? Math.max(this.initTimeoutMs, DEFAULT_BACKEND_INIT_HARD_TIMEOUT_MS);
    this.listWaitMs = Math.min(opts.listWaitMs ?? DEFAULT_LIST_WAIT_MS, this.initTimeoutMs);
    this.stuckCooldownMs = opts.stuckCooldownMs ?? DEFAULT_STUCK_COOLDOWN_MS;
    this.stuckBackoffMaxMs = Math.max(this.stuckCooldownMs, opts.stuckBackoffMaxMs ?? DEFAULT_STUCK_BACKOFF_MAX_MS);
    this.crashBackoffMs = opts.crashBackoffMs ?? DEFAULT_CRASH_BACKOFF_MS;
    this.crashBackoffMaxMs = Math.max(this.crashBackoffMs, opts.crashBackoffMaxMs ?? DEFAULT_CRASH_BACKOFF_MAX_MS);
    this.callTimeoutMs = opts.callTimeoutMs;
    store.onBackendRetired((workspaceId, slug, backendId) => {
      this.forgetBackendTools(workspaceId, slug);
      if (!backendId || !this.edgeRouter) return;
      const backend = this.store.getBackendById(backendId);
      if (backend) void this.edgeRouter.stopRuntime(backend);
    });
  }

  /**
   * QA v5.5 item 2: subscribe to "this backend's tools changed" (a late init finished, or a refresh
   * returned a different tool set). The gateway turns it into notifications/tools/list_changed.
   */
  onToolsChanged(fn: (workspaceId: string, backendSlug: string) => void): () => void {
    this.toolsChangedListeners.add(fn);
    return () => {
      this.toolsChangedListeners.delete(fn);
    };
  }

  private emitToolsChanged(backend: BackendRecord): void {
    for (const fn of [...this.toolsChangedListeners]) {
      try {
        fn(backend.workspaceId, backend.slug);
      } catch {
        /* a listener failure never affects the pool */
      }
    }
  }

  /** Record a failed init attempt; returns the typed error for the caller that owned it. */
  private recordFailure(backend: BackendRecord, cause: "init_timeout" | "init_failed"): BackendUnavailableError {
    const failures = (this.health.get(backend.id)?.failures ?? 0) + 1;
    const delay =
      cause === "init_timeout"
        ? backoffMs(failures, this.stuckCooldownMs, this.stuckBackoffMaxMs)
        : backoffMs(failures, this.crashBackoffMs, this.crashBackoffMaxMs);
    this.health.set(backend.id, { failures, until: Date.now() + delay, cause });
    console.error(
      cause === "init_timeout"
        ? `[mcp-flow] backend ${backend.slug} did not initialize within the ${this.initHardTimeoutMs} ms hard ceiling; stopped it; next attempt in ${delay} ms (failure ${failures})`
        : `[mcp-flow] backend ${backend.slug} failed during init; next attempt in ${delay} ms (failure ${failures})`,
    );
    return new BackendUnavailableError(backend.slug, cause, delay);
  }

  setEdgeRouter(router: EdgeRouter | null): void {
    this.edgeRouter = router;
  }

  private rememberNames(workspaceId: string, names: Iterable<string>): void {
    let known = this.knownNames.get(workspaceId);
    if (!known) {
      known = new Set();
      this.knownNames.set(workspaceId, known);
    }
    for (const name of names) known.add(name);
  }

  private forgetBackendTools(workspaceId: string, slug: string): void {
    const known = this.knownNames.get(workspaceId);
    if (known) {
      for (const name of known) {
        if (parseNamespacedTool(name, this.backendSlugs(workspaceId))?.slug === slug) known.delete(name);
      }
    }
    for (const [id, entry] of this.toolLists) {
      if (entry.workspaceId === workspaceId && entry.slug === slug) this.toolLists.delete(id);
    }
  }

  private allowSet(backend: BackendRecord): Set<string> | null {
    if (!backend.toolAllowlistJson) return null;
    try {
      const parsed = JSON.parse(backend.toolAllowlistJson) as unknown;
      if (!Array.isArray(parsed)) return new Set();
      return new Set(parsed.filter((item): item is string => typeof item === "string"));
    } catch {
      return new Set();
    }
  }

  /** Cached name still belongs to an enabled backend and its current allowlist. */
  private nameStillListed(workspaceId: string, name: string): boolean {
    const parsed = parseNamespacedTool(name, this.backendSlugs(workspaceId));
    if (!parsed) return false;
    const backend = this.store.getBackend(workspaceId, parsed.slug);
    if (!backend?.enabled) return false;
    const allow = this.allowSet(backend);
    return !allow || allow.has(parsed.tool);
  }

  /**
   * Namespaced tools this process has already listed or still has open,
   * limited to backends that are enabled now and tools on the current allowlist.
   * Does not connect, refresh, or spawn a backend. Dispatch must not use this.
   */
  knownToolNames(workspaceId: string): ReadonlySet<string> {
    const names = new Set<string>();
    for (const name of this.knownNames.get(workspaceId) ?? []) {
      if (this.nameStillListed(workspaceId, name)) names.add(name);
    }
    for (const backend of this.store.listEnabledBackends(workspaceId)) {
      const pooled = this.pool.get(backend.id);
      if (!pooled) continue;
      const allow = this.allowSet(backend);
      for (const tool of pooled.tools) {
        if (allow && !allow.has(tool.name)) continue;
        names.add(namespaceTool(backend.slug, tool.name));
      }
    }
    return names;
  }

  private closeEntry(entry: PooledClient): Promise<void> {
    const pending = this.closingEntries.get(entry);
    if (pending) return pending;
    const job = (async () => {
      try {
        await entry.client.close();
      } catch {
        /* ignore */
      }
      // V53-F3: Client.close() skips the transport once it has already closed (backend crashed),
      // so close a stdio transport directly too; its group kill is idempotent.
      if (entry.transport instanceof StdioClientTransport) {
        try {
          await entry.transport.close();
        } catch {
          /* ignore */
        }
      }
      if (entry.dispose) {
        try {
          await entry.dispose();
        } catch {
          /* ignore */
        }
      }
    })();
    this.closingEntries.set(entry, job);
    return job;
  }

  async closeAll(): Promise<void> {
    if (this.drain) return this.drain;
    this.drain = this.drainPool().finally(() => {
      this.drain = null;
    });
    return this.drain;
  }

  private async drainPool(): Promise<void> {
    this.closing = true;
    this.generation += 1;
    if (this.maintenance) {
      clearInterval(this.maintenance);
      this.maintenance = null;
    }
    this.toolLists.clear();
    // QA v5.5 note: no backoff / attempt state survives closeAll
    this.health.clear();
    this.attemptStart.clear();
    this.lateAttempt.clear();
    try {
      const pending = [...this.inflight.values()];
      this.inflight.clear();
      const entries = [...this.pool.values()];
      this.pool.clear();

      let pendingSettled = pending.length === 0;
      const pendingDone = Promise.allSettled(pending).then(() => {
        pendingSettled = true;
      });
      // Close clients we already have while the connect deadline runs.
      const closingKnown = Promise.allSettled(
        entries.map((entry) => this.closeEntry(entry)),
      );

      const stopPending = async () => {
        if (pendingSettled) return;
        await Promise.race([pendingDone, sleep(INFLIGHT_CLOSE_DEADLINE_MS)]);
        if (pendingSettled) return;
        armStdioReap();
        await killLiveStdio();
      };

      await Promise.all([closingKnown, stopPending()]);

      const late = [...this.pool.values()];
      this.pool.clear();
      await Promise.allSettled(late.map((entry) => this.closeEntry(entry)));
    } finally {
      disarmStdioReap();
      this.closing = false;
    }
  }

  invalidate(backendId?: string): void {
    if (!backendId) {
      void this.closeAll();
      return;
    }
    this.toolLists.delete(backendId);
    void this.retire(backendId);
  }

  /**
   * Drop a backend and finish closing its client before any replacement spawn.
   * Callers that only need a best-effort drop can ignore the promise; getClient waits.
   */
  private retire(backendId: string): Promise<void> {
    this.toolLists.delete(backendId);
    const current = this.retiring.get(backendId);
    if (current) return current;
    const entry = this.pool.get(backendId);
    const pending = this.inflight.get(backendId);
    if (entry) this.pool.delete(backendId);
    if (pending) this.inflight.delete(backendId);
    const job = (async () => {
      if (pending) {
        try {
          const next = await pending;
          if (this.pool.get(backendId) === next) this.pool.delete(backendId);
          if (next !== entry) await this.closeEntry(next);
        } catch {
          /* connect failed; nothing new to keep */
        }
      }
      if (entry) await this.closeEntry(entry);
    })();
    this.retiring.set(backendId, job);
    void job.finally(() => {
      if (this.retiring.get(backendId) === job) this.retiring.delete(backendId);
    });
    return job;
  }

  private async connectRemote(backend: BackendRecord): Promise<PooledClient> {
    if (
      backend.transport !== "streamable-http" &&
      backend.transport !== "sse"
    ) {
      throw new Error(
        `remote placement requires http/sse transport (got ${backend.transport})`,
      );
    }
    if (!backend.url) {
      throw new Error(`backend ${backend.slug} has no url`);
    }

    const headers = { ...this.store.decryptHeaders(backend) };
    const url = new URL(backend.url);
    const egress = this.store.egressFor(backend);

    const client = new ListingClient(
      { name: "mcp-flow-upstream", version: "0.1.0" },
      { capabilities: {} },
    );

    let transport: Transport;
    const oauth = getOauthRow(this.store.db, backend.id);
    if (oauth) {
      for (const name of Object.keys(headers)) {
        if (name.toLowerCase() === "authorization") delete headers[name];
      }
      const provider = new StoreOauthProvider({
        store: this.store,
        backendId: backend.id,
        workspaceId: backend.workspaceId,
        slug: backend.slug,
        redirectUri: oauth.redirectUri,
        interactive: false,
        allowPrivateUrls: this.allowPrivateUrls,
        onRefreshFailure: (code) => {
          this.store.writeAudit({
            workspaceId: backend.workspaceId,
            action: "oauth.refresh_failure",
            backendSlug: backend.slug,
            detail: { error: code },
          });
        },
      });
      await provider.prepareForConnect();
      const requestInit: RequestInit = { headers };
      const fetch = createSafeFetch(this.allowPrivateUrls, { egress });
      // Do not set SSE eventSourceInit: the SDK then skips the bearer token.
      transport =
        backend.transport === "sse"
          ? new SSEClientTransport(url, { authProvider: provider, requestInit, fetch })
          : new StreamableHTTPClientTransport(url, {
              authProvider: provider,
              requestInit,
              fetch,
            });
    } else if (egress) {
      const requestInit: RequestInit = { headers };
      const fetch = createSafeFetch(this.allowPrivateUrls, {
        egress,
        requireHttps: false,
      });
      transport =
        backend.transport === "sse"
          ? new SSEClientTransport(url, { requestInit, fetch })
          : new StreamableHTTPClientTransport(url, { requestInit, fetch });
    } else {
      const requestInit: RequestInit = { headers };
      transport =
        backend.transport === "sse"
          ? new SSEClientTransport(url, { requestInit })
          : new StreamableHTTPClientTransport(url, { requestInit });
    }

    try {
      // QA v5.5: the attempt itself is bounded by the hard ceiling; callers stop waiting much earlier
      const opts = { timeout: this.initHardTimeoutMs };
      await client.connect(transport, opts);
      const listed = await client.listTools(undefined, opts);
      return {
        backendId: backend.id,
        client,
        transport,
        tools: listed.tools ?? [],
        fetchedAt: Date.now(),
        placementMode: "remote",
        dead: false,
      };
    } catch (err) {
      try {
        await client.close();
      } catch {
        /* ignore */
      }
      throw err;
    }
  }

  private async connectCentralSandbox(
    backend: BackendRecord,
  ): Promise<PooledClient> {
    const egress = this.store.egressFor(backend);
    const env = applySidecarEnv(this.store.decryptEnv(backend), egress);
    const pub = toPublicBackend(backend);

    if (backend.transport === "stdio") {
      if (!pub.command?.length) {
        throw new Error(`stdio backend ${backend.slug} has no command`);
      }
      const run = await connectStdioCommand({
        command: pub.command,
        env,
        timeoutMs: this.initHardTimeoutMs,
      });
      return {
        backendId: backend.id,
        client: run.client,
        transport: run.transport,
        tools: run.tools,
        fetchedAt: Date.now(),
        dispose: run.dispose,
        placementMode: "central-sandbox",
        dead: false,
      };
    }

    if (backend.transport === "oci") {
      if (!backend.image) {
        throw new Error(`oci backend ${backend.slug} has no image`);
      }
      const run = await connectOci({
        image: backend.image,
        command: pub.command,
        env,
        sandbox: pub.sandbox,
        networkMode: ociNetworkMode(pub.sandbox, egress),
        timeoutMs: this.initHardTimeoutMs,
      });
      return {
        backendId: backend.id,
        client: run.client,
        transport: run.transport,
        tools: run.tools,
        fetchedAt: Date.now(),
        dispose: run.dispose,
        placementMode: "central-sandbox",
        dead: false,
      };
    }

    throw new Error(
      `central-sandbox does not support transport ${backend.transport}`,
    );
  }

  private async connect(backend: BackendRecord): Promise<PooledClient> {
    const placement = parsePlacement(backend);
    const mode = placement.mode ?? "remote";

    if (mode === "remote") {
      return this.connectRemote(backend);
    }

    if (mode === "central-sandbox") {
      return this.connectCentralSandbox(backend);
    }

    if (mode === "edge-sandbox" || mode === "edge-bare") {
      if (!this.edgeRouter) {
        throw new Error(
          `placement ${mode} requires edge hub (not configured)`,
        );
      }
      // Edge path uses RPC, not a local pooled client — handled in call/list
      throw new Error(`EDGE_ROUTE:${mode}`);
    }

    throw new Error(`placement ${mode} is not implemented`);
  }

  private refreshTools(entry: PooledClient): Promise<void> {
    const current = this.refreshInflight.get(entry.backendId);
    if (current) return current;
    const job = (async () => {
      const listed = await entry.client.listTools(undefined, { timeout: this.initTimeoutMs });
      const names = (t: Tool[]) => t.map((x) => x.name).sort().join("\n");
      const changed = names(entry.tools) !== names(listed.tools ?? []);
      entry.tools = listed.tools ?? [];
      entry.fetchedAt = Date.now();
      const backend = this.backendRecords.get(entry.backendId);
      if (changed && backend && this.pool.get(entry.backendId) === entry) this.emitToolsChanged(backend);
    })();
    this.refreshInflight.set(entry.backendId, job);
    // then(f, f), not finally(): a failed refresh (V53-F4 timeout) must not become an unhandled rejection
    const done = () => {
      if (this.refreshInflight.get(entry.backendId) === job) {
        this.refreshInflight.delete(entry.backendId);
      }
    };
    job.then(done, done);
    return job;
  }

  /** Drop the pool entry when its transport closes or the connection fails. */
  private watchTransport(entry: PooledClient): void {
    entry.client.onclose = () => {
      entry.dead = true;
      if (this.pool.get(entry.backendId) === entry) void this.retire(entry.backendId);
    };
    entry.client.onerror = (error: Error) => {
      if (!isTransportOrConnectionError(error)) return;
      entry.dead = true;
      if (this.pool.get(entry.backendId) === entry) void this.retire(entry.backendId);
    };
  }

  /** False when the SDK has dropped the transport or the stdio process is dead or a zombie. */
  private transportAlive(entry: PooledClient): boolean {
    if (entry.dead) return false;
    const client = entry.client as Client & { transport?: unknown };
    if (!client.transport) return false;
    const transport = entry.transport as { pid?: number | null };
    if (!("pid" in transport)) return true;
    const pid = transport.pid;
    if (pid == null) return false;
    return isLiving(pid);
  }

  private async connectAndStore(backend: BackendRecord): Promise<PooledClient> {
    const generation = this.generation;
    const entry = await this.connect(backend);
    this.watchTransport(entry);
    if (this.closing || generation !== this.generation || entry.dead) {
      await this.closeEntry(entry);
      throw new Error(entry.dead ? "Not connected" : "upstream pool is closing");
    }
    const previous = this.pool.get(backend.id);
    if (previous && previous !== entry) {
      await this.closeEntry(previous);
    }
    if (this.closing || entry.dead) {
      await this.closeEntry(entry);
      throw new Error(entry.dead ? "Not connected" : "upstream pool is closing");
    }
    entry.spawnFingerprint = this.fingerprintFor(backend);
    this.pool.set(backend.id, entry);
    return entry;
  }

  /** Env and launch config the next spawn would use. Compared with the live child. */
  private fingerprintFor(backend: BackendRecord): string {
    let env: Record<string, string> = {};
    try {
      env = applySidecarEnv(this.store.decryptEnv(backend), this.store.egressFor(backend));
    } catch {
      env = {};
    }
    return spawnFingerprint(backend, env);
  }

  private async getClient(caller: BackendRecord): Promise<PooledClient> {
    const backend = this.store.getBackendById(caller.id) ?? caller;
    const retiring = this.retiring.get(backend.id);
    if (retiring) await retiring;
    if (this.closing) throw new Error("upstream pool is closing");

    const existing = this.pool.get(backend.id);
    const fingerprint = this.fingerprintFor(backend);
    if (
      existing &&
      !existing.dead &&
      this.transportAlive(existing) &&
      existing.spawnFingerprint &&
      existing.spawnFingerprint !== fingerprint
    ) {
      await this.retire(backend.id);
    }
    const live = this.pool.get(backend.id);
    if (live && !live.dead && this.transportAlive(live)) {
      if (Date.now() - live.fetchedAt >= TOOL_CACHE_MS) {
        try {
          await this.refreshTools(live);
        } catch (err) {
          if (isRequestTimeout(err)) {
            // V53-F4: an open client that stopped answering tools/list is retired, not waited on
            if (this.pool.get(backend.id) === live) await this.retire(backend.id);
            throw this.recordFailure(backend, "init_timeout");
          }
          if (this.pool.get(backend.id) === live) await this.retire(backend.id);
          if (!isTransportOrConnectionError(err)) throw err;
        }
      }
      if (
        this.pool.get(backend.id) === live &&
        !live.dead &&
        this.transportAlive(live)
      ) {
        return live;
      }
    } else if (live) {
      await this.retire(backend.id);
    }

    let pending = this.inflight.get(backend.id);
    if (!pending) {
      // QA v5.5: fail fast (no respawn) inside the backoff window after a failed attempt
      const h = this.health.get(backend.id);
      if (h && Date.now() < h.until) {
        throw new BackendUnavailableError(backend.slug, "cooling_down", h.until - Date.now());
      }
      pending = this.startAttempt(backend);
    }
    return this.waitForAttempt(backend, pending);
  }

  /**
   * One init attempt, shared by every caller. It runs until it succeeds, the process exits/errors
   * (backoff 1 s, 2 s, ... 60 s) or the hard ceiling (killed; backoff 30 s, 60 s, ... 10 min).
   * Callers giving up never cut it short (QA v5.5 item 1).
   */
  private startAttempt(backend: BackendRecord): Promise<PooledClient> {
    const generation = this.generation;
    this.spawnCount.set(backend.id, (this.spawnCount.get(backend.id) ?? 0) + 1);
    this.backendRecords.set(backend.id, backend);
    const promise = (async () => {
      const attempt = this.connectAndStore(backend);
      let timer: ReturnType<typeof setTimeout> | undefined;
      // backstop for a spawn that never reaches the SDK request timeouts
      const backstop = new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new BackendUnavailableError(backend.slug, "init_timeout", 0)), this.initHardTimeoutMs + 2_000);
      });
      try {
        const entry = await Promise.race([attempt, backstop]);
        this.health.delete(backend.id);
        if (this.lateAttempt.delete(backend.id)) this.emitToolsChanged(backend);
        return entry;
      } catch (err) {
        this.lateAttempt.delete(backend.id);
        if (this.closing || generation !== this.generation) throw err; // shutdown, not a backend failure
        if (err instanceof BackendUnavailableError || isRequestTimeout(err)) {
          // backstop case: a connect that still succeeds later is pooled and clears the backoff
          attempt.then(
            () => {
              this.health.delete(backend.id);
              this.emitToolsChanged(backend);
            },
            () => {},
          );
          throw this.recordFailure(backend, "init_timeout");
        }
        this.recordFailure(backend, "init_failed");
        throw err;
      } finally {
        if (timer) clearTimeout(timer);
      }
    })();
    this.inflight.set(backend.id, promise);
    this.attemptStart.set(backend.id, Date.now());
    const done = () => {
      if (this.inflight.get(backend.id) === promise) {
        this.inflight.delete(backend.id);
        this.attemptStart.delete(backend.id);
      }
    };
    promise.then(done, done);
    return promise;
  }

  /** Wait for the shared attempt, but never past attempt start + initTimeoutMs. */
  private async waitForAttempt(backend: BackendRecord, attempt: Promise<PooledClient>): Promise<PooledClient> {
    const started = this.attemptStart.get(backend.id) ?? Date.now();
    const remaining = started + this.initTimeoutMs - Date.now();
    const giveUp = (): never => {
      attempt.catch(() => {}); // settles later: pooled (then list_changed) or a recorded failure
      if (!this.lateAttempt.has(backend.id)) {
        this.lateAttempt.add(backend.id);
        console.error(
          `[mcp-flow] backend ${backend.slug} still initializing after ${this.initTimeoutMs} ms; callers get backend_unavailable while it continues (hard ceiling ${this.initHardTimeoutMs} ms)`,
        );
      }
      const hardLeft = Math.max(1, started + this.initHardTimeoutMs - Date.now());
      throw new BackendUnavailableError(backend.slug, "starting", Math.min(STARTING_RETRY_MS, hardLeft));
    };
    if (remaining <= 0) return giveUp();
    const notReady = Symbol("not-ready");
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const got = await Promise.race([
        attempt,
        new Promise<typeof notReady>((resolve) => {
          timer = setTimeout(() => resolve(notReady), remaining);
        }),
      ]);
      if (got === notReady) return giveUp();
      return got;
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  /** Apply the current allowlist and namespace. Does not talk to the backend. */
  private namespaceTools(backend: BackendRecord, tools: Tool[]): NamespacedTool[] {
    const allow = backend.toolAllowlistJson
      ? new Set(JSON.parse(backend.toolAllowlistJson) as string[])
      : null;
    const out: NamespacedTool[] = [];
    for (const t of tools) {
      if (allow && !allow.has(t.name)) continue;
      out.push({
        ...t,
        name: namespaceTool(backend.slug, t.name),
        description: t.description
          ? `[${backend.slug}] ${t.description}`
          : `[${backend.slug}] ${t.name}`,
        upstreamName: t.name,
        backendSlug: backend.slug,
        backendId: backend.id,
      });
    }
    return out;
  }

  private writeReady(backend: BackendRecord, tools: NamespacedTool[], generation: number): void {
    if (generation !== this.generation) return;
    const current = this.store.getBackend(backend.workspaceId, backend.slug);
    if (!current || toolListFingerprint(current) !== toolListFingerprint(backend)) return;
    const placement = parsePlacement(current);
    if (placement.mode !== "edge-sandbox" && placement.mode !== "edge-bare") {
      const pooled = this.pool.get(backend.id);
      if (!pooled || pooled.dead) return;
    }
    this.toolLists.set(backend.id, {
      workspaceId: backend.workspaceId,
      slug: backend.slug,
      fingerprint: toolListFingerprint(backend),
      tools,
      fetchedAt: Date.now(),
      status: "ready",
      blockedUntil: 0,
    });
  }

  private markDegraded(
    backend: BackendRecord,
    reason: string,
    tools: NamespacedTool[],
    blockedUntil: number,
    generation: number,
  ): void {
    if (generation !== this.generation) return;
    const current = this.store.getBackend(backend.workspaceId, backend.slug);
    if (!current || toolListFingerprint(current) !== toolListFingerprint(backend)) return;
    const existing = this.toolLists.get(backend.id);
    if (existing?.status === "ready" && existing.fingerprint === toolListFingerprint(backend) && existing.tools.length > 0 && tools.length === 0) {
      tools = existing.tools;
    }
    this.toolLists.set(backend.id, {
      workspaceId: backend.workspaceId,
      slug: backend.slug,
      fingerprint: toolListFingerprint(backend),
      tools,
      fetchedAt: existing?.fetchedAt ?? Date.now(),
      status: "degraded",
      reason,
      blockedUntil,
    });
  }

  /**
   * Namespaced, allowlisted tools of one backend. Throws on failure (BackendUnavailableError when stuck).
   * `edgeTimeoutMs` bounds an edge tools.list RPC. Remote and stdio callers keep the init timeouts;
   * the listing waiter applies listWaitMs around this call.
   */
  private async toolsOf(backend: BackendRecord, edgeTimeoutMs?: number): Promise<NamespacedTool[]> {
    const generation = this.generation;
    const placement = parsePlacement(backend);
    let tools: Tool[];
    if (placement.mode === "edge-sandbox" || placement.mode === "edge-bare") {
      if (!this.edgeRouter) return [];
      tools = await this.edgeRouter.listTools(backend, edgeTimeoutMs);
    } else {
      tools = (await this.getClient(backend)).tools;
    }
    const out = this.namespaceTools(backend, tools);
    this.writeReady(backend, out, generation);
    return out;
  }

  /**
   * V53-F4: tools of ONE backend, for routing an agent call. Never waits on other backends.
   * A disabled backend lists nothing. Waits at most the init timeout, then throws
   * BackendUnavailableError (also at once during the cooldown).
   */
  async listBackendTools(workspaceId: string, backend: BackendRecord): Promise<NamespacedTool[]> {
    if (!backend.enabled || backend.workspaceId !== workspaceId) return [];
    try {
      return await this.toolsOf(backend);
    } catch (err) {
      if (err instanceof BackendUnavailableError) throw err;
      if (isTransportOrConnectionError(err)) await this.retire(backend.id);
      // QA v5.5: an init that exited / errored is typed for agents too (not "unknown_tool")
      const h = this.health.get(backend.id);
      if (h?.cause === "init_failed" && Date.now() < h.until) {
        throw new BackendUnavailableError(backend.slug, "init_failed", h.until - Date.now());
      }
      throw err;
    }
  }

  /** Ready namespaced tools younger than maxAge. Null when the caller should load. */
  private cachedTools(backend: BackendRecord, maxAge: number): NamespacedTool[] | null {
    const cached = this.toolLists.get(backend.id);
    if (!cached || cached.status !== "ready") return null;
    if (cached.fingerprint !== toolListFingerprint(backend)) return null;
    if (Date.now() - cached.fetchedAt >= maxAge) return null;
    const pooled = this.pool.get(backend.id);
    if (pooled && Date.now() - pooled.fetchedAt >= maxAge) return null;
    return cached.tools;
  }

  private async withListCap<T>(backend: BackendRecord, job: Promise<T>): Promise<T> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(
        () => reject(new ListTimeout(backend.slug, this.listWaitMs)),
        this.listWaitMs,
      );
    });
    try {
      return await Promise.race([job, timeout]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  /**
   * One backend's tools for a listing. A fresh cache does not call upstream. A backend that
   * already used up listWaitMs is not waited on again until that window passes. Any fetch is
   * raced against listWaitMs so one slow backend cannot hold the others.
   */
  private async loadBackendTools(
    backend: BackendRecord,
    refreshIfOlderThan = TOOL_CACHE_MS,
  ): Promise<{ tools: NamespacedTool[]; source: "cache" | "fetch" | "degraded"; latencyMs: number; timedOut: boolean }> {
    const hit = this.cachedTools(backend, refreshIfOlderThan);
    if (hit) return { tools: hit, source: "cache", latencyMs: 0, timedOut: false };

    const fp = toolListFingerprint(backend);
    const cached = this.toolLists.get(backend.id);
    const pooled = this.pool.get(backend.id);
    const pooledStale = Boolean(pooled && Date.now() - pooled.fetchedAt >= TOOL_CACHE_MS);
    if (
      cached &&
      cached.fingerprint === fp &&
      cached.status === "degraded" &&
      cached.blockedUntil > Date.now() &&
      !pooledStale
    ) {
      return { tools: cached.tools, source: "degraded", latencyMs: 0, timedOut: false };
    }

    const generation = this.generation;
    const started = Date.now();
    const pooledOpen =
      pooled && !pooled.dead && this.transportAlive(pooled) ? pooled : undefined;
    const forceRefresh = Boolean(
      pooledOpen && Date.now() - pooledOpen.fetchedAt >= refreshIfOlderThan,
    );
    const job = forceRefresh
      ? this.refreshTools(pooledOpen!).then(() => this.namespaceTools(backend, pooledOpen!.tools))
      : this.toolsOf(backend, this.listWaitMs);
    job.catch(() => {});
    try {
      const tools = await this.withListCap(backend, job);
      const elapsed = Math.max(0, Date.now() - started);
      if (forceRefresh) this.writeReady(backend, tools, generation);
      console.error(
        `[mcp-flow] tools/list: backend ${backend.slug} ${tools.length} tools in ${elapsed} ms`,
      );
      return { tools, source: "fetch", latencyMs: elapsed, timedOut: false };
    } catch (err) {
      const elapsed = Math.max(0, Date.now() - started);
      const timedOut =
        err instanceof ListTimeout ||
        (err instanceof Error && /device_timeout/i.test(err.message));
      if (timedOut) {
        // QA v5.5 item 2: when this backend's init finishes, clients get tools/list_changed
        if (this.inflight.has(backend.id)) this.lateAttempt.add(backend.id);
        const reason = `not ready after ${this.listWaitMs} ms`;
        const stale = cached && cached.fingerprint === fp ? cached.tools : [];
        this.markDegraded(backend, reason, stale, Date.now() + this.listWaitMs, generation);
        if (forceRefresh && pooledOpen) {
          job.then(
            (tools) => {
              if (this.pool.get(backend.id) === pooledOpen) this.writeReady(backend, tools, generation);
            },
            () => {},
          );
        }
        console.error(
          stale.length
            ? `[mcp-flow] tools/list: backend ${backend.slug} degraded (${reason}) after ${elapsed} ms; serving ${stale.length} cached tools`
            : `[mcp-flow] tools/list: backend ${backend.slug} not ready after ${this.listWaitMs} ms; omitted from this listing`,
        );
        return { tools: stale, source: "degraded", latencyMs: elapsed, timedOut: true };
      }
      const reason = publicUpstreamError(err);
      console.error(`[mcp-flow] tools/list failed for backend ${backend.slug}:`, reason);
      if (!(err instanceof BackendUnavailableError) && isTransportOrConnectionError(err)) {
        await this.retire(backend.id);
      }
      const stale = cached && cached.fingerprint === fp ? cached.tools : [];
      this.markDegraded(backend, reason, stale, 0, generation);
      return { tools: stale, source: "degraded", latencyMs: elapsed, timedOut: false };
    }
  }

  /**
   * All enabled backends' tools plus per-backend fetch timing for audit logging.
   */
  async listNamespacedToolsWithTiming(
    workspaceId: string,
    onlySlugs?: ReadonlySet<string>,
  ): Promise<{ tools: NamespacedTool[]; timing: ToolListTiming }> {
    const started = Date.now();
    // QA v5.5 note A: a caller scoped to a project never waits on (or starts) backends outside it
    const backends = this.store.listEnabledBackends(workspaceId).filter((b) => !onlySlugs || onlySlugs.has(b.slug));
    // QA v5.6 check 6: resolution set read up front (sync), never after the awaits below (store may be closed)
    const slugs = this.backendSlugs(workspaceId);
    const parts = await Promise.all(
      backends.map(async (backend) => ({
        slug: backend.slug,
        ...(await this.loadBackendTools(backend)),
      })),
    );
    const out = parts.flatMap((part) => part.tools);

    // QA v5.6 check 6: a name owned by a longer slug ("a__b__echo" -> "a__b") is never listed for the
    // shorter one ("a", tool "b__echo"): it could not be called. Names stay unique.
    const seen = new Set<string>();
    const listed = out.filter((t) => {
      if (parseNamespacedTool(t.name, slugs)?.slug !== t.backendSlug || seen.has(t.name)) return false;
      seen.add(t.name);
      return true;
    });
    listed.sort((a, b) => a.name.localeCompare(b.name));
    this.rememberNames(workspaceId, listed.map((tool) => tool.name));
    const cache = parts.filter((part) => part.source === "cache").length;
    const fetched = parts.filter((part) => part.source === "fetch").length;
    const degraded = parts.filter((part) => part.source === "degraded").length;
    const elapsed = Math.max(0, Date.now() - started);
    console.error(
      `[mcp-flow] tools/list: ${listed.length} tools, cache ${cache}, fetched ${fetched}, degraded ${degraded} in ${elapsed} ms`,
    );
    const contacted = parts.some((part) => part.source !== "cache");
    const timing: ToolListTiming = {
      backendLatencyMs: contacted ? elapsed : null,
      timedOut: parts.some((part) => part.timedOut),
      backends: parts.map((part) => ({
        slug: part.slug,
        source: part.source,
        latencyMs: part.latencyMs,
        timedOut: part.timedOut,
      })),
    };
    return { tools: listed, timing };
  }

  /**
   * All enabled backends' tools. Each backend is capped at listWaitMs. A fresh per-backend
   * cache is returned without a fetch so a new session does not fan out. A backend that misses
   * the cap is marked degraded; its connect keeps running and a later list picks up the tools.
   */
  async listNamespacedTools(workspaceId: string, onlySlugs?: ReadonlySet<string>): Promise<NamespacedTool[]> {
    const { tools } = await this.listNamespacedToolsWithTiming(workspaceId, onlySlugs);
    return tools;
  }

  /** Per-backend listing state for the workspace. Disabled backends are omitted. */
  toolListHealth(workspaceId: string): ToolListHealth[] {
    return this.store.listEnabledBackends(workspaceId).map((backend) => {
      const cached = this.toolLists.get(backend.id);
      if (!cached || cached.fingerprint !== toolListFingerprint(backend)) {
        return { slug: backend.slug, status: "cold", reason: null, ageMs: null };
      }
      return {
        slug: backend.slug,
        status: cached.status,
        reason: cached.reason ?? null,
        ageMs: Date.now() - cached.fetchedAt,
      };
    });
  }

  /**
   * Fill tool-list caches off the request path. Boot and a half-TTL interval call this.
   * One backend at a time, with a yield between them, so a refresh cannot stack schema
   * work across the whole catalog on one event-loop turn.
   */
  warmToolLists(): Promise<void> {
    this.warmChain = this.warmChain.then(() => this.warmOnce()).catch((err) => {
      console.error(`[mcp-flow] tool list warm: ${publicUpstreamError(err)}`);
    });
    return this.warmChain;
  }

  /** Start the boot warm and the background refresh. Idempotent. Stopped by closeAll. */
  startToolListMaintenance(): void {
    if (this.maintenance) return;
    void this.warmToolLists();
    const timer = setInterval(() => {
      void this.warmToolLists();
    }, TOOL_CACHE_REFRESH_MS);
    timer.unref();
    this.maintenance = timer;
  }

  private enabledBackends(): BackendRecord[] {
    let rows: { id: string }[];
    try {
      rows = this.store.db
        .prepare(`SELECT DISTINCT workspace_id AS id FROM backends WHERE enabled = 1`)
        .all() as { id: string }[];
    } catch {
      return [];
    }
    const out: BackendRecord[] = [];
    for (const row of rows) {
      try {
        out.push(...this.store.listEnabledBackends(row.id));
      } catch {
        return out;
      }
    }
    return out;
  }

  private async warmOnce(): Promise<void> {
    if (this.closing) return;
    for (const backend of this.enabledBackends()) {
      if (this.closing) return;
      await new Promise<void>((resolve) => {
        setImmediate(resolve);
      });
      await this.loadBackendTools(backend, TOOL_CACHE_REFRESH_MS);
    }
  }

  /** Every backend slug in the workspace (enabled or not): the set qualified names resolve against. */
  backendSlugs(workspaceId: string): string[] {
    return this.store.listBackends(workspaceId).map((b) => b.slug);
  }

  /**
   * Whether slug__tool can be sent to its enabled backend right now.
   * Looks up that backend only. Does not use the audit name cache and does not send a tools/call.
   */
  async toolIsCallable(workspaceId: string, namespacedName: string): Promise<boolean> {
    const parsed = parseNamespacedTool(namespacedName, this.backendSlugs(workspaceId));
    if (!parsed) return false;
    const backend = this.store.getBackend(workspaceId, parsed.slug);
    if (!backend?.enabled) return false;
    const allow = this.allowSet(backend);
    if (allow && !allow.has(parsed.tool)) return false;
    const placement = parsePlacement(backend);
    try {
      if (placement.mode === "edge-sandbox" || placement.mode === "edge-bare") {
        if (!this.edgeRouter) return false;
        const tools = await this.edgeRouter.listTools(backend);
        return tools.some((tool) => tool.name === parsed.tool);
      }
      const pooled = await this.getClient(backend);
      return pooled.tools.some((tool) => tool.name === parsed.tool);
    } catch (err) {
      if (err instanceof BackendUnavailableError) throw err;
      if (isTransportOrConnectionError(err)) await this.retire(backend.id);
      return false;
    }
  }

  private notSent(text: string): UpstreamCallResult {
    return {
      isError: true,
      sent: false,
      content: [{ type: "text", text }],
    };
  }

  private upstreamError(
    slug: string,
    err: unknown,
    sent: boolean,
    backendLatencyMs?: number,
    timedOut?: boolean,
  ): UpstreamCallResult {
    return {
      isError: true,
      sent,
      ...(backendLatencyMs !== undefined ? { backendLatencyMs } : {}),
      ...(timedOut ? { timedOut: true } : {}),
      content: [
        {
          type: "text",
          text: `Upstream error (${slug}): ${publicUpstreamError(err)}`,
        },
      ],
    };
  }

  /**
   * Resolve slug__tool on the matching enabled backend and call it.
   * sent is true only after that backend acknowledges the tools/call
   * (a response or progress for its request id). A transport write that
   * later fails with Connection closed, and a dead or zombie stdio process,
   * are sent:false. Allowlist misses, disabled or deleted backends, and
   * tools that are not listed return sent:false and do not send a request.
   */
  async callTool(
    workspaceId: string,
    namespacedName: string,
    args: Record<string, unknown> | undefined,
  ): Promise<UpstreamCallResult> {
    const parsed = parseNamespacedTool(namespacedName, this.backendSlugs(workspaceId));
    if (!parsed) return this.notSent("tool not found");

    const backend = this.store.getBackend(workspaceId, parsed.slug);
    if (!backend || !backend.enabled) return this.notSent("tool not found");
    if (this.store.workspaceDisabled(backend.workspaceId)) return this.notSent("tool not found");

    const allow = this.allowSet(backend);
    if (allow && !allow.has(parsed.tool)) return this.notSent("tool not found");

    const placement = parsePlacement(backend);
    const attemptStart = Date.now();

    try {
      if (
        placement.mode === "edge-sandbox" ||
        placement.mode === "edge-bare"
      ) {
        if (!this.edgeRouter) return this.notSent("tool not found");
        let tools;
        const listStart = Date.now();
        try {
          tools = await this.edgeRouter.listTools(backend);
        } catch (err) {
          return this.upstreamError(
            backend.slug,
            err,
            false,
            Math.max(0, Date.now() - listStart),
            isRequestTimeout(err),
          );
        }
        if (!tools.some((tool) => tool.name === parsed.tool)) {
          return this.notSent("tool not found");
        }
        const callStart = Date.now();
        try {
          const result = await this.edgeRouter.callTool(
            backend,
            parsed.tool,
            args ?? {},
          );
          return {
            ...result,
            sent: true,
            backendLatencyMs: Math.max(0, Date.now() - callStart),
          };
        } catch (err) {
          return this.upstreamError(
            backend.slug,
            err,
            !isPreWriteRejection(err),
            Math.max(0, Date.now() - callStart),
            isRequestTimeout(err),
          );
        }
      }

      let pooled;
      const connectStart = Date.now();
      try {
        pooled = await this.getClient(backend);
      } catch (err) {
        if (isTransportOrConnectionError(err)) await this.retire(backend.id);
        return this.upstreamError(
          backend.slug,
          err,
          false,
          Math.max(0, Date.now() - connectStart),
          isRequestTimeout(err) ||
            (err instanceof BackendUnavailableError && err.cause === "init_timeout"),
        );
      }
      if (!pooled.tools.some((tool) => tool.name === parsed.tool)) {
        return this.notSent("tool not found");
      }
      if (pooled.dead || !this.transportAlive(pooled)) {
        pooled.dead = true;
        await this.retire(backend.id);
        return this.notSent("tool not found");
      }
      const previousOnMessage = pooled.transport.onmessage;
      const previousSend = pooled.transport.send;
      const originalSend = previousSend.bind(pooled.transport);
      let requestId: string | number | null = null;
      let acknowledged = false;
      const wrappedOnMessage: NonNullable<Transport["onmessage"]> = (message, extra) => {
        if (requestId !== null && messageAcksRequest(message, requestId)) acknowledged = true;
        previousOnMessage?.(message, extra);
      };
      const wrappedSend = (async (message, options) => {
        if (pooled.dead || !this.transportAlive(pooled)) {
          pooled.dead = true;
          throw new Error("Not connected");
        }
        const request = message as { id?: unknown; method?: unknown };
        if (
          request.method === "tools/call" &&
          (typeof request.id === "string" || typeof request.id === "number")
        ) {
          requestId = request.id;
        }
        return originalSend(message, options);
      }) as Transport["send"];
      pooled.transport.onmessage = wrappedOnMessage;
      pooled.transport.send = wrappedSend;
      const callStart = Date.now();
      try {
        const result = await pooled.client.callTool(
          {
            name: parsed.tool,
            arguments: args ?? {},
          },
          undefined,
          this.callTimeoutMs ? { timeout: this.callTimeoutMs } : undefined,
        );
        return {
          ...(result as CallToolResult),
          sent: true,
          backendLatencyMs: Math.max(0, Date.now() - callStart),
        };
      } catch (err) {
        if (!acknowledged || isTransportOrConnectionError(err)) {
          pooled.dead = true;
          await this.retire(backend.id);
        }
        return this.upstreamError(
          backend.slug,
          err,
          acknowledged,
          Math.max(0, Date.now() - callStart),
          isRequestTimeout(err),
        );
      } finally {
        if (pooled.transport.send === wrappedSend) pooled.transport.send = previousSend;
        if (pooled.transport.onmessage === wrappedOnMessage) {
          pooled.transport.onmessage = previousOnMessage;
        }
      }
    } catch (err) {
      if (isTransportOrConnectionError(err)) await this.retire(backend.id);
      return this.upstreamError(
        backend.slug,
        err,
        false,
        Math.max(0, Date.now() - attemptStart),
        isRequestTimeout(err),
      );
    }
  }

  /** Placement + device context for audit */
  resolveCallContext(workspaceId: string, namespacedName: string): {
    backendSlug: string | null;
    placement: string | null;
    deviceId: string | null;
  } {
    const parsed = parseNamespacedTool(namespacedName, this.backendSlugs(workspaceId));
    if (!parsed) {
      return { backendSlug: null, placement: null, deviceId: null };
    }
    const backend = this.store.getBackend(workspaceId, parsed.slug);
    if (!backend) {
      return { backendSlug: parsed.slug, placement: null, deviceId: null };
    }
    const placement = parsePlacement(backend);
    return {
      backendSlug: backend.slug,
      placement: placement.mode,
      deviceId: placement.deviceId ?? null,
    };
  }

  async testBackend(backend: BackendRecord): Promise<{
    ok: boolean;
    toolCount?: number;
    tools?: string[];
    error?: string;
    backend: ReturnType<typeof toPublicBackend>;
  }> {
    const pub =
      this.store.getBackendPublic(backend.workspaceId, backend.id) ??
      toPublicBackend(backend);
    const placement = parsePlacement(backend);
    try {
      if (
        placement.mode === "edge-sandbox" ||
        placement.mode === "edge-bare"
      ) {
        if (!this.edgeRouter) {
          throw new Error("edge hub not configured");
        }
        const tools = await this.edgeRouter.listTools(backend);
        return {
          ok: true,
          toolCount: tools.length,
          tools: tools.map((t) => t.name),
          backend: pub,
        };
      }
      let lastErr: unknown;
      for (let attempt = 0; attempt < 2; attempt++) {
        try {
          const pooled = await this.getClient(backend);
          return {
            ok: true,
            toolCount: pooled.tools.length,
            tools: pooled.tools.map((t) => t.name),
            backend: pub,
          };
        } catch (err) {
          lastErr = err;
          if (attempt === 0 && isTransportOrConnectionError(err)) {
            await this.retire(backend.id);
            continue;
          }
          throw err;
        }
      }
      throw lastErr;
    } catch (err) {
      const base = publicUpstreamError(err);
      const hdrs = this.store.decryptHeaders(backend);
      const hasAuth = Object.keys(hdrs).some((k) =>
        /^(authorization|x-api-key)$/i.test(k),
      );
      const oauth = Boolean(getOauthRow(this.store.db, backend.id));
      const hint =
        !oauth &&
        !hasAuth &&
        /authentication required|unauthorized|\b401\b/i.test(base)
          ? `${base} (no sealed Authorization header — set apiKey or Authorization; Bearer is added automatically)`
          : base;
      return {
        ok: false,
        error: hint,
        backend: pub,
      };
    }
  }
}
