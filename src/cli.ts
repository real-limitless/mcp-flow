#!/usr/bin/env node
import { Command } from "commander";
import { loadConfig, parseBoolFlag, requireSecrets } from "./config.js";
import { Store } from "./db/store.js";
import { UpstreamPool } from "./mcp/upstream.js";
import { installSignalHandlers, startServer } from "./server.js";
import { runStdioBridge } from "./stdio-bridge.js";
import { parseHeaderFlags, withAuthorizationToken } from "./headers.js";
import { connectionRequested, withSidecarHealth } from "./egress/sidecar.js";
import { assertSafeUrl } from "./ssrf.js";
import { resolveRedirectUri } from "./oauth/origin.js";
import {
  pollOauthDevice,
  revokeOauthGrant,
  startOauthAuthorization,
} from "./oauth/flow.js";
import { parseAuthzRequirement } from "./authz/types.js";
import type { ApiKeyScopes } from "./types.js";
import { scopesHasFields } from "./types.js";
import { MintAgentError, mintAgentKey } from "./identity/mint-agent.js";
import { redactLog } from "./log/redact-lines.js";
import { KeyringError } from "./crypto/keyring.js";
import { applyVolumeSecrets } from "./volume-secrets.js";
import { googleRedirectUri, googleSignInWarnings } from "./portal/google.js";
const program = new Command();

program
  .name("mcp-flow")
  .description("Self-hosted MCP workspace gateway")
  .version("0.1.0");

program
  .command("serve")
  .description("Run HTTP API + /mcp gateway")
  .option("-p, --port <port>", "listen port")
  .option("-H, --host <host>", "listen host")
  .option("--db <path>", "sqlite path")
  .action(async (opts: { port?: string; host?: string; db?: string }) => {
    const cfg = loadConfig({
      port: opts.port ? Number(opts.port) : undefined,
      host: opts.host,
      dbPath: opts.db,
    });
    try {
      const gw = await startServer(cfg);
      installSignalHandlers(gw); // QA V5-F2: docker stop / Ctrl-C close holds, DB and lock
    } catch (err) {
      if (err instanceof KeyringError) {
        console.error(`mcp-flow: ${redactLog(err)}`);
        process.exit(1);
      }
      throw err;
    }
  });

program
  .command("stdio")
  .description("Stdio shim → remote mcp-flow /mcp")
  .option("--url <url>", "MCP endpoint URL", process.env.MCP_FLOW_URL)
  .option("--api-key <key>", "agent API key", process.env.MCP_FLOW_API_KEY)
  .action(async (opts: { url?: string; apiKey?: string }) => {
    const url = opts.url;
    const apiKey = opts.apiKey;
    if (!url || !apiKey) {
      console.error(
        "stdio requires --url (or MCP_FLOW_URL) and --api-key (or MCP_FLOW_API_KEY)",
      );
      process.exit(1);
    }
    await runStdioBridge({ url, apiKey });
  });

program
  .command("tui")
  .description("Interactive TUI to manage upstream MCPs and API keys")
  .option("--db <path>", "sqlite path")
  .action(async (opts: { db?: string }) => {
    const cfg = loadConfig({ dbPath: opts.db });
    if (!cfg.masterKeyRaw) {
      console.error("MCP_FLOW_MASTER_KEY is required");
      process.exit(1);
    }
    const { runTui } = await import("./tui/app.js");
    await runTui(cfg);
  });

function cliProduction(): boolean {
  return parseBoolFlag(process.env.MCP_FLOW_PRODUCTION) || process.env.NODE_ENV === "production";
}

function storeOpts(cfg: ReturnType<typeof loadConfig>) {
  return {
    journalSizeLimitBytes: cfg.journalSizeLimitBytes,
    policyDevKeyRaw: cfg.production ? undefined : cfg.policyDevKeyRaw,
    production: cfg.production,
    keyringDir: cfg.keyringDir,
    kekFile: cfg.kekFile,
    kekProvider: cfg.kekProvider,
    protectedTargets: cfg.protectedTargets,
    projectSecretQuota: cfg.projectSecretQuota,
    secretUploadTtlSec: cfg.secretUploadTtlSec,
    projectSecretProductionApproval: cfg.projectSecretProductionApproval,
    publicUrl: cfg.publicUrl,
  };
}

function openStore(db?: string): { store: Store; workspaceId: string } {
  const cfg = loadConfig({ dbPath: db });
  if (!cfg.masterKeyRaw) {
    throw new Error("MCP_FLOW_MASTER_KEY is required");
  }
  const store = new Store(cfg.dbPath, cfg.masterKeyRaw, storeOpts(cfg));
  const ws = store.ensureWorkspace(cfg.workspaceName);
  store.seedSidecars(ws.id, process.env.MCP_FLOW_SIDECARS);
  return { store, workspaceId: ws.id };
}

const keyCmd = program.command("key").description("Manage agent API keys");

keyCmd
  .command("create")
  .description(
    "Mint an API key (secret shown once). When MCP_FLOW_REFUSE_LEGACY_MCP_KEYS is on, this writes an agent key.",
  )
  .requiredOption("-n, --name <name>", "key name")
  .option(
    "--project <slug>",
    "project slug this key may use (repeatable). Omit to bind every current project when minting an agent key.",
    (v: string, acc: string[]) => {
      acc.push(v);
      return acc;
    },
    [] as string[],
  )
  .option(
    "--scope-prefix <prefix>",
    "tool name prefix allowlist (repeatable), e.g. demo__",
    (v: string, acc: string[]) => {
      acc.push(v);
      return acc;
    },
    [] as string[],
  )
  .option(
    "--admin",
    "operator key: mf_admin_* tools + /v1 REST (manage gateway)",
    false,
  )
  .option(
    "--dynamic-tools",
    "hide upstream tools from tools/list; agent discovers/enables on demand",
    false,
  )
  .option(
    "--dynamic-tools-hot <prefix>",
    "prefix always enabled in dynamic mode (repeatable)",
    (v: string, acc: string[]) => {
      acc.push(v);
      return acc;
    },
    [] as string[],
  )
  .option("--db <path>", "sqlite path")
  .action(
    (opts: {
      name: string;
      project: string[];
      scopePrefix: string[];
      admin?: boolean;
      dynamicTools?: boolean;
      dynamicToolsHot: string[];
      db?: string;
    }) => {
    const cfg = loadConfig({ dbPath: opts.db });
    if (!cfg.masterKeyRaw) {
      throw new Error("MCP_FLOW_MASTER_KEY is required");
    }
    const store = new Store(cfg.dbPath, cfg.masterKeyRaw, storeOpts(cfg));
    const workspaceId = store.ensureWorkspace(cfg.workspaceName).id;
    store.seedSidecars(workspaceId, process.env.MCP_FLOW_SIDECARS);
    let exitCode = 0;
    try {
      if (cfg.refuseLegacyMcpKeys) {
        try {
          const minted = mintAgentKey(store, {
            workspaceId,
            createdByAgentId: null,
            body: {
              name: opts.name,
              admin: Boolean(opts.admin),
              projects: opts.project,
              toolPrefixAllowlist: opts.scopePrefix,
              dynamicTools: Boolean(opts.dynamicTools),
              dynamicToolsHot: opts.dynamicToolsHot,
            },
          });
          store.writeAudit({
            workspaceId,
            action: "key.create",
            detail: {
              keyId: minted.key.id,
              agentId: minted.agent.id,
              name: minted.agent.name,
              projects: minted.key.scopes.projects,
              toolPrefixCount: minted.key.scopes.toolPrefixAllowlist?.length ?? 0,
              via: "cli",
            },
          });
          console.log(JSON.stringify({ agent: minted.agent, key: minted.key }, null, 2));
        } catch (err) {
          if (err instanceof MintAgentError) {
            console.error(`mcp-flow: ${redactLog(err.message)}`);
            exitCode = 1;
          } else {
            throw err;
          }
        }
        return;
      }
      const scopes =
        opts.admin ||
        opts.scopePrefix.length ||
        opts.dynamicTools ||
        opts.dynamicToolsHot.length ||
        opts.project.length
          ? {
              ...(opts.admin ? { admin: true as const } : {}),
              ...(opts.scopePrefix.length
                ? { toolPrefixAllowlist: opts.scopePrefix }
                : {}),
              ...(opts.project.length ? { projects: opts.project } : {}),
              ...(opts.dynamicTools ? { dynamicTools: true as const } : {}),
              ...(opts.dynamicToolsHot.length
                ? { dynamicToolsHot: opts.dynamicToolsHot }
                : {}),
            }
          : null;
      const created = store.createApiKey(workspaceId, opts.name, scopes);
      store.writeAudit({
        workspaceId,
        action: "key.create",
        detail: { keyId: created.id, scopes },
      });
      console.log(JSON.stringify({ key: created }, null, 2));
    } finally {
      store.close();
      if (exitCode) process.exit(exitCode);
    }
  },
  );

keyCmd
  .command("scopes")
  .description("Set tool prefix scopes on a key (empty clears)")
  .argument("<id>", "key id")
  .option(
    "--scope-prefix <prefix>",
    "tool name prefix (repeatable)",
    (v: string, acc: string[]) => {
      acc.push(v);
      return acc;
    },
    [] as string[],
  )
  .option("--admin", "grant operator (admin) scope", false)
  .option("--no-admin", "clear operator scope")
  .option(
    "--dynamic-tools",
    "enable dynamic tool discovery (hide catalog from tools/list)",
  )
  .option("--no-dynamic-tools", "disable dynamic tool discovery")
  .option(
    "--dynamic-tools-hot <prefix>",
    "prefix always enabled in dynamic mode (repeatable)",
    (v: string, acc: string[]) => {
      acc.push(v);
      return acc;
    },
    [] as string[],
  )
  .option("--clear", "remove all scopes (full access)", false)
  .option("--db <path>", "sqlite path")
  .action(
    (
      id: string,
      opts: {
        scopePrefix: string[];
        clear?: boolean;
        admin?: boolean;
        dynamicTools?: boolean;
        dynamicToolsHot: string[];
        db?: string;
      },
    ) => {
      const { store, workspaceId } = openStore(opts.db);
      try {
        const existing = store
          .listApiKeys(workspaceId)
          .find((k) => k.id === id);
        if (!existing) {
          console.error("not found");
          process.exit(1);
        }
        const hasFlag =
          opts.clear ||
          opts.scopePrefix.length ||
          opts.admin !== undefined ||
          opts.dynamicTools !== undefined ||
          opts.dynamicToolsHot.length;
        if (!hasFlag) {
          console.error(
            "pass --scope-prefix, --admin, --dynamic-tools, --dynamic-tools-hot, and/or --clear",
          );
          process.exit(1);
        }
        let scopes: ApiKeyScopes | null = opts.clear
          ? null
          : { ...(existing.scopes ?? {}) };
        if (scopes) {
          if (opts.scopePrefix.length) {
            scopes.toolPrefixAllowlist = opts.scopePrefix;
          }
          if (opts.admin === true) scopes.admin = true;
          if (opts.admin === false) delete scopes.admin;
          if (opts.dynamicTools === true) scopes.dynamicTools = true;
          if (opts.dynamicTools === false) delete scopes.dynamicTools;
          if (opts.dynamicToolsHot.length) {
            scopes.dynamicToolsHot = opts.dynamicToolsHot;
          }
          if (!scopesHasFields(scopes)) scopes = null;
        }
        const key = store.updateApiKeyScopes(workspaceId, id, scopes);
        if (!key) {
          console.error("not found");
          process.exit(1);
        }
        store.writeAudit({
          workspaceId,
          action: "key.update",
          detail: { keyId: id, scopes },
        });
        console.log(JSON.stringify({ key }, null, 2));
      } finally {
        store.close();
      }
    },
  );

keyCmd
  .command("list")
  .description("List API keys (no secrets)")
  .option("--db <path>", "sqlite path")
  .action((opts: { db?: string }) => {
    const { store, workspaceId } = openStore(opts.db);
    try {
      console.log(JSON.stringify({ keys: store.listApiKeys(workspaceId) }, null, 2));
    } finally {
      store.close();
    }
  });

keyCmd
  .command("revoke")
  .description("Revoke an API key by id")
  .argument("<id>", "key id")
  .option("--db <path>", "sqlite path")
  .action((id: string, opts: { db?: string }) => {
    const { store, workspaceId } = openStore(opts.db);
    try {
      const ok = store.revokeApiKey(workspaceId, id);
      if (!ok) {
        console.error("not found or already revoked");
        process.exit(1);
      }
      store.writeAudit({
        workspaceId,
        action: "key.revoke",
        detail: { keyId: id },
      });
      console.log(JSON.stringify({ ok: true }));
    } finally {
      store.close();
    }
  });

const backendCmd = program
  .command("backend")
  .description("Manage upstream MCP backends");

backendCmd
  .command("add")
  .description("Add an MCP backend (remote | stdio | oci)")
  .requiredOption("--slug <slug>", "stable slug (namespaced as slug__tool)")
  .option("--title <title>", "display title")
  .option("--url <url>", "remote MCP URL")
  .option(
    "--transport <kind>",
    "streamable-http | sse | stdio | oci",
    "streamable-http",
  )
  .option(
    "--command <argv>",
    "stdio command argv piece (repeatable)",
    (v: string, acc: string[]) => {
      acc.push(v);
      return acc;
    },
    [] as string[],
  )
  .option("--image <image>", "oci image")
  .option(
    "--env <name=value>",
    "env var sealed at rest (repeatable)",
    (v: string, acc: string[]) => {
      acc.push(v);
      return acc;
    },
    [] as string[],
  )
  .option(
    "--tool-allowlist <name>",
    "upstream tool name allowlist (repeatable)",
    (v: string, acc: string[]) => {
      acc.push(v);
      return acc;
    },
    [] as string[],
  )
  .option(
    "--placement <mode>",
    "remote | central-sandbox | edge-sandbox | edge-bare",
  )
  .option("--device-id <id>", "edge device id")
  .option(
    "--connection <slug>",
    "named sidecar connection for this backend's egress (omit for the normal network)",
  )
  .option(
    "--header <name=value>",
    "HTTP header (repeatable). Name=value or Name: value — sealed at rest",
    (v: string, acc: string[]) => {
      acc.push(v);
      return acc;
    },
    [] as string[],
  )
  .option(
    "--api-key <token>",
    "sealed as Authorization (Bearer prefix added if the value has no scheme)",
  )
  .option(
    "--oauth",
    "OAuth 2.1 authorization code for this remote HTTP/SSE backend",
    false,
  )
  .option("--client-id <id>", "OAuth client id when the server has no dynamic registration")
  .option(
    "--client-secret <secret>",
    "OAuth client secret for a confidential client (sealed at rest)",
  )
  .option("--scope <scope>", "space-separated OAuth scopes")
  .option("--enable", "enable immediately", false)
  .option("--db <path>", "sqlite path")
  .action(
    async (opts: {
      slug: string;
      title?: string;
      url?: string;
      transport: string;
      command: string[];
      image?: string;
      env: string[];
      toolAllowlist: string[];
      placement?: string;
      deviceId?: string;
      connection?: string;
      header: string[];
      apiKey?: string;
      oauth?: boolean;
      clientId?: string;
      clientSecret?: string;
      scope?: string;
      enable?: boolean;
      db?: string;
    }) => {
      const cfg = loadConfig({ dbPath: opts.db });
      requireSecrets(cfg);
      if (opts.url) {
        await assertSafeUrl(opts.url, cfg.allowPrivateUrls, {
          viaSidecar: connectionRequested(opts.connection),
        });
      }
      let headers: Record<string, string> = {};
      let env: Record<string, string> = {};
      try {
        headers = parseHeaderFlags(opts.header);
        env = parseHeaderFlags(opts.env);
      } catch (err) {
        console.error(redactLog(err));
        process.exit(1);
      }
      const transport = opts.transport as
        | "streamable-http"
        | "sse"
        | "stdio"
        | "oci";
      let placementMode =
        opts.placement ??
        (transport === "stdio" || transport === "oci"
          ? "central-sandbox"
          : "remote");
      const placement = {
        mode: placementMode as
          | "remote"
          | "central-sandbox"
          | "edge-sandbox"
          | "edge-bare",
        deviceId: opts.deviceId,
      };
      const store = new Store(cfg.dbPath, cfg.masterKeyRaw, storeOpts(cfg));
      try {
        const ws = store.ensureWorkspace(cfg.workspaceName);
        const { assertBackendShape, assertPlacementAllowed } = await import(
          "./placement.js"
        );
        try {
          assertBackendShape({
            transport,
            url: opts.url,
            image: opts.image,
            command: opts.command.length ? opts.command : undefined,
          });
          const device = opts.deviceId
            ? store.getDevice(ws.id, opts.deviceId)
            : null;
          assertPlacementAllowed(placement, {
            transport,
            policy: ws.policy,
            edgeEnabled: true,
            deviceExists: Boolean(device),
            deviceBare: Boolean(device?.capabilities.bare),
            deviceSandbox: Boolean(
              device && device.capabilities.sandbox !== "none",
            ),
          });
        } catch (err) {
          console.error(redactLog(err));
          process.exit(1);
        }
        if ((opts.clientId || opts.clientSecret || opts.scope) && !opts.oauth) {
          console.error("--client-id, --client-secret, and --scope require --oauth");
          process.exit(1);
        }
        const backend = store.createBackend(ws.id, {
          slug: opts.slug,
          title: opts.title,
          url: opts.url,
          image: opts.image,
          command: opts.command.length ? opts.command : undefined,
          transport,
          headers: Object.keys(headers).length ? headers : undefined,
          apiKey: opts.apiKey,
          auth: opts.oauth
            ? {
                type: "oauth",
                ...(opts.clientId ? { clientId: opts.clientId } : {}),
                ...(opts.clientSecret ? { clientSecret: opts.clientSecret } : {}),
                ...(opts.scope
                  ? { scopes: opts.scope.split(/\s+/).filter(Boolean) }
                  : {}),
              }
            : undefined,
          env: Object.keys(env).length ? env : undefined,
          toolAllowlist: opts.toolAllowlist.length
            ? opts.toolAllowlist
            : undefined,
          enabled: Boolean(opts.enable),
          placement,
          connectionId: opts.connection,
        });
        store.writeAudit({
          workspaceId: ws.id,
          action: "backend.create",
          backendSlug: backend.slug,
          placement: backend.placement.mode,
          deviceId: backend.placement.deviceId ?? null,
        });
        console.log(JSON.stringify({ backend }, null, 2));
      } finally {
        store.close();
      }
    },
  );

backendCmd
  .command("headers")
  .description("Merge or replace sealed upstream HTTP headers")
  .argument("<idOrSlug>", "backend id or slug")
  .option(
    "--header <name=value>",
    "header to set (repeatable; Name=value or Name: value)",
    (v: string, acc: string[]) => {
      acc.push(v);
      return acc;
    },
    [] as string[],
  )
  .option("--replace", "replace all headers instead of merge", false)
  .option("--clear", "remove all sealed headers", false)
  .option(
    "--api-key <token>",
    "set Authorization (Bearer prefix added if the value has no scheme)",
  )
  .option("--db <path>", "sqlite path")
  .action(
    (
      idOrSlug: string,
      opts: {
        header: string[];
        replace?: boolean;
        clear?: boolean;
        apiKey?: string;
        db?: string;
      },
    ) => {
      const { store, workspaceId } = openStore(opts.db);
      try {
        if (opts.clear) {
          const backend = store.updateBackend(workspaceId, idOrSlug, {
            headers: null,
          });
          if (!backend) {
            console.error("not found");
            process.exit(1);
          }
          store.writeAudit({
            workspaceId,
            action: "backend.update",
            backendSlug: backend.slug,
            detail: { headers: "cleared" },
          });
          console.log(JSON.stringify({ backend }, null, 2));
          return;
        }
        if (!opts.header.length && !opts.apiKey) {
          const names = store.listBackendHeaderNames(workspaceId, idOrSlug);
          if (!names) {
            console.error("not found");
            process.exit(1);
          }
          console.log(
            JSON.stringify(
              { headerNames: names, note: "values are sealed and never listed" },
              null,
              2,
            ),
          );
          return;
        }
        let partial: Record<string, string> = {};
        try {
          if (opts.header.length) partial = parseHeaderFlags(opts.header);
        } catch (err) {
          console.error(redactLog(err));
          process.exit(1);
        }
        if (opts.apiKey) {
          partial = withAuthorizationToken(partial, opts.apiKey) ?? {};
        }
        const backend = opts.replace
          ? store.updateBackend(workspaceId, idOrSlug, {
              headers: partial,
              apiKey: opts.apiKey,
              headerMode: "replace",
            })
          : store.mergeBackendHeaders(workspaceId, idOrSlug, partial);
        if (!backend) {
          console.error("not found");
          process.exit(1);
        }
        store.writeAudit({
          workspaceId,
          action: "backend.update",
          backendSlug: backend.slug,
          detail: { headers: opts.replace ? "replaced" : "merged" },
        });
        console.log(JSON.stringify({ backend }, null, 2));
      } finally {
        store.close();
      }
    },
  );

const oauthCmd = backendCmd
  .command("oauth")
  .description("OAuth grants for a remote backend");

function cliRedirectUri(db?: string): { redirectUri: string; derived: boolean } {
  const cfg = loadConfig({ dbPath: db });
  const host =
    cfg.host === "0.0.0.0" || cfg.host === "::" ? "127.0.0.1" : cfg.host;
  return resolveRedirectUri({
    publicUrl: cfg.publicUrl,
    fallbackOrigin: `http://${host}:${cfg.port}`,
  });
}

oauthCmd
  .command("login")
  .description("Print the provider consent URL. serve must be running to accept the redirect")
  .argument("<idOrSlug>", "backend id or slug")
  .option("--wait", "poll until the grant is connected", false)
  .option("--timeout <seconds>", "wait timeout", "120")
  .option("--db <path>", "sqlite path")
  .action(
    async (
      idOrSlug: string,
      opts: { wait?: boolean; timeout?: string; db?: string },
    ) => {
      const cfg = loadConfig({ dbPath: opts.db });
      const { store, workspaceId } = openStore(opts.db);
      try {
        const backend = store.getBackend(workspaceId, idOrSlug);
        if (!backend) {
          console.error("not found");
          process.exit(1);
        }
        const { redirectUri, derived } = cliRedirectUri(opts.db);
        const started = await startOauthAuthorization({
          store,
          backend,
          redirectUri,
          allowPrivateUrls: cfg.allowPrivateUrls,
        });
        console.log(
          JSON.stringify(
            {
              ...started,
              redirectOrigin: derived ? "derived" : "configured",
              note:
                started.mode === "device"
                  ? "Open verificationUriComplete and approve the user code. The device code stays on this gateway."
                  : "Open authorizationUrl in a browser. mcp-flow serve must be running on this database to accept the redirect.",
            },
            null,
            2,
          ),
        );
        if (!opts.wait) return;
        const timeoutMs = Math.max(1, Number(opts.timeout) || 120) * 1000;
        const deadline = Date.now() + timeoutMs;
        let waitMs = (started.intervalSeconds ?? 1) * 1000;
        while (Date.now() < deadline) {
          await new Promise((r) => setTimeout(r, waitMs));
          if (started.mode === "device") {
            const polled = await pollOauthDevice({
              store,
              backend,
              allowPrivateUrls: cfg.allowPrivateUrls,
            });
            if (polled.status === "connected") {
              console.log(
                JSON.stringify(
                  { backend: store.getBackendPublic(workspaceId, backend.id) },
                  null,
                  2,
                ),
              );
              return;
            }
            if (polled.status === "pending") {
              waitMs = polled.intervalSeconds * 1000;
              continue;
            }
            console.error(polled.error);
            process.exit(1);
          }
          const pub = store.getBackendPublic(workspaceId, backend.id);
          const status = pub?.auth.status;
          if (status === "connected" || status === "expiring") {
            console.log(JSON.stringify({ backend: pub }, null, 2));
            return;
          }
          waitMs = 1000;
        }
        console.error("timed out waiting for OAuth consent");
        process.exit(2);
      } catch (err) {
        console.error(redactLog(err instanceof Error ? err.message : err));
        process.exit(1);
      } finally {
        store.close();
      }
    },
  );

oauthCmd
  .command("status")
  .description("Show OAuth status (no secrets)")
  .argument("<idOrSlug>", "backend id or slug")
  .option("--db <path>", "sqlite path")
  .action((idOrSlug: string, opts: { db?: string }) => {
    const { store, workspaceId } = openStore(opts.db);
    try {
      const backend = store.getBackendPublic(workspaceId, idOrSlug);
      if (!backend) {
        console.error("not found");
        process.exit(1);
      }
      console.log(
        JSON.stringify(
          {
            slug: backend.slug,
            auth: backend.auth,
            redirectUri: cliRedirectUri(opts.db).redirectUri,
          },
          null,
          2,
        ),
      );
    } finally {
      store.close();
    }
  });

oauthCmd
  .command("revoke")
  .description("Revoke the OAuth grant and keep the client registration")
  .argument("<idOrSlug>", "backend id or slug")
  .option("--db <path>", "sqlite path")
  .action(async (idOrSlug: string, opts: { db?: string }) => {
    const cfg = loadConfig({ dbPath: opts.db });
    const { store, workspaceId } = openStore(opts.db);
    try {
      const backend = store.getBackend(workspaceId, idOrSlug);
      if (!backend) {
        console.error("not found");
        process.exit(1);
      }
      await revokeOauthGrant({
        store,
        backend,
        allowPrivateUrls: cfg.allowPrivateUrls,
      });
      console.log(
        JSON.stringify(
          { backend: store.getBackendPublic(workspaceId, backend.id) },
          null,
          2,
        ),
      );
    } catch (err) {
      console.error(redactLog(err instanceof Error ? err.message : err));
      process.exit(1);
    } finally {
      store.close();
    }
  });

backendCmd
  .command("list")
  .description("List backends (secrets redacted)")
  .option("--db <path>", "sqlite path")
  .action((opts: { db?: string }) => {
    const { store, workspaceId } = openStore(opts.db);
    try {
      console.log(
        JSON.stringify({ backends: store.listBackends(workspaceId) }, null, 2),
      );
    } finally {
      store.close();
    }
  });

backendCmd
  .command("enable")
  .description("Enable a backend")
  .argument("<idOrSlug>", "backend id or slug")
  .option("--db <path>", "sqlite path")
  .action((idOrSlug: string, opts: { db?: string }) => {
    const { store, workspaceId } = openStore(opts.db);
    try {
      const backend = store.updateBackend(workspaceId, idOrSlug, {
        enabled: true,
      });
      if (!backend) {
        console.error("not found");
        process.exit(1);
      }
      store.writeAudit({
        workspaceId,
        action: "backend.update",
        backendSlug: backend.slug,
        detail: { enabled: true },
      });
      console.log(JSON.stringify({ backend }, null, 2));
    } finally {
      store.close();
    }
  });

backendCmd
  .command("disable")
  .description("Disable a backend")
  .argument("<idOrSlug>", "backend id or slug")
  .option("--db <path>", "sqlite path")
  .action((idOrSlug: string, opts: { db?: string }) => {
    const { store, workspaceId } = openStore(opts.db);
    try {
      const backend = store.updateBackend(workspaceId, idOrSlug, {
        enabled: false,
      });
      if (!backend) {
        console.error("not found");
        process.exit(1);
      }
      store.writeAudit({
        workspaceId,
        action: "backend.update",
        backendSlug: backend.slug,
        detail: { enabled: false },
      });
      console.log(JSON.stringify({ backend }, null, 2));
    } finally {
      store.close();
    }
  });

backendCmd
  .command("test")
  .description("Connectivity + tools/list smoke test")
  .argument("<idOrSlug>", "backend id or slug")
  .option("--db <path>", "sqlite path")
  .action(async (idOrSlug: string, opts: { db?: string }) => {
    const { store, workspaceId } = openStore(opts.db);
    const pool = new UpstreamPool(store, {
      allowPrivateUrls: loadConfig({ dbPath: opts.db }).allowPrivateUrls,
    });
    try {
      const backend = store.getBackend(workspaceId, idOrSlug);
      if (!backend) {
        console.error("not found");
        process.exit(1);
      }
      const result = await pool.testBackend(backend);
      store.writeAudit({
        workspaceId,
        action: "backend.test",
        backendSlug: backend.slug,
        detail: { ok: result.ok, toolCount: result.toolCount },
      });
      console.log(JSON.stringify(result, null, 2));
      if (!result.ok) process.exit(2);
    } finally {
      await pool.closeAll();
      store.close();
    }
  });

backendCmd
  .command("rm")
  .description("Delete a backend")
  .argument("<idOrSlug>", "backend id or slug")
  .option("--db <path>", "sqlite path")
  .action((idOrSlug: string, opts: { db?: string }) => {
    const { store, workspaceId } = openStore(opts.db);
    try {
      const existing = store.getBackend(workspaceId, idOrSlug);
      const ok = store.deleteBackend(workspaceId, idOrSlug);
      if (!ok) {
        console.error("not found");
        process.exit(1);
      }
      store.writeAudit({
        workspaceId,
        action: "backend.delete",
        backendSlug: existing?.slug,
      });
      console.log(JSON.stringify({ ok: true }));
    } finally {
      store.close();
    }
  });

const catalogCmd = program
  .command("catalog")
  .description("Official registry gallery (P1b)");

catalogCmd
  .command("sync")
  .description("Pull registry → catalog/entries/*.json + index.json")
  .option("--max-pages <n>", "page cap (default 5; 0 = all)", "5")
  .option("--dir <path>", "catalog directory")
  .action(async (opts: { maxPages?: string; dir?: string }) => {
    const { defaultCatalogDir, syncCatalog } = await import(
      "./catalog/sync.js"
    );
    const catalogDir = opts.dir ?? defaultCatalogDir();
    const maxPages = Number(opts.maxPages ?? "5");
    const result = await syncCatalog({
      catalogDir,
      maxPages: maxPages === 0 ? 0 : maxPages,
      latestOnly: true,
    });
    console.log(
      JSON.stringify(
        {
          meta: result.meta,
          storage: result.storage,
          indexPath: result.indexPath,
          entriesDir: result.galleryPath,
        },
        null,
        2,
      ),
    );
  });

catalogCmd
  .command("show")
  .description("Show one full gallery entry (sharded file or local)")
  .argument("[id]", "gallery id (registry server.name)")
  .option("--dir <path>", "catalog directory")
  .option("--pretty", "human-readable dossier (readme + tools)", false)
  .option("--enrich", "run enrich pipeline before show", false)
  .action(
    async (
      id: string | undefined,
      opts: { dir?: string; pretty?: boolean; enrich?: boolean },
    ) => {
      const { defaultCatalogDir, loadLocalIndex } = await import(
        "./catalog/sync.js"
      );
      const { readEntryFile, loadAllEntries } = await import(
        "./catalog/shard.js"
      );
      const catalogDir = opts.dir ?? defaultCatalogDir();

      if (!id?.trim()) {
        const samples = loadLocalIndex(catalogDir)
          .slice(0, 5)
          .map((e) => e.id);
        console.error("Usage: mcp-flow catalog show <id> [--pretty] [--enrich]");
        console.error("");
        console.error("  id = registry server.name (stable allowlist key)");
        console.error("");
        console.error("Examples:");
        console.error(
          '  npx mcp-flow catalog show "ai.agentlookups/overassessed" --pretty',
        );
        console.error(
          '  npx mcp-flow catalog enrich "ai.agentlookups/overassessed"',
        );
        console.error("  npx mcp-flow catalog search github   # find ids");
        if (samples.length) {
          console.error("");
          console.error("Sample ids from local index:");
          for (const s of samples) console.error(`  ${s}`);
        }
        process.exit(1);
      }

      if (opts.enrich) {
        const { runEnrich } = await import("./catalog/enrich/run-enrich.js");
        await runEnrich({
          id,
          opts: { catalogDir, enrichReadme: true, enrichTools: true },
        });
      }

      const entry =
        readEntryFile(catalogDir, id) ??
        loadAllEntries(catalogDir).find((e) => e.id === id);
      if (!entry) {
        console.error(`not found: ${id}`);
        console.error('Tip: npx mcp-flow catalog search "<keywords>"');
        console.error('Or:  npx mcp-flow catalog enrich "<id>"');
        process.exit(1);
      }
      if (opts.pretty) {
        const { formatEntryPretty } = await import(
          "./catalog/enrich/run-enrich.js"
        );
        console.log(formatEntryPretty(entry));
        return;
      }
      console.log(JSON.stringify({ entry }, null, 2));
    },
  );

catalogCmd
  .command("enrich")
  .description("Normalize + fetch README + probe tools/list for one server")
  .argument("<id>", "gallery id")
  .option("--dir <path>", "catalog directory")
  .option("--no-readme", "skip README stage")
  .option("--no-tools", "skip tools/list stage")
  .option("--pretty", "print dossier after", false)
  .action(
    async (
      id: string,
      opts: {
        dir?: string;
        readme?: boolean;
        tools?: boolean;
        pretty?: boolean;
      },
    ) => {
      const { defaultCatalogDir } = await import("./catalog/sync.js");
      const { runEnrich, formatEntryPretty } = await import(
        "./catalog/enrich/run-enrich.js"
      );
      const catalogDir = opts.dir ?? defaultCatalogDir();
      const result = await runEnrich({
        id,
        opts: {
          catalogDir,
          enrichReadme: opts.readme !== false,
          enrichTools: opts.tools !== false,
          log: (m) => console.error(m),
        },
      });
      if (opts.pretty) {
        console.log(formatEntryPretty(result.entry));
      } else {
        console.log(
          JSON.stringify(
            {
              entry: result.entry,
              stages: result.stages,
              errors: result.errors,
            },
            null,
            2,
          ),
        );
      }
    },
  );

catalogCmd
  .command("search")
  .description("Search live registry or local gallery")
  .argument("<query>", "search string")
  .option("--local", "local gallery only", false)
  .option("--dir <path>", "catalog directory")
  .action(async (query: string, opts: { local?: boolean; dir?: string }) => {
    const {
      defaultCatalogDir,
      filterLocalGallery,
      loadLocalGallery,
      searchRegistryLive,
    } = await import("./catalog/sync.js");
    const catalogDir = opts.dir ?? defaultCatalogDir();
    if (opts.local) {
      const entries = filterLocalGallery(loadLocalGallery(catalogDir), query);
      console.log(JSON.stringify({ entries, source: "local" }, null, 2));
      return;
    }
    try {
      const entries = await searchRegistryLive(query, { limit: 25 });
      console.log(JSON.stringify({ entries, source: "live" }, null, 2));
    } catch (err) {
      const entries = filterLocalGallery(loadLocalGallery(catalogDir), query);
      console.log(
        JSON.stringify(
          {
            entries,
            source: "local",
            warning: err instanceof Error ? err.message : String(err),
          },
          null,
          2,
        ),
      );
    }
  });

catalogCmd
  .command("install")
  .description("Create remote backend from gallery id")
  .argument("<id>", "gallery id (registry server.name)")
  .option("--slug <slug>", "backend slug override")
  .option("--enable", "enable immediately", false)
  .option(
    "--header <name=value>",
    "sealed header (repeatable)",
    (v: string, acc: string[]) => {
      acc.push(v);
      return acc;
    },
    [] as string[],
  )
  .option(
    "--api-key <token>",
    "sealed as Authorization (Bearer prefix added if the value has no scheme)",
  )
  .option("--dir <path>", "catalog directory")
  .option("--db <path>", "sqlite path")
  .action(
    async (
      id: string,
      opts: {
        slug?: string;
        enable?: boolean;
        header: string[];
        apiKey?: string;
        dir?: string;
        db?: string;
      },
    ) => {
      const { installFromGallery } = await import("./catalog/install.js");
      const {
        defaultCatalogDir,
        loadLocalGallery,
        searchRegistryLive,
      } = await import("./catalog/sync.js");
      const { parseHeaderFlags, withAuthorizationToken } = await import(
        "./headers.js"
      );
      const cfg = loadConfig({ dbPath: opts.db });
      requireSecrets(cfg);
      const catalogDir = opts.dir ?? defaultCatalogDir();
      const { readEntryFile } = await import("./catalog/shard.js");
      let entry =
        readEntryFile(catalogDir, id) ??
        loadLocalGallery(catalogDir).find((e) => e.id === id);
      if (!entry) {
        const live = await searchRegistryLive(id, { limit: 15 });
        entry = live.find((e) => e.id === id) ?? live[0];
      }
      if (!entry) {
        console.error("gallery entry not found");
        process.exit(1);
      }
      const parsed = opts.header.length
        ? parseHeaderFlags(opts.header)
        : undefined;
      const headers = withAuthorizationToken(parsed, opts.apiKey);
      const store = new Store(cfg.dbPath, cfg.masterKeyRaw, storeOpts(cfg));
      try {
        const ws = store.ensureWorkspace(cfg.workspaceName);
        const result = await installFromGallery(store, ws.id, {
          entry,
          slug: opts.slug,
          enable: Boolean(opts.enable),
          headers,
          allowPrivateUrls: cfg.allowPrivateUrls,
        });
        store.writeAudit({
          workspaceId: ws.id,
          action: "catalog.install",
          backendSlug: result.backend.slug,
          detail: { galleryId: entry.id },
        });
        console.log(JSON.stringify(result, null, 2));
      } finally {
        store.close();
      }
    },
  );

const auditCmd = program
  .command("audit")
  .description("List recent audit events")
  .option("--limit <n>", "max events", "50")
  .option("--before <iso>", "cursor: events strictly before this ISO timestamp")
  .option("--backend <slug>", "filter by backend slug")
  .option("--outcome <outcome>", "filter by outcome (ok | error | timeout | denied)")
  .option("--min-latency-ms <n>", "filter by minimum gateway total latency in ms")
  .option("--min-backend-latency-ms <n>", "filter by minimum backend latency in ms")
  .option("--sort <order>", "sort order (ts_desc | latency_desc | backend_latency_desc)")
  .option("--db <path>", "sqlite path")
  .action((opts: {
    limit?: string;
    before?: string;
    backend?: string;
    outcome?: string;
    minLatencyMs?: string;
    minBackendLatencyMs?: string;
    sort?: string;
    db?: string;
  }) => {
    const { store, workspaceId } = openStore(opts.db);
    try {
      const parseNum = (v?: string) => {
        if (v == null || v === "") return undefined;
        const n = Number(v);
        return Number.isFinite(n) ? n : undefined;
      };
      const events = store.listAudit(workspaceId, {
        limit: parseNum(opts.limit) ?? 50,
        before: opts.before,
        backendSlug: opts.backend,
        outcome: opts.outcome,
        minLatencyMs: parseNum(opts.minLatencyMs),
        minBackendLatencyMs: parseNum(opts.minBackendLatencyMs),
        sort: opts.sort,
      });
      console.log(JSON.stringify({ events }, null, 2));
    } finally {
      store.close();
    }
  });

const connectionCmd = program
  .command("connection")
  .description("Named sidecar connections for backend egress");

connectionCmd
  .command("list")
  .description("List sidecar connections and whether their proxy port is up")
  .option("--db <path>", "sqlite path")
  .action(async (opts: { db?: string }) => {
    const { store, workspaceId } = openStore(opts.db);
    try {
      const connections = await withSidecarHealth(store.listSidecars(workspaceId));
      console.log(JSON.stringify({ connections }, null, 2));
    } finally {
      store.close();
    }
  });

connectionCmd
  .command("add")
  .description("Register a sidecar connection. Nothing uses it until a backend selects it.")
  .requiredOption("--slug <slug>", "stable id")
  .requiredOption("--name <name>", "display name")
  .option("--kind <kind>", "tailscale | generic", "generic")
  .option("--http-proxy <url>", "HTTP proxy URL, no credentials")
  .option("--socks-proxy <url>", "SOCKS5 proxy URL, no credentials")
  .option("--scope <scope>", "gateway | device", "gateway")
  .option("--device-id <id>", "required when scope is device")
  .option("--db <path>", "sqlite path")
  .action(async (opts: {
    slug: string;
    name: string;
    kind: string;
    httpProxy?: string;
    socksProxy?: string;
    scope: string;
    deviceId?: string;
    db?: string;
  }) => {
    if (opts.kind !== "tailscale" && opts.kind !== "generic") {
      console.error("kind must be tailscale or generic");
      process.exit(1);
    }
    if (opts.scope !== "gateway" && opts.scope !== "device") {
      console.error("scope must be gateway or device");
      process.exit(1);
    }
    const { store, workspaceId } = openStore(opts.db);
    try {
      const connection = store.createSidecar(workspaceId, {
        slug: opts.slug,
        displayName: opts.name,
        kind: opts.kind,
        httpProxy: opts.httpProxy,
        socksProxy: opts.socksProxy,
        scope: opts.scope,
        deviceId: opts.deviceId,
      });
      store.writeAudit({
        workspaceId,
        action: "connection.create",
        detail: { slug: connection.slug, kind: connection.kind, scope: connection.scope },
      });
      console.log(JSON.stringify({ connection }, null, 2));
    } finally {
      store.close();
    }
  });

connectionCmd
  .command("rename")
  .description("Change a connection's display name. The slug stays.")
  .argument("<slug>", "connection slug or id")
  .requiredOption("--name <name>", "new display name")
  .option("--db <path>", "sqlite path")
  .action(async (slug: string, opts: { name: string; db?: string }) => {
    const { store, workspaceId } = openStore(opts.db);
    try {
      const connection = store.updateSidecar(workspaceId, slug, { displayName: opts.name });
      if (!connection) {
        console.error("sidecar connection not found");
        process.exit(1);
      }
      store.writeAudit({
        workspaceId,
        action: "connection.update",
        detail: { slug: connection.slug, displayName: connection.displayName },
      });
      console.log(JSON.stringify({ connection }, null, 2));
    } finally {
      store.close();
    }
  });

connectionCmd
  .command("assign")
  .description("Use a named connection for one backend's egress")
  .argument("<slug>", "connection slug or id")
  .requiredOption("--backend <idOrSlug>", "backend id or slug")
  .option("--db <path>", "sqlite path")
  .action(async (slug: string, opts: { backend: string; db?: string }) => {
    const { store, workspaceId } = openStore(opts.db);
    try {
      const backend = store.updateBackend(workspaceId, opts.backend, { connectionId: slug });
      if (!backend) {
        console.error("backend not found");
        process.exit(1);
      }
      store.writeAudit({
        workspaceId,
        action: "backend.update",
        backendSlug: backend.slug,
        detail: { changed: [{ field: "connectionId" }] },
      });
      console.log(JSON.stringify({ backend }, null, 2));
    } finally {
      store.close();
    }
  });

connectionCmd
  .command("unassign")
  .description("Return a backend to the normal network path")
  .requiredOption("--backend <idOrSlug>", "backend id or slug")
  .option("--db <path>", "sqlite path")
  .action(async (opts: { backend: string; db?: string }) => {
    const { store, workspaceId } = openStore(opts.db);
    try {
      const backend = store.updateBackend(workspaceId, opts.backend, { connectionId: null });
      if (!backend) {
        console.error("backend not found");
        process.exit(1);
      }
      store.writeAudit({
        workspaceId,
        action: "backend.update",
        backendSlug: backend.slug,
        detail: { changed: [{ field: "connectionId" }] },
      });
      console.log(JSON.stringify({ backend }, null, 2));
    } finally {
      store.close();
    }
  });

connectionCmd
  .command("rm")
  .description("Delete a sidecar connection that no backend uses")
  .argument("<slug>", "connection slug or id")
  .option("--db <path>", "sqlite path")
  .action(async (slug: string, opts: { db?: string }) => {
    const { store, workspaceId } = openStore(opts.db);
    try {
      const existing = store.getSidecar(workspaceId, slug);
      if (!existing) {
        console.error("sidecar connection not found");
        process.exit(1);
      }
      store.deleteSidecar(workspaceId, existing.id);
      store.writeAudit({
        workspaceId,
        action: "connection.delete",
        detail: { slug: existing.slug },
      });
      console.log(JSON.stringify({ ok: true }));
    } finally {
      store.close();
    }
  });

const deviceCmd = program.command("device").description("Edge devices (P4+)");

deviceCmd
  .command("enroll")
  .description("Enroll a device (token shown once)")
  .option("-n, --name <name>", "device name", "edge")
  .option(
    "--tag <tag>",
    "device tag (repeatable)",
    (v: string, acc: string[]) => {
      acc.push(v);
      return acc;
    },
    [] as string[],
  )
  .option("--bare", "allow bare capability", false)
  .option("--db <path>", "sqlite path")
  .action(
    (opts: { name: string; tag: string[]; bare?: boolean; db?: string }) => {
      const { store, workspaceId } = openStore(opts.db);
      try {
        const device = store.enrollDevice(workspaceId, {
          name: opts.name,
          tags: opts.tag,
          capabilities: {
            sandbox: "docker",
            bare: Boolean(opts.bare),
          },
        });
        store.writeAudit({
          workspaceId,
          action: "device.enroll",
          deviceId: device.id,
          detail: { name: device.name },
        });
        console.log(JSON.stringify({ device }, null, 2));
      } finally {
        store.close();
      }
    },
  );

deviceCmd
  .command("list")
  .description("List devices")
  .option("--db <path>", "sqlite path")
  .action((opts: { db?: string }) => {
    const { store, workspaceId } = openStore(opts.db);
    try {
      console.log(
        JSON.stringify({ devices: store.listDevices(workspaceId) }, null, 2),
      );
    } finally {
      store.close();
    }
  });

deviceCmd
  .command("revoke")
  .description("Revoke/delete a device")
  .argument("<id>", "device id")
  .option("--db <path>", "sqlite path")
  .action((id: string, opts: { db?: string }) => {
    const { store, workspaceId } = openStore(opts.db);
    try {
      const ok = store.revokeDevice(workspaceId, id);
      if (!ok) {
        console.error("not found");
        process.exit(1);
      }
      store.writeAudit({
        workspaceId,
        action: "device.revoke",
        deviceId: id,
      });
      console.log(JSON.stringify({ ok: true }));
    } finally {
      store.close();
    }
  });

program
  .command("edge")
  .description("Run edge device agent (outbound WS to control plane)")
  .requiredOption("--url <url>", "control plane base URL", process.env.MCP_FLOW_URL)
  .requiredOption(
    "--token <token>",
    "device token from enroll",
    process.env.MCP_FLOW_DEVICE_TOKEN,
  )
  .option("--name <name>", "local display name")
  .action(async (opts: { url: string; token: string; name?: string }) => {
    const { runEdgeAgent } = await import("./edge/agent.js");
    await runEdgeAgent({
      url: opts.url,
      token: opts.token,
      name: opts.name,
    });
  });

const dbCmd = program.command("db").description("Offline database maintenance (never run by the gateway)");

dbCmd
  .command("vacuum")
  .description(
    "One-time: switch an existing DB to auto_vacuum=INCREMENTAL and run a full VACUUM. " +
      "New databases already enable INCREMENTAL. Every connection sets secure_delete=ON; " +
      "this offline VACUUM is what reclaims pages already freed in an existing file. " +
      "Refused while a gateway holds the DB. Back up first; needs free disk about the DB size.",
  )
  .option("--db <path>", "sqlite path")
  .option("--check", "only report the current mode and free pages")
  .action(async (opts: { db?: string; check?: boolean }) => {
    const { convertToIncrementalVacuum } = await import("./db/maintenance.js");
    const cfg = loadConfig({ dbPath: opts.db });
    try {
      const out = await convertToIncrementalVacuum(cfg.dbPath, { check: opts.check, pragmas: { journalSizeLimitBytes: cfg.journalSizeLimitBytes } });
      console.log(JSON.stringify({ dbPath: cfg.dbPath, ...out }, null, 2));
    } catch (err) {
      console.error(`[mcp-flow] db vacuum: ${redactLog(err)}`);
      process.exit(1);
    }
  });

const wsCmd = program.command("workspace").description("Workspace settings");

wsCmd
  .command("policy")
  .description("Show or set workspace policy")
  .option("--allow-edge-bare <bool>", "true|false")
  .option("--db <path>", "sqlite path")
  .action((opts: { allowEdgeBare?: string; db?: string }) => {
    const { store, workspaceId } = openStore(opts.db);
    try {
      if (opts.allowEdgeBare !== undefined) {
        const allow = ["1", "true", "yes", "on"].includes(
          opts.allowEdgeBare.toLowerCase(),
        );
        const ws = store.updateWorkspacePolicy(workspaceId, {
          allowEdgeBare: allow,
        });
        store.writeAudit({
          workspaceId,
          action: "workspace.policy",
          detail: { policy: ws?.policy },
        });
        console.log(JSON.stringify({ workspace: ws }, null, 2));
      } else {
        console.log(
          JSON.stringify({ workspace: store.getWorkspace(workspaceId) }, null, 2),
        );
      }
    } finally {
      store.close();
    }
  });

program
  .command("factory")
  .description("Catalog factory TUI (registry scrape + queue + proxies)")
  .option("--scrape", "headless scrape instead of TUI", false)
  .option("--worker", "run queue worker instead of TUI", false)
  .option("--enqueue", "with --scrape: enqueue jobs", false)
  .option("--max-pages <n>", "scrape page cap")
  .option("--use-proxy", "use proxy for scrape", false)
  .option("--proxy <url>", "fixed proxy URL")
  .action(
    async (opts: {
      scrape?: boolean;
      worker?: boolean;
      enqueue?: boolean;
      maxPages?: string;
      useProxy?: boolean;
      proxy?: string;
    }) => {
      if (opts.worker) {
        const { spawn } = await import("node:child_process");
        const child = spawn(
          "npx",
          ["tsx", "scripts/factory/queue-worker.ts"],
          { stdio: "inherit", cwd: process.cwd() },
        );
        await new Promise<void>((resolve, reject) => {
          child.on("exit", (code) =>
            code === 0 ? resolve() : reject(new Error(`worker exit ${code}`)),
          );
        });
        return;
      }
      if (opts.scrape) {
        const args = ["tsx", "scripts/factory/scrape-registry.ts"];
        if (opts.enqueue) args.push("--enqueue");
        if (opts.maxPages) args.push("--max-pages", opts.maxPages);
        if (opts.useProxy) args.push("--use-proxy");
        if (opts.proxy) args.push("--proxy", opts.proxy);
        const { spawn } = await import("node:child_process");
        const child = spawn("npx", args, {
          stdio: "inherit",
          cwd: process.cwd(),
        });
        await new Promise<void>((resolve, reject) => {
          child.on("exit", (code) =>
            code === 0 ? resolve() : reject(new Error(`scrape exit ${code}`)),
          );
        });
        return;
      }
      const { spawn } = await import("node:child_process");
      const child = spawn("npx", ["tsx", "scripts/factory/tui.ts"], {
        stdio: "inherit",
        cwd: process.cwd(),
      });
      await new Promise<void>((resolve, reject) => {
        child.on("exit", (code) =>
          code === 0 || code === null
            ? resolve()
            : reject(new Error(`factory tui exit ${code}`)),
        );
      });
    },
  );

const portalCmd = program.command("portal").description("Portal login maintenance on the local database");

portalCmd
  .command("reset-bootstrap")
  .description(
    "Clear platform logins so MCP_FLOW_ADMIN_TOKEN works again. Local SQLite only; there is no HTTP route. Inside the gateway container: node /app/dist/cli.js portal reset-bootstrap",
  )
  .option("--db <path>", "sqlite path")
  .action(async (opts: { db?: string }) => {
    applyVolumeSecrets();
    const cfg = loadConfig({ dbPath: opts.db });
    if (!cfg.masterKeyRaw) {
      console.error("MCP_FLOW_MASTER_KEY is required");
      process.exit(1);
    }
    const store = new Store(cfg.dbPath, cfg.masterKeyRaw, storeOpts(cfg));
    try {
      const { PortalDirectory } = await import("./portal/directory.js");
      new PortalDirectory(store).resetPlatform();
    } finally {
      store.close();
    }
    console.log("platform logins disabled; the admin token works again");
  });

program
  .command("doctor")
  .description("Check local config / db / listen readiness")
  .option("--db <path>", "sqlite path")
  .action(async (opts: { db?: string }) => {
    const { existsSync } = await import("node:fs");
    const { defaultCatalogDir } = await import("./catalog/sync.js");
    const { containerRuntimeAvailable, containerRuntime } = await import(
      "./mcp/runners/oci.js"
    );
    const cfg = loadConfig({ dbPath: opts.db });
    const catalogDir = defaultCatalogDir(process.cwd());
    const warnings: string[] = [];
    if (cfg.adminToken && cfg.adminToken.length < 16) {
      warnings.push("admin token looks short (<16 chars)");
    }
    if (!cfg.adminToken) warnings.push("MCP_FLOW_ADMIN_TOKEN missing");
    if (!cfg.masterKeyRaw) warnings.push("MCP_FLOW_MASTER_KEY missing");
    const report: Record<string, unknown> = {
      node: process.version,
      dbPath: cfg.dbPath,
      host: cfg.host,
      port: cfg.port,
      masterKey: Boolean(cfg.masterKeyRaw),
      adminToken: Boolean(cfg.adminToken),
      allowPrivateUrls: cfg.allowPrivateUrls,
      catalogDir,
      catalogDirExists: existsSync(catalogDir),
      containerRuntime: containerRuntime(),
      containerRuntimeOk: await containerRuntimeAvailable(),
      warnings,
    };
    try {
      if (cfg.masterKeyRaw) {
        const store = new Store(cfg.dbPath, cfg.masterKeyRaw, storeOpts(cfg));
        const { PortalDirectory } = await import("./portal/directory.js");
        const portal = new PortalDirectory(store);
        const platformLogins = portal.platformEnabled();
        report.platformLoginsEnabled = platformLogins;
        if (platformLogins) {
          const missing = warnings.indexOf("MCP_FLOW_ADMIN_TOKEN missing");
          if (missing >= 0) warnings.splice(missing, 1);
          if (cfg.adminToken) {
            warnings.push("MCP_FLOW_ADMIN_TOKEN is retired and will not be accepted");
          }
        }
        const google = portal.getGoogle();
        warnings.push(
          ...googleSignInWarnings({
            publicUrl: cfg.publicUrl,
            clientId: cfg.googleClientId || google?.clientId || "",
            clientSecretConfigured: Boolean(cfg.googleClientSecret) || Boolean(google?.secretSet),
          }),
        );
        if (cfg.publicUrl) {
          try {
            report.googleRedirectUri = googleRedirectUri(cfg.publicUrl);
          } catch {
            report.googleRedirectUri = null;
          }
        }
        const ws = store.ensureWorkspace(cfg.workspaceName);
        report.workspace = ws.name;
        report.policy = ws.policy;
        report.backends = store.listBackends(ws.id).length;
        report.keys = store.listApiKeys(ws.id).length;
        report.devices = store.listDevices(ws.id).length;
        store.close();
        report.dbOk = true;
      } else {
        report.dbOk = false;
        report.error = "MCP_FLOW_MASTER_KEY missing";
      }
    } catch (err) {
      report.dbOk = false;
      report.error = err instanceof Error ? err.message : String(err);
    }
    console.log(JSON.stringify(report, null, 2));
    if (!report.dbOk) process.exit(1);
  });

const collect = (v: string, acc: string[]) => {
  acc.push(v);
  return acc;
};

const authzCmd = program
  .command("authz")
  .description("Human-in-the-loop rules for gated tool calls");

const authzRule = authzCmd.command("rule").description("Create, list, or delete rules");

authzRule
  .command("list")
  .option("--db <path>", "sqlite path")
  .action((opts: { db?: string }) => {
    const { store, workspaceId } = openStore(opts.db);
    console.log(JSON.stringify({ rules: store.listAuthzRules(workspaceId) }, null, 2));
    store.close();
  });

authzRule
  .command("add")
  .requiredOption("-n, --name <name>", "rule name")
  .option("--tool <name>", "exact namespaced tool (repeatable)", collect, [] as string[])
  .option("--prefix <prefix>", "tool prefix (repeatable)", collect, [] as string[])
  .option("--backend <slug>", "backend slug (repeatable)", collect, [] as string[])
  .option("--placement <mode>", "placement (repeatable)", collect, [] as string[])
  .option("--requirement <req>", "notify_approve | mfa | mfa_and_approve", "notify_approve")
  .option("--ttl <seconds>", "wait seconds (default 180)")
  .option("--priority <n>", "tie-break after strictness", "0")
  .option("--db <path>", "sqlite path")
  .action(
    (opts: {
      name: string;
      tool: string[];
      prefix: string[];
      backend: string[];
      placement: string[];
      requirement: string;
      ttl?: string;
      priority: string;
      db?: string;
    }) => {
      const { store, workspaceId } = openStore(opts.db);
      const rule = store.createAuthzRule(workspaceId, {
        name: opts.name,
        match: {
          tools: opts.tool,
          prefixes: opts.prefix,
          backends: opts.backend,
          placements: opts.placement,
        },
        requirement: parseAuthzRequirement(opts.requirement) ?? undefined,
        ttlSeconds: opts.ttl ? Number(opts.ttl) : undefined,
        priority: Number(opts.priority),
      });
      console.log(JSON.stringify({ rule }, null, 2));
      store.close();
    },
  );

authzRule
  .command("delete")
  .argument("<id>", "rule id")
  .option("--db <path>", "sqlite path")
  .action((id: string, opts: { db?: string }) => {
    const { store, workspaceId } = openStore(opts.db);
    const ok = store.deleteAuthzRule(workspaceId, id);
    store.close();
    if (!ok) {
      console.error("not found");
      process.exit(1);
    }
    console.log(JSON.stringify({ ok: true, id }));
  });

const approvalsCmd = program
  .command("approvals")
  .description("List or decide pending gated tool calls");

approvalsCmd
  .command("list")
  .option("--status <status>", "pending | approved | denied | expired | all", "pending")
  .option("--db <path>", "sqlite path")
  .action((opts: { status?: string; db?: string }) => {
    const { store, workspaceId } = openStore(opts.db);
    const status = opts.status as
      | "pending"
      | "approved"
      | "denied"
      | "expired"
      | "all";
    console.log(
      JSON.stringify({ approvals: store.listApprovals(workspaceId, { status }) }, null, 2),
    );
    store.close();
  });

approvalsCmd
  .command("decide")
  .argument("<id>", "approval id")
  .option("--approve", "approve the waiting tools/call")
  .option("--deny", "deny the waiting tools/call")
  .option("--totp <code>", "TOTP when the rule requires MFA")
  .option("--url <url>", "running gateway origin", process.env.MCP_FLOW_URL)
  .option(
    "--admin-token <token>",
    "admin bearer (must hit the running process to unblock waiters)",
    process.env.MCP_FLOW_ADMIN_TOKEN,
  )
  .action(
    async (
      id: string,
      opts: {
        approve?: boolean;
        deny?: boolean;
        totp?: string;
        url?: string;
        adminToken?: string;
      },
    ) => {
      if (!!opts.approve === !!opts.deny) {
        console.error("pass exactly one of --approve or --deny");
        process.exit(1);
      }
      const origin = (opts.url || "http://127.0.0.1:8787").replace(/\/$/, "");
      const token = opts.adminToken;
      if (!token) {
        console.error(
          "approvals decide must POST to the running gateway. Set MCP_FLOW_ADMIN_TOKEN or --admin-token.",
        );
        process.exit(1);
      }
      const res = await fetch(`${origin}/v1/approvals/${id}/decision`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          decision: opts.approve ? "approve" : "deny",
          totp: opts.totp,
        }),
      });
      const text = await res.text();
      console.log(text);
      if (!res.ok) process.exit(1);
    },
  );

const keyringCmd = program.command("keyring").description("Host keyring maintenance (never an MCP tool)");

keyringCmd
  .command("init")
  .description("Create a missing KEK file and missing purpose files. Does not overwrite an existing KEK, pepper, or purpose file. Prints paths only.")
  .requiredOption("--dir <path>", "keyring directory")
  .requiredOption("--kek-file <path>", "32-byte KEK file path (created if missing)")
  .option("--dev-material <material>", "carry the pepper from this dev material once")
  .option("--new-pepper", "mint a pepper only when the pepper file is absent; does not replace an existing pepper")
  .action(async (opts: { dir: string; kekFile: string; devMaterial?: string; newPepper?: boolean }) => {
    const { initKeyring } = await import("./crypto/keyring.js");
    const out = initKeyring({
      dir: opts.dir,
      kekFile: opts.kekFile,
      devMaterial: opts.devMaterial ?? null,
      newPepper: opts.newPepper === true,
      production: cliProduction(),
    });
    console.log(JSON.stringify({ dir: opts.dir, kekFile: opts.kekFile, created: out.created, pepper: out.pepper }, null, 2));
  });

keyringCmd
  .command("carry-pepper")
  .description("Write the derived pepper into the keyring once. Refused in production and on mismatch.")
  .requiredOption("--dir <path>", "keyring directory")
  .requiredOption("--kek-file <path>", "32-byte KEK file path")
  .requiredOption("--dev-material <material>", "dev key material whose pepper is carried")
  .action(async (opts: { dir: string; kekFile: string; devMaterial: string }) => {
    const { carryPepper } = await import("./crypto/keyring.js");
    const out = carryPepper({ dir: opts.dir, kekFile: opts.kekFile, devMaterial: opts.devMaterial, production: cliProduction() });
    console.log(JSON.stringify({ dir: opts.dir, wrote: out.wrote }, null, 2));
  });

keyringCmd
  .command("seal-dev")
  .description("One-shot 24h dev-v1 decrypt slot. Refused in production and if a slot already exists.")
  .requiredOption("--dir <path>", "keyring directory")
  .requiredOption("--kek-file <path>", "32-byte KEK file path")
  .requiredOption("--dev-material <material>", "dev key material to seal")
  .action(async (opts: { dir: string; kekFile: string; devMaterial: string }) => {
    const { sealDevDecryptSlot } = await import("./crypto/keyring.js");
    const out = sealDevDecryptSlot({ dir: opts.dir, kekFile: opts.kekFile, devMaterial: opts.devMaterial, production: cliProduction() });
    console.log(JSON.stringify({ until: out.until }, null, 2));
  });

auditCmd
  .command("payload-read")
  .description("Decrypt one call payload row. Requires an active human admin in the workspace.")
  .requiredOption("--call <id>", "call id")
  .requiredOption("--phase <phase>", "request or result")
  .requiredOption("--actor <id>", "active human admin agent id")
  .option("--db <path>", "sqlite path")
  .action(async (opts: { call: string; phase: string; actor: string; db?: string }) => {
    const { readCallPayload } = await import("./audit/call-payload.js");
    const { store } = openStore(opts.db);
    try {
      const phase = opts.phase === "request" || opts.phase === "result" ? opts.phase : null;
      if (!phase) throw new Error("phase must be request or result");
      const actor = store.db.prepare(`SELECT workspace_id FROM mcpflow_agent WHERE id = ?`).get(opts.actor) as { workspace_id: string } | undefined;
      if (!actor) throw new Error("actor not found");
      const out = readCallPayload(store.db, store.policyKeys, {
        workspaceId: actor.workspace_id,
        callId: opts.call,
        phase,
        actor: opts.actor,
      });
      console.log(JSON.stringify({ callId: out.callId, phase: out.phase, truncated: out.truncated, plaintextSuspected: out.plaintextSuspected, body: out.body }, null, 2));
    } finally {
      store.close();
    }
  });

auditCmd
  .command("payload-purge")
  .description("Delete call payloads older than 90 days. Dry-run unless --execute. call_audit rows stay.")
  .requiredOption("--actor <id>", "active human admin agent id")
  .option("--db <path>", "sqlite path")
  .option("--before <iso>", "ISO cutoff (default: 90 days ago)")
  .option("--execute", "perform the delete")
  .action(async (opts: { actor: string; db?: string; before?: string; execute?: boolean }) => {
    const { purgeCallPayloads, payloadRetentionCutoff } = await import("./audit/call-payload.js");
    const { store } = openStore(opts.db);
    try {
      const actor = store.db.prepare(`SELECT workspace_id FROM mcpflow_agent WHERE id = ?`).get(opts.actor) as { workspace_id: string } | undefined;
      if (!actor) throw new Error("actor not found");
      const before = opts.before ?? payloadRetentionCutoff(new Date());
      const out = purgeCallPayloads(store.db, {
        workspaceId: actor.workspace_id,
        actor: opts.actor,
        before,
        execute: opts.execute === true,
      });
      console.log(JSON.stringify(out, null, 2));
    } finally {
      store.close();
    }
  });

program.parseAsync(process.argv).catch((err: unknown) => {
  console.error(redactLog(err));
  process.exit(1);
});
