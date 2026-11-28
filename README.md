# mcp-flow

**One MCP endpoint for every AI harness: upstream secrets stay on the gateway.**

Self-hosted **workspace MCP gateway**: register private and vendor MCP servers, store env/API keys encrypted, mint agent API keys, and share the same tool library across Cursor, Claude, OpenCode, OpenFlow assistants, and more. Optional **central or edge** runtimes run installable MCPs in a **sandbox** (or bare, if you opt in).

![Hero: one MCP for every agent: keep the keys](docs/images/campaign-hero.png)

Also used as a **registry catalog** for [OpenFlow](https://github.com/real-limitless/OpenFlow) (one-node gallery) and [ProjectEverflow](https://github.com/real-limitless/ProjectEverflow) (marketplace MCP tab).

[PLAN.md](./PLAN.md) · [Agent tools](docs/AGENT-TOOLS.md) · [Campaign storyboard](docs/campaign/) · [Issues](https://github.com/real-limitless/mcp-flow/issues) · Apache-2.0

## Visual tour

| | |
| :---: | :---: |
| **Why it exists** | **Gateway architecture** |
| ![Why: every laptop as a secret store vs sealed gateway](docs/images/campaign-why.png) | ![Control plane: harnesses → /mcp → remote, sandbox, edge](docs/images/campaign-gateway.png) |
| **Admin library** | **Operators** |
| ![Admin backends with sealed headers](docs/images/campaign-library.png) | ![Operator TUI, CLI, enterprise policy](docs/images/campaign-operator.png) |

Screenshots live in [`docs/images/campaign-*.png`](docs/images/). Re-shoot from [`docs/campaign/`](docs/campaign/) with `./capture.sh`.

---

## Why this exists

Every IDE holding vendor API keys is not a control plane. MCP sprawl with no revoke path is not enterprise policy.

![Without a gateway vs mcp-flow controls](docs/images/campaign-why.png)

Typical cases:

- Platform admins must own the tool library; employees only get a URL + agent key
- Upstream secrets must stay sealed on the gateway: never in harness config or model context
- Cursor, Claude, OpenCode, and OpenFlow should share one workspace library
- Enterprise defaults matter: deny edge-bare, no unrestricted enable-any-URL

---

## Status

**Gateway implemented** (remote proxy, catalog, edge placements). Agent MCP tools: [docs/AGENT-TOOLS.md](docs/AGENT-TOOLS.md).

| Issue | Topic |
| --- | --- |
| [#1](https://github.com/real-limitless/mcp-flow/issues/1) | Core plan: gateway + catalog + placement |
| [#2](https://github.com/real-limitless/mcp-flow/issues/2) | Everflow / OpenFlow catalog consumer contract |
| [#3](https://github.com/real-limitless/mcp-flow/issues/3) | Edge agent + multi-device sandbox/bare |

## Quickstart

Requirements: **Node.js ≥ 22**.

### CLI on PATH

This package is not on the npm registry yet. From a checkout:

```bash
npm install --include=dev
npm run build
npm install -g .
```

`npm install -g .` also installs the TypeScript compiler into the checkout when `node_modules` does not already have it, then builds `dist/`. That covers a root shell with `NODE_ENV=production`, which otherwise skips devDependencies and leaves `tsc` missing. The compiler is invoked as `node node_modules/typescript/lib/tsc.js`, so it does not need to be on `PATH`.

Once it is published:

```bash
npm install -g mcp-flow
```

A global install links `mcp-flow`, `shell-mcp`, and `github-mcp`. Installing from a git URL runs `prepare`, which builds `dist/` before the package is packed. A packed tarball already contains that build, `docker/shell-mcp.mjs`, and `docker/github-mcp.sh`.

Edge stdio backends use those command names. `shell-mcp` and `github-mcp` are on `PATH` after the global install and inside the Docker edge image (`/usr/local/bin`). Store the backend command as `shell-mcp`. A checkout-specific absolute path such as `/opt/checkout/docker/shell-mcp.mjs` points at a different directory than the one the edge host runs, so Node cannot find the file. When that stored path is missing, the edge process starts `docker/shell-mcp.mjs` from the mcp-flow install that is actually running (the same for `github-mcp`). It uses that process's Node binary, so this still works when the edge agent runs as root and root's PATH does not include a user-level npm bin.

```bash
git clone -b DEVELOPMENT https://github.com/real-limitless/mcp-flow.git
cd mcp-flow
cp .env.example .env
docker compose up -d --build
npx mcp-flow doctor
```

Gateway on **8787**. Host Node is for contributors:

```bash
# set MCP_FLOW_MASTER_KEY and MCP_FLOW_ADMIN_TOKEN
openssl rand -base64 32   # master key
openssl rand -hex 32      # admin token
npm install
npm run build
export $(grep -v '^#' .env | xargs)
npx mcp-flow serve --port 8787
```

### TUI (manage upstream MCPs)

```bash
npx mcp-flow tui
```

Interactive terminal UI: list/add/enable/disable/test/delete backends, seal auth headers, mint/revoke agent API keys. Arrow keys + enter; `q` quits.

### Mint an agent key

`POST /v1/agents` creates an agent and one key in the agent key table. The token is returned once. Pass `projects` (slugs) and, optionally, `toolPrefixAllowlist` (tool names that start with one of those prefixes). Omit `projects` to bind every project that exists at mint time. A project created later is not added.

Admin → Keys → **Create key** calls the same route. `mf_admin_create_agent` does it from `/mcp`.

```bash
curl -sS -X POST "$MCP_FLOW_URL/v1/agents" \
  -H "Authorization: Bearer $MCP_FLOW_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"agent","projects":["default"],"toolPrefixAllowlist":["demo__"]}'
```

A second live key for that agent (at most two):

```bash
curl -sS -X POST "$MCP_FLOW_URL/v1/agents/$AGENT_ID/keys" \
  -H "Authorization: Bearer $MCP_FLOW_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"projects":["default"],"toolPrefixAllowlist":["demo__"]}'
```

Revoke it with `DELETE /v1/agents/$AGENT_ID/keys/$KEY_ID`. The plaintext is not stored, so revocation is by id.

When `MCP_FLOW_REFUSE_LEGACY_MCP_KEYS` is on, `POST /v1/keys`, `mf_admin_create_key`, and `mcp-flow key create` write an agent key too. They do not write the legacy key table. `dynamicTools`, `dynamicToolsHot`, and `defaultProject` are not stored on an agent key; the request is rejected and nothing is written.

```bash
npx mcp-flow key create --name agent --project default --scope-prefix demo__
```

With the flag off, `POST /v1/agents` still mints an agent key. `POST /v1/keys` still mints a legacy key, and `/mcp` accepts that legacy key only while the flag stays off.

#### Keys minted the old way

A key created before this change, or by `POST /v1/keys` / `mcp-flow key create` while `MCP_FLOW_REFUSE_LEGACY_MCP_KEYS` is off, is a legacy row. Only a hash is stored, so it cannot be converted into an agent key. With the flag on, `/mcp` responds `403` and `legacy keys are not accepted on /mcp; use an agent key`.

Mint a replacement with `POST /v1/agents` using the same projects and tool prefixes, put the new token in the harness, then revoke the legacy row with `DELETE /v1/keys/:id`.

### Operator key (AI manages the gateway)

Mint a key with `admin: true` so an agent can call **`mf_admin_*`** tools on `/mcp` (and the same token works on `/v1/*` REST). That key is a human admin agent. Env `MCP_FLOW_ADMIN_TOKEN` is the bootstrap admin for the portal and for `/v1` until **Setup → Enable platform logins**. After that, the token is not accepted. Day-to-day admins sign in with Google and an authenticator code. Inside the gateway container, `node /app/dist/cli.js portal reset-bootstrap` clears that flag on the local database. The package is not on the public npm registry, so `npx mcp-flow` inside the container cannot install it. If `MCP_FLOW_MASTER_KEY` is empty in that shell, the command reads `/data/secrets.env`.

```bash
npx mcp-flow key create --name operator --admin --project default
# Point the harness at $MCP_FLOW_URL/mcp with that token.
```

Examples of operator tools: `mf_admin_status`, `mf_admin_create_backend`, `mf_admin_create_key`,
`mf_admin_list_audit`, `mf_admin_catalog_install`, devices/policy helpers. Normal agent keys never see these tools.

Prefer operator keys over pasting the env admin token into IDE config (revocable, audited by key id).

### Google sign-in for the admin

The bootstrap admin token signs in until **Setup → Enable platform logins**. An empty `portal_platform` table means that cutover has not been done, so the bootstrap token still works. It does not mean Google sign-in is on. The Google button is shown only when a client id, a client secret, and `MCP_FLOW_PUBLIC_URL` are all set. Otherwise the sign-in page says Google sign-in is not set up.

| Variable | Required | Default |
| --- | --- | --- |
| `MCP_FLOW_PUBLIC_URL` | Yes, for Google | unset. https origin browsers use, no path. http only for localhost |
| `MCP_FLOW_GOOGLE_CLIENT_ID` | Yes, to seed | unset. Seeds an empty database once |
| `MCP_FLOW_GOOGLE_CLIENT_SECRET` | Yes, to seed | unset. Seeds an empty database once. Later secret changes are sealed in SQLite |
| `MCP_FLOW_GOOGLE_HOSTED_DOMAIN` | No | unset. When set, the authorization request sends `hd` and the ID token `hd` claim must match |
| `MCP_FLOW_GOOGLE_ADMIN_EMAILS` | No | unset. Comma-separated emails seeded as platform admins only while the user table is empty |
| `MCP_FLOW_TRUST_PROXY` | No | `false`. Set `true` when a proxy terminates TLS and rewrites Host. Forward `X-Forwarded-Proto` and `X-Forwarded-Host` |

Register this exact redirect URI on the Google client (Web application):

```text
${MCP_FLOW_PUBLIC_URL}/admin/oauth/callback
```

Example: `https://mcp.example/admin/oauth/callback`.

`npx mcp-flow doctor` prints that redirect URI and warns when the client id, client secret, or public URL is missing. The gateway logs the same gaps at startup. A rejected Google or bootstrap sign-in writes `portal.login_rejected` with a reason code and a log line `portal sign-in rejected kind=… code=…`. The code is also shown on the sign-in page. Tokens and email addresses are not written there.

People who are not seeded have to be added under Setup. Until then Google answers `unknown_account`. After a platform admin finishes Google and an authenticator code, **Enable platform logins** retires the bootstrap token.

### OAuth login for connectors (Keys)

Clients that ask for an OAuth client id, authorization endpoint, and token endpoint (Grok's custom connector) use the values on **Admin → Keys → OAuth connector**. Leave the client secret empty. Token auth method is `none` (PKCE). Scope `mcp` is an agent; `mcp:admin` is an operator.

A client that discovers MCP OAuth reads `/.well-known/oauth-protected-resource/mcp`, then the authorization server metadata, and does not need that form. Dynamic registration is `POST /oauth/register`. The consent page accepts an agent key from Keys, or the admin token. The connector receives that key's scopes and cannot gain operator access from an agent key. Grants are listed and revoked next to keys. Access tokens are stored as SHA-256 hashes, not returned by the API.

### Projects (per-chat tool collections)

One agent key can span multiple **projects**: named sets of backends. Agents switch with MCP tools:

```text
mf_list_projects → mf_use_project({ project: "webdevelopment" }) → tools/list
```

- **`default`** project is auto-created and gains new backends automatically.
- `mf_use_project` binds the chat (session sticky) and returns an optional **`mf_sess_*` session token** for project-scoped calls.
- Admin UI → **Projects** tab, or `GET/POST /v1/projects`.

### Dynamic tool discovery (harness tool caps)

Some clients refuse more than ~200 tools from `tools/list`. Per-key **dynamic tool discovery** hides the upstream catalog until the agent searches and enables what it needs:

```bash
npx mcp-flow key create --name cursor --dynamic-tools
# existing key — keep other scopes:
npx mcp-flow key scopes <id> --dynamic-tools
npx mcp-flow key scopes <id> --no-dynamic-tools
```

Admin UI Keys tab: **discovery** on/off per row (also under **Edit**). Agent loop: `mf_list_tools()` (full catalog, or `{ q }` to filter) → `mf_enable_tools({ names })` → `mf_call_tool` (or native `tools/call` of an enabled name). Optional `--dynamic-tools-hot <prefix>` keeps a small always-on set. Native `tools/list` stays small; `mf_list_tools` can return ~1k names. Details: [docs/AGENT-TOOLS.md](docs/AGENT-TOOLS.md).

### Add a remote MCP (headers sealed)

```bash
npx mcp-flow backend add \
  --slug deepwiki \
  --url https://mcp.deepwiki.com/mcp \
  --transport streamable-http \
  --enable

# Multiple sealed headers (repeat --header). Name=value or Name: value:
npx mcp-flow backend add \
  --slug yh-finance \
  --url https://mcp.rapidapi.com \
  --header "x-api-host: yahoo-finance15.p.rapidapi.com" \
  --header "x-api-key: YOUR_RAPIDAPI_KEY" \
  --enable

# Merge more headers later (does not wipe existing):
npx mcp-flow backend headers yh-finance \
  --header "Authorization=Bearer …"

# List header *names* only (values never printed):
npx mcp-flow backend headers yh-finance
```

You do **not** need `npx mcp-remote … --header` in the harness: put the URL + headers on the backend; harnesses only get the mcp-flow URL + agent key.

### Add a remote MCP (OAuth)

Remote HTTP/SSE backends can use OAuth 2.1 authorization code with PKCE instead of a static API key. The gateway discovers the authorization server from the MCP server's protected-resource metadata, uses dynamic client registration when the server offers it, and otherwise uses a client id and secret you enter. `mcp-flow serve` must be running to accept the browser redirect.

```bash
# Redirect URL to register with the provider:
#   ${MCP_FLOW_PUBLIC_URL}/oauth/callback
# Example: http://127.0.0.1:8787/oauth/callback

npx mcp-flow backend add \
  --slug vendor \
  --url https://mcp.example.com/mcp \
  --transport streamable-http \
  --oauth \
  --enable

# Confidential client, no dynamic registration:
npx mcp-flow backend add \
  --slug vendor \
  --url https://mcp.example.com/mcp \
  --oauth \
  --client-id YOUR_CLIENT_ID \
  --client-secret YOUR_CLIENT_SECRET \
  --scope "openid offline_access"

npx mcp-flow backend oauth login vendor
# open the printed authorizationUrl, then:
npx mcp-flow backend oauth status vendor
npx mcp-flow backend oauth revoke vendor
```

Set `MCP_FLOW_PUBLIC_URL` to the origin browsers use to reach the gateway (include the port). The admin UI shows the same redirect URL on the backend form. Connect / Reconnect opens the provider consent page; Revoke drops the grant and keeps the client so you can authorize again without recreating the backend.

Some providers only register loopback redirect URLs (for example Swaybyte rejects `https://mcp.example.com/oauth/callback`). When that server also offers the device-code grant, Connect shows a user code and a verification page instead of failing with `server_error`. Approve that code in the browser; the gateway polls and stores the tokens.

Access and refresh tokens and the client secret are sealed with `MCP_FLOW_MASTER_KEY`. They are not returned by the API or UI, not written to the audit log, and not stored in plaintext. The gateway refreshes the access token before it expires. If refresh fails, the backend shows **re-auth** and tool calls fail with a re-authorization error until an admin runs the consent flow again.

Admin UI: Backends → Auth **OAuth** → create → **Connect**. API: `POST /v1/backends/:id/oauth/start` returns `authorizationUrl`; the provider redirects to `GET /oauth/callback`.

### Point a harness at mcp-flow only

HTTP (Cursor / clients with streamable HTTP):

```json
{
  "mcpServers": {
    "mcp-flow": {
      "url": "http://127.0.0.1:8787/mcp",
      "headers": {
        "Authorization": "Bearer mf_YOUR_AGENT_KEY"
      }
    }
  }
}
```

Stdio shim:

```bash
MCP_FLOW_URL=http://127.0.0.1:8787/mcp MCP_FLOW_API_KEY=mf_… npx mcp-flow stdio
```

Meta tools: `mf_status`, `mf_list_projects`, `mf_use_project`, `mf_current_project`, `mf_list_backends`, `mf_list_tools`, `mf_use_device`. With `--dynamic-tools` on the key: also `mf_get_tool_schema`, `mf_enable_tools`, `mf_disable_tools`, `mf_call_tool`. Backend tools are `{slug}__{tool}`. Gated tools hold `tools/call` until Admin → Approvals or a Web Push Approve/Deny ([docs/AUTHZ-STEP-UP.md](./docs/AUTHZ-STEP-UP.md)). See [docs/AGENT-TOOLS.md](docs/AGENT-TOOLS.md).

### Docker Compose

```bash
docker compose up --build -d
docker compose logs -f bootstrap   # wait until it writes /data/mcp-client.json
```

Secrets are generated into the `mcp-flow-data` volume if `.env` is empty.

### Keyring on first boot

The gateway image sets `NODE_ENV=production`, so these files are required even when a compose file sets `ENVIRONMENT` to staging. They live on the named data volume mounted at the data directory (`/data` in Compose).

| File | Variable | What a new install gets |
| --- | --- | --- |
| Keyring directory | `MCP_FLOW_KEYRING_DIR` | `/data/keyring` on the data volume. Holds one wrapped file per purpose. |
| KEK file | `MCP_FLOW_KEK_FILE` | `/data/kek`, 32 bytes, mode 0400. |
| Pepper | file `pepper` inside the keyring directory | Wrapped API-key pepper. The file name is `pepper`. |

Leave `MCP_FLOW_KEK`, `MCP_FLOW_PEPPER`, and `MCP_FLOW_POLICY_DEV_KEY` unset. Production refuses environment and HKDF key material.

The gateway entrypoint runs this before `serve`. The compose bootstrap service does not open the keyring.

- **Missing on an empty volume:** create the directory (mode 0700), the KEK file (32 bytes, mode 0400), and the pepper and other purpose files. A fresh deploy does not need someone to hand-mint those files.
- **Already present:** leave the KEK, the pepper, and every other purpose file byte-for-byte as they are, including mode. A restart does not rotate the pepper and does not mint a new one when `pepper` already exists. Rotating the pepper would invalidate API key hashes.
- **Unsafe to create:** if the KEK is missing and the volume already has sealed material (a non-empty keyring, secret ciphertext, or API key hashes), or if `pepper` is missing and API key or session hashes already exist, the process prints one error and exits. It names the path to restore and does not invent a replacement key. Restore the escrowed KEK and keyring, including `pepper`. See [docs/secrets-restore-drill.md](docs/secrets-restore-drill.md).

When the two path variables are unset, production defaults them to `keyring/` and `kek` beside `MCP_FLOW_DATA_DIR` (or beside the database file). Compose and the image set them explicitly to the paths above.

| | |
| --- | --- |
| **MCP (agents)** | `http://127.0.0.1:8787/mcp` (container port **8787**, `expose` only: map a domain in Dokploy/Traefik) |
| **Admin UI** | `http://127.0.0.1:8787/admin/` |
| **Health** | `http://127.0.0.1:8787/health` |
| **Agent key + client JSON** | `docker compose exec mcp-flow cat /data/mcp-client.json` |
| **Admin token** | `docker compose exec mcp-flow cat /data/admin.token` |

### Timeouts

Tool lists are cached per backend and refreshed in the background (including at boot and when a backend reconnects). A new session reads that cache. Each backend has its own cap, `MCP_FLOW_TOOL_LIST_TIMEOUT_MS` (default `5000`). A backend that misses the cap is marked degraded and left out of that listing; the others are not held past the cap.

The HTTP server sets `keepAliveTimeout` and `headersTimeout` so an idle reverse proxy does not send a request on a socket this process has already closed. Both are optional.

| Variable | Default | Meaning |
| --- | --- | --- |
| `MCP_FLOW_KEEP_ALIVE_TIMEOUT_MS` | `120000` | Idle keep-alive. Above a 60s load-balancer idle timeout and nginx's 75s `keepalive_timeout`. Clamped 1000..600000. |
| `MCP_FLOW_HEADERS_TIMEOUT_MS` | `125000` | Must stay above keep-alive. Unset uses keep-alive + 5000. Clamped to that floor..660000. |
| `MCP_FLOW_TOOL_LIST_TIMEOUT_MS` | `5000` | Per-backend tools/list cap. Clamped 50..60000, and never above `MCP_FLOW_BACKEND_INIT_TIMEOUT_MS`. |

Point Cursor / Claude / OpenCode at the `mcpServers` block in that JSON. The compose **edge** agent starts with the stack (device `compose-edge` should show **online**). It includes `git`, `gh`, `/repos` (clone many projects here), and persisted `gh` login.

Add these in **Admin → Backends** (placement `edge-sandbox`, device `compose-edge`, enable):

| Slug | Transport | Command |
| --- | --- | --- |
| **fs** | stdio | `mcp-server-filesystem /repos` |
| **shell** | stdio | `shell-mcp` |
| **github** | stdio | `github-mcp` |

Register `shell-mcp` and `github-mcp` by those names. Both are on `PATH` in the edge image and after `npm install -g` (from the registry, once published, or `npm install -g .` from a checkout). The gateway rewrites a stored checkout path such as `docker/shell-mcp.mjs` to the command name `shell-mcp` before it asks an edge device to start it, including when that command is the process inside a container. Restart the gateway after upgrading so the running process picks that up.

On a host edge, as root, from the checkout (no TypeScript build):

```bash
node scripts/link-edge-helpers.mjs
```

That links `shell-mcp` and `github-mcp` into `/usr/local/bin`. Restart `mcp-flow edge` afterward. If an older edge process is still launching the checkout path from the Node error, point that path at the real helper:

```bash
node scripts/link-edge-helpers.mjs --bind-missing /path/from/the/node/error
```

Then from a shell-capable agent: `gh auth login` (device-code OAuth). After that `github__*` uses that account. Clone with `git clone … /repos/<project>`.

### Edge only

`docker-compose.edge.yaml` runs just the edge agent and connects it to an mcp-flow server that is already up. It does not start the gateway, bootstrap, or any other service. Set two variables — nothing in the file is a real address or token:

| Variable | Meaning |
| --- | --- |
| `MCP_FLOW_URL` | Base URL of the existing server, for example `https://mcp-flow.example` |
| `MCP_FLOW_DEVICE_TOKEN` | Device token from enroll (shown once). Placeholder: `replace-with-device-token` |

Optional: `MCP_FLOW_EDGE_NAME` (default `edge`). The device token stays in the environment. The compose command does not put it on the process command line.

Plain Compose, from a fresh checkout:

```bash
MCP_FLOW_URL=https://mcp-flow.example \
MCP_FLOW_DEVICE_TOKEN=replace-with-device-token \
docker compose -f docker-compose.edge.yaml up --build -d
```

Dokploy: create a compose application from `docker-compose.edge.yaml` and set `MCP_FLOW_URL` and `MCP_FLOW_DEVICE_TOKEN` in that application's environment. Dokploy interpolates those variables into the edge service. Do not commit the token. After the container is running it dials `MCP_FLOW_URL` with the device token and shows up as an online device on the server.

Tailnet (Headscale or Tailscale): set `TS_AUTHKEY`, `TS_HOSTNAME`, and `TS_LOGIN_SERVER` in `.env`. The sidecar starts with the stack (userspace, no TUN. Dokploy-safe) and TCP-forwards `:8787` to the gateway. MCP is `http://<TS_HOSTNAME>:8787/mcp` on the tailnet. That publish path does not route backend egress. A backend reaches the tailnet only when Connect via names the sidecar. See [docs/sidecar-connections.md](docs/sidecar-connections.md). Backend URL example: `https://mcp.example.com/mcp`.

### Admin REST

Operator `/v1/*` routes accept `Authorization: Bearer $MCP_FLOW_ADMIN_TOKEN` until platform logins are enabled, or a portal session cookie after Google and TOTP. `POST /v1/approvals/:id/push-decision` stays the one-time decide token from a Web Push payload.

| Method | Path | Notes |
| --- | --- | --- |
| `POST` | `/v1/agents` | Create an agent and mint an agent key (token once). Body: `name`, `projects`, `toolPrefixAllowlist`, optional `admin` |
| `POST` | `/v1/agents/:id/keys` | Mint another agent key (at most two live) |
| `DELETE` | `/v1/agents/:agentId/keys/:keyId` | Revoke an agent key |
| `POST` | `/v1/keys` | Legacy key when refusal is off. When `MCP_FLOW_REFUSE_LEGACY_MCP_KEYS` is on, mints an agent key instead and does not write the legacy table |
| `GET` | `/v1/keys` | List legacy keys (no secrets) |
| `DELETE` | `/v1/keys/:id` | Revoke a legacy key |
| `POST` | `/v1/backends` | Create (GET redacts sealed headers/env) |
| `GET` | `/v1/backends` | List (redacted) |
| `PATCH` | `/v1/backends/:id` | Update / enable. `env` and `headers` merge per key (`envMode=replace` or `headerMode=replace` swaps that map; `unsetEnv`, a null env value, or a null header value deletes one key). A non-blank `apiKey` updates Authorization and keeps the other headers. Responses list `envKeys` and `headerNames` only — values are never returned. |
| `GET/POST/PATCH/DELETE` | `/v1/connections` | Named sidecar connections. Nothing is routed through one until a backend's `connectionId` selects it. |
| `POST` | `/v1/backends/:id/test` | Upstream tools/list smoke |
| `POST` | `/v1/backends/:id/oauth/start` | OAuth consent URL (PKCE). Tokens stay sealed |
| `POST` | `/v1/backends/:id/oauth/revoke` | Drop the grant; keep the client registration |
| `GET` | `/oauth/callback` | Provider redirect. No admin token; no tokens in the response |
| `GET/PATCH` | `/v1/workspace`, `/v1/workspace/policy` | Workspace + edge-bare policy |
| `GET/POST/PATCH/DELETE` | `/v1/authz/rules` | Human-gate rules (match + MFA/approve) |
| `GET` | `/v1/approvals` | Inbox (`?status=pending`) |
| `POST` | `/v1/approvals/:id/decision` | Approve/deny the waiting `tools/call` (`totp` if required) |
| `POST` | `/v1/approvals/:id/push-decision` | Public; one-time `apd_` token from Web Push (`notify_approve` only) |
| `GET` | `/v1/push/vapid` | Web Push public key (private key sealed) |
| `GET/POST/DELETE` | `/v1/push/subscriptions` | This-device push subscription (`endpointHint` on GET) |
| `GET/POST` | `/v1/operators/mfa` | TOTP enroll (`/begin`, `/confirm`, `/disable`) |
| `GET/POST/DELETE` | `/v1/devices` | Edge device enroll / list / revoke |
| `WS` | `/v1/edge/connect` | Edge agent (device token) |
| `GET` | `/admin/` | Operator admin UI |
| `ALL` | `/mcp` | Agent MCP (API key) |

## Security

- Upstream headers/env and OAuth tokens/client secrets encrypted at rest (`AES-256-GCM` + `MCP_FLOW_MASTER_KEY`)
- Agent keys stored as SHA-256 hashes; plaintext shown once
- GET payloads never include decrypted secrets
- SSRF guards on backend URLs (`MCP_FLOW_ALLOW_PRIVATE_URLS=true` to allow LAN)
- Placement: `remote`, `central-sandbox`, `edge-sandbox`, `edge-bare` (bare needs workspace policy)
- Admin UI at `/admin/` (browser holds admin token in sessionStorage). Install as a PWA; Approvals → **Enable push** for phone Approve/Deny on `notify_approve`. HTTPS required except localhost; iPhone needs Add to Home Screen first. MFA still opens Admin.
- Gated tools: Admin → **Approvals** holds the agent `tools/call` until approve/deny/timeout (default 180s). Set reverse-proxy idle timeout ≥ ~4 minutes. Many MCP clients abort at 60s — raise the client timeout or lower wait seconds. See [docs/AUTHZ-STEP-UP.md](./docs/AUTHZ-STEP-UP.md).

## Placement (P3–P6)

```bash
# Central stdio / OCI
npx mcp-flow backend add --slug local --transport stdio \
  --command npx --command -y --command some-mcp --enable
npx mcp-flow backend add --slug boxed --transport oci --image ghcr.io/example/mcp:latest

# Python via uvx. The console script can differ from the package name.
# MSSQL_SERVER=localhost is the gateway container; use host.docker.internal for a database on the host.
npx mcp-flow backend add --slug mssql --transport stdio \
  --command uvx --command --from \
  --command microsoft-sql-server-mcp --command mssql_mcp_server \
  --env MSSQL_SERVER=host.docker.internal \
  --env MSSQL_DATABASE=your_database \
  --env MSSQL_USER=your_username \
  --env MSSQL_PASSWORD=your_password \
  --placement central-sandbox --enable

# Python via pip. pip install exits, so install once onto the data volume, then run the script.
docker compose exec -u node mcp-flow \
  python3 -m pip install --user microsoft-sql-server-mcp
npx mcp-flow backend add --slug mssql --transport stdio \
  --command mssql_mcp_server \
  --env MSSQL_SERVER=host.docker.internal \
  --env MSSQL_DATABASE=your_database \
  --env MSSQL_USER=your_username \
  --env MSSQL_PASSWORD=your_password \
  --placement central-sandbox --enable

# Edge device
npx mcp-flow device enroll -n laptop
npx mcp-flow edge --url http://127.0.0.1:8787 --token <device-token>
npx mcp-flow backend add --slug on-laptop --transport stdio \
  --command npx --command -y --command some-mcp \
  --placement edge-sandbox --device-id <dev_id> --enable

# Bare (opt-in)
npx mcp-flow workspace policy --allow-edge-bare true
```

Catalog install maps npm/pypi/oci packages to `central-sandbox` when no remote URL.

## Catalog (P1b)

```bash
npm run catalog:sync          # → catalog/entries/*.json + index.json
npx mcp-flow catalog search github
npx mcp-flow catalog show 'io.github…/name' --pretty
npx mcp-flow catalog enrich 'io.github…/name' --pretty   # README + tools/list
npx mcp-flow catalog install 'io.github…/name' --enable
# factory bulk enrich:
npm run factory:scrape -- --enqueue && npm run factory:worker
```

Stable allowlist id = registry `server.name`. Schema: `catalog/schema.json` (v1.0.0).  
Each server is **one JSON file** under `catalog/entries/` (plus slim `index.json`). See [catalog/README.md](./catalog/README.md).

### Catalog factory TUI (queue + proxies)

Like ansible-flow-mcp’s Galaxy factory: multi-pane scrape → queue → worker, with SOCKS/HTTP proxy pool:

```bash
npm run factory:tui
# headless:
npm run factory:scrape -- --max-pages 5 --enqueue
npm run factory:worker -- --once
```

See [scripts/factory/README.md](./scripts/factory/README.md).

## Scopes + audit (P2)

```bash
npx mcp-flow key create -n intern --scope-prefix yh-finance__ --scope-prefix mf_
npx mcp-flow key scopes <id> --scope-prefix demo__
npx mcp-flow audit --limit 20
npx mcp-flow doctor
```

Scoped keys only see/call matching tool name prefixes (`mf_status` always allowed).

Tool-call audit rows store **redacted request arguments** and **response bodies** (size-capped; secrets scrubbed). Each event includes the **actor key** (`keyId`, plus `keyName` / `keyPrefix` joined from `api_keys`). Env-admin / CLI actions with no key show as `env / system` in Admin → Audit. Treat the SQLite DB as sensitive. Cap via `MCP_FLOW_AUDIT_MAX_DETAIL_BYTES`.

## Development

```bash
npm test
npm run typecheck
npm run catalog:validate

# Static catalog site (campaign UI + JSON shards)
SITE_BASE= npm run site:build   # → site/out/ (+ catalog/)
npx serve site/out              # open http://localhost:3000
# Live: https://real-limitless.github.io/mcp-flow/
npm run dev   # tsx src/cli.ts serve
```

## Architecture

```text
AI harnesses  ──HTTP or stdio shim──►  mcp-flow /mcp  (API key)
                                            │
                    ┌───────────────────────┼───────────────────────┐
                    ▼                       ▼                       ▼
              Remote MCPs            Central sandbox           Edge agents
              (P1)                   (P3)                      (P4–P5 / #3)
```

## Dokploy env sink (Secrets phase C)

Grok Bot redacts secret values to `[REDACTED]` in tool output, and Dokploy's `compose-saveEnvironment` replaces the whole env, so a read-modify-write by a bot can wipe real secrets. The gateway now does the read-merge-write server side.

Tools:
- `mf_env_keys_list {backend, compose_id, project}` — key names, `***` or a phase B ref.
- `mf_env_keys_set {backend, compose_id, project, values}` — plain values or phase B refs.
- `mf_env_keys_unset {backend, compose_id, project, keys}` — remove keys.
- `mf_env_provision {backend, compose_id, project, keys}` — DEVELOPMENT compose ids only (see `MCP_FLOW_ENV_PROVISION_TARGETS`).
- `mf_secret_resync {ref?, backend?, compose_id?}` — re-apply after a rotate.
- `mf_admin_env_grant_create {project, backend, compose_ids, key_id? | agent_id?}` — human admin only.
- `mf_admin_env_grant_list {project?}` — human admin only.
- `mf_admin_env_grant_revoke {grant_id}` — human admin only.

A human admin creates a grant for an agent key or bot agent on a project/backend/compose set. Protected targets (`MCP_FLOW_PROTECTED_TARGETS`) are refused for everyone. A key restricted by `toolPrefixAllowlist` must include `mf_env_` (and `mf_secret_resync`) in its allowlist to call these tools.

Values never come back: tool output and audit rows carry key names, masked `***`, and phase B refs only. Read #2 vs read #1 digests make a concurrent change fail closed (`changed`); retry. A direct `compose-saveEnvironment` carrying a redaction placeholder is refused.

Nothing new is required at boot: migration `0021` runs automatically and provision stays off until `MCP_FLOW_ENV_PROVISION_TARGETS` is set.

## Dokploy file sink

Some apps read a secret from a file (`*_FILE`) instead of an environment variable. A bot still cannot carry the value: the gateway writes it into a Dokploy compose file mount.

Tools:

- `mf_secret_file_set {backend, compose_id, project, path, ref? | generate?, name?, env_key?}` — `ref` is a phase B `secret://` ref. `generate` (`token`, `password`, or `uuid`) is human-admin only and creates the secret inside the gateway. Optional `env_key` must end in `_FILE`. That call sets the env key to the mount path through the env sink, so every other env line stays as it was. The response is `{ref, path, version, mount_id}` and, when asked, `env_key`. Never the value.
- `mf_secret_file_unset {backend, compose_id, project, path}` — removes that mount and, when the set call stored one, the matching `*_FILE` key.
- `mf_secret_file_list {backend, compose_id, project}` — path, mount id, and either the phase B ref or `***`.
- `mf_secret_resync` also re-applies file mounts whose secret version advanced.

The grant is the existing one: `mf_admin_env_grant_create {project, backend, compose_ids, key_id? | agent_id?}`. One grant covers env keys and file mounts for that project, backend, and compose id set. A human admin does not need a grant. Compose ids in `MCP_FLOW_PROTECTED_TARGETS` are refused for everyone, including admins, and cannot be granted. A key restricted by `toolPrefixAllowlist` must include `mf_secret_file_` to call the file tools, and `mf_secret_file_` does not cover `mf_secret_resync`.

The projects backend tools are Dokploy's mount API: `mounts-listByServiceId`, `mounts-one`, `mounts-create`, `mounts-update`, and `mounts-remove`. A value or an existing file that contains a redaction placeholder is refused. A mount that changes between the two reads is refused and nothing is written.

Nothing new is required at boot. There is no new environment variable. Migration `0026_file_sink_template` runs on startup and stores the ref, path, mount id, and optional env key name. It does not store the value.

## Project secret scope

An agent key cannot create or bind a secret until a human admin grants `secrets:project:write` on that key. The flag is off by default (`mcpflow_api_key.secrets_project_write = 0`). It does not grant platform admin, reveal, or access to another project.

Tools for a key that holds the flag:

- `mf_project_secret_create {name, type, params?, project?, description?}` — server-side generate. Returns `{ref, version, name, project, type}` and, for a keypair, `public_part`. Never the value. `type` is `token`, `password`, `uuid`, or `keypair`. A token may set `params.entries` to a list of names; the stored value is a JSON object of generated tokens and the response still has no value.
- `mf_project_secret_rotate {ref}` — new version from the stored generator. Imported secrets cannot be rotated.
- `mf_project_secret_list {project?, q?}` — metadata for the key's own projects.
- `mf_project_secret_upload_link {name, project?, description?}` — short-lived single-use link. A person opens it and submits the value. The bot never sends or receives the value. The link token only authorizes that one upload.

Self-bind uses the existing env tools, with no `mf_admin_env_grant_*` row:

- A human admin registers the deployment with `mf_admin_env_target_register {project, backend, compose_id, tier}`. `tier` is `DEVELOPMENT` or `PRODUCTION`.
- The key then calls `mf_env_keys_set` with `secret://` refs for its own project, `mf_env_keys_unset`, `mf_env_keys_list`, and `mf_secret_resync` on that registered target.
- Plaintext values are refused on this path, so a secret cannot be typed into the tool call.
- Protected deployment ids (`MCP_FLOW_PROTECTED_TARGETS`) cannot be registered or written.
- PRODUCTION targets wait for `mf_admin_project_secret_approval_decide {approval_id, decision}` unless `MCP_FLOW_PROJECT_SECRET_PRODUCTION_APPROVAL=false`. Approvals expire after 24 hours and store the ref only.

Admin tools (human admin only): `mf_admin_secret_scope_set {key_id, enabled}`, `mf_admin_env_target_register`, `mf_admin_env_target_list`, `mf_admin_env_target_revoke {target_id}`, `mf_admin_project_secret_approval_decide`.

Quota defaults to 32 secrets plus open upload tickets per project. A key with `toolPrefixAllowlist` must include `mf_project_secret_` (and `mf_env_` / `mf_secret_resync` to bind).

Nothing new is required at boot. Migration `0022_project_secret_scope` runs on startup. Leave the optional variables unset to keep the defaults:

- `MCP_FLOW_PROJECT_SECRET_QUOTA` — whole number 1..99999, default 32. A value that is set but not a number in that range stops startup and names this variable.
- `MCP_FLOW_SECRET_UPLOAD_TTL_SEC` — 30..86400, default 900. Same startup refusal when set to something else.
- `MCP_FLOW_PROJECT_SECRET_PRODUCTION_APPROVAL` — `true` (default) or `false`. Anything else stops startup and names this variable.
- `MCP_FLOW_PUBLIC_URL` — already optional. When set, upload links are absolute. When unset, the tool returns a path on this gateway.

## License

Apache-2.0
