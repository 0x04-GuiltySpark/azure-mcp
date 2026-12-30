# Streaming Tech Azure MCP

Connect an MCP client to one or more Azure subscriptions over stateless Streamable HTTP. Private keys and certificates are managed in a web interface and stored encrypted; clients open explicit subscription-bound sessions verified against Azure Resource Manager (ARM), run read-only queries from a reviewed GET-only operation catalogue, and optionally stream large result sets to private JSONL files in a shared export directory.

The service runs in Docker as a non-root user with a read-only root filesystem, enforces credential and URL redaction across tool results, exports and logs, and requires no Azure CLI, `DefaultAzureCredential` or ambient credentials inside the client container.

## Requirements

- Docker Engine with Docker Compose.
- A Microsoft Entra application and service principal with a read-only Azure RBAC role assignment (including `Microsoft.Resources/subscriptions/read`) and a matching RSA certificate/private-key PEM file for each target subscription.
- An MCP client supporting Streamable HTTP.
- Outbound HTTPS access to `login.microsoftonline.com` and `management.azure.com`, plus GHCR (or PyPI for source builds).

## Why it exists

Microsoft publishes the official [Azure MCP Server](https://learn.microsoft.com/en-us/azure/developer/ai/azure-mcp-server) in [microsoft/mcp](https://github.com/microsoft/mcp/tree/main/servers/Azure.Mcp.Server). That project is well suited to interactive developer workstations using local Azure CLI (`az login`) or IDE credentials and broad read/write workflows across Azure services.

Streaming Tech Azure MCP exists for a different operational model: a containerised MCP service providing isolated RSA certificate credentials, strict read-only ARM guarantees and explicit subscription verification to compatible MCP clients across multiple Azure subscriptions without exposing ambient credentials in the client environment.

| Dimension | Streaming Tech Azure MCP | Official Azure MCP Server (`microsoft/mcp`) |
| --- | --- | --- |
| **Credential isolation** | **Pro:** RSA keys and certificates are stored encrypted by a separate admin service and held only in memory by the MCP service; `DefaultAzureCredential`, `az login`, Managed Identity and env-var credentials are disabled, and bearer tokens, receiver webhook URLs, signed URLs and container secrets are redacted from responses, exports and logs. | **Con (local stdio):** Typically runs in the client environment using `DefaultAzureCredential` (`az login`, IDE/CLI credential caches or ambient environment variables). |
| **Read-only enforcement & safety** | **Pro:** Enforces a reviewed, GET-only ARM catalogue with strict path/query/nextLink validation. Resource mutations, secret/data-plane reads (Key Vault secrets, storage keys, registry passwords), CLI execution, redirects and arbitrary URLs are rejected before contacting Azure. | **Mixed:** Offers broad read and write tooling across Azure services and data planes; safety relies on configuring namespaces, modes and Azure RBAC carefully for each client. |
| **Multi-subscription safety** | **Pro:** Every query requires an explicit `session_id` returned by `azure_open_session(profile)` and verified against ARM's subscription and tenant IDs. Multiple subscriptions stay open concurrently without colliding, and continuation tokens are bound to identity, subscription, operation and parameters. | **Con:** Local workflows often rely on an active default Azure CLI subscription unless callers remember to specify subscription arguments on every request. |
| **Large datasets & container logs** | **Pro:** Bounded `inline`, `paginated` and optional `file` modes control response size (deployments with a shared export directory can stream results to private `0600` JSONL files up to 4 GiB), while container logs are locally capped at 1–200 lines and 32 KiB after pre-truncation secret redaction. | **Con:** Responses return inline through MCP tool output, which can truncate or saturate context windows on large inventories. |
| **Deployment & client support** | **Pro:** Single hardened, multi-architecture (AMD64/ARM64) Streamable HTTP Docker container compatible with any Streamable HTTP MCP client, with stateless reconnects across restarts and 30-day certificate expiry warnings. | **Mixed:** Distributed primarily as local stdio packages (`@azure/mcp`, NuGet, PyPI) designed around developer workstations and IDE extensions. |
| **Authentication methods** | **Con:** Intentionally supports only Microsoft Entra service-principal RSA PEM certificates against Azure Public Cloud (`login.microsoftonline.com` / `management.azure.com`). No interactive `az login`, Managed Identity or sovereign clouds. | **Pro:** Supports `DefaultAzureCredential` (`az login`, Managed Identity, Visual Studio/VS Code credentials, workload identity) and broader Azure cloud integration. |
| **Tool surface & writes** | **Con:** Intentionally limited to the reviewed read-only ARM infrastructure reporting catalogue; no resource creation/updates, no data-plane operations and no Bicep/deployment assistants. | **Pro:** Covers a wide set of Azure services, data-plane queries, resource management and interactive Azure development workflows. |

Choose the official Azure MCP Server when you want interactive workstation workflows, `az login` convenience, data-plane tooling or resource writes. Choose Streaming Tech Azure MCP when you run containerised or multi-subscription MCP clients that need strict credential isolation, enforced read-only ARM reporting, explicit subscription attribution and bounded output modes.

## Configure Azure authentication

Accounts are managed in a separate admin service that runs from the same image. It stores them in one encrypted file and serves a web interface for adding, testing and replacing them. The MCP service collects accounts from it over an encrypted connection and keeps them only in memory. See the [admin service guide](docs/admin-service.md) for the security model, key backup, rotation and remote deployment.

`DefaultAzureCredential`, Azure CLI caches, Managed Identity and `AZURE_*` authentication environment variables are never used.

If you do not already have a Microsoft Entra application, read-only custom RBAC role and matching RSA certificate PEM, follow the [optional Azure identity and role setup guide](docs/azure-setup.md) first. Otherwise, no Azure resource creation or certificate upload is needed.

### Add certificates and subscriptions

- A **certificate** is one PEM file containing an unencrypted RSA private key and its matching certificate. Azure cannot export private keys after upload; obtain the PEM from where it was created or your secure backup.
- A **profile** names one subscription, with the tenant ID and client ID of the application that reads it. MCP clients choose subscriptions by profile name; there is no default profile.
- Subscriptions in the same tenant can share an application and certificate. Use **Add subscription** on that certificate, and give the service principal a read-only role that includes `Microsoft.Resources/subscriptions/read` on each subscription.
- Changes apply the next time a client lists profiles or opens a session. Sessions already open keep the certificate they started with.

To look up existing subscription, tenant and application IDs with Azure CLI:

```bash
az account list --refresh \
  --query '[].{subscription:name,subscription_id:id,tenant_id:tenantId}' -o table
az ad app list --all --query '[].{application:displayName,client_id:appId}' -o table
```

### Renew a certificate

Profile discovery, session metadata and read responses report each certificate's expiry date and remaining days. Starting 30 days before expiry, tool responses include structured `CERTIFICATE_EXPIRING` warnings with renewal steps; once expired, profiles remain discoverable while opening sessions or running reads returns `CERTIFICATE_EXPIRED`. Follow [certificate renewal](docs/azure-setup.md#renew-a-certificate) to generate and append a replacement certificate without recreating the Entra application or RBAC role assignments.

## Configure Docker

Use the image `ghcr.io/streaming-tech/azure-mcp:latest`, published from [Streaming-Tech/azure-mcp](https://github.com/Streaming-Tech/azure-mcp).

Create a writable export directory owned by UID/GID `1000` (`mkdir -m 700 -p /path/to/exports`) unless you disable file exports with `AZURE_MCP_ENABLE_FILE_EXPORT=false`. Generate two different keys by running `openssl rand -hex 32` twice, choose a password of at least 12 characters for the web interface, and create a `.env` file next to your Compose file:

```dotenv
AZURE_MCP_VAULT_KEY=<first 64-digit key>
AZURE_MCP_SHARED_SECRET=<second 64-digit key>
AZURE_MCP_ADMIN_PASSWORD='<web interface password>'
AZURE_MCP_EXPORT_DIR=/path/to/exports
AZURE_MCP_CLIENT_EXPORT_DIR=/tmp/azure-mcp
AZURE_MCP_PORT=8000
```

Keep a copy of the vault key somewhere other than the vault backup, such as a password manager. Accounts cannot be recovered without it.

Set `AZURE_MCP_CLIENT_EXPORT_DIR` to the path where your MCP client sees the mounted export directory (for example `/tmp/azure-mcp` if both containers mount it there, or `/path/to/exports` when the client runs directly on the host).

Keep `.env` private and outside source control (`chmod 600 .env`).

### Run on a Docker host

Use [docker-compose.yml](docker-compose.yml) when your MCP client runs on the host. It publishes the port on loopback so your host client can connect to **`http://127.0.0.1:8000/mcp`**. The web interface is at **`http://127.0.0.1:8001`**.

```bash
docker compose up -d
```

### Run as a sidecar

Use [docker-compose.sidecar.yml](docker-compose.sidecar.yml) when your MCP client runs in a Docker stack. Attach the client to the template's private `mcp` network and connect to **`http://azure-mcp:8000/mcp`**. Mounting the export directory into the client container is optional and only required if the client uses `output="file"`; clients without shared filesystem access can use `inline` or `paginated` output. For remote or gateway deployments where no client shares an export directory, set `AZURE_MCP_ENABLE_FILE_EXPORT=false` and omit the `/tmp/azure-mcp` volume mount so file output is neither advertised nor accepted. The web interface is on the separate `admin-ui` network for your reverse proxy; add its public host name to `AZURE_MCP_ADMIN_ALLOWED_HOSTS`. The template sets `hostname: azure-mcp` so DNS rebinding protection accepts the service DNS name.

```bash
docker compose -f docker-compose.sidecar.yml up -d
```

If your Compose stack uses a different service DNS name without matching `hostname`, add that name to `AZURE_MCP_ALLOWED_HOSTS` (for example `AZURE_MCP_ALLOWED_HOSTS=azure:8000`).

The MCP endpoint trusts connected clients. Keep access on loopback or a private agent network; use an authenticated TLS gateway for access from another host.

## Configuration

These settings configure the MCP service; the [admin service guide](docs/admin-service.md#settings) lists the others. Settings are read at startup, so recreate the container after changing them. Accounts are collected whenever a client lists profiles or opens a session.

| Variable | Default | Meaning |
| --- | --- | --- |
| `AZURE_MCP_ADMIN_URL` | Required | URL of the admin service, for example `http://azure-mcp-admin:8001` |
| `AZURE_MCP_SHARED_SECRET` | Required | 64 hex digits, matching the admin service. `AZURE_MCP_SHARED_SECRET_FILE` reads it from a file instead |
| `AZURE_MCP_PORT` | `8000` | HTTP listening port (`1`–`65535`); Compose templates use it for host mapping and health |
| `AZURE_MCP_ALLOWED_HOSTS` | Unset | Optional comma-separated extra `host` or `host:port` values allowed by DNS rebinding protection |
| `AZURE_MCP_ENABLE_FILE_EXPORT` | `true` | Set `false` to disable `output="file"` completely (omits file export from tool descriptions, instructions and error guidance, and removes the export directory mount requirement) |
| `AZURE_MCP_CLIENT_EXPORT_DIR` | `/tmp/azure-mcp` | Where clients see the export directory; reported in `file.path`. The container always writes to `/tmp/azure-mcp` |
| `AZURE_MCP_MAX_SESSIONS` | `10` | Maximum simultaneous active subscription sessions (`1`–`100`) |
| `AZURE_MCP_SESSION_IDLE_TIMEOUT` | `3600` | Idle session expiry in seconds (`1`–`604800`) |
| `AZURE_MCP_QUERY_MAX_RESULTS` | `500` | Default primary result limit per query (`1`–`10000000`) |
| `AZURE_MCP_RESPONSE_MAX_BYTES` | `1048576` | Default inline byte budget (`1`–`16777216`) |
| `AZURE_MCP_REQUEST_TIMEOUT` | `30` | Per-query ARM read timeout and pagination budget in seconds (`1`–`300`) |
| `AZURE_MCP_MAX_CONCURRENCY` | `4` | Maximum concurrent ARM queries (`1`–`32`) |
| `AZURE_MCP_BATCH_MAX_CALLS` | `20` | Maximum requests per `azure_batch_call` (`1`–`100`) |
| `AZURE_MCP_EXPORT_RETENTION` | `86400` | Export file retention in seconds before automatic cleanup (`1`–`2592000`) |
| `AZURE_MCP_EXPORT_MAX_BYTES` | `268435456` | Maximum byte size per single JSONL export (`1`–`4294967296`) |
| `AZURE_MCP_EXPORT_TOTAL_MAX_BYTES` | `4294967296` | Maximum combined reserved bytes across all active and stored exports (`1`–`17179869184`) |
| `AZURE_MCP_EXPORT_MAX_FILES` | `64` | Maximum simultaneous export inodes retained in the export directory (`1`–`1000`) |

## Connect and verify

Add the appropriate `/mcp` URL to your client's Streamable HTTP configuration. For a client running on the Docker host, a typical entry is:

```json
{
  "mcpServers": {
    "azure": {
      "url": "http://127.0.0.1:8000/mcp"
    }
  }
}
```

Client configuration formats vary; use `http://azure-mcp:8000/mcp` when the client runs on the sidecar Docker network.

1. Open the web interface, sign in and add your first certificate and profile. **Test and save** checks that the service can sign in with its certificate before storing it.
2. Check container status with `docker compose ps` and request `curl --fail http://127.0.0.1:8000/health`. HTTP 200 reports `{"status": "ok"}`.
3. Connect through your MCP client and call `azure_list_profiles` to confirm your configured subscription profiles and certificate expiry statuses are discovered.
4. Call `azure_open_session(profile)` and verify the returned `tenant_id`, `client_id`, `subscription_id` and `subscription_name`.
5. Run a small read such as `azure_list_services` or `azure_call` with `service: "subscriptions"`, `operation: "get"`.

For a sidecar deployment, check `/health` from the shared client network; the example also provides a Docker health check. Inspect startup errors with `docker compose logs --tail 50 azure-mcp` or the same command for `azure-mcp-admin`.

## Tools and troubleshooting

Connected MCP clients receive server instructions and ten tools covering profile discovery, offline RBAC permission auditing, session lifecycle, offline catalogue discovery, single reads and bounded batch reads. See the [tools guide](docs/tools.md) for input contracts, output modes, log bounds and error codes.

| Symptom | Check |
| --- | --- |
| Startup fails | Read the logged setting error and (when `AZURE_MCP_ENABLE_FILE_EXPORT=true`) confirm `/tmp/azure-mcp` is writable by UID/GID `1000` |
| `CONFIGURATION_ERROR` | The admin service rejected the MCP service. Set the same `AZURE_MCP_SHARED_SECRET` on both, and check that `AZURE_MCP_ADMIN_URL` is the address of the admin service |
| `VAULT_UNAVAILABLE` warning | The admin service cannot be reached. Accounts already received keep working until the MCP service restarts |
| `VAULT_EMPTY` warning | Add a profile in the web interface |
| Sign-in returns to the login page | The browser refused a secure cookie over plain HTTP. Use HTTPS or set `AZURE_MCP_ADMIN_INSECURE_HTTP_COOKIES=true` |
| Web interface returns `421` | Add the host name in the browser's address bar to `AZURE_MCP_ADMIN_ALLOWED_HOSTS` |
| `AUTHENTICATION_ERROR` | Check `tenant_id` and `client_id`, verify the public certificate is uploaded to the Entra app, and confirm outbound HTTPS to `login.microsoftonline.com` |
| `AZURE_ERROR` with `http_status: 403` | The Entra service principal lacks Azure RBAC permission for that ARM operation; verify role assignments including `Microsoft.Resources/subscriptions/read` |
| `CERTIFICATE_EXPIRING` / `CERTIFICATE_EXPIRED` | Follow [certificate renewal](docs/azure-setup.md#renew-a-certificate), then close and reopen affected sessions |
| `SESSION_NOT_FOUND` / `SESSION_EXPIRED` | Reopen the explicitly selected profile with `azure_open_session` and verify its subscription identity |
| `421 Misdirected Request` / Host error | Match container `hostname` to the Compose service name or set `AZURE_MCP_ALLOWED_HOSTS` |
| `RESPONSE_LIMIT` | Reduce `max_results`, narrow filters, use `output="paginated"`, or use `output="file"` to stream JSONL to the shared export directory |

## Build and development

Docker is the development environment. Run these commands from the project directory:

```bash
docker build --target test -t azure-mcp:test .
docker build --target runtime -t ghcr.io/streaming-tech/azure-mcp:latest .
```

The test target runs Ruff formatting, Ruff linting and pytest (including synthetic certificates, mocked ARM responses, catalogue/redaction checks, HTTP boundary SSE streaming and real local HTTP restart recovery) as the non-root runtime user. The runtime target verifies both services import cleanly as that user.

For local Python iteration with `uv`:

```bash
uv sync --locked
uv run --locked ruff format --check .
uv run --locked ruff check .
uv run --locked pytest -q
```

## Licence

Copyright 2026 Streaming Tech. Licensed under the [Functional Source License, Version 1.1, Apache 2.0 Future License](LICENSE.md). Each version becomes available under Apache 2.0 two years after its release. Dependencies retain their respective licences.
