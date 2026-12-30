# Tools and contracts

All Azure subscription reads require an explicit `session_id` returned by `azure_open_session`. Discovery and permission-auditing tools inspect the reviewed read-only operation catalogue offline without opening a session or contacting Azure.

## Tool catalogue

| Tool | Purpose | Read-only | Inputs |
| --- | --- | --- | --- |
| `azure_list_profiles` | List configured subscription profiles and certificate expiry metadata collected from the admin service, with any warnings | Yes | None |
| `azure_audit_permissions` | Compare up to 1000 explicit `/read` RBAC actions against the supported catalogue (offline; does not verify live RBAC) | Yes | `actions` (list of strings) |
| `azure_open_session` | Authenticate with the selected RSA certificate and verify subscription and tenant against ARM | No (creates session) | `profile` |
| `azure_list_sessions` | List active sessions and their verified subscription identities | Yes | None |
| `azure_session_info` | Inspect one active session; reports expiry or restart loss explicitly | Yes | `session_id` |
| `azure_close_session` | Close one session and release its credential and HTTP client | No (closes session) | `session_id` |
| `azure_list_services` | List supported service groups in the reviewed catalogue (offline) | Yes | None |
| `azure_list_operations` | List reviewed operations for a service, or inspect one operation's parameters and required RBAC permission (offline) | Yes | `service_name`, optional `operation` |
| `azure_call` | Execute a reviewed read-only ARM GET operation under `session_id` with bounded output and redaction | Yes | `request` (`Query` object) |
| `azure_batch_call` | Execute 1–`AZURE_MCP_BATCH_MAX_CALLS` independent `Query` items across sessions | Yes | `requests` (list of `Query` dicts) |

## `azure_call` request fields

| Field | Default | Notes |
| --- | --- | --- |
| `session_id` | Required | Active session ID from `azure_open_session` |
| `service` | Required | Reviewed service group name from `azure_list_services` (for example `compute`, `network`, `monitor`, `postgres`, `container_instances`) |
| `operation` | Required | Reviewed operation name from `azure_list_operations` |
| `parameters` | `{}` | Strict path and query parameters declared for the operation; unknown keys, path traversal, subscription overrides and extra query parameters are rejected |
| `output` | `inline` | `inline` (bounded pages), `paginated` (single ARM page), or `file` (JSONL export, when `AZURE_MCP_ENABLE_FILE_EXPORT=true`) |
| `max_results` | `AZURE_MCP_QUERY_MAX_RESULTS` | Primary result count cap (`1`–`10000000`) |
| `max_bytes` | `AZURE_MCP_RESPONSE_MAX_BYTES` (`256 MiB` for `file`) | Encoded data cap (`1024` bytes up to `16 MiB` inline, or `4 GiB` for `file` when enabled) |
| `continuation_token` | `null` | Resume token cryptographically bound to profile, tenant, client, subscription, certificate expiry, operation and URL |

## Output modes, pagination and container logs

- **`inline`:** Collects ARM pages up to `max_results`, `max_bytes` (max `16 MiB`), `AZURE_MCP_REQUEST_TIMEOUT` or 10000 pages. Returns `pages`, `pages_returned`, `results_returned`, `complete`, and a `continuation_token` if more data remains.
- **`paginated`:** Returns at most one ARM page and a `continuation_token` if further items or pages remain.
- **`file` (optional; requires `AZURE_MCP_ENABLE_FILE_EXPORT=true` and a shared export directory):** Streams sanitised pages line-by-line into a private `0600` JSONL file inside `/tmp/azure-mcp` (without symlinks or overwrites) and returns `file` metadata (`path`, `bytes`, `format`) prefixed with `AZURE_MCP_CLIENT_EXPORT_DIR`. Clients without shared filesystem access should use `inline` or `paginated`, or deploy with `AZURE_MCP_ENABLE_FILE_EXPORT=false` so `file` is omitted from tool descriptions and server instructions. Each JSONL line is `{"data": <arm-page>}` for optional local inspection with tools such as `jq`.
- **Pagination safety:** Every `nextLink` returned by ARM is validated to stay on `https://management.azure.com` with the exact original subscription path, `api-version` and query parameters (permitting only standard ARM skip/continuation tokens). Redirects are disabled (`follow_redirects=False`), upstream pages are capped at `16 MiB`, and pagination loops are rejected.
- **Container logs (`container_instances` / `get_container_logs`):** Defaults to `tail=40`, accepts integers `1`–`200` (with optional boolean `timestamps`, default `true`), redacts bearer tokens, passwords and signed URLs *before* truncation, and enforces both the requested line tail and a `32 KiB` byte ceiling locally even if upstream ignores `tail`. Refresh the read to follow progress; no streaming attach or shell execution exists.

## Security and redaction boundaries

- **Reviewed GET-only catalogue:** Only explicitly registered ARM GET routes can be called. Resource mutations, secret/data-plane operations (such as Key Vault secrets, storage keys, registry credentials or container exec/attach), arbitrary URLs and CLI execution are unavailable.
- **Sensitive field and value redaction:** Bearer tokens, raw PEM material, passwords, private keys, SAS/signed URL query parameters, container `command` / `environmentVariables` / `volumes`, VM `customData` / `protectedSettings`, and Azure Monitor action-group receiver URLs (`serviceUri`, `callbackUrl`, `httpTriggerUrl`) are redacted from tool responses, JSONL exports and server logs.
- **Certificate expiry warnings:** Within 30 days of certificate expiry, `azure_list_profiles`, session tools and `azure_call` responses include a top-level `warnings` array with `CERTIFICATE_EXPIRING` or `CERTIFICATE_EXPIRED` metadata and renewal steps. Expired certificates are rejected before contacting Microsoft Entra or ARM.
- **No automatic retries:** Entra credential acquisition and ARM HTTP requests do not automatically retry on failure.

## Account warnings

Listing profiles returns a `warnings` array, and opening an unknown profile includes the same warnings, when accounts may be missing or out of date:

| Code | Meaning |
| --- | --- |
| `VAULT_UNAVAILABLE` | The admin service cannot be reached. Results use the accounts last received, at `last_pulled_at`, or none if that is `null` |
| `VAULT_EMPTY` | The admin service has no usable profiles |

## Structured error codes

| Code | Meaning |
| --- | --- |
| `CONFIGURATION_ERROR` | The admin service rejected this service's shared secret or returned an invalid response |
| `INVALID_PROFILE` | Requested profile does not exist in the admin service (there is no default identity) |
| `CERTIFICATE_EXPIRED` | Profile's X.509 certificate has passed its expiry date; renew the certificate and reopen the session |
| `AUTHENTICATION_ERROR` | Microsoft Entra did not accept the certificate, tenant or client ID (`entra_code` when supplied) |
| `IDENTITY_MISMATCH` | ARM subscription or tenant ID returned during session verification did not match the selected profile |
| `SESSION_REQUIRED` | Empty or missing `session_id` |
| `SESSION_NOT_FOUND` | Unknown, closed or post-restart lost session; reopen explicitly and verify identity |
| `SESSION_EXPIRED` | Session idle timeout elapsed; reopen explicitly and verify identity |
| `SESSION_LIMIT` | `AZURE_MCP_MAX_SESSIONS` reached; close an unused session first |
| `SESSION_BUSY` | Cannot close a session while a query is executing on it |
| `INVALID_SERVICE` | Service group does not exist in `azure_list_services` |
| `INVALID_OPERATION` | Operation does not exist in the reviewed read-only catalogue for that service |
| `INVALID_ARGUMENT` | Arguments failed schema, path-segment, parameter or log-window validation |
| `INVALID_RESOURCE_ID` | `resource_id` is not a valid ARM resource path or contains disallowed path segments |
| `SUBSCRIPTION_MISMATCH` | `resource_id` belongs to a different subscription than the open session |
| `INVALID_LIMIT` | Requested `max_bytes` exceeds the `16 MiB` inline ceiling |
| `INVALID_CONTINUATION` | Continuation token or ARM `nextLink` failed identity/URL/parameter validation or looped |
| `RESPONSE_LIMIT` | Single ARM response exceeded `16 MiB` or `max_bytes`; reduce `max_results`, narrow filters or use `output="file"` |
| `INVALID_RESPONSE` | ARM returned non-JSON, a non-object payload, malformed log content or unsupported pagination |
| `EXPORT_QUOTA` | Export directory reached `AZURE_MCP_EXPORT_MAX_FILES` or `AZURE_MCP_EXPORT_TOTAL_MAX_BYTES` (`execution_started: false`) |
| `EXPORT_LIMIT` | Single export write exceeded its reserved `AZURE_MCP_EXPORT_MAX_BYTES` limit |
| `EXPORT_ERROR` | Export directory write failed or path changed during writing |
| `INVALID_BATCH` | `azure_batch_call` received zero or more than `AZURE_MCP_BATCH_MAX_CALLS` items |
| `BATCH_RESPONSE_LIMIT` | Combined batch output exceeded `16 MiB` (item already executed) |
| `SERVICE_BUSY` | This server's own `AZURE_MCP_MAX_CONCURRENCY` limit was reached and nothing was sent to Azure (`execution_started: false`) |
| `RATE_LIMITED` | Azure or Microsoft Entra is limiting requests. Wait `retry_after_seconds`, or at least a minute if it is absent, before any further call |
| `AZURE_ERROR` | ARM returned another non-200 HTTP status (`http_status`, `request_id`, and `azure_code` or `retry_after_seconds` when supplied). The message explains what to check; Azure's own message is withheld |
| `AZURE_NETWORK_ERROR` | Microsoft Entra or ARM could not be reached or did not respond in time (no automatic replay attempted) |
| `INTERNAL_ERROR` | Unexpected failure with private configuration and upstream details withheld |
