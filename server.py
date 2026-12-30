"""Private Streamable HTTP MCP endpoint for subscription-bound Azure reporting."""

import asyncio
import json
import logging
import os
import socket
import time
from contextlib import asynccontextmanager
from threading import BoundedSemaphore

import httpx
import uvicorn
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import CallToolResult, TextContent, ToolAnnotations
from pydantic import ValidationError
from starlette.responses import JSONResponse

from src.configuration import ENV_PREFIX, SERVICE, Profiles, ServiceError, Settings
from src.errors import network_failure
from src.exports import Exports
from src.http_boundary import SanitisedHTTP
from src.keys import SettingError, read_key
from src.operations import OPERATIONS, select_operation
from src.queries import InlineQuery, Queries, Query
from src.security import Redactor, configure_logging
from src.sessions import Sessions
from src.transfer import VaultClient, parse_admin_url

DEFAULT_PORT = 8000
logger = logging.getLogger("azure_mcp")


def parse_port(raw: str | None = None) -> int:
    value = os.environ.get("AZURE_MCP_PORT", str(DEFAULT_PORT)) if raw is None else raw
    value = value.strip()
    if not value.isdigit():
        raise ValueError("AZURE_MCP_PORT must be an integer between 1 and 65535.")
    port = int(value)
    if not 1 <= port <= 65535:
        raise ValueError("AZURE_MCP_PORT must be an integer between 1 and 65535.")
    return port


def parse_allowed_hosts(port: int, raw: str | None = None) -> tuple[list[str], list[str]]:
    hostname = socket.gethostname()
    extra = os.environ.get("AZURE_MCP_ALLOWED_HOSTS", "") if raw is None else raw
    hosts = [f"{hostname}:{port}", "localhost:*", "127.0.0.1:*"]
    origins = [f"http://{hostname}:{port}", "http://localhost:*", "http://127.0.0.1:*"]
    for item in extra.split(","):
        entry = item.strip()
        if not entry:
            continue
        host_port = entry if ":" in entry else f"{entry}:{port}"
        if host_port not in hosts:
            hosts.append(host_port)
        origin = f"http://{host_port}"
        if origin not in origins:
            origins.append(origin)
    return hosts, origins


class Service:
    def __init__(self, settings, profiles, redactor):
        self.settings, self.profiles, self.redactor = settings, profiles, redactor
        self.sessions = Sessions(settings, profiles, redactor)
        self.exports = Exports(settings) if settings.enable_file_export else None
        self.queries = Queries(settings, self.sessions, redactor, self.exports)
        self.capacity = BoundedSemaphore(settings.max_concurrency)

    def result(self, value, error=False):
        identities = [value, value.get("query", {}), value.get("error", {})]
        identities.extend(value.get("profiles", []))
        identities.extend(value.get("sessions", []))
        warnings = [
            identity["certificate_warning"]
            for identity in identities
            if "certificate_warning" in identity
        ]
        warnings = value.get("warnings", []) + warnings
        if warnings:
            value = value | {"warnings": warnings}
        safe = self.redactor.data(value)
        return CallToolResult(
            isError=error,
            content=[TextContent(type="text", text=json.dumps(safe))],
            structuredContent=safe,
        )

    async def invoke(self, action, **context):
        context = {
            key: value
            for key, value in context.items()
            if isinstance(value, str) and len(value) <= 256
        }
        if not self.capacity.acquire(blocking=False):
            return self.result(
                {
                    "error": {
                        "code": "SERVICE_BUSY",
                        "message": (
                            "This MCP server is already running its maximum number of queries "
                            f"({self.settings.max_concurrency}), so this one was not sent to Azure. Retry when "
                            "one finishes, or use azure_batch_call, which queues its own requests."
                        ),
                        "execution_started": False,
                    }
                },
                True,
            )
        started = time.monotonic()
        try:
            value = await asyncio.to_thread(action)
            # Log identity/operation metadata only; never parameters or response bodies.
            context = value.get("query", context)
            logger.info("query=%s duration=%.3fs status=ok", context, time.monotonic() - started)
            return self.result(value)
        except ServiceError as error:
            details = {"code": error.code, "message": str(error)} | error.details
        except ValidationError as error:
            problems = "; ".join(
                f"{'.'.join(map(str, item['loc'])) or 'request'}: {item['msg']}"
                for item in error.errors(include_input=False, include_url=False)[:5]
            )
            details = {
                "code": "INVALID_ARGUMENT",
                "message": f"Arguments do not match the tool schema. {problems}",
            }
        except httpx.TransportError as error:
            details = network_failure(error, self.settings.request_timeout)
        except Exception as error:
            details = {
                "code": "INTERNAL_ERROR",
                "message": f"The MCP server failed unexpectedly ({type(error).__name__}). Details were withheld because they can contain private configuration.",
            }
        finally:
            self.capacity.release()
        if context.get("session_id"):
            try:
                identity = self.sessions.info(context["session_id"])
                context |= {
                    key: identity[key]
                    for key in ("profile", "tenant_id", "client_id", "subscription_id")
                }
            except ServiceError:
                pass
        logger.warning(
            "query=%s duration=%.3fs error=%s", context, time.monotonic() - started, details
        )
        return self.result({"error": details, "query": context}, True)


def create_mcp(service, port: int = DEFAULT_PORT, allowed_hosts_raw: str | None = None):
    file_export_enabled = service.settings.enable_file_export and service.exports is not None
    if service.exports is not None:
        service.exports.prune_expired()

    @asynccontextmanager
    async def lifespan(mcp):
        async def maintenance():
            interval = (
                min(60, service.settings.export_retention) if service.exports is not None else 60
            )
            while True:
                try:
                    if service.exports is not None:
                        await asyncio.to_thread(service.exports.prune_expired)
                    service.sessions.list()
                except OSError:
                    logger.warning("Export maintenance failed; check directory permissions.")
                await asyncio.sleep(interval)

        task = asyncio.create_task(maintenance())
        try:
            yield {}
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    allowed_hosts, allowed_origins = parse_allowed_hosts(port, allowed_hosts_raw)
    output_guidance = (
        "Use inline or paginated output for clients without shared filesystem access; file output is available for deployments with a shared export directory."
        if file_export_enabled
        else "Use inline or paginated output."
    )
    mcp = FastMCP(
        "azure",
        stateless_http=True,
        json_response=True,
        lifespan=lifespan,
        instructions=(
            "Select a named profile with azure_open_session and verify its "
            "tenant/client/subscription. Every Azure read requires its session_id. Reopen that "
            "same profile after expiry or restart. Certificate expiry warnings include expiry "
            "metadata and renewal guidance. Expired certificates prevent authentication. "
            "Certificates are managed in the separate admin service. After RATE_LIMITED, wait "
            "retry_after_seconds, or at least a minute if absent, before any further call. Only the reviewed "
            f"read catalogue is available; Azure RBAC controls access. {output_guidance}"
        ),
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=allowed_hosts,
            allowed_origins=allowed_origins,
        ),
    )
    inspection = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True)

    async def run(action, **context):
        return await asyncio.shield(service.invoke(action, **context))

    @mcp.tool(annotations=inspection)
    async def azure_list_profiles() -> CallToolResult:
        """List configured reporting profiles without exposing certificates or tokens."""

        def profiles():
            available, warnings = service.profiles.load()
            result = {"profiles": [profile.metadata() for profile in available.values()]}
            return result | ({"warnings": warnings} if warnings else {})

        return await run(profiles)

    @mcp.tool(annotations=inspection)
    async def azure_audit_permissions(actions: list[str]) -> CallToolResult:
        """Compare up to 1000 explicit /read permissions with the catalogue, without querying Azure. Reports unsupported permissions; does not verify live RBAC assignments."""

        def audit():
            if len(actions) > 1000 or any(
                len(action) > 256 or not action.lower().endswith("/read") or "*" in action
                for action in actions
            ):
                raise ServiceError(
                    "INVALID_ARGUMENT", "Supply up to 1000 explicit /read permissions."
                )
            exposed = {
                operation.required_permission.lower()
                for catalogue in OPERATIONS.values()
                for operation in catalogue.values()
            }
            missing = sorted({action for action in actions if action.lower() not in exposed})
            return {
                "requested_count": len(actions),
                "unsupported_permissions": missing,
                "complete": not missing,
            }

        return await run(audit)

    @mcp.tool()
    async def azure_open_session(profile: str) -> CallToolResult:
        """Authenticate the chosen certificate identity and verify tenant/subscription access."""
        return await run(lambda: service.sessions.open(profile))

    @mcp.tool(annotations=inspection)
    async def azure_list_sessions() -> CallToolResult:
        """List active sessions and their selected identities."""
        return await run(lambda: {"sessions": service.sessions.list()})

    @mcp.tool(annotations=inspection)
    async def azure_session_info(session_id: str) -> CallToolResult:
        """Inspect the selected session; unknown or expired sessions must be reopened."""
        return await run(lambda: service.sessions.info(session_id))

    @mcp.tool()
    async def azure_close_session(session_id: str) -> CallToolResult:
        """Close the explicit session and release its credentials and HTTP client."""
        return await run(lambda: service.sessions.close(session_id))

    @mcp.tool(annotations=inspection)
    async def azure_list_services() -> CallToolResult:
        """List supported service groups without contacting Azure."""
        return await run(lambda: {"services": sorted(OPERATIONS)})

    @mcp.tool(annotations=inspection)
    async def azure_list_operations(
        service_name: str, operation: str | None = None
    ) -> CallToolResult:
        """Discover reviewed operation names and their required/optional parameters."""

        def discover():
            if operation is not None:
                return {"service": service_name, "operation": operation} | select_operation(
                    service_name, operation
                ).metadata()
            if service_name not in OPERATIONS:
                raise ServiceError("INVALID_SERVICE", "Select a service from azure_list_services.")
            return {
                "service": service_name,
                "operations": {
                    name: op.metadata() for name, op in OPERATIONS[service_name].items()
                },
            }

        return await run(discover)

    query_model = Query if file_export_enabled else InlineQuery

    async def execute_call(request: dict) -> CallToolResult:
        return await run(
            lambda: service.queries.call(query_model.model_validate(request)),
            session_id=request.get("session_id"),
            service=request.get("service"),
            operation=request.get("operation"),
        )

    if file_export_enabled:

        @mcp.tool(annotations=inspection)
        async def azure_call(request: dict) -> CallToolResult:
            """Read using session_id, service, operation, parameters and bounded inline/paginated/file output. Container logs default to tail=40, accept 1–200 lines and cap content at 32 KiB. Refresh the read to follow progress; no streaming attach or shell execution."""
            return await execute_call(request)

    else:

        @mcp.tool(annotations=inspection)
        async def azure_call(request: dict) -> CallToolResult:
            """Read using session_id, service, operation, parameters and bounded inline/paginated output. Container logs default to tail=40, accept 1–200 lines and cap content at 32 KiB. Refresh the read to follow progress; no streaming attach or shell execution."""
            return await execute_call(request)

    @mcp.tool(annotations=inspection)
    async def azure_batch_call(requests: list[dict]) -> CallToolResult:
        """Run bounded independent reads; every item must carry its own session_id."""
        if not 1 <= len(requests) <= service.settings.batch_max_calls:
            return service.result(
                {
                    "error": {
                        "code": "INVALID_BATCH",
                        "message": "Batch size is outside the configured limit.",
                    }
                },
                True,
            )
        semaphore = asyncio.Semaphore(service.settings.max_concurrency)
        response_bytes = 0

        async def item(index, request):
            nonlocal response_bytes
            async with semaphore:
                result = await run(
                    lambda: service.queries.call(query_model.model_validate(request)),
                    session_id=request.get("session_id"),
                    service=request.get("service"),
                    operation=request.get("operation"),
                )
                size = len(service.redactor.encode(result.structuredContent))
                if response_bytes + size > 16 * 1024**2:
                    batch_limit_message = (
                        "Batch output exceeds 16 MiB; use smaller batches or file output. This read already executed."
                        if file_export_enabled
                        else "Batch output exceeds 16 MiB; use smaller batches. This read already executed."
                    )
                    result = service.result(
                        {
                            "error": {
                                "code": "BATCH_RESPONSE_LIMIT",
                                "message": batch_limit_message,
                            }
                        },
                        True,
                    )
                    size = len(service.redactor.encode(result.structuredContent))
                response_bytes += size
                return {
                    "index": index,
                    "is_error": result.isError,
                    "result": result.structuredContent,
                }

        return service.result(
            {"results": await asyncio.gather(*(item(i, r) for i, r in enumerate(requests)))}
        )

    @mcp.custom_route("/health", methods=["GET"])
    async def health(request):
        return JSONResponse({"status": "ok"})

    return mcp


def create_app(service: Service, port: int = DEFAULT_PORT, allowed_hosts_raw: str | None = None):
    mcp = create_mcp(service, port=port, allowed_hosts_raw=allowed_hosts_raw)
    return SanitisedHTTP(
        mcp.streamable_http_app(),
        service.redactor,
        max_bytes=None,
        add_structured_tool_error=True,
    )


def create_vault_client(redactor: Redactor) -> VaultClient:
    name = f"{ENV_PREFIX}_ADMIN_URL"
    url = parse_admin_url(os.environ.get(name, ""), name=name)
    return VaultClient(url, read_key(f"{ENV_PREFIX}_SHARED_SECRET", redactor), SERVICE)


def report_startup_profiles(profiles: Profiles) -> None:
    """Report the first pull without preventing startup; later requests pull again."""
    try:
        available, warnings = profiles.load()
    except ServiceError as error:
        logger.error("Accounts are unavailable: %s", error)
        return
    logger.info("profiles=%d", len(available))
    for warning in warnings:
        logger.warning("%s: %s", warning["code"], warning["message"])


def main():
    redactor = Redactor()
    configure_logging(redactor)
    try:
        port = parse_port()
        settings = Settings.from_env()
        profiles = Profiles(redactor, create_vault_client(redactor))
        report_startup_profiles(profiles)
        service = Service(settings, profiles, redactor)
        uvicorn.run(
            create_app(service, port=port),
            host="0.0.0.0",
            port=port,
            log_config=None,
            access_log=False,
        )
    except SettingError as error:
        logger.error("Azure MCP startup failed: %s", error)
        raise SystemExit(1) from None
    except Exception:
        logger.error(
            "Azure MCP startup failed; check settings and export-directory ownership when file export is enabled. No private configuration printed."
        )
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
