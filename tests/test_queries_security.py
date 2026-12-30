import asyncio
import base64
import json
import os
import re
import threading
import time

import httpx
import pytest
from azure.core.exceptions import ClientAuthenticationError, ServiceRequestError

from server import create_mcp
from src.configuration import ServiceError
from src.operations import ARM_ENDPOINT, OPERATIONS, build_url, validate_next_link
from src.queries import Query
from tests.conftest import ACCESS_TOKEN, FIRST, SECOND, mock_responses


def query(opened, **kwargs):
    return Query(session_id=opened, service="compute", operation="list_virtual_machines", **kwargs)


@pytest.mark.parametrize(
    "bad",
    [
        "https://evil.invalid/a",
        ARM_ENDPOINT + "/subscriptions/other",
        ARM_ENDPOINT
        + f"/subscriptions/{FIRST}/providers/Microsoft.Compute/virtualMachines/secret?api-version=2024-11-01",
        "http://management.azure.com/a",
    ],
)
def test_untrusted_pagination_never_receives_credentials(service, opened, bad):
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(200, json={"value": [], "nextLink": bad})

    mock_responses(service, opened, handler)
    with pytest.raises(ServiceError) as caught:
        service.queries.call(query(opened))
    assert caught.value.code == "INVALID_CONTINUATION" and len(seen) == 1


@pytest.mark.parametrize(
    "parameters",
    [
        {"subscription_id": SECOND},
        {"resource_group": "../other", "name": "vm"},
        {"resource_group": "rg", "name": "%2fsecret"},
        {"resource_group": "rg", "name": ".."},
        {"resource_group": "rg", "name": "a?x=y"},
    ],
)
def test_path_and_subscription_overrides_rejected(service, opened, parameters):
    with pytest.raises(ServiceError):
        service.queries.call(
            Query(
                session_id=opened,
                service="compute",
                operation="get_virtual_machine",
                parameters=parameters,
            )
        )


def test_cross_subscription_metrics_rejected(service, opened):
    with pytest.raises(ServiceError) as caught:
        service.queries.call(
            Query(
                session_id=opened,
                service="monitor",
                operation="list_metrics",
                parameters={
                    "resource_id": f"/subscriptions/{SECOND}/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm"
                },
            )
        )
    assert caught.value.code == "SUBSCRIPTION_MISMATCH"


@pytest.mark.parametrize(
    "operation", ["start_virtual_machine", "list_keys", "run_command", "delete", "get_secret"]
)
def test_unreviewed_operations_rejected(service, opened, operation):
    with pytest.raises(ServiceError) as caught:
        service.queries.call(Query(session_id=opened, service="compute", operation=operation))
    assert caught.value.code == "INVALID_OPERATION"


def test_partial_page_resume_and_next_page(service, opened):
    seen = []

    def handler(request):
        seen.append(str(request.url))
        url = build_url(OPERATIONS["compute"]["list_virtual_machines"], FIRST, {})
        if "$skiptoken" in request.url.params:
            return httpx.Response(200, json={"value": [{"name": "third"}]})
        return httpx.Response(
            200,
            json={
                "value": [{"name": "first"}, {"name": "second"}],
                "nextLink": url + "&%24skiptoken=next",
            },
        )

    mock_responses(service, opened, handler)
    first = service.queries.call(query(opened, max_results=1))
    assert first["pages"][0]["value"] == [{"name": "first"}] and not first["complete"]
    second = service.queries.call(
        query(opened, max_results=1, continuation_token=first["continuation_token"])
    )
    assert second["pages"][0]["value"] == [{"name": "second"}]
    third = service.queries.call(
        query(opened, max_results=1, continuation_token=second["continuation_token"])
    )
    assert third["pages"][0]["value"] == [{"name": "third"}] and third["complete"]
    assert len(seen) == 3


def test_continuation_bound_to_identity_and_parameters(service, opened):
    mock_responses(service, opened, lambda request: httpx.Response(200, json={"value": [1, 2]}))
    first = service.queries.call(query(opened, max_results=1))
    second = service.sessions.open("second")["session_id"]
    with pytest.raises(ServiceError) as caught:
        service.queries.call(query(second, continuation_token=first["continuation_token"]))
    assert caught.value.code == "INVALID_CONTINUATION"
    forged = json.loads(base64.urlsafe_b64decode(first["continuation_token"]))
    forged["url"] = "https://evil.invalid/steal"
    token = base64.urlsafe_b64encode(json.dumps(forged).encode()).decode()
    with pytest.raises(ServiceError):
        service.queries.call(query(opened, continuation_token=token))


@pytest.mark.parametrize(
    "suffix",
    ["&api-version=2020-01-01", "&endpoint=https://evil.invalid", "&%24expand=instanceView"],
)
def test_next_link_parameter_injection(suffix):
    original = build_url(OPERATIONS["compute"]["list_virtual_machines"], FIRST, {})
    with pytest.raises(ServiceError):
        validate_next_link(original + suffix, original)


def test_exports_redact_tokens_and_keep_private_modes(service, opened):
    def handler(request):
        token = request.headers["authorization"].removeprefix("Bearer ")
        return httpx.Response(
            200, json={"value": [{"name": "vm", "access_token": token, "note": token}]}
        )

    mock_responses(service, opened, handler)
    result = service.queries.call(query(opened, output="file"))
    path = service.settings.export_dir / result["file"]["path"].split("/")[-1]
    content = path.read_text()
    assert ACCESS_TOKEN not in content and "[REDACTED]" in content
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert result["file"]["path"].startswith("/exports/azure-mcp/")
    os.utime(path, (time.time() - 100000, time.time() - 100000))
    service.exports.cleanup()
    assert not path.exists()


def test_byte_limit_returns_usable_continuation(service, opened):
    url = build_url(OPERATIONS["compute"]["list_virtual_machines"], FIRST, {})

    def handler(request):
        return httpx.Response(
            200,
            json={"value": [{"data": "x" * 400}], "nextLink": url + "&%24skiptoken=two"}
            if "$skiptoken" not in request.url.params
            else {"value": [{"data": "y" * 400}]},
        )

    mock_responses(service, opened, handler)
    first = service.queries.call(query(opened, max_bytes=1024))
    assert first["pages_returned"] == 1 and first["stop_reason"] == "RESPONSE_LIMIT"
    second = service.queries.call(
        query(opened, max_bytes=1024, continuation_token=first["continuation_token"])
    )
    assert second["complete"] and second["pages"][0]["value"][0]["data"].startswith("y")


def test_http_denial_redirect_and_network_failure_are_safe(service, opened):
    mock_responses(
        service,
        opened,
        lambda r: httpx.Response(403, json={"error": {"message": "private upstream response"}}),
    )
    with pytest.raises(ServiceError) as caught:
        service.queries.call(query(opened))
    assert caught.value.code == "AZURE_ERROR" and caught.value.details["http_status"] == 403
    assert "private upstream" not in str(caught.value)
    seen = []

    def redirect(request):
        seen.append(request)
        return httpx.Response(302, headers={"location": "https://evil.invalid"})

    mock_responses(service, opened, redirect)
    with pytest.raises(ServiceError):
        service.queries.call(query(opened))
    assert len(seen) == 1


@pytest.mark.parametrize(
    "status,headers,code,seconds,message",
    [
        (429, {"retry-after": "17"}, "RATE_LIMITED", 17, "at least 17 seconds"),
        (429, {}, "RATE_LIMITED", None, "at least a minute"),
        (429, {"retry-after": "Wed, 01 Jan 2020 00:00:00 GMT"}, "RATE_LIMITED", 0, "0 seconds"),
        (403, {}, "AZURE_ERROR", None, "required_permission"),
        (503, {"retry-after": "5"}, "AZURE_ERROR", 5, "had a problem"),
        (409, {}, "AZURE_ERROR", None, "HTTP status 409"),
    ],
)
async def test_azure_failures_say_what_to_do(
    service, opened, status, headers, code, seconds, message
):
    seen = []

    def handler(request):
        seen.append(request)
        body = {"error": {"code": "SomeAzureCode", "message": "private upstream response"}}
        return httpx.Response(status, headers=headers, json=body)

    mock_responses(service, opened, handler)
    result = await service.invoke(lambda: service.queries.call(query(opened)))
    error = result.structuredContent["error"]
    assert result.isError and error["code"] == code and message in error["message"]
    assert error.get("retry_after_seconds") == seconds
    assert error["azure_code"] == "SomeAzureCode"
    assert "private upstream" not in result.model_dump_json()
    assert len(seen) == 1


@pytest.mark.parametrize("body", [b"", b"[]", b'{"error": null}', b'{"error": {"code": "a b"}}'])
def test_unusual_azure_error_bodies_are_not_repeated(service, opened, body):
    mock_responses(service, opened, lambda request: httpx.Response(400, content=body))
    with pytest.raises(ServiceError) as caught:
        service.queries.call(query(opened))
    assert caught.value.code == "AZURE_ERROR" and "azure_code" not in caught.value.details


@pytest.mark.parametrize(
    "text,cause,code,message",
    [
        ("AADSTS700016: private", None, "AUTHENTICATION_ERROR", "application was not found"),
        ("AADSTS90055: private", None, "RATE_LIMITED", "limiting sign-in"),
        ("private", None, "AUTHENTICATION_ERROR", "did not accept this certificate"),
        ("private", ServiceRequestError("private"), "AZURE_NETWORK_ERROR", "could not be reached"),
    ],
)
def test_sign_in_failures_are_distinguished(service, opened, text, cause, code, message):
    def fail(scope):
        raise ClientAuthenticationError(message=text) from cause

    service.sessions._sessions[opened].client.credential.get_token = fail
    with pytest.raises(ServiceError, match=message) as caught:
        service.queries.call(query(opened))
    assert caught.value.code == code and "private" not in str(caught.value)


async def test_catalogue_and_argument_errors(service, opened):
    mcp = create_mcp(service)
    tools = await mcp.list_tools()
    assert len(tools) == 10
    assert next(t for t in tools if t.name == "azure_call").annotations.readOnlyHint
    result = await service.invoke(
        lambda: service.queries.call(Query.model_validate({"service": "compute"}))
    )
    assert result.isError and result.structuredContent["error"]["code"] == "INVALID_ARGUMENT"
    assert "session_id: Field required" in result.structuredContent["error"]["message"]


async def test_disconnect_keeps_capacity_held(service):
    started, release = threading.Event(), threading.Event()
    service.capacity = threading.BoundedSemaphore(1)

    def blocking():
        started.set()
        release.wait(5)
        return {"ok": True}

    task = asyncio.ensure_future(asyncio.shield(service.invoke(blocking)))
    await asyncio.to_thread(started.wait, 2)
    task.cancel()
    busy = await service.invoke(lambda: {"should_not_run": True})
    assert busy.structuredContent["error"]["code"] == "SERVICE_BUSY"
    release.set()
    await asyncio.sleep(0.1)


def test_response_page_cap_and_pagination_loop(service, opened):
    mock_responses(
        service, opened, lambda request: httpx.Response(200, content=b"x" * (16 * 1024**2 + 1))
    )
    with pytest.raises(ServiceError) as caught:
        service.queries.call(query(opened))
    assert caught.value.code == "RESPONSE_LIMIT"
    url = build_url(OPERATIONS["compute"]["list_virtual_machines"], FIRST, {})
    mock_responses(
        service, opened, lambda request: httpx.Response(200, json={"value": [], "nextLink": url})
    )
    with pytest.raises(ServiceError) as caught:
        service.queries.call(query(opened))
    assert caught.value.code == "INVALID_CONTINUATION"


def test_azure_sensitive_configuration_redaction(service):
    payload = {
        "customData": "encoded sensitive provisioning config",
        "protectedSettings": {"password": "secret"},
        "nextLink": "usable-pagination",
    }
    safe = service.redactor.data(payload)
    assert safe["customData"] == "[REDACTED]" and safe["protectedSettings"] == "[REDACTED]"
    assert safe["nextLink"] == "usable-pagination"


async def test_invalid_identity_argument_is_not_reflected(service):
    request = {
        "session_id": {"untrusted": "must-not-be-reflected"},
        "service": "compute",
        "operation": "list_virtual_machines",
    }
    result = await service.invoke(
        lambda: service.queries.call(Query.model_validate(request)),
        session_id=request["session_id"],
    )
    assert result.isError and result.structuredContent["error"]["code"] == "INVALID_ARGUMENT"
    assert "must-not-be-reflected" not in result.model_dump_json()


async def test_disabled_file_export_omits_advertisement_and_skips_export_dir(
    tmp_path, accounts, monkeypatch
):
    from server import Service
    from src import sessions
    from src.configuration import Profiles, Settings
    from src.security import Redactor
    from tests.conftest import stub_client

    monkeypatch.setattr(sessions, "certificate_client", stub_client)
    missing_dir = tmp_path / "does-not-exist"
    redactor = Redactor()
    settings = Settings(enable_file_export=False, export_dir=missing_dir)
    service = Service(settings, Profiles(redactor, accounts.client()), redactor)
    assert service.exports is None
    mcp = create_mcp(service)
    assert not re.search(r"\bfiles?\b|\bexports?\b", mcp.instructions or "", re.IGNORECASE)

    tools = await mcp.list_tools()
    for tool in tools:
        assert not re.search(r"\bfiles?\b|\bexports?\b", tool.description or "", re.IGNORECASE)

    opened = service.sessions.open("first")["session_id"]
    try:
        with pytest.raises(ServiceError) as direct_error:
            service.queries.call(query(opened, output="file"))
        assert direct_error.value.code == "INVALID_ARGUMENT"

        with pytest.raises(ServiceError) as limit_error:
            service.queries.call(query(opened, max_bytes=32 * 1024 * 1024))
        assert limit_error.value.code == "INVALID_LIMIT"
        assert "file" not in str(limit_error.value).lower()

        mock_responses(
            service,
            opened,
            lambda request: httpx.Response(200, json={"value": [{"k": "x" * 2000}]}),
        )
        with pytest.raises(ServiceError) as page_error:
            service.queries.call(query(opened, max_bytes=1024))
        assert page_error.value.code == "RESPONSE_LIMIT"
        assert "file" not in str(page_error.value).lower()

        rejected_call = await mcp.call_tool(
            "azure_call",
            {
                "request": {
                    "session_id": opened,
                    "service": "compute",
                    "operation": "list_virtual_machines",
                    "output": "file",
                }
            },
        )
        assert rejected_call.isError
        assert rejected_call.structuredContent["error"]["code"] == "INVALID_ARGUMENT"

        batch = await mcp.call_tool(
            "azure_batch_call",
            {
                "requests": [
                    {
                        "session_id": opened,
                        "service": "compute",
                        "operation": "list_virtual_machines",
                        "output": "file",
                    }
                ]
            },
        )
        assert batch.structuredContent["results"][0]["is_error"] is True
        assert (
            batch.structuredContent["results"][0]["result"]["error"]["code"] == "INVALID_ARGUMENT"
        )

        mock_responses(
            service, opened, lambda request: httpx.Response(200, json={"value": [{"name": "vm-1"}]})
        )
        inline = await mcp.call_tool(
            "azure_call",
            {
                "request": {
                    "session_id": opened,
                    "service": "compute",
                    "operation": "list_virtual_machines",
                    "output": "inline",
                }
            },
        )
        assert not inline.isError
        assert inline.structuredContent["pages"][0]["value"] == [{"name": "vm-1"}]
        assert not missing_dir.exists()
    finally:
        service.sessions.close(opened)
