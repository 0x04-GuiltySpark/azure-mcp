"""Reporting-policy coverage and bounded, redacted restore diagnostics."""

import json
from pathlib import Path

import httpx
import pytest

from src.configuration import ServiceError
from src.operations import OPERATIONS, build_url, select_operation
from src.queries import Query
from tests.conftest import FIRST, SECOND, mock_responses


def test_reporting_policy_has_no_unexposed_permissions():
    # Snapshot of expected explicit read-only reporting Actions to detect catalogue regressions.
    actions = json.loads(Path(__file__).with_name("reporting_actions.json").read_text())
    exposed = {
        operation.metadata()["required_permission"].lower()
        for service in OPERATIONS.values()
        for operation in service.values()
    }
    assert exposed == {action.lower() for action in actions}
    assert all(action.endswith("/read") and "*" not in action for action in exposed)


@pytest.mark.parametrize(
    "service_name,operation,parameters,path,version",
    [
        (
            "postgres",
            "get_server",
            {"resource_group": "rg", "name": "pg"},
            "/resourceGroups/rg/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg",
            "2025-08-01",
        ),
        (
            "postgres",
            "list_usage",
            {"location": "westeurope"},
            "/providers/Microsoft.DBforPostgreSQL/locations/westeurope/resourceType/flexibleServers/usages",
            "2025-08-01",
        ),
        (
            "container_instances",
            "get_container_group",
            {"resource_group": "rg", "name": "restore"},
            "/resourceGroups/rg/providers/Microsoft.ContainerInstance/containerGroups/restore",
            "2023-05-01",
        ),
        (
            "network",
            "list_private_dns_zone_groups",
            {"resource_group": "rg", "name": "endpoint"},
            "/resourceGroups/rg/providers/Microsoft.Network/privateEndpoints/endpoint/privateDnsZoneGroups",
            "2024-05-01",
        ),
        (
            "storage",
            "list_blob_containers",
            {"resource_group": "rg", "account_name": "storage"},
            "/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/storage/blobServices/default/containers",
            "2023-05-01",
        ),
    ],
)
def test_diagnostic_routes_use_selected_subscription(
    service, opened, service_name, operation, parameters, path, version
):
    def handler(request):
        assert request.method == "GET"
        assert request.url.host == "management.azure.com"
        assert request.url.path == f"/subscriptions/{FIRST}" + path
        assert dict(request.url.params) == {"api-version": version}
        return httpx.Response(
            200,
            json={"properties": {"state": "Ready", "network": {"publicNetworkAccess": "Disabled"}}},
        )

    mock_responses(service, opened, handler)
    result = service.queries.call(
        Query(session_id=opened, service=service_name, operation=operation, parameters=parameters)
    )
    assert result["complete"]
    assert result["pages"][0]["properties"]["network"]["publicNetworkAccess"] == "Disabled"


def log_query(opened, **parameters):
    return Query(
        session_id=opened,
        service="container_instances",
        operation="get_container_logs",
        parameters={"resource_group": "rg", "name": "restore", "container_name": "pg"} | parameters,
    )


@pytest.mark.parametrize("tail", [None, 1, 40, 200])
def test_log_tail_is_applied_upstream_and_locally(service, opened, tail):
    requested = 40 if tail is None else tail

    def handler(request):
        assert request.method == "GET"
        assert (
            request.url.path
            == f"/subscriptions/{FIRST}/resourceGroups/rg/providers/Microsoft.ContainerInstance/containerGroups/restore/containers/pg/logs"
        )
        assert dict(request.url.params) == {
            "api-version": "2023-05-01",
            "tail": str(requested),
            "timestamps": "true",
        }
        # Simulate an upstream ignoring the tail parameter.
        return httpx.Response(200, json={"content": "\n".join(f"line {n}" for n in range(1000))})

    mock_responses(service, opened, handler)
    result = service.queries.call(log_query(opened, **({} if tail is None else {"tail": tail})))
    page = result["pages"][0]
    assert page["content"].splitlines() == [f"line {n}" for n in range(1000 - requested, 1000)]
    assert page["log_window"] == {
        "requested_lines": requested,
        "returned_lines": requested,
        "truncated": True,
    }
    assert result["continuation_token"] is None


@pytest.mark.parametrize("tail", [0, -1, 201, True, "40", 1.5])
def test_invalid_log_windows_never_contact_azure(service, opened, tail):
    def unexpected(request):
        pytest.fail("Invalid parameters reached Azure")

    mock_responses(service, opened, unexpected)
    with pytest.raises(ServiceError, match="tail"):
        service.queries.call(log_query(opened, tail=tail))


@pytest.mark.parametrize("output", ["inline", "paginated", "file"])
def test_log_bytes_and_credentials_are_bounded_in_every_output(service, opened, output):
    url = "https://dump.example.invalid/file?sig=" + "S" * 40000
    content = "PGPASSWORD=synthetic-password\nBearer synthetic-bearer\n" + url + "\n" + "終" * 20000
    mock_responses(service, opened, lambda request: httpx.Response(200, json={"content": content}))
    query = log_query(opened)
    query.output = output
    result = service.queries.call(query)
    page = (
        json.loads((service.settings.export_dir / Path(result["file"]["path"]).name).read_text())[
            "data"
        ]
        if output == "file"
        else result["pages"][0]
    )
    assert len(page["content"].encode()) <= 32768
    assert page["log_window"]["truncated"]
    text = json.dumps(page)
    assert "synthetic-password" not in text and "synthetic-bearer" not in text
    assert "SSSS" not in text and "sig=" not in text


def test_log_credentials_are_redacted_without_truncation(service, opened):
    content = "POSTGRES_ADMIN_PASSWORD=synthetic-password\nBearer synthetic-bearer\nhttps://dump.example.invalid/file?X-Amz-Security-Token=synthetic-session&X-Amz-Signature=synthetic-sig"
    mock_responses(service, opened, lambda request: httpx.Response(200, json={"content": content}))
    result = service.queries.call(log_query(opened))
    text = json.dumps(result)
    assert all(
        secret not in text
        for secret in [
            "synthetic-password",
            "synthetic-bearer",
            "synthetic-session",
            "synthetic-sig",
        ]
    )
    assert "[REDACTED]" in text


def test_truncation_cannot_expose_a_fragment_of_a_signed_url(service, opened):
    url = "https://dump.example.invalid/file?sig=" + "S" * 40000
    mock_responses(service, opened, lambda request: httpx.Response(200, json={"content": url}))
    result = service.queries.call(log_query(opened))
    assert result["pages"][0]["content"] == "[REDACTED]"


@pytest.mark.parametrize("content", ["", "one line\nsecond line\n"])
def test_short_logs_do_not_claim_truncation(service, opened, content):
    mock_responses(service, opened, lambda request: httpx.Response(200, json={"content": content}))
    result = service.queries.call(log_query(opened))
    assert not result["pages"][0]["log_window"]["truncated"]
    assert result["pages"][0]["log_window"]["returned_lines"] == len(content.splitlines())


def test_activity_logs_require_an_explicit_filter():
    operation = OPERATIONS["monitor"]["list_activity_logs"]
    assert "$filter" in operation.metadata()["required_parameters"]
    with pytest.raises(ServiceError):
        build_url(operation, FIRST, {})
    url = httpx.URL(
        build_url(operation, FIRST, {"$filter": "eventTimestamp ge '2026-11-19T05:00:00Z'"})
    )
    assert url.params["$filter"] == "eventTimestamp ge '2026-11-19T05:00:00Z'"


def test_container_credentials_and_server_log_links_redacted(service, opened):
    payload = {
        "properties": {
            "containers": [
                {
                    "name": "restore",
                    "properties": {
                        "command": ["sh", "-c", "PGPASSWORD=synthetic-command"],
                        "environmentVariables": [
                            {"name": "PGPASSWORD", "value": "synthetic-env"},
                            {"name": "PGPASSWORD", "secureValue": "synthetic-secure"},
                        ],
                        "instanceView": {"currentState": {"state": "Running"}},
                    },
                }
            ],
            "volumes": [{"secret": {"key": "synthetic-volume"}}],
            "url": "https://logs.example.invalid/file?sig=synthetic-log-link",
        }
    }
    mock_responses(service, opened, lambda request: httpx.Response(200, json=payload))
    result = service.queries.call(
        Query(
            session_id=opened,
            service="container_instances",
            operation="get_container_group",
            parameters={"resource_group": "rg", "name": "restore"},
        )
    )
    text = json.dumps(result)
    assert "synthetic-" not in text
    assert '"state": "Running"' in text


def test_every_route_rejects_mutations_and_subscription_overrides():
    for catalogue in OPERATIONS.values():
        for operation in catalogue.values():
            parameters = {name: "sample" for name in operation.metadata()["required_parameters"]}
            if "resource_id" in parameters:
                parameters["resource_id"] = (
                    f"/subscriptions/{FIRST}/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm"
                )
            build_url(operation, FIRST, parameters)
            for key, value in [
                ("method", "DELETE"),
                ("subscription_id", SECOND),
                ("api-version", "other"),
                ("url", "https://evil.invalid"),
            ]:
                with pytest.raises(ServiceError):
                    build_url(operation, FIRST, parameters | {key: value})


@pytest.mark.parametrize(
    "service_name,operation",
    [
        ("container_instances", "attach"),
        ("container_instances", "exec"),
        ("postgres", "start_server"),
        ("container_registry", "list_credentials"),
        ("key_vault", "get_secret"),
        ("app_configuration", "list_keys"),
    ],
)
def test_new_services_do_not_expose_execution_or_secret_operations(service_name, operation):
    with pytest.raises(ServiceError) as caught:
        select_operation(service_name, operation)
    assert caught.value.code == "INVALID_OPERATION"


def test_log_timestamps_and_small_response_budget(service, opened):
    def handler(request):
        assert request.url.params["timestamps"] == "false"
        return httpx.Response(200, json={"content": "x" * 50000})

    mock_responses(service, opened, handler)
    query = log_query(opened, timestamps=False)
    query.max_bytes = 1024
    result = service.queries.call(query)
    assert len(json.dumps(result).encode()) <= 1024
    assert result["pages"][0]["log_window"]["truncated"]
