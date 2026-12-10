import json
import logging

import httpx
import pytest

from src.configuration import ServiceError
from src.operations import OPERATIONS, build_url
from src.queries import Query
from src.security import SafeFormatter
from tests.conftest import FIRST, mock_responses


@pytest.mark.parametrize(
    "plural,singular,resource,version",
    [
        ("metric_alerts", "metric_alert", "metricAlerts", "2018-03-01"),
        ("activity_log_alerts", "activity_log_alert", "activityLogAlerts", "2020-10-01"),
        ("action_groups", "action_group", "actionGroups", "2023-01-01"),
    ],
)
@pytest.mark.parametrize("scope", ["subscription", "resource_group", "resource"])
def test_monitor_reads_use_fixed_subscription_routes(
    service, opened, plural, singular, resource, version, scope
):
    parameters = {}
    path = f"/subscriptions/{FIRST}"
    operation = f"list_{plural}"
    if scope != "subscription":
        parameters["resource_group"] = "rg-monitor"
        path += "/resourceGroups/rg-monitor"
        operation += "_by_resource_group"
    path += f"/providers/Microsoft.Insights/{resource}"
    if scope == "resource":
        operation = f"get_{singular}"
        parameters["name"] = "cpu-critical"
        path += "/cpu-critical"

    def handler(request):
        assert request.method == "GET"
        assert request.url.host == "management.azure.com"
        assert request.url.path == path
        assert dict(request.url.params) == {"api-version": version}
        payload = {"name": "cpu-critical", "properties": {"enabled": True}}
        return httpx.Response(200, json=payload if scope == "resource" else {"value": [payload]})

    mock_responses(service, opened, handler)
    result = service.queries.call(
        Query(session_id=opened, service="monitor", operation=operation, parameters=parameters)
    )
    assert result["complete"] and result["results_returned"] == 1


@pytest.mark.parametrize("output", ["inline", "paginated", "file"])
@pytest.mark.parametrize("operation", ["list_action_groups", "get_action_group"])
def test_receiver_urls_redacted_in_results_and_exports(service, opened, operation, output):
    urls = {
        "serviceUri": "https://events.pagerduty.com/integration/synthetic-pagerduty-key/enqueue",
        "callbackUrl": "https://logic.example.invalid/invoke?sig=synthetic-callback-token",
        "httpTriggerUrl": "https://functions.example.invalid/run?code=synthetic-function-key",
    }
    payload = {
        "name": "critical",
        "properties": {
            "enabled": True,
            "emailReceivers": [{"name": "devops", "emailAddress": "devops@example.invalid"}],
            "webhookReceivers": [{"name": "pagerduty", "serviceUri": urls["serviceUri"]}],
            "logicAppReceivers": [{"name": "logic", "callbackUrl": urls["callbackUrl"]}],
            "azureFunctionReceivers": [
                {"name": "function", "httpTriggerUrl": urls["httpTriggerUrl"]}
            ],
        },
    }
    parameters = (
        {"resource_group": "rg-monitor", "name": "critical"} if operation.startswith("get_") else {}
    )
    mock_responses(
        service,
        opened,
        lambda request: httpx.Response(200, json=payload if parameters else {"value": [payload]}),
    )
    result = service.queries.call(
        Query(
            session_id=opened,
            service="monitor",
            operation=operation,
            parameters=parameters,
            output=output,
        )
    )
    if output == "file":
        text = (service.settings.export_dir / result["file"]["path"].split("/")[-1]).read_text()
    else:
        text = json.dumps(result)
    assert all(url not in text for url in urls.values())
    assert text.count("[REDACTED]") == 3
    assert "devops@example.invalid" in text and "pagerduty" in text


def test_receiver_urls_redacted_from_formatted_logs(service):
    formatter = SafeFormatter(service.redactor)
    record = logging.LogRecord(
        "monitor-test",
        logging.INFO,
        __file__,
        1,
        "Receiver configuration: %s",
        ({"serviceUri": "https://events.pagerduty.com/integration/synthetic-key/enqueue"},),
        None,
    )
    assert "synthetic-key" not in formatter.format(record)
    assert "[REDACTED]" in formatter.format(record)
    assert "synthetic-key" not in service.redactor.text(
        'serviceUri="https://events.pagerduty.com/integration/synthetic-key/enqueue"'
    )


def test_monitor_catalogue_rejects_mutation_and_path_overrides():
    for operation in ("get_metric_alert", "get_activity_log_alert", "get_action_group"):
        route = OPERATIONS["monitor"][operation]
        with pytest.raises(ServiceError):
            build_url(route, FIRST, {"resource_group": "rg", "name": "../other"})
        with pytest.raises(ServiceError):
            build_url(route, FIRST, {"resource_group": "rg", "name": "alert", "method": "DELETE"})
