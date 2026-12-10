"""Reviewed ARM GET routes; callers cannot supply methods, endpoints or API versions."""

import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, quote, unquote, urlsplit

import httpx

from src.configuration import ServiceError

ARM_ENDPOINT = "https://management.azure.com"
ARM_SCOPE = ARM_ENDPOINT + "/.default"


@dataclass(frozen=True)
class Operation:
    path: str
    api_version: str
    query_parameters: tuple[str, ...] = ()
    permission: str = ""
    logs: bool = False
    required_query_parameters: tuple[str, ...] = ()

    @property
    def required_permission(self):
        if self.permission:
            return self.permission
        if "/providers/" in self.path:
            resource = self.path.rsplit("/providers/", 1)[1]
        else:
            resource = "Microsoft.Resources" + self.path
        return re.sub(r"/{[^}]+}", "", resource) + "/read"

    def metadata(self):
        required = re.findall(r"{([^}]+)}", self.path)
        result = {
            "required_parameters": [p for p in required if p != "subscription_id"]
            + list(self.required_query_parameters),
            "optional_query_parameters": [
                p for p in self.query_parameters if p not in self.required_query_parameters
            ],
            "api_version": self.api_version,
            "method": "GET",
            "required_permission": self.required_permission,
        }
        if self.logs:
            result["defaults"] = {"tail": 40, "timestamps": True}
            result["limits"] = {"tail": 200, "content_bytes": 32768}
        return result


SUBSCRIPTION = "/subscriptions/{subscription_id}"
GROUP = SUBSCRIPTION + "/resourceGroups/{resource_group}"
COMPUTE = GROUP + "/providers/Microsoft.Compute"
NETWORK = GROUP + "/providers/Microsoft.Network"

OPERATIONS = {
    "subscriptions": {
        "get": Operation(SUBSCRIPTION, "2022-12-01"),
        "list_resource_groups": Operation(
            SUBSCRIPTION + "/resourcegroups", "2021-04-01", ("$filter", "$top")
        ),
    },
    "compute": {
        "list_virtual_machines": Operation(
            SUBSCRIPTION + "/providers/Microsoft.Compute/virtualMachines", "2024-11-01"
        ),
        "get_virtual_machine": Operation(COMPUTE + "/virtualMachines/{name}", "2024-11-01"),
        "get_virtual_machine_instance_view": Operation(
            COMPUTE + "/virtualMachines/{name}/instanceView", "2024-11-01"
        ),
        "list_scale_sets": Operation(
            SUBSCRIPTION + "/providers/Microsoft.Compute/virtualMachineScaleSets", "2024-11-01"
        ),
        "get_scale_set": Operation(COMPUTE + "/virtualMachineScaleSets/{name}", "2024-11-01"),
        "get_scale_set_instance_view": Operation(
            COMPUTE + "/virtualMachineScaleSets/{name}/instanceView", "2024-11-01"
        ),
        "list_scale_set_instances": Operation(
            COMPUTE + "/virtualMachineScaleSets/{name}/virtualMachines", "2024-11-01"
        ),
        "get_scale_set_vm_instance_view": Operation(
            COMPUTE + "/virtualMachineScaleSets/{name}/virtualMachines/{instance_id}/instanceView",
            "2024-11-01",
        ),
        "list_disks": Operation(SUBSCRIPTION + "/providers/Microsoft.Compute/disks", "2024-03-02"),
        "list_skus": Operation(
            SUBSCRIPTION + "/providers/Microsoft.Compute/skus", "2021-07-01", ("$filter",)
        ),
        "list_usage": Operation(
            SUBSCRIPTION + "/providers/Microsoft.Compute/locations/{location}/usages", "2024-11-01"
        ),
        "list_vm_sizes": Operation(
            SUBSCRIPTION + "/providers/Microsoft.Compute/locations/{location}/vmSizes", "2024-11-01"
        ),
    },
    "network": {},
    "storage": {
        "list_accounts": Operation(
            SUBSCRIPTION + "/providers/Microsoft.Storage/storageAccounts", "2023-05-01"
        ),
        "get_account": Operation(
            GROUP + "/providers/Microsoft.Storage/storageAccounts/{name}", "2023-05-01"
        ),
    },
    "authorization": {
        "list_role_assignments": Operation(
            SUBSCRIPTION + "/providers/Microsoft.Authorization/roleAssignments",
            "2022-04-01",
            ("$filter",),
        ),
        "list_role_definitions": Operation(
            SUBSCRIPTION + "/providers/Microsoft.Authorization/roleDefinitions",
            "2022-04-01",
            ("$filter",),
        ),
    },
    "monitor": {
        "list_metrics": Operation(
            "{resource_id}/providers/Microsoft.Insights/metrics",
            "2023-10-01",
            (
                "timespan",
                "interval",
                "metricnames",
                "aggregation",
                "metricnamespace",
                "$filter",
                "top",
            ),
        ),
        "list_metric_definitions": Operation(
            "{resource_id}/providers/Microsoft.Insights/metricDefinitions",
            "2018-01-01",
            ("metricnamespace",),
        ),
    },
}
for plural, singular, resource in (
    ("virtual_networks", "virtual_network", "virtualNetworks"),
    ("network_security_groups", "network_security_group", "networkSecurityGroups"),
    ("network_interfaces", "network_interface", "networkInterfaces"),
    ("public_ip_addresses", "public_ip_address", "publicIPAddresses"),
    ("load_balancers", "load_balancer", "loadBalancers"),
    ("nat_gateways", "nat_gateway", "natGateways"),
    ("route_tables", "route_table", "routeTables"),
):
    OPERATIONS["network"][f"list_{plural}"] = Operation(
        SUBSCRIPTION + f"/providers/Microsoft.Network/{resource}", "2024-05-01"
    )
    OPERATIONS["network"][f"get_{singular}"] = Operation(
        NETWORK + f"/{resource}/{{name}}", "2024-05-01"
    )
OPERATIONS["network"]["list_subnets"] = Operation(
    NETWORK + "/virtualNetworks/{name}/subnets", "2024-05-01"
)
for plural, singular, resource, api_version in (
    ("metric_alerts", "metric_alert", "metricAlerts", "2018-03-01"),
    ("activity_log_alerts", "activity_log_alert", "activityLogAlerts", "2020-10-01"),
    ("action_groups", "action_group", "actionGroups", "2023-01-01"),
):
    collection = "/providers/Microsoft.Insights/" + resource
    OPERATIONS["monitor"][f"list_{plural}"] = Operation(SUBSCRIPTION + collection, api_version)
    OPERATIONS["monitor"][f"list_{plural}_by_resource_group"] = Operation(
        GROUP + collection, api_version
    )
    OPERATIONS["monitor"][f"get_{singular}"] = Operation(
        GROUP + collection + "/{name}", api_version
    )


# Explicit collection and resource routes for the reporting role. Fixed API
# versions and provider paths keep metadata reads separate from secret APIs.
for service, plural, singular, provider, resource, version in (
    (
        "compute",
        "availability_sets",
        "availability_set",
        "Microsoft.Compute",
        "availabilitySets",
        "2024-11-01",
    ),
    (
        "network",
        "private_endpoints",
        "private_endpoint",
        "Microsoft.Network",
        "privateEndpoints",
        "2024-05-01",
    ),
    (
        "network",
        "private_dns_zones",
        "private_dns_zone",
        "Microsoft.Network",
        "privateDnsZones",
        "2018-09-01",
    ),
    ("postgres", "servers", "server", "Microsoft.DBforPostgreSQL", "flexibleServers", "2025-08-01"),
    ("redis", "caches", "cache", "Microsoft.Cache", "redisEnterprise", "2025-04-01"),
    (
        "container_instances",
        "container_groups",
        "container_group",
        "Microsoft.ContainerInstance",
        "containerGroups",
        "2023-05-01",
    ),
    (
        "container_registry",
        "registries",
        "registry",
        "Microsoft.ContainerRegistry",
        "registries",
        "2023-07-01",
    ),
    (
        "managed_identity",
        "identities",
        "identity",
        "Microsoft.ManagedIdentity",
        "userAssignedIdentities",
        "2023-01-31",
    ),
    ("key_vault", "vaults", "vault", "Microsoft.KeyVault", "vaults", "2023-07-01"),
    (
        "app_configuration",
        "stores",
        "store",
        "Microsoft.AppConfiguration",
        "configurationStores",
        "2024-05-01",
    ),
):
    collection = f"/providers/{provider}/{resource}"
    catalogue = OPERATIONS.setdefault(service, {})
    catalogue[f"list_{plural}"] = Operation(SUBSCRIPTION + collection, version)
    catalogue[f"list_{plural}_by_resource_group"] = Operation(GROUP + collection, version)
    catalogue[f"get_{singular}"] = Operation(GROUP + collection + "/{name}", version)

OPERATIONS["subscriptions"]["list_resources"] = Operation(
    SUBSCRIPTION + "/resources", "2021-04-01", ("$filter", "$top", "$expand")
)
for plural, resource, version in (
    ("policy_assignments", "policyAssignments", "2022-06-01"),
    ("policy_definitions", "policyDefinitions", "2023-04-01"),
    ("policy_set_definitions", "policySetDefinitions", "2023-04-01"),
):
    OPERATIONS["authorization"][f"list_{plural}"] = Operation(
        SUBSCRIPTION + f"/providers/Microsoft.Authorization/{resource}", version, ("$filter",)
    )

for plural, parent, child in (
    ("security_rules", "networkSecurityGroups", "securityRules"),
    ("default_security_rules", "networkSecurityGroups", "defaultSecurityRules"),
    ("ip_configurations", "networkInterfaces", "ipConfigurations"),
    ("backend_address_pools", "loadBalancers", "backendAddressPools"),
    ("frontend_ip_configurations", "loadBalancers", "frontendIPConfigurations"),
    ("probes", "loadBalancers", "probes"),
    ("load_balancing_rules", "loadBalancers", "loadBalancingRules"),
    ("routes", "routeTables", "routes"),
    ("private_dns_zone_groups", "privateEndpoints", "privateDnsZoneGroups"),
):
    OPERATIONS["network"][f"list_{plural}"] = Operation(
        NETWORK + f"/{parent}/{{name}}/{child}", "2024-05-01"
    )
for plural, child in (("dns_vnet_links", "virtualNetworkLinks"), ("dns_a_records", "A")):
    OPERATIONS["network"][f"list_{plural}"] = Operation(
        NETWORK + f"/privateDnsZones/{{name}}/{child}", "2018-09-01"
    )

STORAGE_ACCOUNT = GROUP + "/providers/Microsoft.Storage/storageAccounts/{account_name}"
OPERATIONS["storage"]["get_blob_service"] = Operation(
    STORAGE_ACCOUNT + "/blobServices/default",
    "2023-05-01",
    permission="Microsoft.Storage/storageAccounts/blobServices/read",
)
OPERATIONS["storage"]["list_blob_containers"] = Operation(
    STORAGE_ACCOUNT + "/blobServices/default/containers",
    "2023-05-01",
    permission="Microsoft.Storage/storageAccounts/blobServices/containers/read",
)

POSTGRES = GROUP + "/providers/Microsoft.DBforPostgreSQL/flexibleServers/{server_name}"
for plural, resource in (
    ("backups", "backups"),
    ("configurations", "configurations"),
    ("databases", "databases"),
    ("firewall_rules", "firewallRules"),
    ("log_files", "logFiles"),
    ("private_endpoint_connections", "privateEndpointConnections"),
    ("private_link_resources", "privateLinkResources"),
    ("replicas", "replicas"),
):
    OPERATIONS["postgres"][f"list_{plural}"] = Operation(POSTGRES + f"/{resource}", "2025-08-01")
OPERATIONS["postgres"]["get_configuration"] = Operation(
    POSTGRES + "/configurations/{name}", "2025-08-01"
)
OPERATIONS["postgres"]["get_maintenance_event"] = Operation(
    POSTGRES + "/maintenanceEvents/{name}",
    "2026-10-01",
    permission="Microsoft.DBforPostgreSQL/flexibleServers/maintenanceEvents/GetMaintenanceEvent/read",
)
POSTGRES_LOCATION = SUBSCRIPTION + "/providers/Microsoft.DBforPostgreSQL/locations/{location}"
OPERATIONS["postgres"]["list_capabilities"] = Operation(
    POSTGRES_LOCATION + "/capabilities", "2025-08-01"
)
OPERATIONS["postgres"]["list_usage"] = Operation(
    POSTGRES_LOCATION + "/resourceType/flexibleServers/usages",
    "2025-08-01",
    permission="Microsoft.DBforPostgreSQL/locations/resourceType/usages/read",
)
for operation, resource in (
    ("get_async_operation", "azureAsyncOperation"),
    ("get_operation_result", "operationResults"),
):
    OPERATIONS["postgres"][operation] = Operation(
        POSTGRES_LOCATION + f"/{resource}/{{operation_id}}", "2025-08-01"
    )

ACI = GROUP + "/providers/Microsoft.ContainerInstance/containerGroups/{name}"
OPERATIONS["container_instances"]["get_container_logs"] = Operation(
    ACI + "/containers/{container_name}/logs", "2023-05-01", ("tail", "timestamps"), logs=True
)
OPERATIONS["redis"]["list_databases"] = Operation(
    GROUP + "/providers/Microsoft.Cache/redisEnterprise/{name}/databases", "2025-04-01"
)
OPERATIONS["container_registry"]["list_runs"] = Operation(
    GROUP + "/providers/Microsoft.ContainerRegistry/registries/{name}/runs",
    "2023-07-01",
    ("$filter", "$top"),
)
OPERATIONS["monitor"]["list_activity_logs"] = Operation(
    SUBSCRIPTION + "/providers/Microsoft.Insights/eventtypes/management/values",
    "2015-04-01",
    ("$filter", "$select"),
    permission="Microsoft.Insights/eventtypes/values/read",
    required_query_parameters=("$filter",),
)
for operation, resource, version in (
    ("list_metric_namespaces", "metricNamespaces", "2017-12-01-preview"),
    ("list_diagnostic_settings", "diagnosticSettings", "2021-05-01-preview"),
):
    OPERATIONS["monitor"][operation] = Operation(
        "{resource_id}/providers/Microsoft.Insights/" + resource, version
    )
OPERATIONS["health"] = {
    "get_availability_status": Operation(
        "{resource_id}/providers/Microsoft.ResourceHealth/availabilityStatuses/current",
        "2024-02-01",
        permission="Microsoft.ResourceHealth/availabilityStatuses/read",
    ),
}


def select_operation(service, operation):
    try:
        return OPERATIONS[service][operation]
    except KeyError:
        raise ServiceError(
            "INVALID_OPERATION", "Select an operation from azure_list_operations."
        ) from None


def resource_path(value, subscription_id):
    # Keep caller-provided IDs as ARM paths, never URLs or encoded route fragments.
    if not isinstance(value, str) or not re.fullmatch(
        r"/subscriptions/[A-Fa-f0-9-]+/resourceGroups/[^/%?#\\]+/providers/[A-Za-z.]+(?:/[^/%?#\\]+)+",
        value,
    ):
        raise ServiceError(
            "INVALID_RESOURCE_ID", "Provide a resource ID in the selected subscription."
        )
    if value.split("/")[2].lower() != subscription_id:
        raise ServiceError("SUBSCRIPTION_MISMATCH", "Resource ID belongs to another subscription.")
    if any(part in (".", "..") or any(ord(c) < 32 for c in part) for part in value.split("/")):
        raise ServiceError("INVALID_RESOURCE_ID", "Resource ID contains an invalid path component.")
    return "/".join(quote(part, safe="") for part in value.split("/"))


def build_url(operation: Operation, subscription_id: str, parameters: dict):
    required = set(re.findall(r"{([^}]+)}", operation.path)) - {"subscription_id"}
    all_required = required | set(operation.required_query_parameters)
    allowed = required | set(operation.query_parameters)
    if set(parameters) - allowed or not all_required <= set(parameters):
        raise ServiceError(
            "INVALID_ARGUMENT",
            "Parameters do not match the selected operation.",
            required=sorted(all_required),
            optional=list(operation.query_parameters),
        )
    values = {"subscription_id": subscription_id}
    for name in required:
        value = parameters[name]
        if name == "resource_id":
            values[name] = resource_path(value, subscription_id)
        else:
            if (
                not isinstance(value, str)
                or not value
                or value in (".", "..")
                or re.search(r"[/%?#\\\x00-\x1f]", value)
            ):
                raise ServiceError(
                    "INVALID_ARGUMENT",
                    "Path parameters must be non-empty individual resource names.",
                )
            values[name] = quote(value, safe="")
    query = {"api-version": operation.api_version}
    if operation.logs:
        tail = parameters.get("tail", 40)
        timestamps = parameters.get("timestamps", True)
        if type(tail) is not int or not 1 <= tail <= 200:
            raise ServiceError("INVALID_ARGUMENT", "Log tail must be an integer from 1 to 200.")
        if type(timestamps) is not bool:
            raise ServiceError("INVALID_ARGUMENT", "Log timestamps must be a boolean.")
        query |= {"tail": str(tail), "timestamps": str(timestamps).lower()}
    for key in operation.query_parameters:
        if operation.logs:
            continue
        if key in parameters:
            if (
                not isinstance(parameters[key], str | int)
                or isinstance(parameters[key], bool)
                or len(str(parameters[key])) > 4096
            ):
                raise ServiceError(
                    "INVALID_ARGUMENT", "Query parameter must be a bounded string or integer."
                )
            query[key] = str(parameters[key])
    return str(httpx.URL(ARM_ENDPOINT + operation.path.format(**values), params=query))


def validate_next_link(link: str, original_url: str):
    # Compare to the original collection, not merely the host: GET endpoints may return secrets.
    if not isinstance(link, str) or len(link) > 16384:
        raise ServiceError("INVALID_CONTINUATION", "Pagination link must be a bounded ARM URL.")
    try:
        original, next_url = urlsplit(original_url), urlsplit(link)
    except ValueError:
        raise ServiceError(
            "INVALID_CONTINUATION", "Pagination link is not a valid ARM URL."
        ) from None
    if (next_url.scheme, next_url.netloc, next_url.path) != (
        original.scheme,
        original.netloc,
        original.path,
    ) or next_url.fragment:
        raise ServiceError(
            "INVALID_CONTINUATION", "Pagination link changed the ARM host or resource path."
        )
    if unquote(next_url.path) != next_url.path and re.search(r"%(?:2f|5c|2e)", next_url.path, re.I):
        raise ServiceError(
            "INVALID_CONTINUATION", "Pagination link contains encoded route components."
        )
    query = parse_qsl(next_url.query, keep_blank_values=True)
    if len(dict(query)) != len(query):
        raise ServiceError("INVALID_CONTINUATION", "Pagination link contains duplicate parameters.")
    expected = dict(parse_qsl(original.query, keep_blank_values=True))
    provided = dict(query)
    for key, value in expected.items():
        if provided.get(key) != value:
            raise ServiceError(
                "INVALID_CONTINUATION", "Pagination link changed query parameters or API version."
            )
    if set(provided) - set(expected) - {"$skiptoken", "skiptoken", "$skip", "$top"}:
        raise ServiceError(
            "INVALID_CONTINUATION", "Pagination link contains unsupported parameters."
        )
    return link
