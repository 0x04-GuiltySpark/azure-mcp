import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from server import parse_allowed_hosts, parse_port
from src import configuration, sessions
from src.configuration import (
    InvalidEntry,
    Profiles,
    ServiceError,
    Settings,
    parse_bool,
    parse_client_export_dir,
    parse_payload,
)
from src.operations import ARM_ENDPOINT
from src.queries import Query
from src.security import Redactor
from tests.conftest import FIRST, TENANT, account_payload, mock_responses, synthetic_pem


def test_profile_metadata_and_private_data(accounts):
    profiles = Profiles(Redactor(), accounts.client()).read()
    assert set(profiles) == {"first", "second"}
    metadata = profiles["first"].metadata()
    assert metadata["subscription_id"] == FIRST
    assert metadata["certificate_label"] == "reporter"
    certificate = x509.load_pem_x509_certificate(profiles["first"].certificate_data)
    assert (
        metadata["certificate_thumbprint"]
        == hashlib.sha256(certificate.public_bytes(serialization.Encoding.DER)).hexdigest()
    )
    assert "PRIVATE KEY" not in repr(profiles["first"])
    assert "certificate_data" not in metadata


def _mismatched_pem():
    key = synthetic_pem().split(b"-----BEGIN CERTIFICATE-----")[0]
    certificate = synthetic_pem().split(b"-----BEGIN CERTIFICATE-----")[1]
    return (key + b"-----BEGIN CERTIFICATE-----" + certificate).decode()


@pytest.mark.parametrize(
    "change",
    [
        {"tenant_id": "private-value"},
        {"subscription_id": FIRST.replace("3", "A")},
        {"endpoint": "https://attacker.invalid"},
        {"auth": "private-value"},
        {"auth": {"type": "certificate_pem", "label": "x", "pem": "private-value"}},
        {"auth": {"type": "certificate_pem", "label": "<private>", "pem": "private-value"}},
        {"auth": {"type": "certificate_pem", "label": "x", "pem": _mismatched_pem()}},
        {"auth": {"type": "certificate_pem", "label": "x", "pem": "x" * 65537}},
    ],
)
def test_malformed_entries_are_rejected_without_their_values(change):
    payload = account_payload()
    payload["profiles"]["first"] |= change
    with pytest.raises(InvalidEntry) as error:
        parse_payload(payload, Redactor())
    assert "first" in str(error.value)
    assert "private-value" not in str(error.value) and "BEGIN" not in str(error.value)


def test_unknown_sign_in_types_do_not_hide_supported_profiles():
    payload = account_payload()
    payload["profiles"]["second"]["auth"] = {"type": "future"}
    assert set(parse_payload(payload, Redactor())) == {"first"}


def test_empty_vault_is_reported(accounts):
    accounts.payload["profiles"] = {}
    available, warnings = Profiles(Redactor(), accounts.client()).load()
    assert available == {} and warnings[0]["code"] == "VAULT_EMPTY"


def test_reformatted_and_partial_private_keys_are_redacted(accounts):
    redactor = Redactor()
    Profiles(redactor, accounts.client()).read()
    pem = accounts.payload["profiles"]["first"]["auth"]["pem"]
    line = pem.splitlines()[5]
    for text in (pem, json.dumps(pem), pem.replace("\n", "\r\n"), f"error near {line}"):
        assert line in text and line not in redactor.text(text)


def test_no_default_identity_or_ambient_credentials(service, monkeypatch):
    monkeypatch.setenv("AZURE_CLIENT_SECRET", "must-not-be-used")
    with pytest.raises(ServiceError) as caught:
        service.sessions.open("default")
    assert caught.value.code == "INVALID_PROFILE"


def test_certificate_provider_is_explicit(accounts, monkeypatch):
    azure, identity = ModuleType("azure"), ModuleType("azure.identity")
    calls = []

    class Credential:
        def __init__(self, **kwargs):
            calls.append(kwargs)

        def close(self):
            pass

    identity.CertificateCredential = Credential
    monkeypatch.setitem(__import__("sys").modules, "azure", azure)
    monkeypatch.setitem(__import__("sys").modules, "azure.identity", identity)
    profile = Profiles(Redactor(), accounts.client()).select("first")
    client = sessions.certificate_client(profile, sessions.Settings(), Redactor())
    client.close()
    assert calls[0]["tenant_id"] == TENANT
    assert calls[0]["client_id"] == profile.client_id
    assert calls[0]["certificate_data"] == profile.certificate_data
    assert calls[0]["additionally_allowed_tenants"] == []
    assert calls[0]["authority"] == "https://login.microsoftonline.com"


def test_independent_sessions_expiry_and_close(service, opened):
    second = service.sessions.open("second")
    assert second["subscription_id"] != FIRST
    assert service.sessions.info(opened)["subscription_id"] == FIRST
    service.sessions._sessions[opened].last_used -= 4000
    with pytest.raises(ServiceError) as caught:
        service.sessions.info(opened)
    assert caught.value.code == "SESSION_EXPIRED"
    with pytest.raises(ServiceError) as caught:
        service.sessions.info(opened)
    assert caught.value.code == "SESSION_NOT_FOUND"
    service.sessions.close(second["session_id"])


def test_wrong_subscription_closes_client(service, monkeypatch):
    original = sessions.certificate_client
    clients = []

    def wrong(profile, settings, redactor):
        client = original(profile, settings, redactor)
        client.http.close()
        client.http = httpx.Client(
            transport=httpx.MockTransport(
                lambda request: httpx.Response(
                    200, json={"subscriptionId": "wrong", "tenantId": TENANT}
                )
            )
        )
        clients.append(client)
        return client

    monkeypatch.setattr(sessions, "certificate_client", wrong)
    with pytest.raises(ServiceError) as caught:
        service.sessions.open("first")
    assert caught.value.code == "IDENTITY_MISMATCH"
    assert clients[0].credential.closed and service.sessions.list() == []


def test_certificate_snapshot_survives_config_change(service, opened, accounts):
    before = service.sessions._sessions[opened].profile.certificate_data
    accounts.payload = account_payload()
    assert service.sessions._sessions[opened].profile.certificate_data == before
    assert service.profiles.select("first").certificate_data != before


def test_expired_certificate_can_still_be_closed(service, opened):
    session = service.sessions._sessions[opened]
    session.profile = replace(
        session.profile, certificate_expires=(datetime.now(UTC) - timedelta(days=1)).isoformat()
    )
    with pytest.raises(ServiceError) as caught, service.sessions.use(opened):
        pass
    assert caught.value.code == "CERTIFICATE_EXPIRED"
    service.sessions.close(opened)


def test_session_busy_limit_and_token_refresh(service, opened):
    service.sessions.settings = replace(service.settings, max_sessions=1)
    with pytest.raises(ServiceError) as caught:
        service.sessions.open("second")
    assert caught.value.code == "SESSION_LIMIT"
    with service.sessions.use(opened) as session:
        with pytest.raises(ServiceError) as caught:
            service.sessions.close(opened)
        assert caught.value.code == "SESSION_BUSY"
        session.client.get(ARM_ENDPOINT + "/test")
        assert session.client.credential.tokens == 2


@pytest.mark.parametrize(
    "days,status",
    [(31, "valid"), (30, "expiring"), (1, "expiring"), (0, "expired"), (-1, "expired")],
)
def test_certificate_warning_boundaries(accounts, monkeypatch, days, status):
    now = datetime.now(UTC)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return now

    monkeypatch.setattr(configuration, "datetime", Clock)
    profile = Profiles(Redactor(), accounts.client()).select("first")
    profile = replace(profile, certificate_expires=(now + timedelta(days=days)).isoformat())
    metadata = profile.metadata()
    assert metadata["certificate_status"] == status
    assert metadata["certificate_days_remaining"] == max(0, days)
    if status == "valid":
        assert "certificate_warning" not in metadata
    else:
        warning = metadata["certificate_warning"]
        assert warning["code"] == (
            "CERTIFICATE_EXPIRED" if status == "expired" else "CERTIFICATE_EXPIRING"
        )
        assert warning["expires_at"] == profile.certificate_expires
        assert warning["renewal"]["guide"] == "README.md#renew-a-certificate"
        assert warning["renewal"]["client_id"] == profile.client_id
        assert warning["renewal"]["certificate_thumbprint"] == profile.certificate_thumbprint
        assert "--append" in warning["renewal"]["steps"][2]
        assert "admin service" in warning["renewal"]["steps"][3]


def test_expired_profile_remains_discoverable_and_open_does_not_authenticate(
    service, accounts, monkeypatch
):
    accounts.payload = account_payload(synthetic_pem(expired=True))

    def unexpected_authentication(*args):
        pytest.fail("An expired certificate must not authenticate")

    monkeypatch.setattr(sessions, "certificate_client", unexpected_authentication)
    profiles = service.profiles.read()
    assert profiles["first"].metadata()["certificate_status"] == "expired"
    with pytest.raises(ServiceError) as caught:
        service.sessions.open("first")
    assert caught.value.code == "CERTIFICATE_EXPIRED"
    renewal = caught.value.details["certificate_warning"]["renewal"]
    assert renewal["certificate_label"] == "reporter"


async def test_expiry_warning_on_discovery_reads_and_session_info(service, accounts):
    accounts.payload = account_payload(synthetic_pem(valid_days=7))
    listed = service.result({"profiles": [p.metadata() for p in service.profiles.read().values()]})
    assert len(listed.structuredContent["warnings"]) == 2
    opened = await service.invoke(lambda: service.sessions.open("first"))
    assert opened.structuredContent["warnings"][0]["code"] == "CERTIFICATE_EXPIRING"
    session_id = opened.structuredContent["session_id"]
    query = Query(session_id=session_id, service="subscriptions", operation="get")
    read = await service.invoke(lambda: service.queries.call(query))
    assert read.structuredContent["warnings"][0]["profile"] == "first"
    assert read.structuredContent["warnings"][0]["days_remaining"] == 7
    info = service.result(service.sessions.info(session_id))
    assert info.structuredContent["warnings"][0]["code"] == "CERTIFICATE_EXPIRING"
    session = service.sessions._sessions[session_id]
    session.profile = replace(
        session.profile, certificate_expires=(datetime.now(UTC) - timedelta(seconds=1)).isoformat()
    )
    expired = await service.invoke(lambda: service.queries.call(query))
    assert expired.isError and expired.structuredContent["error"]["code"] == "CERTIFICATE_EXPIRED"
    assert expired.structuredContent["warnings"][0]["code"] == "CERTIFICATE_EXPIRED"
    service.sessions.close(session_id)


def test_pagination_survives_day_count_change(service, opened, monkeypatch):
    now = datetime.now(UTC)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return now

    monkeypatch.setattr(configuration, "datetime", Clock)
    mock_responses(service, opened, lambda request: httpx.Response(200, json={"value": [1, 2]}))
    query = Query(
        session_id=opened, service="compute", operation="list_virtual_machines", max_results=1
    )
    first = service.queries.call(query)
    now += timedelta(days=1)
    second = service.queries.call(
        query.model_copy(update={"continuation_token": first["continuation_token"]})
    )
    assert second["pages"][0]["value"] == [2] and second["complete"]
    assert (
        first["query"]["certificate_days_remaining"]
        != second["query"]["certificate_days_remaining"]
    )


def test_runtime_port_allowed_hosts_and_export_dir_parsing():
    assert parse_port("8000") == 8000
    assert parse_port(" 9001 ") == 9001
    for bad in ("", "0", "65536", "abc", "-1"):
        with pytest.raises(ValueError, match="AZURE_MCP_PORT"):
            parse_port(bad)

    hosts, origins = parse_allowed_hosts(8080, "azure, azure-mcp:8080, localhost:*")
    assert "azure:8080" in hosts
    assert "azure-mcp:8080" in hosts
    assert "http://azure:8080" in origins
    assert hosts.count("localhost:*") == 1

    assert parse_client_export_dir("") == Path("/tmp/azure-mcp")
    assert parse_client_export_dir("/exports/custom") == Path("/exports/custom")
    for bad in ("relative/path", "/exports/../escape"):
        with pytest.raises(ValueError, match="AZURE_MCP_CLIENT_EXPORT_DIR"):
            parse_client_export_dir(bad)


def test_parse_bool_and_file_export_env(monkeypatch):
    assert parse_bool("", env_var="AZURE_MCP_ENABLE_FILE_EXPORT", default=True) is True
    assert parse_bool("true", env_var="AZURE_MCP_ENABLE_FILE_EXPORT", default=False) is True
    assert parse_bool(" FALSE ", env_var="AZURE_MCP_ENABLE_FILE_EXPORT", default=True) is False
    for invalid in ("1", "0", "yes", "off"):
        with pytest.raises(ValueError, match="AZURE_MCP_ENABLE_FILE_EXPORT"):
            parse_bool(invalid, env_var="AZURE_MCP_ENABLE_FILE_EXPORT", default=True)
    monkeypatch.setenv("AZURE_MCP_ENABLE_FILE_EXPORT", "false")
    assert Settings.from_env().enable_file_export is False
