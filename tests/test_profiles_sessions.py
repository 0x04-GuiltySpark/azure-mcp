from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType

import httpx
import pytest

from server import parse_allowed_hosts, parse_port
from src import configuration, sessions
from src.configuration import Profiles, ServiceError, Settings, parse_bool, parse_export_dir
from src.operations import ARM_ENDPOINT
from src.queries import Query
from src.security import Redactor
from tests.conftest import FIRST, TENANT, mock_responses, synthetic_pem


def test_profile_metadata_and_private_data(profile_files):
    profiles = Profiles(Redactor(), profile_files).read()
    assert set(profiles) == {"first", "second"}
    assert profiles["first"].metadata()["subscription_id"] == FIRST
    assert "PRIVATE KEY" not in repr(profiles["first"])
    assert "certificate_data" not in profiles["first"].metadata()


@pytest.mark.parametrize(
    "edit", ["missing", "mismatch", "traversal", "symlink", "unknown", "malformed"]
)
def test_invalid_profiles_fail_closed(profile_files, edit, tmp_path):
    pem = profile_files / "certificates/reporter.pem"
    config = profile_files / "profiles.toml"
    if edit == "missing":
        pem.unlink()
    elif edit == "mismatch":
        original = pem.read_bytes().split(b"-----BEGIN CERTIFICATE-----")[1]
        other_key = synthetic_pem().split(b"-----BEGIN CERTIFICATE-----")[0]
        pem.write_bytes(other_key + b"-----BEGIN CERTIFICATE-----" + original)
    elif edit == "traversal":
        config.write_text(config.read_text().replace("reporter.pem", "../reporter.pem"))
    elif edit == "symlink":
        outside = tmp_path / "outside.pem"
        outside.write_bytes(pem.read_bytes())
        pem.unlink()
        pem.symlink_to(outside)
    elif edit == "unknown":
        config.write_text(config.read_text() + 'endpoint="https://attacker.invalid"\n')
    else:
        config.write_text('PRIVATE KEY malformed "')
    with pytest.raises(ServiceError, match="Cannot read valid"):
        Profiles(Redactor(), profile_files).read()


def test_no_default_identity_or_ambient_credentials(service, monkeypatch):
    monkeypatch.setenv("AZURE_CLIENT_SECRET", "must-not-be-used")
    with pytest.raises(ServiceError) as caught:
        service.sessions.open("default")
    assert caught.value.code == "INVALID_PROFILE"


def test_certificate_provider_is_explicit(profile_files, monkeypatch):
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
    profile = Profiles(Redactor(), profile_files).select("first")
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


def test_certificate_snapshot_survives_config_change(service, opened, profile_files):
    before = service.sessions._sessions[opened].profile.certificate_data
    (profile_files / "certificates/reporter.pem").write_bytes(synthetic_pem())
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
def test_certificate_warning_boundaries(profile_files, monkeypatch, days, status):
    now = datetime.now(UTC)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return now

    monkeypatch.setattr(configuration, "datetime", Clock)
    profile = Profiles(Redactor(), profile_files).select("first")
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
        assert warning["renewal"]["current_certificate_file"] == "certificates/reporter.pem"
        assert "--append" in warning["renewal"]["steps"][2]
        assert "profiles.first" in warning["renewal"]["steps"][3]


def test_expired_profile_remains_discoverable_and_open_does_not_authenticate(
    service, profile_files, monkeypatch
):
    (profile_files / "certificates/reporter.pem").write_bytes(synthetic_pem(expired=True))

    def unexpected_authentication(*args):
        pytest.fail("An expired certificate must not authenticate")

    monkeypatch.setattr(sessions, "certificate_client", unexpected_authentication)
    profiles = service.profiles.read()
    assert profiles["first"].metadata()["certificate_status"] == "expired"
    with pytest.raises(ServiceError) as caught:
        service.sessions.open("first")
    assert caught.value.code == "CERTIFICATE_EXPIRED"
    assert caught.value.details["certificate_warning"]["renewal"]["config_file"] == "profiles.toml"


async def test_expiry_warning_on_discovery_reads_and_session_info(service, profile_files):
    (profile_files / "certificates/reporter.pem").write_bytes(synthetic_pem(valid_days=7))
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
        with pytest.raises(ValueError, match="PORT"):
            parse_port(bad)

    hosts, origins = parse_allowed_hosts(8080, "azure, azure-mcp:8080, localhost:*")
    assert "azure:8080" in hosts
    assert "azure-mcp:8080" in hosts
    assert "http://azure:8080" in origins
    assert hosts.count("localhost:*") == 1

    assert parse_export_dir("") == Path("/tmp/azure-mcp")
    assert parse_export_dir("/exports/custom") == Path("/exports/custom")
    for bad in ("relative/path", "/exports/../escape"):
        with pytest.raises(ValueError, match="AZURE_MCP_CLIENT_EXPORT_DIR"):
            parse_export_dir(bad)


def test_parse_bool_and_file_export_env(monkeypatch):
    assert parse_bool("", env_var="AZURE_MCP_ENABLE_FILE_EXPORT", default=True) is True
    assert parse_bool("true", env_var="AZURE_MCP_ENABLE_FILE_EXPORT", default=False) is True
    assert parse_bool(" FALSE ", env_var="AZURE_MCP_ENABLE_FILE_EXPORT", default=True) is False
    for invalid in ("1", "0", "yes", "off"):
        with pytest.raises(ValueError, match="AZURE_MCP_ENABLE_FILE_EXPORT"):
            parse_bool(invalid, env_var="AZURE_MCP_ENABLE_FILE_EXPORT", default=True)
    monkeypatch.setenv("AZURE_MCP_ENABLE_FILE_EXPORT", "false")
    assert Settings.from_env().enable_file_export is False
