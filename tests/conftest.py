"""Synthetic certificates, isolated profiles and HTTP mocks; no Azure traffic."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from server import Service
from src import sessions
from src.configuration import ENV_PREFIX, SERVICE, Profiles, Settings
from src.security import Redactor
from src.sessions import ArmClient
from src.vault import Vault
from tests.admin_fixture import SHARED_SECRET, VAULT_KEY, Accounts, AdminInterface, serve_vault

TENANT = "11111111-1111-1111-1111-111111111111"
CLIENT = "22222222-2222-2222-2222-222222222222"
FIRST = "33333333-3333-3333-3333-333333333333"
SECOND = "44444444-4444-4444-4444-444444444444"
ACCESS_TOKEN = "synthetic-sensitive-access-token"


def synthetic_pem(expired=False, valid_days=90, starts_in=-2):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "offline-test")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + timedelta(days=starts_in))
        .not_valid_after(now + timedelta(days=-1 if expired else valid_days))
        .sign(key, hashes.SHA256())
    )
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ) + certificate.public_bytes(serialization.Encoding.PEM)


def account_payload(pem: bytes | None = None):
    auth = {
        "type": "certificate_pem",
        "pem": (pem or synthetic_pem()).decode(),
        "label": "reporter",
    }
    return {
        "schema_version": 1,
        "profiles": {
            name: {
                "tenant_id": TENANT,
                "client_id": CLIENT,
                "subscription_id": subscription,
                "auth": dict(auth),
            }
            for name, subscription in (("first", FIRST), ("second", SECOND))
        },
    }


class FakeCredential:
    def __init__(self):
        self.closed = False
        self.tokens = 0

    def get_token(self, scope):
        assert scope == "https://management.azure.com/.default"
        self.tokens += 1
        return SimpleNamespace(token=ACCESS_TOKEN + str(self.tokens))

    def close(self):
        self.closed = True


def stub_client(profile, settings, redactor):
    client = ArmClient(FakeCredential(), settings, redactor)
    client.http.close()

    def handler(request):
        if request.url.path.endswith("/logs"):
            # Deliberately ignore tail so the HTTP smoke test checks local bounds.
            return httpx.Response(
                200, json={"content": "\n".join(f"restore line {n}" for n in range(1000))}
            )
        return httpx.Response(
            200,
            json={
                "subscriptionId": profile.subscription_id,
                "tenantId": profile.tenant_id,
                "displayName": profile.name,
            },
        )

    client.http = httpx.Client(
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
    )
    return client


@pytest.fixture
def accounts():
    return Accounts(account_payload())


@pytest.fixture
def admin(tmp_path):
    """A running pull endpoint, its vault and the settings an MCP service needs to use it."""
    directory = tmp_path / "data"
    directory.mkdir(mode=0o700)
    vault = Vault(SERVICE, VAULT_KEY, directory)
    vault.update("", lambda current: account_payload())
    with serve_vault(vault) as url:
        yield SimpleNamespace(
            vault=vault,
            environment={
                f"{ENV_PREFIX}_ADMIN_URL": url,
                f"{ENV_PREFIX}_SHARED_SECRET": SHARED_SECRET.hex(),
            },
        )


@pytest.fixture
def admin_ui(tmp_path):
    directory = tmp_path / "admin-data"
    directory.mkdir(mode=0o700)
    return AdminInterface(directory, account_payload())


@pytest.fixture
def service(tmp_path, accounts, monkeypatch):
    monkeypatch.setattr(sessions, "certificate_client", stub_client)
    directory = tmp_path / "exports"
    directory.mkdir(mode=0o700)
    redactor = Redactor()
    instance = Service(
        Settings(export_dir=directory, client_export_dir=Path("/exports/azure-mcp")),
        Profiles(redactor, accounts.client()),
        redactor,
    )
    yield instance
    for item in instance.sessions.list():
        instance.sessions.close(item["session_id"])
    instance.exports.close()


@pytest.fixture
def opened(service):
    return service.sessions.open("first")["session_id"]


def mock_responses(service, session_id, handler):
    session = service.sessions._sessions[session_id]
    session.client.http.close()
    session.client.http = httpx.Client(
        transport=httpx.MockTransport(handler), follow_redirects=False
    )
    return session
