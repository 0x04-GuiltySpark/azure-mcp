"""Real HTTP subprocess with synthetic identities and mocked Azure responses."""

import sys
from pathlib import Path
from types import SimpleNamespace

import httpx
import uvicorn

from server import Service, create_app, create_vault_client
from src import sessions
from src.configuration import Profiles, Settings
from src.security import Redactor, configure_logging
from src.sessions import ArmClient

ACCESS_TOKEN = "synthetic-sensitive-access-token"


class _FakeCredential:
    def __init__(self):
        self.closed = False
        self.tokens = 0

    def get_token(self, scope):
        assert scope == "https://management.azure.com/.default"
        self.tokens += 1
        return SimpleNamespace(token=ACCESS_TOKEN + str(self.tokens))

    def close(self):
        self.closed = True


def _stub_client(profile, settings, redactor):
    client = ArmClient(_FakeCredential(), settings, redactor)
    client.http.close()

    def handler(request):
        if request.url.path.endswith("/logs"):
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


redactor = Redactor()
configure_logging(redactor)
sessions.certificate_client = _stub_client
port = int(sys.argv[2])
service = Service(
    Settings(export_dir=Path(sys.argv[1])),
    Profiles(redactor, create_vault_client(redactor)),
    redactor,
)
uvicorn.run(
    create_app(service, port=port),
    host="127.0.0.1",
    port=port,
    log_config=None,
    access_log=False,
)
