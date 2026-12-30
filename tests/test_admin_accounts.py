"""Certificate and subscription screens, through to what an MCP service receives."""

import logging

import httpx
import pytest

from src import sessions
from src.admin import accounts
from src.admin.accounts import CheckFailed, label_from, verify_profile
from src.configuration import Profiles, parse_payload
from src.errors import sign_in_failure
from src.security import Redactor
from src.sessions import ArmClient
from tests.admin_fixture import AdminInterface
from tests.conftest import (
    CLIENT,
    FIRST,
    SECOND,
    TENANT,
    FakeCredential,
    account_payload,
    synthetic_pem,
)

THIRD = "55555555-5555-5555-5555-555555555555"
IDS = {"tenant_id": TENANT, "client_id": CLIENT, "subscription_id": FIRST}


@pytest.fixture
def checks(monkeypatch):
    """Record live checks and let a test make them fail."""
    state = {"calls": [], "error": None}

    def check(profile):
        state["calls"].append(profile.name)
        if state["error"]:
            raise CheckFailed(state["error"])
        return "Synthetic subscription"

    monkeypatch.setattr(accounts, "verify_profile", check)
    return state


def upload(pem: bytes, name: str = "reporter 2027.pem") -> dict:
    return {"pem": (name, pem, "application/x-pem-file")}


def test_first_certificate_reaches_an_mcp_service(tmp_path, checks, caplog):
    caplog.set_level(logging.INFO, "admin")
    admin = AdminInterface(tmp_path, None)
    assert "Connect your first Azure subscription" in admin.browser.get("/").text
    pem = synthetic_pem()
    added = admin.submit(
        "/profiles/new", files=upload(pem), name="prod", **IDS | {"tenant_id": TENANT.upper()}
    )
    assert added.status_code == 303
    added = admin.submit("/profiles/new?certificate=prod", name="dev", subscription_id=SECOND)
    assert added.status_code == 303 and checks["calls"] == ["prod", "dev"]
    profiles = Profiles(Redactor(), admin.pull_client()).read()
    assert profiles["prod"].certificate_data == pem == profiles["dev"].certificate_data
    assert profiles["dev"].subscription_id == SECOND
    assert profiles["prod"].certificate_label == "reporter 2027"
    assert b"PRIVATE KEY" not in (tmp_path / "vault.enc").read_bytes()
    assert "action=add_profile item=prod result=ok" in caplog.text


def test_private_key_never_reaches_a_page_or_download(admin_ui, checks):
    pem = admin_ui.vault.read().payload["profiles"]["first"]["auth"]["pem"]
    secret_line = pem.splitlines()[5]
    for path in (
        "/",
        "/vault",
        "/profiles/edit?name=first",
        "/profiles/new?certificate=first",
        "/certificates/replace?name=first",
        "/certificates/download?name=first",
    ):
        page = admin_ui.browser.get(path)
        assert page.status_code == 200
        assert "PRIVATE KEY" not in page.text and secret_line not in page.text
    assert page.text.startswith("-----BEGIN CERTIFICATE-----")


def test_replacement_updates_only_chosen_profiles_in_one_save(admin_ui, checks):
    old = admin_ui.vault.read()
    new = synthetic_pem()
    response = admin_ui.submit("/certificates/replace?name=first", files=upload(new), apply="first")
    assert response.status_code == 303 and checks["calls"] == ["first"]
    saved = admin_ui.vault.read().payload
    assert saved["profiles"]["first"]["auth"]["pem"].encode() == new
    assert saved["profiles"]["second"] == old.payload["profiles"]["second"]
    admin_ui.submit(
        "/certificates/replace?name=first", files=upload(new), apply=["first", "second"]
    )
    saved = admin_ui.vault.read().payload
    assert saved["revision"] == old.payload["revision"] + 2
    assert saved["profiles"]["second"]["auth"]["pem"].encode() == new


def test_replacement_ignores_profiles_of_other_applications(admin_ui, checks):
    payload = account_payload()
    payload["profiles"]["second"]["client_id"] = THIRD
    admin_ui.vault.update(admin_ui.vault.read().digest, lambda current: payload)
    before = admin_ui.vault.read().digest
    response = admin_ui.submit(
        "/certificates/replace?name=first", files=upload(synthetic_pem()), apply="second"
    )
    assert response.status_code == 422 and "at least one profile" in response.text
    assert admin_ui.vault.read().digest == before


@pytest.mark.parametrize("mode,status", [("test", 422), ("save", 303)])
def test_failed_check_saves_nothing_unless_testing_is_skipped(admin_ui, checks, mode, status):
    checks["error"] = "Azure said no."
    before = admin_ui.vault.read().digest
    new = synthetic_pem()
    response = admin_ui.submit(
        "/certificates/replace?name=first", files=upload(new), apply="first", mode=mode
    )
    assert response.status_code == status
    assert (admin_ui.vault.read().digest == before) is (mode == "test")
    assert ("Azure said no." in response.text) is (mode == "test")
    # Rejected uploads are not stored credentials, so they must not affect later pages.
    line = new.decode().splitlines()[5]
    assert (admin_ui.redactor.known(line) == line) is (mode == "test")


@pytest.mark.parametrize(
    "pem,message",
    [
        (b"", "PEM file is empty"),
        (b"\xff\xfe private-value", "no valid certificate"),
        (synthetic_pem(expired=True), "already expired"),
        (synthetic_pem(starts_in=1), "not valid yet"),
        (synthetic_pem().split(b"-----BEGIN CERTIFICATE-----")[0], "no valid certificate"),
    ],
)
def test_unusable_uploads_are_explained(admin_ui, checks, pem, message):
    before = admin_ui.vault.read().digest
    response = admin_ui.submit("/profiles/new", files=upload(pem), name="prod", mode="save", **IDS)
    assert response.status_code == 422 and message in response.text
    assert "private-value" not in response.text and "PRIVATE KEY" not in response.text
    assert f'value="{FIRST}"' in response.text
    assert admin_ui.vault.read().digest == before


def test_field_errors_use_the_labels_on_the_page(admin_ui, checks):
    response = admin_ui.submit("/profiles/edit?name=first", **IDS | {"tenant_id": "<b>bad</b>"})
    assert response.status_code == 422 and not checks["calls"]
    assert "Tenant ID must be a lowercase UUID." in response.text
    assert "<b>bad" not in response.text and "&lt;b&gt;bad" in response.text


def test_edit_keeps_the_certificate(admin_ui, checks):
    before = admin_ui.vault.read().payload["profiles"]
    response = admin_ui.submit("/profiles/edit?name=first", **IDS | {"subscription_id": THIRD})
    assert response.status_code == 303
    saved = admin_ui.vault.read().payload["profiles"]
    assert saved["first"]["subscription_id"] == THIRD
    assert saved["first"]["auth"] == before["first"]["auth"]
    assert saved["second"] == before["second"]


def test_expired_certificate_stays_visible_and_replaceable(admin_ui, checks):
    payload = account_payload(synthetic_pem(expired=True))
    admin_ui.vault.update(admin_ui.vault.read().digest, lambda current: payload)
    page = admin_ui.browser.get("/").text
    assert 'class="lifetime expired"' in page
    response = admin_ui.submit(
        "/certificates/replace?name=first",
        files=upload(synthetic_pem()),
        apply=["first", "second"],
    )
    assert response.status_code == 303
    assert 'class="lifetime valid"' in admin_ui.browser.get("/").text


def test_entries_from_newer_versions_survive_changes(admin_ui, checks):
    def add(current):
        current["profiles"]["later"] = {"auth": {"type": "future"}, "detail": 1}
        return current

    admin_ui.vault.update(admin_ui.vault.read().digest, add)
    assert "Managed by a newer version: later" in admin_ui.browser.get("/").text
    assert admin_ui.submit("/profiles/delete?name=first").status_code == 303
    assert admin_ui.vault.read().payload["profiles"]["later"]["detail"] == 1


@pytest.mark.parametrize(
    "status,body,message",
    [
        (200, {"subscriptionId": FIRST, "tenantId": TENANT, "displayName": "Prod"}, None),
        (200, {"subscriptionId": SECOND, "tenantId": TENANT}, "do not match"),
        (403, {"error": {"message": "private"}}, "reader role"),
        (429, {"error": {"message": "private"}}, "limiting requests"),
    ],
)
def test_live_check_uses_the_session_identity_rules(monkeypatch, status, body, message):
    credential = FakeCredential()

    def client(profile, settings, redactor):
        arm = ArmClient(credential, settings, redactor)
        arm.http.close()
        arm.http = httpx.Client(
            transport=httpx.MockTransport(lambda request: httpx.Response(status, json=body))
        )
        return arm

    monkeypatch.setattr(sessions, "certificate_client", client)
    profile = parse_payload(account_payload(), Redactor())["first"]
    if message is None:
        assert verify_profile(profile) == "Prod"
    else:
        with pytest.raises(CheckFailed, match=message) as error:
            verify_profile(profile)
        assert "private" not in str(error.value)
    assert credential.closed


def test_sign_in_failure_is_explained(monkeypatch):
    def fail(*args):
        raise sign_in_failure(ValueError("private"))

    monkeypatch.setattr(sessions, "certificate_client", fail)
    with pytest.raises(CheckFailed, match="did not accept this certificate"):
        verify_profile(parse_payload(account_payload(), Redactor())["first"])


@pytest.mark.parametrize(
    "filename,label",
    [
        ("reporter.pem", "reporter"),
        ("C:\\keys\\my cert.pem", "my cert"),
        ("../../<script>.pem", "-script-"),
        (".pem", "pem"),
        ("", "certificate"),
        ("é.pem", "-"),
    ],
)
def test_labels_are_derived_safely_from_file_names(filename, label):
    assert label_from(filename) == label
