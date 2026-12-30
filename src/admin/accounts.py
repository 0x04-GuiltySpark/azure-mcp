"""Azure account screens: subscriptions grouped by the application certificate they use."""

import re
from datetime import UTC, datetime
from pathlib import PurePath

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from starlette.exceptions import HTTPException
from starlette.responses import RedirectResponse, Response
from starlette.routing import Route

from src import sessions
from src.admin.icons import icon
from src.admin.markup import Markup, h, join
from src.admin.ui import (
    AdminUI,
    CheckFailed,
    Form,
    Visit,
    ago,
    copyable,
    identifier,
    link,
    notice,
    now_iso,
)
from src.configuration import (
    AUTH_TYPE,
    LABEL_PATTERN,
    InvalidEntry,
    Profile,
    ServiceError,
    Settings,
    parse_payload,
)
from src.security import Redactor

TEST_SETTINGS = Settings(request_timeout=15)
LABELS = {
    "name": "Name",
    "tenant_id": "Tenant ID",
    "client_id": "Client ID",
    "subscription_id": "Subscription ID",
    "pem": "PEM file",
    "label": "label",
}
TEST_FAILURES = {
    "AUTHENTICATION_ERROR": "Microsoft Entra did not accept this certificate. Check the tenant and client IDs, and that the public certificate is uploaded to the application.",
    "AZURE_ERROR": "Sign-in worked, but Azure refused to read the subscription. Check the subscription ID and that the application has a reader role on it.",
}
CREATE_COMMAND = """openssl req -x509 -newkey rsa:3072 -sha256 -nodes \\
  -days 365 -subj "/CN=azure-mcp" \\
  -keyout reporter.key -out reporter.crt
cat reporter.key reporter.crt > reporter.pem"""


class Candidate:
    """Supplies one unsaved profile to the normal session code."""

    def __init__(self, profile):
        self.profile = profile

    def select(self, name):
        return self.profile


def verify_profile(profile: Profile) -> str:
    """Sign in and read the subscription exactly as the MCP service does."""
    manager = sessions.Sessions(TEST_SETTINGS, Candidate(profile), Redactor())
    try:
        opened = manager.open(profile.name)
        manager.close(opened["session_id"])
    except ServiceError as error:
        raise CheckFailed(TEST_FAILURES.get(error.code, str(error))) from None
    except Exception:
        raise CheckFailed("Azure could not be reached. Check outbound HTTPS access.") from None
    return opened["subscription_name"] or "an unnamed subscription"


def verify_all(profiles: list[Profile]) -> str:
    names = []
    for profile in profiles:
        try:
            names.append(verify_profile(profile))
        except CheckFailed as error:
            raise CheckFailed(f"{profile.name}: {error}") from None
    return f"Signed in to {', '.join(names)}."


def check_dates(profile: Profile) -> None:
    """Refuse unusable uploads. Pulls skip this so one certificate cannot disable every profile."""
    certificate = x509.load_pem_x509_certificate(profile.certificate_data)
    if datetime.now(UTC) < certificate.not_valid_before_utc:
        raise InvalidEntry("The certificate is not valid yet.", "pem")
    if profile.metadata()["certificate_status"] == "expired":
        raise InvalidEntry("The certificate has already expired.", "pem")


def label_from(filename: str) -> str:
    """Suggest a certificate label from an uploaded file's name."""
    stem = re.sub(r"[^A-Za-z0-9 _.-]+", "-", PurePath(filename.replace("\\", "/")).stem)
    stem = stem.lstrip(" .")[:80].strip()
    return stem if LABEL_PATTERN.fullmatch(stem) else "certificate"


def day(value: datetime) -> str:
    return f"{value.day} {value:%B %Y}"


class Accounts:
    def __init__(self, ui: AdminUI):
        self.ui = ui

    def mark(self, profile: Profile) -> str:
        return self.ui.fingerprint(
            profile.tenant_id,
            profile.client_id,
            profile.subscription_id,
            profile.certificate_thumbprint,
        )

    def record(self, profiles: list[Profile], message: str) -> None:
        for profile in profiles:
            self.ui.record(("profile", profile.name), self.mark(profile), True, message)

    async def profiles(self, visit: Visit) -> tuple[str, dict, dict[str, Profile]]:
        snapshot, payload = await self.ui.load()
        return snapshot.digest, payload, parse_payload(payload, self.ui.redactor)

    @staticmethod
    def find(profiles: dict[str, Profile], name: str) -> Profile:
        if name not in profiles:
            raise HTTPException(404)
        return profiles[name]

    # -- Overview --

    async def overview(self, visit: Visit) -> Response:
        _, payload, profiles = await self.profiles(visit)
        if not payload["profiles"]:
            return visit.page("Accounts", self.welcome(), current="/")
        groups = {}
        for name in sorted(profiles):
            profile = profiles[name]
            key = (profile.tenant_id, profile.client_id, profile.certificate_thumbprint)
            groups.setdefault(key, []).append(profile)
        # Show what needs attention first.
        ordered = sorted(groups.values(), key=lambda group: group[0].certificate_expires)
        count, certificates = len(profiles), len(groups)
        summary = (
            f"{count} subscription{'' if count == 1 else 's'} using "
            f"{certificates} certificate{'' if certificates == 1 else 's'}"
        )
        newer = sorted(set(payload["profiles"]) - set(profiles))
        return visit.page(
            "Accounts",
            h(
                "div",
                h("div", h("h1", "Accounts"), h("p", summary, class_="lead")),
                h(
                    "a",
                    icon("plus"),
                    "Add certificate",
                    href="/profiles/new",
                    class_="button primary",
                ),
                class_="heading split",
            ),
            [self.certificate_panel(visit, payload, group) for group in ordered],
            h("p", f"Managed by a newer version: {', '.join(newer)}", class_="muted")
            if newer
            else None,
            current="/",
        )

    def welcome(self) -> Markup:
        steps = (
            ("Register an application in Microsoft Entra", "Give it a reader role, nothing more."),
            ("Add its certificate here", "The private key is encrypted and never shown again."),
            ("Add each subscription it can read", "They appear to MCP clients straight away."),
        )
        return h(
            "section",
            h("h1", "Connect your first Azure subscription"),
            h(
                "p",
                "One certificate can open every subscription its application can read.",
                class_="lead",
            ),
            h("ol", *(h("li", h("strong", title), h("span", text)) for title, text in steps)),
            h("a", icon("plus"), "Add certificate", href="/profiles/new", class_="button primary"),
            class_="welcome",
        )

    def lifetime(self, profile: Profile) -> Markup:
        certificate = x509.load_pem_x509_certificate(profile.certificate_data)
        start, end = certificate.not_valid_before_utc, certificate.not_valid_after_utc
        left = max(0.0, (end - datetime.now(UTC)) / (end - start))
        metadata = profile.metadata()
        status, days = metadata["certificate_status"], metadata["certificate_days_remaining"]
        text = "Expired" if status == "expired" else f"{days} day{'' if days == 1 else 's'} left"
        return h(
            "div",
            h("strong", text),
            Markup(
                '<svg viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true">'
                '<rect class="track" width="100" height="6"/>'
                f'<rect class="used" width="{min(100.0, left * 100):.1f}" height="6"/></svg>'
            ),
            h("span", day(end) if status == "expired" else f"Expires {day(end)}"),
            class_=f"lifetime {status}",
        )

    def certificate_panel(self, visit: Visit, payload: dict, group: list[Profile]) -> Markup:
        first = group[0]
        saved = payload["profiles"][first.name]["auth"].get("updated_at")
        urgent = first.metadata()["certificate_status"] != "valid"
        return h(
            "section",
            h(
                "header",
                icon("certificate"),
                h(
                    "div",
                    h("h2", first.certificate_label),
                    h(
                        "p",
                        h("span", "Client ", h("code", first.client_id)),
                        h("span", "Tenant ", h("code", first.tenant_id)),
                        h(
                            "span",
                            "SHA-256 ",
                            h("code", f"{first.certificate_thumbprint[:16]}…"),
                            title=first.certificate_thumbprint,
                        ),
                        h("span", f"Saved {ago(saved)}") if saved else None,
                        class_="meta",
                    ),
                ),
                h(
                    "div",
                    h(
                        "a",
                        "Replace certificate",
                        href=link("/certificates/replace", name=first.name),
                        class_=f"button {'primary' if urgent else 'secondary'}",
                    ),
                    h(
                        "a",
                        icon("download"),
                        "Public certificate",
                        href=link("/certificates/download", name=first.name),
                        class_="button quiet",
                    ),
                    class_="tools",
                ),
            ),
            self.lifetime(first),
            self.profile_table(visit, group),
            h(
                "footer",
                h(
                    "a",
                    icon("plus"),
                    "Add subscription",
                    href=link("/profiles/new", certificate=first.name),
                ),
            ),
            class_="credential",
            aria_label=f"Certificate {first.certificate_label}",
        )

    def profile_table(self, visit: Visit, group: list[Profile]) -> Markup:
        rows = [
            h(
                "tr",
                h("th", profile.name, scope="row"),
                h(
                    "td",
                    h("code", profile.subscription_id),
                    data_label="Subscription",
                    class_="wrap",
                ),
                h(
                    "td",
                    self.ui.check_badge(("profile", profile.name), self.mark(profile)),
                    data_label="Status",
                ),
                h(
                    "td",
                    h(
                        "div",
                        visit.post_button(
                            link("/profiles/test", name=profile.name),
                            join("Test", h("span", f" {profile.name}", class_="hidden")),
                            style="quiet",
                            busy="Testing…",
                        ),
                        *(
                            h(
                                "a",
                                label,
                                h("span", f" {profile.name}", class_="hidden"),
                                href=link(path, name=profile.name),
                                class_="button quiet",
                            )
                            for label, path in (
                                ("Edit", "/profiles/edit"),
                                ("Delete", "/profiles/delete"),
                            )
                        ),
                        class_="tools",
                    ),
                ),
            )
            for profile in group
        ]
        return h(
            "table",
            h(
                "thead",
                h(
                    "tr",
                    *(
                        h("th", text, scope="col")
                        for text in ("Profile", "Subscription ID", "Status")
                    ),
                    h("th", h("span", "Actions", class_="hidden"), scope="col"),
                ),
            ),
            h("tbody", *rows),
        )

    # -- Forms --

    def certificate_guide(self, client_id: str = "<client-id>") -> Markup:
        return join(
            h("h2", "Make a certificate"),
            h("p", "This creates an RSA key and a certificate that lasts one year."),
            copyable(CREATE_COMMAND),
            h("p", "Add only the public certificate to the application in Microsoft Entra."),
            copyable(
                f"az ad app credential reset --id {client_id} \\\n"
                "  --append --cert @reporter.crt --output none"
            ),
            h("p", "Then upload reporter.pem here and delete the local copy of the key."),
        )

    def certificate_fields(self, form: Form, status: int) -> Markup:
        error = form.errors.get("pem")
        # Browsers never refill file inputs.
        retry = status != 200 and not error
        return join(
            h(
                "div",
                h("label", "PEM file", for_="pem"),
                h(
                    "div",
                    icon("upload"),
                    h(
                        "output",
                        "Drop the file here or choose it",
                        for_="pem",
                        data_empty="Drop the file here or choose it",
                    ),
                    h(
                        "input",
                        type="file",
                        id="pem",
                        name="pem",
                        accept=".pem,application/x-pem-file",
                        required=True,
                        aria_invalid="true" if error else None,
                        aria_describedby="pem-hint" + (" pem-error" if error else ""),
                    ),
                    class_="dropzone",
                ),
                h(
                    "p",
                    "Choose the file again. " if retry else None,
                    "An RSA private key and its certificate in one file, without a passphrase.",
                    id="pem-hint",
                    class_="hint",
                ),
                h("p", icon("alert"), error, id="pem-error", class_="field-error")
                if error
                else None,
                class_="field",
            ),
            form.control(
                "label",
                "Certificate label",
                hint="Helps you recognise this certificate. The file name is used if this is empty.",
                optional=True,
                maxlength="80",
            ),
        )

    async def new_auth(self, visit: Visit) -> dict:
        filename, pem = await visit.upload("pem")
        return {
            "type": AUTH_TYPE,
            "pem": pem,
            "label": visit.value("label") or label_from(filename),
            "updated_at": now_iso(),
        }

    async def profile_form(self, visit: Visit) -> Response:
        """Add a subscription with a new or existing certificate, or edit one."""
        digest, payload, profiles = await self.profiles(visit)
        editing = visit.request.url.path == "/profiles/edit"
        shared = visit.request.query_params.get("certificate", "")
        existing = (
            self.find(profiles, visit.name if editing else shared) if editing or shared else None
        )
        name = visit.name if editing else visit.value("name")
        uploading = existing is None

        def show(form: Form, digest: str, status: int = 200) -> Response:
            title = (
                f"Edit {name}" if editing else "Add subscription" if shared else "Add certificate"
            )
            intro = (
                "MCP clients see the change the next time they list or open a profile. Sessions already open are unaffected."
                if editing
                else f"This subscription uses the certificate {existing.certificate_label}."
                if shared
                else "Add a certificate and the first subscription it can read."
            )
            return visit.form_page(
                title,
                intro,
                form,
                None
                if editing
                else form.control(
                    "name",
                    "Name",
                    hint="MCP clients choose subscriptions by this name, such as production-ro.",
                    maxlength="80",
                    autofocus=True,
                ),
                form.control("subscription_id", "Subscription ID", class_="mono", maxlength="36"),
                None
                if shared
                else join(
                    form.control("tenant_id", "Tenant ID", class_="mono", maxlength="36"),
                    form.control(
                        "client_id",
                        "Client ID",
                        hint="The application (client) ID in Microsoft Entra.",
                        class_="mono",
                        maxlength="36",
                    ),
                ),
                self.certificate_fields(form, status) if uploading else None,
                digest=digest,
                aside=self.certificate_guide()
                if uploading
                else self.role_guide(existing.client_id),
                multipart=uploading,
                status=status,
            )

        if visit.form is None:
            values = existing.metadata() if editing else {}
            return show(Form(values), digest)
        form = Form({key: visit.value(key) for key in LABELS if key != "pem"})
        if not editing and name in payload["profiles"]:
            form.errors["name"] = "Another profile already uses this name."
            return show(form, visit.value("digest"), 422)
        auth = await self.new_auth(visit) if uploading else None

        def change(target: dict) -> None:
            source = target["profiles"][existing.name] if existing else {}
            target["profiles"][name] = {
                "tenant_id": source["tenant_id"] if shared else visit.value("tenant_id").lower(),
                "client_id": source["client_id"] if shared else visit.value("client_id").lower(),
                "subscription_id": visit.value("subscription_id").lower(),
                "auth": auth or dict(source["auth"]),
                "updated_at": now_iso(),
            }
            if uploading:
                check_dates(parse_payload(target, Redactor())[name])

        return await visit.submit(
            form,
            show,
            change,
            action="edit_profile" if editing else "add_profile",
            item=name if editing else "new",
            saved_item=name,
            saved=f"{name} was updated" if editing else f"{name} is ready to use",
            labels=LABELS,
            test=lambda target, changed: verify_all([changed[name]]),
            tested=lambda target, detail: self.record(
                [parse_payload(target, Redactor())[name]], detail
            ),
        )

    def role_guide(self, client_id: str) -> Markup:
        return join(
            h("h2", "Give the application access"),
            h("p", "The application needs a reader role on each subscription."),
            copyable(
                f"az role assignment create --assignee {client_id} \\\n"
                "  --role Reader \\\n"
                "  --scope /subscriptions/<subscription-id>"
            ),
            h(
                "p",
                "Its role decides what MCP clients can read, so use the narrowest one that works.",
            ),
        )

    async def replace(self, visit: Visit) -> Response:
        digest, _, profiles = await self.profiles(visit)
        current = self.find(profiles, visit.name)
        related = [
            profile
            for _, profile in sorted(profiles.items())
            if (profile.tenant_id, profile.client_id) == (current.tenant_id, current.client_id)
        ]
        chosen = (
            [profile.name for profile in related]
            if visit.form is None
            else [
                profile.name for profile in related if profile.name in visit.form.getlist("apply")
            ]
        )

        def show(form: Form, digest: str, status: int = 200) -> Response:
            return visit.form_page(
                "Replace certificate",
                "Add the new public certificate to the application first. The old one keeps working until you remove it there.",
                form,
                self.certificate_fields(form, status),
                h(
                    "fieldset",
                    h("legend", "Use it for"),
                    *(
                        h(
                            "label",
                            h(
                                "input",
                                type="checkbox",
                                name="apply",
                                value=profile.name,
                                checked=profile.name in chosen,
                            ),
                            h("span", profile.name, h("code", profile.subscription_id)),
                            class_="choice",
                        )
                        for profile in related
                    ),
                    class_="field",
                ),
                digest=digest,
                aside=self.certificate_guide(current.client_id),
                multipart=True,
                status=status,
            )

        if visit.form is None:
            return show(Form(), digest)
        form = Form({"label": visit.value("label")})
        if not chosen:
            form.problem = notice("error", "Choose at least one profile")
            return show(form, visit.value("digest"), 422)
        auth = await self.new_auth(visit)

        def change(target: dict) -> None:
            for name in chosen:
                target["profiles"][name]["auth"] = dict(auth)
            check_dates(parse_payload(target, Redactor())[chosen[0]])

        def tested(target: dict, detail: str) -> None:
            saved = parse_payload(target, Redactor())
            self.record([saved[name] for name in chosen], detail)

        return await visit.submit(
            form,
            show,
            change,
            action="replace_certificate",
            item=",".join(chosen),
            saved="The certificate was replaced",
            labels=LABELS,
            test=lambda target, changed: verify_all([changed[name] for name in chosen]),
            tested=tested,
        )

    # -- Other actions --

    async def test(self, visit: Visit) -> Response:
        profile = self.find((await self.profiles(visit))[2], visit.name)
        key = ("profile", profile.name)
        try:
            message = f"Signed in to {await self.ui.run_test(lambda: verify_profile(profile))}."
        except CheckFailed as error:
            self.ui.record(key, self.mark(profile), False, str(error))
            visit.notify("error", f"{profile.name} failed its test", str(error))
            visit.audit("test_profile", profile.name, "failed")
        else:
            self.record([profile], message)
            visit.notify("success", f"{profile.name} is working", message)
            visit.audit("test_profile", profile.name, "ok")
        return RedirectResponse("/", 303)

    async def download(self, visit: Visit) -> Response:
        profile = self.find((await self.profiles(visit))[2], visit.name)
        certificate = x509.load_pem_x509_certificate(profile.certificate_data)
        visit.audit("download_certificate", profile.name, "ok")
        return Response(
            certificate.public_bytes(Encoding.PEM),
            media_type="application/x-x509-ca-cert",
            headers={"Content-Disposition": f'attachment; filename="{profile.name}.crt"'},
        )

    async def delete(self, visit: Visit) -> Response:
        digest, _, profiles = await self.profiles(visit)
        profile = self.find(profiles, visit.name)
        last = not any(
            other.certificate_thumbprint == profile.certificate_thumbprint
            for other in profiles.values()
            if other.name != profile.name
        )

        def show(form: Form, digest: str, status: int = 200) -> Response:
            return visit.form_page(
                f"Delete {profile.name}?",
                "MCP clients can no longer open this profile. Sessions already open continue until they end."
                + (
                    " No other profile uses its certificate, so the private key is deleted too."
                    if last
                    else ""
                ),
                form,
                h("div", identifier(profile.subscription_id, "Subscription ID"), class_="subject"),
                digest=digest,
                submit="Delete profile",
                untested=None,
                busy="Deleting…",
                danger=True,
                status=status,
            )

        if visit.form is None:
            return show(Form(), digest)
        return await visit.submit(
            Form(),
            show,
            lambda target: target["profiles"].pop(profile.name, None),
            action="delete_profile",
            item=profile.name,
            saved=f"{profile.name} was deleted",
            labels={},
        )


def account_routes(ui: AdminUI) -> list[Route]:
    accounts = Accounts(ui)
    both = ["GET", "POST"]
    return [
        Route("/", ui.view(accounts.overview), methods=["GET"]),
        Route("/profiles/new", ui.view(accounts.profile_form), methods=both),
        Route("/profiles/edit", ui.view(accounts.profile_form), methods=both),
        Route("/profiles/delete", ui.view(accounts.delete), methods=both),
        Route("/profiles/test", ui.view(accounts.test), methods=["POST"]),
        Route("/certificates/replace", ui.view(accounts.replace), methods=both),
        Route("/certificates/download", ui.view(accounts.download), methods=["GET"]),
    ]
